/*
 * Copyright (C) 2009-2026 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 * Copyright (C) 2010-2013 Karl Trygve Kalleberg <karltk@boblycat.org>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#include "resinstalker.h"

#include "fakeeventsink.h"
#include "resinx86writer.h"
#include "resinmemory.h"
#include "resinstalker-priv.h"
#include "stalkerdummychannel.h"
#include "testutil.h"

#include <stdlib.h>
#include <string.h>
#ifdef HAVE_WINDOWS
# define VC_EXTRALEAN
# include <windows.h>
#endif
#ifdef HAVE_LINUX
# include <glib-unix.h>
#endif

#define TESTCASE(NAME) \
    void test_stalker_ ## NAME ( \
        TestStalkerFixture * fixture, gconstpointer data)
#define TESTENTRY(NAME) \
    TESTENTRY_WITH_FIXTURE ("Core/Stalker", test_stalker, NAME, \
        TestStalkerFixture)

#if defined (HAVE_WINDOWS) && GLIB_SIZEOF_VOID_P == 4
# define STALKER_TESTFUNC __fastcall
#else
# define STALKER_TESTFUNC
#endif

#define NTH_EVENT_AS_CALL(N) \
    (resin_fake_event_sink_get_nth_event_as_call (fixture->sink, N))
#define NTH_EVENT_AS_RET(N) \
    (resin_fake_event_sink_get_nth_event_as_ret (fixture->sink, N))
#define NTH_EXEC_EVENT_LOCATION(N) \
    (resin_fake_event_sink_get_nth_event_as_exec (fixture->sink, N)->location)

#define WORKLOAD_INPUT_SIZE 16384
#define TINY_CODE_RANGE_SIZE (2 * 1024 * 1024)
#define RETURN_SITE_COUNT 16
#define RETURN_SITE_ITERATIONS 100
#define INDIRECT_SITE_ITERATIONS 100
#define INDIRECT_SITE_SETTLING_ROUNDS 3

typedef struct _TestStalkerFixture
{
  ResinStalker * stalker;
  ResinStalkerTransformer * transformer;
  ResinFakeEventSink * sink;
  const ResinMemoryRange * runner_range;

  guint8 * code;
  gsize code_size;
  guint8 * last_invoke_calladdr;
  guint8 * last_invoke_retaddr;
} TestStalkerFixture;

typedef gint (STALKER_TESTFUNC * StalkerTestFunc) (gint arg);
typedef guint (* FlatFunc) (void);
typedef gboolean (* TestIsFinishedFunc) (void);
typedef gint (* GetMagicNumberFunc) (void);

static void silence_warnings (void);

static void
test_stalker_fixture_setup (TestStalkerFixture * fixture,
                            gconstpointer data)
{
  fixture->stalker = resin_stalker_new ();
  test_util_exclude_runner_code (fixture->stalker);
  fixture->transformer = NULL;
  fixture->sink = RESIN_FAKE_EVENT_SINK (resin_fake_event_sink_new ());
  fixture->runner_range = resin_module_get_range (resin_process_get_main_module ());

#ifdef HAVE_WINDOWS
  if (IsDebuggerPresent ())
  {
    static gboolean shown_once = FALSE;

    if (!shown_once)
    {
      g_print ("\n\nWARNING:\tRunning Stalker tests with debugger attached "
          "is not supported.\n\t\tSome tests will fail.\n\n");
      shown_once = TRUE;
    }
  }
#endif

  silence_warnings ();
}

static void
test_stalker_fixture_teardown (TestStalkerFixture * fixture,
                               gconstpointer data)
{
  while (resin_stalker_garbage_collect (fixture->stalker))
    g_usleep (10000);

  g_object_unref (fixture->sink);
  g_clear_object (&fixture->transformer);
  g_object_unref (fixture->stalker);

  if (fixture->code != NULL)
    resin_memory_free (fixture->code, fixture->code_size);
}

static guint8 *
test_stalker_fixture_dup_code (TestStalkerFixture * fixture,
                               const guint8 * tpl_code,
                               guint tpl_size)
{
  ResinAddressSpec spec;
  gsize page_size;

  spec.near_address = resin_stalker_follow_me;
  spec.max_distance = G_MAXINT32 / 2;

  if (fixture->code != NULL)
    resin_memory_free (fixture->code, fixture->code_size);
  page_size = resin_query_page_size ();
  fixture->code_size = ((tpl_size / page_size) + 1) * page_size;
  fixture->code = resin_memory_allocate_near (&spec, fixture->code_size,
      page_size, RESIN_PAGE_RW);
  memcpy (fixture->code, tpl_code, tpl_size);
  resin_memory_mark_code (fixture->code, tpl_size);

  return fixture->code;
}

#if GLIB_SIZEOF_VOID_P == 4
# define INVOKER_INSN_COUNT 11
# define INVOKER_IMPL_OFFSET 5
#elif GLIB_SIZEOF_VOID_P == 8
# if RESIN_NATIVE_ABI_IS_WINDOWS
#  define INVOKER_INSN_COUNT 12
#  define INVOKER_IMPL_OFFSET 5
# else
#  define INVOKER_INSN_COUNT 10
#  define INVOKER_IMPL_OFFSET 4
# endif
#endif

/* custom invoke code as we want to stalk a deterministic code sequence */
static gint
test_stalker_fixture_follow_and_invoke (TestStalkerFixture * fixture,
                                        StalkerTestFunc func,
                                        gint arg)
{
  ResinAddressSpec spec;
  gint ret;
  guint8 * code;
  gsize page_size;
  ResinX86Writer cw;
#if GLIB_SIZEOF_VOID_P == 4
  guint align_correction_follow = 0;
  guint align_correction_call = 12;
  guint align_correction_unfollow = 8;
#else
  guint align_correction_follow = 8;
  guint align_correction_call = 0;
  guint align_correction_unfollow = 8;
#endif
  GCallback invoke_func;

  spec.near_address = resin_stalker_follow_me;
  spec.max_distance = G_MAXINT32 / 2;

  page_size = resin_query_page_size ();
  code = resin_memory_allocate_near (&spec, page_size, page_size, RESIN_PAGE_RW);

  resin_x86_writer_init (&cw, code);

  resin_x86_writer_put_pushax (&cw);

  resin_x86_writer_put_sub_reg_imm (&cw, RESIN_X86_XSP, align_correction_follow);
  resin_x86_writer_put_call_address_with_arguments (&cw, RESIN_CALL_CAPI,
      RESIN_ADDRESS (resin_stalker_follow_me), 3,
      RESIN_ARG_ADDRESS, RESIN_ADDRESS (fixture->stalker),
      RESIN_ARG_ADDRESS, RESIN_ADDRESS (fixture->transformer),
      RESIN_ARG_ADDRESS, RESIN_ADDRESS (fixture->sink));
  resin_x86_writer_put_add_reg_imm (&cw, RESIN_X86_XSP, align_correction_follow);

  resin_x86_writer_put_sub_reg_imm (&cw, RESIN_X86_XSP, align_correction_call);
  resin_x86_writer_put_mov_reg_address (&cw, RESIN_X86_XCX, RESIN_ADDRESS (arg));
  fixture->last_invoke_calladdr = (guint8 *) resin_x86_writer_cur (&cw);
  resin_x86_writer_put_call_address (&cw, RESIN_ADDRESS (func));
  fixture->last_invoke_retaddr = (guint8 *) resin_x86_writer_cur (&cw);
  resin_x86_writer_put_mov_reg_address (&cw, RESIN_X86_XCX, RESIN_ADDRESS (&ret));
  resin_x86_writer_put_mov_reg_ptr_reg (&cw, RESIN_X86_XCX, RESIN_X86_EAX);
  resin_x86_writer_put_add_reg_imm (&cw, RESIN_X86_XSP, align_correction_call);

  resin_x86_writer_put_sub_reg_imm (&cw, RESIN_X86_XSP, align_correction_unfollow);
  resin_x86_writer_put_call_address_with_arguments (&cw, RESIN_CALL_CAPI,
      RESIN_ADDRESS (resin_stalker_unfollow_me), 1,
      RESIN_ARG_ADDRESS, RESIN_ADDRESS (fixture->stalker));
  resin_x86_writer_put_add_reg_imm (&cw, RESIN_X86_XSP, align_correction_unfollow);

  resin_x86_writer_put_popax (&cw);

  resin_x86_writer_put_ret (&cw);

  resin_x86_writer_flush (&cw);
  resin_memory_mark_code (cw.base, resin_x86_writer_offset (&cw));
  resin_x86_writer_clear (&cw);

  invoke_func = RESIN_POINTER_TO_FUNCPTR (GCallback, code);
  invoke_func ();

  while (resin_stalker_garbage_collect (fixture->stalker))
    g_usleep (10000);

  resin_memory_free (code, page_size);

  return ret;
}

static void
silence_warnings (void)
{
  (void) test_stalker_fixture_dup_code;
  (void) test_stalker_fixture_follow_and_invoke;
}

typedef struct _PatchCodeContext PatchCodeContext;
typedef struct _UnfollowTransformContext UnfollowTransformContext;
typedef struct _InvalidationTransformContext InvalidationTransformContext;
typedef struct _CalloutInvalidationContext CalloutInvalidationContext;
typedef struct _BranchForcingContext BranchForcingContext;
typedef struct _InvalidationTarget InvalidationTarget;

struct _PatchCodeContext
{
  gconstpointer code;
  gsize size;
};

struct _UnfollowTransformContext
{
  ResinStalker * stalker;
  guint num_blocks_transformed;
  guint target_block;
  gint max_instructions;
};

struct _InvalidationTransformContext
{
  ResinStalker * stalker;
  gconstpointer target_function;
  guint n;
};

struct _CalloutInvalidationContext
{
  gconstpointer target_function;
  guint num_callouts;
  guint num_callouts_put;
  guint num_callouts_invoked;
  guint num_callouts_released;
};

struct _BranchForcingContext
{
  ResinAddress branch;
  gconstpointer target;
  guint num_target_blocks;
};

struct _InvalidationTarget
{
  ResinStalkerTransformer * transformer;
  InvalidationTransformContext ctx;

  GThread * thread;
  ResinThreadId thread_id;
  StalkerDummyChannel channel;
  volatile gboolean finished;
};

typedef gint (* WorkloadCompressFunc) (gconstpointer input, gsize size,
    guint32 preset, gconstpointer allocator, guint32 * checksum);
typedef guint (* ReturnSiteFunc) (guint n);
typedef enum _TestWaitKind TestWaitKind;
typedef struct _WaitLoop WaitLoop;

enum _TestWaitKind
{
  TEST_WAIT_NONE,
  TEST_WAIT_READ,
  TEST_WAIT_SLEEP,
  TEST_WAIT_CONDITION
};

struct _WaitLoop
{
  TestWaitKind kind;
  volatile ResinThreadId thread_id;
  volatile gboolean stop;
  volatile guint iterations;
#ifdef HAVE_WINDOWS
  HANDLE pipe_handles[2];
#else
  gint pipe_fds[2];
#endif
  GMutex mutex;
  GCond cond;
  guint wakeups;
};

struct _ResinTestStalkerObserver
{
  GObject parent;

  guint64 total;

  gconstpointer backpatch_target;
  guint n_backpatches_to_target;

  const ResinMemoryRange * backpatch_range;
  guint n_links_within_range;

  guint64 n_call_regs;
  guint64 n_rets;
  guint64 n_jmp_regs;
  guint64 n_static_branches;

  guint8 * recorded_backpatches;
  gsize recorded_size;
};

#define RESIN_TYPE_TEST_STALKER_OBSERVER (resin_test_stalker_observer_get_type ())
G_DECLARE_FINAL_TYPE (ResinTestStalkerObserver, resin_test_stalker_observer, RESIN,
                      TEST_STALKER_OBSERVER, GObject)

ResinMemoryRange make_workload_input (
    const ResinMemoryRange * runner_range);
guint32 compress_and_checksum (const ResinMemoryRange * input);
guint32 compress_with_preset (const ResinMemoryRange * input,
    guint32 preset);
WorkloadCompressFunc get_workload_compress_func (void);
gboolean skip_if_stores_are_private (void);
guint cache_workload (guint n);
guint cache_workload_leaf (guint x);
guint cache_workload_rejected (guint x);
guint cache_workload_uncacheable (guint x);
ResinStalkerTransformer * make_counting_transformer (
    guint * n_transforms, gboolean cacheable);
void wait_loop_init (WaitLoop * self, TestWaitKind kind);
void wait_loop_clear (WaitLoop * self);
void wait_loop_wake (WaitLoop * self);
void wait_loop_wait (WaitLoop * self);
guint64 count_slow_paths (ReturnSiteFunc func, guint n,
    const volatile guint64 * counter, guint * result);
void pretend_workload (const ResinMemoryRange * runner_range);
gdouble measure_cold_workload (const ResinMemoryRange * runner_range,
    ResinEventSink * sink);
gdouble measure_cold_workload_with_cache (
    const ResinMemoryRange * runner_range, ResinEventSink * sink,
    const gchar * cache_dir);
gchar * run_test_helper (const gchar * test_path, gchar ** envp);

extern ResinStalkerCacheLoadMode cache_load_mode;
