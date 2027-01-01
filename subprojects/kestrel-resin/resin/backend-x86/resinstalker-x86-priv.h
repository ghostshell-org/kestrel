/*
 * Copyright (C) 2026 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#ifndef __RESIN_STALKER_X86_PRIV_H__
#define __RESIN_STALKER_X86_PRIV_H__

#include "resinspinlock.h"
#include "resinunwindbroker.h"
#include "resinx86relocator.h"
#include "resinx86writer.h"
#ifdef HAVE_WINDOWS
# include "resinexceptor.h"
#endif

#ifdef HAVE_WINDOWS
# define VC_EXTRALEAN
# include <windows.h>
#endif

#define RESIN_HAVE_UNWIND_PC_TRANSLATION 1

#define RESIN_STALKER_CODE_SLAB_SIZE_DYNAMIC         (4 * 1024 * 1024)
#if GLIB_SIZEOF_VOID_P == 8
# define RESIN_STALKER_POOL_SLAB_SIZE_DYNAMIC        (1024 * 1024)
#else
# define RESIN_STALKER_POOL_SLAB_SIZE_DYNAMIC        4096
#endif
#define RESIN_STALKER_SLOW_SLAB_SIZE_DYNAMIC         (4 * 1024 * 1024)
/*
 * If we encounter the `clone` syscall, then we have to burn a page to prevent
 * issues with both threads running in the same page.
 */
#define RESIN_STALKER_BLOCK_WORST_CASE_CAPACITY      (1024 + 8192)
#if GLIB_SIZEOF_VOID_P == 8
# define RESIN_STALKER_BLOCK_WORST_CASE_POOL_CAPACITY (32 * 1024)
#else
# define RESIN_STALKER_BLOCK_WORST_CASE_POOL_CAPACITY 0
#endif
#define RESIN_STALKER_CODE_ALIGNMENT                 1
#define RESIN_STALKER_BRANCH_TARGET_SHIFT            0
#define RESIN_STALKER_SLOT_ALIGNMENT                 8
#define RESIN_STALKER_EXCLUDED_CALL_RETURN_INDEX_BITS 10
#define RESIN_STALKER_TAG_EXCLUDED_CALL(t)           ((guint8 *) (t) + 1)
#if GLIB_SIZEOF_VOID_P == 8
# define RESIN_STALKER_CPU_TYPE                      RESIN_CPU_AMD64
#else
# define RESIN_STALKER_CPU_TYPE                      RESIN_CPU_IA32
#endif
#define RESIN_STALKER_CODE_VERSION                   3
#define RESIN_STALKER_N_HELPERS                      7
#define RESIN_STALKER_N_INVALIDATORS                 1
#define RESIN_STALKER_FIRST_INVALIDATOR              RESIN_HELPER_INVALIDATOR
#if GLIB_SIZEOF_VOID_P == 8
# define RESIN_STALKER_TRAMPOLINE_SIZE               24
#else
# define RESIN_STALKER_TRAMPOLINE_SIZE               18
#endif
#define RESIN_STALKER_FAR_LINK_STUB_MAX_SIZE         40
#define RESIN_STALKER_BODY_OFFSET                    0
#define RESIN_STALKER_ENTRY_FIELD_OFFSET             1
#define RESIN_STALKER_FIELD_ALIGNMENT                4
#define RESIN_STALKER_STUB_ALIGNMENT                 1

#define RESIN_LATE_LINK_STUB_MAX_SIZE                64

G_BEGIN_DECLS

typedef guint ResinExecCtxMode;
typedef guint ResinExecCtxPurpose;
typedef struct _ResinEmbeddedCells ResinEmbeddedCells;
typedef struct _ResinCacheImageStubTemplates ResinCacheImageStubTemplates;
#ifdef HAVE_WINDOWS
# if GLIB_SIZEOF_VOID_P == 8
typedef DWORD64 ResinNativeRegisterValue;
# else
typedef DWORD ResinNativeRegisterValue;
# endif
#endif

struct _ResinStalker
{
  GObject parent;

  guint ic_entries;
  /*
   * Stalker compiles each block on demand. However, when we reach the end of a
   * given block, we may encounter an instruction (e.g. a Jcc or a CALL) which
   * means whilst we have reached the end of the block, another block of code
   * will immediately follow it. In the event of a Jcc, we know that if the
   * branch is not taken, then control flow will continue immediately to that
   * adjacent block.
   *
   * By fetching these adjacent blocks ahead of time, before they are needed to
   * be executed, we can ensure that they will also occur adjacently in their
   * instrumented form in the code_slab. Therefore when we come to backpatch
   * between such adjacent blocks, we can instead replace the usual JMP
   * statement with a NOP slide and gain a bit of performance.
   */
  guint adj_blocks;

  gsize ctx_size;
  gsize ctx_header_size;

  goffset thunks_offset;
  gsize thunks_size;

  gsize shared_code_range_size;
  gsize private_code_range_size;
  gsize entry_reach;
  volatile gint entry_gate_visits;
  gsize range_header_size;

  gsize store_header_size;

  goffset code_slab_offset;
  gsize code_slab_size_initial;
  gsize code_slab_size_dynamic;

  goffset pool_slab_offset;

  /*
   * The instrumented code which Stalker generates is split into two parts.
   * There is the part which is always run (the fast path) and the part which
   * is run only when attempting to find the next block and call the backpatcher
   * (the slow path). Backpatching is applied to the fast path so that
   * subsequent executions no longer need to transit the slow path.
   *
   * By separating the code in this way, we can improve the locality of the code
   * executing in the fast path. This has a performance benefit as well as
   * making the backpatched code much easier to read when working in the
   * debugger.
   *
   * The slow path makes use of its own slab and its own code writer.
   */
  gsize slow_slab_size_initial;
  gsize slow_slab_size_dynamic;

  gsize data_slab_size_initial;
  gsize data_slab_size_dynamic;

  gsize scratch_slab_size;

  gsize page_size;
  ResinCpuFeatures cpu_features;
  ResinCodeWriteMode code_write_mode;
  gboolean uses_thread_cells;
  gboolean forces_slotted_code;
  gchar * cache_dir;
  ResinStalkerCache * cache;
  gsize cache_image_span_size;
  gsize cache_journal_threshold;
  gsize cache_image_growth_limit;
  ResinStalkerCacheLoadMode cache_load_mode;
  ResinStalkerCacheObstacle cache_obstacle;
  volatile gint cached_block_loads;

  GMutex mutex;
  GSList * contexts;
  GSList * shared_stores;

  GArray * exclusions;
  gint trust_threshold;
  volatile gboolean any_probes_attached;
  volatile gint last_probe_id;
  ResinSpinlock probe_lock;
  GHashTable * probe_target_by_id;
  GHashTable * probe_array_by_address;

#ifdef HAVE_WINDOWS
  ResinExceptor * exceptor;
# if GLIB_SIZEOF_VOID_P == 8
  gboolean continue_ignores_debug_registers;
# else
  gpointer user32_start, user32_end;
  gpointer ki_user_callback_dispatcher_impl;
  GArray * wow_transition_impls;
# endif
#endif

  ResinUnwindBroker * unwind_broker;
};

struct _ResinEmbeddedCells
{
  gpointer spill;
  guint64 user_data_save;
};

struct _ResinExecCtx
{
  volatile gint state;
  ResinExecCtx * successor;
  volatile gint departure_held;
  gconstpointer departure_hold_pc;
  ResinExecCtxMode mode;

  ResinStalker * stalker;
  ResinThreadId thread_id;
  ResinExecCtxPurpose purpose;
#ifdef HAVE_WINDOWS
  ResinNativeRegisterValue previous_pc;
  ResinNativeRegisterValue previous_sp;
  ResinNativeRegisterValue previous_dr0;
  ResinNativeRegisterValue previous_dr1;
  ResinNativeRegisterValue previous_dr2;
  ResinNativeRegisterValue previous_dr7;
#endif

  ResinStalkerTransformer * transformer;
  ResinCodeStore * store;
  ResinIcEntry ** jump_targets;
  ResinIcEntry ** call_targets;
  ResinExcludedCallReturn ** excluded_call_returns;

  gpointer user_data;
  ResinEventSink * sink;
  gboolean sink_started;
  ResinEventType sink_mask;
  void (* sink_process_impl) (ResinEventSink * self, const ResinEvent * event,
      ResinCpuContext * cpu_context);
  ResinStalkerObserver * observer;
  gboolean branch_targets_pending;
  guint entry_gate_visits;

  gboolean unfollow_called_while_still_following;
  ResinExecBlock * current_block;
  guint pending_calls;
  guint run_holds;

  gpointer resume_at;
  gpointer departure_target;
  gpointer return_at;
  gpointer stack_base;
  gpointer stack_top;
  gpointer * frame;
  gconstpointer activation_target;

  gpointer continue_excluded_call_impl;
  gpointer return_from_excluded_call_impl;

  gpointer thunks;
  gpointer departure_thunk;
  gpointer infect_thunk;
  ResinAddress infect_body;
  ResinEmbeddedCells thunk_cells;
  ResinCpuContext interrupted_context;
#ifdef RESIN_HAVE_SEGMENT_BASE_CELLS
  gpointer thunk_target;
#endif

  /*
   * Stalker for x86 no longer makes use of a shadow stack for handling CALL/RET
   * instructions, so we instead keep a count of the depth of the stack here
   * when RESIN_CALL or RESIN_RET events are enabled.
   */
  gint * depth;
};

struct _ResinCodeStoreWriters
{
  ResinX86Writer code_writer;
  ResinX86Writer slow_writer;
  ResinX86Relocator relocator;

  struct _ResinStoreRange * range;
  struct _ResinDataSlab * pool;
  guint pool_scope;

  ResinMetalArray code_references;
  ResinMetalArray slow_references;
};

enum
{
  RESIN_HELPER_PROLOG_MINIMAL,
  RESIN_HELPER_EPILOG_MINIMAL,
  RESIN_HELPER_PROLOG_FULL,
  RESIN_HELPER_EPILOG_FULL,
  RESIN_HELPER_INVALIDATOR,
  RESIN_HELPER_EXCLUDED_CALL_CONTINUATION,
  RESIN_HELPER_EXCLUDED_CALL,
};

struct _ResinCacheImageStubTemplates
{
  guint8 trampoline[RESIN_STALKER_TRAMPOLINE_SIZE];
  guint32 trampoline_literal_reference;
  guint32 trampoline_invalidator_reference;
  guint8 far_link_stub[RESIN_STALKER_FAR_LINK_STUB_MAX_SIZE];
  guint32 far_link_stub_reference;
  guint8 late_link_stub[RESIN_LATE_LINK_STUB_MAX_SIZE];
  guint32 late_link_stub_cell_loads[2];
  guint32 late_link_stub_miss;
};

G_END_DECLS

#endif
