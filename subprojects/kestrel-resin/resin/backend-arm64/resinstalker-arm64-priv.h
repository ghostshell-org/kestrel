/*
 * Copyright (C) 2026 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#ifndef __RESIN_STALKER_ARM64_PRIV_H__
#define __RESIN_STALKER_ARM64_PRIV_H__

#include "resinarm64relocator.h"
#include "resinarm64writer.h"
#include "resinmetalarray.h"
#include "resinspinlock.h"
#include "resinunwindbroker.h"

#if defined (HAVE_DARWIN) || defined (HAVE_LINUX)
# define RESIN_HAVE_UNWIND_PC_TRANSLATION 1
#endif

#define RESIN_STALKER_CODE_SLAB_SIZE_DYNAMIC         (320 * 1024)
#define RESIN_STALKER_POOL_SLAB_SIZE_DYNAMIC         (256 * 1024)
#define RESIN_STALKER_SLOW_SLAB_SIZE_DYNAMIC         (768 * 1024)
#define RESIN_STALKER_BLOCK_WORST_CASE_CAPACITY      (64 * 1024)
#define RESIN_STALKER_BLOCK_WORST_CASE_POOL_CAPACITY (32 * 1024)
#define RESIN_STALKER_CODE_ALIGNMENT                 4
#define RESIN_STALKER_BRANCH_TARGET_SHIFT            2
#define RESIN_STALKER_SLOT_ALIGNMENT                 8
#define RESIN_STALKER_FIELD_ALIGNMENT                4
#define RESIN_STALKER_STUB_ALIGNMENT                 4
#define RESIN_STALKER_TAG_EXCLUDED_CALL(t)           ((guint8 *) (t) + 1)
#define RESIN_STALKER_CPU_TYPE                       RESIN_CPU_ARM64
#define RESIN_STALKER_CODE_VERSION                   1
#define RESIN_STALKER_N_HELPERS                      5
#define RESIN_STALKER_N_INVALIDATORS                 1
#define RESIN_STALKER_FIRST_INVALIDATOR              RESIN_HELPER_INVALIDATOR
#define RESIN_STALKER_TRAMPOLINE_SIZE                16
#define RESIN_STALKER_FAR_LINK_STUB_MAX_SIZE         64
#define RESIN_STALKER_BODY_OFFSET                    RESIN_RESTORATION_PROLOG_SIZE
#define RESIN_STALKER_ENTRY_FIELD_OFFSET             RESIN_RESTORATION_PROLOG_SIZE
#define RESIN_STALKER_BIONIC_TLS_SLOT_OFFSET         (-8)

#define RESIN_SCRATCH_SPILL_COUNT (ARM64_REG_X28 - ARM64_REG_X0 + 1)
#define RESIN_SCRATCH_REG_BOTTOM ARM64_REG_X21
#define RESIN_SCRATCH_REG_TOP ARM64_REG_X28
#define RESIN_SCRATCH_REG_COUNT \
    (RESIN_SCRATCH_REG_TOP - RESIN_SCRATCH_REG_BOTTOM + 1)

#if defined (HAVE_WINDOWS)
# define RESIN_LOAD_CURRENT_CTX_SIZE         8
#elif defined (G_OS_NONE)
# define RESIN_LOAD_CURRENT_CTX_SIZE         36
#elif defined (HAVE_DARWIN) || defined (HAVE_GLIBC) || \
    defined (HAVE_ANDROID) || defined (HAVE_FREEBSD)
# define RESIN_LOAD_CURRENT_CTX_SIZE         16
#else
# define RESIN_LOAD_CURRENT_CTX_SIZE         4
#endif
#define RESIN_RESTORATION_PROLOG_SIZE        (RESIN_LOAD_CURRENT_CTX_SIZE + 8)
#ifdef G_OS_NONE
# define RESIN_LATE_LINK_STUB_MAX_SIZE       80
#else
# define RESIN_LATE_LINK_STUB_MAX_SIZE       64
#endif

G_BEGIN_DECLS

typedef struct _ResinCacheImageStubTemplates ResinCacheImageStubTemplates;
typedef guint ResinExecCtxPurpose;

struct _ResinStalker
{
  GObject parent;

  guint ic_entries;

  gsize ctx_size;
  gsize ctx_header_size;

  goffset thunks_offset;
  gsize thunks_size;

  gsize shared_code_range_size;
  gsize private_code_range_size;
  gsize entry_reach;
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
  gboolean signs_return_addresses;
  guint code_address_bits;
  ResinCodeWriteMode code_write_mode;
  gboolean uses_thread_cells;

  GMutex mutex;
  GSList * contexts;
  GSList * shared_stores;
  ResinSpinlock tail_lock;
  GSList * tail_pages;
  ResinTailSlot * free_tails;

  GArray * exclusions;
  gint trust_threshold;
  gchar * cache_dir;
  ResinStalkerCache * cache;
  gsize cache_image_span_size;
  gsize cache_journal_threshold;
  gsize cache_image_growth_limit;
  ResinStalkerCacheLoadMode cache_load_mode;
  ResinStalkerCacheObstacle cache_obstacle;
  volatile gint cached_block_loads;
  volatile gboolean any_probes_attached;
  volatile gint last_probe_id;
  volatile gint entry_gate_visits;
  volatile gint block_revivals;
  ResinSpinlock probe_lock;
  GHashTable * probe_target_by_id;
  GHashTable * probe_array_by_address;

  ResinUnwindBroker * unwind_broker;
};

struct _ResinExecCtx
{
  volatile gint state;
  volatile gint departure_held;
  gconstpointer departure_hold_pc;
  ResinExecCtx * successor;

  ResinStalker * stalker;
  ResinThreadId thread_id;
  ResinExecCtxPurpose purpose;

  ResinStalkerTransformer * transformer;
  ResinCodeStore * store;
  ResinIcEntry ** jump_targets;
  ResinIcEntry ** call_targets;

  gpointer user_data;
  guint64 scratch_shadow[RESIN_SCRATCH_REG_COUNT];
  gpointer follow_return_address;
  guint64 scratch_spill[RESIN_SCRATCH_SPILL_COUNT];
  gpointer stack_base;
  gpointer stack_top;
  gpointer prolog_sp;
  ResinEventSink * sink;
  ResinEventType sink_mask;
  gboolean sink_started;
  void (* sink_process_impl) (ResinEventSink * self, const ResinEvent * event,
      ResinCpuContext * cpu_context);
  ResinStalkerObserver * observer;
  gboolean branch_targets_pending;

  gboolean unfollow_called_while_still_following;
  ResinExecBlock * current_block;
  gpointer pending_return_location;
  gsize pending_calls;

  gpointer resume_at;
  gpointer departure_target;
  gpointer return_at;
  gconstpointer activation_target;

  gpointer thunks;
  gssize thunks_writable_delta;
  gpointer thunk_prolog;
  gpointer thunk_epilog;
  gpointer departure_thunk;
  gpointer infect_thunk;
  ResinAddress infect_body;
  gpointer tail_slot;
  ResinCpuContext interrupted_context;
  gpointer resume_pc;
  gpointer run_target;
  gpointer run_fallback;
  gpointer fallback_target;
  ResinTailSlot * run_tail;
  ResinCodeStore * run_tail_store;
  gssize run_tail_writable_delta;
  ResinTailSlot * spare_tail;
  GArray * run_neighbors;
  GPtrArray * run_stores;
  guint run_holds;

  /*
   * Stalker for AArch64 no longer makes use of a shadow stack for handling
   * CALL/RET instructions, so we instead keep a count of the depth of the stack
   * here when RESIN_CALL or RESIN_RET events are enabled.
   */
  gsize depth;
};

struct _ResinCodeStoreWriters
{
  ResinArm64Writer code_writer;
  ResinArm64Writer slow_writer;
  ResinArm64Relocator relocator;
  ResinMetalArray code_references;
  ResinMetalArray slow_references;
  ResinMetalArray pending_references;
};

enum
{
  RESIN_HELPER_PROLOG_MINIMAL,
  RESIN_HELPER_EPILOG_MINIMAL,
  RESIN_HELPER_PROLOG_FULL,
  RESIN_HELPER_EPILOG_FULL,
  RESIN_HELPER_INVALIDATOR,
};

struct _ResinCacheImageStubTemplates
{
  guint8 far_link_stub[RESIN_STALKER_FAR_LINK_STUB_MAX_SIZE];
  guint32 far_link_stub_reference;
  guint8 late_link_stub[RESIN_LATE_LINK_STUB_MAX_SIZE];
  guint32 late_link_stub_cell_load;
  guint32 late_link_stub_miss;
};

G_END_DECLS

#endif
