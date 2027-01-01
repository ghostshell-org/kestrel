/*
 * Copyright (C) 2026 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#ifndef __RESIN_STALKER_ARM_PRIV_H__
#define __RESIN_STALKER_ARM_PRIV_H__

#include "resinarmrelocator.h"
#include "resinarmwriter.h"
#include "resinspinlock.h"
#include "resinthumbrelocator.h"
#include "resinthumbwriter.h"
#include "resinunwindbroker.h"

#if defined (HAVE_DARWIN) || defined (HAVE_LINUX)
# define RESIN_HAVE_UNWIND_PC_TRANSLATION 1
#endif

#if defined (RESIN_HAVE_THREAD_AGNOSTIC_CODE) && \
    (defined (HAVE_QNX) || defined (G_OS_NONE)) && __ARM_ARCH_ISA_THUMB < 2
# define RESIN_INVALIDATE_STUB_SIZE 44
#elif defined (RESIN_HAVE_THREAD_AGNOSTIC_CODE) && \
    (defined (HAVE_QNX) || defined (G_OS_NONE))
# define RESIN_INVALIDATE_STUB_SIZE 40
#elif defined (RESIN_HAVE_THREAD_AGNOSTIC_CODE) && \
    (defined (HAVE_ANDROID) || __ARM_ARCH_ISA_THUMB < 2)
# define RESIN_INVALIDATE_STUB_SIZE 28
#else
# define RESIN_INVALIDATE_STUB_SIZE 24
#endif
#if __ARM_ARCH_ISA_THUMB >= 2
# define RESIN_ENTRY_VENEER_SIZE 8
#else
# define RESIN_ENTRY_VENEER_SIZE 12
#endif

#define RESIN_STALKER_CODE_SLAB_SIZE_DYNAMIC         (4 * 1024 * 1024)
#define RESIN_STALKER_POOL_SLAB_SIZE_DYNAMIC         (64 * 1024)
#define RESIN_STALKER_SLOW_SLAB_SIZE_DYNAMIC         (4 * 1024 * 1024)
#define RESIN_STALKER_BLOCK_WORST_CASE_CAPACITY      4096
#define RESIN_STALKER_BLOCK_WORST_CASE_POOL_CAPACITY (8 * 1024)
#define RESIN_STALKER_CODE_ALIGNMENT                 2
#define RESIN_STALKER_BRANCH_TARGET_SHIFT            1
#define RESIN_STALKER_SLOT_ALIGNMENT                 4
#define RESIN_STALKER_FIELD_ALIGNMENT                4
#define RESIN_STALKER_STUB_ALIGNMENT                 4
#define RESIN_STALKER_TAG_EXCLUDED_CALL(t)           ((guint8 *) (t) + 1)
#define RESIN_STALKER_CPU_TYPE                       RESIN_CPU_ARM
#define RESIN_STALKER_CODE_VERSION                   1
#define RESIN_STALKER_N_HELPERS                      6
#define RESIN_STALKER_N_INVALIDATORS                 2
#define RESIN_STALKER_FIRST_INVALIDATOR              RESIN_HELPER_ARM_INVALIDATOR
#define RESIN_STALKER_TRAMPOLINE_SIZE \
    (RESIN_INVALIDATE_STUB_SIZE + RESIN_ENTRY_VENEER_SIZE)
#define RESIN_STALKER_FAR_LINK_STUB_MAX_SIZE         32
#define RESIN_STALKER_BODY_OFFSET                    0
#define RESIN_STALKER_ENTRY_FIELD_OFFSET             0

#define RESIN_HAVE_SLOTS_IN_CODE 1
#define RESIN_HAVE_VACANT_IC_ENTRY 1
#define RESIN_HAVE_ENCODED_IC_ENTRIES 1
#define RESIN_STALKER_TRAMPOLINE_DATA_WORDS \
    { RESIN_INVALIDATE_STUB_SIZE - 4, RESIN_STALKER_TRAMPOLINE_SIZE - 4 }
#define RESIN_STALKER_FAR_LINK_STUB_DATA_WORDS { 24 }
#define RESIN_STALKER_LATE_LINK_STUB_DATA_WORDS { 24, 56, 60 }

G_BEGIN_DECLS

typedef struct _ResinExecCtxFrame ResinExecCtxFrame;
typedef struct _ResinExecFrame ResinExecFrame;
typedef struct _ResinCacheImageStubTemplates ResinCacheImageStubTemplates;
typedef guint ResinExecCtxPurpose;
typedef enum _ResinThumbStubState ResinThumbStubState;

struct _ResinStalker
{
  GObject parent;

  guint ic_entries;

  gsize ctx_size;
  gsize ctx_header_size;

  goffset frames_offset;
  gsize frames_size;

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

  gsize slow_slab_size_initial;
  gsize slow_slab_size_dynamic;

  gsize data_slab_size_initial;
  gsize data_slab_size_dynamic;

  gsize scratch_slab_size;

  gsize page_size;
  ResinCpuFeatures cpu_features;
  ResinCodeWriteMode code_write_mode;
  gboolean uses_thread_cells;
  gboolean forces_absolute_addressing;

  GMutex mutex;
  GSList * contexts;
  GSList * shared_stores;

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
  ResinSpinlock probe_lock;
  GHashTable * probe_target_by_id;
  GHashTable * probe_array_by_address;

  ResinUnwindBroker * unwind_broker;
};

struct _ResinExecCtx
{
  volatile gint state;
  ResinExecCtx * successor;
  ResinExecBlock * current_block;
  ResinExecCtxFrame * frame;
  gpointer stack_base;
  gpointer stack_top;

  ResinStalker * stalker;
  ResinThreadId thread_id;
  ResinExecCtxPurpose purpose;

  ResinStalkerTransformer * transformer;
  ResinCodeStore * store;

  ResinEventSink * sink;
  gboolean sink_started;
  ResinEventType sink_mask;
  gpointer last_exec_location;
  void (* sink_process_impl) (ResinEventSink * self, const ResinEvent * event,
      ResinCpuContext * cpu_context);
  ResinStalkerObserver * observer;
  gboolean branch_targets_pending;

  gboolean unfollow_called_while_still_following;
  gpointer pending_return_location;
  guint pending_calls;
  guint run_holds;
  ResinExecFrame * current_frame;
  ResinExecFrame * first_frame;
  ResinExecFrame * frames;

  gconstpointer activation_target;

  gpointer departure_target;
  gpointer departure_mark;
  gconstpointer departure_hold_pc;
  volatile gboolean departure_held;

  gpointer thunks;
  gpointer departure_thunk;
  gpointer infect_thunk;
  ResinAddress infect_body;
  ResinCpuContext interrupted_context;
  gpointer * departure_literal;
};

struct _ResinCodeStoreWriters
{
  ResinArmWriter arm_writer;
  ResinArmWriter arm_slow_writer;
  ResinArmRelocator arm_relocator;

  ResinThumbWriter thumb_writer;
  ResinThumbWriter thumb_slow_writer;
  ResinThumbRelocator thumb_relocator;

  ResinArmAddressing call_addressing;

  ResinMetalArray code_references;
  ResinMetalArray slow_references;
  ResinMetalArray pending_references;
  ResinMetalArray marked_literals;
};

enum
{
  RESIN_HELPER_THUMB_PROLOG,
  RESIN_HELPER_THUMB_EPILOG,
  RESIN_HELPER_THUMB_EPILOG_AND_RESUME,
  RESIN_HELPER_ARM_INVALIDATOR,
  RESIN_HELPER_THUMB_INVALIDATOR,
  RESIN_HELPER_KUSER_STUBS,
};

enum
{
  RESIN_INVALIDATOR_ARM,
  RESIN_INVALIDATOR_THUMB,
};

enum _ResinThumbStubState
{
  RESIN_THUMB_STUB_IN_THUMB,
  RESIN_THUMB_STUB_IN_ARM
};

struct _ResinCacheImageStubTemplates
{
  guint8 arm_trampoline[RESIN_STALKER_TRAMPOLINE_SIZE];
  guint8 thumb_trampoline[RESIN_STALKER_TRAMPOLINE_SIZE];
  ResinThumbStubState thumb_stub_state;
};

G_END_DECLS

#endif
