/*
 * Copyright (C) 2009-2026 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 * Copyright (C) 2010-2013 Karl Trygve Kalleberg <karltk@boblycat.org>
 * Copyright (C) 2020      Duy Phan Thanh <phanthanhduypr@gmail.com>
 * Copyright (C) 2026 Håvard Sørbø <havard@hsorbo.no>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#include "resinstalker.h"

#include "resin-init.h"
#include "resincodestore-priv.h"
#include "resinx86reader.h"
#include "resinx86writer.h"
#include "resinmemory-priv.h"
#include "resinmemory.h"
#include "resinx86relocator.h"
#include "resinx86relocator-priv.h"
#include "resinspinlock.h"
#include "resinprocess-priv.h"
#include "resintls.h"
#include "resinstalkercache-priv.h"
#ifdef HAVE_LINUX
# include "resinelfmodule.h"
#endif
#ifdef HAVE_LINUX
# include "resininterceptor.h"
#endif

#include <stdlib.h>
#include <string.h>
#ifdef HAVE_WINDOWS
# define VC_EXTRALEAN
# include <windows.h>
# include <psapi.h>
#endif
#ifdef HAVE_LINUX
# include <sys/syscall.h>
# include <unwind.h>
# ifndef __NR_clone3
#  define __NR_clone3 435
# endif
#endif
#ifdef RESIN_HAVE_SEGMENT_BASE_CELLS
# include <sys/syscall.h>
# include <sys/ucontext.h>
# include <machine/sysarch.h>
#endif
#ifdef G_OS_NONE
# include "resin/resinbarebone.h"
#endif

#define RESIN_CODE_SLAB_SIZE_INITIAL  (128 * 1024)
#define RESIN_STALKER_STACK_SIZE      (256 * 1024)
#define RESIN_POOL_SLAB_SIZE          4096
#define RESIN_SLOTTED_POOL_SLAB_SIZE_INITIAL (64 * 1024)
#define RESIN_EXEC_BLOCK_MIN_POOL_CAPACITY 2048
#define RESIN_SLOW_SLAB_SIZE_INITIAL  (128 * 1024)
#define RESIN_DATA_SLAB_SIZE_INITIAL  (RESIN_CODE_SLAB_SIZE_INITIAL / 5)
#define RESIN_DATA_SLAB_SIZE_DYNAMIC  (RESIN_STALKER_CODE_SLAB_SIZE_DYNAMIC / 5)
#define RESIN_SCRATCH_SLAB_SIZE       16384
#define RESIN_REL32_REACH             ((gsize) G_MAXINT32)
#define RESIN_SHARED_CODE_RANGE_SIZE  (128 * 1024 * 1024)
#if GLIB_SIZEOF_VOID_P == 8
# define RESIN_PRIVATE_CODE_RANGE_SIZE (32 * 1024 * 1024)
#else
# define RESIN_PRIVATE_CODE_RANGE_SIZE (384 * 1024)
#endif
#define RESIN_EMBEDDED_CELLS_OFFSET \
    RESIN_ALIGN_SIZE (sizeof (ResinStoreRange), sizeof (guint64))

#if GLIB_SIZEOF_VOID_P == 4 && \
    (defined (HAVE_WINDOWS) || defined (HAVE_DARWIN) || \
     defined (HAVE_LINUX) || defined (HAVE_FREEBSD))
# define RESIN_HAVE_SYSENTER_VIRTUALIZATION 1
#endif

#if GLIB_SIZEOF_VOID_P == 4
# define RESIN_STATE_PRESERVE_TOPMOST_REGISTER_INDEX 3
#else
# define RESIN_STATE_PRESERVE_TOPMOST_REGISTER_INDEX 9
#endif
#define RESIN_JMP_FIELD_OFFSET RESIN_STALKER_ENTRY_FIELD_OFFSET
#define RESIN_JCC_FIELD_OFFSET 2
#define RESIN_JMP_REL32_SIZE 5
#define RESIN_RIP_DISP32_OFFSET 3
#define RESIN_MINIMAL_PROLOG_RETURN_OFFSET \
    ((RESIN_STATE_PRESERVE_TOPMOST_REGISTER_INDEX + 2) * sizeof (gpointer))
#define RESIN_FULL_PROLOG_GPR_TOP_OFFSET \
    (RESIN_CPU_CONTEXT_OFFSET_XAX + sizeof (gpointer))
#define RESIN_FULL_PROLOG_RETURN_OFFSET \
    (sizeof (ResinCpuContext) + sizeof (gpointer))
#define RESIN_X86_THUNK_ARGLIST_STACK_RESERVE 64 /* x64 ABI compatibility */
#define RESIN_IC_PROLOG_APP_STACK_OFFSET (3 * sizeof (gpointer))
#define RESIN_MINIMAL_PROLOG_APP_STACK_OFFSET \
    (RESIN_MINIMAL_PROLOG_RETURN_OFFSET + sizeof (gpointer))
#define RESIN_FULL_PROLOG_APP_STACK_OFFSET \
    (RESIN_FULL_PROLOG_RETURN_OFFSET + sizeof (gpointer))
#define RESIN_FRAME_DEPTH_OFFSET (2 * sizeof (gpointer))
#define RESIN_SYSTEM_CALL_RESTART_SIZE 2
#define RESIN_ERESTARTSYS 512
#define RESIN_ERESTARTNOINTR 513
#define RESIN_ERESTARTNOHAND 514
#define RESIN_ERESTART_RESTARTBLOCK 516
#define RESIN_FRAME_SCRATCH_OFFSET (3 * sizeof (gpointer))
#define RESIN_FRAME_NATIVE_RETURN_OFFSET (4 * sizeof (gpointer))
#define RESIN_FRAME_SIZE \
    RESIN_ALIGN_SIZE (RESIN_FRAME_NATIVE_RETURN_OFFSET + sizeof (gpointer), 16)
#if GLIB_SIZEOF_VOID_P == 8
# define RESIN_X86_CTX_ARG_REG RESIN_X86_R10
# define RESIN_X86_INS_JXCXZ X86_INS_JRCXZ
#else
# define RESIN_X86_CTX_ARG_REG RESIN_X86_ECX
# define RESIN_X86_INS_JXCXZ X86_INS_JECXZ
#endif

#if (defined (HAVE_WINDOWS) && GLIB_SIZEOF_VOID_P == 4) || \
    ((defined (HAVE_GLIBC) || \
      (defined (HAVE_FREEBSD) && !defined (RESIN_HAVE_SEGMENT_BASE_CELLS))) && \
     GLIB_SIZEOF_VOID_P == 8)
# define RESIN_THREAD_SEGMENT X86_REG_FS
#else
# define RESIN_THREAD_SEGMENT X86_REG_GS
#endif

typedef enum _ResinSuccession ResinSuccession;
typedef struct _ResinInfectContext ResinInfectContext;
typedef enum _ResinRunHijackOutcome ResinRunHijackOutcome;
typedef struct _ResinRunHijack ResinRunHijack;
typedef struct _ResinDisinfectContext ResinDisinfectContext;
typedef struct _ResinActivation ResinActivation;
typedef struct _ResinCallProbe ResinCallProbe;

typedef guint ResinExecCtxCell;
typedef void (* ResinExecHelperWriteFunc) (ResinExecCtx * ctx, ResinX86Writer * cw);
typedef gpointer (* ResinExecCtxReplaceCurrentBlockFunc) (ResinExecCtx * ctx,
    ResinExecBlock * block, gpointer start_address, gpointer from_insn);

typedef guint ResinPrologType;
typedef guint ResinStackPolicy;
typedef guint ResinCodeContext;
typedef struct _ResinGeneratorContext ResinGeneratorContext;
typedef struct _ResinInstruction ResinInstruction;
typedef struct _ResinBranchTarget ResinBranchTarget;
typedef guint ResinBackpatchType;
typedef struct _ResinBackpatchCall ResinBackpatchCall;
typedef struct _ResinBackpatchRet ResinBackpatchRet;
typedef struct _ResinBackpatchJmp ResinBackpatchJmp;
typedef struct _ResinBackpatchInlineCache ResinBackpatchInlineCache;
typedef struct _ResinBackpatchExcludedCall ResinBackpatchExcludedCall;
typedef struct _ResinBackpatchJumpTarget ResinBackpatchJumpTarget;
typedef struct _ResinBackpatchCallTarget ResinBackpatchCallTarget;
typedef guint ResinInlineCacheFallback;

typedef guint ResinVirtualizationRequirements;
typedef guint ResinIteratorState;

#ifdef HAVE_LINUX
typedef struct _ResinCheckElfSection ResinCheckElfSection;
#endif

#ifdef HAVE_LINUX
typedef struct _Unwind_Exception _Unwind_Exception;
typedef struct _Unwind_Context _Unwind_Context;
struct dwarf_eh_bases;
#endif

enum
{
  PROP_0,
  PROP_IC_ENTRIES,
  PROP_ADJACENT_BLOCKS,
};

enum _ResinSuccession
{
  RESIN_SUCCESSION_NONE,
  RESIN_SUCCESSION_QUEUED,
  RESIN_SUCCESSION_AWAITING_UNFOLLOW,
  RESIN_SUCCESSION_AWAITING_DEPARTURE
};

struct _ResinInfectContext
{
  ResinStalker * stalker;
  ResinExecCtx * exec_ctx;
};

enum _ResinRunHijackOutcome
{
  RESIN_RUN_HIJACKED,
  RESIN_RUN_BUSY,
};

struct _ResinRunHijack
{
  ResinExecCtx * ctx;
  ResinExecCtx * follow_ctx;
  ResinRunHijackOutcome outcome;
};

struct _ResinDisinfectContext
{
  ResinExecCtx * exec_ctx;
  gboolean success;
};

struct _ResinActivation
{
  ResinExecCtx * ctx;
  gboolean pending;
  gconstpointer target;
};

struct _ResinCallProbe
{
  gint ref_count;
  ResinProbeId id;
  ResinCallProbeCallback callback;
  gpointer user_data;
  GDestroyNotify user_notify;
};

enum _ResinExecCtxCell
{
  RESIN_EXEC_CTX_CELL_FRAME,
  RESIN_EXEC_CTX_CELL_SPILL,
  RESIN_EXEC_CTX_CELL_USER_DATA_SAVE,
  RESIN_EXEC_CTX_N_CELLS
};

enum _ResinExecCtxState
{
  RESIN_EXEC_CTX_ACTIVE,
  RESIN_EXEC_CTX_UNFOLLOW_PENDING,
  RESIN_EXEC_CTX_DESTROY_PENDING,
  RESIN_EXEC_CTX_DEPARTED,
#ifdef RESIN_HAVE_SEGMENT_BASE_CELLS
  RESIN_EXEC_CTX_LEAVING,
#endif
};

enum _ResinExecCtxPurpose
{
  RESIN_EXEC_CTX_FOR_FOLLOW,
  RESIN_EXEC_CTX_FOR_RUN_ON_THREAD
};

enum _ResinExecCtxMode
{
  RESIN_EXEC_CTX_NORMAL,
  RESIN_EXEC_CTX_SINGLE_STEPPING_ON_CALL,
  RESIN_EXEC_CTX_SINGLE_STEPPING_THROUGH_CALL
};

enum _ResinPrologType
{
  RESIN_PROLOG_NONE,
  RESIN_PROLOG_IC,
  RESIN_PROLOG_MINIMAL,
  RESIN_PROLOG_FULL
};

enum _ResinStackPolicy
{
  RESIN_STACK_SWITCH,
  RESIN_STACK_SWITCH_TO_LITERAL_FRAME
};

enum _ResinCodeContext
{
  RESIN_CODE_INTERRUPTIBLE,
  RESIN_CODE_UNINTERRUPTIBLE
};

struct _ResinGeneratorContext
{
  ResinExecCtx * ctx;
  ResinInstruction * instruction;
  ResinX86Relocator * relocator;
  ResinX86Writer * code_writer;
  ResinX86Writer * slow_writer;
  gpointer continuation_real_address;
  gconstpointer activation_target;
  ResinPrologType opened_prolog;
  ResinX86Reg user_data_reg;
};

struct _ResinInstruction
{
  const cs_insn * ci;
  guint8 * start;
  guint8 * end;
};

struct _ResinStalkerIterator
{
  ResinExecCtx * exec_context;
  ResinExecBlock * exec_block;
  ResinGeneratorContext * generator_context;

  ResinInstruction instruction;
  ResinVirtualizationRequirements requirements;
  ResinIteratorState state;
  gsize data_size;
};

struct _ResinBranchTarget
{
  gpointer origin_ip;

  gpointer absolute_address;
  gssize relative_offset;

  gboolean is_indirect;
  uint8_t pfx_seg;
  x86_reg base;
  x86_reg index;
  guint8 scale;
};

enum _ResinBackpatchType
{
  RESIN_BACKPATCH_CALL,
  RESIN_BACKPATCH_JMP,
  RESIN_BACKPATCH_INLINE_CACHE,
  RESIN_BACKPATCH_EXCLUDED_CALL,
  RESIN_BACKPATCH_JUMP_TARGET,
  RESIN_BACKPATCH_CALL_TARGET,
};

struct _ResinBackpatchCall
{
  gsize code_offset;
  ResinPrologType opened_prolog;
  gpointer ret_real_address;
  gsize ret_code_offset;
};

struct _ResinBackpatchRet
{
  gsize code_offset;
};

struct _ResinBackpatchJmp
{
  guint id;
  gsize code_offset;
  ResinPrologType opened_prolog;
};

struct _ResinBackpatchInlineCache
{
  guint8 dummy;
};

struct _ResinBackpatchExcludedCall
{
  guint8 dummy;
};

struct _ResinBackpatchJumpTarget
{
  guint8 dummy;
};

struct _ResinBackpatchCallTarget
{
  guint8 dummy;
};

struct _ResinBackpatch
{
  ResinBackpatchType type;
  gpointer to;
  gpointer from;
  gpointer from_insn;

  union
  {
    ResinBackpatchCall call;
    ResinBackpatchRet ret;
    ResinBackpatchJmp jmp;
    ResinBackpatchInlineCache inline_cache;
    ResinBackpatchExcludedCall excluded_call;
    ResinBackpatchJumpTarget jump_target;
    ResinBackpatchCallTarget call_target;
  };
};

enum _ResinInlineCacheFallback
{
  RESIN_INLINE_CACHE_FALLBACK_JUMP_TARGETS,
  RESIN_INLINE_CACHE_FALLBACK_CALL_TARGETS,
};

enum _ResinVirtualizationRequirements
{
  RESIN_REQUIRE_NOTHING         = 0,

  RESIN_REQUIRE_RELOCATION      = 1 << 0,
  RESIN_REQUIRE_SINGLE_STEP     = 1 << 1
};

enum _ResinIteratorState
{
  RESIN_ITERATOR_OPEN,
  RESIN_ITERATOR_CLOSED
};

#ifdef HAVE_LINUX

struct _ResinCheckElfSection
{
  gchar name[PATH_MAX];
  ResinBranchTarget * target;
  gboolean found;
};

#endif

enum _ResinX86FixupForm
{
  RESIN_X86_FIXUP_FORM_REL8 = RESIN_CACHED_FIXUP_FORM_BACKEND_FIRST,
  RESIN_X86_FIXUP_FORM_REL32,
};

typedef struct _ResinHelperLiterals ResinHelperLiterals;

struct _ResinHelperLiterals
{
  guint8 * data;
  ResinAddress pc;
  gsize size;
};

static void resin_stalker_unwind_translator_iface_init (gpointer iface,
    gpointer iface_data);
static void resin_stalker_dispose (GObject * object);
static void resin_stalker_finalize (GObject * object);
static void resin_stalker_get_property (GObject * object, guint property_id,
    GValue * value, GParamSpec * pspec);
static void resin_stalker_set_property (GObject * object, guint property_id,
    const GValue * value, GParamSpec * pspec);

static gboolean resin_exec_ctx_is_leaving (ResinExecCtx * ctx);
static gboolean resin_exec_ctx_has_left (ResinExecCtx * ctx);
static void resin_exec_ctx_check_left (ResinThreadId thread_id,
    ResinCpuContext * cpu_context, gpointer user_data);
static gboolean resin_stalker_is_resuming_into (ResinStalker * self,
    ResinExecCtx * ctx);
static gboolean resin_exec_ctx_is_in_use_by (ResinExecCtx * ctx,
    const ResinCpuContext * cpu_context);
G_GNUC_INTERNAL void _resin_stalker_do_follow_me (ResinStalker * self,
    ResinStalkerTransformer * transformer, ResinEventSink * sink,
    gpointer * ret_addr_ptr);
static void resin_stalker_unfollow_exec_ctx (ResinStalker * self,
    ResinExecCtx * ctx);
static gboolean resin_stalker_queue_behind_departing_exec_ctx (
    ResinStalker * self, ResinExecCtx * ctx);
static ResinSuccession resin_stalker_try_queue_exec_ctx (ResinStalker * self,
    ResinExecCtx * ctx, ResinExecCtx ** active);
static void resin_stalker_infect (ResinThreadId thread_id,
    ResinCpuContext * cpu_context, gpointer user_data);
static gpointer resin_exec_ctx_write_infect_thunk (ResinExecCtx * ctx,
    gconstpointer syscall, gpointer code_address);
static void resin_exec_ctx_write_unattached_prolog (ResinExecCtx * ctx,
    ResinX86Writer * cw);
#ifdef RESIN_HAVE_SEGMENT_BASE_CELLS
static void resin_exec_ctx_attach_or_leave (ResinExecCtx * ctx);
static void resin_exec_ctx_leave (ResinExecCtx * ctx);
#endif
#ifdef HAVE_WINDOWS
static gboolean resin_is_probably_in_system_call (const guint8 * pc);
static gboolean resin_exec_ctx_deploy_breakpoint (ResinExecCtx * ctx,
    const ResinCpuContext * cpu_context);
#endif
static void resin_stalker_disinfect (ResinThreadId thread_id,
    ResinCpuContext * cpu_context, gpointer user_data);
#ifdef HAVE_WINDOWS
static gboolean resin_exec_ctx_breakpoint_is_armed_for (ResinExecCtx * ctx,
    ResinNativeRegisterValue pc, ResinNativeRegisterValue sp);
static ResinExecCtx * resin_stalker_find_exec_ctx_stacked_on (ResinStalker * self,
    ResinExecCtx * ctx);
static gboolean resin_breakpoint_has_fired (const CONTEXT * tc);
#endif
static void resin_exec_ctx_request_departure (ResinExecCtx * ctx);
static void resin_exec_ctx_hold_imminent_departure (ResinThreadId thread_id,
    ResinCpuContext * cpu_context, gpointer user_data);
static gboolean resin_is_next_to_system_call (const guint8 * pc);
static gboolean resin_is_system_call (const guint8 * code);
G_GNUC_INTERNAL void _resin_stalker_do_activate (ResinStalker * self,
    gconstpointer target, gpointer * ret_addr_ptr);
G_GNUC_INTERNAL void _resin_stalker_do_deactivate (ResinStalker * self,
    gpointer * ret_addr_ptr);
static void resin_stalker_do_invalidate (ResinExecCtx * ctx,
    gconstpointer address, ResinActivation * activation);
static void resin_stalker_invalidate_block (ResinExecCtx * ctx,
    ResinExecBlock * block, ResinActivation * activation);
static void resin_stalker_invalidate_block_owned_by_thread (ResinThreadId thread_id,
    ResinCpuContext * cpu_context, gpointer user_data);

static ResinCallProbe * resin_call_probe_ref (ResinCallProbe * probe);
static void resin_call_probe_unref (ResinCallProbe * probe);

static void resin_exec_ctx_write_run_thunk (ResinExecCtx * ctx,
    ResinStalkerRunOnThreadFunc func, gpointer data);
#ifndef HAVE_LINUX
static void resin_exec_ctx_write_run_restart (ResinExecCtx * ctx,
    gconstpointer restart, gconstpointer body, ResinX86Writer * cw);
static void resin_exec_ctx_rewind_run (ResinExecCtx * ctx);
#endif
static void resin_run_hijack_init (ResinRunHijack * hijack, ResinExecCtx * ctx);
static void resin_run_hijack_release_holds (ResinRunHijack * hijack);
static void resin_exec_ctx_hijack_for_run (ResinThreadId thread_id,
    ResinCpuContext * cpu_context, gpointer user_data);
static gboolean resin_run_hijack_is_busy (ResinRunHijack * hijack,
    gconstpointer pc, gconstpointer sp);
static gboolean resin_is_within (gconstpointer base, gsize size,
    gconstpointer address);
#ifdef HAVE_LINUX
static gboolean resin_is_restarting_system_call (
    const ResinCpuContext * cpu_context);
#endif
#ifndef RESIN_HAVE_SEGMENT_BASE_CELLS
static void resin_exec_ctx_retire_run (ResinExecCtx * ctx);
#endif

static ResinExecCtx * resin_stalker_create_exec_ctx (ResinStalker * self,
    ResinThreadId thread_id, ResinExecCtxPurpose purpose,
    ResinStalkerTransformer * transformer, ResinEventSink * sink);
static void resin_stalker_destroy_exec_ctx (ResinStalker * self, ResinExecCtx * ctx);
static void resin_stalker_destroy_unlinked_exec_ctx (ResinStalker * self,
    ResinExecCtx * ctx);
static void resin_stalker_await_run_holds (ResinStalker * self, ResinExecCtx * ctx);
static gboolean resin_stalker_attach_exec_ctx (ResinExecCtx * ctx);
static void resin_stalker_detach_exec_ctx (void);
static ResinExecCtx * resin_stalker_get_exec_ctx (void);
static ResinExecCtx * resin_stalker_find_exec_ctx_by_thread_id (ResinStalker * self,
    ResinThreadId thread_id);
static ResinExecCtx * resin_stalker_find_exec_ctx_by_stack_address (
    ResinStalker * self, ResinThreadId thread_id, gsize address);
static gint resin_compare_memory_ranges (gconstpointer a, gconstpointer b);
static gboolean resin_slab_list_enumerate (ResinSlab * slab, GArray * holes,
    ResinFoundRangeFunc func, gpointer user_data);
static gboolean resin_emit_code_range (ResinAddress start, ResinAddress end,
    ResinFoundRangeFunc func, gpointer user_data);

static ResinAddress resin_stalker_translate_unwind_pc (
    ResinUnwindPcTranslator * translator, ResinAddress code_address);
static gboolean resin_stalker_install_unwind_resume_context (
    ResinUnwindPcTranslator * translator, gpointer unwind_context,
    ResinAddress real_resume_ip);

static gboolean resin_stalker_should_slot_code (ResinStalker * self,
    const ResinCodeStoreKey * key);
static gpointer resin_stalker_obtain_departure_gate (ResinStalker * self);
static gpointer resin_stalker_create_departure_gate (ResinStalker * self);
static void resin_stalker_deinit_departure_gate (void);

static void resin_reset_store_writer (ResinX86Writer * cw, ResinCodeStore * store,
    ResinDataSlab * pool, gpointer code);
static gboolean resin_code_store_uses_slots (ResinCodeStore * store);
static ResinAddress resin_take_pool_slot (ResinX86Writer * cw, ResinAddress value,
    gpointer user_data);
static gpointer resin_reserve_pool_data (ResinCodeStore * store, gsize size);
static ResinExecCtx * resin_exec_ctx_new (ResinStalker * self, ResinThreadId thread_id,
    ResinStalkerTransformer * transformer, ResinEventSink * sink);
static void resin_exec_ctx_write_departure_thunk (ResinExecCtx * ctx);
static void resin_exec_ctx_free (ResinExecCtx * ctx);
static void resin_exec_ctx_select_branch_targets (ResinExecCtx * ctx);
static gboolean resin_exec_ctx_consults_switch_callback (ResinExecCtx * ctx);
static void resin_exec_ctx_withhold_branch_targets (ResinExecCtx * ctx);
static gboolean resin_exec_ctx_uses_branch_targets (ResinExecCtx * ctx);
static void resin_exec_ctx_dispose (ResinExecCtx * ctx);
static void resin_exec_ctx_complete_activation (ResinExecCtx * ctx);
static gboolean resin_exec_ctx_maybe_unfollow (ResinExecCtx * ctx,
    gpointer resume_at);
static void resin_exec_ctx_unfollow (ResinExecCtx * ctx, gpointer resume_at);
static void resin_exec_ctx_retire (ResinExecCtx * ctx, gpointer resume_at);
static ResinExecCtx * resin_exec_ctx_close_succession (ResinExecCtx * ctx);
static gpointer resin_exec_ctx_take_over (ResinExecCtx * ctx,
    ResinExecCtx * predecessor, gpointer real_address);
static void resin_exec_ctx_retire_unentered (ResinExecCtx * ctx);
static void resin_exec_ctx_release_departure_hold (ResinExecCtx * ctx);
static gboolean resin_exec_ctx_has_executed (ResinExecCtx * ctx);
static gboolean resin_exec_ctx_is_excluding_call (ResinExecCtx * ctx,
    gconstpointer target);
static gpointer resin_exec_ctx_enter_excluded_call (ResinExecCtx * ctx,
    ResinExecBlock * block, gpointer target, gpointer from_insn);
static ResinIcEntry * resin_exec_ctx_obtain_excluded_call_entry (ResinExecCtx * ctx,
    gpointer target);
static gpointer resin_exec_ctx_write_excluded_call_stub (ResinExecCtx * ctx,
    gpointer target);
static void resin_exec_ctx_prepare_excluded_call_return (ResinExecCtx * ctx,
    gconstpointer from_insn);
static void resin_exec_ctx_continue_excluded_call (ResinExecCtx * ctx,
    gpointer * return_slot);
static gpointer resin_exec_ctx_obtain_excluded_call_return (ResinExecCtx * ctx,
    gpointer real_address);
static gpointer resin_exec_ctx_write_excluded_call_return_stub (ResinExecCtx * ctx,
    gpointer real_address);
static gpointer resin_exec_ctx_resolve_excluded_call_return (ResinExecCtx * ctx,
    gconstpointer continuation);
static void resin_exec_ctx_return_from_excluded_call (ResinExecCtx * ctx);
static gpointer resin_exec_ctx_switch_block (ResinExecCtx * ctx,
    ResinExecBlock * block, gpointer start_address, gpointer from_insn);
static gboolean resin_exec_ctx_query_link_target (ResinExecCtx * ctx,
    ResinExecBlock * from, ResinExecBlock * block, gpointer from_insn,
    gpointer * target);
static void resin_exec_ctx_query_block_switch_callback (ResinExecCtx * ctx,
    ResinExecBlock * block, gpointer start_address, gpointer from_insn,
    gpointer * target);
static gboolean resin_exec_ctx_revive_block (ResinExecCtx * ctx,
    ResinExecBlock * block);

static ResinExecBlock * resin_exec_ctx_obtain_block_for (ResinExecCtx * ctx,
    gpointer real_address, gpointer * code_address);
static ResinExecBlock * resin_exec_ctx_build_block (ResinExecCtx * ctx,
    gpointer real_address);
static void resin_exec_ctx_recompile_block (ResinExecCtx * ctx,
    ResinExecBlock * block);
static void resin_exec_ctx_do_recompile_block (ResinExecCtx * ctx,
    ResinExecBlock * block);
static void resin_exec_ctx_rewrite_block (ResinExecCtx * ctx,
    ResinExecBlock * block);
static void resin_exec_ctx_write_scratch_slab (ResinExecCtx * ctx,
    ResinExecBlock * block, guint * input_size, guint * output_size,
    guint * slow_size);
static void resin_exec_ctx_compile_block (ResinExecCtx * ctx, ResinExecBlock * block,
    gconstpointer input_code, gpointer output_code, ResinAddress output_pc,
    guint * input_size, guint * output_size, guint * slow_size);
static gconstpointer resin_exec_ctx_query_activation_target (ResinExecCtx * ctx,
    ResinExecBlock * block);
static void resin_exec_ctx_maybe_emit_compile_event (ResinExecCtx * ctx,
    ResinExecBlock * block);

static gboolean resin_stalker_iterator_is_out_of_space (
    ResinStalkerIterator * self);

static void resin_stalker_invoke_callout (ResinExecCtx * ctx,
    ResinCalloutEntry * entry, ResinCpuContext * cpu_context);

static void resin_exec_ctx_write_save_user_data_reg (ResinExecCtx * ctx,
    ResinX86Reg reg, ResinX86Writer * cw);
static void resin_exec_ctx_write_restore_user_data_reg (ResinExecCtx * ctx,
    ResinX86Reg reg, ResinX86Writer * cw);
static const ResinThreadCellLayout * resin_thread_cell_layout (
    const ResinExecCtxSlot * slot, ResinExecCtxCell cell);

static void resin_exec_ctx_write_prolog (ResinExecCtx * ctx, ResinPrologType type,
    ResinStackPolicy policy, ResinX86Writer * cw);
static void resin_exec_ctx_write_epilog (ResinExecCtx * ctx, ResinPrologType type,
    ResinStackPolicy policy, ResinX86Writer * cw);
static void resin_exec_ctx_write_stack_switch (ResinExecCtx * ctx,
    ResinStackPolicy policy, ResinX86Writer * cw);
static void resin_exec_ctx_write_stack_restore (ResinStackPolicy policy,
    ResinX86Writer * cw);
static void resin_exec_ctx_write_load_frame (ResinExecCtx * ctx, ResinX86Reg reg,
    ResinX86Writer * cw);
static void resin_exec_ctx_write_load_current_ctx (ResinExecCtx * ctx,
    ResinX86Reg reg, ResinX86Writer * cw);
static void resin_exec_ctx_write_load_ctx_from_frame (ResinPrologType type,
    ResinX86Reg reg, ResinX86Writer * cw);
static void resin_exec_ctx_write_load_app_stack_from_frame (ResinPrologType type,
    ResinX86Reg reg, ResinX86Writer * cw);
static void resin_exec_ctx_write_load_native_return_from_frame (
    ResinPrologType type, ResinX86Reg reg, ResinX86Writer * cw);
static gsize resin_prolog_app_stack_offset (ResinPrologType type);
static void resin_exec_ctx_write_push_real_return_address_in_frame (
    ResinPrologType type, ResinX86Reg frame_reg, ResinX86Reg scratch_reg,
    ResinAddress ret_address, ResinX86Writer * cw);
static void resin_exec_ctx_write_spill (ResinExecCtx * ctx, ResinX86Reg reg,
    ResinX86Writer * cw);
static void resin_exec_ctx_write_unspill (ResinExecCtx * ctx, ResinX86Reg reg,
    ResinX86Writer * cw);
static void resin_exec_ctx_write_jmp_spilled (ResinExecCtx * ctx,
    ResinX86Writer * cw);
static void resin_exec_ctx_write_jmp_user_data_saved (ResinExecCtx * ctx,
    ResinX86Writer * cw);
static ResinEmbeddedCells * resin_exec_ctx_get_embedded_cells (ResinExecCtx * ctx,
    ResinX86Writer * cw);
static void resin_exec_ctx_write_resume (ResinExecCtx * ctx, ResinPrologType type,
    ResinStackPolicy policy, ResinX86Writer * cw);
static void resin_write_relocated_insn (ResinExecCtx * ctx, ResinX86Relocator * rl);

static void resin_exec_ctx_write_minimal_prolog_helper (ResinExecCtx * ctx,
    ResinX86Writer * cw);
static void resin_exec_ctx_write_minimal_epilog_helper (ResinExecCtx * ctx,
    ResinX86Writer * cw);
static void resin_exec_ctx_write_full_prolog_helper (ResinExecCtx * ctx,
    ResinX86Writer * cw);
static void resin_exec_ctx_write_full_epilog_helper (ResinExecCtx * ctx,
    ResinX86Writer * cw);
static void resin_exec_ctx_write_prolog_helper (ResinExecCtx * ctx,
    ResinPrologType type, ResinX86Writer * cw);
static void resin_exec_ctx_write_epilog_helper (ResinExecCtx * ctx,
    ResinPrologType type, ResinX86Writer * cw);
static void resin_exec_ctx_write_invalidator (ResinExecCtx * ctx,
    ResinX86Writer * cw);
static void resin_exec_ctx_write_far_entry (ResinExecCtx * ctx, ResinX86Writer * cw);
static void resin_exec_ctx_write_excluded_call_continuation (ResinExecCtx * ctx,
    ResinX86Writer * cw);
static void resin_exec_ctx_write_excluded_call_helper (ResinExecCtx * ctx,
    ResinX86Writer * cw);

static void resin_exec_ctx_get_branch_target_address (ResinExecCtx * ctx,
    const ResinBranchTarget * target, ResinGeneratorContext * gc,
    ResinX86Writer * cw);
static void resin_exec_ctx_load_real_register_into (ResinExecCtx * ctx,
    ResinX86Reg target_register, ResinX86Reg source_register,
    gpointer ip, ResinGeneratorContext * gc, ResinX86Writer * cw);
static void resin_exec_ctx_load_real_register_from_minimal_frame_into (
    ResinExecCtx * ctx, ResinX86Reg target_register, ResinX86Reg source_register,
    gpointer ip, ResinGeneratorContext * gc, ResinX86Writer * cw);
static void resin_exec_ctx_load_real_register_from_full_frame_into (
    ResinExecCtx * ctx, ResinX86Reg target_register, ResinX86Reg source_register,
    gpointer ip, ResinGeneratorContext * gc, ResinX86Writer * cw);
static void resin_exec_ctx_load_real_register_from_ic_frame_into (
    ResinExecCtx * ctx, ResinX86Reg target_register, ResinX86Reg source_register,
    gpointer ip, ResinGeneratorContext * gc, ResinX86Writer * cw);

static void resin_append_code_references (ResinMetalArray * references,
    ResinMetalArray * log, guint start);
static void resin_cache_image_write_helpers (const ResinCacheRecipe * recipe,
    ResinCacheImageTemplates * templates);
static ResinAddress resin_take_helper_literal (ResinX86Writer * cw, ResinAddress value,
    gpointer user_data);
static void resin_cache_image_write_trampoline (const ResinCacheRecipe * recipe,
    ResinCacheImageTemplates * templates);
static void resin_cache_image_write_far_link_stub (
    const ResinCacheRecipe * recipe, ResinCacheImageTemplates * templates);
static void resin_cache_image_write_late_link_stub (const ResinCacheRecipe * recipe,
    ResinCacheImageTemplates * templates);
static const ResinThreadCellLayout * resin_recipe_cell_layout (
    const ResinCacheRecipe * recipe, ResinExecCtxCell cell);

static void resin_exec_block_backpatch_call (ResinExecBlock * block,
    ResinExecCtx * ctx, ResinExecBlock * from, gpointer from_insn,
    gsize code_offset,
    ResinPrologType opened_prolog, gpointer ret_real_address,
    gsize ret_code_offset);
static void resin_exec_block_backpatch_jmp (ResinExecBlock * block,
    ResinExecCtx * ctx, ResinExecBlock * from, gpointer from_insn, guint id,
    gsize code_offset, ResinPrologType opened_prolog);
static void resin_exec_block_backpatch_inline_cache (ResinExecBlock * block,
    ResinExecCtx * ctx, ResinExecBlock * from, gpointer from_insn);
static void resin_exec_block_backpatch_call_inline_cache (ResinExecBlock * block,
    ResinExecCtx * ctx, ResinExecBlock * from, gpointer from_insn);
static void resin_exec_block_backpatch_excluded_call (ResinExecBlock * block,
    ResinExecCtx * ctx, ResinIcEntry * entry, gpointer from_insn);
static void resin_exec_block_backpatch_jump_target (ResinExecBlock * block,
    ResinExecCtx * ctx, ResinExecBlock * from, gpointer from_insn);
static void resin_exec_block_backpatch_call_target (ResinExecBlock * block,
    ResinExecCtx * ctx, ResinExecBlock * from, gpointer from_insn);
static void resin_exec_block_backpatch_branch_target (ResinExecBlock * block,
    ResinExecCtx * ctx, ResinExecBlock * from, gpointer from_insn,
    ResinIcEntry ** targets, ResinBackpatchType type);

static ResinVirtualizationRequirements resin_exec_block_virtualize_branch_insn (
    ResinExecBlock * block, ResinGeneratorContext * gc);
static ResinVirtualizationRequirements
    resin_exec_block_virtualize_far_branch_insn (ResinExecBlock * block,
    ResinGeneratorContext * gc);
static void resin_exec_block_write_departure_check (ResinExecBlock * block,
    ResinExecCtxReplaceCurrentBlockFunc gate, ResinGeneratorContext * gc);
static void resin_exec_block_write_departure (ResinExecBlock * block,
    ResinExecCtxReplaceCurrentBlockFunc gate, ResinGeneratorContext * gc);
static gboolean resin_exec_block_is_direct_jmp_to_plt_got (ResinExecBlock * block,
    ResinGeneratorContext * gc, ResinBranchTarget * target);
#ifdef HAVE_LINUX
static GArray * resin_exec_ctx_get_plt_got_ranges (void);
static void resin_exec_ctx_deinit_plt_got_ranges (void);
static gboolean resin_collect_plt_got_in_module (ResinModule * module,
    gpointer user_data);
static gboolean resin_collect_if_plt_got_section (
    const ResinSectionDetails * details, gpointer user_data);
#endif
static void resin_exec_block_handle_direct_jmp_to_plt_got (ResinExecBlock * block,
    ResinGeneratorContext * gc, ResinBranchTarget * target);
static ResinVirtualizationRequirements resin_exec_block_virtualize_ret_insn (
    ResinExecBlock * block, ResinGeneratorContext * gc);
static void resin_exec_block_write_adjust_depth (ResinExecBlock * block,
    ResinGeneratorContext * gc, gssize adj);
static ResinVirtualizationRequirements resin_exec_block_virtualize_sysenter_insn (
    ResinExecBlock * block, ResinGeneratorContext * gc);
static void resin_exec_ctx_write_save_native_return (ResinExecCtx * ctx,
    ResinX86Reg base, gssize offset, ResinX86Writer * cw);
static ResinVirtualizationRequirements resin_exec_block_virtualize_syscall_insn (
    ResinExecBlock * block, ResinGeneratorContext * gc);
static ResinVirtualizationRequirements resin_exec_block_virtualize_int_insn (
    ResinExecBlock * block, ResinGeneratorContext * gc);
#ifdef HAVE_LINUX
static ResinVirtualizationRequirements resin_exec_block_virtualize_linux_syscall (
    ResinExecBlock * block, ResinGeneratorContext * gc);
static void resin_exec_block_write_syscall_departure_check (ResinExecBlock * block,
    ResinGeneratorContext * gc);
#endif
#ifdef RESIN_HAVE_SEGMENT_BASE_CELLS
static void resin_exec_block_put_segment_base_guard (ResinExecBlock * block,
    ResinGeneratorContext * gc);
static gboolean resin_exec_ctx_guard_segment_base (ResinExecCtx * ctx,
    gpointer syscall_address, ResinCpuContext * cpu_context);
static gboolean resin_system_call_keeps_segment_base (gsize number,
    const gsize * args);
static gboolean resin_adopt_context_segment_base (gsize context_address);
static gboolean resin_instruction_loads_segment_base (const cs_insn * insn);
static ResinVirtualizationRequirements
    resin_exec_block_virtualize_segment_base_load (ResinExecBlock * block,
    ResinGeneratorContext * gc);
#endif
#if defined (HAVE_LINUX) || defined (RESIN_HAVE_SEGMENT_BASE_CELLS)
static void resin_exec_block_put_syscall_check (ResinExecBlock * block,
    ResinGeneratorContext * gc, const gsize * numbers, guint n_numbers,
    gconstpointer matched, gconstpointer unmatched);
#endif
#ifdef HAVE_LINUX
static void resin_exec_block_put_aligned_syscall (ResinExecBlock * block,
    ResinGeneratorContext * gc, const guint8 * syscall_insn,
    gsize syscall_size, gconstpointer child_resume_at);
static void resin_exec_block_put_page_padding (ResinExecBlock * block,
    ResinGeneratorContext * gc);
#endif
#if GLIB_SIZEOF_VOID_P == 4 && defined (HAVE_WINDOWS)
static ResinVirtualizationRequirements
    resin_exec_block_virtualize_wow64_transition (ResinExecBlock * block,
    ResinGeneratorContext * gc, gpointer impl);
#endif

static void resin_exec_block_write_call_invoke_code (ResinExecBlock * block,
    const ResinBranchTarget * target, ResinGeneratorContext * gc);
static void resin_exec_ctx_write_push_real_return_address (ResinExecCtx * ctx,
    ResinX86Writer * cw, ResinAddress ret_real_address);
static void resin_exec_block_write_jmp_transfer_code (ResinExecBlock * block,
    const ResinBranchTarget * target, ResinExecCtxReplaceCurrentBlockFunc func,
    ResinGeneratorContext * gc, guint id, ResinAddress jcc_address);
static void resin_exec_block_write_ret_transfer_code (ResinExecBlock * block,
    ResinGeneratorContext * gc);
static void resin_exec_block_write_chaining_return_code (ResinExecBlock * block,
    ResinGeneratorContext * gc, guint16 npop);
static void resin_exec_block_write_inline_cache_code (ResinExecBlock * block,
    ResinInlineCacheFallback fallback, ResinGeneratorContext * gc,
    ResinX86Writer * cw, ResinX86Writer * cws);
static void resin_write_branch_target_lookup (guint index_bits,
    ResinInlineCacheFallback fallback, gconstpointer hit, ResinX86Writer * cw);
static void resin_exec_block_write_branch_target_backpatch (
    ResinExecBlock * block, ResinInlineCacheFallback fallback,
    ResinGeneratorContext * gc, ResinX86Writer * cw);
static void resin_exec_block_write_entry_gate_call (ResinExecBlock * block,
    ResinExecCtxReplaceCurrentBlockFunc gate, ResinX86Reg start_address_reg,
    ResinGeneratorContext * gc, ResinX86Writer * cw);
static void resin_exec_block_write_resume (ResinExecBlock * block,
    ResinGeneratorContext * gc, ResinX86Writer * cw);
static void resin_exec_block_backpatch_slab (ResinExecBlock * block,
    ResinExecCtx * ctx, gpointer target);
static void resin_exec_block_write_single_step_transfer_code (
    ResinExecBlock * block, ResinGeneratorContext * gc);
#ifdef RESIN_HAVE_SYSENTER_VIRTUALIZATION
static void resin_exec_block_write_sysenter_continuation_code (
    ResinExecBlock * block, ResinGeneratorContext * gc);
#endif
static void resin_exec_block_write_native_return_continuation_code (
    ResinExecBlock * block, ResinExecCtxReplaceCurrentBlockFunc gate,
    ResinGeneratorContext * gc);

static void resin_exec_block_write_call_event_code (ResinExecBlock * block,
    const ResinBranchTarget * target, ResinGeneratorContext * gc,
    ResinCodeContext cc);
static void resin_exec_block_write_ret_event_code (ResinExecBlock * block,
    ResinGeneratorContext * gc, ResinCodeContext cc);
static void resin_exec_block_write_exec_event_code (ResinExecBlock * block,
    ResinGeneratorContext * gc, ResinCodeContext cc);
static void resin_exec_block_write_block_event_code (ResinExecBlock * block,
    ResinGeneratorContext * gc, ResinCodeContext cc);
static void resin_exec_block_write_unfollow_check_code (ResinExecBlock * block,
    ResinGeneratorContext * gc, ResinCodeContext cc);

static void resin_exec_block_maybe_write_call_probe_code (ResinExecBlock * block,
    ResinGeneratorContext * gc);
static void resin_exec_block_write_call_probe_code (ResinExecBlock * block,
    ResinGeneratorContext * gc);
static void resin_exec_block_invoke_call_probes (ResinExecBlock * block,
    ResinExecCtx * ctx, ResinCpuContext * cpu_context);

static gboolean resin_instruction_touches_reg (ResinGeneratorContext * gc,
    ResinX86Reg reg);
static void resin_generator_context_release_user_data_reg (ResinExecBlock * block,
    ResinGeneratorContext * gc, ResinX86Writer * cw);
static void resin_exec_block_open_prolog (ResinExecBlock * block,
    ResinPrologType type, ResinGeneratorContext * gc, ResinX86Writer * cw);
static void resin_exec_block_close_prolog (ResinExecBlock * block,
    ResinGeneratorContext * gc, ResinX86Writer * cw);

static void resin_write_segment_prefix (uint8_t segment, ResinX86Writer * cw);
static void resin_write_mov_reg_thread_ptr (ResinX86Writer * cw, ResinX86Reg reg,
    const ResinThreadCellLayout * cell);
static void resin_write_mov_thread_ptr_reg (ResinX86Writer * cw,
    const ResinThreadCellLayout * cell, ResinX86Reg reg);
static void resin_write_jmp_thread_ptr (ResinX86Writer * cw,
    const ResinThreadCellLayout * cell);
static void resin_write_thread_segment_prefix (const ResinThreadCellLayout * cell,
    ResinX86Writer * cw);
static x86_reg resin_thread_cell_segment (const ResinThreadCellLayout * cell);
static guint32 resin_thread_cell_displacement (const ResinThreadCellLayout * cell);
static ResinAddress resin_write_jmp_field (ResinX86Writer * cw, ResinAddress target);
static void resin_write_jmp_rel32 (ResinX86Writer * cw, ResinAddress target);
static void resin_log_reference (ResinX86Writer * cw, ResinX86ReferenceKind kind,
    ResinAddress field, guint size, ResinAddress target);
static void resin_write_mov_reg_data_ptr (ResinX86Writer * cw, ResinX86Reg reg,
    ResinAddress address);
static void resin_write_field_alignment (ResinX86Writer * cw, guint field_offset);
static gboolean resin_compute_rel32 (gconstpointer from, gconstpointer target,
    gint32 * distance);
#if GLIB_SIZEOF_VOID_P == 8
static void resin_write_jmp_far (ResinX86Writer * cw, ResinAddress target);
static void resin_write_lea_xax_near_address (ResinX86Writer * cw,
    ResinAddress address);
#endif

static ResinX86Reg resin_x86_meta_reg_from_real_reg (ResinX86Reg reg);

#ifdef HAVE_WINDOWS
static gboolean resin_stalker_on_exception (ResinExceptionDetails * details,
    gpointer user_data);
static ResinExecCtx * resin_stalker_find_exec_ctx_by_breakpoint (
    ResinStalker * self, ResinThreadId thread_id, ResinNativeRegisterValue pc,
    ResinNativeRegisterValue sp);
static void resin_stalker_restore_debug_registers (ResinStalker * self,
    CONTEXT * tc, ResinExecCtx * ctx);
static ResinExecCtx * resin_stalker_find_exec_ctx_first_armed_at (
    ResinStalker * self, ResinThreadId thread_id, ResinNativeRegisterValue pc);
# if GLIB_SIZEOF_VOID_P == 8
static void resin_set_current_thread_debug_registers (const CONTEXT * tc);
# endif
static void resin_enable_hardware_breakpoint (ResinNativeRegisterValue * dr7_reg,
    guint index);
# if GLIB_SIZEOF_VOID_P == 8
static gboolean resin_continue_ignores_debug_registers (void);
# else
static void resin_collect_export (GArray * impls, const WCHAR * module_name,
    const gchar * export_name);
static void resin_collect_export_by_handle (GArray * impls,
    HMODULE module_handle, const gchar * export_name);
static gpointer resin_find_system_call_above_us (ResinStalker * stalker,
    gpointer * start_esp);
# endif
#endif

static gpointer resin_find_thread_exit_implementation (void);
#ifdef HAVE_DARWIN
static gboolean resin_store_thread_exit_match (ResinAddress address, gsize size,
    gpointer user_data);
#endif

G_DEFINE_TYPE_WITH_CODE (ResinStalker, resin_stalker, G_TYPE_OBJECT,
                         G_IMPLEMENT_INTERFACE (RESIN_TYPE_UNWIND_PC_TRANSLATOR,
                             resin_stalker_unwind_translator_iface_init))

static ResinIcEntry ** resin_no_branch_targets;
static gpointer resin_departure_gate;
static gpointer resin_cell_departure_gate;
static gsize resin_jump_reach = RESIN_REL32_REACH;

static const ResinExecHelperWriteFunc resin_helper_writers[RESIN_STALKER_N_HELPERS] =
{
  resin_exec_ctx_write_minimal_prolog_helper,
  resin_exec_ctx_write_minimal_epilog_helper,
  resin_exec_ctx_write_full_prolog_helper,
  resin_exec_ctx_write_full_epilog_helper,
  resin_exec_ctx_write_invalidator,
  resin_exec_ctx_write_excluded_call_continuation,
  resin_exec_ctx_write_excluded_call_helper,
};

static gpointer _resin_thread_exit_impl;

#ifdef HAVE_LINUX
static const guint8 resin_int80_code[] = { 0xcd, 0x80 };
static const guint8 resin_syscall_code[] = { 0x0f, 0x05 };
# if GLIB_SIZEOF_VOID_P == 8
static const guint8 resin_xchg_xax_xcx_code[] = { 0x48, 0x91 };
# else
static const guint8 resin_xchg_xax_xcx_code[] = { 0x91 };
# endif
#endif
#ifdef RESIN_HAVE_SYSENTER_VIRTUALIZATION
static const guint8 resin_sysenter_code[] = { 0x0f, 0x34 };
#endif
#if defined (RESIN_HAVE_SYSENTER_VIRTUALIZATION) && defined (HAVE_LINUX)
static const guint8 resin_vdso_sysenter_restart_code[] = { 0xcd, 0x80 };
#endif
#ifdef HAVE_LINUX
static const gsize resin_clone_system_calls[] =
{
  __NR_clone,
  __NR_clone3,
  __NR_vfork,
};
#endif
#ifdef RESIN_HAVE_SEGMENT_BASE_CELLS
static const gsize resin_segment_base_system_calls[] =
{
  SYS_syscall,
  SYS___syscall,
  SYS_sysarch,
  SYS_sigreturn,
  SYS_setcontext,
  SYS_swapcontext,
};
#endif

gboolean
resin_stalker_is_supported (void)
{
  return TRUE;
}

static void
resin_stalker_class_init (ResinStalkerClass * klass)
{
  GObjectClass * object_class = G_OBJECT_CLASS (klass);

  object_class->dispose = resin_stalker_dispose;
  object_class->finalize = resin_stalker_finalize;
  object_class->get_property = resin_stalker_get_property;
  object_class->set_property = resin_stalker_set_property;

  g_object_class_install_property (object_class, PROP_IC_ENTRIES,
      g_param_spec_uint ("ic-entries", "IC Entries", "Inline Cache Entries",
      2, 32, 2,
      G_PARAM_READWRITE | G_PARAM_CONSTRUCT_ONLY | G_PARAM_STATIC_STRINGS));

  g_object_class_install_property (object_class, PROP_ADJACENT_BLOCKS,
      g_param_spec_uint ("adjacent-blocks", "Adjacent Blocks",
      "Prefetch Adjacent Blocks", 0, 32, 0,
      G_PARAM_READWRITE | G_PARAM_CONSTRUCT_ONLY | G_PARAM_STATIC_STRINGS));

  _resin_thread_exit_impl = resin_find_thread_exit_implementation ();
  resin_no_branch_targets = resin_memory_allocate (NULL,
      _resin_code_store_compute_branch_targets_size (
        RESIN_STALKER_SHARED_BRANCH_TARGET_INDEX_BITS),
      resin_query_page_size (), RESIN_PAGE_READ);

  _resin_exec_ctx_slot_claim (&_resin_stalker_exec_ctx_slot, RESIN_EXEC_CTX_N_CELLS);
}

static void
resin_stalker_unwind_translator_iface_init (gpointer iface,
                                          gpointer iface_data)
{
  ResinUnwindPcTranslatorInterface * pc_iface = iface;

  pc_iface->translate = resin_stalker_translate_unwind_pc;
  pc_iface->install_resume_context = resin_stalker_install_unwind_resume_context;
}

static void
resin_stalker_init (ResinStalker * self)
{
  gsize page_size;

  self->exclusions = g_array_new (FALSE, FALSE, sizeof (ResinMemoryRange));
  self->trust_threshold = 1;

  resin_spinlock_init (&self->probe_lock);
  self->probe_target_by_id = g_hash_table_new_full (NULL, NULL, NULL, NULL);
  self->probe_array_by_address = g_hash_table_new_full (NULL, NULL, NULL,
      (GDestroyNotify) g_ptr_array_unref);

  page_size = resin_query_page_size ();

  self->thunks_size = page_size;
  self->code_slab_size_initial =
      RESIN_ALIGN_SIZE (RESIN_CODE_SLAB_SIZE_INITIAL, page_size);
  self->slow_slab_size_initial =
      RESIN_ALIGN_SIZE (RESIN_SLOW_SLAB_SIZE_INITIAL, page_size);
  self->data_slab_size_initial =
      RESIN_ALIGN_SIZE (RESIN_DATA_SLAB_SIZE_INITIAL, page_size);
  self->code_slab_size_dynamic =
      RESIN_ALIGN_SIZE (RESIN_STALKER_CODE_SLAB_SIZE_DYNAMIC, page_size);
  self->slow_slab_size_dynamic =
      RESIN_ALIGN_SIZE (RESIN_STALKER_SLOW_SLAB_SIZE_DYNAMIC, page_size);
  self->data_slab_size_dynamic =
      RESIN_ALIGN_SIZE (RESIN_DATA_SLAB_SIZE_DYNAMIC, page_size);
  self->scratch_slab_size = RESIN_ALIGN_SIZE (RESIN_SCRATCH_SLAB_SIZE, page_size);
  self->ctx_header_size = RESIN_ALIGN_SIZE (sizeof (ResinExecCtx), page_size);
  self->ctx_size =
      self->ctx_header_size +
      self->thunks_size +
      0;
  self->shared_code_range_size = RESIN_SHARED_CODE_RANGE_SIZE;
  self->private_code_range_size = RESIN_PRIVATE_CODE_RANGE_SIZE;
  self->entry_reach = RESIN_REL32_REACH;
  self->cache_image_span_size = RESIN_REL32_REACH;
  self->cache_image_growth_limit = G_MAXSIZE;
  self->cache_load_mode = RESIN_STALKER_CACHE_LOAD_AUTOMATIC;
  self->range_header_size = RESIN_ALIGN_SIZE (
      RESIN_EMBEDDED_CELLS_OFFSET + sizeof (ResinEmbeddedCells),
      page_size);
  self->store_header_size = RESIN_ALIGN_SIZE (sizeof (ResinCodeStore), page_size);

  self->thunks_offset = self->ctx_header_size;
  self->code_slab_offset = self->store_header_size;
  self->pool_slab_offset =
      self->code_slab_offset + self->code_slab_size_initial;

  self->page_size = page_size;
  self->cpu_features = resin_query_cpu_features ();
#ifdef HAVE_WINDOWS
  /*
   * Skip the YMM upper-half save on Windows 7 32-bit (WoW64) processes.
   * The AVX2 save/restore corrupts the wow64 transition layer's per-thread
   * state when emitted from a JIT page on that OS, causing the next
   * syscall to fault. The lower 128 bits of YMM are still preserved by
   * fxsave, and the Windows x86 ABI does not preserve the upper halves
   * across calls.
   */
  if (_resin_windows_is_win7_wow64 ())
    self->cpu_features &= ~RESIN_CPU_AVX2;
#endif
  if (resin_query_rwx_support () != RESIN_RWX_NONE)
    self->code_write_mode = RESIN_CODE_WRITE_IN_PLACE;
  else
    self->code_write_mode = RESIN_CODE_WRITE_WHILE_THAWED;
  self->uses_thread_cells = _resin_stalker_exec_ctx_slot.has_layout;

  g_mutex_init (&self->mutex);
  self->contexts = NULL;

#ifdef HAVE_WINDOWS
  self->exceptor = resin_exceptor_obtain ();
  resin_exceptor_add (self->exceptor, resin_stalker_on_exception, self);

# if GLIB_SIZEOF_VOID_P == 8
  self->continue_ignores_debug_registers =
      resin_continue_ignores_debug_registers ();
# else
  {
    HMODULE ntmod, usermod;
    MODULEINFO mi;
    BOOL success G_GNUC_UNUSED;
    gboolean found_user32_code G_GNUC_UNUSED;
    guint8 * p;
    GArray * impls;

    ntmod = GetModuleHandleW (L"ntdll.dll");
    usermod = GetModuleHandleW (L"user32.dll");
    g_assert (ntmod != NULL && usermod != NULL);

    success = GetModuleInformation (GetCurrentProcess (), usermod,
        &mi, sizeof (mi));
    g_assert (success);
    self->user32_start = mi.lpBaseOfDll;
    self->user32_end = (guint8 *) mi.lpBaseOfDll + mi.SizeOfImage;

    found_user32_code = FALSE;
    for (p = self->user32_start; p < (guint8 *) self->user32_end;)
    {
      MEMORY_BASIC_INFORMATION mbi;

      success = VirtualQuery (p, &mbi, sizeof (mbi)) == sizeof (mbi);
      g_assert (success);

      if (mbi.Protect == PAGE_EXECUTE_READ ||
          mbi.Protect == PAGE_EXECUTE_READWRITE ||
          mbi.Protect == PAGE_EXECUTE_WRITECOPY)
      {
        self->user32_start = mbi.BaseAddress;
        self->user32_end = (guint8 *) mbi.BaseAddress + mbi.RegionSize;

        found_user32_code = TRUE;
      }

      p = (guint8 *) mbi.BaseAddress + mbi.RegionSize;
    }
    g_assert (found_user32_code);

    self->ki_user_callback_dispatcher_impl = RESIN_FUNCPTR_TO_POINTER (
        GetProcAddress (ntmod, "KiUserCallbackDispatcher"));
    g_assert (self->ki_user_callback_dispatcher_impl != NULL);

    impls = g_array_sized_new (FALSE, FALSE, sizeof (gpointer), 5);
    self->wow_transition_impls = impls;
    resin_collect_export_by_handle (impls, ntmod, "Wow64Transition");
    resin_collect_export_by_handle (impls, usermod, "Wow64Transition");
    resin_collect_export (impls, L"kernel32.dll", "Wow64Transition");
    resin_collect_export (impls, L"kernelbase.dll", "Wow64Transition");
    resin_collect_export (impls, L"win32u.dll", "Wow64Transition");
  }
# endif
#endif

  self->unwind_broker = resin_unwind_broker_obtain ();
  resin_unwind_broker_add_pc_translator (self->unwind_broker,
      RESIN_UNWIND_PC_TRANSLATOR (self));
}

static void
resin_stalker_dispose (GObject * object)
{
  ResinStalker * self = RESIN_STALKER (object);

  if (self->unwind_broker != NULL)
  {
    resin_unwind_broker_remove_pc_translator (self->unwind_broker,
        RESIN_UNWIND_PC_TRANSLATOR (self));
    g_object_unref (self->unwind_broker);
    self->unwind_broker = NULL;
  }

#ifdef HAVE_WINDOWS
  {
    ResinExceptor * exceptor;

    exceptor = g_steal_pointer (&self->exceptor);
    if (exceptor != NULL)
    {
      resin_exceptor_remove (exceptor, resin_stalker_on_exception, self);

      g_object_unref (exceptor);
    }
  }
#endif

  G_OBJECT_CLASS (resin_stalker_parent_class)->dispose (object);
}

static void
resin_stalker_finalize (GObject * object)
{
  ResinStalker * self = RESIN_STALKER (object);

#if defined (HAVE_WINDOWS) && GLIB_SIZEOF_VOID_P == 4
  g_array_unref (self->wow_transition_impls);
#endif

  g_hash_table_unref (self->probe_array_by_address);
  g_hash_table_unref (self->probe_target_by_id);

  g_array_free (self->exclusions, TRUE);

  _resin_stalker_finalize_cache (self);

  g_assert (self->contexts == NULL);
  g_mutex_clear (&self->mutex);

  G_OBJECT_CLASS (resin_stalker_parent_class)->finalize (object);
}

static void
resin_stalker_get_property (GObject * object,
                          guint property_id,
                          GValue * value,
                          GParamSpec * pspec)
{
  ResinStalker * self = RESIN_STALKER (object);

  switch (property_id)
  {
    case PROP_IC_ENTRIES:
      g_value_set_uint (value, self->ic_entries);
      break;
    case PROP_ADJACENT_BLOCKS:
      g_value_set_uint (value, self->adj_blocks);
      break;
    default:
      G_OBJECT_WARN_INVALID_PROPERTY_ID (object, property_id, pspec);
  }
}

static void
resin_stalker_set_property (GObject * object,
                          guint property_id,
                          const GValue * value,
                          GParamSpec * pspec)
{
  ResinStalker * self = RESIN_STALKER (object);

  switch (property_id)
  {
    case PROP_IC_ENTRIES:
      self->ic_entries = g_value_get_uint (value);
      break;
    case PROP_ADJACENT_BLOCKS:
      self->adj_blocks = g_value_get_uint (value);
      break;
    default:
      G_OBJECT_WARN_INVALID_PROPERTY_ID (object, property_id, pspec);
  }
}

ResinStalker *
resin_stalker_new (void)
{
  return g_object_new (RESIN_TYPE_STALKER, NULL);
}

void
resin_stalker_exclude (ResinStalker * self,
                     const ResinMemoryRange * range)
{
  g_array_append_val (self->exclusions, *range);
}

gboolean
_resin_stalker_is_excluding (ResinStalker * self,
                           gconstpointer address)
{
  GArray * exclusions = self->exclusions;
  guint i;

  for (i = 0; i != exclusions->len; i++)
  {
    ResinMemoryRange * r = &g_array_index (exclusions, ResinMemoryRange, i);

    if (RESIN_MEMORY_RANGE_INCLUDES (r, RESIN_ADDRESS (address)))
      return TRUE;
  }

  return FALSE;
}

gint
resin_stalker_get_trust_threshold (ResinStalker * self)
{
  return self->trust_threshold;
}

void
resin_stalker_set_trust_threshold (ResinStalker * self,
                                 gint trust_threshold)
{
  self->trust_threshold = trust_threshold;
}

void
resin_stalker_flush (ResinStalker * self)
{
  GSList * sinks, * cur;

  RESIN_STALKER_LOCK (self);

  _resin_stalker_flush_caches (self);

  sinks = NULL;
  for (cur = self->contexts; cur != NULL; cur = cur->next)
  {
    ResinExecCtx * ctx = cur->data;

    sinks = g_slist_prepend (sinks, g_object_ref (ctx->sink));
  }

  RESIN_STALKER_UNLOCK (self);

  for (cur = sinks; cur != NULL; cur = cur->next)
  {
    ResinEventSink * sink = cur->data;

    resin_event_sink_flush (sink);
  }

  g_slist_free_full (sinks, g_object_unref);
}

void
resin_stalker_stop (ResinStalker * self)
{
  GSList * cur;

  resin_spinlock_acquire (&self->probe_lock);
  g_hash_table_remove_all (self->probe_target_by_id);
  g_hash_table_remove_all (self->probe_array_by_address);
  self->any_probes_attached = FALSE;
  resin_spinlock_release (&self->probe_lock);

rescan:
  RESIN_STALKER_LOCK (self);

  for (cur = self->contexts; cur != NULL; cur = cur->next)
  {
    ResinExecCtx * ctx = cur->data;

    if (g_atomic_int_get (&ctx->state) == RESIN_EXEC_CTX_ACTIVE)
    {
      ResinThreadId thread_id = ctx->thread_id;

      RESIN_STALKER_UNLOCK (self);

      resin_stalker_unfollow (self, thread_id);

      goto rescan;
    }
  }

  RESIN_STALKER_UNLOCK (self);

  resin_stalker_garbage_collect (self);
}

gboolean
resin_stalker_garbage_collect (ResinStalker * self)
{
  gboolean have_pending_garbage;
  GSList * cur;

rescan:
  RESIN_STALKER_LOCK (self);

  for (cur = self->contexts; cur != NULL; cur = cur->next)
  {
    ResinExecCtx * ctx = cur->data;

    if (ctx->run_holds == 0 &&
        (g_atomic_int_get (&ctx->state) == RESIN_EXEC_CTX_DEPARTED ||
         !resin_process_has_thread (ctx->thread_id) ||
         (resin_exec_ctx_is_leaving (ctx) &&
          resin_exec_ctx_has_left (ctx) &&
          !resin_stalker_is_resuming_into (self, ctx))))
    {
      self->contexts = g_slist_delete_link (self->contexts, cur);
      RESIN_STALKER_UNLOCK (self);

      resin_stalker_destroy_unlinked_exec_ctx (self, ctx);

      goto rescan;
    }

    if (g_atomic_int_get (&ctx->state) == RESIN_EXEC_CTX_UNFOLLOW_PENDING &&
        ctx->purpose == RESIN_EXEC_CTX_FOR_FOLLOW &&
        _resin_code_store_is_shareable (ctx->store))
    {
      resin_exec_ctx_request_departure (ctx);
    }
  }

  have_pending_garbage = self->contexts != NULL;

  RESIN_STALKER_UNLOCK (self);

  return have_pending_garbage;
}

static gboolean
resin_exec_ctx_is_leaving (ResinExecCtx * ctx)
{
  gint state = g_atomic_int_get (&ctx->state);

#ifdef RESIN_HAVE_SEGMENT_BASE_CELLS
  if (state == RESIN_EXEC_CTX_LEAVING)
    return TRUE;
#endif

  return state == RESIN_EXEC_CTX_DESTROY_PENDING &&
      ctx->purpose == RESIN_EXEC_CTX_FOR_RUN_ON_THREAD;
}

static gboolean
resin_exec_ctx_has_left (ResinExecCtx * ctx)
{
  ResinDisinfectContext dc;

  if (ctx->thread_id == resin_process_get_current_thread_id ())
    return TRUE;

  dc.exec_ctx = ctx;
  dc.success = FALSE;

  resin_process_modify_thread (ctx->thread_id, resin_exec_ctx_check_left, &dc,
      RESIN_MODIFY_THREAD_FLAGS_NONE);

  return dc.success;
}

static void
resin_exec_ctx_check_left (ResinThreadId thread_id,
                         ResinCpuContext * cpu_context,
                         gpointer user_data)
{
  ResinDisinfectContext * dc = user_data;

  dc->success = !resin_exec_ctx_is_in_use_by (dc->exec_ctx, cpu_context);
}

static gboolean
resin_stalker_is_resuming_into (ResinStalker * self,
                              ResinExecCtx * ctx)
{
  GSList * cur;

  for (cur = self->contexts; cur != NULL; cur = cur->next)
  {
    ResinExecCtx * other = cur->data;

    if (other != ctx &&
        other->thread_id == ctx->thread_id &&
        other->purpose == RESIN_EXEC_CTX_FOR_RUN_ON_THREAD &&
        resin_exec_ctx_is_in_use_by (ctx, &other->interrupted_context))
    {
      return TRUE;
    }
  }

  return FALSE;
}

static gboolean
resin_exec_ctx_is_in_use_by (ResinExecCtx * ctx,
                           const ResinCpuContext * cpu_context)
{
  const guint8 * pc = GSIZE_TO_POINTER (RESIN_CPU_CONTEXT_XIP (cpu_context));
  const guint8 * sp = GSIZE_TO_POINTER (RESIN_CPU_CONTEXT_XSP (cpu_context));
  const guint8 * thunks = ctx->thunks;

  return (pc >= thunks && pc < thunks + ctx->stalker->thunks_size) ||
      (sp >= (guint8 *) ctx->stack_base && sp < (guint8 *) ctx->stack_top);
}

#ifdef _MSC_VER

#define RETURN_ADDRESS_POINTER_FROM_FIRST_ARGUMENT(arg)   \
    ((gpointer *) ((volatile guint8 *) &arg - sizeof (gpointer)))

RESIN_NOINLINE void
resin_stalker_follow_me (ResinStalker * self,
                       ResinStalkerTransformer * transformer,
                       ResinEventSink * sink)
{
  gpointer * ret_addr_ptr;

  ret_addr_ptr = RETURN_ADDRESS_POINTER_FROM_FIRST_ARGUMENT (self);

  _resin_stalker_do_follow_me (self, transformer, sink, ret_addr_ptr);
}

#endif

void
_resin_stalker_do_follow_me (ResinStalker * self,
                           ResinStalkerTransformer * transformer,
                           ResinEventSink * sink,
                           gpointer * ret_addr_ptr)
{
  ResinExecCtx * ctx;
  gpointer code_address;

  ctx = resin_stalker_create_exec_ctx (self, resin_process_get_current_thread_id (),
      RESIN_EXEC_CTX_FOR_FOLLOW, transformer, sink);
  if (!resin_stalker_attach_exec_ctx (ctx))
  {
    resin_stalker_destroy_exec_ctx (self, ctx);
    return;
  }

  ctx->current_block = resin_exec_ctx_obtain_block_for (ctx, *ret_addr_ptr,
      &code_address);

  if (resin_exec_ctx_maybe_unfollow (ctx, *ret_addr_ptr))
  {
    resin_stalker_destroy_exec_ctx (self, ctx);
    return;
  }

  resin_event_sink_start (ctx->sink);
  ctx->sink_started = TRUE;

  *ret_addr_ptr = code_address;
}

RESIN_NOINLINE void
resin_stalker_unfollow_me (ResinStalker * self)
{
  ResinExecCtx * ctx;

  ctx = resin_stalker_get_exec_ctx ();
  if (ctx == NULL)
    return;

  g_atomic_int_set (&ctx->state, RESIN_EXEC_CTX_UNFOLLOW_PENDING);

  if (!resin_exec_ctx_maybe_unfollow (ctx, NULL))
    return;

  g_assert (ctx->unfollow_called_while_still_following);

  resin_stalker_destroy_exec_ctx (self, ctx);
}

gboolean
resin_stalker_is_following_me (ResinStalker * self)
{
  return resin_stalker_get_exec_ctx () != NULL;
}

ResinStalkerTransformer *
_resin_stalker_get_current_transformer (void)
{
  return resin_stalker_get_exec_ctx ()->transformer;
}

ResinStalkerTransformer *
_resin_stalker_get_current_store_transformer (void)
{
  return resin_stalker_get_exec_ctx ()->store->key.transformer;
}

ResinThreadId
_resin_stalker_iterator_get_thread_id (ResinStalkerIterator * self)
{
  return self->exec_context->thread_id;
}

void
resin_stalker_follow (ResinStalker * self,
                    ResinThreadId thread_id,
                    ResinStalkerTransformer * transformer,
                    ResinEventSink * sink)
{
  if (thread_id == resin_process_get_current_thread_id ())
  {
    resin_stalker_follow_me (self, transformer, sink);
  }
  else
  {
    ResinInfectContext ctx;

    ctx.stalker = self;
    ctx.exec_ctx = resin_stalker_create_exec_ctx (self, thread_id,
        RESIN_EXEC_CTX_FOR_FOLLOW, transformer, sink);

    if (resin_stalker_queue_behind_departing_exec_ctx (self, ctx.exec_ctx))
      return;

    resin_process_modify_thread (thread_id, resin_stalker_infect, &ctx,
        RESIN_MODIFY_THREAD_FLAGS_NONE);

    if (ctx.exec_ctx != NULL)
      resin_stalker_destroy_exec_ctx (self, ctx.exec_ctx);
  }
}

void
resin_stalker_unfollow (ResinStalker * self,
                      ResinThreadId thread_id)
{
  if (thread_id == resin_process_get_current_thread_id ())
  {
    resin_stalker_unfollow_me (self);
  }
  else
  {
    ResinExecCtx * ctx;

    ctx = resin_stalker_find_exec_ctx_by_thread_id (self, thread_id);
    if (ctx == NULL)
      return;

    resin_stalker_unfollow_exec_ctx (self, ctx);
  }
}

static void
resin_stalker_unfollow_exec_ctx (ResinStalker * self,
                               ResinExecCtx * ctx)
{
  if (!g_atomic_int_compare_and_exchange (&ctx->state, RESIN_EXEC_CTX_ACTIVE,
      RESIN_EXEC_CTX_UNFOLLOW_PENDING))
    return;

  if (ctx->purpose == RESIN_EXEC_CTX_FOR_RUN_ON_THREAD)
    return;

  if (!resin_exec_ctx_has_executed (ctx))
  {
    ResinDisinfectContext dc;

    dc.exec_ctx = ctx;
    dc.success = FALSE;

    resin_process_modify_thread (ctx->thread_id, resin_stalker_disinfect, &dc,
        RESIN_MODIFY_THREAD_FLAGS_NONE);

    if (dc.success)
    {
      resin_stalker_destroy_exec_ctx (self, ctx);
      return;
    }
  }

  resin_exec_ctx_request_departure (ctx);
}

static gboolean
resin_stalker_queue_behind_departing_exec_ctx (ResinStalker * self,
                                             ResinExecCtx * ctx)
{
  ResinSuccession succession;
  ResinExecCtx * active;

  while ((succession = resin_stalker_try_queue_exec_ctx (self, ctx, &active)) !=
      RESIN_SUCCESSION_NONE && succession != RESIN_SUCCESSION_QUEUED)
  {
    if (succession == RESIN_SUCCESSION_AWAITING_UNFOLLOW)
    {
      resin_stalker_unfollow_exec_ctx (self, active);
    }
    else
    {
      resin_stalker_garbage_collect (self);
      g_thread_yield ();
    }
  }

  return succession == RESIN_SUCCESSION_QUEUED;
}

static ResinSuccession
resin_stalker_try_queue_exec_ctx (ResinStalker * self,
                                ResinExecCtx * ctx,
                                ResinExecCtx ** active)
{
  ResinSuccession succession;
  ResinExecCtx * latest, * predecessor;
  gboolean departing;
  GSList * cur;

  latest = NULL;
  predecessor = NULL;
  departing = FALSE;

  RESIN_STALKER_LOCK (self);

  for (cur = self->contexts; cur != NULL; cur = cur->next)
  {
    ResinExecCtx * candidate = cur->data;
    gint state;

    if (candidate == ctx || candidate->thread_id != ctx->thread_id)
      continue;

    state = g_atomic_int_get (&candidate->state);
    if (state == RESIN_EXEC_CTX_DEPARTED)
      continue;
#ifdef RESIN_HAVE_SEGMENT_BASE_CELLS
    if (state == RESIN_EXEC_CTX_LEAVING)
      continue;
#endif

    if (state == RESIN_EXEC_CTX_DESTROY_PENDING)
      departing = TRUE;

    if (latest == NULL)
      latest = candidate;
    else if (g_atomic_pointer_get (&candidate->successor) == latest)
      predecessor = candidate;
  }

  if (departing)
  {
    succession = RESIN_SUCCESSION_AWAITING_DEPARTURE;
  }
  else if (latest == NULL)
  {
    succession = RESIN_SUCCESSION_NONE;
  }
  else if (g_atomic_int_get (&latest->state) == RESIN_EXEC_CTX_UNFOLLOW_PENDING)
  {
    if (g_atomic_pointer_compare_and_exchange (&latest->successor, NULL, ctx))
      succession = RESIN_SUCCESSION_QUEUED;
    else
      succession = RESIN_SUCCESSION_AWAITING_DEPARTURE;
  }
  else if (predecessor != NULL)
  {
    if (g_atomic_pointer_compare_and_exchange (&predecessor->successor, latest,
        ctx))
    {
      resin_exec_ctx_retire_unentered (latest);
      succession = RESIN_SUCCESSION_QUEUED;
    }
    else
    {
      succession = RESIN_SUCCESSION_AWAITING_DEPARTURE;
    }
  }
  else
  {
    *active = latest;
    succession = RESIN_SUCCESSION_AWAITING_UNFOLLOW;
  }

  RESIN_STALKER_UNLOCK (self);

  if (succession == RESIN_SUCCESSION_AWAITING_DEPARTURE &&
      !resin_process_has_thread (ctx->thread_id))
  {
    succession = RESIN_SUCCESSION_NONE;
  }

  return succession;
}

static void
resin_stalker_infect (ResinThreadId thread_id,
                    ResinCpuContext * cpu_context,
                    gpointer user_data)
{
  ResinInfectContext * infect_context = (ResinInfectContext *) user_data;
  ResinStalker * self = infect_context->stalker;
  ResinExecCtx * ctx;
  guint8 * pc;
  const guint max_syscall_size = 2;
  ResinPageProtection prot;
  gpointer code_address;
  gconstpointer syscall;

  ctx = g_steal_pointer (&infect_context->exec_ctx);

  pc = GSIZE_TO_POINTER (RESIN_CPU_CONTEXT_XIP (cpu_context));

  ctx->current_block = resin_exec_ctx_obtain_block_for (ctx, pc, &code_address);

  if (resin_exec_ctx_maybe_unfollow (ctx, NULL))
  {
    infect_context->exec_ctx = ctx;
    return;
  }

  /*
   * In case the thread is blocked in a system call that the kernel restarts
   * by moving PC back after we have redirected it, we bring along the syscall
   * instruction so the call is restarted before we enter the infect body.
   */
  if (GPOINTER_TO_SIZE (pc) % self->page_size >= max_syscall_size ||
      (resin_memory_query_protection (pc - max_syscall_size, &prot) &&
       (prot & RESIN_PAGE_READ) != 0))
  {
    syscall = pc - max_syscall_size;
  }
  else
  {
    syscall = NULL;
  }

  resin_exec_ctx_write_infect_thunk (ctx, syscall, code_address);

  resin_event_sink_start (ctx->sink);
  ctx->sink_started = TRUE;

#ifdef HAVE_WINDOWS
  if (resin_is_probably_in_system_call (pc))
  {
    if (!resin_exec_ctx_deploy_breakpoint (ctx, cpu_context))
      infect_context->exec_ctx = ctx;

    return;
  }
#endif

  RESIN_CPU_CONTEXT_XIP (cpu_context) = ctx->infect_body;
}

static gpointer
resin_exec_ctx_write_infect_thunk (ResinExecCtx * ctx,
                                 gconstpointer syscall,
                                 gpointer code_address)
{
  ResinStalker * stalker = ctx->stalker;
  ResinX86Writer * cw;
  gpointer body;

  resin_spinlock_acquire (&ctx->store->code_lock);

  _resin_stalker_thaw (stalker, ctx->thunks, stalker->thunks_size);
  cw = &ctx->store->writers.code_writer;
  resin_x86_writer_reset (cw, ctx->infect_thunk);

  if (syscall != NULL)
    resin_x86_writer_put_bytes (cw, syscall, 2);

  body = resin_x86_writer_cur (cw);
  ctx->infect_body = RESIN_ADDRESS (body);
#ifdef RESIN_HAVE_SEGMENT_BASE_CELLS
  ctx->thunk_target = code_address;
  resin_exec_ctx_write_unattached_prolog (ctx, cw);
  resin_x86_writer_put_call_address_with_aligned_arguments (cw, RESIN_CALL_CAPI,
      RESIN_ADDRESS (resin_exec_ctx_attach_or_leave), 1,
      RESIN_ARG_ADDRESS, RESIN_ADDRESS (ctx));
  resin_exec_ctx_write_epilog (ctx, RESIN_PROLOG_MINIMAL,
      RESIN_STACK_SWITCH_TO_LITERAL_FRAME, cw);

  resin_x86_writer_put_jmp_near_ptr (cw, RESIN_ADDRESS (&ctx->thunk_target));
#else
  resin_exec_ctx_write_prolog (ctx, RESIN_PROLOG_MINIMAL,
      RESIN_STACK_SWITCH_TO_LITERAL_FRAME, cw);
  resin_x86_writer_put_call_address_with_aligned_arguments (cw, RESIN_CALL_CAPI,
      RESIN_ADDRESS (resin_stalker_attach_exec_ctx), 1,
      RESIN_ARG_ADDRESS, RESIN_ADDRESS (ctx));
  resin_exec_ctx_write_epilog (ctx, RESIN_PROLOG_MINIMAL,
      RESIN_STACK_SWITCH_TO_LITERAL_FRAME, cw);

  resin_x86_writer_put_jmp_address (cw, RESIN_ADDRESS (code_address));
#endif

  resin_x86_writer_flush (cw);
  _resin_stalker_freeze (stalker, cw->base, resin_x86_writer_offset (cw));

  _resin_code_store_unlock (ctx->store);

  return body;
}

static void
resin_exec_ctx_write_unattached_prolog (ResinExecCtx * ctx,
                                      ResinX86Writer * cw)
{
  const ResinAddress spill = RESIN_ADDRESS (&ctx->thunk_cells.spill);

  if (!resin_x86_writer_put_mov_near_ptr_reg (cw, spill, RESIN_X86_XAX))
    g_assert_not_reached ();
  resin_x86_writer_put_mov_reg_address (cw, RESIN_X86_XAX,
      RESIN_ADDRESS (ctx->frame));
  resin_x86_writer_put_mov_reg_ptr_reg (cw, RESIN_X86_XAX, RESIN_X86_XSP);
  resin_x86_writer_put_mov_reg_reg (cw, RESIN_X86_XSP, RESIN_X86_XAX);
  if (!resin_x86_writer_put_mov_reg_near_ptr (cw, RESIN_X86_XAX, spill))
    g_assert_not_reached ();

  resin_x86_writer_put_call_address (cw,
      RESIN_ADDRESS (ctx->store->helpers[RESIN_HELPER_PROLOG_MINIMAL]));
}

#ifdef RESIN_HAVE_SEGMENT_BASE_CELLS

static void
resin_exec_ctx_attach_or_leave (ResinExecCtx * ctx)
{
  if (resin_stalker_attach_exec_ctx (ctx))
    return;

  ctx->thunk_target = ctx->current_block->real_start;
  resin_exec_ctx_leave (ctx);
}

static void
resin_exec_ctx_leave (ResinExecCtx * ctx)
{
  g_atomic_int_set (&ctx->state, RESIN_EXEC_CTX_LEAVING);
}

#endif

#ifdef HAVE_WINDOWS

static gboolean
resin_is_probably_in_system_call (const guint8 * pc)
{
# if GLIB_SIZEOF_VOID_P == 8
  return pc[0] == 0xc3 && pc[-2] == 0x0f && pc[-1] == 0x05;
# else
  return ((pc[0] == 0xc2 || pc[0] == 0xc3) &&
          pc[-2] == 0xff && (pc[-1] & 0xf8) == 0xd0) ||
      _resin_windows_follows_wow64_transition_call (pc);
# endif
}

static gboolean
resin_exec_ctx_deploy_breakpoint (ResinExecCtx * ctx,
                                const ResinCpuContext * cpu_context)
{
  gboolean deployed = FALSE;
  HANDLE thread;

  thread = OpenThread (THREAD_QUERY_INFORMATION | THREAD_GET_CONTEXT |
      THREAD_SET_CONTEXT, FALSE, ctx->thread_id);
  if (thread != NULL)
  {
#ifdef _MSC_VER
    __declspec (align (64))
#endif
        CONTEXT tc
#ifndef _MSC_VER
          __attribute__ ((aligned (64)))
#endif
          = { 0, };

    tc.ContextFlags = CONTEXT_DEBUG_REGISTERS;
    if (GetThreadContext (thread, &tc))
    {
      ctx->previous_dr0 = tc.Dr0;
      ctx->previous_dr7 = tc.Dr7;

      tc.Dr0 = RESIN_CPU_CONTEXT_XIP (cpu_context);
      tc.Dr6 = 0;
      tc.Dr7 = 0x00000700;
      resin_enable_hardware_breakpoint (&tc.Dr7, 0);

      if (SetThreadContext (thread, &tc))
      {
        ctx->previous_pc = RESIN_CPU_CONTEXT_XIP (cpu_context);
        ctx->previous_sp = RESIN_CPU_CONTEXT_XSP (cpu_context);
        deployed = TRUE;
      }
    }

    CloseHandle (thread);
  }

  return deployed;
}

#endif

static void
resin_stalker_disinfect (ResinThreadId thread_id,
                       ResinCpuContext * cpu_context,
                       gpointer user_data)
{
  ResinDisinfectContext * disinfect_context = user_data;
  ResinExecCtx * ctx = disinfect_context->exec_ctx;
  gboolean infection_not_active_yet;

#ifdef HAVE_WINDOWS
  infection_not_active_yet = resin_exec_ctx_breakpoint_is_armed_for (ctx,
      RESIN_CPU_CONTEXT_XIP (cpu_context), RESIN_CPU_CONTEXT_XSP (cpu_context));
  if (infection_not_active_yet)
  {
    ResinExecCtx * stacked;
    HANDLE thread;

    stacked = resin_stalker_find_exec_ctx_stacked_on (ctx->stalker, ctx);
    if (stacked != NULL)
    {
      stacked->previous_dr0 = ctx->previous_dr0;
      stacked->previous_dr7 = ctx->previous_dr7;

      ctx->previous_pc = 0;
      ctx->previous_sp = 0;

      disinfect_context->success = TRUE;

      return;
    }

    thread = OpenThread (THREAD_QUERY_INFORMATION | THREAD_GET_CONTEXT |
        THREAD_SET_CONTEXT, FALSE, thread_id);
    if (thread != NULL)
    {
#ifdef _MSC_VER
      __declspec (align (64))
#endif
          CONTEXT tc
#ifndef _MSC_VER
            __attribute__ ((aligned (64)))
#endif
            = { 0, };

      tc.ContextFlags = CONTEXT_DEBUG_REGISTERS;
      if (GetThreadContext (thread, &tc) && !resin_breakpoint_has_fired (&tc))
      {
        tc.Dr0 = ctx->previous_dr0;
        tc.Dr7 = ctx->previous_dr7;

        ctx->previous_pc = 0;
        ctx->previous_sp = 0;

        disinfect_context->success = SetThreadContext (thread, &tc);
      }

      CloseHandle (thread);
    }
  }
#else
  infection_not_active_yet =
      RESIN_CPU_CONTEXT_XIP (cpu_context) == ctx->infect_body;
  if (infection_not_active_yet)
  {
    RESIN_CPU_CONTEXT_XIP (cpu_context) =
        GPOINTER_TO_SIZE (ctx->current_block->real_start);

    disinfect_context->success = TRUE;
  }
#endif
}

#ifdef HAVE_WINDOWS

static gboolean
resin_exec_ctx_breakpoint_is_armed_for (ResinExecCtx * ctx,
                                      ResinNativeRegisterValue pc,
                                      ResinNativeRegisterValue sp)
{
  return ctx->previous_pc == pc && ctx->previous_sp == sp;
}

static ResinExecCtx *
resin_stalker_find_exec_ctx_stacked_on (ResinStalker * self,
                                      ResinExecCtx * ctx)
{
  ResinExecCtx * stacked = NULL;
  GSList * cur;

  RESIN_STALKER_LOCK (self);

  for (cur = self->contexts; cur->data != ctx; cur = cur->next)
  {
    ResinExecCtx * candidate = cur->data;

    if (candidate->thread_id == ctx->thread_id &&
        resin_exec_ctx_breakpoint_is_armed_for (candidate, ctx->previous_pc,
            ctx->previous_sp))
    {
      stacked = candidate;
    }
  }

  RESIN_STALKER_UNLOCK (self);

  return stacked;
}

static gboolean
resin_breakpoint_has_fired (const CONTEXT * tc)
{
  return (tc->Dr6 & 1) != 0;
}

#endif

static void
resin_exec_ctx_request_departure (ResinExecCtx * ctx)
{
  if (ctx->thread_id != resin_process_get_current_thread_id ())
  {
    resin_process_modify_thread (ctx->thread_id,
        resin_exec_ctx_hold_imminent_departure, ctx,
        RESIN_MODIFY_THREAD_FLAGS_NONE);
  }

  _resin_code_store_request_summon (ctx->store);
}

static void
resin_exec_ctx_hold_imminent_departure (ResinThreadId thread_id,
                                      ResinCpuContext * cpu_context,
                                      gpointer user_data)
{
  ResinExecCtx * ctx = user_data;
  const guint8 * pc;

  pc = GSIZE_TO_POINTER (RESIN_CPU_CONTEXT_XIP (cpu_context));

  if (g_atomic_int_get (&ctx->state) != RESIN_EXEC_CTX_UNFOLLOW_PENDING ||
      !_resin_code_store_contains (ctx->store, pc) ||
      resin_is_next_to_system_call (pc) ||
      pc == ctx->departure_hold_pc)
  {
    return;
  }

  ctx->departure_hold_pc = pc;

  if (g_atomic_int_compare_and_exchange (&ctx->departure_held, FALSE, TRUE))
    _resin_code_store_hold_departure (ctx->store);
  else
    _resin_code_store_renew_departure_hold (ctx->store);
}

static gboolean
resin_is_next_to_system_call (const guint8 * pc)
{
  return resin_is_system_call (pc - 2) || resin_is_system_call (pc);
}

static gboolean
resin_is_system_call (const guint8 * code)
{
  switch ((code[0] << 8) | code[1])
  {
    case 0x0f05:
    case 0x0f34:
    case 0xcd80:
    case 0xcd2e:
      return TRUE;
    default:
      return FALSE;
  }
}

#ifdef _MSC_VER

RESIN_NOINLINE void
resin_stalker_activate (ResinStalker * self,
                      gconstpointer target)
{
  gpointer * ret_addr_ptr;

  ret_addr_ptr = RETURN_ADDRESS_POINTER_FROM_FIRST_ARGUMENT (self);

  _resin_stalker_do_activate (self, target, ret_addr_ptr);
}

RESIN_NOINLINE void
resin_stalker_deactivate (ResinStalker * self)
{
  gpointer * ret_addr_ptr;

  ret_addr_ptr = RETURN_ADDRESS_POINTER_FROM_FIRST_ARGUMENT (self);

  _resin_stalker_do_deactivate (self, ret_addr_ptr);
}

#endif

void
_resin_stalker_do_activate (ResinStalker * self,
                          gconstpointer target,
                          gpointer * ret_addr_ptr)
{
  guint8 * ret_addr = *ret_addr_ptr;
  ResinExecCtx * ctx;

  ctx = resin_stalker_get_exec_ctx ();
  if (ctx == NULL)
    return;

  ctx->unfollow_called_while_still_following = FALSE;
  ctx->activation_target = target;

  resin_spinlock_acquire (&ctx->store->code_lock);
  _resin_code_store_await_activation (ctx->store, ctx, target);
  _resin_code_store_unlock (ctx->store);

  if (!_resin_code_store_contains (ctx->store, ret_addr))
  {
    gpointer code_address;

    ctx->current_block =
        resin_exec_ctx_obtain_block_for (ctx, ret_addr, &code_address);

    if (resin_exec_ctx_maybe_unfollow (ctx, ret_addr))
    {
      g_atomic_int_set (&ctx->state, RESIN_EXEC_CTX_DEPARTED);
      return;
    }

    *ret_addr_ptr = code_address;
  }
}

void
_resin_stalker_do_deactivate (ResinStalker * self,
                            gpointer * ret_addr_ptr)
{
  ResinExecCtx * ctx;

  ctx = resin_stalker_get_exec_ctx ();
  if (ctx == NULL)
    return;

  ctx->unfollow_called_while_still_following = TRUE;
  resin_exec_ctx_complete_activation (ctx);

  if (_resin_code_store_contains (ctx->store, *ret_addr_ptr))
  {
    ctx->pending_calls--;

    *ret_addr_ptr = resin_exec_ctx_resolve_excluded_call_return (ctx,
        *ret_addr_ptr);
  }
}

static void
resin_stalker_maybe_deactivate (ResinStalker * self,
                              ResinActivation * activation)
{
  ResinExecCtx * ctx;

  ctx = resin_stalker_get_exec_ctx ();
  activation->ctx = ctx;

  if (ctx != NULL && ctx->pending_calls == 0)
  {
    activation->pending = TRUE;
    activation->target = ctx->activation_target;

    resin_stalker_deactivate (self);
  }
  else
  {
    activation->pending = FALSE;
    activation->target = NULL;
  }
}

static void
resin_stalker_maybe_reactivate (ResinStalker * self,
                              ResinActivation * activation)
{
  if (activation->pending)
    resin_stalker_activate (self, activation->target);
}

void
resin_stalker_set_observer (ResinStalker * self,
                          ResinStalkerObserver * observer)
{
  ResinExecCtx * ctx;

  ctx = resin_stalker_get_exec_ctx ();
  g_assert (ctx != NULL);

  if (observer != NULL)
    g_object_ref (observer);
  if (ctx->observer != NULL)
    g_object_unref (ctx->observer);
  ctx->observer = observer;

  resin_exec_ctx_withhold_branch_targets (ctx);
}

void
resin_stalker_prefetch (ResinStalker * self,
                      gconstpointer address,
                      gint recycle_count)
{
  ResinExecCtx * ctx;
  ResinExecBlock * block;
  gpointer code_address;

  ctx = resin_stalker_get_exec_ctx ();
  g_assert (ctx != NULL);

  block = resin_exec_ctx_obtain_block_for (ctx, (gpointer) address,
      &code_address);

  resin_spinlock_acquire (&ctx->store->code_lock);
  block->recycle_count = recycle_count;
  _resin_code_store_unlock (ctx->store);
}

void
resin_stalker_prefetch_backpatch (ResinStalker * self,
                                const ResinBackpatch * backpatch)
{
  ResinExecCtx * ctx;
  ResinExecBlock * block_to, * block_from;
  gpointer code_address_to, code_address_from;
  gpointer from_insn = backpatch->from_insn;

  ctx = resin_stalker_get_exec_ctx ();
  g_assert (ctx != NULL);

  if (backpatch->type == RESIN_BACKPATCH_EXCLUDED_CALL)
  {
    block_from = resin_exec_ctx_obtain_block_for (ctx, backpatch->from,
        &code_address_from);

    resin_spinlock_acquire (&ctx->store->code_lock);
    block_from->recycle_count = self->trust_threshold;
    _resin_code_store_unlock (ctx->store);

    resin_exec_ctx_prepare_excluded_call_return (ctx, from_insn);
    resin_exec_block_backpatch_excluded_call (block_from, ctx,
        resin_exec_ctx_obtain_excluded_call_entry (ctx, backpatch->to),
        from_insn);
    return;
  }

  block_to = resin_exec_ctx_obtain_block_for (ctx, backpatch->to,
      &code_address_to);
  block_from = resin_exec_ctx_obtain_block_for (ctx, backpatch->from,
      &code_address_from);

  resin_spinlock_acquire (&ctx->store->code_lock);
  block_to->recycle_count = self->trust_threshold;
  block_from->recycle_count = self->trust_threshold;
  _resin_code_store_unlock (ctx->store);

  switch (backpatch->type)
  {
    case RESIN_BACKPATCH_CALL:
    {
      const ResinBackpatchCall * call = &backpatch->call;
      resin_exec_block_backpatch_call (block_to, ctx, block_from, from_insn,
          call->code_offset, call->opened_prolog, call->ret_real_address,
          call->ret_code_offset);
      break;
    }
    case RESIN_BACKPATCH_JMP:
    {
      const ResinBackpatchJmp * jmp = &backpatch->jmp;
      resin_exec_block_backpatch_jmp (block_to, ctx, block_from, from_insn,
          jmp->id, jmp->code_offset, jmp->opened_prolog);
      break;
    }
    case RESIN_BACKPATCH_INLINE_CACHE:
    {
      resin_exec_block_backpatch_inline_cache (block_to, ctx, block_from,
          from_insn);
      break;
    }
    case RESIN_BACKPATCH_JUMP_TARGET:
    {
      resin_exec_block_backpatch_jump_target (block_to, ctx, block_from,
          from_insn);
      break;
    }
    case RESIN_BACKPATCH_CALL_TARGET:
    {
      resin_exec_block_backpatch_call_target (block_to, ctx, block_from,
          from_insn);
      break;
    }
    default:
      g_assert_not_reached ();
      break;
  }
}

void
resin_stalker_recompile (ResinStalker * self,
                       gconstpointer address)
{
  ResinExecCtx * ctx;
  ResinExecBlock * block;

  ctx = resin_stalker_get_exec_ctx ();
  g_assert (ctx != NULL);

  block = _resin_code_store_lookup_block (ctx->store, address);
  if (block == NULL)
    return;

  resin_exec_ctx_recompile_block (ctx, block);
}

gpointer
resin_stalker_backpatch_get_from (const ResinBackpatch * backpatch)
{
  return backpatch->from;
}

gpointer
resin_stalker_backpatch_get_to (const ResinBackpatch * backpatch)
{
  return backpatch->to;
}

gboolean
_resin_stalker_backpatch_links_blocks (const ResinBackpatch * backpatch)
{
  return backpatch->type == RESIN_BACKPATCH_CALL ||
      backpatch->type == RESIN_BACKPATCH_JMP;
}

void
resin_stalker_invalidate (ResinStalker * self,
                        gconstpointer address)
{
  ResinActivation activation;

  resin_stalker_maybe_deactivate (self, &activation);
  if (activation.ctx == NULL)
    return;

  resin_stalker_do_invalidate (activation.ctx, address, &activation);

  resin_stalker_maybe_reactivate (self, &activation);
}

void
resin_stalker_invalidate_for_thread (ResinStalker * self,
                                   ResinThreadId thread_id,
                                   gconstpointer address)
{
  ResinActivation activation;
  ResinExecCtx * ctx;

  resin_stalker_maybe_deactivate (self, &activation);

  ctx = resin_stalker_find_exec_ctx_by_thread_id (self, thread_id);
  if (ctx != NULL)
    resin_stalker_do_invalidate (ctx, address, &activation);

  resin_stalker_maybe_reactivate (self, &activation);
}

static void
resin_stalker_invalidate_for_all_threads (ResinStalker * self,
                                        gconstpointer address,
                                        ResinActivation * activation)
{
  GSList * contexts, * cur;
  GHashTable * visited_stores;

  RESIN_STALKER_LOCK (self);
  contexts = g_slist_copy (self->contexts);
  RESIN_STALKER_UNLOCK (self);

  visited_stores = g_hash_table_new (NULL, NULL);

  for (cur = contexts; cur != NULL; cur = cur->next)
  {
    ResinExecCtx * ctx = cur->data;

    if (g_hash_table_add (visited_stores, ctx->store))
      resin_stalker_do_invalidate (ctx, address, activation);
  }

  g_hash_table_unref (visited_stores);
  g_slist_free (contexts);
}

static void
resin_stalker_do_invalidate (ResinExecCtx * ctx,
                           gconstpointer address,
                           ResinActivation * activation)
{
  ResinCodeStore * store = ctx->store;
  ResinExecBlock * block;
  ResinExecBlock * image_block;

  resin_spinlock_acquire (&store->code_lock);

  block = _resin_address_map_lookup (&store->mappings, address);
  if (block != NULL)
    resin_stalker_invalidate_block (ctx, block, activation);
  _resin_code_store_forget_detached_block (store, address);

  image_block = _resin_code_store_lookup_image_block (store, address);
  if (image_block != NULL && image_block != block)
    resin_stalker_invalidate_block (ctx, image_block, activation);

  _resin_code_store_unlock (store);
}

static void
resin_stalker_invalidate_block (ResinExecCtx * ctx,
                              ResinExecBlock * block,
                              ResinActivation * activation)
{
  if (_resin_code_store_is_shareable (ctx->store) || ctx == activation->ctx)
  {
    _resin_exec_block_invalidate (block);
  }
  else if (g_atomic_int_get (&ctx->state) < RESIN_EXEC_CTX_DESTROY_PENDING)
  {
    resin_process_modify_thread (ctx->thread_id,
        resin_stalker_invalidate_block_owned_by_thread, block,
        RESIN_MODIFY_THREAD_FLAGS_NONE);
  }
}

static void
resin_stalker_invalidate_block_owned_by_thread (ResinThreadId thread_id,
                                              ResinCpuContext * cpu_context,
                                              gpointer user_data)
{
  ResinExecBlock * block = user_data;

  _resin_exec_block_invalidate (block);
}

ResinProbeId
resin_stalker_add_call_probe (ResinStalker * self,
                            gpointer target_address,
                            ResinCallProbeCallback callback,
                            gpointer data,
                            GDestroyNotify notify)
{
  ResinActivation activation;
  ResinCallProbe * probe;
  GPtrArray * probes;
  gboolean is_first_for_target;

  resin_stalker_maybe_deactivate (self, &activation);

  target_address = resin_strip_code_pointer (target_address);
  is_first_for_target = FALSE;

  probe = g_slice_new (ResinCallProbe);
  probe->ref_count = 1;
  probe->id = g_atomic_int_add (&self->last_probe_id, 1) + 1;
  probe->callback = callback;
  probe->user_data = data;
  probe->user_notify = notify;

  resin_spinlock_acquire (&self->probe_lock);

  g_hash_table_insert (self->probe_target_by_id, GSIZE_TO_POINTER (probe->id),
      target_address);

  probes = g_hash_table_lookup (self->probe_array_by_address, target_address);
  if (probes == NULL)
  {
    probes =
        g_ptr_array_new_with_free_func ((GDestroyNotify) resin_call_probe_unref);
    g_hash_table_insert (self->probe_array_by_address, target_address, probes);

    is_first_for_target = TRUE;
  }

  g_ptr_array_add (probes, probe);

  self->any_probes_attached = TRUE;

  resin_spinlock_release (&self->probe_lock);

  if (is_first_for_target)
    resin_stalker_invalidate_for_all_threads (self, target_address, &activation);

  resin_stalker_maybe_reactivate (self, &activation);

  return probe->id;
}

void
resin_stalker_remove_call_probe (ResinStalker * self,
                               ResinProbeId id)
{
  ResinActivation activation;
  gpointer target_address;
  gboolean is_last_for_target;

  resin_stalker_maybe_deactivate (self, &activation);

  resin_spinlock_acquire (&self->probe_lock);

  target_address =
      g_hash_table_lookup (self->probe_target_by_id, GSIZE_TO_POINTER (id));
  is_last_for_target = FALSE;

  if (target_address != NULL)
  {
    GPtrArray * probes;
    gint match_index = -1;
    guint i;

    g_hash_table_remove (self->probe_target_by_id, GSIZE_TO_POINTER (id));

    probes = g_hash_table_lookup (self->probe_array_by_address, target_address);
    g_assert (probes != NULL);

    for (i = 0; i != probes->len; i++)
    {
      ResinCallProbe * probe = g_ptr_array_index (probes, i);
      if (probe->id == id)
      {
        match_index = i;
        break;
      }
    }
    g_assert (match_index != -1);

    g_ptr_array_remove_index (probes, match_index);

    if (probes->len == 0)
    {
      g_hash_table_remove (self->probe_array_by_address, target_address);

      is_last_for_target = TRUE;
    }

    self->any_probes_attached =
        g_hash_table_size (self->probe_array_by_address) != 0;
  }

  resin_spinlock_release (&self->probe_lock);

  if (is_last_for_target)
    resin_stalker_invalidate_for_all_threads (self, target_address, &activation);

  resin_stalker_maybe_reactivate (self, &activation);
}

static void
resin_call_probe_finalize (ResinCallProbe * probe)
{
  if (probe->user_notify != NULL)
    probe->user_notify (probe->user_data);
}

static ResinCallProbe *
resin_call_probe_ref (ResinCallProbe * probe)
{
  g_atomic_int_inc (&probe->ref_count);

  return probe;
}

static void
resin_call_probe_unref (ResinCallProbe * probe)
{
  if (g_atomic_int_dec_and_test (&probe->ref_count))
  {
    resin_call_probe_finalize (probe);
  }
}

gboolean
_resin_stalker_run_on_thread (ResinStalker * self,
                            ResinThreadId thread_id,
                            ResinStalkerRunOnThreadFunc func,
                            gpointer data)
{
  ResinExecCtx * ctx;
  gint64 started;
  guint attempts;

  ctx = resin_stalker_create_exec_ctx (self, thread_id,
      RESIN_EXEC_CTX_FOR_RUN_ON_THREAD, NULL, NULL);
  resin_exec_ctx_write_run_thunk (ctx, func, data);

  started = g_get_monotonic_time ();
  attempts = 0;
  do
  {
    ResinRunHijack hijack;
    gboolean modified;

    resin_run_hijack_init (&hijack, ctx);
    modified = resin_process_modify_thread (thread_id,
        resin_exec_ctx_hijack_for_run, &hijack, RESIN_MODIFY_THREAD_FLAGS_NONE);
    resin_run_hijack_release_holds (&hijack);

    if (!modified)
      break;

    if (hijack.outcome == RESIN_RUN_HIJACKED)
      return TRUE;

    _resin_stalker_back_off_run_retry (started);
  }
  while (!_resin_stalker_run_retry_has_expired (started, ++attempts));

  resin_stalker_destroy_exec_ctx (self, ctx);

  return FALSE;
}

static void
resin_exec_ctx_write_run_thunk (ResinExecCtx * ctx,
                              ResinStalkerRunOnThreadFunc func,
                              gpointer data)
{
  ResinStalker * stalker = ctx->stalker;
  ResinX86Writer cw;
  gconstpointer body;

  _resin_stalker_thaw (stalker, ctx->thunks, stalker->thunks_size);
  resin_x86_writer_init (&cw, ctx->infect_thunk);
  body = cw.code + 1;

#ifdef HAVE_LINUX
  /*
   * In case the thread is in a Linux system call we prefix with a couple of
   * NOPs so that when we restart, we don't re-attempt the syscall. We will
   * drop ourselves back to the syscall once we are done.
   */
  resin_x86_writer_put_nop_padding (&cw, MAX (sizeof (resin_int80_code),
      sizeof (resin_syscall_code)));
#else
  resin_exec_ctx_write_run_restart (ctx, cw.code + 2, body, &cw);
#endif

  ctx->infect_body = RESIN_ADDRESS (resin_x86_writer_cur (&cw));
  resin_exec_ctx_write_unattached_prolog (ctx, &cw);

  resin_x86_writer_put_label (&cw, body);
  resin_x86_writer_put_call_address_with_aligned_arguments (&cw, RESIN_CALL_CAPI,
      RESIN_ADDRESS (func), 2,
      RESIN_ARG_ADDRESS, RESIN_ADDRESS (&ctx->interrupted_context),
      RESIN_ARG_ADDRESS, RESIN_ADDRESS (data));
  resin_x86_writer_put_call_address_with_aligned_arguments (&cw, RESIN_CALL_CAPI,
#ifdef RESIN_HAVE_SEGMENT_BASE_CELLS
      RESIN_ADDRESS (resin_exec_ctx_leave), 1,
#else
      RESIN_ADDRESS (resin_exec_ctx_retire_run), 1,
#endif
      RESIN_ARG_ADDRESS, RESIN_ADDRESS (ctx));
  resin_exec_ctx_write_epilog (ctx, RESIN_PROLOG_MINIMAL,
      RESIN_STACK_SWITCH_TO_LITERAL_FRAME, &cw);

  resin_x86_writer_put_jmp_near_ptr (&cw, RESIN_ADDRESS (&ctx->departure_target));

  resin_x86_writer_flush (&cw);
  _resin_stalker_freeze (stalker, cw.base, resin_x86_writer_offset (&cw));
  resin_x86_writer_clear (&cw);
}

#ifndef HAVE_LINUX

static void
resin_exec_ctx_write_run_restart (ResinExecCtx * ctx,
                                gconstpointer restart,
                                gconstpointer body,
                                ResinX86Writer * cw)
{
  resin_x86_writer_put_label (cw, restart);
  resin_exec_ctx_write_unattached_prolog (ctx, cw);
  resin_x86_writer_put_call_address_with_aligned_arguments (cw, RESIN_CALL_CAPI,
      RESIN_ADDRESS (resin_exec_ctx_rewind_run), 1,
      RESIN_ARG_ADDRESS, RESIN_ADDRESS (ctx));
  resin_x86_writer_put_jmp_near_label (cw, body);

  resin_x86_writer_put_jmp_short_label (cw, restart);
}

static void
resin_exec_ctx_rewind_run (ResinExecCtx * ctx)
{
  ctx->departure_target =
      (guint8 *) ctx->departure_target - RESIN_SYSTEM_CALL_RESTART_SIZE;
}

#endif

static void
resin_run_hijack_init (ResinRunHijack * hijack,
                     ResinExecCtx * ctx)
{
  ResinStalker * stalker = ctx->stalker;
  GSList * cur;

  hijack->ctx = ctx;
  hijack->follow_ctx = NULL;
  hijack->outcome = RESIN_RUN_BUSY;

  RESIN_STALKER_LOCK (stalker);

  for (cur = stalker->contexts; cur != NULL; cur = cur->next)
  {
    ResinExecCtx * other = cur->data;
    gint state;

    if (other->thread_id != ctx->thread_id ||
        other->purpose != RESIN_EXEC_CTX_FOR_FOLLOW)
    {
      continue;
    }

    state = g_atomic_int_get (&other->state);
    if (state != RESIN_EXEC_CTX_ACTIVE && state != RESIN_EXEC_CTX_UNFOLLOW_PENDING)
      continue;

    other->run_holds++;
    hijack->follow_ctx = other;
    break;
  }

  RESIN_STALKER_UNLOCK (stalker);
}

static void
resin_run_hijack_release_holds (ResinRunHijack * hijack)
{
  ResinExecCtx * follow_ctx = hijack->follow_ctx;
  ResinStalker * stalker = hijack->ctx->stalker;

  if (follow_ctx == NULL)
    return;

  RESIN_STALKER_LOCK (stalker);
  follow_ctx->run_holds--;
  RESIN_STALKER_UNLOCK (stalker);
}

static void
resin_exec_ctx_hijack_for_run (ResinThreadId thread_id,
                             ResinCpuContext * cpu_context,
                             gpointer user_data)
{
  ResinRunHijack * hijack = user_data;
  ResinExecCtx * ctx = hijack->ctx;
  guint8 * pc;

  pc = GSIZE_TO_POINTER (RESIN_CPU_CONTEXT_XIP (cpu_context));

  if (resin_run_hijack_is_busy (hijack, pc,
      GSIZE_TO_POINTER (RESIN_CPU_CONTEXT_XSP (cpu_context))))
    return;

  hijack->outcome = RESIN_RUN_HIJACKED;

  ctx->interrupted_context = *cpu_context;
#ifdef HAVE_LINUX
  ctx->departure_target = resin_is_restarting_system_call (cpu_context)
      ? pc - RESIN_SYSTEM_CALL_RESTART_SIZE
      : pc;
#else
  ctx->departure_target = pc;
#endif

#if defined (HAVE_WINDOWS) && GLIB_SIZEOF_VOID_P == 4
  if (resin_is_probably_in_system_call (pc) &&
      resin_exec_ctx_deploy_breakpoint (ctx, cpu_context))
  {
    return;
  }
#endif

  RESIN_CPU_CONTEXT_XIP (cpu_context) = ctx->infect_body;
}

static gboolean
resin_run_hijack_is_busy (ResinRunHijack * hijack,
                        gconstpointer pc,
                        gconstpointer sp)
{
  ResinExecCtx * follow_ctx = hijack->follow_ctx;

  return follow_ctx != NULL &&
      resin_is_within (follow_ctx->stack_base, RESIN_STALKER_STACK_SIZE, sp) &&
      !_resin_code_store_contains (follow_ctx->store, pc) &&
      !resin_is_within (follow_ctx->thunks, follow_ctx->stalker->thunks_size,
          pc);
}

static gboolean
resin_is_within (gconstpointer base,
               gsize size,
               gconstpointer address)
{
  return (const guint8 *) address >= (const guint8 *) base &&
      (const guint8 *) address < (const guint8 *) base + size;
}

#ifdef HAVE_LINUX

static gboolean
resin_is_restarting_system_call (const ResinCpuContext * cpu_context)
{
  switch ((gssize) RESIN_CPU_CONTEXT_XAX (cpu_context))
  {
    case -RESIN_ERESTARTSYS:
    case -RESIN_ERESTARTNOINTR:
    case -RESIN_ERESTARTNOHAND:
    case -RESIN_ERESTART_RESTARTBLOCK:
      return TRUE;
    default:
      return FALSE;
  }
}

#endif

#ifndef RESIN_HAVE_SEGMENT_BASE_CELLS

static void
resin_exec_ctx_retire_run (ResinExecCtx * ctx)
{
  resin_exec_ctx_retire (ctx, ctx->departure_target);
}

#endif

static ResinExecCtx *
resin_stalker_create_exec_ctx (ResinStalker * self,
                             ResinThreadId thread_id,
                             ResinExecCtxPurpose purpose,
                             ResinStalkerTransformer * transformer,
                             ResinEventSink * sink)
{
  ResinExecCtx * ctx = resin_exec_ctx_new (self, thread_id, transformer, sink);

  ctx->purpose = purpose;

  RESIN_STALKER_LOCK (self);
  self->contexts = g_slist_prepend (self->contexts, ctx);
  RESIN_STALKER_UNLOCK (self);

  return ctx;
}

static void
resin_stalker_destroy_exec_ctx (ResinStalker * self,
                              ResinExecCtx * ctx)
{
  GSList * entry;

  RESIN_STALKER_LOCK (self);
  entry = g_slist_find (self->contexts, ctx);
  if (entry != NULL)
    self->contexts = g_slist_delete_link (self->contexts, entry);
  RESIN_STALKER_UNLOCK (self);

  /* Racy due to garbage-collection. */
  if (entry == NULL)
    return;

  resin_stalker_destroy_unlinked_exec_ctx (self, ctx);
}

static void
resin_stalker_destroy_unlinked_exec_ctx (ResinStalker * self,
                                       ResinExecCtx * ctx)
{
  gpointer current_frame;

  resin_stalker_await_run_holds (self, ctx);

  resin_exec_ctx_release_departure_hold (ctx);

  current_frame = _resin_exec_ctx_slot_get_value (&_resin_stalker_exec_ctx_slot,
      RESIN_EXEC_CTX_CELL_FRAME);
  if (current_frame == ctx->frame)
    resin_stalker_detach_exec_ctx ();

  resin_exec_ctx_dispose (ctx);

  if (ctx->sink_started)
  {
    resin_event_sink_stop (ctx->sink);

    ctx->sink_started = FALSE;
  }

  resin_exec_ctx_free (ctx);
}

static void
resin_stalker_await_run_holds (ResinStalker * self,
                             ResinExecCtx * ctx)
{
  gboolean held;

  while (TRUE)
  {
    RESIN_STALKER_LOCK (self);
    held = ctx->run_holds != 0;
    RESIN_STALKER_UNLOCK (self);

    if (!held)
      break;

    g_usleep (G_USEC_PER_SEC / 1000);
  }
}

static gboolean
resin_stalker_attach_exec_ctx (ResinExecCtx * ctx)
{
#ifdef RESIN_HAVE_SEGMENT_BASE_CELLS
  if (!_resin_exec_ctx_slot_attach (&_resin_stalker_exec_ctx_slot))
    return FALSE;
#endif

  _resin_exec_ctx_slot_set_value (&_resin_stalker_exec_ctx_slot,
      RESIN_EXEC_CTX_CELL_FRAME, ctx->frame);

  return TRUE;
}

static void
resin_stalker_detach_exec_ctx (void)
{
  _resin_exec_ctx_slot_set_value (&_resin_stalker_exec_ctx_slot,
      RESIN_EXEC_CTX_CELL_FRAME, NULL);
}

static ResinExecCtx *
resin_stalker_get_exec_ctx (void)
{
  gpointer * frame;

  frame = _resin_exec_ctx_slot_get_value (&_resin_stalker_exec_ctx_slot,
      RESIN_EXEC_CTX_CELL_FRAME);
  if (frame == NULL)
    return NULL;

  return frame[1];
}

#if defined (HAVE_GLIBC) || \
    (defined (HAVE_FREEBSD) && !defined (HAVE_PROSPERO))
const guint8 *
_resin_stalker_get_thread_pointer (void)
{
  const guint8 * thread_pointer;

# if GLIB_SIZEOF_VOID_P == 8
  asm ("movq %%fs:0, %0" : "=r" (thread_pointer));
# else
  asm ("movl %%gs:0, %0" : "=r" (thread_pointer));
# endif

  return thread_pointer;
}
#endif

#if defined (RESIN_HAVE_THREAD_AGNOSTIC_CODE) && defined (G_OS_NONE)
const gchar *
_resin_stalker_explain_unusable_thread_cell (const ResinThreadCellLayout * layout)
{
  const gint64 offset =
      (gint64) layout->thread_pointer_bias + layout->value_offset;
  guint64 address;

  if (_resin_thread_exit_impl == NULL)
  {
    return "no thread exit routine was provided through "
        "resin_barebone_query_thread_exit_routine()";
  }

  switch (layout->anchor)
  {
    case RESIN_BAREBONE_THREAD_ANCHOR_X86_FS:
    case RESIN_BAREBONE_THREAD_ANCHOR_X86_GS:
      if (layout->anchor_clear_bits != 0)
      {
        return "x86 cannot clear bits from a segment base, as the code "
            "never reads it";
      }
      break;
    case RESIN_BAREBONE_THREAD_ANCHOR_ADDRESS:
      address = (layout->anchor_value & ~layout->anchor_clear_bits) +
          (guint64) offset;
# if GLIB_SIZEOF_VOID_P == 8
      if ((gint64) address != (gint32) address)
      {
        return "the thread words are not within the lowest or the highest "
            "2 GiB, which x86_64 code cannot address without a register";
      }
# else
      if (address > G_MAXUINT32)
        return "the thread words are beyond 4 GiB";
# endif
      break;
    default:
      return "x86 can only find the thread words through FS, GS or a fixed "
          "address";
  }

  if (layout->n_hops != 0)
  {
    return "x86 can only find the thread words without hops, as FS, GS or a "
        "fixed address must lead straight to them";
  }

  return NULL;
}
#elif defined (RESIN_HAVE_THREAD_AGNOSTIC_CODE)
gboolean
_resin_stalker_can_use_thread_cell (const ResinThreadCellLayout * layout)
{
  gint64 offset = (gint64) layout->thread_pointer_bias + layout->value_offset;

  return _resin_thread_exit_impl != NULL &&
      offset >= G_MININT32 && offset <= G_MAXINT32;
}
#endif

gpointer
_resin_stalker_toggle_thread_cell_mask (gpointer value)
{
#if GLIB_SIZEOF_VOID_P == 8
  return GSIZE_TO_POINTER (GUINT64_SWAP_LE_BE (GPOINTER_TO_SIZE (value)));
#else
  return GSIZE_TO_POINTER (GUINT32_SWAP_LE_BE (GPOINTER_TO_SIZE (value)));
#endif
}

gboolean
resin_stalker_get_current_stack_range (ResinStalker * self,
                                     gpointer * base,
                                     gpointer * top,
                                     gpointer * suspended_sp)
{
  ResinExecCtx * ctx;
  volatile guint8 marker = 0;
  gsize here;

  if (g_type_class_peek (RESIN_TYPE_STALKER) == NULL)
    return FALSE;

  here = GPOINTER_TO_SIZE (&marker);

  ctx = resin_stalker_get_exec_ctx ();
  if (ctx == NULL && self != NULL)
  {
    ctx = resin_stalker_find_exec_ctx_by_stack_address (self,
        resin_process_get_current_thread_id (), here);
  }
  if (ctx == NULL)
    return FALSE;

  if (here < GPOINTER_TO_SIZE (ctx->stack_base) ||
      here >= GPOINTER_TO_SIZE (ctx->stack_top))
    return FALSE;

  *base = ctx->stack_base;
  *top = ctx->stack_top;
  *suspended_sp = *ctx->frame;

  return TRUE;
}

static ResinExecCtx *
resin_stalker_find_exec_ctx_by_thread_id (ResinStalker * self,
                                        ResinThreadId thread_id)
{
  ResinExecCtx * ctx = NULL;
  GSList * cur;

  RESIN_STALKER_LOCK (self);

  for (cur = self->contexts; cur != NULL; cur = cur->next)
  {
    ResinExecCtx * candidate = cur->data;

    if (candidate->thread_id == thread_id &&
        candidate->purpose == RESIN_EXEC_CTX_FOR_FOLLOW &&
        g_atomic_int_get (&candidate->state) < RESIN_EXEC_CTX_DESTROY_PENDING)
    {
      ctx = candidate;
      break;
    }
  }

  RESIN_STALKER_UNLOCK (self);

  return ctx;
}

static ResinExecCtx *
resin_stalker_find_exec_ctx_by_stack_address (ResinStalker * self,
                                            ResinThreadId thread_id,
                                            gsize address)
{
  ResinExecCtx * ctx = NULL;
  GSList * cur;

  RESIN_STALKER_LOCK (self);

  for (cur = self->contexts; cur != NULL; cur = cur->next)
  {
    ResinExecCtx * candidate = cur->data;

    if (candidate->thread_id == thread_id &&
        address >= GPOINTER_TO_SIZE (candidate->stack_base) &&
        address < GPOINTER_TO_SIZE (candidate->stack_top))
    {
      ctx = candidate;
      break;
    }
  }

  RESIN_STALKER_UNLOCK (self);

  return ctx;
}

void
_resin_stalker_enumerate_code (ResinStalker * self,
                             ResinThreadId thread_id,
                             ResinFoundRangeFunc func,
                             gpointer user_data)
{
  ResinCodeStore * store;
  GArray * snapshots;
  ResinExecBlock * block;

  store = resin_stalker_find_exec_ctx_by_thread_id (self, thread_id)->store;

  resin_spinlock_acquire (&store->code_lock);

  snapshots = g_array_new (FALSE, FALSE, sizeof (ResinMemoryRange));
  for (block = store->block_list; block != NULL; block = block->next)
  {
    ResinMemoryRange snapshot;

    snapshot.base_address =
        RESIN_ADDRESS (_resin_exec_block_get_snapshot_start (block));
    snapshot.size = block->capacity - block->code_size;
    g_array_append_val (snapshots, snapshot);
  }
  g_array_sort (snapshots, resin_compare_memory_ranges);

  if (resin_slab_list_enumerate (&store->code_slab->slab, snapshots, func,
      user_data))
  {
    g_array_set_size (snapshots, 0);
    resin_slab_list_enumerate (&store->slow_slab->slab, snapshots, func,
        user_data);
  }

  g_array_free (snapshots, TRUE);

  resin_spinlock_release (&store->code_lock);
}

void
_resin_stalker_enumerate_exec_ctx_memory (ResinStalker * self,
                                        ResinThreadId thread_id,
                                        ResinFoundRangeFunc func,
                                        gpointer user_data)
{
  ResinExecCtx * ctx;
  ResinMemoryRange ranges[3];
  guint i;

  ctx = resin_stalker_find_exec_ctx_by_thread_id (self, thread_id);

  ranges[0].base_address = RESIN_ADDRESS (ctx);
  ranges[0].size = self->thunks_offset + self->thunks_size;

  ranges[1].base_address = RESIN_ADDRESS (ctx->store->scratch_slab);
  ranges[1].size = self->scratch_slab_size;

  ranges[2].base_address = RESIN_ADDRESS (ctx->stack_base);
  ranges[2].size = RESIN_STALKER_STACK_SIZE;

  for (i = 0; i != G_N_ELEMENTS (ranges); i++)
  {
    ResinRangeDetails details;

    details.range = &ranges[i];
    details.protection = RESIN_PAGE_RW;
    details.file = NULL;

    if (!func (&details, user_data))
      return;
  }
}

void
_resin_stalker_route_entry (ResinStalker * self,
                          ResinThreadId thread_id,
                          gconstpointer address,
                          gconstpointer target)
{
  ResinCodeStore * store;
  ResinExecBlock * block, * target_block;

  store = resin_stalker_find_exec_ctx_by_thread_id (self, thread_id)->store;

  resin_spinlock_acquire (&store->code_lock);

  block = _resin_code_store_lookup_block (store, address);
  target_block = _resin_code_store_lookup_block (store, target);
  _resin_exec_block_route_entry (block, (target_block != block)
      ? _resin_exec_block_get_body (target_block)
      : NULL, RESIN_FIELD_WRITE_PATCH, NULL);

  resin_spinlock_release (&store->code_lock);
}

void
_resin_stalker_set_code_range_size (ResinStalker * self,
                                  gsize size)
{
  self->shared_code_range_size = size;
  self->private_code_range_size = size;
}

void
_resin_stalker_set_jump_reach (gsize reach)
{
  resin_jump_reach = reach;
}

void
_resin_stalker_set_entry_reach (ResinStalker * self,
                              gsize reach)
{
  self->entry_reach = reach;
}

void
_resin_stalker_force_embedded_cells (ResinStalker * self)
{
  self->uses_thread_cells = FALSE;
}

void
_resin_stalker_force_slotted_code (ResinStalker * self)
{
  self->forces_slotted_code = TRUE;
}

guint
_resin_stalker_count_code_ranges (ResinStalker * self,
                                ResinThreadId thread_id)
{
  guint n;
  ResinStoreRange * range;

  n = 0;
  for (range = resin_stalker_find_exec_ctx_by_thread_id (self, thread_id)
        ->store->range;
      range != NULL;
      range = range->next)
  {
    n++;
  }

  return n;
}

guint
_resin_stalker_get_entry_gate_visits (ResinStalker * self)
{
  return g_atomic_int_get (&self->entry_gate_visits);
}

guint
_resin_stalker_get_current_entry_gate_visits (void)
{
  return resin_stalker_get_exec_ctx ()->entry_gate_visits;
}

guint
_resin_stalker_get_current_branch_target_index_bits (void)
{
  return resin_stalker_get_exec_ctx ()->store->branch_target_index_bits;
}

void
_resin_stalker_enumerate_current_cache_spans (ResinFoundStalkerCacheSpanFunc func,
                                            gpointer user_data)
{
  _resin_code_store_enumerate_image_spans (resin_stalker_get_exec_ctx ()->store,
      func, user_data);
}

gboolean
_resin_stalker_is_holding_departures (ResinStalker * self)
{
  gboolean holding = FALSE;
  GSList * cur;

  RESIN_STALKER_LOCK (self);

  for (cur = self->contexts; cur != NULL && !holding; cur = cur->next)
  {
    ResinExecCtx * ctx = cur->data;

    holding = _resin_code_store_is_holding_departures (ctx->store);
  }

  RESIN_STALKER_UNLOCK (self);

  return holding;
}

guint
_resin_stalker_get_pending_calls (ResinStalker * self,
                                ResinThreadId thread_id)
{
  guint pending_calls = 0;
  GSList * cur;

  RESIN_STALKER_LOCK (self);

  for (cur = self->contexts; cur != NULL; cur = cur->next)
  {
    ResinExecCtx * ctx = cur->data;

    if (ctx->thread_id == thread_id &&
        ctx->purpose == RESIN_EXEC_CTX_FOR_FOLLOW)
    {
      pending_calls = ctx->pending_calls;
      break;
    }
  }

  RESIN_STALKER_UNLOCK (self);

  return pending_calls;
}

void
_resin_stalker_acquire_code_lock (ResinStalker * self,
                                ResinThreadId thread_id)
{
  resin_spinlock_acquire (
      &resin_stalker_find_exec_ctx_by_thread_id (self, thread_id)->store
          ->code_lock);
}

void
_resin_stalker_release_code_lock (ResinStalker * self,
                                ResinThreadId thread_id)
{
  _resin_code_store_unlock (
      resin_stalker_find_exec_ctx_by_thread_id (self, thread_id)->store);
}

gboolean
_resin_stalker_generated_code_is_thread_agnostic (void)
{
  return _resin_stalker_exec_ctx_slot.has_layout;
}

gboolean
_resin_stalker_can_cache_generated_code (GError ** error)
{
#if GLIB_SIZEOF_VOID_P == 8 && defined (G_OS_NONE)
  return _resin_exec_ctx_slot_check_layout (&_resin_stalker_exec_ctx_slot, error);
#elif GLIB_SIZEOF_VOID_P == 8
  return TRUE;
#else
  g_set_error (error, RESIN_ERROR, RESIN_ERROR_NOT_SUPPORTED,
      "Stalker's code cache is not supported on 32-bit x86");
  return FALSE;
#endif
}

static gint
resin_compare_memory_ranges (gconstpointer a,
                           gconstpointer b)
{
  const ResinMemoryRange * ra = a;
  const ResinMemoryRange * rb = b;

  if (ra->base_address < rb->base_address)
    return -1;
  if (ra->base_address > rb->base_address)
    return 1;
  return 0;
}

static gboolean
resin_slab_list_enumerate (ResinSlab * slab,
                         GArray * holes,
                         ResinFoundRangeFunc func,
                         gpointer user_data)
{
  for (; slab != NULL; slab = slab->next)
  {
    ResinAddress cursor, end;
    guint i;

    cursor = RESIN_ADDRESS (slab->data);
    end = RESIN_ADDRESS (_resin_slab_cursor (slab));

    for (i = 0; i != holes->len; i++)
    {
      const ResinMemoryRange * hole =
          &g_array_index (holes, ResinMemoryRange, i);

      if (hole->base_address < cursor || hole->base_address >= end)
        continue;

      if (!resin_emit_code_range (cursor, hole->base_address, func, user_data))
        return FALSE;
      cursor = hole->base_address + hole->size;
    }

    if (!resin_emit_code_range (cursor, end, func, user_data))
      return FALSE;
  }

  return TRUE;
}

static gboolean
resin_emit_code_range (ResinAddress start,
                     ResinAddress end,
                     ResinFoundRangeFunc func,
                     gpointer user_data)
{
  ResinMemoryRange range;
  ResinRangeDetails details;

  if (start >= end)
    return TRUE;

  range.base_address = start;
  range.size = end - start;

  details.range = &range;
  details.protection = RESIN_PAGE_RX;
  details.file = NULL;

  return func (&details, user_data);
}

static ResinAddress
resin_stalker_translate_unwind_pc (ResinUnwindPcTranslator * translator,
                                 ResinAddress code_address)
{
#ifdef HAVE_LINUX
  ResinExecCtx * ctx;

  ctx = resin_stalker_get_exec_ctx ();
  if (ctx == NULL)
    return 0;

  return RESIN_ADDRESS (resin_exec_ctx_resolve_excluded_call_return (ctx,
      GSIZE_TO_POINTER (code_address)));
#else
  return 0;
#endif
}

static gboolean
resin_stalker_install_unwind_resume_context (
    ResinUnwindPcTranslator * translator,
    gpointer unwind_context,
    ResinAddress real_resume_ip)
{
#ifdef HAVE_LINUX
  ResinExecCtx * ctx;
  gpointer resume_ip;

  ctx = resin_stalker_get_exec_ctx ();
  if (ctx == NULL)
    return FALSE;

  resume_ip = resin_exec_ctx_switch_block (ctx, NULL,
      GSIZE_TO_POINTER (real_resume_ip), NULL);
  _Unwind_SetIP ((struct _Unwind_Context *) unwind_context,
      GPOINTER_TO_SIZE (resume_ip));

  ctx->pending_calls--;

  return TRUE;
#else
  return FALSE;
#endif
}

gsize
_resin_stalker_snapshot_space_needed_for (ResinStalker * self,
                                        gsize real_size)
{
  return (self->trust_threshold != 0) ? real_size : 0;
}

gsize
_resin_stalker_get_ic_entry_size (ResinStalker * self)
{
  return self->ic_entries * sizeof (ResinIcEntry *);
}

void
_resin_stalker_compute_pool_geometry (ResinStalker * self,
                                    const ResinCodeStoreKey * key,
                                    ResinPoolGeometry * geometry)
{
  if (resin_stalker_should_slot_code (self, key))
  {
    geometry->initial_size =
        RESIN_ALIGN_SIZE (RESIN_SLOTTED_POOL_SLAB_SIZE_INITIAL, self->page_size);
    geometry->dynamic_size =
        RESIN_ALIGN_SIZE (RESIN_STALKER_POOL_SLAB_SIZE_DYNAMIC, self->page_size);
    geometry->block_reserve = RESIN_STALKER_BLOCK_WORST_CASE_POOL_CAPACITY;
  }
  else
  {
    geometry->initial_size =
        RESIN_ALIGN_SIZE (RESIN_POOL_SLAB_SIZE, self->page_size);
    geometry->dynamic_size = geometry->initial_size;
    geometry->block_reserve = 0;
  }
}

static gboolean
resin_stalker_should_slot_code (ResinStalker * self,
                              const ResinCodeStoreKey * key)
{
#if GLIB_SIZEOF_VOID_P == 8
  if (self->code_write_mode == RESIN_CODE_WRITE_WHILE_THAWED)
    return FALSE;

  if (self->forces_slotted_code)
    return TRUE;

  return key->cache != NULL && key->cache_key != NULL;
#else
  return FALSE;
#endif
}

static gpointer
resin_stalker_obtain_departure_gate (ResinStalker * self)
{
  static gsize gonce_value;

  if (g_once_init_enter (&gonce_value))
  {
    resin_departure_gate = resin_stalker_create_departure_gate (self);

    _resin_register_destructor (resin_stalker_deinit_departure_gate);

    g_once_init_leave (&gonce_value, TRUE);
  }

  return resin_departure_gate;
}

static gpointer
resin_stalker_create_departure_gate (ResinStalker * self)
{
  gpointer gate;
  ResinX86Writer cw;

  gate = resin_memory_allocate (NULL, self->page_size, self->page_size,
      (self->code_write_mode == RESIN_CODE_WRITE_IN_PLACE)
          ? RESIN_PAGE_RWX
          : RESIN_PAGE_RW);

  resin_x86_writer_init (&cw, gate);

  resin_x86_writer_put_xchg_reg_reg_ptr (&cw, RESIN_X86_XAX, RESIN_X86_XSP);
  resin_x86_writer_put_mov_reg_ptr_u32 (&cw, RESIN_X86_XAX, RESIN_EXEC_CTX_DEPARTED);
  resin_x86_writer_put_pop_reg (&cw, RESIN_X86_XAX);
  resin_x86_writer_put_ret_imm (&cw, RESIN_RED_ZONE_SIZE);

  if (_resin_stalker_exec_ctx_slot.has_layout)
  {
    resin_cell_departure_gate = resin_x86_writer_cur (&cw);
    resin_x86_writer_put_mov_reg_ptr_u32 (&cw, RESIN_X86_XAX,
        RESIN_EXEC_CTX_DEPARTED);
    resin_write_mov_reg_thread_ptr (&cw, RESIN_X86_XAX,
        resin_thread_cell_layout (&_resin_stalker_exec_ctx_slot,
            RESIN_EXEC_CTX_CELL_SPILL));
    resin_write_jmp_thread_ptr (&cw,
        resin_thread_cell_layout (&_resin_stalker_exec_ctx_slot,
            RESIN_EXEC_CTX_CELL_USER_DATA_SAVE));
  }

  resin_x86_writer_flush (&cw);
  _resin_stalker_freeze (self, cw.base, resin_x86_writer_offset (&cw));
  resin_x86_writer_clear (&cw);

  return gate;
}

static void
resin_stalker_deinit_departure_gate (void)
{
  resin_memory_free (resin_departure_gate, resin_query_page_size ());
}

void
_resin_stalker_thaw (ResinStalker * self,
                   gpointer code,
                   gsize size)
{
  if (size == 0)
    return;

  if (self->code_write_mode == RESIN_CODE_WRITE_WHILE_THAWED)
    resin_mprotect (code, size, RESIN_PAGE_RW);
}

void
_resin_stalker_freeze (ResinStalker * self,
                     gpointer code,
                     gsize size)
{
  if (size == 0)
  {
    if (self->code_write_mode == RESIN_CODE_WRITE_WHILE_THAWED)
    {
      guint page_offset = GPOINTER_TO_SIZE (code) & (self->page_size - 1);
      if (page_offset != 0)
      {
        resin_memory_mark_code ((guint8 *) code - page_offset,
            self->page_size - page_offset);
      }
    }

    return;
  }

  if (self->code_write_mode == RESIN_CODE_WRITE_WHILE_THAWED)
    resin_memory_mark_code (code, size);

  resin_clear_cache (code, size);
}

void
_resin_stalker_seal_code (ResinStalker * self,
                        gpointer code,
                        gsize size)
{
}

gssize
_resin_stalker_alias_code (ResinStalker * self,
                         gpointer code,
                         gsize size)
{
  return 0;
}

void
_resin_stalker_unalias_code (gpointer code,
                           gsize size,
                           gssize writable_delta)
{
}

gpointer
_resin_stalker_resolve_indirect_jump (gconstpointer code)
{
  return resin_x86_reader_try_get_indirect_jump_target (code);
}

void
_resin_code_store_writers_init (ResinCodeStoreWriters * self,
                              ResinStalker * stalker,
                              const ResinCodeStoreKey * key)
{
  resin_x86_writer_init (&self->code_writer, NULL);
  resin_x86_writer_init (&self->slow_writer, NULL);
  resin_x86_relocator_init (&self->relocator, NULL, &self->code_writer);
}

void
_resin_code_store_writers_clear (ResinCodeStoreWriters * self)
{
  resin_x86_relocator_clear (&self->relocator);
  resin_x86_writer_clear (&self->slow_writer);
  resin_x86_writer_clear (&self->code_writer);
}

static void
resin_reset_store_writer (ResinX86Writer * cw,
                        ResinCodeStore * store,
                        ResinDataSlab * pool,
                        gpointer code)
{
  ResinCodeStoreWriters * writers = &store->writers;
  ResinStoreRange * range;

  resin_x86_writer_reset (cw, code);

  if (!resin_code_store_uses_slots (store))
    return;

  for (range = store->range;
      !_resin_store_range_contains_code (range, pool);
      range = range->next)
  {
  }

  writers->range = range;
  writers->pool = pool;
  writers->pool_scope = pool->slab.offset;

  cw->addressing = RESIN_X86_ADDRESSING_SLOTTED;
  cw->slot_func = resin_take_pool_slot;
  cw->slot_data = writers;
}

static gboolean
resin_code_store_uses_slots (ResinCodeStore * store)
{
  return store->block_pool_reserve != 0;
}

static ResinAddress
resin_take_pool_slot (ResinX86Writer * cw,
                    ResinAddress value,
                    gpointer user_data)
{
  ResinCodeStoreWriters * writers = user_data;
  ResinSlab * slab = &writers->pool->slab;
  guint64 * slot, * end;

  if (_resin_store_range_contains_code (writers->range,
        GSIZE_TO_POINTER (value)) &&
      _resin_stalker_can_jump (cw->pc + 1, value))
  {
    return 0;
  }

  end = _resin_slab_cursor (slab);
  for (slot = (guint64 *) (slab->data + writers->pool_scope);
      slot != end;
      slot++)
  {
    if (*slot == value)
      return RESIN_ADDRESS (slot);
  }

  slot = _resin_slab_reserve (slab, sizeof (guint64));
  *slot = value;
  resin_log_reference (cw, RESIN_X86_REFERENCE_ADDRESS, RESIN_ADDRESS (slot),
      sizeof (guint64), value);

  return RESIN_ADDRESS (slot);
}

static gpointer
resin_reserve_pool_data (ResinCodeStore * store,
                       gsize size)
{
  ResinCodeStoreWriters * writers = &store->writers;
  ResinSlab * slab = &writers->pool->slab;
  gpointer data;

  data = _resin_slab_reserve (slab, RESIN_ALIGN_SIZE (size, sizeof (guint64)));
  writers->pool_scope = slab->offset;

  return data;
}

static ResinExecCtx *
resin_exec_ctx_new (ResinStalker * stalker,
                  ResinThreadId thread_id,
                  ResinStalkerTransformer * transformer,
                  ResinEventSink * sink)
{
  ResinExecCtx * ctx;
  ResinCodeStoreKey key;

  ctx = resin_memory_allocate (NULL, stalker->ctx_size, stalker->page_size,
      (stalker->code_write_mode == RESIN_CODE_WRITE_IN_PLACE)
          ? RESIN_PAGE_RWX
          : RESIN_PAGE_RW);

  ctx->state = RESIN_EXEC_CTX_ACTIVE;
  ctx->mode = RESIN_EXEC_CTX_NORMAL;

  ctx->stalker = g_object_ref (stalker);
  ctx->thread_id = thread_id;

  ctx->stack_base = resin_memory_allocate (NULL, RESIN_STALKER_STACK_SIZE,
      stalker->page_size, RESIN_PAGE_RW);
  ctx->stack_top = (guint8 *) ctx->stack_base + RESIN_STALKER_STACK_SIZE;
  ctx->frame = (gpointer *) ((guint8 *) ctx->stack_top - RESIN_FRAME_SIZE);
  ctx->frame[1] = ctx;

  if (sink != NULL)
    ctx->sink = g_object_ref (sink);
  else
    ctx->sink = resin_event_sink_make_default ();

  ctx->sink_mask = resin_event_sink_query_mask (ctx->sink);
  ctx->sink_process_impl = RESIN_EVENT_SINK_GET_IFACE (ctx->sink)->process;

  ctx->observer = NULL;

  ctx->continue_excluded_call_impl = resin_exec_ctx_continue_excluded_call;
  ctx->return_from_excluded_call_impl = resin_exec_ctx_return_from_excluded_call;

  ctx->thunks = (guint8 *) ctx + stalker->thunks_offset;

  _resin_code_store_key_init (&key, stalker, transformer, ctx->sink_mask,
      thread_id);
  ctx->transformer = g_object_ref (key.transformer);
  ctx->user_data = key.user_data;
  _resin_code_store_join (stalker, ctx, &key);
  ctx->excluded_call_returns = ctx->store->excluded_call_returns;
  resin_exec_ctx_select_branch_targets (ctx);

  resin_exec_ctx_write_departure_thunk (ctx);

  ctx->depth = (gint *) ((guint8 *) ctx->frame + RESIN_FRAME_DEPTH_OFFSET);
  *ctx->depth = 0;

#ifdef HAVE_LINUX
  /*
   * We need to build an array of ranges in which the .plt.got and .plt.sec
   * sections of the loaded modules reside to allow us to treat tail calls into
   * them as excluded calls (even though they use a JMP instruction). However,
   * calling into the dynamic loader or even just allocating data on the heap is
   * dangerous when actually stalking a target since we could cause the target
   * to re-enter a section of code which is not designed to be. We will
   * therefore build up our picture of the memory map when Stalker is first
   * instantiated to avoid this potential problem. Should the memory map change
   * afterwards (e.g. another library is loaded) then we will not notice and
   * tail calls into the .plt.got and .plt.sec will not be optimized. However,
   * the application should continue to function as expected.
   */
  resin_exec_ctx_get_plt_got_ranges ();
#endif

  return ctx;
}

static void
resin_exec_ctx_write_departure_thunk (ResinExecCtx * ctx)
{
  ResinStalker * stalker = ctx->stalker;
  ResinCodeStore * store = ctx->store;
  ResinX86Writer * cw = &store->writers.code_writer;
  gpointer state_location;
  gconstpointer state_location_slot;

  resin_spinlock_acquire (&store->code_lock);

  _resin_stalker_thaw (stalker, ctx->thunks, stalker->thunks_size);
  resin_x86_writer_reset (cw, ctx->thunks);

  state_location = (gpointer) &ctx->state;
  state_location_slot = resin_x86_writer_cur (cw);
  resin_x86_writer_put_bytes (cw, (const guint8 *) &state_location,
      sizeof (state_location));

  ctx->departure_thunk = resin_x86_writer_cur (cw);
  if (stalker->uses_thread_cells)
  {
    resin_stalker_obtain_departure_gate (stalker);

    resin_write_mov_thread_ptr_reg (cw,
        resin_thread_cell_layout (ctx->store->ctx_slot,
            RESIN_EXEC_CTX_CELL_SPILL), RESIN_X86_XAX);
    if (!resin_x86_writer_put_mov_reg_near_ptr (cw, RESIN_X86_XAX,
        RESIN_ADDRESS (&ctx->departure_target)))
    {
      g_assert_not_reached ();
    }
    resin_write_mov_thread_ptr_reg (cw,
        resin_thread_cell_layout (ctx->store->ctx_slot,
            RESIN_EXEC_CTX_CELL_USER_DATA_SAVE),
        RESIN_X86_XAX);
    resin_x86_writer_put_mov_reg_address (cw, RESIN_X86_XAX,
        RESIN_ADDRESS (state_location));
    resin_x86_writer_put_jmp_address (cw,
        RESIN_ADDRESS (resin_cell_departure_gate));
  }
  else
  {
    resin_x86_writer_put_lea_reg_reg_offset (cw, RESIN_X86_XSP, RESIN_X86_XSP,
        -RESIN_RED_ZONE_SIZE);
    resin_x86_writer_put_push_near_ptr (cw,
        RESIN_ADDRESS (&ctx->departure_target));
    resin_x86_writer_put_push_near_ptr (cw, RESIN_ADDRESS (state_location_slot));
    resin_x86_writer_put_jmp_address (cw,
        RESIN_ADDRESS (resin_stalker_obtain_departure_gate (stalker)));
  }

  ctx->infect_thunk = resin_x86_writer_cur (cw);

  resin_x86_writer_flush (cw);
  _resin_stalker_freeze (stalker, cw->base, resin_x86_writer_offset (cw));

  _resin_code_store_unlock (store);
}

static void
resin_exec_ctx_free (ResinExecCtx * ctx)
{
  ResinStalker * stalker = ctx->stalker;

  g_object_unref (ctx->transformer);
  g_object_unref (ctx->sink);
  g_clear_object (&ctx->observer);

  resin_memory_free (ctx->stack_base, RESIN_STALKER_STACK_SIZE);

  resin_memory_free (ctx, stalker->ctx_size);

  g_object_unref (stalker);
}

static void
resin_exec_ctx_select_branch_targets (ResinExecCtx * ctx)
{
  ResinIcEntry ** targets;

  targets = resin_exec_ctx_consults_switch_callback (ctx)
      ? resin_no_branch_targets
      : ctx->store->branch_targets;

  ctx->jump_targets = targets;
  ctx->call_targets = targets + 1;
  ctx->branch_targets_pending = FALSE;
}

static gboolean
resin_exec_ctx_consults_switch_callback (ResinExecCtx * ctx)
{
  return ctx->observer != NULL &&
      RESIN_STALKER_OBSERVER_GET_IFACE (ctx->observer)->switch_callback != NULL;
}

static void
resin_exec_ctx_withhold_branch_targets (ResinExecCtx * ctx)
{
  ctx->jump_targets = resin_no_branch_targets;
  ctx->call_targets = resin_no_branch_targets + 1;
  ctx->branch_targets_pending = TRUE;
}

static gboolean
resin_exec_ctx_uses_branch_targets (ResinExecCtx * ctx)
{
  return ctx->jump_targets != resin_no_branch_targets;
}

static void
resin_exec_ctx_dispose (ResinExecCtx * ctx)
{
  resin_exec_ctx_complete_activation (ctx);

  _resin_code_store_leave (ctx->stalker, ctx);
}

static void
resin_exec_ctx_complete_activation (ResinExecCtx * ctx)
{
  ResinCodeStore * store = ctx->store;

  resin_spinlock_acquire (&store->code_lock);
  ctx->activation_target = NULL;
  _resin_code_store_forget_activation (store, ctx);
  _resin_code_store_unlock (store);
}

static gboolean
resin_exec_ctx_maybe_unfollow (ResinExecCtx * ctx,
                             gpointer resume_at)
{
  if (g_atomic_int_get (&ctx->state) != RESIN_EXEC_CTX_UNFOLLOW_PENDING)
    return FALSE;

  if (ctx->pending_calls > 0)
    return FALSE;

  resin_exec_ctx_unfollow (ctx, resume_at);

  return TRUE;
}

static void
resin_exec_ctx_unfollow (ResinExecCtx * ctx,
                       gpointer resume_at)
{
  resin_stalker_detach_exec_ctx ();

  resin_exec_ctx_retire (ctx, resume_at);
}

static void
resin_exec_ctx_retire (ResinExecCtx * ctx,
                     gpointer resume_at)
{
  ResinExecCtx * successor;

  ctx->current_block = NULL;

  successor = resin_exec_ctx_close_succession (ctx);
  ctx->departure_target = (successor != NULL)
      ? resin_exec_ctx_take_over (successor, ctx, resume_at)
      : resume_at;
  ctx->resume_at = ctx->departure_thunk;

  resin_exec_ctx_release_departure_hold (ctx);

  g_atomic_int_set (&ctx->state, RESIN_EXEC_CTX_DESTROY_PENDING);
}

static ResinExecCtx *
resin_exec_ctx_close_succession (ResinExecCtx * ctx)
{
  return g_atomic_pointer_exchange (&ctx->successor, ctx);
}

static gpointer
resin_exec_ctx_take_over (ResinExecCtx * ctx,
                        ResinExecCtx * predecessor,
                        gpointer real_address)
{
  gpointer code_address;

  if (real_address == NULL)
  {
    resin_exec_ctx_retire_unentered (ctx);
    return NULL;
  }

  if (real_address == _resin_thread_exit_impl)
  {
    resin_exec_ctx_retire (ctx, real_address);
    return ctx->resume_at;
  }

  ctx->current_block = resin_exec_ctx_obtain_block_for (ctx, real_address,
      &code_address);

  if (resin_exec_ctx_maybe_unfollow (ctx, real_address))
    return ctx->resume_at;

  resin_event_sink_start (ctx->sink);
  ctx->sink_started = TRUE;

  return resin_exec_ctx_write_infect_thunk (ctx, NULL, code_address);
}

static void
resin_exec_ctx_retire_unentered (ResinExecCtx * ctx)
{
  resin_exec_ctx_retire (ctx, NULL);
  g_atomic_int_set (&ctx->state, RESIN_EXEC_CTX_DEPARTED);
}

static void
resin_exec_ctx_release_departure_hold (ResinExecCtx * ctx)
{
  if (g_atomic_int_compare_and_exchange (&ctx->departure_held, TRUE, FALSE))
    _resin_code_store_release_departure (ctx->store);
}

static gboolean
resin_exec_ctx_has_executed (ResinExecCtx * ctx)
{
  return ctx->resume_at != NULL;
}

static gboolean
resin_exec_ctx_may_now_backpatch (ResinExecCtx * ctx,
                                ResinExecBlock * target_block)
{
  const ResinExecBlockFlags unlinkable_flags =
      RESIN_EXEC_BLOCK_ACTIVATION_TARGET | RESIN_EXEC_BLOCK_DETACHED;

  if (g_atomic_int_get (&ctx->state) != RESIN_EXEC_CTX_ACTIVE)
    return FALSE;

  if ((g_atomic_int_get (&target_block->flags) & unlinkable_flags) != 0)
    return FALSE;

  if (g_atomic_int_get (&target_block->recycle_count) <
      ctx->stalker->trust_threshold)
  {
    return FALSE;
  }

  return TRUE;
}

#define RESIN_ENTRYGATE(name) \
    resin_exec_ctx_replace_current_block_from_##name
#define RESIN_DEFINE_ENTRYGATE(name) \
    static gpointer \
    RESIN_ENTRYGATE (name) ( \
        ResinExecCtx * ctx, \
        ResinExecBlock * block, \
        gpointer start_address, \
        gpointer from_insn) \
    { \
      ctx->entry_gate_visits++; \
      \
      if (ctx->observer != NULL) \
        resin_stalker_observer_increment_##name (ctx->observer); \
      \
      return resin_exec_ctx_switch_block (ctx, block, start_address, from_insn); \
    }

#define RESIN_DEFINE_INDIRECT_CALL_ENTRYGATE(name) \
    static gpointer \
    RESIN_ENTRYGATE (name) ( \
        ResinExecCtx * ctx, \
        ResinExecBlock * block, \
        gpointer start_address, \
        gpointer from_insn) \
    { \
      if (resin_exec_ctx_is_excluding_call (ctx, start_address)) \
      { \
        return resin_exec_ctx_enter_excluded_call (ctx, block, start_address, \
            from_insn); \
      } \
      \
      ctx->entry_gate_visits++; \
      \
      if (ctx->observer != NULL) \
        resin_stalker_observer_increment_##name (ctx->observer); \
      \
      return resin_exec_ctx_switch_block (ctx, block, start_address, from_insn); \
    }

RESIN_DEFINE_ENTRYGATE (call_imm)
RESIN_DEFINE_INDIRECT_CALL_ENTRYGATE (call_reg)
RESIN_DEFINE_INDIRECT_CALL_ENTRYGATE (call_mem)
RESIN_DEFINE_ENTRYGATE (excluded_call_imm)
RESIN_DEFINE_ENTRYGATE (excluded_call_reg)
RESIN_DEFINE_ENTRYGATE (ret_slow_path)

RESIN_DEFINE_ENTRYGATE (jmp_imm)
RESIN_DEFINE_ENTRYGATE (jmp_mem)
RESIN_DEFINE_ENTRYGATE (jmp_reg)

RESIN_DEFINE_ENTRYGATE (jmp_cond_imm)
RESIN_DEFINE_ENTRYGATE (jmp_cond_mem)
RESIN_DEFINE_ENTRYGATE (jmp_cond_reg)
RESIN_DEFINE_ENTRYGATE (jmp_cond_jcxz)

RESIN_DEFINE_ENTRYGATE (jmp_continuation)

#ifdef RESIN_HAVE_SYSENTER_VIRTUALIZATION
RESIN_DEFINE_ENTRYGATE (sysenter_slow_path)
#endif

static gboolean
resin_exec_ctx_is_excluding_call (ResinExecCtx * ctx,
                                gconstpointer target)
{
  return ctx->activation_target == NULL &&
      _resin_code_store_is_excluding_call (ctx->store, target);
}

static gpointer
resin_exec_ctx_enter_excluded_call (ResinExecCtx * ctx,
                                  ResinExecBlock * block,
                                  gpointer target,
                                  gpointer from_insn)
{
  ResinIcEntry * entry;

  ctx->entry_gate_visits++;

  entry = resin_exec_ctx_obtain_excluded_call_entry (ctx, target);
  resin_exec_ctx_prepare_excluded_call_return (ctx, from_insn);

  resin_exec_block_backpatch_excluded_call (block, ctx, entry, from_insn);

  ctx->current_block = NULL;
  ctx->resume_at = entry->code_start;

  return ctx->resume_at;
}

static ResinIcEntry *
resin_exec_ctx_obtain_excluded_call_entry (ResinExecCtx * ctx,
                                         gpointer target)
{
  ResinCodeStore * store = ctx->store;
  ResinIcEntry * entry;

  resin_spinlock_acquire (&store->code_lock);

  entry = _resin_address_map_lookup (&store->excluded_call_targets, target);
  if (entry == NULL)
  {
    _resin_code_store_maybe_create_new_code_slabs (store, ctx);
    _resin_code_store_maybe_create_new_data_slab (store);

    entry = _resin_slab_reserve (&store->data_slab->slab, sizeof (ResinIcEntry));
    entry->real_start = target;
    entry->code_start = resin_exec_ctx_write_excluded_call_stub (ctx, target);

    _resin_address_map_insert (&store->excluded_call_targets, target, entry);
  }

  _resin_code_store_unlock (store);

  return entry;
}

static gpointer
resin_exec_ctx_write_excluded_call_stub (ResinExecCtx * ctx,
                                       gpointer target)
{
  ResinCodeStore * store = ctx->store;
  ResinSlab * slab = &store->code_slab->slab;
  ResinX86Writer * cw = &store->writers.code_writer;
  gpointer stub;
  gsize size;

  stub = _resin_slab_cursor (slab);
  _resin_stalker_thaw (ctx->stalker, stub, _resin_slab_available (slab));

  resin_reset_store_writer (cw, store, store->code_slab->pool, stub);
  resin_exec_ctx_write_prolog (ctx, RESIN_PROLOG_IC, RESIN_STACK_SWITCH, cw);
  resin_x86_writer_put_mov_reg_address (cw, RESIN_X86_XAX, RESIN_ADDRESS (target));
  resin_x86_writer_put_jmp_address (cw,
      RESIN_ADDRESS (store->helpers[RESIN_HELPER_EXCLUDED_CALL]));
  resin_x86_writer_flush (cw);
  size = resin_x86_writer_offset (cw);

  _resin_stalker_freeze (ctx->stalker, stub, size);
  _resin_slab_reserve (slab, size);

  return stub;
}

static void
resin_exec_ctx_prepare_excluded_call_return (ResinExecCtx * ctx,
                                           gconstpointer from_insn)
{
  resin_exec_ctx_obtain_excluded_call_return (ctx,
      (guint8 *) from_insn + resin_x86_reader_insn_length ((guint8 *) from_insn));
}

static void
resin_exec_ctx_continue_excluded_call (ResinExecCtx * ctx,
                                     gpointer * return_slot)
{
  ctx->entry_gate_visits++;

  *return_slot = resin_exec_ctx_obtain_excluded_call_return (ctx, *return_slot);
}

static gpointer
resin_exec_ctx_obtain_excluded_call_return (ResinExecCtx * ctx,
                                          gpointer real_address)
{
  ResinCodeStore * store = ctx->store;
  ResinExcludedCallReturn ** bucket;
  ResinExcludedCallReturn * entry;

  bucket = &store->excluded_call_returns[GPOINTER_TO_SIZE (real_address) &
      (((gsize) 1 << RESIN_STALKER_EXCLUDED_CALL_RETURN_INDEX_BITS) - 1)];

  resin_spinlock_acquire (&store->code_lock);

  for (entry = *bucket;
      entry != NULL && entry->real_address != real_address;
      entry = entry->next)
  {
  }

  if (entry == NULL)
  {
    _resin_code_store_maybe_create_new_code_slabs (store, ctx);
    _resin_code_store_maybe_create_new_data_slab (store);

    entry = _resin_slab_reserve (&store->data_slab->slab,
        sizeof (ResinExcludedCallReturn));
    entry->real_address = real_address;
    entry->continuation =
        resin_exec_ctx_write_excluded_call_return_stub (ctx, real_address);
    entry->next = *bucket;

    _resin_address_map_insert (&store->excluded_calls, entry->continuation,
        real_address);

    g_atomic_pointer_set (bucket, entry);
  }

  _resin_code_store_unlock (store);

  return entry->continuation;
}

static gpointer
resin_exec_ctx_write_excluded_call_return_stub (ResinExecCtx * ctx,
                                              gpointer real_address)
{
  ResinCodeStore * store = ctx->store;
  ResinSlab * slab = &store->code_slab->slab;
  ResinX86Writer * cw = &store->writers.code_writer;
  gpointer stub;
  gsize size;

  stub = _resin_slab_cursor (slab);
  _resin_stalker_thaw (ctx->stalker, stub, _resin_slab_available (slab));

  resin_reset_store_writer (cw, store, store->code_slab->pool, stub);
  resin_exec_ctx_write_prolog (ctx, RESIN_PROLOG_IC, RESIN_STACK_SWITCH, cw);
  resin_x86_writer_put_mov_reg_address (cw, RESIN_X86_XAX,
      RESIN_ADDRESS (real_address));
  resin_x86_writer_put_jmp_address (cw,
      RESIN_ADDRESS (store->helpers[RESIN_HELPER_EXCLUDED_CALL_CONTINUATION]));
  resin_x86_writer_flush (cw);
  size = resin_x86_writer_offset (cw);

  _resin_stalker_freeze (ctx->stalker, stub, size);
  _resin_slab_reserve (slab, size);

  return stub;
}

static gpointer
resin_exec_ctx_resolve_excluded_call_return (ResinExecCtx * ctx,
                                           gconstpointer continuation)
{
  ResinCodeStore * store = ctx->store;
  gpointer real_address;

  resin_spinlock_acquire (&store->code_lock);
  real_address = _resin_address_map_lookup (&store->excluded_calls,
      continuation);
  _resin_code_store_unlock (store);

  return real_address;
}

static void
resin_exec_ctx_return_from_excluded_call (ResinExecCtx * ctx)
{
  RESIN_ENTRYGATE (excluded_call_reg) (ctx, NULL, ctx->resume_at, NULL);

  resin_exec_block_backpatch_jump_target (ctx->current_block, ctx, NULL, NULL);
}

static gpointer
resin_exec_ctx_switch_block (ResinExecCtx * ctx,
                           ResinExecBlock * block,
                           gpointer start_address,
                           gpointer from_insn)
{
  gpointer * target;

  if (ctx->branch_targets_pending)
    resin_exec_ctx_select_branch_targets (ctx);

  if (ctx->observer != NULL)
    resin_stalker_observer_increment_total (ctx->observer);

  if (start_address == resin_stalker_unfollow_me ||
      start_address == resin_stalker_deactivate)
  {
    ctx->unfollow_called_while_still_following = TRUE;
    ctx->current_block = NULL;
    ctx->resume_at = start_address;
  }
  else if (start_address == _resin_thread_exit_impl)
  {
    resin_exec_ctx_unfollow (ctx, start_address);
  }
  else if (resin_exec_ctx_maybe_unfollow (ctx, start_address))
  {
  }
  else if (_resin_code_store_contains (ctx->store, start_address))
  {
    ctx->resume_at = start_address;
    ctx->current_block = NULL;
  }
  else
  {
    const gboolean reached_activation_target =
        start_address == ctx->activation_target;

    if (reached_activation_target)
      resin_exec_ctx_complete_activation (ctx);

    ctx->current_block = resin_exec_ctx_obtain_block_for (ctx, start_address,
        &ctx->resume_at);

    if (reached_activation_target)
    {
      _resin_exec_block_add_flags (ctx->current_block,
          RESIN_EXEC_BLOCK_ACTIVATION_TARGET);
    }

    resin_exec_ctx_maybe_unfollow (ctx, start_address);
  }

  /*
   * When we fetch a block to be executed, before we make use of the
   * code_address, we first call-back to the observer to allow the user to make
   * any modifications to it. We also pass the user the instruction which was
   * executed immediately before the transition as well as the real address of
   * the target for the branch which resulted in this transition.
   *
   * The user can observe or modify the code being written to a given
   * instrumented address by making use of a transformer. This callback gives
   * the user the ability to modify control-flow rather than just the
   * instructions being executed.
   *
   * It should be noted that as well as making an instantaneous change to the
   * control flow, in the event that backpatching is enabled, this will result
   * in any backpatches being modified accordingly. It is therefore expected
   * that if the user is making use of backpatching that any callback should
   * provide a consistent result when called multiple times with the same
   * inputs.
   */
  target = (g_atomic_int_get (&ctx->state) == RESIN_EXEC_CTX_DESTROY_PENDING)
      ? &ctx->departure_target
      : &ctx->resume_at;
  resin_exec_ctx_query_block_switch_callback (ctx, block, start_address,
      from_insn, target);

  return ctx->resume_at;
}

static gboolean
resin_exec_ctx_query_link_target (ResinExecCtx * ctx,
                                ResinExecBlock * from,
                                ResinExecBlock * block,
                                gpointer from_insn,
                                gpointer * target)
{
  *target = block->code_start;
  resin_exec_ctx_query_block_switch_callback (ctx, from, block->real_start,
      from_insn, target);

  return *target == block->code_start ||
      !_resin_code_store_is_shareable (ctx->store);
}

static void
resin_exec_ctx_query_block_switch_callback (ResinExecCtx * ctx,
                                          ResinExecBlock * block,
                                          gpointer start_address,
                                          gpointer from_insn,
                                          gpointer * target)
{
  gpointer from;

  if (ctx->observer == NULL)
    return;

  from = (block != NULL) ? block->real_start : NULL;

  resin_stalker_observer_switch_callback (ctx->observer, from, start_address,
      from_insn, target);
}

static void
resin_exec_ctx_recompile_and_switch_block (ResinExecCtx * ctx,
                                         ResinExecBlock * block)
{
  ResinCodeStore * store = block->store;
  const gpointer start_address = block->real_start;
  gboolean compiled, holding = FALSE;

  ctx->entry_gate_visits++;
  g_atomic_int_inc (&ctx->stalker->entry_gate_visits);

  if (resin_exec_ctx_maybe_unfollow (ctx, start_address))
    return;

  resin_spinlock_acquire (&store->code_lock);

  if (block->invalidated)
  {
    compiled = resin_exec_ctx_revive_block (ctx, block);
  }
  else
  {
    holding = _resin_code_store_is_holding_departures (store);
    if (!holding)
      _resin_exec_block_update_patch_point (block);
    compiled = FALSE;
  }

  ctx->current_block = block;
  ctx->resume_at = (block->storage_block != NULL)
      ? block->storage_block->code_start
      : block->code_start;

  if (start_address == ctx->activation_target)
  {
    ctx->activation_target = NULL;
    _resin_exec_block_add_flags (block, RESIN_EXEC_BLOCK_ACTIVATION_TARGET);
    _resin_code_store_forget_activation (store, ctx);
  }

  _resin_code_store_unlock (store);

  if (compiled)
    resin_exec_ctx_maybe_emit_compile_event (ctx, block);

  if (holding)
    g_thread_yield ();

  resin_exec_ctx_maybe_unfollow (ctx, start_address);
}

static gboolean
resin_exec_ctx_revive_block (ResinExecCtx * ctx,
                           ResinExecBlock * block)
{
  gboolean compiled;

  if (_resin_code_store_reconsider_image_block (block->store, block, ctx,
        &compiled))
  {
    return compiled;
  }

  resin_exec_ctx_do_recompile_block (ctx, block);

  return TRUE;
}

static ResinExecBlock *
resin_exec_ctx_obtain_block_for (ResinExecCtx * ctx,
                               gpointer real_address,
                               gpointer * code_address)
{
  ResinCodeStore * store = ctx->store;
  ResinExecBlock * block;

  resin_spinlock_acquire (&store->code_lock);

  block = _resin_address_map_lookup (&store->mappings, real_address);
  if (block == NULL && ctx->activation_target != NULL)
    block = _resin_code_store_lookup_detached_block (store, real_address);
  if (block != NULL)
  {
    const gint trust_threshold = ctx->stalker->trust_threshold;
    gboolean still_up_to_date;

    still_up_to_date =
        (trust_threshold >= 0 && block->recycle_count >= trust_threshold) ||
        _resin_exec_block_matches_real_code (block);
    if (still_up_to_date && trust_threshold > 0)
      g_atomic_int_inc (&block->recycle_count);

    _resin_code_store_unlock (store);

    if (!still_up_to_date)
      resin_exec_ctx_recompile_block (ctx, block);
  }
  else
  {
    ResinExecBlock * cur;
    guint i;

    block = resin_exec_ctx_build_block (ctx, real_address);
    cur = block;

    /*
     * Fetch the next `n` blocks which are adjacent in the target application so
     * that they are more likely to also appear adjacently in the code_slab.
     * This allows us to transfer control-flow between adjacent blocks using a
     * NOP slide rather than a branch instruction giving an increase in
     * performance.
     */
    for (i = 0; i != ctx->stalker->adj_blocks; i++)
    {
      /*
       * If we reach the end of input (e.g. a RET instruction or a JMP) we
       * cannot be sure that what follows is actually code (it could just be
       * data, or we might reach the end of mapped memory), we must therefore
       * stop fetching blocks.
       */
      if (resin_x86_relocator_eoi (&store->writers.relocator))
        break;

      real_address = cur->real_start + cur->real_size;

      /*
       * Don't prefetch adjacent blocks which are in the excluded range, as
       * their treatment depends on whether we have reached the
       * activation_target as to whether they are actually treated as excluded.
       * We don't know this unless we wait to compile the block until it is
       * actually run. This means we can't speculatively compile it early.
       */
      if (_resin_code_store_is_excluding_call (store, real_address))
        break;

      /* Don't fetch any duplicates */
      /* TODO: Consider whether fetching duplicates will improve performance */
      if (_resin_address_map_lookup (&store->mappings, real_address) != NULL)
        break;

      cur = resin_exec_ctx_build_block (ctx, real_address);
    }

    _resin_code_store_unlock (store);
  }

  *code_address = block->code_start;

  return block;
}

static ResinExecBlock *
resin_exec_ctx_build_block (ResinExecCtx * ctx,
                          gpointer real_address)
{
  ResinCodeStore * store = ctx->store;
  ResinExecBlock * block;

  block = _resin_exec_block_build (ctx, real_address, 0);

  if ((block->flags & RESIN_EXEC_BLOCK_FOLLOWS_EXCLUDED_CALL) != 0)
  {
    _resin_exec_block_add_flags (block, RESIN_EXEC_BLOCK_DETACHED);
    _resin_code_store_add_detached_block (store, block);
  }
  else
  {
    _resin_address_map_insert (&store->mappings, real_address, block);
  }

  if (_resin_code_store_awaits_activation_at (store, real_address))
    _resin_exec_block_update_patch_point (block);

  _resin_block_recorder_maybe_store (&store->recorder, block);

  resin_exec_ctx_maybe_emit_compile_event (ctx, block);

  return block;
}

static void
resin_exec_ctx_recompile_block (ResinExecCtx * ctx,
                              ResinExecBlock * block)
{
  ResinCodeStore * store = block->store;

  resin_spinlock_acquire (&store->code_lock);
  resin_exec_ctx_do_recompile_block (ctx, block);
  _resin_code_store_unlock (store);

  resin_exec_ctx_maybe_emit_compile_event (ctx, block);
}

static void
resin_exec_ctx_do_recompile_block (ResinExecCtx * ctx,
                                 ResinExecBlock * block)
{
  if (_resin_code_store_is_shareable (block->store))
    _resin_exec_block_replace (block, ctx);
  else
    resin_exec_ctx_rewrite_block (ctx, block);
}

void
_resin_exec_ctx_compile_new_block (ResinExecCtx * ctx,
                                 ResinExecBlock * block)
{
  resin_exec_ctx_compile_block (ctx, block, block->real_start,
      block->code_start, RESIN_ADDRESS (block->code_start), &block->real_size,
      &block->code_size, &block->slow_size);
}

ResinExecBlock *
_resin_exec_ctx_compile_storage_block (ResinExecCtx * ctx,
                                     ResinExecBlock * block)
{
  ResinExecBlock * storage_block;

  storage_block = _resin_exec_block_new (ctx, block->real_start, 0);
  resin_exec_ctx_compile_block (ctx, storage_block, block->real_start,
      storage_block->code_start, RESIN_ADDRESS (storage_block->code_start),
      &storage_block->real_size, &storage_block->code_size,
      &storage_block->slow_size);
  _resin_exec_block_commit (storage_block);

  return storage_block;
}

static void
resin_exec_ctx_rewrite_block (ResinExecCtx * ctx,
                            ResinExecBlock * block)
{
  ResinCodeStore * store = ctx->store;
  ResinStalker * stalker = ctx->stalker;
  guint8 * internal_code = block->code_start;
  guint8 * scratch_base = store->scratch_slab->slab.data;
  guint input_size, output_size, slow_size;
  gsize new_snapshot_size, new_block_size;

  _resin_code_store_maybe_create_new_code_slabs (store, ctx);
  _resin_code_store_maybe_create_new_data_slab (store);

  if (!_resin_store_range_contains_code (store->range, internal_code) ||
      _resin_slab_available (&block->code_slab->pool->slab) <
        store->block_pool_reserve)
  {
    _resin_exec_block_replace (block, ctx);
    return;
  }

  resin_exec_ctx_write_scratch_slab (ctx, block, &input_size, &output_size,
      &slow_size);
  block->invalidated = FALSE;

  new_snapshot_size =
      _resin_stalker_snapshot_space_needed_for (stalker, input_size);

  new_block_size = output_size + new_snapshot_size;

  if (new_block_size <= block->capacity)
  {
    block->real_size = input_size;
    block->code_size = output_size;

    _resin_stalker_thaw (stalker, internal_code, block->capacity);
    memcpy (internal_code, scratch_base, output_size);
    memcpy (_resin_exec_block_get_snapshot_start (block), block->real_start,
        new_snapshot_size);
    _resin_stalker_freeze (stalker, internal_code, new_block_size);
  }
  else
  {
    _resin_exec_block_release_callouts (block);

    _resin_exec_block_replace (block, ctx);
  }
}

static void
resin_exec_ctx_write_scratch_slab (ResinExecCtx * ctx,
                                 ResinExecBlock * block,
                                 guint * input_size,
                                 guint * output_size,
                                 guint * slow_size)
{
  ResinCodeStore * store = ctx->store;
  ResinStalker * stalker = ctx->stalker;
  ResinSlowSlab * slow_slab;
  gpointer slow_start;
  gsize slow_available;
  ResinCodeSlab * prev_code_slab;
  ResinSlowSlab * prev_slow_slab;

  slow_slab = store->slow_slab;

  _resin_code_slab_init_scratch (store->scratch_slab, stalker->scratch_slab_size);

  slow_start = _resin_slab_cursor (&slow_slab->slab);
  slow_available = _resin_slab_available (&slow_slab->slab);
  _resin_stalker_thaw (stalker, slow_start, slow_available);

  if (block->storage_block != NULL)
    _resin_exec_block_clear (block->storage_block);
  _resin_exec_block_clear (block);

  prev_code_slab = block->code_slab;
  prev_slow_slab = block->slow_slab;

  store->scratch_slab->pool = prev_code_slab->pool;
  block->code_slab = store->scratch_slab;
  block->slow_slab = slow_slab;
  block->slow_start = slow_start;
  memcpy (store->scratch_slab->invalidators, prev_code_slab->invalidators,
      sizeof (prev_code_slab->invalidators));

  resin_exec_ctx_compile_block (ctx, block, block->real_start,
      store->scratch_slab->slab.data, RESIN_ADDRESS (block->code_start),
      input_size, output_size, slow_size);
  _resin_slab_reserve (&slow_slab->slab, *slow_size);
  _resin_stalker_freeze (stalker, slow_start, *slow_size);

  block->code_slab = prev_code_slab;
  block->slow_slab = prev_slow_slab;
}

static void
resin_exec_ctx_compile_block (ResinExecCtx * ctx,
                            ResinExecBlock * block,
                            gconstpointer input_code,
                            gpointer output_code,
                            ResinAddress output_pc,
                            guint * input_size,
                            guint * output_size,
                            guint * slow_size)
{
  ResinCodeStore * store = block->store;
  ResinX86Writer * cw = &store->writers.code_writer;
  ResinX86Writer * cws = &store->writers.slow_writer;
  ResinX86Relocator * rl = &store->writers.relocator;
  ResinGeneratorContext gc;
  ResinStalkerIterator iterator;
  ResinStalkerOutput output;
  gboolean all_labels_resolved;
  gboolean all_slow_labels_resolved;

  resin_reset_store_writer (cws, store, block->code_slab->pool,
      block->slow_start);

  resin_reset_store_writer (cw, store, block->code_slab->pool, output_code);
  cw->pc = output_pc;

  resin_x86_relocator_reset (rl, input_code, cw);
  if (!ctx->stalker->uses_thread_cells)
  {
    resin_x86_relocator_set_scratch_spill_slot (rl,
        &resin_exec_ctx_get_embedded_cells (ctx, cw)->spill);
  }

  resin_ensure_code_readable (input_code, ctx->stalker->page_size);

  gc.ctx = ctx;
  gc.instruction = NULL;
  gc.relocator = rl;
  gc.code_writer = cw;
  gc.slow_writer = cws;
  gc.continuation_real_address = NULL;
  gc.activation_target = resin_exec_ctx_query_activation_target (ctx, block);
  gc.user_data_reg = RESIN_X86_NONE;
  gc.opened_prolog = RESIN_PROLOG_NONE;

  iterator.exec_context = ctx;
  iterator.exec_block = block;
  iterator.generator_context = &gc;
  iterator.data_size = 0;

  iterator.instruction.ci = NULL;
  iterator.instruction.start = NULL;
  iterator.instruction.end = NULL;
  iterator.requirements = RESIN_REQUIRE_NOTHING;
  iterator.state = RESIN_ITERATOR_OPEN;

  output.writer.x86 = cw;
  output.encoding = RESIN_INSTRUCTION_DEFAULT;

  resin_write_jmp_field (cw, cw->pc + RESIN_STALKER_ENTRY_FIELD_OFFSET +
      sizeof (gint32));

  resin_exec_block_maybe_write_call_probe_code (block, &gc);

  ctx->pending_calls++;
  store->transform_block_impl (store->key.transformer, &iterator, &output);
  ctx->pending_calls--;

  if (gc.continuation_real_address != NULL)
  {
    ResinBranchTarget continue_target = { 0, };

    store->recorder.cacheable = FALSE;

    continue_target.is_indirect = FALSE;
    continue_target.absolute_address = gc.continuation_real_address;

    resin_exec_block_write_jmp_transfer_code (block, &continue_target,
        RESIN_ENTRYGATE (jmp_continuation), &gc, X86_INS_JMP, RESIN_ADDRESS (0));
  }

  resin_x86_writer_put_breakpoint (cw); /* Should never get here */

  if (cws->addressing == RESIN_X86_ADDRESSING_SLOTTED)
  {
    resin_x86_writer_put_padding (cws,
        (4 - (resin_x86_writer_offset (cws) & 3)) & 3);
  }

  all_labels_resolved = resin_x86_writer_flush (cw);
  if (!all_labels_resolved)
    resin_panic ("Failed to resolve labels");

  all_slow_labels_resolved = resin_x86_writer_flush (cws);
  if (!all_slow_labels_resolved)
    resin_panic ("Failed to resolve slow labels");

  *input_size = rl->input_cur - rl->input_start;
  *output_size = resin_x86_writer_offset (cw);
  *slow_size = resin_x86_writer_offset (cws);
}

static gconstpointer
resin_exec_ctx_query_activation_target (ResinExecCtx * ctx,
                                      ResinExecBlock * block)
{
  ResinCodeStore * store = block->store;
  gboolean compiling_replacement;

  if (ctx->activation_target == NULL)
    return NULL;

  compiling_replacement =
      _resin_code_store_is_replacing_block (store, block, NULL);
  if (compiling_replacement)
    return NULL;

  return ctx->activation_target;
}

static void
resin_exec_ctx_maybe_emit_compile_event (ResinExecCtx * ctx,
                                       ResinExecBlock * block)
{
  if ((ctx->sink_mask & RESIN_COMPILE) != 0)
  {
    ResinEvent ev;

    ev.type = RESIN_COMPILE;
    ev.compile.start = block->real_start;
    ev.compile.end = block->real_start + block->real_size;

    ctx->sink_process_impl (ctx->sink, &ev, NULL);
  }
}

gboolean
resin_stalker_iterator_next (ResinStalkerIterator * self,
                           const cs_insn ** insn)
{
  ResinGeneratorContext * gc = self->generator_context;
  ResinX86Relocator * rl = gc->relocator;
  ResinInstruction * instruction;
  gboolean is_first_instruction;
  guint n_read;

  if (self->state == RESIN_ITERATOR_CLOSED)
    return FALSE;

  instruction = self->generator_context->instruction;
  is_first_instruction = instruction == NULL;

  if (instruction != NULL)
  {
    gboolean skip_implicitly_requested;

    skip_implicitly_requested = rl->outpos != rl->inpos;
    if (skip_implicitly_requested)
    {
      resin_x86_relocator_skip_one_no_label (rl);
    }

    if (resin_stalker_iterator_is_out_of_space (self))
    {
      gc->continuation_real_address = instruction->end;
      resin_generator_context_release_user_data_reg (self->exec_block, gc,
          gc->code_writer);
      return FALSE;
    }

    self->data_size = 0;

    if (!skip_implicitly_requested && resin_x86_relocator_eob (rl))
    {
      resin_generator_context_release_user_data_reg (self->exec_block, gc,
          gc->code_writer);
      return FALSE;
    }
  }

  instruction = &self->instruction;

  n_read = resin_x86_relocator_read_one (rl, &instruction->ci);
  if (n_read == 0)
  {
    resin_generator_context_release_user_data_reg (self->exec_block, gc,
        gc->code_writer);
    return FALSE;
  }

  instruction->start = GSIZE_TO_POINTER (instruction->ci->address);
  instruction->end = instruction->start + instruction->ci->size;

  self->generator_context->instruction = instruction;

  if (gc->user_data_reg != RESIN_X86_NONE &&
      resin_instruction_touches_reg (gc, gc->user_data_reg))
  {
    resin_generator_context_release_user_data_reg (self->exec_block, gc,
        gc->code_writer);
  }

  if (is_first_instruction &&
      (self->exec_block->store->key.sink_mask & RESIN_BLOCK) != 0)
  {
    resin_exec_block_write_block_event_code (self->exec_block, gc,
        RESIN_CODE_INTERRUPTIBLE);
  }

  if (insn != NULL)
    *insn = instruction->ci;

  return TRUE;
}

static gboolean
resin_stalker_iterator_is_out_of_space (ResinStalkerIterator * self)
{
  ResinExecBlock * block = self->exec_block;
  ResinSlab * slab = &block->code_slab->slab;
  gsize capacity, snapshot_size;

  capacity = (guint8 *) _resin_slab_end (slab) -
      (guint8 *) resin_x86_writer_cur (self->generator_context->code_writer);

  snapshot_size = _resin_stalker_snapshot_space_needed_for (
      self->exec_context->stalker,
      self->generator_context->instruction->end - block->real_start);

  return capacity < RESIN_STALKER_BLOCK_WORST_CASE_CAPACITY + snapshot_size +
      _resin_stalker_get_ic_entry_size (self->exec_context->stalker) ||
      (resin_code_store_uses_slots (block->store) &&
       _resin_slab_available (&block->code_slab->pool->slab) <
         RESIN_EXEC_BLOCK_MIN_POOL_CAPACITY +
         RESIN_STALKER_INSTRUCTION_DATA_CAPACITY);
}

void
resin_stalker_iterator_keep (ResinStalkerIterator * self)
{
  ResinExecBlock * block = self->exec_block;
  ResinGeneratorContext * gc = self->generator_context;
  ResinX86Relocator * rl = gc->relocator;
  const cs_insn * insn = gc->instruction->ci;
  ResinVirtualizationRequirements requirements;

  _resin_block_recorder_begin_kept_instruction (&block->store->recorder);

  if ((block->store->key.sink_mask & RESIN_EXEC) != 0)
  {
    resin_generator_context_release_user_data_reg (block, gc, gc->code_writer);
    resin_exec_block_write_exec_event_code (block, gc, RESIN_CODE_INTERRUPTIBLE);
  }

  switch (insn->id)
  {
    case X86_INS_CALL:
    case X86_INS_JMP:
    case X86_INS_LCALL:
    case X86_INS_LJMP:
    case X86_INS_RET:
    case X86_INS_SYSENTER:
    case X86_INS_SYSCALL:
    case X86_INS_INT:
    case X86_INS_LOOP:
    case X86_INS_LOOPE:
    case X86_INS_LOOPNE:
    case X86_INS_JECXZ:
    case X86_INS_JRCXZ:
      resin_generator_context_release_user_data_reg (block, gc, gc->code_writer);
      break;
    default:
      if (resin_x86_reader_insn_is_jcc (insn) ||
          (gc->user_data_reg != RESIN_X86_NONE &&
           resin_instruction_touches_reg (gc, gc->user_data_reg)))
      {
        resin_generator_context_release_user_data_reg (block, gc,
            gc->code_writer);
      }
      break;
  }

  switch (insn->id)
  {
    case X86_INS_CALL:
    case X86_INS_JMP:
    case X86_INS_LCALL:
    case X86_INS_LJMP:
      requirements = resin_exec_block_virtualize_branch_insn (block, gc);
      break;
    case X86_INS_RET:
      requirements = resin_exec_block_virtualize_ret_insn (block, gc);
      break;
    case X86_INS_SYSENTER:
      requirements = resin_exec_block_virtualize_sysenter_insn (block, gc);
      break;
    case X86_INS_SYSCALL:
      requirements = resin_exec_block_virtualize_syscall_insn (block, gc);
      break;
    case X86_INS_INT:
      requirements = resin_exec_block_virtualize_int_insn (block, gc);
      break;
    case X86_INS_LOOP:
    case X86_INS_LOOPE:
    case X86_INS_LOOPNE:
    case X86_INS_JECXZ:
    case X86_INS_JRCXZ:
      requirements = resin_exec_block_virtualize_branch_insn (block, gc);
      break;
    default:
      if (resin_x86_reader_insn_is_jcc (insn))
        requirements = resin_exec_block_virtualize_branch_insn (block, gc);
#ifdef RESIN_HAVE_SEGMENT_BASE_CELLS
      else if (gc->ctx->stalker->uses_thread_cells &&
          resin_instruction_loads_segment_base (insn))
        requirements = resin_exec_block_virtualize_segment_base_load (block, gc);
#endif
      else
        requirements = RESIN_REQUIRE_RELOCATION;
      break;
  }

  resin_exec_block_close_prolog (block, gc, gc->code_writer);

  if ((requirements & RESIN_REQUIRE_RELOCATION) != 0)
  {
    resin_write_relocated_insn (self->exec_context, rl);
  }
  else if ((requirements & RESIN_REQUIRE_SINGLE_STEP) != 0)
  {
    resin_x86_relocator_skip_one_no_label (rl);
    resin_exec_block_write_single_step_transfer_code (block, gc);
  }

  self->requirements = requirements;

  _resin_block_recorder_end_kept_instruction (&block->store->recorder);
}

ResinMemoryAccess
resin_stalker_iterator_get_memory_access (ResinStalkerIterator * self)
{
  return RESIN_MEMORY_ACCESS_OPEN;
}

static void
resin_exec_ctx_emit_call_event (ResinExecCtx * ctx,
                              gpointer location,
                              gpointer target,
                              ResinCpuContext * cpu_context)
{
  ResinEvent ev;
  ResinCallEvent * call = &ev.call;

  ev.type = RESIN_CALL;

  call->location = location;
  call->target = target;
  call->depth = *ctx->depth;

  RESIN_CPU_CONTEXT_XIP (cpu_context) = GPOINTER_TO_SIZE (location);

  ctx->sink_process_impl (ctx->sink, &ev, cpu_context);
}

static void
resin_exec_ctx_emit_ret_event (ResinExecCtx * ctx,
                             gpointer location,
                             ResinCpuContext * cpu_context)
{
  ResinEvent ev;
  ResinRetEvent * ret = &ev.ret;

  ev.type = RESIN_RET;

  ret->location = location;
  ret->target = *((gpointer *) RESIN_CPU_CONTEXT_XSP (cpu_context));
  ret->depth = *ctx->depth;

  RESIN_CPU_CONTEXT_XIP (cpu_context) = GPOINTER_TO_SIZE (location);

  ctx->sink_process_impl (ctx->sink, &ev, cpu_context);
}

static void
resin_exec_ctx_emit_exec_event (ResinExecCtx * ctx,
                              gpointer location,
                              ResinCpuContext * cpu_context)
{
  ResinEvent ev;
  ResinExecEvent * exec = &ev.exec;

  ev.type = RESIN_EXEC;

  exec->location = location;

  RESIN_CPU_CONTEXT_XIP (cpu_context) = GPOINTER_TO_SIZE (location);

  ctx->sink_process_impl (ctx->sink, &ev, cpu_context);
}

static void
resin_exec_ctx_emit_block_event (ResinExecCtx * ctx,
                               const ResinExecBlock * block,
                               ResinCpuContext * cpu_context)
{
  ResinEvent ev;
  ResinBlockEvent * bev = &ev.block;

  ev.type = RESIN_BLOCK;

  bev->start = block->real_start;
  bev->end = block->real_start + block->real_size;

  RESIN_CPU_CONTEXT_XIP (cpu_context) = GPOINTER_TO_SIZE (block->real_start);

  ctx->sink_process_impl (ctx->sink, &ev, cpu_context);
}

void
resin_stalker_iterator_put_callout (ResinStalkerIterator * self,
                                  ResinStalkerCallout callout,
                                  gpointer data,
                                  GDestroyNotify data_destroy)
{
  ResinExecBlock * block = self->exec_block;
  ResinGeneratorContext * gc = self->generator_context;
  ResinX86Writer * cw = gc->code_writer;
  ResinCalloutEntry * entry;

  if (cw->addressing == RESIN_X86_ADDRESSING_SLOTTED)
  {
    entry = resin_reserve_pool_data (block->store, sizeof (ResinCalloutEntry));
  }
  else
  {
    _resin_code_store_maybe_create_new_data_slab (block->store);
    entry = _resin_slab_reserve (&block->store->data_slab->slab,
        sizeof (ResinCalloutEntry));
  }
  entry->callout = callout;
  entry->uses_user_data = data != NULL &&
      data == block->store->key.user_data &&
      data_destroy == NULL;
  entry->data = entry->uses_user_data ? NULL : data;
  entry->data_destroy = data_destroy;
  entry->pc = gc->instruction->start;
  entry->next = block->last_callout;
  _resin_block_recorder_note_callout (&block->store->recorder,
      RESIN_ADDRESS (entry), entry);

  block->last_callout = entry;

  resin_exec_block_open_prolog (block, RESIN_PROLOG_FULL, gc, gc->code_writer);
  resin_exec_ctx_write_load_ctx_from_frame (RESIN_PROLOG_FULL, RESIN_X86_CTX_ARG_REG,
      cw);
  resin_x86_writer_put_call_address_with_aligned_arguments (cw,
      RESIN_CALL_CAPI, RESIN_ADDRESS (resin_stalker_invoke_callout), 3,
      RESIN_ARG_REGISTER, RESIN_X86_CTX_ARG_REG,
      RESIN_ARG_ADDRESS, RESIN_ADDRESS (entry),
      RESIN_ARG_REGISTER, RESIN_X86_XBX);
  resin_exec_block_close_prolog (block, gc, gc->code_writer);
}

static void
resin_stalker_invoke_callout (ResinExecCtx * ctx,
                            ResinCalloutEntry * entry,
                            ResinCpuContext * cpu_context)
{
  RESIN_CPU_CONTEXT_XIP (cpu_context) = GPOINTER_TO_SIZE (entry->pc);

  ctx->pending_calls++;
  entry->callout (cpu_context,
      entry->uses_user_data ? ctx->user_data : entry->data);
  ctx->pending_calls--;
}

gpointer
_resin_stalker_iterator_reserve_data (ResinStalkerIterator * self,
                                    gsize size)
{
  ResinCodeStore * store = self->exec_block->store;
  gpointer data;

  size = RESIN_ALIGN_SIZE (size, 8);
  if (self->data_size + size > RESIN_STALKER_INSTRUCTION_DATA_CAPACITY)
    return NULL;
  self->data_size += size;

  if (resin_code_store_uses_slots (store))
    data = resin_reserve_pool_data (store, size);
  else
    data = _resin_code_store_reserve_data (store, size);
  memset (data, 0, size);

  return data;
}

gboolean
_resin_stalker_iterator_note_address (ResinStalkerIterator * self,
                                    gconstpointer * field)
{
  return _resin_block_recorder_note_address (
      &self->exec_block->store->recorder, RESIN_ADDRESS (field),
      RESIN_ADDRESS (*field));
}

void
resin_stalker_iterator_put_chaining_jump (ResinStalkerIterator * self,
                                        gconstpointer target)
{
  ResinExecBlock * block = self->exec_block;
  ResinGeneratorContext * gc = self->generator_context;
  ResinBranchTarget branch_target = { 0, };

  resin_generator_context_release_user_data_reg (block, gc, gc->code_writer);

  resin_x86_relocator_skip_one_no_label (gc->relocator);

  branch_target.origin_ip = gc->instruction->end;
  branch_target.absolute_address = (gpointer) target;
  branch_target.is_indirect = FALSE;
  branch_target.pfx_seg = X86_REG_INVALID;
  branch_target.base = X86_REG_INVALID;
  branch_target.index = X86_REG_INVALID;
  branch_target.scale = 0;

  resin_exec_block_write_jmp_transfer_code (block, &branch_target,
      RESIN_ENTRYGATE (jmp_imm), gc, X86_INS_JMP, RESIN_ADDRESS (0));
  resin_exec_block_close_prolog (block, gc, gc->code_writer);

  self->state = RESIN_ITERATOR_CLOSED;
}

void
resin_stalker_iterator_put_chaining_return (ResinStalkerIterator * self)
{
  ResinExecBlock * block = self->exec_block;
  ResinGeneratorContext * gc = self->generator_context;

  if ((block->store->key.sink_mask & RESIN_RET) != 0)
    resin_exec_block_write_ret_event_code (block, gc, RESIN_CODE_INTERRUPTIBLE);

  resin_exec_block_write_adjust_depth (block, gc, -1);

  resin_exec_block_write_chaining_return_code (block, gc, 0);
}

static x86_reg
resin_x86_capstone_full_reg (x86_reg reg)
{
  switch (reg)
  {
    case X86_REG_R12B:
    case X86_REG_R12W:
    case X86_REG_R12D:
      return X86_REG_R12;
    case X86_REG_R13B:
    case X86_REG_R13W:
    case X86_REG_R13D:
      return X86_REG_R13;
    case X86_REG_R14B:
    case X86_REG_R14W:
    case X86_REG_R14D:
      return X86_REG_R14;
    case X86_REG_R15B:
    case X86_REG_R15W:
    case X86_REG_R15D:
      return X86_REG_R15;
    case X86_REG_SI:
      return X86_REG_ESI;
    case X86_REG_DI:
      return X86_REG_EDI;
    default:
      return reg;
  }
}

static x86_reg
resin_x86_capstone_full_reg_for (ResinX86Reg reg)
{
  switch (reg)
  {
    case RESIN_X86_R12: return X86_REG_R12;
    case RESIN_X86_R13: return X86_REG_R13;
    case RESIN_X86_R14: return X86_REG_R14;
    case RESIN_X86_R15: return X86_REG_R15;
    case RESIN_X86_ESI: return X86_REG_ESI;
    case RESIN_X86_EDI: return X86_REG_EDI;
    default:
      return X86_REG_INVALID;
  }
}

static gboolean
resin_instruction_touches_reg (ResinGeneratorContext * gc,
                             ResinX86Reg reg)
{
  cs_regs regs_read, regs_written;
  uint8_t num_regs_read, num_regs_written;
  x86_reg target;
  guint i;

  target = resin_x86_capstone_full_reg_for (reg);

  cs_regs_access (gc->relocator->capstone, gc->instruction->ci,
      regs_read, &num_regs_read, regs_written, &num_regs_written);

  for (i = 0; i != num_regs_read; i++)
  {
    if (resin_x86_capstone_full_reg (regs_read[i]) == target)
      return TRUE;
  }

  for (i = 0; i != num_regs_written; i++)
  {
    if (resin_x86_capstone_full_reg (regs_written[i]) == target)
      return TRUE;
  }

  return FALSE;
}

static ResinX86Reg
resin_generator_context_pick_user_data_reg (ResinGeneratorContext * gc)
{
#if GLIB_SIZEOF_VOID_P == 8
  static const ResinX86Reg candidates[] = {
    RESIN_X86_R12, RESIN_X86_R13, RESIN_X86_R14, RESIN_X86_R15
  };
#else
  static const ResinX86Reg candidates[] = { RESIN_X86_ESI, RESIN_X86_EDI };
#endif
  guint i;

  for (i = 0; i != G_N_ELEMENTS (candidates); i++)
  {
    if (!resin_instruction_touches_reg (gc, candidates[i]))
      return candidates[i];
  }

  return candidates[0];
}

ResinCpuReg
resin_stalker_iterator_get_user_data_reg (ResinStalkerIterator * self)
{
  ResinGeneratorContext * gc = self->generator_context;
  ResinX86Writer * cw = gc->code_writer;
  ResinX86Reg reg;

  if (gc->user_data_reg != RESIN_X86_NONE)
    return resin_x86_capstone_full_reg_for (gc->user_data_reg);

  reg = resin_generator_context_pick_user_data_reg (gc);

  resin_exec_ctx_write_save_user_data_reg (self->exec_context, reg, cw);
  resin_exec_ctx_write_load_current_ctx (self->exec_context, reg, cw);
  resin_x86_writer_put_mov_reg_reg_offset_ptr (cw, reg, reg,
      G_STRUCT_OFFSET (ResinExecCtx, user_data));

  gc->user_data_reg = reg;

  return resin_x86_capstone_full_reg_for (reg);
}

void
resin_stalker_iterator_release_user_data_reg (ResinStalkerIterator * self)
{
  ResinGeneratorContext * gc = self->generator_context;

  resin_generator_context_release_user_data_reg (self->exec_block, gc,
      gc->code_writer);
}

void
resin_stalker_iterator_set_cache_data (ResinStalkerIterator * self,
                                     gconstpointer data,
                                     gsize size)
{
  _resin_block_recorder_set_cache_data (&self->exec_block->store->recorder,
      data, size);
}

void
resin_stalker_iterator_mark_uncacheable (ResinStalkerIterator * self)
{
  _resin_block_recorder_mark_uncacheable (&self->exec_block->store->recorder);
}

gboolean
_resin_stalker_iterator_find_uncacheable_address (ResinStalkerIterator * self,
                                                ResinAddress * address)
{
  return _resin_block_recorder_find_uncacheable_address (
      &self->exec_block->store->recorder, address);
}

static void
resin_generator_context_release_user_data_reg (ResinExecBlock * block,
                                             ResinGeneratorContext * gc,
                                             ResinX86Writer * cw)
{
  ResinX86Reg reg = gc->user_data_reg;

  if (reg == RESIN_X86_NONE)
    return;

  resin_exec_ctx_write_restore_user_data_reg (gc->ctx, reg, cw);
  gc->user_data_reg = RESIN_X86_NONE;
}

static void
resin_exec_ctx_write_save_user_data_reg (ResinExecCtx * ctx,
                                       ResinX86Reg reg,
                                       ResinX86Writer * cw)
{
  if (ctx->stalker->uses_thread_cells)
  {
    resin_write_mov_thread_ptr_reg (cw,
        resin_thread_cell_layout (ctx->store->ctx_slot,
            RESIN_EXEC_CTX_CELL_USER_DATA_SAVE), reg);
  }
  else if (!resin_x86_writer_put_mov_near_ptr_reg (cw,
      RESIN_ADDRESS (&resin_exec_ctx_get_embedded_cells (ctx, cw)->user_data_save),
      reg))
  {
    g_assert_not_reached ();
  }
}

static void
resin_exec_ctx_write_restore_user_data_reg (ResinExecCtx * ctx,
                                          ResinX86Reg reg,
                                          ResinX86Writer * cw)
{
  if (ctx->stalker->uses_thread_cells)
  {
    resin_write_mov_reg_thread_ptr (cw, reg,
        resin_thread_cell_layout (ctx->store->ctx_slot,
            RESIN_EXEC_CTX_CELL_USER_DATA_SAVE));
  }
  else if (!resin_x86_writer_put_mov_reg_near_ptr (cw, reg,
      RESIN_ADDRESS (&resin_exec_ctx_get_embedded_cells (ctx, cw)
        ->user_data_save)))
  {
    g_assert_not_reached ();
  }
}

static const ResinThreadCellLayout *
resin_thread_cell_layout (const ResinExecCtxSlot * slot,
                        ResinExecCtxCell cell)
{
  return &slot->cells[cell].layout;
}

csh
resin_stalker_iterator_get_capstone (ResinStalkerIterator * self)
{
  return self->exec_context->store->writers.relocator.capstone;
}

static void
resin_exec_ctx_write_prolog (ResinExecCtx * ctx,
                           ResinPrologType type,
                           ResinStackPolicy policy,
                           ResinX86Writer * cw)
{
  switch (type)
  {
    case RESIN_PROLOG_MINIMAL:
    case RESIN_PROLOG_FULL:
    {
      gpointer helper;

      helper = ctx->store->helpers[(type == RESIN_PROLOG_MINIMAL)
          ? RESIN_HELPER_PROLOG_MINIMAL
          : RESIN_HELPER_PROLOG_FULL];

      resin_exec_ctx_write_stack_switch (ctx, policy, cw);
      resin_x86_writer_put_call_address (cw, RESIN_ADDRESS (helper));

      break;
    }
    case RESIN_PROLOG_IC:
    {
      const guint8 seto_al[] = { 0x0f, 0x90, 0xc0 };

      resin_exec_ctx_write_stack_switch (ctx, policy, cw);

      resin_x86_writer_put_push_reg (cw, RESIN_X86_XAX);
      resin_x86_writer_put_lahf (cw);
      resin_x86_writer_put_bytes (cw, seto_al, sizeof (seto_al));
      resin_x86_writer_put_push_reg (cw, RESIN_X86_XAX);

      resin_x86_writer_put_push_reg (cw, RESIN_X86_XBX);
      resin_x86_writer_put_mov_reg_reg (cw, RESIN_X86_XBX, RESIN_X86_XSP);

      break;
    }
    default:
    {
      g_assert_not_reached ();
      break;
    }
  }
}

static void
resin_exec_ctx_write_epilog (ResinExecCtx * ctx,
                           ResinPrologType type,
                           ResinStackPolicy policy,
                           ResinX86Writer * cw)
{
  switch (type)
  {
    case RESIN_PROLOG_MINIMAL:
    case RESIN_PROLOG_FULL:
    {
      gpointer helper;

      helper = ctx->store->helpers[(type == RESIN_PROLOG_MINIMAL)
          ? RESIN_HELPER_EPILOG_MINIMAL
          : RESIN_HELPER_EPILOG_FULL];

      resin_x86_writer_put_call_address (cw, RESIN_ADDRESS (helper));

      break;
    }
    case RESIN_PROLOG_IC:
    {
      const guint8 add_al_0x7f[] = { 0x04, 0x7f };

      resin_x86_writer_put_pop_reg (cw, RESIN_X86_XBX);

      resin_x86_writer_put_pop_reg (cw, RESIN_X86_XAX);
      resin_x86_writer_put_bytes (cw, add_al_0x7f, sizeof (add_al_0x7f));
      resin_x86_writer_put_sahf (cw);
      resin_x86_writer_put_pop_reg (cw, RESIN_X86_XAX);

      break;
    }
    default:
    {
      g_assert_not_reached ();
      break;
    }
  }

  resin_exec_ctx_write_stack_restore (policy, cw);
}

static void
resin_exec_ctx_write_stack_switch (ResinExecCtx * ctx,
                                 ResinStackPolicy policy,
                                 ResinX86Writer * cw)
{
  resin_exec_ctx_write_spill (ctx, RESIN_X86_XAX, cw);
  if (policy == RESIN_STACK_SWITCH)
  {
    resin_exec_ctx_write_load_frame (ctx, RESIN_X86_XAX, cw);
  }
  else
  {
    resin_x86_writer_put_mov_reg_address (cw, RESIN_X86_XAX,
        RESIN_ADDRESS (ctx->frame));
  }
  resin_x86_writer_put_mov_reg_ptr_reg (cw, RESIN_X86_XAX, RESIN_X86_XSP);
  resin_x86_writer_put_mov_reg_reg (cw, RESIN_X86_XSP, RESIN_X86_XAX);
  resin_exec_ctx_write_unspill (ctx, RESIN_X86_XAX, cw);
}

static void
resin_exec_ctx_write_stack_restore (ResinStackPolicy policy,
                                  ResinX86Writer * cw)
{
  resin_x86_writer_put_pop_reg (cw, RESIN_X86_XSP);
}

static void
resin_exec_ctx_write_load_frame (ResinExecCtx * ctx,
                               ResinX86Reg reg,
                               ResinX86Writer * cw)
{
  if (ctx->stalker->uses_thread_cells)
  {
    resin_write_mov_reg_thread_ptr (cw, reg,
        resin_thread_cell_layout (ctx->store->ctx_slot,
            RESIN_EXEC_CTX_CELL_FRAME));
    resin_x86_writer_put_bswap_reg (cw, reg);
  }
  else
  {
    resin_x86_writer_put_mov_reg_address (cw, reg, RESIN_ADDRESS (ctx->frame));
  }
}

static void
resin_exec_ctx_write_load_current_ctx (ResinExecCtx * ctx,
                                     ResinX86Reg reg,
                                     ResinX86Writer * cw)
{
  resin_exec_ctx_write_load_frame (ctx, reg, cw);
  resin_x86_writer_put_mov_reg_reg_offset_ptr (cw, reg, reg, sizeof (gpointer));
}

static void
resin_exec_ctx_write_load_ctx_from_frame (ResinPrologType type,
                                        ResinX86Reg reg,
                                        ResinX86Writer * cw)
{
  resin_x86_writer_put_mov_reg_reg_offset_ptr (cw, reg, RESIN_X86_XBX,
      resin_prolog_app_stack_offset (type) + sizeof (gpointer));
}

static void
resin_exec_ctx_write_load_app_stack_from_frame (ResinPrologType type,
                                              ResinX86Reg reg,
                                              ResinX86Writer * cw)
{
  resin_x86_writer_put_mov_reg_reg_offset_ptr (cw, reg, RESIN_X86_XBX,
      resin_prolog_app_stack_offset (type));
}

static void
resin_exec_ctx_write_load_native_return_from_frame (ResinPrologType type,
                                                  ResinX86Reg reg,
                                                  ResinX86Writer * cw)
{
  resin_x86_writer_put_mov_reg_reg_offset_ptr (cw, reg, RESIN_X86_XBX,
      resin_prolog_app_stack_offset (type) + RESIN_FRAME_NATIVE_RETURN_OFFSET);
}

static gsize
resin_prolog_app_stack_offset (ResinPrologType type)
{
  switch (type)
  {
    case RESIN_PROLOG_IC:
      return RESIN_IC_PROLOG_APP_STACK_OFFSET;
    case RESIN_PROLOG_MINIMAL:
      return RESIN_MINIMAL_PROLOG_APP_STACK_OFFSET;
    case RESIN_PROLOG_FULL:
      return RESIN_FULL_PROLOG_APP_STACK_OFFSET;
    default:
      g_assert_not_reached ();
      return 0;
  }
}

static void
resin_exec_ctx_write_push_real_return_address_in_frame (ResinPrologType type,
                                                      ResinX86Reg frame_reg,
                                                      ResinX86Reg scratch_reg,
                                                      ResinAddress ret_address,
                                                      ResinX86Writer * cw)
{
  const gsize app_stack_offset = resin_prolog_app_stack_offset (type);

  resin_x86_writer_put_mov_reg_reg_offset_ptr (cw, RESIN_X86_XAX, frame_reg,
      app_stack_offset);
  resin_x86_writer_put_lea_reg_reg_offset (cw, RESIN_X86_XAX, RESIN_X86_XAX,
      -(gssize) sizeof (gpointer));
  resin_x86_writer_put_mov_reg_offset_ptr_reg (cw, frame_reg, app_stack_offset,
      RESIN_X86_XAX);
  resin_x86_writer_put_mov_reg_address (cw, scratch_reg, ret_address);
  resin_x86_writer_put_mov_reg_ptr_reg (cw, RESIN_X86_XAX, scratch_reg);
}

static void
resin_exec_ctx_write_spill (ResinExecCtx * ctx,
                          ResinX86Reg reg,
                          ResinX86Writer * cw)
{
  if (ctx->stalker->uses_thread_cells)
  {
    resin_write_mov_thread_ptr_reg (cw,
        resin_thread_cell_layout (ctx->store->ctx_slot,
            RESIN_EXEC_CTX_CELL_SPILL), reg);
  }
  else if (!resin_x86_writer_put_mov_near_ptr_reg (cw,
      RESIN_ADDRESS (&resin_exec_ctx_get_embedded_cells (ctx, cw)->spill), reg))
  {
    g_assert_not_reached ();
  }
}

static void
resin_exec_ctx_write_unspill (ResinExecCtx * ctx,
                            ResinX86Reg reg,
                            ResinX86Writer * cw)
{
  if (ctx->stalker->uses_thread_cells)
  {
    resin_write_mov_reg_thread_ptr (cw, reg,
        resin_thread_cell_layout (ctx->store->ctx_slot,
            RESIN_EXEC_CTX_CELL_SPILL));
  }
  else if (!resin_x86_writer_put_mov_reg_near_ptr (cw, reg,
      RESIN_ADDRESS (&resin_exec_ctx_get_embedded_cells (ctx, cw)->spill)))
  {
    g_assert_not_reached ();
  }
}

static void
resin_exec_ctx_write_jmp_spilled (ResinExecCtx * ctx,
                                ResinX86Writer * cw)
{
  if (ctx->stalker->uses_thread_cells)
  {
    resin_write_jmp_thread_ptr (cw,
        resin_thread_cell_layout (ctx->store->ctx_slot,
            RESIN_EXEC_CTX_CELL_SPILL));
  }
  else
  {
    resin_x86_writer_put_jmp_near_ptr (cw,
        RESIN_ADDRESS (&resin_exec_ctx_get_embedded_cells (ctx, cw)->spill));
  }
}

static void
resin_exec_ctx_write_jmp_user_data_saved (ResinExecCtx * ctx,
                                        ResinX86Writer * cw)
{
  if (ctx->stalker->uses_thread_cells)
  {
    resin_write_jmp_thread_ptr (cw,
        resin_thread_cell_layout (ctx->store->ctx_slot,
            RESIN_EXEC_CTX_CELL_USER_DATA_SAVE));
  }
  else
  {
    resin_x86_writer_put_jmp_near_ptr (cw, RESIN_ADDRESS (
        &resin_exec_ctx_get_embedded_cells (ctx, cw)->user_data_save));
  }
}

static ResinEmbeddedCells *
resin_exec_ctx_get_embedded_cells (ResinExecCtx * ctx,
                                 ResinX86Writer * cw)
{
  const guint8 * code = GSIZE_TO_POINTER (cw->pc);
  const guint8 * thunks = ctx->thunks;
  ResinStoreRange * range;

  if (code >= thunks && code < thunks + ctx->stalker->thunks_size)
    return &ctx->thunk_cells;

  range = ctx->store->range;
  while (!_resin_store_range_contains_code (range, code))
    range = range->next;

  return (ResinEmbeddedCells *) ((guint8 *) range + RESIN_EMBEDDED_CELLS_OFFSET);
}

static void
resin_exec_ctx_write_resume (ResinExecCtx * ctx,
                           ResinPrologType type,
                           ResinStackPolicy policy,
                           ResinX86Writer * cw)
{
  resin_exec_ctx_write_load_ctx_from_frame (type, RESIN_X86_XAX, cw);
  resin_x86_writer_put_mov_reg_reg_offset_ptr (cw, RESIN_X86_XAX, RESIN_X86_XAX,
      G_STRUCT_OFFSET (ResinExecCtx, resume_at));
  resin_exec_ctx_write_spill (ctx, RESIN_X86_XAX, cw);
  resin_exec_ctx_write_epilog (ctx, type, policy, cw);
}

static void
resin_write_relocated_insn (ResinExecCtx * ctx,
                          ResinX86Relocator * rl)
{
  if (ctx->stalker->uses_thread_cells)
  {
    const ResinThreadCellLayout * spill = resin_thread_cell_layout (
        ctx->store->ctx_slot, RESIN_EXEC_CTX_CELL_SPILL);

    _resin_x86_relocator_write_one_no_label_spilling_to (rl,
        resin_thread_cell_segment (spill), resin_thread_cell_displacement (spill));
  }
  else
  {
    resin_x86_relocator_write_one_no_label (rl);
  }
}

gsize
_resin_exec_ctx_put_helper (ResinExecCtx * ctx,
                          guint helper,
                          ResinCodeSlab * code_slab,
                          gpointer code)
{
  ResinX86Writer * cw = &ctx->store->writers.code_writer;

  resin_reset_store_writer (cw, ctx->store, code_slab->pool, code);

  resin_helper_writers[helper] (ctx, cw);

  resin_x86_writer_flush (cw);

  return resin_x86_writer_offset (cw);
}

static void
resin_exec_ctx_write_minimal_prolog_helper (ResinExecCtx * ctx,
                                          ResinX86Writer * cw)
{
  resin_exec_ctx_write_prolog_helper (ctx, RESIN_PROLOG_MINIMAL, cw);
}

static void
resin_exec_ctx_write_minimal_epilog_helper (ResinExecCtx * ctx,
                                          ResinX86Writer * cw)
{
  resin_exec_ctx_write_epilog_helper (ctx, RESIN_PROLOG_MINIMAL, cw);
}

static void
resin_exec_ctx_write_full_prolog_helper (ResinExecCtx * ctx,
                                       ResinX86Writer * cw)
{
  resin_exec_ctx_write_prolog_helper (ctx, RESIN_PROLOG_FULL, cw);
}

static void
resin_exec_ctx_write_full_epilog_helper (ResinExecCtx * ctx,
                                       ResinX86Writer * cw)
{
  resin_exec_ctx_write_epilog_helper (ctx, RESIN_PROLOG_FULL, cw);
}

static void
resin_exec_ctx_write_prolog_helper (ResinExecCtx * ctx,
                                  ResinPrologType type,
                                  ResinX86Writer * cw)
{
  guint8 fxsave[] = {
    0x0f, 0xae, 0x04, 0x24 /* fxsave [esp] */
  };
  guint8 upper_ymm_saver[] = {
#if GLIB_SIZEOF_VOID_P == 8
    /* vextracti128 ymm0..ymm15, [rsp+0x0]..[rsp+0xF0], 1 */
    0xc4, 0xe3, 0x7d, 0x39, 0x04, 0x24, 0x01,
    0xc4, 0xe3, 0x7d, 0x39, 0x4c, 0x24, 0x10, 0x01,
    0xc4, 0xe3, 0x7d, 0x39, 0x54, 0x24, 0x20, 0x01,
    0xc4, 0xe3, 0x7d, 0x39, 0x5c, 0x24, 0x30, 0x01,
    0xc4, 0xe3, 0x7d, 0x39, 0x64, 0x24, 0x40, 0x01,
    0xc4, 0xe3, 0x7d, 0x39, 0x6c, 0x24, 0x50, 0x01,
    0xc4, 0xe3, 0x7d, 0x39, 0x74, 0x24, 0x60, 0x01,
    0xc4, 0xe3, 0x7d, 0x39, 0x7c, 0x24, 0x70, 0x01,
    0xc4, 0x63, 0x7d, 0x39, 0x84, 0x24, 0x80, 0x00, 0x00, 0x00, 0x01,
    0xc4, 0x63, 0x7d, 0x39, 0x8c, 0x24, 0x90, 0x00, 0x00, 0x00, 0x01,
    0xc4, 0x63, 0x7d, 0x39, 0x94, 0x24, 0xa0, 0x00, 0x00, 0x00, 0x01,
    0xc4, 0x63, 0x7d, 0x39, 0x9c, 0x24, 0xb0, 0x00, 0x00, 0x00, 0x01,
    0xc4, 0x63, 0x7d, 0x39, 0xa4, 0x24, 0xc0, 0x00, 0x00, 0x00, 0x01,
    0xc4, 0x63, 0x7d, 0x39, 0xac, 0x24, 0xd0, 0x00, 0x00, 0x00, 0x01,
    0xc4, 0x63, 0x7d, 0x39, 0xb4, 0x24, 0xe0, 0x00, 0x00, 0x00, 0x01,
    0xc4, 0x63, 0x7d, 0x39, 0xbc, 0x24, 0xf0, 0x00, 0x00, 0x00, 0x01
#else
    /* vextracti128 ymm0..ymm7, [esp+0x0]..[esp+0x70], 1 */
    0xc4, 0xe3, 0x7d, 0x39, 0x04, 0x24, 0x01,
    0xc4, 0xe3, 0x7d, 0x39, 0x4c, 0x24, 0x10, 0x01,
    0xc4, 0xe3, 0x7d, 0x39, 0x54, 0x24, 0x20, 0x01,
    0xc4, 0xe3, 0x7d, 0x39, 0x5c, 0x24, 0x30, 0x01,
    0xc4, 0xe3, 0x7d, 0x39, 0x64, 0x24, 0x40, 0x01,
    0xc4, 0xe3, 0x7d, 0x39, 0x6c, 0x24, 0x50, 0x01,
    0xc4, 0xe3, 0x7d, 0x39, 0x74, 0x24, 0x60, 0x01,
    0xc4, 0xe3, 0x7d, 0x39, 0x7c, 0x24, 0x70, 0x01
#endif
  };

  resin_x86_writer_put_pushfx (cw);
  resin_x86_writer_put_cld (cw); /* C ABI mandates this */

  if (type == RESIN_PROLOG_MINIMAL)
  {
    resin_x86_writer_put_push_reg (cw, RESIN_X86_XAX);

    resin_x86_writer_put_push_reg (cw, RESIN_X86_XCX);
    resin_x86_writer_put_push_reg (cw, RESIN_X86_XDX);
    resin_x86_writer_put_push_reg (cw, RESIN_X86_XBX);

#if GLIB_SIZEOF_VOID_P == 8
    resin_x86_writer_put_push_reg (cw, RESIN_X86_XSI);
    resin_x86_writer_put_push_reg (cw, RESIN_X86_XDI);
    resin_x86_writer_put_push_reg (cw, RESIN_X86_R8);
    resin_x86_writer_put_push_reg (cw, RESIN_X86_R9);
    resin_x86_writer_put_push_reg (cw, RESIN_X86_R10);
    resin_x86_writer_put_push_reg (cw, RESIN_X86_R11);
#endif
  }
  else /* RESIN_PROLOG_FULL */
  {
    resin_x86_writer_put_sub_reg_imm (cw, RESIN_X86_XSP,
        sizeof (((ResinCpuContext *) NULL)->xmm)); /* ResinCpuContext.xmm */
    resin_x86_writer_put_pushax (cw); /* All of ResinCpuContext except xip/xmm */
    /* ResinCpuContext.xip gets filled out later */
    resin_x86_writer_put_lea_reg_reg_offset (cw, RESIN_X86_XSP, RESIN_X86_XSP,
        -(gssize) sizeof (gpointer));

    resin_x86_writer_put_mov_reg_reg_offset_ptr (cw, RESIN_X86_XAX,
        RESIN_X86_XSP, RESIN_FULL_PROLOG_APP_STACK_OFFSET);
    resin_x86_writer_put_mov_reg_offset_ptr_reg (cw,
        RESIN_X86_XSP, RESIN_CPU_CONTEXT_OFFSET_XSP,
        RESIN_X86_XAX);
  }

  resin_x86_writer_put_mov_reg_reg (cw, RESIN_X86_XBX, RESIN_X86_XSP);
  resin_x86_writer_put_and_reg_u32 (cw, RESIN_X86_XSP, (guint32) ~(16 - 1));
  resin_x86_writer_put_sub_reg_imm (cw, RESIN_X86_XSP, 512);
  resin_x86_writer_put_bytes (cw, fxsave, sizeof (fxsave));

  if (type == RESIN_PROLOG_FULL)
  {
    resin_x86_writer_put_lea_reg_reg_offset (cw, RESIN_X86_XAX,
        RESIN_X86_XSP, RESIN_FXSAVE_OFFSET_XMM);
    resin_x86_writer_put_mov_reg_offset_ptr_reg (cw,
        RESIN_X86_XBX, G_STRUCT_OFFSET (ResinCpuContext, xmm),
        RESIN_X86_XAX);
  }

  if ((ctx->stalker->cpu_features & RESIN_CPU_AVX2) != 0)
  {
    resin_x86_writer_put_sub_reg_imm (cw, RESIN_X86_XSP, 0x100);
    resin_x86_writer_put_bytes (cw, upper_ymm_saver, sizeof (upper_ymm_saver));

#if GLIB_SIZEOF_VOID_P == 8
    if ((ctx->stalker->cpu_features & RESIN_CPU_AVX512) != 0)
    {
      guint i;

      resin_x86_writer_put_sub_reg_imm (cw, RESIN_X86_XSP, 16 * 32);
      for (i = 0; i != 16; i++)
        resin_x86_writer_put_vextracti64x4_reg_offset_ptr_zmm (cw, RESIN_X86_XSP,
            i * 32, i, 1);

      resin_x86_writer_put_sub_reg_imm (cw, RESIN_X86_XSP, 16 * 64);
      for (i = 16; i != 32; i++)
        resin_x86_writer_put_vmovdqu64_reg_offset_ptr_zmm (cw, RESIN_X86_XSP,
            (i - 16) * 64, i);

      resin_x86_writer_put_sub_reg_imm (cw, RESIN_X86_XSP, 8 * 8);
      for (i = 0; i != 8; i++)
        resin_x86_writer_put_kmovq_reg_offset_ptr_kreg (cw, RESIN_X86_XSP,
            i * 8, i);
    }
#endif
  }

  /* Jump to our caller but leave it on the stack */
  resin_x86_writer_put_jmp_reg_offset_ptr (cw,
      RESIN_X86_XBX, (type == RESIN_PROLOG_MINIMAL)
          ? RESIN_MINIMAL_PROLOG_RETURN_OFFSET
          : RESIN_FULL_PROLOG_RETURN_OFFSET);
}

static void
resin_exec_ctx_write_epilog_helper (ResinExecCtx * ctx,
                                  ResinPrologType type,
                                  ResinX86Writer * cw)
{
  guint8 fxrstor[] = {
    0x0f, 0xae, 0x0c, 0x24 /* fxrstor [esp] */
  };
  guint8 upper_ymm_restorer[] = {
#if GLIB_SIZEOF_VOID_P == 8
    /* vinserti128 ymm0..ymm15, ymm0..ymm15, [rsp+0x0]..[rsp+0xF0], 1 */
    0xc4, 0xe3, 0x7d, 0x38, 0x04, 0x24, 0x01,
    0xc4, 0xe3, 0x75, 0x38, 0x4c, 0x24, 0x10, 0x01,
    0xc4, 0xe3, 0x6d, 0x38, 0x54, 0x24, 0x20, 0x01,
    0xc4, 0xe3, 0x65, 0x38, 0x5c, 0x24, 0x30, 0x01,
    0xc4, 0xe3, 0x5d, 0x38, 0x64, 0x24, 0x40, 0x01,
    0xc4, 0xe3, 0x55, 0x38, 0x6c, 0x24, 0x50, 0x01,
    0xc4, 0xe3, 0x4d, 0x38, 0x74, 0x24, 0x60, 0x01,
    0xc4, 0xe3, 0x45, 0x38, 0x7c, 0x24, 0x70, 0x01,
    0xc4, 0x63, 0x3d, 0x38, 0x84, 0x24, 0x80, 0x00, 0x00, 0x00, 0x01,
    0xc4, 0x63, 0x35, 0x38, 0x8c, 0x24, 0x90, 0x00, 0x00, 0x00, 0x01,
    0xc4, 0x63, 0x2d, 0x38, 0x94, 0x24, 0xa0, 0x00, 0x00, 0x00, 0x01,
    0xc4, 0x63, 0x25, 0x38, 0x9c, 0x24, 0xb0, 0x00, 0x00, 0x00, 0x01,
    0xc4, 0x63, 0x1d, 0x38, 0xa4, 0x24, 0xc0, 0x00, 0x00, 0x00, 0x01,
    0xc4, 0x63, 0x15, 0x38, 0xac, 0x24, 0xd0, 0x00, 0x00, 0x00, 0x01,
    0xc4, 0x63, 0x0d, 0x38, 0xb4, 0x24, 0xe0, 0x00, 0x00, 0x00, 0x01,
    0xc4, 0x63, 0x05, 0x38, 0xbc, 0x24, 0xf0, 0x00, 0x00, 0x00, 0x01
#else
    /* vinserti128 ymm0..ymm7, ymm0..ymm7, [esp+0x0]..[esp+0x70], 1 */
    0xc4, 0xe3, 0x7d, 0x38, 0x04, 0x24, 0x01,
    0xc4, 0xe3, 0x75, 0x38, 0x4c, 0x24, 0x10, 0x01,
    0xc4, 0xe3, 0x6d, 0x38, 0x54, 0x24, 0x20, 0x01,
    0xc4, 0xe3, 0x65, 0x38, 0x5c, 0x24, 0x30, 0x01,
    0xc4, 0xe3, 0x5d, 0x38, 0x64, 0x24, 0x40, 0x01,
    0xc4, 0xe3, 0x55, 0x38, 0x6c, 0x24, 0x50, 0x01,
    0xc4, 0xe3, 0x4d, 0x38, 0x74, 0x24, 0x60, 0x01,
    0xc4, 0xe3, 0x45, 0x38, 0x7c, 0x24, 0x70, 0x01
#endif
  };

  /* Store our caller in the return address created by the prolog */
  resin_x86_writer_put_pop_reg (cw, RESIN_X86_XAX);
  resin_x86_writer_put_mov_reg_offset_ptr_reg (cw,
      RESIN_X86_XBX, (type == RESIN_PROLOG_MINIMAL)
          ? RESIN_MINIMAL_PROLOG_RETURN_OFFSET
          : RESIN_FULL_PROLOG_RETURN_OFFSET,
      RESIN_X86_XAX);

  if ((ctx->stalker->cpu_features & RESIN_CPU_AVX2) != 0)
  {
#if GLIB_SIZEOF_VOID_P == 8
    if ((ctx->stalker->cpu_features & RESIN_CPU_AVX512) != 0)
    {
      guint i;

      for (i = 0; i != 8; i++)
        resin_x86_writer_put_kmovq_kreg_reg_offset_ptr (cw, i, RESIN_X86_XSP,
            i * 8);
      resin_x86_writer_put_add_reg_imm (cw, RESIN_X86_XSP, 8 * 8);

      for (i = 16; i != 32; i++)
        resin_x86_writer_put_vmovdqu64_zmm_reg_offset_ptr (cw, i, RESIN_X86_XSP,
            (i - 16) * 64);
      resin_x86_writer_put_add_reg_imm (cw, RESIN_X86_XSP, 16 * 64);

      for (i = 0; i != 16; i++)
        resin_x86_writer_put_vinserti64x4_zmm_reg_offset_ptr (cw, i, RESIN_X86_XSP,
            i * 32, 1);
      resin_x86_writer_put_add_reg_imm (cw, RESIN_X86_XSP, 16 * 32);
    }
#endif
    resin_x86_writer_put_bytes (cw, upper_ymm_restorer,
        sizeof (upper_ymm_restorer));
    resin_x86_writer_put_add_reg_imm (cw, RESIN_X86_XSP, 0x100);
  }

  resin_x86_writer_put_bytes (cw, fxrstor, sizeof (fxrstor));
  resin_x86_writer_put_mov_reg_reg (cw, RESIN_X86_XSP, RESIN_X86_XBX);

  if (type == RESIN_PROLOG_MINIMAL)
  {
#if GLIB_SIZEOF_VOID_P == 8
    resin_x86_writer_put_pop_reg (cw, RESIN_X86_R11);
    resin_x86_writer_put_pop_reg (cw, RESIN_X86_R10);
    resin_x86_writer_put_pop_reg (cw, RESIN_X86_R9);
    resin_x86_writer_put_pop_reg (cw, RESIN_X86_R8);
    resin_x86_writer_put_pop_reg (cw, RESIN_X86_XDI);
    resin_x86_writer_put_pop_reg (cw, RESIN_X86_XSI);
#endif

    resin_x86_writer_put_pop_reg (cw, RESIN_X86_XBX);
    resin_x86_writer_put_pop_reg (cw, RESIN_X86_XDX);
    resin_x86_writer_put_pop_reg (cw, RESIN_X86_XCX);
    resin_x86_writer_put_pop_reg (cw, RESIN_X86_XAX);
  }
  else /* RESIN_PROLOG_FULL */
  {
    resin_x86_writer_put_pop_reg (cw, RESIN_X86_XAX); /* Discard
                                                     ResinCpuContext.xip */
    resin_x86_writer_put_popax (cw);
    resin_x86_writer_put_lea_reg_reg_offset (cw, RESIN_X86_XSP, RESIN_X86_XSP,
        sizeof (((ResinCpuContext *) NULL)->xmm)); /* Discard ResinCpuContext.xmm */
  }

  resin_x86_writer_put_popfx (cw);
  resin_x86_writer_put_ret (cw);
}

static void
resin_exec_ctx_write_invalidator (ResinExecCtx * ctx,
                                ResinX86Writer * cw)
{
  resin_exec_ctx_write_far_entry (ctx, cw);

  resin_exec_ctx_write_unspill (ctx, RESIN_X86_XAX, cw);

  resin_exec_ctx_write_prolog (ctx, RESIN_PROLOG_MINIMAL, RESIN_STACK_SWITCH, cw);

  resin_exec_ctx_write_restore_user_data_reg (ctx, RESIN_X86_XAX, cw);
  resin_exec_ctx_write_load_ctx_from_frame (RESIN_PROLOG_MINIMAL,
      RESIN_X86_CTX_ARG_REG, cw);
  resin_x86_writer_put_call_address_with_aligned_arguments (cw,
      RESIN_CALL_CAPI, RESIN_ADDRESS (resin_exec_ctx_recompile_and_switch_block), 2,
      RESIN_ARG_REGISTER, RESIN_X86_CTX_ARG_REG,
      RESIN_ARG_REGISTER, RESIN_X86_XAX);

  resin_exec_ctx_write_resume (ctx, RESIN_PROLOG_MINIMAL, RESIN_STACK_SWITCH, cw);
  resin_exec_ctx_write_jmp_spilled (ctx, cw);
}

static void
resin_exec_ctx_write_far_entry (ResinExecCtx * ctx,
                              ResinX86Writer * cw)
{
  gconstpointer gate = cw->code + 1;

  resin_exec_ctx_write_save_user_data_reg (ctx, RESIN_X86_XAX, cw);
  resin_exec_ctx_write_load_frame (ctx, RESIN_X86_XAX, cw);
  resin_x86_writer_put_mov_reg_ptr_reg (cw, RESIN_X86_XAX, RESIN_X86_XSP);
  resin_x86_writer_put_mov_reg_reg (cw, RESIN_X86_XSP, RESIN_X86_XAX);
  resin_x86_writer_put_push_reg (cw, RESIN_X86_XCX);

  resin_exec_ctx_write_restore_user_data_reg (ctx, RESIN_X86_XCX, cw);
  resin_x86_writer_put_mov_reg_reg_offset_ptr (cw, RESIN_X86_XCX, RESIN_X86_XCX,
      G_STRUCT_OFFSET (ResinExecBlock, far_target));
  resin_x86_writer_put_jcc_short_label (cw, X86_INS_JRCXZ, gate, RESIN_NO_HINT);

  resin_exec_ctx_write_save_user_data_reg (ctx, RESIN_X86_XCX, cw);
  resin_x86_writer_put_pop_reg (cw, RESIN_X86_XCX);
  resin_x86_writer_put_pop_reg (cw, RESIN_X86_XSP);
  resin_exec_ctx_write_unspill (ctx, RESIN_X86_XAX, cw);
  resin_exec_ctx_write_jmp_user_data_saved (ctx, cw);

  resin_x86_writer_put_label (cw, gate);
  resin_x86_writer_put_pop_reg (cw, RESIN_X86_XCX);
  resin_x86_writer_put_pop_reg (cw, RESIN_X86_XSP);
}

static void
resin_exec_ctx_write_excluded_call_continuation (ResinExecCtx * ctx,
                                               ResinX86Writer * cw)
{
  gconstpointer hit = cw->code + 1;
  gconstpointer slow = cw->code + 2;
  const gssize frame_offset = RESIN_IC_PROLOG_APP_STACK_OFFSET;

  resin_x86_writer_put_mov_reg_offset_ptr_reg (cw, RESIN_X86_XBX,
      frame_offset + RESIN_FRAME_SCRATCH_OFFSET, RESIN_X86_XAX);

  resin_exec_ctx_write_load_ctx_from_frame (RESIN_PROLOG_IC, RESIN_X86_XAX, cw);
  resin_x86_writer_put_lea_reg_reg_offset (cw, RESIN_X86_XAX, RESIN_X86_XAX,
      G_STRUCT_OFFSET (ResinExecCtx, pending_calls));
  resin_x86_writer_put_dec_reg_ptr (cw, RESIN_X86_PTR_DWORD, RESIN_X86_XAX);

  resin_exec_ctx_write_load_ctx_from_frame (RESIN_PROLOG_IC, RESIN_X86_XAX, cw);
  resin_x86_writer_put_mov_reg_reg_offset_ptr (cw, RESIN_X86_EAX, RESIN_X86_XAX,
      G_STRUCT_OFFSET (ResinExecCtx, state));
  resin_x86_writer_put_cmp_reg_i32 (cw, RESIN_X86_EAX,
      RESIN_EXEC_CTX_UNFOLLOW_PENDING);
  resin_x86_writer_put_mov_reg_reg_offset_ptr (cw, RESIN_X86_XAX, RESIN_X86_XBX,
      frame_offset + RESIN_FRAME_SCRATCH_OFFSET);
  resin_x86_writer_put_jcc_near_label (cw, X86_INS_JE, slow, RESIN_NO_HINT);

  resin_write_branch_target_lookup (ctx->store->branch_target_index_bits,
      RESIN_INLINE_CACHE_FALLBACK_JUMP_TARGETS, hit, cw);

  resin_x86_writer_put_label (cw, slow);
  resin_x86_writer_put_mov_reg_reg_offset_ptr (cw, RESIN_X86_XBX, RESIN_X86_XSP,
      frame_offset + sizeof (gpointer));
  resin_x86_writer_put_mov_reg_offset_ptr_reg (cw, RESIN_X86_XBX,
      G_STRUCT_OFFSET (ResinExecCtx, resume_at), RESIN_X86_XAX);
  resin_exec_ctx_write_epilog (ctx, RESIN_PROLOG_IC, RESIN_STACK_SWITCH, cw);
  resin_exec_ctx_write_prolog (ctx, RESIN_PROLOG_MINIMAL, RESIN_STACK_SWITCH, cw);
  resin_exec_ctx_write_load_ctx_from_frame (RESIN_PROLOG_MINIMAL,
      RESIN_X86_CTX_ARG_REG, cw);
  resin_x86_writer_put_call_reg_offset_ptr_with_aligned_arguments (cw,
      RESIN_CALL_CAPI, RESIN_X86_CTX_ARG_REG,
      G_STRUCT_OFFSET (ResinExecCtx, return_from_excluded_call_impl), 1,
      RESIN_ARG_REGISTER, RESIN_X86_CTX_ARG_REG);
  resin_exec_ctx_write_resume (ctx, RESIN_PROLOG_MINIMAL, RESIN_STACK_SWITCH, cw);
  resin_exec_ctx_write_jmp_spilled (ctx, cw);

  resin_x86_writer_put_label (cw, hit);
  resin_x86_writer_put_mov_reg_reg_offset_ptr (cw, RESIN_X86_XAX, RESIN_X86_XBX,
      G_STRUCT_OFFSET (ResinIcEntry, code_start));
  resin_exec_ctx_write_spill (ctx, RESIN_X86_XAX, cw);
  resin_exec_ctx_write_epilog (ctx, RESIN_PROLOG_IC, RESIN_STACK_SWITCH, cw);
  resin_exec_ctx_write_jmp_spilled (ctx, cw);
}

static void
resin_exec_ctx_write_excluded_call_helper (ResinExecCtx * ctx,
                                         ResinX86Writer * cw)
{
  ResinCodeStore * store = ctx->store;
  gconstpointer probe = cw->code + 1;
  gconstpointer hit = cw->code + 2;
  gconstpointer miss = cw->code + 3;

  resin_exec_ctx_write_spill (ctx, RESIN_X86_XAX, cw);
  resin_x86_writer_put_push_reg (cw, RESIN_X86_XCX);
  resin_x86_writer_put_push_reg (cw, RESIN_X86_XDX);

  resin_exec_ctx_write_load_ctx_from_frame (RESIN_PROLOG_IC, RESIN_X86_XAX, cw);
  resin_x86_writer_put_lea_reg_reg_offset (cw, RESIN_X86_XAX, RESIN_X86_XAX,
      G_STRUCT_OFFSET (ResinExecCtx, pending_calls));
  resin_x86_writer_put_inc_reg_ptr (cw, RESIN_X86_PTR_DWORD, RESIN_X86_XAX);

  if ((store->key.sink_mask & (RESIN_CALL | RESIN_RET)) != 0)
  {
    resin_x86_writer_put_lea_reg_reg_offset (cw, RESIN_X86_XAX, RESIN_X86_XBX,
        resin_prolog_app_stack_offset (RESIN_PROLOG_IC) + RESIN_FRAME_DEPTH_OFFSET);
    resin_x86_writer_put_dec_reg_ptr (cw, RESIN_X86_PTR_DWORD, RESIN_X86_XAX);
  }

  resin_exec_ctx_write_load_app_stack_from_frame (RESIN_PROLOG_IC, RESIN_X86_XCX,
      cw);
  resin_x86_writer_put_mov_reg_reg_ptr (cw, RESIN_X86_XCX, RESIN_X86_XCX);
  resin_x86_writer_put_mov_reg_reg (cw, RESIN_X86_EDX, RESIN_X86_ECX);
  resin_x86_writer_put_and_reg_u32 (cw, RESIN_X86_EDX,
      ((guint32) 1 << RESIN_STALKER_EXCLUDED_CALL_RETURN_INDEX_BITS) - 1);
  resin_exec_ctx_write_load_ctx_from_frame (RESIN_PROLOG_IC, RESIN_X86_XAX, cw);
  resin_x86_writer_put_mov_reg_reg_offset_ptr (cw, RESIN_X86_XAX, RESIN_X86_XAX,
      G_STRUCT_OFFSET (ResinExecCtx, excluded_call_returns));
  resin_x86_writer_put_mov_reg_base_index_scale_offset_ptr (cw, RESIN_X86_XAX,
      RESIN_X86_XAX, RESIN_X86_XDX, sizeof (gpointer), 0);

  resin_x86_writer_put_label (cw, probe);
  resin_x86_writer_put_test_reg_reg (cw, RESIN_X86_XAX, RESIN_X86_XAX);
  resin_x86_writer_put_jcc_short_label (cw, X86_INS_JE, miss, RESIN_NO_HINT);
  resin_x86_writer_put_cmp_reg_offset_ptr_reg (cw, RESIN_X86_XAX,
      G_STRUCT_OFFSET (ResinExcludedCallReturn, real_address), RESIN_X86_XCX);
  resin_x86_writer_put_jcc_short_label (cw, X86_INS_JE, hit, RESIN_NO_HINT);
  resin_x86_writer_put_mov_reg_reg_offset_ptr (cw, RESIN_X86_XAX, RESIN_X86_XAX,
      G_STRUCT_OFFSET (ResinExcludedCallReturn, next));
  resin_x86_writer_put_jmp_short_label (cw, probe);

  resin_x86_writer_put_label (cw, hit);
  resin_x86_writer_put_mov_reg_reg_offset_ptr (cw, RESIN_X86_XCX, RESIN_X86_XAX,
      G_STRUCT_OFFSET (ResinExcludedCallReturn, continuation));
  resin_exec_ctx_write_load_app_stack_from_frame (RESIN_PROLOG_IC, RESIN_X86_XAX,
      cw);
  resin_x86_writer_put_mov_reg_ptr_reg (cw, RESIN_X86_XAX, RESIN_X86_XCX);
  resin_x86_writer_put_pop_reg (cw, RESIN_X86_XDX);
  resin_x86_writer_put_pop_reg (cw, RESIN_X86_XCX);
  resin_exec_ctx_write_epilog (ctx, RESIN_PROLOG_IC, RESIN_STACK_SWITCH, cw);
  resin_exec_ctx_write_jmp_spilled (ctx, cw);

  resin_x86_writer_put_label (cw, miss);
  resin_exec_ctx_write_load_ctx_from_frame (RESIN_PROLOG_IC, RESIN_X86_XCX, cw);
  resin_exec_ctx_write_unspill (ctx, RESIN_X86_XAX, cw);
  resin_x86_writer_put_mov_reg_offset_ptr_reg (cw, RESIN_X86_XCX,
      G_STRUCT_OFFSET (ResinExecCtx, resume_at), RESIN_X86_XAX);
  resin_x86_writer_put_pop_reg (cw, RESIN_X86_XDX);
  resin_x86_writer_put_pop_reg (cw, RESIN_X86_XCX);
  resin_exec_ctx_write_epilog (ctx, RESIN_PROLOG_IC, RESIN_STACK_SWITCH, cw);
  resin_exec_ctx_write_prolog (ctx, RESIN_PROLOG_MINIMAL, RESIN_STACK_SWITCH, cw);
  resin_exec_ctx_write_load_ctx_from_frame (RESIN_PROLOG_MINIMAL,
      RESIN_X86_CTX_ARG_REG, cw);
  resin_exec_ctx_write_load_app_stack_from_frame (RESIN_PROLOG_MINIMAL,
      RESIN_X86_XAX, cw);
  resin_x86_writer_put_call_reg_offset_ptr_with_aligned_arguments (cw,
      RESIN_CALL_CAPI, RESIN_X86_CTX_ARG_REG,
      G_STRUCT_OFFSET (ResinExecCtx, continue_excluded_call_impl), 2,
      RESIN_ARG_REGISTER, RESIN_X86_CTX_ARG_REG,
      RESIN_ARG_REGISTER, RESIN_X86_XAX);
  resin_exec_ctx_write_resume (ctx, RESIN_PROLOG_MINIMAL, RESIN_STACK_SWITCH, cw);
  resin_exec_ctx_write_jmp_spilled (ctx, cw);
}

static void
resin_exec_ctx_get_branch_target_address (ResinExecCtx * ctx,
                                        const ResinBranchTarget * target,
                                        ResinGeneratorContext * gc,
                                        ResinX86Writer * cw)
{
  if (!target->is_indirect)
  {
    if (target->base == X86_REG_INVALID)
    {
      resin_x86_writer_put_mov_reg_address (cw, RESIN_X86_XAX,
          RESIN_ADDRESS (target->absolute_address));
    }
    else
    {
      resin_exec_ctx_load_real_register_into (ctx, RESIN_X86_XAX,
          resin_x86_reg_from_capstone (target->base), target->origin_ip, gc, cw);
    }
  }
  else if (target->base == X86_REG_INVALID && target->index == X86_REG_INVALID)
  {
    g_assert (target->scale == 1);
    g_assert (target->absolute_address != NULL);
    g_assert (target->relative_offset == 0);

#if GLIB_SIZEOF_VOID_P == 8
    if (target->pfx_seg == X86_REG_FS || target->pfx_seg == X86_REG_GS)
    {
      const guint8 mov_rax_sib_disp32[] = { 0x48, 0x8b, 0x04, 0x25 };
      const gint32 disp_le = GINT32_TO_LE ((gint32) GPOINTER_TO_SIZE (
          target->absolute_address));

      resin_write_segment_prefix (target->pfx_seg, cw);
      resin_x86_writer_put_bytes (cw, mov_rax_sib_disp32,
          sizeof (mov_rax_sib_disp32));
      resin_x86_writer_put_bytes (cw, (const guint8 *) &disp_le,
          sizeof (disp_le));
    }
    else
    {
      resin_x86_writer_put_mov_reg_address (cw, RESIN_X86_XAX,
          RESIN_ADDRESS (target->absolute_address));
      resin_x86_writer_put_mov_reg_reg_ptr (cw, RESIN_X86_RAX, RESIN_X86_RAX);
    }
#else
    resin_write_segment_prefix (target->pfx_seg, cw);
    resin_x86_writer_put_u8 (cw, 0xa1);
    resin_x86_writer_put_bytes (cw, (guint8 *) &target->absolute_address,
        sizeof (target->absolute_address));
#endif
  }
  else
  {
    resin_x86_writer_put_push_reg (cw, RESIN_X86_XDX);

    resin_exec_ctx_load_real_register_into (ctx, RESIN_X86_XAX,
        resin_x86_reg_from_capstone (target->base), target->origin_ip, gc, cw);
    resin_exec_ctx_load_real_register_into (ctx, RESIN_X86_XDX,
        resin_x86_reg_from_capstone (target->index), target->origin_ip, gc, cw);
    resin_write_segment_prefix (target->pfx_seg, cw);
    resin_x86_writer_put_mov_reg_base_index_scale_offset_ptr (cw, RESIN_X86_XAX,
        RESIN_X86_XAX, RESIN_X86_XDX, target->scale,
        target->relative_offset);

    resin_x86_writer_put_pop_reg (cw, RESIN_X86_XDX);
  }
}

static void
resin_exec_ctx_load_real_register_into (ResinExecCtx * ctx,
                                      ResinX86Reg target_register,
                                      ResinX86Reg source_register,
                                      gpointer ip,
                                      ResinGeneratorContext * gc,
                                      ResinX86Writer * cw)
{
  switch (gc->opened_prolog)
  {
    case RESIN_PROLOG_MINIMAL:
      resin_exec_ctx_load_real_register_from_minimal_frame_into (ctx,
          target_register, source_register, ip, gc, cw);
      break;
    case RESIN_PROLOG_FULL:
      resin_exec_ctx_load_real_register_from_full_frame_into (ctx,
          target_register, source_register, ip, gc, cw);
      break;
    case RESIN_PROLOG_IC:
      resin_exec_ctx_load_real_register_from_ic_frame_into (ctx, target_register,
          source_register, ip, gc, cw);
      break;
    default:
      g_assert_not_reached ();
      break;
  }
}

static void
resin_exec_ctx_load_real_register_from_minimal_frame_into (
    ResinExecCtx * ctx,
    ResinX86Reg target_register,
    ResinX86Reg source_register,
    gpointer ip,
    ResinGeneratorContext * gc,
    ResinX86Writer * cw)
{
  ResinX86Reg source_meta;

  source_meta = resin_x86_meta_reg_from_real_reg (source_register);

  if (source_meta >= RESIN_X86_XAX && source_meta <= RESIN_X86_XBX)
  {
    resin_x86_writer_put_mov_reg_reg_offset_ptr (cw, target_register,
        RESIN_X86_XBX,
        RESIN_STATE_PRESERVE_TOPMOST_REGISTER_INDEX * sizeof (gpointer) -
        ((source_meta - RESIN_X86_XAX) * sizeof (gpointer)));
  }
#if GLIB_SIZEOF_VOID_P == 8
  else if (source_meta >= RESIN_X86_XSI && source_meta <= RESIN_X86_XDI)
  {
    resin_x86_writer_put_mov_reg_reg_offset_ptr (cw, target_register,
        RESIN_X86_XBX,
        RESIN_STATE_PRESERVE_TOPMOST_REGISTER_INDEX * sizeof (gpointer) -
        ((source_meta - 2 - RESIN_X86_XAX) * sizeof (gpointer)));
  }
  else if (source_meta >= RESIN_X86_R8 && source_meta <= RESIN_X86_R11)
  {
    resin_x86_writer_put_mov_reg_reg_offset_ptr (cw, target_register,
        RESIN_X86_XBX,
        RESIN_STATE_PRESERVE_TOPMOST_REGISTER_INDEX * sizeof (gpointer) -
        ((source_meta - 2 - RESIN_X86_RAX) * sizeof (gpointer)));
  }
#endif
  else if (source_meta == RESIN_X86_XSP)
  {
    resin_exec_ctx_write_load_app_stack_from_frame (RESIN_PROLOG_MINIMAL,
        target_register, cw);
  }
  else if (source_meta == RESIN_X86_XIP)
  {
    resin_x86_writer_put_mov_reg_address (cw, target_register, RESIN_ADDRESS (ip));
  }
  else if (source_meta == RESIN_X86_NONE)
  {
    resin_x86_writer_put_xor_reg_reg (cw, target_register, target_register);
  }
  else
  {
    resin_x86_writer_put_mov_reg_reg (cw, target_register, source_register);
  }
}

static void
resin_exec_ctx_load_real_register_from_full_frame_into (ResinExecCtx * ctx,
                                                      ResinX86Reg target_register,
                                                      ResinX86Reg source_register,
                                                      gpointer ip,
                                                      ResinGeneratorContext * gc,
                                                      ResinX86Writer * cw)
{
  ResinX86Reg source_meta;

  source_meta = resin_x86_meta_reg_from_real_reg (source_register);

  if (source_meta >= RESIN_X86_XAX && source_meta <= RESIN_X86_XBX)
  {
    resin_x86_writer_put_mov_reg_reg_offset_ptr (cw, target_register,
        RESIN_X86_XBX, RESIN_FULL_PROLOG_GPR_TOP_OFFSET -
        ((source_meta - RESIN_X86_XAX + 1) * sizeof (gpointer)));
  }
  else if (source_meta >= RESIN_X86_XBP && source_meta <= RESIN_X86_XDI)
  {
    resin_x86_writer_put_mov_reg_reg_offset_ptr (cw, target_register,
        RESIN_X86_XBX, RESIN_FULL_PROLOG_GPR_TOP_OFFSET -
        ((source_meta - RESIN_X86_XAX + 1) * sizeof (gpointer)));
  }
#if GLIB_SIZEOF_VOID_P == 8
  else if (source_meta >= RESIN_X86_R8 && source_meta <= RESIN_X86_R15)
  {
    resin_x86_writer_put_mov_reg_reg_offset_ptr (cw, target_register,
        RESIN_X86_XBX, RESIN_FULL_PROLOG_GPR_TOP_OFFSET -
        ((source_meta - RESIN_X86_RAX + 1) * sizeof (gpointer)));
  }
#endif
  else if (source_meta == RESIN_X86_XSP)
  {
    resin_exec_ctx_write_load_app_stack_from_frame (RESIN_PROLOG_FULL,
        target_register, cw);
  }
  else if (source_meta == RESIN_X86_XIP)
  {
    resin_x86_writer_put_mov_reg_address (cw, target_register, RESIN_ADDRESS (ip));
  }
  else if (source_meta == RESIN_X86_NONE)
  {
    resin_x86_writer_put_xor_reg_reg (cw, target_register, target_register);
  }
  else
  {
    resin_x86_writer_put_mov_reg_reg (cw, target_register, source_register);
  }
}

static void
resin_exec_ctx_load_real_register_from_ic_frame_into (ResinExecCtx * ctx,
                                                    ResinX86Reg target_register,
                                                    ResinX86Reg source_register,
                                                    gpointer ip,
                                                    ResinGeneratorContext * gc,
                                                    ResinX86Writer * cw)
{
  ResinX86Reg source_meta;

  source_meta = resin_x86_meta_reg_from_real_reg (source_register);

  if (source_meta == RESIN_X86_XAX)
  {
    resin_x86_writer_put_mov_reg_reg_offset_ptr (cw, target_register, RESIN_X86_XBX,
        2 * sizeof (gpointer));
  }
  else if (source_meta == RESIN_X86_XBX)
  {
    resin_x86_writer_put_mov_reg_reg_ptr (cw, target_register, RESIN_X86_XBX);
  }
  else if (source_meta == RESIN_X86_XSP)
  {
    resin_exec_ctx_write_load_app_stack_from_frame (RESIN_PROLOG_IC,
        target_register, cw);
  }
  else if (source_meta == RESIN_X86_XIP)
  {
    resin_x86_writer_put_mov_reg_address (cw, target_register, RESIN_ADDRESS (ip));
  }
  else if (source_meta == RESIN_X86_NONE)
  {
    resin_x86_writer_put_xor_reg_reg (cw, target_register, target_register);
  }
  else
  {
    resin_x86_writer_put_mov_reg_reg (cw, target_register, source_register);
  }
}

void
_resin_exec_block_write_trampoline (ResinExecBlock * block)
{
  ResinCodeStore * store = block->store;
  ResinX86Writer * cw = &store->writers.code_writer;
  gpointer trampoline = _resin_exec_block_get_trampoline (block);

  resin_reset_store_writer (cw, store, block->code_slab->pool, trampoline);

  if (store->stalker->uses_thread_cells)
  {
    resin_write_mov_thread_ptr_reg (cw,
        resin_thread_cell_layout (block->store->ctx_slot,
            RESIN_EXEC_CTX_CELL_SPILL), RESIN_X86_XAX);
  }
  else
  {
    resin_exec_ctx_write_spill (store->owner, RESIN_X86_XAX, cw);
  }
#if GLIB_SIZEOF_VOID_P == 8
  if (cw->addressing == RESIN_X86_ADDRESSING_SLOTTED)
    resin_x86_writer_put_mov_reg_address (cw, RESIN_X86_RAX, RESIN_ADDRESS (block));
  else if (_resin_stalker_can_jump (cw->pc + RESIN_RIP_DISP32_OFFSET,
        RESIN_ADDRESS (block)))
    resin_write_lea_xax_near_address (cw, RESIN_ADDRESS (block));
  else
    resin_x86_writer_put_mov_reg_u64 (cw, RESIN_X86_RAX, RESIN_ADDRESS (block));
#else
  resin_x86_writer_put_mov_reg_address (cw, RESIN_X86_EAX, RESIN_ADDRESS (block));
#endif
  resin_x86_writer_put_nop_padding (cw, RESIN_STALKER_TRAMPOLINE_SIZE -
      RESIN_JMP_REL32_SIZE - resin_x86_writer_offset (cw));
  resin_write_jmp_rel32 (cw, RESIN_ADDRESS (block->code_slab->invalidators[0]));

  resin_x86_writer_flush (cw);
  g_assert (resin_x86_writer_offset (cw) == RESIN_STALKER_TRAMPOLINE_SIZE);
}

void
_resin_exec_block_route_entry (ResinExecBlock * block,
                             gconstpointer target,
                             ResinFieldWriteMode mode,
                             ResinCodeWriteBatch * batch)
{
  gpointer field = _resin_exec_block_get_patch_point (block);

  _resin_code_store_update_field (block->store, &block->code_slab->slab, field,
      _resin_stalker_encode_jump (RESIN_ADDRESS (field),
        RESIN_ADDRESS (_resin_exec_block_resolve_entry (block, target))),
      mode, batch);
}

guint32
_resin_stalker_encode_jump (ResinAddress field,
                          ResinAddress target)
{
  if (target == 0)
    return 0;

  return GUINT32_TO_LE ((guint32) (target - (field + sizeof (guint32))));
}

gboolean
_resin_stalker_can_jump (ResinAddress field,
                       ResinAddress target)
{
#if GLIB_SIZEOF_VOID_P == 8
  const gint64 distance =
      (gint64) target - (gint64) (field + sizeof (guint32));

  return (guint64) ABS (distance) <= resin_jump_reach;
#else
  const gint32 distance = (gint32) (target - (field + sizeof (guint32)));

  return (guint32) ABS (distance) <= resin_jump_reach;
#endif
}

gsize
_resin_exec_ctx_put_far_link_stub (ResinExecCtx * ctx,
                                 ResinCodeSlab * code_slab,
                                 gpointer code,
                                 gpointer target)
{
  ResinX86Writer * cw = &ctx->store->writers.code_writer;
  ResinAddress body = RESIN_ADDRESS (target) + RESIN_STALKER_BODY_OFFSET;

  resin_reset_store_writer (cw, ctx->store, code_slab->pool, code);

#if GLIB_SIZEOF_VOID_P == 8
  if (cw->addressing == RESIN_X86_ADDRESSING_SLOTTED ||
      _resin_stalker_can_jump (cw->pc + 1, body))
    resin_x86_writer_put_jmp_address (cw, body);
  else
    resin_write_jmp_far (cw, body);
#else
  resin_x86_writer_put_jmp_address (cw, body);
#endif

  resin_x86_writer_flush (cw);

  return resin_x86_writer_offset (cw);
}

ResinAddress
_resin_stalker_decode_code_address (ResinAddress address,
                                  ResinExecBlockFlags * mode)
{
  *mode = 0;
  return address;
}

ResinAddress
_resin_stalker_encode_code_address (ResinAddress address,
                                  ResinExecBlockFlags mode)
{
  return address;
}

ResinCpuFeatures
_resin_stalker_query_code_features (ResinStalker * self)
{
  return self->cpu_features & (RESIN_CPU_AVX2 | RESIN_CPU_AVX512);
}

ResinAddress
_resin_stalker_get_recompile_impl (void)
{
  return RESIN_ADDRESS (resin_exec_ctx_recompile_and_switch_block);
}

gboolean
_resin_stalker_has_call_probes_at (ResinStalker * self,
                                 gconstpointer address)
{
  gboolean has_probes;

  if (!self->any_probes_attached)
    return FALSE;

  resin_spinlock_acquire (&self->probe_lock);
  has_probes = g_hash_table_contains (self->probe_array_by_address, address);
  resin_spinlock_release (&self->probe_lock);

  return has_probes;
}

void
_resin_code_store_writers_init_logs (ResinCodeStoreWriters * self)
{
  resin_metal_array_init (&self->code_references, sizeof (ResinX86Reference));
  resin_metal_array_init (&self->slow_references, sizeof (ResinX86Reference));
}

void
_resin_code_store_writers_clear_logs (ResinCodeStoreWriters * self)
{
  resin_metal_array_free (&self->slow_references);
  resin_metal_array_free (&self->code_references);
}

void
_resin_code_store_start_logging_references (ResinCodeStore * self)
{
  ResinCodeStoreWriters * writers = &self->writers;

  resin_metal_array_remove_all (&writers->code_references);
  resin_metal_array_remove_all (&writers->slow_references);

  writers->code_writer.reference_log = &writers->code_references;
  writers->slow_writer.reference_log = &writers->slow_references;
}

void
_resin_code_store_stop_logging_references (ResinCodeStore * self,
                                         ResinMetalArray * references)
{
  ResinCodeStoreWriters * writers = &self->writers;

  writers->code_writer.reference_log = NULL;
  writers->slow_writer.reference_log = NULL;

  resin_metal_array_remove_all (references);
  resin_append_code_references (references, &writers->code_references, 0);
  resin_append_code_references (references, &writers->slow_references, 0);
}

void
_resin_code_store_peek_references (ResinCodeStore * self,
                                 ResinMetalArray * references)
{
  ResinCodeReferenceMark start = { 0, };

  resin_metal_array_remove_all (references);
  _resin_code_store_collect_references_since (self, &start, references);
}

void
_resin_code_store_mark_references (ResinCodeStore * self,
                                 ResinCodeReferenceMark * mark)
{
  ResinCodeStoreWriters * writers = &self->writers;

  mark->code_references = writers->code_references.length;
  mark->slow_references = writers->slow_references.length;
  mark->code_literals = 0;
  mark->slow_literals = 0;
}

void
_resin_code_store_collect_references_since (ResinCodeStore * self,
                                          const ResinCodeReferenceMark * mark,
                                          ResinMetalArray * references)
{
  ResinCodeStoreWriters * writers = &self->writers;

  resin_append_code_references (references, &writers->code_references,
      mark->code_references);
  resin_append_code_references (references, &writers->slow_references,
      mark->slow_references);
}

static void
resin_append_code_references (ResinMetalArray * references,
                            ResinMetalArray * log,
                            guint start)
{
  guint i;

  resin_metal_array_ensure_capacity (references,
      references->length + log->length - start);

  for (i = start; i != log->length; i++)
  {
    const ResinX86Reference * entry = resin_metal_array_element_at (log, i);
    ResinCodeReference * reference = resin_metal_array_append (references);

    if (entry->kind == RESIN_X86_REFERENCE_ADDRESS)
    {
      reference->kind = RESIN_CODE_REFERENCE_ADDRESS;
      reference->form = RESIN_CACHED_FIXUP_FORM_SLOT;
    }
    else
    {
      reference->kind = RESIN_CODE_REFERENCE_PC_RELATIVE;
      reference->form = (entry->size == 1)
          ? RESIN_X86_FIXUP_FORM_REL8
          : RESIN_X86_FIXUP_FORM_REL32;
    }
    reference->field = entry->field;
    reference->target = entry->target;
  }
}

void
_resin_code_store_log_address (ResinCodeStore * self,
                             ResinAddress field,
                             ResinAddress target)
{
  ResinX86Reference * reference;

  reference = resin_metal_array_append (&self->writers.code_references);
  reference->kind = RESIN_X86_REFERENCE_ADDRESS;
  reference->size = sizeof (guint64);
  reference->field = field;
  reference->pc = field + sizeof (guint64);
  reference->target = target;
}

guint
_resin_stalker_measure_fixup_form (ResinCachedFixupForm form)
{
  switch (form)
  {
    case RESIN_X86_FIXUP_FORM_REL8:
      return sizeof (gint8);
    case RESIN_X86_FIXUP_FORM_REL32:
      return sizeof (gint32);
    default:
      return 0;
  }
}

gboolean
_resin_stalker_apply_fixup_form (ResinCachedFixupForm form,
                               guint8 * field,
                               ResinAddress field_address,
                               ResinAddress target)
{
  gint64 distance;

  switch (form)
  {
    case RESIN_X86_FIXUP_FORM_REL8:
      distance = (gint64) target - (gint64) (field_address + sizeof (gint8));
      if (!RESIN_IS_WITHIN_INT8_RANGE (distance))
        return FALSE;
      *field = (guint8) distance;
      return TRUE;
    case RESIN_X86_FIXUP_FORM_REL32:
    {
      gint32 raw;

      distance = (gint64) target - (gint64) (field_address + sizeof (gint32));
      if (!RESIN_IS_WITHIN_INT32_RANGE (distance))
        return FALSE;
      raw = GINT32_TO_LE ((gint32) distance);
      memcpy (field, &raw, sizeof (raw));
      return TRUE;
    }
    default:
      return FALSE;
  }
}

ResinAddress
_resin_stalker_decode_jump (guint32 value,
                          ResinAddress field)
{
  return field + sizeof (guint32) + (gint64) (gint32) GUINT32_FROM_LE (value);
}

gboolean
_resin_exec_block_enters_through (ResinExecBlock * block,
                                gconstpointer target)
{
  const guint32 * field = _resin_exec_block_get_patch_point (block);

  return *field ==
      _resin_stalker_encode_jump (RESIN_ADDRESS (field), RESIN_ADDRESS (target));
}

void
_resin_exec_ctx_restore_blocks (ResinExecCtx * ctx,
                              const ResinStalkerCachedBlock * available_blocks,
                              guint n_blocks,
                              const ResinStalkerCachedBlock * requested_block,
                              ResinStalkerRestoreResult * results)
{
  ResinStalkerTransformer * transformer = ctx->store->key.transformer;
  ResinStalkerTransformerInterface * iface;

  iface = RESIN_STALKER_TRANSFORMER_GET_IFACE (transformer);
  if (iface->restore_blocks == NULL || n_blocks == 0)
    return;

  ctx->pending_calls++;
  iface->restore_blocks (transformer, available_blocks, n_blocks,
      requested_block, results);
  ctx->pending_calls--;
}

gboolean
_resin_exec_ctx_may_link_image (ResinExecCtx * ctx)
{
  return (ctx->store->key.sink_mask & RESIN_COMPILE) == 0 &&
      !resin_exec_ctx_consults_switch_callback (ctx);
}

void
_resin_cache_image_write_templates (const ResinCacheRecipe * recipe,
                                  ResinCacheImageTemplates * templates)
{
  resin_cache_image_write_helpers (recipe, templates);
  resin_cache_image_write_trampoline (recipe, templates);
  resin_cache_image_write_far_link_stub (recipe, templates);
  resin_cache_image_write_late_link_stub (recipe, templates);
}

static void
resin_cache_image_write_helpers (const ResinCacheRecipe * recipe,
                               ResinCacheImageTemplates * templates)
{
  ResinMetalArray * code = &templates->helpers_code;
  ResinStalker * stalker;
  ResinExecCtxSlot * slot;
  ResinCodeStore * store;
  ResinExecCtx * ctx;
  ResinHelperLiterals literals;
  ResinMetalArray references;
  ResinX86Writer cw;
  guint i;

  stalker = resin_internal_calloc (1, sizeof (ResinStalker));
  stalker->cpu_features = recipe->code_features;
  stalker->uses_thread_cells = TRUE;

  slot = resin_internal_calloc (1, sizeof (ResinExecCtxSlot));
  slot->n_cells = recipe->n_exec_ctx_cells;
  slot->has_layout = TRUE;
  for (i = 0; i != recipe->n_exec_ctx_cells; i++)
    slot->cells[i].layout = recipe->exec_ctx_cells[i];

  store = resin_internal_calloc (1, sizeof (ResinCodeStore));
  store->stalker = stalker;
  store->ctx_slot = slot;
  store->key.sink_mask = recipe->sink_mask;
  store->key.user_data_use = recipe->user_data_use;
  store->branch_target_index_bits = recipe->branch_target_index_bits;

  ctx = resin_internal_calloc (1, sizeof (ResinExecCtx));
  ctx->stalker = stalker;
  ctx->store = store;

  resin_metal_array_ensure_capacity (code, 2 * RESIN_CACHE_IMAGE_PAGE_SIZE);
  memset (code->data, 0, 2 * RESIN_CACHE_IMAGE_PAGE_SIZE);

  literals.data = (guint8 *) code->data + RESIN_CACHE_IMAGE_PAGE_SIZE;
  literals.pc = RESIN_CACHE_IMAGE_PAGE_SIZE;
  literals.size = 0;

  resin_metal_array_init (&references, sizeof (ResinX86Reference));

  resin_x86_writer_init (&cw, code->data);
  cw.pc = 0;
  cw.addressing = RESIN_X86_ADDRESSING_SLOTTED;
  cw.slot_func = resin_take_helper_literal;
  cw.slot_data = &literals;
  cw.reference_log = &references;

  for (i = 0; i != RESIN_STALKER_N_HELPERS; i++)
  {
    templates->helpers[i] = resin_x86_writer_offset (&cw);
    store->helpers[i] = GSIZE_TO_POINTER (templates->helpers[i]);
    resin_helper_writers[i] (ctx, &cw);
  }
  resin_x86_writer_flush (&cw);

  templates->helpers_literals = RESIN_CACHE_IMAGE_PAGE_SIZE;
  code->length = RESIN_CACHE_IMAGE_PAGE_SIZE + literals.size;

  resin_append_code_references (&templates->helper_references, &references, 0);

  cw.reference_log = NULL;
  resin_x86_writer_clear (&cw);
  resin_metal_array_free (&references);

  resin_internal_free (ctx);
  resin_internal_free (store);
  resin_internal_free (slot);
  resin_internal_free (stalker);
}

static ResinAddress
resin_take_helper_literal (ResinX86Writer * cw,
                         ResinAddress value,
                         gpointer user_data)
{
  ResinHelperLiterals * literals = user_data;
  ResinAddress slot;
  guint64 raw;

  if (value < RESIN_CACHE_IMAGE_PAGE_SIZE)
    return 0;

  slot = literals->pc + literals->size;
  raw = GUINT64_TO_LE (value);
  memcpy (literals->data + literals->size, &raw, sizeof (raw));
  literals->size += sizeof (raw);

  resin_log_reference (cw, RESIN_X86_REFERENCE_ADDRESS, slot, sizeof (raw), value);

  return slot;
}

static void
resin_cache_image_write_trampoline (const ResinCacheRecipe * recipe,
                                  ResinCacheImageTemplates * templates)
{
  ResinCacheImageStubTemplates * stubs = &templates->stubs;
  const guint8 mov_rax_rip[] = { 0x48, 0x8b, 0x05, 0x00, 0x00, 0x00, 0x00 };
  const guint8 jmp_rel32[] = { 0xe9, 0x00, 0x00, 0x00, 0x00 };
  ResinX86Writer cw;

  resin_x86_writer_init (&cw, stubs->trampoline);
  cw.pc = 0;

  resin_write_mov_thread_ptr_reg (&cw,
      resin_recipe_cell_layout (recipe, RESIN_EXEC_CTX_CELL_SPILL), RESIN_X86_RAX);
  resin_x86_writer_put_bytes (&cw, mov_rax_rip, sizeof (mov_rax_rip));
  stubs->trampoline_literal_reference =
      resin_x86_writer_offset (&cw) - sizeof (guint32);
  resin_x86_writer_put_nop_padding (&cw, RESIN_STALKER_TRAMPOLINE_SIZE -
      sizeof (jmp_rel32) - resin_x86_writer_offset (&cw));
  resin_x86_writer_put_bytes (&cw, jmp_rel32, sizeof (jmp_rel32));
  stubs->trampoline_invalidator_reference =
      resin_x86_writer_offset (&cw) - sizeof (guint32);
  resin_x86_writer_flush (&cw);

  resin_x86_writer_clear (&cw);
}

static void
resin_cache_image_write_far_link_stub (const ResinCacheRecipe * recipe,
                                     ResinCacheImageTemplates * templates)
{
  ResinCacheImageStubTemplates * stubs = &templates->stubs;
  const ResinThreadCellLayout * spill = resin_recipe_cell_layout (recipe,
      RESIN_EXEC_CTX_CELL_SPILL);
  const guint8 mov_rcx_rip[] = { 0x48, 0x8b, 0x0d, 0x00, 0x00, 0x00, 0x00 };
  const guint8 mov_rcx_rcx_ptr[] = { 0x48, 0x8b, 0x09 };
  const guint8 xchg_rcx_sib_disp32[] = { 0x48, 0x87, 0x0c, 0x25 };
  const guint32 spill_le = GUINT32_TO_LE (resin_thread_cell_displacement (spill));
  ResinX86Writer cw;

  resin_x86_writer_init (&cw, stubs->far_link_stub);
  cw.pc = 0;

  resin_write_mov_thread_ptr_reg (&cw, spill, RESIN_X86_RCX);
  resin_x86_writer_put_bytes (&cw, mov_rcx_rip, sizeof (mov_rcx_rip));
  stubs->far_link_stub_reference =
      resin_x86_writer_offset (&cw) - sizeof (guint32);
  resin_x86_writer_put_bytes (&cw, mov_rcx_rcx_ptr, sizeof (mov_rcx_rcx_ptr));
  resin_write_thread_segment_prefix (spill, &cw);
  resin_x86_writer_put_bytes (&cw, xchg_rcx_sib_disp32,
      sizeof (xchg_rcx_sib_disp32));
  resin_x86_writer_put_bytes (&cw, (const guint8 *) &spill_le,
      sizeof (spill_le));
  resin_write_jmp_thread_ptr (&cw, spill);
  resin_x86_writer_flush (&cw);

  templates->far_link_stub_size =
      RESIN_ALIGN_SIZE (resin_x86_writer_offset (&cw), RESIN_CACHE_SLOT_SIZE);

  resin_x86_writer_clear (&cw);
}

static void
resin_cache_image_write_late_link_stub (const ResinCacheRecipe * recipe,
                                      ResinCacheImageTemplates * templates)
{
  ResinCacheImageStubTemplates * stubs = &templates->stubs;
  const ResinThreadCellLayout * spill = resin_recipe_cell_layout (recipe,
      RESIN_EXEC_CTX_CELL_SPILL);
  const guint8 mov_rcx_rip[] = { 0x48, 0x8b, 0x0d, 0x00, 0x00, 0x00, 0x00 };
  const guint8 jmp_rip[] = { 0xff, 0x25, 0x00, 0x00, 0x00, 0x00 };
  const guint8 jmp_rel32[] = { 0xe9, 0x00, 0x00, 0x00, 0x00 };
  ResinX86Writer cw;
  gconstpointer unresolved;

  resin_x86_writer_init (&cw, stubs->late_link_stub);
  cw.pc = 0;
  unresolved = cw.code + 1;

  resin_write_mov_thread_ptr_reg (&cw, spill, RESIN_X86_RCX);
  resin_x86_writer_put_bytes (&cw, mov_rcx_rip, sizeof (mov_rcx_rip));
  stubs->late_link_stub_cell_loads[0] =
      resin_x86_writer_offset (&cw) - sizeof (guint32);
  resin_x86_writer_put_jcc_short_label (&cw, X86_INS_JRCXZ, unresolved,
      RESIN_NO_HINT);
  resin_write_mov_reg_thread_ptr (&cw, RESIN_X86_RCX, spill);
  resin_x86_writer_put_bytes (&cw, jmp_rip, sizeof (jmp_rip));
  stubs->late_link_stub_cell_loads[1] =
      resin_x86_writer_offset (&cw) - sizeof (guint32);

  resin_x86_writer_put_label (&cw, unresolved);
  resin_write_mov_reg_thread_ptr (&cw, RESIN_X86_RCX, spill);
  resin_x86_writer_put_bytes (&cw, jmp_rel32, sizeof (jmp_rel32));
  stubs->late_link_stub_miss = resin_x86_writer_offset (&cw) - sizeof (guint32);
  resin_x86_writer_flush (&cw);

  templates->late_link_stub_size = resin_x86_writer_offset (&cw);

  resin_x86_writer_clear (&cw);
}

static const ResinThreadCellLayout *
resin_recipe_cell_layout (const ResinCacheRecipe * recipe,
                        ResinExecCtxCell cell)
{
  return &recipe->exec_ctx_cells[cell];
}

void
_resin_cache_image_put_late_link_stub (const ResinCacheImageTemplates * self,
                                     guint8 * code,
                                     ResinAddress pc,
                                     ResinAddress cell,
                                     ResinAddress miss_target)
{
  const ResinCacheImageStubTemplates * stubs = &self->stubs;
  const ResinAddress miss = pc + stubs->late_link_stub_miss;
  guint i;
  guint32 jump;

  memcpy (code, stubs->late_link_stub, self->late_link_stub_size);

  for (i = 0; i != G_N_ELEMENTS (stubs->late_link_stub_cell_loads); i++)
  {
    const guint32 load = stubs->late_link_stub_cell_loads[i];

    _resin_stalker_apply_fixup_form (RESIN_X86_FIXUP_FORM_REL32, code + load,
        pc + load, cell);
  }

  jump = _resin_stalker_encode_jump (miss, miss_target);
  memcpy (code + stubs->late_link_stub_miss, &jump, sizeof (jump));
}

void
_resin_cache_image_put_far_link_stub (const ResinCacheImageTemplates * self,
                                    guint8 * code,
                                    ResinAddress pc,
                                    ResinAddress literal,
                                    ResinExecBlockFlags mode)
{
  const ResinCacheImageStubTemplates * stubs = &self->stubs;
  const guint32 reference = stubs->far_link_stub_reference;

  memcpy (code, stubs->far_link_stub, self->far_link_stub_size);

  _resin_stalker_apply_fixup_form (RESIN_X86_FIXUP_FORM_REL32, code + reference,
      pc + reference, literal);
}

gboolean
_resin_cache_image_put_trampoline (const ResinCacheImageTemplates * self,
                                 guint8 * code,
                                 ResinAddress pc,
                                 ResinAddress literal,
                                 ResinAddress helpers,
                                 ResinExecBlockFlags mode)
{
  const ResinCacheImageStubTemplates * stubs = &self->stubs;
  const guint32 literal_reference = stubs->trampoline_literal_reference;
  const guint32 invalidator_reference = stubs->trampoline_invalidator_reference;
  guint8 trampoline[RESIN_STALKER_TRAMPOLINE_SIZE];
  gboolean encoded;

  memcpy (trampoline, stubs->trampoline, sizeof (trampoline));
  encoded = _resin_stalker_apply_fixup_form (RESIN_X86_FIXUP_FORM_REL32,
        trampoline + literal_reference, pc + literal_reference, literal) &&
      _resin_stalker_apply_fixup_form (RESIN_X86_FIXUP_FORM_REL32,
        trampoline + invalidator_reference, pc + invalidator_reference,
        helpers + self->helpers[RESIN_HELPER_INVALIDATOR]);

  memcpy (code, trampoline, sizeof (trampoline));

  return encoded;
}

static void
resin_exec_block_backpatch_call (ResinExecBlock * block,
                               ResinExecCtx * ctx,
                               ResinExecBlock * from,
                               gpointer from_insn,
                               gsize code_offset,
                               ResinPrologType opened_prolog,
                               gpointer ret_real_address,
                               gsize ret_code_offset)
{
  gboolean just_unfollowed;
  gpointer target;

  just_unfollowed = block == NULL;
  if (just_unfollowed)
    return;

  if (!resin_exec_ctx_may_now_backpatch (ctx, block))
    return;

  if (!resin_exec_ctx_query_link_target (ctx, block, block, from_insn, &target))
    return;

  if (!_resin_code_store_link (ctx->store, ctx, from,
        code_offset + RESIN_JMP_FIELD_OFFSET, target))
  {
    return;
  }

  if (ctx->observer != NULL)
  {
    ResinBackpatch p;

    p.type = RESIN_BACKPATCH_CALL;
    p.to = block->real_start;
    p.from = from->real_start;
    p.from_insn = from_insn;
    p.call.code_offset = code_offset;
    p.call.opened_prolog = opened_prolog;
    p.call.ret_real_address = ret_real_address;
    p.call.ret_code_offset = ret_code_offset;

    resin_stalker_observer_notify_backpatch (ctx->observer, &p, sizeof (p));
  }
}

static void
resin_exec_block_backpatch_jmp (ResinExecBlock * block,
                              ResinExecCtx * ctx,
                              ResinExecBlock * from,
                              gpointer from_insn,
                              guint id,
                              gsize code_offset,
                              ResinPrologType opened_prolog)
{
  gboolean just_unfollowed;
  gpointer target;

  just_unfollowed = block == NULL;
  if (just_unfollowed)
    return;

  if (!resin_exec_ctx_may_now_backpatch (ctx, block))
    return;

  if (!resin_exec_ctx_query_link_target (ctx, from, block, from_insn, &target))
    return;

  if (!_resin_code_store_link (ctx->store, ctx, from, code_offset +
        ((id == X86_INS_JMP) ? RESIN_JMP_FIELD_OFFSET : RESIN_JCC_FIELD_OFFSET),
        target))
  {
    return;
  }

  if (ctx->observer != NULL)
  {
    ResinBackpatch p;

    p.type = RESIN_BACKPATCH_JMP;
    p.to = block->real_start;
    p.from = from->real_start;
    p.from_insn = from_insn;
    p.jmp.id = id;
    p.jmp.code_offset = code_offset;
    p.jmp.opened_prolog = opened_prolog;

    resin_stalker_observer_notify_backpatch (ctx->observer, &p, sizeof (p));
  }
}

static void
resin_exec_block_backpatch_inline_cache (ResinExecBlock * block,
                                       ResinExecCtx * ctx,
                                       ResinExecBlock * from,
                                       gpointer from_insn)
{
  gboolean just_unfollowed;
  gpointer target;
  gboolean published;

  just_unfollowed = block == NULL;
  if (just_unfollowed)
    return;

  if (!resin_exec_ctx_may_now_backpatch (ctx, block))
    return;

  if (!resin_exec_ctx_query_link_target (ctx, from, block, from_insn, &target))
    return;

  if (from->ic_entries == NULL)
    return;

  if (target == block->code_start)
  {
    published = _resin_code_store_publish_ic_entry (ctx->store,
        from->ic_entries, _resin_exec_block_get_ic_entry (block));
  }
  else
  {
    published = _resin_code_store_publish_new_ic_entry (ctx->store,
        from->ic_entries, block->real_start, target);
  }
  if (!published)
    return;

  if (ctx->observer != NULL)
  {
    ResinBackpatch p;

    p.type = RESIN_BACKPATCH_INLINE_CACHE;
    p.to = block->real_start;
    p.from = from->real_start;
    p.from_insn = from_insn;

    resin_stalker_observer_notify_backpatch (ctx->observer, &p, sizeof (p));
  }
}

static void
resin_exec_block_backpatch_call_inline_cache (ResinExecBlock * block,
                                            ResinExecCtx * ctx,
                                            ResinExecBlock * from,
                                            gpointer from_insn)
{
  gboolean exclusions_suspended;

  exclusions_suspended = ctx->activation_target != NULL;
  if (exclusions_suspended && block != NULL &&
      _resin_code_store_is_excluding_call (ctx->store, block->real_start))
  {
    return;
  }

  resin_exec_block_backpatch_inline_cache (block, ctx, from, from_insn);
}

static void
resin_exec_block_backpatch_excluded_call (ResinExecBlock * block,
                                        ResinExecCtx * ctx,
                                        ResinIcEntry * entry,
                                        gpointer from_insn)
{
  gboolean exclusions_suspended, published_to_ic, published_to_call_targets;

  exclusions_suspended = ctx->activation_target != NULL;
  if (exclusions_suspended)
    return;

  if (!resin_exec_ctx_may_now_backpatch (ctx, block))
    return;

  published_to_ic = block->ic_entries != NULL &&
      _resin_code_store_publish_ic_entry (ctx->store, block->ic_entries, entry);
  published_to_call_targets = resin_exec_ctx_uses_branch_targets (ctx) &&
      _resin_code_store_publish_branch_target (ctx->store, ctx->call_targets,
          entry);
  if (!published_to_ic && !published_to_call_targets)
    return;

  if (ctx->observer != NULL)
  {
    ResinBackpatch p;

    p.type = RESIN_BACKPATCH_EXCLUDED_CALL;
    p.to = entry->real_start;
    p.from = block->real_start;
    p.from_insn = from_insn;

    resin_stalker_observer_notify_backpatch (ctx->observer, &p, sizeof (p));
  }
}

static void
resin_exec_block_backpatch_jump_target (ResinExecBlock * block,
                                      ResinExecCtx * ctx,
                                      ResinExecBlock * from,
                                      gpointer from_insn)
{
  resin_exec_block_backpatch_branch_target (block, ctx, from, from_insn,
      ctx->jump_targets, RESIN_BACKPATCH_JUMP_TARGET);
}

static void
resin_exec_block_backpatch_call_target (ResinExecBlock * block,
                                      ResinExecCtx * ctx,
                                      ResinExecBlock * from,
                                      gpointer from_insn)
{
  gboolean exclusions_suspended;

  exclusions_suspended = ctx->activation_target != NULL;
  if (exclusions_suspended)
    return;

  resin_exec_block_backpatch_branch_target (block, ctx, from, from_insn,
      ctx->call_targets, RESIN_BACKPATCH_CALL_TARGET);
}

static void
resin_exec_block_backpatch_branch_target (ResinExecBlock * block,
                                        ResinExecCtx * ctx,
                                        ResinExecBlock * from,
                                        gpointer from_insn,
                                        ResinIcEntry ** targets,
                                        ResinBackpatchType type)
{
  gboolean just_unfollowed;
  gpointer target;

  just_unfollowed = block == NULL;
  if (just_unfollowed)
    return;

  if (!resin_exec_ctx_uses_branch_targets (ctx))
    return;

  if (!resin_exec_ctx_may_now_backpatch (ctx, block))
    return;

  if (!resin_exec_ctx_query_link_target (ctx, from, block, from_insn, &target))
    return;

  if (target != block->code_start)
    return;

  if (!_resin_code_store_publish_branch_target (ctx->store, targets,
      _resin_exec_block_get_ic_entry (block)))
  {
    return;
  }

  if (ctx->observer != NULL)
  {
    ResinBackpatch p;

    p.type = type;
    p.to = block->real_start;
    p.from = (from != NULL) ? from->real_start : block->real_start;
    p.from_insn = from_insn;

    resin_stalker_observer_notify_backpatch (ctx->observer, &p, sizeof (p));
  }
}

static ResinVirtualizationRequirements
resin_exec_block_virtualize_branch_insn (ResinExecBlock * block,
                                       ResinGeneratorContext * gc)
{
  ResinExecCtx * ctx = gc->ctx;
  ResinInstruction * insn = gc->instruction;
  ResinX86Writer * cw = gc->code_writer;
  gboolean is_conditional;
  cs_x86 * x86 = &insn->ci->detail->x86;
  cs_x86_op * op = &x86->operands[0];
  ResinBranchTarget target = { 0, };

  if (resin_x86_reader_insn_is_far_branch (insn->ci))
    return resin_exec_block_virtualize_far_branch_insn (block, gc);

  is_conditional =
      (insn->ci->id != X86_INS_CALL && insn->ci->id != X86_INS_JMP);

  target.origin_ip = insn->end;

  if (op->type == X86_OP_IMM)
  {
    target.absolute_address = GSIZE_TO_POINTER (op->imm);
    target.is_indirect = FALSE;
    target.pfx_seg = X86_REG_INVALID;
    target.base = X86_REG_INVALID;
    target.index = X86_REG_INVALID;
    target.scale = 0;
  }
  else if (op->type == X86_OP_MEM)
  {
#if GLIB_SIZEOF_VOID_P == 4 && defined (HAVE_WINDOWS)
    if (op->mem.segment == X86_REG_INVALID &&
        op->mem.base == X86_REG_INVALID &&
        op->mem.index == X86_REG_INVALID)
    {
      GArray * impls = ctx->stalker->wow_transition_impls;
      guint i;

      for (i = 0; i != impls->len; i++)
      {
        gpointer impl = g_array_index (impls, gpointer, i);

        if (GSIZE_TO_POINTER (op->mem.disp) == impl)
          return resin_exec_block_virtualize_wow64_transition (block, gc, impl);
      }
    }
#endif

#ifdef HAVE_WINDOWS
    /* Can't follow WoW64 */
    if (op->mem.segment == X86_REG_FS && op->mem.disp == 0xc0)
      return RESIN_REQUIRE_SINGLE_STEP;
#endif

    if (op->mem.base == X86_REG_INVALID && op->mem.index == X86_REG_INVALID)
      target.absolute_address = GSIZE_TO_POINTER (op->mem.disp);
    else
      target.relative_offset = op->mem.disp;

    target.is_indirect = TRUE;
    target.pfx_seg = op->mem.segment;
    target.base = op->mem.base;
    target.index = op->mem.index;
    target.scale = op->mem.scale;
  }
  else if (op->type == X86_OP_REG)
  {
    target.is_indirect = FALSE;
    target.pfx_seg = X86_REG_INVALID;
    target.base = op->reg;
    target.index = X86_REG_INVALID;
    target.scale = 0;
  }
  else
  {
    g_assert_not_reached ();
  }

  if (insn->ci->id == X86_INS_CALL)
  {
    gboolean target_is_excluded = FALSE;

    if ((block->store->key.sink_mask & RESIN_CALL) != 0)
    {
      resin_exec_block_write_call_event_code (block, &target, gc,
          RESIN_CODE_INTERRUPTIBLE);
    }

    if (!target.is_indirect && target.base == X86_REG_INVALID)
    {
      gboolean call_is_excluded = _resin_code_store_is_excluding_call (
          ctx->store, target.absolute_address);

      if (gc->activation_target != NULL)
      {
        if (call_is_excluded)
          block->flags |= RESIN_EXEC_BLOCK_FOLLOWS_EXCLUDED_CALL;
      }
      else
      {
        target_is_excluded = call_is_excluded;
        _resin_block_recorder_note_call_check (&ctx->store->recorder,
            target.absolute_address, target_is_excluded);
      }
    }

    if (target_is_excluded)
    {
      ResinBranchTarget next_instruction = { 0, };
      gpointer start_of_call;
      gconstpointer call_insn;
      guint call_length;
      gpointer end_of_call;

      resin_exec_block_open_prolog (block, RESIN_PROLOG_IC, gc, gc->code_writer);
      resin_exec_ctx_write_load_ctx_from_frame (RESIN_PROLOG_IC, RESIN_X86_XAX, cw);
      resin_x86_writer_put_lea_reg_reg_offset (cw, RESIN_X86_XAX, RESIN_X86_XAX,
          G_STRUCT_OFFSET (ResinExecCtx, pending_calls));
      resin_x86_writer_put_inc_reg_ptr (cw, RESIN_X86_PTR_DWORD, RESIN_X86_XAX);
      resin_exec_block_close_prolog (block, gc, gc->code_writer);

      start_of_call = GSIZE_TO_POINTER (cw->pc);
      call_insn = cw->code;

      resin_write_relocated_insn (ctx, gc->relocator);

      call_length = resin_x86_reader_insn_length ((guint8 *) call_insn);

      /*
       * We can't just write the instruction and then use cw->pc to get the
       * end of the call instruction since the relocator may need to embed the
       * target address in the code stream. In which case it is written
       * immediately after the instruction.
       */
      end_of_call =
          GSIZE_TO_POINTER (GPOINTER_TO_SIZE (start_of_call) + call_length);

      /*
       * We insert into our hashtable the real address of the next instruction
       * using the code address of the next instrumented instruction as a key.
       */
      _resin_exec_block_add_excluded_call (block, RESIN_ADDRESS (end_of_call),
          (guint8 *) end_of_call - block->code_start, insn->end);

      resin_exec_block_open_prolog (block, RESIN_PROLOG_IC, gc, gc->code_writer);

      resin_exec_ctx_write_load_ctx_from_frame (RESIN_PROLOG_IC, RESIN_X86_XAX, cw);
      resin_x86_writer_put_lea_reg_reg_offset (cw, RESIN_X86_XAX, RESIN_X86_XAX,
          G_STRUCT_OFFSET (ResinExecCtx, pending_calls));
      resin_x86_writer_put_dec_reg_ptr (cw, RESIN_X86_PTR_DWORD, RESIN_X86_XAX);

      resin_exec_block_write_departure_check (block,
          RESIN_ENTRYGATE (excluded_call_imm), gc);

      next_instruction.is_indirect = FALSE;
      next_instruction.absolute_address = insn->end;
      resin_exec_block_write_jmp_transfer_code (block, &next_instruction,
          RESIN_ENTRYGATE (excluded_call_imm), gc, X86_INS_JMP, RESIN_ADDRESS (0));

      return RESIN_REQUIRE_NOTHING;
    }

    resin_exec_block_write_adjust_depth (block, gc, 1);

    resin_x86_relocator_skip_one_no_label (gc->relocator);
    resin_exec_block_write_call_invoke_code (block, &target, gc);
  }
  else if (insn->ci->id == X86_INS_LOOP || insn->ci->id == X86_INS_LOOPE ||
      insn->ci->id == X86_INS_LOOPNE || insn->ci->id == X86_INS_JECXZ ||
      insn->ci->id == X86_INS_JRCXZ)
  {
    gpointer is_true;
    ResinBranchTarget false_target = { 0, };

    resin_x86_relocator_skip_one_no_label (gc->relocator);

    is_true =
        GUINT_TO_POINTER ((GPOINTER_TO_UINT (insn->start) << 16) | 0xbeef);

    resin_exec_block_close_prolog (block, gc, gc->code_writer);

    if (insn->ci->detail->x86.prefix[3] == X86_PREFIX_ADDRSIZE)
      resin_x86_writer_put_u8 (cw, X86_PREFIX_ADDRSIZE);
    resin_x86_writer_put_jcc_short_label (cw, insn->ci->id, is_true,
        RESIN_NO_HINT);

    false_target.is_indirect = FALSE;
    false_target.absolute_address = insn->end;
    resin_exec_block_write_jmp_transfer_code (block, &false_target,
        RESIN_ENTRYGATE (jmp_cond_jcxz), gc, X86_INS_JMP, RESIN_ADDRESS (0));

    resin_x86_writer_put_label (cw, is_true);

    /*
     * x86/64 only supports short jumps for the LOOP family, JECXZ and JRCXZ,
     * so we can't backpatch the branch instruction itself.
     */
    resin_exec_block_write_jmp_transfer_code (block, &target,
        RESIN_ENTRYGATE (jmp_cond_jcxz), gc, X86_INS_JMP, RESIN_ADDRESS (0));
  }
  else if (resin_exec_block_is_direct_jmp_to_plt_got (block, gc, &target))
  {
    /*
     * Functions in Linux typically call thunks in the `.plt.got` or `.plt.sec`
     * to invoke functions located in other shared libraries. However, in the
     * event of a tail-call, rather than using a CALL instruction, a JMP
     * instruction will be used instead.
     *
     * We normally only handle CALLs to excluded ranges and therefore such
     * tail-calls will result in execution being followed into the excluded
     * range until a subsequent CALL instruction is encountered. Generally,
     * however, we cannot differentiate these tail-calls from a JMP to an
     * excluded range and therefore we must accept this additional overhead or
     * risk losing control of the target execution.
     *
     * However, if the tail-call is to the `.plt.got` or `.plt.sec`, then we
     * know that this is in fact a function call and can be treated as such. We
     * pop the return value from the stack and stash it in the thread's frame,
     * then emit a call into the target function from the instrumented code so
     * that control returns there after the excluded function, and continue at
     * the stashed return address.
     */
    resin_exec_block_handle_direct_jmp_to_plt_got (block, gc, &target);
    return RESIN_REQUIRE_NOTHING;
  }
  else
  {
    gpointer is_true;
    ResinAddress jcc_address = 0;
    ResinExecCtxReplaceCurrentBlockFunc regular_entry_func, cond_entry_func;

    resin_x86_relocator_skip_one_no_label (gc->relocator);

    is_true =
        GUINT_TO_POINTER ((GPOINTER_TO_UINT (insn->start) << 16) | 0xbeef);

    if (is_conditional)
    {
      g_assert (!target.is_indirect);

      resin_exec_block_close_prolog (block, gc, gc->code_writer);

      resin_write_field_alignment (cw, RESIN_JCC_FIELD_OFFSET);
      jcc_address = cw->pc;
      resin_x86_writer_put_jcc_near_label (cw, insn->ci->id, is_true,
          RESIN_NO_HINT);
    }

    if (target.is_indirect)
    {
      regular_entry_func = RESIN_ENTRYGATE (jmp_mem);
      cond_entry_func = RESIN_ENTRYGATE (jmp_cond_mem);
    }
    else if (target.base != X86_REG_INVALID)
    {
      regular_entry_func = RESIN_ENTRYGATE (jmp_reg);
      cond_entry_func = RESIN_ENTRYGATE (jmp_cond_reg);
    }
    else
    {
      regular_entry_func = RESIN_ENTRYGATE (jmp_imm);
      cond_entry_func = RESIN_ENTRYGATE (jmp_cond_imm);
    }

    if (is_conditional)
    {
      ResinBranchTarget cond_target = { 0, };

      cond_target.is_indirect = FALSE;
      cond_target.absolute_address = insn->end;

      resin_exec_block_write_jmp_transfer_code (block, &cond_target,
          cond_entry_func, gc, X86_INS_JMP, RESIN_ADDRESS (0));

      resin_x86_writer_put_label (cw, is_true);

      resin_exec_block_write_jmp_transfer_code (block, &target, cond_entry_func,
          gc, insn->ci->id, jcc_address);
    }
    else
    {
      resin_exec_block_write_jmp_transfer_code (block, &target,
          regular_entry_func, gc, insn->ci->id, RESIN_ADDRESS (0));
    }
  }

  return RESIN_REQUIRE_NOTHING;
}

static ResinVirtualizationRequirements
resin_exec_block_virtualize_far_branch_insn (ResinExecBlock * block,
                                           ResinGeneratorContext * gc)
{
  ResinX86Writer * cw = gc->code_writer;

  resin_exec_block_close_prolog (block, gc, cw);

  resin_x86_relocator_skip_one_no_label (gc->relocator);
  resin_x86_writer_put_jmp_address (cw, RESIN_ADDRESS (gc->instruction->start));

  return RESIN_REQUIRE_NOTHING;
}

static void
resin_exec_block_write_departure_check (ResinExecBlock * block,
                                      ResinExecCtxReplaceCurrentBlockFunc gate,
                                      ResinGeneratorContext * gc)
{
  ResinX86Writer * cw = gc->code_writer;
  ResinX86Writer * cws = gc->slow_writer;
  const ResinPrologType opened_prolog = gc->opened_prolog;

  resin_exec_ctx_write_load_ctx_from_frame (opened_prolog, RESIN_X86_XAX, cw);
  resin_x86_writer_put_mov_reg_reg_offset_ptr (cw, RESIN_X86_EAX, RESIN_X86_XAX,
      G_STRUCT_OFFSET (ResinExecCtx, state));
  resin_x86_writer_put_cmp_reg_i32 (cw, RESIN_X86_EAX,
      RESIN_EXEC_CTX_UNFOLLOW_PENDING);
  resin_x86_writer_put_jcc_near (cw, X86_INS_JE, GSIZE_TO_POINTER (cws->pc),
      RESIN_NO_HINT);

  resin_exec_block_close_prolog (block, gc, cws);
  resin_exec_block_open_prolog (block, RESIN_PROLOG_MINIMAL, gc, cws);
  resin_exec_block_write_departure (block, gate, gc);
  gc->opened_prolog = opened_prolog;
}

static void
resin_exec_block_write_departure (ResinExecBlock * block,
                                ResinExecCtxReplaceCurrentBlockFunc gate,
                                ResinGeneratorContext * gc)
{
  ResinX86Writer * cws = gc->slow_writer;
  const ResinPrologType opened_prolog = gc->opened_prolog;
  ResinBranchTarget next_instruction = { 0, };

  next_instruction.is_indirect = FALSE;
  next_instruction.absolute_address = gc->instruction->end;
  resin_exec_ctx_get_branch_target_address (gc->ctx, &next_instruction, gc,
      cws);
  resin_exec_block_write_entry_gate_call (block, gate, RESIN_X86_XAX, gc, cws);
  resin_exec_block_write_resume (block, gc, cws);
  resin_exec_ctx_write_jmp_spilled (gc->ctx, cws);

  gc->opened_prolog = opened_prolog;
}

static gboolean
resin_exec_block_is_direct_jmp_to_plt_got (ResinExecBlock * block,
                                         ResinGeneratorContext * gc,
                                         ResinBranchTarget * target)
{
#ifdef HAVE_LINUX
  ResinExecCtx * ctx = gc->ctx;
  const cs_insn * insn = gc->instruction->ci;
  GArray * ranges;
  guint i;

  if (target->is_indirect)
    return FALSE;

  if (target->base != X86_REG_INVALID)
    return FALSE;

  if (!_resin_code_store_is_excluding_call (ctx->store,
        target->absolute_address))
  {
    return FALSE;
  }

  if (insn->id != X86_INS_JMP)
    return FALSE;

  ranges = resin_exec_ctx_get_plt_got_ranges ();

  for (i = 0; i != ranges->len; i++)
  {
    ResinMemoryRange * range = &g_array_index (ranges, ResinMemoryRange, i);

    if (RESIN_MEMORY_RANGE_INCLUDES (range,
        GPOINTER_TO_SIZE (target->absolute_address)))
    {
      if (gc->activation_target == NULL)
        return TRUE;

      block->flags |= RESIN_EXEC_BLOCK_FOLLOWS_EXCLUDED_CALL;
      return FALSE;
    }
  }
#endif

  return FALSE;
}

#ifdef HAVE_LINUX

static GArray *
resin_exec_ctx_get_plt_got_ranges (void)
{
  static gsize gonce_value;

  if (g_once_init_enter (&gonce_value))
  {
    GArray * ranges = g_array_new (FALSE, FALSE, sizeof (ResinMemoryRange));

    resin_process_enumerate_modules (resin_collect_plt_got_in_module, ranges);

    _resin_register_early_destructor (resin_exec_ctx_deinit_plt_got_ranges);

    g_once_init_leave (&gonce_value, GPOINTER_TO_SIZE (ranges));
  }

  return GSIZE_TO_POINTER (gonce_value);
}

static void
resin_exec_ctx_deinit_plt_got_ranges (void)
{
  g_array_free (resin_exec_ctx_get_plt_got_ranges (), TRUE);
}

static gboolean
resin_collect_plt_got_in_module (ResinModule * module,
                               gpointer user_data)
{
  GArray * ranges = user_data;

  resin_module_enumerate_sections (module, resin_collect_if_plt_got_section,
      ranges);

  return TRUE;
}

static gboolean
resin_collect_if_plt_got_section (const ResinSectionDetails * details,
                                gpointer user_data)
{
  GArray * ranges = user_data;
  ResinMemoryRange range;

  if (strcmp (details->name, ".plt.got") != 0 &&
      strcmp (details->name, ".plt.sec") != 0)
  {
    return TRUE;
  }

  range.base_address = details->address;
  range.size = details->size;
  g_array_append_val (ranges, range);

  return TRUE;
}

#endif

static void
resin_exec_block_handle_direct_jmp_to_plt_got (ResinExecBlock * block,
                                             ResinGeneratorContext * gc,
                                             ResinBranchTarget * target)
{
  ResinX86Writer * cw = gc->code_writer;

  resin_exec_block_close_prolog (block, gc, cw);

  resin_exec_ctx_write_save_native_return (gc->ctx, RESIN_X86_XSP, 0, cw);
  resin_x86_writer_put_lea_reg_reg_offset (cw, RESIN_X86_XSP, RESIN_X86_XSP,
      sizeof (gpointer));

  resin_x86_writer_put_call_address (cw, RESIN_ADDRESS (target->absolute_address));

  resin_exec_block_write_native_return_continuation_code (block,
      RESIN_ENTRYGATE (excluded_call_imm), gc);
}

static ResinVirtualizationRequirements
resin_exec_block_virtualize_ret_insn (ResinExecBlock * block,
                                    ResinGeneratorContext * gc)
{
  if ((block->store->key.sink_mask & RESIN_RET) != 0)
    resin_exec_block_write_ret_event_code (block, gc, RESIN_CODE_INTERRUPTIBLE);

  resin_exec_block_write_adjust_depth (block, gc, -1);

  resin_x86_relocator_skip_one_no_label (gc->relocator);

  resin_exec_block_write_ret_transfer_code (block, gc);

  return RESIN_REQUIRE_NOTHING;
}

static void
resin_exec_block_write_adjust_depth (ResinExecBlock * block,
                                   ResinGeneratorContext * gc,
                                   gssize adj)
{
  ResinExecCtx * ctx = gc->ctx;
  ResinX86Writer * cw = gc->code_writer;

  if ((block->store->key.sink_mask & (RESIN_CALL | RESIN_RET)) == 0)
    return;

  if (gc->opened_prolog != RESIN_PROLOG_NONE)
  {
    const gsize depth_offset =
        resin_prolog_app_stack_offset (gc->opened_prolog) +
        RESIN_FRAME_DEPTH_OFFSET;

    resin_x86_writer_put_mov_reg_reg_offset_ptr (cw, RESIN_X86_EAX, RESIN_X86_XBX,
        depth_offset);
    resin_x86_writer_put_lea_reg_reg_offset (cw, RESIN_X86_EAX, RESIN_X86_EAX, adj);
    resin_x86_writer_put_mov_reg_offset_ptr_reg (cw, RESIN_X86_XBX, depth_offset,
        RESIN_X86_EAX);
    return;
  }

  resin_exec_ctx_write_spill (ctx, RESIN_X86_XAX, cw);
  resin_exec_ctx_write_load_frame (ctx, RESIN_X86_XAX, cw);
  resin_x86_writer_put_mov_reg_offset_ptr_reg (cw, RESIN_X86_XAX,
      RESIN_FRAME_SCRATCH_OFFSET, RESIN_X86_XCX);
  resin_x86_writer_put_mov_reg_reg_offset_ptr (cw, RESIN_X86_ECX, RESIN_X86_XAX,
      RESIN_FRAME_DEPTH_OFFSET);
  resin_x86_writer_put_lea_reg_reg_offset (cw, RESIN_X86_ECX, RESIN_X86_ECX, adj);
  resin_x86_writer_put_mov_reg_offset_ptr_reg (cw, RESIN_X86_XAX,
      RESIN_FRAME_DEPTH_OFFSET, RESIN_X86_ECX);
  resin_x86_writer_put_mov_reg_reg_offset_ptr (cw, RESIN_X86_XCX, RESIN_X86_XAX,
      RESIN_FRAME_SCRATCH_OFFSET);
  resin_exec_ctx_write_unspill (ctx, RESIN_X86_XAX, cw);
}

static ResinVirtualizationRequirements
resin_exec_block_virtualize_sysenter_insn (ResinExecBlock * block,
                                         ResinGeneratorContext * gc)
{
#ifdef RESIN_HAVE_SYSENTER_VIRTUALIZATION
  ResinExecCtx * ctx = gc->ctx;
  ResinX86Writer * cw = gc->code_writer;
  guint32 * continuation;
#ifdef HAVE_LINUX
  const guint8 * landing_pad = gc->instruction->end +
      sizeof (resin_vdso_sysenter_restart_code);
  gconstpointer perform_clone_syscall = cw->code + 1;
  gconstpointer perform_sysenter = cw->code + 2;
#endif

  resin_exec_block_close_prolog (block, gc, cw);

#ifdef HAVE_LINUX
  if (memcmp (gc->instruction->end, resin_vdso_sysenter_restart_code,
        sizeof (resin_vdso_sysenter_restart_code)) == 0)
  {
    ResinBranchTarget target = { 0, };

    resin_exec_block_put_syscall_check (block, gc, resin_clone_system_calls,
        G_N_ELEMENTS (resin_clone_system_calls), perform_clone_syscall,
        perform_sysenter);
    resin_exec_block_put_aligned_syscall (block, gc,
        resin_vdso_sysenter_restart_code,
        sizeof (resin_vdso_sysenter_restart_code), landing_pad);

    target.origin_ip = gc->instruction->end;
    target.absolute_address = (gpointer) landing_pad;
    target.is_indirect = FALSE;
    target.pfx_seg = X86_REG_INVALID;
    target.base = X86_REG_INVALID;
    target.index = X86_REG_INVALID;
    target.scale = 0;
    resin_exec_block_write_jmp_transfer_code (block, &target,
        RESIN_ENTRYGATE (jmp_imm), gc, X86_INS_JMP, RESIN_ADDRESS (0));
    resin_exec_block_close_prolog (block, gc, cw);

    resin_x86_writer_put_label (cw, perform_sysenter);
  }
#endif

#if defined (HAVE_WINDOWS)
  resin_exec_ctx_write_save_native_return (ctx, RESIN_X86_EDX, 0, cw);
  resin_x86_writer_put_mov_reg_ptr_u32 (cw, RESIN_X86_EDX, 0);
#elif defined (HAVE_DARWIN)
  resin_exec_ctx_write_spill (ctx, RESIN_X86_XAX, cw);
  resin_exec_ctx_write_load_frame (ctx, RESIN_X86_XAX, cw);
  resin_x86_writer_put_mov_reg_offset_ptr_reg (cw, RESIN_X86_EAX,
      RESIN_FRAME_NATIVE_RETURN_OFFSET, RESIN_X86_EDX);
  resin_exec_ctx_write_unspill (ctx, RESIN_X86_XAX, cw);
  resin_x86_writer_put_mov_reg_u32 (cw, RESIN_X86_EDX, 0);
#elif defined (HAVE_LINUX) || defined (HAVE_FREEBSD)
  resin_exec_ctx_write_save_native_return (ctx, RESIN_X86_ESP,
      3 * sizeof (gpointer), cw);
  resin_x86_writer_put_mov_reg_offset_ptr_u32 (cw, RESIN_X86_ESP,
      3 * sizeof (gpointer), 0);
#endif
  continuation = (guint32 *) (cw->code - sizeof (guint32));
  resin_x86_writer_put_bytes (cw, resin_sysenter_code, sizeof (resin_sysenter_code));
  *continuation = GUINT32_TO_LE (cw->pc);

  resin_exec_block_write_sysenter_continuation_code (block, gc);

  return RESIN_REQUIRE_NOTHING;
#else
  return RESIN_REQUIRE_RELOCATION;
#endif
}

static void
resin_exec_ctx_write_save_native_return (ResinExecCtx * ctx,
                                       ResinX86Reg base,
                                       gssize offset,
                                       ResinX86Writer * cw)
{
  resin_exec_ctx_write_spill (ctx, RESIN_X86_XAX, cw);
  resin_exec_ctx_write_load_frame (ctx, RESIN_X86_XAX, cw);
  resin_x86_writer_put_mov_reg_offset_ptr_reg (cw, RESIN_X86_XAX,
      RESIN_FRAME_SCRATCH_OFFSET, RESIN_X86_XDX);
  resin_x86_writer_put_mov_reg_reg_offset_ptr (cw, RESIN_X86_XDX, base, offset);
  resin_x86_writer_put_mov_reg_offset_ptr_reg (cw, RESIN_X86_XAX,
      RESIN_FRAME_NATIVE_RETURN_OFFSET, RESIN_X86_XDX);
  resin_x86_writer_put_mov_reg_reg_offset_ptr (cw, RESIN_X86_XDX, RESIN_X86_XAX,
      RESIN_FRAME_SCRATCH_OFFSET);
  resin_exec_ctx_write_unspill (ctx, RESIN_X86_XAX, cw);
}

static ResinVirtualizationRequirements
resin_exec_block_virtualize_syscall_insn (ResinExecBlock * block,
                                        ResinGeneratorContext * gc)
{
#if GLIB_SIZEOF_VOID_P == 8 && defined (HAVE_LINUX)
  return resin_exec_block_virtualize_linux_syscall (block, gc);
#else
# ifdef RESIN_HAVE_SEGMENT_BASE_CELLS
  if (gc->ctx->stalker->uses_thread_cells)
    resin_exec_block_put_segment_base_guard (block, gc);
# endif
  return RESIN_REQUIRE_RELOCATION;
#endif
}

static ResinVirtualizationRequirements
resin_exec_block_virtualize_int_insn (ResinExecBlock * block,
                                    ResinGeneratorContext * gc)
{
#if GLIB_SIZEOF_VOID_P == 4 && defined (HAVE_LINUX)
  const cs_insn * insn = gc->instruction->ci;
  cs_x86 * x86 = &insn->detail->x86;
  cs_x86_op * op = &x86->operands[0];

  g_assert (x86->op_count == 1);
  g_assert (op->type == X86_OP_IMM);

  if (op->imm != 0x80)
    return RESIN_REQUIRE_RELOCATION;

  return resin_exec_block_virtualize_linux_syscall (block, gc);
#else
  return RESIN_REQUIRE_RELOCATION;
#endif
}

#ifdef HAVE_LINUX

static ResinVirtualizationRequirements
resin_exec_block_virtualize_linux_syscall (ResinExecBlock * block,
                                         ResinGeneratorContext * gc)
{
  ResinX86Writer * cw = gc->code_writer;
  const cs_insn * insn = gc->instruction->ci;
  gconstpointer perform_clone_syscall = cw->code + 1;
  gconstpointer perform_regular_syscall = cw->code + 2;
  gconstpointer perform_next_instruction = cw->code + 3;

  resin_x86_relocator_skip_one (gc->relocator);

  if (gc->opened_prolog != RESIN_PROLOG_NONE)
    resin_exec_block_close_prolog (block, gc, cw);

  g_assert (insn->size == 2);

  resin_exec_block_put_syscall_check (block, gc, resin_clone_system_calls,
      G_N_ELEMENTS (resin_clone_system_calls), perform_clone_syscall,
      perform_regular_syscall);
  resin_exec_block_put_aligned_syscall (block, gc, insn->bytes, insn->size,
      gc->instruction->end);
  resin_x86_writer_put_jmp_near_label (cw, perform_next_instruction);

  resin_x86_writer_put_label (cw, perform_regular_syscall);
  resin_x86_writer_put_bytes (cw, insn->bytes, insn->size);

  resin_x86_writer_put_label (cw, perform_next_instruction);

  resin_exec_block_write_syscall_departure_check (block, gc);

  return RESIN_REQUIRE_NOTHING;
}

static void
resin_exec_block_write_syscall_departure_check (ResinExecBlock * block,
                                              ResinGeneratorContext * gc)
{
  ResinX86Writer * cw = gc->code_writer;
  ResinX86Writer * cws = gc->slow_writer;
  gconstpointer depart = cw->code + 1;
  gconstpointer keep_following = cw->code + 2;

  resin_exec_ctx_write_spill (gc->ctx, RESIN_X86_XCX, cw);
  resin_exec_ctx_write_load_current_ctx (gc->ctx, RESIN_X86_XCX, cw);
  resin_x86_writer_put_mov_reg_reg_offset_ptr (cw, RESIN_X86_ECX, RESIN_X86_XCX,
      G_STRUCT_OFFSET (ResinExecCtx, state));
  resin_x86_writer_put_lea_reg_reg_offset (cw, RESIN_X86_XCX, RESIN_X86_XCX,
      -RESIN_EXEC_CTX_UNFOLLOW_PENDING);
  resin_x86_writer_put_jcc_short_label (cw, X86_INS_JRCXZ, depart, RESIN_NO_HINT);
  resin_exec_ctx_write_unspill (gc->ctx, RESIN_X86_XCX, cw);
  resin_x86_writer_put_jmp_short_label (cw, keep_following);

  resin_x86_writer_put_label (cw, depart);
  resin_exec_ctx_write_unspill (gc->ctx, RESIN_X86_XCX, cw);
  resin_x86_writer_put_jmp_address (cw, cws->pc);

  resin_x86_writer_put_label (cw, keep_following);

  resin_exec_block_open_prolog (block, RESIN_PROLOG_MINIMAL, gc, cws);
  resin_exec_block_write_departure (block, RESIN_ENTRYGATE (jmp_imm), gc);
  gc->opened_prolog = RESIN_PROLOG_NONE;
}

#endif

#ifdef RESIN_HAVE_SEGMENT_BASE_CELLS

static void
resin_exec_block_put_segment_base_guard (ResinExecBlock * block,
                                       ResinGeneratorContext * gc)
{
  ResinX86Writer * cw = gc->code_writer;
  gconstpointer guarded = cw->code + 1;
  gconstpointer perform = cw->code + 2;
  gconstpointer keep_following = cw->code + 3;

  resin_exec_block_close_prolog (block, gc, cw);

  resin_exec_block_put_syscall_check (block, gc, resin_segment_base_system_calls,
      G_N_ELEMENTS (resin_segment_base_system_calls), guarded, perform);

  resin_exec_block_open_prolog (block, RESIN_PROLOG_FULL, gc, cw);
  resin_exec_ctx_write_load_ctx_from_frame (RESIN_PROLOG_FULL, RESIN_X86_CTX_ARG_REG,
      cw);
  resin_x86_writer_put_call_address_with_aligned_arguments (cw, RESIN_CALL_CAPI,
      RESIN_ADDRESS (resin_exec_ctx_guard_segment_base), 3,
      RESIN_ARG_REGISTER, RESIN_X86_CTX_ARG_REG,
      RESIN_ARG_ADDRESS, RESIN_ADDRESS (gc->instruction->start),
      RESIN_ARG_REGISTER, RESIN_X86_XBX);
  resin_x86_writer_put_test_reg_reg (cw, RESIN_X86_EAX, RESIN_X86_EAX);
  resin_x86_writer_put_jcc_near_label (cw, X86_INS_JE, keep_following,
      RESIN_LIKELY);

  resin_exec_ctx_write_resume (gc->ctx, RESIN_PROLOG_FULL, RESIN_STACK_SWITCH, cw);
  resin_exec_ctx_write_jmp_spilled (gc->ctx, cw);

  resin_x86_writer_put_label (cw, keep_following);
  resin_exec_block_close_prolog (block, gc, cw);

  resin_x86_writer_put_label (cw, perform);
}

static gboolean
resin_exec_ctx_guard_segment_base (ResinExecCtx * ctx,
                                 gpointer syscall_address,
                                 ResinCpuContext * cpu_context)
{
  gsize number, args[2];

  number = cpu_context->rax;
  args[0] = cpu_context->rdi;
  args[1] = cpu_context->rsi;
  if (number == SYS_syscall || number == SYS___syscall)
  {
    number = cpu_context->rdi;
    args[0] = cpu_context->rsi;
    args[1] = cpu_context->rdx;
  }

  if (resin_system_call_keeps_segment_base (number, args))
    return FALSE;

  resin_exec_ctx_unfollow (ctx, syscall_address);

  return TRUE;
}

static gboolean
resin_system_call_keeps_segment_base (gsize number,
                                    const gsize * args)
{
  switch (number)
  {
    case SYS_sysarch:
      return args[0] != AMD64_SET_GSBASE;
    case SYS_sigreturn:
    case SYS_setcontext:
      return resin_adopt_context_segment_base (args[0]);
    case SYS_swapcontext:
      return resin_adopt_context_segment_base (args[1]);
    default:
      return TRUE;
  }
}

static gboolean
resin_adopt_context_segment_base (gsize context_address)
{
  ucontext_t * uc = GSIZE_TO_POINTER (context_address);
  mcontext_t * mc = &uc->uc_mcontext;
  gsize base;
  ResinPageProtection prot;

  if (!resin_memory_is_readable (uc, sizeof (ucontext_t)))
    return FALSE;

  if ((mc->mc_flags & _MC_HASBASES) == 0)
    return TRUE;

  base = mc->mc_gsbase;
  if (!_resin_exec_ctx_slot_adopt_segment_base (&_resin_stalker_exec_ctx_slot,
        &base))
  {
    return FALSE;
  }

  if (base == (gsize) mc->mc_gsbase)
    return TRUE;

  if (!resin_memory_query_protection (&mc->mc_gsbase, &prot) ||
      (prot & RESIN_PAGE_WRITE) == 0)
  {
    return FALSE;
  }

  mc->mc_gsbase = base;

  return TRUE;
}

static gboolean
resin_instruction_loads_segment_base (const cs_insn * insn)
{
  const cs_x86 * x86 = &insn->detail->x86;

  switch (insn->id)
  {
    case X86_INS_WRGSBASE:
    case X86_INS_LGS:
      return TRUE;
    case X86_INS_MOV:
    case X86_INS_POP:
      return x86->op_count != 0 &&
          x86->operands[0].type == X86_OP_REG &&
          x86->operands[0].reg == X86_REG_GS;
    default:
      return FALSE;
  }
}

static ResinVirtualizationRequirements
resin_exec_block_virtualize_segment_base_load (ResinExecBlock * block,
                                             ResinGeneratorContext * gc)
{
  ResinX86Writer * cw = gc->code_writer;

  resin_exec_block_open_prolog (block, RESIN_PROLOG_MINIMAL, gc, cw);
  resin_exec_ctx_write_load_ctx_from_frame (gc->opened_prolog,
      RESIN_X86_CTX_ARG_REG, cw);
  resin_x86_writer_put_call_address_with_aligned_arguments (cw, RESIN_CALL_CAPI,
      RESIN_ADDRESS (resin_exec_ctx_unfollow), 2,
      RESIN_ARG_REGISTER, RESIN_X86_CTX_ARG_REG,
      RESIN_ARG_ADDRESS, RESIN_ADDRESS (gc->instruction->start));
  resin_exec_ctx_write_resume (gc->ctx, gc->opened_prolog, RESIN_STACK_SWITCH,
      cw);
  resin_exec_ctx_write_jmp_spilled (gc->ctx, cw);
  gc->opened_prolog = RESIN_PROLOG_NONE;

  return RESIN_REQUIRE_RELOCATION;
}

#endif

#if defined (HAVE_LINUX) || defined (RESIN_HAVE_SEGMENT_BASE_CELLS)

static void
resin_exec_block_put_syscall_check (ResinExecBlock * block,
                                  ResinGeneratorContext * gc,
                                  const gsize * numbers,
                                  guint n_numbers,
                                  gconstpointer matched,
                                  gconstpointer unmatched)
{
  ResinExecCtx * ctx = gc->ctx;
  ResinX86Writer * cw = gc->code_writer;
  guint i;

  resin_exec_ctx_write_spill (ctx, RESIN_X86_XCX, cw);
  for (i = 0; i != n_numbers; i++)
  {
    resin_x86_writer_put_lea_reg_reg_offset (cw, RESIN_X86_XCX, RESIN_X86_XAX,
        -(gssize) numbers[i]);
    resin_x86_writer_put_jcc_short_label (cw, RESIN_X86_INS_JXCXZ, matched,
        RESIN_NO_HINT);
  }
  resin_exec_ctx_write_unspill (ctx, RESIN_X86_XCX, cw);
  resin_x86_writer_put_jmp_near_label (cw, unmatched);

  resin_x86_writer_put_label (cw, matched);
  resin_exec_ctx_write_unspill (ctx, RESIN_X86_XCX, cw);
}

#endif

#ifdef HAVE_LINUX

static void
resin_exec_block_put_aligned_syscall (ResinExecBlock * block,
                                    ResinGeneratorContext * gc,
                                    const guint8 * syscall_insn,
                                    gsize syscall_size,
                                    gconstpointer child_resume_at)
{
  ResinX86Writer * cw = gc->code_writer;
  gconstpointer child = cw->code + 2;
  gconstpointer end = cw->code + 3;

  resin_exec_block_put_page_padding (block, gc);

  resin_x86_writer_put_bytes (cw, syscall_insn, syscall_size);
  resin_x86_writer_put_bytes (cw, resin_xchg_xax_xcx_code,
      sizeof (resin_xchg_xax_xcx_code));
  resin_x86_writer_put_jcc_short_label (cw, RESIN_X86_INS_JXCXZ, child,
      RESIN_NO_HINT);
  resin_x86_writer_put_bytes (cw, resin_xchg_xax_xcx_code,
      sizeof (resin_xchg_xax_xcx_code));
  resin_x86_writer_put_jmp_near_label (cw, end);

  resin_x86_writer_put_label (cw, child);
  resin_x86_writer_put_bytes (cw, resin_xchg_xax_xcx_code,
      sizeof (resin_xchg_xax_xcx_code));
  resin_x86_writer_put_jmp_address (cw, RESIN_ADDRESS (child_resume_at));

  resin_exec_block_put_page_padding (block, gc);

  resin_x86_writer_put_label (cw, end);
}

static void
resin_exec_block_put_page_padding (ResinExecBlock * block,
                                 ResinGeneratorContext * gc)
{
  ResinX86Writer * cw = gc->code_writer;
  ResinStalker * stalker = gc->ctx->stalker;
  gsize page_mask;
  guint pad, i;
  gconstpointer page_start = cw->code + 1;

  if (stalker->code_write_mode != RESIN_CODE_WRITE_WHILE_THAWED)
    return;

  page_mask = stalker->page_size - 1;

  resin_x86_writer_put_jmp_near_label (cw, page_start);

  pad = (page_mask + 1 - (cw->pc & page_mask)) & page_mask;
  for (i = 0; i != pad; i++)
    resin_x86_writer_put_breakpoint (cw);

  resin_x86_writer_put_label (cw, page_start);
}

#endif

#if GLIB_SIZEOF_VOID_P == 4 && defined (HAVE_WINDOWS)

static ResinVirtualizationRequirements
resin_exec_block_virtualize_wow64_transition (ResinExecBlock * block,
                                            ResinGeneratorContext * gc,
                                            gpointer impl)
{
  ResinX86Writer * cw = gc->code_writer;
  guint32 * continuation;

  resin_exec_block_close_prolog (block, gc, cw);

  resin_exec_ctx_write_save_native_return (gc->ctx, RESIN_X86_ESP, 0, cw);
  resin_x86_writer_put_mov_reg_ptr_u32 (cw, RESIN_X86_ESP, 0);
  continuation = (guint32 *) (cw->code - sizeof (guint32));
  resin_x86_writer_put_jmp_near_ptr (cw, RESIN_ADDRESS (impl));
  *continuation = GUINT32_TO_LE (cw->pc);

  resin_exec_block_write_sysenter_continuation_code (block, gc);

  return RESIN_REQUIRE_NOTHING;
}

#endif

/*
 * We handle CALL instructions much like a JMP instruction, but we must push the
 * real return address onto the stack immediately before we branch so that the
 * application code sees the correct value on its stack (should it make use of
 * it). We don't need to emit a landing pad, since RET instructions are handled
 * in the same way as an indirect branch.
 */
static void
resin_exec_block_write_call_invoke_code (ResinExecBlock * block,
                                       const ResinBranchTarget * target,
                                       ResinGeneratorContext * gc)
{
  ResinStalker * stalker = gc->ctx->stalker;
  const gint trust_threshold = stalker->trust_threshold;
  ResinX86Writer * cw = gc->code_writer;
  ResinX86Writer * cws = gc->slow_writer;
  const ResinPrologType opened_prolog = gc->opened_prolog;
  gboolean can_backpatch_statically;
  ResinExecCtxReplaceCurrentBlockFunc entry_func;
  ResinAddress jmp_address = 0;
  ResinAddress ret_real_address = RESIN_ADDRESS (gc->instruction->end);

  can_backpatch_statically =
      trust_threshold >= 0 &&
      !target->is_indirect &&
      target->base == X86_REG_INVALID;

  if (trust_threshold >= 0 && !can_backpatch_statically)
  {
    resin_exec_block_close_prolog (block, gc, gc->code_writer);

    resin_exec_block_open_prolog (block, RESIN_PROLOG_IC, gc, gc->code_writer);
    resin_exec_ctx_get_branch_target_address (gc->ctx, target, gc,
        gc->code_writer);

    resin_exec_block_write_inline_cache_code (block,
        RESIN_INLINE_CACHE_FALLBACK_CALL_TARGETS, gc, cw, cws);

    /* Push the real return address */
    resin_exec_ctx_write_push_real_return_address_in_frame (RESIN_PROLOG_IC,
        RESIN_X86_XSP, RESIN_X86_XBX, RESIN_ADDRESS (ret_real_address), cw);

    resin_exec_ctx_write_epilog (gc->ctx, RESIN_PROLOG_IC, RESIN_STACK_SWITCH,
        cw);
    resin_exec_ctx_write_jmp_spilled (gc->ctx, cw);
  }
  else
  {
    resin_exec_block_close_prolog (block, gc, cw);

    if (can_backpatch_statically)
    {
      resin_exec_ctx_write_push_real_return_address (gc->ctx, cw,
          ret_real_address);
    }

    jmp_address = resin_write_jmp_field (cw, cws->pc);
    if (can_backpatch_statically)
    {
      _resin_block_recorder_note_link (&block->store->recorder, block,
          jmp_address + RESIN_STALKER_ENTRY_FIELD_OFFSET,
          target->absolute_address);
    }
  }

  resin_exec_block_close_prolog (block, gc, cws);

  if (target->is_indirect)
  {
    entry_func = RESIN_ENTRYGATE (call_mem);
  }
  else if (target->base != X86_REG_INVALID)
  {
    entry_func = RESIN_ENTRYGATE (call_reg);
  }
  else
  {
    entry_func = RESIN_ENTRYGATE (call_imm);
  }

  resin_exec_block_open_prolog (block, RESIN_PROLOG_MINIMAL, gc, cws);

  /* Generate code for the target */
  resin_exec_ctx_get_branch_target_address (gc->ctx, target, gc, cws);

  resin_exec_block_write_entry_gate_call (block, entry_func, RESIN_X86_XAX, gc,
      cws);

  if (can_backpatch_statically)
  {
    resin_exec_ctx_write_load_ctx_from_frame (gc->opened_prolog,
        RESIN_X86_CTX_ARG_REG, cws);
    resin_x86_writer_put_call_address_with_aligned_arguments (cws, RESIN_CALL_CAPI,
        RESIN_ADDRESS (resin_exec_block_backpatch_call), 8,
        RESIN_ARG_REGISTER, RESIN_X86_XAX,
        RESIN_ARG_REGISTER, RESIN_X86_CTX_ARG_REG,
        RESIN_ARG_ADDRESS, RESIN_ADDRESS (block),
        RESIN_ARG_ADDRESS, RESIN_ADDRESS (gc->instruction->start),
        RESIN_ARG_ADDRESS, jmp_address - RESIN_ADDRESS (block->code_start),
        RESIN_ARG_ADDRESS, RESIN_ADDRESS (opened_prolog),
        RESIN_ARG_ADDRESS, RESIN_ADDRESS (ret_real_address),
        RESIN_ARG_ADDRESS, jmp_address - RESIN_ADDRESS (block->code_start));
  }

  if (block->ic_entries != NULL)
  {
    resin_exec_ctx_write_load_ctx_from_frame (gc->opened_prolog,
        RESIN_X86_CTX_ARG_REG, cws);
    resin_x86_writer_put_call_address_with_aligned_arguments (cws, RESIN_CALL_CAPI,
        RESIN_ADDRESS (resin_exec_block_backpatch_call_inline_cache), 4,
        RESIN_ARG_REGISTER, RESIN_X86_XAX,
        RESIN_ARG_REGISTER, RESIN_X86_CTX_ARG_REG,
        RESIN_ARG_ADDRESS, RESIN_ADDRESS (block),
        RESIN_ARG_ADDRESS, RESIN_ADDRESS (gc->instruction->start));

    resin_exec_block_write_branch_target_backpatch (block,
        RESIN_INLINE_CACHE_FALLBACK_CALL_TARGETS, gc, cws);
  }

  if (!can_backpatch_statically)
  {
    resin_exec_ctx_write_push_real_return_address_in_frame (RESIN_PROLOG_MINIMAL,
        RESIN_X86_XBX, RESIN_X86_XCX, RESIN_ADDRESS (ret_real_address), cws);
  }

  resin_exec_block_write_resume (block, gc, cws);
  resin_exec_ctx_write_jmp_spilled (gc->ctx, cws);
}

static void
resin_exec_ctx_write_push_real_return_address (ResinExecCtx * ctx,
                                             ResinX86Writer * cw,
                                             ResinAddress ret_real_address)
{
  resin_exec_ctx_write_spill (ctx, RESIN_X86_XAX, cw);
  resin_x86_writer_put_lea_reg_reg_offset (cw, RESIN_X86_XSP, RESIN_X86_XSP,
      -(gssize) sizeof (gpointer));
  resin_x86_writer_put_mov_reg_address (cw, RESIN_X86_XAX, ret_real_address);
  resin_x86_writer_put_mov_reg_offset_ptr_reg (cw, RESIN_X86_XSP, 0, RESIN_X86_XAX);
  resin_exec_ctx_write_unspill (ctx, RESIN_X86_XAX, cw);
}

static void
resin_exec_block_write_jmp_transfer_code (ResinExecBlock * block,
                                        const ResinBranchTarget * target,
                                        ResinExecCtxReplaceCurrentBlockFunc func,
                                        ResinGeneratorContext * gc,
                                        guint id,
                                        ResinAddress jcc_address)
{
  const gint trust_threshold = gc->ctx->stalker->trust_threshold;
  ResinX86Writer * cw = gc->code_writer;
  ResinX86Writer * cws = gc->slow_writer;
  const ResinPrologType opened_prolog = gc->opened_prolog;
  gboolean can_backpatch_statically;
  ResinAddress jmp_address = 0;

  can_backpatch_statically =
      trust_threshold >= 0 &&
      !target->is_indirect &&
      target->base == X86_REG_INVALID;

  if (trust_threshold >= 0 && !can_backpatch_statically)
  {
    resin_exec_block_close_prolog (block, gc, gc->code_writer);

    resin_exec_block_open_prolog (block, RESIN_PROLOG_IC, gc, gc->code_writer);
    resin_exec_ctx_get_branch_target_address (gc->ctx, target, gc,
        gc->code_writer);
    resin_exec_block_write_inline_cache_code (block,
        RESIN_INLINE_CACHE_FALLBACK_JUMP_TARGETS, gc, cw, cws);

    resin_exec_ctx_write_epilog (gc->ctx, RESIN_PROLOG_IC, RESIN_STACK_SWITCH,
        cw);
    resin_exec_ctx_write_jmp_spilled (gc->ctx, cw);
  }
  else
  {
    resin_exec_block_close_prolog (block, gc, cw);

    jmp_address = resin_write_jmp_field (cw, cws->pc);
    if (can_backpatch_statically)
    {
      _resin_block_recorder_note_link (&block->store->recorder, block,
          jmp_address + RESIN_STALKER_ENTRY_FIELD_OFFSET,
          target->absolute_address);
    }
  }

  /* Cache miss, do it the hard way */
  resin_exec_block_close_prolog (block, gc, cws);

  /* Slow path */
  resin_exec_block_open_prolog (block, RESIN_PROLOG_MINIMAL, gc, cws);
  resin_exec_ctx_get_branch_target_address (gc->ctx, target, gc, cws);
  resin_exec_block_write_entry_gate_call (block, func, RESIN_X86_XAX, gc, cws);

  if (can_backpatch_statically)
  {
    resin_exec_ctx_write_load_ctx_from_frame (gc->opened_prolog,
        RESIN_X86_CTX_ARG_REG, cws);

    switch (id)
    {
      case X86_INS_JMP:
      case X86_INS_CALL:
        resin_x86_writer_put_call_address_with_aligned_arguments (cws,
            RESIN_CALL_CAPI, RESIN_ADDRESS (resin_exec_block_backpatch_jmp), 7,
            RESIN_ARG_REGISTER, RESIN_X86_XAX,
            RESIN_ARG_REGISTER, RESIN_X86_CTX_ARG_REG,
            RESIN_ARG_ADDRESS, RESIN_ADDRESS (block),
            RESIN_ARG_ADDRESS, RESIN_ADDRESS (gc->instruction->start),
            RESIN_ARG_ADDRESS, RESIN_ADDRESS (id),
            RESIN_ARG_ADDRESS, jmp_address - RESIN_ADDRESS (block->code_start),
            RESIN_ARG_ADDRESS, RESIN_ADDRESS (opened_prolog));
        break;
      default:
        resin_x86_writer_put_call_address_with_aligned_arguments (cws,
            RESIN_CALL_CAPI, RESIN_ADDRESS (resin_exec_block_backpatch_jmp), 7,
            RESIN_ARG_REGISTER, RESIN_X86_XAX,
            RESIN_ARG_REGISTER, RESIN_X86_CTX_ARG_REG,
            RESIN_ARG_ADDRESS, RESIN_ADDRESS (block),
            RESIN_ARG_ADDRESS, RESIN_ADDRESS (gc->instruction->start),
            RESIN_ARG_ADDRESS, RESIN_ADDRESS (id),
            RESIN_ARG_ADDRESS, jcc_address - RESIN_ADDRESS (block->code_start),
            RESIN_ARG_ADDRESS, RESIN_ADDRESS (opened_prolog));
        break;
    }
  }

  if (block->ic_entries != NULL)
  {
    resin_exec_ctx_write_load_ctx_from_frame (gc->opened_prolog,
        RESIN_X86_CTX_ARG_REG, cws);
    resin_x86_writer_put_call_address_with_aligned_arguments (cws, RESIN_CALL_CAPI,
        RESIN_ADDRESS (resin_exec_block_backpatch_inline_cache), 4,
        RESIN_ARG_REGISTER, RESIN_X86_XAX,
        RESIN_ARG_REGISTER, RESIN_X86_CTX_ARG_REG,
        RESIN_ARG_ADDRESS, RESIN_ADDRESS (block),
        RESIN_ARG_ADDRESS, RESIN_ADDRESS (gc->instruction->start));

    resin_exec_block_write_branch_target_backpatch (block,
        RESIN_INLINE_CACHE_FALLBACK_JUMP_TARGETS, gc, cws);
  }

  resin_exec_block_write_resume (block, gc, cws);
  resin_exec_ctx_write_jmp_spilled (gc->ctx, cws);
}

/*
 * Return instructions are handled in a similar way to indirect branches using
 * an inline cache to determine the target. This avoids the overhead associated
 * with maintaining a shadow stack, and since most functions will have a very
 * limited number of call-sites, the inline cache should work very effectively.
 */
static void
resin_exec_block_write_ret_transfer_code (ResinExecBlock * block,
                                        ResinGeneratorContext * gc)
{
  ResinInstruction * insn = gc->instruction;
  cs_x86 * x86 = &insn->ci->detail->x86;
  cs_x86_op * op = &x86->operands[0];
  guint16 npop = 0;

  if (x86->op_count != 0)
  {
    g_assert (x86->op_count == 1);
    g_assert (op->type == X86_OP_IMM);
    g_assert (op->imm <= G_MAXUINT16);
    npop = op->imm;
  }

  resin_exec_block_write_chaining_return_code (block, gc, npop);
}

static void
resin_exec_block_write_chaining_return_code (ResinExecBlock * block,
                                           ResinGeneratorContext * gc,
                                           guint16 npop)
{
  const gint trust_threshold = gc->ctx->stalker->trust_threshold;
  ResinX86Writer * cw = gc->code_writer;
  ResinX86Writer * cws = gc->slow_writer;

  if (trust_threshold >= 0)
  {
    resin_exec_block_close_prolog (block, gc, gc->code_writer);

    resin_exec_block_open_prolog (block, RESIN_PROLOG_IC, gc, gc->code_writer);

    resin_exec_ctx_write_load_app_stack_from_frame (RESIN_PROLOG_IC, RESIN_X86_XAX,
        cw);
    resin_x86_writer_put_mov_reg_reg_ptr (cw, RESIN_X86_XAX, RESIN_X86_XAX);

    resin_exec_block_write_inline_cache_code (block,
        RESIN_INLINE_CACHE_FALLBACK_JUMP_TARGETS, gc, cw, cws);

    resin_exec_ctx_write_epilog (gc->ctx, RESIN_PROLOG_IC, RESIN_STACK_SWITCH,
        cw);
    resin_x86_writer_put_lea_reg_reg_offset (cw, RESIN_X86_XSP, RESIN_X86_XSP,
        npop + sizeof (gpointer));
    resin_exec_ctx_write_jmp_spilled (gc->ctx, cw);
  }
  else
  {
    resin_x86_writer_put_jmp_address (cw, RESIN_ADDRESS (cws->code));
  }

  /* Cache miss, do it the hard way */
  resin_exec_block_close_prolog (block, gc, cws);

  /* Slow path */
  resin_exec_block_open_prolog (block, RESIN_PROLOG_MINIMAL, gc, cws);

  /*
   * If the user emits a CALL instruction from within their transformer, then
   * this will result in control flow returning back to the code slab when that
   * function returns. The target address for this RET is therefore not an
   * instrumented block (e.g. a real address within the application which has
   * been instrumented), but actually a code address within an instrumented
   * block itself. This therefore needs to be treated as a special case.
   *
   * Also since we cannot guarantee that code addresses between a stalker
   * instance and an observer are identical (hence prefetched backpatches are
   * communicated in terms of their real address), whilst these can be
   * backpatched by adding them to the inline cache, they cannot be prefetched.
   *
   * This block handles the backpatching of the entry into the inline cache, but
   * the block is still fetched by the call to `ret_slow_path` below, but the
   * ctx->current_block is not set and therefore the block is not backpatched by
   * resin_exec_block_backpatch_inline_cache in the traditional way.
   */
  if (trust_threshold >= 0)
  {
    resin_exec_ctx_write_load_app_stack_from_frame (RESIN_PROLOG_MINIMAL,
        RESIN_X86_XAX, cws);
    resin_x86_writer_put_mov_reg_reg_ptr (cws, RESIN_X86_THUNK_REG_ARG1,
        RESIN_X86_XAX);

    resin_exec_ctx_write_load_ctx_from_frame (gc->opened_prolog,
        RESIN_X86_CTX_ARG_REG, cws);
    resin_x86_writer_put_call_address_with_aligned_arguments (cws, RESIN_CALL_CAPI,
        RESIN_ADDRESS (resin_exec_block_backpatch_slab), 3,
        RESIN_ARG_ADDRESS, RESIN_ADDRESS (block),
        RESIN_ARG_REGISTER, RESIN_X86_CTX_ARG_REG,
        RESIN_ARG_REGISTER, RESIN_X86_THUNK_REG_ARG1);
  }

  resin_exec_ctx_write_load_app_stack_from_frame (RESIN_PROLOG_MINIMAL,
      RESIN_X86_XAX, cws);
  resin_x86_writer_put_mov_reg_reg_ptr (cws, RESIN_X86_THUNK_REG_ARG1, RESIN_X86_XAX);

  resin_exec_block_write_entry_gate_call (block, RESIN_ENTRYGATE (ret_slow_path),
      RESIN_X86_THUNK_REG_ARG1, gc, cws);

  if (trust_threshold >= 0)
  {
    resin_exec_ctx_write_load_ctx_from_frame (gc->opened_prolog,
        RESIN_X86_CTX_ARG_REG, cws);
    resin_x86_writer_put_call_address_with_aligned_arguments (cws, RESIN_CALL_CAPI,
        RESIN_ADDRESS (resin_exec_block_backpatch_inline_cache), 4,
        RESIN_ARG_REGISTER, RESIN_X86_XAX,
        RESIN_ARG_REGISTER, RESIN_X86_CTX_ARG_REG,
        RESIN_ARG_ADDRESS, RESIN_ADDRESS (block),
        RESIN_ARG_ADDRESS, RESIN_ADDRESS (gc->instruction->start));

    resin_exec_block_write_branch_target_backpatch (block,
        RESIN_INLINE_CACHE_FALLBACK_JUMP_TARGETS, gc, cws);
  }

  resin_exec_block_write_resume (block, gc, cws);
  resin_x86_writer_put_lea_reg_reg_offset (cws, RESIN_X86_XSP, RESIN_X86_XSP,
      npop + sizeof (gpointer));
  resin_exec_ctx_write_jmp_spilled (gc->ctx, cws);
}

static void
resin_exec_block_write_inline_cache_code (ResinExecBlock * block,
                                        ResinInlineCacheFallback fallback,
                                        ResinGeneratorContext * gc,
                                        ResinX86Writer * cw,
                                        ResinX86Writer * cws)
{
  ResinExecCtx * ctx = gc->ctx;
  ResinIcEntry ** table;
  gconstpointer miss = cw->code + 1;
  gconstpointer hit = cw->code + 2;
  guint i;

  table = _resin_code_store_new_ic_table (ctx->store);
  block->ic_entries = table;
  _resin_block_recorder_note_ic_table (&ctx->store->recorder, table);

  for (i = 0; i != ctx->stalker->ic_entries; i++)
  {
    if (cw->addressing == RESIN_X86_ADDRESSING_SLOTTED)
    {
      resin_x86_writer_put_mov_reg_address (cw, RESIN_X86_XBX,
          RESIN_ADDRESS (table));
      resin_x86_writer_put_mov_reg_reg_offset_ptr (cw, RESIN_X86_XBX,
          RESIN_X86_XBX, i * sizeof (ResinIcEntry *));
    }
    else
    {
      resin_write_mov_reg_data_ptr (cw, RESIN_X86_XBX, RESIN_ADDRESS (&table[i]));
    }
    resin_x86_writer_put_test_reg_reg (cw, RESIN_X86_XBX, RESIN_X86_XBX);
    resin_x86_writer_put_jcc_near_label (cw, X86_INS_JE, miss, RESIN_NO_HINT);
    resin_x86_writer_put_cmp_reg_offset_ptr_reg (cw, RESIN_X86_XBX,
        G_STRUCT_OFFSET (ResinIcEntry, real_start), RESIN_X86_XAX);
    resin_x86_writer_put_jcc_near_label (cw, X86_INS_JE, hit, RESIN_NO_HINT);
  }

  resin_x86_writer_put_label (cw, miss);
  resin_write_branch_target_lookup (ctx->store->branch_target_index_bits,
      fallback, hit, cw);
  resin_x86_writer_put_jmp_address (cw, RESIN_ADDRESS (cws->code));

  resin_x86_writer_put_label (cw, hit);

  resin_x86_writer_put_mov_reg_reg_offset_ptr (cw, RESIN_X86_XAX, RESIN_X86_XBX,
      G_STRUCT_OFFSET (ResinIcEntry, code_start));
  resin_exec_ctx_write_spill (gc->ctx, RESIN_X86_XAX, cw);
}

static void
resin_write_branch_target_lookup (guint index_bits,
                                ResinInlineCacheFallback fallback,
                                gconstpointer hit,
                                ResinX86Writer * cw)
{
  gconstpointer miss = cw->code + 1;
  const gssize frame_offset = RESIN_IC_PROLOG_APP_STACK_OFFSET;
  const gssize scratch_offset = frame_offset + RESIN_FRAME_SCRATCH_OFFSET;
  gsize targets_offset;

  targets_offset = (fallback == RESIN_INLINE_CACHE_FALLBACK_CALL_TARGETS)
      ? G_STRUCT_OFFSET (ResinExecCtx, call_targets)
      : G_STRUCT_OFFSET (ResinExecCtx, jump_targets);

  resin_x86_writer_put_mov_reg_offset_ptr_reg (cw, RESIN_X86_XSP, scratch_offset,
      RESIN_X86_XAX);
  resin_x86_writer_put_mov_reg_reg_offset_ptr (cw, RESIN_X86_XBX, RESIN_X86_XSP,
      frame_offset + sizeof (gpointer));
  resin_x86_writer_put_mov_reg_reg_offset_ptr (cw, RESIN_X86_XBX, RESIN_X86_XBX,
      targets_offset);
  resin_x86_writer_put_and_reg_u32 (cw, RESIN_X86_EAX,
      ((guint32) 1 << index_bits) - 1);
  resin_x86_writer_put_mov_reg_base_index_scale_offset_ptr (cw, RESIN_X86_XBX,
      RESIN_X86_XBX, RESIN_X86_XAX, sizeof (gpointer), 0);
  resin_x86_writer_put_mov_reg_reg_offset_ptr (cw, RESIN_X86_XAX, RESIN_X86_XSP,
      scratch_offset);
  resin_x86_writer_put_test_reg_reg (cw, RESIN_X86_XBX, RESIN_X86_XBX);
  resin_x86_writer_put_jcc_short_label (cw, X86_INS_JE, miss, RESIN_NO_HINT);
  resin_x86_writer_put_cmp_reg_offset_ptr_reg (cw, RESIN_X86_XBX,
      G_STRUCT_OFFSET (ResinIcEntry, real_start), RESIN_X86_XAX);
  resin_x86_writer_put_jcc_short_label (cw, X86_INS_JE, hit, RESIN_NO_HINT);
  resin_x86_writer_put_label (cw, miss);
}

static void
resin_exec_block_write_branch_target_backpatch (
    ResinExecBlock * block,
    ResinInlineCacheFallback fallback,
    ResinGeneratorContext * gc,
    ResinX86Writer * cw)
{
  ResinAddress backpatch;

  backpatch = (fallback == RESIN_INLINE_CACHE_FALLBACK_CALL_TARGETS)
      ? RESIN_ADDRESS (resin_exec_block_backpatch_call_target)
      : RESIN_ADDRESS (resin_exec_block_backpatch_jump_target);

  resin_exec_ctx_write_load_ctx_from_frame (gc->opened_prolog,
      RESIN_X86_CTX_ARG_REG, cw);
  resin_x86_writer_put_mov_reg_reg_offset_ptr (cw, RESIN_X86_XAX,
      RESIN_X86_CTX_ARG_REG, G_STRUCT_OFFSET (ResinExecCtx, current_block));
  resin_x86_writer_put_call_address_with_aligned_arguments (cw, RESIN_CALL_CAPI,
      backpatch, 4,
      RESIN_ARG_REGISTER, RESIN_X86_XAX,
      RESIN_ARG_REGISTER, RESIN_X86_CTX_ARG_REG,
      RESIN_ARG_ADDRESS, RESIN_ADDRESS (block),
      RESIN_ARG_ADDRESS, RESIN_ADDRESS (gc->instruction->start));
}

static void
resin_exec_block_write_entry_gate_call (ResinExecBlock * block,
                                      ResinExecCtxReplaceCurrentBlockFunc gate,
                                      ResinX86Reg start_address_reg,
                                      ResinGeneratorContext * gc,
                                      ResinX86Writer * cw)
{
  resin_exec_ctx_write_load_ctx_from_frame (gc->opened_prolog,
      RESIN_X86_CTX_ARG_REG, cw);
  resin_x86_writer_put_call_address_with_aligned_arguments (cw, RESIN_CALL_CAPI,
      RESIN_ADDRESS (gate), 4,
      RESIN_ARG_REGISTER, RESIN_X86_CTX_ARG_REG,
      RESIN_ARG_ADDRESS, RESIN_ADDRESS (block),
      RESIN_ARG_REGISTER, start_address_reg,
      RESIN_ARG_ADDRESS, RESIN_ADDRESS (gc->instruction->start));

  if (gc->ctx->stalker->trust_threshold >= 0)
  {
    resin_exec_ctx_write_load_ctx_from_frame (gc->opened_prolog, RESIN_X86_XAX,
        cw);
    resin_x86_writer_put_mov_reg_reg_offset_ptr (cw, RESIN_X86_XAX, RESIN_X86_XAX,
        G_STRUCT_OFFSET (ResinExecCtx, current_block));
  }
}

static void
resin_exec_block_write_resume (ResinExecBlock * block,
                             ResinGeneratorContext * gc,
                             ResinX86Writer * cw)
{
  resin_exec_ctx_write_resume (gc->ctx, gc->opened_prolog, RESIN_STACK_SWITCH,
      cw);
  gc->opened_prolog = RESIN_PROLOG_NONE;
}

/*
 * This function is responsible for backpatching code_slab addresses into the
 * inline cache. This may be encountered, for example when control flow returns
 * following execution of a CALL instruction emitted by a transformer.
 */
static void
resin_exec_block_backpatch_slab (ResinExecBlock * block,
                               ResinExecCtx * ctx,
                               gpointer target)
{
  if (!_resin_code_store_contains (ctx->store, target))
    return;

  _resin_code_store_publish_new_ic_entry (ctx->store, block->ic_entries, target,
      target);
}

static void
resin_exec_block_write_single_step_transfer_code (ResinExecBlock * block,
                                                ResinGeneratorContext * gc)
{
  guint8 code[] = {
    0xc6, 0x40, 0x00,                         /* mov byte [xax+X], state */
          RESIN_EXEC_CTX_SINGLE_STEPPING_ON_CALL,
  };
  guint8 trap_code[] = {
    0x9c,                                     /* pushfd              */
    0x81, 0x0c, 0x24, 0x00, 0x01, 0x00, 0x00, /* or [esp], 0x100     */
    0x9d                                      /* popfd               */
  };
  ResinX86Writer * cw = gc->code_writer;

  code[2] = G_STRUCT_OFFSET (ResinExecCtx, mode);

  resin_exec_ctx_write_spill (gc->ctx, RESIN_X86_XAX, cw);
  resin_exec_ctx_write_load_current_ctx (gc->ctx, RESIN_X86_XAX, cw);
  resin_x86_writer_put_bytes (cw, code, sizeof (code));
  resin_exec_ctx_write_unspill (gc->ctx, RESIN_X86_XAX, cw);
  resin_x86_writer_put_bytes (cw, trap_code, sizeof (trap_code));
  resin_x86_writer_put_jmp_address (cw, RESIN_ADDRESS (gc->instruction->start));
}

#ifdef RESIN_HAVE_SYSENTER_VIRTUALIZATION

static void
resin_exec_block_write_sysenter_continuation_code (ResinExecBlock * block,
                                                 ResinGeneratorContext * gc)
{
  if (gc->ctx->stalker->trust_threshold >= 0 &&
      (block->store->key.sink_mask & RESIN_RET) != 0)
  {
    resin_exec_block_write_ret_event_code (block, gc, RESIN_CODE_UNINTERRUPTIBLE);
  }

  resin_exec_block_write_native_return_continuation_code (block,
      RESIN_ENTRYGATE (sysenter_slow_path), gc);
}

#endif

static void
resin_exec_block_write_native_return_continuation_code (
    ResinExecBlock * block,
    ResinExecCtxReplaceCurrentBlockFunc gate,
    ResinGeneratorContext * gc)
{
  ResinStalker * stalker = gc->ctx->stalker;
  const gint trust_threshold = stalker->trust_threshold;
  ResinX86Writer * cw = gc->code_writer;
  ResinX86Writer * cws = gc->slow_writer;

  if (trust_threshold >= 0)
  {
    resin_exec_block_open_prolog (block, RESIN_PROLOG_IC, gc, gc->code_writer);

    /*
     * But first, check if we've been asked to unfollow, in which case we'll
     * enter the Stalker so the unfollow can be completed...
     */
    resin_exec_ctx_write_load_ctx_from_frame (gc->opened_prolog, RESIN_X86_XAX,
        cw);
    resin_x86_writer_put_mov_reg_reg_offset_ptr (cw, RESIN_X86_EAX, RESIN_X86_XAX,
        G_STRUCT_OFFSET (ResinExecCtx, state));
    resin_x86_writer_put_cmp_reg_i32 (cw, RESIN_X86_EAX,
        RESIN_EXEC_CTX_UNFOLLOW_PENDING);
    resin_x86_writer_put_jcc_near (cw, X86_INS_JE, cws->code, RESIN_UNLIKELY);

    resin_exec_ctx_write_load_native_return_from_frame (gc->opened_prolog,
        RESIN_X86_XAX, cw);

    resin_exec_block_write_inline_cache_code (block,
        RESIN_INLINE_CACHE_FALLBACK_JUMP_TARGETS, gc, cw, cws);

    resin_exec_ctx_write_epilog (gc->ctx, gc->opened_prolog,
        RESIN_STACK_SWITCH, cw);
    resin_exec_ctx_write_jmp_spilled (gc->ctx, cw);
  }
  else
  {
    resin_x86_writer_put_jmp_address (cw, RESIN_ADDRESS (cws->code));
  }

  /* Cache miss, do it the hard way */
  resin_exec_block_close_prolog (block, gc, cws);

  /*
   * Slow path (resolve dynamically)
   */
  resin_exec_block_open_prolog (block, RESIN_PROLOG_MINIMAL, gc, cws);

  resin_exec_ctx_write_load_native_return_from_frame (gc->opened_prolog,
      RESIN_X86_THUNK_REG_ARG1, cws);
  resin_exec_block_write_entry_gate_call (block, gate, RESIN_X86_THUNK_REG_ARG1,
      gc, cws);

  if (trust_threshold >= 0)
  {
    resin_exec_ctx_write_load_ctx_from_frame (gc->opened_prolog,
        RESIN_X86_CTX_ARG_REG, cws);
    resin_x86_writer_put_call_address_with_aligned_arguments (cws, RESIN_CALL_CAPI,
        RESIN_ADDRESS (resin_exec_block_backpatch_inline_cache), 4,
        RESIN_ARG_REGISTER, RESIN_X86_XAX,
        RESIN_ARG_REGISTER, RESIN_X86_CTX_ARG_REG,
        RESIN_ARG_ADDRESS, RESIN_ADDRESS (block),
        RESIN_ARG_ADDRESS, RESIN_ADDRESS (gc->instruction->start));

    resin_exec_block_write_branch_target_backpatch (block,
        RESIN_INLINE_CACHE_FALLBACK_JUMP_TARGETS, gc, cws);
  }

  resin_exec_block_write_resume (block, gc, cws);
  resin_exec_ctx_write_jmp_spilled (gc->ctx, cws);

  resin_x86_relocator_skip_one_no_label (gc->relocator);
}

static void
resin_exec_block_write_call_event_code (ResinExecBlock * block,
                                      const ResinBranchTarget * target,
                                      ResinGeneratorContext * gc,
                                      ResinCodeContext cc)
{
  ResinX86Writer * cw = gc->code_writer;

  resin_exec_block_open_prolog (block, RESIN_PROLOG_FULL, gc, gc->code_writer);

  resin_exec_ctx_get_branch_target_address (gc->ctx, target, gc,
      gc->code_writer);

  resin_exec_ctx_write_load_ctx_from_frame (gc->opened_prolog,
      RESIN_X86_CTX_ARG_REG, cw);
  resin_x86_writer_put_call_address_with_aligned_arguments (cw, RESIN_CALL_CAPI,
      RESIN_ADDRESS (resin_exec_ctx_emit_call_event), 4,
      RESIN_ARG_REGISTER, RESIN_X86_CTX_ARG_REG,
      RESIN_ARG_ADDRESS, RESIN_ADDRESS (gc->instruction->start),
      RESIN_ARG_REGISTER, RESIN_X86_XAX,
      RESIN_ARG_REGISTER, RESIN_X86_XBX);

  resin_exec_block_write_unfollow_check_code (block, gc, cc);
  resin_exec_block_close_prolog (block, gc, gc->code_writer);
}

static void
resin_exec_block_write_ret_event_code (ResinExecBlock * block,
                                     ResinGeneratorContext * gc,
                                     ResinCodeContext cc)
{
  resin_exec_block_open_prolog (block, RESIN_PROLOG_FULL, gc, gc->code_writer);

  resin_exec_ctx_write_load_ctx_from_frame (gc->opened_prolog,
      RESIN_X86_CTX_ARG_REG, gc->code_writer);
  resin_x86_writer_put_call_address_with_aligned_arguments (gc->code_writer,
      RESIN_CALL_CAPI, RESIN_ADDRESS (resin_exec_ctx_emit_ret_event), 3,
      RESIN_ARG_REGISTER, RESIN_X86_CTX_ARG_REG,
      RESIN_ARG_ADDRESS, RESIN_ADDRESS (gc->instruction->start),
      RESIN_ARG_REGISTER, RESIN_X86_XBX);

  resin_exec_block_write_unfollow_check_code (block, gc, cc);
  resin_exec_block_close_prolog (block, gc, gc->code_writer);
}

static void
resin_exec_block_write_exec_event_code (ResinExecBlock * block,
                                      ResinGeneratorContext * gc,
                                      ResinCodeContext cc)
{
  resin_exec_block_open_prolog (block, RESIN_PROLOG_FULL, gc, gc->code_writer);

  resin_exec_ctx_write_load_ctx_from_frame (gc->opened_prolog,
      RESIN_X86_CTX_ARG_REG, gc->code_writer);
  resin_x86_writer_put_call_address_with_aligned_arguments (gc->code_writer,
      RESIN_CALL_CAPI, RESIN_ADDRESS (resin_exec_ctx_emit_exec_event), 3,
      RESIN_ARG_REGISTER, RESIN_X86_CTX_ARG_REG,
      RESIN_ARG_ADDRESS, RESIN_ADDRESS (gc->instruction->start),
      RESIN_ARG_REGISTER, RESIN_X86_XBX);

  resin_exec_block_write_unfollow_check_code (block, gc, cc);
  resin_exec_block_close_prolog (block, gc, gc->code_writer);
}

static void
resin_exec_block_write_block_event_code (ResinExecBlock * block,
                                       ResinGeneratorContext * gc,
                                       ResinCodeContext cc)
{
  resin_exec_block_open_prolog (block, RESIN_PROLOG_FULL, gc, gc->code_writer);

  resin_exec_ctx_write_load_ctx_from_frame (gc->opened_prolog,
      RESIN_X86_CTX_ARG_REG, gc->code_writer);
  resin_x86_writer_put_call_address_with_aligned_arguments (gc->code_writer,
      RESIN_CALL_CAPI, RESIN_ADDRESS (resin_exec_ctx_emit_block_event), 3,
      RESIN_ARG_REGISTER, RESIN_X86_CTX_ARG_REG,
      RESIN_ARG_ADDRESS, RESIN_ADDRESS (block),
      RESIN_ARG_REGISTER, RESIN_X86_XBX);

  resin_exec_block_write_unfollow_check_code (block, gc, cc);
  resin_exec_block_close_prolog (block, gc, gc->code_writer);
}

static void
resin_exec_block_write_unfollow_check_code (ResinExecBlock * block,
                                          ResinGeneratorContext * gc,
                                          ResinCodeContext cc)
{
  ResinX86Writer * cw = gc->code_writer;
  gconstpointer beach = cw->code + 1;

  if (cc != RESIN_CODE_INTERRUPTIBLE)
    return;

  resin_exec_ctx_write_load_ctx_from_frame (gc->opened_prolog,
      RESIN_X86_CTX_ARG_REG, cw);
  resin_x86_writer_put_call_address_with_aligned_arguments (cw, RESIN_CALL_CAPI,
      RESIN_ADDRESS (resin_exec_ctx_maybe_unfollow), 2,
      RESIN_ARG_REGISTER, RESIN_X86_CTX_ARG_REG,
      RESIN_ARG_ADDRESS, RESIN_ADDRESS (gc->instruction->start));
  resin_x86_writer_put_test_reg_reg (cw, RESIN_X86_EAX, RESIN_X86_EAX);
  resin_x86_writer_put_jcc_near_label (cw, X86_INS_JE, beach, RESIN_LIKELY);

  resin_exec_ctx_write_resume (gc->ctx, gc->opened_prolog, RESIN_STACK_SWITCH,
      cw);
  resin_exec_ctx_write_jmp_spilled (gc->ctx, cw);

  resin_x86_writer_put_label (cw, beach);
}

static void
resin_exec_block_maybe_write_call_probe_code (ResinExecBlock * block,
                                            ResinGeneratorContext * gc)
{
  ResinStalker * stalker = gc->ctx->stalker;

  if (!stalker->any_probes_attached)
    return;

  resin_spinlock_acquire (&stalker->probe_lock);

  if (g_hash_table_contains (stalker->probe_array_by_address,
          block->real_start))
  {
    resin_exec_block_write_call_probe_code (block, gc);
  }

  resin_spinlock_release (&stalker->probe_lock);
}

static void
resin_exec_block_write_call_probe_code (ResinExecBlock * block,
                                      ResinGeneratorContext * gc)
{
  g_assert (gc->opened_prolog == RESIN_PROLOG_NONE);

  block->store->recorder.cacheable = FALSE;

  resin_exec_block_open_prolog (block, RESIN_PROLOG_FULL, gc, gc->code_writer);

  resin_exec_ctx_write_load_ctx_from_frame (RESIN_PROLOG_FULL, RESIN_X86_CTX_ARG_REG,
      gc->code_writer);
  resin_x86_writer_put_call_address_with_aligned_arguments (gc->code_writer,
      RESIN_CALL_CAPI, RESIN_ADDRESS (resin_exec_block_invoke_call_probes), 3,
      RESIN_ARG_ADDRESS, RESIN_ADDRESS (block),
      RESIN_ARG_REGISTER, RESIN_X86_CTX_ARG_REG,
      RESIN_ARG_REGISTER, RESIN_X86_XBX);
}

static void
resin_exec_block_invoke_call_probes (ResinExecBlock * block,
                                   ResinExecCtx * ctx,
                                   ResinCpuContext * cpu_context)
{
  ResinStalker * stalker = ctx->stalker;
  const gpointer target_address = block->real_start;
  ResinCallProbe ** probes_copy;
  guint num_probes, i;
  gpointer * return_address_slot;
  ResinCallDetails d;

  probes_copy = NULL;
  num_probes = 0;
  {
    GPtrArray * probes;

    resin_spinlock_acquire (&stalker->probe_lock);

    probes =
        g_hash_table_lookup (stalker->probe_array_by_address, target_address);
    if (probes != NULL)
    {
      num_probes = probes->len;
      probes_copy = g_newa (ResinCallProbe *, num_probes);
      for (i = 0; i != num_probes; i++)
      {
        probes_copy[i] = resin_call_probe_ref (g_ptr_array_index (probes, i));
      }
    }

    resin_spinlock_release (&stalker->probe_lock);
  }
  if (num_probes == 0)
    return;

  return_address_slot = GSIZE_TO_POINTER (RESIN_CPU_CONTEXT_XSP (cpu_context));

  d.target_address = target_address;
  d.return_address = *return_address_slot;
  d.stack_data = return_address_slot;
  d.cpu_context = cpu_context;

  RESIN_CPU_CONTEXT_XIP (cpu_context) = GPOINTER_TO_SIZE (target_address);

  for (i = 0; i != num_probes; i++)
  {
    ResinCallProbe * probe = probes_copy[i];

    probe->callback (&d, probe->user_data);

    resin_call_probe_unref (probe);
  }
}

static void
resin_exec_block_open_prolog (ResinExecBlock * block,
                            ResinPrologType type,
                            ResinGeneratorContext * gc,
                            ResinX86Writer * cw)
{
  if (gc->opened_prolog >= type)
    return;

  /* We don't want to handle this case for performance reasons */
  g_assert (gc->opened_prolog == RESIN_PROLOG_NONE);

  resin_generator_context_release_user_data_reg (block, gc, cw);

  gc->opened_prolog = type;

  resin_exec_ctx_write_prolog (gc->ctx, type, RESIN_STACK_SWITCH, cw);
}

static void
resin_exec_block_close_prolog (ResinExecBlock * block,
                             ResinGeneratorContext * gc,
                             ResinX86Writer * cw)
{
  if (gc->opened_prolog == RESIN_PROLOG_NONE)
    return;

  resin_exec_ctx_write_epilog (gc->ctx, gc->opened_prolog,
      RESIN_STACK_SWITCH, cw);

  gc->opened_prolog = RESIN_PROLOG_NONE;
}

static void
resin_write_segment_prefix (uint8_t segment,
                          ResinX86Writer * cw)
{
  switch (segment)
  {
    case X86_REG_INVALID: break;

    case X86_REG_CS: resin_x86_writer_put_u8 (cw, 0x2e); break;
    case X86_REG_SS: resin_x86_writer_put_u8 (cw, 0x36); break;
    case X86_REG_DS: resin_x86_writer_put_u8 (cw, 0x3e); break;
    case X86_REG_ES: resin_x86_writer_put_u8 (cw, 0x26); break;
    case X86_REG_FS: resin_x86_writer_put_u8 (cw, 0x64); break;
    case X86_REG_GS: resin_x86_writer_put_u8 (cw, 0x65); break;

    default:
      g_assert_not_reached ();
      break;
  }
}

static void
resin_write_mov_reg_thread_ptr (ResinX86Writer * cw,
                              ResinX86Reg reg,
                              const ResinThreadCellLayout * cell)
{
  const guint32 displacement = resin_thread_cell_displacement (cell);

  switch (resin_thread_cell_segment (cell))
  {
    case X86_REG_FS:
      resin_x86_writer_put_mov_reg_fs_u32_ptr (cw, reg, displacement);
      break;
    case X86_REG_GS:
      resin_x86_writer_put_mov_reg_gs_u32_ptr (cw, reg, displacement);
      break;
    default:
      resin_x86_writer_put_mov_reg_u32_ptr (cw, reg, displacement);
      break;
  }
}

static void
resin_write_mov_thread_ptr_reg (ResinX86Writer * cw,
                              const ResinThreadCellLayout * cell,
                              ResinX86Reg reg)
{
  const guint32 displacement = resin_thread_cell_displacement (cell);

  switch (resin_thread_cell_segment (cell))
  {
    case X86_REG_FS:
      resin_x86_writer_put_mov_fs_u32_ptr_reg (cw, displacement, reg);
      break;
    case X86_REG_GS:
      resin_x86_writer_put_mov_gs_u32_ptr_reg (cw, displacement, reg);
      break;
    default:
      resin_x86_writer_put_mov_u32_ptr_reg (cw, displacement, reg);
      break;
  }
}

static void
resin_write_jmp_thread_ptr (ResinX86Writer * cw,
                          const ResinThreadCellLayout * cell)
{
  const guint8 jmp_sib_disp32[] = { 0xff, 0x24, 0x25 };
  const guint32 displacement_le =
      GUINT32_TO_LE (resin_thread_cell_displacement (cell));

  resin_write_thread_segment_prefix (cell, cw);
  resin_x86_writer_put_bytes (cw, jmp_sib_disp32, sizeof (jmp_sib_disp32));
  resin_x86_writer_put_bytes (cw, (const guint8 *) &displacement_le,
      sizeof (displacement_le));
}

static void
resin_write_thread_segment_prefix (const ResinThreadCellLayout * cell,
                                 ResinX86Writer * cw)
{
  const x86_reg segment = resin_thread_cell_segment (cell);

  if (segment != X86_REG_DS)
    resin_write_segment_prefix (segment, cw);
}

static x86_reg
resin_thread_cell_segment (const ResinThreadCellLayout * cell)
{
#ifdef G_OS_NONE
  switch (cell->anchor)
  {
    case RESIN_BAREBONE_THREAD_ANCHOR_X86_FS:
      return X86_REG_FS;
    case RESIN_BAREBONE_THREAD_ANCHOR_X86_GS:
      return X86_REG_GS;
    default:
      return X86_REG_DS;
  }
#else
  return RESIN_THREAD_SEGMENT;
#endif
}

static guint32
resin_thread_cell_displacement (const ResinThreadCellLayout * cell)
{
  guint32 displacement = cell->thread_pointer_bias + cell->value_offset;

#ifdef G_OS_NONE
  if (cell->anchor == RESIN_BAREBONE_THREAD_ANCHOR_ADDRESS)
    displacement += (guint32) (cell->anchor_value & ~cell->anchor_clear_bits);
#endif

  return displacement;
}

static ResinAddress
resin_write_jmp_field (ResinX86Writer * cw,
                     ResinAddress target)
{
  ResinAddress jmp;

  resin_write_field_alignment (cw, RESIN_JMP_FIELD_OFFSET);
  jmp = cw->pc;

  resin_write_jmp_rel32 (cw, target);

  return jmp;
}

static void
resin_write_jmp_rel32 (ResinX86Writer * cw,
                     ResinAddress target)
{
  guint8 code[RESIN_JMP_REL32_SIZE];
  gint32 distance;

  if (!resin_compute_rel32 (GSIZE_TO_POINTER (cw->pc + sizeof (code)),
        GSIZE_TO_POINTER (target), &distance))
  {
    g_assert_not_reached ();
  }

  code[0] = 0xe9;
  distance = GINT32_TO_LE (distance);
  memcpy (code + 1, &distance, sizeof (distance));
  resin_x86_writer_put_bytes (cw, code, sizeof (code));
  resin_log_reference (cw, RESIN_X86_REFERENCE_PC_RELATIVE,
      cw->pc - sizeof (guint32), sizeof (guint32), target);
}

static void
resin_log_reference (ResinX86Writer * cw,
                   ResinX86ReferenceKind kind,
                   ResinAddress field,
                   guint size,
                   ResinAddress target)
{
  ResinX86Reference * reference;

  if (cw->reference_log == NULL)
    return;

  reference = resin_metal_array_append (cw->reference_log);
  reference->kind = kind;
  reference->size = size;
  reference->field = field;
  reference->pc = field + size;
  reference->target = target;
}

static void
resin_write_mov_reg_data_ptr (ResinX86Writer * cw,
                            ResinX86Reg reg,
                            ResinAddress address)
{
#if GLIB_SIZEOF_VOID_P == 8
  if (!_resin_stalker_can_jump (cw->pc + RESIN_RIP_DISP32_OFFSET, address))
  {
    resin_x86_writer_put_mov_reg_u64 (cw, reg, address);
    resin_x86_writer_put_mov_reg_reg_ptr (cw, reg, reg);
    return;
  }
#endif

  resin_x86_writer_put_mov_reg_near_ptr (cw, reg, address);
}

static void
resin_write_field_alignment (ResinX86Writer * cw,
                           guint field_offset)
{
  resin_x86_writer_put_nop_padding (cw,
      (4 - ((cw->pc + field_offset) & 3)) & 3);
}

static gboolean
resin_compute_rel32 (gconstpointer from,
                   gconstpointer target,
                   gint32 * distance)
{
#if GLIB_SIZEOF_VOID_P == 8
  gint64 d;

  d = (gint64) GPOINTER_TO_SIZE (target) - (gint64) GPOINTER_TO_SIZE (from);
  if (!RESIN_IS_WITHIN_INT32_RANGE (d))
    return FALSE;

  *distance = d;
#else
  *distance = GPOINTER_TO_SIZE (target) - GPOINTER_TO_SIZE (from);
#endif

  return TRUE;
}

#if GLIB_SIZEOF_VOID_P == 8

static void
resin_write_jmp_far (ResinX86Writer * cw,
                   ResinAddress target)
{
  const guint8 jmp_rip_disp32[] = { 0xff, 0x25, 0x00, 0x00, 0x00, 0x00 };
  guint64 target_le = GUINT64_TO_LE (target);

  resin_x86_writer_put_bytes (cw, jmp_rip_disp32, sizeof (jmp_rip_disp32));
  resin_x86_writer_put_bytes (cw, (const guint8 *) &target_le,
      sizeof (target_le));
}

static void
resin_write_lea_xax_near_address (ResinX86Writer * cw,
                                ResinAddress address)
{
  const guint8 lea_rax_rip_disp32[] = { 0x48, 0x8d, 0x05 };
  gint32 distance;

  if (!resin_compute_rel32 (
        GSIZE_TO_POINTER (cw->pc + sizeof (lea_rax_rip_disp32) +
            sizeof (distance)),
        GSIZE_TO_POINTER (address), &distance))
  {
    g_assert_not_reached ();
  }

  distance = GINT32_TO_LE (distance);
  resin_x86_writer_put_bytes (cw, lea_rax_rip_disp32,
      sizeof (lea_rax_rip_disp32));
  resin_x86_writer_put_bytes (cw, (const guint8 *) &distance,
      sizeof (distance));
}

#endif

static ResinX86Reg
resin_x86_meta_reg_from_real_reg (ResinX86Reg reg)
{
  if (reg >= RESIN_X86_EAX && reg <= RESIN_X86_EDI)
    return (ResinX86Reg) (RESIN_X86_XAX + reg - RESIN_X86_EAX);
  else if (reg >= RESIN_X86_RAX && reg <= RESIN_X86_RDI)
    return (ResinX86Reg) (RESIN_X86_XAX + reg - RESIN_X86_RAX);
#if GLIB_SIZEOF_VOID_P == 8
  else if (reg >= RESIN_X86_R8D && reg <= RESIN_X86_R15D)
    return reg;
  else if (reg >= RESIN_X86_R8 && reg <= RESIN_X86_R15)
    return reg;
#endif
  else if (reg == RESIN_X86_RIP)
    return RESIN_X86_XIP;
  else if (reg != RESIN_X86_NONE)
    g_assert_not_reached ();

  return RESIN_X86_NONE;
}

#ifdef HAVE_WINDOWS

static gboolean
resin_stalker_on_exception (ResinExceptionDetails * details,
                          gpointer user_data)
{
  ResinStalker * self = RESIN_STALKER (user_data);
  ResinCpuContext * cpu_context = &details->context;
  CONTEXT * tc = details->native_context;
  ResinNativeRegisterValue pc, sp;
  ResinExecCtx * pending_ctx, * dispatching_ctx;

  if (details->type != RESIN_EXCEPTION_SINGLE_STEP)
    return FALSE;

  pc = RESIN_CPU_CONTEXT_XIP (cpu_context);
  sp = RESIN_CPU_CONTEXT_XSP (cpu_context);

  pending_ctx = resin_stalker_find_exec_ctx_by_breakpoint (self,
      details->thread_id, pc, sp);
  if (pending_ctx != NULL)
  {
    resin_stalker_restore_debug_registers (self, tc, pending_ctx);

    pending_ctx->previous_pc = 0;
    pending_ctx->previous_sp = 0;

    RESIN_CPU_CONTEXT_XIP (cpu_context) = pending_ctx->infect_body;

    return TRUE;
  }

  dispatching_ctx = resin_stalker_find_exec_ctx_first_armed_at (self,
      details->thread_id, pc);
  if (dispatching_ctx != NULL)
  {
    resin_stalker_restore_debug_registers (self, tc, dispatching_ctx);

    return TRUE;
  }

# if GLIB_SIZEOF_VOID_P == 8
  return FALSE;
# else
  {
    ResinExecCtx * ctx;

    ctx = resin_stalker_get_exec_ctx ();
    if (ctx == NULL)
      return FALSE;

    switch (ctx->mode)
    {
      case RESIN_EXEC_CTX_NORMAL:
      case RESIN_EXEC_CTX_SINGLE_STEPPING_ON_CALL:
      {
        DWORD instruction_after_call_here;
        DWORD instruction_after_call_above_us;

        ctx->previous_dr0 = tc->Dr0;
        ctx->previous_dr1 = tc->Dr1;
        ctx->previous_dr2 = tc->Dr2;
        ctx->previous_dr7 = tc->Dr7;

        tc->Dr7 = 0x00000700;

        instruction_after_call_here = cpu_context->eip +
            resin_x86_reader_insn_length ((guint8 *) cpu_context->eip);
        tc->Dr0 = instruction_after_call_here;
        resin_enable_hardware_breakpoint (&tc->Dr7, 0);

        tc->Dr1 = (DWORD) self->ki_user_callback_dispatcher_impl;
        resin_enable_hardware_breakpoint (&tc->Dr7, 1);

        instruction_after_call_above_us =
            (DWORD) resin_find_system_call_above_us (self,
                (gpointer *) cpu_context->esp);
        if (instruction_after_call_above_us != 0)
        {
          tc->Dr2 = instruction_after_call_above_us;
          resin_enable_hardware_breakpoint (&tc->Dr7, 2);
        }

        ctx->mode = RESIN_EXEC_CTX_SINGLE_STEPPING_THROUGH_CALL;

        break;
      }
      case RESIN_EXEC_CTX_SINGLE_STEPPING_THROUGH_CALL:
      {
        tc->Dr0 = ctx->previous_dr0;
        tc->Dr1 = ctx->previous_dr1;
        tc->Dr2 = ctx->previous_dr2;
        tc->Dr7 = ctx->previous_dr7;

        resin_exec_ctx_switch_block (ctx, NULL,
            GSIZE_TO_POINTER (cpu_context->eip),
            GSIZE_TO_POINTER (cpu_context->eip));
        cpu_context->eip = (DWORD) ctx->resume_at;

        ctx->mode = RESIN_EXEC_CTX_NORMAL;

        break;
      }
      default:
        g_assert_not_reached ();
    }

    return TRUE;
  }
#endif
}

static ResinExecCtx *
resin_stalker_find_exec_ctx_by_breakpoint (ResinStalker * self,
                                         ResinThreadId thread_id,
                                         ResinNativeRegisterValue pc,
                                         ResinNativeRegisterValue sp)
{
  ResinExecCtx * ctx = NULL;
  GSList * cur;

  RESIN_STALKER_LOCK (self);

  for (cur = self->contexts; cur != NULL; cur = cur->next)
  {
    ResinExecCtx * candidate = cur->data;

    if (candidate->thread_id == thread_id &&
        resin_exec_ctx_breakpoint_is_armed_for (candidate, pc, sp))
    {
      ctx = candidate;
      break;
    }
  }

  RESIN_STALKER_UNLOCK (self);

  return ctx;
}

static void
resin_stalker_restore_debug_registers (ResinStalker * self,
                                     CONTEXT * tc,
                                     ResinExecCtx * ctx)
{
  tc->Dr0 = ctx->previous_dr0;
  tc->Dr7 = ctx->previous_dr7;
# if GLIB_SIZEOF_VOID_P == 8
  if (self->continue_ignores_debug_registers)
    resin_set_current_thread_debug_registers (tc);
# endif
}

static ResinExecCtx *
resin_stalker_find_exec_ctx_first_armed_at (ResinStalker * self,
                                          ResinThreadId thread_id,
                                          ResinNativeRegisterValue pc)
{
  ResinExecCtx * ctx = NULL;
  GSList * cur;

  RESIN_STALKER_LOCK (self);

  for (cur = self->contexts; cur != NULL; cur = cur->next)
  {
    ResinExecCtx * candidate = cur->data;

    if (candidate->thread_id == thread_id && candidate->previous_pc == pc)
      ctx = candidate;
  }

  RESIN_STALKER_UNLOCK (self);

  return ctx;
}

# if GLIB_SIZEOF_VOID_P == 8

static void
resin_set_current_thread_debug_registers (const CONTEXT * tc)
{
#ifdef _MSC_VER
  __declspec (align (64))
#endif
      CONTEXT dc
#ifndef _MSC_VER
        __attribute__ ((aligned (64)))
#endif
        = { 0, };

  dc.ContextFlags = CONTEXT_DEBUG_REGISTERS;
  dc.Dr0 = tc->Dr0;
  dc.Dr1 = tc->Dr1;
  dc.Dr2 = tc->Dr2;
  dc.Dr3 = tc->Dr3;
  dc.Dr7 = tc->Dr7;

  SetThreadContext (GetCurrentThread (), &dc);
}

# endif

static void
resin_enable_hardware_breakpoint (ResinNativeRegisterValue * dr7_reg,
                                guint index)
{
  /* Set both RWn and LENn to 00. */
  *dr7_reg &= ~((ResinNativeRegisterValue) 0xf << (16 + (2 * index)));

  /* Set LE bit. */
  *dr7_reg |= (ResinNativeRegisterValue) (1 << (2 * index));
}

# if GLIB_SIZEOF_VOID_P == 8

static gboolean
resin_continue_ignores_debug_registers (void)
{
  NTSTATUS (WINAPI * rtl_get_version) (PRTL_OSVERSIONINFOW info);
  RTL_OSVERSIONINFOW info = { 0, };

  rtl_get_version = (NTSTATUS (WINAPI *) (PRTL_OSVERSIONINFOW))
      GetProcAddress (GetModuleHandleW (L"ntdll.dll"), "RtlGetVersion");

  info.dwOSVersionInfoSize = sizeof (info);
  rtl_get_version (&info);

  return info.dwMajorVersion < 6 ||
      (info.dwMajorVersion == 6 && info.dwMinorVersion < 2);
}

# else

static void
resin_collect_export (GArray * impls,
                    const WCHAR * module_name,
                    const gchar * export_name)
{
  HMODULE module_handle;

  module_handle = GetModuleHandleW (module_name);
  if (module_handle == NULL)
    return;

  resin_collect_export_by_handle (impls, module_handle, export_name);
}

static void
resin_collect_export_by_handle (GArray * impls,
                              HMODULE module_handle,
                              const gchar * export_name)
{
  gsize impl;

  impl = GPOINTER_TO_SIZE (GetProcAddress (module_handle, export_name));
  if (impl == 0)
    return;

  g_array_append_val (impls, impl);
}

static gpointer
resin_find_system_call_above_us (ResinStalker * stalker,
                               gpointer * start_esp)
{
  gpointer * top_esp, * cur_esp;
  guint8 call_fs_c0_code[] = { 0x64, 0xff, 0x15, 0xc0, 0x00, 0x00, 0x00 };
  guint8 call_ebp_8_code[] = { 0xff, 0x55, 0x08 };
  guint8 * minimum_address, * maximum_address;

#ifdef _MSC_VER
  __asm
  {
    mov eax, fs:[4];
    mov [top_esp], eax;
  }
#else
  asm volatile (
      "movl %%fs:4, %k0"
      : "=q" (top_esp)
  );
#endif

  if ((guint) ABS (top_esp - start_esp) > stalker->page_size)
  {
    top_esp = (gpointer *) ((GPOINTER_TO_SIZE (start_esp) +
        (stalker->page_size - 1)) & ~(stalker->page_size - 1));
  }

  /* These boundaries are quite artificial... */
  minimum_address = (guint8 *) stalker->user32_start + sizeof (call_fs_c0_code);
  maximum_address = (guint8 *) stalker->user32_end - 1;

  for (cur_esp = start_esp + 1; cur_esp < top_esp; cur_esp++)
  {
    guint8 * address = (guint8 *) *cur_esp;

    if (address >= minimum_address && address <= maximum_address)
    {
      if (memcmp (address - sizeof (call_fs_c0_code), call_fs_c0_code,
          sizeof (call_fs_c0_code)) == 0
          || memcmp (address - sizeof (call_ebp_8_code), call_ebp_8_code,
          sizeof (call_ebp_8_code)) == 0)
      {
        return address;
      }
    }
  }

  return NULL;
}

# endif

#endif

static gpointer
resin_find_thread_exit_implementation (void)
{
#if defined (HAVE_DARWIN)
  ResinAddress result = 0;
  ResinModule * pthread;
  ResinMatchPattern * pattern;

  pthread = resin_process_find_module_by_name (
      "/usr/lib/system/libsystem_pthread.dylib");

  pattern = resin_match_pattern_new_from_string (
#if GLIB_SIZEOF_VOID_P == 8
      /*
       * Verified on macOS:
       * - 10.14.6
       * - 10.15.6
       * - 11.0 Beta 3
       */
      "55 "            /* push rbp                       */
      "48 89 e5 "      /* mov rbp, rsp                   */
      "41 57 "         /* push r15                       */
      "41 56 "         /* push r14                       */
      "53 "            /* push rbx                       */
      "50 "            /* push rax                       */
      "49 89 f6 "      /* mov r14, rsi                   */
      "49 89 ff"       /* mov r15, rdi                   */
      "bf 01 00 00 00" /* mov edi, 0x1                   */
#else
      /*
       * Verified on macOS:
       * - 10.14.6
       */
      "55 "            /* push ebp                       */
      "89 e5 "         /* mov ebp, esp                   */
      "53 "            /* push ebx                       */
      "57 "            /* push edi                       */
      "56 "            /* push esi                       */
      "83 ec 0c "      /* sub esp, 0xc                   */
      "89 d6 "         /* mov esi, edx                   */
      "89 cf"          /* mov edi, ecx                   */
#endif
  );

  resin_memory_scan (resin_module_get_range (pthread), pattern,
      resin_store_thread_exit_match, &result);

  resin_match_pattern_unref (pattern);

  /* Non-public symbols are all <redacted> on iOS. */
#ifndef HAVE_IOS
  if (result == 0)
    result = resin_module_find_symbol_by_name (pthread, "_pthread_exit");
#endif

  g_object_unref (pthread);

  return GSIZE_TO_POINTER (result);
#elif defined (HAVE_GLIBC)
  return GSIZE_TO_POINTER (resin_module_find_export_by_name (
        resin_process_get_libc_module (),
        "__call_tls_dtors"));
#elif defined (HAVE_ANDROID)
  return GSIZE_TO_POINTER (resin_module_find_export_by_name (
        resin_process_get_libc_module (),
        "pthread_exit"));
#elif defined (HAVE_PROSPERO)
  return GSIZE_TO_POINTER (
      resin_module_find_global_export_by_name ("pthread_exit"));
#elif defined (HAVE_FREEBSD)
  ResinAddress result;
  ResinModule * libthr;

  libthr = resin_process_find_module_by_name ("libthr.so.3");
  g_assert (libthr != NULL);
  result = resin_module_find_export_by_name (libthr, "_pthread_exit");
  g_object_unref (libthr);

  return GSIZE_TO_POINTER (result);
#elif defined (HAVE_WINDOWS)
  ResinAddress result;
  ResinModule * ntdll;

  ntdll = resin_process_find_module_by_name ("ntdll.dll");
  g_assert (ntdll != NULL);
  result = resin_module_find_export_by_name (ntdll, "RtlExitUserThread");
  g_object_unref (ntdll);

  return GSIZE_TO_POINTER (result);
#elif defined (G_OS_NONE)
  return resin_barebone_query_thread_exit_routine ();
#else
  return NULL;
#endif
}

#ifdef HAVE_DARWIN

static gboolean
resin_store_thread_exit_match (ResinAddress address,
                             gsize size,
                             gpointer user_data)
{
  ResinAddress * result = user_data;

  *result = address;

  return FALSE;
}

#endif
