/*
 * Copyright (C) 2014-2026 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 * Copyright (C) 2017 Antonio Ken Iannillo <ak.iannillo@gmail.com>
 * Copyright (C) 2019 John Coates <john@johncoates.dev>
 * Copyright (C) 2023 Håvard Sørbø <havard@hsorbo.no>
 * Copyright (C) 2024 Francesco Tamagni <mrmacete@protonmail.ch>
 * Copyright (C) 2024 Alex Soler <asoler@nowsecure.com>
 * Copyright (C) 2024 Sai Cao <1665673333@qq.com>
 * Copyright (C) 2026 Christopher Pruijsen <christopher.pruijsen@gmail.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#include "resinstalker.h"

#include "resin-init.h"
#include "resinarm64reader.h"
#include "resinarm64relocator.h"
#include "resinarm64writer.h"
#include "resinarm64writer-priv.h"
#include "resincodestore-priv.h"
#include "resinmemory-priv.h"
#include "resinmemory.h"
#include "resinspinlock.h"
#include "resinstalker-priv.h"
#include "resinstalkerbackend-priv.h"
#include "resinstalkercache-priv.h"
#include "resinunwindbroker.h"

#ifdef HAVE_PTRAUTH
# include <ptrauth.h>
#endif
#include "resinmetalhash.h"
#include "resinstalkercache.h"
#ifdef HAVE_LINUX
# include "resininterceptor.h"
#endif
#ifdef G_OS_NONE
# include "resin/resinbarebone.h"
#endif

#include <stdlib.h>
#include <string.h>
#ifdef HAVE_LINUX
# include <unwind.h>
# include <sys/syscall.h>
# ifndef __NR_clone3
#  define __NR_clone3 435
# endif
#endif

#define RESIN_STALKER_STACK_SIZE (256 * 1024)
#define RESIN_USER_DATA_REG_BOTTOM ARM64_REG_X23
#define PROLOG_SAVED_X19_OFFSET 0
#define PROLOG_SAVED_X20_OFFSET 8
#define PROLOG_SAVED_LR_OFFSET 16
#define PROLOG_SAVED_SP_OFFSET 32
#define PROLOG_SAVED_CTX_OFFSET 40
#define RESIN_CODE_SLAB_SIZE_INITIAL  (128 * 1024)
#define RESIN_POOL_SLAB_SIZE_INITIAL  (64 * 1024)
#define RESIN_SLOW_SLAB_SIZE_INITIAL  (128 * 1024)
#define RESIN_LITERAL_MAX_DISTANCE    (1024 * 1024)
#define RESIN_DATA_SLAB_SIZE_INITIAL  (RESIN_CODE_SLAB_SIZE_INITIAL / 5)
#define RESIN_DATA_SLAB_SIZE_DYNAMIC  (4 * 1024 * 1024 / 5)
#define RESIN_SCRATCH_SLAB_SIZE       16384
#define RESIN_DIRECT_BRANCH_REACH     (128 * 1024 * 1024)
#define RESIN_SHARED_CODE_RANGE_SIZE  RESIN_DIRECT_BRANCH_REACH
#define RESIN_PRIVATE_CODE_RANGE_SIZE (32 * 1024 * 1024)
#define RESIN_EXEC_BLOCK_MIN_CAPACITY 2048
#define RESIN_TAIL_SIZE               32

#define RESIN_EXEC_CTX_CELL           0
#define RESIN_EXEC_CTX_CELL_SPILL     1
#define RESIN_EXEC_CTX_N_CELLS        2
#define RESIN_EXEC_CTX_COOKIE         G_GUINT64_CONSTANT (0xffffffffff0000)
#define RESIN_SUB_IMM_LIMIT           4096
#define RESIN_LDR_OFFSET_LIMIT        (4096 * 8)
#define RESIN_ARM64_MOVN_IMM          0x92800000
#define RESIN_ARM64_MOVZ_IMM          0xd2800000

#define RESIN_INSTRUCTION_OFFSET_NONE (-1)

#define RESIN_LDR_X22_LITERAL             0x58000016
#define RESIN_LDR_X16_LITERAL             0x58000010
#define RESIN_ADRP_X17                    0x90000011
#define RESIN_LDR_X17_X17_OFFSET          0xf9400231
#define RESIN_B_IMM                       0x14000000
#define RESIN_NOP                         0xd503201f
#define RESIN_STLR_W17_X16                0x889ffe11
#define RESIN_STLR_WZR_X17                0x889ffe3f
#define RESIN_LDR_X16_TAIL_LITERAL        0x58000090
#define RESIN_LDR_X17_TAIL_LITERAL        0x580000b1
#define RESIN_BRK                         0xd4200000
#define RESIN_ADR_X16                     0x10000010
#define RESIN_PACIASP                     0xd503233f
#define RESIN_PACIBSP                     0xd503237f
#define RESIN_PACIB_X16_SP                0xdac107f0
#define RESIN_XPACLRI                     0xd50320ff
#if defined (HAVE_WINDOWS) || defined (HAVE_DARWIN)
# define RESIN_PAC_RETURN_ADDRESS         RESIN_PACIBSP
# define RESIN_PAC_RETURN_ADDRESS_ASM     "hint #27"
#else
# define RESIN_PAC_RETURN_ADDRESS         RESIN_PACIASP
# define RESIN_PAC_RETURN_ADDRESS_ASM     "hint #25"
#endif

typedef enum _ResinSuccession ResinSuccession;
typedef struct _ResinInfectContext ResinInfectContext;
typedef struct _ResinDisinfectContext ResinDisinfectContext;
typedef struct _ResinResumeCheck ResinResumeCheck;
typedef struct _ResinActivation ResinActivation;
typedef enum _ResinRunHijackOutcome ResinRunHijackOutcome;
typedef struct _ResinRunHijack ResinRunHijack;
typedef struct _ResinRunNeighbor ResinRunNeighbor;
typedef struct _ResinTailPage ResinTailPage;
typedef struct _ResinCallProbe ResinCallProbe;

typedef void (* ResinExecHelperWriteFunc) (ResinExecCtx * ctx, ResinArm64Writer * cw);
typedef gpointer (* ResinExecCtxReplaceCurrentBlockFunc) (ResinExecCtx * ctx,
    ResinExecBlock * block, gpointer start_address, gpointer from_insn);

typedef guint ResinPrologType;
typedef guint ResinCodeContext;
typedef guint ResinIteratorState;
typedef struct _ResinGeneratorContext ResinGeneratorContext;
typedef struct _ResinInstruction ResinInstruction;
typedef struct _ResinBranchTarget ResinBranchTarget;

typedef guint ResinVirtualizationRequirements;
typedef guint ResinBackpatchType;
typedef guint ResinInlineCacheFallback;

typedef struct _ResinBackpatchCall ResinBackpatchCall;
typedef struct _ResinBackpatchJmp ResinBackpatchJmp;
typedef struct _ResinBackpatchInlineCache ResinBackpatchInlineCache;
typedef struct _ResinBackpatchExcludedCall ResinBackpatchExcludedCall;
typedef struct _ResinBackpatchJumpTarget ResinBackpatchJumpTarget;
typedef struct _ResinBackpatchCallTarget ResinBackpatchCallTarget;

typedef struct _ResinFollowResult ResinFollowResult;
typedef struct _ResinGlueResult ResinGlueResult;

#ifdef HAVE_LINUX
typedef struct _Unwind_Exception _Unwind_Exception;
typedef struct _Unwind_Context _Unwind_Context;
struct dwarf_eh_bases;
#endif

enum
{
  PROP_0,
  PROP_IC_ENTRIES,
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

struct _ResinDisinfectContext
{
  ResinExecCtx * exec_ctx;
  gboolean success;
};

struct _ResinResumeCheck
{
  ResinExecCtx * exec_ctx;
  gboolean resuming;
};

enum _ResinRunHijackOutcome
{
  RESIN_RUN_HIJACKED,
  RESIN_RUN_BUSY,
  RESIN_RUN_NEEDS_TAIL_PAGE,
};

struct _ResinRunHijack
{
  ResinExecCtx * ctx;
  ResinExecCtx * follow_ctx;
  GArray * neighbors;
  GPtrArray * stores;
  gboolean may_fall_back;
  ResinRunHijackOutcome outcome;
  gconstpointer wanted_tail_site;
};

struct _ResinRunNeighbor
{
  ResinExecCtx * ctx;
  gconstpointer thunks;
  gconstpointer infect_body;
  ResinExecCtxPurpose purpose;
  gpointer tail_slot;
  gssize writable_delta;
};

struct _ResinTailPage
{
  gpointer base;
  gssize writable_delta;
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

enum _ResinExecCtxState
{
  RESIN_EXEC_CTX_DEPARTED,
  RESIN_EXEC_CTX_ACTIVE,
  RESIN_EXEC_CTX_UNFOLLOW_PENDING,
  RESIN_EXEC_CTX_DESTROY_PENDING,
};

enum _ResinExecCtxPurpose
{
  RESIN_EXEC_CTX_FOR_FOLLOW,
  RESIN_EXEC_CTX_FOR_RUN_ON_THREAD
};

enum _ResinPrologType
{
  RESIN_PROLOG_NONE,
  RESIN_PROLOG_MINIMAL,
  RESIN_PROLOG_FULL
};

enum _ResinCodeContext
{
  RESIN_CODE_INTERRUPTIBLE,
  RESIN_CODE_UNINTERRUPTIBLE
};

enum _ResinIteratorState
{
  RESIN_ITERATOR_OPEN,
  RESIN_ITERATOR_CLOSED
};

struct _ResinGeneratorContext
{
  ResinExecCtx * ctx;
  ResinInstruction * instruction;
  ResinArm64Relocator * relocator;
  ResinArm64Writer * code_writer;
  ResinArm64Writer * slow_writer;
  gpointer continuation_real_address;
  ResinPrologType opened_prolog;
  arm64_reg user_data_reg;
  gconstpointer activation_target;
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

  arm64_reg reg;
};

enum _ResinVirtualizationRequirements
{
  RESIN_REQUIRE_NOTHING          = 0,
  RESIN_REQUIRE_RELOCATION       = 1 << 0,
};

enum _ResinBackpatchType
{
  RESIN_BACKPATCH_CALL,
  RESIN_BACKPATCH_JMP,
  RESIN_BACKPATCH_INLINE_CACHE,
  /*
   * On AArch64, immediate branches have limited range, and therefore indirect
   * branches are common. We therefore need to check dynamically whether these
   * are to excluded ranges to avoid stalking large amounts of code
   * unnecessarily.
   *
   * However, calling _resin_stalker_is_excluding() repeatedly whenever an
   * indirect call is encountered would be expensive since it would be necessary
   * to open and close a prolog to preserve the register state. We therefore
   * backpatch any excluded calls into the same inline cache used for
   * translating real addresses into their instrumented blocks. We do this by
   * setting the real and instrumented addresses the same.
   *
   * However, since all instructions in AArch64 are 32-bits in length and 32-bit
   * aligned, we use the low bit of the instrumented address as a marker that
   * the call is to an excluded range, and we can therefore handle it
   * accordingly.
   *
   * Note, however, that unlike when we do something similar to handle returns
   * into the slab, we are dealing with real rather than instrumented addresses
   * for our excluded calls. Since the forkserver and it's child both share the
   * same address space, we can be certain that these real addresses will be the
   * same. Therefore unlike returns into the slab, these can also be prefetched.
   */
  RESIN_BACKPATCH_EXCLUDED_CALL,
  RESIN_BACKPATCH_JUMP_TARGET,
  RESIN_BACKPATCH_CALL_TARGET,
};

struct _ResinBackpatchCall
{
  gsize code_offset;
  ResinPrologType opened_prolog;
  gpointer ret_real_address;
};

struct _ResinBackpatchJmp
{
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

struct _ResinFollowResult
{
  gpointer scratch_shadow;
  gpointer resume_at;
};

struct _ResinGlueResult
{
  gpointer resume_at;
  gpointer return_address;
};

enum _ResinArm64FixupForm
{
  RESIN_ARM64_FIXUP_FORM_INSN = RESIN_CACHED_FIXUP_FORM_BACKEND_FIRST,
  RESIN_ARM64_FIXUP_FORM_PAGE_OFFSET,
};

static void resin_stalker_unwind_translator_iface_init (gpointer iface,
    gpointer iface_data);
static gboolean resin_query_return_addresses_are_signed (void);
static guint64 resin_sign_return_address (guint64 address);
static guint resin_query_code_address_bits (void);
#ifdef HAVE_WINDOWS
static guint64 resin_apply_to_link_register (guint32 insn, guint64 value);
#endif
static void resin_stalker_dispose (GObject * object);
static void resin_stalker_finalize (GObject * object);
static void resin_stalker_get_property (GObject * object, guint property_id,
    GValue * value, GParamSpec * pspec);
static void resin_stalker_set_property (GObject * object, guint property_id,
    const GValue * value, GParamSpec * pspec);

G_STATIC_ASSERT (G_STRUCT_OFFSET (ResinExecCtx, follow_return_address) ==
    G_STRUCT_OFFSET (ResinExecCtx, scratch_shadow) + 8 * RESIN_SCRATCH_REG_COUNT);
G_STATIC_ASSERT (RESIN_CODE_SLAB_SIZE_INITIAL + RESIN_POOL_SLAB_SIZE_INITIAL <=
    RESIN_LITERAL_MAX_DISTANCE);
G_STATIC_ASSERT (RESIN_POOL_SLAB_SIZE_INITIAL + RESIN_SLOW_SLAB_SIZE_INITIAL <=
    RESIN_LITERAL_MAX_DISTANCE);
G_STATIC_ASSERT (RESIN_STALKER_CODE_SLAB_SIZE_DYNAMIC +
    RESIN_STALKER_POOL_SLAB_SIZE_DYNAMIC <= RESIN_LITERAL_MAX_DISTANCE);
G_STATIC_ASSERT (RESIN_STALKER_POOL_SLAB_SIZE_DYNAMIC +
    RESIN_STALKER_SLOW_SLAB_SIZE_DYNAMIC <= RESIN_LITERAL_MAX_DISTANCE);
G_STATIC_ASSERT (RESIN_SHARED_CODE_RANGE_SIZE <= RESIN_DIRECT_BRANCH_REACH);
G_STATIC_ASSERT (RESIN_PRIVATE_CODE_RANGE_SIZE <= RESIN_DIRECT_BRANCH_REACH);

G_GNUC_INTERNAL ResinFollowResult _resin_stalker_do_follow_me (ResinStalker * self,
    ResinStalkerTransformer * transformer, ResinEventSink * sink,
    gpointer ret_addr);
static void resin_stalker_unfollow_exec_ctx (ResinStalker * self,
    ResinExecCtx * ctx);
static gboolean resin_stalker_queue_behind_departing_exec_ctx (
    ResinStalker * self, ResinExecCtx * ctx);
static ResinSuccession resin_stalker_try_queue_exec_ctx (ResinStalker * self,
    ResinExecCtx * ctx, ResinExecCtx ** active);
static void resin_stalker_infect (ResinThreadId thread_id,
    ResinCpuContext * cpu_context, gpointer user_data);
static gpointer resin_exec_ctx_write_infect_thunk (ResinExecCtx * ctx,
    gconstpointer svc, gpointer code_address);
static void resin_stalker_disinfect (ResinThreadId thread_id,
    ResinCpuContext * cpu_context, gpointer user_data);
static gboolean resin_stalker_is_resuming_into (ResinStalker * self,
    ResinExecCtx * ctx);
static gboolean resin_exec_ctx_is_resuming (ResinExecCtx * ctx);
static void resin_exec_ctx_check_resuming (ResinThreadId thread_id,
    ResinCpuContext * cpu_context, gpointer user_data);
static gboolean resin_exec_ctx_owns_run_code (ResinExecCtx * ctx,
    gconstpointer code);
static gboolean resin_is_within (gconstpointer base, gsize size,
    gconstpointer address);
static void resin_exec_ctx_request_departure (ResinExecCtx * ctx);
static void resin_exec_ctx_hold_imminent_departure (ResinThreadId thread_id,
    ResinCpuContext * cpu_context, gpointer user_data);
static gboolean resin_is_next_to_system_call (const guint32 * pc);
static gboolean resin_is_system_call (guint32 insn);
G_GNUC_INTERNAL ResinGlueResult _resin_stalker_do_activate (ResinStalker * self,
    gconstpointer target, gpointer ret_addr, const guint64 * scratch_values);
G_GNUC_INTERNAL ResinGlueResult _resin_stalker_do_deactivate (ResinStalker * self,
    gpointer ret_addr);
static void resin_stalker_do_invalidate (ResinExecCtx * ctx,
    gconstpointer address, ResinActivation * activation);
static void resin_stalker_invalidate_block (ResinExecCtx * ctx,
    ResinExecBlock * block, ResinActivation * activation);
static void resin_stalker_invalidate_block_owned_by_thread (ResinThreadId thread_id,
    ResinCpuContext * cpu_context, gpointer user_data);
static gboolean resin_exec_ctx_is_following (ResinExecCtx * ctx);

static ResinCallProbe * resin_call_probe_ref (ResinCallProbe * probe);
static void resin_call_probe_unref (ResinCallProbe * probe);

static void resin_exec_ctx_write_run_thunk (ResinExecCtx * ctx,
    ResinStalkerRunOnThreadFunc func, gpointer data);
static void resin_run_hijack_init (ResinRunHijack * hijack, ResinExecCtx * ctx);
static void resin_run_hijack_release_holds (ResinRunHijack * hijack);
static void resin_run_hijack_clear (ResinRunHijack * hijack);
static void resin_release_run_snapshot (ResinStalker * stalker,
    GArray * neighbors, GPtrArray * stores);
static void resin_exec_ctx_hijack_for_run (ResinThreadId thread_id,
    ResinCpuContext * cpu_context, gpointer user_data);
static gboolean resin_run_hijack_is_busy (ResinRunHijack * hijack,
    gconstpointer pc, gconstpointer sp);
static gpointer resin_exec_ctx_obtain_run_tail (ResinExecCtx * ctx,
    ResinRunHijack * hijack, const ResinCpuContext * cpu_context,
    gconstpointer pc);
static ResinTailSlot * resin_exec_ctx_take_store_tail (ResinExecCtx * ctx,
    ResinCodeStore * store, gconstpointer pc);
static const ResinRunNeighbor * resin_run_hijack_find_neighbor (
    ResinRunHijack * hijack, gconstpointer pc);
static ResinCodeStore * resin_run_hijack_find_store (ResinRunHijack * hijack,
    gconstpointer pc);
static gboolean resin_stalker_has_tail_page_at (ResinStalker * self,
    gconstpointer address);
static ResinTailSlot * resin_stalker_try_take_tail (ResinStalker * self,
    gconstpointer target);
static gboolean resin_stalker_add_tail_page_near (ResinStalker * self,
    gconstpointer target);
static void resin_stalker_give_back_tail (ResinStalker * self, ResinTailSlot * slot);
static void resin_stalker_free_tail_pages (ResinStalker * self);
static void resin_write_tail (gpointer code, gssize writable_delta,
    const ResinCpuContext * cpu_context, gconstpointer target);
static void resin_exec_ctx_rewind_run (ResinExecCtx * ctx);
static void resin_exec_ctx_retire_run (ResinExecCtx * ctx);
static void resin_exec_ctx_release_run_tail (ResinExecCtx * ctx);

static ResinExecCtx * resin_stalker_create_exec_ctx (ResinStalker * self,
    ResinThreadId thread_id, ResinExecCtxPurpose purpose,
    ResinStalkerTransformer * transformer, ResinEventSink * sink);
static void resin_stalker_destroy_exec_ctx (ResinStalker * self, ResinExecCtx * ctx);
static void resin_stalker_destroy_unlinked_exec_ctx (ResinStalker * self,
    ResinExecCtx * ctx);
static void resin_stalker_await_run_holds (ResinStalker * self, ResinExecCtx * ctx);
static void resin_stalker_attach_exec_ctx (ResinExecCtx * ctx);
static void resin_stalker_detach_exec_ctx (ResinExecCtx * ctx);
static ResinExecCtx * resin_stalker_get_exec_ctx (void);
#if defined (RESIN_HAVE_THREAD_AGNOSTIC_CODE) && defined (G_OS_NONE)
static gboolean resin_can_clear_bits_from_register (guint64 bits);
#endif
static ResinExecCtx * resin_stalker_find_exec_ctx_by_thread_id (ResinStalker * self,
    ResinThreadId thread_id);
static ResinExecCtx * resin_stalker_find_exec_ctx_by_stack_address (
    ResinStalker * self, ResinThreadId thread_id, gsize address);

static gpointer resin_stalker_obtain_departure_gate (ResinStalker * self);
static gpointer resin_stalker_create_departure_gate (ResinStalker * self);
static void resin_write_stack_departure_gate (ResinArm64Writer * cw);
static void resin_write_tail_departure_gate (ResinArm64Writer * cw);
#ifdef RESIN_HAVE_THREAD_AGNOSTIC_CODE
static void resin_write_cell_departure_gate (ResinArm64Writer * cw);
#endif
static void resin_stalker_deinit_departure_gate (void);

static ResinAddress resin_stalker_translate_unwind_pc (
    ResinUnwindPcTranslator * translator, ResinAddress code_address);
static gboolean resin_stalker_install_unwind_resume_context (
    ResinUnwindPcTranslator * translator, gpointer unwind_context,
    ResinAddress real_resume_ip);

static ResinExecCtx * resin_exec_ctx_new (ResinStalker * self, ResinThreadId thread_id,
    ResinStalkerTransformer * transformer, ResinEventSink * sink);
static void resin_exec_ctx_dispose (ResinExecCtx * ctx);
static void resin_exec_ctx_complete_activation (ResinExecCtx * ctx);
static void resin_exec_ctx_free (ResinExecCtx * ctx);
static void resin_exec_ctx_select_branch_targets (ResinExecCtx * ctx);
static gboolean resin_exec_ctx_consults_switch_callback (ResinExecCtx * ctx);
static void resin_exec_ctx_withhold_branch_targets (ResinExecCtx * ctx);
static gboolean resin_exec_ctx_uses_branch_targets (ResinExecCtx * ctx);
static void resin_exec_ctx_write_thunk_helpers (ResinExecCtx * ctx);
static void resin_exec_ctx_write_departure_thunk (ResinExecCtx * ctx,
    ResinArm64Writer * cw);
static void resin_exec_ctx_seed_scratch_shadow (ResinExecCtx * ctx,
    const guint64 * scratch_values);
static gboolean resin_exec_ctx_maybe_unfollow (ResinExecCtx * ctx,
    gpointer resume_at);
static void resin_exec_ctx_unfollow (ResinExecCtx * ctx, gpointer resume_at);
static void resin_exec_ctx_retire (ResinExecCtx * ctx, gpointer resume_at);
static void resin_exec_ctx_retire_to (ResinExecCtx * ctx,
    gpointer departure_target);
static void resin_exec_ctx_release_departure_hold (ResinExecCtx * ctx);
static ResinExecCtx * resin_exec_ctx_close_succession (ResinExecCtx * ctx);
static gpointer resin_exec_ctx_take_over (ResinExecCtx * ctx,
    ResinExecCtx * predecessor, gpointer real_address);
static void resin_exec_ctx_retire_unentered (ResinExecCtx * ctx);
static gboolean resin_exec_ctx_has_executed (ResinExecCtx * ctx);
static gpointer resin_exec_ctx_switch_block (ResinExecCtx * ctx,
    ResinExecBlock * block, gpointer start_address, gpointer from_insn);
static gboolean resin_exec_ctx_query_link_target (ResinExecCtx * ctx,
    ResinExecBlock * block, gpointer from_insn, gpointer * target);
static void resin_exec_ctx_query_block_switch_callback (ResinExecCtx * ctx,
    ResinExecBlock * block, gpointer start_address, gpointer from_insn,
    gpointer * target);

static gboolean resin_exec_ctx_revive_block (ResinExecCtx * ctx,
    ResinExecBlock * block);
static ResinExecBlock * resin_exec_ctx_obtain_block_for (ResinExecCtx * ctx,
    gpointer real_address, gpointer * code_address);
static void resin_exec_ctx_recompile_block (ResinExecCtx * ctx,
    ResinExecBlock * block);
static void resin_exec_ctx_do_recompile_block (ResinExecCtx * ctx,
    ResinExecBlock * block);
static void resin_exec_ctx_rewrite_block (ResinExecCtx * ctx,
    ResinExecBlock * block);
static void resin_exec_ctx_write_scratch_slab (ResinExecCtx * ctx,
    ResinExecBlock * block, guint * input_size, guint * output_size,
    guint * slow_size);
static gboolean resin_encode_pc_relative (guint32 * location, ResinAddress pc,
    ResinAddress target);
static void resin_encode_page_offset (guint32 * location, ResinAddress target);
static void resin_exec_ctx_compile_block (ResinExecCtx * ctx, ResinExecBlock * block,
    ResinExecBlock * replaced, gconstpointer input_code, gpointer output_code,
    ResinAddress output_pc, guint * input_size, guint * output_size,
    guint * slow_size);
static gconstpointer resin_exec_ctx_query_activation_target (ResinExecCtx * ctx,
    ResinExecBlock * block, ResinExecBlock * replaced);
static void resin_exec_ctx_maybe_emit_compile_event (ResinExecCtx * ctx,
    ResinExecBlock * block);

static gboolean resin_stalker_iterator_is_out_of_space (
    ResinStalkerIterator * self);
static gsize resin_measure_pending_literals (ResinArm64Writer * cw);
static void resin_generator_context_release_user_data_reg (
    ResinGeneratorContext * gc, ResinArm64Writer * cw);
static void resin_exec_block_write_scratch_write_through (ResinExecBlock * block,
    ResinGeneratorContext * gc);
static arm64_reg resin_generator_context_pick_scratch_reg (
    ResinGeneratorContext * gc, arm64_reg lowest);
static gboolean resin_instruction_touches_reg (ResinGeneratorContext * gc,
    arm64_reg reg);
static arm64_reg resin_to_x_register (arm64_reg reg);
static gsize resin_scratch_shadow_offset (arm64_reg reg);
static void resin_exec_ctx_write_restore_scratch_reg (ResinExecCtx * ctx,
    ResinArm64Writer * cw, arm64_reg reg);
static void resin_exec_ctx_write_load_current_ctx (ResinExecCtx * ctx,
    ResinArm64Writer * cw, arm64_reg reg);
static void resin_write_load_ctx_from_slot (const ResinThreadCellLayout * layout,
    ResinArm64Writer * cw, arm64_reg reg);
static arm64_reg resin_write_load_thread_cells_base (
    const ResinThreadCellLayout * layout, ResinArm64Writer * cw, arm64_reg reg);
#if defined (RESIN_HAVE_THREAD_AGNOSTIC_CODE) && defined (G_OS_NONE)
static arm64_reg resin_write_load_thread_words_base (
    const ResinThreadCellLayout * layout, ResinArm64Writer * cw, arm64_reg reg);
static void resin_write_mov_reg_u64 (ResinArm64Writer * cw, arm64_reg reg,
    guint64 value);
#endif
static void resin_write_load_ctx_from_prolog_frame (ResinArm64Writer * cw,
    arm64_reg reg);
static void resin_stalker_invoke_callout (ResinCalloutEntry * entry,
    ResinExecCtx * ctx, ResinCpuContext * cpu_context);
static gsize resin_scratch_spill_offset (arm64_reg reg);
static void resin_exec_ctx_write_spill_pair (ResinExecCtx * ctx,
    ResinArm64Writer * cw, arm64_reg reg_a, arm64_reg reg_b);
static void resin_exec_ctx_write_restore_pair (ResinExecCtx * ctx,
    ResinArm64Writer * cw, arm64_reg reg_a, arm64_reg reg_b);
static void resin_exec_ctx_write_block_prefix (ResinExecCtx * ctx,
    ResinArm64Writer * cw);
static void resin_exec_block_write_patch_point (ResinArm64Writer * cw);

static void resin_exec_ctx_write_thunk_prolog (ResinExecCtx * ctx,
    ResinArm64Writer * cw);
static void resin_exec_ctx_write_thunk_epilog (ResinExecCtx * ctx,
    ResinArm64Writer * cw);
static void resin_exec_ctx_write_thunk_jmp_to_block (ResinExecCtx * ctx,
    ResinArm64Writer * cw, gpointer block_start);
static void resin_exec_ctx_write_prolog (ResinExecCtx * ctx, ResinPrologType type,
    ResinArm64Writer * cw);

static void resin_write_minimal_prolog_helper (ResinExecCtx * ctx,
    ResinArm64Writer * cw);
static void resin_write_minimal_epilog_helper (ResinExecCtx * ctx,
    ResinArm64Writer * cw);
static void resin_write_full_prolog_helper (ResinExecCtx * ctx,
    ResinArm64Writer * cw);
static void resin_write_full_epilog_helper (ResinExecCtx * ctx,
    ResinArm64Writer * cw);
static void resin_write_prolog_helper (ResinPrologType type, ResinArm64Writer * cw);
static void resin_write_epilog_helper (ResinPrologType type, ResinArm64Writer * cw);
static void resin_exec_ctx_write_invalidator (ResinExecCtx * ctx,
    ResinArm64Writer * cw);
static void resin_write_far_entry (ResinArm64Writer * cw);

static void resin_exec_ctx_write_jmp_to_block_start (ResinExecCtx * ctx,
    gpointer block_start);
static gboolean resin_exec_ctx_publish_excluded_call_target (ResinExecCtx * ctx,
    gpointer target);

static void resin_cache_image_write_helpers (const ResinCacheRecipe * recipe,
    ResinCacheImageTemplates * templates);
static void resin_cache_image_write_invalidator (const ResinCacheRecipe * recipe,
    const ResinCacheImageTemplates * templates, ResinArm64Writer * cw);
static void resin_cache_image_write_far_link_stub (const ResinCacheRecipe * recipe,
    ResinCacheImageTemplates * templates);
static void resin_cache_image_write_late_link_stub (
    const ResinCacheRecipe * recipe, ResinCacheImageTemplates * templates);
static void resin_append_code_references (ResinMetalArray * references,
    ResinMetalArray * log, guint start);
static void resin_code_store_write_prolog_with_loaded_ctx (ResinCodeStore * store,
    ResinPrologType type, ResinArm64Writer * cw);
static void resin_write_prolog_with_helper (gpointer helper, ResinArm64Writer * cw);
static void resin_code_store_write_epilog (ResinCodeStore * store,
    ResinPrologType type, ResinArm64Writer * cw);
static void resin_write_epilog_with_helper (gpointer helper, ResinArm64Writer * cw);
static void resin_code_store_write_epilog_loading_resume_at (ResinCodeStore * store,
    ResinPrologType type, gboolean spill_x16_x17, ResinArm64Writer * cw);
static void resin_write_pop_prolog_frame (gpointer epilog_helper,
    ResinArm64Writer * cw);
static void resin_write_restore_prolog_scratch_regs (ResinArm64Writer * cw);

static gconstpointer resin_exec_ctx_check_address_for_exclusion (
    ResinExecCtx * ctx, gconstpointer address);

static void resin_exec_block_backpatch_call (ResinExecBlock * block,
    ResinExecCtx * ctx, ResinExecBlock * from, gpointer from_insn,
    gsize code_offset, gpointer ret_real_address);
static void resin_exec_block_backpatch_jmp (ResinExecBlock * block,
    ResinExecCtx * ctx, ResinExecBlock * from, gpointer from_insn,
    gsize code_offset);
static void resin_exec_block_backpatch_inline_cache (ResinExecBlock * block,
    ResinExecCtx * ctx, ResinExecBlock * from, gpointer from_insn);
static void resin_exec_block_backpatch_call_inline_cache (ResinExecBlock * block,
    ResinExecCtx * ctx, ResinExecBlock * from, gpointer from_insn);
static void resin_exec_block_backpatch_jump_target (ResinExecBlock * block,
    ResinExecCtx * ctx, ResinExecBlock * from, gpointer from_insn);
static void resin_exec_block_backpatch_call_target (ResinExecBlock * block,
    ResinExecCtx * ctx, ResinExecBlock * from, gpointer from_insn);
static void resin_exec_block_backpatch_branch_target (ResinExecBlock * block,
    ResinExecCtx * ctx, ResinExecBlock * from, gpointer from_insn,
    ResinIcEntry ** targets, ResinBackpatchType type);

static ResinVirtualizationRequirements resin_exec_block_virtualize_branch_insn (
    ResinExecBlock * block, ResinGeneratorContext * gc);
static ResinVirtualizationRequirements resin_exec_block_virtualize_ret_insn (
    ResinExecBlock * block, ResinGeneratorContext * gc);
static ResinVirtualizationRequirements resin_exec_block_virtualize_sysenter_insn (
    ResinExecBlock * block, ResinGeneratorContext * gc);
#ifdef HAVE_LINUX
static ResinVirtualizationRequirements resin_exec_block_virtualize_linux_sysenter (
    ResinExecBlock * block, ResinGeneratorContext * gc);
static void resin_exec_block_put_aligned_syscall (ResinExecBlock * block,
    ResinGeneratorContext * gc, const cs_insn * insn);
#endif

static void resin_exec_block_write_call_invoke_code (ResinExecBlock * block,
    const ResinBranchTarget * target, ResinGeneratorContext * gc);
static void resin_exec_ctx_write_begin_call (ResinExecCtx * ctx,
    ResinArm64Writer * cw, gpointer ret_addr);
static void resin_exec_ctx_write_end_call (ResinExecCtx * ctx,
    ResinArm64Writer * cw, gpointer ret_addr);
static void resin_exec_ctx_write_end_call_bookkeeping (ResinExecCtx * ctx,
    ResinArm64Writer * cw, arm64_reg ctx_reg);
#ifdef HAVE_WINDOWS
static void resin_write_adr_x16 (ResinArm64Writer * cw, ResinAddress target);
#endif
static void resin_write_scratch_regs_to_shadow (ResinArm64Writer * cw,
    arm64_reg ctx_reg);
static void resin_exec_block_write_departure_check (ResinExecBlock * block,
    ResinExecCtxReplaceCurrentBlockFunc gate, ResinGeneratorContext * gc);
static void resin_exec_block_write_load_branch_target (ResinExecBlock * block,
    const ResinBranchTarget * target, ResinGeneratorContext * gc,
    ResinArm64Writer * cw);
static void resin_load_real_register_into (arm64_reg target_register,
    arm64_reg source_register, ResinGeneratorContext * gc, ResinArm64Writer * cw);
static void resin_load_real_register_from_minimal_frame_into (
    arm64_reg target_register, arm64_reg source_register,
    ResinGeneratorContext * gc, ResinArm64Writer * cw);
static void resin_load_real_register_from_full_frame_into (
    arm64_reg target_register, arm64_reg source_register,
    ResinGeneratorContext * gc, ResinArm64Writer * cw);
static void resin_exec_block_backpatch_excluded_call (ResinExecBlock * block,
    ResinExecCtx * ctx, gpointer target, gpointer from_insn);
static void resin_exec_block_write_jmp_transfer_code (ResinExecBlock * block,
    const ResinBranchTarget * target, ResinExecCtxReplaceCurrentBlockFunc func,
    ResinGeneratorContext * gc);
static void resin_exec_block_write_ret_transfer_code (ResinExecBlock * block,
    ResinGeneratorContext * gc, arm64_reg ret_reg);
static void resin_exec_block_write_chaining_return_code (ResinExecBlock * block,
    ResinGeneratorContext * gc, arm64_reg ret_reg);
static void resin_exec_block_write_slab_transfer_code (ResinArm64Writer * from,
    ResinArm64Writer * to);
static void resin_exec_block_backpatch_slab (ResinExecBlock * block,
    ResinExecCtx * ctx, gpointer target);
static void resin_exec_ctx_write_adjust_depth (ResinExecCtx * ctx,
    ResinArm64Writer * cw, gssize adj);
static arm64_reg resin_exec_block_write_inline_cache_code (ResinExecBlock * block,
    arm64_reg target_reg, ResinInlineCacheFallback fallback,
    ResinGeneratorContext * gc, ResinArm64Writer * cw, ResinArm64Writer * cws);
static void resin_write_branch_target_lookup (guint index_bits,
    ResinInlineCacheFallback fallback, arm64_reg lookup_reg, gconstpointer hit,
    ResinArm64Writer * cw);
static void resin_write_restore_ic_scratch_regs (ResinArm64Writer * cw);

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

static void resin_exec_block_open_prolog (ResinExecBlock * block,
    ResinPrologType type, ResinGeneratorContext * gc, ResinArm64Writer * cw);
static void resin_exec_block_close_prolog (ResinExecBlock * block,
    ResinGeneratorContext * gc, ResinArm64Writer * cw);
static void resin_exec_block_close_prolog_loading_resume_at (
    ResinExecBlock * block, ResinGeneratorContext * gc, ResinArm64Writer * cw);

static gpointer resin_find_thread_exit_implementation (void);
static void resin_reset_code_writer (ResinArm64Writer * cw, gpointer code,
    gssize writable_delta, ResinDataSlab * pool);
static void resin_sync_literal_pool (ResinArm64Writer * cw, ResinDataSlab * pool);
static gpointer resin_reserve_literal_pool_data (ResinArm64Writer * cw, gsize size,
    ResinAddress * address);

G_DEFINE_TYPE_WITH_CODE (ResinStalker, resin_stalker, G_TYPE_OBJECT,
                         G_IMPLEMENT_INTERFACE (RESIN_TYPE_UNWIND_PC_TRANSLATOR,
                             resin_stalker_unwind_translator_iface_init))

static gpointer resin_unfollow_me_address;
static gpointer resin_deactivate_address;
static gpointer resin_thread_exit_address;

static ResinIcEntry ** resin_no_branch_targets;
static gpointer resin_departure_gate;
static gpointer resin_tail_departure_gate;
#ifdef RESIN_HAVE_THREAD_AGNOSTIC_CODE
static gpointer resin_cell_departure_gate;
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
      2, 32, 2, G_PARAM_READWRITE | G_PARAM_CONSTRUCT_ONLY |
      G_PARAM_STATIC_STRINGS));

  resin_unfollow_me_address = resin_strip_code_pointer (resin_stalker_unfollow_me);
  resin_deactivate_address = resin_strip_code_pointer (resin_stalker_deactivate);
  resin_thread_exit_address = resin_find_thread_exit_implementation ();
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
  self->entry_reach = RESIN_DIRECT_BRANCH_REACH;
  self->cache_image_span_size = RESIN_DIRECT_BRANCH_REACH;
  self->cache_image_growth_limit = G_MAXSIZE;
  self->cache_load_mode = RESIN_STALKER_CACHE_LOAD_AUTOMATIC;
  self->range_header_size = RESIN_ALIGN_SIZE (sizeof (ResinStoreRange), page_size);
  self->store_header_size = RESIN_ALIGN_SIZE (sizeof (ResinCodeStore), page_size);

  self->thunks_offset = self->ctx_header_size;
  self->code_slab_offset = self->store_header_size;
  self->pool_slab_offset =
      self->code_slab_offset + self->code_slab_size_initial;

  self->page_size = page_size;
  self->cpu_features = resin_query_cpu_features ();
#ifndef HAVE_WINDOWS
  if ((self->cpu_features & RESIN_CPU_PTRAUTH) != 0)
#endif
  {
    self->signs_return_addresses = resin_query_return_addresses_are_signed ();
    self->code_address_bits = resin_query_code_address_bits ();
  }
  if (resin_query_rwx_support () != RESIN_RWX_NONE)
    self->code_write_mode = RESIN_CODE_WRITE_IN_PLACE;
  else if (resin_memory_can_alias_writable ())
    self->code_write_mode = RESIN_CODE_WRITE_VIA_ALIAS;
  else
    self->code_write_mode = RESIN_CODE_WRITE_WHILE_THAWED;
  self->uses_thread_cells = _resin_stalker_exec_ctx_slot.has_layout;

  g_mutex_init (&self->mutex);
  self->contexts = NULL;
  resin_spinlock_init (&self->tail_lock);
  self->tail_pages = NULL;
  self->free_tails = NULL;

  self->unwind_broker = resin_unwind_broker_obtain ();
  resin_unwind_broker_add_pc_translator (self->unwind_broker,
      RESIN_UNWIND_PC_TRANSLATOR (self));
}

static gboolean
resin_query_return_addresses_are_signed (void)
{
  const guint64 addresses[] = { 0x10000, 0x20000 };
  guint i;

  for (i = 0; i != G_N_ELEMENTS (addresses); i++)
  {
    if (resin_sign_return_address (addresses[i]) != addresses[i])
      return TRUE;
  }

  return FALSE;
}

static guint64
resin_sign_return_address (guint64 address)
{
#ifdef HAVE_WINDOWS
  return resin_apply_to_link_register (RESIN_PAC_RETURN_ADDRESS, address);
#else
  register guint64 lr asm ("x30") = address;

  asm volatile (RESIN_PAC_RETURN_ADDRESS_ASM : "+r" (lr));

  return lr;
#endif
}

static guint
resin_query_code_address_bits (void)
{
#ifdef HAVE_WINDOWS
  return g_bit_storage (resin_apply_to_link_register (RESIN_XPACLRI,
      G_MAXUINT64 >> 9));
#else
  register guint64 lr asm ("x30") = G_MAXUINT64 >> 9;

  asm volatile ("hint #7" : "+r" (lr));

  return g_bit_storage (lr);
#endif
}

#ifdef HAVE_WINDOWS

static guint64
resin_apply_to_link_register (guint32 insn,
                            guint64 value)
{
  gsize page_size;
  gpointer code;
  ResinArm64Writer cw;
  guint64 (* apply) (guint64 value);
  guint64 result;

  page_size = resin_query_page_size ();
  code = resin_memory_allocate (NULL, page_size, page_size, RESIN_PAGE_RW);

  resin_arm64_writer_init (&cw, code);
  resin_arm64_writer_put_mov_reg_reg (&cw, ARM64_REG_X16, ARM64_REG_LR);
  resin_arm64_writer_put_mov_reg_reg (&cw, ARM64_REG_LR, ARM64_REG_X0);
  resin_arm64_writer_put_instruction (&cw, insn);
  resin_arm64_writer_put_mov_reg_reg (&cw, ARM64_REG_X0, ARM64_REG_LR);
  resin_arm64_writer_put_mov_reg_reg (&cw, ARM64_REG_LR, ARM64_REG_X16);
  resin_arm64_writer_put_ret (&cw);
  resin_arm64_writer_flush (&cw);
  resin_memory_mark_code (code, resin_arm64_writer_offset (&cw));
  resin_arm64_writer_clear (&cw);

  apply = RESIN_POINTER_TO_FUNCPTR (guint64 (*) (guint64), code);
  result = apply (value);

  resin_memory_free (code, page_size);

  return result;
}

#endif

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

  G_OBJECT_CLASS (resin_stalker_parent_class)->dispose (object);
}

static void
resin_stalker_finalize (GObject * object)
{
  ResinStalker * self = RESIN_STALKER (object);

  g_hash_table_unref (self->probe_array_by_address);
  g_hash_table_unref (self->probe_target_by_id);

  g_array_free (self->exclusions, TRUE);

  _resin_stalker_finalize_cache (self);

  g_assert (self->contexts == NULL);
  g_assert (self->shared_stores == NULL);
  resin_stalker_free_tail_pages (self);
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
        ((g_atomic_int_get (&ctx->state) == RESIN_EXEC_CTX_DEPARTED &&
          !resin_stalker_is_resuming_into (self, ctx) &&
          !resin_exec_ctx_is_resuming (ctx)) ||
         !resin_process_has_thread (ctx->thread_id)))
    {
      self->contexts = g_slist_delete_link (self->contexts, cur);
      RESIN_STALKER_UNLOCK (self);

      resin_stalker_destroy_unlinked_exec_ctx (self, ctx);

      goto rescan;
    }

    if (g_atomic_int_get (&ctx->state) == RESIN_EXEC_CTX_UNFOLLOW_PENDING &&
        ctx->store->owner == NULL)
    {
      resin_exec_ctx_request_departure (ctx);
    }
  }

  have_pending_garbage = self->contexts != NULL;

  RESIN_STALKER_UNLOCK (self);

  return have_pending_garbage;
}

ResinFollowResult
_resin_stalker_do_follow_me (ResinStalker * self,
                           ResinStalkerTransformer * transformer,
                           ResinEventSink * sink,
                           gpointer ret_addr)
{
  ResinExecCtx * ctx;
  gpointer code_address;
  ResinFollowResult result;

  ctx = resin_stalker_create_exec_ctx (self, resin_process_get_current_thread_id (),
      RESIN_EXEC_CTX_FOR_FOLLOW, transformer, sink);
  resin_stalker_attach_exec_ctx (ctx);

  ctx->current_block = resin_exec_ctx_obtain_block_for (ctx, ret_addr,
      &code_address);

  if (resin_exec_ctx_maybe_unfollow (ctx, ret_addr))
  {
    resin_stalker_destroy_exec_ctx (self, ctx);
    result.scratch_shadow = NULL;
    result.resume_at = ret_addr;
    return result;
  }

  resin_event_sink_start (ctx->sink);
  ctx->sink_started = TRUE;

  ctx->follow_return_address = ret_addr;
  result.scratch_shadow = ctx->scratch_shadow;
  result.resume_at = (guint8 *) code_address + RESIN_RESTORATION_PROLOG_SIZE;
  return result;
}

void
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

  if (ctx->purpose == RESIN_EXEC_CTX_FOR_FOLLOW &&
      !resin_exec_ctx_has_executed (ctx))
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
      resin_stalker_unfollow_exec_ctx (self, active);
    else
      g_thread_yield ();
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
  ResinInfectContext * infect_context = user_data;
  ResinStalker * self = infect_context->stalker;
  ResinExecCtx * ctx;
  guint8 * pc;
  gpointer code_address;
  const guint potential_svc_size = 4;
  ResinPageProtection prot;
  gconstpointer svc;

  ctx = g_steal_pointer (&infect_context->exec_ctx);
  resin_exec_ctx_seed_scratch_shadow (ctx,
      &cpu_context->x[RESIN_SCRATCH_REG_BOTTOM - ARM64_REG_X0]);

  pc = GSIZE_TO_POINTER (resin_strip_code_address (cpu_context->pc));

  ctx->current_block = resin_exec_ctx_obtain_block_for (ctx, pc, &code_address);

  if (resin_exec_ctx_maybe_unfollow (ctx, NULL))
  {
    infect_context->exec_ctx = ctx;
    return;
  }

  /*
   * In case the thread is blocked in a system call that the kernel restarts
   * by moving PC back after we have redirected it, we bring along the SVC
   * instruction so the call is restarted before we enter the infect body.
   */
  if (GPOINTER_TO_SIZE (pc) % self->page_size != 0 ||
      (resin_memory_query_protection (pc - potential_svc_size, &prot) &&
       (prot & RESIN_PAGE_READ) != 0))
  {
    svc = pc - potential_svc_size;
  }
  else
  {
    svc = NULL;
  }

  resin_exec_ctx_write_infect_thunk (ctx, svc, code_address);

  resin_event_sink_start (ctx->sink);
  ctx->sink_started = TRUE;

  cpu_context->pc = ctx->infect_body;
}

static gpointer
resin_exec_ctx_write_infect_thunk (ResinExecCtx * ctx,
                                 gconstpointer svc,
                                 gpointer code_address)
{
  ResinStalker * stalker = ctx->stalker;
  ResinArm64Writer cw;
  gpointer body;

  _resin_stalker_thaw (stalker, ctx->thunks, stalker->thunks_size);
  resin_arm64_writer_init (&cw, NULL);
  resin_reset_code_writer (&cw, ctx->infect_thunk, ctx->thunks_writable_delta,
      NULL);

  if (svc != NULL)
    resin_arm64_writer_put_bytes (&cw, svc, 4);

  body = GSIZE_TO_POINTER (cw.pc);
  ctx->infect_body = cw.pc;
#ifdef HAVE_PTRAUTH
  ctx->infect_body = GPOINTER_TO_SIZE (ptrauth_sign_unauthenticated (
      GSIZE_TO_POINTER (ctx->infect_body), ptrauth_key_process_independent_code,
      ptrauth_string_discriminator ("pc")));
#endif
  resin_exec_ctx_write_thunk_prolog (ctx, &cw);
  resin_arm64_writer_put_call_address_with_arguments (&cw,
      RESIN_ADDRESS (resin_stalker_attach_exec_ctx), 1,
      RESIN_ARG_ADDRESS, RESIN_ADDRESS (ctx));
  resin_exec_ctx_write_thunk_epilog (ctx, &cw);

  resin_exec_ctx_write_thunk_jmp_to_block (ctx, &cw, code_address);

  resin_arm64_writer_flush (&cw);
  _resin_stalker_freeze (stalker, ctx->infect_thunk,
      resin_arm64_writer_offset (&cw));
  resin_arm64_writer_clear (&cw);

  return body;
}

static void
resin_stalker_disinfect (ResinThreadId thread_id,
                       ResinCpuContext * cpu_context,
                       gpointer user_data)
{
  ResinDisinfectContext * disinfect_context = user_data;
  ResinExecCtx * ctx = disinfect_context->exec_ctx;
  gboolean infection_not_active_yet;

  infection_not_active_yet = cpu_context->pc == ctx->infect_body;
  if (infection_not_active_yet)
  {
    cpu_context->pc = resin_sign_code_address (
        GPOINTER_TO_SIZE (ctx->current_block->real_start));

    disinfect_context->success = TRUE;
  }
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
        (resin_exec_ctx_owns_run_code (ctx, other->resume_pc) ||
         resin_exec_ctx_owns_run_code (ctx, other->run_target)))
    {
      return TRUE;
    }
  }

  return FALSE;
}

static gboolean
resin_exec_ctx_is_resuming (ResinExecCtx * ctx)
{
  ResinResumeCheck check;

  if (ctx->purpose != RESIN_EXEC_CTX_FOR_RUN_ON_THREAD ||
      ctx->thread_id == resin_process_get_current_thread_id ())
  {
    return FALSE;
  }

  check.exec_ctx = ctx;
  check.resuming = FALSE;

  resin_process_modify_thread (ctx->thread_id, resin_exec_ctx_check_resuming,
      &check, RESIN_MODIFY_THREAD_FLAGS_NONE);

  return check.resuming;
}

static void
resin_exec_ctx_check_resuming (ResinThreadId thread_id,
                             ResinCpuContext * cpu_context,
                             gpointer user_data)
{
  ResinResumeCheck * check = user_data;
  ResinExecCtx * ctx = check->exec_ctx;
  ResinStalker * stalker = ctx->stalker;
  gconstpointer pc;

  pc = GSIZE_TO_POINTER (resin_strip_code_address (cpu_context->pc));

  check->resuming = resin_exec_ctx_owns_run_code (ctx, pc) ||
      resin_is_within (resin_departure_gate, stalker->page_size, pc);
}

static gboolean
resin_exec_ctx_owns_run_code (ResinExecCtx * ctx,
                            gconstpointer code)
{
  return resin_is_within (ctx->thunks, ctx->stalker->thunks_size, code) ||
      (ctx->run_tail != NULL &&
        resin_is_within (ctx->run_tail->code, RESIN_TAIL_SIZE, code));
}

static gboolean
resin_is_within (gconstpointer base,
               gsize size,
               gconstpointer address)
{
  return (const guint8 *) address >= (const guint8 *) base &&
      (const guint8 *) address < (const guint8 *) base + size;
}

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
  const guint32 * pc;

  pc = resin_strip_code_pointer (GSIZE_TO_POINTER (cpu_context->pc));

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
resin_is_next_to_system_call (const guint32 * pc)
{
  return resin_is_system_call (GUINT32_FROM_LE (pc[-1])) ||
      resin_is_system_call (GUINT32_FROM_LE (pc[0]));
}

static gboolean
resin_is_system_call (guint32 insn)
{
  return (insn & 0xffe0001f) == 0xd4000001;
}

ResinGlueResult
_resin_stalker_do_activate (ResinStalker * self,
                          gconstpointer target,
                          gpointer ret_addr,
                          const guint64 * scratch_values)
{
  ResinExecCtx * ctx;
  ResinGlueResult result;

  result.resume_at = ret_addr;
  result.return_address = ret_addr;

  ctx = resin_stalker_get_exec_ctx ();
  if (ctx == NULL)
    return result;

  resin_exec_ctx_seed_scratch_shadow (ctx, scratch_values);

  ctx->unfollow_called_while_still_following = FALSE;
  ctx->activation_target = resin_strip_code_pointer ((gpointer) target);

  resin_spinlock_acquire (&ctx->store->code_lock);
  _resin_code_store_await_activation (ctx->store, ctx, ctx->activation_target);
  _resin_code_store_unlock (ctx->store);

  if (!_resin_code_store_contains (ctx->store, ret_addr))
  {
    gpointer code_address;

    ctx->current_block =
        resin_exec_ctx_obtain_block_for (ctx, ret_addr, &code_address);

    if (resin_exec_ctx_maybe_unfollow (ctx, ret_addr))
    {
      g_atomic_int_set (&ctx->state, RESIN_EXEC_CTX_DEPARTED);
      return result;
    }

    result.resume_at = (guint8 *) code_address + RESIN_RESTORATION_PROLOG_SIZE;
  }

  return result;
}

ResinGlueResult
_resin_stalker_do_deactivate (ResinStalker * self,
                            gpointer ret_addr)
{
  ResinExecCtx * ctx;
  ResinGlueResult result;

  result.resume_at = ret_addr;
  result.return_address = ret_addr;

  ctx = resin_stalker_get_exec_ctx ();
  if (ctx == NULL)
    return result;

  ctx->unfollow_called_while_still_following = TRUE;
  resin_exec_ctx_complete_activation (ctx);

  if (_resin_code_store_contains (ctx->store, ret_addr))
  {
    ctx->pending_calls--;

    result.resume_at = ctx->pending_return_location;
  }

  return result;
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

/*
 * This function is intended to be called in the forkserver parent when fuzzing
 * to apply backpatches which have been learnt by the child process (so that we
 * don't lose and have to regenerate those patches each time a new child is
 * spawned). The child will call a function of the Observer providing the opaque
 * ResinBackpatch structure containing the necessary information to allow the
 * patch to be re-created in the parent. The mechanics of how these ResinBackpatch
 * structures are communictated from the Observer running in the child back to
 * code running in the parent are left to the integrator.
 */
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

    /*
     * Note that for excluded calls we don't have a target block as our
     * destination. We don't compile a ResinExecBlock for an excluded range, but
     * rather allow the target to execute the original real code instead. Thus
     * the arguments here are little asymmetric to those below.
     */
    resin_exec_block_backpatch_excluded_call (block_from, ctx, backpatch->to,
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
          call->code_offset, call->ret_real_address);
      break;
    }
    case RESIN_BACKPATCH_JMP:
    {
      const ResinBackpatchJmp * jmp = &backpatch->jmp;
      resin_exec_block_backpatch_jmp (block_to, ctx, block_from, from_insn,
          jmp->code_offset);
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
  ResinCodeStore * store;
  ResinExecBlock * block;

  ctx = resin_stalker_get_exec_ctx ();
  g_assert (ctx != NULL);

  store = ctx->store;

  resin_spinlock_acquire (&store->code_lock);
  block = _resin_code_store_lookup_block (store, address);
  _resin_code_store_unlock (store);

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

  address = resin_strip_code_pointer ((gpointer) address);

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
  if (ctx->store->owner == NULL || ctx == activation->ctx)
  {
    _resin_exec_block_invalidate (block);
  }
  else if (resin_exec_ctx_is_following (ctx))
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

static gboolean
resin_exec_ctx_is_following (ResinExecCtx * ctx)
{
  gint state = g_atomic_int_get (&ctx->state);

  return state == RESIN_EXEC_CTX_ACTIVE || state == RESIN_EXEC_CTX_UNFOLLOW_PENDING;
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
  gboolean may_fall_back;
  gint64 started;
  guint attempts;

  ctx = resin_stalker_create_exec_ctx (self, thread_id,
      RESIN_EXEC_CTX_FOR_RUN_ON_THREAD, NULL, NULL);
  resin_exec_ctx_write_run_thunk (ctx, func, data);

  may_fall_back = self->code_write_mode == RESIN_CODE_WRITE_WHILE_THAWED;

  started = g_get_monotonic_time ();
  attempts = 0;
  do
  {
    ResinRunHijack hijack;
    gboolean modified;
    ResinRunHijackOutcome outcome;
    gconstpointer wanted_tail_site;

    resin_run_hijack_init (&hijack, ctx);
    hijack.may_fall_back = may_fall_back;

    modified = resin_process_modify_thread (thread_id,
        resin_exec_ctx_hijack_for_run, &hijack, RESIN_MODIFY_THREAD_FLAGS_NONE);
    resin_run_hijack_release_holds (&hijack);
    outcome = hijack.outcome;
    wanted_tail_site = hijack.wanted_tail_site;

    if (modified && outcome == RESIN_RUN_HIJACKED)
    {
      ctx->run_neighbors = hijack.neighbors;
      ctx->run_stores = hijack.stores;
      return TRUE;
    }

    if (!modified)
    {
      ctx->run_neighbors = hijack.neighbors;
      ctx->run_stores = hijack.stores;
      break;
    }

    resin_run_hijack_clear (&hijack);

    if (outcome == RESIN_RUN_NEEDS_TAIL_PAGE)
    {
      if (!resin_stalker_add_tail_page_near (self, wanted_tail_site))
        may_fall_back = TRUE;
    }
    else
    {
      _resin_stalker_back_off_run_retry (started);
    }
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
  ResinArm64Writer cw;
  gconstpointer restart, body;

  resin_stalker_obtain_departure_gate (stalker);

  _resin_stalker_thaw (stalker, ctx->thunks, stalker->thunks_size);
  resin_arm64_writer_init (&cw, NULL);
  resin_reset_code_writer (&cw, ctx->infect_thunk, ctx->thunks_writable_delta,
      NULL);
  restart = cw.code + 1;
  body = cw.code + 2;

  resin_arm64_writer_put_label (&cw, restart);
  resin_exec_ctx_write_thunk_prolog (ctx, &cw);
  resin_arm64_writer_put_call_address_with_arguments (&cw,
      RESIN_ADDRESS (resin_exec_ctx_rewind_run), 1,
      RESIN_ARG_ADDRESS, RESIN_ADDRESS (ctx));
  resin_arm64_writer_put_b_label (&cw, body);

  resin_arm64_writer_put_b_label (&cw, restart);
  ctx->infect_body = cw.pc;
#ifdef HAVE_PTRAUTH
  ctx->infect_body = GPOINTER_TO_SIZE (ptrauth_sign_unauthenticated (
      GSIZE_TO_POINTER (ctx->infect_body),
      ptrauth_key_process_independent_code,
      ptrauth_string_discriminator ("pc")));
#endif
  resin_exec_ctx_write_thunk_prolog (ctx, &cw);

  resin_arm64_writer_put_label (&cw, body);
  resin_arm64_writer_put_call_address_with_arguments (&cw,
      RESIN_ADDRESS (func), 2,
      RESIN_ARG_ADDRESS, RESIN_ADDRESS (&ctx->interrupted_context),
      RESIN_ARG_ADDRESS, RESIN_ADDRESS (data));

  resin_arm64_writer_put_call_address_with_arguments (&cw,
      RESIN_ADDRESS (resin_exec_ctx_retire_run), 1,
      RESIN_ARG_ADDRESS, RESIN_ADDRESS (ctx));

  resin_exec_ctx_write_thunk_epilog (ctx, &cw);

  resin_arm64_writer_put_ldr_reg_address (&cw, ARM64_REG_X17,
      RESIN_ADDRESS (&ctx->state));
  resin_arm64_writer_put_ldr_reg_address (&cw, ARM64_REG_X16,
      RESIN_ADDRESS (resin_tail_departure_gate));
  resin_arm64_writer_put_br_reg_no_auth (&cw, ARM64_REG_X16);

  ctx->run_fallback = GSIZE_TO_POINTER (cw.pc);
  resin_arm64_writer_put_ldr_reg_reg_offset (&cw, ARM64_REG_X16, ARM64_REG_X17,
      G_STRUCT_OFFSET (ResinExecCtx, interrupted_context.x[16]) -
      G_STRUCT_OFFSET (ResinExecCtx, state));
  resin_arm64_writer_put_ldr_reg_reg_offset (&cw, ARM64_REG_X17, ARM64_REG_X17,
      G_STRUCT_OFFSET (ResinExecCtx, fallback_target) -
      G_STRUCT_OFFSET (ResinExecCtx, state));
  resin_arm64_writer_put_br_reg_no_auth (&cw, ARM64_REG_X17);

  resin_arm64_writer_flush (&cw);
  _resin_stalker_freeze (stalker, ctx->infect_thunk,
      resin_arm64_writer_offset (&cw));
  resin_arm64_writer_clear (&cw);

  ctx->spare_tail = g_new0 (ResinTailSlot, 1);
}

static void
resin_run_hijack_init (ResinRunHijack * hijack,
                     ResinExecCtx * ctx)
{
  ResinStalker * stalker = ctx->stalker;
  GSList * cur;

  hijack->ctx = ctx;
  hijack->follow_ctx = NULL;
  hijack->neighbors = g_array_new (FALSE, FALSE, sizeof (ResinRunNeighbor));
  hijack->stores = g_ptr_array_new ();
  hijack->may_fall_back = FALSE;
  hijack->outcome = RESIN_RUN_BUSY;
  hijack->wanted_tail_site = NULL;

  RESIN_STALKER_LOCK (stalker);

  for (cur = stalker->contexts; cur != NULL; cur = cur->next)
  {
    ResinExecCtx * other = cur->data;
    ResinRunNeighbor neighbor;

    if (other == ctx || other->thread_id != ctx->thread_id)
      continue;

    other->run_holds++;

    if (other->purpose == RESIN_EXEC_CTX_FOR_FOLLOW)
    {
      gint state = g_atomic_int_get (&other->state);

      if (state == RESIN_EXEC_CTX_ACTIVE ||
          state == RESIN_EXEC_CTX_UNFOLLOW_PENDING)
      {
        hijack->follow_ctx = other;
      }
    }

    neighbor.ctx = other;
    neighbor.thunks = other->thunks;
    neighbor.infect_body = GSIZE_TO_POINTER (
        resin_strip_code_address (other->infect_body));
    neighbor.purpose = other->purpose;
    neighbor.tail_slot = other->tail_slot;
    neighbor.writable_delta = other->thunks_writable_delta;
    g_array_append_val (hijack->neighbors, neighbor);

    if (!g_ptr_array_find (hijack->stores, other->store, NULL))
    {
      other->store->ref_count++;
      g_ptr_array_add (hijack->stores, other->store);
    }
  }

  RESIN_STALKER_UNLOCK (stalker);
}

static void
resin_run_hijack_release_holds (ResinRunHijack * hijack)
{
  ResinStalker * stalker = hijack->ctx->stalker;
  guint i;

  RESIN_STALKER_LOCK (stalker);

  for (i = 0; i != hijack->neighbors->len; i++)
    g_array_index (hijack->neighbors, ResinRunNeighbor, i).ctx->run_holds--;

  RESIN_STALKER_UNLOCK (stalker);
}

static void
resin_run_hijack_clear (ResinRunHijack * hijack)
{
  resin_release_run_snapshot (hijack->ctx->stalker, hijack->neighbors,
      hijack->stores);
}

static void
resin_release_run_snapshot (ResinStalker * stalker,
                          GArray * neighbors,
                          GPtrArray * stores)
{
  guint i;

  for (i = 0; i != stores->len; i++)
    _resin_code_store_unref (stalker, g_ptr_array_index (stores, i));

  g_ptr_array_unref (stores);
  g_array_free (neighbors, TRUE);
}

static void
resin_exec_ctx_hijack_for_run (ResinThreadId thread_id,
                             ResinCpuContext * cpu_context,
                             gpointer user_data)
{
  ResinRunHijack * hijack = user_data;
  ResinExecCtx * ctx = hijack->ctx;
  gconstpointer pc, sp;
  gpointer tail;

  pc = GSIZE_TO_POINTER (resin_strip_code_address (cpu_context->pc));
  sp = GSIZE_TO_POINTER (resin_strip_code_address (cpu_context->sp));

  if (resin_run_hijack_is_busy (hijack, pc, sp))
    return;

  tail = resin_exec_ctx_obtain_run_tail (ctx, hijack, cpu_context, pc);
  if (tail == NULL)
    return;

  resin_exec_ctx_seed_scratch_shadow (ctx,
      &cpu_context->x[RESIN_SCRATCH_REG_BOTTOM - ARM64_REG_X0]);
  ctx->interrupted_context = *cpu_context;
  ctx->resume_pc = (gpointer) pc;
  ctx->run_target = tail;

  cpu_context->pc = ctx->infect_body;

  hijack->outcome = RESIN_RUN_HIJACKED;
}

static gboolean
resin_run_hijack_is_busy (ResinRunHijack * hijack,
                        gconstpointer pc,
                        gconstpointer sp)
{
  ResinExecCtx * follow_ctx = hijack->follow_ctx;
  ResinStalker * stalker = hijack->ctx->stalker;

  return follow_ctx != NULL &&
      resin_is_within (follow_ctx->stack_base, RESIN_STALKER_STACK_SIZE, sp) &&
      !_resin_code_store_contains (follow_ctx->store, pc) &&
      !resin_is_within (follow_ctx->thunks, stalker->thunks_size, pc) &&
      !resin_is_within (resin_departure_gate, stalker->page_size, pc);
}

static gpointer
resin_exec_ctx_obtain_run_tail (ResinExecCtx * ctx,
                              ResinRunHijack * hijack,
                              const ResinCpuContext * cpu_context,
                              gconstpointer pc)
{
  ResinStalker * stalker = ctx->stalker;
  const ResinRunNeighbor * neighbor;
  ResinCodeStore * store;
  ResinTailSlot * slot;

  ctx->fallback_target = (gpointer) pc;

  if (stalker->code_write_mode == RESIN_CODE_WRITE_WHILE_THAWED)
    return ctx->run_fallback;

  neighbor = resin_run_hijack_find_neighbor (hijack, pc);
  if (neighbor != NULL)
  {
    if (pc != neighbor->infect_body)
      return NULL;

    if (neighbor->purpose == RESIN_EXEC_CTX_FOR_RUN_ON_THREAD)
      return ctx->run_fallback;

    ctx->run_tail_writable_delta = neighbor->writable_delta;
    resin_write_tail (neighbor->tail_slot, neighbor->writable_delta,
        cpu_context, pc);
    return neighbor->tail_slot;
  }

  if (resin_is_within (resin_departure_gate, stalker->page_size, pc))
    return NULL;

  store = resin_run_hijack_find_store (hijack, pc);
  if (store != NULL)
  {
    gboolean in_tail;

    if (!resin_spinlock_try_acquire (&store->code_lock))
      return NULL;
    in_tail = _resin_code_store_has_tail_at (store, pc, RESIN_TAIL_SIZE);
    slot = !in_tail ? resin_exec_ctx_take_store_tail (ctx, store, pc) : NULL;
    resin_spinlock_release (&store->code_lock);
    if (in_tail)
      return NULL;

    if (slot != NULL)
    {
      ctx->run_tail_writable_delta = slot->writable_delta;
      resin_write_tail (slot->code, slot->writable_delta, cpu_context, pc);
      return slot->code;
    }
  }

  if (!resin_spinlock_try_acquire (&stalker->tail_lock))
    return NULL;
  if (resin_stalker_has_tail_page_at (stalker, pc))
  {
    resin_spinlock_release (&stalker->tail_lock);
    return NULL;
  }
  slot = resin_stalker_try_take_tail (stalker, pc);
  resin_spinlock_release (&stalker->tail_lock);
  if (slot != NULL)
  {
    ctx->run_tail = slot;
  }
  else
  {
    if (!resin_spinlock_try_acquire (&ctx->store->code_lock))
      return NULL;
    slot = resin_exec_ctx_take_store_tail (ctx, ctx->store, pc);
    resin_spinlock_release (&ctx->store->code_lock);
  }

  if (slot == NULL)
  {
    if (hijack->may_fall_back)
      return ctx->run_fallback;

    hijack->outcome = RESIN_RUN_NEEDS_TAIL_PAGE;
    hijack->wanted_tail_site = pc;
    return NULL;
  }

  ctx->run_tail_writable_delta = slot->writable_delta;
  resin_write_tail (slot->code, slot->writable_delta, cpu_context, pc);
  return slot->code;
}

static ResinTailSlot *
resin_exec_ctx_take_store_tail (ResinExecCtx * ctx,
                              ResinCodeStore * store,
                              gconstpointer pc)
{
  ResinTailSlot * slot;

  slot = _resin_code_store_try_take_tail (store, pc, RESIN_TAIL_SIZE,
      &ctx->spare_tail);
  if (slot == NULL)
    return NULL;

  ctx->run_tail = slot;
  ctx->run_tail_store = store;

  return slot;
}

static const ResinRunNeighbor *
resin_run_hijack_find_neighbor (ResinRunHijack * hijack,
                              gconstpointer pc)
{
  gsize thunks_size = hijack->ctx->stalker->thunks_size;
  guint i;

  for (i = 0; i != hijack->neighbors->len; i++)
  {
    const ResinRunNeighbor * neighbor =
        &g_array_index (hijack->neighbors, ResinRunNeighbor, i);

    if (resin_is_within (neighbor->thunks, thunks_size, pc))
      return neighbor;
  }

  return NULL;
}

static ResinCodeStore *
resin_run_hijack_find_store (ResinRunHijack * hijack,
                           gconstpointer pc)
{
  guint i;

  for (i = 0; i != hijack->stores->len; i++)
  {
    ResinCodeStore * store = g_ptr_array_index (hijack->stores, i);

    if (_resin_code_store_contains (store, pc))
      return store;
  }

  return NULL;
}

static gboolean
resin_stalker_has_tail_page_at (ResinStalker * self,
                              gconstpointer address)
{
  GSList * cur;

  for (cur = self->tail_pages; cur != NULL; cur = cur->next)
  {
    ResinTailPage * page = cur->data;

    if (resin_is_within (page->base, self->page_size, address))
      return TRUE;
  }

  return FALSE;
}

static ResinTailSlot *
resin_stalker_try_take_tail (ResinStalker * self,
                           gconstpointer target)
{
  ResinTailSlot ** link;

  for (link = &self->free_tails; *link != NULL; link = &(*link)->next)
  {
    ResinTailSlot * slot = *link;

    if (_resin_stalker_can_jump (RESIN_ADDRESS (slot->code),
          RESIN_ADDRESS (target)) &&
        _resin_stalker_can_jump (RESIN_ADDRESS (slot->code) + RESIN_TAIL_SIZE,
          RESIN_ADDRESS (target)))
    {
      *link = slot->next;
      return slot;
    }
  }

  return NULL;
}

static gboolean
resin_stalker_add_tail_page_near (ResinStalker * self,
                                gconstpointer target)
{
  ResinAddressSpec spec;
  ResinTailPage * page;
  gsize offset;

  spec.near_address = (gpointer) target;
  spec.max_distance = RESIN_ARM64_B_MAX_DISTANCE - self->page_size;

  page = g_new (ResinTailPage, 1);
  page->base = resin_memory_allocate_near (&spec, self->page_size,
      self->page_size, (self->code_write_mode == RESIN_CODE_WRITE_IN_PLACE)
          ? RESIN_PAGE_RWX
          : RESIN_PAGE_RW);
  if (page->base == NULL)
  {
    g_free (page);
    return FALSE;
  }
  _resin_stalker_seal_code (self, page->base, self->page_size);
  page->writable_delta = _resin_stalker_alias_code (self, page->base,
      self->page_size);

  resin_spinlock_acquire (&self->tail_lock);

  self->tail_pages = g_slist_prepend (self->tail_pages, page);

  for (offset = 0; offset != self->page_size; offset += RESIN_TAIL_SIZE)
  {
    ResinTailSlot * slot = g_new (ResinTailSlot, 1);

    slot->next = self->free_tails;
    slot->sibling = NULL;
    slot->code = (guint8 *) page->base + offset;
    slot->writable_delta = page->writable_delta;
    self->free_tails = slot;
  }

  resin_spinlock_release (&self->tail_lock);

  return TRUE;
}

static void
resin_stalker_give_back_tail (ResinStalker * self,
                            ResinTailSlot * slot)
{
  resin_spinlock_acquire (&self->tail_lock);
  slot->next = self->free_tails;
  self->free_tails = slot;
  resin_spinlock_release (&self->tail_lock);
}

static void
resin_stalker_free_tail_pages (ResinStalker * self)
{
  while (self->free_tails != NULL)
  {
    ResinTailSlot * slot = self->free_tails;

    self->free_tails = slot->next;
    g_free (slot);
  }

  while (self->tail_pages != NULL)
  {
    ResinTailPage * page = self->tail_pages->data;

    _resin_stalker_unalias_code (page->base, self->page_size,
        page->writable_delta);
    resin_memory_free (page->base, self->page_size);
    g_free (page);

    self->tail_pages = g_slist_delete_link (self->tail_pages,
        self->tail_pages);
  }
}

static void
resin_write_tail (gpointer code,
                gssize writable_delta,
                const ResinCpuContext * cpu_context,
                gconstpointer target)
{
  guint32 * insns = (guint32 *) ((guint8 *) code + writable_delta);
  guint64 * literals = (guint64 *) (insns + 4);
  gint64 distance;

  literals[0] = cpu_context->x[16];
  literals[1] = cpu_context->x[17];

  distance = (gint64) GPOINTER_TO_SIZE (target) -
      (gint64) (GPOINTER_TO_SIZE (code) + 8);

  insns[0] = GUINT32_TO_LE (RESIN_LDR_X16_TAIL_LITERAL);
  insns[1] = GUINT32_TO_LE (RESIN_LDR_X17_TAIL_LITERAL);
  insns[2] = GUINT32_TO_LE (RESIN_B_IMM | ((distance / 4) & RESIN_INT26_MASK));
  insns[3] = GUINT32_TO_LE (RESIN_BRK);

  resin_clear_cache (code, RESIN_TAIL_SIZE);
}

static void
resin_exec_ctx_rewind_run (ResinExecCtx * ctx)
{
  ctx->resume_pc = (guint8 *) ctx->resume_pc - sizeof (guint32);

  if (ctx->run_target == ctx->run_fallback)
  {
    ctx->fallback_target = ctx->resume_pc;
    return;
  }

  resin_write_tail (ctx->run_target, ctx->run_tail_writable_delta,
      &ctx->interrupted_context, ctx->resume_pc);
}

static void
resin_exec_ctx_retire_run (ResinExecCtx * ctx)
{
  ResinExecCtx * successor;
  gpointer entry;

  successor = resin_exec_ctx_close_succession (ctx);
  if (successor == NULL)
  {
    resin_exec_ctx_retire_to (ctx, ctx->run_target);
    return;
  }

  entry = resin_exec_ctx_take_over (successor, ctx, ctx->resume_pc);
  if (entry == ctx->resume_pc)
  {
    resin_exec_ctx_retire_to (ctx, ctx->run_target);
  }
  else if (entry == successor->infect_thunk &&
      ctx->stalker->code_write_mode != RESIN_CODE_WRITE_WHILE_THAWED)
  {
    resin_write_tail (successor->tail_slot, successor->thunks_writable_delta,
        &ctx->interrupted_context, entry);
    resin_exec_ctx_retire_to (ctx, successor->tail_slot);
  }
  else
  {
    ctx->fallback_target = entry;
    resin_exec_ctx_retire_to (ctx, ctx->run_fallback);
  }
}

static void
resin_exec_ctx_release_run_tail (ResinExecCtx * ctx)
{
  ResinTailSlot * slot = g_steal_pointer (&ctx->run_tail);

  g_free (g_steal_pointer (&ctx->spare_tail));

  if (slot != NULL)
  {
    if (ctx->run_tail_store != NULL)
      _resin_code_store_give_back_tail (ctx->run_tail_store, slot);
    else
      resin_stalker_give_back_tail (ctx->stalker, slot);
  }

  if (ctx->run_stores != NULL)
  {
    resin_release_run_snapshot (ctx->stalker,
        g_steal_pointer (&ctx->run_neighbors),
        g_steal_pointer (&ctx->run_stores));
  }
}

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
  resin_stalker_await_run_holds (self, ctx);

  resin_exec_ctx_release_departure_hold (ctx);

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

static void
resin_stalker_attach_exec_ctx (ResinExecCtx * ctx)
{
  const ResinExecCtxSlot * slot = ctx->store->ctx_slot;

  _resin_exec_ctx_slot_set_value (&_resin_stalker_exec_ctx_slot, RESIN_EXEC_CTX_CELL,
      ctx);
  if (slot != &_resin_stalker_exec_ctx_slot)
    _resin_exec_ctx_slot_set_value (slot, RESIN_EXEC_CTX_CELL, ctx);
}

static void
resin_stalker_detach_exec_ctx (ResinExecCtx * ctx)
{
  const ResinExecCtxSlot * slot = ctx->store->ctx_slot;

  if (slot != &_resin_stalker_exec_ctx_slot)
    _resin_exec_ctx_slot_set_value (slot, RESIN_EXEC_CTX_CELL, NULL);
  _resin_exec_ctx_slot_set_value (&_resin_stalker_exec_ctx_slot, RESIN_EXEC_CTX_CELL,
      NULL);
}

static ResinExecCtx *
resin_stalker_get_exec_ctx (void)
{
  return _resin_exec_ctx_slot_get_value (&_resin_stalker_exec_ctx_slot,
      RESIN_EXEC_CTX_CELL);
}

#if defined (HAVE_GLIBC) || defined (HAVE_ANDROID) || defined (HAVE_FREEBSD)
const guint8 *
_resin_stalker_get_thread_pointer (void)
{
  return __builtin_thread_pointer ();
}
#endif

#if defined (RESIN_HAVE_THREAD_AGNOSTIC_CODE) && defined (G_OS_NONE)
const gchar *
_resin_stalker_explain_unusable_thread_cell (const ResinThreadCellLayout * layout)
{
  guint i;

  if (resin_thread_exit_address == NULL)
  {
    return "no thread exit routine was provided through "
        "resin_barebone_query_thread_exit_routine()";
  }

  switch (layout->anchor)
  {
    case RESIN_BAREBONE_THREAD_ANCHOR_ARM64_SYSTEM_REGISTER:
      if (layout->anchor_value > 0x7fff)
      {
        return "the system register is not encoded as by "
            "RESIN_BAREBONE_ARM64_SYSREG()";
      }
      if (layout->anchor_clear_bits != 0 &&
          !resin_can_clear_bits_from_register (layout->anchor_clear_bits))
      {
        return "the bits to clear from the system register do not form a "
            "logical immediate";
      }
      break;
    case RESIN_BAREBONE_THREAD_ANCHOR_ARM64_REGISTER:
      if (layout->anchor_value != 18)
      {
        return "arm64 can only use x18 as the anchor register, as Stalker's "
            "code uses the others";
      }
      if (layout->anchor_clear_bits != 0)
        return "arm64 cannot clear bits from x18, as it never copies it";
      break;
    case RESIN_BAREBONE_THREAD_ANCHOR_ADDRESS:
      break;
    default:
      return "arm64 can only find the thread words through a system "
          "register, x18 or a fixed address";
  }

  for (i = 0; i != layout->n_hops; i++)
  {
    const gint32 hop = layout->hops[i];

    if (hop < -256 || hop >= RESIN_LDR_OFFSET_LIMIT || hop % 8 != 0)
      return "a hop to the thread words is not a multiple of 8 from -256 to "
          "32760";
  }

  if (-layout->thread_pointer_bias >= RESIN_SUB_IMM_LIMIT ||
      layout->thread_pointer_bias % 8 != 0 ||
      layout->value_offset >= RESIN_LDR_OFFSET_LIMIT ||
      layout->value_offset % 8 != 0)
  {
    return "a thread word is not at a multiple of 8 from -4088 to 32760";
  }

  return NULL;
}

static gboolean
resin_can_clear_bits_from_register (guint64 bits)
{
  guint32 insn;
  ResinArm64Writer cw;
  gboolean encodable;

  resin_arm64_writer_init (&cw, &insn);
  encodable = resin_arm64_writer_put_and_reg_reg_imm (&cw, ARM64_REG_X0,
      ARM64_REG_X0, ~bits);
  resin_arm64_writer_clear (&cw);

  return encodable;
}
#elif defined (RESIN_HAVE_THREAD_AGNOSTIC_CODE)
gboolean
_resin_stalker_can_use_thread_cell (const ResinThreadCellLayout * layout)
{
  gssize base_offset = -(gssize) layout->thread_pointer_bias;

  return resin_thread_exit_address != NULL &&
      base_offset >= 0 && base_offset < RESIN_SUB_IMM_LIMIT &&
      layout->value_offset % sizeof (gpointer) == 0 &&
      layout->value_offset < RESIN_LDR_OFFSET_LIMIT;
}
#endif

gpointer
_resin_stalker_toggle_thread_cell_mask (gpointer value)
{
  return GSIZE_TO_POINTER (GPOINTER_TO_SIZE (value) ^ RESIN_EXEC_CTX_COOKIE);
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
  *suspended_sp = ctx->prolog_sp;

  return TRUE;
}

void
_resin_stalker_enumerate_current_code (ResinFoundRangeFunc func,
                                     gpointer user_data)
{
  ResinCodeStore * store = resin_stalker_get_exec_ctx ()->store;

  resin_spinlock_acquire (&store->code_lock);

  if (_resin_slab_list_enumerate (&store->code_slab->slab, func, user_data))
    _resin_slab_list_enumerate (&store->slow_slab->slab, func, user_data);

  _resin_code_store_unlock (store);
}

guint
_resin_stalker_get_current_branch_target_index_bits (void)
{
  return resin_stalker_get_exec_ctx ()->store->branch_target_index_bits;
}

void
_resin_stalker_set_code_range_size (ResinStalker * self,
                                  gsize size)
{
  self->shared_code_range_size = size;
  self->private_code_range_size = size;
}

void
_resin_stalker_force_embedded_cells (ResinStalker * self)
{
  self->uses_thread_cells = FALSE;
}

void
_resin_stalker_set_entry_reach (ResinStalker * self,
                              gsize reach)
{
  self->entry_reach = reach;
}

guint
_resin_stalker_get_entry_gate_visits (ResinStalker * self)
{
  return g_atomic_int_get (&self->entry_gate_visits);
}

guint
_resin_stalker_get_block_revivals (ResinStalker * self)
{
  return g_atomic_int_get (&self->block_revivals);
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
_resin_stalker_enumerate_current_cache_spans (ResinFoundStalkerCacheSpanFunc func,
                                            gpointer user_data)
{
  _resin_code_store_enumerate_image_spans (resin_stalker_get_exec_ctx ()->store,
      func, user_data);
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
        resin_exec_ctx_is_following (candidate))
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
  geometry->initial_size =
      RESIN_ALIGN_SIZE (RESIN_POOL_SLAB_SIZE_INITIAL, self->page_size);
  geometry->dynamic_size =
      RESIN_ALIGN_SIZE (RESIN_STALKER_POOL_SLAB_SIZE_DYNAMIC, self->page_size);
  geometry->block_reserve = RESIN_STALKER_BLOCK_WORST_CASE_POOL_CAPACITY;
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
  gssize writable_delta;
  ResinArm64Writer cw;

  gate = resin_memory_allocate (NULL, self->page_size, self->page_size,
      (self->code_write_mode == RESIN_CODE_WRITE_IN_PLACE)
          ? RESIN_PAGE_RWX
          : RESIN_PAGE_RW);
  _resin_stalker_seal_code (self, gate, self->page_size);
  writable_delta = _resin_stalker_alias_code (self, gate, self->page_size);

  _resin_stalker_thaw (self, gate, self->page_size);
  resin_arm64_writer_init (&cw, NULL);
  resin_reset_code_writer (&cw, gate, writable_delta, NULL);

  resin_write_stack_departure_gate (&cw);
  resin_tail_departure_gate = GSIZE_TO_POINTER (cw.pc);
  resin_write_tail_departure_gate (&cw);
#ifdef RESIN_HAVE_THREAD_AGNOSTIC_CODE
  if (_resin_stalker_exec_ctx_slot.has_layout)
  {
    resin_cell_departure_gate = GSIZE_TO_POINTER (cw.pc);
    resin_write_cell_departure_gate (&cw);
  }
#endif

  resin_arm64_writer_flush (&cw);
  _resin_stalker_freeze (self, gate, resin_arm64_writer_offset (&cw));
  resin_arm64_writer_clear (&cw);

  _resin_stalker_unalias_code (gate, self->page_size, writable_delta);

  return gate;
}

static void
resin_write_stack_departure_gate (ResinArm64Writer * cw)
{
  resin_arm64_writer_put_ldr_reg_u32 (cw, ARM64_REG_W17, RESIN_EXEC_CTX_DEPARTED);
  resin_arm64_writer_put_instruction (cw, RESIN_STLR_W17_X16);
  resin_arm64_writer_put_ldp_reg_reg_reg_offset (cw, ARM64_REG_X16,
      ARM64_REG_X17, ARM64_REG_SP, 0, RESIN_INDEX_SIGNED_OFFSET);
  resin_arm64_writer_put_add_reg_reg_imm (cw, ARM64_REG_SP, ARM64_REG_SP,
      RESIN_RED_ZONE_SIZE + 16);
  resin_arm64_writer_put_br_reg_no_auth (cw, ARM64_REG_X17);
}

static void
resin_write_tail_departure_gate (ResinArm64Writer * cw)
{
  resin_arm64_writer_put_ldr_reg_reg_offset (cw, ARM64_REG_X16, ARM64_REG_X17,
      G_STRUCT_OFFSET (ResinExecCtx, departure_target) -
      G_STRUCT_OFFSET (ResinExecCtx, state));
  resin_arm64_writer_put_instruction (cw, RESIN_STLR_WZR_X17);
  resin_arm64_writer_put_br_reg_no_auth (cw, ARM64_REG_X16);
}

#ifdef RESIN_HAVE_THREAD_AGNOSTIC_CODE

static void
resin_write_cell_departure_gate (ResinArm64Writer * cw)
{
  const ResinThreadCellLayout * spill =
      &_resin_stalker_exec_ctx_slot.cells[RESIN_EXEC_CTX_CELL_SPILL].layout;
  arm64_reg base;

  resin_arm64_writer_put_ldr_reg_reg_offset (cw, ARM64_REG_X16, ARM64_REG_X17,
      G_STRUCT_OFFSET (ResinExecCtx, departure_target) -
      G_STRUCT_OFFSET (ResinExecCtx, state));
  resin_arm64_writer_put_instruction (cw, RESIN_STLR_WZR_X17);
  resin_arm64_writer_put_mov_reg_reg (cw, ARM64_REG_X17, ARM64_REG_X16);
  base = resin_write_load_thread_cells_base (spill, cw, ARM64_REG_X16);
  resin_arm64_writer_put_ldr_reg_reg_offset (cw, ARM64_REG_X16, base,
      spill->value_offset);
  resin_arm64_writer_put_br_reg_no_auth (cw, ARM64_REG_X17);
}

#endif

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
  if (self->code_write_mode == RESIN_CODE_WRITE_VIA_ALIAS)
    resin_mprotect (code, size, RESIN_PAGE_RX);
}

gssize
_resin_stalker_alias_code (ResinStalker * self,
                         gpointer code,
                         gsize size)
{
  gpointer writable;

  if (self->code_write_mode != RESIN_CODE_WRITE_VIA_ALIAS)
    return 0;

  writable = resin_memory_try_remap_writable_pages (code,
      size / self->page_size);

  return (guint8 *) writable - (guint8 *) code;
}

void
_resin_stalker_unalias_code (gpointer code,
                           gsize size,
                           gssize writable_delta)
{
  if (writable_delta == 0)
    return;

  resin_memory_dispose_writable_pages ((guint8 *) code + writable_delta,
      size / resin_query_page_size ());
}

static ResinAddress
resin_stalker_translate_unwind_pc (ResinUnwindPcTranslator * translator,
                                 ResinAddress code_address)
{
#ifdef RESIN_HAVE_UNWIND_PC_TRANSLATION
  ResinExecCtx * ctx;
  ResinCodeStore * store;
  gpointer real_address;

  ctx = resin_stalker_get_exec_ctx ();
  if (ctx == NULL)
    return 0;

  store = ctx->store;

  resin_spinlock_acquire (&store->code_lock);
  real_address = _resin_address_map_lookup (&store->excluded_calls,
      GSIZE_TO_POINTER (code_address));
  _resin_code_store_unlock (store);

  if (real_address == NULL)
    return 0;

  return RESIN_ADDRESS (real_address);
#else
  return 0;
#endif
}

static gboolean
resin_stalker_install_unwind_resume_context (ResinUnwindPcTranslator * translator,
                                           gpointer unwind_context,
                                           ResinAddress real_resume_ip)
{
#ifdef HAVE_LINUX
  ResinExecCtx * ctx;
  gpointer resume_ip;
  guint i;

  ctx = resin_stalker_get_exec_ctx ();
  if (ctx == NULL)
    return FALSE;

  resume_ip = (guint8 *) resin_exec_ctx_switch_block (ctx, NULL,
      GSIZE_TO_POINTER (real_resume_ip), NULL) + RESIN_RESTORATION_PROLOG_SIZE;
  _Unwind_SetIP ((struct _Unwind_Context *) unwind_context,
      GPOINTER_TO_SIZE (resume_ip));

  for (i = 0; i != RESIN_SCRATCH_REG_COUNT; i++)
  {
    ctx->scratch_shadow[i] = _Unwind_GetGR (unwind_context,
        RESIN_SCRATCH_REG_BOTTOM - ARM64_REG_X0 + i);
  }

  ctx->pending_calls--;

  return TRUE;
#else
  return FALSE;
#endif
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

  ctx->stalker = g_object_ref (stalker);
  ctx->thread_id = thread_id;

  ctx->stack_base = resin_memory_allocate (NULL, RESIN_STALKER_STACK_SIZE,
      stalker->page_size, RESIN_PAGE_RW);
  ctx->stack_top = (guint8 *) ctx->stack_base + RESIN_STALKER_STACK_SIZE;

  ctx->sink = (sink != NULL)
      ? g_object_ref (sink)
      : resin_event_sink_make_default ();
  ctx->sink_mask = resin_event_sink_query_mask (ctx->sink);
  ctx->sink_process_impl = RESIN_EVENT_SINK_GET_IFACE (ctx->sink)->process;

  ctx->observer = NULL;

  ctx->thunks = (guint8 *) ctx + stalker->thunks_offset;
  ctx->tail_slot =
      (guint8 *) ctx->thunks + stalker->thunks_size - RESIN_TAIL_SIZE;
  _resin_stalker_seal_code (stalker, ctx->thunks, stalker->thunks_size);
  ctx->thunks_writable_delta = _resin_stalker_alias_code (stalker, ctx->thunks,
      stalker->thunks_size);
  resin_exec_ctx_write_thunk_helpers (ctx);

  _resin_code_store_key_init (&key, stalker, transformer, ctx->sink_mask,
      thread_id);
  ctx->transformer = g_object_ref (key.transformer);
  ctx->user_data = key.user_data;
  _resin_code_store_join (stalker, ctx, &key);
  resin_exec_ctx_select_branch_targets (ctx);

  ctx->depth = 0;

  return ctx;
}

static void
resin_exec_ctx_dispose (ResinExecCtx * ctx)
{
  resin_exec_ctx_complete_activation (ctx);

  resin_exec_ctx_release_run_tail (ctx);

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

static void
resin_exec_ctx_free (ResinExecCtx * ctx)
{
  ResinStalker * stalker = ctx->stalker;

  g_object_unref (ctx->transformer);
  g_object_unref (ctx->sink);
  g_clear_object (&ctx->observer);

  resin_memory_free (ctx->stack_base, RESIN_STALKER_STACK_SIZE);

  _resin_stalker_unalias_code (ctx->thunks, stalker->thunks_size,
      ctx->thunks_writable_delta);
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
resin_exec_ctx_write_thunk_helpers (ResinExecCtx * ctx)
{
  ResinStalker * stalker = ctx->stalker;
  ResinArm64Writer cw;

  _resin_stalker_thaw (stalker, ctx->thunks, stalker->thunks_size);
  resin_arm64_writer_init (&cw, NULL);
  resin_reset_code_writer (&cw, ctx->thunks, ctx->thunks_writable_delta, NULL);

  ctx->thunk_prolog = GSIZE_TO_POINTER (cw.pc);
  resin_write_prolog_helper (RESIN_PROLOG_MINIMAL, &cw);

  ctx->thunk_epilog = GSIZE_TO_POINTER (cw.pc);
  resin_write_epilog_helper (RESIN_PROLOG_MINIMAL, &cw);

  resin_exec_ctx_write_departure_thunk (ctx, &cw);

  resin_arm64_writer_flush (&cw);
  ctx->infect_thunk = GSIZE_TO_POINTER (cw.pc);

  _resin_stalker_freeze (stalker, ctx->thunks, resin_arm64_writer_offset (&cw));
  resin_arm64_writer_clear (&cw);
}

static void
resin_exec_ctx_write_departure_thunk (ResinExecCtx * ctx,
                                    ResinArm64Writer * cw)
{
  gpointer stack_gate;

  ctx->departure_thunk = GSIZE_TO_POINTER (cw->pc);

  stack_gate = resin_stalker_obtain_departure_gate (ctx->stalker);

#ifdef RESIN_HAVE_THREAD_AGNOSTIC_CODE
  if (ctx->stalker->uses_thread_cells)
  {
    const ResinThreadCellLayout * spill =
        &_resin_stalker_exec_ctx_slot.cells[RESIN_EXEC_CTX_CELL_SPILL].layout;
    arm64_reg base;

    base = resin_write_load_thread_cells_base (spill, cw, ARM64_REG_X17);
    resin_arm64_writer_put_str_reg_reg_offset (cw, ARM64_REG_X16, base,
        spill->value_offset);
    resin_arm64_writer_put_ldr_reg_address (cw, ARM64_REG_X17,
        RESIN_ADDRESS (&ctx->state));
    resin_arm64_writer_put_ldr_reg_address (cw, ARM64_REG_X16,
        RESIN_ADDRESS (resin_cell_departure_gate));
    resin_arm64_writer_put_br_reg_no_auth (cw, ARM64_REG_X16);
    return;
  }
#endif

  resin_arm64_writer_put_sub_reg_reg_imm (cw, ARM64_REG_SP, ARM64_REG_SP,
      RESIN_RED_ZONE_SIZE + 16);
  resin_arm64_writer_put_stp_reg_reg_reg_offset (cw, ARM64_REG_X16,
      ARM64_REG_X17, ARM64_REG_SP, 0, RESIN_INDEX_SIGNED_OFFSET);
  resin_arm64_writer_put_ldr_reg_address (cw, ARM64_REG_X17,
      RESIN_ADDRESS (&ctx->departure_target));
  resin_arm64_writer_put_ldr_reg_reg_offset (cw, ARM64_REG_X17, ARM64_REG_X17,
      0);
  resin_arm64_writer_put_str_reg_reg_offset (cw, ARM64_REG_X17, ARM64_REG_SP,
      8);
  resin_arm64_writer_put_ldr_reg_address (cw, ARM64_REG_X16,
      RESIN_ADDRESS (&ctx->state));
  resin_arm64_writer_put_ldr_reg_address (cw, ARM64_REG_X17,
      RESIN_ADDRESS (stack_gate));
  resin_arm64_writer_put_br_reg_no_auth (cw, ARM64_REG_X17);
}

static void
resin_exec_ctx_seed_scratch_shadow (ResinExecCtx * ctx,
                                  const guint64 * scratch_values)
{
  memcpy (ctx->scratch_shadow, scratch_values, sizeof (ctx->scratch_shadow));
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
  resin_stalker_detach_exec_ctx (ctx);

  resin_exec_ctx_retire (ctx, resume_at);
}

static void
resin_exec_ctx_retire (ResinExecCtx * ctx,
                     gpointer resume_at)
{
  ResinExecCtx * successor;

  successor = resin_exec_ctx_close_succession (ctx);
  resin_exec_ctx_retire_to (ctx, (successor != NULL)
      ? resin_exec_ctx_take_over (successor, ctx, resume_at)
      : resume_at);
}

static void
resin_exec_ctx_retire_to (ResinExecCtx * ctx,
                        gpointer departure_target)
{
  ctx->current_block = NULL;

  ctx->departure_target = departure_target;
  ctx->resume_at = ctx->departure_thunk;

  resin_exec_ctx_release_departure_hold (ctx);

  g_atomic_int_set (&ctx->state, RESIN_EXEC_CTX_DESTROY_PENDING);
}

static void
resin_exec_ctx_release_departure_hold (ResinExecCtx * ctx)
{
  if (g_atomic_int_compare_and_exchange (&ctx->departure_held, TRUE, FALSE))
    _resin_code_store_release_departure (ctx->store);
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

  if (real_address == resin_thread_exit_address)
  {
    resin_exec_ctx_retire (ctx, real_address);
    return ctx->resume_at;
  }

  resin_exec_ctx_seed_scratch_shadow (ctx, predecessor->scratch_shadow);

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
      if (ctx->observer != NULL) \
        resin_stalker_observer_increment_##name (ctx->observer); \
      \
      return resin_exec_ctx_switch_block (ctx, block, start_address, from_insn); \
    }

RESIN_DEFINE_ENTRYGATE (call_imm)
RESIN_DEFINE_ENTRYGATE (call_reg)
RESIN_DEFINE_ENTRYGATE (excluded_call_imm)
RESIN_DEFINE_ENTRYGATE (excluded_call_reg)
RESIN_DEFINE_ENTRYGATE (ret)

RESIN_DEFINE_ENTRYGATE (jmp_imm)
RESIN_DEFINE_ENTRYGATE (jmp_reg)

RESIN_DEFINE_ENTRYGATE (jmp_cond_cc)
RESIN_DEFINE_ENTRYGATE (jmp_cond_cbz)
RESIN_DEFINE_ENTRYGATE (jmp_cond_cbnz)
RESIN_DEFINE_ENTRYGATE (jmp_cond_tbz)
RESIN_DEFINE_ENTRYGATE (jmp_cond_tbnz)

RESIN_DEFINE_ENTRYGATE (jmp_continuation)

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

  if (start_address == resin_unfollow_me_address ||
      start_address == resin_deactivate_address)
  {
    ctx->unfollow_called_while_still_following = TRUE;
    ctx->current_block = NULL;
    ctx->resume_at = start_address;
  }
  else if (start_address == resin_thread_exit_address)
  {
    resin_exec_ctx_unfollow (ctx, start_address);
  }
  else if (resin_exec_ctx_maybe_unfollow (ctx, start_address))
  {
  }
  else if (_resin_code_store_contains (ctx->store, start_address))
  {
    ctx->current_block = NULL;
    ctx->resume_at = start_address;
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
   *
   *
   *
   * This is necessary since if we must reach the block with an indirect branch
   * (e.g. it is too far away for an immediate branch) then we must clobber a
   * register since AArch64 only has limited range for direct calls. If however,
   *
   * This peculiarity may cause issues for integrators which wish to optionally
   * skip a preamble emitted at the start of a block.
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
                                ResinExecBlock * block,
                                gpointer from_insn,
                                gpointer * target)
{
  *target = block->code_start;
  resin_exec_ctx_query_block_switch_callback (ctx, block, block->real_start,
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

  g_atomic_int_inc (&ctx->stalker->entry_gate_visits);

  if (resin_exec_ctx_maybe_unfollow (ctx, start_address))
    return;

  resin_spinlock_acquire (&store->code_lock);

  if (block->invalidated)
  {
    compiled = resin_exec_ctx_revive_block (ctx, block);
    if (compiled)
      g_atomic_int_inc (&ctx->stalker->block_revivals);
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

    _resin_code_store_unlock (store);

    resin_exec_ctx_maybe_emit_compile_event (ctx, block);
  }

  *code_address = block->code_start;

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

ResinExecBlock *
_resin_exec_ctx_compile_storage_block (ResinExecCtx * ctx,
                                     ResinExecBlock * block)
{
  ResinExecBlock * storage_block;

  storage_block = _resin_exec_block_new (ctx, block->real_start,
      block->flags & RESIN_EXEC_BLOCK_USES_EXCLUSIVE_ACCESS);
  resin_exec_ctx_compile_block (ctx, storage_block, block, block->real_start,
      _resin_slab_writable (&storage_block->code_slab->slab,
        storage_block->code_start),
      RESIN_ADDRESS (storage_block->code_start),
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
  ResinSlab * code_slab = &block->code_slab->slab;
  guint8 * scratch_base = store->scratch_slab->slab.data;
  gboolean helpers_in_reach, pool_has_room;
  guint input_size, output_size, slow_size;
  gsize new_snapshot_size, new_block_size;

  _resin_code_store_maybe_create_new_code_slabs (store, ctx);
  _resin_code_store_maybe_create_new_data_slab (store);

  helpers_in_reach =
      _resin_store_range_contains_code (store->range, internal_code);
  pool_has_room = _resin_slab_available (&block->code_slab->pool->slab) >=
      store->block_pool_reserve;
  if (!helpers_in_reach || !pool_has_room)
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
    memcpy (_resin_slab_writable (code_slab, internal_code), scratch_base,
        output_size);
    memcpy (_resin_slab_writable (code_slab,
          _resin_exec_block_get_snapshot_start (block)),
        block->real_start, new_snapshot_size);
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
  guint8 * internal_code = block->code_start;
  ResinSlowSlab * slow_slab;
  gsize slow_available;
  gpointer slow_start;
  ResinCodeSlab * prev_code_slab;
  ResinSlowSlab * prev_slow_slab;
  guint8 * scratch_base;

  slow_slab = store->slow_slab;

  slow_available = _resin_slab_available (&slow_slab->slab);

  _resin_code_slab_init_scratch (store->scratch_slab, RESIN_SCRATCH_SLAB_SIZE);

  slow_start = _resin_slab_cursor (&slow_slab->slab);
  slow_available = _resin_slab_available (&slow_slab->slab);
  _resin_stalker_thaw (stalker, slow_start, slow_available);

  if (block->storage_block != NULL)
    _resin_exec_block_clear (block->storage_block);
  _resin_exec_block_clear (block);

  prev_code_slab = block->code_slab;
  prev_slow_slab = block->slow_slab;

  block->code_slab = store->scratch_slab;
  block->slow_slab = store->slow_slab;
  block->slow_start = _resin_slab_cursor (&slow_slab->slab);
  scratch_base = store->scratch_slab->slab.data;
  store->scratch_slab->pool = prev_code_slab->pool;
  memcpy (store->scratch_slab->invalidators, prev_code_slab->invalidators,
      sizeof (prev_code_slab->invalidators));

  resin_exec_ctx_compile_block (ctx, block, NULL, block->real_start,
      scratch_base,
      RESIN_ADDRESS (internal_code), input_size, output_size, slow_size);
  _resin_slab_reserve (&slow_slab->slab, *slow_size);
  _resin_stalker_freeze (stalker, slow_start, *slow_size);

  block->code_slab = prev_code_slab;
  block->slow_slab = prev_slow_slab;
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

guint
_resin_stalker_measure_fixup_form (ResinCachedFixupForm form)
{
  switch (form)
  {
    case RESIN_ARM64_FIXUP_FORM_INSN:
    case RESIN_ARM64_FIXUP_FORM_PAGE_OFFSET:
      return sizeof (guint32);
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
  switch (form)
  {
    case RESIN_ARM64_FIXUP_FORM_INSN:
      return resin_encode_pc_relative ((guint32 *) field, field_address,
          target);
    case RESIN_ARM64_FIXUP_FORM_PAGE_OFFSET:
      resin_encode_page_offset ((guint32 *) field, target);
      return TRUE;
    default:
      return FALSE;
  }
}

static gboolean
resin_encode_pc_relative (guint32 * location,
                        ResinAddress pc,
                        ResinAddress target)
{
  guint32 insn;
  gint64 distance, imm;

  insn = GUINT32_FROM_LE (*location);
  distance = (gint64) target - (gint64) pc;

  if ((insn & 0x7c000000) == 0x14000000)
  {
    imm = distance / 4;
    if (distance % 4 != 0 || !RESIN_IS_WITHIN_INT26_RANGE (imm))
      return FALSE;
    insn = (insn & 0xfc000000) | (imm & RESIN_INT26_MASK);
  }
  else if ((insn & 0xff000010) == 0x54000000 ||
      (insn & 0x7e000000) == 0x34000000 ||
      (insn & 0x3b000000) == 0x18000000)
  {
    imm = distance / 4;
    if (distance % 4 != 0 || !RESIN_IS_WITHIN_INT19_RANGE (imm))
      return FALSE;
    insn = (insn & 0xff00001f) | ((imm & RESIN_INT19_MASK) << 5);
  }
  else if ((insn & 0x7e000000) == 0x36000000)
  {
    imm = distance / 4;
    if (distance % 4 != 0 || !RESIN_IS_WITHIN_INT14_RANGE (imm))
      return FALSE;
    insn = (insn & 0xfff8001f) | ((imm & RESIN_INT14_MASK) << 5);
  }
  else if ((insn & 0x9f000000) == 0x10000000 ||
      (insn & 0x9f000000) == 0x90000000)
  {
    imm = ((insn & 0x80000000) != 0)
        ? (gint64) (target & ~G_GUINT64_CONSTANT (0xfff)) / 4096 -
          (gint64) (pc & ~G_GUINT64_CONSTANT (0xfff)) / 4096
        : distance;
    if (!RESIN_IS_WITHIN_INT21_RANGE (imm))
      return FALSE;
    insn = (insn & 0x9f00001f) | ((imm & 0x3) << 29) |
        (((imm >> 2) & RESIN_INT19_MASK) << 5);
  }
  else
  {
    return FALSE;
  }

  *location = GUINT32_TO_LE (insn);

  return TRUE;
}

static void
resin_encode_page_offset (guint32 * location,
                        ResinAddress target)
{
  guint32 insn = GUINT32_FROM_LE (*location);

  insn = (insn & 0xffc003ff) | (((target & 0xfff) / 8) << 10);

  *location = GUINT32_TO_LE (insn);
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

void
_resin_exec_ctx_compile_new_block (ResinExecCtx * ctx,
                                 ResinExecBlock * block)
{
  resin_exec_ctx_compile_block (ctx, block, NULL, block->real_start,
      _resin_slab_writable (&block->code_slab->slab, block->code_start),
      RESIN_ADDRESS (block->code_start), &block->real_size, &block->code_size,
      &block->slow_size);
}

static void
resin_exec_ctx_compile_block (ResinExecCtx * ctx,
                            ResinExecBlock * block,
                            ResinExecBlock * replaced,
                            gconstpointer input_code,
                            gpointer output_code,
                            ResinAddress output_pc,
                            guint * input_size,
                            guint * output_size,
                            guint * slow_size)
{
  ResinCodeStore * store = block->store;
  ResinArm64Writer * cw = &store->writers.code_writer;
  ResinArm64Writer * cws = &store->writers.slow_writer;
  ResinArm64Relocator * rl = &store->writers.relocator;
  ResinDataSlab * code_pool = block->code_slab->pool;
  ResinDataSlab * slow_pool = block->slow_slab->pool;
  ResinGeneratorContext gc;
  ResinStalkerIterator iterator;
  ResinStalkerOutput output;
  gboolean all_labels_resolved;
  gboolean all_slow_labels_resolved;

  resin_reset_code_writer (cw, output_code, 0, code_pool);
  cw->pc = output_pc;

  resin_reset_code_writer (cws, block->slow_start,
      block->slow_slab->slab.writable_delta, slow_pool);

  resin_arm64_relocator_reset (rl, input_code, cw);
  rl->addressing = RESIN_ARM64_ADDRESSING_ABSOLUTE;

  resin_ensure_code_readable (input_code, store->stalker->page_size);

  gc.ctx = ctx;
  gc.instruction = NULL;
  gc.relocator = rl;
  gc.code_writer = cw;
  gc.slow_writer = cws;
  gc.continuation_real_address = NULL;
  gc.opened_prolog = RESIN_PROLOG_NONE;
  gc.user_data_reg = ARM64_REG_INVALID;
  gc.activation_target =
      resin_exec_ctx_query_activation_target (ctx, block, replaced);

  iterator.exec_context = ctx;
  iterator.exec_block = block;
  iterator.generator_context = &gc;
  iterator.data_size = 0;

  iterator.instruction.ci = NULL;
  iterator.instruction.start = NULL;
  iterator.instruction.end = NULL;
  iterator.requirements = RESIN_REQUIRE_NOTHING;
  iterator.state = RESIN_ITERATOR_OPEN;

  output.writer.arm64 = cw;
  output.encoding = RESIN_INSTRUCTION_DEFAULT;

  resin_exec_ctx_write_block_prefix (ctx, cw);
  resin_exec_block_write_patch_point (cw);

  resin_exec_block_maybe_write_call_probe_code (block, &gc);

  ctx->pending_calls++;
  store->transform_block_impl (store->key.transformer, &iterator, &output);
  ctx->pending_calls--;

  if (gc.continuation_real_address != NULL)
  {
    ResinBranchTarget continue_target = { 0, };

    store->recorder.cacheable = FALSE;

    continue_target.absolute_address = gc.continuation_real_address;
    continue_target.reg = ARM64_REG_INVALID;
    resin_exec_block_write_jmp_transfer_code (block, &continue_target,
        RESIN_ENTRYGATE (jmp_continuation), &gc);
  }

  resin_arm64_writer_put_brk_imm (cw, 14);

  all_labels_resolved = resin_arm64_writer_flush (cw);
  if (!all_labels_resolved)
    resin_panic ("Failed to resolve labels");
  resin_sync_literal_pool (cw, code_pool);

  cws->literal_pool = _resin_slab_cursor (&slow_pool->slab);
  cws->literal_pool_pc = RESIN_ADDRESS (cws->literal_pool);
  all_slow_labels_resolved = resin_arm64_writer_flush (cws);
  if (!all_slow_labels_resolved)
    resin_panic ("Failed to resolve slow labels");
  resin_sync_literal_pool (cws, slow_pool);

  *input_size = rl->input_cur - rl->input_start;
  *output_size = resin_arm64_writer_offset (cw);
  *slow_size = resin_arm64_writer_offset (cws);
}

static gconstpointer
resin_exec_ctx_query_activation_target (ResinExecCtx * ctx,
                                      ResinExecBlock * block,
                                      ResinExecBlock * replaced)
{
  ResinCodeStore * store = block->store;
  gboolean compiling_replacement;

  if (ctx->activation_target == NULL)
    return NULL;

  compiling_replacement =
      _resin_code_store_is_replacing_block (store, block, replaced);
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
  ResinArm64Relocator * rl = gc->relocator;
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
      resin_arm64_relocator_skip_one (rl);
    }

    if (resin_stalker_iterator_is_out_of_space (self))
    {
      gc->continuation_real_address = instruction->end;
      resin_generator_context_release_user_data_reg (gc, gc->code_writer);
      return FALSE;
    }

    self->data_size = 0;

    if (!skip_implicitly_requested && resin_arm64_relocator_eob (rl))
    {
      resin_generator_context_release_user_data_reg (gc, gc->code_writer);
      return FALSE;
    }
  }

  instruction = &self->instruction;

  n_read = resin_arm64_relocator_read_one (rl, &instruction->ci);
  if (n_read == 0)
  {
    resin_generator_context_release_user_data_reg (gc, gc->code_writer);
    return FALSE;
  }

  instruction->start = GSIZE_TO_POINTER (instruction->ci->address);
  instruction->end = instruction->start + instruction->ci->size;

  self->generator_context->instruction = instruction;

  if (gc->user_data_reg != ARM64_REG_INVALID &&
      resin_instruction_touches_reg (gc, gc->user_data_reg))
  {
    resin_generator_context_release_user_data_reg (gc, gc->code_writer);
  }

  if (is_first_instruction &&
     (self->exec_block->store->key.sink_mask & RESIN_BLOCK) != 0 &&
     (self->exec_block->flags & RESIN_EXEC_BLOCK_USES_EXCLUSIVE_ACCESS) == 0)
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
  ResinGeneratorContext * gc = self->generator_context;
  ResinSlab * slab = &block->code_slab->slab;
  ResinArm64Writer * cw = gc->code_writer;
  gsize capacity, snapshot_size, pool_capacity, pending_literals_size;

  capacity = (guint8 *) _resin_slab_writable (slab, _resin_slab_end (slab)) -
      (guint8 *) resin_arm64_writer_cur (cw);

  snapshot_size = _resin_stalker_snapshot_space_needed_for (block->store->stalker,
      gc->instruction->end - block->real_start);

  pool_capacity = (guint8 *) _resin_slab_end (&block->code_slab->pool->slab) -
      (guint8 *) cw->literal_pool;

  pending_literals_size = resin_measure_pending_literals (cw) +
      resin_measure_pending_literals (gc->slow_writer);

  return capacity < RESIN_EXEC_BLOCK_MIN_CAPACITY + snapshot_size ||
      pool_capacity < RESIN_EXEC_BLOCK_MIN_CAPACITY + pending_literals_size +
      RESIN_STALKER_INSTRUCTION_DATA_CAPACITY + 8;
}

static gsize
resin_measure_pending_literals (ResinArm64Writer * cw)
{
  if (cw->literal_refs.data == NULL)
    return 0;

  return cw->literal_refs.length * sizeof (guint64);
}

void
resin_stalker_iterator_keep (ResinStalkerIterator * self)
{
  ResinExecBlock * block = self->exec_block;
  ResinGeneratorContext * gc = self->generator_context;
  ResinArm64Relocator * rl = gc->relocator;
  const cs_insn * insn = gc->instruction->ci;
  ResinVirtualizationRequirements requirements;

  _resin_block_recorder_begin_kept_instruction (&block->store->recorder);

  requirements = RESIN_REQUIRE_NOTHING;

  switch (insn->id)
  {
    case ARM64_INS_LDAXR:
    case ARM64_INS_LDAXP:
    case ARM64_INS_LDAXRB:
    case ARM64_INS_LDAXRH:
    case ARM64_INS_LDXR:
    case ARM64_INS_LDXP:
    case ARM64_INS_LDXRB:
    case ARM64_INS_LDXRH:
      block->flags |= RESIN_EXEC_BLOCK_HAS_EXCLUSIVE_LOAD;
      break;
    case ARM64_INS_STXR:
    case ARM64_INS_STXP:
    case ARM64_INS_STXRB:
    case ARM64_INS_STXRH:
    case ARM64_INS_STLXR:
    case ARM64_INS_STLXP:
    case ARM64_INS_STLXRB:
    case ARM64_INS_STLXRH:
      block->flags |= RESIN_EXEC_BLOCK_HAS_EXCLUSIVE_STORE;
      break;
    default:
      break;
  }

  if ((block->store->key.sink_mask & RESIN_EXEC) != 0 &&
      (block->flags & RESIN_EXEC_BLOCK_USES_EXCLUSIVE_ACCESS) == 0)
  {
    resin_exec_block_write_exec_event_code (block, gc, RESIN_CODE_INTERRUPTIBLE);
  }

  switch (insn->id)
  {
    case ARM64_INS_B:
    case ARM64_INS_BR:
    case ARM64_INS_BRAA:
    case ARM64_INS_BRAAZ:
    case ARM64_INS_BRAB:
    case ARM64_INS_BRABZ:
    case ARM64_INS_BL:
    case ARM64_INS_BLR:
    case ARM64_INS_BLRAA:
    case ARM64_INS_BLRAAZ:
    case ARM64_INS_BLRAB:
    case ARM64_INS_BLRABZ:
    case ARM64_INS_CBZ:
    case ARM64_INS_CBNZ:
    case ARM64_INS_TBZ:
    case ARM64_INS_TBNZ:
      resin_generator_context_release_user_data_reg (gc, gc->code_writer);
      requirements = resin_exec_block_virtualize_branch_insn (block, gc);
      break;
    case ARM64_INS_RET:
    case ARM64_INS_RETAA:
    case ARM64_INS_RETAB:
      resin_generator_context_release_user_data_reg (gc, gc->code_writer);
      requirements = resin_exec_block_virtualize_ret_insn (block, gc);
      break;
    case ARM64_INS_SVC:
      requirements = resin_exec_block_virtualize_sysenter_insn (block, gc);
      break;
    case ARM64_INS_SMC:
    case ARM64_INS_HVC:
      g_assert_not_reached ();
      break;
    default:
      requirements = RESIN_REQUIRE_RELOCATION;
  }

  resin_exec_block_close_prolog (block, gc, gc->code_writer);

  if ((requirements & RESIN_REQUIRE_RELOCATION) != 0)
  {
    resin_arm64_relocator_write_one (rl);
    resin_exec_block_write_scratch_write_through (block, gc);
  }

  self->requirements = requirements;

  _resin_block_recorder_end_kept_instruction (&block->store->recorder);
}

ResinCpuReg
resin_stalker_iterator_get_user_data_reg (ResinStalkerIterator * self)
{
  ResinGeneratorContext * gc = self->generator_context;
  ResinArm64Writer * cw = gc->code_writer;
  arm64_reg reg;

  if (gc->user_data_reg != ARM64_REG_INVALID)
    return gc->user_data_reg;

  reg = resin_generator_context_pick_scratch_reg (gc, RESIN_USER_DATA_REG_BOTTOM);
  resin_exec_ctx_write_load_current_ctx (self->exec_context, cw, reg);
  resin_arm64_writer_put_ldr_reg_reg_offset (cw, reg, reg,
      G_STRUCT_OFFSET (ResinExecCtx, user_data));
  gc->user_data_reg = reg;

  return reg;
}

void
resin_stalker_iterator_release_user_data_reg (ResinStalkerIterator * self)
{
  ResinGeneratorContext * gc = self->generator_context;

  resin_generator_context_release_user_data_reg (gc, gc->code_writer);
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
resin_generator_context_release_user_data_reg (ResinGeneratorContext * gc,
                                             ResinArm64Writer * cw)
{
  arm64_reg reg = gc->user_data_reg;

  if (reg == ARM64_REG_INVALID)
    return;

  resin_exec_ctx_write_restore_scratch_reg (gc->ctx, cw, reg);
  gc->user_data_reg = ARM64_REG_INVALID;
}

static void
resin_exec_block_write_scratch_write_through (ResinExecBlock * block,
                                            ResinGeneratorContext * gc)
{
  ResinArm64Writer * cw = gc->code_writer;
  cs_regs regs_read, regs_written;
  uint8_t num_regs_read, num_regs_written;
  arm64_reg written_scratch_regs[RESIN_SCRATCH_REG_COUNT];
  guint num_written_scratch_regs = 0;
  arm64_reg base;
  guint i;

  cs_regs_access (gc->relocator->capstone, gc->instruction->ci,
      regs_read, &num_regs_read, regs_written, &num_regs_written);

  for (i = 0; i != num_regs_written; i++)
  {
    arm64_reg reg = resin_to_x_register (regs_written[i]);

    if (reg >= RESIN_SCRATCH_REG_BOTTOM && reg <= RESIN_SCRATCH_REG_TOP)
      written_scratch_regs[num_written_scratch_regs++] = reg;
  }

  if (num_written_scratch_regs == 0)
    return;

  base = resin_generator_context_pick_scratch_reg (gc, RESIN_SCRATCH_REG_BOTTOM);
  resin_exec_ctx_write_load_current_ctx (gc->ctx, cw, base);
  for (i = 0; i != num_written_scratch_regs; i++)
  {
    arm64_reg reg = written_scratch_regs[i];

    resin_arm64_writer_put_str_reg_reg_offset (cw, reg, base,
        resin_scratch_shadow_offset (reg));
  }
  resin_arm64_writer_put_ldr_reg_reg_offset (cw, base, base,
      resin_scratch_shadow_offset (base));
}

static arm64_reg
resin_generator_context_pick_scratch_reg (ResinGeneratorContext * gc,
                                        arm64_reg lowest)
{
  arm64_reg candidate;

  for (candidate = RESIN_SCRATCH_REG_TOP;
      candidate >= lowest;
      candidate--)
  {
    if (candidate != gc->user_data_reg &&
        !resin_instruction_touches_reg (gc, candidate))
    {
      return candidate;
    }
  }

  g_assert_not_reached ();
}

static gboolean
resin_instruction_touches_reg (ResinGeneratorContext * gc,
                             arm64_reg reg)
{
  cs_regs regs_read, regs_written;
  uint8_t num_regs_read, num_regs_written;
  guint i;

  cs_regs_access (gc->relocator->capstone, gc->instruction->ci,
      regs_read, &num_regs_read, regs_written, &num_regs_written);

  for (i = 0; i != num_regs_read; i++)
  {
    if (resin_to_x_register (regs_read[i]) == reg)
      return TRUE;
  }

  for (i = 0; i != num_regs_written; i++)
  {
    if (resin_to_x_register (regs_written[i]) == reg)
      return TRUE;
  }

  return FALSE;
}

static arm64_reg
resin_to_x_register (arm64_reg reg)
{
  if (reg >= ARM64_REG_W0 && reg <= ARM64_REG_W28)
    return ARM64_REG_X0 + (reg - ARM64_REG_W0);

  return reg;
}

static gsize
resin_scratch_shadow_offset (arm64_reg reg)
{
  return G_STRUCT_OFFSET (ResinExecCtx, scratch_shadow) +
      (reg - RESIN_SCRATCH_REG_BOTTOM) * sizeof (guint64);
}

static void
resin_exec_ctx_write_restore_scratch_reg (ResinExecCtx * ctx,
                                        ResinArm64Writer * cw,
                                        arm64_reg reg)
{
  resin_exec_ctx_write_load_current_ctx (ctx, cw, reg);
  resin_arm64_writer_put_ldr_reg_reg_offset (cw, reg, reg,
      resin_scratch_shadow_offset (reg));
}

static void
resin_exec_ctx_write_load_current_ctx (ResinExecCtx * ctx,
                                     ResinArm64Writer * cw,
                                     arm64_reg reg)
{
#ifdef RESIN_HAVE_THREAD_AGNOSTIC_CODE
  ResinCodeStore * store = ctx->store;

  if (_resin_code_store_is_thread_agnostic (store))
  {
    resin_write_load_ctx_from_slot (
        &store->ctx_slot->cells[RESIN_EXEC_CTX_CELL].layout, cw, reg);
    return;
  }
#endif

  resin_arm64_writer_put_ldr_reg_address (cw, reg, RESIN_ADDRESS (ctx));
}

static void
resin_write_load_ctx_from_slot (const ResinThreadCellLayout * layout,
                              ResinArm64Writer * cw,
                              arm64_reg reg)
{
  arm64_reg base;

  base = resin_write_load_thread_cells_base (layout, cw, reg);
  resin_arm64_writer_put_ldr_reg_reg_offset (cw, reg, base,
      layout->value_offset);
  resin_arm64_writer_put_eor_reg_reg_imm (cw, reg, reg, RESIN_EXEC_CTX_COOKIE);
}

static arm64_reg
resin_write_load_thread_cells_base (const ResinThreadCellLayout * layout,
                                  ResinArm64Writer * cw,
                                  arm64_reg reg)
{
#if defined (HAVE_WINDOWS)
  return ARM64_REG_X18;
#else
# if defined (G_OS_NONE)
  arm64_reg base;

  base = resin_write_load_thread_words_base (layout, cw, reg);
  if (layout->thread_pointer_bias == 0)
    return base;
  resin_arm64_writer_put_sub_reg_reg_imm (cw, reg, base,
      -layout->thread_pointer_bias);
# elif defined (HAVE_DARWIN)
  resin_arm64_writer_put_mrs (cw, reg, RESIN_ARM64_SYSREG_TPIDRRO_EL0);
  resin_arm64_writer_put_and_reg_reg_imm (cw, reg, reg, (guint64) -8);
# elif defined (HAVE_ANDROID)
  resin_arm64_writer_put_mrs (cw, reg, RESIN_ARM64_SYSREG_TPIDR_EL0);
  resin_arm64_writer_put_ldur_reg_reg_offset (cw, reg, reg,
      RESIN_STALKER_BIONIC_TLS_SLOT_OFFSET);
# else
  resin_arm64_writer_put_mrs (cw, reg, RESIN_ARM64_SYSREG_TPIDR_EL0);
  resin_arm64_writer_put_sub_reg_reg_imm (cw, reg, reg,
      -layout->thread_pointer_bias);
# endif
  return reg;
#endif
}

#if defined (RESIN_HAVE_THREAD_AGNOSTIC_CODE) && defined (G_OS_NONE)

static arm64_reg
resin_write_load_thread_words_base (const ResinThreadCellLayout * layout,
                                  ResinArm64Writer * cw,
                                  arm64_reg reg)
{
  arm64_reg base;
  guint i;

  switch (layout->anchor)
  {
    case RESIN_BAREBONE_THREAD_ANCHOR_ARM64_SYSTEM_REGISTER:
      resin_arm64_writer_put_mrs (cw, reg, layout->anchor_value);
      if (layout->anchor_clear_bits != 0)
      {
        resin_arm64_writer_put_and_reg_reg_imm (cw, reg, reg,
            ~layout->anchor_clear_bits);
      }
      base = reg;
      break;
    case RESIN_BAREBONE_THREAD_ANCHOR_ARM64_REGISTER:
      base = ARM64_REG_X18;
      break;
    default:
      resin_write_mov_reg_u64 (cw, reg,
          layout->anchor_value & ~layout->anchor_clear_bits);
      base = reg;
      break;
  }

  for (i = 0; i != layout->n_hops; i++)
  {
    const gint32 hop = layout->hops[i];

    if (hop < 0)
      resin_arm64_writer_put_ldur_reg_reg_offset (cw, reg, base, hop);
    else
      resin_arm64_writer_put_ldr_reg_reg_offset (cw, reg, base, hop);
    base = reg;
  }

  return base;
}

static void
resin_write_mov_reg_u64 (ResinArm64Writer * cw,
                       arm64_reg reg,
                       guint64 value)
{
  guint n_ones, shift, index;
  guint16 fill;
  gboolean first;

  n_ones = 0;
  for (shift = 0; shift != 64; shift += 16)
  {
    if (((value >> shift) & 0xffff) == 0xffff)
      n_ones++;
  }
  fill = (n_ones > 2) ? 0xffff : 0x0000;

  index = reg - ARM64_REG_X0;
  first = TRUE;
  for (shift = 0; shift != 64; shift += 16)
  {
    const guint16 chunk = (value >> shift) & 0xffff;
    const guint32 hw = (shift / 16) << 21;

    if (chunk == fill && !(first && shift == 48))
      continue;

    if (first)
    {
      if (fill == 0xffff)
      {
        resin_arm64_writer_put_instruction (cw, RESIN_ARM64_MOVN_IMM | hw |
            ((guint16) ~chunk << 5) | index);
      }
      else
      {
        resin_arm64_writer_put_instruction (cw, RESIN_ARM64_MOVZ_IMM | hw |
            (chunk << 5) | index);
      }
      first = FALSE;
    }
    else
    {
      resin_arm64_writer_put_movk_reg_imm (cw, reg, chunk, shift);
    }
  }
}

#endif

gboolean
_resin_stalker_generated_code_is_thread_agnostic (void)
{
  return _resin_stalker_exec_ctx_slot.has_layout;
}

gboolean
_resin_stalker_can_cache_generated_code (GError ** error)
{
#ifdef G_OS_NONE
  return _resin_exec_ctx_slot_check_layout (&_resin_stalker_exec_ctx_slot, error);
#else
  return TRUE;
#endif
}

ResinMemoryAccess
resin_stalker_iterator_get_memory_access (ResinStalkerIterator * self)
{
  return ((self->exec_block->flags & RESIN_EXEC_BLOCK_USES_EXCLUSIVE_ACCESS) != 0)
      ? RESIN_MEMORY_ACCESS_EXCLUSIVE
      : RESIN_MEMORY_ACCESS_OPEN;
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
  call->depth = ctx->depth;

  cpu_context->pc = GPOINTER_TO_SIZE (location);

  ctx->sink_process_impl (ctx->sink, &ev, cpu_context);
}

static void
resin_exec_ctx_emit_ret_event (ResinExecCtx * ctx,
                             gpointer location,
                             gpointer target,
                             ResinCpuContext * cpu_context)
{
  ResinEvent ev;
  ResinRetEvent * ret = &ev.ret;

  ev.type = RESIN_RET;

  ret->location = location;
  ret->target = target;
  ret->depth = ctx->depth;

  cpu_context->pc = GPOINTER_TO_SIZE (location);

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

  cpu_context->pc = GPOINTER_TO_SIZE (location);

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

  cpu_context->pc = GPOINTER_TO_SIZE (block->real_start);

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
  ResinArm64Writer * cw = gc->code_writer;
  ResinCalloutEntry * entry;
  ResinAddress entry_address;

  entry = resin_reserve_literal_pool_data (cw, sizeof (ResinCalloutEntry),
      &entry_address);
  entry->callout = callout;
  entry->uses_user_data = data != NULL &&
      data == block->store->key.user_data &&
      data_destroy == NULL;
  entry->data = entry->uses_user_data ? NULL : data;
  entry->data_destroy = data_destroy;
  entry->pc = gc->instruction->start;
  entry->next = block->last_callout;
  _resin_block_recorder_note_callout (&block->store->recorder, entry_address,
      entry);

  block->last_callout = entry;

  resin_exec_block_open_prolog (block, RESIN_PROLOG_FULL, gc, gc->code_writer);
  resin_write_load_ctx_from_prolog_frame (gc->code_writer, ARM64_REG_X1);
  resin_arm64_writer_put_call_address_with_arguments (gc->code_writer,
      RESIN_ADDRESS (resin_stalker_invoke_callout), 3,
      RESIN_ARG_ADDRESS, entry_address,
      RESIN_ARG_REGISTER, ARM64_REG_X1,
      RESIN_ARG_REGISTER, ARM64_REG_X20);
  resin_exec_block_close_prolog (block, gc, gc->code_writer);
}

static void
resin_write_load_ctx_from_prolog_frame (ResinArm64Writer * cw,
                                      arm64_reg reg)
{
  resin_arm64_writer_put_ldr_reg_reg_offset (cw, reg, ARM64_REG_X20,
      sizeof (ResinCpuContext) + PROLOG_SAVED_CTX_OFFSET);
}

static void
resin_stalker_invoke_callout (ResinCalloutEntry * entry,
                            ResinExecCtx * ctx,
                            ResinCpuContext * cpu_context)
{
  cpu_context->pc = GPOINTER_TO_SIZE (entry->pc);

  ctx->pending_calls++;
  entry->callout (cpu_context,
      entry->uses_user_data ? ctx->user_data : entry->data);
  ctx->pending_calls--;
}

gpointer
_resin_stalker_iterator_reserve_data (ResinStalkerIterator * self,
                                    gsize size)
{
  ResinArm64Writer * cw = self->generator_context->code_writer;
  guint8 * location;
  ResinAddress address;

  size = RESIN_ALIGN_SIZE (size, 8);
  if (self->data_size + size > RESIN_STALKER_INSTRUCTION_DATA_CAPACITY)
    return NULL;
  self->data_size += size;

  location = resin_reserve_literal_pool_data (cw, size, &address);
  memset (location, 0, size);

  return location;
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

  resin_generator_context_release_user_data_reg (gc, gc->code_writer);

  resin_arm64_relocator_skip_one (gc->relocator);

  branch_target.origin_ip = gc->instruction->end;
  branch_target.absolute_address = resin_strip_code_pointer ((gpointer) target);
  branch_target.reg = ARM64_REG_INVALID;

  resin_exec_block_write_jmp_transfer_code (block, &branch_target,
      RESIN_ENTRYGATE (jmp_imm), gc);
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

  resin_exec_block_write_chaining_return_code (block, gc, ARM64_REG_X30);
}

csh
resin_stalker_iterator_get_capstone (ResinStalkerIterator * self)
{
  return self->exec_block->store->writers.relocator.capstone;
}

/*
 * Note that as well as providing a ResinArm64Writer to the functions for writing
 * a prolog or epilog, we must also provide a parameter indicating whether it is
 * being written to the code (fast) or slow slabs. This is necessary since we
 * have a separate copy of these inline helpers in each slab to mitigate the
 * issue of AArch64 not being able to make immediate branches larger than a
 * 28-bit signed offset. Note that we cannot provide the GeneratorContext here
 * since not all places where such a prolog or epilog is written is provided
 * with one.
 */
static gsize
resin_scratch_spill_offset (arm64_reg reg)
{
  return G_STRUCT_OFFSET (ResinExecCtx, scratch_spill) +
      (reg - ARM64_REG_X0) * sizeof (guint64);
}

static void
resin_exec_ctx_write_spill_pair (ResinExecCtx * ctx,
                               ResinArm64Writer * cw,
                               arm64_reg reg_a,
                               arm64_reg reg_b)
{
  resin_exec_ctx_write_load_current_ctx (ctx, cw, ARM64_REG_X21);
  resin_arm64_writer_put_str_reg_reg_offset (cw, reg_a, ARM64_REG_X21,
      resin_scratch_spill_offset (reg_a));
  resin_arm64_writer_put_str_reg_reg_offset (cw, reg_b, ARM64_REG_X21,
      resin_scratch_spill_offset (reg_b));
  resin_arm64_writer_put_ldr_reg_reg_offset (cw, ARM64_REG_X21, ARM64_REG_X21,
      resin_scratch_shadow_offset (ARM64_REG_X21));
}

static void
resin_exec_ctx_write_restore_pair (ResinExecCtx * ctx,
                                 ResinArm64Writer * cw,
                                 arm64_reg reg_a,
                                 arm64_reg reg_b)
{
  resin_exec_ctx_write_load_current_ctx (ctx, cw, ARM64_REG_X21);
  resin_arm64_writer_put_ldr_reg_reg_offset (cw, reg_a, ARM64_REG_X21,
      resin_scratch_spill_offset (reg_a));
  resin_arm64_writer_put_ldr_reg_reg_offset (cw, reg_b, ARM64_REG_X21,
      resin_scratch_spill_offset (reg_b));
  resin_arm64_writer_put_ldr_reg_reg_offset (cw, ARM64_REG_X21, ARM64_REG_X21,
      resin_scratch_shadow_offset (ARM64_REG_X21));
}

static void
resin_exec_ctx_write_block_prefix (ResinExecCtx * ctx,
                                 ResinArm64Writer * cw)
{
  const ResinAddress ctx_loaded = cw->pc + RESIN_LOAD_CURRENT_CTX_SIZE;

  resin_exec_ctx_write_load_current_ctx (ctx, cw, ARM64_REG_X16);
  while (cw->pc != ctx_loaded)
    resin_arm64_writer_put_nop (cw);
  resin_arm64_writer_put_ldr_reg_reg_offset (cw, ARM64_REG_X17, ARM64_REG_X16,
      resin_scratch_spill_offset (ARM64_REG_X17));
  resin_arm64_writer_put_ldr_reg_reg_offset (cw, ARM64_REG_X16, ARM64_REG_X16,
      resin_scratch_spill_offset (ARM64_REG_X16));
}

static void
resin_exec_block_write_patch_point (ResinArm64Writer * cw)
{
  resin_arm64_writer_put_nop (cw);
}

static void
resin_exec_ctx_write_thunk_prolog (ResinExecCtx * ctx,
                                 ResinArm64Writer * cw)
{
  resin_arm64_writer_put_ldr_reg_address (cw, ARM64_REG_X21, RESIN_ADDRESS (ctx));
  resin_write_prolog_with_helper (ctx->thunk_prolog, cw);
}

static void
resin_exec_ctx_write_thunk_epilog (ResinExecCtx * ctx,
                                 ResinArm64Writer * cw)
{
  resin_write_epilog_with_helper (ctx->thunk_epilog, cw);
}

static void
resin_exec_ctx_write_thunk_jmp_to_block (ResinExecCtx * ctx,
                                       ResinArm64Writer * cw,
                                       gpointer block_start)
{
  resin_arm64_writer_put_ldr_reg_address (cw, ARM64_REG_X21, RESIN_ADDRESS (ctx));
  resin_arm64_writer_put_str_reg_reg_offset (cw, ARM64_REG_X16, ARM64_REG_X21,
      resin_scratch_spill_offset (ARM64_REG_X16));
  resin_arm64_writer_put_str_reg_reg_offset (cw, ARM64_REG_X17, ARM64_REG_X21,
      resin_scratch_spill_offset (ARM64_REG_X17));
  resin_arm64_writer_put_ldr_reg_reg_offset (cw, ARM64_REG_X21, ARM64_REG_X21,
      resin_scratch_shadow_offset (ARM64_REG_X21));

  resin_arm64_writer_put_ldr_reg_address (cw, ARM64_REG_X17,
      RESIN_ADDRESS (block_start));
  resin_arm64_writer_put_br_reg_no_auth (cw, ARM64_REG_X17);
}

static void
resin_exec_ctx_write_prolog (ResinExecCtx * ctx,
                           ResinPrologType type,
                           ResinArm64Writer * cw)
{
  resin_exec_ctx_write_load_current_ctx (ctx, cw, ARM64_REG_X21);
  resin_code_store_write_prolog_with_loaded_ctx (ctx->store, type, cw);
}

gsize
_resin_exec_ctx_put_helper (ResinExecCtx * ctx,
                          guint helper,
                          ResinCodeSlab * code_slab,
                          gpointer code)
{
  static const ResinExecHelperWriteFunc writers[RESIN_STALKER_N_HELPERS] = {
    resin_write_minimal_prolog_helper,
    resin_write_minimal_epilog_helper,
    resin_write_full_prolog_helper,
    resin_write_full_epilog_helper,
    resin_exec_ctx_write_invalidator,
  };
  ResinArm64Writer * cw = &ctx->store->writers.code_writer;

  resin_reset_code_writer (cw, code, code_slab->slab.writable_delta,
      code_slab->pool);

  writers[helper] (ctx, cw);

  resin_arm64_writer_flush (cw);
  resin_sync_literal_pool (cw, code_slab->pool);

  return resin_arm64_writer_offset (cw);
}

static void
resin_write_minimal_prolog_helper (ResinExecCtx * ctx,
                                 ResinArm64Writer * cw)
{
  resin_write_prolog_helper (RESIN_PROLOG_MINIMAL, cw);
}

static void
resin_write_minimal_epilog_helper (ResinExecCtx * ctx,
                                 ResinArm64Writer * cw)
{
  resin_write_epilog_helper (RESIN_PROLOG_MINIMAL, cw);
}

static void
resin_write_full_prolog_helper (ResinExecCtx * ctx,
                              ResinArm64Writer * cw)
{
  resin_write_prolog_helper (RESIN_PROLOG_FULL, cw);
}

static void
resin_write_full_epilog_helper (ResinExecCtx * ctx,
                              ResinArm64Writer * cw)
{
  resin_write_epilog_helper (RESIN_PROLOG_FULL, cw);
}

static void
resin_write_prolog_helper (ResinPrologType type,
                         ResinArm64Writer * cw)
{
  gint i;

  resin_arm64_writer_put_sub_reg_reg_imm (cw, ARM64_REG_SP, ARM64_REG_SP,
      sizeof (ResinCpuContext));
  resin_arm64_writer_put_mov_reg_reg (cw, ARM64_REG_X19, ARM64_REG_SP);

#ifndef G_OS_NONE
  for (i = 0; i != 32; i += 2)
  {
    resin_arm64_writer_put_stp_reg_reg_reg_offset (cw,
        ARM64_REG_Q0 + i, ARM64_REG_Q1 + i,
        ARM64_REG_X19,
        G_STRUCT_OFFSET (ResinCpuContext, v) + i * sizeof (ResinArm64VectorReg),
        RESIN_INDEX_SIGNED_OFFSET);
  }
#endif

  resin_arm64_writer_put_str_reg_reg_offset (cw, ARM64_REG_FP, ARM64_REG_X19,
      G_STRUCT_OFFSET (ResinCpuContext, fp));

  for (i = 0; i != 18; i += 2)
  {
    resin_arm64_writer_put_stp_reg_reg_reg_offset (cw,
        ARM64_REG_X0 + i, ARM64_REG_X0 + i + 1,
        ARM64_REG_X19, G_STRUCT_OFFSET (ResinCpuContext, x[i]),
        RESIN_INDEX_SIGNED_OFFSET);
  }

  if (type == RESIN_PROLOG_FULL)
  {
    for (i = ARM64_REG_X21; i <= ARM64_REG_X28; i += 2)
    {
      resin_arm64_writer_put_stp_reg_reg_reg_offset (cw,
          i, i + 1,
          ARM64_REG_X19, G_STRUCT_OFFSET (ResinCpuContext, x[i - ARM64_REG_X0]),
          RESIN_INDEX_SIGNED_OFFSET);
    }
  }

  resin_arm64_writer_put_str_reg_reg_offset (cw, ARM64_REG_X18, ARM64_REG_X19,
      G_STRUCT_OFFSET (ResinCpuContext, x[18]));

  resin_arm64_writer_put_mov_reg_nzcv (cw, ARM64_REG_X0);
  resin_arm64_writer_put_str_reg_reg_offset (cw, ARM64_REG_X0, ARM64_REG_X19,
      G_STRUCT_OFFSET (ResinCpuContext, nzcv));

  resin_arm64_writer_put_str_reg_reg_offset (cw, ARM64_REG_XZR, ARM64_REG_X19,
      G_STRUCT_OFFSET (ResinCpuContext, pc));

  resin_arm64_writer_put_ldr_reg_reg_offset (cw, ARM64_REG_X0, ARM64_REG_SP,
      sizeof (ResinCpuContext) + PROLOG_SAVED_SP_OFFSET);
  resin_arm64_writer_put_str_reg_reg_offset (cw, ARM64_REG_X0, ARM64_REG_X19,
      G_STRUCT_OFFSET (ResinCpuContext, sp));

  resin_arm64_writer_put_ldr_reg_reg_offset (cw, ARM64_REG_X0, ARM64_REG_SP,
      sizeof (ResinCpuContext) + PROLOG_SAVED_LR_OFFSET);
  resin_arm64_writer_put_str_reg_reg_offset (cw, ARM64_REG_X0, ARM64_REG_X19,
      G_STRUCT_OFFSET (ResinCpuContext, lr));

  resin_arm64_writer_put_ldr_reg_reg_offset (cw, ARM64_REG_X0, ARM64_REG_SP,
      sizeof (ResinCpuContext) + PROLOG_SAVED_X19_OFFSET);
  resin_arm64_writer_put_str_reg_reg_offset (cw, ARM64_REG_X0, ARM64_REG_X19,
      G_STRUCT_OFFSET (ResinCpuContext, x[19]));
  resin_arm64_writer_put_ldr_reg_reg_offset (cw, ARM64_REG_X0, ARM64_REG_SP,
      sizeof (ResinCpuContext) + PROLOG_SAVED_X20_OFFSET);
  resin_arm64_writer_put_str_reg_reg_offset (cw, ARM64_REG_X0, ARM64_REG_X19,
      G_STRUCT_OFFSET (ResinCpuContext, x[20]));

  resin_arm64_writer_put_mov_reg_reg (cw, ARM64_REG_X20, ARM64_REG_X19);

  resin_arm64_writer_put_br_reg_no_auth (cw, ARM64_REG_LR);
}

static void
resin_write_epilog_helper (ResinPrologType type,
                         ResinArm64Writer * cw)
{
  gint i;

  resin_arm64_writer_put_mov_reg_reg (cw, ARM64_REG_X19, ARM64_REG_LR);

#ifndef G_OS_NONE
  for (i = 0; i != 32; i += 2)
  {
    resin_arm64_writer_put_ldp_reg_reg_reg_offset (cw,
        ARM64_REG_Q0 + i, ARM64_REG_Q1 + i,
        ARM64_REG_X20,
        G_STRUCT_OFFSET (ResinCpuContext, v) + i * sizeof (ResinArm64VectorReg),
        RESIN_INDEX_SIGNED_OFFSET);
  }
#endif

  resin_arm64_writer_put_ldr_reg_reg_offset (cw, ARM64_REG_FP, ARM64_REG_X20,
      G_STRUCT_OFFSET (ResinCpuContext, fp));
  resin_arm64_writer_put_ldr_reg_reg_offset (cw, ARM64_REG_LR, ARM64_REG_X20,
      G_STRUCT_OFFSET (ResinCpuContext, lr));

  resin_arm64_writer_put_ldr_reg_reg_offset (cw, ARM64_REG_X1, ARM64_REG_X20,
      G_STRUCT_OFFSET (ResinCpuContext, nzcv));
  resin_arm64_writer_put_mov_nzcv_reg (cw, ARM64_REG_X1);

  for (i = 0; i != 18; i += 2)
  {
    resin_arm64_writer_put_ldp_reg_reg_reg_offset (cw,
        ARM64_REG_X0 + i, ARM64_REG_X0 + i + 1,
        ARM64_REG_X20, G_STRUCT_OFFSET (ResinCpuContext, x[i]),
        RESIN_INDEX_SIGNED_OFFSET);
  }

  resin_arm64_writer_put_ldr_reg_reg_offset (cw, ARM64_REG_X18, ARM64_REG_X20,
      G_STRUCT_OFFSET (ResinCpuContext, x[18]));

  if (type == RESIN_PROLOG_FULL)
  {
    resin_write_load_ctx_from_prolog_frame (cw, ARM64_REG_X21);
    for (i = ARM64_REG_X21; i <= ARM64_REG_X28; i += 2)
    {
      resin_arm64_writer_put_ldp_reg_reg_reg_offset (cw,
          ARM64_REG_X22, ARM64_REG_X23,
          ARM64_REG_X20, G_STRUCT_OFFSET (ResinCpuContext, x[i - ARM64_REG_X0]),
          RESIN_INDEX_SIGNED_OFFSET);
      resin_arm64_writer_put_stp_reg_reg_reg_offset (cw,
          ARM64_REG_X22, ARM64_REG_X23,
          ARM64_REG_X21, resin_scratch_shadow_offset (i),
          RESIN_INDEX_SIGNED_OFFSET);
    }

    for (i = ARM64_REG_X21; i <= ARM64_REG_X28; i += 2)
    {
      resin_arm64_writer_put_ldp_reg_reg_reg_offset (cw,
          i, i + 1,
          ARM64_REG_X20, G_STRUCT_OFFSET (ResinCpuContext, x[i - ARM64_REG_X0]),
          RESIN_INDEX_SIGNED_OFFSET);
    }
  }

  resin_arm64_writer_put_add_reg_reg_imm (cw, ARM64_REG_SP, ARM64_REG_X20,
      sizeof (ResinCpuContext));

  resin_arm64_writer_put_br_reg_no_auth (cw, ARM64_REG_X19);
}

static void
resin_exec_ctx_write_invalidator (ResinExecCtx * ctx,
                                ResinArm64Writer * cw)
{
  resin_write_far_entry (cw);

  resin_exec_ctx_write_spill_pair (ctx, cw, ARM64_REG_X16, ARM64_REG_X17);
  resin_arm64_writer_put_mov_reg_reg (cw, ARM64_REG_X17, ARM64_REG_X22);
  resin_exec_ctx_write_load_current_ctx (ctx, cw, ARM64_REG_X22);
  resin_arm64_writer_put_ldr_reg_reg_offset (cw, ARM64_REG_X22, ARM64_REG_X22,
      resin_scratch_shadow_offset (ARM64_REG_X22));

  resin_exec_ctx_write_prolog (ctx, RESIN_PROLOG_MINIMAL, cw);

  resin_write_load_ctx_from_prolog_frame (cw, ARM64_REG_X0);
  resin_arm64_writer_put_call_address_with_arguments (cw,
      RESIN_ADDRESS (resin_exec_ctx_recompile_and_switch_block), 2,
      RESIN_ARG_REGISTER, ARM64_REG_X0,
      RESIN_ARG_REGISTER, ARM64_REG_X17);

  resin_code_store_write_epilog_loading_resume_at (ctx->store,
      RESIN_PROLOG_MINIMAL, FALSE, cw);
  resin_arm64_writer_put_br_reg_no_auth (cw, ARM64_REG_X17);
}

static void
resin_write_far_entry (ResinArm64Writer * cw)
{
  gconstpointer gate = cw->code + 1;

  resin_arm64_writer_put_ldr_reg_reg_offset (cw, ARM64_REG_X21, ARM64_REG_X22,
      G_STRUCT_OFFSET (ResinExecBlock, far_target));
  resin_arm64_writer_put_cbz_reg_label (cw, ARM64_REG_X21, gate);
  resin_arm64_writer_put_br_reg_no_auth (cw, ARM64_REG_X21);
  resin_arm64_writer_put_label (cw, gate);
}

gsize
_resin_exec_ctx_put_far_link_stub (ResinExecCtx * ctx,
                                 ResinCodeSlab * code_slab,
                                 gpointer code,
                                 gpointer target)
{
  ResinArm64Writer * cw = &ctx->store->writers.code_writer;

  resin_reset_code_writer (cw, code, code_slab->slab.writable_delta,
      code_slab->pool);
  resin_exec_ctx_write_jmp_to_block_start (ctx, target);
  resin_arm64_writer_flush (cw);
  resin_sync_literal_pool (cw, code_slab->pool);

  return resin_arm64_writer_offset (cw);
}

static void
resin_exec_ctx_write_jmp_to_block_start (ResinExecCtx * ctx,
                                       gpointer block_start)
{
  ResinArm64Writer * cw = &ctx->store->writers.code_writer;
  const ResinAddress address = RESIN_ADDRESS (block_start);
  const ResinAddress body_address = address + RESIN_RESTORATION_PROLOG_SIZE;

  if (resin_arm64_writer_can_branch_directly_between (cw, cw->pc, body_address))
  {
    resin_arm64_writer_put_b_imm (cw, body_address);
  }
  else
  {
    resin_exec_ctx_write_spill_pair (ctx, cw, ARM64_REG_X16, ARM64_REG_X17);
    resin_arm64_writer_put_ldr_reg_address (cw, ARM64_REG_X17, address);
    resin_arm64_writer_put_br_reg_no_auth (cw, ARM64_REG_X17);
  }
}

static gboolean
resin_exec_ctx_publish_excluded_call_target (ResinExecCtx * ctx,
                                           gpointer target)
{
  ResinIcEntry * entry;

  if (!resin_exec_ctx_uses_branch_targets (ctx))
    return FALSE;

  entry = _resin_code_store_obtain_excluded_call_target (ctx->store, target);
  if (entry == NULL)
    return FALSE;

  return _resin_code_store_publish_branch_target (ctx->store, ctx->call_targets,
      entry);
}

void
_resin_code_store_writers_init (ResinCodeStoreWriters * self,
                              ResinStalker * stalker,
                              const ResinCodeStoreKey * key)
{
  resin_arm64_writer_init (&self->code_writer, NULL);
  self->code_writer.call_addressing = RESIN_ARM64_ADDRESSING_ABSOLUTE;
  resin_arm64_writer_init (&self->slow_writer, NULL);
  self->slow_writer.call_addressing = RESIN_ARM64_ADDRESSING_ABSOLUTE;
  resin_arm64_relocator_init (&self->relocator, NULL, &self->code_writer);
}

void
_resin_code_store_writers_clear (ResinCodeStoreWriters * self)
{
  resin_arm64_relocator_clear (&self->relocator);
  resin_arm64_writer_clear (&self->slow_writer);
  resin_arm64_writer_clear (&self->code_writer);
}

ResinCpuFeatures
_resin_stalker_query_code_features (ResinStalker * self)
{
  return self->cpu_features & RESIN_CPU_PTRAUTH;
}

ResinAddress
_resin_stalker_get_recompile_impl (void)
{
  return RESIN_ADDRESS (resin_exec_ctx_recompile_and_switch_block);
}

void
_resin_code_store_writers_init_logs (ResinCodeStoreWriters * self)
{
  resin_metal_array_init (&self->code_references, sizeof (ResinArm64Reference));
  resin_metal_array_init (&self->slow_references, sizeof (ResinArm64Reference));
  resin_metal_array_init (&self->pending_references,
      sizeof (ResinArm64Reference));
}

void
_resin_code_store_writers_clear_logs (ResinCodeStoreWriters * self)
{
  resin_metal_array_free (&self->pending_references);
  resin_metal_array_free (&self->slow_references);
  resin_metal_array_free (&self->code_references);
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
  resin_cache_image_write_far_link_stub (recipe, templates);
  resin_cache_image_write_late_link_stub (recipe, templates);
}

static void
resin_cache_image_write_helpers (const ResinCacheRecipe * recipe,
                               ResinCacheImageTemplates * templates)
{
  ResinMetalArray * code = &templates->helpers_code;
  ResinMetalArray references;
  ResinArm64Writer cw;

  resin_metal_array_init (&references, sizeof (ResinArm64Reference));

  resin_metal_array_ensure_capacity (code, 2 * RESIN_CACHE_IMAGE_PAGE_SIZE);
  memset (code->data, 0, 2 * RESIN_CACHE_IMAGE_PAGE_SIZE);
  resin_arm64_writer_init (&cw, code->data);
  cw.pc = 0;
  cw.call_addressing = RESIN_ARM64_ADDRESSING_ABSOLUTE;
  cw.literal_pool = (guint8 *) code->data + RESIN_CACHE_IMAGE_PAGE_SIZE;
  cw.literal_pool_pc = RESIN_CACHE_IMAGE_PAGE_SIZE;
  cw.reference_log = &references;

  templates->helpers[RESIN_HELPER_PROLOG_MINIMAL] = resin_arm64_writer_offset (&cw);
  resin_write_prolog_helper (RESIN_PROLOG_MINIMAL, &cw);

  templates->helpers[RESIN_HELPER_EPILOG_MINIMAL] = resin_arm64_writer_offset (&cw);
  resin_write_epilog_helper (RESIN_PROLOG_MINIMAL, &cw);

  templates->helpers[RESIN_HELPER_PROLOG_FULL] = resin_arm64_writer_offset (&cw);
  resin_write_prolog_helper (RESIN_PROLOG_FULL, &cw);

  templates->helpers[RESIN_HELPER_EPILOG_FULL] = resin_arm64_writer_offset (&cw);
  resin_write_epilog_helper (RESIN_PROLOG_FULL, &cw);

  templates->helpers[RESIN_HELPER_INVALIDATOR] = resin_arm64_writer_offset (&cw);
  resin_cache_image_write_invalidator (recipe, templates, &cw);
  templates->helpers_literals = RESIN_CACHE_IMAGE_PAGE_SIZE;
  resin_arm64_writer_flush (&cw);

  code->length = (guint8 *) cw.literal_pool - (guint8 *) code->data;

  resin_append_code_references (&templates->helper_references, &references, 0);

  cw.reference_log = NULL;
  resin_arm64_writer_clear (&cw);
  resin_metal_array_free (&references);
}

static void
resin_cache_image_write_invalidator (const ResinCacheRecipe * recipe,
                                   const ResinCacheImageTemplates * templates,
                                   ResinArm64Writer * cw)
{
  const ResinThreadCellLayout * layout =
      &recipe->exec_ctx_cells[RESIN_EXEC_CTX_CELL];

  resin_write_far_entry (cw);

  resin_write_load_ctx_from_slot (layout, cw, ARM64_REG_X21);
  resin_arm64_writer_put_str_reg_reg_offset (cw, ARM64_REG_X16, ARM64_REG_X21,
      resin_scratch_spill_offset (ARM64_REG_X16));
  resin_arm64_writer_put_str_reg_reg_offset (cw, ARM64_REG_X17, ARM64_REG_X21,
      resin_scratch_spill_offset (ARM64_REG_X17));
  resin_arm64_writer_put_ldr_reg_reg_offset (cw, ARM64_REG_X21, ARM64_REG_X21,
      resin_scratch_shadow_offset (ARM64_REG_X21));

  resin_arm64_writer_put_mov_reg_reg (cw, ARM64_REG_X17, ARM64_REG_X22);
  resin_write_load_ctx_from_slot (layout, cw, ARM64_REG_X22);
  resin_arm64_writer_put_ldr_reg_reg_offset (cw, ARM64_REG_X22, ARM64_REG_X22,
      resin_scratch_shadow_offset (ARM64_REG_X22));

  resin_write_load_ctx_from_slot (layout, cw, ARM64_REG_X21);
  resin_write_prolog_with_helper (
      GSIZE_TO_POINTER (templates->helpers[RESIN_HELPER_PROLOG_MINIMAL]), cw);

  resin_write_load_ctx_from_prolog_frame (cw, ARM64_REG_X0);
  resin_arm64_writer_put_call_address_with_arguments (cw,
      _resin_stalker_get_recompile_impl (), 2,
      RESIN_ARG_REGISTER, ARM64_REG_X0,
      RESIN_ARG_REGISTER, ARM64_REG_X17);

  resin_write_pop_prolog_frame (
      GSIZE_TO_POINTER (templates->helpers[RESIN_HELPER_EPILOG_MINIMAL]), cw);
  resin_arm64_writer_put_ldr_reg_reg_offset (cw, ARM64_REG_X17, ARM64_REG_X21,
      G_STRUCT_OFFSET (ResinExecCtx, resume_at));
  resin_write_restore_prolog_scratch_regs (cw);
  resin_arm64_writer_put_br_reg_no_auth (cw, ARM64_REG_X17);
}

static void
resin_cache_image_write_far_link_stub (const ResinCacheRecipe * recipe,
                                     ResinCacheImageTemplates * templates)
{
  const ResinThreadCellLayout * layout =
      &recipe->exec_ctx_cells[RESIN_EXEC_CTX_CELL];
  ResinCacheImageStubTemplates * stubs = &templates->stubs;
  ResinArm64Writer cw;

  resin_arm64_writer_init (&cw, stubs->far_link_stub);
  cw.pc = 0;

  resin_write_load_ctx_from_slot (layout, &cw, ARM64_REG_X21);
  resin_arm64_writer_put_str_reg_reg_offset (&cw, ARM64_REG_X16, ARM64_REG_X21,
      resin_scratch_spill_offset (ARM64_REG_X16));
  resin_arm64_writer_put_str_reg_reg_offset (&cw, ARM64_REG_X17, ARM64_REG_X21,
      resin_scratch_spill_offset (ARM64_REG_X17));
  resin_arm64_writer_put_ldr_reg_reg_offset (&cw, ARM64_REG_X21, ARM64_REG_X21,
      resin_scratch_shadow_offset (ARM64_REG_X21));
  stubs->far_link_stub_reference = resin_arm64_writer_offset (&cw);
  resin_arm64_writer_put_instruction (&cw, RESIN_ADRP_X17);
  resin_arm64_writer_put_instruction (&cw, RESIN_LDR_X17_X17_OFFSET);
  resin_arm64_writer_put_ldr_reg_reg_offset (&cw, ARM64_REG_X17, ARM64_REG_X17,
      0);
  resin_arm64_writer_put_br_reg_no_auth (&cw, ARM64_REG_X17);
  resin_arm64_writer_flush (&cw);

  templates->far_link_stub_size =
      RESIN_ALIGN_SIZE (resin_arm64_writer_offset (&cw), RESIN_CACHE_SLOT_SIZE);

  resin_arm64_writer_clear (&cw);
}

static void
resin_cache_image_write_late_link_stub (const ResinCacheRecipe * recipe,
                                      ResinCacheImageTemplates * templates)
{
  const ResinThreadCellLayout * layout =
      &recipe->exec_ctx_cells[RESIN_EXEC_CTX_CELL];
  ResinCacheImageStubTemplates * stubs = &templates->stubs;
  ResinArm64Writer cw;
  gconstpointer unresolved;

  resin_arm64_writer_init (&cw, stubs->late_link_stub);
  cw.pc = 0;
  unresolved = cw.code + 1;

  resin_write_load_ctx_from_slot (layout, &cw, ARM64_REG_X21);
  resin_arm64_writer_put_str_reg_reg_offset (&cw, ARM64_REG_X16, ARM64_REG_X21,
      resin_scratch_spill_offset (ARM64_REG_X16));
  stubs->late_link_stub_cell_load = resin_arm64_writer_offset (&cw);
  resin_arm64_writer_put_instruction (&cw, RESIN_LDR_X16_LITERAL);
  resin_arm64_writer_put_cbz_reg_label (&cw, ARM64_REG_X16, unresolved);
  resin_arm64_writer_put_str_reg_reg_offset (&cw, ARM64_REG_X17, ARM64_REG_X21,
      resin_scratch_spill_offset (ARM64_REG_X17));
  resin_arm64_writer_put_ldr_reg_reg_offset (&cw, ARM64_REG_X21, ARM64_REG_X21,
      resin_scratch_shadow_offset (ARM64_REG_X21));
  resin_arm64_writer_put_br_reg_no_auth (&cw, ARM64_REG_X16);

  resin_arm64_writer_put_label (&cw, unresolved);
  resin_arm64_writer_put_ldr_reg_reg_offset (&cw, ARM64_REG_X16, ARM64_REG_X21,
      resin_scratch_spill_offset (ARM64_REG_X16));
  resin_arm64_writer_put_ldr_reg_reg_offset (&cw, ARM64_REG_X21, ARM64_REG_X21,
      resin_scratch_shadow_offset (ARM64_REG_X21));
  stubs->late_link_stub_miss = resin_arm64_writer_offset (&cw);
  resin_arm64_writer_put_instruction (&cw, RESIN_B_IMM);
  resin_arm64_writer_flush (&cw);

  templates->late_link_stub_size = resin_arm64_writer_offset (&cw);

  resin_arm64_writer_clear (&cw);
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
  guint32 jump;

  memcpy (code, stubs->late_link_stub, self->late_link_stub_size);

  _resin_stalker_apply_fixup_form (RESIN_ARM64_FIXUP_FORM_INSN,
      code + stubs->late_link_stub_cell_load,
      pc + stubs->late_link_stub_cell_load, cell);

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

  _resin_stalker_apply_fixup_form (RESIN_ARM64_FIXUP_FORM_INSN,
      code + reference, pc + reference, literal);
  _resin_stalker_apply_fixup_form (RESIN_ARM64_FIXUP_FORM_PAGE_OFFSET,
      code + reference + sizeof (guint32), pc + reference + sizeof (guint32),
      literal);
}

gboolean
_resin_cache_image_put_trampoline (const ResinCacheImageTemplates * self,
                                 guint8 * code,
                                 ResinAddress pc,
                                 ResinAddress literal,
                                 ResinAddress helpers,
                                 ResinExecBlockFlags mode)
{
  guint32 insns[2];
  gboolean encoded;

  insns[0] = GUINT32_TO_LE (RESIN_LDR_X22_LITERAL);
  insns[1] = GUINT32_TO_LE (RESIN_B_IMM);
  encoded = _resin_stalker_apply_fixup_form (RESIN_ARM64_FIXUP_FORM_INSN,
        (guint8 *) &insns[0], pc, literal) &&
      _resin_stalker_apply_fixup_form (RESIN_ARM64_FIXUP_FORM_INSN,
        (guint8 *) &insns[1], pc + sizeof (guint32),
        helpers + self->helpers[RESIN_HELPER_INVALIDATOR]);

  memcpy (code, insns, sizeof (insns));

  return encoded;
}

gpointer
_resin_stalker_resolve_indirect_jump (gconstpointer code)
{
  return resin_arm64_reader_try_get_indirect_jump_target (code);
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
  mark->code_literals =
      _resin_arm64_writer_count_pending_literals (&writers->code_writer);
  mark->slow_literals =
      _resin_arm64_writer_count_pending_literals (&writers->slow_writer);
}

void
_resin_code_store_collect_references_since (ResinCodeStore * self,
                                          const ResinCodeReferenceMark * mark,
                                          ResinMetalArray * references)
{
  ResinCodeStoreWriters * writers = &self->writers;
  ResinMetalArray * pending = &writers->pending_references;

  resin_metal_array_remove_all (pending);
  _resin_arm64_writer_log_pending_literals (&writers->code_writer,
      mark->code_literals, pending);
  _resin_arm64_writer_log_pending_literals (&writers->slow_writer,
      mark->slow_literals, pending);

  resin_append_code_references (references, &writers->code_references,
      mark->code_references);
  resin_append_code_references (references, &writers->slow_references,
      mark->slow_references);
  resin_append_code_references (references, pending, 0);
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
    const ResinArm64Reference * entry = resin_metal_array_element_at (log, i);
    ResinCodeReference * reference = resin_metal_array_append (references);

    switch (entry->kind)
    {
      case RESIN_ARM64_REFERENCE_ADDRESS_LITERAL:
        reference->kind = RESIN_CODE_REFERENCE_ADDRESS;
        reference->form = RESIN_CACHED_FIXUP_FORM_SLOT;
        break;
      case RESIN_ARM64_REFERENCE_INTEGER_LITERAL:
        reference->kind = RESIN_CODE_REFERENCE_INTEGER;
        reference->form = RESIN_CACHED_FIXUP_FORM_SLOT;
        break;
      case RESIN_ARM64_REFERENCE_PC_RELATIVE:
        reference->kind = RESIN_CODE_REFERENCE_PC_RELATIVE;
        reference->form = RESIN_ARM64_FIXUP_FORM_INSN;
        break;
    }
    reference->field = entry->pc;
    reference->target = entry->target;
  }
}

void
_resin_code_store_log_address (ResinCodeStore * self,
                             ResinAddress field,
                             ResinAddress target)
{
  ResinArm64Reference * reference;

  reference = resin_metal_array_append (&self->writers.code_references);
  reference->kind = RESIN_ARM64_REFERENCE_ADDRESS_LITERAL;
  reference->pc = field;
  reference->target = target;
}

static void
resin_code_store_write_prolog_with_loaded_ctx (ResinCodeStore * store,
                                             ResinPrologType type,
                                             ResinArm64Writer * cw)
{
  gpointer helper;

  helper = (type == RESIN_PROLOG_MINIMAL)
      ? store->helpers[RESIN_HELPER_PROLOG_MINIMAL]
      : store->helpers[RESIN_HELPER_PROLOG_FULL];

  resin_write_prolog_with_helper (helper, cw);
}

static void
resin_write_prolog_with_helper (gpointer helper,
                              ResinArm64Writer * cw)
{
  resin_arm64_writer_put_mov_reg_reg (cw, ARM64_REG_X22, ARM64_REG_SP);
  resin_arm64_writer_put_str_reg_reg_offset (cw, ARM64_REG_X22, ARM64_REG_X21,
      G_STRUCT_OFFSET (ResinExecCtx, prolog_sp));
  resin_arm64_writer_put_ldr_reg_reg_offset (cw, ARM64_REG_X22, ARM64_REG_X21,
      G_STRUCT_OFFSET (ResinExecCtx, stack_top));
  resin_arm64_writer_put_mov_reg_reg (cw, ARM64_REG_SP, ARM64_REG_X22);

  resin_arm64_writer_put_ldr_reg_reg_offset (cw, ARM64_REG_X22, ARM64_REG_X21,
      G_STRUCT_OFFSET (ResinExecCtx, prolog_sp));
  resin_arm64_writer_put_stp_reg_reg_reg_offset (cw, ARM64_REG_X22,
      ARM64_REG_X21, ARM64_REG_SP, -16, RESIN_INDEX_PRE_ADJUST);
  resin_arm64_writer_put_stp_reg_reg_reg_offset (cw, ARM64_REG_LR,
      ARM64_REG_XZR, ARM64_REG_SP, -16, RESIN_INDEX_PRE_ADJUST);
  resin_arm64_writer_put_stp_reg_reg_reg_offset (cw, ARM64_REG_X19,
      ARM64_REG_X20, ARM64_REG_SP, -16, RESIN_INDEX_PRE_ADJUST);

  resin_write_restore_prolog_scratch_regs (cw);

  resin_arm64_writer_put_bl_imm (cw, RESIN_ADDRESS (helper));
}

static void
resin_code_store_write_epilog (ResinCodeStore * store,
                             ResinPrologType type,
                             ResinArm64Writer * cw)
{
  gpointer helper;

  helper = (type == RESIN_PROLOG_MINIMAL)
      ? store->helpers[RESIN_HELPER_EPILOG_MINIMAL]
      : store->helpers[RESIN_HELPER_EPILOG_FULL];

  resin_write_epilog_with_helper (helper, cw);
}

static void
resin_write_epilog_with_helper (gpointer helper,
                              ResinArm64Writer * cw)
{
  resin_write_pop_prolog_frame (helper, cw);
  resin_write_restore_prolog_scratch_regs (cw);
}

static void
resin_code_store_write_epilog_loading_resume_at (ResinCodeStore * store,
                                               ResinPrologType type,
                                               gboolean spill_x16_x17,
                                               ResinArm64Writer * cw)
{
  gpointer helper;

  helper = (type == RESIN_PROLOG_MINIMAL)
      ? store->helpers[RESIN_HELPER_EPILOG_MINIMAL]
      : store->helpers[RESIN_HELPER_EPILOG_FULL];

  resin_write_pop_prolog_frame (helper, cw);

  if (spill_x16_x17)
  {
    resin_arm64_writer_put_str_reg_reg_offset (cw, ARM64_REG_X16, ARM64_REG_X21,
        resin_scratch_spill_offset (ARM64_REG_X16));
    resin_arm64_writer_put_str_reg_reg_offset (cw, ARM64_REG_X17, ARM64_REG_X21,
        resin_scratch_spill_offset (ARM64_REG_X17));
  }

  resin_arm64_writer_put_ldr_reg_reg_offset (cw, ARM64_REG_X17, ARM64_REG_X21,
      G_STRUCT_OFFSET (ResinExecCtx, resume_at));

  resin_write_restore_prolog_scratch_regs (cw);
}

static void
resin_write_pop_prolog_frame (gpointer epilog_helper,
                            ResinArm64Writer * cw)
{
  resin_arm64_writer_put_bl_imm (cw, RESIN_ADDRESS (epilog_helper));
  resin_arm64_writer_put_ldp_reg_reg_reg_offset (cw, ARM64_REG_X19,
      ARM64_REG_X20, ARM64_REG_SP, 2 * 16, RESIN_INDEX_POST_ADJUST);
  resin_arm64_writer_put_ldp_reg_reg_reg_offset (cw, ARM64_REG_X22,
      ARM64_REG_X21, ARM64_REG_SP, 16, RESIN_INDEX_POST_ADJUST);
  resin_arm64_writer_put_mov_reg_reg (cw, ARM64_REG_SP, ARM64_REG_X22);
}

static void
resin_write_restore_prolog_scratch_regs (ResinArm64Writer * cw)
{
  resin_arm64_writer_put_ldr_reg_reg_offset (cw, ARM64_REG_X22, ARM64_REG_X21,
      resin_scratch_shadow_offset (ARM64_REG_X22));
  resin_arm64_writer_put_ldr_reg_reg_offset (cw, ARM64_REG_X21, ARM64_REG_X21,
      resin_scratch_shadow_offset (ARM64_REG_X21));
}

guint32
_resin_stalker_encode_jump (ResinAddress field,
                          ResinAddress target)
{
  if (target == 0)
    return GUINT32_TO_LE (RESIN_NOP);

  return GUINT32_TO_LE (RESIN_B_IMM |
      ((((gint64) target - (gint64) field) / 4) & RESIN_INT26_MASK));
}

gboolean
_resin_stalker_can_jump (ResinAddress field,
                       ResinAddress target)
{
  return RESIN_IS_WITHIN_INT28_RANGE ((gint64) target - (gint64) field);
}

ResinAddress
_resin_stalker_decode_jump (guint32 value,
                          ResinAddress field)
{
  gint32 imm = (gint32) (GUINT32_FROM_LE (value) << 6) >> 6;

  return field + ((gint64) imm * 4);
}

void
_resin_exec_block_write_trampoline (ResinExecBlock * block)
{
  ResinArm64Writer * cw = &block->store->writers.code_writer;

  resin_reset_code_writer (cw, _resin_exec_block_get_trampoline (block),
      block->code_slab->slab.writable_delta, block->code_slab->pool);
  resin_arm64_writer_put_ldr_reg_address (cw, ARM64_REG_X22, RESIN_ADDRESS (block));
  resin_arm64_writer_put_b_imm (cw,
      RESIN_ADDRESS (block->code_slab->invalidators[0]));
  resin_arm64_writer_flush (cw);
  resin_sync_literal_pool (cw, block->code_slab->pool);
}

static gconstpointer
resin_exec_ctx_check_address_for_exclusion (ResinExecCtx * ctx,
                                          gconstpointer address)
{
  if (ctx->activation_target != NULL)
    return address;

  if (_resin_code_store_is_excluding_call (ctx->store, address))
    return NULL;

  return address;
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

gboolean
_resin_exec_block_enters_through (ResinExecBlock * block,
                                gconstpointer target)
{
  const guint32 * field = _resin_exec_block_get_patch_point (block);

  return *field ==
      _resin_stalker_encode_jump (RESIN_ADDRESS (field), RESIN_ADDRESS (target));
}

static void
resin_exec_block_backpatch_call (ResinExecBlock * block,
                               ResinExecCtx * ctx,
                               ResinExecBlock * from,
                               gpointer from_insn,
                               gsize code_offset,
                               gpointer ret_real_address)
{
  gboolean just_unfollowed;
  gpointer target;

  just_unfollowed = block == NULL;
  if (just_unfollowed)
    return;

  if (!resin_exec_ctx_may_now_backpatch (ctx, block))
    return;

  if (!resin_exec_ctx_query_link_target (ctx, block, from_insn, &target))
    return;

  if (!_resin_code_store_link (ctx->store, ctx, from, code_offset, target))
    return;

  if (ctx->observer != NULL)
  {
    ResinBackpatch p;

    p.type = RESIN_BACKPATCH_CALL;
    p.to = block->real_start;
    p.from = from->real_start;
    p.from_insn = from_insn;
    p.call.code_offset = code_offset;
    p.call.opened_prolog = RESIN_PROLOG_NONE;
    p.call.ret_real_address = ret_real_address;

    resin_stalker_observer_notify_backpatch (ctx->observer, &p, sizeof (p));
  }
}

static void
resin_exec_block_backpatch_jmp (ResinExecBlock * block,
                              ResinExecCtx * ctx,
                              ResinExecBlock * from,
                              gpointer from_insn,
                              gsize code_offset)
{
  gboolean just_unfollowed;
  gpointer target;

  just_unfollowed = block == NULL;
  if (just_unfollowed)
    return;

  if (!resin_exec_ctx_may_now_backpatch (ctx, block))
    return;

  if (!resin_exec_ctx_query_link_target (ctx, block, from_insn, &target))
    return;

  if (!_resin_code_store_link (ctx->store, ctx, from, code_offset, target))
    return;

  if (ctx->observer != NULL)
  {
    ResinBackpatch p;

    p.type = RESIN_BACKPATCH_JMP;
    p.to = block->real_start;
    p.from = from->real_start;
    p.from_insn = from_insn;
    p.jmp.code_offset = code_offset;
    p.jmp.opened_prolog = RESIN_PROLOG_NONE;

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

  if (!resin_exec_ctx_query_link_target (ctx, block, from_insn, &target))
    return;

  if (from->ic_entries == NULL)
    return;

  if (target == block->code_start)
  {
    published = _resin_code_store_publish_ic_entry (ctx->store, from->ic_entries,
        _resin_exec_block_get_ic_entry (block));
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

  if (!resin_exec_ctx_query_link_target (ctx, block, from_insn, &target))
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
    p.from = from->real_start;
    p.from_insn = from_insn;

    resin_stalker_observer_notify_backpatch (ctx->observer, &p, sizeof (p));
  }
}

static ResinVirtualizationRequirements
resin_exec_block_virtualize_branch_insn (ResinExecBlock * block,
                                       ResinGeneratorContext * gc)
{
  ResinCodeStore * store = block->store;
  ResinExecCtx * ctx = gc->ctx;
  ResinInstruction * insn = gc->instruction;
  const guint id = insn->ci->id;
  ResinArm64Writer * cw = gc->code_writer;
  cs_arm64 * arm64 = &insn->ci->detail->arm64;
  cs_arm64_op * op = &arm64->operands[0];
  cs_arm64_op * op2 = NULL;
  cs_arm64_op * op3 = NULL;
  arm64_cc cc = arm64->cc;
  gboolean is_conditional;
  ResinBranchTarget target = { 0, };

  g_assert (arm64->op_count != 0);

  is_conditional = (id == ARM64_INS_B && cc != ARM64_CC_INVALID) ||
      (id == ARM64_INS_CBZ) || (id == ARM64_INS_CBNZ) ||
      (id == ARM64_INS_TBZ) || (id == ARM64_INS_TBNZ);

  target.origin_ip = insn->end;

  switch (id)
  {
    case ARM64_INS_B:
    case ARM64_INS_BL:
      g_assert (op->type == ARM64_OP_IMM);

      target.absolute_address = GSIZE_TO_POINTER (op->imm);
      target.reg = ARM64_REG_INVALID;

      break;
    case ARM64_INS_BR:
    case ARM64_INS_BRAA:
    case ARM64_INS_BRAAZ:
    case ARM64_INS_BRAB:
    case ARM64_INS_BRABZ:
    case ARM64_INS_BLR:
    case ARM64_INS_BLRAA:
    case ARM64_INS_BLRAAZ:
    case ARM64_INS_BLRAB:
    case ARM64_INS_BLRABZ:
      g_assert (op->type == ARM64_OP_REG);

      target.reg = op->reg;

      break;
    case ARM64_INS_CBZ:
    case ARM64_INS_CBNZ:
      op2 = &arm64->operands[1];

      g_assert (op->type == ARM64_OP_REG);
      g_assert (op2->type == ARM64_OP_IMM);

      target.absolute_address = GSIZE_TO_POINTER (op2->imm);
      target.reg = ARM64_REG_INVALID;

      break;
    case ARM64_INS_TBZ:
    case ARM64_INS_TBNZ:
      op2 = &arm64->operands[1];
      op3 = &arm64->operands[2];

      g_assert (op->type == ARM64_OP_REG);
      g_assert (op2->type == ARM64_OP_IMM);
      g_assert (op3->type == ARM64_OP_IMM);

      target.absolute_address = GSIZE_TO_POINTER (op3->imm);
      target.reg = ARM64_REG_INVALID;

      break;
    default:
      g_assert_not_reached ();
  }

  switch (id)
  {
    case ARM64_INS_B:
    case ARM64_INS_BR:
    case ARM64_INS_BRAA:
    case ARM64_INS_BRAAZ:
    case ARM64_INS_BRAB:
    case ARM64_INS_BRABZ:
    case ARM64_INS_CBZ:
    case ARM64_INS_CBNZ:
    case ARM64_INS_TBZ:
    case ARM64_INS_TBNZ:
    {
      gpointer is_false;
      ResinExecCtxReplaceCurrentBlockFunc regular_entry_func, cond_entry_func;

      resin_arm64_relocator_skip_one (gc->relocator);

      is_false =
          GUINT_TO_POINTER ((GPOINTER_TO_UINT (insn->start) << 16) | 0xbeef);

      if (is_conditional)
      {
        resin_exec_block_close_prolog (block, gc, gc->code_writer);

        regular_entry_func = NULL;

        /* jump to is_false if is_false */
        switch (id)
        {
          case ARM64_INS_B:
          {
            arm64_cc not_cc;

            g_assert (cc != ARM64_CC_INVALID);
            g_assert (cc > ARM64_CC_INVALID);
            g_assert (cc <= ARM64_CC_NV);

            not_cc = cc + 2 * (cc % 2) - 1;
            resin_arm64_writer_put_b_cond_label (cw, not_cc, is_false);

            cond_entry_func = RESIN_ENTRYGATE (jmp_cond_cc);

            break;
          }
          case ARM64_INS_CBZ:
            resin_arm64_writer_put_cbnz_reg_label (cw, op->reg, is_false);
            cond_entry_func = RESIN_ENTRYGATE (jmp_cond_cbz);
            break;
          case ARM64_INS_CBNZ:
            resin_arm64_writer_put_cbz_reg_label (cw, op->reg, is_false);
            cond_entry_func = RESIN_ENTRYGATE (jmp_cond_cbnz);
            break;
          case ARM64_INS_TBZ:
            resin_arm64_writer_put_tbnz_reg_imm_label (cw, op->reg, op2->imm,
                is_false);
            cond_entry_func = RESIN_ENTRYGATE (jmp_cond_tbz);
            break;
          case ARM64_INS_TBNZ:
            resin_arm64_writer_put_tbz_reg_imm_label (cw, op->reg, op2->imm,
                is_false);
            cond_entry_func = RESIN_ENTRYGATE (jmp_cond_tbnz);
            break;
          default:
            cond_entry_func = NULL;
            g_assert_not_reached ();
        }
      }
      else
      {
        if (target.reg != ARM64_REG_INVALID)
          regular_entry_func = RESIN_ENTRYGATE (jmp_reg);
        else
          regular_entry_func = RESIN_ENTRYGATE (jmp_imm);
        cond_entry_func = NULL;
      }

      resin_exec_block_write_jmp_transfer_code (block, &target,
          is_conditional ? cond_entry_func : regular_entry_func, gc);

      if (is_conditional)
      {
        ResinBranchTarget cond_target = { 0, };

        cond_target.absolute_address = insn->end;
        cond_target.reg = ARM64_REG_INVALID;

        resin_arm64_writer_put_label (cw, is_false);

        resin_exec_block_write_jmp_transfer_code (block, &cond_target,
            cond_entry_func, gc);
      }

      break;
    }
    case ARM64_INS_BL:
    case ARM64_INS_BLR:
    case ARM64_INS_BLRAA:
    case ARM64_INS_BLRAAZ:
    case ARM64_INS_BLRAB:
    case ARM64_INS_BLRABZ:
    {
      gboolean target_is_excluded = FALSE;

      if ((store->key.sink_mask & RESIN_CALL) != 0)
      {
        resin_exec_block_write_call_event_code (block, &target, gc,
            RESIN_CODE_INTERRUPTIBLE);
      }

      if (target.reg == ARM64_REG_INVALID)
      {
        gboolean call_is_excluded = _resin_code_store_is_excluding_call (store,
            target.absolute_address);

        if (gc->activation_target != NULL)
        {
          if (call_is_excluded)
            block->flags |= RESIN_EXEC_BLOCK_FOLLOWS_EXCLUDED_CALL;
        }
        else
        {
          target_is_excluded = call_is_excluded;
          _resin_block_recorder_note_call_check (&store->recorder,
              target.absolute_address, target_is_excluded);
        }
      }

      if (target_is_excluded)
      {
        ResinBranchTarget next_instruction = { 0, };

        resin_exec_block_close_prolog (block, gc, gc->code_writer);

        /*
         * Since write_begin_call() and write_end_call() are implemented as
         * generated code, we can make the necessary updates to the ExecCtx
         * without the overhead of opening and closing a prolog.
         */
        resin_exec_ctx_write_begin_call (ctx, cw, insn->end);
        resin_arm64_relocator_write_one (gc->relocator);
#ifdef RESIN_HAVE_UNWIND_PC_TRANSLATION
        _resin_exec_block_add_excluded_call (block, cw->pc,
            resin_arm64_writer_offset (cw), insn->end);
#endif
        resin_exec_ctx_write_end_call (ctx, cw, insn->end);
        resin_exec_block_write_departure_check (block,
            RESIN_ENTRYGATE (excluded_call_imm), gc);

        next_instruction.absolute_address = insn->end;
        next_instruction.reg = ARM64_REG_INVALID;
        resin_exec_block_write_jmp_transfer_code (block, &next_instruction,
            RESIN_ENTRYGATE (excluded_call_imm), gc);

        return RESIN_REQUIRE_NOTHING;
      }

      resin_arm64_relocator_skip_one (gc->relocator);
      resin_exec_block_write_call_invoke_code (block, &target, gc);

      break;
    }
    default:
      g_assert_not_reached ();
  }

  return RESIN_REQUIRE_NOTHING;
}

static ResinVirtualizationRequirements
resin_exec_block_virtualize_ret_insn (ResinExecBlock * block,
                                    ResinGeneratorContext * gc)
{
  ResinInstruction * insn;
  cs_arm64 * arm64;
  cs_arm64_op * op;
  arm64_reg ret_reg;

  if ((block->store->key.sink_mask & RESIN_RET) != 0)
    resin_exec_block_write_ret_event_code (block, gc, RESIN_CODE_INTERRUPTIBLE);

  insn = gc->instruction;
  arm64 = &insn->ci->detail->arm64;

  if (arm64->op_count == 0)
  {
    ret_reg = ARM64_REG_X30;
  }
  else
  {
    g_assert (arm64->op_count == 1);

    op = &arm64->operands[0];
    g_assert (op->type == ARM64_OP_REG);

    ret_reg = op->reg;
  }
  resin_arm64_relocator_skip_one (gc->relocator);
  resin_exec_block_write_ret_transfer_code (block, gc, ret_reg);

  return RESIN_REQUIRE_NOTHING;
}

static ResinVirtualizationRequirements
resin_exec_block_virtualize_sysenter_insn (ResinExecBlock * block,
                                         ResinGeneratorContext * gc)
{
#ifdef HAVE_LINUX
  return resin_exec_block_virtualize_linux_sysenter (block, gc);
#else
  return RESIN_REQUIRE_RELOCATION;
#endif
}

#ifdef HAVE_LINUX
static ResinVirtualizationRequirements
resin_exec_block_virtualize_linux_sysenter (ResinExecBlock * block,
                                          ResinGeneratorContext * gc)
{
  ResinArm64Writer * cw = gc->code_writer;
  const cs_insn * insn = gc->instruction->ci;
  gconstpointer perform_clone_syscall = cw->code + 1;
  gconstpointer perform_regular_syscall = cw->code + 2;
  gconstpointer perform_next_instruction = cw->code + 3;

  resin_arm64_relocator_skip_one (gc->relocator);

  if (gc->opened_prolog != RESIN_PROLOG_NONE)
    resin_exec_block_close_prolog (block, gc, cw);

  resin_exec_ctx_write_spill_pair (gc->ctx, cw, ARM64_REG_X15, ARM64_REG_X17);
  resin_arm64_writer_put_mov_reg_nzcv (cw, ARM64_REG_X15);

  resin_arm64_writer_put_sub_reg_reg_imm (cw, ARM64_REG_X17,
      ARM64_REG_X8, __NR_clone);
  resin_arm64_writer_put_cbz_reg_label (cw, ARM64_REG_X17,
      perform_clone_syscall);
  resin_arm64_writer_put_sub_reg_reg_imm (cw, ARM64_REG_X17,
      ARM64_REG_X8, __NR_clone3);
  resin_arm64_writer_put_cbz_reg_label (cw, ARM64_REG_X17,
      perform_clone_syscall);
  resin_arm64_writer_put_b_label (cw, perform_regular_syscall);

  resin_arm64_writer_put_label (cw, perform_clone_syscall);
  resin_arm64_writer_put_mov_nzcv_reg (cw, ARM64_REG_X15);
  resin_exec_ctx_write_restore_pair (gc->ctx, cw, ARM64_REG_X15, ARM64_REG_X17);
  resin_exec_block_put_aligned_syscall (block, gc, insn);
  resin_arm64_writer_put_b_label (cw, perform_next_instruction);

  resin_arm64_writer_put_label (cw, perform_regular_syscall);
  resin_arm64_writer_put_mov_nzcv_reg (cw, ARM64_REG_X15);
  resin_exec_ctx_write_restore_pair (gc->ctx, cw, ARM64_REG_X15, ARM64_REG_X17);
  resin_arm64_writer_put_bytes (cw, insn->bytes, 4);

  resin_arm64_writer_put_label (cw, perform_next_instruction);

  resin_exec_block_write_departure_check (block, RESIN_ENTRYGATE (jmp_imm), gc);

  return RESIN_REQUIRE_NOTHING;
}

static void
resin_exec_block_put_aligned_syscall (ResinExecBlock * block,
                                    ResinGeneratorContext * gc,
                                    const cs_insn * insn)
{
  ResinArm64Writer * cw = gc->code_writer;
  gboolean thaws_code;
  gsize page_size, page_mask;
  guint page_offset_start, pad_start;
  guint page_offset_end, pad_end;
  guint i;
  gconstpointer start = cw->code + 1;
  gconstpointer not_child = cw->code + 2;
  gconstpointer end = cw->code + 3;

  /*
   * If we have reached this point, then we know that the syscall being
   * performed was a clone. This means that both the calling thread and the
   * newly spawned thread will begin execution from the point immediately after
   * the SVC instruction. However, this causes a potential race condition, if
   * the calling thread attempts to either compile a new block, or backpatch
   * an existing one in the same page. During patching the block may be thawed
   * leading to the target thread (which may be stalled at the mercy of the
   * scheduler) attempting to execute a non-executable page.
   */

  thaws_code = gc->ctx->stalker->code_write_mode ==
      RESIN_CODE_WRITE_WHILE_THAWED;
  page_size = resin_query_page_size ();
  page_mask = page_size - 1;

  page_offset_start = GPOINTER_TO_SIZE (cw->code) & page_mask;
  g_assert ((page_offset_start % 4) == 0);
  pad_start = thaws_code ? (page_size - page_offset_start) / 4 : 0;

  if (pad_start != 0)
  {
    resin_arm64_writer_put_b_label (cw, start);

    for (i = 0; i != pad_start; i++)
      resin_arm64_writer_put_brk_imm (cw, 15);

    resin_arm64_writer_put_label (cw, start);
  }

  resin_arm64_writer_put_bytes (cw, insn->bytes, insn->size);
  resin_arm64_writer_put_cbnz_reg_label (cw, ARM64_REG_X0, not_child);

  resin_arm64_writer_put_ldr_reg_address (cw, ARM64_REG_X17,
      RESIN_ADDRESS (gc->instruction->end));
  resin_arm64_writer_put_br_reg_no_auth (cw, ARM64_REG_X17);

  resin_arm64_writer_put_label (cw, not_child);

  page_offset_end = GPOINTER_TO_SIZE (cw->code) & page_mask;
  g_assert ((page_offset_end % 4) == 0);
  pad_end = thaws_code ? (page_size - page_offset_end) / 4 : 0;

  if (pad_end != 0)
  {
    resin_arm64_writer_put_b_label (cw, end);

    for (i = 0; i != pad_end; i++)
      resin_arm64_writer_put_brk_imm (cw, 16);

    resin_arm64_writer_put_label (cw, end);
  }
}
#endif

static void
resin_exec_block_write_call_invoke_code (ResinExecBlock * block,
                                       const ResinBranchTarget * target,
                                       ResinGeneratorContext * gc)
{
  ResinExecCtx * ctx = gc->ctx;
  ResinStalker * stalker = block->store->stalker;
  const gint trust_threshold = stalker->trust_threshold;
  ResinArm64Writer * cw = gc->code_writer;
  ResinArm64Writer * cws = gc->slow_writer;
  ResinAddress ret_real_address = RESIN_ADDRESS (gc->instruction->end);
  gconstpointer is_excluded = cw->code + 1;
  gconstpointer keep_this_blr = cw->code + 2;
  gboolean can_backpatch_statically;
  ResinAddress link_site;
  ResinPrologType second_prolog;
  ResinExecCtxReplaceCurrentBlockFunc entry_func;

  can_backpatch_statically =
      trust_threshold >= 0 &&
      target->reg == ARM64_REG_INVALID;

  if (can_backpatch_statically)
  {
    resin_exec_block_close_prolog (block, gc, cw);
    resin_exec_ctx_write_adjust_depth (ctx, cw, 1);
    resin_arm64_writer_put_ldr_reg_address (cw, ARM64_REG_LR, ret_real_address);

    link_site = cw->pc;
    _resin_block_recorder_note_link (&block->store->recorder, block, link_site,
        target->absolute_address);
    resin_exec_block_write_slab_transfer_code (cw, cws);
  }
  else if (trust_threshold >= 0)
  {
    arm64_reg result_reg;

    resin_exec_ctx_write_adjust_depth (ctx, cw, 1);
    resin_exec_block_close_prolog (block, gc, cw);

    /*
     * The call invoke code will transfer control to the slow slab in the event
     * of a cache miss. Otherwise, it will return control to the code (fast)
     *
     * If the low bit of the target address is set, then this denotes an
     * excluded call and we therefore branch further down the fast slab to
     * handle it.
     */
    result_reg = resin_exec_block_write_inline_cache_code (block, target->reg,
        RESIN_INLINE_CACHE_FALLBACK_CALL_TARGETS, gc, cw, cws);

    resin_arm64_writer_put_tbnz_reg_imm_label (cw, result_reg, 0, is_excluded);

    resin_arm64_writer_put_ldr_reg_address (cw, ARM64_REG_LR, ret_real_address);
    resin_arm64_writer_put_br_reg_no_auth (cw, result_reg);

    /* Handle excluded call */
    resin_arm64_writer_put_label (cw, is_excluded);
    resin_exec_ctx_write_restore_pair (ctx, cw, ARM64_REG_X16, ARM64_REG_X17);
  }
  else
  {
    resin_exec_ctx_write_adjust_depth (ctx, cw, 1);
    resin_exec_block_write_slab_transfer_code (cw, cws);
  }

  /* Slow Path */

  resin_exec_block_open_prolog (block, RESIN_PROLOG_MINIMAL, gc, cws);
  second_prolog = gc->opened_prolog;

  if (target->reg == ARM64_REG_INVALID)
  {
    entry_func = RESIN_ENTRYGATE (call_imm);
  }
  else
  {
    /*
     * Check if the call target is excluded, and branch further down the slow
     * slab to perform any necessary backpatching before it is called.
     */
    resin_exec_block_write_load_branch_target (block, target, gc, cws);
    resin_write_load_ctx_from_prolog_frame (cws, ARM64_REG_X0);

    resin_arm64_writer_put_call_address_with_arguments (cws,
        RESIN_ADDRESS (resin_exec_ctx_check_address_for_exclusion), 2,
        RESIN_ARG_REGISTER, ARM64_REG_X0,
        RESIN_ARG_REGISTER, ARM64_REG_X15);

    resin_arm64_writer_put_cbz_reg_label (cws, ARM64_REG_X0, keep_this_blr);

    entry_func = RESIN_ENTRYGATE (call_reg);
  }

  /*
   * Fetch the relevant block using the entry gate.
   */
  resin_exec_block_write_load_branch_target (block, target, gc, cws);
  resin_write_load_ctx_from_prolog_frame (cws, ARM64_REG_X0);

  resin_arm64_writer_put_call_address_with_arguments (cws,
      RESIN_ADDRESS (entry_func), 4,
      RESIN_ARG_REGISTER, ARM64_REG_X0,
      RESIN_ARG_ADDRESS, RESIN_ADDRESS (block),
      RESIN_ARG_REGISTER, ARM64_REG_X15,
      RESIN_ARG_ADDRESS, RESIN_ADDRESS (gc->instruction->start));

  /* Perform any relevant backpatching */
  if (trust_threshold >= 0)
  {
    resin_write_load_ctx_from_prolog_frame (cws, ARM64_REG_X1);
    resin_arm64_writer_put_ldr_reg_reg_offset (cws, ARM64_REG_X0, ARM64_REG_X1,
        G_STRUCT_OFFSET (ResinExecCtx, current_block));
  }

  if (can_backpatch_statically)
  {
    resin_arm64_writer_put_call_address_with_arguments (cws,
        RESIN_ADDRESS (resin_exec_block_backpatch_call), 6,
        RESIN_ARG_REGISTER, ARM64_REG_X0,
        RESIN_ARG_REGISTER, ARM64_REG_X1,
        RESIN_ARG_ADDRESS, RESIN_ADDRESS (block),
        RESIN_ARG_ADDRESS, RESIN_ADDRESS (gc->instruction->start),
        RESIN_ARG_ADDRESS, link_site - RESIN_ADDRESS (block->code_start),
        RESIN_ARG_ADDRESS, ret_real_address);
  }
  else if (trust_threshold >= 0)
  {
    resin_arm64_writer_put_call_address_with_arguments (cws,
        RESIN_ADDRESS (resin_exec_block_backpatch_call_inline_cache), 4,
        RESIN_ARG_REGISTER, ARM64_REG_X0,
        RESIN_ARG_REGISTER, ARM64_REG_X1,
        RESIN_ARG_ADDRESS, RESIN_ADDRESS (block),
        RESIN_ARG_ADDRESS, RESIN_ADDRESS (gc->instruction->start));

    resin_write_load_ctx_from_prolog_frame (cws, ARM64_REG_X1);
    resin_arm64_writer_put_ldr_reg_reg_offset (cws, ARM64_REG_X0, ARM64_REG_X1,
        G_STRUCT_OFFSET (ResinExecCtx, current_block));
    resin_arm64_writer_put_call_address_with_arguments (cws,
        RESIN_ADDRESS (resin_exec_block_backpatch_call_target), 4,
        RESIN_ARG_REGISTER, ARM64_REG_X0,
        RESIN_ARG_REGISTER, ARM64_REG_X1,
        RESIN_ARG_ADDRESS, RESIN_ADDRESS (block),
        RESIN_ARG_ADDRESS, RESIN_ADDRESS (gc->instruction->start));
  }

  /* Branch to the target block */
  resin_exec_block_close_prolog_loading_resume_at (block, gc, cws);
  if (!can_backpatch_statically)
  {
    resin_arm64_writer_put_ldr_reg_address (cws, ARM64_REG_LR,
        ret_real_address);
  }
  resin_arm64_writer_put_br_reg_no_auth (cws, ARM64_REG_X17);

  if (target->reg != ARM64_REG_INVALID)
  {
    ResinInstruction * insn = gc->instruction;
    ResinBranchTarget next_insn_as_target = { 0, };

    next_insn_as_target.absolute_address = insn->end;
    next_insn_as_target.reg = ARM64_REG_INVALID;

    /* Handle excluded calls */
    resin_arm64_writer_put_label (cws, keep_this_blr);

    gc->opened_prolog = second_prolog;

    if (trust_threshold >= 0)
    {
      resin_exec_block_write_load_branch_target (block, target, gc, cws);
      resin_write_load_ctx_from_prolog_frame (cws, ARM64_REG_X1);

      /*
       * Backpatch the excluded call into the same inline cache used for
       * non-excluded calls above. We set the low bit of the code_address to
       * denote that this should be handled as an excluded call.
       */
      resin_arm64_writer_put_call_address_with_arguments (cws,
          RESIN_ADDRESS (resin_exec_block_backpatch_excluded_call), 4,
          RESIN_ARG_ADDRESS, RESIN_ADDRESS (block),
          RESIN_ARG_REGISTER, ARM64_REG_X1,
          RESIN_ARG_REGISTER, ARM64_REG_X15,
          RESIN_ARG_ADDRESS, RESIN_ADDRESS (gc->instruction->start));
    }

    resin_exec_block_close_prolog (block, gc, cws);

    /* Branch back to the fast slab to actually execute the target function */
    resin_exec_block_write_slab_transfer_code (cws, cw);

    /* Fast Path */
    resin_exec_ctx_write_adjust_depth (ctx, cw, -1);
    resin_exec_ctx_write_begin_call (ctx, cw, gc->instruction->end);

    /*
     * We use the original target register as the target for the branch and
     * therefore don't have to strip the low bit from the target address
     * returned from the inline cache code.
     */
    resin_arm64_writer_put_bytes (cw, insn->start, insn->ci->size);

#ifdef RESIN_HAVE_UNWIND_PC_TRANSLATION
    _resin_exec_block_add_excluded_call (block, cw->pc,
        resin_arm64_writer_offset (cw), insn->end);
#endif

    resin_exec_ctx_write_end_call (ctx, cw, gc->instruction->end);
    resin_exec_block_write_departure_check (block,
        RESIN_ENTRYGATE (excluded_call_reg), gc);

    /*
     * Write the standard jmp transfer code to vector to the instruction
     * immediately following the call.
     */
    resin_exec_block_write_jmp_transfer_code (block, &next_insn_as_target,
        RESIN_ENTRYGATE (excluded_call_reg), gc);
  }
}

static void
resin_exec_ctx_write_begin_call (ResinExecCtx * ctx,
                               ResinArm64Writer * cw,
                               gpointer ret_addr)
{
  resin_exec_ctx_write_spill_pair (ctx, cw, ARM64_REG_X16, ARM64_REG_X17);
  resin_exec_ctx_write_load_current_ctx (ctx, cw, ARM64_REG_X16);

  /* ctx->pending_return_location = ret_addr; */
  resin_arm64_writer_put_ldr_reg_address (cw, ARM64_REG_X17,
      RESIN_ADDRESS (ret_addr));
  resin_arm64_writer_put_str_reg_reg_offset (cw, ARM64_REG_X17, ARM64_REG_X16,
      G_STRUCT_OFFSET (ResinExecCtx, pending_return_location));

  /* ctx->pending_calls++ */
  resin_arm64_writer_put_ldr_reg_reg_offset (cw, ARM64_REG_X17, ARM64_REG_X16,
      G_STRUCT_OFFSET (ResinExecCtx, pending_calls));
  resin_arm64_writer_put_add_reg_reg_imm (cw, ARM64_REG_X17, ARM64_REG_X17, 1);
  resin_arm64_writer_put_str_reg_reg_offset (cw, ARM64_REG_X17, ARM64_REG_X16,
      G_STRUCT_OFFSET (ResinExecCtx, pending_calls));

  resin_exec_ctx_write_restore_pair (ctx, cw, ARM64_REG_X16, ARM64_REG_X17);
}

static void
resin_exec_ctx_write_end_call (ResinExecCtx * ctx,
                             ResinArm64Writer * cw,
                             gpointer ret_addr)
{
  gconstpointer signed_return = cw->code + 1;
  gconstpointer done = cw->code + 2;
  guint bit;

#ifdef HAVE_WINDOWS
  if (ctx->stalker->uses_thread_cells)
  {
    const gsize spill_offset =
        ctx->store->ctx_slot->cells[RESIN_EXEC_CTX_CELL_SPILL].layout
        .value_offset;
    const ResinAddress generated_return = cw->pc;
    gconstpointer plain_return = cw->code + 3;

    resin_arm64_writer_put_str_reg_reg_offset (cw, ARM64_REG_X16, ARM64_REG_X18,
        spill_offset);
    resin_exec_ctx_write_end_call_bookkeeping (ctx, cw, ARM64_REG_X16);
    resin_write_adr_x16 (cw, generated_return);
    resin_arm64_writer_put_eor_reg_reg_reg (cw, ARM64_REG_X16, ARM64_REG_X16,
        ARM64_REG_LR);
    if (ctx->stalker->signs_return_addresses)
    {
      resin_arm64_writer_put_cbz_reg_label (cw, ARM64_REG_X16, plain_return);
      resin_write_adr_x16 (cw, generated_return);
      resin_arm64_writer_put_instruction (cw, RESIN_PACIB_X16_SP);
      resin_arm64_writer_put_eor_reg_reg_reg (cw, ARM64_REG_X16, ARM64_REG_X16,
          ARM64_REG_LR);
      resin_arm64_writer_put_cbnz_reg_label (cw, ARM64_REG_X16, done);
      resin_arm64_writer_put_ldr_reg_address (cw, ARM64_REG_LR,
          RESIN_ADDRESS (ret_addr));
      resin_arm64_writer_put_instruction (cw, RESIN_PAC_RETURN_ADDRESS);
      resin_arm64_writer_put_b_label (cw, done);
    }
    else
    {
      resin_arm64_writer_put_cbnz_reg_label (cw, ARM64_REG_X16, done);
    }
    resin_arm64_writer_put_label (cw, plain_return);
    resin_arm64_writer_put_ldr_reg_address (cw, ARM64_REG_LR,
        RESIN_ADDRESS (ret_addr));
    resin_arm64_writer_put_label (cw, done);
    resin_arm64_writer_put_ldr_reg_reg_offset (cw, ARM64_REG_X16, ARM64_REG_X18,
        spill_offset);
    return;
  }
#endif

  if (!ctx->stalker->signs_return_addresses)
  {
    resin_exec_ctx_write_end_call_bookkeeping (ctx, cw, ARM64_REG_LR);
    resin_arm64_writer_put_ldr_reg_address (cw, ARM64_REG_LR,
        RESIN_ADDRESS (ret_addr));
    return;
  }

  for (bit = ctx->stalker->code_address_bits; bit != 64; bit++)
  {
    resin_arm64_writer_put_tbnz_reg_imm_label (cw, ARM64_REG_LR, bit,
        signed_return);
  }
  resin_exec_ctx_write_end_call_bookkeeping (ctx, cw, ARM64_REG_LR);
  resin_arm64_writer_put_ldr_reg_address (cw, ARM64_REG_LR,
      RESIN_ADDRESS (ret_addr));
  resin_arm64_writer_put_b_label (cw, done);

  resin_arm64_writer_put_label (cw, signed_return);
  resin_exec_ctx_write_end_call_bookkeeping (ctx, cw, ARM64_REG_LR);
  resin_arm64_writer_put_ldr_reg_address (cw, ARM64_REG_LR,
      RESIN_ADDRESS (ret_addr));
  resin_arm64_writer_put_instruction (cw, RESIN_PAC_RETURN_ADDRESS);

  resin_arm64_writer_put_label (cw, done);
}

static void
resin_exec_ctx_write_end_call_bookkeeping (ResinExecCtx * ctx,
                                         ResinArm64Writer * cw,
                                         arm64_reg ctx_reg)
{
  resin_exec_ctx_write_load_current_ctx (ctx, cw, ctx_reg);
  resin_write_scratch_regs_to_shadow (cw, ctx_reg);

  /* ctx->pending_calls-- */
  resin_arm64_writer_put_ldr_reg_reg_offset (cw, ARM64_REG_X21, ctx_reg,
      G_STRUCT_OFFSET (ResinExecCtx, pending_calls));
  resin_arm64_writer_put_sub_reg_reg_imm (cw, ARM64_REG_X21, ARM64_REG_X21, 1);
  resin_arm64_writer_put_str_reg_reg_offset (cw, ARM64_REG_X21, ctx_reg,
      G_STRUCT_OFFSET (ResinExecCtx, pending_calls));
  resin_arm64_writer_put_ldr_reg_reg_offset (cw, ARM64_REG_X21, ctx_reg,
      resin_scratch_shadow_offset (ARM64_REG_X21));
}

#ifdef HAVE_WINDOWS

static void
resin_write_adr_x16 (ResinArm64Writer * cw,
                   ResinAddress target)
{
  gint64 distance = (gint64) target - (gint64) cw->pc;

  resin_arm64_writer_put_instruction (cw, RESIN_ADR_X16 |
      (((distance >> 2) & RESIN_INT19_MASK) << 5));
}

#endif

static void
resin_write_scratch_regs_to_shadow (ResinArm64Writer * cw,
                                  arm64_reg ctx_reg)
{
  arm64_reg reg;

  for (reg = RESIN_SCRATCH_REG_BOTTOM; reg <= RESIN_SCRATCH_REG_TOP; reg += 2)
  {
    resin_arm64_writer_put_stp_reg_reg_reg_offset (cw, reg, reg + 1, ctx_reg,
        resin_scratch_shadow_offset (reg), RESIN_INDEX_SIGNED_OFFSET);
  }
}

static void
resin_exec_block_write_departure_check (ResinExecBlock * block,
                                      ResinExecCtxReplaceCurrentBlockFunc gate,
                                      ResinGeneratorContext * gc)
{
  ResinArm64Writer * cw = gc->code_writer;
  ResinArm64Writer * cws = gc->slow_writer;
  gconstpointer keep_following = cw->code + 1;
  ResinBranchTarget next_instruction = { 0, };

  resin_exec_ctx_write_spill_pair (gc->ctx, cw, ARM64_REG_X16, ARM64_REG_X17);
  resin_exec_ctx_write_load_current_ctx (gc->ctx, cw, ARM64_REG_X16);
  resin_arm64_writer_put_ldr_reg_reg_offset (cw, ARM64_REG_W17, ARM64_REG_X16,
      G_STRUCT_OFFSET (ResinExecCtx, state));
  resin_arm64_writer_put_sub_reg_reg_imm (cw, ARM64_REG_W17, ARM64_REG_W17,
      RESIN_EXEC_CTX_UNFOLLOW_PENDING);
  resin_arm64_writer_put_cbnz_reg_label (cw, ARM64_REG_W17, keep_following);
  resin_exec_ctx_write_restore_pair (gc->ctx, cw, ARM64_REG_X16, ARM64_REG_X17);
  resin_exec_block_write_slab_transfer_code (cw, cws);
  resin_arm64_writer_put_label (cw, keep_following);
  resin_exec_ctx_write_restore_pair (gc->ctx, cw, ARM64_REG_X16, ARM64_REG_X17);

  resin_exec_block_open_prolog (block, RESIN_PROLOG_MINIMAL, gc, cws);
  next_instruction.absolute_address = gc->instruction->end;
  next_instruction.reg = ARM64_REG_INVALID;
  resin_exec_block_write_load_branch_target (block, &next_instruction, gc, cws);
  resin_write_load_ctx_from_prolog_frame (cws, ARM64_REG_X0);
  resin_arm64_writer_put_call_address_with_arguments (cws, RESIN_ADDRESS (gate), 4,
      RESIN_ARG_REGISTER, ARM64_REG_X0,
      RESIN_ARG_ADDRESS, RESIN_ADDRESS (block),
      RESIN_ARG_REGISTER, ARM64_REG_X15,
      RESIN_ARG_ADDRESS, RESIN_ADDRESS (gc->instruction->start));
  resin_exec_block_close_prolog_loading_resume_at (block, gc, cws);
  resin_arm64_writer_put_br_reg_no_auth (cws, ARM64_REG_X17);
}

static void
resin_exec_block_write_load_branch_target (ResinExecBlock * block,
                                         const ResinBranchTarget * target,
                                         ResinGeneratorContext * gc,
                                         ResinArm64Writer * cw)
{
  if (target->reg == ARM64_REG_INVALID)
  {
    resin_arm64_writer_put_ldr_reg_address (cw, ARM64_REG_X15,
        RESIN_ADDRESS (target->absolute_address));
  }
  else
  {
    resin_load_real_register_into (ARM64_REG_X15, target->reg, gc, cw);
    if ((block->store->stalker->cpu_features & RESIN_CPU_PTRAUTH) != 0)
      resin_arm64_writer_put_xpaci_reg (cw, ARM64_REG_X15);
  }
}

static void
resin_load_real_register_into (arm64_reg target_register,
                             arm64_reg source_register,
                             ResinGeneratorContext * gc,
                             ResinArm64Writer * cw)
{
  if (gc->opened_prolog == RESIN_PROLOG_MINIMAL)
  {
    resin_load_real_register_from_minimal_frame_into (target_register,
        source_register, gc, cw);
    return;
  }
  else if (gc->opened_prolog == RESIN_PROLOG_FULL)
  {
    resin_load_real_register_from_full_frame_into (target_register,
        source_register, gc, cw);
    return;
  }

  g_assert_not_reached ();
}

/*
 * The layout of the MINIMAL context is actually the same as the FULL context,
 * except that the callee saved registers are not stored into the ResinCpuContext.
 * Instead we must retrieve these directly from the register itself. With the
 * are not restored from the MINIMAL context. Since they are callee saved, any
 * C functions which are called from Stalker will be guaranteed not to clobber
 * them either.
 */
static void
resin_load_real_register_from_minimal_frame_into (arm64_reg target_register,
                                                arm64_reg source_register,
                                                ResinGeneratorContext * gc,
                                                ResinArm64Writer * cw)
{
  if (source_register >= ARM64_REG_X0 && source_register <= ARM64_REG_X18)
  {
    resin_arm64_writer_put_ldr_reg_reg_offset (cw, target_register, ARM64_REG_X20,
        G_STRUCT_OFFSET (ResinCpuContext, x) +
        ((source_register - ARM64_REG_X0) * 8));
  }
  else if (source_register == ARM64_REG_X19 || source_register == ARM64_REG_X20)
  {
    resin_arm64_writer_put_ldr_reg_reg_offset (cw, target_register, ARM64_REG_X20,
        sizeof (ResinCpuContext) + ((source_register - ARM64_REG_X19) * 8));
  }
  else if (source_register == ARM64_REG_X29)
  {
    resin_arm64_writer_put_ldr_reg_reg_offset (cw, target_register, ARM64_REG_X20,
        G_STRUCT_OFFSET (ResinCpuContext, fp));
  }
  else if (source_register == ARM64_REG_X30)
  {
    resin_arm64_writer_put_ldr_reg_reg_offset (cw, target_register, ARM64_REG_X20,
        G_STRUCT_OFFSET (ResinCpuContext, lr));
  }
  else
  {
    resin_arm64_writer_put_mov_reg_reg (cw, target_register, source_register);
  }
}

static void
resin_load_real_register_from_full_frame_into (arm64_reg target_register,
                                             arm64_reg source_register,
                                             ResinGeneratorContext * gc,
                                             ResinArm64Writer * cw)
{
  if (source_register >= ARM64_REG_X0 && source_register <= ARM64_REG_X28)
  {
    resin_arm64_writer_put_ldr_reg_reg_offset (cw, target_register, ARM64_REG_X20,
        G_STRUCT_OFFSET (ResinCpuContext, x) +
        ((source_register - ARM64_REG_X0) * 8));
  }
  else if (source_register == ARM64_REG_X29)
  {
    resin_arm64_writer_put_ldr_reg_reg_offset (cw, target_register, ARM64_REG_X20,
        G_STRUCT_OFFSET (ResinCpuContext, fp));
  }
  else if (source_register == ARM64_REG_X30)
  {
    resin_arm64_writer_put_ldr_reg_reg_offset (cw, target_register, ARM64_REG_X20,
        G_STRUCT_OFFSET (ResinCpuContext, lr));
  }
  else
  {
    resin_arm64_writer_put_mov_reg_reg (cw, target_register, source_register);
  }
}

static void
resin_exec_block_backpatch_excluded_call (ResinExecBlock * block,
                                        ResinExecCtx * ctx,
                                        gpointer target,
                                        gpointer from_insn)
{
  gboolean just_unfollowed, published_to_ic, published_to_call_targets;

  just_unfollowed = block == NULL;
  if (just_unfollowed)
    return;

  if (!resin_exec_ctx_may_now_backpatch (ctx, block))
    return;

  published_to_ic = _resin_code_store_publish_new_ic_entry (ctx->store,
      block->ic_entries, target, (guint8 *) target + 1);
  published_to_call_targets =
      resin_exec_ctx_publish_excluded_call_target (ctx, target);
  if (!published_to_ic && !published_to_call_targets)
    return;

  /*
   * We can prefetch backpatches to excluded calls since we are dealing with
   * real rather than instrumented addresses. Whilst blocks may not necessarily
   * be instrumented in the same location in the forkserver and its child
   * (block may not be compiled in the same order for example, or allocators may
   * be non-deterministic), since the address space is the same for each, the
   * real addresses which we are dealing with here will be the same. Note that
   * this is contrary to backpatches for returns into the slab.
   */
  if (ctx->observer != NULL)
  {
    ResinBackpatch p;

    p.type = RESIN_BACKPATCH_EXCLUDED_CALL;
    p.to = target;
    p.from = block->real_start;
    p.from_insn = from_insn;

    resin_stalker_observer_notify_backpatch (ctx->observer, &p, sizeof (p));
  }
}

static void
resin_exec_block_write_jmp_transfer_code (ResinExecBlock * block,
                                        const ResinBranchTarget * target,
                                        ResinExecCtxReplaceCurrentBlockFunc func,
                                        ResinGeneratorContext * gc)
{
  ResinStalker * stalker = block->store->stalker;
  const gint trust_threshold = stalker->trust_threshold;
  ResinArm64Writer * cw = gc->code_writer;
  ResinArm64Writer * cws = gc->slow_writer;
  gboolean can_backpatch_statically;
  ResinAddress link_site;

  can_backpatch_statically =
      trust_threshold >= 0 &&
      target->reg == ARM64_REG_INVALID;

  if (can_backpatch_statically)
  {
    resin_exec_block_close_prolog (block, gc, cw);

    link_site = cw->pc;
    _resin_block_recorder_note_link (&block->store->recorder, block, link_site,
        target->absolute_address);
    resin_exec_block_write_slab_transfer_code (cw, cws);
  }
  else if (trust_threshold >= 0)
  {
    arm64_reg result_reg;

    resin_exec_block_close_prolog (block, gc, cw);

    /*
     * The call invoke code will transfer control to the slow slab in the event
     * of a cache miss. Otherwise, it will return control to the code (fast)
     */
    result_reg = resin_exec_block_write_inline_cache_code (block, target->reg,
        RESIN_INLINE_CACHE_FALLBACK_JUMP_TARGETS, gc, cw, cws);
    resin_arm64_writer_put_br_reg_no_auth (cw, result_reg);
  }
  else
  {
    resin_exec_block_write_slab_transfer_code (cw, cws);
  }

  resin_exec_block_open_prolog (block, RESIN_PROLOG_MINIMAL, gc, cws);

  resin_exec_block_write_load_branch_target (block, target, gc, cws);
  resin_write_load_ctx_from_prolog_frame (cws, ARM64_REG_X0);

  resin_arm64_writer_put_call_address_with_arguments (cws,
      RESIN_ADDRESS (func), 4,
      RESIN_ARG_REGISTER, ARM64_REG_X0,
      RESIN_ARG_ADDRESS, RESIN_ADDRESS (block),
      RESIN_ARG_REGISTER, ARM64_REG_X15,
      RESIN_ARG_ADDRESS, RESIN_ADDRESS (gc->instruction->start));

  if (trust_threshold >= 0)
  {
    resin_write_load_ctx_from_prolog_frame (cws, ARM64_REG_X1);
    resin_arm64_writer_put_ldr_reg_reg_offset (cws, ARM64_REG_X0, ARM64_REG_X1,
        G_STRUCT_OFFSET (ResinExecCtx, current_block));
  }

  if (can_backpatch_statically)
  {
    resin_arm64_writer_put_call_address_with_arguments (cws,
        RESIN_ADDRESS (resin_exec_block_backpatch_jmp), 5,
        RESIN_ARG_REGISTER, ARM64_REG_X0,
        RESIN_ARG_REGISTER, ARM64_REG_X1,
        RESIN_ARG_ADDRESS, RESIN_ADDRESS (block),
        RESIN_ARG_ADDRESS, RESIN_ADDRESS (gc->instruction->start),
        RESIN_ARG_ADDRESS, link_site - RESIN_ADDRESS (block->code_start));
  }
  else if (trust_threshold >= 0)
  {
    resin_arm64_writer_put_call_address_with_arguments (cws,
        RESIN_ADDRESS (resin_exec_block_backpatch_inline_cache), 4,
        RESIN_ARG_REGISTER, ARM64_REG_X0,
        RESIN_ARG_REGISTER, ARM64_REG_X1,
        RESIN_ARG_ADDRESS, RESIN_ADDRESS (block),
        RESIN_ARG_ADDRESS, RESIN_ADDRESS (gc->instruction->start));

    resin_write_load_ctx_from_prolog_frame (cws, ARM64_REG_X1);
    resin_arm64_writer_put_ldr_reg_reg_offset (cws, ARM64_REG_X0, ARM64_REG_X1,
        G_STRUCT_OFFSET (ResinExecCtx, current_block));
    resin_arm64_writer_put_call_address_with_arguments (cws,
        RESIN_ADDRESS (resin_exec_block_backpatch_jump_target), 4,
        RESIN_ARG_REGISTER, ARM64_REG_X0,
        RESIN_ARG_REGISTER, ARM64_REG_X1,
        RESIN_ARG_ADDRESS, RESIN_ADDRESS (block),
        RESIN_ARG_ADDRESS, RESIN_ADDRESS (gc->instruction->start));
  }

  resin_exec_block_close_prolog_loading_resume_at (block, gc, cws);
  resin_arm64_writer_put_br_reg_no_auth (cws, ARM64_REG_X17);
}

static void
resin_exec_block_write_ret_transfer_code (ResinExecBlock * block,
                                        ResinGeneratorContext * gc,
                                        arm64_reg ret_reg)
{
  resin_exec_block_write_chaining_return_code (block, gc, ret_reg);
}

static void
resin_exec_block_write_chaining_return_code (ResinExecBlock * block,
                                           ResinGeneratorContext  * gc,
                                           arm64_reg ret_reg)
{
  ResinArm64Writer * cw = gc->code_writer;
  ResinArm64Writer * cws = gc->slow_writer;
  ResinStalker * stalker = block->store->stalker;
  const gint trust_threshold = stalker->trust_threshold;
  ResinExecCtx * ctx = gc->ctx;
  arm64_reg result_reg;

  resin_exec_ctx_write_adjust_depth (ctx, cw, -1);

  resin_exec_block_close_prolog (block, gc, cw);

  if (trust_threshold >= 0)
  {
    /*
     * The call invoke code will transfer control to the slow slab in the event
     * of a cache miss. Otherwise, it will return control to the code (fast)
     */
    result_reg = resin_exec_block_write_inline_cache_code (block, ret_reg,
        RESIN_INLINE_CACHE_FALLBACK_JUMP_TARGETS, gc, cw, cws);
    resin_arm64_writer_put_br_reg_no_auth (cw, result_reg);
  }
  else
  {
    /*
     * If we don't have an inline cache, or we have a cache miss, we branch to
     * to the slow slab, never to return.
     */
    resin_exec_block_write_slab_transfer_code (cw, cws);
  }

  /* Slow Path */

  resin_exec_ctx_write_spill_pair (ctx, cws, ARM64_REG_X16, ARM64_REG_X17);

  if (ret_reg != ARM64_REG_X16)
    resin_arm64_writer_put_mov_reg_reg (cws, ARM64_REG_X16, ret_reg);

  if ((stalker->cpu_features & RESIN_CPU_PTRAUTH) != 0)
    resin_arm64_writer_put_xpaci_reg (cws, ARM64_REG_X16);

  resin_exec_ctx_write_load_current_ctx (ctx, cws, ARM64_REG_X17);
  resin_arm64_writer_put_str_reg_reg_offset (cws, ARM64_REG_X16, ARM64_REG_X17,
      G_STRUCT_OFFSET (ResinExecCtx, return_at));

   resin_exec_ctx_write_restore_pair (ctx, cws, ARM64_REG_X16, ARM64_REG_X17);

  resin_exec_block_open_prolog (block, RESIN_PROLOG_MINIMAL, gc, cws);

  resin_write_load_ctx_from_prolog_frame (cws, ARM64_REG_X0);
  resin_arm64_writer_put_ldr_reg_reg_offset (cws, ARM64_REG_X2, ARM64_REG_X0,
      G_STRUCT_OFFSET (ResinExecCtx, return_at));

  /* Fetch the target block */
  resin_arm64_writer_put_call_address_with_arguments (cws,
      RESIN_ADDRESS (RESIN_ENTRYGATE (ret)), 4,
      RESIN_ARG_REGISTER, ARM64_REG_X0,
      RESIN_ARG_ADDRESS, RESIN_ADDRESS (block),
      RESIN_ARG_REGISTER, ARM64_REG_X2,
      RESIN_ARG_ADDRESS, RESIN_ADDRESS (gc->instruction->start));

  if (trust_threshold >= 0)
  {
    resin_write_load_ctx_from_prolog_frame (cws, ARM64_REG_X1);
    resin_arm64_writer_put_ldr_reg_reg_offset (cws, ARM64_REG_X0, ARM64_REG_X1,
        G_STRUCT_OFFSET (ResinExecCtx, current_block));

    resin_arm64_writer_put_call_address_with_arguments (cws,
        RESIN_ADDRESS (resin_exec_block_backpatch_inline_cache), 4,
        RESIN_ARG_REGISTER, ARM64_REG_X0,
        RESIN_ARG_REGISTER, ARM64_REG_X1,
        RESIN_ARG_ADDRESS, RESIN_ADDRESS (block),
        RESIN_ARG_ADDRESS, RESIN_ADDRESS (gc->instruction->start));

    resin_write_load_ctx_from_prolog_frame (cws, ARM64_REG_X1);
    resin_arm64_writer_put_ldr_reg_reg_offset (cws, ARM64_REG_X0, ARM64_REG_X1,
        G_STRUCT_OFFSET (ResinExecCtx, current_block));
    resin_arm64_writer_put_call_address_with_arguments (cws,
        RESIN_ADDRESS (resin_exec_block_backpatch_jump_target), 4,
        RESIN_ARG_REGISTER, ARM64_REG_X0,
        RESIN_ARG_REGISTER, ARM64_REG_X1,
        RESIN_ARG_ADDRESS, RESIN_ADDRESS (block),
        RESIN_ARG_ADDRESS, RESIN_ADDRESS (gc->instruction->start));

    /*
     * If the user emits a BL instruction from within their transformer, then
     * this will result in control flow returning back to the code slab when
     * that function returns. The target address for this RET is therefore not
     * an instrumented block (e.g. a real address within the application which
     * has been instrumented), but actually a code address within an
     * instrumented block itself. This therefore needs to be treated as a
     * special case.
     *
     * Also since we cannot guarantee that code addresses between a Stalker
     * instance and an observer are identical (hence prefetched backpatches are
     * communicated in terms of their real address), whilst these can be
     * backpatched by adding them to the inline cache, they cannot be
     * prefetched.
     *
     * This block handles the backpatching of the entry into the inline cache,
     * but the block is still fetched by the call to `ret_slow_path` above, but
     * since ctx->current_block is not set and therefore the block is not
     * backpatched by backpatch_inline_cache() in the traditional way.
     */
    resin_load_real_register_into (ARM64_REG_X2, ret_reg, gc, cws);
    resin_write_load_ctx_from_prolog_frame (cws, ARM64_REG_X1);
    resin_arm64_writer_put_call_address_with_arguments (cws,
        RESIN_ADDRESS (resin_exec_block_backpatch_slab), 3,
        RESIN_ARG_ADDRESS, RESIN_ADDRESS (block),
        RESIN_ARG_REGISTER, ARM64_REG_X1,
        RESIN_ARG_REGISTER, ARM64_REG_X2);
  }

  resin_exec_block_close_prolog_loading_resume_at (block, gc, cws);
  resin_arm64_writer_put_br_reg_no_auth (cws, ARM64_REG_X17);
}

static void
resin_exec_block_write_slab_transfer_code (ResinArm64Writer * from,
                                         ResinArm64Writer * to)
{
  /*
   * We ensure that our code (fast) and slow slabs are allocated so that we can
   * perform an immediate branch between them. Otherwise Arm64Writer is forced
   * to perform an indirect branch and clobber a register (which is obviously
   * undesirable).
   */
  g_assert (resin_arm64_writer_can_branch_directly_between (from, from->pc,
      to->pc));
  resin_arm64_writer_put_branch_address (from, to->pc);
}

/*
 * This function is responsible for backpatching code_slab addresses into the
 * inline cache. This may be encountered, for example when control flow returns
 * following execution of a CALL instruction emitted by a transformer. Note that
 * these cannot be prefetched, since there is no guarantee that the address of
 * instrumented blocks will be the same between the forkserver and its child.
 * This may be because, for example, blocks are compiled in a different order,
 * or the allocators are non-deterministic.
 */
static void
resin_exec_block_backpatch_slab (ResinExecBlock * block,
                               ResinExecCtx * ctx,
                               gpointer target)
{
  gboolean just_unfollowed;

  just_unfollowed = block == NULL;
  if (just_unfollowed)
    return;

  if (!resin_exec_ctx_may_now_backpatch (ctx, block))
    return;
  if (!_resin_code_store_contains (block->store, target))
    return;

  _resin_code_store_publish_new_ic_entry (ctx->store, block->ic_entries, target,
      target);
}

static void
resin_exec_ctx_write_adjust_depth (ResinExecCtx * ctx,
                                 ResinArm64Writer * cw,
                                 gssize adj)
{
  /* ctx->depth += adj */
  if ((ctx->store->key.sink_mask & (RESIN_CALL | RESIN_RET)) == 0)
    return;

  resin_exec_ctx_write_spill_pair (ctx, cw, ARM64_REG_X16, ARM64_REG_X17);

  resin_exec_ctx_write_load_current_ctx (ctx, cw, ARM64_REG_X16);
  resin_arm64_writer_put_ldr_reg_reg_offset (cw, ARM64_REG_X17, ARM64_REG_X16,
      G_STRUCT_OFFSET (ResinExecCtx, depth));
  if (adj > 0)
  {
    resin_arm64_writer_put_add_reg_reg_imm (cw, ARM64_REG_X17,
        ARM64_REG_X17, adj);
  }
  else
  {
    resin_arm64_writer_put_sub_reg_reg_imm (cw, ARM64_REG_X17,
        ARM64_REG_X17, -adj);
  }
  resin_arm64_writer_put_str_reg_reg_offset (cw, ARM64_REG_X17, ARM64_REG_X16,
      G_STRUCT_OFFSET (ResinExecCtx, depth));

  resin_exec_ctx_write_restore_pair (ctx, cw, ARM64_REG_X16, ARM64_REG_X17);
}

/*
 * This function generates code required to search the inline cache stored in
 *
 * If there is a cache miss, however, control passes to the slow slab, and the
 */
static arm64_reg
resin_exec_block_write_inline_cache_code (ResinExecBlock * block,
                                        arm64_reg target_reg,
                                        ResinInlineCacheFallback fallback,
                                        ResinGeneratorContext * gc,
                                        ResinArm64Writer * cw,
                                        ResinArm64Writer * cws)
{
  ResinCodeStore * store = block->store;
  ResinStalker * stalker = store->stalker;
  ResinExecCtx * ctx = gc->ctx;
  ResinIcEntry ** table;
  gconstpointer miss, hit;
  arm64_reg lookup_reg;
  guint i;

  table = _resin_code_store_new_ic_table (store);
  block->ic_entries = table;
  _resin_block_recorder_note_ic_table (&store->recorder, table);

  miss = table;
  hit = (guint8 *) table + 1;

  resin_exec_ctx_write_load_current_ctx (ctx, cw, ARM64_REG_X21);
  resin_arm64_writer_put_str_reg_reg_offset (cw, ARM64_REG_X16, ARM64_REG_X21,
      resin_scratch_spill_offset (ARM64_REG_X16));
  resin_arm64_writer_put_str_reg_reg_offset (cw, ARM64_REG_X17, ARM64_REG_X21,
      resin_scratch_spill_offset (ARM64_REG_X17));

  lookup_reg = target_reg;
  if (target_reg == ARM64_REG_X21)
  {
    resin_arm64_writer_put_ldr_reg_reg_offset (cw, ARM64_REG_X17, ARM64_REG_X21,
        resin_scratch_shadow_offset (ARM64_REG_X21));
    lookup_reg = ARM64_REG_X17;
  }
  else if (target_reg == ARM64_REG_X16 || target_reg == ARM64_REG_X22 ||
      (stalker->cpu_features & RESIN_CPU_PTRAUTH) != 0)
  {
    resin_arm64_writer_put_mov_reg_reg (cw, ARM64_REG_X17, target_reg);
    lookup_reg = ARM64_REG_X17;
  }
  if ((stalker->cpu_features & RESIN_CPU_PTRAUTH) != 0)
    resin_arm64_writer_put_xpaci_reg (cw, ARM64_REG_X17);

  for (i = 0; i != stalker->ic_entries; i++)
  {
    resin_arm64_writer_put_ldr_reg_address (cw, ARM64_REG_X16,
        RESIN_ADDRESS (&table[i]));
    resin_arm64_writer_put_ldr_reg_reg_offset (cw, ARM64_REG_X16,
        ARM64_REG_X16, 0);
    resin_arm64_writer_put_cbz_reg_label (cw, ARM64_REG_X16, miss);
    resin_arm64_writer_put_ldr_reg_reg_offset (cw, ARM64_REG_X22,
        ARM64_REG_X16, G_STRUCT_OFFSET (ResinIcEntry, real_start));
    resin_arm64_writer_put_eor_reg_reg_reg (cw, ARM64_REG_X22, ARM64_REG_X22,
        lookup_reg);
    resin_arm64_writer_put_cbz_reg_label (cw, ARM64_REG_X22, hit);
  }

  resin_arm64_writer_put_label (cw, miss);
  resin_write_branch_target_lookup (store->branch_target_index_bits, fallback,
      lookup_reg, hit, cw);
  resin_write_restore_ic_scratch_regs (cw);
  resin_exec_block_write_slab_transfer_code (cw, cws);
  resin_exec_ctx_write_restore_pair (ctx, cws, ARM64_REG_X16, ARM64_REG_X17);

  resin_arm64_writer_put_label (cw, hit);
  resin_arm64_writer_put_ldr_reg_reg_offset (cw, ARM64_REG_X17, ARM64_REG_X16,
      G_STRUCT_OFFSET (ResinIcEntry, code_start));
  resin_write_restore_ic_scratch_regs (cw);

  return ARM64_REG_X17;
}

static void
resin_write_branch_target_lookup (guint index_bits,
                                ResinInlineCacheFallback fallback,
                                arm64_reg lookup_reg,
                                gconstpointer hit,
                                ResinArm64Writer * cw)
{
  gconstpointer miss = cw->code + 1;
  gsize targets_offset;

  targets_offset = (fallback == RESIN_INLINE_CACHE_FALLBACK_CALL_TARGETS)
      ? G_STRUCT_OFFSET (ResinExecCtx, call_targets)
      : G_STRUCT_OFFSET (ResinExecCtx, jump_targets);

  resin_arm64_writer_put_ldr_reg_reg_offset (cw, ARM64_REG_X22, ARM64_REG_X21,
      targets_offset);
  resin_arm64_writer_put_ubfm (cw, ARM64_REG_X16, lookup_reg, 2,
      2 + index_bits - 1);
  resin_arm64_writer_put_lsl_reg_imm (cw, ARM64_REG_X16, ARM64_REG_X16, 3);
  resin_arm64_writer_put_add_reg_reg_reg (cw, ARM64_REG_X16, ARM64_REG_X22,
      ARM64_REG_X16);
  resin_arm64_writer_put_ldr_reg_reg (cw, ARM64_REG_X16, ARM64_REG_X16);
  resin_arm64_writer_put_cbz_reg_label (cw, ARM64_REG_X16, miss);
  resin_arm64_writer_put_ldr_reg_reg_offset (cw, ARM64_REG_X22, ARM64_REG_X16,
      G_STRUCT_OFFSET (ResinIcEntry, real_start));
  resin_arm64_writer_put_eor_reg_reg_reg (cw, ARM64_REG_X22, ARM64_REG_X22,
      lookup_reg);
  resin_arm64_writer_put_cbz_reg_label (cw, ARM64_REG_X22, hit);
  resin_arm64_writer_put_label (cw, miss);
}

static void
resin_write_restore_ic_scratch_regs (ResinArm64Writer * cw)
{
  resin_arm64_writer_put_ldr_reg_reg_offset (cw, ARM64_REG_X22, ARM64_REG_X21,
      resin_scratch_shadow_offset (ARM64_REG_X22));
  resin_arm64_writer_put_ldr_reg_reg_offset (cw, ARM64_REG_X21, ARM64_REG_X21,
      resin_scratch_shadow_offset (ARM64_REG_X21));
}

static void
resin_exec_block_write_call_event_code (ResinExecBlock * block,
                                      const ResinBranchTarget * target,
                                      ResinGeneratorContext * gc,
                                      ResinCodeContext cc)
{
  ResinArm64Writer * cw = gc->code_writer;

  resin_exec_block_open_prolog (block, RESIN_PROLOG_FULL, gc, cw);

  resin_exec_block_write_load_branch_target (block, target, gc, gc->code_writer);
  resin_write_load_ctx_from_prolog_frame (cw, ARM64_REG_X0);

  resin_arm64_writer_put_call_address_with_arguments (cw,
      RESIN_ADDRESS (resin_exec_ctx_emit_call_event), 4,
      RESIN_ARG_REGISTER, ARM64_REG_X0,
      RESIN_ARG_ADDRESS, RESIN_ADDRESS (gc->instruction->start),
      RESIN_ARG_REGISTER, ARM64_REG_X15,
      RESIN_ARG_REGISTER, ARM64_REG_X20);

  resin_exec_block_write_unfollow_check_code (block, gc, cc);
}

static void
resin_exec_block_write_ret_event_code (ResinExecBlock * block,
                                     ResinGeneratorContext * gc,
                                     ResinCodeContext cc)
{
  resin_exec_block_open_prolog (block, RESIN_PROLOG_FULL, gc, gc->code_writer);

  resin_load_real_register_into (ARM64_REG_X2, ARM64_REG_LR, gc,
      gc->code_writer);
  resin_write_load_ctx_from_prolog_frame (gc->code_writer, ARM64_REG_X0);

  resin_arm64_writer_put_call_address_with_arguments (gc->code_writer,
      RESIN_ADDRESS (resin_exec_ctx_emit_ret_event), 4,
      RESIN_ARG_REGISTER, ARM64_REG_X0,
      RESIN_ARG_ADDRESS, RESIN_ADDRESS (gc->instruction->start),
      RESIN_ARG_REGISTER, ARM64_REG_X2,
      RESIN_ARG_REGISTER, ARM64_REG_X20);

  resin_exec_block_write_unfollow_check_code (block, gc, cc);
}

static void
resin_exec_block_write_exec_event_code (ResinExecBlock * block,
                                      ResinGeneratorContext * gc,
                                      ResinCodeContext cc)
{
  resin_exec_block_open_prolog (block, RESIN_PROLOG_FULL, gc, gc->code_writer);
  resin_write_load_ctx_from_prolog_frame (gc->code_writer, ARM64_REG_X0);

  resin_arm64_writer_put_call_address_with_arguments (gc->code_writer,
      RESIN_ADDRESS (resin_exec_ctx_emit_exec_event), 3,
      RESIN_ARG_REGISTER, ARM64_REG_X0,
      RESIN_ARG_ADDRESS, RESIN_ADDRESS (gc->instruction->start),
      RESIN_ARG_REGISTER, ARM64_REG_X20);

  resin_exec_block_write_unfollow_check_code (block, gc, cc);
}

static void
resin_exec_block_write_block_event_code (ResinExecBlock * block,
                                       ResinGeneratorContext * gc,
                                       ResinCodeContext cc)
{
  resin_exec_block_open_prolog (block, RESIN_PROLOG_FULL, gc, gc->code_writer);
  resin_write_load_ctx_from_prolog_frame (gc->code_writer, ARM64_REG_X0);

  resin_arm64_writer_put_call_address_with_arguments (gc->code_writer,
      RESIN_ADDRESS (resin_exec_ctx_emit_block_event), 3,
      RESIN_ARG_REGISTER, ARM64_REG_X0,
      RESIN_ARG_ADDRESS, RESIN_ADDRESS (block),
      RESIN_ARG_REGISTER, ARM64_REG_X20);

  resin_exec_block_write_unfollow_check_code (block, gc, cc);
}

static void
resin_exec_block_write_unfollow_check_code (ResinExecBlock * block,
                                          ResinGeneratorContext * gc,
                                          ResinCodeContext cc)
{
  ResinArm64Writer * cw = gc->code_writer;
  gconstpointer beach = cw->code + 1;

  if (cc != RESIN_CODE_INTERRUPTIBLE)
    return;

  if (resin_arm64_relocator_is_ip_reg_live_at (gc->relocator,
        RESIN_ADDRESS (gc->instruction->start)))
  {
    return;
  }

  resin_write_load_ctx_from_prolog_frame (cw, ARM64_REG_X0);
  resin_arm64_writer_put_call_address_with_arguments (cw,
      RESIN_ADDRESS (resin_exec_ctx_maybe_unfollow), 2,
      RESIN_ARG_REGISTER, ARM64_REG_X0,
      RESIN_ARG_ADDRESS, RESIN_ADDRESS (gc->instruction->start));
  resin_arm64_writer_put_cbz_reg_label (cw, ARM64_REG_X0, beach);

  resin_code_store_write_epilog_loading_resume_at (block->store,
      gc->opened_prolog, FALSE, cw);
  resin_arm64_writer_put_br_reg_no_auth (cw, ARM64_REG_X17);

  resin_arm64_writer_put_label (cw, beach);
}

static void
resin_exec_block_maybe_write_call_probe_code (ResinExecBlock * block,
                                            ResinGeneratorContext * gc)
{
  ResinStalker * stalker = block->store->stalker;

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
  resin_write_load_ctx_from_prolog_frame (gc->code_writer, ARM64_REG_X1);

  resin_arm64_writer_put_call_address_with_arguments (gc->code_writer,
      RESIN_ADDRESS (resin_exec_block_invoke_call_probes), 3,
      RESIN_ARG_ADDRESS, RESIN_ADDRESS (block),
      RESIN_ARG_REGISTER, ARM64_REG_X1,
      RESIN_ARG_REGISTER, ARM64_REG_X20);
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

  d.target_address = target_address;
  d.return_address = GSIZE_TO_POINTER (cpu_context->lr);
  d.stack_data = GSIZE_TO_POINTER (cpu_context->sp);
  d.cpu_context = cpu_context;

  cpu_context->pc = GPOINTER_TO_SIZE (target_address);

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
                            ResinArm64Writer * cw)
{
  if (gc->opened_prolog >= type)
    return;

  /* We don't want to handle this case for performance reasons */
  g_assert (gc->opened_prolog == RESIN_PROLOG_NONE);

  if (type == RESIN_PROLOG_FULL)
    resin_generator_context_release_user_data_reg (gc, cw);

  gc->opened_prolog = type;

  resin_exec_ctx_write_prolog (gc->ctx, type, cw);
}

static void
resin_exec_block_close_prolog (ResinExecBlock * block,
                             ResinGeneratorContext * gc,
                             ResinArm64Writer * cw)
{
  if (gc->opened_prolog == RESIN_PROLOG_NONE)
    return;

  resin_code_store_write_epilog (block->store, gc->opened_prolog, cw);

  gc->opened_prolog = RESIN_PROLOG_NONE;
}

static void
resin_exec_block_close_prolog_loading_resume_at (ResinExecBlock * block,
                                               ResinGeneratorContext * gc,
                                               ResinArm64Writer * cw)
{
  resin_code_store_write_epilog_loading_resume_at (block->store,
      gc->opened_prolog, TRUE, cw);

  gc->opened_prolog = RESIN_PROLOG_NONE;
}

static gpointer
resin_find_thread_exit_implementation (void)
{
#if defined (HAVE_DARWIN)
  return resin_arm64_reader_find_next_bl_target (GSIZE_TO_POINTER (
        resin_strip_code_address (resin_module_find_export_by_name (
            resin_process_get_libc_module (), "pthread_exit"))));
#elif defined (HAVE_GLIBC)
  return GSIZE_TO_POINTER (resin_module_find_export_by_name (
        resin_process_get_libc_module (),
        "__call_tls_dtors"));
#elif defined (HAVE_ANDROID)
  return GSIZE_TO_POINTER (resin_module_find_export_by_name (
        resin_process_get_libc_module (),
        "pthread_exit"));
#elif defined (HAVE_FREEBSD)
  ResinAddress result;
  ResinModule * libthr;

  libthr = resin_process_find_module_by_name ("/lib/libthr.so.3");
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
  return resin_strip_code_pointer (resin_barebone_query_thread_exit_routine ());
#else
  return NULL;
#endif
}

static void
resin_reset_code_writer (ResinArm64Writer * cw,
                       gpointer code,
                       gssize writable_delta,
                       ResinDataSlab * pool)
{
  resin_arm64_writer_reset (cw, (guint8 *) code + writable_delta);
  cw->pc = RESIN_ADDRESS (code);

  if (pool != NULL)
  {
    cw->literal_pool = _resin_slab_cursor (&pool->slab);
    cw->literal_pool_pc = RESIN_ADDRESS (cw->literal_pool);
  }
  else
  {
    cw->literal_pool = NULL;
    cw->literal_pool_pc = 0;
  }
}

static void
resin_sync_literal_pool (ResinArm64Writer * cw,
                       ResinDataSlab * pool)
{
  gsize used = (guint8 *) cw->literal_pool - pool->slab.data;

  pool->slab.offset = RESIN_ALIGN_SIZE (used, 8);
}

static gpointer
resin_reserve_literal_pool_data (ResinArm64Writer * cw,
                               gsize size,
                               ResinAddress * address)
{
  guint8 * location;

  location = RESIN_ALIGN_POINTER (guint8 *, cw->literal_pool, 8);
  *address = cw->literal_pool_pc + (location - (guint8 *) cw->literal_pool);

  cw->literal_pool = location + size;
  cw->literal_pool_pc = *address + size;

  return location;
}
