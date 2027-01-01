/*
 * Copyright (C) 2009-2026 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 * Copyright (C) 2023 Håvard Sørbø <havard@hsorbo.no>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#include "resinstalker.h"

#include "resin-init.h"
#include "resinarmreg.h"
#include "resinarmreader.h"
#include "resinarmwriter-priv.h"
#include "resincodestore-priv.h"
#include "resinmemory.h"
#include "resinmemory-priv.h"
#include "resinunwindbroker-priv.h"
#ifdef HAVE_GLIBC
# include "backend-linux/resinlinux-priv.h"
#endif
#include "resinthumbreader.h"
#include "resinthumbwriter-priv.h"

#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#ifdef HAVE_SYS_AUXV_H
# include <sys/auxv.h>
#endif
#ifdef HAVE_QNX
# include <sys/storage.h>
# include <sys/syspage.h>
#endif
#ifdef G_OS_NONE
# include "resin/resinbarebone.h"
#endif
#ifdef HAVE_LINUX
# include <unwind.h>
# include <sys/syscall.h>
# ifndef __NR_clone3
#  define __NR_clone3 435
# endif
#endif

#define RESIN_CODE_SLAB_SIZE_INITIAL  (128 * 1024)
#define RESIN_POOL_SLAB_SIZE_INITIAL  (64 * 1024)
#define RESIN_SLOW_SLAB_SIZE_INITIAL  (128 * 1024)
#define RESIN_DATA_SLAB_SIZE_INITIAL  (RESIN_CODE_SLAB_SIZE_INITIAL / 5)
#define RESIN_DATA_SLAB_SIZE_DYNAMIC  (RESIN_STALKER_CODE_SLAB_SIZE_DYNAMIC / 5)
#define RESIN_SCRATCH_SLAB_SIZE       16384
#define RESIN_SHARED_CODE_RANGE_SIZE  (32 * 1024 * 1024)
#define RESIN_PRIVATE_CODE_RANGE_SIZE (384 * 1024)
#define RESIN_EXEC_BLOCK_MIN_CAPACITY 1024
#define RESIN_EXEC_BLOCK_MIN_SLOW_CAPACITY 2048
#define RESIN_EXEC_BLOCK_MIN_POOL_CAPACITY 2048
#define RESIN_CLONE_SVC_STANZA_COUNT  32

#if __ARM_ARCH >= 7
# define RESIN_ARM_ENTRY_NOP 0xe320f000
#else
# define RESIN_ARM_ENTRY_NOP 0xe1a00000
#endif
#define RESIN_ARM_ENTRY_HINT_NOP    0xe320f000
#define RESIN_ARM_ENTRY_TO_BODY     0xeaffffff
#define RESIN_ARM_ENTRY_TO_VENEER   0xeafffffc
#define RESIN_CACHE_IMAGE_SPAN_SIZE (16 * 1024 * 1024)
#if __ARM_ARCH_ISA_THUMB >= 2
# define RESIN_THUMB_ENTRY_NOP      0xbf00
#else
# define RESIN_THUMB_ENTRY_NOP      0x46c0
#endif
#define RESIN_THUMB_ENTRY_HINT_NOP  0xbf00
#define RESIN_THUMB_ENTRY_TO_BODY   0xe7ff
#define RESIN_THUMB_ENTRY_TO_VENEER \
    (0xe000 | (0x800 - ((RESIN_ENTRY_VENEER_SIZE + 4) / 2)))

#define RESIN_INSTRUCTION_OFFSET_NONE (-1)

#define RESIN_ARM_DMB_ISH 0xf57ff05b
#define RESIN_ARM_CP15_DMB_R3 0xee073fba
#define RESIN_ARM_CODE_ALU_WRITES_INTERWORK (1U << 31)
#define RESIN_HWCAP_TLS (1U << 15)

#define RESIN_EXEC_CTX_CELL 0
#define RESIN_THREAD_CELL_OFFSET_LIMIT 4096
#define RESIN_THUMB1_LOAD_OFFSET_LIMIT 128
#define RESIN_ARM_MVN_REG_REG 0xe1e00000
#define RESIN_THUMB2_MVN_REG_REG 0xea6f
#define RESIN_THUMB2_THREAD_WALK_SIZE_LIMIT \
    (RESIN_INVALIDATE_STUB_SIZE - 12)
#define RESIN_KERNEL_CALL_ERROR_RETURN_OFFSET 4
#define RESIN_PSR_IT_MASK 0x0600fc00
#define RESIN_INFECT_MAX_ATTEMPTS 100

typedef enum _ResinSuccession ResinSuccession;
typedef enum _ResinLookupKeyForm ResinLookupKeyForm;
typedef enum _ResinIcFallback ResinIcFallback;
typedef struct _ResinInfectContext ResinInfectContext;
typedef struct _ResinDisinfectContext ResinDisinfectContext;
typedef enum _ResinRunHijackOutcome ResinRunHijackOutcome;
typedef struct _ResinRunHijack ResinRunHijack;
typedef struct _ResinActivation ResinActivation;
typedef struct _ResinCallProbe ResinCallProbe;

typedef guint ResinArmPrologMode;
typedef guint ResinPrologState;
typedef guint ResinIteratorState;
typedef struct _ResinGeneratorContext ResinGeneratorContext;
typedef struct _ResinInstruction ResinInstruction;
typedef guint ResinBranchTargetType;
typedef guint ResinArmMode;
typedef struct _ResinBranchTarget ResinBranchTarget;
typedef struct _ResinBranchDirectAddress ResinBranchDirectAddress;
typedef struct _ResinBranchDirectRegOffset ResinBranchDirectRegOffset;
typedef struct _ResinBranchDirectRegShift ResinBranchDirectRegShift;
typedef struct _ResinBranchDirectAlu ResinBranchDirectAlu;
typedef struct _ResinBranchIndirectRegOffset ResinBranchIndirectRegOffset;
typedef struct _ResinBranchIndirectRegShift ResinBranchIndirectRegShift;
typedef struct _ResinBranchIndirectPcrelTable ResinBranchIndirectPcrelTable;
typedef struct _ResinWriteback ResinWriteback;
typedef guint ResinBackpatchType;

typedef gboolean (* ResinCheckExcludedFunc) (ResinExecCtx * ctx,
    gconstpointer address);
typedef gpointer (* ResinExecCtxReplaceCurrentBlockFunc) (ResinExecCtx * ctx,
    ResinExecBlock * block, gpointer start_address, gpointer from_insn);
typedef void (* ResinExecCtxBackpatchFunc) (ResinExecBlock * block,
    ResinExecCtx * ctx, ResinExecBlock * from, gpointer from_insn);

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

enum _ResinLookupKeyForm
{
  RESIN_LOOKUP_KEY_AS_IS,
  RESIN_LOOKUP_KEY_WORD_ALIGNED,
  RESIN_LOOKUP_KEY_THUMB
};

enum _ResinIcFallback
{
  RESIN_IC_FALLBACK_JUMP_TARGETS,
  RESIN_IC_FALLBACK_CALL_TARGETS
};

struct _ResinInfectContext
{
  ResinExecCtx * exec_ctx;
  gboolean busy;
};

struct _ResinDisinfectContext
{
  ResinExecCtx * exec_ctx;
  gboolean success;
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

#define RESIN_SCRATCH_REG_COUNT 4
#define RESIN_STALKER_STACK_SIZE (256 * 1024)
#define RESIN_FRAME_OFFSET_FROM_CPU_CONTEXT sizeof (ResinCpuContext)

static void resin_generator_context_release_borrowed_regs (ResinExecBlock * block,
    ResinGeneratorContext * gc);
static void resin_generator_context_release_regs (ResinExecBlock * block,
    ResinGeneratorContext * gc, guint16 mask);
static void resin_generator_context_lend_scratch_regs (ResinGeneratorContext * gc,
    guint16 withheld);
static void resin_generator_context_withhold_scratch_regs (
    ResinGeneratorContext * gc);
static void resin_generator_context_collect_clobbered_regs (
    ResinGeneratorContext * gc);
static void resin_generator_context_put_load_user_data (
    ResinGeneratorContext * gc, arm_reg reg);
static void resin_generator_context_write_through_insn (ResinExecBlock * block,
    ResinGeneratorContext * gc);
static void resin_generator_context_write_through_mask (ResinExecBlock * block,
    ResinGeneratorContext * gc, guint16 mask);
static void resin_generator_context_write_through (ResinExecBlock * block,
    ResinGeneratorContext * gc, const arm_reg * written, guint num_written);
static arm_reg resin_generator_context_pick_write_through_base (
    ResinExecBlock * block, ResinGeneratorContext * gc, const arm_reg * written,
    guint num_written);
static arm_reg resin_find_write_through_base (ResinGeneratorContext * gc,
    const arm_reg * written, guint num_written);
static arm_reg resin_generator_context_pick_user_data_reg (
    ResinGeneratorContext * gc);
static csh resin_instruction_capstone (ResinGeneratorContext * gc);
static guint16 resin_insn_written_scratch_mask (ResinGeneratorContext * gc,
    const cs_insn * insn);
static guint16 resin_insn_touched_scratch_mask (ResinGeneratorContext * gc,
    const cs_insn * insn);
static void resin_insn_get_scratch_access (ResinGeneratorContext * gc,
    const cs_insn * insn, guint16 * read, guint16 * written);
static guint16 resin_scratch_mask_of_regs (const uint16_t * regs,
    guint n_regs);
static guint16 resin_scratch_mask_of_unannotated_operands (
    const cs_insn * insn);
static arm_reg resin_insn_writeback_base (const cs_insn * insn);
static gboolean resin_insn_is_post_indexed_by_register (const cs_insn * insn);
static guint16 resin_instruction_written_scratch_mask (
    ResinGeneratorContext * gc);
static guint16 resin_instruction_touched_scratch_mask (
    ResinGeneratorContext * gc);
static void resin_instruction_ensure_scratch_access (ResinGeneratorContext * gc);
static void resin_generator_context_put_load_frame (ResinGeneratorContext * gc,
    ResinExecCtx * ctx, arm_reg reg);
static void resin_generator_context_put_ldr_offset (ResinGeneratorContext * gc,
    arm_reg dst_reg, arm_reg base_reg, gint offset);
static void resin_generator_context_put_str_offset (ResinGeneratorContext * gc,
    arm_reg src_reg, arm_reg base_reg, gint offset);
static void resin_generator_context_put_add_reg_reg_imm (ResinGeneratorContext * gc,
    arm_reg dst_reg, arm_reg src_reg, guint imm);
static void resin_generator_context_put_sub_reg_reg_imm (ResinGeneratorContext * gc,
    arm_reg dst_reg, arm_reg src_reg, guint imm);
static void resin_generator_context_put_load_real_register (
    ResinGeneratorContext * gc, arm_reg value_reg, arm_reg source_register);
static void resin_generator_context_put_store_real_register (
    ResinGeneratorContext * gc, arm_reg target_register, arm_reg value_reg);
static void resin_generator_context_put_pop_into_cpu_context (
    ResinGeneratorContext * gc, const ResinBranchIndirectRegOffset * value,
    guint16 mask);
static void resin_generator_context_put_adjust_reg (ResinGeneratorContext * gc,
    arm_reg reg, gssize delta);
static gint resin_scratch_shadow_offset (arm_reg reg);
static gboolean resin_is_scratch_reg (arm_reg reg);
static gint resin_cpu_context_offset_of (arm_reg reg);
static arm_reg resin_arm_reg_from_index (guint index);
static void resin_exec_ctx_seed_scratch_shadow_from_cpu_context (
    ResinExecCtx * ctx, const ResinCpuContext * cpu_context);
static void resin_exec_ctx_seed_scratch_shadow (ResinExecCtx * ctx,
    const guint32 * scratch_values);
static void resin_exec_ctx_complete_activation (ResinExecCtx * ctx);
static gboolean resin_mask_has_all_scratch_regs (guint16 mask);

static const arm_reg resin_scratch_regs[RESIN_SCRATCH_REG_COUNT] = {
  ARM_REG_R3, ARM_REG_R6, ARM_REG_R9, ARM_REG_R11
};

static const guint32 resin_cache_image_far_link_stub[] = {
  GUINT32_TO_LE (0xe59f3010), /* ldr r3, [pc, #16] */
  GUINT32_TO_LE (0xe08f3003), /* add r3, pc, r3    */
  GUINT32_TO_LE (0xe5933000), /* ldr r3, [r3]      */
  GUINT32_TO_LE (0xe5933000), /* ldr r3, [r3]      */
  GUINT32_TO_LE (0xe1a00000), /* nop               */
  GUINT32_TO_LE (0xe12fff13), /* bx r3             */
  0x00000000,                 /* literal offset    */
  0x00000000,                 /* padding           */
};

static const guint32 resin_cache_image_late_link_stub[] = {
  GUINT32_TO_LE (0xe59f3010), /* ldr r3, [pc, #16]       */
  GUINT32_TO_LE (0xe08f3003), /* add r3, pc, r3          */
  GUINT32_TO_LE (0xe5933000), /* ldr r3, [r3]            */
  GUINT32_TO_LE (0xe16f3f13), /* clz r3, r3              */
  GUINT32_TO_LE (0xe1a032a3), /* lsr r3, r3, #5          */
  GUINT32_TO_LE (0xe08ff203), /* add pc, pc, r3, lsl #4  */
  0x00000000,                 /* cell offset             */
  GUINT32_TO_LE (0xe59f3014), /* ldr r3, [pc, #20]       */
  GUINT32_TO_LE (0xe08f3003), /* add r3, pc, r3          */
  GUINT32_TO_LE (0xe5933000), /* ldr r3, [r3]            */
  GUINT32_TO_LE (0xe12fff13), /* bx r3                   */
  GUINT32_TO_LE (0xe59f3008), /* ldr r3, [pc, #8]        */
  GUINT32_TO_LE (0xe08f3003), /* add r3, pc, r3          */
  GUINT32_TO_LE (0xe12fff13), /* bx r3                   */
  0x00000000,                 /* cell offset             */
  0x00000000,                 /* miss offset             */
};

struct _ResinExecCtxFrame
{
  guint32 scratch_shadow[RESIN_SCRATCH_REG_COUNT];
  gpointer app_stack;
  gpointer resume_at;
  gpointer spill_lr;
  guint32 svc_cpsr;
  gpointer kuh_target;
  gpointer user_data;
  ResinExecCtx * ctx;
  gpointer prolog_lr;
  gpointer epilog_return;
  ResinIcEntry ** jump_targets;
  ResinIcEntry ** call_targets;
  gpointer lookup_key;
};

enum _ResinExecCtxState
{
  RESIN_EXEC_CTX_ACTIVE,
  RESIN_EXEC_CTX_UNFOLLOW_PENDING,
  RESIN_EXEC_CTX_DESTROY_PENDING
};

enum _ResinExecCtxPurpose
{
  RESIN_EXEC_CTX_FOR_FOLLOW,
  RESIN_EXEC_CTX_FOR_RUN_ON_THREAD
};

struct _ResinExecFrame
{
  gpointer real_address;
};

enum _ResinArmPrologMode
{
  RESIN_ARM_PROLOG_ATTACHED,
  RESIN_ARM_PROLOG_ATTACHING,
  RESIN_ARM_PROLOG_IN_PLACE
};

enum _ResinPrologState
{
  RESIN_PROLOG_CLOSED,
  RESIN_PROLOG_OPEN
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
  gboolean is_thumb;

  ResinArmRelocator * arm_relocator;
  ResinArmWriter * arm_writer;
  ResinArmWriter * arm_slow_writer;

  ResinThumbRelocator * thumb_relocator;
  ResinThumbWriter * thumb_writer;
  ResinThumbWriter * thumb_slow_writer;

  gconstpointer activation_target;
  gpointer continuation_real_address;
  arm_reg user_data_reg;
  guint16 borrowed_regs;
};

struct _ResinInstruction
{
  const cs_insn * ci;
  guint8 * start;
  guint8 * end;

  gboolean scratch_access_known;
  guint16 scratch_read;
  guint16 scratch_written;
};

struct _ResinStalkerIterator
{
  ResinExecCtx * exec_context;
  ResinExecBlock * exec_block;
  ResinGeneratorContext * generator_context;

  ResinInstruction instruction;
  ResinIteratorState state;
  gsize data_size;
};

enum _ResinBranchTargetType
{
  RESIN_TARGET_DIRECT_ADDRESS,
  RESIN_TARGET_DIRECT_REG_OFFSET,
  RESIN_TARGET_DIRECT_REG_SHIFT,
  RESIN_TARGET_DIRECT_ALU,
  RESIN_TARGET_INDIRECT_REG_OFFSET,
  RESIN_TARGET_INDIRECT_REG_SHIFT,
  RESIN_TARGET_INDIRECT_PCREL_TABLE
};

enum _ResinArmMode
{
  RESIN_ARM_MODE_AUTO,
  RESIN_ARM_MODE_CURRENT
};

struct _ResinBranchDirectAddress
{
  gpointer address;
};

struct _ResinBranchDirectRegOffset
{
  arm_reg reg;
  gssize offset;
  ResinArmMode mode;
};

struct _ResinBranchDirectRegShift
{
  arm_reg base;
  arm_reg index;
  gboolean subtracted;
  arm_shifter shifter;
  guint32 shift_value;
};

struct _ResinBranchDirectAlu
{
  guint32 instruction;
};

struct _ResinBranchIndirectRegOffset
{
  arm_reg reg;
  gssize offset;
  gssize write_back_offset;
};

struct _ResinBranchIndirectRegShift
{
  arm_reg base;
  arm_reg index;
  gboolean subtracted;
  arm_shifter shifter;
  guint32 shift_value;
};

struct _ResinBranchIndirectPcrelTable
{
  arm_reg base;
  arm_reg index;
  guint element_size;
};

struct _ResinBranchTarget
{
  ResinBranchTargetType type;

  union
  {
    ResinBranchDirectAddress direct_address;
    ResinBranchDirectRegOffset direct_reg_offset;
    ResinBranchDirectRegShift direct_reg_shift;
    ResinBranchDirectAlu direct_alu;
    ResinBranchIndirectRegOffset indirect_reg_offset;
    ResinBranchIndirectRegShift indirect_reg_shift;
    ResinBranchIndirectPcrelTable indirect_pcrel_table;
  } value;
};

struct _ResinWriteback
{
  arm_reg target;
  gssize offset;
};

enum _ResinBackpatchType
{
  RESIN_BACKPATCH_ARM,
  RESIN_BACKPATCH_THUMB,
  RESIN_BACKPATCH_INLINE_CACHE,
  RESIN_BACKPATCH_CALL_INLINE_CACHE,
};

struct _ResinBackpatch
{
  ResinBackpatchType type;
  gpointer to;
  gpointer from;
  gpointer from_insn;
  gsize code_offset;
  ResinPrologState opened_prolog;
};

enum _ResinArmFixupForm
{
  RESIN_ARM_FIXUP_FORM_UNRELOCATABLE = RESIN_CACHED_FIXUP_FORM_BACKEND_FIRST,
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
G_GNUC_INTERNAL gpointer _resin_stalker_do_follow_me (ResinStalker * self,
    ResinStalkerTransformer * transformer, ResinEventSink * sink,
    gpointer ret_addr, const guint32 * scratch_values);
static void resin_stalker_unfollow_exec_ctx (ResinStalker * self,
    ResinExecCtx * ctx);
static gboolean resin_stalker_queue_behind_departing_exec_ctx (
    ResinStalker * self, ResinExecCtx * ctx);
static ResinSuccession resin_stalker_try_queue_exec_ctx (ResinStalker * self,
    ResinExecCtx * ctx, ResinExecCtx ** active);
static void resin_stalker_infect (ResinThreadId thread_id,
    ResinCpuContext * cpu_context, gpointer user_data);
static gpointer resin_exec_ctx_write_infect_thunk (ResinExecCtx * ctx);
static void resin_stalker_disinfect (ResinThreadId thread_id,
    ResinCpuContext * cpu_context, gpointer user_data);
static void resin_exec_ctx_request_departure (ResinExecCtx * ctx);
static void resin_exec_ctx_hold_imminent_departure (ResinThreadId thread_id,
    ResinCpuContext * cpu_context, gpointer user_data);
static gboolean resin_is_next_to_system_call (gconstpointer pc,
    ResinExecBlockFlags mode);
G_GNUC_INTERNAL gpointer _resin_stalker_do_activate (ResinStalker * self,
    gconstpointer target, gpointer ret_addr, const guint32 * scratch_values);
G_GNUC_INTERNAL gpointer _resin_stalker_do_deactivate (ResinStalker * self,
    gpointer ret_addr);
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
static void resin_run_hijack_init (ResinRunHijack * hijack, ResinExecCtx * ctx);
static void resin_run_hijack_release_holds (ResinRunHijack * hijack);
static void resin_exec_ctx_hijack_for_run (ResinThreadId thread_id,
    ResinCpuContext * cpu_context, gpointer user_data);
static gboolean resin_run_hijack_is_busy (ResinRunHijack * hijack,
    gconstpointer pc, gconstpointer sp);
static gboolean resin_is_within (gconstpointer base, gsize size,
    gconstpointer address);
static void resin_exec_ctx_retire_run (ResinExecCtx * ctx);

static ResinExecCtx * resin_stalker_create_exec_ctx (ResinStalker * self,
    ResinThreadId thread_id, ResinExecCtxPurpose purpose,
    ResinStalkerTransformer * transformer, ResinEventSink * sink);
static void resin_stalker_destroy_exec_ctx (ResinStalker * self, ResinExecCtx * ctx);
static void resin_stalker_destroy_unlinked_exec_ctx (ResinStalker * self,
    ResinExecCtx * ctx);
static void resin_stalker_await_run_holds (ResinStalker * self, ResinExecCtx * ctx);
static void resin_stalker_attach_exec_ctx (ResinExecCtx * ctx);
static void resin_stalker_detach_exec_ctx (void);
static ResinExecCtx * resin_stalker_get_exec_ctx (void);
static gint32 resin_thread_cell_get_frame_offset (
    const ResinThreadCellLayout * layout);
static ResinExecCtx * resin_stalker_find_exec_ctx_by_thread_id (ResinStalker * self,
    ResinThreadId thread_id);
static ResinExecCtx * resin_stalker_find_exec_ctx_by_stack_address (
    ResinStalker * self, ResinThreadId thread_id, gsize address);

static ResinArmAddressing resin_stalker_choose_call_addressing (
    ResinStalker * self, const ResinCodeStoreKey * key);
static void resin_copy_arm_references (ResinMetalArray * references,
    ResinMetalArray * log, guint start);
static void resin_remove_matching_arm_reference (ResinMetalArray * references,
    const ResinArmReference * reference);
static void resin_append_code_references (ResinMetalArray * references,
    ResinMetalArray * log, guint start);

static ResinAddress resin_stalker_translate_unwind_pc (
    ResinUnwindPcTranslator * translator, ResinAddress code_address);
static gboolean resin_stalker_install_unwind_resume_context (
    ResinUnwindPcTranslator * translator, gpointer unwind_context,
    ResinAddress real_resume_ip);

static ResinExecCtx * resin_exec_ctx_new (ResinStalker * self, ResinThreadId thread_id,
    ResinStalkerTransformer * transformer, ResinEventSink * sink);
static void resin_exec_ctx_select_branch_targets (ResinExecCtx * ctx);
static gboolean resin_exec_ctx_consults_switch_callback (ResinExecCtx * ctx);
static void resin_exec_ctx_withhold_branch_targets (ResinExecCtx * ctx);
static gboolean resin_exec_ctx_uses_branch_targets (ResinExecCtx * ctx);
static void resin_exec_ctx_write_thunks (ResinExecCtx * ctx);
static void resin_exec_ctx_put_departure_thunk (ResinExecCtx * ctx,
    ResinArmWriter * cw);
#ifdef HAVE_LINUX
static void resin_exec_ctx_put_kuser_stubs (ResinExecCtx * ctx,
    ResinArmWriter * cw);
static void resin_exec_ctx_put_kuser_stub (ResinExecCtx * ctx, guint32 helper,
    gconstpointer miss, ResinArmWriter * cw);
static void resin_exec_ctx_put_kuser_return_miss (ResinExecCtx * ctx,
    ResinArmWriter * cw);
static void resin_exec_ctx_publish_kuser_stubs (ResinExecCtx * ctx);
static void resin_exec_ctx_publish_return_target (ResinExecCtx * ctx);
#endif
static gpointer resin_stalker_obtain_departure_gate (ResinStalker * self);
static gpointer resin_stalker_create_departure_gate (ResinStalker * self);
static gboolean resin_cpu_implements_armv7 (void);
static gboolean resin_cpu_has_thread_register (void);
static void resin_stalker_deinit_departure_gate (void);
static void resin_exec_ctx_free (ResinExecCtx * ctx);
static void resin_exec_ctx_dispose (ResinExecCtx * ctx);
static gboolean resin_exec_ctx_maybe_unfollow (ResinExecCtx * ctx,
    gpointer resume_at);
static void resin_exec_ctx_unfollow (ResinExecCtx * ctx, gpointer resume_at);
static void resin_exec_ctx_retire (ResinExecCtx * ctx, gpointer resume_at);
static void resin_exec_ctx_release_departure_hold (ResinExecCtx * ctx);
static ResinExecCtx * resin_exec_ctx_close_succession (ResinExecCtx * ctx);
static gpointer resin_exec_ctx_take_over (ResinExecCtx * ctx,
    ResinExecCtx * predecessor, gpointer real_address);
static void resin_exec_ctx_retire_unentered (ResinExecCtx * ctx);
static void resin_exec_ctx_mark_departed (ResinExecCtx * ctx);
static gboolean resin_exec_ctx_has_departed (ResinExecCtx * ctx);
static gboolean resin_exec_ctx_has_executed (ResinExecCtx * ctx);
static gpointer resin_exec_ctx_switch_block (ResinExecCtx * ctx,
    ResinExecBlock * block, gpointer start_address, gpointer from_insn);
static void resin_exec_ctx_query_block_switch_callback (ResinExecCtx * ctx,
    ResinExecBlock * block, gpointer start_address, gpointer from_insn,
    gpointer * target);
static ResinExecBlock * resin_exec_ctx_obtain_block_for (ResinExecCtx * ctx,
    gpointer real_address, gpointer * code_address);
static void resin_exec_ctx_recompile_block (ResinExecCtx * ctx,
    ResinExecBlock * block);
static void resin_exec_ctx_do_recompile_block (ResinExecCtx * ctx,
    ResinExecBlock * block);
static ResinExecBlock * resin_exec_ctx_build_block (ResinExecCtx * ctx,
    gpointer real_address);
static void resin_exec_ctx_rewrite_block (ResinExecCtx * ctx,
    ResinExecBlock * block);
static void resin_exec_ctx_write_scratch_slab (ResinExecCtx * ctx,
    ResinExecBlock * block, guint * input_size, guint * output_size);
static void resin_exec_ctx_compile_block (ResinExecCtx * ctx, ResinExecBlock * block,
    ResinExecBlock * replaced, gconstpointer input_code, gpointer output_code,
    ResinAddress output_pc, guint * input_size, guint * output_size);
static gconstpointer resin_exec_ctx_query_activation_target (ResinExecCtx * ctx,
    ResinExecBlock * block, ResinExecBlock * replaced);
static void resin_exec_ctx_compile_arm_block (ResinExecCtx * ctx,
    ResinExecBlock * block, ResinExecBlock * replaced, gconstpointer input_code,
    gpointer output_code, ResinAddress output_pc, guint * input_size,
    guint * output_size);
static void resin_exec_ctx_compile_thumb_block (ResinExecCtx * ctx,
    ResinExecBlock * block, ResinExecBlock * replaced, gconstpointer input_code,
    gpointer output_code, ResinAddress output_pc, guint * input_size,
    guint * output_size);
static void resin_pad_thumb_code_to_word (ResinThumbWriter * cw);
static void resin_exec_ctx_maybe_emit_compile_event (ResinExecCtx * ctx,
    ResinExecBlock * block);

static gboolean resin_exec_ctx_revive_block (ResinExecCtx * ctx,
    ResinExecBlock * block);
static void resin_exec_ctx_begin_call (ResinExecCtx * ctx, gpointer ret_addr);
static void resin_exec_ctx_end_call (ResinExecCtx * ctx);

static gboolean resin_stalker_iterator_arm_next (ResinStalkerIterator * self,
    const cs_insn ** insn);
static gboolean resin_stalker_iterator_thumb_next (ResinStalkerIterator * self,
    const cs_insn ** insn);
static gboolean resin_stalker_iterator_is_out_of_space (
    ResinStalkerIterator * self);
static void resin_stalker_iterator_arm_keep (ResinStalkerIterator * self);
static void resin_stalker_iterator_thumb_keep (ResinStalkerIterator * self);
static void resin_stalker_iterator_handle_thumb_branch_insn (
    ResinStalkerIterator * self, const cs_insn * insn);
static void resin_stalker_iterator_handle_thumb_it_insn (
    ResinStalkerIterator * self);
static guint16 resin_it_block_touched_scratch_mask (ResinGeneratorContext * gc,
    const ResinITBlock * it_block);

static void resin_stalker_get_target_address (const cs_insn * insn,
    gboolean thumb, ResinBranchTarget * target, guint16 * mask);
static void resin_stalker_get_alu_target_address (const cs_insn * insn,
    ResinBranchTarget * target);
static void resin_stalker_get_writeback (const cs_insn * insn,
    ResinWriteback * writeback);

static void resin_stalker_invoke_callout (ResinExecCtx * ctx,
    ResinCalloutEntry * entry, ResinCpuContext * cpu_context);
static gpointer resin_exec_block_reserve_pool_data (ResinExecBlock * block,
    gsize size);

static void resin_exec_ctx_write_arm_prolog (ResinExecCtx * ctx, ResinArmWriter * cw,
    ResinArmPrologMode mode);
static void resin_exec_ctx_write_arm_epilog (ResinExecCtx * ctx, ResinArmWriter * cw);
static void resin_exec_ctx_write_arm_epilog_and_resume (ResinExecCtx * ctx,
    ResinArmWriter * cw);
static void resin_exec_ctx_write_arm_store_app_stack (ResinArmWriter * cw);
static void resin_exec_ctx_write_arm_restore_registers (ResinExecCtx * ctx,
    ResinArmWriter * cw);
static void resin_exec_ctx_write_thumb_prolog_in_arm (ResinExecCtx * ctx,
    ResinThumbWriter * cw);
static void resin_exec_ctx_write_thumb_epilog (ResinExecCtx * ctx,
    ResinThumbWriter * cw);
static void resin_exec_ctx_write_thumb_epilog_in_arm (ResinExecCtx * ctx,
    ResinThumbWriter * cw);
static void resin_exec_ctx_write_thumb_epilog_and_resume (ResinExecCtx * ctx,
    ResinThumbWriter * cw);
static void resin_exec_ctx_write_thumb_epilog_and_resume_in_arm (
    ResinExecCtx * ctx, ResinThumbWriter * cw);
static void resin_arm_writer_init_within_thumb (ResinArmWriter * aw,
    ResinThumbWriter * tw);
static void resin_exec_ctx_write_arm_helper_call (ResinArmWriter * cw,
    gconstpointer helper);
static void resin_exec_ctx_write_arm_helper_jump (ResinArmWriter * cw,
    gconstpointer helper);
static void resin_exec_ctx_write_thumb_store_app_stack (ResinThumbWriter * cw);
static void resin_exec_ctx_write_thumb_restore_registers (ResinExecCtx * ctx,
    ResinThumbWriter * cw);
static void resin_exec_ctx_write_arm_load_frame (ResinExecCtx * ctx,
    ResinArmWriter * cw, arm_reg reg);
static void resin_exec_ctx_write_thumb_load_frame (ResinExecCtx * ctx,
    ResinThumbWriter * cw, arm_reg reg);
static void resin_exec_ctx_write_arm_load_frame_from_cell (
    const ResinThreadCellLayout * layout, ResinArmWriter * cw, arm_reg reg);
#ifdef RESIN_HAVE_THREAD_AGNOSTIC_CODE
static void resin_exec_ctx_write_thumb_load_frame_from_cell (
    const ResinThreadCellLayout * layout, ResinThumbWriter * cw, arm_reg reg);
static void resin_exec_ctx_write_thumb_load_frame_from_cell_in_arm (
    const ResinThreadCellLayout * layout, ResinThumbWriter * cw, arm_reg reg);
#endif
static void resin_exec_ctx_write_thumb2_load_frame_from_cell (
    const ResinThreadCellLayout * layout, ResinThumbWriter * cw, arm_reg reg);
#if defined (RESIN_HAVE_THREAD_AGNOSTIC_CODE) && defined (G_OS_NONE)
static void resin_write_arm_load_thread_words_base (
    const ResinThreadCellLayout * layout, ResinArmWriter * cw, arm_reg reg);
static void resin_write_thumb2_load_thread_words_base (
    const ResinThreadCellLayout * layout, ResinThumbWriter * cw, arm_reg reg);
static void resin_write_thumb2_load_reg_reg_offset (ResinThumbWriter * cw,
    arm_reg reg, gint32 offset);
#endif
#if defined (RESIN_HAVE_THREAD_AGNOSTIC_CODE) && defined (HAVE_QNX)
static void resin_write_arm_load_tls_key_array (
    const ResinThreadCellLayout * layout, ResinArmWriter * cw, arm_reg reg);
static void resin_write_thumb2_load_tls_key_array (
    const ResinThreadCellLayout * layout, ResinThumbWriter * cw, arm_reg reg);
#endif
#if defined (RESIN_HAVE_THREAD_AGNOSTIC_CODE) && \
    (defined (HAVE_QNX) || defined (G_OS_NONE))
static void resin_write_arm_mov_reg_u32 (ResinArmWriter * cw, arm_reg reg,
    guint32 value);
static guint32 resin_encode_arm_mov_wide (guint32 opcode, guint index,
    guint16 imm);
static void resin_write_thumb2_mov_reg_u32 (ResinThumbWriter * cw, arm_reg reg,
    guint32 value);
static void resin_put_thumb2_mov_wide (ResinThumbWriter * cw, guint16 opcode,
    guint index, guint16 imm);
#endif
static void resin_write_arm_unmask_cell_value (ResinArmWriter * cw, arm_reg reg);
static void resin_write_thumb_unmask_cell_value (ResinThumbWriter * cw,
    arm_reg reg);
static void resin_exec_ctx_write_arm_embed_frame (ResinExecCtx * ctx,
    ResinArmWriter * cw, arm_reg reg);
static void resin_exec_ctx_write_thumb_embed_frame (ResinExecCtx * ctx,
    ResinThumbWriter * cw, arm_reg reg);
static void resin_exec_ctx_write_arm_load_ctx (ResinArmWriter * cw, arm_reg reg);
static void resin_exec_ctx_write_thumb_load_ctx (ResinThumbWriter * cw,
    arm_reg reg);
static void resin_exec_ctx_write_arm_sync_shadow_from_live_regs (ResinExecCtx * ctx,
    ResinArmWriter * cw, ResinAddress return_address);
static void resin_exec_ctx_write_thumb_sync_shadow_from_live_regs (
    ResinExecCtx * ctx, ResinThumbWriter * cw, ResinAddress return_address);
static void resin_exec_ctx_write_thumb_arm_sync_shadow (ResinExecCtx * ctx,
    ResinThumbWriter * cw, ResinAddress return_address);
#ifdef HAVE_LINUX
static void resin_exec_ctx_write_arm_restore_svc_state (ResinExecCtx * ctx,
    ResinArmWriter * cw);
# if __ARM_ARCH >= 7
static void resin_exec_ctx_write_arm_leave_if_cloned_child (ResinArmWriter * cw,
    gconstpointer child_resume_at);
# endif
static void resin_exec_ctx_write_thumb_restore_svc_state (ResinExecCtx * ctx,
    ResinThumbWriter * cw);
#endif

static void resin_exec_ctx_write_thumb_prolog_helper (ResinExecCtx * ctx,
    ResinArmWriter * cw);
static gsize resin_exec_ctx_arm_frame_literal_size (ResinExecCtx * ctx);
static void resin_exec_ctx_write_thumb_epilog_helper (ResinExecCtx * ctx,
    ResinArmWriter * cw);
static void resin_exec_ctx_write_thumb_epilog_and_resume_helper (
    ResinExecCtx * ctx, ResinArmWriter * cw);
static void resin_exec_ctx_write_arm_invalidator (ResinExecCtx * ctx,
    ResinArmWriter * cw);
static void resin_exec_ctx_write_thumb_invalidator (ResinExecCtx * ctx,
    ResinThumbWriter * cw);

static void resin_exec_ctx_arm_load_real_register_into (ResinExecCtx * ctx,
    arm_reg target_register, arm_reg source_register, ResinGeneratorContext * gc);
static void resin_exec_ctx_thumb_load_real_register_into (ResinExecCtx * ctx,
    arm_reg target_register, arm_reg source_register, ResinGeneratorContext * gc);

static void resin_exec_block_write_thumb_invalidate_stub (ResinExecBlock * block,
    ResinThumbWriter * cw);
#if __ARM_ARCH_ISA_THUMB < 2
static void resin_write_thumb_cell_invalidate_stub_in_arm (
    const ResinThreadCellLayout * layout, ResinThumbWriter * cw,
    ResinAddress invalidator);
#endif
static void resin_exec_block_write_thumb_invalidate_stub_in_arm (
    ResinExecBlock * block, ResinThumbWriter * cw);
static void resin_exec_block_write_arm_invalidate_stub (ResinExecBlock * block,
    ResinArmWriter * cw);
static guint32 resin_exec_block_compute_arm_fresh_entry (ResinExecBlock * block);
static guint16 resin_exec_block_compute_thumb_fresh_entry (
    ResinExecBlock * block);
static guint32 resin_exec_block_compute_arm_resting_entry (
    ResinExecBlock * block, guint32 current);
static guint16 resin_exec_block_compute_thumb_resting_entry (
    ResinExecBlock * block, guint16 current);
static gpointer resin_exec_block_encode_instruction_pointer (
    const ResinExecBlock * block, gpointer ptr);

static void resin_cache_image_write_helpers (const ResinCacheRecipe * recipe,
    ResinCacheImageTemplates * templates);
static void resin_cache_image_write_invalidator (ResinExecCtx * ctx,
    ResinArmWriter * cw);
static void resin_cache_image_write_trampolines (const ResinCacheRecipe * recipe,
    ResinCacheImageTemplates * templates);
static gboolean resin_encode_arm_bl (guint32 * insn, ResinAddress pc,
    ResinAddress target);
static gboolean resin_encode_arm_blx (guint32 * insn, ResinAddress pc,
    ResinAddress target);
static gboolean resin_encode_thumb_bl (guint32 * insn, ResinAddress pc,
    ResinAddress target);
static void resin_put_pc_relative_word (guint8 * code, ResinAddress pc,
    gsize offset, gsize base, ResinAddress target);
static void resin_exec_ctx_backpatch_arm_branch_to_current (ResinExecBlock * block,
    ResinExecCtx * ctx, ResinExecBlock * from, gpointer from_insn,
    gsize code_offset);
static void resin_exec_ctx_backpatch_thumb_branch_to_current (
    ResinExecBlock * block, ResinExecCtx * ctx, ResinExecBlock * from,
    gpointer from_insn, gsize code_offset);
static gboolean resin_exec_ctx_query_link_target (ResinExecCtx * ctx,
    ResinExecBlock * block, gpointer from_insn, gpointer * target);

static void resin_exec_block_virtualize_arm_branch_insn (ResinExecBlock * block,
    const ResinBranchTarget * target, arm_cc cc, ResinWriteback * writeback,
    ResinGeneratorContext * gc);
static void resin_exec_block_virtualize_thumb_branch_insn (ResinExecBlock * block,
    const ResinBranchTarget * target, arm_cc cc, arm_reg cc_reg,
    ResinWriteback * writeback, ResinGeneratorContext * gc);
static gboolean resin_exec_block_can_look_up_branch (ResinExecBlock * block,
    const ResinBranchTarget * target, const ResinWriteback * writeback,
    ResinGeneratorContext * gc);
static void resin_exec_block_write_arm_jmp_lookup (ResinExecBlock * block,
    const ResinBranchTarget * target, const ResinWriteback * writeback,
    ResinGeneratorContext * gc);
static void resin_exec_block_write_thumb_jmp_lookup (ResinExecBlock * block,
    const ResinBranchTarget * target, const ResinWriteback * writeback,
    ResinGeneratorContext * gc);
static void resin_branch_target_skip_writeback (const ResinBranchTarget * target,
    const ResinWriteback * writeback, ResinBranchTarget * skipped);
static void resin_exec_block_write_arm_jmp_events (ResinExecBlock * block,
    const ResinBranchTarget * target, ResinGeneratorContext * gc);
static void resin_exec_block_write_thumb_jmp_events (ResinExecBlock * block,
    const ResinBranchTarget * target, ResinGeneratorContext * gc);
static ResinLookupKeyForm resin_exec_block_branch_key_form (ResinExecBlock * block,
    const ResinBranchTarget * target, ResinGeneratorContext * gc);
static void resin_exec_block_write_arm_branch_key (
    const ResinBranchTarget * target, ResinAddress pc, ResinLookupKeyForm key_form,
    ResinArmWriter * cw);
static arm_reg resin_exec_block_write_arm_branch_base (arm_reg base,
    arm_reg index, ResinAddress pc, ResinArmWriter * cw);
static void resin_exec_block_write_thumb_branch_key (
    const ResinBranchTarget * target, ResinAddress pc, ResinLookupKeyForm key_form,
    ResinThumbWriter * cw);
static arm_reg resin_exec_block_write_thumb_pc_into_temp (arm_reg index,
    ResinAddress pc, ResinThumbWriter * cw);
static void resin_exec_block_write_thumb_add_into_key (arm_reg base,
    arm_reg index, guint shift, ResinThumbWriter * cw);
static void resin_exec_block_write_arm_writeback (
    const ResinWriteback * writeback, ResinArmWriter * cw);
static void resin_exec_block_write_thumb_writeback (
    const ResinWriteback * writeback, ResinThumbWriter * cw);
static void resin_exec_block_virtualize_arm_call_insn (ResinExecBlock * block,
    const ResinBranchTarget * target, arm_cc cc, ResinGeneratorContext * gc);
static void resin_exec_block_virtualize_thumb_call_insn (ResinExecBlock * block,
    const ResinBranchTarget * target, ResinGeneratorContext * gc);
static void resin_exec_block_write_arm_linked_call (ResinExecBlock * block,
    const ResinBranchTarget * target, gpointer ret_real_address,
    ResinGeneratorContext * gc);
static void resin_exec_block_write_thumb_linked_call (ResinExecBlock * block,
    const ResinBranchTarget * target, gpointer ret_real_address,
    ResinGeneratorContext * gc);
static gboolean resin_exec_block_can_link_call (ResinExecBlock * block,
    const ResinBranchTarget * target, ResinGeneratorContext * gc);
static gboolean resin_exec_block_excludes_call (ResinExecBlock * block,
    gconstpointer address, ResinGeneratorContext * gc);
static gboolean resin_exec_block_can_look_up_call (ResinExecBlock * block,
    const ResinBranchTarget * target, ResinGeneratorContext * gc);
static void resin_exec_block_write_arm_call_lookup (ResinExecBlock * block,
    const ResinBranchTarget * target, gpointer ret_real_address,
    ResinGeneratorContext * gc);
static void resin_exec_block_write_thumb_call_lookup (ResinExecBlock * block,
    const ResinBranchTarget * target, gpointer ret_real_address,
    ResinGeneratorContext * gc);
static void resin_exec_block_write_arm_call_events (ResinExecBlock * block,
    const ResinBranchTarget * target, gpointer ret_real_address,
    ResinGeneratorContext * gc);
static void resin_exec_block_write_thumb_call_events (ResinExecBlock * block,
    const ResinBranchTarget * target, gpointer ret_real_address,
    ResinGeneratorContext * gc);
static void resin_exec_block_write_arm_drop_stack_frame (ResinExecBlock * block,
    gpointer ret_real_address, ResinGeneratorContext * gc);
static void resin_exec_block_write_thumb_drop_stack_frame (ResinExecBlock * block,
    gpointer ret_real_address, ResinGeneratorContext * gc);
static void resin_exec_block_virtualize_arm_ret_insn (ResinExecBlock * block,
    const ResinBranchTarget * target, arm_cc cc, gboolean pop, guint16 mask,
    ResinGeneratorContext * gc);
static void resin_exec_block_virtualize_thumb_ret_insn (ResinExecBlock * block,
    const ResinBranchTarget * target, gboolean pop, guint16 mask,
    ResinGeneratorContext * gc);
static gboolean resin_exec_block_can_look_up_ret (ResinExecBlock * block,
    const ResinBranchTarget * target, gboolean pop, guint16 mask,
    ResinGeneratorContext * gc);
static void resin_exec_block_write_arm_ret_lookup (ResinExecBlock * block,
    const ResinBranchTarget * target, gboolean pop, guint16 mask,
    ResinGeneratorContext * gc);
static void resin_exec_block_write_thumb_ret_lookup (ResinExecBlock * block,
    const ResinBranchTarget * target, gboolean pop, guint16 mask,
    ResinGeneratorContext * gc);
static void resin_exec_block_write_arm_ret_lookup_code (ResinExecCtx * ctx,
    ResinExecBlock * block, const ResinBranchTarget * target, gboolean pop,
    guint16 mask, ResinLookupKeyForm key_form, ResinArmWriter * cw);
static void resin_exec_block_write_thumb_ret_lookup_code (ResinExecCtx * ctx,
    ResinExecBlock * block, const ResinBranchTarget * target, gboolean pop,
    guint16 mask, ResinLookupKeyForm key_form, ResinThumbWriter * cw);
static void resin_exec_block_write_arm_lookup_key (
    const ResinBranchTarget * target, ResinLookupKeyForm key_form,
    ResinArmWriter * cw);
static void resin_exec_block_write_thumb_lookup_key (
    const ResinBranchTarget * target, ResinLookupKeyForm key_form,
    ResinThumbWriter * cw);
static void resin_exec_block_write_arm_pop_to_shadow (guint16 mask,
    ResinArmWriter * cw);
static void resin_exec_block_write_thumb_pop_to_shadow (guint16 mask,
    ResinThumbWriter * cw);
static void resin_exec_block_write_thumb_pop_run (guint16 run,
    ResinThumbWriter * cw);
static void resin_exec_block_begin_thumb1_lookup (ResinThumbWriter * cw,
    ResinArmWriter * aw);
static void resin_exec_block_end_thumb1_lookup (ResinArmWriter * aw,
    ResinGeneratorContext * gc);
static void resin_exec_block_write_arm_ic_lookup (ResinExecBlock * block,
    ResinIcFallback fallback, ResinArmWriter * cw);
static void resin_write_arm_branch_target_lookup (ResinCodeStore * store,
    ResinIcFallback fallback, gconstpointer miss, ResinArmWriter * cw);
static void resin_exec_block_write_thumb_ic_lookup (ResinExecBlock * block,
    ResinIcFallback fallback, ResinThumbWriter * cw);
static gsize resin_ic_fallback_offset (ResinIcFallback fallback);
static ResinIcEntry ** resin_exec_block_new_ic_table (ResinExecBlock * block,
    guint * n);
static void resin_exec_block_write_arm_ic_compare (gconstpointer miss,
    ResinArmWriter * cw);
static void resin_exec_block_write_thumb_ic_compare (gconstpointer miss,
    ResinThumbWriter * cw);
static void resin_exec_block_write_arm_ic_hit (ResinArmWriter * cw);
static void resin_exec_block_write_thumb_ic_hit (ResinThumbWriter * cw);
static void resin_exec_block_write_arm_ic_miss (ResinArmWriter * cw);
static void resin_exec_block_write_thumb_ic_miss (ResinThumbWriter * cw);
static void resin_exec_block_write_arm_ret_miss (ResinExecBlock * block,
    ResinGeneratorContext * gc);
static void resin_exec_block_write_thumb_ret_miss (ResinExecBlock * block,
    ResinGeneratorContext * gc);
static void resin_exec_block_write_arm_backpatch_inline_cache (
    ResinExecBlock * block, ResinIcFallback fallback, ResinGeneratorContext * gc);
static void resin_exec_block_write_thumb_backpatch_inline_cache (
    ResinExecBlock * block, ResinIcFallback fallback, ResinGeneratorContext * gc);
static ResinExecCtxBackpatchFunc resin_ic_fallback_backpatch_func (
    ResinIcFallback fallback);
static void resin_exec_ctx_backpatch_inline_cache (ResinExecBlock * block,
    ResinExecCtx * ctx, ResinExecBlock * from, gpointer from_insn);
static void resin_exec_ctx_backpatch_call_inline_cache (ResinExecBlock * block,
    ResinExecCtx * ctx, ResinExecBlock * from, gpointer from_insn);
static void resin_exec_ctx_publish_ic_target (ResinExecCtx * ctx,
    ResinExecBlock * block, ResinExecBlock * from, gpointer from_insn,
    ResinIcFallback fallback);
static void resin_exec_block_virtualize_arm_svc_insn (ResinExecBlock * block,
    ResinGeneratorContext * gc);
#if defined (HAVE_LINUX) && __ARM_ARCH < 7
static void resin_exec_block_write_arm_svc_dispatch (ResinExecCtx * ctx,
    ResinArmWriter * cw, guint32 svc, ResinAddress clone_code,
    gconstpointer not_clone);
static void resin_exec_block_write_arm_clone_svc (ResinExecCtx * ctx,
    ResinArmWriter * cw, guint32 svc, ResinAddress done, ResinAddress child_resume);
#endif
static void resin_exec_block_virtualize_thumb_svc_insn (ResinExecBlock * block,
    ResinGeneratorContext * gc);
#ifdef HAVE_QNX
static void resin_exec_block_write_arm_kernel_call_return (ResinExecBlock * block,
    ResinGeneratorContext * gc);
static void resin_exec_block_write_thumb_kernel_call_return (
    ResinExecBlock * block, ResinGeneratorContext * gc);
#endif
#if defined (HAVE_LINUX) && __ARM_ARCH < 7
static void resin_exec_block_write_thumb_svc_in_arm (ResinExecBlock * block,
    ResinGeneratorContext * gc);
#endif

static void resin_exec_block_write_arm_handle_kuser_helper (ResinExecBlock * block,
    const ResinBranchTarget * target, ResinGeneratorContext * gc);
static void resin_exec_block_write_thumb_handle_kuser_helper (
    ResinExecBlock * block, const ResinBranchTarget * target,
    ResinGeneratorContext * gc);
static void resin_exec_block_write_arm_call_switch_block (ResinExecBlock * block,
    const ResinBranchTarget * target, ResinExecCtxReplaceCurrentBlockFunc gate,
    ResinGeneratorContext * gc);
static void resin_exec_block_write_thumb_call_switch_block (ResinExecBlock * block,
    const ResinBranchTarget * target, ResinExecCtxReplaceCurrentBlockFunc gate,
    ResinGeneratorContext * gc);
static ResinExecCtxReplaceCurrentBlockFunc resin_select_entry_gate (
    const ResinBranchTarget * target,
    ResinExecCtxReplaceCurrentBlockFunc direct_gate,
    ResinExecCtxReplaceCurrentBlockFunc indirect_gate);

static void resin_exec_block_dont_virtualize_arm_insn (ResinExecBlock * block,
    ResinGeneratorContext * gc);
static void resin_exec_block_dont_virtualize_thumb_insn (ResinExecBlock * block,
    ResinGeneratorContext * gc);

static void resin_exec_block_write_arm_handle_excluded (ResinExecBlock * block,
    const ResinBranchTarget * target, gboolean call, ResinGeneratorContext * gc);
static void resin_exec_block_write_arm_divert_excluded_call (
    ResinExecBlock * block, const ResinBranchTarget * target,
    ResinArmWriter * fast_writer, ResinGeneratorContext * gc);
static void resin_exec_block_write_arm_check_excluded (
    const ResinBranchTarget * target, ResinCheckExcludedFunc check,
    gconstpointer not_excluded, ResinGeneratorContext * gc);
static void resin_exec_block_write_arm_excluded_call (ResinExecBlock * block,
    ResinGeneratorContext * gc);
static void resin_exec_block_write_arm_excluded_jump (ResinExecBlock * block,
    ResinGeneratorContext * gc);
static void resin_exec_block_write_thumb_handle_excluded (ResinExecBlock * block,
    const ResinBranchTarget * target, gboolean call, ResinGeneratorContext * gc);
static void resin_exec_block_write_thumb_divert_excluded_call (
    ResinExecBlock * block, const ResinBranchTarget * target,
    ResinThumbWriter * fast_writer, ResinGeneratorContext * gc);
static void resin_exec_block_write_thumb_check_excluded (
    const ResinBranchTarget * target, ResinCheckExcludedFunc check,
    gconstpointer not_excluded, ResinGeneratorContext * gc);
static void resin_exec_block_write_thumb_excluded_call (ResinExecBlock * block,
    ResinGeneratorContext * gc);
static void resin_exec_block_write_arm_departure_check (ResinExecBlock * block,
    ResinGeneratorContext * gc);
static void resin_exec_block_write_thumb_departure_check (ResinExecBlock * block,
    ResinGeneratorContext * gc);
static void resin_exec_block_write_thumb_excluded_jump (ResinExecBlock * block,
    ResinGeneratorContext * gc);
static void resin_exec_block_write_arm_handle_not_taken (ResinExecBlock * block,
    arm_cc cc, ResinGeneratorContext * gc);
static void resin_exec_block_write_thumb_handle_not_taken (ResinExecBlock * block,
    arm_cc cc, arm_reg cc_reg, ResinGeneratorContext * gc);
static gsize resin_exec_block_write_arm_exit (ResinExecBlock * block,
    ResinGeneratorContext * gc);
static gsize resin_exec_block_write_thumb_exit (ResinExecBlock * block,
    ResinGeneratorContext * gc);
static gsize resin_exec_block_write_arm_link_site (ResinExecBlock * block,
    ResinGeneratorContext * gc);
static gsize resin_exec_block_write_thumb_link_site (ResinExecBlock * block,
    ResinGeneratorContext * gc);
static gsize resin_exec_block_write_arm_call_link_site (ResinExecBlock * block,
    gpointer ret_real_address, ResinGeneratorContext * gc);
static gsize resin_exec_block_write_thumb_call_link_site (ResinExecBlock * block,
    gpointer ret_real_address, ResinGeneratorContext * gc);
static void resin_exec_block_write_arm_backpatch_call (ResinExecBlock * block,
    gsize link_offset, gconstpointer target, ResinGeneratorContext * gc);
static void resin_exec_block_write_thumb_backpatch_call (ResinExecBlock * block,
    gsize link_offset, gconstpointer target, ResinGeneratorContext * gc);
static void resin_exec_block_note_link (ResinExecBlock * block, gsize link_offset,
    gconstpointer target);
static void resin_exec_block_write_arm_handle_continue (ResinExecBlock * block,
    ResinGeneratorContext * gc);
static void resin_exec_block_write_thumb_handle_continue (ResinExecBlock * block,
    ResinGeneratorContext * gc);
static void resin_exec_block_write_arm_continuation (ResinExecBlock * block,
    gpointer real_address, ResinGeneratorContext * gc);
static void resin_exec_block_write_thumb_continuation (ResinExecBlock * block,
    gpointer real_address, ResinGeneratorContext * gc);
static void resin_exec_block_write_arm_call_continuation_gate (
    ResinExecBlock * block, gpointer real_address, ResinGeneratorContext * gc);
static void resin_exec_block_write_thumb_call_continuation_gate (
    ResinExecBlock * block, gpointer real_address, ResinGeneratorContext * gc);
static void resin_exec_block_write_arm_handle_writeback (ResinExecBlock * block,
    const ResinWriteback * writeback, ResinGeneratorContext * gc);
static void resin_exec_block_write_thumb_handle_writeback (ResinExecBlock * block,
    const ResinWriteback * writeback, ResinGeneratorContext * gc);

static void resin_exec_block_write_arm_call_event_code (ResinExecBlock * block,
    const ResinBranchTarget * target, ResinGeneratorContext * gc);
static void resin_exec_block_write_thumb_call_event_code (ResinExecBlock * block,
    const ResinBranchTarget * target, ResinGeneratorContext * gc);
static void resin_exec_block_write_arm_ret_event_code (ResinExecBlock * block,
    const ResinBranchTarget * target, ResinGeneratorContext * gc);
static void resin_exec_block_write_thumb_ret_event_code (ResinExecBlock * block,
    const ResinBranchTarget * target, ResinGeneratorContext * gc);
static void resin_exec_block_write_arm_exec_event_code (ResinExecBlock * block,
    ResinGeneratorContext * gc);
static void resin_exec_block_write_thumb_exec_event_code (ResinExecBlock * block,
    ResinGeneratorContext * gc);
static void resin_exec_block_write_arm_block_event_code (ResinExecBlock * block,
    ResinGeneratorContext * gc);
static void resin_exec_block_write_thumb_block_event_code (ResinExecBlock * block,
    ResinGeneratorContext * gc);

static gboolean resin_exec_ctx_tracks_depth (ResinExecCtx * ctx);
static void resin_exec_block_write_arm_push_stack_frame (ResinExecBlock * block,
    gpointer ret_real_address, ResinGeneratorContext * gc);
static void resin_exec_block_write_thumb_push_stack_frame (ResinExecBlock * block,
    gpointer ret_real_address, ResinGeneratorContext * gc);
static void resin_exec_block_push_stack_frame (ResinExecCtx * ctx,
    gpointer ret_real_address);
static void resin_exec_block_write_arm_pop_stack_frame (ResinExecBlock * block,
    const ResinBranchTarget * target, ResinGeneratorContext * gc);
static void resin_exec_block_write_thumb_pop_stack_frame (ResinExecBlock * block,
    const ResinBranchTarget * target, ResinGeneratorContext * gc);
static void resin_exec_block_pop_stack_frame (ResinExecCtx * ctx,
    gpointer ret_real_address);

static void resin_exec_block_maybe_write_call_probe_code (ResinExecBlock * block,
    ResinGeneratorContext * gc);
static void resin_exec_block_write_arm_call_probe_code (ResinExecBlock * block,
    ResinGeneratorContext * gc);
static void resin_exec_block_write_thumb_call_probe_code (ResinExecBlock * block,
    ResinGeneratorContext * gc);
static void resin_exec_block_invoke_call_probes (ResinExecBlock * block,
    ResinExecCtx * ctx, ResinCpuContext * cpu_context);

static void resin_exec_block_arm_open_prolog (ResinExecBlock * block,
    ResinGeneratorContext * gc);
static void resin_exec_block_thumb_open_prolog (ResinExecBlock * block,
    ResinGeneratorContext * gc);
static void resin_exec_block_arm_close_prolog (ResinExecBlock * block,
    ResinGeneratorContext * gc);
static void resin_exec_block_thumb_close_prolog (ResinExecBlock * block,
    ResinGeneratorContext * gc);
static void resin_exec_block_arm_close_prolog_and_resume (ResinExecBlock * block,
    ResinGeneratorContext * gc);
static void resin_exec_block_thumb_close_prolog_and_resume (
    ResinExecBlock * block, ResinGeneratorContext * gc);

static gpointer resin_find_thread_exit_implementation (void);

static gpointer resin_strip_thumb_bit (gpointer address);
static gboolean resin_is_thumb (gconstpointer address);
static gboolean resin_is_kuser_helper (gconstpointer address);
static gboolean resin_is_exclusive_load_insn (const cs_insn * insn);
static gboolean resin_is_exclusive_store_insn (const cs_insn * insn);

static guint resin_count_bits_set (guint16 value);

G_DEFINE_TYPE_WITH_CODE (ResinStalker, resin_stalker, G_TYPE_OBJECT,
                         G_IMPLEMENT_INTERFACE (RESIN_TYPE_UNWIND_PC_TRANSLATOR,
                             resin_stalker_unwind_translator_iface_init))

static gpointer resin_thread_exit_address;
static ResinIcEntry ** resin_no_branch_targets;
static gpointer resin_departure_gate;

#ifdef HAVE_LINUX
static const guint32 resin_kuser_helpers[] =
{
  0xffff0fa0, /* __kernel_memory_barrier */
  0xffff0fc0, /* __kernel_cmpxchg */
  0xffff0fe0, /* __kernel_get_tls */
  0xffff0f60, /* __kernel_cmpxchg64 */
};
#endif

gboolean
resin_stalker_is_supported (void)
{
  return TRUE;
}

static void
resin_generator_context_put_adjust_reg (ResinGeneratorContext * gc,
                                      arm_reg reg,
                                      gssize delta)
{
  if (delta > 0)
    resin_generator_context_put_add_reg_reg_imm (gc, reg, reg, delta);
  else if (delta < 0)
    resin_generator_context_put_sub_reg_reg_imm (gc, reg, reg, -delta);
}

static void
resin_generator_context_release_borrowed_regs (ResinExecBlock * block,
                                             ResinGeneratorContext * gc)
{
  resin_generator_context_release_regs (block, gc, gc->borrowed_regs);
}

static void
resin_generator_context_release_regs (ResinExecBlock * block,
                                    ResinGeneratorContext * gc,
                                    guint16 mask)
{
  guint16 released = gc->borrowed_regs & mask;
  arm_reg base = ARM_REG_INVALID;
  guint i;

  if (released == 0)
    return;

  for (i = 0; i != RESIN_SCRATCH_REG_COUNT; i++)
  {
    arm_reg reg = resin_scratch_regs[i];

    if ((released & (1 << (reg - ARM_REG_R0))) == 0)
      continue;

    if (base == ARM_REG_INVALID)
    {
      base = reg;
      resin_generator_context_put_load_frame (gc, gc->ctx, base);
    }
    else
    {
      resin_generator_context_put_ldr_offset (gc, reg, base,
          resin_scratch_shadow_offset (reg));
    }
  }
  resin_generator_context_put_ldr_offset (gc, base, base,
      resin_scratch_shadow_offset (base));

  gc->borrowed_regs &= ~released;
  if (gc->user_data_reg != ARM_REG_INVALID &&
      (released & (1 << (gc->user_data_reg - ARM_REG_R0))) != 0)
  {
    gc->user_data_reg = ARM_REG_INVALID;
  }
}

static void
resin_generator_context_lend_scratch_regs (ResinGeneratorContext * gc,
                                         guint16 withheld)
{
  arm_reg lent[RESIN_SCRATCH_REG_COUNT];
  guint n_lent = 0;
  guint i;

  for (i = 0; i != RESIN_SCRATCH_REG_COUNT; i++)
  {
    arm_reg reg = resin_scratch_regs[i];

    if ((withheld & (1 << (reg - ARM_REG_R0))) == 0 &&
        reg != gc->user_data_reg)
    {
      lent[n_lent++] = reg;
    }
  }

  if (gc->user_data_reg != ARM_REG_INVALID &&
      (withheld & (1 << (gc->user_data_reg - ARM_REG_R0))) == 0)
  {
    lent[n_lent++] = gc->user_data_reg;
  }

  if (gc->is_thumb)
    resin_thumb_relocator_set_scratch_regs (gc->thumb_relocator, lent, n_lent);
  else
    resin_arm_relocator_set_scratch_regs (gc->arm_relocator, lent, n_lent);
}

static void
resin_generator_context_withhold_scratch_regs (ResinGeneratorContext * gc)
{
  if (gc->is_thumb)
    resin_thumb_relocator_set_scratch_regs (gc->thumb_relocator, NULL, 0);
  else
    resin_arm_relocator_set_scratch_regs (gc->arm_relocator, NULL, 0);
}

static void
resin_generator_context_collect_clobbered_regs (ResinGeneratorContext * gc)
{
  guint16 clobbered;
  arm_reg user_data_reg = gc->user_data_reg;

  if (gc->is_thumb)
    clobbered = resin_thumb_relocator_get_clobbered_regs (gc->thumb_relocator);
  else
    clobbered = resin_arm_relocator_get_clobbered_regs (gc->arm_relocator);

  gc->borrowed_regs |= clobbered;

  if (user_data_reg != ARM_REG_INVALID &&
      (clobbered & (1 << (user_data_reg - ARM_REG_R0))) != 0)
  {
    resin_generator_context_put_load_user_data (gc, user_data_reg);
  }
}

static void
resin_generator_context_put_load_user_data (ResinGeneratorContext * gc,
                                          arm_reg reg)
{
  resin_generator_context_put_load_frame (gc, gc->ctx, reg);
  resin_generator_context_put_ldr_offset (gc, reg, reg,
      G_STRUCT_OFFSET (ResinExecCtxFrame, user_data));
}

static void
resin_generator_context_write_through_insn (ResinExecBlock * block,
                                          ResinGeneratorContext * gc)
{
  resin_generator_context_write_through_mask (block, gc,
      resin_instruction_written_scratch_mask (gc));
}

static void
resin_generator_context_write_through_mask (ResinExecBlock * block,
                                          ResinGeneratorContext * gc,
                                          guint16 mask)
{
  arm_reg written[RESIN_SCRATCH_REG_COUNT];
  guint num_written = 0;
  guint i;

  for (i = 0; i != RESIN_SCRATCH_REG_COUNT; i++)
  {
    arm_reg reg = resin_scratch_regs[i];

    if ((mask & (1 << (reg - ARM_REG_R0))) != 0)
      written[num_written++] = reg;
  }

  resin_generator_context_write_through (block, gc, written, num_written);
}

static void
resin_generator_context_write_through (ResinExecBlock * block,
                                     ResinGeneratorContext * gc,
                                     const arm_reg * written,
                                     guint num_written)
{
  arm_reg base;
  guint i;

  if (num_written == 0)
    return;

  base = resin_generator_context_pick_write_through_base (block, gc, written,
      num_written);

  resin_generator_context_put_load_frame (gc, gc->ctx, base);
  for (i = 0; i != num_written; i++)
  {
    resin_generator_context_put_str_offset (gc, written[i], base,
        resin_scratch_shadow_offset (written[i]));
  }
  resin_generator_context_put_ldr_offset (gc, base, base,
      resin_scratch_shadow_offset (base));
}

static void
resin_generator_context_write_through_load_pre (ResinGeneratorContext * gc,
                                              ResinExecBlock * block,
                                              arm_reg source_reg,
                                              guint16 mask,
                                              gint first_offset)
{
  arm_reg candidates[16];
  guint num_candidates = 0;
  arm_reg address_reg, value_reg, base_reg;
  guint i;

  for (i = 0; i != 16; i++)
  {
    arm_reg reg = ARM_REG_R0 + i;

    if ((mask & (1 << i)) != 0 && reg != source_reg)
      candidates[num_candidates++] = reg;
  }

  if (first_offset != 0)
  {
      address_reg = candidates[0];
    value_reg = candidates[1];
    base_reg = candidates[2];

    if (first_offset < 0)
    {
      resin_generator_context_put_sub_reg_reg_imm (gc, address_reg, source_reg,
          -first_offset);
    }
    else
    {
      resin_generator_context_put_add_reg_reg_imm (gc, address_reg, source_reg,
          first_offset);
    }
  }
  else
  {
      address_reg = source_reg;
    value_reg = candidates[0];
    base_reg = candidates[1];
  }

  resin_generator_context_put_load_frame (gc, gc->ctx, base_reg);
  for (i = 0; i != RESIN_SCRATCH_REG_COUNT; i++)
  {
    arm_reg reg = resin_scratch_regs[i];
    guint bit = reg - ARM_REG_R0;
    guint offset;

    if ((mask & (1 << bit)) == 0)
      continue;

    offset = 4 * resin_count_bits_set (mask & ((1 << bit) - 1));
    resin_generator_context_put_ldr_offset (gc, value_reg, address_reg, offset);
    resin_generator_context_put_str_offset (gc, value_reg, base_reg,
        resin_scratch_shadow_offset (reg));
  }
}

static arm_reg
resin_generator_context_pick_write_through_base (ResinExecBlock * block,
                                               ResinGeneratorContext * gc,
                                               const arm_reg * written,
                                               guint num_written)
{
  arm_reg base = resin_find_write_through_base (gc, written, num_written);

  if (base == ARM_REG_INVALID)
  {
    resin_generator_context_release_borrowed_regs (block, gc);
    base = resin_find_write_through_base (gc, written, num_written);
  }

  return base;
}

static arm_reg
resin_find_write_through_base (ResinGeneratorContext * gc,
                             const arm_reg * written,
                             guint num_written)
{
  guint i, j;

  for (i = 0; i != RESIN_SCRATCH_REG_COUNT; i++)
  {
    arm_reg candidate = resin_scratch_regs[i];
    gboolean is_written = FALSE;

    for (j = 0; j != num_written; j++)
    {
      if (written[j] == candidate)
        is_written = TRUE;
    }

    if (!is_written && candidate != gc->user_data_reg)
      return candidate;
  }

  return ARM_REG_INVALID;
}

static arm_reg
resin_generator_context_pick_user_data_reg (ResinGeneratorContext * gc)
{
  guint16 touched = resin_instruction_touched_scratch_mask (gc);
  guint i;

  for (i = 0; i != RESIN_SCRATCH_REG_COUNT; i++)
  {
    arm_reg reg = resin_scratch_regs[i];

    if ((touched & (1 << (reg - ARM_REG_R0))) == 0)
      return reg;
  }

  g_assert_not_reached ();
  return ARM_REG_INVALID;
}

static csh
resin_instruction_capstone (ResinGeneratorContext * gc)
{
  return gc->is_thumb ? gc->thumb_relocator->capstone
      : gc->arm_relocator->capstone;
}

static guint16
resin_insn_written_scratch_mask (ResinGeneratorContext * gc,
                               const cs_insn * insn)
{
  guint16 read, written;

  resin_insn_get_scratch_access (gc, insn, &read, &written);

  return written;
}

static guint16
resin_insn_touched_scratch_mask (ResinGeneratorContext * gc,
                               const cs_insn * insn)
{
  guint16 read, written;

  resin_insn_get_scratch_access (gc, insn, &read, &written);

  return read | written;
}

static void
resin_insn_get_scratch_access (ResinGeneratorContext * gc,
                             const cs_insn * insn,
                             guint16 * read,
                             guint16 * written)
{
  cs_regs regs_read, regs_written;
  uint8_t num_regs_read, num_regs_written;
  guint16 unannotated;
  uint16_t writeback_base;

  cs_regs_access (resin_instruction_capstone (gc), insn, regs_read,
      &num_regs_read, regs_written, &num_regs_written);

  unannotated = resin_scratch_mask_of_unannotated_operands (insn);

  *read = resin_scratch_mask_of_regs (regs_read, num_regs_read) | unannotated;
  *written = resin_scratch_mask_of_regs (regs_written, num_regs_written) |
      unannotated;

  writeback_base = resin_insn_writeback_base (insn);
  if (writeback_base != (uint16_t) ARM_REG_INVALID)
    *written |= resin_scratch_mask_of_regs (&writeback_base, 1);
}

static guint16
resin_scratch_mask_of_regs (const uint16_t * regs,
                          guint n_regs)
{
  guint16 mask = 0;
  guint i, j;

  for (i = 0; i != n_regs; i++)
  {
    for (j = 0; j != RESIN_SCRATCH_REG_COUNT; j++)
    {
      if (regs[i] == resin_scratch_regs[j])
        mask |= 1 << (regs[i] - ARM_REG_R0);
    }
  }

  return mask;
}

static guint16
resin_scratch_mask_of_unannotated_operands (const cs_insn * insn)
{
  const cs_arm * arm = &insn->detail->arm;
  guint16 mask = 0;
  guint i;

  for (i = 0; i != arm->op_count; i++)
  {
    const cs_arm_op * op = &arm->operands[i];
    uint16_t reg;

    if (op->type != ARM_OP_REG || op->access != 0)
      continue;

    reg = op->reg;
    mask |= resin_scratch_mask_of_regs (&reg, 1);
  }

  return mask;
}

static arm_reg
resin_insn_writeback_base (const cs_insn * insn)
{
  const cs_arm * arm = &insn->detail->arm;
  guint i;

  if (!arm->writeback && !resin_insn_is_post_indexed_by_register (insn))
    return ARM_REG_INVALID;

  for (i = 0; i != arm->op_count; i++)
  {
    if (arm->operands[i].type == ARM_OP_MEM)
      return arm->operands[i].mem.base;
  }

  if (arm->op_count != 0 && arm->operands[0].type == ARM_OP_REG)
    return arm->operands[0].reg;

  return ARM_REG_INVALID;
}

static gboolean
resin_insn_is_post_indexed_by_register (const cs_insn * insn)
{
  const cs_arm * arm = &insn->detail->arm;

  switch (insn->id)
  {
    case ARM_INS_VLD1:
    case ARM_INS_VLD2:
    case ARM_INS_VLD3:
    case ARM_INS_VLD4:
    case ARM_INS_VST1:
    case ARM_INS_VST2:
    case ARM_INS_VST3:
    case ARM_INS_VST4:
      return arm->op_count >= 2 &&
          arm->operands[arm->op_count - 2].type == ARM_OP_MEM &&
          arm->operands[arm->op_count - 1].type == ARM_OP_REG;
    default:
      return FALSE;
  }
}

static guint16
resin_instruction_written_scratch_mask (ResinGeneratorContext * gc)
{
  resin_instruction_ensure_scratch_access (gc);

  return gc->instruction->scratch_written;
}

static guint16
resin_instruction_touched_scratch_mask (ResinGeneratorContext * gc)
{
  resin_instruction_ensure_scratch_access (gc);

  return gc->instruction->scratch_read | gc->instruction->scratch_written;
}

static void
resin_instruction_ensure_scratch_access (ResinGeneratorContext * gc)
{
  ResinInstruction * instruction = gc->instruction;

  if (instruction->scratch_access_known)
    return;

  resin_insn_get_scratch_access (gc, instruction->ci,
      &instruction->scratch_read, &instruction->scratch_written);
  instruction->scratch_access_known = TRUE;
}

static gboolean
resin_instruction_pre_write_through (ResinExecBlock * block,
                                   ResinGeneratorContext * gc)
{
  const cs_insn * ci = gc->instruction->ci;
  const cs_arm * arm = &ci->detail->arm;
  arm_reg base;
  guint16 mask = 0;
  gint first_offset = 0;
  guint num_regs, i;

  if (arm->cc != ARM_CC_AL)
    return FALSE;

  if (ci->id == ARM_INS_POP)
  {
    base = ARM_REG_SP;
    for (i = 0; i != arm->op_count; i++)
    {
      if (arm->operands[i].type == ARM_OP_REG)
        mask |= 1 << (arm->operands[i].reg - ARM_REG_R0);
    }
  }
  else if ((ci->id == ARM_INS_LDM || ci->id == ARM_INS_LDMDA ||
      ci->id == ARM_INS_LDMDB || ci->id == ARM_INS_LDMIB) &&
      arm->op_count >= 2 && arm->operands[0].type == ARM_OP_REG)
  {
    base = arm->operands[0].reg;
    for (i = 1; i != arm->op_count; i++)
    {
      if (arm->operands[i].type == ARM_OP_REG)
        mask |= 1 << (arm->operands[i].reg - ARM_REG_R0);
    }
  }
  else
  {
    return FALSE;
  }

  if (!resin_mask_has_all_scratch_regs (mask))
    return FALSE;

  if (arm->writeback && (mask & (1 << (base - ARM_REG_R0))) != 0)
    return FALSE;

  num_regs = resin_count_bits_set (mask);
  switch (ci->id)
  {
    case ARM_INS_LDMIB:
      first_offset = 4;
      break;
    case ARM_INS_LDMDA:
      first_offset = -4 * ((gint) num_regs - 1);
      break;
    case ARM_INS_LDMDB:
      first_offset = -4 * (gint) num_regs;
      break;
    default:
      first_offset = 0;
      break;
  }

  resin_generator_context_write_through_load_pre (gc, block, base, mask,
      first_offset);
  return TRUE;
}

static void
resin_generator_context_put_load_frame (ResinGeneratorContext * gc,
                                      ResinExecCtx * ctx,
                                      arm_reg reg)
{
  if (gc->is_thumb)
    resin_exec_ctx_write_thumb_load_frame (ctx, gc->thumb_writer, reg);
  else
    resin_exec_ctx_write_arm_load_frame (ctx, gc->arm_writer, reg);
}

static void
resin_generator_context_put_ldr_offset (ResinGeneratorContext * gc,
                                      arm_reg dst_reg,
                                      arm_reg base_reg,
                                      gint offset)
{
  if (gc->is_thumb)
    resin_thumb_writer_put_ldr_reg_reg_offset (gc->thumb_writer, dst_reg,
        base_reg, offset);
  else
    resin_arm_writer_put_ldr_reg_reg_offset (gc->arm_writer, dst_reg, base_reg,
        offset);
}

static void
resin_generator_context_put_str_offset (ResinGeneratorContext * gc,
                                      arm_reg src_reg,
                                      arm_reg base_reg,
                                      gint offset)
{
  if (gc->is_thumb)
    resin_thumb_writer_put_str_reg_reg_offset (gc->thumb_writer, src_reg,
        base_reg, offset);
  else
    resin_arm_writer_put_str_reg_reg_offset (gc->arm_writer, src_reg, base_reg,
        offset);
}

static void
resin_generator_context_put_add_reg_reg_imm (ResinGeneratorContext * gc,
                                           arm_reg dst_reg,
                                           arm_reg src_reg,
                                           guint imm)
{
  if (gc->is_thumb)
    resin_thumb_writer_put_add_reg_reg_imm (gc->thumb_writer, dst_reg, src_reg,
        imm);
  else
    resin_arm_writer_put_add_reg_reg_imm (gc->arm_writer, dst_reg, src_reg, imm);
}

static void
resin_generator_context_put_sub_reg_reg_imm (ResinGeneratorContext * gc,
                                           arm_reg dst_reg,
                                           arm_reg src_reg,
                                           guint imm)
{
  if (gc->is_thumb)
    resin_thumb_writer_put_sub_reg_reg_imm (gc->thumb_writer, dst_reg, src_reg,
        imm);
  else
    resin_arm_writer_put_sub_reg_reg_imm (gc->arm_writer, dst_reg, src_reg, imm);
}

static void
resin_generator_context_put_load_real_register (ResinGeneratorContext * gc,
                                              arm_reg value_reg,
                                              arm_reg source_register)
{
  resin_generator_context_put_ldr_offset (gc, value_reg, ARM_REG_R10,
      resin_cpu_context_offset_of (source_register));
}

static void
resin_generator_context_put_store_real_register (ResinGeneratorContext * gc,
                                               arm_reg target_register,
                                               arm_reg value_reg)
{
  resin_generator_context_put_str_offset (gc, value_reg, ARM_REG_R10,
      resin_cpu_context_offset_of (target_register));

  if (resin_is_scratch_reg (target_register))
  {
    resin_generator_context_put_str_offset (gc, value_reg, ARM_REG_R10,
        RESIN_FRAME_OFFSET_FROM_CPU_CONTEXT +
        resin_scratch_shadow_offset (target_register));
  }
}

static void
resin_generator_context_put_pop_into_cpu_context (
    ResinGeneratorContext * gc,
    const ResinBranchIndirectRegOffset * value,
    guint16 mask)
{
  gssize first_offset, write_back_delta;
  guint offset = 0;
  guint i;

  resin_generator_context_put_load_real_register (gc, ARM_REG_R1, value->reg);

  first_offset = value->offset - (4 * (gssize) resin_count_bits_set (mask));
  resin_generator_context_put_adjust_reg (gc, ARM_REG_R1, first_offset);

  for (i = 0; i != 16; i++)
  {
    if ((mask & (1 << i)) == 0)
      continue;

    resin_generator_context_put_ldr_offset (gc, ARM_REG_R0, ARM_REG_R1, offset);
    resin_generator_context_put_store_real_register (gc,
        resin_arm_reg_from_index (i), ARM_REG_R0);
    offset += 4;
  }

  if (value->write_back_offset != 0)
  {
    write_back_delta = value->write_back_offset - first_offset;
    resin_generator_context_put_adjust_reg (gc, ARM_REG_R1, write_back_delta);
    resin_generator_context_put_store_real_register (gc, value->reg,
        ARM_REG_R1);
  }
}

static gint
resin_scratch_shadow_offset (arm_reg reg)
{
  guint i;

  for (i = 0; i != RESIN_SCRATCH_REG_COUNT; i++)
  {
    if (resin_scratch_regs[i] == reg)
      break;
  }

  return G_STRUCT_OFFSET (ResinExecCtxFrame, scratch_shadow) +
      i * sizeof (guint32);
}

static gboolean
resin_is_scratch_reg (arm_reg reg)
{
  guint i;

  for (i = 0; i != RESIN_SCRATCH_REG_COUNT; i++)
  {
    if (resin_scratch_regs[i] == reg)
      return TRUE;
  }

  return FALSE;
}

static gint
resin_cpu_context_offset_of (arm_reg reg)
{
  if (reg >= ARM_REG_R0 && reg <= ARM_REG_R7)
    return G_STRUCT_OFFSET (ResinCpuContext, r) + ((reg - ARM_REG_R0) * 4);

  if (reg >= ARM_REG_R8 && reg <= ARM_REG_R12)
    return G_STRUCT_OFFSET (ResinCpuContext, r8) + ((reg - ARM_REG_R8) * 4);

  if (reg == ARM_REG_SP)
    return G_STRUCT_OFFSET (ResinCpuContext, sp);

  g_assert (reg == ARM_REG_LR);

  return G_STRUCT_OFFSET (ResinCpuContext, lr);
}

static arm_reg
resin_arm_reg_from_index (guint index)
{
  if (index <= 12)
    return ARM_REG_R0 + index;

  if (index == 13)
    return ARM_REG_SP;

  g_assert (index == 14);

  return ARM_REG_LR;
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

  resin_thread_exit_address = resin_find_thread_exit_implementation ();
  resin_no_branch_targets = resin_memory_allocate (NULL,
      _resin_code_store_compute_branch_targets_size (
        RESIN_STALKER_SHARED_BRANCH_TARGET_INDEX_BITS),
      resin_query_page_size (), RESIN_PAGE_RW);
  _resin_code_store_vacate_ic_slots (resin_no_branch_targets,
      ((gsize) 1 << RESIN_STALKER_SHARED_BRANCH_TARGET_INDEX_BITS) + 1);

  _resin_exec_ctx_slot_claim (&_resin_stalker_exec_ctx_slot, 1);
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

  self->frames_size = page_size;
  g_assert (self->frames_size % sizeof (ResinExecFrame) == 0);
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
      self->frames_size +
      self->thunks_size +
      0;
  self->shared_code_range_size = RESIN_SHARED_CODE_RANGE_SIZE;
  self->private_code_range_size = RESIN_PRIVATE_CODE_RANGE_SIZE;
  self->entry_reach = G_MAXSIZE;
  self->cache_image_span_size = RESIN_CACHE_IMAGE_SPAN_SIZE;
  self->cache_image_growth_limit = G_MAXSIZE;
  self->cache_load_mode = RESIN_STALKER_CACHE_LOAD_AUTOMATIC;
  self->range_header_size = RESIN_ALIGN_SIZE (sizeof (ResinStoreRange), page_size);
  self->store_header_size = RESIN_ALIGN_SIZE (sizeof (ResinCodeStore), page_size);

  self->frames_offset = self->ctx_header_size;
  self->thunks_offset = self->frames_offset + self->frames_size;
  self->code_slab_offset = self->store_header_size;
  self->pool_slab_offset =
      self->code_slab_offset + self->code_slab_size_initial;

  self->page_size = page_size;
  self->cpu_features = resin_query_cpu_features ();
  if (resin_cpu_implements_armv7 ())
    self->cpu_features |= RESIN_ARM_CODE_ALU_WRITES_INTERWORK;
  if (resin_query_rwx_support () != RESIN_RWX_NONE)
    self->code_write_mode = RESIN_CODE_WRITE_IN_PLACE;
  else
    self->code_write_mode = RESIN_CODE_WRITE_WHILE_THAWED;
  self->uses_thread_cells = _resin_stalker_exec_ctx_slot.has_layout;

  g_mutex_init (&self->mutex);
  self->contexts = NULL;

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

static gboolean
resin_stalker_is_call_excluding (ResinExecCtx * ctx,
                               gconstpointer address)
{
  if (ctx->activation_target != NULL)
    return FALSE;

  if (resin_is_kuser_helper (address))
    return TRUE;

  return _resin_code_store_is_excluding_call (ctx->store, address);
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

static gboolean
resin_stalker_is_branch_excluding (ResinExecCtx * ctx,
                                 gconstpointer address)
{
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
        (resin_exec_ctx_has_departed (ctx) ||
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
  return g_atomic_int_get (&ctx->state) == RESIN_EXEC_CTX_DESTROY_PENDING &&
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
  const guint8 * pc = GSIZE_TO_POINTER (cpu_context->pc);
  const guint8 * sp = GSIZE_TO_POINTER (cpu_context->sp);
  const guint8 * thunks = ctx->thunks;

  return (pc >= thunks && pc < thunks + ctx->stalker->thunks_size) ||
      (sp >= (guint8 *) ctx->stack_base && sp < (guint8 *) ctx->stack_top);
}

gpointer
_resin_stalker_do_follow_me (ResinStalker * self,
                           ResinStalkerTransformer * transformer,
                           ResinEventSink * sink,
                           gpointer ret_addr,
                           const guint32 * scratch_values)
{
  ResinExecCtx * ctx;
  gpointer code_address;

  ctx = resin_stalker_create_exec_ctx (self, resin_process_get_current_thread_id (),
      RESIN_EXEC_CTX_FOR_FOLLOW, transformer, sink);
  resin_exec_ctx_seed_scratch_shadow (ctx, scratch_values);
  resin_stalker_attach_exec_ctx (ctx);

  ctx->current_block = resin_exec_ctx_obtain_block_for (ctx, ret_addr,
      &code_address);

  if (resin_exec_ctx_maybe_unfollow (ctx, ret_addr))
  {
    resin_stalker_destroy_exec_ctx (self, ctx);
    return ret_addr;
  }

  resin_event_sink_start (ctx->sink);
  ctx->sink_started = TRUE;

  return code_address;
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
  {
    _resin_code_store_request_summon (ctx->store);
    return;
  }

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
    guint attempt;

    ctx.exec_ctx = resin_stalker_create_exec_ctx (self, thread_id,
        RESIN_EXEC_CTX_FOR_FOLLOW, transformer, sink);

    if (resin_stalker_queue_behind_departing_exec_ctx (self, ctx.exec_ctx))
      return;

    for (attempt = 0; attempt != RESIN_INFECT_MAX_ATTEMPTS; attempt++)
    {
      ctx.busy = FALSE;

      if (!resin_process_modify_thread (thread_id, resin_stalker_infect, &ctx,
          RESIN_MODIFY_THREAD_FLAGS_NONE))
      {
        break;
      }

      if (!ctx.busy)
        break;

      g_usleep (G_USEC_PER_SEC / 1000);
    }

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

    if (candidate == ctx || candidate->thread_id != ctx->thread_id)
      continue;

    if (resin_exec_ctx_has_departed (candidate))
      continue;

    if (g_atomic_int_get (&candidate->state) == RESIN_EXEC_CTX_DESTROY_PENDING)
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
  ResinExecCtx * ctx;
  guint32 pc;

  if ((cpu_context->cpsr & RESIN_PSR_IT_MASK) != 0)
  {
    infect_context->busy = TRUE;
    return;
  }

  ctx = g_steal_pointer (&infect_context->exec_ctx);
  resin_exec_ctx_seed_scratch_shadow_from_cpu_context (ctx, cpu_context);

  if ((cpu_context->cpsr & RESIN_PSR_T_BIT) == 0)
    pc = cpu_context->pc;
  else
    pc = cpu_context->pc + 1;

  ctx->current_block = resin_exec_ctx_obtain_block_for (ctx,
      GSIZE_TO_POINTER (pc), &ctx->frame->resume_at);

  if (resin_exec_ctx_maybe_unfollow (ctx, NULL))
  {
    infect_context->exec_ctx = ctx;
    return;
  }

  resin_exec_ctx_write_infect_thunk (ctx);

  resin_event_sink_start (ctx->sink);
  ctx->sink_started = TRUE;

  cpu_context->cpsr &= ~RESIN_PSR_T_BIT;
  cpu_context->pc = GPOINTER_TO_SIZE (ctx->infect_thunk);
}

static gpointer
resin_exec_ctx_write_infect_thunk (ResinExecCtx * ctx)
{
  ResinStalker * stalker = ctx->stalker;
  ResinArmWriter * cw;

  resin_spinlock_acquire (&ctx->store->code_lock);

  _resin_stalker_thaw (stalker, ctx->thunks, stalker->thunks_size);
  cw = &ctx->store->writers.arm_writer;
  resin_arm_writer_reset (cw, ctx->infect_thunk);

  resin_exec_ctx_write_arm_prolog (ctx, cw, RESIN_ARM_PROLOG_ATTACHING);
  resin_arm_writer_put_call_address_with_arguments (cw,
      RESIN_ADDRESS (resin_stalker_attach_exec_ctx), 1,
      RESIN_ARG_ADDRESS, RESIN_ADDRESS (ctx));
  resin_exec_ctx_write_arm_epilog_and_resume (ctx, cw);

  resin_arm_writer_flush (cw);
  _resin_stalker_freeze (stalker, cw->base, resin_arm_writer_offset (cw));

  _resin_code_store_unlock (ctx->store);

  return ctx->infect_thunk;
}

static void
resin_stalker_disinfect (ResinThreadId thread_id,
                       ResinCpuContext * cpu_context,
                       gpointer user_data)
{
  ResinDisinfectContext * disinfect_context = user_data;
  ResinExecCtx * ctx = disinfect_context->exec_ctx;
  gboolean infection_not_active_yet;

  infection_not_active_yet =
      cpu_context->pc == GPOINTER_TO_SIZE (ctx->infect_thunk);
  if (infection_not_active_yet)
  {
    ResinExecBlock * block = ctx->current_block;

    cpu_context->pc = GPOINTER_TO_SIZE (
        resin_exec_block_encode_instruction_pointer (block, block->real_start));

    disinfect_context->success = TRUE;
  }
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
  gconstpointer pc;
  ResinExecBlockFlags mode;

  pc = GSIZE_TO_POINTER (cpu_context->pc & ~1);
  mode = ((cpu_context->cpsr & RESIN_PSR_T_BIT) != 0) ? RESIN_EXEC_BLOCK_THUMB : 0;

  if (g_atomic_int_get (&ctx->state) != RESIN_EXEC_CTX_UNFOLLOW_PENDING ||
      !_resin_code_store_contains (ctx->store, pc) ||
      resin_is_next_to_system_call (pc, mode) ||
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
resin_is_next_to_system_call (gconstpointer pc,
                            ResinExecBlockFlags mode)
{
  if (mode == RESIN_EXEC_BLOCK_THUMB)
  {
    const guint16 * insn = pc;

    return (GUINT16_FROM_LE (insn[-1]) & 0xff00) == 0xdf00 ||
        (GUINT16_FROM_LE (insn[0]) & 0xff00) == 0xdf00;
  }
  else
  {
    const guint32 * insn = pc;

    return (GUINT32_FROM_LE (insn[-1]) & 0x0f000000) == 0x0f000000 ||
        (GUINT32_FROM_LE (insn[0]) & 0x0f000000) == 0x0f000000;
  }
}

static void
resin_exec_ctx_seed_scratch_shadow_from_cpu_context (
    ResinExecCtx * ctx,
    const ResinCpuContext * cpu_context)
{
  guint32 values[RESIN_SCRATCH_REG_COUNT];

  values[0] = cpu_context->r[3];
  values[1] = cpu_context->r[6];
  values[2] = cpu_context->r9;
  values[3] = cpu_context->r11;

  resin_exec_ctx_seed_scratch_shadow (ctx, values);
}

gpointer
_resin_stalker_do_activate (ResinStalker * self,
                          gconstpointer target,
                          gpointer ret_addr,
                          const guint32 * scratch_values)
{
  ResinExecCtx * ctx;

  ctx = resin_stalker_get_exec_ctx ();
  if (ctx == NULL)
    return ret_addr;

  resin_exec_ctx_seed_scratch_shadow (ctx, scratch_values);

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
      resin_exec_ctx_mark_departed (ctx);
      return ret_addr;
    }

    return code_address;
  }

  return ret_addr;
}

static void
resin_exec_ctx_seed_scratch_shadow (ResinExecCtx * ctx,
                                  const guint32 * scratch_values)
{
  memcpy (ctx->frame->scratch_shadow, scratch_values,
      sizeof (ctx->frame->scratch_shadow));
}

gpointer
_resin_stalker_do_deactivate (ResinStalker * self,
                            gpointer ret_addr)
{
  ResinExecCtx * ctx;

  ctx = resin_stalker_get_exec_ctx ();
  if (ctx == NULL)
    return ret_addr;

  ctx->unfollow_called_while_still_following = TRUE;
  resin_exec_ctx_complete_activation (ctx);

  if (_resin_code_store_contains (ctx->store, ret_addr))
  {
    ctx->pending_calls--;

    return ctx->pending_return_location;
  }

  return ret_addr;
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
  block->recycle_count = recycle_count;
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

  block_to = resin_exec_ctx_obtain_block_for (ctx, backpatch->to,
      &code_address_to);
  block_from = resin_exec_ctx_obtain_block_for (ctx, backpatch->from,
      &code_address_from);

  block_to->recycle_count = self->trust_threshold;
  block_from->recycle_count = self->trust_threshold;

  switch (backpatch->type)
  {
    case RESIN_BACKPATCH_ARM:
    {
      resin_exec_ctx_backpatch_arm_branch_to_current (block_to, ctx, block_from,
          from_insn, backpatch->code_offset);
      break;
    }
    case RESIN_BACKPATCH_THUMB:
    {
      resin_exec_ctx_backpatch_thumb_branch_to_current (block_to, ctx, block_from,
          from_insn, backpatch->code_offset);
      break;
    }
    case RESIN_BACKPATCH_INLINE_CACHE:
    {
      resin_exec_ctx_publish_ic_target (ctx, block_to, block_from, from_insn,
          RESIN_IC_FALLBACK_JUMP_TARGETS);
      break;
    }
    case RESIN_BACKPATCH_CALL_INLINE_CACHE:
    {
      resin_exec_ctx_publish_ic_target (ctx, block_to, block_from, from_insn,
          RESIN_IC_FALLBACK_CALL_TARGETS);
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
  return backpatch->type == RESIN_BACKPATCH_ARM ||
      backpatch->type == RESIN_BACKPATCH_THUMB;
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

  RESIN_STALKER_LOCK (self);
  contexts = g_slist_copy (self->contexts);
  RESIN_STALKER_UNLOCK (self);

  for (cur = contexts; cur != NULL; cur = cur->next)
    resin_stalker_do_invalidate (cur->data, address, activation);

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
  ResinArmWriter cw;
  const guint32 no_target = 0;

  _resin_stalker_thaw (stalker, ctx->thunks, stalker->thunks_size);
  resin_arm_writer_init (&cw, ctx->infect_thunk);
  cw.cpu_features = stalker->cpu_features;
  cw.call_addressing = ctx->store->writers.call_addressing;

  ctx->infect_body = RESIN_ADDRESS (resin_arm_writer_cur (&cw));

  resin_exec_ctx_write_arm_prolog (ctx, &cw, RESIN_ARM_PROLOG_ATTACHING);

  resin_arm_writer_put_call_address_with_arguments (&cw,
      RESIN_ADDRESS (func), 2,
      RESIN_ARG_ADDRESS, RESIN_ADDRESS (&ctx->interrupted_context),
      RESIN_ARG_ADDRESS, RESIN_ADDRESS (data));

  resin_arm_writer_put_call_address_with_arguments (&cw,
      RESIN_ADDRESS (resin_exec_ctx_retire_run), 1,
      RESIN_ARG_ADDRESS, RESIN_ADDRESS (ctx));

  resin_exec_ctx_write_arm_epilog (ctx, &cw);

  resin_arm_writer_put_ldr_reg_reg_offset (&cw, ARM_REG_PC, ARM_REG_PC, -4);
  ctx->departure_literal = resin_arm_writer_cur (&cw);
  resin_arm_writer_put_bytes (&cw, (const guint8 *) &no_target,
      sizeof (no_target));

  resin_arm_writer_flush (&cw);
  _resin_stalker_freeze (stalker, cw.base, resin_arm_writer_offset (&cw));
  resin_arm_writer_clear (&cw);
}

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

  if ((cpu_context->cpsr & RESIN_PSR_IT_MASK) != 0 ||
      resin_run_hijack_is_busy (hijack, GSIZE_TO_POINTER (cpu_context->pc),
          GSIZE_TO_POINTER (cpu_context->sp)))
  {
    return;
  }

  resin_exec_ctx_seed_scratch_shadow_from_cpu_context (ctx, cpu_context);
  ctx->interrupted_context = *cpu_context;

  if ((cpu_context->cpsr & RESIN_PSR_T_BIT) == 0)
    ctx->departure_target = GSIZE_TO_POINTER (cpu_context->pc);
  else
    ctx->departure_target = GSIZE_TO_POINTER (cpu_context->pc + 1);

  cpu_context->cpsr &= ~RESIN_PSR_T_BIT;
  cpu_context->pc = ctx->infect_body;

  hijack->outcome = RESIN_RUN_HIJACKED;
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

static void
resin_exec_ctx_retire_run (ResinExecCtx * ctx)
{
  ResinStalker * stalker = ctx->stalker;

  resin_exec_ctx_retire (ctx, ctx->departure_target);

  _resin_stalker_thaw (stalker, ctx->thunks, stalker->thunks_size);
  *ctx->departure_literal = ctx->departure_target;
  _resin_stalker_freeze (stalker, ctx->thunks, stalker->thunks_size);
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

  if (_resin_exec_ctx_slot_get_value (&_resin_stalker_exec_ctx_slot,
      RESIN_EXEC_CTX_CELL) == ctx->frame)
  {
    resin_stalker_detach_exec_ctx ();
  }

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
  _resin_exec_ctx_slot_set_value (&_resin_stalker_exec_ctx_slot,
      RESIN_EXEC_CTX_CELL, ctx->frame);
}

static void
resin_stalker_detach_exec_ctx (void)
{
  _resin_exec_ctx_slot_set_value (&_resin_stalker_exec_ctx_slot,
      RESIN_EXEC_CTX_CELL, NULL);
}

static ResinExecCtx *
resin_stalker_get_exec_ctx (void)
{
  ResinExecCtxFrame * frame;

  frame = _resin_exec_ctx_slot_get_value (&_resin_stalker_exec_ctx_slot,
      RESIN_EXEC_CTX_CELL);
  if (frame == NULL)
    return NULL;

  return frame->ctx;
}

#if defined (HAVE_GLIBC) || defined (HAVE_ANDROID)
const guint8 *
_resin_stalker_get_thread_pointer (void)
{
# ifdef RESIN_HAVE_THREAD_AGNOSTIC_CODE
  const guint8 * thread_pointer;

  if (!resin_cpu_has_thread_register ())
    return __builtin_thread_pointer ();

  asm volatile ("mrc p15, 0, %0, c13, c0, 3" : "=r" (thread_pointer));

  return thread_pointer;
# else
  return __builtin_thread_pointer ();
# endif
}
#endif

#if defined (RESIN_HAVE_THREAD_AGNOSTIC_CODE) && defined (G_OS_NONE)
const gchar *
_resin_stalker_explain_unusable_thread_cell (const ResinThreadCellLayout * layout)
{
  const gint32 offset = resin_thread_cell_get_frame_offset (layout);
  guint thumb2_size, i;

  if (resin_thread_exit_address == NULL)
  {
    return "no thread exit routine was provided through "
        "resin_barebone_query_thread_exit_routine()";
  }

  switch (layout->anchor)
  {
    case RESIN_BAREBONE_THREAD_ANCHOR_ARM_COPROCESSOR:
      if ((layout->anchor_value & ~G_GUINT64_CONSTANT (0xf7ff7)) != 0)
      {
        return "the coprocessor register is not encoded as by "
            "RESIN_BAREBONE_ARM_CP15()";
      }
      if (layout->anchor_clear_bits != 0)
      {
        return "32-bit ARM cannot clear bits from a coprocessor register "
            "in the space its stubs leave";
      }
      thumb2_size = 4;
      break;
    case RESIN_BAREBONE_THREAD_ANCHOR_ADDRESS:
      if ((layout->anchor_value & ~layout->anchor_clear_bits) > G_MAXUINT32)
        return "the thread words' anchor address is beyond 4 GiB";
      thumb2_size = 8;
      break;
    default:
      return "32-bit ARM can only find the thread words through a "
          "coprocessor register or a fixed address";
  }

  for (i = 0; i != layout->n_hops; i++)
  {
    const gint32 hop = layout->hops[i];

    if (hop <= -RESIN_THREAD_CELL_OFFSET_LIMIT ||
        hop >= RESIN_THREAD_CELL_OFFSET_LIMIT ||
        hop % 4 != 0)
    {
      return "a hop to the thread words is not a multiple of 4 from -4092 "
          "to 4092";
    }

    thumb2_size += (hop < 0) ? 8 : 4;
  }

  if (offset <= -RESIN_THREAD_CELL_OFFSET_LIMIT ||
      offset >= RESIN_THREAD_CELL_OFFSET_LIMIT ||
      offset % 4 != 0)
  {
    return "a thread word is not at a multiple of 4 from -4092 to 4092";
  }

  thumb2_size += ((offset < 0) ? 8 : 4) + 4;
  if (thumb2_size > RESIN_THUMB2_THREAD_WALK_SIZE_LIMIT)
  {
    return "the walk to the thread words takes more Thumb-2 code than "
        "Stalker's stubs leave room for";
  }

  return NULL;
}
#elif defined (RESIN_HAVE_THREAD_AGNOSTIC_CODE)
gboolean
_resin_stalker_can_use_thread_cell (const ResinThreadCellLayout * layout)
{
  gint32 offset = resin_thread_cell_get_frame_offset (layout);

# if defined (HAVE_GLIBC)
  return resin_cpu_has_thread_register () && resin_thread_exit_address != NULL &&
      offset < 0 && offset > -RESIN_THREAD_CELL_OFFSET_LIMIT && offset % 4 == 0;
# elif defined (HAVE_QNX)
  return resin_thread_exit_address != NULL &&
      offset >= 0 && offset < RESIN_THUMB1_LOAD_OFFSET_LIMIT && offset % 4 == 0;
# else
  return resin_thread_exit_address != NULL &&
      layout->thread_pointer_bias == 0 &&
      offset >= 0 && offset < RESIN_THREAD_CELL_OFFSET_LIMIT && offset % 4 == 0;
# endif
}
#endif

static gint32
resin_thread_cell_get_frame_offset (const ResinThreadCellLayout * layout)
{
#if defined (HAVE_GLIBC) || defined (G_OS_NONE)
  return layout->thread_pointer_bias + (gint32) layout->value_offset;
#else
  return layout->value_offset;
#endif
}

gpointer
_resin_stalker_toggle_thread_cell_mask (gpointer value)
{
#ifdef G_OS_NONE
  return GSIZE_TO_POINTER (~GPOINTER_TO_SIZE (value));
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
  *suspended_sp = ctx->frame->app_stack;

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
                             cs_mode mode,
                             ResinFoundRangeFunc func,
                             gpointer user_data)
{
  ResinCodeStore * store;
  ResinExecBlockFlags thumb_flag;
  ResinExecBlock * block;

  store = resin_stalker_find_exec_ctx_by_thread_id (self, thread_id)->store;

  thumb_flag = (mode == CS_MODE_THUMB) ? RESIN_EXEC_BLOCK_THUMB : 0;

  resin_spinlock_acquire (&store->code_lock);

  for (block = store->block_list; block != NULL; block = block->next)
  {
    ResinMemoryRange range;
    ResinRangeDetails details;

    if ((block->flags & RESIN_EXEC_BLOCK_THUMB) != thumb_flag)
      continue;

    details.range = &range;
    details.protection = RESIN_PAGE_RX;
    details.file = NULL;

    range.base_address = RESIN_ADDRESS (block->code_start);
    range.size = block->code_size;
    if (!func (&details, user_data))
      break;

    if (block->slow_size == 0)
      continue;

    range.base_address = RESIN_ADDRESS (block->slow_start);
    range.size = block->slow_size;
    if (!func (&details, user_data))
      break;
  }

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

void
_resin_stalker_set_code_range_size (ResinStalker * self,
                                  gsize size)
{
  self->shared_code_range_size = size;
  self->private_code_range_size = size;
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
_resin_stalker_get_current_branch_target_index_bits (void)
{
  return resin_stalker_get_exec_ctx ()->store->branch_target_index_bits;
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

gboolean
_resin_stalker_generated_code_is_thread_agnostic (void)
{
  return _resin_stalker_exec_ctx_slot.has_layout;
}

gboolean
_resin_stalker_can_cache_generated_code (GError ** error)
{
#if defined (RESIN_HAVE_THREAD_AGNOSTIC_CODE) && defined (G_OS_NONE)
  if (!_resin_exec_ctx_slot_check_layout (&_resin_stalker_exec_ctx_slot, error))
    return FALSE;
#elif defined (RESIN_HAVE_THREAD_AGNOSTIC_CODE) && !defined (HAVE_QNX)
  if (!resin_cpu_has_thread_register ())
  {
    g_set_error (error, RESIN_ERROR, RESIN_ERROR_NOT_SUPPORTED,
        "Stalker's code cache needs thread cells, which need the TLS "
        "register (ARMv6K or newer)");
    return FALSE;
  }
#endif

  return TRUE;
}

void
_resin_stalker_force_thumb1_code (ResinStalker * self)
{
  self->cpu_features &= ~RESIN_CPU_THUMB2;
}

void
_resin_stalker_force_absolute_addressing (ResinStalker * self)
{
  self->forces_absolute_addressing = TRUE;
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
  if (resin_is_thumb (code))
    return resin_thumb_reader_try_get_indirect_jump_target (code);

  return resin_arm_reader_try_get_indirect_jump_target (code);
}

void
_resin_code_store_writers_init (ResinCodeStoreWriters * self,
                              ResinStalker * stalker,
                              const ResinCodeStoreKey * key)
{
  ResinCpuFeatures cpu_features = stalker->cpu_features;
  ResinArmAddressing addressing =
      resin_stalker_choose_call_addressing (stalker, key);

  self->call_addressing = addressing;

  resin_arm_writer_init (&self->arm_writer, NULL);
  self->arm_writer.cpu_features = cpu_features;
  self->arm_writer.call_addressing = addressing;
  resin_arm_writer_init (&self->arm_slow_writer, NULL);
  self->arm_slow_writer.cpu_features = cpu_features;
  self->arm_slow_writer.call_addressing = addressing;
  resin_arm_relocator_init (&self->arm_relocator, NULL, &self->arm_writer);

  resin_thumb_writer_init (&self->thumb_writer, NULL);
  self->thumb_writer.cpu_features = cpu_features;
  self->thumb_writer.call_addressing = addressing;
  resin_thumb_writer_init (&self->thumb_slow_writer, NULL);
  self->thumb_slow_writer.cpu_features = cpu_features;
  self->thumb_slow_writer.call_addressing = addressing;
  resin_thumb_relocator_init (&self->thumb_relocator, NULL, &self->thumb_writer);
  resin_thumb_relocator_set_it_branch_type (&self->thumb_relocator,
      RESIN_IT_BRANCH_LONG);
}

void
_resin_code_store_writers_clear (ResinCodeStoreWriters * self)
{
  resin_thumb_relocator_clear (&self->thumb_relocator);
  resin_thumb_writer_clear (&self->thumb_slow_writer);
  resin_thumb_writer_clear (&self->thumb_writer);

  resin_arm_relocator_clear (&self->arm_relocator);
  resin_arm_writer_clear (&self->arm_slow_writer);
  resin_arm_writer_clear (&self->arm_writer);
}

static ResinArmAddressing
resin_stalker_choose_call_addressing (ResinStalker * self,
                                    const ResinCodeStoreKey * key)
{
  if (self->forces_absolute_addressing)
    return RESIN_ARM_ADDRESSING_ABSOLUTE;

  if (key->cache != NULL && key->cache_key != NULL)
    return RESIN_ARM_ADDRESSING_ABSOLUTE;

  return RESIN_ARM_ADDRESSING_RELATIVE;
}

void
_resin_code_store_writers_init_logs (ResinCodeStoreWriters * self)
{
  resin_metal_array_init (&self->code_references, sizeof (ResinArmReference));
  resin_metal_array_init (&self->slow_references, sizeof (ResinArmReference));
  resin_metal_array_init (&self->pending_references, sizeof (ResinArmReference));
  resin_metal_array_init (&self->marked_literals, sizeof (ResinArmReference));
}

void
_resin_code_store_writers_clear_logs (ResinCodeStoreWriters * self)
{
  resin_metal_array_free (&self->marked_literals);
  resin_metal_array_free (&self->pending_references);
  resin_metal_array_free (&self->slow_references);
  resin_metal_array_free (&self->code_references);
}

void
_resin_code_store_start_logging_references (ResinCodeStore * self)
{
  ResinCodeStoreWriters * writers = &self->writers;

  resin_metal_array_remove_all (&writers->code_references);
  resin_metal_array_remove_all (&writers->slow_references);

  writers->arm_writer.reference_log = &writers->code_references;
  writers->thumb_writer.reference_log = &writers->code_references;
  writers->arm_slow_writer.reference_log = &writers->slow_references;
  writers->thumb_slow_writer.reference_log = &writers->slow_references;
}

void
_resin_code_store_stop_logging_references (ResinCodeStore * self,
                                         ResinMetalArray * references)
{
  ResinCodeStoreWriters * writers = &self->writers;

  writers->arm_writer.reference_log = NULL;
  writers->thumb_writer.reference_log = NULL;
  writers->arm_slow_writer.reference_log = NULL;
  writers->thumb_slow_writer.reference_log = NULL;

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
  ResinMetalArray * marked = &writers->marked_literals;

  mark->code_references = writers->code_references.length;
  mark->slow_references = writers->slow_references.length;

  resin_metal_array_remove_all (marked);
  _resin_arm_writer_log_pending_literals (&writers->arm_writer, marked);
  _resin_thumb_writer_log_pending_literals (&writers->thumb_writer, marked);
  mark->code_literals = marked->length;
  _resin_arm_writer_log_pending_literals (&writers->arm_slow_writer, marked);
  _resin_thumb_writer_log_pending_literals (&writers->thumb_slow_writer, marked);
  mark->slow_literals = marked->length - mark->code_literals;
}

void
_resin_code_store_collect_references_since (ResinCodeStore * self,
                                          const ResinCodeReferenceMark * mark,
                                          ResinMetalArray * references)
{
  ResinCodeStoreWriters * writers = &self->writers;
  ResinMetalArray * collected = &writers->pending_references;
  guint n_marked, i;

  resin_metal_array_remove_all (collected);
  resin_copy_arm_references (collected, &writers->code_references,
      mark->code_references);
  resin_copy_arm_references (collected, &writers->slow_references,
      mark->slow_references);
  _resin_arm_writer_log_pending_literals (&writers->arm_writer, collected);
  _resin_thumb_writer_log_pending_literals (&writers->thumb_writer, collected);
  _resin_arm_writer_log_pending_literals (&writers->arm_slow_writer, collected);
  _resin_thumb_writer_log_pending_literals (&writers->thumb_slow_writer,
      collected);

  n_marked = mark->code_literals + mark->slow_literals;
  for (i = 0; i != n_marked; i++)
  {
    resin_remove_matching_arm_reference (collected,
        resin_metal_array_element_at (&writers->marked_literals, i));
  }

  resin_append_code_references (references, collected, 0);
}

static void
resin_copy_arm_references (ResinMetalArray * references,
                         ResinMetalArray * log,
                         guint start)
{
  guint i;

  for (i = start; i != log->length; i++)
  {
    ResinArmReference * reference = resin_metal_array_append (references);

    *reference = *(const ResinArmReference *) resin_metal_array_element_at (log,
        i);
  }
}

static void
resin_remove_matching_arm_reference (ResinMetalArray * references,
                                   const ResinArmReference * reference)
{
  guint i;

  for (i = 0; i != references->length; i++)
  {
    const ResinArmReference * candidate =
        resin_metal_array_element_at (references, i);

    if (candidate->kind == reference->kind &&
        candidate->target == reference->target)
    {
      resin_metal_array_remove_at (references, i);
      return;
    }
  }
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
    const ResinArmReference * entry = resin_metal_array_element_at (log, i);
    ResinCodeReference * reference = resin_metal_array_append (references);

    switch (entry->kind)
    {
      case RESIN_ARM_REFERENCE_ADDRESS_LITERAL:
        reference->kind = RESIN_CODE_REFERENCE_ADDRESS;
        reference->form = RESIN_CACHED_FIXUP_FORM_SLOT;
        break;
      case RESIN_ARM_REFERENCE_INTEGER_LITERAL:
        reference->kind = RESIN_CODE_REFERENCE_INTEGER;
        reference->form = RESIN_CACHED_FIXUP_FORM_SLOT;
        break;
      case RESIN_ARM_REFERENCE_PC_RELATIVE:
        reference->kind = RESIN_CODE_REFERENCE_PC_RELATIVE;
        reference->form = RESIN_ARM_FIXUP_FORM_UNRELOCATABLE;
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
  ResinArmReference * reference;

  reference = resin_metal_array_append (&self->writers.code_references);
  reference->kind = RESIN_ARM_REFERENCE_ADDRESS_LITERAL;
  reference->pc = field;
  reference->target = target;
}

static ResinAddress
resin_stalker_translate_unwind_pc (ResinUnwindPcTranslator * translator,
                                 ResinAddress code_address)
{
#ifdef RESIN_HAVE_UNWIND_PC_TRANSLATION
  ResinExecCtx * ctx;
  gpointer real_address;

  ctx = resin_stalker_get_exec_ctx ();
  if (ctx == NULL)
    return 0;

  real_address = _resin_address_map_lookup (&ctx->store->excluded_calls,
      GSIZE_TO_POINTER (code_address));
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

  resume_ip = resin_exec_ctx_switch_block (ctx, NULL,
      GSIZE_TO_POINTER (real_resume_ip), NULL);
  _resin_unwind_broker_set_ip (unwind_context, GPOINTER_TO_SIZE (resume_ip));

  for (i = 0; i != RESIN_SCRATCH_REG_COUNT; i++)
  {
    ctx->frame->scratch_shadow[i] = _resin_unwind_broker_get_gr (unwind_context,
        resin_scratch_regs[i] - ARM_REG_R0);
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

  ctx->stack_base = resin_memory_allocate (NULL, RESIN_STALKER_STACK_SIZE,
      stalker->page_size, RESIN_PAGE_RW);
  ctx->stack_top = (guint8 *) ctx->stack_base + RESIN_STALKER_STACK_SIZE;
  ctx->frame = (ResinExecCtxFrame *)
      ((guint8 *) ctx->stack_top - sizeof (ResinExecCtxFrame));
  ctx->frame->ctx = ctx;
  ctx->thread_id = thread_id;

  if (sink != NULL)
    ctx->sink = g_object_ref (sink);
  else
    ctx->sink = resin_event_sink_make_default ();

  ctx->sink_mask = resin_event_sink_query_mask (ctx->sink);
  ctx->sink_process_impl = RESIN_EVENT_SINK_GET_IFACE (ctx->sink)->process;

  ctx->observer = NULL;

  ctx->frames = (ResinExecFrame *) ((guint8 *) ctx + stalker->frames_offset);
  ctx->first_frame =
      ctx->frames + (stalker->frames_size / sizeof (ResinExecFrame)) - 1;
  ctx->current_frame = ctx->first_frame;

  ctx->thunks = (guint8 *) ctx + stalker->thunks_offset;

  _resin_code_store_key_init (&key, stalker, transformer, ctx->sink_mask,
      thread_id);
  ctx->transformer = g_object_ref (key.transformer);
  ctx->frame->user_data = key.user_data;
  _resin_code_store_join (stalker, ctx, &key);
  resin_exec_ctx_write_thunks (ctx);
  resin_exec_ctx_select_branch_targets (ctx);

  return ctx;
}

static void
resin_exec_ctx_select_branch_targets (ResinExecCtx * ctx)
{
  ResinIcEntry ** targets;

  targets = resin_exec_ctx_consults_switch_callback (ctx)
      ? resin_no_branch_targets
      : ctx->store->branch_targets;

  ctx->frame->jump_targets = targets;
  ctx->frame->call_targets = targets + 1;
  ctx->branch_targets_pending = FALSE;

#ifdef HAVE_LINUX
  resin_exec_ctx_publish_kuser_stubs (ctx);
#endif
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
  ctx->frame->jump_targets = resin_no_branch_targets;
  ctx->frame->call_targets = resin_no_branch_targets + 1;
  ctx->branch_targets_pending = TRUE;
}

static gboolean
resin_exec_ctx_uses_branch_targets (ResinExecCtx * ctx)
{
  return ctx->frame->jump_targets != resin_no_branch_targets;
}

static void
resin_exec_ctx_write_thunks (ResinExecCtx * ctx)
{
  ResinStalker * stalker = ctx->stalker;
  ResinCodeStore * store = ctx->store;
  ResinArmWriter * cw = &store->writers.arm_writer;

  resin_spinlock_acquire (&store->code_lock);

  _resin_stalker_thaw (stalker, ctx->thunks, stalker->thunks_size);
  resin_arm_writer_reset (cw, ctx->thunks);

  ctx->departure_thunk = resin_arm_writer_cur (cw);
  resin_exec_ctx_put_departure_thunk (ctx, cw);

  ctx->infect_thunk = resin_arm_writer_cur (cw);

  _resin_stalker_freeze (stalker, cw->base, resin_arm_writer_offset (cw));

  _resin_code_store_unlock (store);
}

static void
resin_exec_ctx_put_departure_thunk (ResinExecCtx * ctx,
                                  ResinArmWriter * cw)
{
  resin_arm_writer_put_sub_reg_u16 (cw, ARM_REG_SP, 8);
  resin_arm_writer_put_ldr_reg_address (cw, ARM_REG_R3,
      RESIN_ADDRESS (&ctx->departure_target));
  resin_arm_writer_put_ldr_reg_reg_offset (cw, ARM_REG_R3, ARM_REG_R3, 0);
  resin_arm_writer_put_str_reg_reg_offset (cw, ARM_REG_R3, ARM_REG_SP, 4);
  resin_arm_writer_put_ldr_reg_address (cw, ARM_REG_R3,
      RESIN_ADDRESS (ctx->frame));
  resin_arm_writer_put_ldr_reg_reg_offset (cw, ARM_REG_R3, ARM_REG_R3,
      resin_scratch_shadow_offset (ARM_REG_R3));
  resin_arm_writer_put_str_reg_reg_offset (cw, ARM_REG_R3, ARM_REG_SP, 0);
  if (!resin_cpu_implements_armv7 () && resin_cpu_has_thread_register ())
  {
    resin_arm_writer_put_instruction (cw, 0xe3a03000); /* mov r3, #0 */
    resin_arm_writer_put_instruction (cw, RESIN_ARM_CP15_DMB_R3);
  }
  resin_arm_writer_put_ldr_reg_address (cw, ARM_REG_R3,
      RESIN_ADDRESS (&ctx->departure_mark));
  resin_arm_writer_put_ldr_reg_address (cw, ARM_REG_PC,
      RESIN_ADDRESS (resin_stalker_obtain_departure_gate (ctx->stalker)));
  resin_arm_writer_flush (cw);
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
  ResinArmWriter cw;

  gate = resin_memory_allocate (NULL, self->page_size, self->page_size,
      (self->code_write_mode == RESIN_CODE_WRITE_IN_PLACE)
          ? RESIN_PAGE_RWX
          : RESIN_PAGE_RW);

  _resin_stalker_thaw (self, gate, self->page_size);
  resin_arm_writer_init (&cw, gate);

  if (resin_cpu_implements_armv7 ())
    resin_arm_writer_put_instruction (&cw, RESIN_ARM_DMB_ISH);
  resin_arm_writer_put_str_reg_reg_offset (&cw, ARM_REG_R3, ARM_REG_R3, 0);
  resin_arm_writer_put_pop_regs (&cw, 2, ARM_REG_R3, ARM_REG_PC);

  resin_arm_writer_flush (&cw);
  _resin_stalker_freeze (self, gate, resin_arm_writer_offset (&cw));
  resin_arm_writer_clear (&cw);

  return gate;
}

static gboolean
resin_cpu_implements_armv7 (void)
{
#if __ARM_ARCH >= 7
  return TRUE;
#elif defined (HAVE_GETAUXVAL)
  const gchar * platform = (const gchar *) getauxval (AT_PLATFORM);

  return platform != NULL && platform[0] == 'v' && atoi (platform + 1) >= 7;
#elif defined (HAVE_QNX)
  return (SYSPAGE_ENTRY (cpuinfo)->flags & ARM_CPU_FLAG_V7) != 0;
#else
  return FALSE;
#endif
}

static gboolean
resin_cpu_has_thread_register (void)
{
#if __ARM_ARCH >= 7
  return TRUE;
#elif defined (HAVE_GETAUXVAL)
  return (getauxval (AT_HWCAP) & RESIN_HWCAP_TLS) != 0;
#else
  return FALSE;
#endif
}

static void
resin_stalker_deinit_departure_gate (void)
{
  resin_memory_free (resin_departure_gate, resin_query_page_size ());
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
resin_exec_ctx_dispose (ResinExecCtx * ctx)
{
  _resin_code_store_leave (ctx->stalker, ctx);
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
  ctx->frame->resume_at = ctx->departure_thunk;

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
  if (real_address == NULL)
  {
    resin_exec_ctx_retire_unentered (ctx);
    return NULL;
  }

  if (real_address == resin_thread_exit_address)
  {
    resin_exec_ctx_retire (ctx, real_address);
    return ctx->frame->resume_at;
  }

  resin_exec_ctx_seed_scratch_shadow (ctx, predecessor->frame->scratch_shadow);

  ctx->current_block = resin_exec_ctx_obtain_block_for (ctx, real_address,
      &ctx->frame->resume_at);

  if (resin_exec_ctx_maybe_unfollow (ctx, real_address))
    return ctx->frame->resume_at;

  resin_event_sink_start (ctx->sink);
  ctx->sink_started = TRUE;

  return resin_exec_ctx_write_infect_thunk (ctx);
}

static void
resin_exec_ctx_retire_unentered (ResinExecCtx * ctx)
{
  resin_exec_ctx_retire (ctx, NULL);
  resin_exec_ctx_mark_departed (ctx);
}

static void
resin_exec_ctx_mark_departed (ResinExecCtx * ctx)
{
  g_atomic_pointer_set (&ctx->departure_mark, &ctx->departure_mark);
}

static gboolean
resin_exec_ctx_has_departed (ResinExecCtx * ctx)
{
  return g_atomic_pointer_get (&ctx->departure_mark) == &ctx->departure_mark;
}

static gboolean
resin_exec_ctx_has_executed (ResinExecCtx * ctx)
{
  return ctx->frame->resume_at != NULL;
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

  if (target_block->recycle_count < ctx->stalker->trust_threshold)
    return FALSE;

  return TRUE;
}

#define RESIN_ENTRYGATE(name) \
    resin_exec_ctx_replace_current_block_from_##name
#define RESIN_COUNTING_ENTRYGATE(name) \
    resin_exec_ctx_count_and_replace_current_block_from_##name
#define RESIN_DEFINE_ENTRYGATE(name) \
    static RESIN_NOINLINE gpointer \
    RESIN_COUNTING_ENTRYGATE (name) ( \
        ResinExecCtx * ctx, \
        ResinExecBlock * block, \
        gpointer start_address, \
        gpointer from_insn) \
    { \
      resin_stalker_observer_increment_##name (ctx->observer); \
      \
      return resin_exec_ctx_switch_block (ctx, block, start_address, from_insn); \
    } \
    \
    static gpointer \
    RESIN_ENTRYGATE (name) ( \
        ResinExecCtx * ctx, \
        ResinExecBlock * block, \
        gpointer start_address, \
        gpointer from_insn) \
    { \
      if (ctx->observer != NULL) \
      { \
        return RESIN_COUNTING_ENTRYGATE (name) (ctx, block, start_address, \
            from_insn); \
      } \
      \
      return resin_exec_ctx_switch_block (ctx, block, start_address, from_insn); \
    }

RESIN_DEFINE_ENTRYGATE (call_imm)
RESIN_DEFINE_ENTRYGATE (call_reg)
RESIN_DEFINE_ENTRYGATE (ret)
RESIN_DEFINE_ENTRYGATE (jmp_imm)
RESIN_DEFINE_ENTRYGATE (jmp_reg)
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

  if (start_address == resin_stalker_unfollow_me ||
      start_address == resin_stalker_deactivate)
  {
    ctx->unfollow_called_while_still_following = TRUE;
    ctx->current_block = NULL;
    ctx->frame->resume_at = start_address;
  }
  else if (start_address == NULL || start_address == resin_thread_exit_address)
  {
    resin_exec_ctx_unfollow (ctx, start_address);
  }
  else if (resin_exec_ctx_maybe_unfollow (ctx, start_address))
  {
  }
  else if (_resin_code_store_contains (ctx->store, start_address))
  {
    ctx->current_block = NULL;
    ctx->frame->resume_at = start_address;
  }
  else
  {
    const gboolean reached_activation_target =
        start_address == ctx->activation_target;

    if (reached_activation_target)
      resin_exec_ctx_complete_activation (ctx);

    ctx->current_block = resin_exec_ctx_obtain_block_for (ctx, start_address,
        &ctx->frame->resume_at);

    if (reached_activation_target)
    {
      _resin_exec_block_add_flags (ctx->current_block,
          RESIN_EXEC_BLOCK_ACTIVATION_TARGET);
    }

    resin_exec_ctx_maybe_unfollow (ctx, start_address);
  }

  target = (g_atomic_int_get (&ctx->state) == RESIN_EXEC_CTX_DESTROY_PENDING)
      ? &ctx->departure_target
      : &ctx->frame->resume_at;
  resin_exec_ctx_query_block_switch_callback (ctx, block, start_address,
      from_insn, target);

  return ctx->frame->resume_at;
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
                                         gpointer trampoline_return_address)
{
  ResinExecBlock ** block_ptr, * block;
  gpointer start_address;
  gboolean compiled, holding = FALSE;

  block_ptr = resin_strip_thumb_bit (trampoline_return_address);
  block = *block_ptr;

  g_atomic_int_inc (&ctx->stalker->entry_gate_visits);

  start_address =
      resin_exec_block_encode_instruction_pointer (block, block->real_start);

  if (resin_exec_ctx_maybe_unfollow (ctx, start_address))
    return;

  resin_spinlock_acquire (&ctx->store->code_lock);

  if (block->invalidated)
  {
    compiled = resin_exec_ctx_revive_block (ctx, block);
  }
  else
  {
    holding = _resin_code_store_is_holding_departures (ctx->store);
    if (!holding)
      _resin_exec_block_update_patch_point (block);
    compiled = FALSE;
  }

  ctx->current_block = block;
  ctx->frame->resume_at = resin_exec_block_encode_instruction_pointer (block,
      (block->storage_block != NULL)
          ? block->storage_block->code_start
          : block->code_start);

  if (start_address == ctx->activation_target)
  {
    ctx->activation_target = NULL;
    _resin_exec_block_add_flags (block, RESIN_EXEC_BLOCK_ACTIVATION_TARGET);
    _resin_code_store_forget_activation (ctx->store, ctx);
  }

  _resin_code_store_unlock (ctx->store);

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

static void
resin_exec_ctx_begin_call (ResinExecCtx * ctx,
                         gpointer ret_addr)
{
  ctx->pending_return_location = ret_addr;
  ctx->pending_calls++;
}

static void
resin_exec_ctx_end_call (ResinExecCtx * ctx)
{
  ctx->pending_calls--;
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

    _resin_code_store_unlock (store);

    if (still_up_to_date)
    {
      if (trust_threshold > 0)
        g_atomic_int_inc (&block->recycle_count);
    }
    else
    {
      resin_exec_ctx_recompile_block (ctx, block);
    }
  }
  else
  {
    block = resin_exec_ctx_build_block (ctx, real_address);

    if (_resin_code_store_awaits_activation_at (store, real_address))
      _resin_exec_block_update_patch_point (block);

    _resin_code_store_unlock (store);

    resin_exec_ctx_maybe_emit_compile_event (ctx, block);
  }

  *code_address =
      resin_exec_block_encode_instruction_pointer (block, block->code_start);

  return block;
}

static ResinExecBlock *
resin_exec_ctx_build_block (ResinExecCtx * ctx,
                          gpointer real_address)
{
  ResinExecBlock * block;

  block = _resin_exec_block_build (ctx, resin_strip_thumb_bit (real_address),
      resin_is_thumb (real_address) ? RESIN_EXEC_BLOCK_THUMB : 0);

  if ((block->flags & RESIN_EXEC_BLOCK_FOLLOWS_EXCLUDED_CALL) != 0)
  {
    _resin_exec_block_add_flags (block, RESIN_EXEC_BLOCK_DETACHED);
    _resin_code_store_add_detached_block (ctx->store, block);
  }
  else
  {
    _resin_address_map_insert (&ctx->store->mappings, real_address, block);
  }

  _resin_block_recorder_maybe_store (&ctx->store->recorder, block);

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
  if (_resin_stalker_generated_code_is_thread_agnostic ())
    _resin_exec_block_replace (block, ctx);
  else
    resin_exec_ctx_rewrite_block (ctx, block);
}

void
_resin_exec_ctx_compile_new_block (ResinExecCtx * ctx,
                                 ResinExecBlock * block)
{
  resin_exec_ctx_compile_block (ctx, block, NULL, block->real_start,
      block->code_start, RESIN_ADDRESS (block->code_start), &block->real_size,
      &block->code_size);
}

ResinExecBlock *
_resin_exec_ctx_compile_storage_block (ResinExecCtx * ctx,
                                     ResinExecBlock * block)
{
  ResinExecBlock * storage_block;

  storage_block = _resin_exec_block_new (ctx, block->real_start, block->flags &
      (RESIN_EXEC_BLOCK_THUMB | RESIN_EXEC_BLOCK_USES_EXCLUSIVE_ACCESS));
  resin_exec_ctx_compile_block (ctx, storage_block, block, block->real_start,
      storage_block->code_start, RESIN_ADDRESS (storage_block->code_start),
      &storage_block->real_size, &storage_block->code_size);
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
  guint input_size, output_size;
  gsize new_snapshot_size, new_block_size;

  _resin_code_store_maybe_create_new_code_slabs (store, ctx);
  _resin_code_store_maybe_create_new_data_slab (store);

  resin_exec_ctx_write_scratch_slab (ctx, block, &input_size, &output_size);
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
                                 guint * output_size)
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

  block->code_slab = store->scratch_slab;
  block->slow_slab = slow_slab;
  block->slow_start = slow_start;
  store->scratch_slab->pool = prev_code_slab->pool;
  memcpy (store->scratch_slab->invalidators, prev_code_slab->invalidators,
      sizeof (prev_code_slab->invalidators));

  resin_exec_ctx_compile_block (ctx, block, NULL, block->real_start,
      store->scratch_slab->slab.data, RESIN_ADDRESS (block->code_start),
      input_size, output_size);
  _resin_slab_reserve (&slow_slab->slab, block->slow_size);
  _resin_stalker_freeze (stalker, slow_start, block->slow_size);

  block->code_slab = prev_code_slab;
  block->slow_slab = prev_slow_slab;
}

static void
resin_exec_ctx_compile_block (ResinExecCtx * ctx,
                            ResinExecBlock * block,
                            ResinExecBlock * replaced,
                            gconstpointer input_code,
                            gpointer output_code,
                            ResinAddress output_pc,
                            guint * input_size,
                            guint * output_size)
{
  if ((block->flags & RESIN_EXEC_BLOCK_THUMB) != 0)
  {
    resin_exec_ctx_compile_thumb_block (ctx, block, replaced, input_code,
        output_code, output_pc, input_size, output_size);
  }
  else
  {
    resin_exec_ctx_compile_arm_block (ctx, block, replaced, input_code,
        output_code, output_pc, input_size, output_size);
  }
}

static gconstpointer
resin_exec_ctx_query_activation_target (ResinExecCtx * ctx,
                                      ResinExecBlock * block,
                                      ResinExecBlock * replaced)
{
  gboolean compiling_replacement;

  if (ctx->activation_target == NULL)
    return NULL;

  compiling_replacement =
      _resin_code_store_is_replacing_block (block->store, block, replaced);
  if (compiling_replacement)
    return NULL;

  return ctx->activation_target;
}

static void
resin_exec_ctx_compile_arm_block (ResinExecCtx * ctx,
                                ResinExecBlock * block,
                                ResinExecBlock * replaced,
                                gconstpointer input_code,
                                gpointer output_code,
                                ResinAddress output_pc,
                                guint * input_size,
                                guint * output_size)
{
  ResinArmWriter * cw = &ctx->store->writers.arm_writer;
  ResinArmWriter * cws = &ctx->store->writers.arm_slow_writer;
  ResinArmRelocator * rl = &ctx->store->writers.arm_relocator;
  ResinGeneratorContext gc;
  ResinStalkerIterator iterator;
  ResinStalkerOutput output;
  gboolean all_labels_resolved;

  resin_arm_writer_reset (cw, output_code);
  cw->pc = output_pc;
  resin_arm_writer_reset (cws, block->slow_start);
  resin_arm_relocator_reset (rl, input_code, cw);

  resin_ensure_code_readable (input_code, ctx->stalker->page_size);

  gc.ctx = ctx;
  gc.instruction = NULL;
  gc.is_thumb = FALSE;
  gc.arm_relocator = rl;
  gc.arm_writer = cw;
  gc.arm_slow_writer = cws;
  gc.activation_target =
      resin_exec_ctx_query_activation_target (ctx, block, replaced);
  gc.continuation_real_address = NULL;
  gc.user_data_reg = ARM_REG_INVALID;
  gc.borrowed_regs = 0;

  iterator.exec_context = ctx;
  iterator.exec_block = block;
  iterator.generator_context = &gc;
  iterator.data_size = 0;

  iterator.instruction.ci = NULL;
  iterator.instruction.start = NULL;
  iterator.instruction.end = NULL;
  iterator.state = RESIN_ITERATOR_OPEN;

  output.writer.arm = cw;
  output.encoding = RESIN_INSTRUCTION_DEFAULT;

  resin_arm_writer_put_instruction (cw,
      resin_exec_block_compute_arm_fresh_entry (block));

  resin_exec_ctx_write_arm_load_frame (ctx, cw, ARM_REG_R3);
  resin_arm_writer_put_ldr_reg_reg_offset (cw, ARM_REG_R3, ARM_REG_R3,
      resin_scratch_shadow_offset (ARM_REG_R3));

  resin_exec_block_maybe_write_call_probe_code (block, &gc);

  ctx->pending_calls++;

  ctx->store->transform_block_impl (ctx->store->key.transformer, &iterator,
      &output);

  ctx->pending_calls--;

  if (gc.continuation_real_address != NULL)
  {
    block->store->recorder.cacheable = FALSE;

    resin_generator_context_release_borrowed_regs (block, &gc);
    resin_exec_block_write_arm_continuation (block,
        gc.continuation_real_address, &gc);
  }

  resin_arm_writer_put_breakpoint (cw);

  all_labels_resolved = resin_arm_writer_flush (cw);
  if (!all_labels_resolved)
    resin_panic ("Failed to resolve labels");

  all_labels_resolved = resin_arm_writer_flush (cws);
  if (!all_labels_resolved)
    resin_panic ("Failed to resolve slow labels");

  *input_size = rl->input_cur - rl->input_start;
  *output_size = resin_arm_writer_offset (cw);
  block->slow_size = resin_arm_writer_offset (cws);
}

static void
resin_exec_ctx_compile_thumb_block (ResinExecCtx * ctx,
                                  ResinExecBlock * block,
                                  ResinExecBlock * replaced,
                                  gconstpointer input_code,
                                  gpointer output_code,
                                  ResinAddress output_pc,
                                  guint * input_size,
                                  guint * output_size)
{
  ResinThumbWriter * cw = &ctx->store->writers.thumb_writer;
  ResinThumbWriter * cws = &ctx->store->writers.thumb_slow_writer;
  ResinThumbRelocator * rl = &ctx->store->writers.thumb_relocator;
  ResinGeneratorContext gc;
  ResinStalkerIterator iterator;
  ResinStalkerOutput output;
  gboolean all_labels_resolved;

  resin_thumb_writer_reset (cw, output_code);
  cw->pc = output_pc;
  resin_thumb_writer_reset (cws, block->slow_start);
  resin_thumb_relocator_reset (rl, input_code, cw);

  resin_ensure_code_readable (input_code, ctx->stalker->page_size);

  gc.ctx = ctx;
  gc.instruction = NULL;
  gc.is_thumb = TRUE;
  gc.thumb_relocator = rl;
  gc.thumb_writer = cw;
  gc.thumb_slow_writer = cws;
  gc.activation_target =
      resin_exec_ctx_query_activation_target (ctx, block, replaced);
  gc.continuation_real_address = NULL;
  gc.user_data_reg = ARM_REG_INVALID;
  gc.borrowed_regs = 0;

  iterator.exec_context = ctx;
  iterator.exec_block = block;
  iterator.generator_context = &gc;
  iterator.data_size = 0;

  iterator.instruction.ci = NULL;
  iterator.instruction.start = NULL;
  iterator.instruction.end = NULL;
  iterator.state = RESIN_ITERATOR_OPEN;

  output.writer.thumb = cw;
  output.encoding = RESIN_INSTRUCTION_SPECIAL;

  resin_thumb_writer_put_instruction (cw,
      resin_exec_block_compute_thumb_fresh_entry (block));

  resin_exec_ctx_write_thumb_load_frame (ctx, cw, ARM_REG_R3);
  resin_thumb_writer_put_ldr_reg_reg_offset (cw, ARM_REG_R3, ARM_REG_R3,
      resin_scratch_shadow_offset (ARM_REG_R3));

  resin_exec_block_maybe_write_call_probe_code (block, &gc);

  ctx->pending_calls++;

  ctx->store->transform_block_impl (ctx->store->key.transformer, &iterator,
      &output);

  ctx->pending_calls--;

  if (gc.continuation_real_address != NULL)
  {
    block->store->recorder.cacheable = FALSE;

    resin_generator_context_release_borrowed_regs (block, &gc);
    resin_exec_block_write_thumb_continuation (block,
        (guint8 *) gc.continuation_real_address + 1, &gc);
  }

  resin_thumb_writer_put_breakpoint (cw);

  all_labels_resolved = resin_thumb_writer_flush (cw);
  if (!all_labels_resolved)
    resin_panic ("Failed to resolve labels");

  all_labels_resolved = resin_thumb_writer_flush (cws);
  if (!all_labels_resolved)
    resin_panic ("Failed to resolve slow labels");

  resin_pad_thumb_code_to_word (cw);
  resin_pad_thumb_code_to_word (cws);

  *input_size = rl->input_cur - rl->input_start;
  *output_size = resin_thumb_writer_offset (cw);
  block->slow_size = resin_thumb_writer_offset (cws);
}

static void
resin_pad_thumb_code_to_word (ResinThumbWriter * cw)
{
  if (cw->pc % 4 != 0)
    resin_thumb_writer_put_breakpoint (cw);
}

static void
resin_exec_ctx_maybe_emit_compile_event (ResinExecCtx * ctx,
                                       ResinExecBlock * block)
{
  if ((ctx->sink_mask & RESIN_COMPILE) != 0)
  {
    ResinEvent ev;

    ev.type = RESIN_COMPILE;
    ev.compile.start = resin_exec_block_encode_instruction_pointer (block,
        block->real_start);
    ev.compile.end = resin_exec_block_encode_instruction_pointer (block,
        block->real_start + block->real_size);

    ctx->sink_process_impl (ctx->sink, &ev, NULL);
  }
}

gboolean
resin_stalker_iterator_next (ResinStalkerIterator * self,
                           const cs_insn ** insn)
{
  ResinGeneratorContext * gc = self->generator_context;
  gboolean has_next;

  if (self->state == RESIN_ITERATOR_CLOSED)
    return FALSE;

  if (gc->instruction != NULL)
    self->data_size = 0;

  if (gc->is_thumb)
    has_next = resin_stalker_iterator_thumb_next (self, insn);
  else
    has_next = resin_stalker_iterator_arm_next (self, insn);

  if (!has_next)
    resin_generator_context_release_borrowed_regs (self->exec_block, gc);

  return has_next;
}

static gboolean
resin_stalker_iterator_arm_next (ResinStalkerIterator * self,
                               const cs_insn ** insn)
{
  ResinGeneratorContext * gc = self->generator_context;
  ResinArmRelocator * rl = gc->arm_relocator;
  ResinInstruction * instruction;
  gboolean is_first_instruction;
  guint n_read;

  instruction = self->generator_context->instruction;
  is_first_instruction = instruction == NULL;

  if (instruction != NULL)
  {
    gboolean skip_implicitly_requested;

    skip_implicitly_requested = rl->outpos != rl->inpos;
    if (skip_implicitly_requested)
    {
      resin_arm_relocator_skip_one (rl);
    }

    if (resin_stalker_iterator_is_out_of_space (self))
    {
      gc->continuation_real_address = instruction->end;
      return FALSE;
    }

    if (!skip_implicitly_requested && resin_arm_relocator_eob (rl))
      return FALSE;
  }

  instruction = &self->instruction;

  n_read = resin_arm_relocator_read_one (rl, &instruction->ci);
  if (n_read == 0)
    return FALSE;

  instruction->start = GSIZE_TO_POINTER (instruction->ci->address);
  instruction->end = (guint8 *) rl->input_cur;

  self->generator_context->instruction = instruction;

  instruction->scratch_access_known = FALSE;

  if (gc->borrowed_regs != 0)
  {
    resin_generator_context_release_regs (self->exec_block, gc,
        resin_instruction_touched_scratch_mask (gc));
  }

  if (is_first_instruction && (self->exec_context->sink_mask & RESIN_BLOCK) != 0)
  {
    ResinExecBlock * block = self->exec_block;

    resin_exec_block_arm_open_prolog (block, gc);
    resin_exec_block_write_arm_block_event_code (block, gc);
    resin_exec_block_arm_close_prolog (block, gc);
  }

  if (insn != NULL)
    *insn = instruction->ci;

  return TRUE;
}

static gboolean
resin_stalker_iterator_thumb_next (ResinStalkerIterator * self,
                                 const cs_insn ** insn)
{
  ResinGeneratorContext * gc = self->generator_context;
  ResinThumbRelocator * rl = gc->thumb_relocator;
  ResinInstruction * instruction;
  gboolean is_first_instruction;
  guint n_read;

  instruction = self->generator_context->instruction;
  is_first_instruction = instruction == NULL;

  if (instruction != NULL)
  {
    gboolean skip_implicitly_requested;

    skip_implicitly_requested = rl->outpos != rl->inpos;
    if (skip_implicitly_requested)
    {
      resin_thumb_relocator_skip_one (rl);
    }

    if (resin_stalker_iterator_is_out_of_space (self))
    {
      gc->continuation_real_address = instruction->end;
      return FALSE;
    }

    if (!skip_implicitly_requested && resin_thumb_relocator_eob (rl))
      return FALSE;
  }

  instruction = &self->instruction;

  n_read = resin_thumb_relocator_read_one (rl, &instruction->ci);
  if (n_read == 0)
    return FALSE;

  instruction->start = GSIZE_TO_POINTER (instruction->ci->address);
  instruction->end = (guint8 *) rl->input_cur;

  self->generator_context->instruction = instruction;

  instruction->scratch_access_known = FALSE;

  if (gc->borrowed_regs != 0)
  {
    resin_generator_context_release_regs (self->exec_block, gc,
        resin_instruction_touched_scratch_mask (gc));
  }

  if (is_first_instruction && (self->exec_context->sink_mask & RESIN_BLOCK) != 0)
  {
    ResinExecBlock * block = self->exec_block;

    resin_exec_block_thumb_open_prolog (block, gc);
    resin_exec_block_write_thumb_block_event_code (block, gc);
    resin_exec_block_thumb_close_prolog (block, gc);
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
  guint8 * cursor;
  gsize capacity, snapshot_size, pending_literals_size, slow_size;

  slow_size = gc->is_thumb
      ? resin_thumb_writer_offset (gc->thumb_slow_writer)
      : resin_arm_writer_offset (gc->arm_slow_writer);
  if (slow_size > RESIN_STALKER_BLOCK_WORST_CASE_CAPACITY -
      RESIN_EXEC_BLOCK_MIN_SLOW_CAPACITY)
  {
    return TRUE;
  }

  cursor = gc->is_thumb
      ? resin_thumb_writer_cur (gc->thumb_writer)
      : resin_arm_writer_cur (gc->arm_writer);

  capacity = (guint8 *) _resin_slab_end (slab) - cursor;

  snapshot_size = _resin_stalker_snapshot_space_needed_for (
      self->exec_context->stalker,
      gc->instruction->end - block->real_start);

  if (gc->is_thumb)
  {
    ResinThumbWriter * tw = gc->thumb_writer;
    gsize alignment_padding = sizeof (guint16);

    pending_literals_size = (tw->literal_refs.data != NULL)
        ? (tw->literal_refs.length * sizeof (guint32)) + alignment_padding
        : 0;
  }
  else
  {
    ResinArmWriter * aw = gc->arm_writer;

    pending_literals_size = (aw->literal_refs.data != NULL)
        ? aw->literal_refs.length * sizeof (guint32)
        : 0;
  }

  return capacity < RESIN_EXEC_BLOCK_MIN_CAPACITY + snapshot_size +
      pending_literals_size ||
      _resin_slab_available (&block->code_slab->pool->slab) <
      RESIN_EXEC_BLOCK_MIN_POOL_CAPACITY + RESIN_STALKER_INSTRUCTION_DATA_CAPACITY;
}

void
resin_stalker_iterator_keep (ResinStalkerIterator * self)
{
  ResinGeneratorContext * gc = self->generator_context;
  const cs_insn * insn = gc->instruction->ci;

  if (resin_is_exclusive_load_insn (insn))
    self->exec_block->flags |= RESIN_EXEC_BLOCK_HAS_EXCLUSIVE_LOAD;
  else if (resin_is_exclusive_store_insn (insn))
    self->exec_block->flags |= RESIN_EXEC_BLOCK_HAS_EXCLUSIVE_STORE;

  _resin_block_recorder_begin_kept_instruction (
      &self->exec_block->store->recorder);

  if (gc->is_thumb)
    resin_stalker_iterator_thumb_keep (self);
  else
    resin_stalker_iterator_arm_keep (self);

  _resin_block_recorder_end_kept_instruction (&self->exec_block->store->recorder);
}

ResinMemoryAccess
resin_stalker_iterator_get_memory_access (ResinStalkerIterator * self)
{
  return ((self->exec_block->flags & RESIN_EXEC_BLOCK_USES_EXCLUSIVE_ACCESS) != 0)
      ? RESIN_MEMORY_ACCESS_EXCLUSIVE
      : RESIN_MEMORY_ACCESS_OPEN;
}

gboolean
_resin_stalker_iterator_find_uncacheable_address (ResinStalkerIterator * self,
                                                ResinAddress * address)
{
  return _resin_block_recorder_find_uncacheable_address (
      &self->exec_block->store->recorder, address);
}

static void
resin_stalker_iterator_arm_keep (ResinStalkerIterator * self)
{
  ResinExecBlock * block = self->exec_block;
  ResinGeneratorContext * gc = self->generator_context;
  const cs_insn * insn = gc->instruction->ci;

  if (resin_arm_relocator_eob (gc->arm_relocator) || insn->id == ARM_INS_SVC)
    resin_generator_context_release_borrowed_regs (block, gc);

  if (resin_arm_relocator_eob (gc->arm_relocator))
  {
    ResinBranchTarget target;
    guint16 mask;
    cs_arm * arm = &insn->detail->arm;
    ResinWriteback writeback = { .target = ARM_REG_INVALID };

    mask = 0;

    resin_stalker_get_target_address (insn, FALSE, &target, &mask);

    switch (insn->id)
    {
      case ARM_INS_LDR:
        resin_stalker_get_writeback (insn, &writeback);
        resin_exec_block_virtualize_arm_branch_insn (block, &target, arm->cc,
            &writeback, gc);
        break;
      case ARM_INS_BX:
        if (target.value.direct_reg_offset.reg == ARM_REG_LR)
        {
          resin_exec_block_virtualize_arm_ret_insn (block, &target, arm->cc,
              FALSE, 0, gc);
          break;
        }
        /* Deliberate fall-through */
      case ARM_INS_SUB:
      case ARM_INS_ADD:
      case ARM_INS_B:
        resin_exec_block_virtualize_arm_branch_insn (block, &target, arm->cc,
            &writeback, gc);
        break;
      case ARM_INS_BL:
      case ARM_INS_BLX:
        resin_exec_block_virtualize_arm_call_insn (block, &target, arm->cc, gc);
        break;
      case ARM_INS_MOV:
        resin_exec_block_virtualize_arm_ret_insn (block, &target, arm->cc, FALSE,
            0, gc);
        break;
      case ARM_INS_POP:
      case ARM_INS_LDM:
      case ARM_INS_LDMIB:
      case ARM_INS_LDMDA:
      case ARM_INS_LDMDB:
        resin_exec_block_virtualize_arm_ret_insn (block, &target, arm->cc, TRUE,
            mask, gc);
        break;
      case ARM_INS_AND:
      case ARM_INS_EOR:
      case ARM_INS_RSB:
      case ARM_INS_ADC:
      case ARM_INS_SBC:
      case ARM_INS_RSC:
      case ARM_INS_ORR:
      case ARM_INS_BIC:
      case ARM_INS_MVN:
      case ARM_INS_LSL:
      case ARM_INS_LSR:
      case ARM_INS_ASR:
      case ARM_INS_ROR:
      case ARM_INS_RRX:
        resin_exec_block_virtualize_arm_branch_insn (block, &target, arm->cc,
            &writeback, gc);
        break;
      case ARM_INS_SMC:
      case ARM_INS_HVC:
        resin_panic ("not implemented");
        break;
      default:
        g_assert_not_reached ();
        break;
    }
  }
  else if (insn->id == ARM_INS_SVC)
  {
    resin_exec_block_virtualize_arm_svc_insn (block, gc);
  }
  else
  {
    resin_exec_block_dont_virtualize_arm_insn (block, gc);
  }
}

static void
resin_stalker_iterator_thumb_keep (ResinStalkerIterator * self)
{
  ResinExecBlock * block = self->exec_block;
  ResinGeneratorContext * gc = self->generator_context;
  const cs_insn * insn = gc->instruction->ci;

  if (resin_thumb_relocator_eob (gc->thumb_relocator) || insn->id == ARM_INS_SVC)
    resin_generator_context_release_borrowed_regs (block, gc);

  if (resin_thumb_relocator_eob (gc->thumb_relocator))
    resin_stalker_iterator_handle_thumb_branch_insn (self, insn);
  else if (insn->id == ARM_INS_SVC)
    resin_exec_block_virtualize_thumb_svc_insn (block, gc);
  else
    resin_exec_block_dont_virtualize_thumb_insn (block, gc);
}

static void
resin_stalker_iterator_handle_thumb_branch_insn (ResinStalkerIterator * self,
                                               const cs_insn * insn)
{
  ResinExecBlock * block = self->exec_block;
  ResinGeneratorContext * gc = self->generator_context;
  cs_arm * arm = &insn->detail->arm;
  ResinBranchTarget target;
  guint16 mask;
  ResinWriteback writeback = { .target = ARM_REG_INVALID };

  switch (insn->id)
  {
    case ARM_INS_BX:
      resin_stalker_get_target_address (insn, TRUE, &target, &mask);
      if (target.value.direct_reg_offset.reg == ARM_REG_LR &&
          arm->cc == ARM_CC_AL)
      {
        resin_exec_block_virtualize_thumb_ret_insn (block, &target, FALSE, 0,
            gc);
        resin_thumb_relocator_skip_one (gc->thumb_relocator);
        break;
      }
      resin_exec_block_virtualize_thumb_branch_insn (block, &target, arm->cc,
          ARM_REG_INVALID, &writeback, gc);
      break;
    case ARM_INS_LDR:
      resin_stalker_get_writeback (insn, &writeback);
      /* Deliberate fall-through */
    case ARM_INS_B:
    case ARM_INS_TBB:
    case ARM_INS_TBH:
      resin_stalker_get_target_address (insn, TRUE, &target, &mask);
      resin_exec_block_virtualize_thumb_branch_insn (block, &target, arm->cc,
          ARM_REG_INVALID, &writeback, gc);
      break;
    case ARM_INS_CBZ:
      g_assert (arm->operands[0].type == ARM_OP_REG);
      resin_stalker_get_target_address (insn, TRUE, &target, &mask);
      resin_exec_block_virtualize_thumb_branch_insn (block, &target, ARM_CC_EQ,
          arm->operands[0].reg, &writeback, gc);
      break;
    case ARM_INS_CBNZ:
      g_assert (arm->operands[0].type == ARM_OP_REG);
      resin_stalker_get_target_address (insn, TRUE, &target, &mask);
      resin_exec_block_virtualize_thumb_branch_insn (block, &target, ARM_CC_NE,
          arm->operands[0].reg, &writeback, gc);
      break;
    case ARM_INS_BL:
    case ARM_INS_BLX:
      resin_stalker_get_target_address (insn, TRUE, &target, &mask);
      resin_exec_block_virtualize_thumb_call_insn (block, &target, gc);
      break;
    case ARM_INS_MOV:
      resin_stalker_get_target_address (insn, TRUE, &target, &mask);
      resin_exec_block_virtualize_thumb_ret_insn (block, &target, FALSE, 0, gc);
      resin_thumb_relocator_skip_one (gc->thumb_relocator);
      break;
    case ARM_INS_ADD:
      resin_stalker_get_target_address (insn, TRUE, &target, &mask);
      resin_exec_block_virtualize_thumb_branch_insn (block, &target, arm->cc,
          ARM_REG_INVALID, &writeback, gc);
      break;
    case ARM_INS_POP:
    case ARM_INS_LDM:
    case ARM_INS_LDMDB:
      resin_stalker_get_target_address (insn, TRUE, &target, &mask);
      resin_exec_block_virtualize_thumb_ret_insn (block, &target, TRUE, mask, gc);
      resin_thumb_relocator_skip_one (gc->thumb_relocator);
      break;
    case ARM_INS_SMC:
    case ARM_INS_HVC:
      resin_panic ("Unsupported");
      break;
    case ARM_INS_IT:
      resin_stalker_iterator_handle_thumb_it_insn (self);
      break;
    default:
      g_assert_not_reached ();
      break;
  }
}

static void
resin_stalker_iterator_handle_thumb_it_insn (ResinStalkerIterator * self)
{
  ResinExecBlock * block = self->exec_block;
  ResinGeneratorContext * gc = self->generator_context;
  ResinThumbRelocator * rl = gc->thumb_relocator;
  const cs_insn * insn;
  guint16 scratch_written = 0;
  guint16 borrowed;

  /*
   * This function needs only to handle IT blocks which terminate with a branch
   * instruction. Those which contain no branches will not set the EOB condition
   * when read by the relocator and will be handled without the need for
   * virtualization. The block will simply be processed as usual by the
   * relocator.
   */

  /*
   * We emit a single EXEC event for an IT block. Execution of a final branch
   * instruction contained within it can result in additional events being
   * generated. We cannot emit one event for each instruction that is contained
   * within the IT block since they are re-ordered by the relocator. This is
   * necessary since the original IT block must be replaced with branches and
   * labels as individual instructions may need to be replaced by multiple
   * instructions as a result of relocation.
   */
  if ((gc->ctx->sink_mask & RESIN_EXEC) != 0)
  {
    resin_exec_block_thumb_open_prolog (block, gc);
    resin_exec_block_write_thumb_exec_event_code (block, gc);
    resin_exec_block_thumb_close_prolog (block, gc);
  }

  for (insn = resin_thumb_relocator_peek_next_write_insn (rl);
      insn != NULL;
      insn = resin_thumb_relocator_peek_next_write_insn (rl))
  {
    if (resin_thumb_relocator_is_eob_instruction (insn))
    {
      /*
       * Remove unnecessary conditional execution of the instruction since it is
       * wrapped within a series of branches by the relocator to handle the
       * if/then/else conditional execution.
       */
      insn->detail->arm.cc = ARM_CC_AL;
      resin_generator_context_write_through_mask (block, gc, scratch_written);
      borrowed = gc->borrowed_regs;
      resin_stalker_iterator_handle_thumb_branch_insn (self, insn);
      gc->borrowed_regs |= borrowed;
    }
    else
    {
      scratch_written |= resin_insn_written_scratch_mask (gc, insn);
      if (rl->it_block.active)
      {
        resin_generator_context_lend_scratch_regs (gc,
            resin_it_block_touched_scratch_mask (gc, &rl->it_block));
      }
      else
      {
        resin_generator_context_withhold_scratch_regs (gc);
      }
      resin_thumb_relocator_write_one (gc->thumb_relocator);
      resin_generator_context_collect_clobbered_regs (gc);
    }
  }

  /*
   * Should we reach the end of the IT block (e.g. we did not take the branch)
   * we write code here to continue with the next instruction after the IT block
   * just as we do following a branch or call instruction. (We do this for
   * branches too as we cannot detect tail-calls and we can't be sure the callee
   * won't return). This results in the continuation code being written twice,
   * which is not strictly necessary. However, attempting to optimize this is
   * likely to be quite tricky.
   */
  resin_generator_context_write_through_mask (block, gc, scratch_written);
  resin_generator_context_release_borrowed_regs (block, gc);
  resin_exec_block_write_thumb_continuation (block, gc->instruction->end + 1,
      gc);
}

static guint16
resin_it_block_touched_scratch_mask (ResinGeneratorContext * gc,
                                   const ResinITBlock * it_block)
{
  guint16 mask = 0;
  guint i;

  for (i = 0; i != it_block->size; i++)
    mask |= resin_insn_touched_scratch_mask (gc, it_block->insns[i]);

  return mask;
}

static void
resin_stalker_get_target_address (const cs_insn * insn,
                                gboolean thumb,
                                ResinBranchTarget * target,
                                guint16 * mask)
{
  cs_arm * arm = &insn->detail->arm;
  cs_arm_op * op1 = &arm->operands[0];

  /*
   * The complex nature of the ARM32 instruction set means that determining the
   * target address for an instruction which affects control flow is also
   * complex.
   *
   * Instructions such as 'BL label' will make use of the absolute_address
   * field. 'BL reg' and 'BLX' reg will make use of the reg field. 'LDR pc,
   * [reg]' however makes use of the reg field and sets is_indirect to TRUE.
   * This means that the reg field doesn't contain the target itself, but the
   * address in memory where the target is stored. 'LDR pc, [reg, #x]'
   * additionally sets the offset field which needs to be added to the register
   * before it is dereferenced.
   *
   * The POP and LDM instructions both read multiple values from where a base
   * register points, and store them into a listed set of registers. In the case
   * of the POP instruction, this base register is always SP, i.e. the stack
   * pointer. Again the is_indirect field is set and the value of the offset
   * field is determined by how many registers are included in the register list
   * before PC.
   *
   * Finally, ADD and SUB instructions can be used to modify control flow. ADD
   * instructions have two main forms. Firstly 'ADD pc, reg, #x', in this case
   * the reg and offset fields are both set accordingly. Secondly, if the form
   * 'ADD pc, reg, reg2' is used, then the values of reg and reg2 are set
   * accordingly. This form has the additional complexity of allowing a suffix
   * which can describe a shift operation (one of 4 types) and a value
   * indicating how many places to shift to be applied to reg2 before it is
   * added. This information is encoded in the shifter and shift_value fields
   * accordingly. Lastly the SUB instruction is identical to ADD except the
   * offset is negative, to indicate that reg2 should be subtracted rather than
   * added.
   *
   * This complex target field is processed by write_$mode_mov_branch_target()
   * in order to write instructions into the instrumented block to recover the
   * target address from these different forms of instruction.
   *
   * Lastly, we should note that many of these instructions can be conditionally
   * executed depending on the status of processor flags. For example, BLEQ will
   * only take affect if the previous instruction which set the flags indicated
   * the result of the operation was equal.
   */

  /*
   * The mask is used when POP or LDMIA instructions are encountered. This is
   * used to encode the other registers which are included in the operation.
   * Note, however, that the register PC is omitted from this mask.
   *
   * This is processed by virtualize_ret_insn() so that after the epilogue has
   * been executed and the application registers are restored. A replacement POP
   * or LDMIA instruction can be generated to restore the values of the other
   * registers from the stack. Note that we don't restore the value of PC from
   * the stack and instead simply increment the stack pointer since we instead
   * want to pass control back into Stalker to instrument the next block.
   */
  *mask = 0;

  switch (insn->id)
  {
    case ARM_INS_B:
    case ARM_INS_BL:
    {
      ResinBranchDirectAddress * value = &target->value.direct_address;

      g_assert (op1->type == ARM_OP_IMM);

      target->type = RESIN_TARGET_DIRECT_ADDRESS;

      /*
       * If the case of the B and BL instructions, the instruction mode never
       * changes from ARM to Thumb or vice-versa and hence the low bit of the
       * target address should be retained.
       */
      if (thumb)
        value->address = GSIZE_TO_POINTER (op1->imm + 1);
      else
        value->address = GSIZE_TO_POINTER (op1->imm);

      break;
    }
    case ARM_INS_BX:
    case ARM_INS_BLX:
    {
      if (op1->type == ARM_OP_REG)
      {
        ResinBranchDirectRegOffset * value = &target->value.direct_reg_offset;

        target->type = RESIN_TARGET_DIRECT_REG_OFFSET;

        value->reg = op1->reg;
        value->offset = 0;
        value->mode = RESIN_ARM_MODE_AUTO;
      }
      else
      {
        ResinBranchDirectAddress * value = &target->value.direct_address;

        target->type = RESIN_TARGET_DIRECT_ADDRESS;

        /*
         * In the case of the BX and BLX instructions, the instruction mode
         * always changes from ARM to Thumb or vice-versa and hence the low
         * bit of the target address should be inverted.
         */
        if (thumb)
          value->address = GSIZE_TO_POINTER (op1->imm);
        else
          value->address = GSIZE_TO_POINTER (op1->imm) + 1;
      }

      break;
    }
    case ARM_INS_CBZ:
    case ARM_INS_CBNZ:
    {
      ResinBranchDirectAddress * value = &target->value.direct_address;
      cs_arm_op * op2 = &arm->operands[1];

      /*
       * If the case of the CBZ and CBNZ instructions, the instruction mode
       * never changes and hence the low bit of the target address should be
       * retained. These are only supported in Thumb mode.
       */
      g_assert (thumb);

      target->type = RESIN_TARGET_DIRECT_ADDRESS;

      value->address = GSIZE_TO_POINTER (op2->imm + 1);

      break;
    }
    case ARM_INS_POP:
    {
      ResinBranchIndirectRegOffset * value = &target->value.indirect_reg_offset;
      guint8 i;

      target->type = RESIN_TARGET_INDIRECT_REG_OFFSET;

      value->reg = ARM_REG_SP;
      value->offset = 0;
      value->write_back_offset = 4 * insn->detail->arm.op_count;

      for (i = 0; i != insn->detail->arm.op_count; i++)
      {
        cs_arm_op * op = &arm->operands[i];

        if (op->reg == ARM_REG_PC)
        {
          value->offset = i * 4;
        }
        else
        {
          ResinArmRegInfo ri;
          resin_arm_reg_describe (op->reg, &ri);
          *mask |= 1 << ri.index;
        }
      }

      break;
    }
    case ARM_INS_LDM:
    case ARM_INS_LDMIB:
    case ARM_INS_LDMDA:
    case ARM_INS_LDMDB:
    {
      ResinBranchIndirectRegOffset * value = &target->value.indirect_reg_offset;
      gssize size, write_back_offset;
      guint8 i;

      target->type = RESIN_TARGET_INDIRECT_REG_OFFSET;

      value->reg = op1->reg;

      for (i = 1; i != insn->detail->arm.op_count; i++)
      {
        cs_arm_op * op = &arm->operands[i];

        if (op->reg != ARM_REG_PC)
        {
          ResinArmRegInfo ri;
          resin_arm_reg_describe (op->reg, &ri);
          *mask |= 1 << ri.index;
        }
      }

      size = 4 * (insn->detail->arm.op_count - 1);
      switch (insn->id)
      {
        case ARM_INS_LDM:
          value->offset = size - 4;
          write_back_offset = size;
          break;
        case ARM_INS_LDMIB:
          value->offset = size;
          write_back_offset = size;
          break;
        case ARM_INS_LDMDA:
          value->offset = 0;
          write_back_offset = -size;
          break;
        default:
          value->offset = -4;
          write_back_offset = -size;
          break;
      }
      value->write_back_offset =
          insn->detail->arm.writeback ? write_back_offset : 0;

      break;
    }
    case ARM_INS_LDR:
    {
      cs_arm_op * op2 = &arm->operands[1];
      g_assert (op2->type == ARM_OP_MEM);

      if (op2->mem.index == ARM_REG_INVALID)
      {
        ResinBranchIndirectRegOffset * value = &target->value.indirect_reg_offset;

        target->type = RESIN_TARGET_INDIRECT_REG_OFFSET;

        value->reg = op2->mem.base;
        value->offset = op2->mem.disp;
        value->write_back_offset = 0;
      }
      else
      {
        ResinBranchIndirectRegShift * value = &target->value.indirect_reg_shift;

        target->type = RESIN_TARGET_INDIRECT_REG_SHIFT;

        value->base = op2->mem.base;
        value->index = op2->mem.index;
        value->subtracted = op2->subtracted;
        value->shifter = op2->shift.type;
        value->shift_value = op2->shift.value;
      }

      break;
    }
    case ARM_INS_MOV:
    {
      ResinBranchDirectRegOffset * value = &target->value.direct_reg_offset;

      cs_arm_op * op2 = &arm->operands[1];

      if (op2->type != ARM_OP_REG)
      {
        resin_stalker_get_alu_target_address (insn, target);
        break;
      }

      target->type = RESIN_TARGET_DIRECT_REG_OFFSET;

      value->reg = op2->reg;
      value->offset = 0;
      value->mode = RESIN_ARM_MODE_CURRENT;

      break;
    }
    case ARM_INS_ADD:
    case ARM_INS_SUB:
    {
      cs_arm_op * base = &arm->operands[(arm->op_count == 2) ? 0 : 1];
      cs_arm_op * index = &arm->operands[(arm->op_count == 2) ? 1 : 2];

      g_assert (base->type == ARM_OP_REG);

      if (arm->op_count > 3 || index->shift.type >= ARM_SFT_RRX)
      {
        resin_stalker_get_alu_target_address (insn, target);
      }
      else if (index->type == ARM_OP_REG)
      {
        ResinBranchDirectRegShift * value = &target->value.direct_reg_shift;

        target->type = RESIN_TARGET_DIRECT_REG_SHIFT;

        value->base = base->reg;
        value->index = index->reg;
        value->subtracted = insn->id == ARM_INS_SUB;
        value->shifter = index->shift.type;
        value->shift_value = index->shift.value;
      }
      else
      {
        ResinBranchDirectRegOffset * value = &target->value.direct_reg_offset;

        target->type = RESIN_TARGET_DIRECT_REG_OFFSET;

        value->reg = base->reg;
        value->offset = (insn->id == ARM_INS_SUB) ? -index->imm : index->imm;
        value->mode = RESIN_ARM_MODE_CURRENT;
      }

      break;
    }
    case ARM_INS_TBB:
    case ARM_INS_TBH:
    {
      arm_op_mem * op = &arm->operands[0].mem;
      ResinBranchIndirectPcrelTable * value = &target->value.indirect_pcrel_table;

      target->type = RESIN_TARGET_INDIRECT_PCREL_TABLE;

      value->base = op->base;
      value->index = op->index;

      value->element_size = (insn->id == ARM_INS_TBB)
          ? sizeof (guint8)
          : sizeof (guint16);

      break;
    }
    default:
      resin_stalker_get_alu_target_address (insn, target);
      break;
  }
}

static void
resin_stalker_get_alu_target_address (const cs_insn * insn,
                                    ResinBranchTarget * target)
{
  ResinBranchDirectAlu * value = &target->value.direct_alu;
  guint32 word;

  memcpy (&word, insn->bytes, sizeof (word));

  target->type = RESIN_TARGET_DIRECT_ALU;

  value->instruction = GUINT32_FROM_LE (word);
}

static void
resin_stalker_get_writeback (const cs_insn * insn,
                           ResinWriteback * writeback)
{
  cs_arm * arm = &insn->detail->arm;
  cs_arm_op * op2 = &arm->operands[1];

  writeback->target = ARM_REG_INVALID;
  writeback->offset = 0;

  if (!arm->writeback)
    return;

  if (insn->id != ARM_INS_LDR)
    resin_panic ("Writeback for unexpected op-code: %d", insn->id);

  if (op2->type != ARM_OP_MEM)
    resin_panic ("Writeback for unexpected operand");

  if (op2->mem.index != ARM_REG_INVALID)
    resin_panic ("Writeback for register operands not supported");

  writeback->target = op2->mem.base;

  switch (arm->op_count)
  {
    case 2: /* pre-increment/decrement */
    {
      writeback->offset = op2->mem.disp;
      break;
    }
    case 3: /* post-increment/decrement */
    {
      cs_arm_op * op3 = &arm->operands[2];

      g_assert (op3->type == ARM_OP_IMM);

      writeback->offset = op3->subtracted ? -op3->imm : op3->imm;

      break;
    }
    default:
    {
      g_assert_not_reached ();
    }
  }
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
  call->depth = ctx->first_frame - ctx->current_frame;

  cpu_context->pc = GPOINTER_TO_SIZE (location);

  ctx->sink_process_impl (ctx->sink, &ev, cpu_context);

  resin_exec_ctx_seed_scratch_shadow_from_cpu_context (ctx, cpu_context);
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
  ret->depth = ctx->first_frame - ctx->current_frame;

  cpu_context->pc = GPOINTER_TO_SIZE (location);

  ctx->sink_process_impl (ctx->sink, &ev, cpu_context);

  resin_exec_ctx_seed_scratch_shadow_from_cpu_context (ctx, cpu_context);
}

static void
resin_exec_ctx_emit_exec_event (ResinExecCtx * ctx,
                              gpointer location,
                              ResinCpuContext * cpu_context)
{
  ResinEvent ev;
  ResinExecEvent * exec = &ev.exec;

  /*
   * Suppress generation of multiple EXEC events for IT blocks. An exec event
   * is already generated for the IT block, but a subsequent one may be
   * generated by the handling of a virtualized branch instruction if it is
   * taken. We simply ignore the request if the location is the same as the
   * previously emitted event.
   */
  if (location == ctx->last_exec_location)
    return;

  ctx->last_exec_location = location;

  ev.type = RESIN_EXEC;

  exec->location = location;

  cpu_context->pc = GPOINTER_TO_SIZE (location);

  ctx->sink_process_impl (ctx->sink, &ev, cpu_context);

  resin_exec_ctx_seed_scratch_shadow_from_cpu_context (ctx, cpu_context);
}

static void
resin_exec_ctx_emit_block_event (ResinExecCtx * ctx,
                               const ResinExecBlock * block,
                               ResinCpuContext * cpu_context)
{
  ResinEvent ev;
  ResinBlockEvent * bev = &ev.block;

  ev.type = RESIN_BLOCK;

  bev->start = resin_exec_block_encode_instruction_pointer (block,
      block->real_start);
  bev->end = resin_exec_block_encode_instruction_pointer (block,
      block->real_start + block->real_size);

  cpu_context->pc = GPOINTER_TO_SIZE (block->real_start);

  ctx->sink_process_impl (ctx->sink, &ev, cpu_context);

  resin_exec_ctx_seed_scratch_shadow_from_cpu_context (ctx, cpu_context);
}

void
resin_stalker_iterator_put_callout (ResinStalkerIterator * self,
                                  ResinStalkerCallout callout,
                                  gpointer data,
                                  GDestroyNotify data_destroy)
{
  ResinExecBlock * block = self->exec_block;
  ResinGeneratorContext * gc = self->generator_context;
  ResinCalloutEntry * entry;

  entry = resin_exec_block_reserve_pool_data (block, sizeof (ResinCalloutEntry));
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

  if (gc->is_thumb)
  {
    ResinThumbWriter * cw = gc->thumb_writer;

    resin_exec_block_thumb_open_prolog (block, gc);
    resin_exec_ctx_write_thumb_load_ctx (cw, ARM_REG_R0);
    resin_thumb_writer_put_call_address_with_arguments (cw,
        RESIN_ADDRESS (resin_stalker_invoke_callout), 3,
        RESIN_ARG_REGISTER, ARM_REG_R0,
        RESIN_ARG_ADDRESS, RESIN_ADDRESS (entry),
        RESIN_ARG_REGISTER, ARM_REG_R10);
    resin_exec_block_thumb_close_prolog (block, gc);
  }
  else
  {
    ResinArmWriter * cw = gc->arm_writer;

    resin_exec_block_arm_open_prolog (block, gc);
    resin_exec_ctx_write_arm_load_ctx (cw, ARM_REG_R0);
    resin_arm_writer_put_call_address_with_arguments (cw,
        RESIN_ADDRESS (resin_stalker_invoke_callout), 3,
        RESIN_ARG_REGISTER, ARM_REG_R0,
        RESIN_ARG_ADDRESS, RESIN_ADDRESS (entry),
        RESIN_ARG_REGISTER, ARM_REG_R10);
    resin_exec_block_arm_close_prolog (block, gc);
  }
}

static void
resin_stalker_invoke_callout (ResinExecCtx * ctx,
                            ResinCalloutEntry * entry,
                            ResinCpuContext * cpu_context)
{
  cpu_context->pc = GPOINTER_TO_SIZE (entry->pc);

  ctx->pending_calls++;
  entry->callout (cpu_context,
      entry->uses_user_data ? ctx->frame->user_data : entry->data);
  ctx->pending_calls--;

  resin_exec_ctx_seed_scratch_shadow_from_cpu_context (ctx, cpu_context);
}

gpointer
_resin_stalker_iterator_reserve_data (ResinStalkerIterator * self,
                                    gsize size)
{
  gpointer data;

  size = RESIN_ALIGN_SIZE (size, 8);
  if (self->data_size + size > RESIN_STALKER_INSTRUCTION_DATA_CAPACITY)
    return NULL;
  self->data_size += size;

  data = resin_exec_block_reserve_pool_data (self->exec_block, size);
  memset (data, 0, size);

  return data;
}

static gpointer
resin_exec_block_reserve_pool_data (ResinExecBlock * block,
                                  gsize size)
{
  return _resin_slab_reserve (&block->code_slab->pool->slab,
      RESIN_ALIGN_SIZE (size, 8));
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
  ResinBranchTarget branch_target;
  ResinWriteback writeback = { .target = ARM_REG_INVALID };

  resin_generator_context_release_borrowed_regs (block, gc);

  branch_target.type = RESIN_TARGET_DIRECT_ADDRESS;
  branch_target.value.direct_address.address = (gpointer) target;

  if (gc->is_thumb)
  {
    resin_exec_block_virtualize_thumb_branch_insn (block, &branch_target,
        ARM_CC_AL, ARM_REG_INVALID, &writeback, gc);
  }
  else
  {
    resin_arm_relocator_skip_one (gc->arm_relocator);
    resin_exec_block_virtualize_arm_branch_insn (block, &branch_target,
        ARM_CC_AL, &writeback, gc);
  }

  self->state = RESIN_ITERATOR_CLOSED;
}

void
resin_stalker_iterator_put_chaining_return (ResinStalkerIterator * self)
{
   ResinExecBlock * block = self->exec_block;
   ResinGeneratorContext * gc = self->generator_context;
   ResinBranchTarget target;
   ResinBranchDirectRegOffset * value;

   target.type = RESIN_TARGET_DIRECT_REG_OFFSET;
   value = &target.value.direct_reg_offset;
   value->reg = ARM_REG_LR;
   value->offset = 0;
   value->mode = RESIN_ARM_MODE_CURRENT;

  if (gc->is_thumb)
  {
    resin_exec_block_virtualize_thumb_ret_insn (block, &target, FALSE, 0, gc);
  }
  else
  {
    resin_exec_block_virtualize_arm_ret_insn (block, &target, ARM_CC_AL, FALSE, 0,
        gc);
  }
}

ResinCpuReg
resin_stalker_iterator_get_user_data_reg (ResinStalkerIterator * self)
{
  ResinGeneratorContext * gc = self->generator_context;
  arm_reg reg;

  if (gc->user_data_reg != ARM_REG_INVALID)
    return gc->user_data_reg;

  reg = resin_generator_context_pick_user_data_reg (gc);
  resin_generator_context_put_load_user_data (gc, reg);
  gc->user_data_reg = reg;
  gc->borrowed_regs |= 1 << (reg - ARM_REG_R0);

  return reg;
}

void
resin_stalker_iterator_release_user_data_reg (ResinStalkerIterator * self)
{
  resin_generator_context_release_borrowed_regs (self->exec_block,
      self->generator_context);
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

csh
resin_stalker_iterator_get_capstone (ResinStalkerIterator * self)
{
  const ResinGeneratorContext * gc = self->generator_context;

  return gc->is_thumb
      ? gc->thumb_relocator->capstone
      : gc->arm_relocator->capstone;
}

static void
resin_exec_ctx_write_arm_prolog (ResinExecCtx * ctx,
                               ResinArmWriter * cw,
                               ResinArmPrologMode mode)
{
  const ResinCpuFeatures cpu_features = ctx->stalker->cpu_features;
  gboolean switch_stack = mode != RESIN_ARM_PROLOG_IN_PLACE;

  if (mode == RESIN_ARM_PROLOG_ATTACHED)
    resin_exec_ctx_write_arm_load_frame (ctx, cw, ARM_REG_R3);
  else
    resin_exec_ctx_write_arm_embed_frame (ctx, cw, ARM_REG_R3);
  if (switch_stack)
  {
    resin_arm_writer_put_str_reg_reg_offset (cw, ARM_REG_SP, ARM_REG_R3,
        G_STRUCT_OFFSET (ResinExecCtxFrame, app_stack));
    resin_arm_writer_put_mov_reg_reg (cw, ARM_REG_SP, ARM_REG_R3);
  }
  resin_arm_writer_put_ldr_reg_reg_offset (cw, ARM_REG_R3, ARM_REG_R3,
      resin_scratch_shadow_offset (ARM_REG_R3));

  /*
   * For our context, we want to build up the following structure so that
   * Stalker can read the register state of the application.
   *
   * struct _ResinArmCpuContext
   * {
   *   guint32 pc;
   *   guint32 sp;
   *   guint32 cpsr;
   *
   *   guint32 r8;
   *   guint32 r9;
   *   guint32 r10;
   *   guint32 r11;
   *   guint32 r12;
   *
   *   ResinArmVectorReg q[16];
   *
   *   guint32 _padding;
   *
   *   guint32 r[8];
   *   guint32 lr;
   * };
   */

  /* Store R0 through R7 and LR */
  resin_arm_writer_put_push_regs (cw, 9,
      ARM_REG_R0, ARM_REG_R1, ARM_REG_R2,
      ARM_REG_R3, ARM_REG_R4, ARM_REG_R5,
      ARM_REG_R6, ARM_REG_R7, ARM_REG_LR);

  resin_arm_writer_put_mov_reg_cpsr (cw, ARM_REG_R5);
  if (switch_stack)
  {
    resin_arm_writer_put_ldr_reg_reg_offset (cw, ARM_REG_R4, ARM_REG_SP,
        (9 * 4) + G_STRUCT_OFFSET (ResinExecCtxFrame, app_stack));
  }
  else
  {
    resin_arm_writer_put_add_reg_reg_imm (cw, ARM_REG_R4, ARM_REG_SP, 9 * 4);
  }

  /* Add padding followed by VFP registers */
  if ((cpu_features & RESIN_CPU_VFP2) != 0)
  {
    if ((cpu_features & RESIN_CPU_VFPD32) != 0)
    {
      resin_arm_writer_put_sub_reg_u16 (cw, ARM_REG_SP, 4);
      resin_arm_writer_put_vpush_range (cw, ARM_REG_Q8, ARM_REG_Q15);
    }
    else
    {
      resin_arm_writer_put_sub_reg_u16 (cw, ARM_REG_SP,
          (8 * sizeof (ResinArmVectorReg)) + 4);
    }

    resin_arm_writer_put_vpush_range (cw, ARM_REG_Q0, ARM_REG_Q7);
  }
  else
  {
    resin_arm_writer_put_sub_reg_u16 (cw, ARM_REG_SP,
        (16 * sizeof (ResinArmVectorReg)) + 4);
  }

  /* Store SP, CPSR, followed by R8-R12 */
  resin_arm_writer_put_push_regs (cw, 7,
      ARM_REG_R4, ARM_REG_R5,
      ARM_REG_R8, ARM_REG_R9, ARM_REG_R10, ARM_REG_R11, ARM_REG_R12);

  /* Reserve space for the PC placeholder */
  resin_arm_writer_put_sub_reg_u16 (cw, ARM_REG_SP, 4);

  /*
   * Now that the context structure has been pushed onto the stack, we store the
   * address of this structure on the stack into register R10. This register can
   * be chosen fairly arbitrarily but it should be a callee saved register so
   * that any C code called from our instrumented code is obliged by the calling
   * convention to preserve its value across the function call. In particular
   * register R12 is a caller saved register and as such any C function can
   * modify its value and not restore it. Similary registers R0 through R3
   * contain the arguments to the function and the return result and are
   * accordingly not preserved.
   *
   * We have elected not to use R11 since this can be used as a frame pointer by
   * some compilers and as such can confuse some debuggers. The function
   * load_real_register_into() makes use of this register R10 in order to access
   * this context structure.
   */
  resin_arm_writer_put_mov_reg_reg (cw, ARM_REG_R10, ARM_REG_SP);

  /*
   * We must now ensure that the stack is 8 byte aligned, since this is expected
   * by the ABI. Since the context was on the top of the stack and we retain
   * this address in R10, we don't need to save the original stack pointer for
   * re-alignment in the epilogue since we can simply restore SP from R10.
   */
  resin_arm_writer_put_ands_reg_reg_imm (cw, ARM_REG_R0, ARM_REG_SP, 7);
  resin_arm_writer_put_sub_reg_reg_reg (cw, ARM_REG_SP, ARM_REG_SP, ARM_REG_R0);
}

static void
resin_exec_ctx_write_thumb_prolog (ResinExecCtx * ctx,
                                 ResinThumbWriter * cw)
{
  const ResinCpuFeatures cpu_features = ctx->stalker->cpu_features;

  if ((cpu_features & RESIN_CPU_THUMB2) == 0)
  {
    resin_exec_ctx_write_thumb_prolog_in_arm (ctx, cw);
    return;
  }

  resin_exec_ctx_write_thumb_load_frame (ctx, cw, ARM_REG_R3);
  resin_thumb_writer_put_mov_reg_reg (cw, ARM_REG_R6, ARM_REG_SP);
  resin_thumb_writer_put_str_reg_reg_offset (cw, ARM_REG_R6, ARM_REG_R3,
      G_STRUCT_OFFSET (ResinExecCtxFrame, app_stack));
  resin_thumb_writer_put_mov_reg_reg (cw, ARM_REG_SP, ARM_REG_R3);
  resin_thumb_writer_put_ldr_reg_reg_offset (cw, ARM_REG_R3, ARM_REG_SP,
      resin_scratch_shadow_offset (ARM_REG_R3));
  resin_thumb_writer_put_ldr_reg_reg_offset (cw, ARM_REG_R6, ARM_REG_SP,
      resin_scratch_shadow_offset (ARM_REG_R6));

  resin_thumb_writer_put_push_regs (cw, 9,
      ARM_REG_R0, ARM_REG_R1, ARM_REG_R2,
      ARM_REG_R3, ARM_REG_R4, ARM_REG_R5,
      ARM_REG_R6, ARM_REG_R7, ARM_REG_LR);

  /*
   * Note that we stash the CPSR (flags) here first since the Thumb instruction
   * set doesn't support short form instructions for SUB. Hence, the ADD/SUB
   * instructions below where the destination is not SP are actually ADDS/SUBS
   * and will clobber the flags.
   */
  resin_thumb_writer_put_mov_reg_cpsr (cw, ARM_REG_R5);
  resin_thumb_writer_put_ldr_reg_reg_offset (cw, ARM_REG_R4, ARM_REG_SP,
      (9 * 4) + G_STRUCT_OFFSET (ResinExecCtxFrame, app_stack));

  if ((cpu_features & RESIN_CPU_VFP2) != 0)
  {
    if ((cpu_features & RESIN_CPU_VFPD32) != 0)
    {
      resin_thumb_writer_put_sub_reg_imm (cw, ARM_REG_SP, 4);
      resin_thumb_writer_put_vpush_range (cw, ARM_REG_Q8, ARM_REG_Q15);
    }
    else
    {
      resin_thumb_writer_put_sub_reg_imm (cw, ARM_REG_SP,
          (8 * sizeof (ResinArmVectorReg)) + 4);
    }

    resin_thumb_writer_put_vpush_range (cw, ARM_REG_Q0, ARM_REG_Q7);
  }
  else
  {
    resin_thumb_writer_put_sub_reg_imm (cw, ARM_REG_SP,
        (16 * sizeof (ResinArmVectorReg)) + 4);
  }

  resin_thumb_writer_put_push_regs (cw, 7,
      ARM_REG_R4, ARM_REG_R5,
      ARM_REG_R8, ARM_REG_R9, ARM_REG_R10, ARM_REG_R11, ARM_REG_R12);

  resin_thumb_writer_put_sub_reg_imm (cw, ARM_REG_SP, 4);

  resin_thumb_writer_put_mov_reg_reg (cw, ARM_REG_R10, ARM_REG_SP);

  /*
   * Like in the ARM prolog we must now ensure that the stack is 8 byte aligned.
   * Note that unlike the ARM prolog, which simply rounds down the stack
   * pointer, the Thumb instruction set often requires wide, or Thumb v2
   * instructions to work with registers other than R0-R7. We therefore retard
   * the stack by 8, before rounding back up. This works as we know the stack
   * must be 4 byte aligned since ARM architecture does not support unaligned
   * data access. e.g. if the stack was already aligned, we simply retard the
   * pointer by 8 (although wasting a few bytes of stack space, this still
   * retains alignment), if it was misaligned, we retard the pointer by 8 before
   * advancing back 4 bytes.
   */
  resin_thumb_writer_put_and_reg_reg_imm (cw, ARM_REG_R0, ARM_REG_SP, 7);
  resin_thumb_writer_put_sub_reg_reg_imm (cw, ARM_REG_SP, ARM_REG_SP, 8);
  resin_thumb_writer_put_add_reg_reg_reg (cw, ARM_REG_SP, ARM_REG_SP, ARM_REG_R0);
}

static void
resin_exec_ctx_write_thumb_prolog_in_arm (ResinExecCtx * ctx,
                                        ResinThumbWriter * cw)
{
  ResinArmWriter aw;

  resin_thumb_writer_put_arm_veneer_entry (cw);

  resin_arm_writer_init_within_thumb (&aw, cw);

  resin_exec_ctx_write_arm_load_frame (ctx, &aw, ARM_REG_R3);
  resin_arm_writer_put_str_reg_reg_offset (&aw, ARM_REG_LR, ARM_REG_R3,
      G_STRUCT_OFFSET (ResinExecCtxFrame, prolog_lr));
  resin_exec_ctx_write_arm_helper_call (&aw,
      ctx->store->helpers[RESIN_HELPER_THUMB_PROLOG]);
  resin_arm_writer_flush (&aw);

  resin_thumb_writer_skip (cw, resin_arm_writer_offset (&aw));
  resin_arm_writer_clear (&aw);
}

static void
resin_exec_ctx_write_arm_epilog (ResinExecCtx * ctx,
                               ResinArmWriter * cw)
{
  resin_exec_ctx_write_arm_store_app_stack (cw);
  resin_exec_ctx_write_arm_restore_registers (ctx, cw);

  resin_arm_writer_put_ldr_reg_reg_offset (cw, ARM_REG_SP, ARM_REG_SP,
      G_STRUCT_OFFSET (ResinExecCtxFrame, app_stack));
}

static void
resin_exec_ctx_write_arm_epilog_and_resume (ResinExecCtx * ctx,
                                          ResinArmWriter * cw)
{
  resin_exec_ctx_write_arm_store_app_stack (cw);
  resin_exec_ctx_write_arm_restore_registers (ctx, cw);

  resin_arm_writer_put_ldr_reg_reg_offset (cw, ARM_REG_R3, ARM_REG_SP,
      G_STRUCT_OFFSET (ResinExecCtxFrame, resume_at));
  resin_arm_writer_put_ldr_reg_reg_offset (cw, ARM_REG_SP, ARM_REG_SP,
      G_STRUCT_OFFSET (ResinExecCtxFrame, app_stack));
  resin_arm_writer_put_bx_reg (cw, ARM_REG_R3);
}

static void
resin_exec_ctx_write_arm_store_app_stack (ResinArmWriter * cw)
{
  resin_arm_writer_put_ldr_reg_reg_offset (cw, ARM_REG_R4, ARM_REG_R10,
      G_STRUCT_OFFSET (ResinCpuContext, sp));
  resin_arm_writer_put_str_reg_reg_offset (cw, ARM_REG_R4, ARM_REG_R10,
      RESIN_FRAME_OFFSET_FROM_CPU_CONTEXT +
      G_STRUCT_OFFSET (ResinExecCtxFrame, app_stack));
}

static void
resin_exec_ctx_write_arm_restore_registers (ResinExecCtx * ctx,
                                          ResinArmWriter * cw)
{
  const ResinCpuFeatures cpu_features = ctx->stalker->cpu_features;

  /*
   * We know that the context structure was at the top of the stack at the end
   * of the prolog, before the stack was aligned. Rather than working out how
   * much alignment was needed, we can simply restore R10 back into SP to
   * retrieve our stack pointer pre-alignment before we continue restoring the
   * rest of the context.
   */
  resin_arm_writer_put_mov_reg_reg (cw, ARM_REG_SP, ARM_REG_R10);

  resin_arm_writer_put_ldr_reg_reg_offset (cw, ARM_REG_R5, ARM_REG_SP,
      G_STRUCT_OFFSET (ResinCpuContext, cpsr));

  /* Skip PC, SP, and CPSR */
  resin_arm_writer_put_add_reg_u16 (cw, ARM_REG_SP, 3 * 4);

  resin_arm_writer_put_pop_regs (cw, 5,
      ARM_REG_R8, ARM_REG_R9, ARM_REG_R10, ARM_REG_R11, ARM_REG_R12);

  if ((cpu_features & RESIN_CPU_VFP2) != 0)
  {
    resin_arm_writer_put_vpop_range (cw, ARM_REG_Q0, ARM_REG_Q7);

    if ((cpu_features & RESIN_CPU_VFPD32) != 0)
    {
      resin_arm_writer_put_vpop_range (cw, ARM_REG_Q8, ARM_REG_Q15);
      resin_arm_writer_put_add_reg_u16 (cw, ARM_REG_SP, 4);
    }
    else
    {
      resin_arm_writer_put_add_reg_u16 (cw, ARM_REG_SP,
          (8 * sizeof (ResinArmVectorReg)) + 4);
    }
  }
  else
  {
    resin_arm_writer_put_add_reg_u16 (cw, ARM_REG_SP,
        (16 * sizeof (ResinArmVectorReg)) + 4);
  }

  resin_arm_writer_put_mov_cpsr_reg (cw, ARM_REG_R5);

  resin_arm_writer_put_pop_regs (cw, 9,
      ARM_REG_R0, ARM_REG_R1, ARM_REG_R2,
      ARM_REG_R3, ARM_REG_R4, ARM_REG_R5,
      ARM_REG_R6, ARM_REG_R7, ARM_REG_LR);
}

static void
resin_exec_ctx_write_thumb_epilog (ResinExecCtx * ctx,
                                 ResinThumbWriter * cw)
{
  if ((ctx->stalker->cpu_features & RESIN_CPU_THUMB2) == 0)
  {
    resin_exec_ctx_write_thumb_epilog_in_arm (ctx, cw);
    return;
  }

  resin_exec_ctx_write_thumb_store_app_stack (cw);
  resin_exec_ctx_write_thumb_restore_registers (ctx, cw);

  resin_thumb_writer_put_ldr_reg_reg_offset (cw, ARM_REG_SP, ARM_REG_SP,
      G_STRUCT_OFFSET (ResinExecCtxFrame, app_stack));
}

static void
resin_exec_ctx_write_thumb_epilog_in_arm (ResinExecCtx * ctx,
                                        ResinThumbWriter * cw)
{
  ResinArmWriter aw;

  resin_thumb_writer_put_arm_veneer_entry (cw);

  resin_arm_writer_init_within_thumb (&aw, cw);

  resin_exec_ctx_write_arm_helper_call (&aw,
      ctx->store->helpers[RESIN_HELPER_THUMB_EPILOG]);
  resin_arm_writer_put_ldr_reg_reg_offset (&aw, ARM_REG_SP, ARM_REG_SP,
      G_STRUCT_OFFSET (ResinExecCtxFrame, app_stack));
  resin_arm_writer_put_ldr_reg_address (&aw, ARM_REG_PC, (aw.pc + 8) | 1);
  resin_arm_writer_flush (&aw);

  resin_thumb_writer_skip (cw, resin_arm_writer_offset (&aw));
  resin_arm_writer_clear (&aw);
}

static void
resin_exec_ctx_write_thumb_epilog_and_resume (ResinExecCtx * ctx,
                                            ResinThumbWriter * cw)
{
  if ((ctx->stalker->cpu_features & RESIN_CPU_THUMB2) == 0)
  {
    resin_exec_ctx_write_thumb_epilog_and_resume_in_arm (ctx, cw);
    return;
  }

  resin_exec_ctx_write_thumb_store_app_stack (cw);
  resin_exec_ctx_write_thumb_restore_registers (ctx, cw);

  resin_thumb_writer_put_ldr_reg_reg_offset (cw, ARM_REG_R3, ARM_REG_SP,
      G_STRUCT_OFFSET (ResinExecCtxFrame, resume_at));
  resin_thumb_writer_put_ldr_reg_reg_offset (cw, ARM_REG_SP, ARM_REG_SP,
      G_STRUCT_OFFSET (ResinExecCtxFrame, app_stack));
  resin_thumb_writer_put_bx_reg (cw, ARM_REG_R3);
}

static void
resin_exec_ctx_write_thumb_epilog_and_resume_in_arm (ResinExecCtx * ctx,
                                                   ResinThumbWriter * cw)
{
  ResinArmWriter aw;

  resin_thumb_writer_put_arm_veneer_entry (cw);

  resin_arm_writer_init_within_thumb (&aw, cw);

  resin_exec_ctx_write_arm_helper_jump (&aw,
      ctx->store->helpers[RESIN_HELPER_THUMB_EPILOG_AND_RESUME]);
  resin_arm_writer_flush (&aw);

  resin_thumb_writer_skip (cw, resin_arm_writer_offset (&aw));
  resin_arm_writer_clear (&aw);
}

static void
resin_arm_writer_init_within_thumb (ResinArmWriter * aw,
                                  ResinThumbWriter * tw)
{
  resin_arm_writer_init (aw, tw->code);
  aw->pc = tw->pc;
  aw->cpu_features = tw->cpu_features;
  aw->reference_log = tw->reference_log;
  aw->call_addressing = tw->call_addressing;
}

static void
resin_exec_ctx_write_arm_helper_call (ResinArmWriter * cw,
                                    gconstpointer helper)
{
  if (cw->call_addressing == RESIN_ARM_ADDRESSING_RELATIVE)
  {
    resin_arm_writer_put_bl_imm (cw, RESIN_ADDRESS (helper));
    return;
  }

  cw->literal_commit_inhibit++;
  resin_arm_writer_put_instruction (cw, 0xe28fe004); /* add lr, pc, #4    */
  resin_arm_writer_put_instruction (cw, 0xe51ff004); /* ldr pc, [pc, #-4] */
  _resin_arm_writer_put_address (cw, RESIN_ADDRESS (helper));
  cw->literal_commit_inhibit--;
}

static void
resin_exec_ctx_write_arm_helper_jump (ResinArmWriter * cw,
                                    gconstpointer helper)
{
  if (cw->call_addressing == RESIN_ARM_ADDRESSING_RELATIVE)
  {
    resin_arm_writer_put_b_imm (cw, RESIN_ADDRESS (helper));
    return;
  }

  cw->literal_commit_inhibit++;
  resin_arm_writer_put_instruction (cw, 0xe51ff004); /* ldr pc, [pc, #-4] */
  _resin_arm_writer_put_address (cw, RESIN_ADDRESS (helper));
  cw->literal_commit_inhibit--;
}

static void
resin_exec_ctx_write_thumb_store_app_stack (ResinThumbWriter * cw)
{
  resin_thumb_writer_put_ldr_reg_reg_offset (cw, ARM_REG_R4, ARM_REG_R10,
      G_STRUCT_OFFSET (ResinCpuContext, sp));
  resin_thumb_writer_put_str_reg_reg_offset (cw, ARM_REG_R4, ARM_REG_R10,
      RESIN_FRAME_OFFSET_FROM_CPU_CONTEXT +
      G_STRUCT_OFFSET (ResinExecCtxFrame, app_stack));
}

static void
resin_exec_ctx_write_thumb_restore_registers (ResinExecCtx * ctx,
                                            ResinThumbWriter * cw)
{
  const ResinCpuFeatures cpu_features = ctx->stalker->cpu_features;

  resin_thumb_writer_put_mov_reg_reg (cw, ARM_REG_SP, ARM_REG_R10);

  resin_thumb_writer_put_ldr_reg_reg_offset (cw, ARM_REG_R5, ARM_REG_SP,
      G_STRUCT_OFFSET (ResinCpuContext, cpsr));

  resin_thumb_writer_put_add_reg_imm (cw, ARM_REG_SP, 3 * 4);

  resin_thumb_writer_put_pop_regs (cw, 5,
      ARM_REG_R8, ARM_REG_R9, ARM_REG_R10, ARM_REG_R11, ARM_REG_R12);

  if ((cpu_features & RESIN_CPU_VFP2) != 0)
  {
    resin_thumb_writer_put_vpop_range (cw, ARM_REG_Q0, ARM_REG_Q7);

    if ((cpu_features & RESIN_CPU_VFPD32) != 0)
    {
      resin_thumb_writer_put_vpop_range (cw, ARM_REG_Q8, ARM_REG_Q15);
      resin_thumb_writer_put_add_reg_imm (cw, ARM_REG_SP, 4);
    }
    else
    {
      resin_thumb_writer_put_add_reg_imm (cw, ARM_REG_SP,
          (8 * sizeof (ResinArmVectorReg)) + 4);
    }
  }
  else
  {
    resin_thumb_writer_put_add_reg_imm (cw, ARM_REG_SP,
        (16 * sizeof (ResinArmVectorReg)) + 4);
  }

  resin_thumb_writer_put_mov_cpsr_reg (cw, ARM_REG_R5);

  resin_thumb_writer_put_pop_regs (cw, 9,
      ARM_REG_R0, ARM_REG_R1, ARM_REG_R2,
      ARM_REG_R3, ARM_REG_R4, ARM_REG_R5,
      ARM_REG_R6, ARM_REG_R7, ARM_REG_LR);
}

static void
resin_exec_ctx_write_arm_load_frame (ResinExecCtx * ctx,
                                   ResinArmWriter * cw,
                                   arm_reg reg)
{
#ifdef RESIN_HAVE_THREAD_AGNOSTIC_CODE
  const ResinExecCtxSlot * slot = ctx->store->ctx_slot;

  if (slot->has_layout)
  {
    resin_exec_ctx_write_arm_load_frame_from_cell (
        &slot->cells[RESIN_EXEC_CTX_CELL].layout, cw, reg);
    return;
  }
#endif

  resin_exec_ctx_write_arm_embed_frame (ctx, cw, reg);
}

static void
resin_exec_ctx_write_thumb_load_frame (ResinExecCtx * ctx,
                                     ResinThumbWriter * cw,
                                     arm_reg reg)
{
#ifdef RESIN_HAVE_THREAD_AGNOSTIC_CODE
  const ResinExecCtxSlot * slot = ctx->store->ctx_slot;

  if (slot->has_layout)
  {
    resin_exec_ctx_write_thumb_load_frame_from_cell (
        &slot->cells[RESIN_EXEC_CTX_CELL].layout, cw, reg);
    return;
  }
#endif

  resin_exec_ctx_write_thumb_embed_frame (ctx, cw, reg);
}

static void
resin_exec_ctx_write_arm_load_frame_from_cell (const ResinThreadCellLayout * layout,
                                             ResinArmWriter * cw,
                                             arm_reg reg)
{
#if defined (G_OS_NONE)
  resin_write_arm_load_thread_words_base (layout, cw, reg);
#elif defined (HAVE_QNX)
  resin_write_arm_load_tls_key_array (layout, cw, reg);
#else
  resin_arm_writer_put_mrc (cw, 15, 0, reg, 13, 0, 3);
#endif
#ifdef HAVE_ANDROID
  resin_arm_writer_put_ldr_reg_reg_offset (cw, reg, reg,
      RESIN_STALKER_BIONIC_TLS_SLOT_OFFSET);
#endif
  resin_arm_writer_put_ldr_reg_reg_offset (cw, reg, reg,
      resin_thread_cell_get_frame_offset (layout));
  resin_write_arm_unmask_cell_value (cw, reg);
}

#ifdef RESIN_HAVE_THREAD_AGNOSTIC_CODE

static void
resin_exec_ctx_write_thumb_load_frame_from_cell (
    const ResinThreadCellLayout * layout,
    ResinThumbWriter * cw,
    arm_reg reg)
{
  if ((cw->cpu_features & RESIN_CPU_THUMB2) == 0)
  {
    resin_thumb_writer_put_arm_veneer_entry (cw);
    resin_exec_ctx_write_thumb_load_frame_from_cell_in_arm (layout, cw, reg);
    resin_thumb_writer_put_arm_instruction (cw,
        0xe51ff004); /* ldr pc, [pc, #-4] */
    _resin_thumb_writer_put_address (cw, (cw->pc + 4) | 1);
    return;
  }

  resin_exec_ctx_write_thumb2_load_frame_from_cell (layout, cw, reg);
}

static void
resin_exec_ctx_write_thumb_load_frame_from_cell_in_arm (
    const ResinThreadCellLayout * layout,
    ResinThumbWriter * cw,
    arm_reg reg)
{
  ResinArmWriter aw;

  resin_arm_writer_init (&aw, cw->code);
  aw.pc = cw->pc;
  aw.cpu_features = cw->cpu_features;
  resin_exec_ctx_write_arm_load_frame_from_cell (layout, &aw, reg);
  resin_arm_writer_flush (&aw);
  resin_thumb_writer_skip (cw, resin_arm_writer_offset (&aw));
  resin_arm_writer_clear (&aw);
}

#endif

static void
resin_exec_ctx_write_thumb2_load_frame_from_cell (
    const ResinThreadCellLayout * layout,
    ResinThumbWriter * cw,
    arm_reg reg)
{
#if defined (G_OS_NONE)
  resin_write_thumb2_load_thread_words_base (layout, cw, reg);
  resin_write_thumb2_load_reg_reg_offset (cw, reg,
      resin_thread_cell_get_frame_offset (layout));
#elif defined (HAVE_QNX)
  resin_write_thumb2_load_tls_key_array (layout, cw, reg);
  resin_thumb_writer_put_ldr_reg_reg_offset (cw, reg, reg,
      resin_thread_cell_get_frame_offset (layout));
#elif defined (HAVE_GLIBC)
  resin_thumb_writer_put_mrc (cw, 15, 0, reg, 13, 0, 3);
  resin_thumb_writer_put_subw_reg_reg_imm (cw, reg, reg,
      -resin_thread_cell_get_frame_offset (layout));
  resin_thumb_writer_put_ldr_reg_reg (cw, reg, reg);
#else
  resin_thumb_writer_put_mrc (cw, 15, 0, reg, 13, 0, 3);
  resin_thumb_writer_put_subw_reg_reg_imm (cw, reg, reg,
      -RESIN_STALKER_BIONIC_TLS_SLOT_OFFSET);
  resin_thumb_writer_put_ldr_reg_reg (cw, reg, reg);
  resin_thumb_writer_put_ldr_reg_reg_offset (cw, reg, reg,
      resin_thread_cell_get_frame_offset (layout));
#endif
  resin_write_thumb_unmask_cell_value (cw, reg);
}

#if defined (RESIN_HAVE_THREAD_AGNOSTIC_CODE) && defined (G_OS_NONE)

static void
resin_write_arm_load_thread_words_base (const ResinThreadCellLayout * layout,
                                      ResinArmWriter * cw,
                                      arm_reg reg)
{
  const guint32 value = layout->anchor_value & ~layout->anchor_clear_bits;
  guint i;

  if (layout->anchor == RESIN_BAREBONE_THREAD_ANCHOR_ARM_COPROCESSOR)
  {
    resin_arm_writer_put_mrc (cw, (value >> 16) & 0xf, (value >> 12) & 0x7,
        reg, (value >> 8) & 0xf, (value >> 4) & 0xf, value & 0x7);
  }
  else
  {
    resin_write_arm_mov_reg_u32 (cw, reg, value);
  }

  for (i = 0; i != layout->n_hops; i++)
    resin_arm_writer_put_ldr_reg_reg_offset (cw, reg, reg, layout->hops[i]);
}

static void
resin_write_thumb2_load_thread_words_base (const ResinThreadCellLayout * layout,
                                         ResinThumbWriter * cw,
                                         arm_reg reg)
{
  const guint32 value = layout->anchor_value & ~layout->anchor_clear_bits;
  guint i;

  if (layout->anchor == RESIN_BAREBONE_THREAD_ANCHOR_ARM_COPROCESSOR)
  {
    resin_thumb_writer_put_mrc (cw, (value >> 16) & 0xf, (value >> 12) & 0x7,
        reg, (value >> 8) & 0xf, (value >> 4) & 0xf, value & 0x7);
  }
  else
  {
    resin_write_thumb2_mov_reg_u32 (cw, reg, value);
  }

  for (i = 0; i != layout->n_hops; i++)
    resin_write_thumb2_load_reg_reg_offset (cw, reg, layout->hops[i]);
}

static void
resin_write_thumb2_load_reg_reg_offset (ResinThumbWriter * cw,
                                      arm_reg reg,
                                      gint32 offset)
{
  if (offset < 0)
  {
    resin_thumb_writer_put_subw_reg_reg_imm (cw, reg, reg, -offset);
    resin_thumb_writer_put_ldr_reg_reg (cw, reg, reg);
  }
  else
  {
    resin_thumb_writer_put_ldr_reg_reg_offset (cw, reg, reg, offset);
  }
}

#endif

#if defined (RESIN_HAVE_THREAD_AGNOSTIC_CODE) && defined (HAVE_QNX)

static void
resin_write_arm_load_tls_key_array (const ResinThreadCellLayout * layout,
                                  ResinArmWriter * cw,
                                  arm_reg reg)
{
  resin_write_arm_mov_reg_u32 (cw, reg, layout->cpupage);
  resin_arm_writer_put_ldr_reg_reg_offset (cw, reg, reg,
      G_STRUCT_OFFSET (struct cpupage_entry, tls));
  resin_arm_writer_put_ldr_reg_reg_offset (cw, reg, reg,
      G_STRUCT_OFFSET (struct _thread_local_storage, __keydata));
}

static void
resin_write_thumb2_load_tls_key_array (const ResinThreadCellLayout * layout,
                                     ResinThumbWriter * cw,
                                     arm_reg reg)
{
  resin_write_thumb2_mov_reg_u32 (cw, reg, layout->cpupage);
  resin_thumb_writer_put_ldr_reg_reg_offset (cw, reg, reg,
      G_STRUCT_OFFSET (struct cpupage_entry, tls));
  resin_thumb_writer_put_ldr_reg_reg_offset (cw, reg, reg,
      G_STRUCT_OFFSET (struct _thread_local_storage, __keydata));
}

#endif

#if defined (RESIN_HAVE_THREAD_AGNOSTIC_CODE) && \
    (defined (HAVE_QNX) || defined (G_OS_NONE))

static void
resin_write_arm_mov_reg_u32 (ResinArmWriter * cw,
                           arm_reg reg,
                           guint32 value)
{
  ResinArmRegInfo ri;

  resin_arm_reg_describe (reg, &ri);

  if ((cw->cpu_features & RESIN_CPU_THUMB2) != 0)
  {
    resin_arm_writer_put_instruction (cw, resin_encode_arm_mov_wide (0xe3000000,
        ri.index, value & 0xffff)); /* movw reg, #lo */
    resin_arm_writer_put_instruction (cw, resin_encode_arm_mov_wide (0xe3400000,
        ri.index, value >> 16)); /* movt reg, #hi */
  }
  else
  {
    resin_arm_writer_put_instruction (cw,
        0xe59f0000 | (ri.index << 12)); /* ldr reg, [pc] */
    resin_arm_writer_put_instruction (cw, 0xea000000); /* b .+8 */
    resin_arm_writer_put_bytes (cw, (const guint8 *) &value, sizeof (value));
  }
}

static guint32
resin_encode_arm_mov_wide (guint32 opcode,
                         guint index,
                         guint16 imm)
{
  return opcode | ((imm & 0xf000) << 4) | (index << 12) | (imm & 0xfff);
}

static void
resin_write_thumb2_mov_reg_u32 (ResinThumbWriter * cw,
                              arm_reg reg,
                              guint32 value)
{
  ResinArmRegInfo ri;

  resin_arm_reg_describe (reg, &ri);

  resin_put_thumb2_mov_wide (cw, 0xf240, ri.index,
      value & 0xffff); /* movw reg, #lo */
  resin_put_thumb2_mov_wide (cw, 0xf2c0, ri.index,
      value >> 16); /* movt reg, #hi */
}

static void
resin_put_thumb2_mov_wide (ResinThumbWriter * cw,
                         guint16 opcode,
                         guint index,
                         guint16 imm)
{
  resin_thumb_writer_put_instruction_wide (cw,
      opcode | ((imm >> 1) & 0x400) | (imm >> 12),
      ((imm << 4) & 0x7000) | (index << 8) | (imm & 0xff));
}

#endif

static void
resin_write_arm_unmask_cell_value (ResinArmWriter * cw,
                                 arm_reg reg)
{
#ifdef G_OS_NONE
  ResinArmRegInfo ri;

  resin_arm_reg_describe (reg, &ri);

  resin_arm_writer_put_instruction (cw,
      RESIN_ARM_MVN_REG_REG | (ri.index << 12) | ri.index);
#else
  resin_arm_writer_put_rev_reg_reg (cw, reg, reg);
#endif
}

static void
resin_write_thumb_unmask_cell_value (ResinThumbWriter * cw,
                                   arm_reg reg)
{
#ifdef G_OS_NONE
  ResinArmRegInfo ri;

  resin_arm_reg_describe (reg, &ri);

  resin_thumb_writer_put_instruction_wide (cw, RESIN_THUMB2_MVN_REG_REG,
      (ri.index << 8) | ri.index);
#else
  resin_thumb_writer_put_rev_reg_reg (cw, reg, reg);
#endif
}

static void
resin_exec_ctx_write_arm_embed_frame (ResinExecCtx * ctx,
                                    ResinArmWriter * cw,
                                    arm_reg reg)
{
  resin_arm_writer_put_ldr_reg_address (cw, reg, RESIN_ADDRESS (ctx->frame));
}

static void
resin_exec_ctx_write_thumb_embed_frame (ResinExecCtx * ctx,
                                      ResinThumbWriter * cw,
                                      arm_reg reg)
{
  resin_thumb_writer_put_ldr_reg_address (cw, reg, RESIN_ADDRESS (ctx->frame));
}

static void
resin_exec_ctx_write_arm_load_ctx (ResinArmWriter * cw,
                                 arm_reg reg)
{
  resin_arm_writer_put_ldr_reg_reg_offset (cw, reg, ARM_REG_R10,
      RESIN_FRAME_OFFSET_FROM_CPU_CONTEXT +
      G_STRUCT_OFFSET (ResinExecCtxFrame, ctx));
}

static void
resin_exec_ctx_write_thumb_load_ctx (ResinThumbWriter * cw,
                                   arm_reg reg)
{
  resin_thumb_writer_put_ldr_reg_reg_offset (cw, reg, ARM_REG_R10,
      RESIN_FRAME_OFFSET_FROM_CPU_CONTEXT +
      G_STRUCT_OFFSET (ResinExecCtxFrame, ctx));
}

static void
resin_exec_ctx_write_arm_sync_shadow_from_live_regs (ResinExecCtx * ctx,
                                                   ResinArmWriter * cw,
                                                   ResinAddress return_address)
{
  guint i;

  resin_exec_ctx_write_arm_load_frame (ctx, cw, ARM_REG_LR);
  for (i = 0; i != RESIN_SCRATCH_REG_COUNT; i++)
  {
    arm_reg reg = resin_scratch_regs[i];

    resin_arm_writer_put_str_reg_reg_offset (cw, reg, ARM_REG_LR,
        resin_scratch_shadow_offset (reg));
  }
  resin_arm_writer_put_ldr_reg_address (cw, ARM_REG_LR, return_address);
}

static void
resin_exec_ctx_write_thumb_sync_shadow_from_live_regs (ResinExecCtx * ctx,
                                                     ResinThumbWriter * cw,
                                                     ResinAddress return_address)
{
  guint i;

  if ((cw->cpu_features & RESIN_CPU_THUMB2) == 0)
  {
    resin_exec_ctx_write_thumb_arm_sync_shadow (ctx, cw, return_address);
    return;
  }

  resin_exec_ctx_write_thumb_load_frame (ctx, cw, ARM_REG_LR);
  for (i = 0; i != RESIN_SCRATCH_REG_COUNT; i++)
  {
    arm_reg reg = resin_scratch_regs[i];

    resin_thumb_writer_put_str_reg_reg_offset (cw, reg, ARM_REG_LR,
        resin_scratch_shadow_offset (reg));
  }
  resin_thumb_writer_put_ldr_reg_address (cw, ARM_REG_LR, return_address);
}

static void
resin_exec_ctx_write_thumb_arm_sync_shadow (ResinExecCtx * ctx,
                                          ResinThumbWriter * cw,
                                          ResinAddress return_address)
{
  ResinAddress resume;
  guint i;

  resin_thumb_writer_put_arm_veneer_entry (cw);

  resin_thumb_writer_put_arm_instruction (cw,
      0xe59fe014); /* ldr lr, [pc, #20] */
  for (i = 0; i != RESIN_SCRATCH_REG_COUNT; i++)
  {
    arm_reg reg = resin_scratch_regs[i];

    resin_thumb_writer_put_arm_instruction (cw, 0xe58e0000 |
        ((reg - ARM_REG_R0) << 12) | resin_scratch_shadow_offset (reg));
  }
  resin_thumb_writer_put_arm_instruction (cw,
      0xe59fe004); /* ldr lr, [pc, #4] */
  resin_thumb_writer_put_arm_instruction (cw,
      0xe59ff004); /* ldr pc, [pc, #4] */

  resume = (cw->pc + (3 * sizeof (guint32))) | 1;
  _resin_thumb_writer_put_address (cw, RESIN_ADDRESS (ctx->frame));
  _resin_thumb_writer_put_address (cw, return_address);
  _resin_thumb_writer_put_address (cw, resume);
}

#ifdef HAVE_LINUX

static void
resin_exec_ctx_write_arm_restore_svc_state (ResinExecCtx * ctx,
                                          ResinArmWriter * cw)
{
  resin_arm_writer_put_mov_cpsr_reg (cw, ARM_REG_R6);
  resin_exec_ctx_write_arm_load_frame (ctx, cw, ARM_REG_R3);
  resin_arm_writer_put_ldr_reg_reg_offset (cw, ARM_REG_R6, ARM_REG_R3,
      resin_scratch_shadow_offset (ARM_REG_R6));
  resin_arm_writer_put_ldr_reg_reg_offset (cw, ARM_REG_R3, ARM_REG_R3,
      resin_scratch_shadow_offset (ARM_REG_R3));
}

# if __ARM_ARCH >= 7

static void
resin_exec_ctx_write_arm_leave_if_cloned_child (ResinArmWriter * cw,
                                              gconstpointer child_resume_at)
{
  const guint16 head[] = {
    GUINT16_TO_LE (0xf003), GUINT16_TO_LE (0xe24f), /* sub pc, pc, #3 */
    GUINT16_TO_LE (0xb920),                         /* cbnz r0, parent */
    GUINT16_TO_LE (0xf8df), GUINT16_TO_LE (0xf004), /* ldr.w pc, resume_at */
    GUINT16_TO_LE (0xbf00),                         /* nop */
  };
  const guint16 parent[] = {
    GUINT16_TO_LE (0x4778),                         /* bx pc */
    GUINT16_TO_LE (0xbf00),                         /* nop */
  };

  cw->literal_commit_inhibit++;
  resin_arm_writer_put_bytes (cw, (const guint8 *) head, sizeof (head));
  _resin_arm_writer_put_address (cw, RESIN_ADDRESS (child_resume_at));
  resin_arm_writer_put_bytes (cw, (const guint8 *) parent, sizeof (parent));
  cw->literal_commit_inhibit--;
}

# endif

static void
resin_exec_ctx_write_thumb_restore_svc_state (ResinExecCtx * ctx,
                                            ResinThumbWriter * cw)
{
  resin_thumb_writer_put_mov_cpsr_reg (cw, ARM_REG_R6);
  resin_exec_ctx_write_thumb_load_frame (ctx, cw, ARM_REG_R3);
  resin_thumb_writer_put_ldr_reg_reg_offset (cw, ARM_REG_R6, ARM_REG_R3,
      resin_scratch_shadow_offset (ARM_REG_R6));
  resin_thumb_writer_put_ldr_reg_reg_offset (cw, ARM_REG_R3, ARM_REG_R3,
      resin_scratch_shadow_offset (ARM_REG_R3));
}

#endif

gsize
_resin_exec_ctx_put_helper (ResinExecCtx * ctx,
                          guint helper,
                          ResinCodeSlab * code_slab,
                          gpointer code)
{
  ResinCodeStoreWriters * writers = &ctx->store->writers;

  if (helper < RESIN_HELPER_ARM_INVALIDATOR)
  {
    ResinArmWriter * cw = &writers->arm_writer;

    if ((ctx->stalker->cpu_features & RESIN_CPU_THUMB2) != 0)
      return 0;

    resin_arm_writer_reset (cw, code);
    if (helper == RESIN_HELPER_THUMB_PROLOG)
      resin_exec_ctx_write_thumb_prolog_helper (ctx, cw);
    else if (helper == RESIN_HELPER_THUMB_EPILOG)
      resin_exec_ctx_write_thumb_epilog_helper (ctx, cw);
    else
      resin_exec_ctx_write_thumb_epilog_and_resume_helper (ctx, cw);
    resin_arm_writer_flush (cw);

    return resin_arm_writer_offset (cw);
  }
  else if (helper == RESIN_HELPER_ARM_INVALIDATOR)
  {
    ResinArmWriter * cw = &writers->arm_writer;

    resin_arm_writer_reset (cw, code);
    resin_exec_ctx_write_arm_invalidator (ctx, cw);
    resin_arm_writer_flush (cw);

    return resin_arm_writer_offset (cw);
  }
  else if (helper == RESIN_HELPER_THUMB_INVALIDATOR)
  {
    ResinThumbWriter * cw = &writers->thumb_writer;

    resin_thumb_writer_reset (cw, code);
    resin_exec_ctx_write_thumb_invalidator (ctx, cw);
    resin_thumb_writer_flush (cw);

    return resin_thumb_writer_offset (cw);
  }
  else
  {
#ifdef HAVE_LINUX
    ResinArmWriter * cw = &writers->arm_writer;

    resin_arm_writer_reset (cw, code);
    resin_exec_ctx_put_kuser_stubs (ctx, cw);

    return resin_arm_writer_offset (cw);
#else
    return 0;
#endif
  }
}

static void
resin_exec_ctx_write_thumb_prolog_helper (ResinExecCtx * ctx,
                                        ResinArmWriter * cw)
{
  resin_exec_ctx_write_arm_prolog (ctx, cw, RESIN_ARM_PROLOG_ATTACHED);

  resin_arm_writer_put_add_reg_reg_imm (cw, ARM_REG_R0, ARM_REG_LR,
      resin_exec_ctx_arm_frame_literal_size (ctx) | 1);
  resin_arm_writer_put_ldr_reg_reg_offset (cw, ARM_REG_LR, ARM_REG_R10,
      RESIN_FRAME_OFFSET_FROM_CPU_CONTEXT +
      G_STRUCT_OFFSET (ResinExecCtxFrame, prolog_lr));
  resin_arm_writer_put_str_reg_reg_offset (cw, ARM_REG_LR, ARM_REG_R10,
      G_STRUCT_OFFSET (ResinCpuContext, lr));
  resin_arm_writer_put_bx_reg (cw, ARM_REG_R0);
}

static gsize
resin_exec_ctx_arm_frame_literal_size (ResinExecCtx * ctx)
{
#ifdef RESIN_HAVE_THREAD_AGNOSTIC_CODE
  if (ctx->store->ctx_slot->has_layout)
    return 0;
#endif

  return sizeof (gpointer);
}

static void
resin_exec_ctx_write_thumb_epilog_helper (ResinExecCtx * ctx,
                                        ResinArmWriter * cw)
{
  resin_arm_writer_put_str_reg_reg_offset (cw, ARM_REG_LR, ARM_REG_R10,
      RESIN_FRAME_OFFSET_FROM_CPU_CONTEXT +
      G_STRUCT_OFFSET (ResinExecCtxFrame, epilog_return));
  resin_exec_ctx_write_arm_store_app_stack (cw);
  resin_exec_ctx_write_arm_restore_registers (ctx, cw);

  resin_arm_writer_put_ldr_reg_reg_offset (cw, ARM_REG_PC, ARM_REG_SP,
      G_STRUCT_OFFSET (ResinExecCtxFrame, epilog_return));
}

static void
resin_exec_ctx_write_thumb_epilog_and_resume_helper (ResinExecCtx * ctx,
                                                   ResinArmWriter * cw)
{
  resin_exec_ctx_write_arm_epilog_and_resume (ctx, cw);
}

static void
resin_exec_ctx_write_arm_invalidator (ResinExecCtx * ctx,
                                    ResinArmWriter * cw)
{
  resin_exec_ctx_write_arm_prolog (ctx, cw, RESIN_ARM_PROLOG_ATTACHED);

  resin_exec_ctx_write_arm_load_ctx (cw, ARM_REG_R0);
  resin_arm_writer_put_call_address_with_arguments (cw,
      RESIN_ADDRESS (resin_exec_ctx_recompile_and_switch_block), 2,
      RESIN_ARG_REGISTER, ARM_REG_R0,
      RESIN_ARG_REGISTER, ARM_REG_LR);

  resin_arm_writer_put_ldr_reg_reg_offset (cw, ARM_REG_R0, ARM_REG_R10,
      RESIN_FRAME_OFFSET_FROM_CPU_CONTEXT +
      G_STRUCT_OFFSET (ResinExecCtxFrame, spill_lr));
  resin_arm_writer_put_str_reg_reg_offset (cw, ARM_REG_R0, ARM_REG_R10,
      G_STRUCT_OFFSET (ResinCpuContext, lr));

  resin_exec_ctx_write_arm_epilog_and_resume (ctx, cw);
}

static void
resin_exec_ctx_write_thumb_invalidator (ResinExecCtx * ctx,
                                      ResinThumbWriter * cw)
{
  resin_exec_ctx_write_thumb_prolog (ctx, cw);

  resin_exec_ctx_write_thumb_load_ctx (cw, ARM_REG_R0);
  resin_thumb_writer_put_call_address_with_arguments (cw,
      RESIN_ADDRESS (resin_exec_ctx_recompile_and_switch_block), 2,
      RESIN_ARG_REGISTER, ARM_REG_R0,
      RESIN_ARG_REGISTER, ARM_REG_LR);

  resin_thumb_writer_put_ldr_reg_reg_offset (cw, ARM_REG_R0, ARM_REG_R10,
      RESIN_FRAME_OFFSET_FROM_CPU_CONTEXT +
      G_STRUCT_OFFSET (ResinExecCtxFrame, spill_lr));
  resin_thumb_writer_put_str_reg_reg_offset (cw, ARM_REG_R0, ARM_REG_R10,
      G_STRUCT_OFFSET (ResinCpuContext, lr));

  resin_exec_ctx_write_thumb_epilog_and_resume (ctx, cw);
}

static gboolean
resin_branch_target_is_alu_write (const ResinBranchTarget * target)
{
  switch (target->type)
  {
    case RESIN_TARGET_DIRECT_REG_OFFSET:
      return target->value.direct_reg_offset.mode == RESIN_ARM_MODE_CURRENT;
    case RESIN_TARGET_DIRECT_REG_SHIFT:
    case RESIN_TARGET_DIRECT_ALU:
      return TRUE;
    default:
      return FALSE;
  }
}

static void
resin_exec_ctx_write_arm_mov_branch_target (ResinExecCtx * ctx,
                                          const ResinBranchTarget * target,
                                          arm_reg reg,
                                          ResinGeneratorContext * gc)
{
  ResinArmWriter * cw = gc->arm_writer;

  switch (target->type)
  {
    case RESIN_TARGET_DIRECT_ADDRESS: /* E.g. 'B #1234' */
    {
      const ResinBranchDirectAddress * value = &target->value.direct_address;

      resin_arm_writer_put_ldr_reg_address (cw, reg,
          RESIN_ADDRESS (value->address));

      break;
    }
    case RESIN_TARGET_DIRECT_REG_OFFSET: /* E.g. 'ADD/SUB pc, r1, #32' */
    {
      const ResinBranchDirectRegOffset * value = &target->value.direct_reg_offset;

      resin_exec_ctx_arm_load_real_register_into (ctx, reg, value->reg, gc);

      if (value->offset >= 0)
        resin_arm_writer_put_add_reg_reg_imm (cw, reg, reg, value->offset);
      else
        resin_arm_writer_put_sub_reg_reg_imm (cw, reg, reg, -value->offset);

      break;
    }
    case RESIN_TARGET_DIRECT_REG_SHIFT: /* E.g. 'ADD pc, r1, r2 lsl #4' */
    {
      const ResinBranchDirectRegShift * value = &target->value.direct_reg_shift;

      resin_exec_ctx_arm_load_real_register_into (ctx, reg, value->base, gc);

      /*
       * Here we are going to use R12 as additional scratch space. Since we
       * typically use this function to load the target into a register so that
       * it can be used as a function parameter, R12 is unlikely to be our
       * target register. Although R12 is not callee saved, the instruction
       * being handled may not represent a function call or return, but rather a
       * transition between blocks within a function and therefore we store and
       * restore its contents.
       */
      if (reg == ARM_REG_R12)
      {
        resin_panic ("Cannot support ADD/SUB reg, reg, reg when target is "
            "ARM_REG_R12");
      }

      resin_arm_writer_put_push_regs (cw, 1, ARM_REG_R12);

      /*
       * Load the second register value from the context into R12 before adding
       * to the original and applying any necessary shift.
       */
      resin_exec_ctx_arm_load_real_register_into (ctx, ARM_REG_R12, value->index,
          gc);

      if (value->subtracted)
      {
        resin_arm_writer_put_mov_reg_reg_shift (cw, ARM_REG_R12, ARM_REG_R12,
            value->shifter, value->shift_value);
        resin_arm_writer_put_sub_reg_reg_reg (cw, reg, reg, ARM_REG_R12);
      }
      else
      {
        resin_arm_writer_put_add_reg_reg_reg_shift (cw, reg, reg, ARM_REG_R12,
            value->shifter, value->shift_value);
      }

      resin_arm_writer_put_pop_regs (cw, 1, ARM_REG_R12);

      break;
    }
    case RESIN_TARGET_DIRECT_ALU: /* E.g. 'EOR pc, r1, r2' */
    {
      const ResinBranchDirectAlu * value = &target->value.direct_alu;
      const guint field_shifts[] = { 16, 0, 8 };
      const arm_reg candidates[] = {
        ARM_REG_R0, ARM_REG_R1, ARM_REG_R2, ARM_REG_R3, ARM_REG_R12
      };
      arm_reg temps[G_N_ELEMENTS (field_shifts)];
      guint32 insn, opcode;
      ResinArmRegInfo ri;
      guint n_temps, i, source;

      n_temps = 0;
      for (i = 0; n_temps != G_N_ELEMENTS (temps); i++)
      {
        if (candidates[i] != reg)
          temps[n_temps++] = candidates[i];
      }

      resin_arm_writer_put_push_regs (cw, 3, temps[0], temps[1], temps[2]);

      resin_arm_writer_put_ldr_reg_reg_offset (cw, temps[0], ARM_REG_R10,
          G_STRUCT_OFFSET (ResinCpuContext, cpsr));
      resin_arm_writer_put_mov_cpsr_reg (cw, temps[0]);

      resin_arm_reg_describe (reg, &ri);
      insn = (value->instruction & 0x0fef0fff) | 0xe0000000 | (ri.index << 12);
      opcode = (insn >> 21) & 0xf;

      for (i = 0; i != G_N_ELEMENTS (field_shifts); i++)
      {
        guint shift = field_shifts[i];
        gboolean is_register_field;

        switch (shift)
        {
          case 16:
            is_register_field = opcode != 0xd && opcode != 0xf;
            break;
          case 0:
            is_register_field = (insn & (1 << 25)) == 0;
            break;
          default:
            is_register_field = (insn & ((1 << 25) | (1 << 4))) == (1 << 4);
            break;
        }
        if (!is_register_field)
          continue;

        source = (insn >> shift) & 0xf;
        resin_exec_ctx_arm_load_real_register_into (ctx, temps[i],
            (source == 15) ? ARM_REG_PC : resin_arm_reg_from_index (source), gc);
        resin_arm_reg_describe (temps[i], &ri);
        insn = (insn & ~(0xfU << shift)) | (ri.index << shift);
      }

      resin_arm_writer_put_instruction (cw, insn);

      resin_arm_writer_put_pop_regs (cw, 3, temps[0], temps[1], temps[2]);

      break;
    }
    case RESIN_TARGET_INDIRECT_REG_OFFSET: /* E.g. 'LDR pc, [r3, #4]' */
    {
      const ResinBranchIndirectRegOffset * value =
          &target->value.indirect_reg_offset;

      resin_exec_ctx_arm_load_real_register_into (ctx, reg, value->reg, gc);

      /*
       * If the target is indirect, then we need to dereference it.
       * E.g. LDR pc, [r3, #4]
       */
      resin_arm_writer_put_ldr_reg_reg_offset (cw, reg, reg, value->offset);

      break;
    }
    case RESIN_TARGET_INDIRECT_REG_SHIFT: /* E.g. 'LDR pc, [pc, r0, lsl #2]' */
    {
      const ResinBranchIndirectRegShift * value =
          &target->value.indirect_reg_shift;

      resin_exec_ctx_arm_load_real_register_into (ctx, reg, value->base, gc);

      /*
       * Here we are going to use R12 as additional scratch space. Since we
       * typically use this function to load the target into a register so that
       * it can be used as a function parameter, R12 is unlikely to be our
       * target register. Although R12 is not callee saved, the instruction
       * being handled may not represent a function call or return, but rather a
       * transition between blocks within a function and therefore we store and
       * restore its contents.
       */
      if (reg == ARM_REG_R12)
      {
        resin_panic ("Cannot support LDR reg, reg, SHIFT when target is "
            "ARM_REG_R12");
      }

      resin_arm_writer_put_push_regs (cw, 1, ARM_REG_R12);

      /*
       * Load the second register value from the context into R12 before adding
       * to the original and applying any necessary shift.
       */
      resin_exec_ctx_arm_load_real_register_into (ctx, ARM_REG_R12, value->index,
          gc);

      if (value->subtracted)
      {
        resin_arm_writer_put_mov_reg_reg_shift (cw, ARM_REG_R12, ARM_REG_R12,
            value->shifter, value->shift_value);
        resin_arm_writer_put_sub_reg_reg_reg (cw, reg, reg, ARM_REG_R12);
      }
      else
      {
        resin_arm_writer_put_add_reg_reg_reg_shift (cw, reg, reg, ARM_REG_R12,
            value->shifter, value->shift_value);
      }

      resin_arm_writer_put_pop_regs (cw, 1, ARM_REG_R12);

      resin_arm_writer_put_ldr_reg_reg (cw, reg, reg);

      break;
    }
    default:
      g_assert_not_reached ();
  }

  if (resin_branch_target_is_alu_write (target) &&
      (ctx->stalker->cpu_features & RESIN_ARM_CODE_ALU_WRITES_INTERWORK) == 0)
  {
    const guint32 r = reg - ARM_REG_R0;

    resin_arm_writer_put_instruction (cw,
        0xe3c00003 | (r << 16) | (r << 12)); /* bic r, r, #3 */
  }
}

static void
resin_exec_ctx_write_thumb_mov_branch_target (ResinExecCtx * ctx,
                                            const ResinBranchTarget * target,
                                            arm_reg reg,
                                            ResinGeneratorContext * gc)
{
  ResinThumbWriter * cw = gc->thumb_writer;

  switch (target->type)
  {
    case RESIN_TARGET_DIRECT_ADDRESS:
    {
      const ResinBranchDirectAddress * value = &target->value.direct_address;

      resin_thumb_writer_put_ldr_reg_address (cw, reg,
          RESIN_ADDRESS (value->address));

      break;
    }
    case RESIN_TARGET_DIRECT_REG_OFFSET:
    {
      const ResinBranchDirectRegOffset * value = &target->value.direct_reg_offset;

      g_assert (value->offset >= 0);

      resin_exec_ctx_thumb_load_real_register_into (ctx, reg, value->reg, gc);

      resin_thumb_writer_put_add_reg_reg_imm (cw, reg, reg, value->offset);

      if (value->mode == RESIN_ARM_MODE_CURRENT)
        resin_thumb_writer_put_or_reg_reg_imm (cw, reg, reg, 0x1);

      break;
    }
    case RESIN_TARGET_DIRECT_REG_SHIFT:
    {
      const ResinBranchDirectRegShift * value = &target->value.direct_reg_shift;
      arm_reg index_reg;

      g_assert (value->shifter == ARM_SFT_INVALID);

      resin_exec_ctx_thumb_load_real_register_into (ctx, reg, value->base, gc);

      index_reg = (reg != ARM_REG_R0) ? ARM_REG_R0 : ARM_REG_R1;
      resin_thumb_writer_put_push_regs (cw, 1, index_reg);
      resin_exec_ctx_thumb_load_real_register_into (ctx, index_reg, value->index,
          gc);
      resin_thumb_writer_put_add_reg_reg (cw, reg, index_reg);
      resin_thumb_writer_put_pop_regs (cw, 1, index_reg);

      resin_thumb_writer_put_or_reg_reg_imm (cw, reg, reg, 0x1);

      break;
    }
    case RESIN_TARGET_INDIRECT_REG_OFFSET:
    {
      const ResinBranchIndirectRegOffset * value =
          &target->value.indirect_reg_offset;

      if (value->reg == ARM_REG_PC)
      {
        resin_thumb_writer_put_ldr_reg_address (cw, reg,
            ((RESIN_ADDRESS (gc->instruction->start) + 4) &
            ~((ResinAddress) (4 - 1))) + value->offset);
        resin_thumb_writer_put_ldr_reg_reg (cw, reg, reg);
        break;
      }

      resin_exec_ctx_thumb_load_real_register_into (ctx, reg, value->reg, gc);

      /*
       * If the target is indirect, then we need to dereference it.
       * E.g. LDR pc, [r3, #4]
       */
      if (value->offset >= 0)
      {
        resin_thumb_writer_put_ldr_reg_reg_offset (cw, reg, reg, value->offset);
      }
      else
      {
        resin_thumb_writer_put_sub_reg_reg_imm (cw, reg, reg, -value->offset);
        resin_thumb_writer_put_ldr_reg_reg (cw, reg, reg);
      }

      break;
    }
    case RESIN_TARGET_INDIRECT_PCREL_TABLE:
    {
      const ResinBranchIndirectPcrelTable * value =
          &target->value.indirect_pcrel_table;
      arm_reg offset_reg;

      resin_exec_ctx_thumb_load_real_register_into (ctx, reg, value->base, gc);

      offset_reg = (reg != ARM_REG_R0) ? ARM_REG_R0 : ARM_REG_R1;
      resin_thumb_writer_put_push_regs (cw, 1, offset_reg);

      resin_exec_ctx_thumb_load_real_register_into (ctx, offset_reg, value->index,
          gc);
      if (value->element_size == 2)
      {
        /* Transform index to offset. */
        resin_thumb_writer_put_lsl_reg_reg_imm (cw, offset_reg, offset_reg, 1);
      }

      /* Add base address. */
      resin_thumb_writer_put_add_reg_reg (cw, offset_reg, reg);

      /* Read the uint8 or uint16 at the given index. */
      if (value->element_size == 1)
        resin_thumb_writer_put_ldrb_reg_reg (cw, offset_reg, offset_reg);
      else
        resin_thumb_writer_put_ldrh_reg_reg (cw, offset_reg, offset_reg);
      /* Transform index to offset. */
      resin_thumb_writer_put_lsl_reg_reg_imm (cw, offset_reg, offset_reg, 1);

      /* Add Thumb bit. */
      resin_thumb_writer_put_add_reg_imm (cw, offset_reg, 1);

      /* Now we have an offset we can add to the PC. */
      resin_exec_ctx_thumb_load_real_register_into (ctx, reg, ARM_REG_PC, gc);
      resin_thumb_writer_put_add_reg_reg_reg (cw, reg, reg, offset_reg);

      resin_thumb_writer_put_pop_regs (cw, 1, offset_reg);

      break;
    }
    case RESIN_TARGET_INDIRECT_REG_SHIFT: /* E.g. 'LDR pc, [r1, r0, lsl #2]' */
    {
      const ResinBranchIndirectRegShift * value =
          &target->value.indirect_reg_shift;
      arm_reg index_reg;

      resin_exec_ctx_thumb_load_real_register_into (ctx, reg, value->base, gc);

      index_reg = (reg != ARM_REG_R0) ? ARM_REG_R0 : ARM_REG_R1;
      resin_thumb_writer_put_push_regs (cw, 1, index_reg);
      resin_exec_ctx_thumb_load_real_register_into (ctx, index_reg, value->index,
          gc);
      if (value->shift_value != 0)
      {
        resin_thumb_writer_put_lsl_reg_reg_imm (cw, index_reg, index_reg,
            value->shift_value);
      }
      resin_thumb_writer_put_add_reg_reg (cw, reg, index_reg);
      resin_thumb_writer_put_pop_regs (cw, 1, index_reg);

      resin_thumb_writer_put_ldr_reg_reg (cw, reg, reg);

      break;
    }
    default:
      g_assert_not_reached ();
  }
}

static void
resin_exec_ctx_arm_load_real_register_into (ResinExecCtx * ctx,
                                          arm_reg target_register,
                                          arm_reg source_register,
                                          ResinGeneratorContext * gc)
{
  ResinArmWriter * cw = gc->arm_writer;

  /*
   * For the most part, we simply need to identify the offset of the
   * source_register within the ResinCpuContext structure and load the value
   * accordingly. However, in the case of the PC, we instead load the address of
   * the current instruction in the iterator. Note that we add the fixed offset
   * of 8 since the value of PC is always interpreted in ARM32 as being 8 bytes
   * past the start of the instruction.
   */
  if (source_register >= ARM_REG_R0 && source_register <= ARM_REG_R7)
  {
    resin_arm_writer_put_ldr_reg_reg_offset (cw, target_register, ARM_REG_R10,
        G_STRUCT_OFFSET (ResinCpuContext, r) +
        ((source_register - ARM_REG_R0) * 4));
  }
  else if (source_register >= ARM_REG_R8 && source_register <= ARM_REG_R12)
  {
    resin_arm_writer_put_ldr_reg_reg_offset (cw, target_register, ARM_REG_R10,
        G_STRUCT_OFFSET (ResinCpuContext, r8) +
        ((source_register - ARM_REG_R8) * 4));
  }
  else if (source_register == ARM_REG_LR)
  {
    resin_arm_writer_put_ldr_reg_reg_offset (cw, target_register, ARM_REG_R10,
        G_STRUCT_OFFSET (ResinCpuContext, lr));
  }
  else if (source_register == ARM_REG_SP)
  {
    resin_arm_writer_put_ldr_reg_reg_offset (cw, target_register, ARM_REG_R10,
        G_STRUCT_OFFSET (ResinCpuContext, sp));
  }
  else if (source_register == ARM_REG_PC)
  {
    resin_arm_writer_put_ldr_reg_address (cw, target_register,
        RESIN_ADDRESS (gc->instruction->start + 8));
  }
  else
  {
    g_assert_not_reached ();
  }
}

static void
resin_exec_ctx_thumb_load_real_register_into (ResinExecCtx * ctx,
                                            arm_reg target_register,
                                            arm_reg source_register,
                                            ResinGeneratorContext * gc)
{
  ResinThumbWriter * cw = gc->thumb_writer;

  if (source_register >= ARM_REG_R0 && source_register <= ARM_REG_R7)
  {
    resin_thumb_writer_put_ldr_reg_reg_offset (cw, target_register, ARM_REG_R10,
        G_STRUCT_OFFSET (ResinCpuContext, r) +
        ((source_register - ARM_REG_R0) * 4));
  }
  else if (source_register >= ARM_REG_R8 && source_register <= ARM_REG_R12)
  {
    resin_thumb_writer_put_ldr_reg_reg_offset (cw, target_register, ARM_REG_R10,
        G_STRUCT_OFFSET (ResinCpuContext, r8) +
        ((source_register - ARM_REG_R8) * 4));
  }
  else if (source_register == ARM_REG_LR)
  {
    resin_thumb_writer_put_ldr_reg_reg_offset (cw, target_register, ARM_REG_R10,
        G_STRUCT_OFFSET (ResinCpuContext, lr));
  }
  else if (source_register == ARM_REG_SP)
  {
    resin_thumb_writer_put_ldr_reg_reg_offset (cw, target_register, ARM_REG_R10,
        G_STRUCT_OFFSET (ResinCpuContext, sp));
  }
  else if (source_register == ARM_REG_PC)
  {
    resin_thumb_writer_put_ldr_reg_address (cw, target_register,
        RESIN_ADDRESS (gc->instruction->start + 4));
  }
  else
  {
    g_assert_not_reached ();
  }
}

void
_resin_exec_block_write_trampoline (ResinExecBlock * block)
{
  ResinCodeStoreWriters * writers = &block->store->writers;
  gpointer trampoline = _resin_exec_block_get_trampoline (block);
  guint32 stub = GPOINTER_TO_SIZE (
      resin_exec_block_encode_instruction_pointer (block, trampoline));

  if ((block->flags & RESIN_EXEC_BLOCK_THUMB) != 0)
  {
    ResinThumbWriter * cw = &writers->thumb_writer;

    resin_thumb_writer_reset (cw, trampoline);

    resin_exec_block_write_thumb_invalidate_stub (block, cw);

#if __ARM_ARCH_ISA_THUMB >= 2
    resin_thumb_writer_put_instruction_wide (cw, 0xf8df, 0xf000);
#else
    resin_thumb_writer_put_arm_veneer_entry (cw);
    resin_thumb_writer_put_arm_instruction (cw,
        0xe51ff004); /* ldr pc, [pc, #-4] */
#endif
    resin_thumb_writer_put_bytes (cw, (guint8 *) &stub, sizeof (stub));

    resin_thumb_writer_flush (cw);
    g_assert (resin_thumb_writer_offset (cw) == RESIN_STALKER_TRAMPOLINE_SIZE);
  }
  else
  {
    ResinArmWriter * cw = &writers->arm_writer;

    resin_arm_writer_reset (cw, trampoline);

    resin_exec_block_write_arm_invalidate_stub (block, cw);

    while (resin_arm_writer_offset (cw) != RESIN_STALKER_TRAMPOLINE_SIZE - 8)
      resin_arm_writer_put_nop (cw);
    resin_arm_writer_put_instruction (cw, 0xe51ff004); /* ldr pc, [pc, #-4] */
    resin_arm_writer_put_bytes (cw, (guint8 *) &stub, sizeof (stub));

    resin_arm_writer_flush (cw);
    g_assert (resin_arm_writer_offset (cw) == RESIN_STALKER_TRAMPOLINE_SIZE);
  }
}

static void
resin_exec_block_write_thumb_invalidate_stub (ResinExecBlock * block,
                                            ResinThumbWriter * cw)
{
#ifdef RESIN_HAVE_THREAD_AGNOSTIC_CODE
  const ResinExecCtxSlot * slot = block->store->ctx_slot;

# if __ARM_ARCH_ISA_THUMB < 2
  if (slot->has_layout && (cw->cpu_features & RESIN_CPU_THUMB2) == 0)
  {
    resin_write_thumb_cell_invalidate_stub_in_arm (
        &slot->cells[RESIN_EXEC_CTX_CELL].layout, cw, RESIN_ADDRESS (
            block->code_slab->invalidators[RESIN_INVALIDATOR_THUMB]));
    resin_thumb_writer_put_bytes (cw, (guint8 *) &block, sizeof (ResinExecBlock *));
    return;
  }
# endif

  if (slot->has_layout)
  {
    resin_exec_ctx_write_thumb2_load_frame_from_cell (
        &slot->cells[RESIN_EXEC_CTX_CELL].layout, cw, ARM_REG_R3);
    resin_thumb_writer_put_instruction_wide (cw, 0xf8c3,
        0xe000 | G_STRUCT_OFFSET (ResinExecCtxFrame, spill_lr)); /* str.w lr */
    while (resin_thumb_writer_offset (cw) != RESIN_INVALIDATE_STUB_SIZE - 8)
      resin_thumb_writer_put_nop (cw);
    resin_thumb_writer_put_bl_imm (cw, RESIN_ADDRESS (
        block->code_slab->invalidators[RESIN_INVALIDATOR_THUMB]));
    resin_thumb_writer_put_bytes (cw, (guint8 *) &block, sizeof (ResinExecBlock *));
    return;
  }
#endif

  if ((cw->cpu_features & RESIN_CPU_THUMB2) == 0)
  {
    resin_exec_block_write_thumb_invalidate_stub_in_arm (block, cw);
    return;
  }

  resin_thumb_writer_put_nop (cw);
  resin_thumb_writer_put_instruction (cw, 0x4b03); /* ldr r3, [pc, #12] */
  resin_thumb_writer_put_str_reg_reg_offset (cw, ARM_REG_LR, ARM_REG_R3,
      G_STRUCT_OFFSET (ResinExecCtxFrame, spill_lr));
  resin_thumb_writer_put_bl_imm (cw, RESIN_ADDRESS (
      block->code_slab->invalidators[RESIN_INVALIDATOR_THUMB]));
  resin_thumb_writer_put_bytes (cw, (guint8 *) &block, sizeof (ResinExecBlock *));
  resin_thumb_writer_put_bytes (cw, (guint8 *) &block->store->owner->frame,
      sizeof (gpointer));
  while (resin_thumb_writer_offset (cw) != RESIN_INVALIDATE_STUB_SIZE)
    resin_thumb_writer_put_nop (cw);
}

#if __ARM_ARCH_ISA_THUMB < 2

static void
resin_write_thumb_cell_invalidate_stub_in_arm (const ResinThreadCellLayout * layout,
                                             ResinThumbWriter * cw,
                                             ResinAddress invalidator)
{
  ResinArmWriter aw;

  g_assert ((cw->pc & 3) == 0);

  resin_thumb_writer_put_instruction (cw, 0x4778); /* bx pc      */
  resin_thumb_writer_put_instruction (cw, 0x46c0); /* mov r8, r8 */

  resin_arm_writer_init (&aw, cw->code);
  aw.pc = cw->pc;
  aw.cpu_features = cw->cpu_features;
  resin_exec_ctx_write_arm_load_frame_from_cell (layout, &aw, ARM_REG_R3);
  resin_arm_writer_put_str_reg_reg_offset (&aw, ARM_REG_LR, ARM_REG_R3,
      G_STRUCT_OFFSET (ResinExecCtxFrame, spill_lr));
  while (resin_arm_writer_offset (&aw) + 4 != RESIN_INVALIDATE_STUB_SIZE - 8)
    resin_arm_writer_put_nop (&aw);
  resin_arm_writer_put_blx_imm (&aw, invalidator & ~1);
  resin_arm_writer_flush (&aw);
  resin_thumb_writer_skip (cw, resin_arm_writer_offset (&aw));
  resin_arm_writer_clear (&aw);
}

#endif

static void
resin_exec_block_write_thumb_invalidate_stub_in_arm (ResinExecBlock * block,
                                                   ResinThumbWriter * cw)
{
  ResinExecCtxFrame * frame = block->store->owner->frame;
  ResinAddress invalidator = RESIN_ADDRESS (resin_strip_thumb_bit (
      block->code_slab->invalidators[RESIN_INVALIDATOR_THUMB]));
  gssize distance;

  g_assert ((cw->pc & 3) == 0);

  resin_thumb_writer_put_instruction (cw, 0x4778); /* bx pc      */
  resin_thumb_writer_put_instruction (cw, 0x46c0); /* mov r8, r8 */

  resin_thumb_writer_put_arm_instruction (cw,
      0xe59f3008); /* ldr r3, [pc, #8] */
  resin_thumb_writer_put_arm_instruction (cw,
      0xe583e000 | G_STRUCT_OFFSET (ResinExecCtxFrame, spill_lr));
  distance = (gssize) (invalidator - (cw->pc + 8));
  resin_thumb_writer_put_arm_instruction (cw,
      0xfa000000 | (((distance >> 1) & 1) << 24) |
      ((distance >> 2) & 0xffffff));
  resin_thumb_writer_put_bytes (cw, (guint8 *) &block, sizeof (ResinExecBlock *));
  resin_thumb_writer_put_bytes (cw, (guint8 *) &frame, sizeof (gpointer));
  while (resin_thumb_writer_offset (cw) != RESIN_INVALIDATE_STUB_SIZE)
    resin_thumb_writer_put_nop (cw);
}

static void
resin_exec_block_write_arm_invalidate_stub (ResinExecBlock * block,
                                          ResinArmWriter * cw)
{
  gpointer invalidator =
      block->code_slab->invalidators[RESIN_INVALIDATOR_ARM];
#ifdef RESIN_HAVE_THREAD_AGNOSTIC_CODE
  const ResinExecCtxSlot * slot = block->store->ctx_slot;

  if (slot->has_layout)
  {
    resin_exec_ctx_write_arm_load_frame_from_cell (
        &slot->cells[RESIN_EXEC_CTX_CELL].layout, cw, ARM_REG_R3);
    resin_arm_writer_put_str_reg_reg_offset (cw, ARM_REG_LR, ARM_REG_R3,
        G_STRUCT_OFFSET (ResinExecCtxFrame, spill_lr));
    while (resin_arm_writer_offset (cw) != RESIN_INVALIDATE_STUB_SIZE - 8)
      resin_arm_writer_put_nop (cw);
    resin_arm_writer_put_bl_imm (cw, RESIN_ADDRESS (invalidator));
    resin_arm_writer_put_bytes (cw, (guint8 *) &block, sizeof (ResinExecBlock *));
    return;
  }
#endif

  resin_arm_writer_put_instruction (cw, 0xe59f3008);
  resin_arm_writer_put_instruction (cw,
      0xe583e000 | G_STRUCT_OFFSET (ResinExecCtxFrame, spill_lr));
  resin_arm_writer_put_bl_imm (cw, RESIN_ADDRESS (invalidator));
  resin_arm_writer_put_bytes (cw, (guint8 *) &block, sizeof (ResinExecBlock *));
  resin_arm_writer_put_bytes (cw, (guint8 *) &block->store->owner->frame,
      sizeof (gpointer));
  while (resin_arm_writer_offset (cw) != RESIN_INVALIDATE_STUB_SIZE)
    resin_arm_writer_put_nop (cw);
}

void
_resin_exec_block_route_entry (ResinExecBlock * block,
                             gconstpointer target,
                             ResinFieldWriteMode mode,
                             ResinCodeWriteBatch * batch)
{
  ResinCodeStore * store = block->store;
  ResinSlab * slab = &block->code_slab->slab;
  guint32 * veneer_literal = (guint32 *) block->code_start - 1;
  guint32 * patch_point = _resin_exec_block_get_patch_point (block);
  guint32 current_word = GUINT32_FROM_LE (*patch_point);
  guint32 entry_word;

  if ((block->flags & RESIN_EXEC_BLOCK_THUMB) != 0)
  {
    entry_word = (current_word & 0xffff0000) | ((target != NULL)
        ? RESIN_THUMB_ENTRY_TO_VENEER
        : resin_exec_block_compute_thumb_resting_entry (block,
            current_word & 0xffff));
  }
  else
  {
    entry_word = (target != NULL)
        ? RESIN_ARM_ENTRY_TO_VENEER
        : resin_exec_block_compute_arm_resting_entry (block, current_word);
  }

  if (target != NULL)
  {
    _resin_code_store_update_field (store, slab, veneer_literal,
        GPOINTER_TO_SIZE (resin_exec_block_encode_instruction_pointer (block,
          (gpointer) target)), mode, batch);
  }
  _resin_code_store_update_field (store, slab, patch_point,
      GUINT32_TO_LE (entry_word), mode, batch);
}

static guint32
resin_exec_block_compute_arm_fresh_entry (ResinExecBlock * block)
{
  return _resin_code_store_is_shareable (block->store)
      ? RESIN_ARM_ENTRY_HINT_NOP
      : RESIN_ARM_ENTRY_NOP;
}

static guint16
resin_exec_block_compute_thumb_fresh_entry (ResinExecBlock * block)
{
  if (!_resin_code_store_is_shareable (block->store))
    return RESIN_THUMB_ENTRY_NOP;

  return ((block->store->stalker->cpu_features & RESIN_CPU_THUMB2) != 0)
      ? RESIN_THUMB_ENTRY_HINT_NOP
      : RESIN_THUMB_ENTRY_TO_BODY;
}

static guint32
resin_exec_block_compute_arm_resting_entry (ResinExecBlock * block,
                                          guint32 current)
{
  guint32 fresh = resin_exec_block_compute_arm_fresh_entry (block);

  return (_resin_code_store_is_shareable (block->store) && current != fresh)
      ? RESIN_ARM_ENTRY_TO_BODY
      : fresh;
}

static guint16
resin_exec_block_compute_thumb_resting_entry (ResinExecBlock * block,
                                            guint16 current)
{
  guint16 fresh = resin_exec_block_compute_thumb_fresh_entry (block);

  return (_resin_code_store_is_shareable (block->store) && current != fresh)
      ? RESIN_THUMB_ENTRY_TO_BODY
      : fresh;
}

static gpointer
resin_exec_block_encode_instruction_pointer (const ResinExecBlock * block,
                                           gpointer ptr)
{
  gpointer result = ptr;

  if ((block->flags & RESIN_EXEC_BLOCK_THUMB) != 0)
    result = GSIZE_TO_POINTER (GPOINTER_TO_SIZE (result) | 1);

  return result;
}

guint32
_resin_stalker_encode_jump (ResinAddress field,
                          ResinAddress target)
{
  return (guint32) target;
}

gboolean
_resin_stalker_can_jump (ResinAddress field,
                       ResinAddress target)
{
  return TRUE;
}

gsize
_resin_exec_ctx_put_far_link_stub (ResinExecCtx * ctx,
                                 ResinCodeSlab * code_slab,
                                 gpointer code,
                                 gpointer target)
{
  ResinArmWriter * cw = &ctx->store->writers.arm_writer;

  resin_arm_writer_reset (cw, code);

  resin_arm_writer_put_ldr_reg_address (cw, ARM_REG_PC, RESIN_ADDRESS (target));
  resin_arm_writer_flush (cw);

  return resin_arm_writer_offset (cw);
}

ResinAddress
_resin_stalker_decode_code_address (ResinAddress address,
                                  ResinExecBlockFlags * mode)
{
  *mode = ((address & 1) != 0) ? RESIN_EXEC_BLOCK_THUMB : 0;

  return address & ~RESIN_ADDRESS (1);
}

ResinAddress
_resin_stalker_encode_code_address (ResinAddress address,
                                  ResinExecBlockFlags mode)
{
  return ((mode & RESIN_EXEC_BLOCK_THUMB) != 0) ? address | 1 : address;
}

void
_resin_stalker_enumerate_current_cache_spans (ResinFoundStalkerCacheSpanFunc func,
                                            gpointer user_data)
{
  _resin_code_store_enumerate_image_spans (resin_stalker_get_exec_ctx ()->store,
      func, user_data);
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
  return 0;
}

gboolean
_resin_stalker_apply_fixup_form (ResinCachedFixupForm form,
                               guint8 * field,
                               ResinAddress field_address,
                               ResinAddress target)
{
  return FALSE;
}

ResinAddress
_resin_stalker_decode_jump (guint32 value,
                          ResinAddress field)
{
  return value;
}

gboolean
_resin_exec_block_enters_through (ResinExecBlock * block,
                                gconstpointer target)
{
  const guint32 * patch_point = _resin_exec_block_get_patch_point (block);
  const guint32 * veneer_literal = (const guint32 *) block->code_start - 1;
  guint32 entry_word;

  if ((block->flags & RESIN_EXEC_BLOCK_THUMB) != 0)
  {
    entry_word = (GUINT32_FROM_LE (*patch_point) & 0xffff0000) |
        RESIN_THUMB_ENTRY_TO_VENEER;
  }
  else
  {
    entry_word = RESIN_ARM_ENTRY_TO_VENEER;
  }

  return GUINT32_FROM_LE (*patch_point) == entry_word &&
      *veneer_literal == GPOINTER_TO_SIZE (
        resin_exec_block_encode_instruction_pointer (block, (gpointer) target));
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

ResinCpuFeatures
_resin_stalker_query_code_features (ResinStalker * self)
{
  return self->cpu_features & (RESIN_CPU_VFP2 | RESIN_CPU_VFP3 | RESIN_CPU_VFPD32 |
      RESIN_CPU_THUMB2 | RESIN_ARM_CODE_ALU_WRITES_INTERWORK);
}

ResinAddress
_resin_stalker_get_recompile_impl (void)
{
  return RESIN_ADDRESS (resin_exec_ctx_recompile_and_switch_block);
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
  resin_cache_image_write_trampolines (recipe, templates);

  templates->far_link_stub_size = sizeof (resin_cache_image_far_link_stub);
  templates->late_link_stub_size = sizeof (resin_cache_image_late_link_stub);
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
  ResinMetalArray references;
  ResinArmWriter cw;
  ResinArmReference * literal;
  guint i;

  stalker = resin_internal_calloc (1, sizeof (ResinStalker));
  stalker->cpu_features = recipe->code_features;

  slot = resin_internal_calloc (1, sizeof (ResinExecCtxSlot));
  slot->n_cells = recipe->n_exec_ctx_cells;
  slot->has_layout = TRUE;
  for (i = 0; i != recipe->n_exec_ctx_cells; i++)
    slot->cells[i].layout = recipe->exec_ctx_cells[i];

  store = resin_internal_calloc (1, sizeof (ResinCodeStore));
  store->stalker = stalker;
  store->ctx_slot = slot;

  ctx = resin_internal_calloc (1, sizeof (ResinExecCtx));
  ctx->stalker = stalker;
  ctx->store = store;

  resin_metal_array_ensure_capacity (code, 2 * RESIN_CACHE_IMAGE_PAGE_SIZE);
  memset (code->data, 0, 2 * RESIN_CACHE_IMAGE_PAGE_SIZE);

  resin_metal_array_init (&references, sizeof (ResinArmReference));

  resin_arm_writer_init (&cw, code->data);
  cw.pc = 0;
  cw.cpu_features = recipe->code_features | RESIN_CPU_THUMB_INTERWORK;
  cw.call_addressing = RESIN_ARM_ADDRESSING_ABSOLUTE;
  cw.reference_log = &references;

  templates->helpers[RESIN_HELPER_THUMB_PROLOG] = resin_arm_writer_offset (&cw);
  templates->helpers[RESIN_HELPER_THUMB_EPILOG] = resin_arm_writer_offset (&cw);
  templates->helpers[RESIN_HELPER_THUMB_EPILOG_AND_RESUME] =
      resin_arm_writer_offset (&cw);
  if ((recipe->code_features & RESIN_CPU_THUMB2) == 0)
  {
    templates->helpers[RESIN_HELPER_THUMB_PROLOG] = resin_arm_writer_offset (&cw);
    resin_exec_ctx_write_thumb_prolog_helper (ctx, &cw);

    templates->helpers[RESIN_HELPER_THUMB_EPILOG] = resin_arm_writer_offset (&cw);
    resin_exec_ctx_write_thumb_epilog_helper (ctx, &cw);

    templates->helpers[RESIN_HELPER_THUMB_EPILOG_AND_RESUME] =
        resin_arm_writer_offset (&cw);
    resin_exec_ctx_write_thumb_epilog_and_resume_helper (ctx, &cw);

    resin_arm_writer_flush (&cw);
  }

  templates->helpers[RESIN_HELPER_ARM_INVALIDATOR] = resin_arm_writer_offset (&cw);
  resin_cache_image_write_invalidator (ctx, &cw);

  templates->helpers[RESIN_HELPER_THUMB_INVALIDATOR] =
      resin_arm_writer_offset (&cw);
  resin_arm_writer_put_instruction (&cw, 0x46c04778); /* bx pc; mov r8, r8 */
  resin_arm_writer_put_b_imm (&cw,
      templates->helpers[RESIN_HELPER_ARM_INVALIDATOR]);
  resin_arm_writer_flush (&cw);

  templates->helpers[RESIN_HELPER_KUSER_STUBS] = resin_arm_writer_offset (&cw);

  templates->helpers_literals = RESIN_CACHE_IMAGE_PAGE_SIZE;
  literal = resin_metal_array_append (&references);
  literal->kind = RESIN_ARM_REFERENCE_ADDRESS_LITERAL;
  literal->pc = RESIN_CACHE_IMAGE_PAGE_SIZE;
  literal->target = _resin_stalker_get_recompile_impl ();
  code->length = RESIN_CACHE_IMAGE_PAGE_SIZE + sizeof (guint32);

  resin_append_code_references (&templates->helper_references, &references, 0);

  cw.reference_log = NULL;
  resin_arm_writer_clear (&cw);
  resin_metal_array_free (&references);

  resin_internal_free (ctx);
  resin_internal_free (store);
  resin_internal_free (slot);
  resin_internal_free (stalker);
}

static void
resin_cache_image_write_invalidator (ResinExecCtx * ctx,
                                   ResinArmWriter * cw)
{
  guint32 distance;

  resin_exec_ctx_write_arm_prolog (ctx, cw, RESIN_ARM_PROLOG_ATTACHED);

  resin_exec_ctx_write_arm_load_ctx (cw, ARM_REG_R0);
  resin_arm_writer_put_instruction (cw, 0xe3ce1001); /* bic r1, lr, #1    */
  resin_arm_writer_put_instruction (cw, 0xe5912000); /* ldr r2, [r1]      */
  resin_arm_writer_put_instruction (cw, 0xe0811002); /* add r1, r1, r2    */
  distance = RESIN_CACHE_IMAGE_PAGE_SIZE - (cw->pc + 8);
  resin_arm_writer_put_instruction (cw,
      0xe28fca00 | (distance >> 12));              /* add ip, pc, #hi   */
  resin_arm_writer_put_instruction (cw, 0xe1a0e00f); /* mov lr, pc        */
  resin_arm_writer_put_instruction (cw,
      0xe59cf000 | (distance & 0xfff));            /* ldr pc, [ip, #lo] */

  resin_arm_writer_put_ldr_reg_reg_offset (cw, ARM_REG_R0, ARM_REG_R10,
      RESIN_FRAME_OFFSET_FROM_CPU_CONTEXT +
      G_STRUCT_OFFSET (ResinExecCtxFrame, spill_lr));
  resin_arm_writer_put_str_reg_reg_offset (cw, ARM_REG_R0, ARM_REG_R10,
      G_STRUCT_OFFSET (ResinCpuContext, lr));

  resin_exec_ctx_write_arm_epilog_and_resume (ctx, cw);
}

static void
resin_cache_image_write_trampolines (const ResinCacheRecipe * recipe,
                                   ResinCacheImageTemplates * templates)
{
  const ResinThreadCellLayout * layout =
      &recipe->exec_ctx_cells[RESIN_EXEC_CTX_CELL];
  ResinCacheImageStubTemplates * stubs = &templates->stubs;
  ResinArmWriter aw;
  ResinThumbWriter tw;

  resin_arm_writer_init (&aw, stubs->arm_trampoline);
  aw.pc = 0;
  aw.cpu_features = recipe->code_features;
  resin_exec_ctx_write_arm_load_frame_from_cell (layout, &aw, ARM_REG_R3);
  resin_arm_writer_put_str_reg_reg_offset (&aw, ARM_REG_LR, ARM_REG_R3,
      G_STRUCT_OFFSET (ResinExecCtxFrame, spill_lr));
  while (resin_arm_writer_offset (&aw) != RESIN_STALKER_TRAMPOLINE_SIZE - 8)
    resin_arm_writer_put_nop (&aw);
  resin_arm_writer_put_instruction (&aw, 0xe51ff004); /* ldr pc, [pc, #-4] */
  resin_arm_writer_put_instruction (&aw, 0);
  resin_arm_writer_flush (&aw);
  g_assert (resin_arm_writer_offset (&aw) == RESIN_STALKER_TRAMPOLINE_SIZE);
  resin_arm_writer_clear (&aw);

  resin_thumb_writer_init (&tw, stubs->thumb_trampoline);
  tw.pc = 0;
  tw.cpu_features = recipe->code_features;
#if __ARM_ARCH_ISA_THUMB >= 2
  stubs->thumb_stub_state = RESIN_THUMB_STUB_IN_THUMB;
  resin_exec_ctx_write_thumb2_load_frame_from_cell (layout, &tw, ARM_REG_R3);
  resin_thumb_writer_put_instruction_wide (&tw, 0xf8c3,
      0xe000 | G_STRUCT_OFFSET (ResinExecCtxFrame, spill_lr)); /* str.w lr */
#else
  if ((recipe->code_features & RESIN_CPU_THUMB2) == 0)
  {
    stubs->thumb_stub_state = RESIN_THUMB_STUB_IN_ARM;
    resin_write_thumb_cell_invalidate_stub_in_arm (layout, &tw, 0);
    resin_thumb_writer_put_instruction_wide (&tw, 0, 0);
  }
  else
  {
    stubs->thumb_stub_state = RESIN_THUMB_STUB_IN_THUMB;
    resin_exec_ctx_write_thumb2_load_frame_from_cell (layout, &tw, ARM_REG_R3);
    resin_thumb_writer_put_instruction_wide (&tw, 0xf8c3,
        0xe000 | G_STRUCT_OFFSET (ResinExecCtxFrame, spill_lr)); /* str.w lr */
  }
#endif
#if __ARM_ARCH_ISA_THUMB >= 2
  while (resin_thumb_writer_offset (&tw) != RESIN_STALKER_TRAMPOLINE_SIZE - 8)
    resin_thumb_writer_put_nop (&tw);
  resin_thumb_writer_put_instruction_wide (&tw, 0xf8df, 0xf000); /* ldr pc */
#else
  while (resin_thumb_writer_offset (&tw) != RESIN_INVALIDATE_STUB_SIZE)
    resin_thumb_writer_put_nop (&tw);
  resin_thumb_writer_put_arm_veneer_entry (&tw);
  resin_thumb_writer_put_arm_instruction (&tw,
      0xe51ff004); /* ldr pc, [pc, #-4] */
#endif
  resin_thumb_writer_put_instruction_wide (&tw, 0, 0);
  resin_thumb_writer_flush (&tw);
  g_assert (resin_thumb_writer_offset (&tw) == RESIN_STALKER_TRAMPOLINE_SIZE);
  resin_thumb_writer_clear (&tw);
}

void
_resin_cache_image_put_late_link_stub (const ResinCacheImageTemplates * self,
                                     guint8 * code,
                                     ResinAddress pc,
                                     ResinAddress cell,
                                     ResinAddress miss_target)
{
  memcpy (code, resin_cache_image_late_link_stub,
      sizeof (resin_cache_image_late_link_stub));

  resin_put_pc_relative_word (code, pc, 24, 12, cell);
  resin_put_pc_relative_word (code, pc, 56, 40, cell);
  resin_put_pc_relative_word (code, pc, 60, 56, miss_target);
}

void
_resin_cache_image_put_far_link_stub (const ResinCacheImageTemplates * self,
                                    guint8 * code,
                                    ResinAddress pc,
                                    ResinAddress literal,
                                    ResinExecBlockFlags mode)
{
  memcpy (code, resin_cache_image_far_link_stub,
      sizeof (resin_cache_image_far_link_stub));

  if ((mode & RESIN_EXEC_BLOCK_THUMB) != 0)
  {
    const guint32 orr = GUINT32_TO_LE (0xe3833001); /* orr r3, r3, #1 */

    memcpy (code + 16, &orr, sizeof (orr));
  }

  resin_put_pc_relative_word (code, pc, 24, 12, literal);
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
  const gsize call = RESIN_INVALIDATE_STUB_SIZE - 8;
  guint8 trampoline[RESIN_STALKER_TRAMPOLINE_SIZE];
  guint32 bl;

  if ((mode & RESIN_EXEC_BLOCK_THUMB) != 0 &&
      stubs->thumb_stub_state == RESIN_THUMB_STUB_IN_ARM)
  {
    memcpy (trampoline, stubs->thumb_trampoline, sizeof (trampoline));
    if (!resin_encode_arm_blx (&bl, pc + call,
        helpers + self->helpers[RESIN_HELPER_THUMB_INVALIDATOR]))
    {
      return FALSE;
    }
  }
  else if ((mode & RESIN_EXEC_BLOCK_THUMB) != 0)
  {
    memcpy (trampoline, stubs->thumb_trampoline, sizeof (trampoline));
    if (!resin_encode_thumb_bl (&bl, pc + call,
        helpers + self->helpers[RESIN_HELPER_THUMB_INVALIDATOR]))
    {
      return FALSE;
    }
  }
  else
  {
    memcpy (trampoline, stubs->arm_trampoline, sizeof (trampoline));
    if (!resin_encode_arm_bl (&bl, pc + call,
        helpers + self->helpers[RESIN_HELPER_ARM_INVALIDATOR]))
    {
      return FALSE;
    }
  }
  memcpy (trampoline + call, &bl, sizeof (bl));
  resin_put_pc_relative_word (trampoline, pc, call + 4, call + 4, literal);

  memcpy (code, trampoline, sizeof (trampoline));

  return TRUE;
}

static gboolean
resin_encode_arm_bl (guint32 * insn,
                   ResinAddress pc,
                   ResinAddress target)
{
  const gint64 distance = (gint64) target - (gint64) (pc + 8);

  if (!RESIN_IS_WITHIN_INT26_RANGE (distance))
    return FALSE;

  *insn = GUINT32_TO_LE (0xeb000000 | ((distance >> 2) & 0x00ffffff));

  return TRUE;
}

static gboolean
resin_encode_arm_blx (guint32 * insn,
                    ResinAddress pc,
                    ResinAddress target)
{
  const gint64 distance = (gint64) target - (gint64) (pc + 8);

  if (!RESIN_IS_WITHIN_INT26_RANGE (distance))
    return FALSE;

  *insn = GUINT32_TO_LE (0xfa000000 | (((distance >> 1) & 1) << 24) |
      ((distance >> 2) & 0x00ffffff));

  return TRUE;
}

static gboolean
resin_encode_thumb_bl (guint32 * insn,
                     ResinAddress pc,
                     ResinAddress target)
{
  const gint64 distance = (gint64) target - (gint64) (pc + 4);
  guint32 s, j1, j2, imm10, imm11;
  guint16 halves[2];

  if (!RESIN_IS_WITHIN_INT24_RANGE (distance / 2))
    return FALSE;

  s = (distance >> 24) & 1;
  j1 = (~(distance >> 23) ^ s) & 1;
  j2 = (~(distance >> 22) ^ s) & 1;
  imm10 = (distance >> 12) & 0x3ff;
  imm11 = (distance >> 1) & 0x7ff;

  halves[0] = GUINT16_TO_LE (0xf000 | (s << 10) | imm10);
  halves[1] = GUINT16_TO_LE (0xd000 | (j1 << 13) | (j2 << 11) | imm11);
  memcpy (insn, halves, sizeof (halves));

  return TRUE;
}

static void
resin_put_pc_relative_word (guint8 * code,
                          ResinAddress pc,
                          gsize offset,
                          gsize base,
                          ResinAddress target)
{
  const guint32 word = target - (pc + base);

  memcpy (code + offset, &word, sizeof (word));
}

static void
resin_exec_ctx_backpatch_arm_branch_to_current (ResinExecBlock * block,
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

  if (!_resin_code_store_link (ctx->store, ctx, from, code_offset,
        resin_exec_block_encode_instruction_pointer (block, target)))
  {
    return;
  }

  if (ctx->observer)
  {
    ResinBackpatch p;

    p.type = RESIN_BACKPATCH_ARM;
    p.to = resin_exec_block_encode_instruction_pointer (block,
        block->real_start);
    p.from = resin_exec_block_encode_instruction_pointer (from,
        from->real_start);
    p.from_insn = from_insn;
    p.code_offset = code_offset;
    p.opened_prolog = RESIN_PROLOG_CLOSED;

    resin_stalker_observer_notify_backpatch (ctx->observer, &p, sizeof (p));
  }
}

static void
resin_exec_ctx_backpatch_thumb_branch_to_current (ResinExecBlock * block,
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

  if (!_resin_code_store_link (ctx->store, ctx, from, code_offset,
        resin_exec_block_encode_instruction_pointer (block, target)))
  {
    return;
  }

  if (ctx->observer)
  {
    ResinBackpatch p;

    p.type = RESIN_BACKPATCH_THUMB;
    p.to = resin_exec_block_encode_instruction_pointer (block,
        block->real_start);
    p.from = resin_exec_block_encode_instruction_pointer (from,
        from->real_start);
    p.from_insn = from_insn;
    p.code_offset = code_offset;
    p.opened_prolog = RESIN_PROLOG_CLOSED;

    resin_stalker_observer_notify_backpatch (ctx->observer, &p, sizeof (p));
  }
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
resin_exec_block_virtualize_arm_branch_insn (ResinExecBlock * block,
                                           const ResinBranchTarget * target,
                                           arm_cc cc,
                                           ResinWriteback * writeback,
                                           ResinGeneratorContext * gc)
{
  ResinExecCtx * ec = gc->ctx;
  ResinArmWriter * cw = gc->arm_writer;
  gsize link_offset;

  resin_exec_block_write_arm_handle_not_taken (block, cc, gc);

  if (resin_exec_block_can_look_up_branch (block, target, writeback, gc))
  {
    resin_exec_block_write_arm_jmp_lookup (block, target, writeback, gc);
    return;
  }

  link_offset = resin_exec_block_write_arm_exit (block, gc);

  gc->arm_writer = gc->arm_slow_writer;

  resin_exec_block_arm_open_prolog (block, gc);

  resin_exec_block_write_arm_handle_excluded (block, target, FALSE, gc);
  resin_exec_block_write_arm_handle_kuser_helper (block, target, gc);
  resin_exec_block_write_arm_call_switch_block (block, target,
      resin_select_entry_gate (target, RESIN_ENTRYGATE (jmp_imm),
      RESIN_ENTRYGATE (jmp_reg)), gc);
  resin_exec_block_write_arm_pop_stack_frame (block, target, gc);

  if (ec->stalker->trust_threshold >= 0 &&
      target->type == RESIN_TARGET_DIRECT_ADDRESS)
  {
    resin_exec_block_write_arm_backpatch_call (block, link_offset,
        target->value.direct_address.address, gc);
  }

  resin_exec_block_write_arm_handle_writeback (block, writeback, gc);

  resin_exec_block_arm_close_prolog_and_resume (block, gc);

  gc->arm_writer = cw;
}

static void
resin_exec_block_virtualize_thumb_branch_insn (ResinExecBlock * block,
                                             const ResinBranchTarget * target,
                                             arm_cc cc,
                                             arm_reg cc_reg,
                                             ResinWriteback * writeback,
                                             ResinGeneratorContext * gc)
{
  ResinExecCtx * ec = gc->ctx;
  ResinThumbWriter * cw = gc->thumb_writer;
  gsize link_offset;

  if (cc == ARM_CC_AL && cc_reg == ARM_REG_INVALID &&
      resin_exec_block_can_look_up_branch (block, target, writeback, gc))
  {
    resin_exec_block_write_thumb_jmp_lookup (block, target, writeback, gc);
    resin_thumb_relocator_skip_one (gc->thumb_relocator);
    return;
  }

  resin_exec_block_write_thumb_handle_not_taken (block, cc, cc_reg, gc);

  link_offset = resin_exec_block_write_thumb_exit (block, gc);

  gc->thumb_writer = gc->thumb_slow_writer;

  resin_exec_block_thumb_open_prolog (block, gc);

  resin_exec_block_write_thumb_handle_excluded (block, target, FALSE, gc);
  resin_exec_block_write_thumb_handle_kuser_helper (block, target, gc);

  resin_exec_block_write_thumb_call_switch_block (block, target,
      resin_select_entry_gate (target, RESIN_ENTRYGATE (jmp_imm),
      RESIN_ENTRYGATE (jmp_reg)), gc);
  resin_exec_block_write_thumb_pop_stack_frame (block, target, gc);

  if (ec->stalker->trust_threshold >= 0 &&
      target->type == RESIN_TARGET_DIRECT_ADDRESS)
  {
    resin_exec_block_write_thumb_backpatch_call (block, link_offset,
        target->value.direct_address.address, gc);
  }

  resin_exec_block_write_thumb_handle_writeback (block, writeback, gc);

  resin_exec_block_thumb_close_prolog_and_resume (block, gc);

  gc->thumb_writer = cw;

  /*
   * We MUST do this last to account for IT blocks.
   * resin_thumb_relocator_skip_one() will complete the IT branch, so if we do
   * this early (like on ARM), then the end branch will be relocated into the
   * middle of the relocated branch.
   */
  resin_thumb_relocator_skip_one (gc->thumb_relocator);
}

static gboolean
resin_exec_block_can_look_up_branch (ResinExecBlock * block,
                                   const ResinBranchTarget * target,
                                   const ResinWriteback * writeback,
                                   ResinGeneratorContext * gc)
{
  gboolean thumb, thumb1;

  if (gc->ctx->stalker->trust_threshold < 0)
    return FALSE;

  if (writeback->target == ARM_REG_SP || resin_is_scratch_reg (writeback->target))
    return FALSE;

  thumb = (block->flags & RESIN_EXEC_BLOCK_THUMB) != 0;
  thumb1 = thumb && (gc->thumb_writer->cpu_features & RESIN_CPU_THUMB2) == 0;

  switch (target->type)
  {
    case RESIN_TARGET_DIRECT_REG_OFFSET:
    {
      const ResinBranchDirectRegOffset * value = &target->value.direct_reg_offset;

      if (value->reg == ARM_REG_PC)
        return FALSE;

      return value->offset == 0 ||
          (!thumb && ABS (value->offset) <= G_MAXUINT8);
    }
    case RESIN_TARGET_DIRECT_REG_SHIFT:
    {
      const ResinBranchDirectRegShift * value = &target->value.direct_reg_shift;

      if (value->subtracted || value->index == ARM_REG_PC)
        return FALSE;

      if (thumb)
        return value->base == ARM_REG_PC && value->shifter == ARM_SFT_INVALID;

      return TRUE;
    }
    case RESIN_TARGET_INDIRECT_REG_OFFSET:
      return !thumb1;
    case RESIN_TARGET_INDIRECT_REG_SHIFT:
    {
      const ResinBranchIndirectRegShift * value =
          &target->value.indirect_reg_shift;

      if (thumb1 || value->subtracted || value->index == ARM_REG_PC)
        return FALSE;

      if (thumb)
        return value->base != ARM_REG_PC;

      return value->shifter <= ARM_SFT_ROR;
    }
    case RESIN_TARGET_INDIRECT_PCREL_TABLE:
      return !thumb1 &&
          target->value.indirect_pcrel_table.index != ARM_REG_PC;
    default:
      return FALSE;
  }
}

static void
resin_exec_block_write_arm_jmp_lookup (ResinExecBlock * block,
                                     const ResinBranchTarget * target,
                                     const ResinWriteback * writeback,
                                     ResinGeneratorContext * gc)
{
  ResinExecCtx * ec = gc->ctx;
  ResinArmWriter * cw = gc->arm_writer;
  ResinBranchTarget slow_target;

  resin_exec_block_write_arm_jmp_events (block, target, gc);

  resin_exec_block_write_arm_branch_key (target,
      RESIN_ADDRESS (gc->instruction->start) + 8,
      resin_exec_block_branch_key_form (block, target, gc), cw);
  resin_exec_block_write_arm_writeback (writeback, cw);
  resin_exec_ctx_write_arm_load_frame (ec, cw, ARM_REG_R11);
  resin_exec_block_write_arm_ic_lookup (block, RESIN_IC_FALLBACK_JUMP_TARGETS,
      cw);
  resin_exec_block_write_arm_ic_miss (cw);
  resin_exec_block_write_arm_link_site (block, gc);

  gc->arm_writer = gc->arm_slow_writer;
  gc->arm_relocator->output = gc->arm_slow_writer;

  resin_branch_target_skip_writeback (target, writeback, &slow_target);

  resin_exec_block_arm_open_prolog (block, gc);

  resin_exec_block_write_arm_handle_excluded (block, &slow_target, FALSE, gc);
  resin_exec_block_write_arm_handle_kuser_helper (block, &slow_target, gc);
  resin_exec_block_write_arm_call_switch_block (block, &slow_target,
      RESIN_ENTRYGATE (jmp_reg), gc);
  resin_exec_block_write_arm_backpatch_inline_cache (block,
      RESIN_IC_FALLBACK_JUMP_TARGETS, gc);

  resin_exec_block_arm_close_prolog_and_resume (block, gc);

  gc->arm_writer = cw;
  gc->arm_relocator->output = cw;
}

static void
resin_exec_block_write_thumb_jmp_lookup (ResinExecBlock * block,
                                       const ResinBranchTarget * target,
                                       const ResinWriteback * writeback,
                                       ResinGeneratorContext * gc)
{
  ResinExecCtx * ec = gc->ctx;
  ResinThumbWriter * cw = gc->thumb_writer;
  const ResinAddress pc = RESIN_ADDRESS (gc->instruction->start) + 4;
  ResinLookupKeyForm key_form;
  ResinBranchTarget slow_target;

  resin_exec_block_write_thumb_jmp_events (block, target, gc);

  key_form = resin_exec_block_branch_key_form (block, target, gc);

  if ((cw->cpu_features & RESIN_CPU_THUMB2) != 0)
  {
    resin_exec_block_write_thumb_branch_key (target, pc, key_form, cw);
    resin_exec_block_write_thumb_writeback (writeback, cw);
    resin_exec_ctx_write_thumb_load_frame (ec, cw, ARM_REG_R11);
    resin_exec_block_write_thumb_ic_lookup (block,
        RESIN_IC_FALLBACK_JUMP_TARGETS, cw);
    resin_exec_block_write_thumb_ic_miss (cw);
    resin_exec_block_write_thumb_link_site (block, gc);
  }
  else
  {
    ResinArmWriter aw;

    resin_exec_block_begin_thumb1_lookup (cw, &aw);
    resin_exec_block_write_arm_branch_key (target, pc, key_form, &aw);
    resin_exec_block_write_arm_writeback (writeback, &aw);
    resin_exec_ctx_write_arm_load_frame (ec, &aw, ARM_REG_R11);
    resin_exec_block_write_arm_ic_lookup (block, RESIN_IC_FALLBACK_JUMP_TARGETS,
        &aw);
    resin_exec_block_write_arm_ic_miss (&aw);
    resin_exec_block_end_thumb1_lookup (&aw, gc);
  }

  gc->thumb_writer = gc->thumb_slow_writer;
  gc->thumb_relocator->output = gc->thumb_slow_writer;

  resin_branch_target_skip_writeback (target, writeback, &slow_target);

  resin_exec_block_thumb_open_prolog (block, gc);

  resin_exec_block_write_thumb_handle_excluded (block, &slow_target, FALSE, gc);
  resin_exec_block_write_thumb_handle_kuser_helper (block, &slow_target, gc);
  resin_exec_block_write_thumb_call_switch_block (block, &slow_target,
      RESIN_ENTRYGATE (jmp_reg), gc);
  resin_exec_block_write_thumb_backpatch_inline_cache (block,
      RESIN_IC_FALLBACK_JUMP_TARGETS, gc);

  resin_exec_block_thumb_close_prolog_and_resume (block, gc);

  gc->thumb_writer = cw;
  gc->thumb_relocator->output = cw;
}

static void
resin_branch_target_skip_writeback (const ResinBranchTarget * target,
                                  const ResinWriteback * writeback,
                                  ResinBranchTarget * skipped)
{
  *skipped = *target;

  if (writeback->target != ARM_REG_INVALID)
    skipped->value.indirect_reg_offset.offset -= writeback->offset;
}

static void
resin_exec_block_write_arm_jmp_events (ResinExecBlock * block,
                                     const ResinBranchTarget * target,
                                     ResinGeneratorContext * gc)
{
  ResinExecCtx * ec = gc->ctx;
  gboolean emits_exec_event;

  emits_exec_event = (ec->sink_mask & RESIN_EXEC) != 0 &&
      (block->flags & RESIN_EXEC_BLOCK_USES_EXCLUSIVE_ACCESS) == 0;

  if (!emits_exec_event && !resin_exec_ctx_tracks_depth (ec))
  {
    resin_generator_context_release_borrowed_regs (block, gc);
    return;
  }

  resin_exec_block_arm_open_prolog (block, gc);

  if (emits_exec_event)
    resin_exec_block_write_arm_exec_event_code (block, gc);

  resin_exec_block_write_arm_pop_stack_frame (block, target, gc);

  resin_exec_block_arm_close_prolog (block, gc);
}

static void
resin_exec_block_write_thumb_jmp_events (ResinExecBlock * block,
                                       const ResinBranchTarget * target,
                                       ResinGeneratorContext * gc)
{
  ResinExecCtx * ec = gc->ctx;
  gboolean emits_exec_event;

  emits_exec_event = (ec->sink_mask & RESIN_EXEC) != 0 &&
      (block->flags & RESIN_EXEC_BLOCK_USES_EXCLUSIVE_ACCESS) == 0;

  if (!emits_exec_event && !resin_exec_ctx_tracks_depth (ec))
  {
    resin_generator_context_release_borrowed_regs (block, gc);
    return;
  }

  resin_exec_block_thumb_open_prolog (block, gc);

  if (emits_exec_event)
    resin_exec_block_write_thumb_exec_event_code (block, gc);

  resin_exec_block_write_thumb_pop_stack_frame (block, target, gc);

  resin_exec_block_thumb_close_prolog (block, gc);
}

static ResinLookupKeyForm
resin_exec_block_branch_key_form (ResinExecBlock * block,
                                const ResinBranchTarget * target,
                                ResinGeneratorContext * gc)
{
  if (target->type == RESIN_TARGET_INDIRECT_PCREL_TABLE)
    return RESIN_LOOKUP_KEY_THUMB;

  if (!resin_branch_target_is_alu_write (target))
    return RESIN_LOOKUP_KEY_AS_IS;

  if ((block->flags & RESIN_EXEC_BLOCK_THUMB) != 0)
    return RESIN_LOOKUP_KEY_THUMB;

  return ((gc->ctx->stalker->cpu_features &
      RESIN_ARM_CODE_ALU_WRITES_INTERWORK) != 0)
      ? RESIN_LOOKUP_KEY_AS_IS
      : RESIN_LOOKUP_KEY_WORD_ALIGNED;
}

static void
resin_exec_block_write_arm_branch_key (const ResinBranchTarget * target,
                                     ResinAddress pc,
                                     ResinLookupKeyForm key_form,
                                     ResinArmWriter * cw)
{
  switch (target->type)
  {
    case RESIN_TARGET_DIRECT_REG_OFFSET:
    {
      const ResinBranchDirectRegOffset * value = &target->value.direct_reg_offset;

      if (value->offset == 0)
      {
        resin_exec_block_write_arm_lookup_key (target, key_form, cw);
        return;
      }

      if (value->offset > 0)
      {
        resin_arm_writer_put_add_reg_reg_imm (cw, ARM_REG_R9, value->reg,
            value->offset);
      }
      else
      {
        resin_arm_writer_put_sub_reg_reg_imm (cw, ARM_REG_R9, value->reg,
            -value->offset);
      }

      break;
    }
    case RESIN_TARGET_DIRECT_REG_SHIFT:
    {
      const ResinBranchDirectRegShift * value = &target->value.direct_reg_shift;

      resin_arm_writer_put_add_reg_reg_reg_shift (cw, ARM_REG_R9,
          resin_exec_block_write_arm_branch_base (value->base, value->index, pc,
              cw),
          value->index, value->shifter, value->shift_value);

      break;
    }
    case RESIN_TARGET_INDIRECT_REG_OFFSET:
    {
      const ResinBranchIndirectRegOffset * value =
          &target->value.indirect_reg_offset;

      if (value->reg == ARM_REG_PC)
      {
        resin_arm_writer_put_ldr_reg_address (cw, ARM_REG_R9,
            pc + value->offset);
        resin_arm_writer_put_ldr_reg_reg (cw, ARM_REG_R9, ARM_REG_R9);
      }
      else
      {
        resin_arm_writer_put_ldr_reg_reg_offset (cw, ARM_REG_R9, value->reg,
            value->offset);
      }

      break;
    }
    case RESIN_TARGET_INDIRECT_REG_SHIFT:
    {
      const ResinBranchIndirectRegShift * value =
          &target->value.indirect_reg_shift;

      resin_arm_writer_put_add_reg_reg_reg_shift (cw, ARM_REG_R9,
          resin_exec_block_write_arm_branch_base (value->base, value->index, pc,
              cw),
          value->index, value->shifter, value->shift_value);
      resin_arm_writer_put_ldr_reg_reg (cw, ARM_REG_R9, ARM_REG_R9);

      break;
    }
    default:
      g_assert_not_reached ();
  }

  switch (key_form)
  {
    case RESIN_LOOKUP_KEY_AS_IS:
      break;
    case RESIN_LOOKUP_KEY_WORD_ALIGNED:
      resin_arm_writer_put_instruction (cw, 0xe3c99003); /* bic r9, r9, #3 */
      break;
    case RESIN_LOOKUP_KEY_THUMB:
      resin_arm_writer_put_instruction (cw, 0xe3899001); /* orr r9, r9, #1 */
      break;
  }
}

static arm_reg
resin_exec_block_write_arm_branch_base (arm_reg base,
                                      arm_reg index,
                                      ResinAddress pc,
                                      ResinArmWriter * cw)
{
  arm_reg temp;

  if (base != ARM_REG_PC)
    return base;

  temp = (index != ARM_REG_R9) ? ARM_REG_R9 : ARM_REG_R6;
  resin_arm_writer_put_ldr_reg_address (cw, temp, pc);

  return temp;
}

static void
resin_exec_block_write_thumb_branch_key (const ResinBranchTarget * target,
                                       ResinAddress pc,
                                       ResinLookupKeyForm key_form,
                                       ResinThumbWriter * cw)
{
  switch (target->type)
  {
    case RESIN_TARGET_DIRECT_REG_OFFSET:
      resin_exec_block_write_thumb_lookup_key (target, key_form, cw);
      return;
    case RESIN_TARGET_DIRECT_REG_SHIFT:
    {
      const ResinBranchDirectRegShift * value = &target->value.direct_reg_shift;

      resin_exec_block_write_thumb_add_into_key (
          resin_exec_block_write_thumb_pc_into_temp (value->index, pc, cw),
          value->index, 0, cw);

      break;
    }
    case RESIN_TARGET_INDIRECT_REG_OFFSET:
    {
      const ResinBranchIndirectRegOffset * value =
          &target->value.indirect_reg_offset;
      ResinArmRegInfo rn;

      if (value->reg == ARM_REG_PC)
      {
        resin_thumb_writer_put_ldr_reg_address (cw, ARM_REG_R9,
            (pc & ~((ResinAddress) 3)) + value->offset);
        resin_thumb_writer_put_instruction_wide (cw,
            0xf8d9, 0x9000); /* ldr r9, [r9] */
        break;
      }

      resin_arm_reg_describe (value->reg, &rn);
      if (value->offset >= 0)
      {
        resin_thumb_writer_put_instruction_wide (cw, 0xf8d0 | rn.index,
            0x9000 | value->offset); /* ldr r9, [rN, #offset] */
      }
      else
      {
        resin_thumb_writer_put_instruction_wide (cw, 0xf850 | rn.index,
            0x9c00 | -value->offset); /* ldr r9, [rN, #-offset] */
      }

      break;
    }
    case RESIN_TARGET_INDIRECT_REG_SHIFT:
    {
      const ResinBranchIndirectRegShift * value =
          &target->value.indirect_reg_shift;

      resin_exec_block_write_thumb_add_into_key (value->base, value->index,
          value->shift_value, cw);
      resin_thumb_writer_put_instruction_wide (cw,
          0xf8d9, 0x9000); /* ldr r9, [r9] */

      break;
    }
    case RESIN_TARGET_INDIRECT_PCREL_TABLE:
    {
      const ResinBranchIndirectPcrelTable * value =
          &target->value.indirect_pcrel_table;
      arm_reg base;
      ResinArmRegInfo rn, rm;

      base = (value->base == ARM_REG_PC)
          ? resin_exec_block_write_thumb_pc_into_temp (value->index, pc, cw)
          : value->base;

      resin_arm_reg_describe (base, &rn);
      resin_arm_reg_describe (value->index, &rm);
      if (value->element_size == sizeof (guint8))
      {
        resin_thumb_writer_put_instruction_wide (cw, 0xf810 | rn.index,
            0x9000 | rm.index); /* ldrb r9, [rN, rM] */
      }
      else
      {
        resin_thumb_writer_put_instruction_wide (cw, 0xf830 | rn.index,
            0x9010 | rm.index); /* ldrh r9, [rN, rM, lsl #1] */
      }

      if (value->base != ARM_REG_PC)
      {
        base = resin_exec_block_write_thumb_pc_into_temp (ARM_REG_INVALID, pc,
            cw);
      }

      resin_exec_block_write_thumb_add_into_key (base, ARM_REG_R9, 1, cw);

      break;
    }
    default:
      g_assert_not_reached ();
  }

  if (key_form == RESIN_LOOKUP_KEY_THUMB)
  {
    resin_thumb_writer_put_instruction_wide (cw,
        0xf049, 0x0901); /* orr r9, r9, #1 */
  }
}

static arm_reg
resin_exec_block_write_thumb_pc_into_temp (arm_reg index,
                                         ResinAddress pc,
                                         ResinThumbWriter * cw)
{
  arm_reg temp;

  temp = (index != ARM_REG_R3) ? ARM_REG_R3 : ARM_REG_R6;
  resin_thumb_writer_put_ldr_reg_address (cw, temp, pc);

  return temp;
}

static void
resin_exec_block_write_thumb_add_into_key (arm_reg base,
                                         arm_reg index,
                                         guint shift,
                                         ResinThumbWriter * cw)
{
  ResinArmRegInfo rn, rm;

  resin_arm_reg_describe (base, &rn);
  resin_arm_reg_describe (index, &rm);

  resin_thumb_writer_put_instruction_wide (cw, 0xeb00 | rn.index,
      ((shift >> 2) << 12) | 0x0900 | ((shift & 3) << 6) |
      rm.index); /* add r9, rN, rM, lsl #shift */
}

static void
resin_exec_block_write_arm_writeback (const ResinWriteback * writeback,
                                    ResinArmWriter * cw)
{
  if (writeback->target == ARM_REG_INVALID)
    return;

  if (writeback->offset >= 0)
    resin_arm_writer_put_add_reg_u32 (cw, writeback->target, writeback->offset);
  else
    resin_arm_writer_put_sub_reg_u32 (cw, writeback->target, -writeback->offset);
}

static void
resin_exec_block_write_thumb_writeback (const ResinWriteback * writeback,
                                      ResinThumbWriter * cw)
{
  ResinArmRegInfo rn;
  guint imm;

  if (writeback->target == ARM_REG_INVALID)
    return;

  resin_arm_reg_describe (writeback->target, &rn);
  imm = ABS (writeback->offset);

  resin_thumb_writer_put_instruction_wide (cw,
      ((writeback->offset >= 0) ? 0xf200 : 0xf2a0) | ((imm >> 11) << 10) |
          rn.index,
      (((imm >> 8) & 7) << 12) | (rn.index << 8) | (imm & 0xff));
}

static void
resin_exec_block_virtualize_arm_call_insn (ResinExecBlock * block,
                                         const ResinBranchTarget * target,
                                         arm_cc cc,
                                         ResinGeneratorContext * gc)
{
  ResinExecCtx * ec = gc->ctx;
  gpointer ret_real_address = gc->instruction->end;

  resin_exec_block_write_arm_handle_not_taken (block, cc, gc);

  if (resin_exec_block_can_link_call (block, target, gc))
  {
    resin_exec_block_write_arm_linked_call (block, target, ret_real_address, gc);
    return;
  }

  if (resin_exec_block_can_look_up_call (block, target, gc))
  {
    resin_exec_block_write_arm_call_lookup (block, target, ret_real_address, gc);
    return;
  }

  resin_exec_block_arm_open_prolog (block, gc);

  if ((ec->sink_mask & RESIN_EXEC) != 0)
    resin_exec_block_write_arm_exec_event_code (block, gc);

  if ((ec->sink_mask & RESIN_CALL) != 0)
    resin_exec_block_write_arm_call_event_code (block, target, gc);

  resin_exec_block_write_arm_handle_excluded (block, target, TRUE, gc);
  resin_exec_block_write_arm_push_stack_frame (block, ret_real_address, gc);
  resin_exec_block_write_arm_call_switch_block (block, target,
      resin_select_entry_gate (target, RESIN_ENTRYGATE (call_imm),
      RESIN_ENTRYGATE (call_reg)), gc);

  resin_arm_writer_put_ldr_reg_address (gc->arm_writer, ARM_REG_R0,
      RESIN_ADDRESS (ret_real_address));
  resin_generator_context_put_store_real_register (gc, ARM_REG_LR, ARM_REG_R0);

  resin_exec_block_arm_close_prolog_and_resume (block, gc);
}

static void
resin_exec_block_virtualize_thumb_call_insn (ResinExecBlock * block,
                                           const ResinBranchTarget * target,
                                           ResinGeneratorContext * gc)
{
  ResinExecCtx * ec = gc->ctx;
  gpointer ret_real_address = gc->instruction->end + 1;

  if (resin_exec_block_can_link_call (block, target, gc))
  {
    resin_exec_block_write_thumb_linked_call (block, target, ret_real_address,
        gc);
    resin_thumb_relocator_skip_one (gc->thumb_relocator);
    return;
  }

  if (gc->instruction->ci->detail->arm.cc == ARM_CC_AL &&
      resin_exec_block_can_look_up_call (block, target, gc))
  {
    resin_exec_block_write_thumb_call_lookup (block, target, ret_real_address,
        gc);
    resin_thumb_relocator_skip_one (gc->thumb_relocator);
    return;
  }

  resin_exec_block_thumb_open_prolog (block, gc);

  if ((ec->sink_mask & RESIN_EXEC) != 0)
    resin_exec_block_write_thumb_exec_event_code (block, gc);

  if ((ec->sink_mask & RESIN_CALL) != 0)
    resin_exec_block_write_thumb_call_event_code (block, target, gc);

  resin_exec_block_write_thumb_handle_excluded (block, target, TRUE, gc);
  resin_exec_block_write_thumb_push_stack_frame (block, ret_real_address, gc);
  resin_exec_block_write_thumb_call_switch_block (block, target,
      resin_select_entry_gate (target, RESIN_ENTRYGATE (call_imm),
      RESIN_ENTRYGATE (call_reg)), gc);

  resin_thumb_writer_put_ldr_reg_address (gc->thumb_writer, ARM_REG_R0,
      RESIN_ADDRESS (ret_real_address));
  resin_generator_context_put_store_real_register (gc, ARM_REG_LR, ARM_REG_R0);

  resin_exec_block_thumb_close_prolog_and_resume (block, gc);

  /*
   * We MUST do this last to account for IT blocks.
   * resin_thumb_relocator_skip_one() will complete the IT branch, so if we do
   * this early (like on ARM), then the end branch will be relocated into the
   * middle of the relocated branch.
   */
  resin_thumb_relocator_skip_one (gc->thumb_relocator);
}

static void
resin_exec_block_write_arm_linked_call (ResinExecBlock * block,
                                      const ResinBranchTarget * target,
                                      gpointer ret_real_address,
                                      ResinGeneratorContext * gc)
{
  ResinExecCtx * ec = gc->ctx;
  ResinArmWriter * cw = gc->arm_writer;
  gsize link_offset;

  if ((ec->sink_mask & (RESIN_EXEC | RESIN_CALL | RESIN_RET)) != 0)
  {
    resin_exec_block_arm_open_prolog (block, gc);

    if ((ec->sink_mask & RESIN_EXEC) != 0)
      resin_exec_block_write_arm_exec_event_code (block, gc);

    if ((ec->sink_mask & RESIN_CALL) != 0)
      resin_exec_block_write_arm_call_event_code (block, target, gc);

    resin_exec_block_write_arm_push_stack_frame (block, ret_real_address, gc);

    resin_exec_block_arm_close_prolog (block, gc);
  }
  else
  {
    resin_generator_context_release_borrowed_regs (block, gc);
  }

  link_offset = resin_exec_block_write_arm_call_link_site (block,
      ret_real_address, gc);

  gc->arm_writer = gc->arm_slow_writer;

  resin_exec_block_arm_open_prolog (block, gc);

  resin_exec_block_write_arm_call_switch_block (block, target,
      RESIN_ENTRYGATE (call_imm), gc);
  resin_exec_block_write_arm_backpatch_call (block, link_offset,
      target->value.direct_address.address, gc);

  resin_exec_block_arm_close_prolog_and_resume (block, gc);

  gc->arm_writer = cw;
}

static void
resin_exec_block_write_thumb_linked_call (ResinExecBlock * block,
                                        const ResinBranchTarget * target,
                                        gpointer ret_real_address,
                                        ResinGeneratorContext * gc)
{
  ResinExecCtx * ec = gc->ctx;
  ResinThumbWriter * cw = gc->thumb_writer;
  gsize link_offset;

  if ((ec->sink_mask & (RESIN_EXEC | RESIN_CALL | RESIN_RET)) != 0)
  {
    resin_exec_block_thumb_open_prolog (block, gc);

    if ((ec->sink_mask & RESIN_EXEC) != 0)
      resin_exec_block_write_thumb_exec_event_code (block, gc);

    if ((ec->sink_mask & RESIN_CALL) != 0)
      resin_exec_block_write_thumb_call_event_code (block, target, gc);

    resin_exec_block_write_thumb_push_stack_frame (block, ret_real_address, gc);

    resin_exec_block_thumb_close_prolog (block, gc);
  }
  else
  {
    resin_generator_context_release_borrowed_regs (block, gc);
  }

  link_offset = resin_exec_block_write_thumb_call_link_site (block,
      ret_real_address, gc);

  gc->thumb_writer = gc->thumb_slow_writer;

  resin_exec_block_thumb_open_prolog (block, gc);

  resin_exec_block_write_thumb_call_switch_block (block, target,
      RESIN_ENTRYGATE (call_imm), gc);
  resin_exec_block_write_thumb_backpatch_call (block, link_offset,
      target->value.direct_address.address, gc);

  resin_exec_block_thumb_close_prolog_and_resume (block, gc);

  gc->thumb_writer = cw;
}

static gboolean
resin_exec_block_can_link_call (ResinExecBlock * block,
                              const ResinBranchTarget * target,
                              ResinGeneratorContext * gc)
{
  if (gc->ctx->stalker->trust_threshold < 0)
    return FALSE;

  if (target->type != RESIN_TARGET_DIRECT_ADDRESS)
    return FALSE;

  return !resin_exec_block_excludes_call (block,
      target->value.direct_address.address, gc);
}

static gboolean
resin_exec_block_excludes_call (ResinExecBlock * block,
                              gconstpointer address,
                              ResinGeneratorContext * gc)
{
  gboolean excluded;

  excluded = resin_is_kuser_helper (address) ||
      _resin_code_store_is_excluding_call (block->store, address);
  if (gc->activation_target == NULL)
    return excluded;

  if (excluded)
    block->flags |= RESIN_EXEC_BLOCK_FOLLOWS_EXCLUDED_CALL;

  return FALSE;
}

static gboolean
resin_exec_block_can_look_up_call (ResinExecBlock * block,
                                 const ResinBranchTarget * target,
                                 ResinGeneratorContext * gc)
{
  const ResinBranchDirectRegOffset * value = &target->value.direct_reg_offset;

  if (gc->ctx->stalker->trust_threshold < 0)
    return FALSE;

  if (target->type != RESIN_TARGET_DIRECT_REG_OFFSET)
    return FALSE;

  return value->reg != ARM_REG_PC && value->reg != ARM_REG_LR;
}

static void
resin_exec_block_write_arm_call_lookup (ResinExecBlock * block,
                                      const ResinBranchTarget * target,
                                      gpointer ret_real_address,
                                      ResinGeneratorContext * gc)
{
  ResinExecCtx * ec = gc->ctx;
  ResinArmWriter * cw = gc->arm_writer;

  resin_exec_block_write_arm_call_events (block, target, ret_real_address, gc);

  resin_exec_block_write_arm_lookup_key (target, RESIN_LOOKUP_KEY_AS_IS, cw);
  resin_arm_writer_put_ldr_reg_address (cw, ARM_REG_LR,
      RESIN_ADDRESS (ret_real_address));
  resin_exec_ctx_write_arm_load_frame (ec, cw, ARM_REG_R11);
  resin_exec_block_write_arm_ic_lookup (block, RESIN_IC_FALLBACK_CALL_TARGETS,
      cw);
  resin_exec_block_write_arm_ic_miss (cw);
  resin_exec_block_write_arm_link_site (block, gc);

  gc->arm_writer = gc->arm_slow_writer;

  resin_exec_block_arm_open_prolog (block, gc);

  resin_exec_block_write_arm_drop_stack_frame (block, ret_real_address, gc);
  resin_exec_block_write_arm_divert_excluded_call (block, target, cw, gc);
  resin_exec_block_write_arm_push_stack_frame (block, ret_real_address, gc);
  resin_exec_block_write_arm_call_switch_block (block, target,
      RESIN_ENTRYGATE (call_reg), gc);
  resin_exec_block_write_arm_backpatch_inline_cache (block,
      RESIN_IC_FALLBACK_CALL_TARGETS, gc);

  resin_exec_block_arm_close_prolog_and_resume (block, gc);

  gc->arm_writer = cw;
}

static void
resin_exec_block_write_thumb_call_lookup (ResinExecBlock * block,
                                        const ResinBranchTarget * target,
                                        gpointer ret_real_address,
                                        ResinGeneratorContext * gc)
{
  ResinExecCtx * ec = gc->ctx;
  ResinThumbWriter * cw = gc->thumb_writer;

  resin_exec_block_write_thumb_call_events (block, target, ret_real_address,
      gc);

  if ((cw->cpu_features & RESIN_CPU_THUMB2) != 0)
  {
    resin_exec_block_write_thumb_lookup_key (target, RESIN_LOOKUP_KEY_AS_IS, cw);
    resin_thumb_writer_put_ldr_reg_address (cw, ARM_REG_LR,
        RESIN_ADDRESS (ret_real_address));
    resin_exec_ctx_write_thumb_load_frame (ec, cw, ARM_REG_R11);
    resin_exec_block_write_thumb_ic_lookup (block,
        RESIN_IC_FALLBACK_CALL_TARGETS, cw);
    resin_exec_block_write_thumb_ic_miss (cw);
    resin_exec_block_write_thumb_link_site (block, gc);
  }
  else
  {
    ResinArmWriter aw;

    resin_exec_block_begin_thumb1_lookup (cw, &aw);
    resin_exec_block_write_arm_lookup_key (target, RESIN_LOOKUP_KEY_AS_IS, &aw);
    resin_arm_writer_put_ldr_reg_address (&aw, ARM_REG_LR,
        RESIN_ADDRESS (ret_real_address));
    resin_exec_ctx_write_arm_load_frame (ec, &aw, ARM_REG_R11);
    resin_exec_block_write_arm_ic_lookup (block, RESIN_IC_FALLBACK_CALL_TARGETS,
        &aw);
    resin_exec_block_write_arm_ic_miss (&aw);
    resin_exec_block_end_thumb1_lookup (&aw, gc);
  }

  gc->thumb_writer = gc->thumb_slow_writer;

  resin_exec_block_thumb_open_prolog (block, gc);

  resin_exec_block_write_thumb_drop_stack_frame (block, ret_real_address, gc);
  resin_exec_block_write_thumb_divert_excluded_call (block, target, cw, gc);
  resin_exec_block_write_thumb_push_stack_frame (block, ret_real_address, gc);
  resin_exec_block_write_thumb_call_switch_block (block, target,
      RESIN_ENTRYGATE (call_reg), gc);
  resin_exec_block_write_thumb_backpatch_inline_cache (block,
      RESIN_IC_FALLBACK_CALL_TARGETS, gc);

  resin_exec_block_thumb_close_prolog_and_resume (block, gc);

  gc->thumb_writer = cw;
}

static void
resin_exec_block_write_arm_call_events (ResinExecBlock * block,
                                      const ResinBranchTarget * target,
                                      gpointer ret_real_address,
                                      ResinGeneratorContext * gc)
{
  ResinExecCtx * ec = gc->ctx;

  if ((ec->sink_mask & (RESIN_EXEC | RESIN_CALL | RESIN_RET)) == 0)
  {
    resin_generator_context_release_borrowed_regs (block, gc);
    return;
  }

  resin_exec_block_arm_open_prolog (block, gc);

  if ((ec->sink_mask & RESIN_EXEC) != 0)
    resin_exec_block_write_arm_exec_event_code (block, gc);

  if ((ec->sink_mask & RESIN_CALL) != 0)
    resin_exec_block_write_arm_call_event_code (block, target, gc);

  resin_exec_block_write_arm_push_stack_frame (block, ret_real_address, gc);

  resin_exec_block_arm_close_prolog (block, gc);
}

static void
resin_exec_block_write_thumb_call_events (ResinExecBlock * block,
                                        const ResinBranchTarget * target,
                                        gpointer ret_real_address,
                                        ResinGeneratorContext * gc)
{
  ResinExecCtx * ec = gc->ctx;

  if ((ec->sink_mask & (RESIN_EXEC | RESIN_CALL | RESIN_RET)) == 0)
  {
    resin_generator_context_release_borrowed_regs (block, gc);
    return;
  }

  resin_exec_block_thumb_open_prolog (block, gc);

  if ((ec->sink_mask & RESIN_EXEC) != 0)
    resin_exec_block_write_thumb_exec_event_code (block, gc);

  if ((ec->sink_mask & RESIN_CALL) != 0)
    resin_exec_block_write_thumb_call_event_code (block, target, gc);

  resin_exec_block_write_thumb_push_stack_frame (block, ret_real_address, gc);

  resin_exec_block_thumb_close_prolog (block, gc);
}

static void
resin_exec_block_write_arm_drop_stack_frame (ResinExecBlock * block,
                                           gpointer ret_real_address,
                                           ResinGeneratorContext * gc)
{
  if (!resin_exec_ctx_tracks_depth (gc->ctx))
    return;

  resin_exec_ctx_write_arm_load_ctx (gc->arm_writer, ARM_REG_R0);
  resin_arm_writer_put_call_address_with_arguments (gc->arm_writer,
      RESIN_ADDRESS (resin_exec_block_pop_stack_frame), 2,
      RESIN_ARG_REGISTER, ARM_REG_R0,
      RESIN_ARG_ADDRESS, RESIN_ADDRESS (ret_real_address));
}

static void
resin_exec_block_write_thumb_drop_stack_frame (ResinExecBlock * block,
                                             gpointer ret_real_address,
                                             ResinGeneratorContext * gc)
{
  if (!resin_exec_ctx_tracks_depth (gc->ctx))
    return;

  resin_exec_ctx_write_thumb_load_ctx (gc->thumb_writer, ARM_REG_R0);
  resin_thumb_writer_put_call_address_with_arguments (gc->thumb_writer,
      RESIN_ADDRESS (resin_exec_block_pop_stack_frame), 2,
      RESIN_ARG_REGISTER, ARM_REG_R0,
      RESIN_ARG_ADDRESS, RESIN_ADDRESS (ret_real_address));
}

static gboolean
resin_mask_has_all_scratch_regs (guint16 mask)
{
  guint i;

  for (i = 0; i != RESIN_SCRATCH_REG_COUNT; i++)
  {
    arm_reg reg = resin_scratch_regs[i];

    if ((mask & (1 << (reg - ARM_REG_R0))) == 0)
      return FALSE;
  }

  return TRUE;
}

static void
resin_exec_block_virtualize_arm_ret_insn (ResinExecBlock * block,
                                        const ResinBranchTarget * target,
                                        arm_cc cc,
                                        gboolean pop,
                                        guint16 mask,
                                        ResinGeneratorContext * gc)
{
  ResinExecCtx * ec = gc->ctx;

  resin_exec_block_write_arm_handle_not_taken (block, cc, gc);

  if (resin_exec_block_can_look_up_ret (block, target, pop, mask, gc))
  {
    resin_exec_block_write_arm_ret_lookup (block, target, pop, mask, gc);
    resin_arm_relocator_skip_one (gc->arm_relocator);
    return;
  }

  resin_exec_block_arm_open_prolog (block, gc);

  if ((ec->sink_mask & RESIN_EXEC) != 0)
    resin_exec_block_write_arm_exec_event_code (block, gc);

  resin_exec_block_write_arm_pop_stack_frame (block, target, gc);

  if ((ec->sink_mask & RESIN_RET) != 0)
    resin_exec_block_write_arm_ret_event_code (block, target, gc);

  resin_exec_block_write_arm_call_switch_block (block, target,
      RESIN_ENTRYGATE (ret), gc);

  if (pop)
  {
    const ResinBranchIndirectRegOffset * tv = &target->value.indirect_reg_offset;

    g_assert (target->type == RESIN_TARGET_INDIRECT_REG_OFFSET);

    resin_generator_context_put_pop_into_cpu_context (gc, tv, mask);
  }

  resin_exec_block_arm_close_prolog_and_resume (block, gc);

  resin_arm_relocator_skip_one (gc->arm_relocator);
}

static void
resin_exec_block_virtualize_thumb_ret_insn (ResinExecBlock * block,
                                          const ResinBranchTarget * target,
                                          gboolean pop,
                                          guint16 mask,
                                          ResinGeneratorContext * gc)
{
  ResinExecCtx * ec = gc->ctx;

  if (resin_exec_block_can_look_up_ret (block, target, pop, mask, gc))
  {
    resin_exec_block_write_thumb_ret_lookup (block, target, pop, mask, gc);
    return;
  }

  resin_exec_block_thumb_open_prolog (block, gc);

  if ((ec->sink_mask & RESIN_EXEC) != 0)
    resin_exec_block_write_thumb_exec_event_code (block, gc);

  resin_exec_block_write_thumb_pop_stack_frame (block, target, gc);

  if ((ec->sink_mask & RESIN_RET) != 0)
    resin_exec_block_write_thumb_ret_event_code (block, target, gc);

  resin_exec_block_write_thumb_call_switch_block (block, target,
      RESIN_ENTRYGATE (ret), gc);

  if (pop)
  {
    const ResinBranchIndirectRegOffset * tv = &target->value.indirect_reg_offset;

    g_assert (target->type == RESIN_TARGET_INDIRECT_REG_OFFSET);

    resin_generator_context_put_pop_into_cpu_context (gc, tv, mask);
  }

  resin_exec_block_thumb_close_prolog_and_resume (block, gc);
}

static gboolean
resin_exec_block_can_look_up_ret (ResinExecBlock * block,
                                const ResinBranchTarget * target,
                                gboolean pop,
                                guint16 mask,
                                ResinGeneratorContext * gc)
{
  if (gc->ctx->stalker->trust_threshold < 0)
    return FALSE;

  if (pop)
  {
    const ResinBranchIndirectRegOffset * value =
        &target->value.indirect_reg_offset;
    const gssize n = resin_count_bits_set (mask);

    return value->reg == ARM_REG_SP &&
        (mask & (1 << 13)) == 0 &&
        value->offset == 4 * n &&
        value->write_back_offset == 4 * (n + 1);
  }

  return target->type == RESIN_TARGET_DIRECT_REG_OFFSET &&
      target->value.direct_reg_offset.reg != ARM_REG_PC &&
      target->value.direct_reg_offset.offset == 0;
}

static void
resin_exec_block_write_arm_ret_lookup (ResinExecBlock * block,
                                     const ResinBranchTarget * target,
                                     gboolean pop,
                                     guint16 mask,
                                     ResinGeneratorContext * gc)
{
  ResinExecCtx * ec = gc->ctx;
  ResinArmWriter * cw = gc->arm_writer;
  ResinLookupKeyForm key_form;

  if ((ec->sink_mask & (RESIN_EXEC | RESIN_CALL | RESIN_RET)) != 0)
  {
    resin_exec_block_arm_open_prolog (block, gc);

    if ((ec->sink_mask & RESIN_EXEC) != 0)
      resin_exec_block_write_arm_exec_event_code (block, gc);

    resin_exec_block_write_arm_pop_stack_frame (block, target, gc);

    if ((ec->sink_mask & RESIN_RET) != 0)
      resin_exec_block_write_arm_ret_event_code (block, target, gc);

    resin_exec_block_arm_close_prolog (block, gc);
  }
  else
  {
    resin_generator_context_release_borrowed_regs (block, gc);
  }

  if (resin_branch_target_is_alu_write (target) &&
      (ec->stalker->cpu_features & RESIN_ARM_CODE_ALU_WRITES_INTERWORK) == 0)
  {
    key_form = RESIN_LOOKUP_KEY_WORD_ALIGNED;
  }
  else
  {
    key_form = RESIN_LOOKUP_KEY_AS_IS;
  }

  resin_exec_block_write_arm_ret_lookup_code (ec, block, target, pop, mask,
      key_form, cw);
  resin_exec_block_write_arm_link_site (block, gc);

  gc->arm_writer = gc->arm_slow_writer;
  resin_exec_block_write_arm_ret_miss (block, gc);
  gc->arm_writer = cw;
}

static void
resin_exec_block_write_thumb_ret_lookup (ResinExecBlock * block,
                                       const ResinBranchTarget * target,
                                       gboolean pop,
                                       guint16 mask,
                                       ResinGeneratorContext * gc)
{
  ResinExecCtx * ec = gc->ctx;
  ResinThumbWriter * cw = gc->thumb_writer;
  ResinLookupKeyForm key_form;

  if ((ec->sink_mask & (RESIN_EXEC | RESIN_CALL | RESIN_RET)) != 0)
  {
    resin_exec_block_thumb_open_prolog (block, gc);

    if ((ec->sink_mask & RESIN_EXEC) != 0)
      resin_exec_block_write_thumb_exec_event_code (block, gc);

    resin_exec_block_write_thumb_pop_stack_frame (block, target, gc);

    if ((ec->sink_mask & RESIN_RET) != 0)
      resin_exec_block_write_thumb_ret_event_code (block, target, gc);

    resin_exec_block_thumb_close_prolog (block, gc);
  }
  else
  {
    resin_generator_context_release_borrowed_regs (block, gc);
  }

  key_form = resin_branch_target_is_alu_write (target)
      ? RESIN_LOOKUP_KEY_THUMB
      : RESIN_LOOKUP_KEY_AS_IS;

  if ((cw->cpu_features & RESIN_CPU_THUMB2) != 0)
  {
    resin_exec_block_write_thumb_ret_lookup_code (ec, block, target, pop,
        mask, key_form, cw);
    resin_exec_block_write_thumb_link_site (block, gc);
  }
  else
  {
    ResinArmWriter aw;

    resin_exec_block_begin_thumb1_lookup (cw, &aw);
    resin_exec_block_write_arm_ret_lookup_code (ec, block, target, pop, mask,
        key_form, &aw);
    resin_exec_block_end_thumb1_lookup (&aw, gc);
  }

  gc->thumb_writer = gc->thumb_slow_writer;
  resin_exec_block_write_thumb_ret_miss (block, gc);
  gc->thumb_writer = cw;
}

static void
resin_exec_block_write_arm_ret_lookup_code (ResinExecCtx * ctx,
                                          ResinExecBlock * block,
                                          const ResinBranchTarget * target,
                                          gboolean pop,
                                          guint16 mask,
                                          ResinLookupKeyForm key_form,
                                          ResinArmWriter * cw)
{
  if (pop)
  {
    resin_exec_ctx_write_arm_load_frame (ctx, cw, ARM_REG_R11);
    resin_exec_block_write_arm_pop_to_shadow (mask, cw);
  }
  else
  {
    resin_exec_block_write_arm_lookup_key (target, key_form, cw);
    resin_exec_ctx_write_arm_load_frame (ctx, cw, ARM_REG_R11);
  }

  resin_exec_block_write_arm_ic_lookup (block, RESIN_IC_FALLBACK_JUMP_TARGETS,
      cw);

  resin_arm_writer_put_str_reg_reg_offset (cw, ARM_REG_R9, ARM_REG_R11,
      G_STRUCT_OFFSET (ResinExecCtxFrame, lookup_key));
  resin_exec_block_write_arm_ic_miss (cw);
}

static void
resin_exec_block_write_thumb_ret_lookup_code (ResinExecCtx * ctx,
                                            ResinExecBlock * block,
                                            const ResinBranchTarget * target,
                                            gboolean pop,
                                            guint16 mask,
                                            ResinLookupKeyForm key_form,
                                            ResinThumbWriter * cw)
{
  if (pop)
  {
    resin_exec_ctx_write_thumb_load_frame (ctx, cw, ARM_REG_R11);
    resin_exec_block_write_thumb_pop_to_shadow (mask, cw);
  }
  else
  {
    resin_exec_block_write_thumb_lookup_key (target, key_form, cw);
    resin_exec_ctx_write_thumb_load_frame (ctx, cw, ARM_REG_R11);
  }

  resin_exec_block_write_thumb_ic_lookup (block, RESIN_IC_FALLBACK_JUMP_TARGETS,
      cw);

  resin_thumb_writer_put_str_reg_reg_offset (cw, ARM_REG_R9, ARM_REG_R11,
      G_STRUCT_OFFSET (ResinExecCtxFrame, lookup_key));
  resin_exec_block_write_thumb_ic_miss (cw);
}

static void
resin_exec_block_write_arm_lookup_key (const ResinBranchTarget * target,
                                     ResinLookupKeyForm key_form,
                                     ResinArmWriter * cw)
{
  ResinArmRegInfo source;

  resin_arm_reg_describe (target->value.direct_reg_offset.reg, &source);

  switch (key_form)
  {
    case RESIN_LOOKUP_KEY_AS_IS:
      resin_arm_writer_put_instruction (cw,
          0xe1a09000 | source.index); /* mov r9, rN */
      break;
    case RESIN_LOOKUP_KEY_WORD_ALIGNED:
      resin_arm_writer_put_instruction (cw,
          0xe3c09003 | (source.index << 16)); /* bic r9, rN, #3 */
      break;
    case RESIN_LOOKUP_KEY_THUMB:
      resin_arm_writer_put_instruction (cw,
          0xe3809001 | (source.index << 16)); /* orr r9, rN, #1 */
      break;
  }
}

static void
resin_exec_block_write_thumb_lookup_key (const ResinBranchTarget * target,
                                       ResinLookupKeyForm key_form,
                                       ResinThumbWriter * cw)
{
  const arm_reg source = target->value.direct_reg_offset.reg;
  ResinArmRegInfo ri;

  if (key_form == RESIN_LOOKUP_KEY_AS_IS)
  {
    resin_thumb_writer_put_mov_reg_reg (cw, ARM_REG_R9, source);
    return;
  }

  resin_arm_reg_describe (source, &ri);
  resin_thumb_writer_put_instruction_wide (cw,
      0xf040 | ri.index, 0x0901); /* orr r9, rN, #1 */
}

static void
resin_exec_block_write_arm_pop_to_shadow (guint16 mask,
                                        ResinArmWriter * cw)
{
  guint16 run = 0;
  guint i;

  for (i = 0; i != 16; i++)
  {
    if ((mask & (1 << i)) == 0)
      continue;

    if (i > 12 || !resin_is_scratch_reg (ARM_REG_R0 + i))
    {
      run |= 1 << i;
      continue;
    }

    if (run != 0)
    {
      resin_arm_writer_put_ldmia_reg_mask_wb (cw, ARM_REG_SP, run);
      run = 0;
    }

    resin_arm_writer_put_instruction (cw, 0xe49d6004); /* ldr r6, [sp], #4 */
    resin_arm_writer_put_str_reg_reg_offset (cw, ARM_REG_R6, ARM_REG_R11,
        resin_scratch_shadow_offset (ARM_REG_R0 + i));
  }

  if (run != 0)
    resin_arm_writer_put_ldmia_reg_mask_wb (cw, ARM_REG_SP, run);

  resin_arm_writer_put_instruction (cw, 0xe49d9004); /* ldr r9, [sp], #4 */
}

static void
resin_exec_block_write_thumb_pop_to_shadow (guint16 mask,
                                          ResinThumbWriter * cw)
{
  guint16 run = 0;
  guint i;

  for (i = 0; i != 16; i++)
  {
    if ((mask & (1 << i)) == 0)
      continue;

    if (i > 12 || !resin_is_scratch_reg (ARM_REG_R0 + i))
    {
      run |= 1 << i;
      continue;
    }

    resin_exec_block_write_thumb_pop_run (run, cw);
    run = 0;

    resin_thumb_writer_put_instruction_wide (cw,
        0xf85d, 0x6b04); /* ldr r6, [sp], #4 */
    resin_thumb_writer_put_str_reg_reg_offset (cw, ARM_REG_R6, ARM_REG_R11,
        resin_scratch_shadow_offset (ARM_REG_R0 + i));
  }

  resin_exec_block_write_thumb_pop_run (run, cw);

  resin_thumb_writer_put_instruction_wide (cw,
      0xf85d, 0x9b04); /* ldr r9, [sp], #4 */
}

static void
resin_exec_block_write_thumb_pop_run (guint16 run,
                                    ResinThumbWriter * cw)
{
  if (run == 0)
    return;

  if (resin_count_bits_set (run) == 1)
  {
    resin_thumb_writer_put_instruction_wide (cw, 0xf85d,
        (g_bit_nth_lsf (run, -1) << 12) | 0x0b04); /* ldr rN, [sp], #4 */
  }
  else
  {
    resin_thumb_writer_put_instruction_wide (cw, 0xe8bd, run); /* pop.w */
  }
}

static void
resin_exec_block_begin_thumb1_lookup (ResinThumbWriter * cw,
                                    ResinArmWriter * aw)
{
  resin_thumb_writer_commit_literals (cw);
  resin_thumb_writer_put_arm_veneer_entry (cw);

  resin_arm_writer_init_within_thumb (aw, cw);
}

static void
resin_exec_block_end_thumb1_lookup (ResinArmWriter * aw,
                                  ResinGeneratorContext * gc)
{
  resin_arm_writer_commit_literals (aw);
  resin_arm_writer_put_instruction (aw, 0xe51ff004); /* ldr pc, [pc, #-4] */
  _resin_arm_writer_put_address (aw, gc->thumb_slow_writer->pc | 1);
  resin_arm_writer_flush (aw);

  resin_thumb_writer_skip (gc->thumb_writer, resin_arm_writer_offset (aw));
  resin_arm_writer_clear (aw);
}

static void
resin_exec_block_write_arm_ic_lookup (ResinExecBlock * block,
                                    ResinIcFallback fallback,
                                    ResinArmWriter * cw)
{
  ResinIcEntry ** table;
  guint n, i;

  table = resin_exec_block_new_ic_table (block, &n);

  for (i = 0; i != n; i++)
  {
    gconstpointer next = (guint8 *) &table[i] + 1;

    resin_arm_writer_put_ldr_reg_address (cw, ARM_REG_R3,
        RESIN_ADDRESS (&table[i]));
    resin_arm_writer_put_ldr_reg_reg (cw, ARM_REG_R3, ARM_REG_R3);
    resin_exec_block_write_arm_ic_compare (next, cw);
    resin_exec_block_write_arm_ic_hit (cw);
    resin_arm_writer_put_label (cw, next);
  }

  resin_write_arm_branch_target_lookup (block->store, fallback,
      (guint8 *) table + 2, cw);

  resin_arm_writer_put_label (cw, (guint8 *) table + 2);
}

static void
resin_write_arm_branch_target_lookup (ResinCodeStore * store,
                                    ResinIcFallback fallback,
                                    gconstpointer miss,
                                    ResinArmWriter * cw)
{
  const guint bits = store->branch_target_index_bits;

  resin_arm_writer_put_ldr_reg_reg_offset (cw, ARM_REG_R6, ARM_REG_R11,
      resin_ic_fallback_offset (fallback));
  if ((cw->cpu_features & RESIN_CPU_THUMB2) != 0)
  {
    resin_arm_writer_put_instruction (cw, 0xe7e030d9 |
        ((bits - 1) << 16)); /* ubfx r3, r9, #1, #bits */
  }
  else
  {
    resin_arm_writer_put_instruction (cw, 0xe1a03009 |
        ((31 - bits) << 7)); /* lsl r3, r9, #(31 - bits) */
    resin_arm_writer_put_instruction (cw, 0xe1a03023 |
        ((32 - bits) << 7)); /* lsr r3, r3, #(32 - bits) */
  }
  resin_arm_writer_put_instruction (cw, 0xe7963103); /* ldr r3, [r6, r3, lsl #2] */
  resin_exec_block_write_arm_ic_compare (miss, cw);
  resin_exec_block_write_arm_ic_hit (cw);
}

static void
resin_exec_block_write_thumb_ic_lookup (ResinExecBlock * block,
                                      ResinIcFallback fallback,
                                      ResinThumbWriter * cw)
{
  ResinCodeStore * store = block->store;
  const guint bits = store->branch_target_index_bits;
  ResinIcEntry ** table;
  guint n, i;

  table = resin_exec_block_new_ic_table (block, &n);

  for (i = 0; i != n; i++)
  {
    gconstpointer next = (guint8 *) &table[i] + 1;

    resin_thumb_writer_put_ldr_reg_address (cw, ARM_REG_R3,
        RESIN_ADDRESS (&table[i]));
    resin_thumb_writer_put_ldr_reg_reg (cw, ARM_REG_R3, ARM_REG_R3);
    resin_exec_block_write_thumb_ic_compare (next, cw);
    resin_exec_block_write_thumb_ic_hit (cw);
    resin_thumb_writer_put_label (cw, next);
  }

  resin_thumb_writer_put_ldr_reg_reg_offset (cw, ARM_REG_R6, ARM_REG_R11,
      resin_ic_fallback_offset (fallback));
  resin_thumb_writer_put_instruction_wide (cw, 0xf3c9,
      0x0340 | (bits - 1)); /* ubfx r3, r9, #1, #bits */
  resin_thumb_writer_put_instruction_wide (cw, 0xf856,
      0x3023); /* ldr r3, [r6, r3, lsl #2] */
  resin_exec_block_write_thumb_ic_compare ((guint8 *) table + 2, cw);
  resin_exec_block_write_thumb_ic_hit (cw);

  resin_thumb_writer_put_label (cw, (guint8 *) table + 2);
}

static gsize
resin_ic_fallback_offset (ResinIcFallback fallback)
{
  return (fallback == RESIN_IC_FALLBACK_CALL_TARGETS)
      ? G_STRUCT_OFFSET (ResinExecCtxFrame, call_targets)
      : G_STRUCT_OFFSET (ResinExecCtxFrame, jump_targets);
}

static ResinIcEntry **
resin_exec_block_new_ic_table (ResinExecBlock * block,
                             guint * n)
{
  ResinCodeStore * store = block->store;
  ResinIcEntry ** table;

  table = _resin_code_store_new_ic_table (store);
  block->ic_entries = table;
  _resin_block_recorder_note_ic_table (&store->recorder, table);

  *n = store->stalker->ic_entries;

  return table;
}

static void
resin_exec_block_write_arm_ic_compare (gconstpointer miss,
                                     ResinArmWriter * cw)
{
  resin_arm_writer_put_ldr_reg_reg (cw, ARM_REG_R6, ARM_REG_R3);
  resin_arm_writer_put_instruction (cw, 0xe0266009); /* eor r6, r6, r9 */
  resin_arm_writer_put_instruction (cw, 0xe16f6f16); /* clz r6, r6 */
  resin_arm_writer_put_instruction (cw, 0xe1a062a6); /* lsr r6, r6, #5 */
  resin_arm_writer_put_instruction (cw,
      0xe08ff106); /* add pc, pc, r6, lsl #2 */
  resin_arm_writer_put_breakpoint (cw);
  resin_arm_writer_put_b_label (cw, miss);
}

static void
resin_exec_block_write_thumb_ic_compare (gconstpointer miss,
                                       ResinThumbWriter * cw)
{
  resin_thumb_writer_put_ldr_reg_reg (cw, ARM_REG_R6, ARM_REG_R3);
  resin_thumb_writer_put_instruction_wide (cw,
      0xea86, 0x0609); /* eor r6, r6, r9 */
  resin_thumb_writer_put_cbnz_reg_label (cw, ARM_REG_R6, miss);
}

static void
resin_exec_block_write_arm_ic_hit (ResinArmWriter * cw)
{
  resin_arm_writer_put_ldr_reg_reg_offset (cw, ARM_REG_R3, ARM_REG_R3,
      G_STRUCT_OFFSET (ResinIcEntry, code_start));
  resin_arm_writer_put_ldr_reg_reg_offset (cw, ARM_REG_R6, ARM_REG_R11,
      resin_scratch_shadow_offset (ARM_REG_R6));
  resin_arm_writer_put_ldr_reg_reg_offset (cw, ARM_REG_R9, ARM_REG_R11,
      resin_scratch_shadow_offset (ARM_REG_R9));
  resin_arm_writer_put_ldr_reg_reg_offset (cw, ARM_REG_R11, ARM_REG_R11,
      resin_scratch_shadow_offset (ARM_REG_R11));
  resin_arm_writer_put_bx_reg (cw, ARM_REG_R3);
}

static void
resin_exec_block_write_thumb_ic_hit (ResinThumbWriter * cw)
{
  resin_thumb_writer_put_ldr_reg_reg_offset (cw, ARM_REG_R3, ARM_REG_R3,
      G_STRUCT_OFFSET (ResinIcEntry, code_start));
  resin_thumb_writer_put_ldr_reg_reg_offset (cw, ARM_REG_R6, ARM_REG_R11,
      resin_scratch_shadow_offset (ARM_REG_R6));
  resin_thumb_writer_put_ldr_reg_reg_offset (cw, ARM_REG_R9, ARM_REG_R11,
      resin_scratch_shadow_offset (ARM_REG_R9));
  resin_thumb_writer_put_ldr_reg_reg_offset (cw, ARM_REG_R11, ARM_REG_R11,
      resin_scratch_shadow_offset (ARM_REG_R11));
  resin_thumb_writer_put_bx_reg (cw, ARM_REG_R3);
}

static void
resin_exec_block_write_arm_ic_miss (ResinArmWriter * cw)
{
  resin_arm_writer_put_ldr_reg_reg_offset (cw, ARM_REG_R3, ARM_REG_R11,
      resin_scratch_shadow_offset (ARM_REG_R3));
  resin_arm_writer_put_ldr_reg_reg_offset (cw, ARM_REG_R6, ARM_REG_R11,
      resin_scratch_shadow_offset (ARM_REG_R6));
  resin_arm_writer_put_ldr_reg_reg_offset (cw, ARM_REG_R9, ARM_REG_R11,
      resin_scratch_shadow_offset (ARM_REG_R9));
  resin_arm_writer_put_ldr_reg_reg_offset (cw, ARM_REG_R11, ARM_REG_R11,
      resin_scratch_shadow_offset (ARM_REG_R11));
}

static void
resin_exec_block_write_thumb_ic_miss (ResinThumbWriter * cw)
{
  resin_thumb_writer_put_ldr_reg_reg_offset (cw, ARM_REG_R3, ARM_REG_R11,
      resin_scratch_shadow_offset (ARM_REG_R3));
  resin_thumb_writer_put_ldr_reg_reg_offset (cw, ARM_REG_R6, ARM_REG_R11,
      resin_scratch_shadow_offset (ARM_REG_R6));
  resin_thumb_writer_put_ldr_reg_reg_offset (cw, ARM_REG_R9, ARM_REG_R11,
      resin_scratch_shadow_offset (ARM_REG_R9));
  resin_thumb_writer_put_ldr_reg_reg_offset (cw, ARM_REG_R11, ARM_REG_R11,
      resin_scratch_shadow_offset (ARM_REG_R11));
}

static void
resin_exec_block_write_arm_ret_miss (ResinExecBlock * block,
                                   ResinGeneratorContext * gc)
{
  ResinArmWriter * cw;

  resin_exec_block_arm_open_prolog (block, gc);
  cw = gc->arm_writer;

  resin_arm_writer_put_ldr_reg_reg_offset (cw, ARM_REG_R2, ARM_REG_R10,
      RESIN_FRAME_OFFSET_FROM_CPU_CONTEXT +
      G_STRUCT_OFFSET (ResinExecCtxFrame, lookup_key));
  resin_exec_ctx_write_arm_load_ctx (cw, ARM_REG_R0);
  resin_arm_writer_put_call_address_with_arguments (cw,
      RESIN_ADDRESS (RESIN_ENTRYGATE (ret)), 4,
      RESIN_ARG_REGISTER, ARM_REG_R0,
      RESIN_ARG_ADDRESS, RESIN_ADDRESS (block),
      RESIN_ARG_REGISTER, ARM_REG_R2,
      RESIN_ARG_ADDRESS, RESIN_ADDRESS (gc->instruction->start));

  resin_exec_block_write_arm_backpatch_inline_cache (block,
      RESIN_IC_FALLBACK_JUMP_TARGETS, gc);

  resin_exec_block_arm_close_prolog_and_resume (block, gc);
}

static void
resin_exec_block_write_thumb_ret_miss (ResinExecBlock * block,
                                     ResinGeneratorContext * gc)
{
  ResinThumbWriter * cw;

  resin_exec_block_thumb_open_prolog (block, gc);
  cw = gc->thumb_writer;

  resin_thumb_writer_put_ldr_reg_reg_offset (cw, ARM_REG_R2, ARM_REG_R10,
      RESIN_FRAME_OFFSET_FROM_CPU_CONTEXT +
      G_STRUCT_OFFSET (ResinExecCtxFrame, lookup_key));
  resin_exec_ctx_write_thumb_load_ctx (cw, ARM_REG_R0);
  resin_thumb_writer_put_call_address_with_arguments (cw,
      RESIN_ADDRESS (RESIN_ENTRYGATE (ret)), 4,
      RESIN_ARG_REGISTER, ARM_REG_R0,
      RESIN_ARG_ADDRESS, RESIN_ADDRESS (block),
      RESIN_ARG_REGISTER, ARM_REG_R2,
      RESIN_ARG_ADDRESS, RESIN_ADDRESS (gc->instruction->start) + 1);

  resin_exec_block_write_thumb_backpatch_inline_cache (block,
      RESIN_IC_FALLBACK_JUMP_TARGETS, gc);

  resin_exec_block_thumb_close_prolog_and_resume (block, gc);
}

static void
resin_exec_block_write_arm_backpatch_inline_cache (ResinExecBlock * block,
                                                 ResinIcFallback fallback,
                                                 ResinGeneratorContext * gc)
{
  ResinArmWriter * cw = gc->arm_writer;

  resin_exec_ctx_write_arm_load_ctx (cw, ARM_REG_R4);
  resin_arm_writer_put_ldr_reg_reg_offset (cw, ARM_REG_R5, ARM_REG_R4,
      G_STRUCT_OFFSET (ResinExecCtx, current_block));
  resin_arm_writer_put_call_address_with_arguments (cw,
      RESIN_ADDRESS (resin_ic_fallback_backpatch_func (fallback)), 4,
      RESIN_ARG_REGISTER, ARM_REG_R5,
      RESIN_ARG_REGISTER, ARM_REG_R4,
      RESIN_ARG_ADDRESS, RESIN_ADDRESS (block),
      RESIN_ARG_ADDRESS, RESIN_ADDRESS (gc->instruction->start));
}

static void
resin_exec_block_write_thumb_backpatch_inline_cache (ResinExecBlock * block,
                                                   ResinIcFallback fallback,
                                                   ResinGeneratorContext * gc)
{
  ResinThumbWriter * cw = gc->thumb_writer;

  resin_exec_ctx_write_thumb_load_ctx (cw, ARM_REG_R4);
  resin_thumb_writer_put_ldr_reg_reg_offset (cw, ARM_REG_R5, ARM_REG_R4,
      G_STRUCT_OFFSET (ResinExecCtx, current_block));
  resin_thumb_writer_put_call_address_with_arguments (cw,
      RESIN_ADDRESS (resin_ic_fallback_backpatch_func (fallback)), 4,
      RESIN_ARG_REGISTER, ARM_REG_R5,
      RESIN_ARG_REGISTER, ARM_REG_R4,
      RESIN_ARG_ADDRESS, RESIN_ADDRESS (block),
      RESIN_ARG_ADDRESS, RESIN_ADDRESS (gc->instruction->start) + 1);
}

static ResinExecCtxBackpatchFunc
resin_ic_fallback_backpatch_func (ResinIcFallback fallback)
{
  return (fallback == RESIN_IC_FALLBACK_CALL_TARGETS)
      ? resin_exec_ctx_backpatch_call_inline_cache
      : resin_exec_ctx_backpatch_inline_cache;
}

static void
resin_exec_ctx_backpatch_inline_cache (ResinExecBlock * block,
                                     ResinExecCtx * ctx,
                                     ResinExecBlock * from,
                                     gpointer from_insn)
{
  gboolean just_unfollowed;

  just_unfollowed = block == NULL;
  if (just_unfollowed)
    return;

  if (ctx->frame->resume_at != _resin_exec_block_get_ic_entry (block)->code_start)
    return;

  resin_exec_ctx_publish_ic_target (ctx, block, from, from_insn,
      RESIN_IC_FALLBACK_JUMP_TARGETS);
}

static void
resin_exec_ctx_backpatch_call_inline_cache (ResinExecBlock * block,
                                          ResinExecCtx * ctx,
                                          ResinExecBlock * from,
                                          gpointer from_insn)
{
  gboolean just_unfollowed, exclusions_suspended;

  just_unfollowed = block == NULL;
  if (just_unfollowed)
    return;

  if (ctx->frame->resume_at != _resin_exec_block_get_ic_entry (block)->code_start)
    return;

  exclusions_suspended = ctx->activation_target != NULL;
  if (exclusions_suspended)
    return;

  resin_exec_ctx_publish_ic_target (ctx, block, from, from_insn,
      RESIN_IC_FALLBACK_CALL_TARGETS);
}

static void
resin_exec_ctx_publish_ic_target (ResinExecCtx * ctx,
                                ResinExecBlock * block,
                                ResinExecBlock * from,
                                gpointer from_insn,
                                ResinIcFallback fallback)
{
  ResinIcEntry * entry;
  gboolean published;

  if (!resin_exec_ctx_may_now_backpatch (ctx, block))
    return;

  entry = _resin_exec_block_get_ic_entry (block);

  published = _resin_code_store_publish_ic_entry (ctx->store, from->ic_entries,
      entry);
  if (resin_exec_ctx_uses_branch_targets (ctx) &&
      _resin_code_store_publish_branch_target (ctx->store,
          (fallback == RESIN_IC_FALLBACK_CALL_TARGETS)
              ? ctx->frame->call_targets
              : ctx->frame->jump_targets,
          entry))
  {
    published = TRUE;
  }
  if (!published)
    return;

  if (ctx->observer != NULL)
  {
    ResinBackpatch p;

    p.type = (fallback == RESIN_IC_FALLBACK_CALL_TARGETS)
        ? RESIN_BACKPATCH_CALL_INLINE_CACHE
        : RESIN_BACKPATCH_INLINE_CACHE;
    p.to = entry->real_start;
    p.from = resin_exec_block_encode_instruction_pointer (from,
        from->real_start);
    p.from_insn = from_insn;
    p.code_offset = 0;
    p.opened_prolog = RESIN_PROLOG_CLOSED;

    resin_stalker_observer_notify_backpatch (ctx->observer, &p, sizeof (p));
  }
}

static void
resin_exec_block_virtualize_arm_svc_insn (ResinExecBlock * block,
                                        ResinGeneratorContext * gc)
{
#ifdef HAVE_LINUX
  ResinExecCtx * ctx = gc->ctx;
  ResinArmWriter * cw = gc->arm_writer;
  const cs_insn * insn = gc->instruction->ci;
  arm_cc cc = insn->detail->arm.cc;
  gconstpointer check_number = cw->code + 1;
  gconstpointer done = cw->code + 2;
# if __ARM_ARCH >= 7
  gconstpointer clone = cw->code + 3;
# else
  gconstpointer not_clone = cw->code + 3;
  ResinArmWriter * cws = gc->arm_slow_writer;
  ResinAddress clone_code;
  guint32 svc;
# endif

  if ((ctx->sink_mask & RESIN_EXEC) != 0)
  {
    resin_exec_block_arm_open_prolog (block, gc);
    resin_exec_block_write_arm_exec_event_code (block, gc);
    resin_exec_block_arm_close_prolog (block, gc);
  }

  resin_generator_context_release_borrowed_regs (block, gc);

  if (cc != ARM_CC_AL)
  {
    resin_arm_writer_put_b_cond_label (cw, cc, check_number);
    resin_arm_writer_put_b_label (cw, done);
    resin_arm_writer_put_label (cw, check_number);
  }

# if __ARM_ARCH >= 7
  resin_arm_writer_put_mov_reg_cpsr (cw, ARM_REG_R6);
  resin_arm_writer_put_cmp_reg_imm (cw, ARM_REG_R7, __NR_clone);
  resin_arm_writer_put_b_cond_label (cw, ARM_CC_EQ, clone);
  resin_arm_writer_put_cmp_reg_imm (cw, ARM_REG_R7, __NR_vfork);
  resin_arm_writer_put_b_cond_label (cw, ARM_CC_EQ, clone);
  resin_arm_writer_put_ldr_reg_u32 (cw, ARM_REG_R3, __NR_clone3);
  resin_arm_writer_put_sub_reg_reg_reg (cw, ARM_REG_R3, ARM_REG_R7, ARM_REG_R3);
  resin_arm_writer_put_cmp_reg_imm (cw, ARM_REG_R3, 0);
  resin_arm_writer_put_b_cond_label (cw, ARM_CC_EQ, clone);

  resin_exec_ctx_write_arm_restore_svc_state (ctx, cw);
  resin_arm_writer_put_bytes (cw, insn->bytes, insn->size);
  resin_arm_writer_put_b_label (cw, done);

  resin_arm_writer_put_label (cw, clone);
  resin_exec_ctx_write_arm_restore_svc_state (ctx, cw);
  resin_arm_writer_put_bytes (cw, insn->bytes, insn->size);
  resin_exec_ctx_write_arm_leave_if_cloned_child (cw, gc->instruction->end);

  resin_arm_writer_put_label (cw, done);
# else
  resin_arm_writer_commit_literals (cws);
  clone_code = cws->pc;

  svc = (GUINT32_FROM_LE (*(const guint32 *) insn->bytes) & 0x0fffffff) |
      0xe0000000;
  resin_exec_block_write_arm_svc_dispatch (ctx, cw, svc, clone_code,
      not_clone);

  resin_arm_writer_put_label (cw, done);

  resin_exec_block_write_arm_clone_svc (ctx, cws, svc, cw->pc,
      RESIN_ADDRESS (gc->instruction->end));
# endif

  if (_resin_code_store_is_shareable (block->store))
  {
    resin_exec_block_arm_open_prolog (block, gc);
    resin_exec_block_write_arm_departure_check (block, gc);
    resin_exec_block_arm_close_prolog (block, gc);
  }

  resin_arm_relocator_skip_one (gc->arm_relocator);
#elif defined (HAVE_QNX)
  ResinArmWriter * cw = gc->arm_writer;
  gconstpointer succeeded = cw->code + 1;

  resin_exec_block_dont_virtualize_arm_insn (block, gc);
  resin_arm_writer_put_b_label (cw, succeeded);

  resin_exec_block_write_arm_kernel_call_return (block, gc);
  resin_exec_block_write_arm_continuation (block,
      gc->instruction->end + RESIN_KERNEL_CALL_ERROR_RETURN_OFFSET, gc);

  resin_arm_writer_put_label (cw, succeeded);
  resin_exec_block_write_arm_kernel_call_return (block, gc);
#else
  resin_exec_block_dont_virtualize_arm_insn (block, gc);
#endif
}

#if defined (HAVE_LINUX) && __ARM_ARCH < 7

static void
resin_exec_block_write_arm_svc_dispatch (ResinExecCtx * ctx,
                                       ResinArmWriter * cw,
                                       guint32 svc,
                                       ResinAddress clone_code,
                                       gconstpointer not_clone)
{
  resin_arm_writer_put_mov_reg_cpsr (cw, ARM_REG_R6);
  resin_arm_writer_put_cmp_reg_imm (cw, ARM_REG_R7, __NR_clone);
  resin_arm_writer_put_instruction (cw, 0x135700be); /* cmpne r7, #190 */
  resin_arm_writer_put_instruction (cw, 0x12473e1b); /* subne r3, r7, #0x1b0 */
  resin_arm_writer_put_instruction (cw, 0x13530003); /* cmpne r3, #3 */
  resin_arm_writer_put_b_cond_label (cw, ARM_CC_NE, not_clone);
  resin_arm_writer_put_ldr_reg_address (cw, ARM_REG_PC, clone_code);

  resin_arm_writer_put_label (cw, not_clone);
  resin_exec_ctx_write_arm_restore_svc_state (ctx, cw);
  resin_arm_writer_put_instruction (cw, svc);
}

static void
resin_exec_block_write_arm_clone_svc (ResinExecCtx * ctx,
                                    ResinArmWriter * cw,
                                    guint32 svc,
                                    ResinAddress done,
                                    ResinAddress child_resume)
{
  gconstpointer parent = cw->code + 1;
  gconstpointer child_exit = cw->code + 2;
  guint i;

  resin_exec_ctx_write_arm_load_frame (ctx, cw, ARM_REG_R3);
  resin_arm_writer_put_str_reg_reg_offset (cw, ARM_REG_R6, ARM_REG_R3,
      G_STRUCT_OFFSET (ResinExecCtxFrame, svc_cpsr));
  resin_arm_writer_put_mov_reg_reg_shift (cw, ARM_REG_R6, ARM_REG_R6,
      ARM_SFT_LSR, 27);
  resin_arm_writer_commit_literals (cw);

  resin_arm_writer_put_instruction (cw, 0xe08ff286); /* add pc, pc, r6, lsl #5 */
  resin_arm_writer_put_nop (cw);

  for (i = 0; i != RESIN_CLONE_SVC_STANZA_COUNT; i++)
  {
    guint32 restore_flags = 0xe328f400 | (i << 3); /* msr cpsr_f, #i << 27 */

    resin_arm_writer_put_instruction (cw, restore_flags);
    resin_arm_writer_put_ldr_reg_reg_offset (cw, ARM_REG_R6, ARM_REG_R3,
        resin_scratch_shadow_offset (ARM_REG_R6));
    resin_arm_writer_put_ldr_reg_reg_offset (cw, ARM_REG_R3, ARM_REG_R3,
        resin_scratch_shadow_offset (ARM_REG_R3));
    resin_arm_writer_put_instruction (cw, svc);
    resin_arm_writer_put_cmp_reg_imm (cw, ARM_REG_R0, 0);
    resin_arm_writer_put_b_cond_label (cw, ARM_CC_NE, parent);
    resin_arm_writer_put_instruction (cw, restore_flags);
    resin_arm_writer_put_b_label (cw, child_exit);
  }

  resin_arm_writer_put_label (cw, parent);
  resin_exec_ctx_write_arm_load_frame (ctx, cw, ARM_REG_R3);
  resin_arm_writer_put_ldr_reg_reg_offset (cw, ARM_REG_R3, ARM_REG_R3,
      G_STRUCT_OFFSET (ResinExecCtxFrame, svc_cpsr));
  resin_arm_writer_put_mov_cpsr_reg (cw, ARM_REG_R3);
  resin_exec_ctx_write_arm_load_frame (ctx, cw, ARM_REG_R3);
  resin_arm_writer_put_ldr_reg_reg_offset (cw, ARM_REG_R3, ARM_REG_R3,
      resin_scratch_shadow_offset (ARM_REG_R3));
  resin_arm_writer_put_ldr_reg_address (cw, ARM_REG_PC, done);

  resin_arm_writer_put_label (cw, child_exit);
  resin_arm_writer_put_ldr_reg_address (cw, ARM_REG_PC, child_resume);
}

#endif

static void
resin_exec_block_virtualize_thumb_svc_insn (ResinExecBlock * block,
                                          ResinGeneratorContext * gc)
{
#ifdef HAVE_LINUX
  ResinExecCtx * ctx = gc->ctx;
  ResinThumbWriter * cw = gc->thumb_writer;
  const cs_insn * insn = gc->instruction->ci;
  gconstpointer clone = cw->code + 1;
  gconstpointer done = cw->code + 2;

  if ((ctx->sink_mask & RESIN_EXEC) != 0)
  {
    resin_exec_block_thumb_open_prolog (block, gc);
    resin_exec_block_write_thumb_exec_event_code (block, gc);
    resin_exec_block_thumb_close_prolog (block, gc);
  }

  resin_generator_context_release_borrowed_regs (block, gc);

# if __ARM_ARCH < 7
  if ((cw->cpu_features & RESIN_CPU_THUMB2) == 0)
  {
    resin_exec_block_write_thumb_svc_in_arm (block, gc);
    resin_thumb_relocator_skip_one (gc->thumb_relocator);
    return;
  }
# endif

  resin_thumb_writer_put_mov_reg_cpsr (cw, ARM_REG_R6);
  resin_thumb_writer_put_cmp_reg_imm (cw, ARM_REG_R7, __NR_clone);
  resin_thumb_writer_put_b_cond_label (cw, ARM_CC_EQ, clone);
  resin_thumb_writer_put_cmp_reg_imm (cw, ARM_REG_R7, __NR_vfork);
  resin_thumb_writer_put_b_cond_label (cw, ARM_CC_EQ, clone);
  resin_thumb_writer_put_subw_reg_reg_imm (cw, ARM_REG_R3, ARM_REG_R7,
      __NR_clone3);
  resin_thumb_writer_put_cbz_reg_label (cw, ARM_REG_R3, clone);

  resin_exec_ctx_write_thumb_restore_svc_state (ctx, cw);
  resin_thumb_writer_put_bytes (cw, insn->bytes, insn->size);
  resin_thumb_writer_put_b_label (cw, done);

  resin_thumb_writer_put_label (cw, clone);
  resin_exec_ctx_write_thumb_restore_svc_state (ctx, cw);
  resin_thumb_writer_put_bytes (cw, insn->bytes, insn->size);
  resin_thumb_writer_put_cbnz_reg_label (cw, ARM_REG_R0, done);
  resin_thumb_writer_put_ldr_reg_address (cw, ARM_REG_PC,
      RESIN_ADDRESS (gc->instruction->end + 1));

  resin_thumb_writer_put_label (cw, done);

  if (_resin_code_store_is_shareable (block->store))
  {
    resin_exec_block_thumb_open_prolog (block, gc);
    resin_exec_block_write_thumb_departure_check (block, gc);
    resin_exec_block_thumb_close_prolog (block, gc);
  }

  resin_thumb_relocator_skip_one (gc->thumb_relocator);
#elif defined (HAVE_QNX)
  ResinThumbWriter * cw = gc->thumb_writer;
  gconstpointer succeeded = cw->code + 1;

  resin_exec_block_dont_virtualize_thumb_insn (block, gc);
  resin_thumb_writer_put_b_label (cw, succeeded);
  resin_thumb_writer_put_nop (cw);

  resin_exec_block_write_thumb_kernel_call_return (block, gc);
  resin_exec_block_write_thumb_continuation (block,
      gc->instruction->end + RESIN_KERNEL_CALL_ERROR_RETURN_OFFSET + 1, gc);

  resin_thumb_writer_put_label (cw, succeeded);
  resin_exec_block_write_thumb_kernel_call_return (block, gc);
#else
  resin_exec_block_dont_virtualize_thumb_insn (block, gc);
#endif
}

#ifdef HAVE_QNX

static void
resin_exec_block_write_arm_kernel_call_return (ResinExecBlock * block,
                                             ResinGeneratorContext * gc)
{
  if (!_resin_code_store_is_shareable (block->store))
    return;

  resin_exec_block_arm_open_prolog (block, gc);
  resin_exec_block_write_arm_departure_check (block, gc);
  resin_exec_block_arm_close_prolog (block, gc);
}

static void
resin_exec_block_write_thumb_kernel_call_return (ResinExecBlock * block,
                                               ResinGeneratorContext * gc)
{
  if (!_resin_code_store_is_shareable (block->store))
    return;

  resin_exec_block_thumb_open_prolog (block, gc);
  resin_exec_block_write_thumb_departure_check (block, gc);
  resin_exec_block_thumb_close_prolog (block, gc);
}

#endif

#if defined (HAVE_LINUX) && __ARM_ARCH < 7

static void
resin_exec_block_write_thumb_svc_in_arm (ResinExecBlock * block,
                                       ResinGeneratorContext * gc)
{
  ResinExecCtx * ctx = gc->ctx;
  ResinThumbWriter * cw = gc->thumb_writer;
  ResinThumbWriter * cws = gc->thumb_slow_writer;
  const cs_insn * insn = gc->instruction->ci;
  ResinArmWriter aw, asw;
  guint32 svc;
  ResinAddress clone_code, done;

  svc = 0xef000000 | (GUINT16_FROM_LE (*(const guint16 *) insn->bytes) & 0xff);

  resin_thumb_writer_commit_literals (cws);
  if ((cws->pc & 3) != 0)
    resin_thumb_writer_put_nop (cws);
  clone_code = cws->pc;

  resin_thumb_writer_commit_literals (cw);
  resin_thumb_writer_put_arm_veneer_entry (cw);

  resin_arm_writer_init_within_thumb (&aw, cw);

  resin_exec_block_write_arm_svc_dispatch (ctx, &aw, svc, clone_code,
      aw.code + 1);
  done = aw.pc;
  resin_arm_writer_commit_literals (&aw);
  resin_arm_writer_put_ldr_reg_address (&aw, ARM_REG_PC, (aw.pc + 8) | 1);
  resin_arm_writer_flush (&aw);

  resin_thumb_writer_skip (cw, resin_arm_writer_offset (&aw));
  resin_arm_writer_clear (&aw);

  resin_arm_writer_init_within_thumb (&asw, cws);

  resin_exec_block_write_arm_clone_svc (ctx, &asw, svc, done,
      RESIN_ADDRESS (gc->instruction->end + 1));
  resin_arm_writer_flush (&asw);

  resin_thumb_writer_skip (cws, resin_arm_writer_offset (&asw));
  resin_arm_writer_clear (&asw);
}

#endif

#ifdef HAVE_LINUX

static void
resin_exec_ctx_put_kuser_stubs (ResinExecCtx * ctx,
                              ResinArmWriter * cw)
{
  ResinIcEntry * entries = (ResinIcEntry *) cw->base;
  gconstpointer miss = cw->code + 1;
  guint i;

  resin_arm_writer_skip (cw,
      G_N_ELEMENTS (resin_kuser_helpers) * sizeof (ResinIcEntry));

  for (i = 0; i != G_N_ELEMENTS (resin_kuser_helpers); i++)
  {
    entries[i].real_start = GSIZE_TO_POINTER (resin_kuser_helpers[i]);
    entries[i].code_start = GSIZE_TO_POINTER (cw->pc);
    resin_exec_ctx_put_kuser_stub (ctx, resin_kuser_helpers[i], miss, cw);
  }

  resin_arm_writer_put_label (cw, miss);
  resin_exec_ctx_put_kuser_return_miss (ctx, cw);
  resin_arm_writer_flush (cw);
}

static void
resin_exec_ctx_put_kuser_stub (ResinExecCtx * ctx,
                             guint32 helper,
                             gconstpointer miss,
                             ResinArmWriter * cw)
{
  resin_arm_writer_put_mov_reg_reg (cw, ARM_REG_R9, ARM_REG_LR);
  resin_exec_ctx_write_arm_load_frame (ctx, cw, ARM_REG_R3);
  resin_arm_writer_put_ldr_reg_reg_offset (cw, ARM_REG_R3, ARM_REG_R3,
      resin_scratch_shadow_offset (ARM_REG_R3));
  resin_arm_writer_put_ldr_reg_address (cw, ARM_REG_R11, helper);
  resin_arm_writer_put_call_reg (cw, ARM_REG_R11);
  resin_arm_writer_put_mov_reg_reg (cw, ARM_REG_LR, ARM_REG_R9);

  resin_exec_ctx_write_arm_load_frame (ctx, cw, ARM_REG_R11);
  resin_write_arm_branch_target_lookup (ctx->store,
      RESIN_IC_FALLBACK_JUMP_TARGETS, miss, cw);
}

static void
resin_exec_ctx_put_kuser_return_miss (ResinExecCtx * ctx,
                                    ResinArmWriter * cw)
{
  resin_arm_writer_put_str_reg_reg_offset (cw, ARM_REG_R9, ARM_REG_R11,
      G_STRUCT_OFFSET (ResinExecCtxFrame, lookup_key));
  resin_exec_block_write_arm_ic_miss (cw);

  resin_exec_ctx_write_arm_prolog (ctx, cw, RESIN_ARM_PROLOG_ATTACHED);

  resin_arm_writer_put_ldr_reg_reg_offset (cw, ARM_REG_R2, ARM_REG_R10,
      RESIN_FRAME_OFFSET_FROM_CPU_CONTEXT +
      G_STRUCT_OFFSET (ResinExecCtxFrame, lookup_key));
  resin_exec_ctx_write_arm_load_ctx (cw, ARM_REG_R0);
  resin_arm_writer_put_call_address_with_arguments (cw,
      RESIN_ADDRESS (RESIN_ENTRYGATE (ret)), 4,
      RESIN_ARG_REGISTER, ARM_REG_R0,
      RESIN_ARG_ADDRESS, RESIN_ADDRESS (0),
      RESIN_ARG_REGISTER, ARM_REG_R2,
      RESIN_ARG_ADDRESS, RESIN_ADDRESS (0));

  resin_exec_ctx_write_arm_load_ctx (cw, ARM_REG_R0);
  resin_arm_writer_put_call_address_with_arguments (cw,
      RESIN_ADDRESS (resin_exec_ctx_publish_return_target), 1,
      RESIN_ARG_REGISTER, ARM_REG_R0);

  resin_exec_ctx_write_arm_epilog_and_resume (ctx, cw);
}

static void
resin_exec_ctx_publish_kuser_stubs (ResinExecCtx * ctx)
{
  ResinIcEntry * entries;
  guint i;

  if (!resin_exec_ctx_uses_branch_targets (ctx) ||
      resin_exec_ctx_tracks_depth (ctx))
  {
    return;
  }

  entries = ctx->store->helpers[RESIN_HELPER_KUSER_STUBS];

  for (i = 0; i != G_N_ELEMENTS (resin_kuser_helpers); i++)
  {
    ResinIcEntry * entry = &entries[i];

    _resin_code_store_publish_branch_target (ctx->store,
        ctx->frame->jump_targets, entry);
    _resin_code_store_publish_branch_target (ctx->store,
        ctx->frame->call_targets, entry);
  }
}

static void
resin_exec_ctx_publish_return_target (ResinExecCtx * ctx)
{
  ResinExecBlock * block = ctx->current_block;
  ResinIcEntry * entry;
  gboolean just_unfollowed;

  just_unfollowed = block == NULL;
  if (just_unfollowed)
    return;

  entry = _resin_exec_block_get_ic_entry (block);
  if (ctx->frame->resume_at != entry->code_start)
    return;

  if (!resin_exec_ctx_may_now_backpatch (ctx, block) ||
      !resin_exec_ctx_uses_branch_targets (ctx))
  {
    return;
  }

  _resin_code_store_publish_branch_target (ctx->store, ctx->frame->jump_targets,
      entry);
}

#endif

static void
resin_exec_block_write_arm_handle_kuser_helper (ResinExecBlock * block,
                                              const ResinBranchTarget * target,
                                              ResinGeneratorContext * gc)
{
#ifdef HAVE_LINUX
  ResinExecCtx * ctx = gc->ctx;
  ResinArmWriter * cw = gc->arm_writer;
  gconstpointer not_kuh = cw->code + 1;
  ResinBranchTarget ret_target;

  /*
   * The kuser_helper is a mechanism implemented by the Linux kernel to expose a
   * page of code into the user address space so that it can be used by glibc in
   * order to carry out a number of heavily architecture specific operations
   * without having to perform architecture detection of its own (see
   * https://www.kernel.org/doc/Documentation/arm/kernel_user_helpers.txt).
   *
   * When running in qemu-user (which is useful for running target code on the
   * bench, or simply testing when you don't have access to a target), since
   * qemu-user is emulating the ARM instructions on an alterative architecture
   * (likely x86_64) then the code page exposed by the host kernel will be of
   * the native architecture accordingly. Rather than attempting to emulate this
   * very machine specific code, QEMU instead detects when the application
   * attempts to execute one of these handlers (see the function do_kernel_trap
   * in https://github.com/qemu/qemu/blob/master/linux-user/arm/cpu_loop.c) and
   * performs the necessary emulation on behalf of the application. Thus it is
   * not possible to read the page at this address and retrieve ARM code to be
   * instrumented.
   *
   * Rather than attempt to detect the target on which we are running, as it is
   * vanishingly unlikely that a user will care to stalk this platform specific
   * code we simply execute it outside of the Stalker engine, similar to the way
   * in which an excluded range is handled.
   */

  /*
   * If the branch target is deterministic (e.g. not based on register
   * contents), we can perform the check during instrumentation rather than at
   * runtime and omit this code if we can determine we will not enter a
   * kuser_helper.
   */
  if (target->type == RESIN_TARGET_DIRECT_ADDRESS)
  {
    if (!resin_is_kuser_helper (target->value.direct_address.address))
      return;
  }

  if (target->type != RESIN_TARGET_DIRECT_ADDRESS)
  {
    resin_exec_ctx_write_arm_mov_branch_target (gc->ctx, target, ARM_REG_R0,
        gc);
    resin_arm_writer_put_call_address_with_arguments (cw,
        RESIN_ADDRESS (resin_is_kuser_helper), 1,
        RESIN_ARG_REGISTER, ARM_REG_R0);
    resin_arm_writer_put_cmp_reg_imm (cw, ARM_REG_R0, 0);
    resin_arm_writer_put_b_cond_label (cw, ARM_CC_EQ, not_kuh);
  }

  resin_exec_ctx_write_arm_mov_branch_target (gc->ctx, target, ARM_REG_R0, gc);
  resin_arm_writer_put_str_reg_reg_offset (cw, ARM_REG_R0, ARM_REG_R10,
      RESIN_FRAME_OFFSET_FROM_CPU_CONTEXT +
      G_STRUCT_OFFSET (ResinExecCtxFrame, kuh_target));
  resin_generator_context_put_load_real_register (gc, ARM_REG_R0, ARM_REG_LR);
  resin_arm_writer_put_str_reg_reg_offset (cw, ARM_REG_R0, ARM_REG_R10,
      RESIN_FRAME_OFFSET_FROM_CPU_CONTEXT +
      G_STRUCT_OFFSET (ResinExecCtxFrame, spill_lr));

  resin_exec_ctx_write_arm_load_ctx (cw, ARM_REG_R0);
  resin_arm_writer_put_call_address_with_arguments (cw,
      RESIN_ADDRESS (resin_exec_ctx_publish_kuser_stubs), 1,
      RESIN_ARG_REGISTER, ARM_REG_R0);

  resin_exec_block_arm_close_prolog (block, gc);

  /*
   * Unlike an excluded range, where the function is executed by a call
   * instruction. It is quite common for kuser_helpers to instead be executed by
   * the following instruction sequence.
   *
   * mvn r0, #0xf000
   * sub pc, r0, #0x1f
   *
   * This is effectively a tail call within a thunk function. But as we can see
   * when we vector to the kuser_helper we actually find a branch instruction
   * and not a call and hence were we to simply emit it, then we would not be
   * able to return to the Stalker engine after it has completed in order to
   * continue stalking. We must therefore emit a call instead.
   *
   * Note, however that per the documentation at kernel.org, the helpers are in
   * fact functions and so we can simply call and they will return control back
   * to the address contained in LR. One last thing to note here, is that we
   * store and restore the application LR value either side of our call so that
   * we can preserve it. This does have the effect of changing the normal
   * application stack pointer during the duration of the call, but the
   * documentation states that all of the input and output make use of registers
   * rather than the stack.
   */
  resin_exec_ctx_write_arm_load_frame (ctx, cw, ARM_REG_LR);
  resin_arm_writer_put_ldr_reg_reg_offset (cw, ARM_REG_LR, ARM_REG_LR,
      G_STRUCT_OFFSET (ResinExecCtxFrame, kuh_target));
  resin_arm_writer_put_call_reg (cw, ARM_REG_LR);
  resin_exec_ctx_write_arm_load_frame (ctx, cw, ARM_REG_LR);
  resin_arm_writer_put_ldr_reg_reg_offset (cw, ARM_REG_LR, ARM_REG_LR,
      G_STRUCT_OFFSET (ResinExecCtxFrame, spill_lr));

  resin_exec_block_arm_open_prolog (block, gc);

  ret_target.type = RESIN_TARGET_DIRECT_REG_OFFSET;
  ret_target.value.direct_reg_offset.reg = ARM_REG_LR;
  ret_target.value.direct_reg_offset.offset = 0;
  ret_target.value.direct_reg_offset.mode = RESIN_ARM_MODE_AUTO;

  /*
   * We pop the stack frame here since the actual kuser_helper will have been
   * called by a thunk which looks like this:
   *
   * thunk_EXT_FUN_ffff0fe0:
   *     mvn r0, #0xf000
   *     sub pc => SUB_ffff0fe0, r0, #0x1f
   *
   * This will result in the stack frame being pushed for the call to this
   * thunk. Since this performs a tail call, and we don't stalk the actual
   * helper, we don't instrument the eventual return instruction and hence
   * include the stack pop at that point. We therefore pop the stack here
   * to make things line up.
   */
  resin_exec_block_write_arm_pop_stack_frame (block, &ret_target, gc);
  resin_exec_block_write_arm_call_switch_block (block, &ret_target,
      RESIN_ENTRYGATE (ret), gc);
  resin_exec_block_arm_close_prolog_and_resume (block, gc);

  resin_arm_writer_put_breakpoint (cw);

  /*
   * This label is only required if we weren't able to determine at
   * instrumentation time whether the target was a kuser_helper. If we could
   * then we either emit the handler if it is, or do nothing if not.
   */
  if (target->type != RESIN_TARGET_DIRECT_ADDRESS)
    resin_arm_writer_put_label (cw, not_kuh);
#endif
}

static void
resin_exec_block_write_thumb_handle_kuser_helper (ResinExecBlock * block,
                                                const ResinBranchTarget * target,
                                                ResinGeneratorContext * gc)
{
#ifdef HAVE_LINUX
  ResinExecCtx * ctx = gc->ctx;
  ResinThumbWriter * cw = gc->thumb_writer;
  gconstpointer kuh = cw->code + 1;
  gconstpointer not_kuh = cw->code + 2;
  ResinBranchTarget ret_target;

  if (target->type == RESIN_TARGET_DIRECT_ADDRESS)
  {
    if (!resin_is_kuser_helper (target->value.direct_address.address))
      return;
  }

  if (target->type != RESIN_TARGET_DIRECT_ADDRESS)
  {
    resin_exec_ctx_write_thumb_mov_branch_target (gc->ctx,
        target, ARM_REG_R0, gc);
    resin_thumb_writer_put_call_address_with_arguments (cw,
        RESIN_ADDRESS (resin_is_kuser_helper), 1,
        RESIN_ARG_REGISTER, ARM_REG_R0);
    if ((cw->cpu_features & RESIN_CPU_THUMB2) == 0)
    {
      resin_thumb_writer_put_cmp_reg_imm (cw, ARM_REG_R0, 0);
      resin_thumb_writer_put_b_cond_label (cw, ARM_CC_NE, kuh);
    }
    else
    {
      resin_thumb_writer_put_cbnz_reg_label (cw, ARM_REG_R0, kuh);
    }
    resin_thumb_writer_put_b_label (cw, not_kuh);
    resin_thumb_writer_put_label (cw, kuh);
  }

  resin_exec_ctx_write_thumb_mov_branch_target (gc->ctx, target, ARM_REG_R0,
      gc);
  resin_thumb_writer_put_str_reg_reg_offset (cw, ARM_REG_R0, ARM_REG_R10,
      RESIN_FRAME_OFFSET_FROM_CPU_CONTEXT +
      G_STRUCT_OFFSET (ResinExecCtxFrame, kuh_target));
  resin_generator_context_put_load_real_register (gc, ARM_REG_R0, ARM_REG_LR);
  resin_thumb_writer_put_str_reg_reg_offset (cw, ARM_REG_R0, ARM_REG_R10,
      RESIN_FRAME_OFFSET_FROM_CPU_CONTEXT +
      G_STRUCT_OFFSET (ResinExecCtxFrame, spill_lr));

  resin_exec_ctx_write_thumb_load_ctx (cw, ARM_REG_R0);
  resin_thumb_writer_put_call_address_with_arguments (cw,
      RESIN_ADDRESS (resin_exec_ctx_publish_kuser_stubs), 1,
      RESIN_ARG_REGISTER, ARM_REG_R0);

  resin_exec_block_thumb_close_prolog (block, gc);

  resin_exec_ctx_write_thumb_load_frame (ctx, cw, ARM_REG_LR);
  resin_thumb_writer_put_ldr_reg_reg_offset (cw, ARM_REG_LR, ARM_REG_LR,
      G_STRUCT_OFFSET (ResinExecCtxFrame, kuh_target));
  resin_thumb_writer_put_blx_reg (cw, ARM_REG_LR);
  resin_exec_ctx_write_thumb_load_frame (ctx, cw, ARM_REG_LR);
  resin_thumb_writer_put_ldr_reg_reg_offset (cw, ARM_REG_LR, ARM_REG_LR,
      G_STRUCT_OFFSET (ResinExecCtxFrame, spill_lr));

  resin_exec_block_thumb_open_prolog (block, gc);

  ret_target.type = RESIN_TARGET_DIRECT_REG_OFFSET;
  ret_target.value.direct_reg_offset.reg = ARM_REG_LR;
  ret_target.value.direct_reg_offset.offset = 0;
  ret_target.value.direct_reg_offset.mode = RESIN_ARM_MODE_AUTO;

  resin_exec_block_write_thumb_pop_stack_frame (block, &ret_target, gc);
  resin_exec_block_write_thumb_call_switch_block (block, &ret_target,
      RESIN_ENTRYGATE (ret), gc);
  resin_exec_block_thumb_close_prolog_and_resume (block, gc);

  resin_thumb_writer_put_breakpoint (cw);

  if (target->type != RESIN_TARGET_DIRECT_ADDRESS)
    resin_thumb_writer_put_label (cw, not_kuh);
#endif
}

static void
resin_exec_block_write_arm_call_switch_block (
    ResinExecBlock * block,
    const ResinBranchTarget * target,
    ResinExecCtxReplaceCurrentBlockFunc gate,
    ResinGeneratorContext * gc)
{
  resin_exec_ctx_write_arm_mov_branch_target (gc->ctx, target, ARM_REG_R2, gc);
  resin_exec_ctx_write_arm_load_ctx (gc->arm_writer, ARM_REG_R0);
  resin_arm_writer_put_call_address_with_arguments (gc->arm_writer,
      RESIN_ADDRESS (gate), 4,
      RESIN_ARG_REGISTER, ARM_REG_R0,
      RESIN_ARG_ADDRESS, RESIN_ADDRESS (block),
      RESIN_ARG_REGISTER, ARM_REG_R2,
      RESIN_ARG_ADDRESS, RESIN_ADDRESS (gc->instruction->start));
}

static void
resin_exec_block_write_thumb_call_switch_block (
    ResinExecBlock * block,
    const ResinBranchTarget * target,
    ResinExecCtxReplaceCurrentBlockFunc gate,
    ResinGeneratorContext * gc)
{
  resin_exec_ctx_write_thumb_mov_branch_target (gc->ctx, target, ARM_REG_R2,
      gc);
  resin_exec_ctx_write_thumb_load_ctx (gc->thumb_writer, ARM_REG_R0);
  resin_thumb_writer_put_call_address_with_arguments (gc->thumb_writer,
      RESIN_ADDRESS (gate), 4,
      RESIN_ARG_REGISTER, ARM_REG_R0,
      RESIN_ARG_ADDRESS, RESIN_ADDRESS (block),
      RESIN_ARG_REGISTER, ARM_REG_R2,
      RESIN_ARG_ADDRESS, RESIN_ADDRESS (gc->instruction->start) + 1);
}

static ResinExecCtxReplaceCurrentBlockFunc
resin_select_entry_gate (const ResinBranchTarget * target,
                       ResinExecCtxReplaceCurrentBlockFunc direct_gate,
                       ResinExecCtxReplaceCurrentBlockFunc indirect_gate)
{
  return (target->type == RESIN_TARGET_DIRECT_ADDRESS)
      ? direct_gate
      : indirect_gate;
}

static void
resin_exec_block_dont_virtualize_arm_insn (ResinExecBlock * block,
                                         ResinGeneratorContext * gc)
{
  ResinExecCtx * ec = gc->ctx;
  gboolean pre_written;

  if ((ec->sink_mask & RESIN_EXEC) != 0)
  {
    resin_exec_block_arm_open_prolog (block, gc);
    resin_exec_block_write_arm_exec_event_code (block, gc);
    resin_exec_block_arm_close_prolog (block, gc);
  }

  pre_written = resin_instruction_pre_write_through (block, gc);

  resin_generator_context_lend_scratch_regs (gc,
      resin_instruction_written_scratch_mask (gc));
  resin_arm_relocator_write_all (gc->arm_relocator);
  resin_generator_context_collect_clobbered_regs (gc);

  if (!pre_written)
    resin_generator_context_write_through_insn (block, gc);
}

static void
resin_exec_block_dont_virtualize_thumb_insn (ResinExecBlock * block,
                                           ResinGeneratorContext * gc)
{
  ResinExecCtx * ec = gc->ctx;
  gboolean pre_written;

  if ((ec->sink_mask & RESIN_EXEC) != 0)
  {
    resin_exec_block_thumb_open_prolog (block, gc);
    resin_exec_block_write_thumb_exec_event_code (block, gc);
    resin_exec_block_thumb_close_prolog (block, gc);
  }

  pre_written = resin_instruction_pre_write_through (block, gc);

  resin_generator_context_lend_scratch_regs (gc,
      resin_instruction_touched_scratch_mask (gc));
  resin_thumb_relocator_write_all (gc->thumb_relocator);
  resin_generator_context_collect_clobbered_regs (gc);

  if (!pre_written)
    resin_generator_context_write_through_insn (block, gc);
}

static void
resin_exec_block_write_arm_handle_excluded (ResinExecBlock * block,
                                          const ResinBranchTarget * target,
                                          gboolean call,
                                          ResinGeneratorContext * gc)
{
  ResinArmWriter * cw = gc->arm_writer;
  gconstpointer not_excluded = cw->code + 1;
  ResinCheckExcludedFunc check;

  if (call)
    check = resin_stalker_is_call_excluding;
  else
    check = resin_stalker_is_branch_excluding;

  /*
   * If the branch target is deterministic (e.g. not based on register
   * contents). We can perform the check during instrumentation rather than at
   * runtime and omit this code if we can determine we will not enter an
   * excluded range.
   */
  if (target->type == RESIN_TARGET_DIRECT_ADDRESS)
  {
    gconstpointer address = target->value.direct_address.address;

    if (call ? !resin_exec_block_excludes_call (block, address, gc)
        : !check (gc->ctx, address))
    {
      resin_arm_relocator_skip_one (gc->arm_relocator);
      return;
    }
  }

  if (target->type != RESIN_TARGET_DIRECT_ADDRESS)
    resin_exec_block_write_arm_check_excluded (target, check, not_excluded, gc);

  if (call)
    resin_exec_block_write_arm_excluded_call (block, gc);
  else
    resin_exec_block_write_arm_excluded_jump (block, gc);

  if (target->type != RESIN_TARGET_DIRECT_ADDRESS)
    resin_arm_writer_put_label (cw, not_excluded);
}

static void
resin_exec_block_write_arm_divert_excluded_call (ResinExecBlock * block,
                                               const ResinBranchTarget * target,
                                               ResinArmWriter * fast_writer,
                                               ResinGeneratorContext * gc)
{
  ResinArmWriter * cw = gc->arm_writer;
  gconstpointer not_excluded = cw->code + 1;

  resin_exec_block_write_arm_check_excluded (target,
      resin_stalker_is_call_excluding, not_excluded, gc);
  resin_arm_writer_put_ldr_reg_address (cw, ARM_REG_PC, fast_writer->pc);

  gc->arm_writer = fast_writer;
  resin_exec_block_write_arm_excluded_call (block, gc);
  gc->arm_writer = cw;

  resin_arm_writer_put_label (cw, not_excluded);
}

static void
resin_exec_block_write_arm_check_excluded (const ResinBranchTarget * target,
                                         ResinCheckExcludedFunc check,
                                         gconstpointer not_excluded,
                                         ResinGeneratorContext * gc)
{
  ResinArmWriter * cw = gc->arm_writer;

  resin_exec_ctx_write_arm_mov_branch_target (gc->ctx, target, ARM_REG_R1, gc);
  resin_exec_ctx_write_arm_load_ctx (cw, ARM_REG_R0);
  resin_arm_writer_put_call_address_with_arguments (cw,
      RESIN_ADDRESS (check), 2,
      RESIN_ARG_REGISTER, ARM_REG_R0,
      RESIN_ARG_REGISTER, ARM_REG_R1);
  resin_arm_writer_put_cmp_reg_imm (cw, ARM_REG_R0, 0);
  resin_arm_writer_put_b_cond_label (cw, ARM_CC_EQ, not_excluded);
}

static void
resin_exec_block_write_arm_excluded_call (ResinExecBlock * block,
                                        ResinGeneratorContext * gc)
{
  ResinArmWriter * cw = gc->arm_writer;

  resin_exec_ctx_write_arm_load_ctx (cw, ARM_REG_R0);
  resin_arm_writer_put_call_address_with_arguments (cw,
      RESIN_ADDRESS (resin_exec_ctx_begin_call), 2,
      RESIN_ARG_REGISTER, ARM_REG_R0,
      RESIN_ARG_ADDRESS, RESIN_ADDRESS (gc->instruction->end));

  resin_exec_block_arm_close_prolog (block, gc);

  /* Emit the original instruction (relocated) */
  resin_generator_context_withhold_scratch_regs (gc);
  resin_arm_relocator_write_one (gc->arm_relocator);

#ifdef RESIN_HAVE_UNWIND_PC_TRANSLATION
  _resin_exec_block_add_excluded_call (block, cw->pc,
      cw->pc - RESIN_ADDRESS (block->code_start), gc->instruction->end);
#endif

  resin_exec_ctx_write_arm_sync_shadow_from_live_regs (gc->ctx, cw,
      RESIN_ADDRESS (gc->instruction->end));

  resin_exec_block_arm_open_prolog (block, gc);

  resin_exec_ctx_write_arm_load_ctx (cw, ARM_REG_R0);
  resin_arm_writer_put_call_address_with_arguments (cw,
      RESIN_ADDRESS (resin_exec_ctx_end_call), 1,
      RESIN_ARG_REGISTER, ARM_REG_R0);

  if (_resin_code_store_is_shareable (block->store))
    resin_exec_block_write_arm_departure_check (block, gc);

  resin_exec_block_write_arm_handle_continue (block, gc);
}

static void
resin_exec_block_write_arm_excluded_jump (ResinExecBlock * block,
                                        ResinGeneratorContext * gc)
{
  resin_exec_block_arm_close_prolog (block, gc);

  resin_generator_context_withhold_scratch_regs (gc);
  resin_arm_relocator_write_one (gc->arm_relocator);

  resin_exec_block_arm_open_prolog (block, gc);

  resin_exec_block_write_arm_handle_continue (block, gc);
}

static void
resin_exec_block_write_thumb_handle_excluded (ResinExecBlock * block,
                                            const ResinBranchTarget * target,
                                            gboolean call,
                                            ResinGeneratorContext * gc)
{
  ResinThumbWriter * cw = gc->thumb_writer;
  gsize unique_id = GPOINTER_TO_SIZE (cw->code) << 1;
  gconstpointer not_excluded = GSIZE_TO_POINTER (unique_id | 0);
  ResinCheckExcludedFunc check;

  if (call)
    check = resin_stalker_is_call_excluding;
  else
    check = resin_stalker_is_branch_excluding;

  if (target->type == RESIN_TARGET_DIRECT_ADDRESS)
  {
    gconstpointer address = target->value.direct_address.address;

    if (call ? !resin_exec_block_excludes_call (block, address, gc)
        : !check (gc->ctx, address))
    {
      return;
    }
  }

  if (target->type != RESIN_TARGET_DIRECT_ADDRESS)
    resin_exec_block_write_thumb_check_excluded (target, check, not_excluded, gc);

  if (call)
    resin_exec_block_write_thumb_excluded_call (block, gc);
  else
    resin_exec_block_write_thumb_excluded_jump (block, gc);

  if (target->type != RESIN_TARGET_DIRECT_ADDRESS)
    resin_thumb_writer_put_label (cw, not_excluded);
}

static void
resin_exec_block_write_thumb_divert_excluded_call (
    ResinExecBlock * block,
    const ResinBranchTarget * target,
    ResinThumbWriter * fast_writer,
    ResinGeneratorContext * gc)
{
  ResinThumbWriter * cw = gc->thumb_writer;
  gsize unique_id = GPOINTER_TO_SIZE (cw->code) << 1;
  gconstpointer not_excluded = GSIZE_TO_POINTER (unique_id | 0);

  resin_exec_block_write_thumb_check_excluded (target,
      resin_stalker_is_call_excluding, not_excluded, gc);
  resin_thumb_writer_put_ldr_reg_address (cw, ARM_REG_R0,
      fast_writer->pc | 1);
  resin_thumb_writer_put_bx_reg (cw, ARM_REG_R0);

  gc->thumb_writer = fast_writer;
  resin_exec_block_write_thumb_excluded_call (block, gc);
  gc->thumb_writer = cw;

  resin_thumb_writer_put_label (cw, not_excluded);
}

static void
resin_exec_block_write_thumb_check_excluded (const ResinBranchTarget * target,
                                           ResinCheckExcludedFunc check,
                                           gconstpointer not_excluded,
                                           ResinGeneratorContext * gc)
{
  ResinThumbWriter * cw = gc->thumb_writer;
  gsize unique_id = GPOINTER_TO_SIZE (cw->code) << 1;
  gconstpointer is_excluded = GSIZE_TO_POINTER (unique_id | 1);

  resin_exec_ctx_write_thumb_mov_branch_target (gc->ctx, target, ARM_REG_R1,
      gc);
  resin_exec_ctx_write_thumb_load_ctx (cw, ARM_REG_R0);
  resin_thumb_writer_put_call_address_with_arguments (cw,
      RESIN_ADDRESS (check), 2,
      RESIN_ARG_REGISTER, ARM_REG_R0,
      RESIN_ARG_REGISTER, ARM_REG_R1);
  if ((cw->cpu_features & RESIN_CPU_THUMB2) == 0)
  {
    resin_thumb_writer_put_cmp_reg_imm (cw, ARM_REG_R0, 0);
    resin_thumb_writer_put_b_cond_label (cw, ARM_CC_NE, is_excluded);
  }
  else
  {
    resin_thumb_writer_put_cbnz_reg_label (cw, ARM_REG_R0, is_excluded);
  }
  resin_thumb_writer_put_b_label (cw, not_excluded);
  resin_thumb_writer_put_label (cw, is_excluded);
}

static void
resin_exec_block_write_thumb_excluded_call (ResinExecBlock * block,
                                          ResinGeneratorContext * gc)
{
  ResinThumbWriter * cw = gc->thumb_writer;

  resin_exec_ctx_write_thumb_load_ctx (cw, ARM_REG_R0);
  resin_thumb_writer_put_call_address_with_arguments (cw,
      RESIN_ADDRESS (resin_exec_ctx_begin_call), 2,
      RESIN_ARG_REGISTER, ARM_REG_R0,
      RESIN_ARG_ADDRESS, RESIN_ADDRESS (gc->instruction->end + 1));

  resin_exec_block_thumb_close_prolog (block, gc);

  resin_generator_context_withhold_scratch_regs (gc);
  resin_thumb_relocator_copy_one (gc->thumb_relocator);

#ifdef RESIN_HAVE_UNWIND_PC_TRANSLATION
  _resin_exec_block_add_excluded_call (block, cw->pc,
      cw->pc - RESIN_ADDRESS (block->code_start), gc->instruction->end);
#endif

  resin_exec_ctx_write_thumb_sync_shadow_from_live_regs (gc->ctx, cw,
      RESIN_ADDRESS (gc->instruction->end) + 1);

  resin_exec_block_thumb_open_prolog (block, gc);

  resin_exec_ctx_write_thumb_load_ctx (cw, ARM_REG_R0);
  resin_thumb_writer_put_call_address_with_arguments (cw,
      RESIN_ADDRESS (resin_exec_ctx_end_call), 1,
      RESIN_ARG_REGISTER, ARM_REG_R0);

  if (_resin_code_store_is_shareable (block->store))
    resin_exec_block_write_thumb_departure_check (block, gc);

  resin_exec_block_write_thumb_handle_continue (block, gc);
}

static void
resin_exec_block_write_arm_departure_check (ResinExecBlock * block,
                                          ResinGeneratorContext * gc)
{
  ResinArmWriter * cw = gc->arm_writer;
  gconstpointer keep_following = cw->code + 1;

  resin_exec_ctx_write_arm_load_ctx (cw, ARM_REG_R0);
  resin_arm_writer_put_ldr_reg_reg_offset (cw, ARM_REG_R1, ARM_REG_R0,
      G_STRUCT_OFFSET (ResinExecCtx, state));
  resin_arm_writer_put_cmp_reg_imm (cw, ARM_REG_R1,
      RESIN_EXEC_CTX_UNFOLLOW_PENDING);
  resin_arm_writer_put_b_cond_label (cw, ARM_CC_NE, keep_following);

  resin_arm_writer_put_call_address_with_arguments (cw,
      RESIN_ADDRESS (RESIN_ENTRYGATE (jmp_imm)), 4,
      RESIN_ARG_REGISTER, ARM_REG_R0,
      RESIN_ARG_ADDRESS, RESIN_ADDRESS (block),
      RESIN_ARG_ADDRESS, RESIN_ADDRESS (gc->instruction->end),
      RESIN_ARG_ADDRESS, RESIN_ADDRESS (gc->instruction->start));
  resin_exec_block_arm_close_prolog_and_resume (block, gc);

  resin_arm_writer_put_label (cw, keep_following);
}

static void
resin_exec_block_write_thumb_departure_check (ResinExecBlock * block,
                                            ResinGeneratorContext * gc)
{
  ResinThumbWriter * cw = gc->thumb_writer;
  gconstpointer depart = cw->code + 1;
  gconstpointer keep_following = cw->code + 2;

  resin_exec_ctx_write_thumb_load_ctx (cw, ARM_REG_R0);
  resin_thumb_writer_put_ldr_reg_reg_offset (cw, ARM_REG_R1, ARM_REG_R0,
      G_STRUCT_OFFSET (ResinExecCtx, state));
  resin_thumb_writer_put_cmp_reg_imm (cw, ARM_REG_R1,
      RESIN_EXEC_CTX_UNFOLLOW_PENDING);
  resin_thumb_writer_put_b_cond_label (cw, ARM_CC_EQ, depart);
  resin_thumb_writer_put_b_label (cw, keep_following);

  resin_thumb_writer_put_label (cw, depart);
  resin_thumb_writer_put_call_address_with_arguments (cw,
      RESIN_ADDRESS (RESIN_ENTRYGATE (jmp_imm)), 4,
      RESIN_ARG_REGISTER, ARM_REG_R0,
      RESIN_ARG_ADDRESS, RESIN_ADDRESS (block),
      RESIN_ARG_ADDRESS, RESIN_ADDRESS (gc->instruction->end + 1),
      RESIN_ARG_ADDRESS, RESIN_ADDRESS (gc->instruction->start));
  resin_exec_block_thumb_close_prolog_and_resume (block, gc);

  resin_thumb_writer_put_label (cw, keep_following);
}

static void
resin_exec_block_write_thumb_excluded_jump (ResinExecBlock * block,
                                          ResinGeneratorContext * gc)
{
  resin_exec_block_thumb_close_prolog (block, gc);

  resin_generator_context_withhold_scratch_regs (gc);
  resin_thumb_relocator_copy_one (gc->thumb_relocator);

  resin_exec_block_thumb_open_prolog (block, gc);

  resin_exec_block_write_thumb_handle_continue (block, gc);
}

static void
resin_exec_block_write_arm_handle_not_taken (ResinExecBlock * block,
                                           arm_cc cc,
                                           ResinGeneratorContext * gc)
{
  ResinExecCtx * ec = gc->ctx;
  ResinArmWriter * cw = gc->arm_writer;
  gconstpointer taken = cw->code + 1;
  gsize link_offset;

  /*
   * Many ARM instructions can be conditionally executed based upon the state of
   * register flags. If our instruction is not always executed (ARM_CC_AL), we
   * emit a branch with the same condition code as the original instruction to
   * bypass the continuation handler.
   */

  if (cc == ARM_CC_AL)
    return;

  resin_arm_writer_put_b_cond_label (cw, cc, taken);

  /*
   * If the branch is not taken on account that the instruction is conditionally
   * executed, then emit any necessary events and continue execution by
   * instrumenting and vectoring to the block immediately after the conditional
   * instruction.
   */

  link_offset = resin_exec_block_write_arm_exit (block, gc);

  gc->arm_writer = gc->arm_slow_writer;

  resin_exec_block_arm_open_prolog (block, gc);

  resin_exec_ctx_write_arm_load_ctx (gc->arm_writer, ARM_REG_R0);
  resin_arm_writer_put_call_address_with_arguments (gc->arm_writer,
      RESIN_ADDRESS (RESIN_ENTRYGATE (jmp_imm)), 4,
      RESIN_ARG_REGISTER, ARM_REG_R0,
      RESIN_ARG_ADDRESS, RESIN_ADDRESS (block),
      RESIN_ARG_ADDRESS, RESIN_ADDRESS (gc->instruction->end),
      RESIN_ARG_ADDRESS, RESIN_ADDRESS (gc->instruction->start));

  if (ec->stalker->trust_threshold >= 0)
  {
    resin_exec_block_write_arm_backpatch_call (block, link_offset,
        gc->instruction->end, gc);
  }

  resin_exec_block_arm_close_prolog_and_resume (block, gc);

  gc->arm_writer = cw;

  resin_arm_writer_put_label (cw, taken);
}

static void
resin_exec_block_write_thumb_handle_not_taken (ResinExecBlock * block,
                                             arm_cc cc,
                                             arm_reg cc_reg,
                                             ResinGeneratorContext * gc)
{
  ResinExecCtx * ec = gc->ctx;
  ResinThumbWriter * cw = gc->thumb_writer;
  gconstpointer cb_not_taken = cw->code + 1;
  gconstpointer taken = cw->code + 2;
  gconstpointer not_taken = cw->code + 3;
  gsize link_offset;

  if (cc_reg != ARM_REG_INVALID)
  {
    if (cc == ARM_CC_EQ)
      resin_thumb_writer_put_cbnz_reg_label (cw, cc_reg, cb_not_taken);
    else if (cc == ARM_CC_NE)
      resin_thumb_writer_put_cbz_reg_label (cw, cc_reg, cb_not_taken);
    else
      g_assert_not_reached ();

    resin_thumb_writer_put_b_label_wide (cw, taken);

    resin_thumb_writer_put_label (cw, cb_not_taken);
  }
  else if (cc != ARM_CC_AL && (cw->cpu_features & RESIN_CPU_THUMB2) == 0)
  {
    resin_thumb_writer_commit_literals (cw);
    resin_thumb_writer_put_b_cond_label (cw, ((cc - 1) ^ 1) + 1, not_taken);
    resin_thumb_writer_put_b_label (cw, taken);
    resin_thumb_writer_put_label (cw, not_taken);
  }
  else if (cc != ARM_CC_AL)
  {
    resin_thumb_writer_put_b_cond_label_wide (cw, cc, taken);
  }

  if (cc == ARM_CC_AL)
    return;

  link_offset = resin_exec_block_write_thumb_exit (block, gc);

  gc->thumb_writer = gc->thumb_slow_writer;

  resin_exec_block_thumb_open_prolog (block, gc);

  resin_exec_ctx_write_thumb_load_ctx (gc->thumb_writer, ARM_REG_R0);
  resin_thumb_writer_put_call_address_with_arguments (gc->thumb_writer,
      RESIN_ADDRESS (RESIN_ENTRYGATE (jmp_imm)), 4,
      RESIN_ARG_REGISTER, ARM_REG_R0,
      RESIN_ARG_ADDRESS, RESIN_ADDRESS (block),
      RESIN_ARG_ADDRESS, RESIN_ADDRESS (gc->instruction->end + 1),
      RESIN_ARG_ADDRESS, RESIN_ADDRESS (gc->instruction->start + 1));

  if (ec->stalker->trust_threshold >= 0)
  {
    resin_exec_block_write_thumb_backpatch_call (block, link_offset,
        gc->instruction->end + 1, gc);
  }

  resin_exec_block_thumb_close_prolog_and_resume (block, gc);

  gc->thumb_writer = cw;

  resin_thumb_writer_put_label (cw, taken);
}

static gsize
resin_exec_block_write_arm_exit (ResinExecBlock * block,
                               ResinGeneratorContext * gc)
{
  if ((gc->ctx->sink_mask & RESIN_EXEC) != 0 &&
      (block->flags & RESIN_EXEC_BLOCK_USES_EXCLUSIVE_ACCESS) == 0)
  {
    resin_exec_block_arm_open_prolog (block, gc);
    resin_exec_block_write_arm_exec_event_code (block, gc);
    resin_exec_block_arm_close_prolog (block, gc);
  }
  else
  {
    resin_generator_context_release_borrowed_regs (block, gc);
  }

  return resin_exec_block_write_arm_link_site (block, gc);
}

static gsize
resin_exec_block_write_thumb_exit (ResinExecBlock * block,
                                 ResinGeneratorContext * gc)
{
  if ((gc->ctx->sink_mask & RESIN_EXEC) != 0 &&
      (block->flags & RESIN_EXEC_BLOCK_USES_EXCLUSIVE_ACCESS) == 0)
  {
    resin_exec_block_thumb_open_prolog (block, gc);
    resin_exec_block_write_thumb_exec_event_code (block, gc);
    resin_exec_block_thumb_close_prolog (block, gc);
  }
  else
  {
    resin_generator_context_release_borrowed_regs (block, gc);
  }

  return resin_exec_block_write_thumb_link_site (block, gc);
}

static gsize
resin_exec_block_write_arm_link_site (ResinExecBlock * block,
                                    ResinGeneratorContext * gc)
{
  ResinArmWriter * cw = gc->arm_writer;
  ResinAddress slow_code = gc->arm_slow_writer->pc;
  gsize link_offset;

  resin_arm_writer_commit_literals (cw);

  resin_arm_writer_put_instruction (cw, 0xe51ff004); /* ldr pc, [pc, #-4] */
  link_offset = cw->pc - RESIN_ADDRESS (block->code_start);
  _resin_arm_writer_put_address (cw, slow_code);

  return link_offset;
}

static gsize
resin_exec_block_write_thumb_link_site (ResinExecBlock * block,
                                      ResinGeneratorContext * gc)
{
  ResinThumbWriter * cw = gc->thumb_writer;
  ResinAddress slow_code = gc->thumb_slow_writer->pc | 1;
  gsize link_offset;

  resin_thumb_writer_commit_literals (cw);

  if ((cw->cpu_features & RESIN_CPU_THUMB2) == 0)
  {
    resin_thumb_writer_put_arm_veneer_entry (cw);
    resin_thumb_writer_put_arm_instruction (cw,
        0xe51ff004); /* ldr pc, [pc, #-4] */
  }
  else
  {
    if (cw->pc % 4 != 0)
      resin_thumb_writer_put_nop (cw);
    resin_thumb_writer_put_instruction_wide (cw,
        0xf8df, 0xf000); /* ldr pc, [pc] */
  }
  link_offset = cw->pc - RESIN_ADDRESS (block->code_start);
  _resin_thumb_writer_put_address (cw, slow_code);

  return link_offset;
}

static gsize
resin_exec_block_write_arm_call_link_site (ResinExecBlock * block,
                                         gpointer ret_real_address,
                                         ResinGeneratorContext * gc)
{
  ResinArmWriter * cw = gc->arm_writer;
  ResinAddress slow_code = gc->arm_slow_writer->pc;
  gsize link_offset;

  resin_arm_writer_commit_literals (cw);

  resin_arm_writer_put_instruction (cw, 0xe59fe004); /* ldr lr, [pc, #4]  */
  resin_arm_writer_put_instruction (cw, 0xe51ff004); /* ldr pc, [pc, #-4] */
  link_offset = cw->pc - RESIN_ADDRESS (block->code_start);
  _resin_arm_writer_put_address (cw, slow_code);
  _resin_arm_writer_put_address (cw, RESIN_ADDRESS (ret_real_address));

  return link_offset;
}

static gsize
resin_exec_block_write_thumb_call_link_site (ResinExecBlock * block,
                                           gpointer ret_real_address,
                                           ResinGeneratorContext * gc)
{
  ResinThumbWriter * cw = gc->thumb_writer;
  ResinAddress slow_code = gc->thumb_slow_writer->pc | 1;
  gsize link_offset;

  resin_thumb_writer_commit_literals (cw);

  if ((cw->cpu_features & RESIN_CPU_THUMB2) == 0)
  {
    resin_thumb_writer_put_arm_veneer_entry (cw);
    resin_thumb_writer_put_arm_instruction (cw,
        0xe59fe004); /* ldr lr, [pc, #4]  */
    resin_thumb_writer_put_arm_instruction (cw,
        0xe51ff004); /* ldr pc, [pc, #-4] */
  }
  else
  {
    if (cw->pc % 4 != 0)
      resin_thumb_writer_put_nop (cw);
    resin_thumb_writer_put_instruction_wide (cw,
        0xf8df, 0xe008); /* ldr lr, [pc, #8] */
    resin_thumb_writer_put_instruction_wide (cw,
        0xf8df, 0xf000); /* ldr pc, [pc] */
  }
  link_offset = cw->pc - RESIN_ADDRESS (block->code_start);
  _resin_thumb_writer_put_address (cw, slow_code);
  _resin_thumb_writer_put_address (cw, RESIN_ADDRESS (ret_real_address));

  return link_offset;
}

static void
resin_exec_block_write_arm_backpatch_call (ResinExecBlock * block,
                                         gsize link_offset,
                                         gconstpointer target,
                                         ResinGeneratorContext * gc)
{
  ResinArmWriter * cw = gc->arm_writer;

  resin_exec_block_note_link (block, link_offset, target);

  resin_exec_ctx_write_arm_load_ctx (cw, ARM_REG_R4);
  resin_arm_writer_put_ldr_reg_reg_offset (cw, ARM_REG_R5, ARM_REG_R4,
      G_STRUCT_OFFSET (ResinExecCtx, current_block));

  resin_arm_writer_put_call_address_with_arguments (cw,
      RESIN_ADDRESS (resin_exec_ctx_backpatch_arm_branch_to_current), 5,
      RESIN_ARG_REGISTER, ARM_REG_R5,
      RESIN_ARG_REGISTER, ARM_REG_R4,
      RESIN_ARG_ADDRESS, RESIN_ADDRESS (block),
      RESIN_ARG_ADDRESS, RESIN_ADDRESS (gc->instruction->start),
      RESIN_ARG_ADDRESS, RESIN_ADDRESS (link_offset));
}

static void
resin_exec_block_write_thumb_backpatch_call (ResinExecBlock * block,
                                           gsize link_offset,
                                           gconstpointer target,
                                           ResinGeneratorContext * gc)
{
  ResinThumbWriter * cw = gc->thumb_writer;

  resin_exec_block_note_link (block, link_offset, target);

  resin_exec_ctx_write_thumb_load_ctx (cw, ARM_REG_R4);
  resin_thumb_writer_put_ldr_reg_reg_offset (cw, ARM_REG_R5, ARM_REG_R4,
      G_STRUCT_OFFSET (ResinExecCtx, current_block));

  resin_thumb_writer_put_call_address_with_arguments (cw,
      RESIN_ADDRESS (resin_exec_ctx_backpatch_thumb_branch_to_current), 5,
      RESIN_ARG_REGISTER, ARM_REG_R5,
      RESIN_ARG_REGISTER, ARM_REG_R4,
      RESIN_ARG_ADDRESS, RESIN_ADDRESS (block),
      RESIN_ARG_ADDRESS, RESIN_ADDRESS (gc->instruction->start),
      RESIN_ARG_ADDRESS, RESIN_ADDRESS (link_offset));
}

static void
resin_exec_block_note_link (ResinExecBlock * block,
                          gsize link_offset,
                          gconstpointer target)
{
  _resin_block_recorder_note_link (&block->store->recorder, block,
      RESIN_ADDRESS (block->code_start) + link_offset, target);
}

static void
resin_exec_block_write_arm_handle_continue (ResinExecBlock * block,
                                          ResinGeneratorContext * gc)
{
  /*
   * Use the address of the end of the current instruction as the address of the
   * next block to execute. This is the case after handling a call instruction
   * to an excluded range whereby upon return you want to continue with the next
   * instruction, or when a conditional instruction is not executed resulting in
   * a branch not being taken. Instrument the block and then vector to it.
   */

  if (gc->arm_writer != gc->arm_slow_writer)
  {
    resin_exec_block_arm_close_prolog (block, gc);
    resin_exec_block_write_arm_continuation (block, gc->instruction->end, gc);
    return;
  }

  resin_exec_block_write_arm_call_continuation_gate (block,
      gc->instruction->end, gc);

  resin_exec_block_arm_close_prolog_and_resume (block, gc);
}

static void
resin_exec_block_write_thumb_handle_continue (ResinExecBlock * block,
                                            ResinGeneratorContext * gc)
{
  if (gc->thumb_writer != gc->thumb_slow_writer)
  {
    resin_exec_block_thumb_close_prolog (block, gc);
    resin_exec_block_write_thumb_continuation (block, gc->instruction->end + 1,
        gc);
    return;
  }

  resin_exec_block_write_thumb_call_continuation_gate (block,
      gc->instruction->end + 1, gc);

  resin_exec_block_thumb_close_prolog_and_resume (block, gc);
}

static void
resin_exec_block_write_arm_continuation (ResinExecBlock * block,
                                       gpointer real_address,
                                       ResinGeneratorContext * gc)
{
  ResinArmWriter * cw = gc->arm_writer;
  gsize link_offset;

  link_offset = resin_exec_block_write_arm_link_site (block, gc);

  gc->arm_writer = gc->arm_slow_writer;

  resin_exec_block_arm_open_prolog (block, gc);

  resin_exec_block_write_arm_call_continuation_gate (block, real_address, gc);

  if (gc->ctx->stalker->trust_threshold >= 0)
  {
    resin_exec_block_write_arm_backpatch_call (block, link_offset, real_address,
        gc);
  }

  resin_exec_block_arm_close_prolog_and_resume (block, gc);

  gc->arm_writer = cw;
}

static void
resin_exec_block_write_thumb_continuation (ResinExecBlock * block,
                                         gpointer real_address,
                                         ResinGeneratorContext * gc)
{
  ResinThumbWriter * cw = gc->thumb_writer;
  gsize link_offset;

  link_offset = resin_exec_block_write_thumb_link_site (block, gc);

  gc->thumb_writer = gc->thumb_slow_writer;

  resin_exec_block_thumb_open_prolog (block, gc);

  resin_exec_block_write_thumb_call_continuation_gate (block, real_address, gc);

  if (gc->ctx->stalker->trust_threshold >= 0)
  {
    resin_exec_block_write_thumb_backpatch_call (block, link_offset,
        real_address, gc);
  }

  resin_exec_block_thumb_close_prolog_and_resume (block, gc);

  gc->thumb_writer = cw;
}

static void
resin_exec_block_write_arm_call_continuation_gate (ResinExecBlock * block,
                                                 gpointer real_address,
                                                 ResinGeneratorContext * gc)
{
  resin_exec_ctx_write_arm_load_ctx (gc->arm_writer, ARM_REG_R0);
  resin_arm_writer_put_call_address_with_arguments (gc->arm_writer,
      RESIN_ADDRESS (RESIN_ENTRYGATE (jmp_continuation)), 4,
      RESIN_ARG_REGISTER, ARM_REG_R0,
      RESIN_ARG_ADDRESS, RESIN_ADDRESS (block),
      RESIN_ARG_ADDRESS, RESIN_ADDRESS (real_address),
      RESIN_ARG_ADDRESS, RESIN_ADDRESS (gc->instruction->start));
}

static void
resin_exec_block_write_thumb_call_continuation_gate (ResinExecBlock * block,
                                                   gpointer real_address,
                                                   ResinGeneratorContext * gc)
{
  resin_exec_ctx_write_thumb_load_ctx (gc->thumb_writer, ARM_REG_R0);
  resin_thumb_writer_put_call_address_with_arguments (gc->thumb_writer,
      RESIN_ADDRESS (RESIN_ENTRYGATE (jmp_continuation)), 4,
      RESIN_ARG_REGISTER, ARM_REG_R0,
      RESIN_ARG_ADDRESS, RESIN_ADDRESS (block),
      RESIN_ARG_ADDRESS, RESIN_ADDRESS (real_address),
      RESIN_ARG_ADDRESS, RESIN_ADDRESS (gc->instruction->start + 1));
}

static void
resin_exec_block_write_arm_handle_writeback (ResinExecBlock * block,
                                           const ResinWriteback * writeback,
                                           ResinGeneratorContext * gc)
{
  ResinArmWriter * cw = gc->arm_writer;
  gssize offset;

  if (writeback->target == ARM_REG_INVALID)
    return;

  offset = writeback->offset;
  resin_generator_context_put_load_real_register (gc, ARM_REG_R0,
      writeback->target);
  if (offset >= 0)
    resin_arm_writer_put_add_reg_u32 (cw, ARM_REG_R0, offset);
  else
    resin_arm_writer_put_sub_reg_u32 (cw, ARM_REG_R0, -offset);
  resin_generator_context_put_store_real_register (gc, writeback->target,
      ARM_REG_R0);
}

static void
resin_exec_block_write_thumb_handle_writeback (ResinExecBlock * block,
                                             const ResinWriteback * writeback,
                                             ResinGeneratorContext * gc)
{
  ResinThumbWriter * cw = gc->thumb_writer;
  gssize offset;

  if (writeback->target == ARM_REG_INVALID)
    return;

  offset = writeback->offset;

  resin_generator_context_put_load_real_register (gc, ARM_REG_R0,
      writeback->target);
  if (offset >= 0)
    resin_thumb_writer_put_add_reg_imm (cw, ARM_REG_R0, offset);
  else
    resin_thumb_writer_put_sub_reg_imm (cw, ARM_REG_R0, -offset);
  resin_generator_context_put_store_real_register (gc, writeback->target,
      ARM_REG_R0);
}

static void
resin_exec_block_write_arm_call_event_code (ResinExecBlock * block,
                                          const ResinBranchTarget * target,
                                          ResinGeneratorContext * gc)
{
  resin_exec_ctx_write_arm_mov_branch_target (gc->ctx, target, ARM_REG_R2, gc);
  resin_exec_ctx_write_arm_load_ctx (gc->arm_writer, ARM_REG_R0);
  resin_arm_writer_put_call_address_with_arguments (gc->arm_writer,
      RESIN_ADDRESS (resin_exec_ctx_emit_call_event), 4,
      RESIN_ARG_REGISTER, ARM_REG_R0,
      RESIN_ARG_ADDRESS, RESIN_ADDRESS (gc->instruction->start),
      RESIN_ARG_REGISTER, ARM_REG_R2,
      RESIN_ARG_REGISTER, ARM_REG_R10);
}

static void
resin_exec_block_write_thumb_call_event_code (ResinExecBlock * block,
                                            const ResinBranchTarget * target,
                                            ResinGeneratorContext * gc)
{
  resin_exec_ctx_write_thumb_mov_branch_target (gc->ctx, target, ARM_REG_R2,
      gc);
  resin_exec_ctx_write_thumb_load_ctx (gc->thumb_writer, ARM_REG_R0);
  resin_thumb_writer_put_call_address_with_arguments (gc->thumb_writer,
      RESIN_ADDRESS (resin_exec_ctx_emit_call_event), 4,
      RESIN_ARG_REGISTER, ARM_REG_R0,
      RESIN_ARG_ADDRESS, RESIN_ADDRESS (gc->instruction->start + 1),
      RESIN_ARG_REGISTER, ARM_REG_R2,
      RESIN_ARG_REGISTER, ARM_REG_R10);
}

static void
resin_exec_block_write_arm_ret_event_code (ResinExecBlock * block,
                                         const ResinBranchTarget * target,
                                         ResinGeneratorContext * gc)
{
  resin_exec_ctx_write_arm_mov_branch_target (gc->ctx, target, ARM_REG_R2, gc);
  resin_exec_ctx_write_arm_load_ctx (gc->arm_writer, ARM_REG_R0);
  resin_arm_writer_put_call_address_with_arguments (gc->arm_writer,
      RESIN_ADDRESS (resin_exec_ctx_emit_ret_event), 4,
      RESIN_ARG_REGISTER, ARM_REG_R0,
      RESIN_ARG_ADDRESS, RESIN_ADDRESS (gc->instruction->start),
      RESIN_ARG_REGISTER, ARM_REG_R2,
      RESIN_ARG_REGISTER, ARM_REG_R10);
}

static void
resin_exec_block_write_thumb_ret_event_code (ResinExecBlock * block,
                                           const ResinBranchTarget * target,
                                           ResinGeneratorContext * gc)
{
  resin_exec_ctx_write_thumb_mov_branch_target (gc->ctx, target, ARM_REG_R2,
      gc);
  resin_exec_ctx_write_thumb_load_ctx (gc->thumb_writer, ARM_REG_R0);
  resin_thumb_writer_put_call_address_with_arguments (gc->thumb_writer,
      RESIN_ADDRESS (resin_exec_ctx_emit_ret_event), 4,
      RESIN_ARG_REGISTER, ARM_REG_R0,
      RESIN_ARG_ADDRESS, RESIN_ADDRESS (gc->instruction->start + 1),
      RESIN_ARG_REGISTER, ARM_REG_R2,
      RESIN_ARG_REGISTER, ARM_REG_R10);
}

static void
resin_exec_block_write_arm_exec_event_code (ResinExecBlock * block,
                                          ResinGeneratorContext * gc)
{
  if ((block->flags & RESIN_EXEC_BLOCK_USES_EXCLUSIVE_ACCESS) != 0)
    return;

  resin_exec_ctx_write_arm_load_ctx (gc->arm_writer, ARM_REG_R0);
  resin_arm_writer_put_call_address_with_arguments (gc->arm_writer,
      RESIN_ADDRESS (resin_exec_ctx_emit_exec_event), 3,
      RESIN_ARG_REGISTER, ARM_REG_R0,
      RESIN_ARG_ADDRESS, RESIN_ADDRESS (gc->instruction->start),
      RESIN_ARG_REGISTER, ARM_REG_R10);
}

static void
resin_exec_block_write_thumb_exec_event_code (ResinExecBlock * block,
                                            ResinGeneratorContext * gc)
{
  if ((block->flags & RESIN_EXEC_BLOCK_USES_EXCLUSIVE_ACCESS) != 0)
    return;

  resin_exec_ctx_write_thumb_load_ctx (gc->thumb_writer, ARM_REG_R0);
  resin_thumb_writer_put_call_address_with_arguments (gc->thumb_writer,
      RESIN_ADDRESS (resin_exec_ctx_emit_exec_event), 3,
      RESIN_ARG_REGISTER, ARM_REG_R0,
      RESIN_ARG_ADDRESS, RESIN_ADDRESS (gc->instruction->start + 1),
      RESIN_ARG_REGISTER, ARM_REG_R10);
}

static void
resin_exec_block_write_arm_block_event_code (ResinExecBlock * block,
                                           ResinGeneratorContext * gc)
{
  resin_exec_ctx_write_arm_load_ctx (gc->arm_writer, ARM_REG_R0);
  resin_arm_writer_put_call_address_with_arguments (gc->arm_writer,
      RESIN_ADDRESS (resin_exec_ctx_emit_block_event), 3,
      RESIN_ARG_REGISTER, ARM_REG_R0,
      RESIN_ARG_ADDRESS, RESIN_ADDRESS (block),
      RESIN_ARG_REGISTER, ARM_REG_R10);
}

static void
resin_exec_block_write_thumb_block_event_code (ResinExecBlock * block,
                                             ResinGeneratorContext * gc)
{
  resin_exec_ctx_write_thumb_load_ctx (gc->thumb_writer, ARM_REG_R0);
  resin_thumb_writer_put_call_address_with_arguments (gc->thumb_writer,
      RESIN_ADDRESS (resin_exec_ctx_emit_block_event), 3,
      RESIN_ARG_REGISTER, ARM_REG_R0,
      RESIN_ARG_ADDRESS, RESIN_ADDRESS (block),
      RESIN_ARG_REGISTER, ARM_REG_R10);
}

static gboolean
resin_exec_ctx_tracks_depth (ResinExecCtx * ctx)
{
  return (ctx->sink_mask & (RESIN_CALL | RESIN_RET)) != 0;
}

static void
resin_exec_block_write_arm_push_stack_frame (ResinExecBlock * block,
                                           gpointer ret_real_address,
                                           ResinGeneratorContext * gc)
{
  if (!resin_exec_ctx_tracks_depth (gc->ctx))
    return;

  resin_exec_ctx_write_arm_load_ctx (gc->arm_writer, ARM_REG_R0);
  resin_arm_writer_put_call_address_with_arguments (gc->arm_writer,
      RESIN_ADDRESS (resin_exec_block_push_stack_frame), 2,
      RESIN_ARG_REGISTER, ARM_REG_R0,
      RESIN_ARG_ADDRESS, RESIN_ADDRESS (ret_real_address));
}

static void
resin_exec_block_write_thumb_push_stack_frame (ResinExecBlock * block,
                                             gpointer ret_real_address,
                                             ResinGeneratorContext * gc)
{
  if (!resin_exec_ctx_tracks_depth (gc->ctx))
    return;

  resin_exec_ctx_write_thumb_load_ctx (gc->thumb_writer, ARM_REG_R0);
  resin_thumb_writer_put_call_address_with_arguments (gc->thumb_writer,
      RESIN_ADDRESS (resin_exec_block_push_stack_frame), 2,
      RESIN_ARG_REGISTER, ARM_REG_R0,
      RESIN_ARG_ADDRESS, RESIN_ADDRESS (ret_real_address));
}

static void
resin_exec_block_push_stack_frame (ResinExecCtx * ctx,
                                 gpointer ret_real_address)
{
  if (ctx->current_frame != ctx->frames)
  {
    ctx->current_frame->real_address = ret_real_address;
    ctx->current_frame--;
  }
}

static void
resin_exec_block_write_arm_pop_stack_frame (ResinExecBlock * block,
                                          const ResinBranchTarget * target,
                                          ResinGeneratorContext * gc)
{
  if (!resin_exec_ctx_tracks_depth (gc->ctx))
    return;

  resin_exec_ctx_write_arm_mov_branch_target (gc->ctx, target, ARM_REG_R1, gc);
  resin_exec_ctx_write_arm_load_ctx (gc->arm_writer, ARM_REG_R0);
  resin_arm_writer_put_call_address_with_arguments (gc->arm_writer,
      RESIN_ADDRESS (resin_exec_block_pop_stack_frame), 2,
      RESIN_ARG_REGISTER, ARM_REG_R0,
      RESIN_ARG_REGISTER, ARM_REG_R1);
}

static void
resin_exec_block_write_thumb_pop_stack_frame (ResinExecBlock * block,
                                            const ResinBranchTarget * target,
                                            ResinGeneratorContext * gc)
{
  if (!resin_exec_ctx_tracks_depth (gc->ctx))
    return;

  resin_exec_ctx_write_thumb_mov_branch_target (gc->ctx, target, ARM_REG_R1,
      gc);
  resin_exec_ctx_write_thumb_load_ctx (gc->thumb_writer, ARM_REG_R0);
  resin_thumb_writer_put_call_address_with_arguments (gc->thumb_writer,
      RESIN_ADDRESS (resin_exec_block_pop_stack_frame), 2,
      RESIN_ARG_REGISTER, ARM_REG_R0,
      RESIN_ARG_REGISTER, ARM_REG_R1);
}

static void
resin_exec_block_pop_stack_frame (ResinExecCtx * ctx,
                                gpointer ret_real_address)
{
  /*
   * Since with ARM32, there is no clear CALL and RET instructions, it is
   * difficult to determine the difference between instructions being used to
   * perform a CALL, a BRANCH or a RETURN. We therefore check to see if the
   * target address is the return address from a previous call instruction to
   * determine whether to pop the frame from the stack. Note, however, that this
   * approach may not work in the event that the user be allowed to make
   * call-outs to modify the control flow.
   */
  if (ctx->current_frame != ctx->first_frame)
  {
    ResinExecFrame * next_frame = ctx->current_frame + 1;
    if (next_frame->real_address == ret_real_address)
      ctx->current_frame = next_frame;
  }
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
          resin_exec_block_encode_instruction_pointer (block, block->real_start)))
  {
    block->store->recorder.cacheable = FALSE;

    if ((block->flags & RESIN_EXEC_BLOCK_THUMB) != 0)
      resin_exec_block_write_thumb_call_probe_code (block, gc);
    else
      resin_exec_block_write_arm_call_probe_code (block, gc);
  }

  resin_spinlock_release (&stalker->probe_lock);
}

static void
resin_exec_block_write_arm_call_probe_code (ResinExecBlock * block,
                                          ResinGeneratorContext * gc)
{
  resin_exec_block_arm_open_prolog (block, gc);
  resin_exec_ctx_write_arm_load_ctx (gc->arm_writer, ARM_REG_R4);
  resin_arm_writer_put_call_address_with_arguments (gc->arm_writer,
      RESIN_ADDRESS (resin_exec_block_invoke_call_probes), 3,
      RESIN_ARG_ADDRESS, RESIN_ADDRESS (block),
      RESIN_ARG_REGISTER, ARM_REG_R4,
      RESIN_ARG_REGISTER, ARM_REG_R10);
  resin_exec_block_arm_close_prolog (block, gc);
}

static void
resin_exec_block_write_thumb_call_probe_code (ResinExecBlock * block,
                                            ResinGeneratorContext * gc)
{
  resin_exec_block_thumb_open_prolog (block, gc);
  resin_exec_ctx_write_thumb_load_ctx (gc->thumb_writer, ARM_REG_R4);
  resin_thumb_writer_put_call_address_with_arguments (gc->thumb_writer,
      RESIN_ADDRESS (resin_exec_block_invoke_call_probes), 3,
      RESIN_ARG_ADDRESS, RESIN_ADDRESS (block),
      RESIN_ARG_REGISTER, ARM_REG_R4,
      RESIN_ARG_REGISTER, ARM_REG_R10);
  resin_exec_block_thumb_close_prolog (block, gc);
}

static void
resin_exec_block_invoke_call_probes (ResinExecBlock * block,
                                   ResinExecCtx * ctx,
                                   ResinCpuContext * cpu_context)
{
  ResinStalker * stalker = ctx->stalker;
  gpointer target_address;
  ResinCallProbe ** probes_copy;
  guint num_probes, i;
  ResinCallDetails d;

  target_address =
      resin_exec_block_encode_instruction_pointer (block, block->real_start);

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

  cpu_context->pc = GPOINTER_TO_SIZE (block->real_start);

  for (i = 0; i != num_probes; i++)
  {
    ResinCallProbe * probe = probes_copy[i];

    probe->callback (&d, probe->user_data);

    resin_call_probe_unref (probe);
  }

  resin_exec_ctx_seed_scratch_shadow_from_cpu_context (ctx, cpu_context);
}

static void
resin_exec_block_arm_open_prolog (ResinExecBlock * block,
                                ResinGeneratorContext * gc)
{
  resin_generator_context_release_borrowed_regs (block, gc);
  resin_exec_ctx_write_arm_prolog (gc->ctx, gc->arm_writer,
      RESIN_ARM_PROLOG_ATTACHED);
}

static void
resin_exec_block_thumb_open_prolog (ResinExecBlock * block,
                                  ResinGeneratorContext * gc)
{
  resin_generator_context_release_borrowed_regs (block, gc);
  resin_exec_ctx_write_thumb_prolog (gc->ctx, gc->thumb_writer);
}

static void
resin_exec_block_arm_close_prolog (ResinExecBlock * block,
                                 ResinGeneratorContext * gc)
{
  resin_exec_ctx_write_arm_epilog (gc->ctx, gc->arm_writer);
}

static void
resin_exec_block_thumb_close_prolog (ResinExecBlock * block,
                                   ResinGeneratorContext * gc)
{
  resin_exec_ctx_write_thumb_epilog (gc->ctx, gc->thumb_writer);
}

static void
resin_exec_block_arm_close_prolog_and_resume (ResinExecBlock * block,
                                            ResinGeneratorContext * gc)
{
  resin_exec_ctx_write_arm_epilog_and_resume (gc->ctx, gc->arm_writer);
}

static void
resin_exec_block_thumb_close_prolog_and_resume (ResinExecBlock * block,
                                              ResinGeneratorContext * gc)
{
  resin_exec_ctx_write_thumb_epilog_and_resume (gc->ctx, gc->thumb_writer);
}

static gpointer
resin_find_thread_exit_implementation (void)
{
#if defined (HAVE_GLIBC)
  return _resin_linux_find_thread_terminate_impl ();
#elif defined (HAVE_ANDROID) || defined (HAVE_QNX)
  return GSIZE_TO_POINTER (resin_module_find_export_by_name (
        resin_process_get_libc_module (),
        "pthread_exit"));
#elif defined (G_OS_NONE)
  return resin_barebone_query_thread_exit_routine ();
#else
  return NULL;
#endif
}

static gpointer
resin_strip_thumb_bit (gpointer address)
{
  return GSIZE_TO_POINTER (GPOINTER_TO_SIZE (address) & ~0x1);
}

static gboolean
resin_is_thumb (gconstpointer address)
{
  return (GPOINTER_TO_SIZE (address) & 0x1) != 0;
}

static gboolean
resin_is_kuser_helper (gconstpointer address)
{
#ifdef HAVE_LINUX
  guint i;

  for (i = 0; i != G_N_ELEMENTS (resin_kuser_helpers); i++)
  {
    if (GPOINTER_TO_SIZE (address) == resin_kuser_helpers[i])
      return TRUE;
  }
#endif

  return FALSE;
}

static gboolean
resin_is_exclusive_load_insn (const cs_insn * insn)
{
  switch (insn->id)
  {
    case ARM_INS_LDAEX:
    case ARM_INS_LDAEXB:
    case ARM_INS_LDAEXD:
    case ARM_INS_LDAEXH:
    case ARM_INS_LDREX:
    case ARM_INS_LDREXB:
    case ARM_INS_LDREXD:
    case ARM_INS_LDREXH:
      return TRUE;
    default:
      return FALSE;
  }
}

static gboolean
resin_is_exclusive_store_insn (const cs_insn * insn)
{
  switch (insn->id)
  {
    case ARM_INS_STREX:
    case ARM_INS_STREXB:
    case ARM_INS_STREXD:
    case ARM_INS_STREXH:
    case ARM_INS_STLEX:
    case ARM_INS_STLEXB:
    case ARM_INS_STLEXD:
    case ARM_INS_STLEXH:
      return TRUE;
    default:
      return FALSE;
  }
}

static guint
resin_count_bits_set (guint16 value)
{
#if defined (HAVE_POPCOUNT)
  return __builtin_popcount (value);
#else
  guint num_ones = 0;
  guint16 bits = value;
  guint i;

  for (i = 0; i != 16; i++)
  {
    if ((bits & 1) == 1)
      num_ones++;
    bits >>= 1;
  }

  return num_ones;
#endif
}
