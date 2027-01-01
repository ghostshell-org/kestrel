/*
 * Copyright (C) 2010-2024 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#include "resinarmrelocator.h"

#include "resinarmreg.h"
#include "resinmemory.h"

#define RESIN_MAX_INPUT_INSN_COUNT (100)

typedef struct _ResinCodeGenCtx ResinCodeGenCtx;

struct _ResinCodeGenCtx
{
  const cs_insn * insn;
  cs_arm * detail;
  ResinAddress pc;

  ResinArmWriter * output;
};

static gboolean resin_arm_branch_is_unconditional (const cs_insn * insn);
static gboolean resin_arm_insn_is_conditional_and_pc_relative (
    const cs_insn * insn);
static gboolean resin_arm_insn_reads_pc (const cs_insn * insn);
static gboolean resin_reg_dest_is_pc (const cs_insn * insn);
static gboolean resin_reg_list_contains_pc (const cs_insn * insn,
    guint8 start_index);

static gboolean resin_arm_relocator_borrow_scratch_regs (ResinArmRelocator * self,
    ResinCodeGenCtx * ctx, arm_reg * regs, guint n_regs);
static gboolean resin_arm_insn_references_reg (ResinArmRelocator * self,
    const cs_insn * insn, arm_reg reg);
static void resin_arm_relocator_put_scratch_into_dst (ResinCodeGenCtx * ctx,
    arm_reg scratch_reg);
static void resin_arm_relocator_put_add_original_pc (ResinArmRelocator * self,
    ResinCodeGenCtx * ctx, arm_reg target, guint16 busy_regs);
static void resin_arm_relocator_put_sub_original_pc (ResinArmRelocator * self,
    ResinCodeGenCtx * ctx, arm_reg target);
static gboolean resin_arm_relocator_put_original_pc_into_scratch (
    ResinArmRelocator * self, ResinCodeGenCtx * ctx, guint16 busy_regs,
    arm_reg * pc_reg);
static gconstpointer resin_arm_relocator_put_skip_unless_condition (
    ResinArmRelocator * self, ResinCodeGenCtx * ctx);
static gboolean resin_arm_relocator_rewrite_ldr (ResinArmRelocator * self,
    ResinCodeGenCtx * ctx);
static gboolean resin_arm_relocator_rewrite_vldr (ResinArmRelocator * self,
    ResinCodeGenCtx * ctx);
static gboolean resin_arm_relocator_rewrite_str (ResinArmRelocator * self,
    ResinCodeGenCtx * ctx);
static gboolean resin_arm_relocator_rewrite_stm (ResinArmRelocator * self,
    ResinCodeGenCtx * ctx);
static gboolean resin_arm_relocator_borrow_stored_scratch_reg (
    ResinArmRelocator * self, arm_reg base_reg, arm_reg * reg);
static gboolean resin_arm_relocator_rewrite_mov (ResinArmRelocator * self,
    ResinCodeGenCtx * ctx);
static gboolean resin_arm_relocator_rewrite_add (ResinArmRelocator * self,
    ResinCodeGenCtx * ctx);
static gboolean resin_arm_relocator_rewrite_sub (ResinArmRelocator * self,
    ResinCodeGenCtx * ctx);
static void resin_arm_relocator_put_original_value (ResinCodeGenCtx * ctx,
    arm_reg dst_reg, arm_reg src_reg, arm_shifter shift, guint16 shift_value,
    guint32 pushed_size);
static gboolean resin_arm_relocator_rewrite_b (ResinArmRelocator * self,
    cs_mode target_mode, ResinCodeGenCtx * ctx);
static gboolean resin_arm_relocator_rewrite_bl (ResinArmRelocator * self,
    cs_mode target_mode, ResinCodeGenCtx * ctx);
static gboolean resin_arm_relocator_rewrite_by_substitution (
    ResinArmRelocator * self, ResinCodeGenCtx * ctx);
static gboolean resin_arm_insn_can_be_substituted (const cs_insn * insn);
static arm_reg resin_arm_relocator_pick_destination (ResinArmRelocator * self,
    ResinCodeGenCtx * ctx);
static gboolean resin_arm_insn_writes_pc (const cs_insn * insn);
static gboolean resin_arm_relocator_put_substitute_on_stack (
    ResinArmRelocator * self, ResinCodeGenCtx * ctx);
static gboolean resin_arm_insn_compute_gap_below_sp (const cs_insn * insn,
    guint32 * gap_size);
static gboolean resin_arm_insn_writes_sp (const cs_insn * insn);
static arm_reg resin_arm_relocator_pick_unreferenced (ResinArmRelocator * self,
    const cs_insn * insn, arm_reg taken_reg);
static gboolean resin_arm_relocator_substitute (ResinArmRelocator * self,
    const cs_insn * insn, arm_reg pc_reg, arm_reg sp_reg, guint32 * word);
static gboolean resin_arm_relocator_decodes_as_substitute (
    ResinArmRelocator * self, guint32 candidate, const cs_insn * original,
    arm_reg pc_reg, arm_reg sp_reg, cs_insn * decoded);
static gboolean resin_arm_reg_is_substitute (arm_reg original,
    arm_reg candidate, arm_reg pc_reg, arm_reg sp_reg);
static gboolean resin_arm_insn_references_any (const cs_insn * insn,
    arm_reg reg);
static guint32 resin_arm_insn_read_word (const cs_insn * insn);

ResinArmRelocator *
resin_arm_relocator_new (gconstpointer input_code,
                       ResinArmWriter * output)
{
  ResinArmRelocator * relocator;

  relocator = g_slice_new (ResinArmRelocator);

  resin_arm_relocator_init (relocator, input_code, output);

  return relocator;
}

ResinArmRelocator *
resin_arm_relocator_ref (ResinArmRelocator * relocator)
{
  g_atomic_int_inc (&relocator->ref_count);

  return relocator;
}

void
resin_arm_relocator_unref (ResinArmRelocator * relocator)
{
  if (g_atomic_int_dec_and_test (&relocator->ref_count))
  {
    resin_arm_relocator_clear (relocator);

    g_slice_free (ResinArmRelocator, relocator);
  }
}

void
resin_arm_relocator_init (ResinArmRelocator * relocator,
                        gconstpointer input_code,
                        ResinArmWriter * output)
{
  relocator->ref_count = 1;

  cs_arch_register_arm ();
  cs_open (CS_ARCH_ARM, CS_MODE_ARM | CS_MODE_V8, &relocator->capstone);
  cs_option (relocator->capstone, CS_OPT_DETAIL, CS_OPT_ON);
  relocator->input_insns = g_new0 (cs_insn *, RESIN_MAX_INPUT_INSN_COUNT);

  relocator->output = NULL;
  relocator->n_scratch_regs = 0;

  resin_arm_relocator_reset (relocator, input_code, output);
}

void
resin_arm_relocator_clear (ResinArmRelocator * relocator)
{
  guint i;

  resin_arm_relocator_reset (relocator, NULL, NULL);

  for (i = 0; i != RESIN_MAX_INPUT_INSN_COUNT; i++)
  {
    cs_insn * insn = relocator->input_insns[i];
    if (insn != NULL)
    {
      cs_free (insn, 1);
      relocator->input_insns[i] = NULL;
    }
  }
  g_free (relocator->input_insns);

  cs_close (&relocator->capstone);
}

void
resin_arm_relocator_reset (ResinArmRelocator * relocator,
                         gconstpointer input_code,
                         ResinArmWriter * output)
{
  relocator->input_start = input_code;
  relocator->input_cur = input_code;
  relocator->input_pc = RESIN_ADDRESS (input_code);

  if (output != NULL)
    resin_arm_writer_ref (output);
  if (relocator->output != NULL)
    resin_arm_writer_unref (relocator->output);
  relocator->output = output;

  relocator->inpos = 0;
  relocator->outpos = 0;

  relocator->eob = FALSE;
  relocator->eoi = FALSE;
  relocator->clobbered_regs = 0;
}

void
resin_arm_relocator_set_scratch_regs (ResinArmRelocator * self,
                                    const arm_reg * regs,
                                    guint n_regs)
{
  guint i;

  for (i = 0; i != n_regs; i++)
    self->scratch_regs[i] = regs[i];
  self->n_scratch_regs = n_regs;
  self->clobbered_regs = 0;
}

guint16
resin_arm_relocator_get_clobbered_regs (ResinArmRelocator * self)
{
  return self->clobbered_regs;
}

static guint
resin_arm_relocator_inpos (ResinArmRelocator * self)
{
  return self->inpos % RESIN_MAX_INPUT_INSN_COUNT;
}

static guint
resin_arm_relocator_outpos (ResinArmRelocator * self)
{
  return self->outpos % RESIN_MAX_INPUT_INSN_COUNT;
}

static void
resin_arm_relocator_increment_inpos (ResinArmRelocator * self)
{
  self->inpos++;
  g_assert (self->inpos > self->outpos);
}

static void
resin_arm_relocator_increment_outpos (ResinArmRelocator * self)
{
  self->outpos++;
  g_assert (self->outpos <= self->inpos);
}

guint
resin_arm_relocator_read_one (ResinArmRelocator * self,
                            const cs_insn ** instruction)
{
  cs_insn ** insn_ptr, * insn;
  const uint8_t * code;
  size_t size;
  uint64_t address;

  if (self->eoi)
    return 0;

  insn_ptr = &self->input_insns[resin_arm_relocator_inpos (self)];

  if (*insn_ptr == NULL)
    *insn_ptr = cs_malloc (self->capstone);

  code = self->input_cur;
  size = 4;
  address = self->input_pc;
  insn = *insn_ptr;

  if (!cs_disasm_iter (self->capstone, &code, &size, &address, insn))
    return 0;

  switch (insn->id)
  {
    case ARM_INS_B:
    case ARM_INS_BX:
      self->eob = TRUE;
      self->eoi = resin_arm_branch_is_unconditional (insn);
      break;
    case ARM_INS_BL:
    case ARM_INS_BLX:
      self->eob = TRUE;
      self->eoi = FALSE;
      break;
    case ARM_INS_LDR:
    case ARM_INS_AND:
    case ARM_INS_EOR:
    case ARM_INS_SUB:
    case ARM_INS_RSB:
    case ARM_INS_ADD:
    case ARM_INS_ADC:
    case ARM_INS_SBC:
    case ARM_INS_RSC:
    case ARM_INS_ORR:
    case ARM_INS_MOV:
    case ARM_INS_BIC:
    case ARM_INS_MVN:
    case ARM_INS_LSL:
    case ARM_INS_LSR:
    case ARM_INS_ASR:
    case ARM_INS_ROR:
    case ARM_INS_RRX:
      self->eob = self->eoi = resin_reg_dest_is_pc (insn);
      break;
    case ARM_INS_POP:
      self->eob = self->eoi = resin_reg_list_contains_pc (insn, 0);
      break;
    case ARM_INS_LDM:
    case ARM_INS_LDMIB:
    case ARM_INS_LDMDA:
    case ARM_INS_LDMDB:
      self->eob = self->eoi = resin_reg_list_contains_pc (insn, 1);
      break;
    default:
      self->eob = FALSE;
      break;
  }

  resin_arm_relocator_increment_inpos (self);

  if (instruction != NULL)
    *instruction = insn;

  self->input_cur = code;
  self->input_pc = address;

  return self->input_cur - self->input_start;
}

cs_insn *
resin_arm_relocator_peek_next_write_insn (ResinArmRelocator * self)
{
  if (self->outpos == self->inpos)
    return NULL;

  return self->input_insns[resin_arm_relocator_outpos (self)];
}

gpointer
resin_arm_relocator_peek_next_write_source (ResinArmRelocator * self)
{
  cs_insn * next;

  next = resin_arm_relocator_peek_next_write_insn (self);
  if (next == NULL)
    return NULL;

  return GSIZE_TO_POINTER (next->address);
}

void
resin_arm_relocator_skip_one (ResinArmRelocator * self)
{
  resin_arm_relocator_increment_outpos (self);
}

gboolean
resin_arm_relocator_write_one (ResinArmRelocator * self)
{
  const cs_insn * insn;
  ResinCodeGenCtx ctx;
  gconstpointer not_taken = NULL;
  gboolean rewritten;

  if ((insn = resin_arm_relocator_peek_next_write_insn (self)) == NULL)
    return FALSE;
  resin_arm_relocator_increment_outpos (self);
  ctx.insn = insn;
  ctx.detail = &ctx.insn->detail->arm;
  ctx.pc = insn->address + 8;
  ctx.output = self->output;

  if (resin_arm_insn_is_conditional_and_pc_relative (insn))
    not_taken = resin_arm_relocator_put_skip_unless_condition (self, &ctx);

  switch (insn->id)
  {
    case ARM_INS_LDR:
    case ARM_INS_LDRH:
      rewritten = resin_arm_relocator_rewrite_ldr (self, &ctx);
      break;
    case ARM_INS_VLDR:
      rewritten = resin_arm_relocator_rewrite_vldr (self, &ctx);
      break;
    case ARM_INS_STR:
      rewritten = resin_arm_relocator_rewrite_str (self, &ctx);
      break;
    case ARM_INS_PUSH:
    case ARM_INS_STM:
    case ARM_INS_STMDA:
    case ARM_INS_STMDB:
    case ARM_INS_STMIB:
      rewritten = resin_arm_relocator_rewrite_stm (self, &ctx);
      break;
    case ARM_INS_MOV:
      rewritten = resin_arm_relocator_rewrite_mov (self, &ctx);
      break;
    case ARM_INS_ADD:
      rewritten = resin_arm_relocator_rewrite_add (self, &ctx);
      break;
    case ARM_INS_SUB:
      rewritten = resin_arm_relocator_rewrite_sub (self, &ctx);
      break;
    case ARM_INS_B:
      rewritten = resin_arm_relocator_rewrite_b (self, CS_MODE_ARM, &ctx);
      break;
    case ARM_INS_BX:
      rewritten = resin_arm_relocator_rewrite_b (self, CS_MODE_THUMB, &ctx);
      break;
    case ARM_INS_BL:
      rewritten = resin_arm_relocator_rewrite_bl (self, CS_MODE_ARM, &ctx);
      break;
    case ARM_INS_BLX:
      rewritten = resin_arm_relocator_rewrite_bl (self, CS_MODE_THUMB, &ctx);
      break;
    default:
      rewritten = FALSE;
      break;
  }

  if (!rewritten && resin_arm_insn_reads_pc (insn))
    rewritten = resin_arm_relocator_rewrite_by_substitution (self, &ctx);

  if (!rewritten)
    resin_arm_writer_put_bytes (ctx.output, insn->bytes, insn->size);

  if (not_taken != NULL)
    resin_arm_writer_put_label (ctx.output, not_taken);

  return TRUE;
}

void
resin_arm_relocator_write_all (ResinArmRelocator * self)
{
  G_GNUC_UNUSED guint count = 0;

  while (resin_arm_relocator_write_one (self))
    count++;

  g_assert (count > 0);
}

gboolean
resin_arm_relocator_eob (ResinArmRelocator * self)
{
  return self->eob;
}

gboolean
resin_arm_relocator_eoi (ResinArmRelocator * self)
{
  return self->eoi;
}

gboolean
resin_arm_relocator_can_relocate (gpointer address,
                                guint min_bytes,
                                guint * maximum)
{
  guint n = 0;
  guint8 * buf;
  ResinArmWriter cw;
  ResinArmRelocator rl;
  guint reloc_bytes;

  buf = g_alloca (3 * min_bytes);
  resin_arm_writer_init (&cw, buf);
  cw.cpu_features = resin_query_cpu_features ();

  resin_arm_relocator_init (&rl, address, &cw);

  do
  {
    reloc_bytes = resin_arm_relocator_read_one (&rl, NULL);
    if (reloc_bytes == 0)
      break;

    n = reloc_bytes;
  }
  while (reloc_bytes < min_bytes);

  resin_arm_relocator_clear (&rl);

  resin_arm_writer_clear (&cw);

  if (maximum != NULL)
    *maximum = n;

  return n >= min_bytes;
}

guint
resin_arm_relocator_relocate (gpointer from,
                            guint min_bytes,
                            gpointer to)
{
  ResinArmWriter cw;
  ResinArmRelocator rl;
  guint reloc_bytes;

  resin_arm_writer_init (&cw, to);
  cw.cpu_features = resin_query_cpu_features ();

  resin_arm_relocator_init (&rl, from, &cw);

  do
  {
    reloc_bytes = resin_arm_relocator_read_one (&rl, NULL);
    g_assert (reloc_bytes != 0);
  }
  while (reloc_bytes < min_bytes);

  resin_arm_relocator_write_all (&rl);

  resin_arm_relocator_clear (&rl);
  resin_arm_writer_clear (&cw);

  return reloc_bytes;
}

static gboolean
resin_arm_branch_is_unconditional (const cs_insn * insn)
{
  switch (insn->detail->arm.cc)
  {
    case ARM_CC_INVALID:
    case ARM_CC_AL:
      return TRUE;
    default:
      return FALSE;
  }
}

static gboolean
resin_arm_insn_is_conditional_and_pc_relative (const cs_insn * insn)
{
  const cs_arm * arm = &insn->detail->arm;
  guint8 first_source, i;

  switch (insn->id)
  {
    case ARM_INS_B:
    case ARM_INS_BL:
      return !resin_arm_branch_is_unconditional (insn);
    case ARM_INS_LDR:
    case ARM_INS_LDRH:
    case ARM_INS_VLDR:
    case ARM_INS_STR:
    case ARM_INS_PUSH:
    case ARM_INS_STM:
    case ARM_INS_STMDA:
    case ARM_INS_STMDB:
    case ARM_INS_STMIB:
    case ARM_INS_MOV:
    case ARM_INS_ADD:
    case ARM_INS_SUB:
    case ARM_INS_BX:
      break;
    default:
      return arm->cc != ARM_CC_INVALID && arm->cc != ARM_CC_AL &&
          resin_arm_insn_reads_pc (insn);
  }

  if (arm->cc == ARM_CC_INVALID || arm->cc == ARM_CC_AL)
    return FALSE;

  first_source = (insn->id == ARM_INS_PUSH || insn->id == ARM_INS_BX) ? 0 : 1;

  for (i = first_source; i != arm->op_count; i++)
  {
    const cs_arm_op * op = &arm->operands[i];

    if (op->type == ARM_OP_REG && op->reg == ARM_REG_PC)
      return TRUE;

    if (op->type == ARM_OP_MEM &&
        (op->mem.base == ARM_REG_PC || op->mem.index == ARM_REG_PC))
    {
      return TRUE;
    }
  }

  return FALSE;
}

static gboolean
resin_arm_insn_reads_pc (const cs_insn * insn)
{
  const cs_arm * arm = &insn->detail->arm;
  guint8 i;

  switch (insn->id)
  {
    case ARM_INS_B:
    case ARM_INS_BL:
    case ARM_INS_BLX:
      return FALSE;
    default:
      break;
  }

  for (i = 0; i != arm->op_count; i++)
  {
    const cs_arm_op * op = &arm->operands[i];

    if (op->type == ARM_OP_REG && op->reg == ARM_REG_PC &&
        (op->access & CS_AC_READ) != 0)
    {
      return TRUE;
    }

    if (op->type == ARM_OP_MEM &&
        (op->mem.base == ARM_REG_PC || op->mem.index == ARM_REG_PC))
    {
      return TRUE;
    }
  }

  return FALSE;
}

static gboolean
resin_reg_dest_is_pc (const cs_insn * insn)
{
  return insn->detail->arm.operands[0].reg == ARM_REG_PC;
}

static gboolean
resin_reg_list_contains_pc (const cs_insn * insn,
                          guint8 start_index)
{
  guint8 i;

  for (i = start_index; i < insn->detail->arm.op_count; i++)
  {
    if (insn->detail->arm.operands[i].reg == ARM_REG_PC)
      return TRUE;
  }

  return FALSE;
}

static gboolean
resin_arm_relocator_borrow_scratch_regs (ResinArmRelocator * self,
                                       ResinCodeGenCtx * ctx,
                                       arm_reg * regs,
                                       guint n_regs)
{
  guint n_found = 0;
  guint i;

  for (i = 0; i != self->n_scratch_regs && n_found != n_regs; i++)
  {
    arm_reg reg = self->scratch_regs[i];

    if (!resin_arm_insn_references_reg (self, ctx->insn, reg))
      regs[n_found++] = reg;
  }

  if (n_found != n_regs)
    return FALSE;

  for (i = 0; i != n_regs; i++)
    self->clobbered_regs |= 1 << (regs[i] - ARM_REG_R0);

  return TRUE;
}

static gboolean
resin_arm_insn_references_reg (ResinArmRelocator * self,
                             const cs_insn * insn,
                             arm_reg reg)
{
  cs_regs regs_read, regs_written;
  uint8_t num_regs_read, num_regs_written;
  guint i;

  cs_regs_access (self->capstone, insn, regs_read, &num_regs_read,
      regs_written, &num_regs_written);

  for (i = 0; i != num_regs_read; i++)
  {
    if (regs_read[i] == reg)
      return TRUE;
  }

  for (i = 0; i != num_regs_written; i++)
  {
    if (regs_written[i] == reg)
      return TRUE;
  }

  return FALSE;
}

static void
resin_arm_relocator_put_scratch_into_dst (ResinCodeGenCtx * ctx,
                                        arm_reg scratch_reg)
{
  arm_reg dst_reg = ctx->detail->operands[0].reg;

  if (dst_reg == ARM_REG_PC && ctx->insn->id == ARM_INS_LDR)
    resin_arm_writer_put_bx_reg (ctx->output, scratch_reg);
  else
    resin_arm_writer_put_mov_reg_reg (ctx->output, dst_reg, scratch_reg);
}

static void
resin_arm_relocator_put_add_original_pc (ResinArmRelocator * self,
                                       ResinCodeGenCtx * ctx,
                                       arm_reg target,
                                       guint16 busy_regs)
{
  arm_reg pc_reg;

  if (resin_arm_relocator_put_original_pc_into_scratch (self, ctx,
      busy_regs | (1 << (target - ARM_REG_R0)), &pc_reg))
  {
    resin_arm_writer_put_add_reg_reg_reg (ctx->output, target, target, pc_reg);
  }
  else
  {
    resin_arm_writer_put_add_reg_u32 (ctx->output, target, ctx->pc);
  }
}

static void
resin_arm_relocator_put_sub_original_pc (ResinArmRelocator * self,
                                       ResinCodeGenCtx * ctx,
                                       arm_reg target)
{
  arm_reg pc_reg;

  if (resin_arm_relocator_put_original_pc_into_scratch (self, ctx,
      1 << (target - ARM_REG_R0), &pc_reg))
  {
    resin_arm_writer_put_sub_reg_reg_reg (ctx->output, target, target, pc_reg);
  }
  else
  {
    resin_arm_writer_put_sub_reg_u32 (ctx->output, target, ctx->pc);
  }
}

static gboolean
resin_arm_relocator_put_original_pc_into_scratch (ResinArmRelocator * self,
                                                ResinCodeGenCtx * ctx,
                                                guint16 busy_regs,
                                                arm_reg * pc_reg)
{
  guint i;

  for (i = 0; i != self->n_scratch_regs; i++)
  {
    arm_reg reg = self->scratch_regs[i];
    guint16 bit = 1 << (reg - ARM_REG_R0);

    if (((busy_regs | self->clobbered_regs) & bit) != 0 ||
        resin_arm_insn_references_reg (self, ctx->insn, reg))
    {
      continue;
    }

    self->clobbered_regs |= bit;
    resin_arm_writer_put_ldr_reg_address (ctx->output, reg, ctx->pc);
    *pc_reg = reg;

    return TRUE;
  }

  return FALSE;
}

static gconstpointer
resin_arm_relocator_put_skip_unless_condition (ResinArmRelocator * self,
                                             ResinCodeGenCtx * ctx)
{
  gsize unique_id = GPOINTER_TO_SIZE (ctx->output->code) << 1;
  gconstpointer taken = GSIZE_TO_POINTER (unique_id | 1);
  gconstpointer not_taken = GSIZE_TO_POINTER (unique_id | 0);

  resin_arm_writer_put_b_cond_label (ctx->output, ctx->detail->cc, taken);
  resin_arm_writer_put_b_label (ctx->output, not_taken);
  resin_arm_writer_put_label (ctx->output, taken);

  return not_taken;
}

static gboolean
resin_arm_relocator_rewrite_ldr (ResinArmRelocator * self,
                               ResinCodeGenCtx * ctx)
{
  const cs_arm_op * dst = &ctx->detail->operands[0];
  const cs_arm_op * src = &ctx->detail->operands[1];
  arm_reg target;
  guint32 pushed_size;

  if (src->type != ARM_OP_MEM || src->mem.base != ARM_REG_PC)
    return FALSE;

  if (ctx->detail->writeback)
  {
    /* FIXME: LDR with writeback not yet supported. */
    g_assert_not_reached ();
    return FALSE;
  }

  if (dst->reg != ARM_REG_PC && dst->reg != ARM_REG_SP)
  {
    target = dst->reg;
    pushed_size = 0;
  }
  else if (resin_arm_relocator_borrow_scratch_regs (self, ctx, &target, 1))
  {
    pushed_size = 0;
  }
  else
  {
    /*
     * When choosing a scratch register, we favor Rm since it is often this
     * value we wish to use to start our calculation and this avoids a register
     * move.
     *
     * If however Rm is an immediate, we choose an arbitrary register.
     */
    target = (src->mem.index != ARM_REG_INVALID &&
        src->mem.index != ARM_REG_SP) ? src->mem.index : ARM_REG_R0;

    resin_arm_writer_put_push_regs (ctx->output, 2, target, ARM_REG_PC);
    pushed_size = 2 * sizeof (guint32);
  }

  /* Handle 'LDR Rt, [Rn, #x]' or 'LDR Rt, [Rn, #-x]' */
  if (src->mem.index == ARM_REG_INVALID)
  {
    resin_arm_writer_put_ldr_reg_address (ctx->output, target,
        ctx->pc + src->mem.disp);
  }
  else
  {
    /* Handle 'LDR Rt, [Rn, Rm, lsl #x]' */
    resin_arm_relocator_put_original_value (ctx, target, src->mem.index,
        src->shift.type, src->shift.value, pushed_size);
    if (src->subtracted)
      resin_arm_writer_put_rsb_reg_reg_imm (ctx->output, target, target, 0);

    resin_arm_relocator_put_add_original_pc (self, ctx, target, 0);
  }

  if (ctx->insn->id == ARM_INS_LDRH)
    resin_arm_writer_put_ldrh_reg_reg_offset (ctx->output, target, target, 0);
  else
    resin_arm_writer_put_ldr_reg_reg_offset (ctx->output, target, target, 0);

  if (target != dst->reg && pushed_size == 0)
  {
    resin_arm_relocator_put_scratch_into_dst (ctx, target);
  }
  else if (dst->reg == ARM_REG_PC)
  {
    resin_arm_writer_put_str_reg_reg_offset (ctx->output, target, ARM_REG_SP, 4);
    resin_arm_writer_put_pop_regs (ctx->output, 2, target, ARM_REG_PC);
  }
  else if (dst->reg == ARM_REG_SP)
  {
    resin_arm_writer_put_str_reg_reg_offset (ctx->output, target, ARM_REG_SP, 4);
    resin_arm_writer_put_pop_regs (ctx->output, 1, target);
    resin_arm_writer_put_ldr_reg_reg_offset (ctx->output, ARM_REG_SP, ARM_REG_SP,
        0);
  }

  return TRUE;
}

static gboolean
resin_arm_relocator_rewrite_vldr (ResinArmRelocator * self,
                                ResinCodeGenCtx * ctx)
{
  const cs_arm_op * dst = &ctx->detail->operands[0];
  const cs_arm_op * src = &ctx->detail->operands[1];
  arm_reg address_reg;

  if (src->type != ARM_OP_MEM || src->mem.base != ARM_REG_PC)
    return FALSE;

  if (resin_arm_relocator_borrow_scratch_regs (self, ctx, &address_reg, 1))
  {
    resin_arm_writer_put_ldr_reg_address (ctx->output, address_reg,
        ctx->pc + src->mem.disp);
    resin_arm_writer_put_vldr_reg_reg_offset (ctx->output, dst->reg,
        address_reg, 0);
    return TRUE;
  }

  resin_arm_writer_put_push_regs (ctx->output, 1, ARM_REG_R0);
  resin_arm_writer_put_ldr_reg_address (ctx->output, ARM_REG_R0,
      ctx->pc + src->mem.disp);
  resin_arm_writer_put_vldr_reg_reg_offset (ctx->output, dst->reg, ARM_REG_R0,
      0);
  resin_arm_writer_put_pop_regs (ctx->output, 1, ARM_REG_R0);

  return TRUE;
}

static gboolean
resin_arm_relocator_rewrite_str (ResinArmRelocator * self,
                               ResinCodeGenCtx * ctx)
{
  const cs_arm_op * src = &ctx->detail->operands[0];
  const cs_arm_op * dst = &ctx->detail->operands[1];
  arm_reg scratch_regs[2], address_reg, value_reg;
  gboolean value_is_original;
  guint32 pushed_size;

  if (dst->type != ARM_OP_MEM || dst->mem.base != ARM_REG_PC ||
      dst->mem.index == ARM_REG_PC || ctx->detail->writeback)
  {
    return FALSE;
  }

  value_is_original = src->reg != ARM_REG_SP && src->reg != ARM_REG_PC;
  if (resin_arm_relocator_borrow_scratch_regs (self, ctx, scratch_regs,
      value_is_original ? 1 : 2))
  {
    address_reg = scratch_regs[0];
    value_reg = value_is_original ? src->reg : scratch_regs[1];
    pushed_size = 0;
  }
  else if (value_is_original)
  {
    address_reg = ARM_REG_R0;
    while (address_reg == src->reg || address_reg == dst->mem.index)
      address_reg++;
    value_reg = src->reg;

    resin_arm_writer_put_push_regs (ctx->output, 1, address_reg);
    pushed_size = sizeof (guint32);
  }
  else
  {
    address_reg = ARM_REG_R0;
    while (address_reg == src->reg || address_reg == dst->mem.index)
      address_reg++;
    value_reg = address_reg + 1;
    while (value_reg == dst->mem.index)
      value_reg++;

    resin_arm_writer_put_push_regs (ctx->output, 2, address_reg, value_reg);
    pushed_size = 2 * sizeof (guint32);
  }

  if (dst->mem.index == ARM_REG_INVALID)
  {
    resin_arm_writer_put_ldr_reg_address (ctx->output, address_reg,
        ctx->pc + dst->mem.disp);
  }
  else
  {
    resin_arm_relocator_put_original_value (ctx, address_reg, dst->mem.index,
        dst->shift.type, dst->shift.value, pushed_size);
    if (dst->subtracted)
    {
      resin_arm_writer_put_rsb_reg_reg_imm (ctx->output, address_reg,
          address_reg, 0);
    }
    resin_arm_relocator_put_add_original_pc (self, ctx, address_reg,
        1 << (value_reg - ARM_REG_R0));
  }

  if (value_reg != src->reg)
  {
    resin_arm_relocator_put_original_value (ctx, value_reg, src->reg,
        ARM_SFT_INVALID, 0, pushed_size);
  }

  resin_arm_writer_put_str_reg_reg_offset (ctx->output, value_reg, address_reg,
      0);

  if (pushed_size == 0)
    return TRUE;

  if (value_reg != src->reg)
    resin_arm_writer_put_pop_regs (ctx->output, 2, address_reg, value_reg);
  else
    resin_arm_writer_put_pop_regs (ctx->output, 1, address_reg);

  return TRUE;
}

static gboolean
resin_arm_relocator_rewrite_stm (ResinArmRelocator * self,
                               ResinCodeGenCtx * ctx)
{
  const cs_arm * arm = ctx->detail;
  guint8 first_index;
  gint n;
  arm_reg base_reg, scratch_reg;
  gboolean writeback, stores_below_sp;
  gssize pc_offset, slot_below_sp;
  guint32 insn;

  if (ctx->insn->id == ARM_INS_PUSH)
  {
    base_reg = ARM_REG_SP;
    writeback = TRUE;
    first_index = 0;
  }
  else
  {
    base_reg = arm->operands[0].reg;
    writeback = arm->writeback;
    first_index = 1;
  }

  if (arm->operands[arm->op_count - 1].reg != ARM_REG_PC ||
      base_reg == ARM_REG_PC)
  {
    return FALSE;
  }

  n = arm->op_count - first_index;

  switch (ctx->insn->id)
  {
    case ARM_INS_STM:
      pc_offset = writeback ? -4 : 4 * (n - 1);
      break;
    case ARM_INS_STMIB:
      pc_offset = writeback ? 0 : 4 * n;
      break;
    case ARM_INS_STMDA:
      pc_offset = writeback ? 4 * n : 0;
      break;
    default:
      pc_offset = writeback ? (4 * n) - 4 : -4;
      break;
  }

  memcpy (&insn, ctx->insn->bytes, sizeof (insn));
  resin_arm_writer_put_instruction (ctx->output,
      (GUINT32_FROM_LE (insn) & ~0xf0000000) | 0xe0000000);

  if (resin_arm_relocator_borrow_scratch_regs (self, ctx, &scratch_reg, 1) ||
      resin_arm_relocator_borrow_stored_scratch_reg (self, base_reg,
          &scratch_reg))
  {
    slot_below_sp = (base_reg == ARM_REG_SP && pc_offset < 0) ? -pc_offset : 0;
    if (slot_below_sp != 0)
    {
      resin_arm_writer_put_sub_reg_reg_imm (ctx->output, ARM_REG_SP, ARM_REG_SP,
          slot_below_sp);
    }

    resin_arm_writer_put_ldr_reg_address (ctx->output, scratch_reg, ctx->pc);
    resin_arm_writer_put_str_reg_reg_offset (ctx->output, scratch_reg, base_reg,
        pc_offset + slot_below_sp);

    if (slot_below_sp != 0)
    {
      resin_arm_writer_put_add_reg_reg_imm (ctx->output, ARM_REG_SP, ARM_REG_SP,
          slot_below_sp);
    }

    return TRUE;
  }

  stores_below_sp = base_reg == ARM_REG_SP && !writeback &&
      (ctx->insn->id == ARM_INS_STMDA || ctx->insn->id == ARM_INS_STMDB);
  if (stores_below_sp)
  {
    resin_arm_writer_put_sub_reg_reg_imm (ctx->output, ARM_REG_SP, ARM_REG_SP,
        4 * n);
    pc_offset += 4 * n;
  }

  scratch_reg = (base_reg != ARM_REG_R0) ? ARM_REG_R0 : ARM_REG_R1;

  resin_arm_writer_put_push_regs (ctx->output, 1, scratch_reg);
  if (base_reg == ARM_REG_SP)
    pc_offset += sizeof (guint32);

  resin_arm_writer_put_ldr_reg_address (ctx->output, scratch_reg, ctx->pc);
  resin_arm_writer_put_str_reg_reg_offset (ctx->output, scratch_reg, base_reg,
      pc_offset);

  resin_arm_writer_put_pop_regs (ctx->output, 1, scratch_reg);

  if (stores_below_sp)
  {
    resin_arm_writer_put_add_reg_reg_imm (ctx->output, ARM_REG_SP, ARM_REG_SP,
        4 * n);
  }

  return TRUE;
}

static gboolean
resin_arm_relocator_borrow_stored_scratch_reg (ResinArmRelocator * self,
                                             arm_reg base_reg,
                                             arm_reg * reg)
{
  guint i;

  for (i = 0; i != self->n_scratch_regs; i++)
  {
    arm_reg candidate = self->scratch_regs[i];

    if (candidate != base_reg)
    {
      *reg = candidate;
      self->clobbered_regs |= 1 << (candidate - ARM_REG_R0);
      return TRUE;
    }
  }

  return FALSE;
}

static gboolean
resin_arm_relocator_rewrite_mov (ResinArmRelocator * self,
                               ResinCodeGenCtx * ctx)
{
  const cs_arm_op * dst = &ctx->detail->operands[0];
  const cs_arm_op * src = &ctx->detail->operands[1];

  if (src->type != ARM_OP_REG || src->reg != ARM_REG_PC ||
      src->shift.type != ARM_SFT_INVALID || ctx->detail->update_flags)
  {
    return FALSE;
  }

  resin_arm_writer_put_ldr_reg_address (ctx->output, dst->reg, ctx->pc);
  return TRUE;
}

static gboolean
resin_arm_relocator_rewrite_add (ResinArmRelocator * self,
                               ResinCodeGenCtx * ctx)
{
  const cs_arm_op * operands = ctx->detail->operands;
  const cs_arm_op * dst = &operands[0];
  const cs_arm_op * left = &operands[1];
  const cs_arm_op * right = &operands[2];
  arm_reg target, right_reg;
  guint32 pushed_size;

  if (right->type == ARM_OP_REG && right->reg == ARM_REG_PC)
  {
    const cs_arm_op * l = left;
    left = right;
    right = l;
  }

  if (left->reg != ARM_REG_PC || ctx->detail->update_flags)
    return FALSE;

  if (dst->reg != ARM_REG_PC && dst->reg != ARM_REG_SP)
  {
    target = dst->reg;
    pushed_size = 0;
  }
  else if (resin_arm_relocator_borrow_scratch_regs (self, ctx, &target, 1))
  {
    pushed_size = 0;
  }
  else
  {
    /*
     * When choosing a scratch register, we favor Rm since it is often this
     * value we wish to use to start our calculation and this avoids a register
     * move.
     *
     * If however Rm is an immediate, we choose an arbitrary register.
     */
    target = (right->type == ARM_OP_REG && right->reg != ARM_REG_SP &&
        right->reg != ARM_REG_PC) ? right->reg : ARM_REG_R0;

    resin_arm_writer_put_push_regs (ctx->output, 2, target, ARM_REG_PC);
    pushed_size = 2 * sizeof (guint32);
  }

  right_reg = right->reg;
  if (right->type == ARM_OP_REG &&
      (right->reg == ARM_REG_PC ||
       (right->reg == ARM_REG_SP && pushed_size != 0)))
  {
    resin_arm_relocator_put_original_value (ctx, target, right->reg,
        ARM_SFT_INVALID, 0, pushed_size);
    right_reg = target;
  }

  if (right->shift.type == ARM_SFT_INVALID && ctx->detail->op_count < 4)
  {
    /*
     * We have no shift to apply, so we start our calculation with the value of
     * PC since we can store this as a literal in the code stream and reduce the
     * number of instructions we need to generate.
     */
    if (right->type == ARM_OP_IMM)
    {
      /* Handle 'ADD Rd, Rn, #x' */
      resin_arm_writer_put_ldr_reg_address (ctx->output, target, ctx->pc);
      resin_arm_writer_put_add_reg_u32 (ctx->output, target, right->imm);
    }
    else if (right_reg == target)
    {
      /*
       * Handle 'ADD Rd, Rn, Rd'. This is a special case since we cannot load PC
       * from a literal into Rd since in doing so, we lose the value of Rm which
       * we want to add on. This calculation can be simplified to just adding
       * the PC to Rd.
       */
      resin_arm_relocator_put_add_original_pc (self, ctx, target, 0);
    }
    else
    {
      /* Handle 'ADD Rd, Rn, Rm' */
      resin_arm_writer_put_ldr_reg_address (ctx->output, target, ctx->pc);
      resin_arm_writer_put_add_reg_reg_reg (ctx->output, target, target,
          right_reg);
    }
  }
  else
  {
    /*
     * As we have a shift operation to apply, we must start by calculating this
     * value and adding on PC, as we would otherwise need a second scratch
     * register to calculate this. Note that in this case, we don't have to
     * worry if Rd == Rm since although we may be using Rd to hold the
     * intermediate result, we perform all necessary calculations on Rm before
     * we update Rd.
     */

    if (right->type == ARM_OP_IMM)
    {
      /* Handle 'ADD Rd, Rn, #x, lsl #n' */
      resin_arm_writer_put_ldr_reg_u32 (ctx->output, target, right->imm);
    }
    else
    {
      /* Handle 'ADD Rd, Rn, Rm, lsl #n' */
      resin_arm_writer_put_mov_reg_reg (ctx->output, target, right_reg);
    }

    if (ctx->detail->op_count < 4)
    {
      resin_arm_writer_put_mov_reg_reg_shift (ctx->output, target, target,
          right->shift.type, right->shift.value);
    }
    else
    {
      resin_arm_writer_put_mov_reg_reg_shift (ctx->output, target, target,
          ARM_SFT_ROR, operands[3].imm);
    }

    /*
     * Now the shifted second operand has been calculated, we can simply add the
     * PC value.
     */
    resin_arm_relocator_put_add_original_pc (self, ctx, target, 0);
  }

  if (target != dst->reg && pushed_size == 0)
  {
    resin_arm_relocator_put_scratch_into_dst (ctx, target);
  }
  else if (dst->reg == ARM_REG_PC)
  {
    resin_arm_writer_put_str_reg_reg_offset (ctx->output, target, ARM_REG_SP, 4);
    resin_arm_writer_put_pop_regs (ctx->output, 2, target, ARM_REG_PC);
  }
  else if (dst->reg == ARM_REG_SP)
  {
    resin_arm_writer_put_str_reg_reg_offset (ctx->output, target, ARM_REG_SP, 4);
    resin_arm_writer_put_pop_regs (ctx->output, 1, target);
    resin_arm_writer_put_ldr_reg_reg_offset (ctx->output, ARM_REG_SP, ARM_REG_SP,
        0);
  }

  return TRUE;
}

static gboolean
resin_arm_relocator_rewrite_sub (ResinArmRelocator * self,
                               ResinCodeGenCtx * ctx)
{
  const cs_arm_op * operands = ctx->detail->operands;
  const cs_arm_op * dst = &operands[0];
  const cs_arm_op * left = &operands[1];
  const cs_arm_op * right = &operands[2];
  gboolean pc_is_involved;
  arm_reg target;
  guint32 pushed_size;

  pc_is_involved = (left->type == ARM_OP_REG && left->reg == ARM_REG_PC) ||
      (right->type == ARM_OP_REG && right->reg == ARM_REG_PC);
  if (!pc_is_involved || ctx->detail->update_flags)
    return FALSE;

  if (dst->reg != ARM_REG_PC && dst->reg != ARM_REG_SP)
  {
    target = dst->reg;
    pushed_size = 0;
  }
  else if (resin_arm_relocator_borrow_scratch_regs (self, ctx, &target, 1))
  {
    pushed_size = 0;
  }
  else
  {
    /*
     * When choosing a scratch register, we favor Rm since it is often this
     * value we wish to use to start our calculation and this avoids a register
     * move.
     *
     * If however Rm is an immediate, we choose an arbitrary register.
     */
    target = (right->type == ARM_OP_REG && right->reg != ARM_REG_SP &&
        right->reg != ARM_REG_PC) ? right->reg : ARM_REG_R0;

    resin_arm_writer_put_push_regs (ctx->output, 2, target, ARM_REG_PC);
    pushed_size = 2 * sizeof (guint32);
  }

  if (right->type == ARM_OP_IMM)
  {
    if (right->shift.value == 0)
    {
      /* Handle 'SUB Rd, PC, #x'. */
      resin_arm_writer_put_ldr_reg_address (ctx->output, target, ctx->pc);
      resin_arm_writer_put_sub_reg_u32 (ctx->output, target, right->imm);
    }
    else
    {
      /* Handle 'SUB Rd, PC, #x, lsl #n'. */
      resin_arm_writer_put_ldr_reg_u32 (ctx->output, target, right->imm);
      resin_arm_writer_put_mov_reg_reg_shift (ctx->output, target, target,
          right->shift.type, right->shift.value);
      resin_arm_writer_put_rsb_reg_reg_imm (ctx->output, target, target, 0);
      resin_arm_relocator_put_add_original_pc (self, ctx, target, 0);
    }
  }
  else if (left->reg == right->reg && right->shift.type == ARM_SFT_INVALID)
  {
    /* Handle 'SUB Rd, PC, PC'. */
    resin_arm_writer_put_sub_reg_reg_reg (ctx->output, target, target, target);
  }
  else if (right->reg == ARM_REG_PC)
  {
    /*
     * Whilst technically possible, it seems quite unlikely that anyone would
     * want to perform any shifting operations on the PC itself.
     */
    g_assert (right->shift.type == ARM_SFT_INVALID);

    /* Handle 'SUB Rd, Rn, PC'. */
    resin_arm_relocator_put_original_value (ctx, target, left->reg,
        ARM_SFT_INVALID, 0, pushed_size);
    resin_arm_relocator_put_sub_original_pc (self, ctx, target);
  }
  else
  {
    /* Handle 'SUB Rd, PC, Rm, lsl #n'. */
    resin_arm_relocator_put_original_value (ctx, target, right->reg,
        right->shift.type, right->shift.value, pushed_size);
    resin_arm_writer_put_rsb_reg_reg_imm (ctx->output, target, target, 0);
    resin_arm_relocator_put_add_original_pc (self, ctx, target, 0);
  }

  if (target != dst->reg && pushed_size == 0)
  {
    resin_arm_relocator_put_scratch_into_dst (ctx, target);
  }
  else if (dst->reg == ARM_REG_PC)
  {
    resin_arm_writer_put_str_reg_reg_offset (ctx->output, target, ARM_REG_SP, 4);
    resin_arm_writer_put_pop_regs (ctx->output, 2, target, ARM_REG_PC);
  }
  else if (dst->reg == ARM_REG_SP)
  {
    resin_arm_writer_put_str_reg_reg_offset (ctx->output, target, ARM_REG_SP, 4);
    resin_arm_writer_put_pop_regs (ctx->output, 1, target);
    resin_arm_writer_put_ldr_reg_reg_offset (ctx->output, ARM_REG_SP, ARM_REG_SP,
        0);
  }

  return TRUE;
}

static void
resin_arm_relocator_put_original_value (ResinCodeGenCtx * ctx,
                                      arm_reg dst_reg,
                                      arm_reg src_reg,
                                      arm_shifter shift,
                                      guint16 shift_value,
                                      guint32 pushed_size)
{
  if (src_reg == ARM_REG_PC)
  {
    resin_arm_writer_put_ldr_reg_address (ctx->output, dst_reg, ctx->pc);
    src_reg = dst_reg;
  }
  else if (src_reg == ARM_REG_SP)
  {
    resin_arm_writer_put_add_reg_reg_imm (ctx->output, dst_reg, ARM_REG_SP,
        pushed_size);
    src_reg = dst_reg;
  }

  resin_arm_writer_put_mov_reg_reg_shift (ctx->output, dst_reg, src_reg, shift,
      shift_value);
}

static gboolean
resin_arm_relocator_rewrite_b (ResinArmRelocator * self,
                             cs_mode target_mode,
                             ResinCodeGenCtx * ctx)
{
  const cs_arm_op * target = &ctx->detail->operands[0];

  if (target->type == ARM_OP_REG && target->reg == ARM_REG_PC)
  {
    resin_arm_writer_put_ldr_reg_address (ctx->output, ARM_REG_PC, ctx->pc);
    return TRUE;
  }

  if (target->type != ARM_OP_IMM)
    return FALSE;

  resin_arm_writer_put_ldr_reg_address (ctx->output, ARM_REG_PC,
      (target_mode == CS_MODE_THUMB) ? target->imm | 1 : target->imm);
  return TRUE;
}

static gboolean
resin_arm_relocator_rewrite_bl (ResinArmRelocator * self,
                              cs_mode target_mode,
                              ResinCodeGenCtx * ctx)
{
  const cs_arm_op * target = &ctx->detail->operands[0];

  if (target->type != ARM_OP_IMM)
    return FALSE;

  resin_arm_writer_put_ldr_reg_address (ctx->output, ARM_REG_LR,
      ctx->output->pc + (2 * 4));
  resin_arm_writer_put_ldr_reg_address (ctx->output, ARM_REG_PC,
      (target_mode == CS_MODE_THUMB) ? target->imm | 1 : target->imm);
  return TRUE;
}

static gboolean
resin_arm_relocator_rewrite_by_substitution (ResinArmRelocator * self,
                                           ResinCodeGenCtx * ctx)
{
  arm_reg pc_reg;
  guint32 word;

  switch (ctx->insn->id)
  {
    case ARM_INS_PLD:
    case ARM_INS_PLDW:
    case ARM_INS_PLI:
      return TRUE;
    default:
      break;
  }

  if (!resin_arm_insn_can_be_substituted (ctx->insn))
    return FALSE;

  pc_reg = resin_arm_relocator_pick_destination (self, ctx);
  if (pc_reg == ARM_REG_INVALID &&
      !resin_arm_relocator_borrow_scratch_regs (self, ctx, &pc_reg, 1))
  {
    return resin_arm_relocator_put_substitute_on_stack (self, ctx);
  }

  if (!resin_arm_relocator_substitute (self, ctx->insn, pc_reg,
      ARM_REG_INVALID, &word))
  {
    return FALSE;
  }

  resin_arm_writer_put_ldr_reg_address (ctx->output, pc_reg, ctx->pc);
  resin_arm_writer_put_instruction (ctx->output, word);
  if (resin_arm_insn_writes_pc (ctx->insn))
    resin_arm_writer_put_mov_reg_reg (ctx->output, ARM_REG_PC, pc_reg);

  return TRUE;
}

static gboolean
resin_arm_insn_can_be_substituted (const cs_insn * insn)
{
  const cs_arm * arm = &insn->detail->arm;
  guint32 word;
  gboolean is_data_processing;
  guint8 i;

  word = resin_arm_insn_read_word (insn);
  if ((word >> 28) == 0xf)
    return FALSE;

  is_data_processing = ((word >> 26) & 3) == 0 && (word & 0x90) != 0x90;

  for (i = 0; i != arm->op_count; i++)
  {
    const cs_arm_op * op = &arm->operands[i];

    if (op->shift.type >= ARM_SFT_ASR_REG)
      return FALSE;

    if (op->type == ARM_OP_REG && op->reg == ARM_REG_PC &&
        (op->access & CS_AC_WRITE) != 0 &&
        (!is_data_processing || arm->update_flags))
    {
      return FALSE;
    }

    if (op->type == ARM_OP_MEM &&
        (op->mem.index == ARM_REG_PC ||
         (arm->writeback && op->mem.base == ARM_REG_PC)))
    {
      return FALSE;
    }
  }

  return TRUE;
}

static arm_reg
resin_arm_relocator_pick_destination (ResinArmRelocator * self,
                                    ResinCodeGenCtx * ctx)
{
  const cs_arm_op * dst = &ctx->detail->operands[0];
  cs_regs regs_read, regs_written;
  uint8_t num_regs_read, num_regs_written;
  guint i;

  if (dst->type != ARM_OP_REG || dst->access != CS_AC_WRITE ||
      dst->reg == ARM_REG_PC || dst->reg == ARM_REG_SP)
  {
    return ARM_REG_INVALID;
  }

  cs_regs_access (self->capstone, ctx->insn, regs_read, &num_regs_read,
      regs_written, &num_regs_written);

  for (i = 0; i != num_regs_read; i++)
  {
    if (regs_read[i] == dst->reg)
      return ARM_REG_INVALID;
  }

  return dst->reg;
}

static gboolean
resin_arm_insn_writes_pc (const cs_insn * insn)
{
  const cs_arm * arm = &insn->detail->arm;
  guint8 i;

  for (i = 0; i != arm->op_count; i++)
  {
    const cs_arm_op * op = &arm->operands[i];

    if (op->type == ARM_OP_REG && op->reg == ARM_REG_PC &&
        (op->access & CS_AC_WRITE) != 0)
    {
      return TRUE;
    }
  }

  return FALSE;
}

static gboolean
resin_arm_relocator_put_substitute_on_stack (ResinArmRelocator * self,
                                           ResinCodeGenCtx * ctx)
{
  arm_reg pc_reg, sp_reg, exit_reg;
  guint32 word, gap_size, slot_size, pushed_size;
  gboolean uses_sp_reg;

  if (!resin_arm_insn_compute_gap_below_sp (ctx->insn, &gap_size))
    return FALSE;

  pc_reg = resin_arm_relocator_pick_unreferenced (self, ctx->insn,
      ARM_REG_INVALID);
  sp_reg = resin_arm_relocator_pick_unreferenced (self, ctx->insn, pc_reg);

  uses_sp_reg = resin_arm_insn_references_any (ctx->insn, ARM_REG_SP);
  if (!resin_arm_relocator_substitute (self, ctx->insn, pc_reg,
      uses_sp_reg ? sp_reg : ARM_REG_INVALID, &word))
  {
    return FALSE;
  }

  if (resin_arm_insn_writes_pc (ctx->insn))
    exit_reg = ARM_REG_PC;
  else if (uses_sp_reg && resin_arm_insn_writes_sp (ctx->insn))
    exit_reg = ARM_REG_SP;
  else
    exit_reg = ARM_REG_INVALID;

  if (exit_reg == ARM_REG_PC && gap_size != 0)
    return FALSE;

  slot_size = (exit_reg != ARM_REG_INVALID) ? sizeof (guint32) : 0;
  if (gap_size + slot_size != 0)
  {
    resin_arm_writer_put_sub_reg_u32 (ctx->output, ARM_REG_SP,
        gap_size + slot_size);
  }

  if (uses_sp_reg)
  {
    resin_arm_writer_put_push_regs (ctx->output, 2, pc_reg, sp_reg);
    pushed_size = 2 * sizeof (guint32);
  }
  else
  {
    resin_arm_writer_put_push_regs (ctx->output, 1, pc_reg);
    pushed_size = sizeof (guint32);
  }

  resin_arm_writer_put_ldr_reg_address (ctx->output, pc_reg, ctx->pc);
  if (uses_sp_reg)
  {
    resin_arm_writer_put_add_reg_reg_imm (ctx->output, sp_reg, ARM_REG_SP,
        pushed_size);
    if (slot_size + gap_size != 0)
    {
      resin_arm_writer_put_add_reg_u32 (ctx->output, sp_reg,
          slot_size + gap_size);
    }
  }

  resin_arm_writer_put_instruction (ctx->output, word);

  if (exit_reg != ARM_REG_INVALID)
  {
    resin_arm_writer_put_str_reg_reg_offset (ctx->output,
        (exit_reg == ARM_REG_PC) ? pc_reg : sp_reg, ARM_REG_SP, pushed_size);
  }

  if (uses_sp_reg)
    resin_arm_writer_put_pop_regs (ctx->output, 2, pc_reg, sp_reg);
  else
    resin_arm_writer_put_pop_regs (ctx->output, 1, pc_reg);

  switch (exit_reg)
  {
    case ARM_REG_PC:
      resin_arm_writer_put_pop_regs (ctx->output, 1, ARM_REG_PC);
      break;
    case ARM_REG_SP:
      resin_arm_writer_put_ldr_reg_reg_offset (ctx->output, ARM_REG_SP,
          ARM_REG_SP, 0);
      break;
    default:
      if (gap_size != 0)
        resin_arm_writer_put_add_reg_u32 (ctx->output, ARM_REG_SP, gap_size);
      break;
  }

  return TRUE;
}

static gboolean
resin_arm_insn_compute_gap_below_sp (const cs_insn * insn,
                                   guint32 * gap_size)
{
  const cs_arm * arm = &insn->detail->arm;
  guint8 i;

  *gap_size = 0;

  for (i = 0; i != arm->op_count; i++)
  {
    const cs_arm_op * op = &arm->operands[i];
    gint32 disp;

    if (op->type != ARM_OP_MEM)
      continue;

    if (op->mem.index == ARM_REG_SP)
      return FALSE;

    if (op->mem.base != ARM_REG_SP)
      continue;

    if (op->mem.index != ARM_REG_INVALID)
      return FALSE;

    disp = op->subtracted ? -ABS (op->mem.disp) : op->mem.disp;
    if (disp < 0)
      *gap_size = (-disp + 7) & ~7;
  }

  return TRUE;
}

static gboolean
resin_arm_insn_writes_sp (const cs_insn * insn)
{
  const cs_arm * arm = &insn->detail->arm;
  guint8 i;

  for (i = 0; i != arm->op_count; i++)
  {
    const cs_arm_op * op = &arm->operands[i];

    if (op->type == ARM_OP_REG && op->reg == ARM_REG_SP &&
        (op->access & CS_AC_WRITE) != 0)
    {
      return TRUE;
    }

    if (op->type == ARM_OP_MEM && op->mem.base == ARM_REG_SP &&
        arm->writeback)
    {
      return TRUE;
    }
  }

  return FALSE;
}

static arm_reg
resin_arm_relocator_pick_unreferenced (ResinArmRelocator * self,
                                     const cs_insn * insn,
                                     arm_reg taken_reg)
{
  arm_reg candidate = ARM_REG_R0;

  while (candidate == taken_reg ||
      resin_arm_insn_references_reg (self, insn, candidate) ||
      resin_arm_insn_references_any (insn, candidate))
  {
    candidate++;
  }

  return candidate;
}

static gboolean
resin_arm_relocator_substitute (ResinArmRelocator * self,
                              const cs_insn * insn,
                              arm_reg pc_reg,
                              arm_reg sp_reg,
                              guint32 * word)
{
  static const guint8 field_offsets[] = { 16, 12, 8, 0 };
  guint32 substituted;
  cs_insn * decoded;
  gboolean complete;
  guint i;

  substituted = resin_arm_insn_read_word (insn);

  decoded = cs_malloc (self->capstone);

  for (i = 0; i != G_N_ELEMENTS (field_offsets); i++)
  {
    guint offset = field_offsets[i];
    guint field = (substituted >> offset) & 0xf;
    arm_reg replacement;
    ResinArmRegInfo ri;
    guint32 candidate;

    if (field == 15)
      replacement = pc_reg;
    else if (field == 13 && sp_reg != ARM_REG_INVALID)
      replacement = sp_reg;
    else
      continue;

    resin_arm_reg_describe (replacement, &ri);
    candidate = (substituted & ~(0xfU << offset)) | (ri.index << offset);

    if (resin_arm_relocator_decodes_as_substitute (self, candidate, insn,
        pc_reg, sp_reg, decoded))
    {
      substituted = candidate;
    }
  }

  complete = resin_arm_relocator_decodes_as_substitute (self, substituted, insn,
      pc_reg, sp_reg, decoded) &&
      !resin_arm_insn_references_any (decoded, ARM_REG_PC) &&
      (sp_reg == ARM_REG_INVALID ||
       !resin_arm_insn_references_any (decoded, ARM_REG_SP));

  cs_free (decoded, 1);

  if (!complete)
    return FALSE;

  *word = substituted;

  return TRUE;
}

static gboolean
resin_arm_relocator_decodes_as_substitute (ResinArmRelocator * self,
                                         guint32 candidate,
                                         const cs_insn * original,
                                         arm_reg pc_reg,
                                         arm_reg sp_reg,
                                         cs_insn * decoded)
{
  guint32 code = GUINT32_TO_LE (candidate);
  const uint8_t * code_ptr = (const uint8_t *) &code;
  size_t size = sizeof (code);
  uint64_t address = original->address;
  const cs_arm * a, * b;
  guint8 i;

  if (!cs_disasm_iter (self->capstone, &code_ptr, &size, &address, decoded))
    return FALSE;

  a = &original->detail->arm;
  b = &decoded->detail->arm;

  if (decoded->id != original->id || b->cc != a->cc ||
      b->update_flags != a->update_flags || b->writeback != a->writeback ||
      b->post_index != a->post_index || b->op_count != a->op_count)
  {
    return FALSE;
  }

  for (i = 0; i != a->op_count; i++)
  {
    const cs_arm_op * x = &a->operands[i];
    const cs_arm_op * y = &b->operands[i];

    if (y->type != x->type || y->subtracted != x->subtracted ||
        y->shift.type != x->shift.type || y->shift.value != x->shift.value ||
        y->vector_index != x->vector_index || y->access != x->access)
    {
      return FALSE;
    }

    switch (x->type)
    {
      case ARM_OP_REG:
        if (!resin_arm_reg_is_substitute (x->reg, y->reg, pc_reg, sp_reg))
          return FALSE;
        break;
      case ARM_OP_MEM:
        if (!resin_arm_reg_is_substitute (x->mem.base, y->mem.base, pc_reg,
            sp_reg) ||
            y->mem.index != x->mem.index || y->mem.scale != x->mem.scale ||
            y->mem.disp != x->mem.disp || y->mem.lshift != x->mem.lshift)
        {
          return FALSE;
        }
        break;
      case ARM_OP_FP:
        if (y->fp != x->fp)
          return FALSE;
        break;
      default:
        if (y->imm != x->imm)
          return FALSE;
        break;
    }
  }

  return TRUE;
}

static gboolean
resin_arm_reg_is_substitute (arm_reg original,
                           arm_reg candidate,
                           arm_reg pc_reg,
                           arm_reg sp_reg)
{
  if (candidate == original)
    return TRUE;

  if (original == ARM_REG_PC)
    return candidate == pc_reg;

  if (original == ARM_REG_SP)
    return candidate == sp_reg;

  return FALSE;
}

static gboolean
resin_arm_insn_references_any (const cs_insn * insn,
                             arm_reg reg)
{
  const cs_arm * arm = &insn->detail->arm;
  guint8 i;

  for (i = 0; i != arm->op_count; i++)
  {
    const cs_arm_op * op = &arm->operands[i];

    if (op->type == ARM_OP_REG && op->reg == reg)
      return TRUE;

    if (op->type == ARM_OP_MEM &&
        (op->mem.base == reg || op->mem.index == reg))
    {
      return TRUE;
    }
  }

  return FALSE;
}

static guint32
resin_arm_insn_read_word (const cs_insn * insn)
{
  guint32 word;

  memcpy (&word, insn->bytes, sizeof (word));

  return GUINT32_FROM_LE (word);
}
