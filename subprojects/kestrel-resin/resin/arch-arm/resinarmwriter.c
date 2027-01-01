/*
 * Copyright (C) 2010-2026 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 * Copyright (C)      2019 Jon Wilson <jonwilson@zepler.net>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#include "resinarmwriter-priv.h"

#include "resinarmreg.h"
#include "resinlibc.h"
#include "resinmemory.h"
#include "resinprocess.h"

typedef struct _ResinArmLabelRef ResinArmLabelRef;
typedef struct _ResinArmLiteralRef ResinArmLiteralRef;

struct _ResinArmLabelRef
{
  gconstpointer id;
  guint32 * insn;
};

struct _ResinArmLiteralRef
{
  guint32 * insn;
  guint32 val;
  ResinArmReferenceKind kind;
  guint32 * slot;
};

static void resin_arm_writer_reset_refs (ResinArmWriter * self);

static void resin_arm_writer_put_argument_list_setup (ResinArmWriter * self,
    guint n_args, const ResinArgument * args);
static void resin_arm_writer_put_argument_list_setup_va (ResinArmWriter * self,
    guint n_args, va_list args);
static void resin_arm_writer_put_argument_list_teardown (ResinArmWriter * self,
    guint n_args);
static void resin_arm_writer_put_call_address_body (ResinArmWriter * self,
    ResinAddress address);
static void resin_arm_writer_put_ldr_reg_literal (ResinArmWriter * self,
    arm_reg reg, guint32 val, ResinArmReferenceKind kind);
static gboolean resin_arm_writer_put_vector_push_or_pop_range (
    ResinArmWriter * self, guint32 insn_template, arm_reg first_reg,
    arm_reg last_reg);

static gboolean resin_arm_writer_try_commit_label_refs (ResinArmWriter * self);
static void resin_arm_writer_maybe_commit_literals (ResinArmWriter * self);
static void resin_arm_writer_write_literals (ResinArmWriter * self);
static guint32 * resin_arm_writer_find_literal_slot (ResinArmWriter * self,
    guint ref_index);
static void resin_arm_writer_log_reference (ResinArmWriter * self,
    ResinArmReferenceKind kind, ResinAddress pc, ResinAddress target);

static guint32 resin_arm_condify (arm_cc cc);
static guint32 resin_arm_shiftify (arm_shifter shifter);

ResinArmWriter *
resin_arm_writer_new (gpointer code_address)
{
  ResinArmWriter * writer;

  writer = g_slice_new (ResinArmWriter);

  resin_arm_writer_init (writer, code_address);

  return writer;
}

ResinArmWriter *
resin_arm_writer_ref (ResinArmWriter * writer)
{
  g_atomic_int_inc (&writer->ref_count);

  return writer;
}

void
resin_arm_writer_unref (ResinArmWriter * writer)
{
  if (g_atomic_int_dec_and_test (&writer->ref_count))
  {
    resin_arm_writer_clear (writer);

    g_slice_free (ResinArmWriter, writer);
  }
}

void
resin_arm_writer_init (ResinArmWriter * writer,
                     gpointer code_address)
{
  writer->ref_count = 1;
  writer->flush_on_destroy = TRUE;

  writer->target_os = resin_process_get_native_os ();
  writer->cpu_features = RESIN_CPU_THUMB_INTERWORK;

  writer->label_defs = NULL;
  writer->literal_commit_inhibit = 0;
  writer->label_refs.data = NULL;
  writer->literal_refs.data = NULL;

  writer->reference_log = NULL;
  writer->call_addressing = RESIN_ARM_ADDRESSING_RELATIVE;

  resin_arm_writer_reset (writer, code_address);
}

static gboolean
resin_arm_writer_has_label_defs (ResinArmWriter * self)
{
  return self->label_defs != NULL;
}

static gboolean
resin_arm_writer_has_label_refs (ResinArmWriter * self)
{
  return self->label_refs.data != NULL;
}

static gboolean
resin_arm_writer_has_literal_refs (ResinArmWriter * self)
{
  return self->literal_refs.data != NULL;
}

void
resin_arm_writer_clear (ResinArmWriter * writer)
{
  if (writer->flush_on_destroy)
    resin_arm_writer_flush (writer);

  if (resin_arm_writer_has_label_defs (writer))
    resin_metal_hash_table_unref (writer->label_defs);

  if (resin_arm_writer_has_label_refs (writer))
    resin_metal_array_free (&writer->label_refs);

  if (resin_arm_writer_has_literal_refs (writer))
    resin_metal_array_free (&writer->literal_refs);
}

void
resin_arm_writer_reset (ResinArmWriter * writer,
                      gpointer code_address)
{
  writer->base = code_address;
  writer->code = code_address;
  writer->pc = RESIN_ADDRESS (code_address);

  if (resin_arm_writer_has_label_defs (writer))
    resin_metal_hash_table_remove_all (writer->label_defs);

  resin_arm_writer_reset_refs (writer);
}

static void
resin_arm_writer_reset_refs (ResinArmWriter * self)
{
  if (resin_arm_writer_has_label_refs (self))
    resin_metal_array_remove_all (&self->label_refs);

  if (resin_arm_writer_has_literal_refs (self))
    resin_metal_array_remove_all (&self->literal_refs);

  self->earliest_literal_insn = NULL;
}

void
resin_arm_writer_set_target_os (ResinArmWriter * self,
                              ResinOS os)
{
  self->target_os = os;
}

gpointer
resin_arm_writer_cur (ResinArmWriter * self)
{
  return self->code;
}

guint
resin_arm_writer_offset (ResinArmWriter * self)
{
  return (guint) (self->code - self->base) * sizeof (guint32);
}

void
resin_arm_writer_skip (ResinArmWriter * self,
                     guint n_bytes)
{
  self->code = (guint32 *) (((guint8 *) self->code) + n_bytes);
  self->pc += n_bytes;
}

gboolean
resin_arm_writer_flush (ResinArmWriter * self)
{
  if (!resin_arm_writer_try_commit_label_refs (self))
    goto error;

  resin_arm_writer_write_literals (self);

  return TRUE;

error:
  {
    resin_arm_writer_reset_refs (self);

    return FALSE;
  }
}

void
_resin_arm_writer_log_pending_literals (ResinArmWriter * self,
                                      ResinMetalArray * log)
{
  guint i;

  if (!resin_arm_writer_has_literal_refs (self))
    return;

  for (i = 0; i != self->literal_refs.length; i++)
  {
    const ResinArmLiteralRef * r =
        resin_metal_array_element_at (&self->literal_refs, i);
    ResinArmReference * reference;

    reference = resin_metal_array_append (log);
    reference->kind = r->kind;
    reference->pc = self->pc - ((guint8 *) self->code - (guint8 *) r->insn);
    reference->target = r->val;
  }
}

void
_resin_arm_writer_put_address (ResinArmWriter * self,
                             ResinAddress address)
{
  guint32 word = address;

  resin_arm_writer_log_reference (self, RESIN_ARM_REFERENCE_ADDRESS_LITERAL,
      self->pc, address);

  resin_arm_writer_put_bytes (self, (const guint8 *) &word, sizeof (word));
}

void
resin_arm_writer_commit_literals (ResinArmWriter * self)
{
  guint32 * branch;

  if (self->earliest_literal_insn == NULL)
    return;

  self->earliest_literal_insn = NULL;

  branch = self->code;
  resin_arm_writer_put_instruction (self, 0xea000000);
  resin_arm_writer_write_literals (self);
  *branch = GUINT32_TO_LE (0xea000000 |
      ((self->code - branch - 2) & RESIN_INT24_MASK));
}

gboolean
resin_arm_writer_put_label (ResinArmWriter * self,
                          gconstpointer id)
{
  if (!resin_arm_writer_has_label_defs (self))
    self->label_defs = resin_metal_hash_table_new (NULL, NULL);

  if (resin_metal_hash_table_lookup (self->label_defs, id) != NULL)
    return FALSE;

  resin_metal_hash_table_insert (self->label_defs, (gpointer) id, self->code);

  return TRUE;
}

static void
resin_arm_writer_add_label_reference_here (ResinArmWriter * self,
                                         gconstpointer id)
{
  ResinArmLabelRef * r;

  if (!resin_arm_writer_has_label_refs (self))
    resin_metal_array_init (&self->label_refs, sizeof (ResinArmLabelRef));

  r = resin_metal_array_append (&self->label_refs);
  r->id = id;
  r->insn = self->code;
}

static void
resin_arm_writer_add_literal_reference_here (ResinArmWriter * self,
                                           guint32 val,
                                           ResinArmReferenceKind kind)
{
  ResinArmLiteralRef * r;

  if (!resin_arm_writer_has_literal_refs (self))
    resin_metal_array_init (&self->literal_refs, sizeof (ResinArmLiteralRef));

  r = resin_metal_array_append (&self->literal_refs);
  r->insn = self->code;
  r->val = val;
  r->kind = kind;

  if (self->earliest_literal_insn == NULL)
    self->earliest_literal_insn = r->insn;
}

void
resin_arm_writer_put_call_address_with_arguments (ResinArmWriter * self,
                                                ResinAddress func,
                                                guint n_args,
                                                ...)
{
  va_list args;

  va_start (args, n_args);
  resin_arm_writer_put_argument_list_setup_va (self, n_args, args);
  va_end (args);

  resin_arm_writer_put_call_address_body (self, func);

  resin_arm_writer_put_argument_list_teardown (self, n_args);
}

void
resin_arm_writer_put_call_address_with_arguments_array (ResinArmWriter * self,
                                                      ResinAddress func,
                                                      guint n_args,
                                                      const ResinArgument * args)
{
  resin_arm_writer_put_argument_list_setup (self, n_args, args);

  resin_arm_writer_put_call_address_body (self, func);

  resin_arm_writer_put_argument_list_teardown (self, n_args);
}

void
resin_arm_writer_put_call_reg (ResinArmWriter * self,
                             arm_reg reg)
{
  if ((self->cpu_features & RESIN_CPU_THUMB_INTERWORK) != 0)
    resin_arm_writer_put_blx_reg (self, reg);
  else
    resin_arm_writer_put_bl_reg (self, reg);
}

void
resin_arm_writer_put_call_reg_with_arguments (ResinArmWriter * self,
                                            arm_reg reg,
                                            guint n_args,
                                            ...)
{
  va_list args;

  va_start (args, n_args);
  resin_arm_writer_put_argument_list_setup_va (self, n_args, args);
  va_end (args);

  resin_arm_writer_put_call_reg (self, reg);

  resin_arm_writer_put_argument_list_teardown (self, n_args);
}

void
resin_arm_writer_put_call_reg_with_arguments_array (ResinArmWriter * self,
                                                  arm_reg reg,
                                                  guint n_args,
                                                  const ResinArgument * args)
{
  resin_arm_writer_put_argument_list_setup (self, n_args, args);

  resin_arm_writer_put_call_reg (self, reg);

  resin_arm_writer_put_argument_list_teardown (self, n_args);
}

static void
resin_arm_writer_put_argument_list_setup (ResinArmWriter * self,
                                        guint n_args,
                                        const ResinArgument * args)
{
  guint n_stack_args;
  gint arg_index;

  n_stack_args = MAX ((gint) n_args - 4, 0);
  if (n_stack_args % 2 != 0)
    resin_arm_writer_put_sub_reg_u16 (self, ARM_REG_SP, 4);

  for (arg_index = (gint) n_args - 1; arg_index >= 0; arg_index--)
  {
    const ResinArgument * arg = &args[arg_index];
    const arm_reg dst_reg = ARM_REG_R0 + arg_index;

    if (arg_index < 4)
    {
      if (arg->type == RESIN_ARG_ADDRESS)
      {
        resin_arm_writer_put_ldr_reg_address (self, dst_reg, arg->value.address);
      }
      else
      {
        arm_reg src_reg = arg->value.reg;
        ResinArmRegInfo rs;

        resin_arm_reg_describe (src_reg, &rs);

        if (src_reg != dst_reg)
          resin_arm_writer_put_mov_reg_reg (self, dst_reg, arg->value.reg);
      }
    }
    else
    {
      if (arg->type == RESIN_ARG_ADDRESS)
      {
        resin_arm_writer_put_ldr_reg_address (self, ARM_REG_R0,
            arg->value.address);
        resin_arm_writer_put_push_regs (self, 1, ARM_REG_R0);
      }
      else
      {
        resin_arm_writer_put_push_regs (self, 1, arg->value.reg);
      }
    }
  }
}

static void
resin_arm_writer_put_argument_list_setup_va (ResinArmWriter * self,
                                           guint n_args,
                                           va_list args)
{
  ResinArgument * arg_values;
  guint arg_index;

  arg_values = g_newa (ResinArgument, n_args);

  for (arg_index = 0; arg_index != n_args; arg_index++)
  {
    ResinArgument * arg = &arg_values[arg_index];

    arg->type = va_arg (args, ResinArgType);
    if (arg->type == RESIN_ARG_ADDRESS)
      arg->value.address = va_arg (args, ResinAddress);
    else if (arg->type == RESIN_ARG_REGISTER)
      arg->value.reg = va_arg (args, arm_reg);
    else
      g_assert_not_reached ();
  }

  resin_arm_writer_put_argument_list_setup (self, n_args, arg_values);
}

static void
resin_arm_writer_put_argument_list_teardown (ResinArmWriter * self,
                                           guint n_args)
{
  guint n_stack_args, n_stack_slots;

  n_stack_args = MAX ((gint) n_args - 4, 0);
  if (n_stack_args == 0)
    return;

  n_stack_slots = n_stack_args;
  if (n_stack_slots % 2 != 0)
    n_stack_slots++;

  resin_arm_writer_put_add_reg_u16 (self, ARM_REG_SP, n_stack_slots * 4);
}

static void
resin_arm_writer_put_call_address_body (ResinArmWriter * self,
                                      ResinAddress address)
{
  ResinAddress aligned_address;

  aligned_address = address & ~RESIN_ADDRESS (1);

  if (self->call_addressing == RESIN_ARM_ADDRESSING_RELATIVE &&
      resin_arm_writer_can_branch_directly_between (self, self->pc,
      aligned_address))
  {
    if (aligned_address == address)
      resin_arm_writer_put_bl_imm (self, aligned_address);
    else
      resin_arm_writer_put_blx_imm (self, aligned_address);
  }
  else
  {
    self->literal_commit_inhibit++;
    resin_arm_writer_put_mov_reg_reg (self, ARM_REG_LR, ARM_REG_PC);
    resin_arm_writer_put_ldr_reg_address (self, ARM_REG_PC, address);
    self->literal_commit_inhibit--;
  }
}

void
resin_arm_writer_put_branch_address (ResinArmWriter * self,
                                   ResinAddress address)
{
  if (self->call_addressing == RESIN_ARM_ADDRESSING_RELATIVE &&
      resin_arm_writer_can_branch_directly_between (self, self->pc, address))
  {
    resin_arm_writer_put_b_imm (self, address);
  }
  else
  {
    resin_arm_writer_put_ldr_reg_address (self, ARM_REG_PC, address);
  }
}

gboolean
resin_arm_writer_can_branch_directly_between (ResinArmWriter * self,
                                            ResinAddress from,
                                            ResinAddress to)
{
  gint64 distance = (gint64) to - (gint64) from;

  return RESIN_IS_WITHIN_INT26_RANGE (distance);
}

gboolean
resin_arm_writer_put_b_imm (ResinArmWriter * self,
                          ResinAddress target)
{
  return resin_arm_writer_put_b_cond_imm (self, ARM_CC_AL, target);
}

gboolean
resin_arm_writer_put_b_cond_imm (ResinArmWriter * self,
                               arm_cc cc,
                               ResinAddress target)
{
  gint64 distance;

  distance = (gint64) target - (gint64) (self->pc + 8);
  if (!RESIN_IS_WITHIN_INT26_RANGE (distance))
    return FALSE;

  resin_arm_writer_log_reference (self, RESIN_ARM_REFERENCE_PC_RELATIVE, self->pc,
      target);
  resin_arm_writer_put_instruction (self, 0x0a000000 | resin_arm_condify (cc) |
      ((distance >> 2) & RESIN_INT24_MASK));

  return TRUE;
}

void
resin_arm_writer_put_b_label (ResinArmWriter * self,
                            gconstpointer label_id)
{
  resin_arm_writer_put_b_cond_label (self, ARM_CC_AL, label_id);
}

void
resin_arm_writer_put_b_cond_label (ResinArmWriter * self,
                                 arm_cc cc,
                                 gconstpointer label_id)
{
  resin_arm_writer_add_label_reference_here (self, label_id);
  resin_arm_writer_put_instruction (self, 0x0a000000 | resin_arm_condify (cc));
}

gboolean
resin_arm_writer_put_bl_imm (ResinArmWriter * self,
                           ResinAddress target)
{
  gint64 distance;

  distance = (gint64) target - (gint64) (self->pc + 8);
  if (!RESIN_IS_WITHIN_INT26_RANGE (distance))
    return FALSE;

  resin_arm_writer_log_reference (self, RESIN_ARM_REFERENCE_PC_RELATIVE, self->pc,
      target);
  resin_arm_writer_put_instruction (self, 0xeb000000 |
      ((distance >> 2) & RESIN_INT24_MASK));

  return TRUE;
}

gboolean
resin_arm_writer_put_blx_imm (ResinArmWriter * self,
                            ResinAddress target)
{
  gint64 distance;
  guint32 halfword_bit;

  distance = (gint64) target - (gint64) (self->pc + 8);
  if (!RESIN_IS_WITHIN_INT26_RANGE (distance))
    return FALSE;

  halfword_bit = (distance >> 1) & 1;

  resin_arm_writer_log_reference (self, RESIN_ARM_REFERENCE_PC_RELATIVE, self->pc,
      target | 1);
  resin_arm_writer_put_instruction (self, 0xfa000000 | (halfword_bit << 24) |
      ((distance >> 2) & RESIN_INT24_MASK));

  return TRUE;
}

void
resin_arm_writer_put_bl_label (ResinArmWriter * self,
                             gconstpointer label_id)
{
  resin_arm_writer_add_label_reference_here (self, label_id);
  resin_arm_writer_put_instruction (self, 0xeb000000);
}

void
resin_arm_writer_put_bx_reg (ResinArmWriter * self,
                           arm_reg reg)
{
  ResinArmRegInfo ri;

  resin_arm_reg_describe (reg, &ri);

  resin_arm_writer_put_instruction (self, 0xe12fff10 | ri.index);
}

void
resin_arm_writer_put_bl_reg (ResinArmWriter * self,
                           arm_reg reg)
{
  resin_arm_writer_put_mov_reg_reg (self, ARM_REG_LR, ARM_REG_PC);
  resin_arm_writer_put_mov_reg_reg (self, ARM_REG_PC, reg);
}

void
resin_arm_writer_put_blx_reg (ResinArmWriter * self,
                            arm_reg reg)
{
  ResinArmRegInfo ri;

  resin_arm_reg_describe (reg, &ri);

  resin_arm_writer_put_instruction (self, 0xe12fff30 | ri.index);
}

void
resin_arm_writer_put_ret (ResinArmWriter * self)
{
  resin_arm_writer_put_instruction (self, 0xe1a0f00e);
}

void
resin_arm_writer_put_push_regs (ResinArmWriter * self,
                              guint n,
                              ...)
{
  va_list args;
  guint16 mask;
  guint i;

  va_start (args, n);

  mask = 0;
  for (i = 0; i != n; i++)
  {
    arm_reg reg;
    ResinArmRegInfo ri;

    reg = va_arg (args, arm_reg);
    resin_arm_reg_describe (reg, &ri);

    mask |= 1 << ri.index;
  }

  va_end (args);

  resin_arm_writer_put_instruction (self, 0xe92d0000 | mask);
}

void
resin_arm_writer_put_pop_regs (ResinArmWriter * self,
                             guint n,
                             ...)
{
  va_list args;
  guint16 mask;
  guint i;

  va_start (args, n);

  mask = 0;
  for (i = 0; i != n; i++)
  {
    arm_reg reg;
    ResinArmRegInfo ri;

    reg = va_arg (args, arm_reg);
    resin_arm_reg_describe (reg, &ri);

    mask |= 1 << ri.index;
  }

  va_end (args);

  resin_arm_writer_put_ldmia_reg_mask_wb (self, ARM_REG_SP, mask);
}

gboolean
resin_arm_writer_put_vpush_range (ResinArmWriter * self,
                                arm_reg first_reg,
                                arm_reg last_reg)
{
  return resin_arm_writer_put_vector_push_or_pop_range (self, 0x0d2d0a00,
      first_reg, last_reg);
}

gboolean
resin_arm_writer_put_vpop_range (ResinArmWriter * self,
                               arm_reg first_reg,
                               arm_reg last_reg)
{
  return resin_arm_writer_put_vector_push_or_pop_range (self, 0x0cbd0a00,
      first_reg, last_reg);
}

static gboolean
resin_arm_writer_put_vector_push_or_pop_range (ResinArmWriter * self,
                                             guint32 insn_template,
                                             arm_reg first_reg,
                                             arm_reg last_reg)
{
  ResinArmRegInfo rf, rl;
  guint8 count, imm8;

  resin_arm_reg_describe (first_reg, &rf);
  resin_arm_reg_describe (last_reg, &rl);

  if (rl.width != rf.width || rl.index < rf.index)
    return FALSE;

  if (rf.width == 128)
  {
    rf.width = 64;
    rf.index *= 2;
    rf.meta = RESIN_ARM_MREG_D0 + rf.index;

    rl.width = 64;
    rl.index *= 2;
    if (rl.index % 2 == 0)
      rl.index++;
    rl.meta = RESIN_ARM_MREG_D0 + rl.index;
  }

  count = rl.index - rf.index + 1;
  if (rf.width == 64)
  {
    if (count > 16)
      return FALSE;
    imm8 = 2 * count;
  }
  else
  {
    imm8 = count;
  }

  resin_arm_writer_put_instruction (self, insn_template | (0xe << 28) |
      ((rf.index >> 4) << 22) | ((rf.index & RESIN_INT4_MASK) << 12) |
      ((rf.width == 64) << 8) | imm8);

  return TRUE;
}

gboolean
resin_arm_writer_put_ldr_reg_address (ResinArmWriter * self,
                                    arm_reg reg,
                                    ResinAddress address)
{
  resin_arm_writer_put_ldr_reg_literal (self, reg, (guint32) address,
      RESIN_ARM_REFERENCE_ADDRESS_LITERAL);

  return TRUE;
}

gboolean
resin_arm_writer_put_ldr_reg_u32 (ResinArmWriter * self,
                                arm_reg reg,
                                guint32 val)
{
  resin_arm_writer_put_ldr_reg_literal (self, reg, val,
      RESIN_ARM_REFERENCE_INTEGER_LITERAL);

  return TRUE;
}

static void
resin_arm_writer_put_ldr_reg_literal (ResinArmWriter * self,
                                    arm_reg reg,
                                    guint32 val,
                                    ResinArmReferenceKind kind)
{
  ResinArmRegInfo ri;

  resin_arm_reg_describe (reg, &ri);

  resin_arm_writer_add_literal_reference_here (self, val, kind);
  resin_arm_writer_put_instruction (self, 0xe51f0000 | (ri.index << 12));
}

gboolean
resin_arm_writer_put_ldr_reg_reg (ResinArmWriter * self,
                                arm_reg dst_reg,
                                arm_reg src_reg)
{
  return resin_arm_writer_put_ldr_reg_reg_offset (self, dst_reg, src_reg, 0);
}

gboolean
resin_arm_writer_put_ldr_reg_reg_offset (ResinArmWriter * self,
                                       arm_reg dst_reg,
                                       arm_reg src_reg,
                                       gssize src_offset)
{
  return resin_arm_writer_put_ldr_cond_reg_reg_offset (self, ARM_CC_AL, dst_reg,
      src_reg, src_offset);
}

gboolean
resin_arm_writer_put_ldr_cond_reg_reg_offset (ResinArmWriter * self,
                                            arm_cc cc,
                                            arm_reg dst_reg,
                                            arm_reg src_reg,
                                            gssize src_offset)
{
  ResinArmRegInfo rd, rs;
  gboolean is_positive;
  gsize abs_src_offset;

  resin_arm_reg_describe (dst_reg, &rd);
  resin_arm_reg_describe (src_reg, &rs);

  is_positive = src_offset >= 0;

  abs_src_offset = ABS (src_offset);
  if (abs_src_offset >= 4096)
    return FALSE;

  resin_arm_writer_put_instruction (self, 0x05100000 | resin_arm_condify (cc) |
      (is_positive << 23) | (rd.index << 12) | (rs.index << 16) |
      abs_src_offset);

  return TRUE;
}

gboolean
resin_arm_writer_put_ldrh_reg_reg_offset (ResinArmWriter * self,
                                        arm_reg dst_reg,
                                        arm_reg src_reg,
                                        gssize src_offset)
{
  ResinArmRegInfo rd, rs;
  gboolean is_positive;
  gsize abs_src_offset;

  resin_arm_reg_describe (dst_reg, &rd);
  resin_arm_reg_describe (src_reg, &rs);

  is_positive = src_offset >= 0;

  abs_src_offset = ABS (src_offset);
  if (abs_src_offset > G_MAXUINT8)
    return FALSE;

  resin_arm_writer_put_instruction (self, 0xe15000b0 | (is_positive << 23) |
      (rs.index << 16) | (rd.index << 12) | ((abs_src_offset >> 4) << 8) |
      (abs_src_offset & RESIN_INT4_MASK));

  return TRUE;
}

gboolean
resin_arm_writer_put_vldr_reg_reg_offset (ResinArmWriter * self,
                                        arm_reg dst_reg,
                                        arm_reg src_reg,
                                        gssize src_offset)
{
  ResinArmRegInfo dst, src;
  guint32 u, d, vd, size;
  gsize abs_src_offset;

  resin_arm_reg_describe (dst_reg, &dst);
  resin_arm_reg_describe (src_reg, &src);

  u = src_offset >= 0;

  abs_src_offset = ABS (src_offset) / 4;
  if (abs_src_offset > G_MAXUINT8)
    return FALSE;

  if (dst.meta >= RESIN_ARM_MREG_S0 && dst.meta <= RESIN_ARM_MREG_S31)
  {
    vd = (dst.index >> 1) & RESIN_INT4_MASK;
    d = dst.index & 1;

    size = 0x2;
  }
  else
  {
    d = (dst.index >> 4) & 1;
    vd = dst.index & RESIN_INT4_MASK;

    size = 0x3;
  }

  resin_arm_writer_put_instruction (self, 0xed100800 | (u << 23) | (d << 22) |
      (src.index << 16) | (vd << 12) | (size << 8) | abs_src_offset);

  return TRUE;
}

void
resin_arm_writer_put_ldmia_reg_mask (ResinArmWriter * self,
                                   arm_reg reg,
                                   guint16 mask)
{
  ResinArmRegInfo ri;

  resin_arm_reg_describe (reg, &ri);

  resin_arm_writer_put_instruction (self, 0xe8900000 | (ri.index << 16) | mask);
}

void
resin_arm_writer_put_ldmia_reg_mask_wb (ResinArmWriter * self,
                                      arm_reg reg,
                                      guint16 mask)
{
  ResinArmRegInfo ri;

  resin_arm_reg_describe (reg, &ri);

  resin_arm_writer_put_instruction (self, 0xe8b00000 | (ri.index << 16) | mask);
}

gboolean
resin_arm_writer_put_str_reg_reg (ResinArmWriter * self,
                                arm_reg src_reg,
                                arm_reg dst_reg)
{
  return resin_arm_writer_put_str_reg_reg_offset (self, src_reg, dst_reg, 0);
}

gboolean
resin_arm_writer_put_str_reg_reg_offset (ResinArmWriter * self,
                                       arm_reg src_reg,
                                       arm_reg dst_reg,
                                       gssize dst_offset)
{
  return resin_arm_writer_put_str_cond_reg_reg_offset (self, ARM_CC_AL, src_reg,
      dst_reg, dst_offset);
}

gboolean
resin_arm_writer_put_str_cond_reg_reg_offset (ResinArmWriter * self,
                                            arm_cc cc,
                                            arm_reg src_reg,
                                            arm_reg dst_reg,
                                            gssize dst_offset)
{
  ResinArmRegInfo rs, rd;
  gboolean is_positive;
  gsize abs_dst_offset;

  resin_arm_reg_describe (src_reg, &rs);
  resin_arm_reg_describe (dst_reg, &rd);

  is_positive = dst_offset >= 0;

  abs_dst_offset = ABS (dst_offset);
  if (abs_dst_offset >= 4096)
    return FALSE;

  resin_arm_writer_put_instruction (self, 0x05000000 | resin_arm_condify (cc) |
      (is_positive << 23) | (rs.index << 12) | (rd.index << 16) |
      abs_dst_offset);

  return TRUE;
}

void
resin_arm_writer_put_mov_reg_reg (ResinArmWriter * self,
                                arm_reg dst_reg,
                                arm_reg src_reg)
{
  resin_arm_writer_put_add_reg_reg_imm (self, dst_reg, src_reg, 0);
}

void
resin_arm_writer_put_mov_reg_reg_shift (ResinArmWriter * self,
                                      arm_reg dst_reg,
                                      arm_reg src_reg,
                                      arm_shifter shift,
                                      guint16 shift_value)
{
  ResinArmRegInfo rd, rs;
  gboolean is_noop;

  resin_arm_reg_describe (dst_reg, &rd);
  resin_arm_reg_describe (src_reg, &rs);

  is_noop = dst_reg == src_reg && shift_value == 0 && shift != ARM_SFT_RRX;
  if (is_noop)
    return;

  resin_arm_writer_put_instruction (self, 0xe1a00000 | (rd.index << 12) |
      ((shift_value & 0x1f) << 7) | resin_arm_shiftify (shift) | rs.index);
}

void
resin_arm_writer_put_mov_reg_cpsr (ResinArmWriter * self,
                                 arm_reg reg)
{
  ResinArmRegInfo ri;

  resin_arm_reg_describe (reg, &ri);

  resin_arm_writer_put_instruction (self, 0xe10f0000 | ri.index << 12);
}

void
resin_arm_writer_put_mov_cpsr_reg (ResinArmWriter * self,
                                 arm_reg reg)
{
  ResinArmRegInfo ri;

  resin_arm_reg_describe (reg, &ri);

  resin_arm_writer_put_instruction (self, 0xe12df000 | ri.index);
}

void
resin_arm_writer_put_mrc (ResinArmWriter * self,
                        guint8 coproc,
                        guint8 opc1,
                        arm_reg dst_reg,
                        guint8 crn,
                        guint8 crm,
                        guint8 opc2)
{
  ResinArmRegInfo dst;

  resin_arm_reg_describe (dst_reg, &dst);

  resin_arm_writer_put_instruction (self, 0xee100010 |
      ((opc1 & 7) << 21) |
      ((crn & 15) << 16) |
      (dst.index << 12) |
      ((coproc & 15) << 8) |
      ((opc2 & 7) << 5) |
      (crm & 15));
}

void
resin_arm_writer_put_rev_reg_reg (ResinArmWriter * self,
                                arm_reg dst_reg,
                                arm_reg src_reg)
{
  ResinArmRegInfo dst, src;

  resin_arm_reg_describe (dst_reg, &dst);
  resin_arm_reg_describe (src_reg, &src);

  resin_arm_writer_put_instruction (self,
      0xe6bf0f30 | (dst.index << 12) | src.index);
}

void
resin_arm_writer_put_add_reg_u16 (ResinArmWriter * self,
                                arm_reg dst_reg,
                                guint16 val)
{
  resin_arm_writer_put_add_reg_reg_imm (self, dst_reg, dst_reg,
      0xc00 | ((val >> 8) & 0xff));
  resin_arm_writer_put_add_reg_reg_imm (self, dst_reg, dst_reg,
      val & 0xff);
}

void
resin_arm_writer_put_add_reg_u32 (ResinArmWriter * self,
                                arm_reg dst_reg,
                                guint32 val)
{
  resin_arm_writer_put_add_reg_reg_imm (self, dst_reg, dst_reg,
      0x400 | ((val >> 24) & 0xff));
  resin_arm_writer_put_add_reg_reg_imm (self, dst_reg, dst_reg,
      0x800 | ((val >> 16) & 0xff));
  resin_arm_writer_put_add_reg_reg_imm (self, dst_reg, dst_reg,
      0xc00 | ((val >> 8) & 0xff));
  resin_arm_writer_put_add_reg_reg_imm (self, dst_reg, dst_reg,
      val & 0xff);
}

void
resin_arm_writer_put_add_reg_reg_imm (ResinArmWriter * self,
                                    arm_reg dst_reg,
                                    arm_reg src_reg,
                                    guint32 imm_val)
{
  ResinArmRegInfo rd, rs;
  gboolean is_noop;

  resin_arm_reg_describe (dst_reg, &rd);
  resin_arm_reg_describe (src_reg, &rs);

  is_noop = dst_reg == src_reg && (imm_val & RESIN_INT8_MASK) == 0;
  if (is_noop)
    return;

  resin_arm_writer_put_instruction (self, 0xe2800000 | (rd.index << 12) |
      (rs.index << 16) | (imm_val & RESIN_INT12_MASK));
}

void
resin_arm_writer_put_add_reg_reg_reg (ResinArmWriter * self,
                                    arm_reg dst_reg,
                                    arm_reg src_reg1,
                                    arm_reg src_reg2)
{
  ResinArmRegInfo rd, rs1, rs2;

  resin_arm_reg_describe (dst_reg, &rd);
  resin_arm_reg_describe (src_reg1, &rs1);
  resin_arm_reg_describe (src_reg2, &rs2);

  resin_arm_writer_put_instruction (self, 0xe0800000 | (rd.index << 12) |
      (rs1.index << 16) | rs2.index);
}

void
resin_arm_writer_put_add_reg_reg_reg_shift (ResinArmWriter * self,
                                          arm_reg dst_reg,
                                          arm_reg src_reg1,
                                          arm_reg src_reg2,
                                          arm_shifter shift,
                                          guint16 shift_value)
{
  ResinArmRegInfo rd, rs1, rs2;

  resin_arm_reg_describe (dst_reg, &rd);
  resin_arm_reg_describe (src_reg1, &rs1);
  resin_arm_reg_describe (src_reg2, &rs2);

  resin_arm_writer_put_instruction (self, 0xe0800000 | (rd.index << 12) |
      (rs1.index << 16) | ((shift_value & 0x1f) << 7) |
      resin_arm_shiftify (shift) | rs2.index);
}

void
resin_arm_writer_put_sub_reg_u16 (ResinArmWriter * self,
                                arm_reg dst_reg,
                                guint16 val)
{
  resin_arm_writer_put_sub_reg_reg_imm (self, dst_reg, dst_reg,
      0xc00 | ((val >> 8) & 0xff));
  resin_arm_writer_put_sub_reg_reg_imm (self, dst_reg, dst_reg,
      val & 0xff);
}

void
resin_arm_writer_put_sub_reg_u32 (ResinArmWriter * self,
                                arm_reg dst_reg,
                                guint32 val)
{
  resin_arm_writer_put_sub_reg_reg_imm (self, dst_reg, dst_reg,
      0x400 | ((val >> 24) & 0xff));
  resin_arm_writer_put_sub_reg_reg_imm (self, dst_reg, dst_reg,
      0x800 | ((val >> 16) & 0xff));
  resin_arm_writer_put_sub_reg_reg_imm (self, dst_reg, dst_reg,
      0xc00 | ((val >> 8) & 0xff));
  resin_arm_writer_put_sub_reg_reg_imm (self, dst_reg, dst_reg,
      val & 0xff);
}

void
resin_arm_writer_put_sub_reg_reg_imm (ResinArmWriter * self,
                                    arm_reg dst_reg,
                                    arm_reg src_reg,
                                    guint32 imm_val)
{
  ResinArmRegInfo rd, rs;
  gboolean is_noop;

  resin_arm_reg_describe (dst_reg, &rd);
  resin_arm_reg_describe (src_reg, &rs);

  is_noop = dst_reg == src_reg && (imm_val & RESIN_INT8_MASK) == 0;
  if (is_noop)
    return;

  resin_arm_writer_put_instruction (self, 0xe2400000 | (rd.index << 12) |
      (rs.index << 16) | (imm_val & RESIN_INT12_MASK));
}

void
resin_arm_writer_put_sub_reg_reg_reg (ResinArmWriter * self,
                                    arm_reg dst_reg,
                                    arm_reg src_reg1,
                                    arm_reg src_reg2)
{
  ResinArmRegInfo rd, rs1, rs2;

  resin_arm_reg_describe (dst_reg, &rd);
  resin_arm_reg_describe (src_reg1, &rs1);
  resin_arm_reg_describe (src_reg2, &rs2);

  resin_arm_writer_put_instruction (self, 0xe0400000 | (rd.index << 12) |
      (rs1.index << 16) | rs2.index);
}

void
resin_arm_writer_put_rsb_reg_reg_imm (ResinArmWriter * self,
                                    arm_reg dst_reg,
                                    arm_reg src_reg,
                                    guint32 imm_val)
{
  ResinArmRegInfo rd, rs;

  resin_arm_reg_describe (dst_reg, &rd);
  resin_arm_reg_describe (src_reg, &rs);

  resin_arm_writer_put_instruction (self, 0xe2600000 | (rd.index << 12) |
      (rs.index << 16) | (imm_val & RESIN_INT12_MASK));
}

void
resin_arm_writer_put_ands_reg_reg_imm (ResinArmWriter * self,
                                     arm_reg dst_reg,
                                     arm_reg src_reg,
                                     guint32 imm_val)
{
  ResinArmRegInfo rd, rs;

  resin_arm_reg_describe (dst_reg, &rd);
  resin_arm_reg_describe (src_reg, &rs);

  resin_arm_writer_put_instruction (self, 0xe2100000 | (rd.index << 12) |
      (rs.index << 16) | (imm_val & RESIN_INT8_MASK));
}

void
resin_arm_writer_put_cmp_reg_imm (ResinArmWriter * self,
                                arm_reg dst_reg,
                                guint32 imm_val)
{
  ResinArmRegInfo rd;

  resin_arm_reg_describe (dst_reg, &rd);

  resin_arm_writer_put_instruction (self, 0xe3500000 | (rd.index << 16) |
      imm_val);
}

void
resin_arm_writer_put_nop (ResinArmWriter * self)
{
  resin_arm_writer_put_instruction (self, 0xe1a00000);
}

void
resin_arm_writer_put_breakpoint (ResinArmWriter * self)
{
  switch (self->target_os)
  {
    case RESIN_OS_LINUX:
    case RESIN_OS_ANDROID:
    default: /* TODO: handle other OSes */
      resin_arm_writer_put_brk_imm (self, 0x10);
      break;
  }
}

void
resin_arm_writer_put_brk_imm (ResinArmWriter * self,
                            guint16 imm)
{
  resin_arm_writer_put_instruction (self, 0xe7f000f0 |
      ((imm >> 4) << 8) | (imm & 0xf));
}

void
resin_arm_writer_put_instruction (ResinArmWriter * self,
                                guint32 insn)
{
  *self->code++ = GUINT32_TO_LE (insn);
  self->pc += 4;

  resin_arm_writer_maybe_commit_literals (self);
}

gboolean
resin_arm_writer_put_bytes (ResinArmWriter * self,
                          const guint8 * data,
                          guint n)
{
  if (n % 4 != 0)
    return FALSE;

  resin_memcpy (self->code, data, n);
  self->code += n / sizeof (guint32);
  self->pc += n;

  resin_arm_writer_maybe_commit_literals (self);

  return TRUE;
}

static gboolean
resin_arm_writer_try_commit_label_refs (ResinArmWriter * self)
{
  guint num_refs, ref_index;

  if (!resin_arm_writer_has_label_refs (self))
    return TRUE;

  if (!resin_arm_writer_has_label_defs (self))
    return FALSE;

  num_refs = self->label_refs.length;

  for (ref_index = 0; ref_index != num_refs; ref_index++)
  {
    ResinArmLabelRef * r;
    const guint32 * target_insn;
    gssize distance;
    guint32 insn;

    r = resin_metal_array_element_at (&self->label_refs, ref_index);

    target_insn = resin_metal_hash_table_lookup (self->label_defs, r->id);
    if (target_insn == NULL)
      return FALSE;

    distance = target_insn - (r->insn + 2);
    if (!RESIN_IS_WITHIN_INT24_RANGE (distance))
      return FALSE;

    insn = GUINT32_FROM_LE (*r->insn);
    insn |= distance & RESIN_INT24_MASK;
    *r->insn = GUINT32_TO_LE (insn);
  }

  resin_metal_array_remove_all (&self->label_refs);

  return TRUE;
}

static void
resin_arm_writer_maybe_commit_literals (ResinArmWriter * self)
{
  gsize space_used;

  if (self->earliest_literal_insn == NULL ||
      self->literal_commit_inhibit != 0)
    return;

  space_used = (self->code - self->earliest_literal_insn) * sizeof (guint32);
  space_used += self->literal_refs.length * sizeof (guint32);
  if (space_used <= 4096)
    return;

  resin_arm_writer_commit_literals (self);
}

static void
resin_arm_writer_write_literals (ResinArmWriter * self)
{
  guint num_refs, ref_index;
  guint32 * first_slot, * last_slot;

  if (!resin_arm_writer_has_literal_refs (self))
    return;

  num_refs = self->literal_refs.length;
  if (num_refs == 0)
    return;

  self->earliest_literal_insn = NULL;

  first_slot = self->code;
  last_slot = first_slot;

  for (ref_index = 0; ref_index != num_refs; ref_index++)
  {
    ResinArmLiteralRef * r;
    guint32 * cur_slot;
    gint64 distance_in_words;
    guint32 insn;

    r = resin_metal_array_element_at (&self->literal_refs, ref_index);

    cur_slot = resin_arm_writer_find_literal_slot (self, ref_index);
    if (cur_slot == NULL)
    {
      cur_slot = last_slot;
      *cur_slot = r->val;
      resin_arm_writer_log_reference (self, r->kind,
          self->pc + ((guint8 *) cur_slot - (guint8 *) first_slot), r->val);
      last_slot++;
    }
    r->slot = cur_slot;

    distance_in_words = cur_slot - (r->insn + 2);

    insn = GUINT32_FROM_LE (*r->insn);
    insn |= ABS (distance_in_words) * 4;
    if (distance_in_words >= 0)
      insn |= 1 << 23;
    *r->insn = GUINT32_TO_LE (insn);
  }

  self->code = last_slot;
  self->pc += (guint8 *) last_slot - (guint8 *) first_slot;

  resin_metal_array_remove_all (&self->literal_refs);
}

static guint32 *
resin_arm_writer_find_literal_slot (ResinArmWriter * self,
                                  guint ref_index)
{
  const ResinArmLiteralRef * r;
  guint i;

  r = resin_metal_array_element_at (&self->literal_refs, ref_index);

  for (i = 0; i != ref_index; i++)
  {
    const ResinArmLiteralRef * other =
        resin_metal_array_element_at (&self->literal_refs, i);

    if (other->val == r->val && other->kind == r->kind)
      return other->slot;
  }

  return NULL;
}

static void
resin_arm_writer_log_reference (ResinArmWriter * self,
                              ResinArmReferenceKind kind,
                              ResinAddress pc,
                              ResinAddress target)
{
  ResinArmReference * reference;

  if (self->reference_log == NULL)
    return;

  reference = resin_metal_array_append (self->reference_log);
  reference->kind = kind;
  reference->pc = pc;
  reference->target = target;
}

static guint32
resin_arm_condify (arm_cc cc)
{
  return (cc - 1) << 28;
}

static guint32
resin_arm_shiftify (arm_shifter shifter)
{
  guint32 code = 0;

  switch (shifter)
  {
    case ARM_SFT_INVALID:
    case ARM_SFT_LSL:
      code = 0;
      break;
    case ARM_SFT_LSR:
      code = 1;
      break;
    case ARM_SFT_ASR:
      code = 2;
      break;
    case ARM_SFT_ROR:
    case ARM_SFT_RRX:
      code = 3;
      break;
    default:
      g_assert_not_reached ();
      break;
  }

  return code << 5;
}
