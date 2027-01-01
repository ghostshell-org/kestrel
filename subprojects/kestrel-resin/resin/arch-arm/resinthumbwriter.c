/*
 * Copyright (C) 2010-2026 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 * Copyright (C)      2019 Jon Wilson <jonwilson@zepler.net>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#include "resinthumbwriter-priv.h"

#include "resinarmreg.h"
#include "resinlibc.h"
#include "resinmemory.h"
#include "resinprocess.h"

typedef guint ResinThumbLabelRefType;
typedef struct _ResinThumbLabelRef ResinThumbLabelRef;
typedef struct _ResinThumbLiteralRef ResinThumbLiteralRef;
typedef guint ResinThumbMemoryOperation;

enum _ResinThumbLabelRefType
{
  RESIN_THUMB_B_T1,
  RESIN_THUMB_B_T2,
  RESIN_THUMB_B_T3,
  RESIN_THUMB_B_T4,
  RESIN_THUMB_BL_T1,
  RESIN_THUMB_CBZ_T1,
  RESIN_THUMB_CBNZ_T1,
};

struct _ResinThumbLabelRef
{
  gconstpointer id;
  ResinThumbLabelRefType type;
  guint16 * insn;
};

struct _ResinThumbLiteralRef
{
  guint32 val;
  ResinArmReferenceKind kind;
  guint16 * insn;
  ResinAddress pc;
  guint32 * slot;
};

enum _ResinThumbMemoryOperation
{
  RESIN_THUMB_MEMORY_LOAD,
  RESIN_THUMB_MEMORY_STORE
};

static void resin_thumb_writer_reset_refs (ResinThumbWriter * self);

static void resin_thumb_writer_put_argument_list_setup (ResinThumbWriter * self,
    guint n_args, const ResinArgument * args);
static void resin_thumb_writer_put_argument_list_setup_va (ResinThumbWriter * self,
    guint n_args, va_list args);
static void resin_thumb_writer_put_argument_list_teardown (ResinThumbWriter * self,
    guint n_args);
static void resin_thumb_writer_put_word (ResinThumbWriter * self, guint32 word,
    ResinArmReferenceKind kind);
static void resin_thumb_writer_put_branch_imm (ResinThumbWriter * self,
    ResinAddress target, gboolean link, gboolean thumb);
static gboolean resin_thumb_writer_put_push_or_pop_regs (ResinThumbWriter * self,
    guint16 narrow_template, guint16 wide_template, ResinArmMetaReg special_reg,
    guint n_regs, const arm_reg * regs);
static gboolean resin_thumb_writer_put_push_or_pop_regs_va (ResinThumbWriter * self,
    guint16 narrow_template, guint16 wide_template, ResinArmMetaReg special_reg,
    guint n_regs, arm_reg first_reg, va_list args);
static gboolean resin_thumb_writer_put_vector_push_or_pop_range (
    ResinThumbWriter * self, guint16 upper_template, arm_reg first_reg,
    arm_reg last_reg);
static void resin_thumb_writer_put_ldr_reg_literal (ResinThumbWriter * self,
    arm_reg reg, guint32 val, ResinArmReferenceKind kind);
static void resin_thumb_writer_put_load_reg_reg (ResinThumbWriter * self,
    guint16 narrow_template, guint16 wide_template, arm_reg dst_reg,
    arm_reg src_reg);
static gboolean resin_thumb_writer_put_transfer_reg_reg_offset (
    ResinThumbWriter * self, ResinThumbMemoryOperation operation, arm_reg left_reg,
    arm_reg right_reg, gsize right_offset);
static gboolean resin_thumb_writer_put_transfer_reg_reg_offset_in_arm (
    ResinThumbWriter * self, ResinThumbMemoryOperation operation,
    const ResinArmRegInfo * lr, const ResinArmRegInfo * rr, gsize right_offset);
static void resin_thumb_writer_put_without_flags (ResinThumbWriter * self,
    guint16 insn, guint32 arm_insn);
static void resin_thumb_writer_put_it_al (ResinThumbWriter * self);
static gboolean resin_thumb_writer_put_add_or_sub_wide_reg_reg_imm (
    ResinThumbWriter * self, guint16 upper_template, arm_reg dst_reg,
    arm_reg left_reg, guint16 right_value);
static void resin_thumb_writer_emit_instruction (ResinThumbWriter * self,
    guint16 insn);
static void resin_thumb_writer_put_arm_excursion (ResinThumbWriter * self,
    guint32 arm_insn);

static gboolean resin_thumb_writer_try_commit_label_refs (ResinThumbWriter * self);
static gboolean resin_thumb_writer_do_commit_label (ResinThumbLabelRef * r,
    const guint16 * target_insn);
static void resin_thumb_writer_maybe_commit_literals (ResinThumbWriter * self);
static gboolean resin_thumb_writer_has_unresolved_short_branches (
    ResinThumbWriter * self);
static void resin_thumb_writer_write_literals (ResinThumbWriter * self);
static guint32 * resin_thumb_writer_find_literal_slot (ResinThumbWriter * self,
    guint ref_index);
static void resin_thumb_writer_log_reference (ResinThumbWriter * self,
    ResinArmReferenceKind kind, ResinAddress pc, ResinAddress target);

static gboolean resin_instruction_is_t1_load (guint16 instruction);

ResinThumbWriter *
resin_thumb_writer_new (gpointer code_address)
{
  ResinThumbWriter * writer;

  writer = g_slice_new (ResinThumbWriter);

  resin_thumb_writer_init (writer, code_address);

  return writer;
}

ResinThumbWriter *
resin_thumb_writer_ref (ResinThumbWriter * writer)
{
  g_atomic_int_inc (&writer->ref_count);

  return writer;
}

void
resin_thumb_writer_unref (ResinThumbWriter * writer)
{
  if (g_atomic_int_dec_and_test (&writer->ref_count))
  {
    resin_thumb_writer_clear (writer);

    g_slice_free (ResinThumbWriter, writer);
  }
}

void
resin_thumb_writer_init (ResinThumbWriter * writer,
                       gpointer code_address)
{
  writer->ref_count = 1;
  writer->flush_on_destroy = TRUE;

  writer->target_os = resin_process_get_native_os ();
#ifdef HAVE_ARM
  writer->cpu_features = resin_query_cpu_features ();
#else
  writer->cpu_features = RESIN_CPU_THUMB2;
#endif

  writer->label_defs = NULL;
  writer->label_refs.data = NULL;
  writer->literal_refs.data = NULL;

  writer->reference_log = NULL;
  writer->call_addressing = RESIN_ARM_ADDRESSING_RELATIVE;

  resin_thumb_writer_reset (writer, code_address);
}

static gboolean
resin_thumb_writer_has_label_defs (ResinThumbWriter * self)
{
  return self->label_defs != NULL;
}

static gboolean
resin_thumb_writer_has_label_refs (ResinThumbWriter * self)
{
  return self->label_refs.data != NULL;
}

static gboolean
resin_thumb_writer_has_literal_refs (ResinThumbWriter * self)
{
  return self->literal_refs.data != NULL;
}

void
resin_thumb_writer_clear (ResinThumbWriter * writer)
{
  if (writer->flush_on_destroy)
    resin_thumb_writer_flush (writer);

  if (resin_thumb_writer_has_label_defs (writer))
    resin_metal_hash_table_unref (writer->label_defs);

  if (resin_thumb_writer_has_label_refs (writer))
    resin_metal_array_free (&writer->label_refs);

  if (resin_thumb_writer_has_literal_refs (writer))
    resin_metal_array_free (&writer->literal_refs);
}

void
resin_thumb_writer_reset (ResinThumbWriter * writer,
                        gpointer code_address)
{
  writer->base = code_address;
  writer->code = code_address;
  writer->pc = RESIN_ADDRESS (code_address);

  if (resin_thumb_writer_has_label_defs (writer))
    resin_metal_hash_table_remove_all (writer->label_defs);

  resin_thumb_writer_reset_refs (writer);
}

static void
resin_thumb_writer_reset_refs (ResinThumbWriter * self)
{
  if (resin_thumb_writer_has_label_refs (self))
    resin_metal_array_remove_all (&self->label_refs);

  if (resin_thumb_writer_has_literal_refs (self))
    resin_metal_array_remove_all (&self->literal_refs);

  self->earliest_literal_insn = NULL;
}

void
resin_thumb_writer_set_target_os (ResinThumbWriter * self,
                                ResinOS os)
{
  self->target_os = os;
}

gpointer
resin_thumb_writer_cur (ResinThumbWriter * self)
{
  return self->code;
}

guint
resin_thumb_writer_offset (ResinThumbWriter * self)
{
  return (guint) (self->code - self->base) * sizeof (guint16);
}

void
resin_thumb_writer_skip (ResinThumbWriter * self,
                       guint n_bytes)
{
  self->code = (guint16 *) (((guint8 *) self->code) + n_bytes);
  self->pc += n_bytes;
}

gboolean
resin_thumb_writer_flush (ResinThumbWriter * self)
{
  if (!resin_thumb_writer_try_commit_label_refs (self))
    goto error;

  resin_thumb_writer_write_literals (self);

  return TRUE;

error:
  {
    resin_thumb_writer_reset_refs (self);

    return FALSE;
  }
}

void
_resin_thumb_writer_log_pending_literals (ResinThumbWriter * self,
                                        ResinMetalArray * log)
{
  guint i;

  if (!resin_thumb_writer_has_literal_refs (self))
    return;

  for (i = 0; i != self->literal_refs.length; i++)
  {
    const ResinThumbLiteralRef * r =
        resin_metal_array_element_at (&self->literal_refs, i);
    ResinArmReference * reference;

    reference = resin_metal_array_append (log);
    reference->kind = r->kind;
    reference->pc = r->pc - 4;
    reference->target = r->val;
  }
}

void
_resin_thumb_writer_put_address (ResinThumbWriter * self,
                               ResinAddress address)
{
  resin_thumb_writer_put_word (self, address,
      RESIN_ARM_REFERENCE_ADDRESS_LITERAL);
}

void
resin_thumb_writer_commit_literals (ResinThumbWriter * self)
{
  guint16 * branch;

  if (self->earliest_literal_insn == NULL)
    return;

  self->earliest_literal_insn = NULL;

  branch = self->code;
  resin_thumb_writer_put_instruction (self, 0xe000);
  resin_thumb_writer_write_literals (self);
  *branch = GUINT16_TO_LE (0xe000 | (self->code - branch - 2));
}

gboolean
resin_thumb_writer_put_label (ResinThumbWriter * self,
                            gconstpointer id)
{
  if (!resin_thumb_writer_has_label_defs (self))
    self->label_defs = resin_metal_hash_table_new (NULL, NULL);

  if (resin_metal_hash_table_lookup (self->label_defs, id) != NULL)
    return FALSE;

  resin_metal_hash_table_insert (self->label_defs, (gpointer) id, self->code);

  return TRUE;
}

gboolean
resin_thumb_writer_commit_label (ResinThumbWriter * self,
                               gconstpointer id)
{
  guint num_refs, ref_index;

  if (!resin_thumb_writer_has_label_refs (self))
    return FALSE;

  if (!resin_thumb_writer_has_label_defs (self))
    return FALSE;

  num_refs = self->label_refs.length;

  for (ref_index = 0; ref_index != num_refs; ref_index++)
  {
    ResinThumbLabelRef * r;
    const guint16 * target_insn;

    r = resin_metal_array_element_at (&self->label_refs, ref_index);
    if (r->id != id)
      continue;

    target_insn = resin_metal_hash_table_lookup (self->label_defs, r->id);
    if (target_insn == NULL)
      return FALSE;

    if (!resin_thumb_writer_do_commit_label (r, target_insn))
      return FALSE;

    resin_metal_array_remove_at (&self->label_refs, ref_index);

    return TRUE;
  }

  return FALSE;
}

static void
resin_thumb_writer_add_label_reference_here (ResinThumbWriter * self,
                                           gconstpointer id,
                                           ResinThumbLabelRefType type)
{
  ResinThumbLabelRef * r;

  if (!resin_thumb_writer_has_label_refs (self))
    resin_metal_array_init (&self->label_refs, sizeof (ResinThumbLabelRef));

  r = resin_metal_array_append (&self->label_refs);
  r->id = id;
  r->type = type;
  r->insn = self->code;
}

static void
resin_thumb_writer_add_literal_reference_here (ResinThumbWriter * self,
                                             guint32 val,
                                             ResinArmReferenceKind kind)
{
  ResinThumbLiteralRef * r;

  if (!resin_thumb_writer_has_literal_refs (self))
    resin_metal_array_init (&self->literal_refs, sizeof (ResinThumbLiteralRef));

  r = resin_metal_array_append (&self->literal_refs);
  r->val = val;
  r->kind = kind;
  r->insn = self->code;
  r->pc = self->pc + 4;

  if (self->earliest_literal_insn == NULL)
    self->earliest_literal_insn = r->insn;
}

void
resin_thumb_writer_put_call_address_with_arguments (ResinThumbWriter * self,
                                                  ResinAddress func,
                                                  guint n_args,
                                                  ...)
{
  va_list args;

  va_start (args, n_args);
  resin_thumb_writer_put_argument_list_setup_va (self, n_args, args);
  va_end (args);

  resin_thumb_writer_put_ldr_reg_address (self, ARM_REG_LR, func);
  resin_thumb_writer_put_blx_reg (self, ARM_REG_LR);

  resin_thumb_writer_put_argument_list_teardown (self, n_args);
}

void
resin_thumb_writer_put_call_address_with_arguments_array (
    ResinThumbWriter * self,
    ResinAddress func,
    guint n_args,
    const ResinArgument * args)
{
  resin_thumb_writer_put_argument_list_setup (self, n_args, args);

  resin_thumb_writer_put_ldr_reg_address (self, ARM_REG_LR, func);
  resin_thumb_writer_put_blx_reg (self, ARM_REG_LR);

  resin_thumb_writer_put_argument_list_teardown (self, n_args);
}

void
resin_thumb_writer_put_call_reg_with_arguments (ResinThumbWriter * self,
                                              arm_reg reg,
                                              guint n_args,
                                              ...)
{
  va_list args;

  va_start (args, n_args);
  resin_thumb_writer_put_argument_list_setup_va (self, n_args, args);
  va_end (args);

  resin_thumb_writer_put_blx_reg (self, reg);

  resin_thumb_writer_put_argument_list_teardown (self, n_args);
}

void
resin_thumb_writer_put_call_reg_with_arguments_array (ResinThumbWriter * self,
                                                    arm_reg reg,
                                                    guint n_args,
                                                    const ResinArgument * args)
{
  resin_thumb_writer_put_argument_list_setup (self, n_args, args);

  resin_thumb_writer_put_blx_reg (self, reg);

  resin_thumb_writer_put_argument_list_teardown (self, n_args);
}

static void
resin_thumb_writer_put_argument_list_setup (ResinThumbWriter * self,
                                          guint n_args,
                                          const ResinArgument * args)
{
  guint n_stack_args;
  gint arg_index;

  n_stack_args = MAX ((gint) n_args - 4, 0);
  if (n_stack_args % 2 != 0)
    resin_thumb_writer_put_sub_reg_imm (self, ARM_REG_SP, 4);

  for (arg_index = (gint) n_args - 1; arg_index >= 0; arg_index--)
  {
    const ResinArgument * arg = &args[arg_index];
    arm_reg r = ARM_REG_R0 + arg_index;

    if (arg_index < 4)
    {
      if (arg->type == RESIN_ARG_ADDRESS)
      {
        resin_thumb_writer_put_ldr_reg_address (self, r, arg->value.address);
      }
      else
      {
        if (arg->value.reg != r)
          resin_thumb_writer_put_mov_reg_reg (self, r, arg->value.reg);
      }
    }
    else
    {
      if (arg->type == RESIN_ARG_ADDRESS)
      {
        resin_thumb_writer_put_ldr_reg_address (self, ARM_REG_R0,
            arg->value.address);
        resin_thumb_writer_put_push_regs (self, 1, ARM_REG_R0);
      }
      else
      {
        resin_thumb_writer_put_push_regs (self, 1, arg->value.reg);
      }
    }
  }
}

static void
resin_thumb_writer_put_argument_list_setup_va (ResinThumbWriter * self,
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

  resin_thumb_writer_put_argument_list_setup (self, n_args, arg_values);
}

static void
resin_thumb_writer_put_argument_list_teardown (ResinThumbWriter * self,
                                             guint n_args)
{
  guint n_stack_args, n_stack_slots;

  n_stack_args = MAX ((gint) n_args - 4, 0);
  if (n_stack_args == 0)
    return;

  n_stack_slots = n_stack_args;
  if (n_stack_slots % 2 != 0)
    n_stack_slots++;

  resin_thumb_writer_put_add_reg_imm (self, ARM_REG_SP, n_stack_slots * 4);
}

void
resin_thumb_writer_put_branch_address (ResinThumbWriter * self,
                                     ResinAddress address)
{
  gint64 distance = (gint64) (address & ~((ResinAddress) 1)) -
      (gint64) (self->pc + 4);

  gboolean relative = self->call_addressing == RESIN_ARM_ADDRESSING_RELATIVE;

  if ((self->cpu_features & RESIN_CPU_THUMB2) != 0)
  {
    if (relative && resin_thumb_writer_can_branch_directly_between (self,
        self->pc, address))
    {
      resin_thumb_writer_put_b_imm (self, address);
    }
    else
    {
      resin_thumb_writer_put_ldr_reg_address (self, ARM_REG_PC, address | 1);
    }
  }
  else if (relative && RESIN_IS_WITHIN_INT11_RANGE (distance / 2))
  {
    resin_thumb_writer_put_instruction (self,
        0xe000 | ((distance / 2) & RESIN_INT11_MASK));
  }
  else
  {
    resin_thumb_writer_put_arm_veneer_entry (self);
    resin_thumb_writer_put_arm_instruction (self,
        0xe51ff004); /* ldr pc, [pc, #-4] */
    resin_thumb_writer_put_word (self, address | 1,
        RESIN_ARM_REFERENCE_ADDRESS_LITERAL);
    resin_thumb_writer_maybe_commit_literals (self);
  }
}

void
resin_thumb_writer_put_branch_link_address (ResinThumbWriter * self,
                                          ResinAddress address)
{
  gboolean thumb_target = (address & 1) != 0;
  gint64 distance = (gint64) (address & ~((ResinAddress) 1)) -
      (gint64) (self->pc + 4);
  gboolean has_thumb2 = (self->cpu_features & RESIN_CPU_THUMB2) != 0;

  if (self->call_addressing == RESIN_ARM_ADDRESSING_RELATIVE &&
      (has_thumb2 ? RESIN_IS_WITHIN_INT24_RANGE (distance)
      : RESIN_IS_WITHIN_INT21_RANGE (distance / 2)))
  {
    if (thumb_target)
    {
      resin_thumb_writer_put_bl_imm (self, address);
    }
    else
    {
      resin_thumb_writer_put_blx_imm (self, address);
    }
  }
  else if (has_thumb2)
  {
    resin_thumb_writer_put_ldr_reg_address (self, ARM_REG_LR, self->pc + 9);
    resin_thumb_writer_put_ldr_reg_address (self, ARM_REG_PC, address);
  }
  else
  {
    resin_thumb_writer_put_arm_veneer_entry (self);
    resin_thumb_writer_put_arm_instruction (self,
        0xe59fe000); /* ldr lr, [pc] */
    resin_thumb_writer_put_arm_instruction (self,
        0xe59ff000); /* ldr pc, [pc] */
    resin_thumb_writer_put_word (self, self->pc + 8 + 1,
        RESIN_ARM_REFERENCE_ADDRESS_LITERAL);
    resin_thumb_writer_put_word (self, address,
        RESIN_ARM_REFERENCE_ADDRESS_LITERAL);
    resin_thumb_writer_maybe_commit_literals (self);
  }
}

static void
resin_thumb_writer_put_word (ResinThumbWriter * self,
                           guint32 word,
                           ResinArmReferenceKind kind)
{
  resin_thumb_writer_log_reference (self, kind, self->pc, word);

  resin_memcpy (self->code, &word, sizeof (word));
  self->code += sizeof (word) / sizeof (guint16);
  self->pc += sizeof (word);
}

gboolean
resin_thumb_writer_can_branch_directly_between (ResinThumbWriter * self,
                                              ResinAddress from,
                                              ResinAddress to)
{
  gint64 distance = (gint64) to - (gint64) from;

  return RESIN_IS_WITHIN_INT24_RANGE (distance);
}

void
resin_thumb_writer_put_b_imm (ResinThumbWriter * self,
                            ResinAddress target)
{
  resin_thumb_writer_put_branch_imm (self, target, FALSE, TRUE);
}

void
resin_thumb_writer_put_b_label (ResinThumbWriter * self,
                              gconstpointer label_id)
{
  resin_thumb_writer_add_label_reference_here (self, label_id, RESIN_THUMB_B_T2);
  resin_thumb_writer_put_instruction (self, 0xe000);
}

void
resin_thumb_writer_put_b_label_wide (ResinThumbWriter * self,
                                   gconstpointer label_id)
{
  resin_thumb_writer_add_label_reference_here (self, label_id, RESIN_THUMB_B_T4);
  resin_thumb_writer_put_branch_imm (self, 0, FALSE, TRUE);
}

void
resin_thumb_writer_put_bx_reg (ResinThumbWriter * self,
                             arm_reg reg)
{
  ResinArmRegInfo ri;

  resin_arm_reg_describe (reg, &ri);

  resin_thumb_writer_put_instruction (self, 0x4700 | (ri.index << 3));
}

void
resin_thumb_writer_put_bl_imm (ResinThumbWriter * self,
                             ResinAddress target)
{
  resin_thumb_writer_put_branch_imm (self, target, TRUE, TRUE);
}

void
resin_thumb_writer_put_bl_label (ResinThumbWriter * self,
                               gconstpointer label_id)
{
  resin_thumb_writer_add_label_reference_here (self, label_id, RESIN_THUMB_BL_T1);
  resin_thumb_writer_put_branch_imm (self, 0, TRUE, TRUE);
}

void
resin_thumb_writer_put_blx_imm (ResinThumbWriter * self,
                              ResinAddress target)
{
  resin_thumb_writer_put_branch_imm (self, target, TRUE, FALSE);
}

void
resin_thumb_writer_put_blx_reg (ResinThumbWriter * self,
                              arm_reg reg)
{
  ResinArmRegInfo ri;

  resin_arm_reg_describe (reg, &ri);

  resin_thumb_writer_put_instruction (self, 0x4780 | (ri.index << 3));
}

static void
resin_thumb_writer_put_branch_imm (ResinThumbWriter * self,
                                 ResinAddress target,
                                 gboolean link,
                                 gboolean thumb)
{
  guint16 s, j1, j2, imm10, imm11;

  if (target != 0)
  {
    union
    {
      gint32 i;
      guint32 u;
    } distance;
    ResinAddress base;
    guint16 i1, i2;

    base = self->pc + 4;
    if (!thumb)
      base &= ~((ResinAddress) 3);

    distance.i = ((gint32) (target & ~((ResinAddress) 1)) - (gint32) base) / 2;

    s =  (distance.u >> 23) & 1;
    i1 = (distance.u >> 22) & 1;
    i2 = (distance.u >> 21) & 1;
    j1 = (i1 ^ 1) ^ s;
    j2 = (i2 ^ 1) ^ s;

    imm10 = (distance.u >> 11) & RESIN_INT10_MASK;
    imm11 =  distance.u        & RESIN_INT11_MASK;

    resin_thumb_writer_log_reference (self, RESIN_ARM_REFERENCE_PC_RELATIVE,
        self->pc, thumb ? (target | 1) : (target & ~((ResinAddress) 3)));
  }
  else
  {
    s = 0;
    j1 = 0;
    j2 = 0;
    imm10 = 0;
    imm11 = 0;
  }

  resin_thumb_writer_put_instruction_wide (self,
      0xf000 | (s << 10) | imm10,
      0x8000 | (link << 14) | (j1 << 13) | (thumb << 12) | (j2 << 11) | imm11);
}

void
resin_thumb_writer_put_cmp_reg_imm (ResinThumbWriter * self,
                                  arm_reg reg,
                                  guint8 imm_value)
{
  ResinArmRegInfo ri;

  resin_arm_reg_describe (reg, &ri);

  resin_thumb_writer_put_instruction (self, 0x2800 | (ri.index << 8) | imm_value);
}

void
resin_thumb_writer_put_beq_label (ResinThumbWriter * self,
                                gconstpointer label_id)
{
  resin_thumb_writer_put_b_cond_label (self, ARM_CC_EQ, label_id);
}

void
resin_thumb_writer_put_bne_label (ResinThumbWriter * self,
                                gconstpointer label_id)
{
  resin_thumb_writer_put_b_cond_label (self, ARM_CC_NE, label_id);
}

void
resin_thumb_writer_put_b_cond_label (ResinThumbWriter * self,
                                   arm_cc cc,
                                   gconstpointer label_id)
{
  resin_thumb_writer_add_label_reference_here (self, label_id, RESIN_THUMB_B_T1);
  resin_thumb_writer_put_instruction (self, 0xd000 | ((cc - 1) << 8));
}

void
resin_thumb_writer_put_b_cond_label_wide (ResinThumbWriter * self,
                                        arm_cc cc,
                                        gconstpointer label_id)
{
  resin_thumb_writer_add_label_reference_here (self, label_id, RESIN_THUMB_B_T3);
  resin_thumb_writer_put_instruction_wide (self,
      0xf000 | ((cc - 1) << 6),
      0x8000);
}

void
resin_thumb_writer_put_cbz_reg_label (ResinThumbWriter * self,
                                    arm_reg reg,
                                    gconstpointer label_id)
{
  ResinArmRegInfo ri;

  resin_arm_reg_describe (reg, &ri);

  resin_thumb_writer_add_label_reference_here (self, label_id, RESIN_THUMB_CBZ_T1);
  resin_thumb_writer_put_instruction (self, 0xb100 | ri.index);
}

void
resin_thumb_writer_put_cbnz_reg_label (ResinThumbWriter * self,
                                     arm_reg reg,
                                     gconstpointer label_id)
{
  ResinArmRegInfo ri;

  resin_arm_reg_describe (reg, &ri);

  resin_thumb_writer_add_label_reference_here (self, label_id, RESIN_THUMB_CBNZ_T1);
  resin_thumb_writer_put_instruction (self, 0xb900 | ri.index);
}

gboolean
resin_thumb_writer_put_push_regs (ResinThumbWriter * self,
                                guint n_regs,
                                arm_reg first_reg,
                                ...)
{
  gboolean success;
  va_list args;

  va_start (args, first_reg);
  success = resin_thumb_writer_put_push_or_pop_regs_va (self, 0xb400, 0xe92d,
      RESIN_ARM_MREG_LR, n_regs, first_reg, args);
  va_end (args);

  return success;
}

gboolean
resin_thumb_writer_put_push_regs_array (ResinThumbWriter * self,
                                      guint n_regs,
                                      const arm_reg * regs)
{
  return resin_thumb_writer_put_push_or_pop_regs (self, 0xb400, 0xe92d,
      RESIN_ARM_MREG_LR, n_regs, regs);
}

gboolean
resin_thumb_writer_put_pop_regs (ResinThumbWriter * self,
                               guint n_regs,
                               arm_reg first_reg,
                               ...)
{
  gboolean success;
  va_list args;

  va_start (args, first_reg);
  success = resin_thumb_writer_put_push_or_pop_regs_va (self, 0xbc00, 0xe8bd,
      RESIN_ARM_MREG_PC, n_regs, first_reg, args);
  va_end (args);

  return success;
}

gboolean
resin_thumb_writer_put_pop_regs_array (ResinThumbWriter * self,
                                     guint n_regs,
                                     const arm_reg * regs)
{
  return resin_thumb_writer_put_push_or_pop_regs (self, 0xbc00, 0xe8bd,
      RESIN_ARM_MREG_PC, n_regs, regs);
}

static gboolean
resin_thumb_writer_put_push_or_pop_regs (ResinThumbWriter * self,
                                       guint16 narrow_template,
                                       guint16 wide_template,
                                       ResinArmMetaReg special_reg,
                                       guint n_regs,
                                       const arm_reg * regs)
{
  ResinArmRegInfo * items;
  gboolean need_wide_instruction;
  guint reg_index;

  if (n_regs == 0)
    return FALSE;

  items = g_newa (ResinArmRegInfo, n_regs);
  need_wide_instruction = FALSE;
  for (reg_index = 0; reg_index != n_regs; reg_index++)
  {
    ResinArmRegInfo * ri = &items[reg_index];
    gboolean is_low_reg;

    resin_arm_reg_describe (regs[reg_index], ri);

    is_low_reg = (ri->meta >= RESIN_ARM_MREG_R0 && ri->meta <= RESIN_ARM_MREG_R7);
    if (!is_low_reg && ri->meta != special_reg)
      need_wide_instruction = TRUE;
  }

  if (need_wide_instruction)
  {
    guint16 mask = 0;

    for (reg_index = 0; reg_index != n_regs; reg_index++)
    {
      const ResinArmRegInfo * ri = &items[reg_index];

      mask |= (1 << ri->index);
    }

    resin_thumb_writer_put_instruction_wide (self, wide_template, mask);
  }
  else
  {
    guint16 insn = narrow_template;

    for (reg_index = 0; reg_index != n_regs; reg_index++)
    {
      const ResinArmRegInfo * ri = &items[reg_index];

      if (ri->meta == special_reg)
        insn |= 0x0100;
      else
        insn |= (1 << ri->index);
    }

    resin_thumb_writer_put_instruction (self, insn);
  }

  return TRUE;
}

static gboolean
resin_thumb_writer_put_push_or_pop_regs_va (ResinThumbWriter * self,
                                          guint16 narrow_template,
                                          guint16 wide_template,
                                          ResinArmMetaReg special_reg,
                                          guint n_regs,
                                          arm_reg first_reg,
                                          va_list args)
{
  arm_reg * regs;
  guint reg_index;

  g_assert (n_regs != 0);

  regs = g_newa (arm_reg, n_regs);

  for (reg_index = 0; reg_index != n_regs; reg_index++)
  {
    regs[reg_index] = (reg_index == 0) ? first_reg : va_arg (args, arm_reg);
  }

  return resin_thumb_writer_put_push_or_pop_regs (self, narrow_template,
      wide_template, special_reg, n_regs, regs);
}

gboolean
resin_thumb_writer_put_vpush_range (ResinThumbWriter * self,
                                  arm_reg first_reg,
                                  arm_reg last_reg)
{
  return resin_thumb_writer_put_vector_push_or_pop_range (self, 0xed2d, first_reg,
      last_reg);
}

gboolean
resin_thumb_writer_put_vpop_range (ResinThumbWriter * self,
                                 arm_reg first_reg,
                                 arm_reg last_reg)
{
  return resin_thumb_writer_put_vector_push_or_pop_range (self, 0xecbd, first_reg,
      last_reg);
}

static gboolean
resin_thumb_writer_put_vector_push_or_pop_range (ResinThumbWriter * self,
                                               guint16 upper_template,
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

  resin_thumb_writer_put_instruction_wide (self,
      upper_template | ((rf.index >> 4) << 6) |
      ((rf.index & RESIN_INT4_MASK) << 12),
      0x0a00 | ((rf.width == 64) << 8) | imm8);

  return TRUE;
}

gboolean
resin_thumb_writer_put_ldr_reg_address (ResinThumbWriter * self,
                                      arm_reg reg,
                                      ResinAddress address)
{
  resin_thumb_writer_put_ldr_reg_literal (self, reg, (guint32) address,
      RESIN_ARM_REFERENCE_ADDRESS_LITERAL);

  return TRUE;
}

gboolean
resin_thumb_writer_put_ldr_reg_u32 (ResinThumbWriter * self,
                                  arm_reg reg,
                                  guint32 val)
{
  resin_thumb_writer_put_ldr_reg_literal (self, reg, val,
      RESIN_ARM_REFERENCE_INTEGER_LITERAL);

  return TRUE;
}

static void
resin_thumb_writer_put_ldr_reg_literal (ResinThumbWriter * self,
                                      arm_reg reg,
                                      guint32 val,
                                      ResinArmReferenceKind kind)
{
  ResinArmRegInfo ri;

  resin_arm_reg_describe (reg, &ri);

  if (ri.meta <= RESIN_ARM_MREG_R7)
  {
    resin_thumb_writer_add_literal_reference_here (self, val, kind);
    resin_thumb_writer_put_instruction (self, 0x4800 | (ri.index << 8));
  }
  else if ((self->cpu_features & RESIN_CPU_THUMB2) != 0)
  {
    gboolean add = TRUE;

    resin_thumb_writer_add_literal_reference_here (self, val, kind);
    resin_thumb_writer_put_instruction_wide (self,
        0xf85f | (add << 7),
        (ri.index << 12));
  }
  else if (ri.meta == RESIN_ARM_MREG_PC)
  {
    resin_thumb_writer_put_arm_veneer_entry (self);
    resin_thumb_writer_put_arm_instruction (self,
        0xe51ff004); /* ldr pc, [pc, #-4] */
    resin_thumb_writer_put_word (self, val, kind);
    resin_thumb_writer_maybe_commit_literals (self);
  }
  else
  {
    resin_thumb_writer_put_arm_veneer_entry (self);
    resin_thumb_writer_put_arm_instruction (self,
        0xe59f0000 | (ri.index << 12)); /* ldr reg, [pc] */
    resin_thumb_writer_put_arm_instruction (self,
        0xe59ff000); /* ldr pc, [pc] */
    resin_thumb_writer_put_word (self, val, kind);
    resin_thumb_writer_put_word (self, (self->pc + 4) | 1,
        RESIN_ARM_REFERENCE_ADDRESS_LITERAL);
    resin_thumb_writer_maybe_commit_literals (self);
  }
}

void
resin_thumb_writer_put_ldr_reg_reg (ResinThumbWriter * self,
                                  arm_reg dst_reg,
                                  arm_reg src_reg)
{
  resin_thumb_writer_put_ldr_reg_reg_offset (self, dst_reg, src_reg, 0);
}

gboolean
resin_thumb_writer_put_ldr_reg_reg_offset (ResinThumbWriter * self,
                                         arm_reg dst_reg,
                                         arm_reg src_reg,
                                         gsize src_offset)
{
  return resin_thumb_writer_put_transfer_reg_reg_offset (self,
      RESIN_THUMB_MEMORY_LOAD, dst_reg, src_reg, src_offset);
}

void
resin_thumb_writer_put_ldrb_reg_reg (ResinThumbWriter * self,
                                   arm_reg dst_reg,
                                   arm_reg src_reg)
{
  resin_thumb_writer_put_load_reg_reg (self, 0x7800, 0xf890, dst_reg, src_reg);
}

void
resin_thumb_writer_put_ldrh_reg_reg (ResinThumbWriter * self,
                                   arm_reg dst_reg,
                                   arm_reg src_reg)
{
  resin_thumb_writer_put_load_reg_reg (self, 0x8800, 0xf8b0, dst_reg, src_reg);
}

void
resin_thumb_writer_put_ldrsb_reg_reg (ResinThumbWriter * self,
                                    arm_reg dst_reg,
                                    arm_reg src_reg)
{
  resin_thumb_writer_put_load_reg_reg (self, 0, 0xf990, dst_reg, src_reg);
}

void
resin_thumb_writer_put_ldrsh_reg_reg (ResinThumbWriter * self,
                                    arm_reg dst_reg,
                                    arm_reg src_reg)
{
  resin_thumb_writer_put_load_reg_reg (self, 0, 0xf9b0, dst_reg, src_reg);
}

static void
resin_thumb_writer_put_load_reg_reg (ResinThumbWriter * self,
                                   guint16 narrow_template,
                                   guint16 wide_template,
                                   arm_reg dst_reg,
                                   arm_reg src_reg)
{
  ResinArmRegInfo dst, src;

  resin_arm_reg_describe (dst_reg, &dst);
  resin_arm_reg_describe (src_reg, &src);

  if (narrow_template != 0 && dst.meta <= RESIN_ARM_MREG_R7 &&
      src.meta <= RESIN_ARM_MREG_R7)
  {
    resin_thumb_writer_put_instruction (self, narrow_template |
        (src.index << 3) | dst.index);
  }
  else
  {
    resin_thumb_writer_put_instruction_wide (self, wide_template | src.index,
        dst.index << 12);
  }
}

void
resin_thumb_writer_put_ldrd_reg_reg_reg (ResinThumbWriter * self,
                                       arm_reg dst_reg,
                                       arm_reg dst_reg2,
                                       arm_reg src_reg)
{
  ResinArmRegInfo dst, dst2, src;

  resin_arm_reg_describe (dst_reg, &dst);
  resin_arm_reg_describe (dst_reg2, &dst2);
  resin_arm_reg_describe (src_reg, &src);

  resin_thumb_writer_put_instruction_wide (self, 0xe9d0 | src.index,
      (dst.index << 12) | (dst2.index << 8));
}

gboolean
resin_thumb_writer_put_vldr_reg_reg_offset (ResinThumbWriter * self,
                                          arm_reg dst_reg,
                                          arm_reg src_reg,
                                          gssize src_offset)
{
  ResinArmRegInfo dst, src;
  guint16 u, d, vd, size;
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

  resin_thumb_writer_put_instruction_wide (self,
      0xed10 | (u << 7) | (d << 6) | src.index,
      0x0800 | (vd << 12) | (size << 8) | abs_src_offset);

  return TRUE;
}

void
resin_thumb_writer_put_ldmia_reg_mask (ResinThumbWriter * self,
                                     arm_reg reg,
                                     guint16 mask)
{
  ResinArmRegInfo ri;
  const guint16 valid_short_reg_mask = 0x80ff;

  resin_arm_reg_describe (reg, &ri);

  if (reg == ARM_REG_SP && (mask & ~valid_short_reg_mask) == 0)
  {
    const gboolean includes_pc = (mask & 0x8000) != 0;

    resin_thumb_writer_put_instruction (self, 0xbc00 | (includes_pc << 8) |
        (mask & RESIN_INT8_MASK));
  }
  else
  {
    resin_thumb_writer_put_instruction_wide (self, 0xe8b0 | ri.index, mask);
  }
}

void
resin_thumb_writer_put_str_reg_reg (ResinThumbWriter * self,
                                  arm_reg src_reg,
                                  arm_reg dst_reg)
{
  resin_thumb_writer_put_str_reg_reg_offset (self, src_reg, dst_reg, 0);
}

gboolean
resin_thumb_writer_put_str_reg_reg_offset (ResinThumbWriter * self,
                                         arm_reg src_reg,
                                         arm_reg dst_reg,
                                         gsize dst_offset)
{
  return resin_thumb_writer_put_transfer_reg_reg_offset (self,
      RESIN_THUMB_MEMORY_STORE, src_reg, dst_reg, dst_offset);
}

static gboolean
resin_thumb_writer_put_transfer_reg_reg_offset (ResinThumbWriter * self,
                                              ResinThumbMemoryOperation operation,
                                              arm_reg left_reg,
                                              arm_reg right_reg,
                                              gsize right_offset)
{
  ResinArmRegInfo lr, rr;

  resin_arm_reg_describe (left_reg, &lr);
  resin_arm_reg_describe (right_reg, &rr);

  if (lr.meta <= RESIN_ARM_MREG_R7 &&
      (rr.meta <= RESIN_ARM_MREG_R7 || rr.meta == RESIN_ARM_MREG_SP) &&
      ((rr.meta == RESIN_ARM_MREG_SP && right_offset <= 1020) ||
       (rr.meta != RESIN_ARM_MREG_SP && right_offset <= 124)) &&
      (right_offset % 4) == 0)
  {
    guint16 insn;

    if (rr.meta == RESIN_ARM_MREG_SP)
      insn = 0x9000 | (lr.index << 8) | (right_offset / 4);
    else
      insn = 0x6000 | (right_offset / 4) << 6 | (rr.index << 3) | lr.index;

    if (operation == RESIN_THUMB_MEMORY_LOAD)
      insn |= 0x0800;

    resin_thumb_writer_put_instruction (self, insn);
  }
  else if ((self->cpu_features & RESIN_CPU_THUMB2) == 0)
  {
    return resin_thumb_writer_put_transfer_reg_reg_offset_in_arm (self,
        operation, &lr, &rr, right_offset);
  }
  else
  {
    if (right_offset > 4095)
      return FALSE;

    resin_thumb_writer_put_instruction_wide (self,
        0xf8c0 | ((operation == RESIN_THUMB_MEMORY_LOAD) ? 0x0010 : 0x0000) |
            rr.index,
        (lr.index << 12) | right_offset);
  }

  return TRUE;
}

static gboolean
resin_thumb_writer_put_transfer_reg_reg_offset_in_arm (
    ResinThumbWriter * self,
    ResinThumbMemoryOperation operation,
    const ResinArmRegInfo * lr,
    const ResinArmRegInfo * rr,
    gsize right_offset)
{
  guint32 arm_insn;

  if (right_offset > 4095)
    return FALSE;

  if (operation == RESIN_THUMB_MEMORY_LOAD && lr->meta <= RESIN_ARM_MREG_R7 &&
      rr->meta > RESIN_ARM_MREG_R7 && rr->meta != RESIN_ARM_MREG_SP &&
      rr->meta != RESIN_ARM_MREG_PC)
  {
    if (right_offset <= 124 && (right_offset % 4) == 0)
    {
      resin_thumb_writer_put_instruction (self, 0x4640 |
          ((rr->index - RESIN_ARM_MREG_R8) << 3) | lr->index);
      resin_thumb_writer_put_instruction (self, 0x6800 |
          (right_offset / 4) << 6 | (lr->index << 3) | lr->index);
    }
    else
    {
      resin_thumb_writer_add_literal_reference_here (self, right_offset,
          RESIN_ARM_REFERENCE_INTEGER_LITERAL);
      resin_thumb_writer_put_instruction (self, 0x4800 | (lr->index << 8));
      resin_thumb_writer_put_instruction (self, 0x4440 |
          ((rr->index - RESIN_ARM_MREG_R8) << 3) | lr->index);
      resin_thumb_writer_put_instruction (self, 0x6800 |
          (lr->index << 3) | lr->index);
    }

    return TRUE;
  }

  arm_insn = ((operation == RESIN_THUMB_MEMORY_LOAD) ? 0xe5900000 : 0xe5800000) |
      (rr->index << 16) | (lr->index << 12) | right_offset;
  resin_thumb_writer_put_arm_excursion (self, arm_insn);

  return TRUE;
}

void
resin_thumb_writer_put_mov_reg_reg (ResinThumbWriter * self,
                                  arm_reg dst_reg,
                                  arm_reg src_reg)
{
  ResinArmRegInfo dst, src;
  guint16 insn;

  resin_arm_reg_describe (dst_reg, &dst);
  resin_arm_reg_describe (src_reg, &src);

  if (dst.meta <= RESIN_ARM_MREG_R7 && src.meta <= RESIN_ARM_MREG_R7)
  {
    /* Here we emit “ADDS Rd, Rm, #0” so need to suppress flags */
    resin_thumb_writer_put_without_flags (self,
        0x1c00 | (src.index << 3) | dst.index,
        0xe1a00000 | (dst.index << 12) | src.index);
    return;
  }
  else
  {
    guint16 dst_is_high;
    guint dst_index;

    if (dst.meta > RESIN_ARM_MREG_R7)
    {
      dst_is_high = 1;
      dst_index = dst.index - RESIN_ARM_MREG_R8;
    }
    else
    {
      dst_is_high = 0;
      dst_index = dst.index;
    }

    insn = 0x4600 | (dst_is_high << 7) | (src.index << 3) | dst_index;
  }

  resin_thumb_writer_put_instruction (self, insn);
}

void
resin_thumb_writer_put_mov_reg_u8 (ResinThumbWriter * self,
                                 arm_reg dst_reg,
                                 guint8 imm_value)
{
  ResinArmRegInfo dst;

  resin_arm_reg_describe (dst_reg, &dst);

  resin_thumb_writer_put_without_flags (self,
      0x2000 | (dst.index << 8) | imm_value,
      0xe3a00000 | (dst.index << 12) | imm_value);
}

void
resin_thumb_writer_put_mov_reg_cpsr (ResinThumbWriter * self,
                                   arm_reg reg)
{
  ResinArmRegInfo ri;

  resin_arm_reg_describe (reg, &ri);

  resin_thumb_writer_put_instruction_wide (self, 0xf3ef, 0x8000 | ri.index << 8);
}

void
resin_thumb_writer_put_mov_cpsr_reg (ResinThumbWriter * self,
                                   arm_reg reg)
{
  ResinArmRegInfo ri;

  resin_arm_reg_describe (reg, &ri);

  resin_thumb_writer_put_instruction_wide (self, 0xf380 | ri.index, 0x8d00);
}

gboolean
resin_thumb_writer_put_mrc (ResinThumbWriter * self,
                          guint8 coproc,
                          guint8 opc1,
                          arm_reg dst_reg,
                          guint8 crn,
                          guint8 crm,
                          guint8 opc2)
{
  ResinArmRegInfo dst;

  resin_arm_reg_describe (dst_reg, &dst);

  if (dst.meta == RESIN_ARM_MREG_SP || dst.meta == RESIN_ARM_MREG_PC)
    return FALSE;

  resin_thumb_writer_put_instruction_wide (self,
      0xee10 | ((opc1 & 7) << 5) | (crn & 15),
      (dst.index << 12) | ((coproc & 15) << 8) | ((opc2 & 7) << 5) | 0x10 |
          (crm & 15));

  return TRUE;
}

void
resin_thumb_writer_put_rev_reg_reg (ResinThumbWriter * self,
                                  arm_reg dst_reg,
                                  arm_reg src_reg)
{
  ResinArmRegInfo dst, src;

  resin_arm_reg_describe (dst_reg, &dst);
  resin_arm_reg_describe (src_reg, &src);

  if (dst.meta <= RESIN_ARM_MREG_R7 && src.meta <= RESIN_ARM_MREG_R7)
  {
    resin_thumb_writer_put_instruction (self,
        0xba00 | (src.index << 3) | dst.index);
  }
  else
  {
    resin_thumb_writer_put_instruction_wide (self, 0xfa90 | src.index,
        0xf080 | (dst.index << 8) | src.index);
  }
}

gboolean
resin_thumb_writer_put_add_reg_imm (ResinThumbWriter * self,
                                  arm_reg dst_reg,
                                  gssize imm_value)
{
  ResinArmRegInfo dst;
  guint16 sign_mask, insn;

  resin_arm_reg_describe (dst_reg, &dst);

  if (dst_reg != ARM_REG_SP && (dst_reg < ARM_REG_R0 || dst_reg > ARM_REG_R7))
    return FALSE;

  sign_mask = 0x0000;
  if (dst.meta == RESIN_ARM_MREG_SP)
  {
    if (imm_value % 4 != 0)
      return FALSE;

    if (imm_value < 0)
      sign_mask = 0x0080;

    insn = 0xb000 | sign_mask | ABS (imm_value / 4);
  }
  else
  {
    if (imm_value < 0)
      sign_mask = 0x0800;

    resin_thumb_writer_put_without_flags (self,
        0x3000 | sign_mask | (dst.index << 8) | ABS (imm_value),
        ((imm_value < 0) ? 0xe2400000 : 0xe2800000) | (dst.index << 16) |
            (dst.index << 12) | ABS (imm_value));
    return TRUE;
  }

  resin_thumb_writer_put_instruction (self, insn);

  return TRUE;
}

void
resin_thumb_writer_put_add_reg_reg (ResinThumbWriter * self,
                                  arm_reg dst_reg,
                                  arm_reg src_reg)
{
  resin_thumb_writer_put_add_reg_reg_reg (self, dst_reg, dst_reg, src_reg);
}

void
resin_thumb_writer_put_add_reg_reg_reg (ResinThumbWriter * self,
                                      arm_reg dst_reg,
                                      arm_reg left_reg,
                                      arm_reg right_reg)
{
  ResinArmRegInfo dst, left, right;
  guint16 insn;

  resin_arm_reg_describe (dst_reg, &dst);
  resin_arm_reg_describe (left_reg, &left);
  resin_arm_reg_describe (right_reg, &right);

  if (left.meta == dst.meta)
  {
    insn = 0x4400;

    if (dst.meta <= RESIN_ARM_MREG_R7)
      insn |= dst.index;
    else
      insn |= 0x0080 | (dst.index - RESIN_ARM_MREG_R8);
    insn |= (right.index << 3);
  }
  else
  {
    resin_thumb_writer_put_without_flags (self,
        0x1800 | (right.index << 6) | (left.index << 3) | dst.index,
        0xe0800000 | (left.index << 16) | (dst.index << 12) | right.index);
    return;
  }

  resin_thumb_writer_put_instruction (self, insn);
}

gboolean
resin_thumb_writer_put_add_reg_reg_imm (ResinThumbWriter * self,
                                      arm_reg dst_reg,
                                      arm_reg left_reg,
                                      gssize right_value)
{
  ResinArmRegInfo dst, left;
  guint16 insn;

  resin_arm_reg_describe (dst_reg, &dst);
  resin_arm_reg_describe (left_reg, &left);

  if (left.meta == dst.meta)
  {
    return resin_thumb_writer_put_add_reg_imm (self, dst_reg, right_value);
  }

  if (dst_reg < ARM_REG_R0 || dst_reg > ARM_REG_R7)
    return FALSE;

  if (left_reg != ARM_REG_SP && left_reg != ARM_REG_PC &&
      (left_reg < ARM_REG_R0 || left_reg > ARM_REG_R7))
  {
    return FALSE;
  }

  if (left.meta == RESIN_ARM_MREG_SP || left.meta == RESIN_ARM_MREG_PC)
  {
    guint16 base_mask;

    if (right_value < 0 || right_value % 4 != 0)
      return FALSE;

    if (left.meta == RESIN_ARM_MREG_SP)
      base_mask = 0x0800;
    else
      base_mask = 0x0000;

    /* ADR instruction doesn't modify flags */
    insn = 0xa000 | base_mask | (dst.index << 8) | (right_value / 4);
  }
  else
  {
    guint16 sign_mask = 0x0000;

    if (ABS (right_value) > 7)
      return FALSE;

    if (right_value < 0)
      sign_mask = 0x0200;

    resin_thumb_writer_put_without_flags (self,
        0x1c00 | sign_mask | (ABS (right_value) << 6) | (left.index << 3) |
            dst.index,
        ((right_value < 0) ? 0xe2400000 : 0xe2800000) | (left.index << 16) |
            (dst.index << 12) | ABS (right_value));
    return TRUE;
  }

  resin_thumb_writer_put_instruction (self, insn);

  return TRUE;
}

static void
resin_thumb_writer_put_without_flags (ResinThumbWriter * self,
                                    guint16 insn,
                                    guint32 arm_insn)
{
  if ((self->cpu_features & RESIN_CPU_THUMB2) == 0)
  {
    resin_thumb_writer_put_arm_excursion (self, arm_insn);
    return;
  }

  resin_thumb_writer_put_it_al (self);
  resin_thumb_writer_put_instruction (self, insn);
}

static void
resin_thumb_writer_put_it_al (ResinThumbWriter * self)
{
  *self->code++ = GUINT16_TO_LE (0xbfe8);
  self->pc += 2;
}

gboolean
resin_thumb_writer_put_addw_reg_reg_imm (ResinThumbWriter * self,
                                       arm_reg dst_reg,
                                       arm_reg left_reg,
                                       guint16 right_value)
{
  return resin_thumb_writer_put_add_or_sub_wide_reg_reg_imm (self, 0xf200,
      dst_reg, left_reg, right_value);
}

gboolean
resin_thumb_writer_put_sub_reg_imm (ResinThumbWriter * self,
                                  arm_reg dst_reg,
                                  gssize imm_value)
{
  return resin_thumb_writer_put_add_reg_imm (self, dst_reg, -imm_value);
}

void
resin_thumb_writer_put_sub_reg_reg (ResinThumbWriter * self,
                                  arm_reg dst_reg,
                                  arm_reg src_reg)
{
  resin_thumb_writer_put_sub_reg_reg_reg (self, dst_reg, dst_reg, src_reg);
}

void
resin_thumb_writer_put_sub_reg_reg_reg (ResinThumbWriter * self,
                                      arm_reg dst_reg,
                                      arm_reg left_reg,
                                      arm_reg right_reg)
{
  ResinArmRegInfo dst, left, right;

  resin_arm_reg_describe (dst_reg, &dst);
  resin_arm_reg_describe (left_reg, &left);
  resin_arm_reg_describe (right_reg, &right);

  resin_thumb_writer_put_without_flags (self,
      0x1a00 | (right.index << 6) | (left.index << 3) | dst.index,
      0xe0400000 | (left.index << 16) | (dst.index << 12) | right.index);
}

gboolean
resin_thumb_writer_put_sub_reg_reg_imm (ResinThumbWriter * self,
                                      arm_reg dst_reg,
                                      arm_reg left_reg,
                                      gssize right_value)
{
  return resin_thumb_writer_put_add_reg_reg_imm (self, dst_reg, left_reg,
      -right_value);
}

gboolean
resin_thumb_writer_put_subw_reg_reg_imm (ResinThumbWriter * self,
                                       arm_reg dst_reg,
                                       arm_reg left_reg,
                                       guint16 right_value)
{
  return resin_thumb_writer_put_add_or_sub_wide_reg_reg_imm (self, 0xf2a0,
      dst_reg, left_reg, right_value);
}

static gboolean
resin_thumb_writer_put_add_or_sub_wide_reg_reg_imm (ResinThumbWriter * self,
                                                  guint16 upper_template,
                                                  arm_reg dst_reg,
                                                  arm_reg left_reg,
                                                  guint16 right_value)
{
  ResinArmRegInfo dst, left;

  resin_arm_reg_describe (dst_reg, &dst);
  resin_arm_reg_describe (left_reg, &left);

  if (dst.meta == RESIN_ARM_MREG_PC || left.meta == RESIN_ARM_MREG_PC)
    return FALSE;

  if (dst.meta == RESIN_ARM_MREG_SP && left.meta != RESIN_ARM_MREG_SP)
    return FALSE;

  if (right_value > 4095)
    return FALSE;

  resin_thumb_writer_put_instruction_wide (self,
      upper_template | ((right_value >> 11) << 10) | left.index,
      (((right_value >> 8) & 7) << 12) | (dst.index << 8) |
          (right_value & 0xff));

  return TRUE;
}

gboolean
resin_thumb_writer_put_and_reg_reg_imm (ResinThumbWriter * self,
                                      arm_reg dst_reg,
                                      arm_reg left_reg,
                                      gssize right_value)
{
  ResinArmRegInfo dst, left;
  guint16 imm8, insn_high, insn_low;

  resin_arm_reg_describe (dst_reg, &dst);
  resin_arm_reg_describe (left_reg, &left);

  /*
   * Thumb does allow up to a 12bit immediate, but the encoded form for this is
   * complex and we don't yet need it for our use-cases.
   */
  if (!RESIN_IS_WITHIN_UINT8_RANGE (right_value))
    return FALSE;

  imm8 = right_value & 0xff;
  insn_high = 0xf000 | left.index;
  insn_low = (dst.index << 8) | imm8;

  resin_thumb_writer_put_instruction_wide (self, insn_high, insn_low);

  return TRUE;
}

gboolean
resin_thumb_writer_put_or_reg_reg_imm (ResinThumbWriter * self,
                                     arm_reg dst_reg,
                                     arm_reg left_reg,
                                     gssize right_value)
{
  ResinArmRegInfo dst, left;
  guint16 imm8, insn_high, insn_low;

  resin_arm_reg_describe (dst_reg, &dst);
  resin_arm_reg_describe (left_reg, &left);

  /*
   * Thumb does allow up to a 12bit immediate, but the encoded form for this is
   * complex and we don't yet need it for our use-cases.
   */
  if (!RESIN_IS_WITHIN_UINT8_RANGE (right_value))
    return FALSE;

  imm8 = right_value & 0xff;

  if ((self->cpu_features & RESIN_CPU_THUMB2) == 0)
  {
    resin_thumb_writer_put_arm_excursion (self, 0xe3800000 |
        (left.index << 16) | (dst.index << 12) | imm8);
    return TRUE;
  }

  insn_high = 0xf040 | left.index;
  insn_low = (dst.index << 8) | imm8;

  resin_thumb_writer_put_instruction_wide (self, insn_high, insn_low);

  return TRUE;
}

gboolean
resin_thumb_writer_put_lsl_reg_reg_imm (ResinThumbWriter * self,
                                      arm_reg dst_reg,
                                      arm_reg left_reg,
                                      guint8 right_value)
{
  ResinArmRegInfo dst, left;

  if ((self->cpu_features & RESIN_CPU_THUMB2) != 0)
  {
    resin_thumb_writer_put_it_al (self);

    return resin_thumb_writer_put_lsls_reg_reg_imm (self, dst_reg, left_reg,
        right_value);
  }

  if (right_value == 0 || right_value > 31)
    return FALSE;

  resin_arm_reg_describe (dst_reg, &dst);
  resin_arm_reg_describe (left_reg, &left);

  resin_thumb_writer_put_arm_excursion (self, 0xe1a00000 | (dst.index << 12) |
      (right_value << 7) | left.index);

  return TRUE;
}

gboolean
resin_thumb_writer_put_lsls_reg_reg_imm (ResinThumbWriter * self,
                                       arm_reg dst_reg,
                                       arm_reg left_reg,
                                       guint8 right_value)
{
  ResinArmRegInfo dst, left;

  if (right_value == 0 || right_value > 31)
    return FALSE;

  resin_arm_reg_describe (dst_reg, &dst);
  resin_arm_reg_describe (left_reg, &left);

  resin_thumb_writer_put_instruction (self, 0x0000 | (right_value << 6) |
      (left.index << 3) | dst.index);

  return TRUE;
}

gboolean
resin_thumb_writer_put_lsrs_reg_reg_imm (ResinThumbWriter * self,
                                       arm_reg dst_reg,
                                       arm_reg left_reg,
                                       guint8 right_value)
{
  ResinArmRegInfo dst, left;

  if (right_value == 0 || right_value > 31)
    return FALSE;

  resin_arm_reg_describe (dst_reg, &dst);
  resin_arm_reg_describe (left_reg, &left);

  resin_thumb_writer_put_instruction (self, 0x0800 | (right_value << 6) |
      (left.index << 3) | dst.index);

  return TRUE;
}

gboolean
resin_thumb_writer_put_mrs_reg_reg (ResinThumbWriter * self,
                                  arm_reg dst_reg,
                                  arm_sysreg src_reg)
{
  ResinArmRegInfo dst;

  resin_arm_reg_describe (dst_reg, &dst);

  if (dst.meta > RESIN_ARM_MREG_R12)
    return FALSE;
  if (src_reg != ARM_SYSREG_APSR_NZCVQ)
    return FALSE;

  resin_thumb_writer_put_instruction_wide (self,
      0xf3ef,
      0x8000 | (dst.index << 8));

  return TRUE;
}

gboolean
resin_thumb_writer_put_msr_reg_reg (ResinThumbWriter * self,
                                  arm_sysreg dst_reg,
                                  arm_reg src_reg)
{
  ResinArmRegInfo src;

  resin_arm_reg_describe (src_reg, &src);

  if (dst_reg != ARM_SYSREG_APSR_NZCVQ)
    return FALSE;
  if (src.meta > RESIN_ARM_MREG_R12)
    return FALSE;

  resin_thumb_writer_put_instruction_wide (self,
      0xf380 | src.index,
      0x8800);

  return TRUE;
}

void
resin_thumb_writer_put_nop (ResinThumbWriter * self)
{
  if ((self->cpu_features & RESIN_CPU_THUMB2) != 0)
    resin_thumb_writer_put_instruction (self, 0xbf00);
  else
    resin_thumb_writer_put_instruction (self, 0x46c0);
}

void
resin_thumb_writer_put_bkpt_imm (ResinThumbWriter * self,
                               guint8 imm)
{
  resin_thumb_writer_put_instruction (self, 0xbe00 | imm);
}

void
resin_thumb_writer_put_breakpoint (ResinThumbWriter * self)
{
  switch (self->target_os)
  {
    case RESIN_OS_LINUX:
    case RESIN_OS_ANDROID:
      resin_thumb_writer_put_instruction (self, 0xde01);
      break;
    default:
      resin_thumb_writer_put_bkpt_imm (self, 0);
      resin_thumb_writer_put_bx_reg (self, ARM_REG_LR);
      break;
  }
}

void
resin_thumb_writer_put_instruction (ResinThumbWriter * self,
                                  guint16 insn)
{
  resin_thumb_writer_emit_instruction (self, insn);

  resin_thumb_writer_maybe_commit_literals (self);
}

static void
resin_thumb_writer_emit_instruction (ResinThumbWriter * self,
                                   guint16 insn)
{
  *self->code++ = GUINT16_TO_LE (insn);
  self->pc += 2;
}

void
resin_thumb_writer_put_instruction_wide (ResinThumbWriter * self,
                                       guint16 upper,
                                       guint16 lower)
{
  *self->code++ = GUINT16_TO_LE (upper);
  *self->code++ = GUINT16_TO_LE (lower);
  self->pc += 4;

  resin_thumb_writer_maybe_commit_literals (self);
}

void
resin_thumb_writer_put_arm_veneer_entry (ResinThumbWriter * self)
{
  if ((self->pc & 3) != 0)
    resin_thumb_writer_emit_instruction (self, 0x46c0); /* mov r8, r8 */
  resin_thumb_writer_emit_instruction (self, 0x4778); /* bx pc      */
  resin_thumb_writer_emit_instruction (self, 0x46c0); /* mov r8, r8 */
}

static void
resin_thumb_writer_put_arm_excursion (ResinThumbWriter * self,
                                    guint32 arm_insn)
{
  resin_thumb_writer_put_arm_veneer_entry (self);
  resin_thumb_writer_put_arm_instruction (self, arm_insn);
  resin_thumb_writer_put_arm_instruction (self,
      0xe51ff004); /* ldr pc, [pc, #-4] */
  resin_thumb_writer_put_word (self, (self->pc + 4) | 1,
      RESIN_ARM_REFERENCE_ADDRESS_LITERAL);
  resin_thumb_writer_maybe_commit_literals (self);
}

void
resin_thumb_writer_put_arm_instruction (ResinThumbWriter * self,
                                      guint32 insn)
{
  *self->code++ = GUINT16_TO_LE (insn & 0xffff);
  *self->code++ = GUINT16_TO_LE (insn >> 16);
  self->pc += 4;
}

gboolean
resin_thumb_writer_put_bytes (ResinThumbWriter * self,
                            const guint8 * data,
                            guint n)
{
  if (n % 2 != 0)
    return FALSE;

  resin_memcpy (self->code, data, n);
  self->code += n / sizeof (guint16);
  self->pc += n;

  resin_thumb_writer_maybe_commit_literals (self);

  return TRUE;
}

static gboolean
resin_thumb_writer_try_commit_label_refs (ResinThumbWriter * self)
{
  guint num_refs, ref_index;

  if (!resin_thumb_writer_has_label_refs (self))
    return TRUE;

  if (!resin_thumb_writer_has_label_defs (self))
    return FALSE;

  num_refs = self->label_refs.length;

  for (ref_index = 0; ref_index != num_refs; ref_index++)
  {
    ResinThumbLabelRef * r;
    const guint16 * target_insn;

    r = resin_metal_array_element_at (&self->label_refs, ref_index);

    target_insn = resin_metal_hash_table_lookup (self->label_defs, r->id);
    if (target_insn == NULL)
      return FALSE;

    if (!resin_thumb_writer_do_commit_label (r, target_insn))
      return FALSE;
  }

  resin_metal_array_remove_all (&self->label_refs);

  return TRUE;
}

static gboolean
resin_thumb_writer_do_commit_label (ResinThumbLabelRef * r,
                                  const guint16 * target_insn)
{
  gssize distance;
  guint16 insn;

  distance = target_insn - (r->insn + 2);

  insn = GUINT16_FROM_LE (*r->insn);
  switch (r->type)
  {
    case RESIN_THUMB_B_T1:
      if (!RESIN_IS_WITHIN_INT8_RANGE (distance))
        return FALSE;
      insn |= distance & RESIN_INT8_MASK;
      break;
    case RESIN_THUMB_B_T2:
      if (!RESIN_IS_WITHIN_INT11_RANGE (distance))
        return FALSE;
      insn |= distance & RESIN_INT11_MASK;
      break;
    case RESIN_THUMB_B_T3:
    {
      union
      {
        gint32 i;
        guint32 u;
      } distance_word;
      guint32 s, j2, j1, imm6, imm11;
      guint16 insn_low;

      if (!RESIN_IS_WITHIN_INT20_RANGE (distance))
        return FALSE;

      insn_low = GUINT16_FROM_LE (r->insn[1]);

      distance_word.i = distance;

      s =  (distance_word.u >> 23) & 1;
      j2 = (distance_word.u >> 18) & 1;
      j1 = (distance_word.u >> 17) & 1;
      imm6 = (distance_word.u >> 11) & RESIN_INT6_MASK;
      imm11 = distance_word.u        & RESIN_INT11_MASK;

      insn     |=  (s << 10) | imm6;
      insn_low |= (j1 << 13) | (j2 << 11) | imm11;

      r->insn[1] = GUINT16_TO_LE (insn_low);

      break;
    }
    case RESIN_THUMB_B_T4:
    case RESIN_THUMB_BL_T1:
    {
      union
      {
        gint32 i;
        guint32 u;
      } distance_word;
      guint16 s, i1, i2, j1, j2, imm10, imm11;
      guint16 insn_low;

      if (!RESIN_IS_WITHIN_INT24_RANGE (distance))
        return FALSE;

      insn_low = GUINT16_FROM_LE (r->insn[1]);

      distance_word.i = distance;

      s =  (distance_word.u >> 23) & 1;
      i1 = (distance_word.u >> 22) & 1;
      i2 = (distance_word.u >> 21) & 1;
      j1 = (i1 ^ 1) ^ s;
      j2 = (i2 ^ 1) ^ s;

      imm10 = (distance_word.u >> 11) & RESIN_INT10_MASK;
      imm11 =  distance_word.u        & RESIN_INT11_MASK;

      insn     |=  (s << 10) | imm10;
      insn_low |= (j1 << 13) | (j2 << 11) | imm11;

      r->insn[1] = GUINT16_TO_LE (insn_low);

      break;
    }
    case RESIN_THUMB_CBZ_T1:
    case RESIN_THUMB_CBNZ_T1:
    {
      guint16 i, imm5;

      if (!RESIN_IS_WITHIN_UINT7_RANGE (distance * sizeof (guint16)))
        return FALSE;

      i = (distance >> 5) & 1;
      imm5 = distance & RESIN_INT5_MASK;

      insn |= (i << 9) | (imm5 << 3);

      break;
    }
    default:
      g_assert_not_reached ();
  }

  *r->insn = GUINT16_TO_LE (insn);

  return TRUE;
}

static void
resin_thumb_writer_maybe_commit_literals (ResinThumbWriter * self)
{
  gsize space_used;

  if (self->earliest_literal_insn == NULL)
    return;

  space_used = (self->code - self->earliest_literal_insn) * sizeof (guint16);
  space_used += self->literal_refs.length * sizeof (guint32);
  if (space_used <= 746)
    return;

  if (resin_thumb_writer_has_unresolved_short_branches (self))
    return;

  resin_thumb_writer_commit_literals (self);
}

static gboolean
resin_thumb_writer_has_unresolved_short_branches (ResinThumbWriter * self)
{
  guint ref_index;

  if (!resin_thumb_writer_has_label_refs (self))
    return FALSE;

  for (ref_index = 0; ref_index != self->label_refs.length; ref_index++)
  {
    ResinThumbLabelRef * r;

    r = resin_metal_array_element_at (&self->label_refs, ref_index);
    if (r->type != RESIN_THUMB_B_T1 &&
        r->type != RESIN_THUMB_CBZ_T1 &&
        r->type != RESIN_THUMB_CBNZ_T1)
      continue;

    if (!resin_thumb_writer_has_label_defs (self) ||
        resin_metal_hash_table_lookup (self->label_defs, r->id) == NULL)
      return TRUE;
  }

  return FALSE;
}

static void
resin_thumb_writer_write_literals (ResinThumbWriter * self)
{
  guint num_refs, ref_index;
  gboolean need_alignment_padding;
  guint32 * first_slot, * last_slot;

  if (!resin_thumb_writer_has_literal_refs (self))
    return;

  num_refs = self->literal_refs.length;
  if (num_refs == 0)
    return;

  self->earliest_literal_insn = NULL;

  need_alignment_padding = (self->pc & 3) != 0;
  if (need_alignment_padding)
  {
    resin_thumb_writer_put_nop (self);
  }

  first_slot = (guint32 *) self->code;
  last_slot = first_slot;

  for (ref_index = 0; ref_index != num_refs; ref_index++)
  {
    ResinThumbLiteralRef * r;
    guint16 insn;
    guint32 * cur_slot;
    ResinAddress slot_pc;
    gsize distance_in_bytes;

    r = resin_metal_array_element_at (&self->literal_refs, ref_index);
    insn = GUINT16_FROM_LE (r->insn[0]);

    cur_slot = resin_thumb_writer_find_literal_slot (self, ref_index);
    if (cur_slot == NULL)
    {
      cur_slot = last_slot;
      *cur_slot = r->val;
      resin_thumb_writer_log_reference (self, r->kind, self->pc, r->val);
      self->code += 2;
      self->pc += 4;
      last_slot++;
    }
    r->slot = cur_slot;

    slot_pc = self->pc - ((guint8 *) last_slot - (guint8 *) first_slot) +
        ((guint8 *) cur_slot - (guint8 *) first_slot);

    distance_in_bytes = slot_pc - (r->pc & ~((ResinAddress) 3));

    if (resin_instruction_is_t1_load (insn))
    {
      r->insn[0] = GUINT16_TO_LE (insn | (distance_in_bytes / 4));
    }
    else
    {
      r->insn[1] = GUINT16_TO_LE (GUINT16_FROM_LE (r->insn[1]) |
          distance_in_bytes);
    }
  }

  resin_metal_array_remove_all (&self->literal_refs);
}

static guint32 *
resin_thumb_writer_find_literal_slot (ResinThumbWriter * self,
                                    guint ref_index)
{
  const ResinThumbLiteralRef * r;
  guint i;

  r = resin_metal_array_element_at (&self->literal_refs, ref_index);

  for (i = 0; i != ref_index; i++)
  {
    const ResinThumbLiteralRef * other =
        resin_metal_array_element_at (&self->literal_refs, i);

    if (other->val == r->val && other->kind == r->kind)
      return other->slot;
  }

  return NULL;
}

static void
resin_thumb_writer_log_reference (ResinThumbWriter * self,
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

static gboolean
resin_instruction_is_t1_load (guint16 instruction)
{
  return (instruction & 0xf800) == 0x4800;
}
