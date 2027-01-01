/*
 * Copyright (C) 2014-2026 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 * Copyright (C)      2019 Jon Wilson <jonwilson@zepler.net>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#include "resinmipswriter.h"

#include "resinlibc.h"
#include "resinmemory.h"

#if GLIB_SIZEOF_VOID_P == 8
# define RESIN_MIPS_MAX_ARGS_IN_REGISTERS 8
#else
# define RESIN_MIPS_MAX_ARGS_IN_REGISTERS 4
#endif

typedef struct _ResinMipsLabelRef ResinMipsLabelRef;
typedef guint ResinMipsMemPairOperandSize;
typedef guint ResinMipsMetaReg;
typedef struct _ResinMipsRegInfo ResinMipsRegInfo;

struct _ResinMipsLabelRef
{
  gconstpointer id;
  guint32 * insn;
};

enum _ResinMipsMetaReg
{
  RESIN_MREG_R0,
  RESIN_MREG_R1,
  RESIN_MREG_R2,
  RESIN_MREG_R3,
  RESIN_MREG_R4,
  RESIN_MREG_R5,
  RESIN_MREG_R6,
  RESIN_MREG_R7,
  RESIN_MREG_R8,
  RESIN_MREG_R9,
  RESIN_MREG_R10,
  RESIN_MREG_R11,
  RESIN_MREG_R12,
  RESIN_MREG_R13,
  RESIN_MREG_R14,
  RESIN_MREG_R15,
  RESIN_MREG_R16,
  RESIN_MREG_R17,
  RESIN_MREG_R18,
  RESIN_MREG_R19,
  RESIN_MREG_R20,
  RESIN_MREG_R21,
  RESIN_MREG_R22,
  RESIN_MREG_R23,
  RESIN_MREG_R24,
  RESIN_MREG_R25,
  RESIN_MREG_R26,
  RESIN_MREG_R27,
  RESIN_MREG_R28,
  RESIN_MREG_R29,
  RESIN_MREG_R30,
  RESIN_MREG_R31,

  RESIN_MREG_HI,
  RESIN_MREG_LO,

  RESIN_MREG_ZERO = RESIN_MREG_R0,
  RESIN_MREG_AT = RESIN_MREG_R1,
  RESIN_MREG_V0 = RESIN_MREG_R2,
  RESIN_MREG_V1 = RESIN_MREG_R3,
  RESIN_MREG_A0 = RESIN_MREG_R4,
  RESIN_MREG_A1 = RESIN_MREG_R5,
  RESIN_MREG_A2 = RESIN_MREG_R6,
  RESIN_MREG_A3 = RESIN_MREG_R7,
  RESIN_MREG_T0 = RESIN_MREG_R8,
  RESIN_MREG_T1 = RESIN_MREG_R9,
  RESIN_MREG_T2 = RESIN_MREG_R10,
  RESIN_MREG_T3 = RESIN_MREG_R11,
  RESIN_MREG_T4 = RESIN_MREG_R12,
  RESIN_MREG_T5 = RESIN_MREG_R13,
  RESIN_MREG_T6 = RESIN_MREG_R14,
  RESIN_MREG_T7 = RESIN_MREG_R15,
  RESIN_MREG_S0 = RESIN_MREG_R16,
  RESIN_MREG_S1 = RESIN_MREG_R17,
  RESIN_MREG_S2 = RESIN_MREG_R18,
  RESIN_MREG_S3 = RESIN_MREG_R19,
  RESIN_MREG_S4 = RESIN_MREG_R20,
  RESIN_MREG_S5 = RESIN_MREG_R21,
  RESIN_MREG_S6 = RESIN_MREG_R22,
  RESIN_MREG_S7 = RESIN_MREG_R23,
  RESIN_MREG_T8 = RESIN_MREG_R24,
  RESIN_MREG_T9 = RESIN_MREG_R25,
  RESIN_MREG_K0 = RESIN_MREG_R26,
  RESIN_MREG_K1 = RESIN_MREG_R27,
  RESIN_MREG_GP = RESIN_MREG_R28,
  RESIN_MREG_SP = RESIN_MREG_R29,
  RESIN_MREG_FP = RESIN_MREG_R30,
  RESIN_MREG_S8 = RESIN_MREG_R30,
  RESIN_MREG_RA = RESIN_MREG_R31,
};

struct _ResinMipsRegInfo
{
  ResinMipsMetaReg meta;
  guint width;
  guint index;
};

static void resin_mips_writer_put_argument_list_setup (ResinMipsWriter * self,
    guint n_args, const ResinArgument * args);
static void resin_mips_writer_put_argument_list_setup_va (ResinMipsWriter * self,
    guint n_args, va_list args);
static void resin_mips_writer_put_argument_list_teardown (ResinMipsWriter * self,
    guint n_args);

static void resin_mips_writer_describe_reg (ResinMipsWriter * self, mips_reg reg,
    ResinMipsRegInfo * ri);

ResinMipsWriter *
resin_mips_writer_new (gpointer code_address)
{
  ResinMipsWriter * writer;

  writer = g_slice_new (ResinMipsWriter);

  resin_mips_writer_init (writer, code_address);

  return writer;
}

ResinMipsWriter *
resin_mips_writer_ref (ResinMipsWriter * writer)
{
  g_atomic_int_inc (&writer->ref_count);

  return writer;
}

void
resin_mips_writer_unref (ResinMipsWriter * writer)
{
  if (g_atomic_int_dec_and_test (&writer->ref_count))
  {
    resin_mips_writer_clear (writer);

    g_slice_free (ResinMipsWriter, writer);
  }
}

void
resin_mips_writer_init (ResinMipsWriter * writer,
                      gpointer code_address)
{
  writer->ref_count = 1;
  writer->flush_on_destroy = TRUE;

  writer->label_defs = NULL;
  writer->label_refs.data = NULL;

  resin_mips_writer_reset (writer, code_address);
}

static gboolean
resin_mips_writer_has_label_defs (ResinMipsWriter * self)
{
  return self->label_defs != NULL;
}

static gboolean
resin_mips_writer_has_label_refs (ResinMipsWriter * self)
{
  return self->label_refs.data != NULL;
}

void
resin_mips_writer_clear (ResinMipsWriter * writer)
{
  if (writer->flush_on_destroy)
    resin_mips_writer_flush (writer);

  if (resin_mips_writer_has_label_defs (writer))
    resin_metal_hash_table_unref (writer->label_defs);

  if (resin_mips_writer_has_label_refs (writer))
    resin_metal_array_free (&writer->label_refs);
}

void
resin_mips_writer_reset (ResinMipsWriter * writer,
                       gpointer code_address)
{
  writer->base = code_address;
  writer->code = code_address;
  writer->pc = RESIN_ADDRESS (code_address);

  if (resin_mips_writer_has_label_defs (writer))
    resin_metal_hash_table_remove_all (writer->label_defs);

  if (resin_mips_writer_has_label_refs (writer))
    resin_metal_array_remove_all (&writer->label_refs);
}

gpointer
resin_mips_writer_cur (ResinMipsWriter * self)
{
  return self->code;
}

guint
resin_mips_writer_offset (ResinMipsWriter * self)
{
  return (guint) (self->code - self->base) * sizeof (guint32);
}

void
resin_mips_writer_skip (ResinMipsWriter * self,
                      guint n_bytes)
{
  self->code = (guint32 *) (((guint8 *) self->code) + n_bytes);
  self->pc += n_bytes;
}

gboolean
resin_mips_writer_flush (ResinMipsWriter * self)
{
  guint num_refs, ref_index;

  if (!resin_mips_writer_has_label_refs (self))
    return TRUE;

  if (!resin_mips_writer_has_label_defs (self))
    return FALSE;

  num_refs = self->label_refs.length;

  for (ref_index = 0; ref_index != num_refs; ref_index++)
  {
    ResinMipsLabelRef * r;
    const guint32 * target_insn;
    gssize distance;
    guint32 insn;

    r = resin_metal_array_element_at (&self->label_refs, ref_index);

    target_insn = resin_metal_hash_table_lookup (self->label_defs, r->id);
    if (target_insn == NULL)
      goto error;

    distance = target_insn - r->insn;

    insn = *r->insn;
    /* j <int16> */
    if (insn == 0x08000000)
    {
      if (!RESIN_IS_WITHIN_INT18_RANGE (distance << 2))
        goto error;
      insn |= distance & RESIN_INT16_MASK;
    }
    /* beq <int16> */
    else if ((insn & 0xfc000000) == 0x10000000)
    {
      gssize delay_slot_distance = distance - 1;

      if (!RESIN_IS_WITHIN_INT18_RANGE (delay_slot_distance << 2))
        goto error;
      insn |= delay_slot_distance & RESIN_INT16_MASK;
    }
    /* TODO: conditional branches */
    else if ((insn & 0x7e000000) == 0x36000000)
    {
      if (!RESIN_IS_WITHIN_INT14_RANGE (distance))
        goto error;
      insn |= (distance & RESIN_INT14_MASK) << 5;
    }
    else
    {
      if (!RESIN_IS_WITHIN_INT19_RANGE (distance))
        goto error;
      insn |= (distance & RESIN_INT19_MASK) << 5;
    }

    *r->insn = insn;
  }

  resin_metal_array_remove_all (&self->label_refs);

  return TRUE;

error:
  {
    resin_metal_array_remove_all (&self->label_refs);

    return FALSE;
  }
}

gboolean
resin_mips_writer_put_label (ResinMipsWriter * self,
                           gconstpointer id)
{
  if (!resin_mips_writer_has_label_defs (self))
    self->label_defs = resin_metal_hash_table_new (NULL, NULL);

  if (resin_metal_hash_table_lookup (self->label_defs, id) != NULL)
    return FALSE;

  resin_metal_hash_table_insert (self->label_defs, (gpointer) id, self->code);

  return TRUE;
}

static void
resin_mips_writer_add_label_reference_here (ResinMipsWriter * self,
                                          gconstpointer id)
{
  ResinMipsLabelRef * r;

  if (!resin_mips_writer_has_label_refs (self))
    resin_metal_array_init (&self->label_refs, sizeof (ResinMipsLabelRef));

  r = resin_metal_array_append (&self->label_refs);
  r->id = id;
  r->insn = self->code;
}

void
resin_mips_writer_put_call_address_with_arguments (ResinMipsWriter * self,
                                                 ResinAddress func,
                                                 guint n_args,
                                                 ...)
{
  va_list args;

  va_start (args, n_args);
  resin_mips_writer_put_argument_list_setup_va (self, n_args, args);
  va_end (args);

  mips_reg target = MIPS_REG_T9;
  resin_mips_writer_put_la_reg_address (self, target, func);
  resin_mips_writer_put_jalr_reg (self, target);

  resin_mips_writer_put_argument_list_teardown (self, n_args);
}

void
resin_mips_writer_put_call_address_with_arguments_array (
    ResinMipsWriter * self,
    ResinAddress func,
    guint n_args,
    const ResinArgument * args)
{
  resin_mips_writer_put_argument_list_setup (self, n_args, args);

  mips_reg target = MIPS_REG_T9;
  resin_mips_writer_put_la_reg_address (self, target, func);
  resin_mips_writer_put_jalr_reg (self, target);

  resin_mips_writer_put_argument_list_teardown (self, n_args);
}

void
resin_mips_writer_put_call_reg_with_arguments (ResinMipsWriter * self,
                                             mips_reg reg,
                                             guint n_args,
                                             ...)
{
  va_list args;

  va_start (args, n_args);
  resin_mips_writer_put_argument_list_setup_va (self, n_args, args);
  va_end (args);

  resin_mips_writer_put_jalr_reg (self, reg);

  resin_mips_writer_put_argument_list_teardown (self, n_args);
}

void
resin_mips_writer_put_call_reg_with_arguments_array (ResinMipsWriter * self,
                                                   mips_reg reg,
                                                   guint n_args,
                                                   const ResinArgument * args)
{
  resin_mips_writer_put_argument_list_setup (self, n_args, args);

  resin_mips_writer_put_jalr_reg (self, reg);

  resin_mips_writer_put_argument_list_teardown (self, n_args);
}

static void
resin_mips_writer_put_argument_list_setup (ResinMipsWriter * self,
                                         guint n_args,
                                         const ResinArgument * args)
{
  gint arg_index;

  for (arg_index = (gint) n_args - 1; arg_index >= 0; arg_index--)
  {
    const ResinArgument * arg = &args[arg_index];
    mips_reg r = MIPS_REG_A0 + arg_index;

    if (arg_index < RESIN_MIPS_MAX_ARGS_IN_REGISTERS)
    {
      if (arg->type == RESIN_ARG_ADDRESS)
      {
        resin_mips_writer_put_la_reg_address (self, r, arg->value.address);
      }
      else
      {
        if (arg->value.reg != r)
          resin_mips_writer_put_move_reg_reg (self, r, arg->value.reg);
      }
    }
    else
    {
      if (arg->type == RESIN_ARG_ADDRESS)
      {
        resin_mips_writer_put_la_reg_address (self, MIPS_REG_A0,
            arg->value.address);
        resin_mips_writer_put_push_reg (self, MIPS_REG_A0);
      }
      else
      {
        resin_mips_writer_put_push_reg (self, arg->value.reg);
      }
    }
  }
}

static void
resin_mips_writer_put_argument_list_setup_va (ResinMipsWriter * self,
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
      arg->value.reg = va_arg (args, mips_reg);
    else
      g_assert_not_reached ();
  }

  resin_mips_writer_put_argument_list_setup (self, n_args, arg_values);
}

static void
resin_mips_writer_put_argument_list_teardown (ResinMipsWriter * self,
                                            guint n_args)
{
  if (n_args > RESIN_MIPS_MAX_ARGS_IN_REGISTERS)
  {
    resin_mips_writer_put_addi_reg_imm (self, MIPS_REG_SP,
        (n_args - RESIN_MIPS_MAX_ARGS_IN_REGISTERS) * GLIB_SIZEOF_VOID_P);
  }
}

gboolean
resin_mips_writer_can_branch_directly_between (ResinAddress from,
                                             ResinAddress to)
{
#if GLIB_SIZEOF_VOID_P == 8
  const gint64 lower_limit = (from & G_GUINT64_CONSTANT (0xfffffffff0000000));
  const gint64 upper_limit = (from & G_GUINT64_CONSTANT (0xfffffffff0000000)) +
      RESIN_INT28_MASK;
#else
  const gint64 lower_limit = (from & 0xf0000000);
  const gint64 upper_limit = (from & 0xf0000000) + RESIN_INT28_MASK;
#endif

  return lower_limit < to && to < upper_limit;
}

gboolean
resin_mips_writer_put_j_address (ResinMipsWriter * self,
                               ResinAddress address)
{
  if (!resin_mips_writer_put_j_address_without_nop (self, address))
    return FALSE;

  resin_mips_writer_put_nop (self);

  return TRUE;
}

gboolean
resin_mips_writer_put_j_address_without_nop (ResinMipsWriter * self,
                                           ResinAddress address)
{
  if ((address & G_GUINT64_CONSTANT (0xfffffffff0000000)) !=
      (self->pc & G_GUINT64_CONSTANT (0xfffffffff0000000)) ||
      address % 4 != 0)
  {
    return FALSE;
  }

  resin_mips_writer_put_instruction (self,
      0x08000000 | ((address & RESIN_INT28_MASK) / 4));

  return TRUE;
}

void
resin_mips_writer_put_j_label (ResinMipsWriter * self,
                             gconstpointer label_id)
{
  resin_mips_writer_add_label_reference_here (self, label_id);
  resin_mips_writer_put_instruction (self, 0x08000000);
  resin_mips_writer_put_nop (self);
}

void
resin_mips_writer_put_jr_reg (ResinMipsWriter * self,
                            mips_reg reg)
{
  ResinMipsRegInfo ri;

  resin_mips_writer_describe_reg (self, reg, &ri);

  resin_mips_writer_put_instruction (self, 0x00000008 | (ri.index << 21));
  resin_mips_writer_put_nop (self);
}

void
resin_mips_writer_put_jal_address (ResinMipsWriter * self,
                                 guint32 address)
{
  resin_mips_writer_put_instruction (self, 0x0c000000 |
      ((address & RESIN_INT28_MASK) >> 2));
  resin_mips_writer_put_nop (self);
}

void
resin_mips_writer_put_jalr_reg (ResinMipsWriter * self,
                              mips_reg reg)
{
  ResinMipsRegInfo ri;

  resin_mips_writer_describe_reg (self, reg, &ri);

  resin_mips_writer_put_instruction (self, 0x00000009 | (ri.index << 21) |
      (RESIN_MREG_RA << 11));
  resin_mips_writer_put_nop (self);
}

void
resin_mips_writer_put_b_offset (ResinMipsWriter * self,
                              gint32 offset)
{
  resin_mips_writer_put_instruction (self, 0x10000000 | ((offset >> 2) & 0xffff));
  resin_mips_writer_put_nop (self);
}

void
resin_mips_writer_put_beq_reg_reg_label (ResinMipsWriter * self,
                                       mips_reg right_reg,
                                       mips_reg left_reg,
                                       gconstpointer label_id)
{
  ResinMipsRegInfo rs, rt;

  resin_mips_writer_describe_reg (self, right_reg, &rs);
  resin_mips_writer_describe_reg (self, left_reg, &rt);

  resin_mips_writer_add_label_reference_here (self, label_id);
  resin_mips_writer_put_instruction (self, 0x10000000 | (rs.index << 21) |
      (rt.index << 16));
  resin_mips_writer_put_nop (self);
}

void
resin_mips_writer_put_ret (ResinMipsWriter * self)
{
  resin_mips_writer_put_jr_reg (self, MIPS_REG_RA);
  resin_mips_writer_put_nop (self);
}

void
resin_mips_writer_put_la_reg_address (ResinMipsWriter * self,
                                    mips_reg reg,
                                    ResinAddress address)
{
#if GLIB_SIZEOF_VOID_P == 8
  resin_mips_writer_put_lui_reg_imm (self, reg, (address >> 48));
  resin_mips_writer_put_ori_reg_reg_imm (self, reg, reg,
      (address >> 32) & 0xffff);

  resin_mips_writer_put_dsll_reg_reg (self, reg, reg, 16);
  resin_mips_writer_put_ori_reg_reg_imm (self, reg, reg,
      (address >> 16) & 0xffff);

  resin_mips_writer_put_dsll_reg_reg (self, reg, reg, 16);
  resin_mips_writer_put_ori_reg_reg_imm (self, reg, reg, address & 0xffff);
#else
  resin_mips_writer_put_lui_reg_imm (self, reg, address >> 16);
  resin_mips_writer_put_ori_reg_reg_imm (self, reg, reg, address & 0xffff);
#endif
}

void
resin_mips_writer_put_lui_reg_imm (ResinMipsWriter * self,
                                 mips_reg reg,
                                 guint imm)
{
  ResinMipsRegInfo ri;

  resin_mips_writer_describe_reg (self, reg, &ri);

  resin_mips_writer_put_instruction (self, 0x3c000000 | (ri.index << 16) |
      (imm & 0xffff));
}

void
resin_mips_writer_put_dsll_reg_reg (ResinMipsWriter * self,
                                  mips_reg dst_reg,
                                  mips_reg src_reg,
                                  guint amount)
{
  ResinMipsRegInfo rd, rs;

  resin_mips_writer_describe_reg (self, dst_reg, &rd);
  resin_mips_writer_describe_reg (self, src_reg, &rs);
  g_assert ((amount & 0x1f) == amount);

  resin_mips_writer_put_instruction (self, (rs.index << 16) | (rd.index << 11) |
      (amount << 6) | 0x38);
}

void
resin_mips_writer_put_ori_reg_reg_imm (ResinMipsWriter * self,
                                     mips_reg dst_reg,
                                     mips_reg src_reg,
                                     guint imm)
{
  ResinMipsRegInfo rd, rs;

  resin_mips_writer_describe_reg (self, dst_reg, &rd);
  resin_mips_writer_describe_reg (self, src_reg, &rs);

  resin_mips_writer_put_instruction (self, 0x34000000 | (rd.index << 16) |
      (rs.index << 21) | (imm & 0xffff));
}

void
resin_mips_writer_put_ld_reg_reg_offset (ResinMipsWriter * self,
                                       mips_reg dst_reg,
                                       mips_reg src_reg,
                                       gsize src_offset)
{
  ResinMipsRegInfo rd, rs;

  resin_mips_writer_describe_reg (self, dst_reg, &rd);
  resin_mips_writer_describe_reg (self, src_reg, &rs);

  resin_mips_writer_put_instruction (self, 0xdc000000 | (rs.index << 21) |
      (rd.index << 16) | (src_offset & 0xffff));
}

void
resin_mips_writer_put_lw_reg_reg_offset (ResinMipsWriter * self,
                                       mips_reg dst_reg,
                                       mips_reg src_reg,
                                       gsize src_offset)
{
  ResinMipsRegInfo rd, rs;

  resin_mips_writer_describe_reg (self, dst_reg, &rd);
  resin_mips_writer_describe_reg (self, src_reg, &rs);

  /*
   * A number of the other MIPS instructions being written here need to
   * be modified. MIPS64 retained backward compatibility with MIPS32 and
   * introduced new instructions for 64 bit data manipulation. MIPS
   * refers to these as doublewords. The mnemonic for the instruction
   * is different to the original.
   */
  resin_mips_writer_put_instruction (self,
#if GLIB_SIZEOF_VOID_P == 8
      0xdc000000
#else
      0x8c000000
#endif
      | (rs.index << 21) | (rd.index << 16) | (src_offset & 0xffff));
}

void
resin_mips_writer_put_lw32_reg_reg_offset (ResinMipsWriter * self,
                                         mips_reg dst_reg,
                                         mips_reg src_reg,
                                         gsize src_offset)
{
  ResinMipsRegInfo rd, rs;

  resin_mips_writer_describe_reg (self, dst_reg, &rd);
  resin_mips_writer_describe_reg (self, src_reg, &rs);

  resin_mips_writer_put_instruction (self, 0x8c000000 | (rs.index << 21) |
      (rd.index << 16) | (src_offset & 0xffff));
}

void
resin_mips_writer_put_sw_reg_reg_offset (ResinMipsWriter * self,
                                       mips_reg src_reg,
                                       mips_reg dst_reg,
                                       gsize dst_offset)
{
  ResinMipsRegInfo rs, rd;

  resin_mips_writer_describe_reg (self, src_reg, &rs);
  resin_mips_writer_describe_reg (self, dst_reg, &rd);

  resin_mips_writer_put_instruction (self,
      /* See MIPS64 comment in put_lw_reg_reg_offset(). */
#if GLIB_SIZEOF_VOID_P == 8
      0xfc000000
#else
      0xac000000
#endif
      | (rd.index << 21) | (rs.index << 16) | (dst_offset & 0xffff));
}

void
resin_mips_writer_put_move_reg_reg (ResinMipsWriter * self,
                                  mips_reg dst_reg,
                                  mips_reg src_reg)
{
  resin_mips_writer_put_addu_reg_reg_reg (self, dst_reg, src_reg, MIPS_REG_ZERO);
}

void
resin_mips_writer_put_addu_reg_reg_reg (ResinMipsWriter * self,
                                      mips_reg dst_reg,
                                      mips_reg left_reg,
                                      mips_reg right_reg)
{
  ResinMipsRegInfo rs, rt, rd;

  resin_mips_writer_describe_reg (self, dst_reg, &rd);
  resin_mips_writer_describe_reg (self, left_reg, &rs);
  resin_mips_writer_describe_reg (self, right_reg, &rt);

  resin_mips_writer_put_instruction (self,
      /* See MIPS64 comment in put_lw_reg_reg_offset(). */
#if GLIB_SIZEOF_VOID_P == 8
      0x0000002d
#else
      0x00000021
#endif
      | (rs.index << 21) | (rt.index << 16) | (rd.index << 11));
}

void
resin_mips_writer_put_addi_reg_reg_imm (ResinMipsWriter * self,
                                      mips_reg dst_reg,
                                      mips_reg left_reg,
                                      gint32 imm)
{
  ResinMipsRegInfo rd, rs;

  resin_mips_writer_describe_reg (self, dst_reg, &rd);
  resin_mips_writer_describe_reg (self, left_reg, &rs);

  g_assert (RESIN_IS_WITHIN_INT16_RANGE (imm));

  resin_mips_writer_put_instruction (self,
      /* See MIPS64 comment in put_lw_reg_reg_offset(). */
#if GLIB_SIZEOF_VOID_P == 8
      0x64000000
#else
      0x20000000
#endif
      | (rs.index << 21) | (rd.index << 16) | (imm & 0xffff));
}

void
resin_mips_writer_put_addi_reg_imm (ResinMipsWriter * self,
                                  mips_reg dst_reg,
                                  gint32 imm)
{
  resin_mips_writer_put_addi_reg_reg_imm (self, dst_reg, dst_reg, imm);
}

void
resin_mips_writer_put_sub_reg_reg_imm (ResinMipsWriter * self,
                                     mips_reg dst_reg,
                                     mips_reg left_reg,
                                     gint32 imm)
{
  resin_mips_writer_put_addi_reg_reg_imm (self, dst_reg, left_reg, -imm);
}

void
resin_mips_writer_put_push_reg (ResinMipsWriter * self,
                              mips_reg reg)
{
  resin_mips_writer_put_addi_reg_imm (self, MIPS_REG_SP,
      -((gint32) sizeof (gsize)));
  resin_mips_writer_put_sw_reg_reg_offset (self, reg, MIPS_REG_SP, 0);
}

void
resin_mips_writer_put_pop_reg (ResinMipsWriter * self,
                             mips_reg reg)
{
  resin_mips_writer_put_lw_reg_reg_offset (self, reg, MIPS_REG_SP, 0);
  resin_mips_writer_put_addi_reg_imm (self, MIPS_REG_SP, sizeof (gsize));
}

void
resin_mips_writer_put_mfhi_reg (ResinMipsWriter * self,
                              mips_reg reg)
{
  ResinMipsRegInfo rd;

  resin_mips_writer_describe_reg (self, reg, &rd);

  resin_mips_writer_put_instruction (self, 0x00000010 | (rd.index << 11));
}

void
resin_mips_writer_put_mflo_reg (ResinMipsWriter * self,
                              mips_reg reg)
{
  ResinMipsRegInfo rd;

  resin_mips_writer_describe_reg (self, reg, &rd);

  resin_mips_writer_put_instruction (self, 0x00000012 | (rd.index << 11));
}

void
resin_mips_writer_put_mthi_reg (ResinMipsWriter * self,
                              mips_reg reg)
{
  ResinMipsRegInfo rs;

  resin_mips_writer_describe_reg (self, reg, &rs);

  resin_mips_writer_put_instruction (self, 0x00000011 | (rs.index << 21));
}

void
resin_mips_writer_put_mtlo_reg (ResinMipsWriter * self,
                              mips_reg reg)
{
  ResinMipsRegInfo rs;

  resin_mips_writer_describe_reg (self, reg, &rs);

  resin_mips_writer_put_instruction (self, 0x00000013 | (rs.index << 21));
}

void
resin_mips_writer_put_nop (ResinMipsWriter * self)
{
  resin_mips_writer_put_instruction (self, 0x00000000);
}

void
resin_mips_writer_put_break (ResinMipsWriter * self)
{
  resin_mips_writer_put_instruction (self, 0x0000000d);
}

void
resin_mips_writer_put_prologue_trampoline (ResinMipsWriter * self,
                                         mips_reg reg,
                                         ResinAddress address)
{
  /*
   * This builds our minimal sized trampoline. We place our address raw into the
   * instruction stream and jump over it. We use R9 (which points to the start
   * of the function) to reference the immediate in the instruction stream. Note
   * that this load is executed from the branch delay slot. Finally, MIPS64 only
   * supports aligned 64 bit loads and hence we must align the address in the
   * instruction stream accordingly. We can see therefore that the trampoline is
   * one instruction larger if the function is not 64 bit aligned (the
   * instruction stream need only be 32 bit aligned).
   */
  if (self->pc % 8 == 0)
  {
    resin_mips_writer_put_j_address_without_nop (self, self->pc + 0x10);
    resin_mips_writer_put_ld_reg_reg_offset (self, reg, MIPS_REG_T9, 0x8);
  }
  else
  {
    resin_mips_writer_put_j_address_without_nop (self, self->pc + 0x14);
    resin_mips_writer_put_ld_reg_reg_offset (self, reg, MIPS_REG_T9, 0xc);
    resin_mips_writer_put_nop (self);
  }
  g_assert (self->pc % 8 == 0);

  resin_mips_writer_put_bytes (self, (const guint8 *) &address,
      sizeof (address));
  resin_mips_writer_put_jr_reg (self, reg);
}

void
resin_mips_writer_put_instruction (ResinMipsWriter * self,
                                 guint32 insn)
{
  *self->code++ = insn;
  self->pc += 4;
}

gboolean
resin_mips_writer_put_bytes (ResinMipsWriter * self,
                           const guint8 * data,
                           guint n)
{
  if (n % 4 != 0)
    return FALSE;

  resin_memcpy (self->code, data, n);
  self->code += n / sizeof (guint32);
  self->pc += n;

  return TRUE;
}

static void
resin_mips_writer_describe_reg (ResinMipsWriter * self,
                              mips_reg reg,
                              ResinMipsRegInfo * ri)
{
  if (reg >= MIPS_REG_0 && reg <= MIPS_REG_31)
  {
    ri->meta = RESIN_MREG_R0 + (reg - MIPS_REG_0);
    ri->width = GLIB_SIZEOF_VOID_P * 8;
    ri->index = ri->meta - RESIN_MREG_R0;
  }
  else if (reg == MIPS_REG_HI)
  {
    ri->meta = RESIN_MREG_HI;
    ri->width = GLIB_SIZEOF_VOID_P * 8;
    ri->index = -1;
  }
  else if (reg == MIPS_REG_LO)
  {
    ri->meta = RESIN_MREG_LO;
    ri->width = GLIB_SIZEOF_VOID_P * 8;
    ri->index = -1;
  }
  else
  {
    g_assert_not_reached ();
  }
}
