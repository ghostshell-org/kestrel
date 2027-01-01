/*
 * Copyright (C) 2009-2026 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 * Copyright (C) 2023 Fabian Freyer <fabian.freyer@physik.tu-berlin.de>
 * Copyright (C) 2024 Yannis Juglaret <yjuglaret@mozilla.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#include "resinx86writer.h"

#include "resinlibc.h"
#include "resinmemory.h"

typedef guint ResinX86MetaReg;
typedef struct _ResinX86RegInfo ResinX86RegInfo;
typedef guint ResinX86LabelRefSize;
typedef struct _ResinX86LabelRef ResinX86LabelRef;

enum _ResinX86MetaReg
{
  RESIN_X86_META_XAX = 0,
  RESIN_X86_META_XCX,
  RESIN_X86_META_XDX,
  RESIN_X86_META_XBX,
  RESIN_X86_META_XSP,
  RESIN_X86_META_XBP,
  RESIN_X86_META_XSI,
  RESIN_X86_META_XDI,
  RESIN_X86_META_R8,
  RESIN_X86_META_R9,
  RESIN_X86_META_R10,
  RESIN_X86_META_R11,
  RESIN_X86_META_R12,
  RESIN_X86_META_R13,
  RESIN_X86_META_R14,
  RESIN_X86_META_R15
};

struct _ResinX86RegInfo
{
  ResinX86MetaReg meta;
  guint width;
  guint index;
  gboolean index_is_extended;
};

enum _ResinX86LabelRefSize
{
  RESIN_LREF_SHORT,
  RESIN_LREF_NEAR,
  RESIN_LREF_ABS
};

struct _ResinX86LabelRef
{
  gconstpointer id;
  guint8 * address;
  ResinX86LabelRefSize size;
};

static void resin_x86_writer_put_argument_list_setup (ResinX86Writer * self,
    ResinCallingConvention conv, guint n_args, const ResinArgument * args);
static void resin_x86_writer_put_argument_list_setup_va (ResinX86Writer * self,
    ResinCallingConvention conv, guint n_args, va_list args);
static void resin_x86_writer_put_argument_list_teardown (ResinX86Writer * self,
    ResinCallingConvention conv, guint n_args);
static void resin_x86_writer_put_aligned_argument_list_setup (ResinX86Writer * self,
    ResinCallingConvention conv, guint n_args, const ResinArgument * args);
static void resin_x86_writer_put_aligned_argument_list_setup_va (
    ResinX86Writer * self, ResinCallingConvention conv, guint n_args, va_list args);
static void resin_x86_writer_put_aligned_argument_list_teardown (
    ResinX86Writer * self, ResinCallingConvention conv, guint n_args);
static guint resin_x86_writer_get_needed_alignment_correction (
    ResinX86Writer * self, guint n_args);
static ResinAddress resin_x86_writer_take_slot (ResinX86Writer * self,
    ResinAddress value);
static gboolean resin_x86_writer_can_use_relative_form (ResinX86Writer * self);
static gboolean resin_x86_writer_put_near_call (ResinX86Writer * self,
    ResinAddress target);
static gboolean resin_x86_writer_put_indirect_call (ResinX86Writer * self,
    ResinAddress address);
static gboolean resin_x86_writer_put_short_jmp (ResinX86Writer * self,
    gconstpointer target);
static gboolean resin_x86_writer_put_near_jmp (ResinX86Writer * self,
    gconstpointer target);
static void resin_x86_writer_put_ud2 (ResinX86Writer * self);
static gboolean resin_x86_writer_put_short_jcc (ResinX86Writer * self,
    x86_insn instruction_id, gconstpointer target, ResinBranchHint hint);
static gboolean resin_x86_writer_put_near_jcc (ResinX86Writer * self,
    x86_insn instruction_id, gconstpointer target, ResinBranchHint hint);
static gboolean resin_x86_writer_put_lea_reg_near_address (ResinX86Writer * self,
    const ResinX86RegInfo * dst, ResinAddress address);
static gboolean resin_x86_writer_put_fx_save_or_restore_reg_ptr (
    ResinX86Writer * self, guint8 operation, ResinX86Reg reg);
static gboolean resin_x86_writer_put_vector_base_offset (ResinX86Writer * self,
    guint map, guint pp, gboolean w, guint length, guint8 opcode, guint reg,
    guint vvvv, guint tuple, ResinX86Reg base_reg, gssize offset,
    gboolean has_imm, guint8 imm);
static gboolean resin_x86_writer_put_kmov_base_offset (ResinX86Writer * self,
    guint8 opcode, guint mask_reg, ResinX86Reg base_reg, gssize offset);
static void resin_x86_writer_describe_cpu_reg (ResinX86Writer * self,
    ResinX86Reg reg, ResinX86RegInfo * ri);
static void resin_x86_writer_describe_sib_without_base (
    const ResinX86RegInfo * operand, ResinX86RegInfo * ri);

static ResinX86MetaReg resin_meta_reg_from_cpu_reg (ResinX86Reg reg);

static gboolean resin_x86_writer_put_prefix_for_reg_info (ResinX86Writer * self,
    const ResinX86RegInfo * ri, guint operand_index);
static gboolean resin_x86_writer_put_prefix_for_registers (ResinX86Writer * self,
    const ResinX86RegInfo * width_reg, guint default_width, ...);
static void resin_x86_writer_put_base_ptr_operand (ResinX86Writer * self,
    guint reg_field, const ResinX86RegInfo * base);
static gboolean resin_x86_base_requires_sib (const ResinX86RegInfo * base);
static gboolean resin_x86_base_requires_disp (const ResinX86RegInfo * base);

static void resin_x86_writer_log_near_ptr_here (ResinX86Writer * self,
    ResinAddress address);
static void resin_x86_writer_log_reference_here (ResinX86Writer * self,
    ResinX86ReferenceKind kind, guint size, ResinAddress target);
static void resin_x86_writer_log_reference (ResinX86Writer * self,
    ResinX86ReferenceKind kind, ResinAddress field, guint size, ResinAddress pc,
    ResinAddress target);

static guint8 resin_get_jcc_opcode (x86_insn instruction_id);
static void resin_store_u16 (guint8 * location, guint16 value);
static void resin_store_s32 (guint8 * location, gint32 value);
static void resin_store_u32 (guint8 * location, guint32 value);
static void resin_store_u64 (guint8 * location, guint64 value);

ResinX86Writer *
resin_x86_writer_new (gpointer code_address)
{
  ResinX86Writer * writer;

  writer = g_slice_new (ResinX86Writer);

  resin_x86_writer_init (writer, code_address);

  return writer;
}

ResinX86Writer *
resin_x86_writer_ref (ResinX86Writer * writer)
{
  g_atomic_int_inc (&writer->ref_count);

  return writer;
}

void
resin_x86_writer_unref (ResinX86Writer * writer)
{
  if (g_atomic_int_dec_and_test (&writer->ref_count))
  {
    resin_x86_writer_clear (writer);

    g_slice_free (ResinX86Writer, writer);
  }
}

void
resin_x86_writer_init (ResinX86Writer * writer,
                     gpointer code_address)
{
  writer->ref_count = 1;
  writer->flush_on_destroy = TRUE;

  writer->label_defs = NULL;
  writer->label_refs.data = NULL;

  writer->reference_log = NULL;

  resin_x86_writer_reset (writer, code_address);
}

static gboolean
resin_x86_writer_has_label_defs (ResinX86Writer * self)
{
  return self->label_defs != NULL;
}

static gboolean
resin_x86_writer_has_label_refs (ResinX86Writer * self)
{
  return self->label_refs.data != NULL;
}

void
resin_x86_writer_clear (ResinX86Writer * writer)
{
  if (writer->flush_on_destroy)
    resin_x86_writer_flush (writer);

  if (resin_x86_writer_has_label_defs (writer))
    resin_metal_hash_table_unref (writer->label_defs);

  if (resin_x86_writer_has_label_refs (writer))
    resin_metal_array_free (&writer->label_refs);
}

void
resin_x86_writer_reset (ResinX86Writer * writer,
                      gpointer code_address)
{
#if GLIB_SIZEOF_VOID_P == 4
  writer->target_cpu = RESIN_CPU_IA32;
#else
  writer->target_cpu = RESIN_CPU_AMD64;
#endif
  writer->target_abi = RESIN_NATIVE_ABI;
  writer->cpu_features = resin_query_cpu_features ();
  writer->addressing = RESIN_X86_ADDRESSING_RELATIVE;
  writer->slot_func = NULL;
  writer->slot_data = NULL;

  writer->base = (guint8 *) code_address;
  writer->code = (guint8 *) code_address;
  writer->pc = RESIN_ADDRESS (code_address);

  if (resin_x86_writer_has_label_defs (writer))
    resin_metal_hash_table_remove_all (writer->label_defs);

  if (resin_x86_writer_has_label_refs (writer))
    resin_metal_array_remove_all (&writer->label_refs);
}

void
resin_x86_writer_set_target_cpu (ResinX86Writer * self,
                               ResinCpuType cpu_type)
{
  self->target_cpu = cpu_type;
}

void
resin_x86_writer_set_target_abi (ResinX86Writer * self,
                               ResinAbiType abi_type)
{
  self->target_abi = abi_type;
}

gpointer
resin_x86_writer_cur (ResinX86Writer * self)
{
  return self->code;
}

guint
resin_x86_writer_offset (ResinX86Writer * self)
{
  return self->code - self->base;
}

static void
resin_x86_writer_commit (ResinX86Writer * self,
                       guint n)
{
  self->code += n;
  self->pc += n;
}

gboolean
resin_x86_writer_flush (ResinX86Writer * self)
{
  guint num_refs, ref_index;

  if (!resin_x86_writer_has_label_refs (self))
    return TRUE;

  if (!resin_x86_writer_has_label_defs (self))
    return FALSE;

  num_refs = self->label_refs.length;

  for (ref_index = 0; ref_index != num_refs; ref_index++)
  {
    ResinX86LabelRef * r;
    gpointer target_address;
    gint32 distance;

    r = resin_metal_array_element_at (&self->label_refs, ref_index);

    target_address = resin_metal_hash_table_lookup (self->label_defs, r->id);
    if (target_address == NULL)
      goto error;

    distance = (gssize) target_address - (gssize) r->address;

    switch (r->size)
    {
      case RESIN_LREF_SHORT:
        if (!RESIN_IS_WITHIN_INT8_RANGE (distance))
          goto error;
        *((gint8 *) (r->address - 1)) = distance;
        break;
      case RESIN_LREF_NEAR:
        resin_store_s32 (r->address - 4, distance);
        break;
      case RESIN_LREF_ABS:
      {
        goffset target_offset;
        ResinAddress base_pc, target_pc, ref_pc;
        guint size;

        target_offset = (guint8 *) target_address - self->base;

        base_pc = self->pc - resin_x86_writer_offset (self);
        target_pc = base_pc + target_offset;

        if (self->target_cpu == RESIN_CPU_AMD64)
        {
          resin_store_u64 (r->address - 8, target_pc);
          size = 8;
        }
        else
        {
          resin_store_u32 (r->address - 4, target_pc);
          size = 4;
        }

        ref_pc = base_pc + (r->address - self->base);
        resin_x86_writer_log_reference (self, RESIN_X86_REFERENCE_ADDRESS,
            ref_pc - size, size, ref_pc, target_pc);

        break;
      }
      default:
        g_assert_not_reached ();
    }
  }

  resin_metal_array_remove_all (&self->label_refs);

  return TRUE;

error:
  {
    resin_metal_array_remove_all (&self->label_refs);

    return FALSE;
  }
}

ResinX86Reg
resin_x86_writer_get_cpu_register_for_nth_argument (ResinX86Writer * self,
                                                  guint n)
{
  if (self->target_cpu == RESIN_CPU_AMD64)
  {
    if (self->target_abi == RESIN_ABI_UNIX)
    {
      static const ResinX86Reg amd64_unix_reg_by_index[] = {
        RESIN_X86_RDI,
        RESIN_X86_RSI,
        RESIN_X86_RDX,
        RESIN_X86_RCX,
        RESIN_X86_R8,
        RESIN_X86_R9
      };

      if (n < G_N_ELEMENTS (amd64_unix_reg_by_index))
        return amd64_unix_reg_by_index[n];
    }
    else if (self->target_abi == RESIN_ABI_WINDOWS)
    {
      static const ResinX86Reg amd64_windows_reg_by_index[] = {
        RESIN_X86_RCX,
        RESIN_X86_RDX,
        RESIN_X86_R8,
        RESIN_X86_R9
      };

      if (n < G_N_ELEMENTS (amd64_windows_reg_by_index))
        return amd64_windows_reg_by_index[n];
    }
  }
  else if (self->target_cpu == RESIN_CPU_IA32)
  {
    static const ResinX86Reg fastcall_reg_by_index[] = {
      RESIN_X86_ECX,
      RESIN_X86_EDX,
    };

    if (n < G_N_ELEMENTS (fastcall_reg_by_index))
      return fastcall_reg_by_index[n];
  }

  return RESIN_X86_NONE;
}

gboolean
resin_x86_writer_put_label (ResinX86Writer * self,
                          gconstpointer id)
{
  if (!resin_x86_writer_has_label_defs (self))
    self->label_defs = resin_metal_hash_table_new (NULL, NULL);

  if (resin_metal_hash_table_lookup (self->label_defs, id) != NULL)
    return FALSE;

  resin_metal_hash_table_insert (self->label_defs, (gpointer) id, self->code);

  return TRUE;
}

static void
resin_x86_writer_add_label_reference_here (ResinX86Writer * self,
                                         gconstpointer id,
                                         ResinX86LabelRefSize size)
{
  ResinX86LabelRef * r;

  if (!resin_x86_writer_has_label_refs (self))
    resin_metal_array_init (&self->label_refs, sizeof (ResinX86LabelRef));

  r = resin_metal_array_append (&self->label_refs);
  r->id = id;
  r->address = self->code;
  r->size = size;
}

gboolean
resin_x86_writer_can_branch_directly_between (ResinAddress from,
                                            ResinAddress to)
{
  gint64 distance;
  gboolean distance_fits_in_i32;

  distance = (gssize) to - (gssize) (from + 5);

  distance_fits_in_i32 = (distance >= G_MININT32 && distance <= G_MAXINT32);

  return distance_fits_in_i32;
}

gboolean
resin_x86_writer_put_call_address_with_arguments (ResinX86Writer * self,
                                                ResinCallingConvention conv,
                                                ResinAddress func,
                                                guint n_args,
                                                ...)
{
  va_list args;

  va_start (args, n_args);
  resin_x86_writer_put_argument_list_setup_va (self, conv, n_args, args);
  va_end (args);

  if (!resin_x86_writer_put_call_address (self, func))
    return FALSE;

  resin_x86_writer_put_argument_list_teardown (self, conv, n_args);

  return TRUE;
}

gboolean
resin_x86_writer_put_call_address_with_arguments_array (ResinX86Writer * self,
                                                      ResinCallingConvention conv,
                                                      ResinAddress func,
                                                      guint n_args,
                                                      const ResinArgument * args)
{
  resin_x86_writer_put_argument_list_setup (self, conv, n_args, args);

  if (!resin_x86_writer_put_call_address (self, func))
    return FALSE;

  resin_x86_writer_put_argument_list_teardown (self, conv, n_args);

  return TRUE;
}

gboolean
resin_x86_writer_put_call_address_with_aligned_arguments (
    ResinX86Writer * self,
    ResinCallingConvention conv,
    ResinAddress func,
    guint n_args,
    ...)
{
  va_list args;

  va_start (args, n_args);
  resin_x86_writer_put_aligned_argument_list_setup_va (self, conv, n_args, args);
  va_end (args);

  if (!resin_x86_writer_put_call_address (self, func))
    return FALSE;

  resin_x86_writer_put_aligned_argument_list_teardown (self, conv, n_args);

  return TRUE;
}

gboolean
resin_x86_writer_put_call_address_with_aligned_arguments_array (
    ResinX86Writer * self,
    ResinCallingConvention conv,
    ResinAddress func,
    guint n_args,
    const ResinArgument * args)
{
  resin_x86_writer_put_aligned_argument_list_setup (self, conv, n_args, args);

  if (!resin_x86_writer_put_call_address (self, func))
    return FALSE;

  resin_x86_writer_put_aligned_argument_list_teardown (self, conv, n_args);

  return TRUE;
}

gboolean
resin_x86_writer_put_call_reg_with_arguments (ResinX86Writer * self,
                                            ResinCallingConvention conv,
                                            ResinX86Reg reg,
                                            guint n_args,
                                            ...)
{
  va_list args;

  va_start (args, n_args);
  resin_x86_writer_put_argument_list_setup_va (self, conv, n_args, args);
  va_end (args);

  if (!resin_x86_writer_put_call_reg (self, reg))
    return FALSE;

  resin_x86_writer_put_argument_list_teardown (self, conv, n_args);

  return TRUE;
}

gboolean
resin_x86_writer_put_call_reg_with_arguments_array (ResinX86Writer * self,
                                                  ResinCallingConvention conv,
                                                  ResinX86Reg reg,
                                                  guint n_args,
                                                  const ResinArgument * args)
{
  resin_x86_writer_put_argument_list_setup (self, conv, n_args, args);

  if (!resin_x86_writer_put_call_reg (self, reg))
    return FALSE;

  resin_x86_writer_put_argument_list_teardown (self, conv, n_args);

  return TRUE;
}

gboolean
resin_x86_writer_put_call_reg_with_aligned_arguments (ResinX86Writer * self,
                                                    ResinCallingConvention conv,
                                                    ResinX86Reg reg,
                                                    guint n_args,
                                                    ...)
{
  va_list args;

  va_start (args, n_args);
  resin_x86_writer_put_aligned_argument_list_setup_va (self, conv, n_args, args);
  va_end (args);

  if (!resin_x86_writer_put_call_reg (self, reg))
    return FALSE;

  resin_x86_writer_put_aligned_argument_list_teardown (self, conv, n_args);

  return TRUE;
}

gboolean
resin_x86_writer_put_call_reg_with_aligned_arguments_array (
    ResinX86Writer * self,
    ResinCallingConvention conv,
    ResinX86Reg reg,
    guint n_args,
    const ResinArgument * args)
{
  resin_x86_writer_put_aligned_argument_list_setup (self, conv, n_args, args);

  if (!resin_x86_writer_put_call_reg (self, reg))
    return FALSE;

  resin_x86_writer_put_aligned_argument_list_teardown (self, conv, n_args);

  return TRUE;
}

static void
resin_x86_writer_put_argument_list_setup (ResinX86Writer * self,
                                        ResinCallingConvention conv,
                                        guint n_args,
                                        const ResinArgument * args)
{
  gint arg_index;

  if (self->target_cpu == RESIN_CPU_IA32)
  {
    for (arg_index = (gint) n_args - 1; arg_index >= 0; arg_index--)
    {
      const ResinArgument * arg = &args[arg_index];

      if (arg->type == RESIN_ARG_ADDRESS)
      {
        resin_x86_writer_put_push_u32 (self, arg->value.address);
        resin_x86_writer_log_reference_here (self, RESIN_X86_REFERENCE_ADDRESS, 4,
            arg->value.address);
      }
      else
      {
        resin_x86_writer_put_push_reg (self, arg->value.reg);
      }
    }
  }
  else
  {
    static const ResinX86Reg reg_for_arg_unix_64[6] = {
      RESIN_X86_RDI,
      RESIN_X86_RSI,
      RESIN_X86_RDX,
      RESIN_X86_RCX,
      RESIN_X86_R8,
      RESIN_X86_R9
    };
    static const ResinX86Reg reg_for_arg_unix_32[6] = {
      RESIN_X86_EDI,
      RESIN_X86_ESI,
      RESIN_X86_EDX,
      RESIN_X86_ECX,
      RESIN_X86_R8D,
      RESIN_X86_R9D
    };
    static const ResinX86Reg reg_for_arg_windows_64[4] = {
      RESIN_X86_RCX,
      RESIN_X86_RDX,
      RESIN_X86_R8,
      RESIN_X86_R9
    };
    static const ResinX86Reg reg_for_arg_windows_32[4] = {
      RESIN_X86_ECX,
      RESIN_X86_EDX,
      RESIN_X86_R8D,
      RESIN_X86_R9D
    };
    const ResinX86Reg * reg_for_arg_64, * reg_for_arg_32;
    gint reg_for_arg_count;

    if (self->target_abi == RESIN_ABI_UNIX)
    {
      reg_for_arg_64 = reg_for_arg_unix_64;
      reg_for_arg_32 = reg_for_arg_unix_32;
      reg_for_arg_count = G_N_ELEMENTS (reg_for_arg_unix_64);
    }
    else
    {
      reg_for_arg_64 = reg_for_arg_windows_64;
      reg_for_arg_32 = reg_for_arg_windows_32;
      reg_for_arg_count = G_N_ELEMENTS (reg_for_arg_windows_64);
    }

    for (arg_index = (gint) n_args - 1; arg_index >= 0; arg_index--)
    {
      const ResinArgument * arg = &args[arg_index];

      if (arg_index < reg_for_arg_count)
      {
        if (arg->type == RESIN_ARG_ADDRESS)
        {
          resin_x86_writer_put_mov_reg_address (self, reg_for_arg_64[arg_index],
              arg->value.address);
        }
        else if (resin_meta_reg_from_cpu_reg (arg->value.reg) !=
            resin_meta_reg_from_cpu_reg (reg_for_arg_64[arg_index]))
        {
          if (arg->value.reg >= RESIN_X86_EAX && arg->value.reg <= RESIN_X86_EIP)
          {
            resin_x86_writer_put_mov_reg_reg (self, reg_for_arg_32[arg_index],
                arg->value.reg);
          }
          else
          {
            resin_x86_writer_put_mov_reg_reg (self, reg_for_arg_64[arg_index],
                arg->value.reg);
          }
        }
      }
      else
      {
        if (arg->type == RESIN_ARG_ADDRESS)
        {
          resin_x86_writer_put_push_reg (self, RESIN_X86_XAX);
          resin_x86_writer_put_mov_reg_address (self, RESIN_X86_RAX,
              arg->value.address);
          resin_x86_writer_put_xchg_reg_reg_ptr (self, RESIN_X86_RAX, RESIN_X86_RSP);
        }
        else
        {
          resin_x86_writer_put_push_reg (self, arg->value.reg);
        }
      }
    }

    if (self->target_abi == RESIN_ABI_WINDOWS)
      resin_x86_writer_put_sub_reg_imm (self, RESIN_X86_RSP, 4 * 8);
  }
}

static void
resin_x86_writer_put_argument_list_setup_va (ResinX86Writer * self,
                                           ResinCallingConvention conv,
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
      arg->value.reg = va_arg (args, ResinX86Reg);
    else
      g_assert_not_reached ();
  }

  resin_x86_writer_put_argument_list_setup (self, conv, n_args, arg_values);
}

static void
resin_x86_writer_put_argument_list_teardown (ResinX86Writer * self,
                                           ResinCallingConvention conv,
                                           guint n_args)
{
  if (self->target_cpu == RESIN_CPU_IA32)
  {
    if (conv == RESIN_CALL_CAPI && n_args != 0)
    {
      resin_x86_writer_put_add_reg_imm (self, RESIN_X86_ESP,
          n_args * sizeof (guint32));
    }
  }
  else
  {
    if (self->target_abi == RESIN_ABI_WINDOWS)
      resin_x86_writer_put_add_reg_imm (self, RESIN_X86_RSP, MAX (n_args, 4) * 8);
    else if (n_args > 6)
      resin_x86_writer_put_add_reg_imm (self, RESIN_X86_RSP, (n_args - 6) * 8);
  }
}

static void
resin_x86_writer_put_aligned_argument_list_setup (ResinX86Writer * self,
                                                ResinCallingConvention conv,
                                                guint n_args,
                                                const ResinArgument * args)
{
  guint align_correction;

  align_correction =
      resin_x86_writer_get_needed_alignment_correction (self, n_args);
  if (align_correction != 0)
  {
    resin_x86_writer_put_sub_reg_imm (self, RESIN_X86_XSP, align_correction);
  }

  resin_x86_writer_put_argument_list_setup (self, conv, n_args, args);
}

static void
resin_x86_writer_put_aligned_argument_list_setup_va (ResinX86Writer * self,
                                                   ResinCallingConvention conv,
                                                   guint n_args,
                                                   va_list args)
{
  guint align_correction;

  align_correction =
      resin_x86_writer_get_needed_alignment_correction (self, n_args);
  if (align_correction != 0)
  {
    resin_x86_writer_put_sub_reg_imm (self, RESIN_X86_XSP, align_correction);
  }

  resin_x86_writer_put_argument_list_setup_va (self, conv, n_args, args);
}

static void
resin_x86_writer_put_aligned_argument_list_teardown (ResinX86Writer * self,
                                                   ResinCallingConvention conv,
                                                   guint n_args)
{
  guint align_correction;

  resin_x86_writer_put_argument_list_teardown (self, conv, n_args);

  align_correction =
      resin_x86_writer_get_needed_alignment_correction (self, n_args);
  if (align_correction != 0)
  {
    resin_x86_writer_put_add_reg_imm (self, RESIN_X86_XSP, align_correction);
  }
}

static guint
resin_x86_writer_get_needed_alignment_correction (ResinX86Writer * self,
                                                guint n_args)
{
  guint n_stack_args, pointer_size, stack_args_size, remainder;

  if (self->target_cpu == RESIN_CPU_IA32)
  {
    n_stack_args = n_args;

    pointer_size = 4;
  }
  else
  {
    if (self->target_abi == RESIN_ABI_UNIX)
      n_stack_args = (n_args > 6) ? n_args - 6 : 0;
    else
      n_stack_args = (n_args > 4) ? n_args - 4 : 0;

    pointer_size = 8;
  }

  stack_args_size = n_stack_args * pointer_size;

  remainder = stack_args_size % 16;

  return (remainder != 0) ? 16 - remainder : 0;
}

gboolean
resin_x86_writer_put_call_reg_offset_ptr_with_arguments (
    ResinX86Writer * self,
    ResinCallingConvention conv,
    ResinX86Reg reg,
    gssize offset,
    guint n_args,
    ...)
{
  va_list args;

  va_start (args, n_args);
  resin_x86_writer_put_argument_list_setup_va (self, conv, n_args, args);
  va_end (args);

  if (!resin_x86_writer_put_call_reg_offset_ptr (self, reg, offset))
    return FALSE;

  resin_x86_writer_put_argument_list_teardown (self, conv, n_args);

  return TRUE;
}

gboolean
resin_x86_writer_put_call_reg_offset_ptr_with_arguments_array (
    ResinX86Writer * self,
    ResinCallingConvention conv,
    ResinX86Reg reg,
    gssize offset,
    guint n_args,
    const ResinArgument * args)
{
  resin_x86_writer_put_argument_list_setup (self, conv, n_args, args);

  if (!resin_x86_writer_put_call_reg_offset_ptr (self, reg, offset))
    return FALSE;

  resin_x86_writer_put_argument_list_teardown (self, conv, n_args);

  return TRUE;
}

gboolean
resin_x86_writer_put_call_reg_offset_ptr_with_aligned_arguments (
    ResinX86Writer * self,
    ResinCallingConvention conv,
    ResinX86Reg reg,
    gssize offset,
    guint n_args,
    ...)
{
  va_list args;

  va_start (args, n_args);
  resin_x86_writer_put_aligned_argument_list_setup_va (self, conv, n_args, args);
  va_end (args);

  if (!resin_x86_writer_put_call_reg_offset_ptr (self, reg, offset))
    return FALSE;

  resin_x86_writer_put_aligned_argument_list_teardown (self, conv, n_args);

  return TRUE;
}

gboolean
resin_x86_writer_put_call_reg_offset_ptr_with_aligned_arguments_array (
    ResinX86Writer * self,
    ResinCallingConvention conv,
    ResinX86Reg reg,
    gssize offset,
    guint n_args,
    const ResinArgument * args)
{
  resin_x86_writer_put_aligned_argument_list_setup (self, conv, n_args, args);

  if (!resin_x86_writer_put_call_reg_offset_ptr (self, reg, offset))
    return FALSE;

  resin_x86_writer_put_aligned_argument_list_teardown (self, conv, n_args);

  return TRUE;
}

gboolean
resin_x86_writer_put_call_address (ResinX86Writer * self,
                                 ResinAddress address)
{
  ResinAddress slot;

  slot = resin_x86_writer_take_slot (self, address);
  if (slot != 0)
  {
    if (!resin_x86_writer_put_indirect_call (self, slot))
      return FALSE;
    resin_x86_writer_log_near_ptr_here (self, slot);
  }
  else if (resin_x86_writer_can_use_relative_form (self) &&
      resin_x86_writer_put_near_call (self, address))
  {
    resin_x86_writer_log_reference_here (self, RESIN_X86_REFERENCE_PC_RELATIVE, 4,
        address);
  }
  else
  {
    gconstpointer call_target_storage = self->code + 1;
    gconstpointer carry_on = self->code + 2;

    if (self->target_cpu != RESIN_CPU_AMD64)
      return FALSE;

    resin_x86_writer_put_call_indirect_label (self, call_target_storage);
    resin_x86_writer_put_jmp_short_label (self, carry_on);

    resin_x86_writer_put_label (self, call_target_storage);
    resin_store_u64 (self->code, address);
    resin_x86_writer_commit (self, 8);
    resin_x86_writer_log_reference_here (self, RESIN_X86_REFERENCE_ADDRESS, 8,
        address);

    resin_x86_writer_put_label (self, carry_on);
  }

  return TRUE;
}

static ResinAddress
resin_x86_writer_take_slot (ResinX86Writer * self,
                          ResinAddress value)
{
  if (self->addressing != RESIN_X86_ADDRESSING_SLOTTED ||
      self->target_cpu != RESIN_CPU_AMD64)
  {
    return 0;
  }

  return self->slot_func (self, value, self->slot_data);
}

static gboolean
resin_x86_writer_can_use_relative_form (ResinX86Writer * self)
{
  return self->addressing != RESIN_X86_ADDRESSING_ABSOLUTE ||
      self->target_cpu != RESIN_CPU_AMD64;
}

static gboolean
resin_x86_writer_put_near_call (ResinX86Writer * self,
                              ResinAddress target)
{
  gint64 distance;

  distance = (gssize) target - (gssize) (self->pc + 5);
  if (!RESIN_IS_WITHIN_INT32_RANGE (distance))
    return FALSE;

  self->code[0] = 0xe8;
  resin_store_s32 (self->code + 1, (gint32) distance);
  resin_x86_writer_commit (self, 5);

  return TRUE;
}

gboolean
resin_x86_writer_put_call_reg (ResinX86Writer * self,
                             ResinX86Reg reg)
{
  ResinX86RegInfo ri;

  resin_x86_writer_describe_cpu_reg (self, reg, &ri);

  if (self->target_cpu == RESIN_CPU_IA32)
  {
    if (ri.width != 32 || ri.index_is_extended)
      return FALSE;
  }
  else
  {
    if (ri.width != 64)
      return FALSE;
  }

  if (ri.index_is_extended)
    resin_x86_writer_put_u8 (self, 0x41);
  self->code[0] = 0xff;
  self->code[1] = 0xd0 | ri.index;
  resin_x86_writer_commit (self, 2);

  return TRUE;
}

gboolean
resin_x86_writer_put_call_reg_offset_ptr (ResinX86Writer * self,
                                        ResinX86Reg reg,
                                        gssize offset)
{
  ResinX86RegInfo ri;
  gboolean offset_fits_in_i8;

  resin_x86_writer_describe_cpu_reg (self, reg, &ri);

  offset_fits_in_i8 = RESIN_IS_WITHIN_INT8_RANGE (offset);

  if (self->target_cpu == RESIN_CPU_IA32)
  {
    if (ri.width != 32 || ri.index_is_extended)
      return FALSE;
  }
  else
  {
    if (ri.width != 64)
      return FALSE;
  }

  if (!resin_x86_writer_put_prefix_for_registers (self, &ri, 64, &ri, NULL))
    return FALSE;

  self->code[0] = 0xff;
  self->code[1] = (offset_fits_in_i8 ? 0x50 : 0x90) | ri.index;
  resin_x86_writer_commit (self, 2);

  if (resin_x86_base_requires_sib (&ri))
    resin_x86_writer_put_u8 (self, 0x24);

  if (offset_fits_in_i8)
  {
    resin_x86_writer_put_s8 (self, offset);
  }
  else
  {
    resin_store_s32 (self->code, offset);
    resin_x86_writer_commit (self, 4);
  }

  return TRUE;
}

gboolean
resin_x86_writer_put_call_indirect (ResinX86Writer * self,
                                  ResinAddress address)
{
  if (!resin_x86_writer_put_indirect_call (self, address))
    return FALSE;

  resin_x86_writer_log_near_ptr_here (self, address);

  return TRUE;
}

static gboolean
resin_x86_writer_put_indirect_call (ResinX86Writer * self,
                                  ResinAddress address)
{
  if (self->target_cpu == RESIN_CPU_AMD64)
  {
    gint64 distance = (gint64) address - (gint64) (self->pc + 6);

    if (!RESIN_IS_WITHIN_INT32_RANGE (distance))
      return FALSE;

    self->code[0] = 0xff;
    self->code[1] = 0x15;
    resin_store_s32 (self->code + 2, (gint32) distance);
  }
  else
  {
    self->code[0] = 0xff;
    self->code[1] = 0x15;
    resin_store_u32 (self->code + 2, address);
  }

  resin_x86_writer_commit (self, 6);

  return TRUE;
}

gboolean
resin_x86_writer_put_call_indirect_label (ResinX86Writer * self,
                                        gconstpointer label_id)
{
  if (!resin_x86_writer_put_indirect_call (self, self->pc))
    return FALSE;

  resin_x86_writer_add_label_reference_here (self, label_id,
      (self->target_cpu == RESIN_CPU_AMD64)
          ? RESIN_LREF_NEAR
          : RESIN_LREF_ABS);
  return TRUE;
}

void
resin_x86_writer_put_call_near_label (ResinX86Writer * self,
                                    gconstpointer label_id)
{
  resin_x86_writer_put_near_call (self, self->pc);
  resin_x86_writer_add_label_reference_here (self, label_id, RESIN_LREF_NEAR);
}

void
resin_x86_writer_put_leave (ResinX86Writer * self)
{
  resin_x86_writer_put_u8 (self, 0xc9);
}

void
resin_x86_writer_put_ret (ResinX86Writer * self)
{
  resin_x86_writer_put_u8 (self, 0xc3);
}

void
resin_x86_writer_put_ret_imm (ResinX86Writer * self,
                            guint16 imm_value)
{
  self->code[0] = 0xc2;
  resin_store_u16 (self->code + 1, imm_value);
  resin_x86_writer_commit (self, 3);
}

gboolean
resin_x86_writer_put_jmp_address (ResinX86Writer * self,
                                ResinAddress address)
{
  ResinAddress slot;
  gint64 distance;

  slot = resin_x86_writer_take_slot (self, address);
  if (slot != 0)
    return resin_x86_writer_put_jmp_near_ptr (self, slot);

  distance = (gssize) address - (gssize) (self->pc + 2);
  if (self->addressing != RESIN_X86_ADDRESSING_ABSOLUTE &&
      RESIN_IS_WITHIN_INT8_RANGE (distance))
  {
    self->code[0] = 0xeb;
    *((gint8 *) (self->code + 1)) = distance;
    resin_x86_writer_commit (self, 2);
    resin_x86_writer_log_reference_here (self, RESIN_X86_REFERENCE_PC_RELATIVE, 1,
        address);

    return TRUE;
  }

  distance = (gssize) address - (gssize) (self->pc + 5);
  if (resin_x86_writer_can_use_relative_form (self) &&
      RESIN_IS_WITHIN_INT32_RANGE (distance))
  {
    self->code[0] = 0xe9;
    resin_store_s32 (self->code + 1, (gint32) distance);
    resin_x86_writer_commit (self, 5);
    resin_x86_writer_log_reference_here (self, RESIN_X86_REFERENCE_PC_RELATIVE, 4,
        address);

    return TRUE;
  }

  if (self->target_cpu != RESIN_CPU_AMD64)
    return FALSE;

  self->code[0] = 0xff;
  self->code[1] = 0x25;
  resin_store_s32 (self->code + 2, 2); /* RIP + 2 */
  self->code[6] = 0x0f;
  self->code[7] = 0x0b;
  resin_store_u64 (self->code + 8, address);
  resin_x86_writer_commit (self, 16);
  resin_x86_writer_log_reference_here (self, RESIN_X86_REFERENCE_ADDRESS, 8,
      address);

  return TRUE;
}

static gboolean
resin_x86_writer_put_short_jmp (ResinX86Writer * self,
                              gconstpointer target)
{
  gint64 distance;

  distance = (gssize) target - (gssize) (self->pc + 2);
  if (!RESIN_IS_WITHIN_INT8_RANGE (distance))
    return FALSE;

  self->code[0] = 0xeb;
  *((gint8 *) (self->code + 1)) = distance;
  resin_x86_writer_commit (self, 2);

  return TRUE;
}

static gboolean
resin_x86_writer_put_near_jmp (ResinX86Writer * self,
                             gconstpointer target)
{
  gint64 distance;

  distance = (gssize) target - (gssize) (self->pc + 5);

  if (RESIN_IS_WITHIN_INT32_RANGE (distance))
  {
    self->code[0] = 0xe9;
    resin_store_s32 (self->code + 1, distance);
    resin_x86_writer_commit (self, 5);
  }
  else
  {
    if (self->target_cpu != RESIN_CPU_AMD64)
      return FALSE;

    self->code[0] = 0xff;                               /* JMP [RIP + 2] */
    self->code[1] = 0x25;
    resin_store_s32 (self->code + 2, 2);  /* RIP + 2 */

    self->code[6] = 0x0f;                               /* UD2 */
    self->code[7] = 0x0b;

    resin_store_u64 (self->code + 8, GPOINTER_TO_SIZE (target));
    resin_x86_writer_commit (self, 16);
  }

  return TRUE;
}

void
resin_x86_writer_put_jmp_short_label (ResinX86Writer * self,
                                    gconstpointer label_id)
{
  resin_x86_writer_put_short_jmp (self, GSIZE_TO_POINTER (self->pc));
  resin_x86_writer_add_label_reference_here (self, label_id, RESIN_LREF_SHORT);
}

void
resin_x86_writer_put_jmp_near_label (ResinX86Writer * self,
                                   gconstpointer label_id)
{
  resin_x86_writer_put_near_jmp (self, GSIZE_TO_POINTER (self->pc));
  resin_x86_writer_add_label_reference_here (self, label_id, RESIN_LREF_NEAR);
}

gboolean
resin_x86_writer_put_jmp_reg (ResinX86Writer * self,
                            ResinX86Reg reg)
{
  ResinX86RegInfo ri;

  resin_x86_writer_describe_cpu_reg (self, reg, &ri);

  if (self->target_cpu == RESIN_CPU_IA32)
  {
    if (ri.width != 32 || ri.index_is_extended)
      return FALSE;
  }
  else
  {
    if (ri.width != 64)
      return FALSE;
  }

  if (!resin_x86_writer_put_prefix_for_registers (self, &ri, 64, &ri, NULL))
    return FALSE;

  self->code[0] = 0xff;
  self->code[1] = 0xe0 | ri.index;
  resin_x86_writer_commit (self, 2);

  resin_x86_writer_put_ud2 (self);

  return TRUE;
}

gboolean
resin_x86_writer_put_jmp_reg_ptr (ResinX86Writer * self,
                                ResinX86Reg reg)
{
  ResinX86RegInfo ri;

  resin_x86_writer_describe_cpu_reg (self, reg, &ri);

  if (self->target_cpu == RESIN_CPU_IA32)
  {
    if (ri.width != 32 || ri.index_is_extended)
      return FALSE;
  }
  else
  {
    if (ri.width != 64)
      return FALSE;
  }

  if (!resin_x86_writer_put_prefix_for_registers (self, &ri, 64, &ri, NULL))
    return FALSE;

  resin_x86_writer_put_u8 (self, 0xff);
  resin_x86_writer_put_base_ptr_operand (self, 4, &ri);

  resin_x86_writer_put_ud2 (self);

  return TRUE;
}

gboolean
resin_x86_writer_put_jmp_reg_offset_ptr (ResinX86Writer * self,
                                       ResinX86Reg reg,
                                       gssize offset)
{
  ResinX86RegInfo ri;
  gboolean offset_fits_in_i8;

  resin_x86_writer_describe_cpu_reg (self, reg, &ri);

  offset_fits_in_i8 = RESIN_IS_WITHIN_INT8_RANGE (offset);

  if (self->target_cpu == RESIN_CPU_IA32)
  {
    if (ri.width != 32 || ri.index_is_extended)
      return FALSE;
  }
  else
  {
    if (ri.width != 64)
      return FALSE;
  }

  if (!resin_x86_writer_put_prefix_for_registers (self, &ri, 64, &ri, NULL))
    return FALSE;

  self->code[0] = 0xff;
  self->code[1] = (offset_fits_in_i8 ? 0x60 : 0xa0) | ri.index;
  resin_x86_writer_commit (self, 2);

  if (resin_x86_base_requires_sib (&ri))
    resin_x86_writer_put_u8 (self, 0x24);

  if (offset_fits_in_i8)
  {
    resin_x86_writer_put_s8 (self, offset);
  }
  else
  {
    resin_store_s32 (self->code, offset);
    resin_x86_writer_commit (self, 4);
  }

  resin_x86_writer_put_ud2 (self);

  return TRUE;
}

gboolean
resin_x86_writer_put_jmp_near_ptr (ResinX86Writer * self,
                                 ResinAddress address)
{
  self->code[0] = 0xff;
  self->code[1] = 0x25;

  if (self->target_cpu == RESIN_CPU_IA32)
  {
    if (address > G_MAXUINT32)
      return FALSE;
    resin_store_u32 (self->code + 2, (guint32) address);
  }
  else
  {
    gint64 distance = (gint64) address - (gint64) (self->pc + 6);
    if (distance < G_MININT32 || distance > G_MAXINT32)
      return FALSE;
    resin_store_s32 (self->code + 2, (gint32) distance);
  }

  resin_x86_writer_commit (self, 6);
  resin_x86_writer_log_near_ptr_here (self, address);

  resin_x86_writer_put_ud2 (self);

  return TRUE;
}

/*
 * This instruction causes a UD exception when executed, which isn't very
 * useful, however its presence also stalls the branch predictor. e.g. if the
 * CPU encounters a `JMP [reg]` instruction, and there is no entry in its branch
 * target buffer (cache of previous branches) it will assume that execution
 * continues with the next instruction (which is where compilers will typically
 * place the most common branch of a switch statement). However, in most cases
 * (e.g. Stalker) such indirect branches will typically be used to divert
 * control flow to an address which can only be determined at runtime. As such
 * by following these branches with `UD2`, we can prevent the speculative
 * execution of subsequent instructions and hence the overhead of unwinding
 * them.
 */
static void
resin_x86_writer_put_ud2 (ResinX86Writer * self)
{
  resin_x86_writer_put_u8 (self, 0x0f);
  resin_x86_writer_put_u8 (self, 0x0b);
}

gboolean
resin_x86_writer_put_jcc_short (ResinX86Writer * self,
                              x86_insn instruction_id,
                              gconstpointer target,
                              ResinBranchHint hint)
{
  if (!resin_x86_writer_put_short_jcc (self, instruction_id, target, hint))
    return FALSE;

  resin_x86_writer_log_reference_here (self, RESIN_X86_REFERENCE_PC_RELATIVE, 1,
      RESIN_ADDRESS (target));

  return TRUE;
}

static gboolean
resin_x86_writer_put_short_jcc (ResinX86Writer * self,
                              x86_insn instruction_id,
                              gconstpointer target,
                              ResinBranchHint hint)
{
  gssize distance;

  if (hint != RESIN_NO_HINT)
    resin_x86_writer_put_u8 (self, (hint == RESIN_LIKELY) ? 0x3e : 0x2e);
  self->code[0] = resin_get_jcc_opcode (instruction_id);
  distance = (gssize) target - (gssize) (self->pc + 2);
  if (!RESIN_IS_WITHIN_INT8_RANGE (distance))
    return FALSE;
  *((gint8 *) (self->code + 1)) = distance;
  resin_x86_writer_commit (self, 2);

  return TRUE;
}

gboolean
resin_x86_writer_put_jcc_near (ResinX86Writer * self,
                             x86_insn instruction_id,
                             gconstpointer target,
                             ResinBranchHint hint)
{
  if (!resin_x86_writer_put_near_jcc (self, instruction_id, target, hint))
    return FALSE;

  resin_x86_writer_log_reference_here (self, RESIN_X86_REFERENCE_PC_RELATIVE, 4,
      RESIN_ADDRESS (target));

  return TRUE;
}

static gboolean
resin_x86_writer_put_near_jcc (ResinX86Writer * self,
                             x86_insn instruction_id,
                             gconstpointer target,
                             ResinBranchHint hint)
{
  gssize distance;

  if (hint != RESIN_NO_HINT)
    resin_x86_writer_put_u8 (self, (hint == RESIN_LIKELY) ? 0x3e : 0x2e);
  self->code[0] = 0x0f;
  self->code[1] = 0x10 + resin_get_jcc_opcode (instruction_id);
  distance = (gssize) target - (gssize) (self->pc + 6);
  if (!RESIN_IS_WITHIN_INT32_RANGE (distance))
    return FALSE;
  resin_store_s32 (self->code + 2, distance);
  resin_x86_writer_commit (self, 6);

  return TRUE;
}

void
resin_x86_writer_put_jcc_short_label (ResinX86Writer * self,
                                    x86_insn instruction_id,
                                    gconstpointer label_id,
                                    ResinBranchHint hint)
{
  resin_x86_writer_put_short_jcc (self, instruction_id,
      GSIZE_TO_POINTER (self->pc), hint);
  resin_x86_writer_add_label_reference_here (self, label_id, RESIN_LREF_SHORT);
}

void
resin_x86_writer_put_jcc_near_label (ResinX86Writer * self,
                                   x86_insn instruction_id,
                                   gconstpointer label_id,
                                   ResinBranchHint hint)
{
  resin_x86_writer_put_near_jcc (self, instruction_id,
      GSIZE_TO_POINTER (self->pc), hint);
  resin_x86_writer_add_label_reference_here (self, label_id, RESIN_LREF_NEAR);
}

static gboolean
resin_x86_writer_put_add_or_sub_reg_imm (ResinX86Writer * self,
                                       ResinX86Reg reg,
                                       gssize imm_value,
                                       gboolean add)
{
  ResinX86RegInfo ri;
  gboolean immediate_fits_in_i8;

  resin_x86_writer_describe_cpu_reg (self, reg, &ri);

  immediate_fits_in_i8 = RESIN_IS_WITHIN_INT8_RANGE (imm_value);

  if (!resin_x86_writer_put_prefix_for_registers (self, &ri, 32, &ri, NULL))
    return FALSE;

  if (ri.meta == RESIN_X86_META_XAX && !immediate_fits_in_i8)
  {
    resin_x86_writer_put_u8 (self, add ? 0x05 : 0x2d);
  }
  else
  {
    self->code[0] = immediate_fits_in_i8 ? 0x83 : 0x81;
    self->code[1] = (add ? 0xc0 : 0xe8) | ri.index;
    resin_x86_writer_commit (self, 2);
  }

  if (immediate_fits_in_i8)
  {
    resin_x86_writer_put_s8 (self, imm_value);
  }
  else
  {
    resin_store_s32 (self->code, imm_value);
    resin_x86_writer_commit (self, 4);
  }

  return TRUE;
}

gboolean
resin_x86_writer_put_add_reg_imm (ResinX86Writer * self,
                                ResinX86Reg reg,
                                gssize imm_value)
{
  return resin_x86_writer_put_add_or_sub_reg_imm (self, reg, imm_value, TRUE);
}

gboolean
resin_x86_writer_put_add_reg_reg (ResinX86Writer * self,
                                ResinX86Reg dst_reg,
                                ResinX86Reg src_reg)
{
  ResinX86RegInfo dst, src;

  resin_x86_writer_describe_cpu_reg (self, dst_reg, &dst);
  resin_x86_writer_describe_cpu_reg (self, src_reg, &src);

  if (src.width != dst.width)
    return FALSE;

  if (!resin_x86_writer_put_prefix_for_registers (self, &dst, 32, &dst, &src,
      NULL))
    return FALSE;

  self->code[0] = 0x01;
  self->code[1] = 0xc0 | (src.index << 3) | dst.index;
  resin_x86_writer_commit (self, 2);

  return TRUE;
}

gboolean
resin_x86_writer_put_add_reg_near_ptr (ResinX86Writer * self,
                                     ResinX86Reg dst_reg,
                                     ResinAddress src_address)
{
  ResinX86RegInfo dst;

  resin_x86_writer_describe_cpu_reg (self, dst_reg, &dst);

  if (!resin_x86_writer_put_prefix_for_reg_info (self, &dst, 1))
    return FALSE;

  self->code[0] = 0x03;
  self->code[1] = 0x05 | (dst.index << 3);
  resin_x86_writer_commit (self, 2);

  if (self->target_cpu == RESIN_CPU_IA32)
  {
    if (src_address > G_MAXUINT32)
      return FALSE;
    resin_store_u32 (self->code, (guint32) src_address);
  }
  else
  {
    gint64 distance = (gint64) src_address - (gint64) (self->pc + 4);
    if (distance < G_MININT32 || distance > G_MAXINT32)
      return FALSE;
    resin_store_s32 (self->code, (gint32) distance);
  }
  resin_x86_writer_commit (self, 4);
  resin_x86_writer_log_near_ptr_here (self, src_address);

  return TRUE;
}

gboolean
resin_x86_writer_put_sub_reg_imm (ResinX86Writer * self,
                                ResinX86Reg reg,
                                gssize imm_value)
{
  return resin_x86_writer_put_add_or_sub_reg_imm (self, reg, imm_value, FALSE);
}

gboolean
resin_x86_writer_put_sub_reg_reg (ResinX86Writer * self,
                                ResinX86Reg dst_reg,
                                ResinX86Reg src_reg)
{
  ResinX86RegInfo dst, src;

  resin_x86_writer_describe_cpu_reg (self, dst_reg, &dst);
  resin_x86_writer_describe_cpu_reg (self, src_reg, &src);

  if (src.width != dst.width)
    return FALSE;

  if (!resin_x86_writer_put_prefix_for_registers (self, &dst, 32, &dst, &src,
      NULL))
    return FALSE;

  self->code[0] = 0x29;
  self->code[1] = 0xc0 | (src.index << 3) | dst.index;
  resin_x86_writer_commit (self, 2);

  return TRUE;
}

gboolean
resin_x86_writer_put_sub_reg_near_ptr (ResinX86Writer * self,
                                     ResinX86Reg dst_reg,
                                     ResinAddress src_address)
{
  ResinX86RegInfo dst;

  resin_x86_writer_describe_cpu_reg (self, dst_reg, &dst);

  if (!resin_x86_writer_put_prefix_for_reg_info (self, &dst, 1))
    return FALSE;

  self->code[0] = 0x2b;
  self->code[1] = 0x05 | (dst.index << 3);
  resin_x86_writer_commit (self, 2);

  if (self->target_cpu == RESIN_CPU_IA32)
  {
    if (src_address > G_MAXUINT32)
      return FALSE;
    resin_store_u32 (self->code, (guint32) src_address);
  }
  else
  {
    gint64 distance = (gint64) src_address - (gint64) (self->pc + 4);
    if (distance < G_MININT32 || distance > G_MAXINT32)
      return FALSE;
    resin_store_s32 (self->code, (gint32) distance);
  }
  resin_x86_writer_commit (self, 4);
  resin_x86_writer_log_near_ptr_here (self, src_address);

  return TRUE;
}

gboolean
resin_x86_writer_put_inc_reg (ResinX86Writer * self,
                            ResinX86Reg reg)
{
  ResinX86RegInfo ri;

  resin_x86_writer_describe_cpu_reg (self, reg, &ri);

  if (self->target_cpu != RESIN_CPU_AMD64 &&
      (ri.width != 32 || ri.index_is_extended))
  {
    return FALSE;
  }

  if (!resin_x86_writer_put_prefix_for_registers (self, &ri, 32, &ri, NULL))
    return FALSE;

  self->code[0] = 0xff;
  self->code[1] = 0xc0 | ri.index;
  resin_x86_writer_commit (self, 2);

  return TRUE;
}

gboolean
resin_x86_writer_put_dec_reg (ResinX86Writer * self,
                            ResinX86Reg reg)
{
  ResinX86RegInfo ri;

  resin_x86_writer_describe_cpu_reg (self, reg, &ri);

  if (self->target_cpu != RESIN_CPU_AMD64 &&
      (ri.width != 32 || ri.index_is_extended))
  {
    return FALSE;
  }

  if (!resin_x86_writer_put_prefix_for_registers (self, &ri, 32, &ri, NULL))
    return FALSE;

  self->code[0] = 0xff;
  self->code[1] = 0xc8 | ri.index;
  resin_x86_writer_commit (self, 2);

  return TRUE;
}

static gboolean
resin_x86_writer_put_inc_or_dec_reg_ptr (ResinX86Writer * self,
                                       ResinX86PtrTarget target,
                                       ResinX86Reg reg,
                                       gboolean increment)
{
  ResinX86RegInfo ri;

  resin_x86_writer_describe_cpu_reg (self, reg, &ri);

  if (self->target_cpu == RESIN_CPU_IA32)
  {
    if (ri.width != 32 || ri.index_is_extended)
      return FALSE;
  }
  else
  {
    if (target == RESIN_X86_PTR_QWORD)
      resin_x86_writer_put_u8 (self, 0x48 | (ri.index_is_extended ? 0x01 : 0x00));
    else if (ri.index_is_extended)
      resin_x86_writer_put_u8 (self, 0x41);
  }

  switch (target)
  {
    case RESIN_X86_PTR_BYTE:
      resin_x86_writer_put_u8 (self, 0xfe);
      break;
    case RESIN_X86_PTR_QWORD:
      if (self->target_cpu != RESIN_CPU_AMD64)
        return FALSE;
    case RESIN_X86_PTR_DWORD:
      resin_x86_writer_put_u8 (self, 0xff);
      break;
  }

  resin_x86_writer_put_base_ptr_operand (self, increment ? 0 : 1, &ri);

  return TRUE;
}

gboolean
resin_x86_writer_put_inc_reg_ptr (ResinX86Writer * self,
                                ResinX86PtrTarget target,
                                ResinX86Reg reg)
{
  return resin_x86_writer_put_inc_or_dec_reg_ptr (self, target, reg, TRUE);
}

gboolean
resin_x86_writer_put_dec_reg_ptr (ResinX86Writer * self,
                                ResinX86PtrTarget target,
                                ResinX86Reg reg)
{
  return resin_x86_writer_put_inc_or_dec_reg_ptr (self, target, reg, FALSE);
}

gboolean
resin_x86_writer_put_lock_xadd_reg_ptr_reg (ResinX86Writer * self,
                                          ResinX86Reg dst_reg,
                                          ResinX86Reg src_reg)
{
  ResinX86RegInfo dst, src;

  resin_x86_writer_describe_cpu_reg (self, dst_reg, &dst);
  resin_x86_writer_describe_cpu_reg (self, src_reg, &src);

  resin_x86_writer_put_u8 (self, 0xf0); /* lock prefix */

  if (!resin_x86_writer_put_prefix_for_registers (self, &src, 32, &dst, &src,
      NULL))
    return FALSE;

  self->code[0] = 0x0f;
  self->code[1] = 0xc1;
  resin_x86_writer_commit (self, 2);
  resin_x86_writer_put_base_ptr_operand (self, src.index, &dst);

  return TRUE;
}

gboolean
resin_x86_writer_put_lock_cmpxchg_reg_ptr_reg (ResinX86Writer * self,
                                             ResinX86Reg dst_reg,
                                             ResinX86Reg src_reg)
{
  ResinX86RegInfo dst, src;

  resin_x86_writer_describe_cpu_reg (self, dst_reg, &dst);
  resin_x86_writer_describe_cpu_reg (self, src_reg, &src);

  if (self->target_cpu == RESIN_CPU_IA32)
  {
    if (dst.width != 32)
      return FALSE;
  }
  else
  {
    if (dst.width != 64)
      return FALSE;
  }
  if (dst.index_is_extended)
    return FALSE;
  if (src.width != 32 || src.index_is_extended)
    return FALSE;

  self->code[0] = 0xf0; /* lock prefix */
  self->code[1] = 0x0f;
  self->code[2] = 0xb1;
  resin_x86_writer_commit (self, 3);
  resin_x86_writer_put_base_ptr_operand (self, src.index, &dst);

  return TRUE;
}

static gboolean
resin_x86_writer_put_lock_inc_or_dec_imm32_ptr (ResinX86Writer * self,
                                              gpointer target,
                                              gboolean increment)
{
  self->code[0] = 0xf0;
  self->code[1] = 0xff;
  self->code[2] = increment ? 0x05 : 0x0d;

  if (self->target_cpu == RESIN_CPU_IA32)
  {
    resin_store_u32 (self->code + 3, GPOINTER_TO_SIZE (target));
  }
  else
  {
    gint64 distance = (gssize) target - (gssize) (self->pc + 7);
    if (!RESIN_IS_WITHIN_INT32_RANGE (distance))
      return FALSE;
    resin_store_s32 (self->code + 3, distance);
  }

  resin_x86_writer_commit (self, 7);
  resin_x86_writer_log_near_ptr_here (self, RESIN_ADDRESS (target));

  return TRUE;
}

gboolean
resin_x86_writer_put_lock_inc_imm32_ptr (ResinX86Writer * self,
                                       gpointer target)
{
  return resin_x86_writer_put_lock_inc_or_dec_imm32_ptr (self, target, TRUE);
}

gboolean
resin_x86_writer_put_lock_dec_imm32_ptr (ResinX86Writer * self,
                                       gpointer target)
{
  return resin_x86_writer_put_lock_inc_or_dec_imm32_ptr (self, target, FALSE);
}

gboolean
resin_x86_writer_put_and_reg_reg (ResinX86Writer * self,
                                ResinX86Reg dst_reg,
                                ResinX86Reg src_reg)
{
  ResinX86RegInfo dst, src;

  resin_x86_writer_describe_cpu_reg (self, dst_reg, &dst);
  resin_x86_writer_describe_cpu_reg (self, src_reg, &src);

  if (dst.width != src.width)
    return FALSE;
  if (dst.index_is_extended || src.index_is_extended)
    return FALSE;

  if (!resin_x86_writer_put_prefix_for_reg_info (self, &dst, 0))
    return FALSE;

  self->code[0] = 0x21;
  self->code[1] = 0xc0 | (src.index << 3) | dst.index;
  resin_x86_writer_commit (self, 2);

  return TRUE;
}

gboolean
resin_x86_writer_put_and_reg_u32 (ResinX86Writer * self,
                                ResinX86Reg reg,
                                guint32 imm_value)
{
  ResinX86RegInfo ri;

  resin_x86_writer_describe_cpu_reg (self, reg, &ri);

  if (!resin_x86_writer_put_prefix_for_registers (self, &ri, 32, &ri, NULL))
    return FALSE;

  if (ri.meta == RESIN_X86_META_XAX)
  {
    self->code[0] = 0x25;
    resin_store_u32 (self->code + 1, imm_value);
    resin_x86_writer_commit (self, 5);
  }
  else
  {
    self->code[0] = 0x81;
    self->code[1] = 0xe0 | ri.index;
    resin_store_u32 (self->code + 2, imm_value);
    resin_x86_writer_commit (self, 6);
  }

  return TRUE;
}

gboolean
resin_x86_writer_put_shl_reg_u8 (ResinX86Writer * self,
                               ResinX86Reg reg,
                               guint8 imm_value)
{
  ResinX86RegInfo ri;

  resin_x86_writer_describe_cpu_reg (self, reg, &ri);

  if (!resin_x86_writer_put_prefix_for_registers (self, &ri, 32, &ri, NULL))
    return FALSE;

  self->code[0] = 0xc1;
  self->code[1] = 0xe0 | ri.index;
  self->code[2] = imm_value;
  resin_x86_writer_commit (self, 3);

  return TRUE;
}

gboolean
resin_x86_writer_put_shr_reg_u8 (ResinX86Writer * self,
                               ResinX86Reg reg,
                               guint8 imm_value)
{
  ResinX86RegInfo ri;

  resin_x86_writer_describe_cpu_reg (self, reg, &ri);

  if (!resin_x86_writer_put_prefix_for_registers (self, &ri, 32, &ri, NULL))
    return FALSE;

  self->code[0] = 0xc1;
  self->code[1] = 0xe8 | ri.index;
  self->code[2] = imm_value;
  resin_x86_writer_commit (self, 3);

  return TRUE;
}

gboolean
resin_x86_writer_put_xor_reg_reg (ResinX86Writer * self,
                                ResinX86Reg dst_reg,
                                ResinX86Reg src_reg)
{
  ResinX86RegInfo dst, src;

  resin_x86_writer_describe_cpu_reg (self, dst_reg, &dst);
  resin_x86_writer_describe_cpu_reg (self, src_reg, &src);

  if (dst.width != src.width)
    return FALSE;
  if (dst.index_is_extended || src.index_is_extended)
    return FALSE;

  if (!resin_x86_writer_put_prefix_for_reg_info (self, &dst, 0))
    return FALSE;

  self->code[0] = 0x31;
  self->code[1] = 0xc0 | (src.index << 3) | dst.index;
  resin_x86_writer_commit (self, 2);

  return TRUE;
}

gboolean
resin_x86_writer_put_bswap_reg (ResinX86Writer * self,
                              ResinX86Reg reg)
{
  ResinX86RegInfo ri;

  resin_x86_writer_describe_cpu_reg (self, reg, &ri);

  if (ri.width != 32 && ri.width != 64)
    return FALSE;

  if (!resin_x86_writer_put_prefix_for_registers (self, &ri, 32, &ri, NULL))
    return FALSE;

  self->code[0] = 0x0f;
  self->code[1] = 0xc8 | ri.index;
  resin_x86_writer_commit (self, 2);

  return TRUE;
}

gboolean
resin_x86_writer_put_mov_reg_reg (ResinX86Writer * self,
                                ResinX86Reg dst_reg,
                                ResinX86Reg src_reg)
{
  ResinX86RegInfo dst, src;

  resin_x86_writer_describe_cpu_reg (self, dst_reg, &dst);
  resin_x86_writer_describe_cpu_reg (self, src_reg, &src);

  if (dst.width != src.width)
    return FALSE;

  if (!resin_x86_writer_put_prefix_for_registers (self, &dst, 32, &dst, &src,
      NULL))
    return FALSE;

  self->code[0] = 0x89;
  self->code[1] = 0xc0 | (src.index << 3) | dst.index;
  resin_x86_writer_commit (self, 2);

  return TRUE;
}

gboolean
resin_x86_writer_put_mov_reg_u32 (ResinX86Writer * self,
                                ResinX86Reg dst_reg,
                                guint32 imm_value)
{
  ResinX86RegInfo dst;

  resin_x86_writer_describe_cpu_reg (self, dst_reg, &dst);

  if (dst.width != 32)
    return FALSE;

  if (!resin_x86_writer_put_prefix_for_reg_info (self, &dst, 0))
    return FALSE;

  self->code[0] = 0xb8 | dst.index;
  resin_store_u32 (self->code + 1, imm_value);
  resin_x86_writer_commit (self, 5);

  return TRUE;
}

gboolean
resin_x86_writer_put_mov_reg_u64 (ResinX86Writer * self,
                                ResinX86Reg dst_reg,
                                guint64 imm_value)
{
  ResinX86RegInfo dst;

  if (self->target_cpu != RESIN_CPU_AMD64)
    return FALSE;

  resin_x86_writer_describe_cpu_reg (self, dst_reg, &dst);

  if (dst.width != 64)
    return FALSE;

  if (!resin_x86_writer_put_prefix_for_reg_info (self, &dst, 0))
    return FALSE;

  self->code[0] = 0xb8 | dst.index;
  resin_store_u64 (self->code + 1, imm_value);
  resin_x86_writer_commit (self, 9);

  return TRUE;
}

void
resin_x86_writer_put_mov_reg_address (ResinX86Writer * self,
                                    ResinX86Reg dst_reg,
                                    ResinAddress address)
{
  ResinX86RegInfo dst;
  ResinAddress slot;

  resin_x86_writer_describe_cpu_reg (self, dst_reg, &dst);

  if (dst.width == 32)
  {
    resin_x86_writer_put_mov_reg_u32 (self, dst_reg, (guint32) address);
    resin_x86_writer_log_reference_here (self, RESIN_X86_REFERENCE_ADDRESS, 4,
        address);
    return;
  }

  if (self->addressing == RESIN_X86_ADDRESSING_SLOTTED)
  {
    slot = resin_x86_writer_take_slot (self, address);
    if (slot != 0)
    {
      resin_x86_writer_put_mov_reg_near_ptr (self, dst_reg, slot);
      return;
    }

    if (resin_x86_writer_put_lea_reg_near_address (self, &dst, address))
      return;
  }

  resin_x86_writer_put_mov_reg_u64 (self, dst_reg, (guint64) address);
  resin_x86_writer_log_reference_here (self, RESIN_X86_REFERENCE_ADDRESS, 8,
      address);
}

static gboolean
resin_x86_writer_put_lea_reg_near_address (ResinX86Writer * self,
                                         const ResinX86RegInfo * dst,
                                         ResinAddress address)
{
  gint64 distance;

  distance = (gint64) address - (gint64) (self->pc + 7);
  if (!RESIN_IS_WITHIN_INT32_RANGE (distance))
    return FALSE;

  self->code[0] = 0x48 | (dst->index_is_extended ? 0x04 : 0x00);
  self->code[1] = 0x8d;
  self->code[2] = (dst->index << 3) | 0x05;
  resin_store_s32 (self->code + 3, (gint32) distance);
  resin_x86_writer_commit (self, 7);
  resin_x86_writer_log_reference_here (self, RESIN_X86_REFERENCE_PC_RELATIVE, 4,
      address);

  return TRUE;
}

void
resin_x86_writer_put_mov_reg_ptr_u32 (ResinX86Writer * self,
                                    ResinX86Reg dst_reg,
                                    guint32 imm_value)
{
  resin_x86_writer_put_mov_reg_offset_ptr_u32 (self, dst_reg, 0, imm_value);
}

gboolean
resin_x86_writer_put_mov_reg_offset_ptr_u32 (ResinX86Writer * self,
                                           ResinX86Reg dst_reg,
                                           gssize dst_offset,
                                           guint32 imm_value)
{
  ResinX86RegInfo dst;
  gboolean offset_fits_in_i8;

  resin_x86_writer_describe_cpu_reg (self, dst_reg, &dst);

  if (self->target_cpu == RESIN_CPU_IA32)
  {
    if (dst.width != 32 || dst.index_is_extended)
      return FALSE;
  }
  else
  {
    if (dst.width != 64)
      return FALSE;
  }

  offset_fits_in_i8 = RESIN_IS_WITHIN_INT8_RANGE (dst_offset);

  if (dst.index_is_extended)
    resin_x86_writer_put_u8 (self, 0x41);

  resin_x86_writer_put_u8 (self, 0xc7);

  if (dst_offset == 0)
  {
    resin_x86_writer_put_base_ptr_operand (self, 0, &dst);
  }
  else
  {
    resin_x86_writer_put_u8 (self,
        (offset_fits_in_i8 ? 0x40 : 0x80) | dst.index);

    if (resin_x86_base_requires_sib (&dst))
      resin_x86_writer_put_u8 (self, 0x24);

    if (offset_fits_in_i8)
    {
      resin_x86_writer_put_u8 (self, dst_offset);
    }
    else
    {
      resin_store_s32 (self->code, dst_offset);
      resin_x86_writer_commit (self, 4);
    }
  }

  resin_store_u32 (self->code, imm_value);
  resin_x86_writer_commit (self, 4);

  return TRUE;
}

void
resin_x86_writer_put_mov_reg_ptr_reg (ResinX86Writer * self,
                                    ResinX86Reg dst_reg,
                                    ResinX86Reg src_reg)
{
  resin_x86_writer_put_mov_reg_offset_ptr_reg (self, dst_reg, 0, src_reg);
}

gboolean
resin_x86_writer_put_mov_reg_offset_ptr_reg (ResinX86Writer * self,
                                           ResinX86Reg dst_reg,
                                           gssize dst_offset,
                                           ResinX86Reg src_reg)
{
  ResinX86RegInfo dst, src;
  gboolean offset_fits_in_i8;

  resin_x86_writer_describe_cpu_reg (self, dst_reg, &dst);
  resin_x86_writer_describe_cpu_reg (self, src_reg, &src);

  if (self->target_cpu == RESIN_CPU_IA32)
  {
    if (dst.width != 32 || src.width != 32)
      return FALSE;
  }
  else
  {
    if (dst.width != 64)
      return FALSE;
  }

  offset_fits_in_i8 = RESIN_IS_WITHIN_INT8_RANGE (dst_offset);

  if (!resin_x86_writer_put_prefix_for_registers (self, &src, 32, &dst, &src,
      NULL))
    return FALSE;

  resin_x86_writer_put_u8 (self, 0x89);

  if (dst_offset == 0)
  {
    resin_x86_writer_put_base_ptr_operand (self, src.index, &dst);
  }
  else
  {
    resin_x86_writer_put_u8 (self, (offset_fits_in_i8 ? 0x40 : 0x80) |
        (src.index << 3) | dst.index);

    if (resin_x86_base_requires_sib (&dst))
      resin_x86_writer_put_u8 (self, 0x24);

    if (offset_fits_in_i8)
    {
      resin_x86_writer_put_s8 (self, dst_offset);
    }
    else
    {
      resin_store_s32 (self->code, dst_offset);
      resin_x86_writer_commit (self, 4);
    }
  }

  return TRUE;
}

void
resin_x86_writer_put_mov_reg_reg_ptr (ResinX86Writer * self,
                                    ResinX86Reg dst_reg,
                                    ResinX86Reg src_reg)
{
  resin_x86_writer_put_mov_reg_reg_offset_ptr (self, dst_reg, src_reg, 0);
}

gboolean
resin_x86_writer_put_mov_reg_reg_offset_ptr (ResinX86Writer * self,
                                           ResinX86Reg dst_reg,
                                           ResinX86Reg src_reg,
                                           gssize src_offset)
{
  ResinX86RegInfo dst, src;
  gboolean offset_fits_in_i8;

  resin_x86_writer_describe_cpu_reg (self, dst_reg, &dst);
  resin_x86_writer_describe_cpu_reg (self, src_reg, &src);

  if (self->target_cpu == RESIN_CPU_IA32)
  {
    if (dst.width != 32 || src.width != 32)
      return FALSE;
  }
  else
  {
    if (src.width != 64)
      return FALSE;
  }

  offset_fits_in_i8 = RESIN_IS_WITHIN_INT8_RANGE (src_offset);

  if (!resin_x86_writer_put_prefix_for_registers (self, &dst, 32, &src, &dst,
      NULL))
    return FALSE;

  self->code[0] = 0x8b;
  self->code[1] = ((offset_fits_in_i8) ? 0x40 : 0x80)
      | (dst.index << 3) | src.index;
  resin_x86_writer_commit (self, 2);

  if (resin_x86_base_requires_sib (&src))
    resin_x86_writer_put_u8 (self, 0x24);

  if (offset_fits_in_i8)
  {
    resin_x86_writer_put_s8 (self, src_offset);
  }
  else
  {
    resin_store_s32 (self->code, src_offset);
    resin_x86_writer_commit (self, 4);
  }

  return TRUE;
}

gboolean
resin_x86_writer_put_mov_reg_base_index_scale_offset_ptr (ResinX86Writer * self,
                                                        ResinX86Reg dst_reg,
                                                        ResinX86Reg base_reg,
                                                        ResinX86Reg index_reg,
                                                        guint8 scale,
                                                        gssize offset)
{
  ResinX86RegInfo dst, base, index;
  gboolean offset_fits_in_i8;
  const guint8 scale_lookup[] = {
      /* 0: */ 0xff,
      /* 1: */    0,
      /* 2: */    1,
      /* 3: */ 0xff,
      /* 4: */    2,
      /* 5: */ 0xff,
      /* 6: */ 0xff,
      /* 7: */ 0xff,
      /* 8: */    3
  };

  resin_x86_writer_describe_cpu_reg (self, dst_reg, &dst);
  resin_x86_writer_describe_cpu_reg (self, base_reg, &base);
  resin_x86_writer_describe_cpu_reg (self, index_reg, &index);

  if (dst.index_is_extended)
    return FALSE;
  if (base.width != index.width)
    return FALSE;
  if (base.index_is_extended || index.index_is_extended)
    return FALSE;
  if (index.meta == RESIN_X86_META_XSP)
    return FALSE;
  if (scale != 1 && scale != 2 && scale != 4 && scale != 8)
    return FALSE;

  offset_fits_in_i8 = RESIN_IS_WITHIN_INT8_RANGE (offset);

  if (self->target_cpu == RESIN_CPU_AMD64)
  {
    if (dst.width != 64 || base.width != 64 || index.width != 64)
      return FALSE;

    resin_x86_writer_put_u8 (self, 0x48);
  }

  self->code[0] = 0x8b;
  self->code[1] = (offset_fits_in_i8 ? 0x40 : 0x80) | (dst.index << 3) | 0x04;
  self->code[2] = (scale_lookup[scale] << 6) | (index.index << 3) | base.index;
  resin_x86_writer_commit (self, 3);

  if (offset_fits_in_i8)
  {
    resin_x86_writer_put_s8 (self, offset);
  }
  else
  {
    resin_store_s32 (self->code, offset);
    resin_x86_writer_commit (self, 4);
  }

  return TRUE;
}

gboolean
resin_x86_writer_put_mov_reg_near_ptr (ResinX86Writer * self,
                                     ResinX86Reg dst_reg,
                                     ResinAddress src_address)
{
  ResinX86RegInfo dst;

  resin_x86_writer_describe_cpu_reg (self, dst_reg, &dst);

  if (!resin_x86_writer_put_prefix_for_registers (self, &dst, 32, &dst, &dst,
      &dst, NULL))
    return FALSE;

  if (self->target_cpu == RESIN_CPU_IA32 && dst.meta == RESIN_X86_META_XAX)
  {
    resin_x86_writer_put_u8 (self, 0xa1);
  }
  else
  {
    self->code[0] = 0x8b;
    self->code[1] = (dst.index << 3) | 0x05;
    resin_x86_writer_commit (self, 2);
  }

  if (self->target_cpu == RESIN_CPU_IA32)
  {
    if (src_address > G_MAXUINT32)
      return FALSE;
    resin_store_u32 (self->code, (guint32) src_address);
  }
  else
  {
    gint64 distance = (gint64) src_address - (gint64) (self->pc + 4);
    if (distance < G_MININT32 || distance > G_MAXINT32)
      return FALSE;
    resin_store_s32 (self->code, (gint32) distance);
  }
  resin_x86_writer_commit (self, 4);
  resin_x86_writer_log_near_ptr_here (self, src_address);

  return TRUE;
}

gboolean
resin_x86_writer_put_mov_near_ptr_reg (ResinX86Writer * self,
                                     ResinAddress dst_address,
                                     ResinX86Reg src_reg)
{
  ResinX86RegInfo src;

  resin_x86_writer_describe_cpu_reg (self, src_reg, &src);

  if (!resin_x86_writer_put_prefix_for_registers (self, &src, 32, &src, &src,
      &src, NULL))
    return FALSE;

  if (self->target_cpu == RESIN_CPU_IA32 && src.meta == RESIN_X86_META_XAX)
  {
    resin_x86_writer_put_u8 (self, 0xa3);
  }
  else
  {
    self->code[0] = 0x89;
    self->code[1] = (src.index << 3) | 0x05;
    resin_x86_writer_commit (self, 2);
  }

  if (self->target_cpu == RESIN_CPU_IA32)
  {
    if (dst_address > G_MAXUINT32)
      return FALSE;
    resin_store_u32 (self->code, (guint32) dst_address);
  }
  else
  {
    gint64 distance = (gint64) dst_address - (gint64) (self->pc + 4);
    if (distance < G_MININT32 || distance > G_MAXINT32)
      return FALSE;
    resin_store_s32 (self->code, (gint32) distance);
  }
  resin_x86_writer_commit (self, 4);
  resin_x86_writer_log_near_ptr_here (self, dst_address);

  return TRUE;
}

gboolean
resin_x86_writer_put_mov_reg_u32_ptr (ResinX86Writer * self,
                                    ResinX86Reg dst_reg,
                                    guint32 address)
{
  ResinX86RegInfo dst, sib;

  resin_x86_writer_describe_cpu_reg (self, dst_reg, &dst);
  resin_x86_writer_describe_sib_without_base (&dst, &sib);

  if (!resin_x86_writer_put_prefix_for_registers (self, &dst, 32, &sib, &dst,
      NULL))
    return FALSE;

  self->code[0] = 0x8b;
  self->code[1] = (dst.index << 3) | 0x04;
  self->code[2] = 0x25;
  resin_store_u32 (self->code + 3, address);
  resin_x86_writer_commit (self, 7);

  return TRUE;
}

gboolean
resin_x86_writer_put_mov_u32_ptr_reg (ResinX86Writer * self,
                                    guint32 address,
                                    ResinX86Reg src_reg)
{
  ResinX86RegInfo src, sib;

  resin_x86_writer_describe_cpu_reg (self, src_reg, &src);
  resin_x86_writer_describe_sib_without_base (&src, &sib);

  if (!resin_x86_writer_put_prefix_for_registers (self, &src, 32, &sib, &src,
      NULL))
    return FALSE;

  self->code[0] = 0x89;
  self->code[1] = (src.index << 3) | 0x04;
  self->code[2] = 0x25;
  resin_store_u32 (self->code + 3, address);
  resin_x86_writer_commit (self, 7);

  return TRUE;
}

gboolean
resin_x86_writer_put_mov_fs_u32_ptr_reg (ResinX86Writer * self,
                                       guint32 fs_offset,
                                       ResinX86Reg src_reg)
{
  resin_x86_writer_put_u8 (self, 0x64);
  return resin_x86_writer_put_mov_u32_ptr_reg (self, fs_offset, src_reg);
}

gboolean
resin_x86_writer_put_mov_reg_fs_u32_ptr (ResinX86Writer * self,
                                       ResinX86Reg dst_reg,
                                       guint32 fs_offset)
{
  resin_x86_writer_put_u8 (self, 0x64);
  return resin_x86_writer_put_mov_reg_u32_ptr (self, dst_reg, fs_offset);
}

void
resin_x86_writer_put_mov_fs_reg_ptr_reg (ResinX86Writer * self,
                                       ResinX86Reg fs_offset,
                                       ResinX86Reg src_reg)
{
  resin_x86_writer_put_u8 (self, 0x64);
  resin_x86_writer_put_mov_reg_ptr_reg (self, fs_offset, src_reg);
}

void
resin_x86_writer_put_mov_reg_fs_reg_ptr (ResinX86Writer * self,
                                       ResinX86Reg dst_reg,
                                       ResinX86Reg fs_offset)
{
  resin_x86_writer_put_u8 (self, 0x64);
  resin_x86_writer_put_mov_reg_reg_ptr (self, dst_reg, fs_offset);
}

gboolean
resin_x86_writer_put_mov_gs_u32_ptr_reg (ResinX86Writer * self,
                                       guint32 fs_offset,
                                       ResinX86Reg src_reg)
{
  resin_x86_writer_put_u8 (self, 0x65);
  return resin_x86_writer_put_mov_u32_ptr_reg (self, fs_offset, src_reg);
}

gboolean
resin_x86_writer_put_mov_reg_gs_u32_ptr (ResinX86Writer * self,
                                       ResinX86Reg dst_reg,
                                       guint32 fs_offset)
{
  resin_x86_writer_put_u8 (self, 0x65);
  return resin_x86_writer_put_mov_reg_u32_ptr (self, dst_reg, fs_offset);
}

void
resin_x86_writer_put_mov_gs_reg_ptr_reg (ResinX86Writer * self,
                                       ResinX86Reg gs_offset,
                                       ResinX86Reg src_reg)
{
  resin_x86_writer_put_u8 (self, 0x65);
  resin_x86_writer_put_mov_reg_ptr_reg (self, gs_offset, src_reg);
}

void
resin_x86_writer_put_mov_reg_gs_reg_ptr (ResinX86Writer * self,
                                       ResinX86Reg dst_reg,
                                       ResinX86Reg gs_offset)
{
  resin_x86_writer_put_u8 (self, 0x65);
  resin_x86_writer_put_mov_reg_reg_ptr (self, dst_reg, gs_offset);
}

void
resin_x86_writer_put_movq_xmm0_esp_offset_ptr (ResinX86Writer * self,
                                             gint8 offset)
{
  self->code[0] = 0xf3;
  self->code[1] = 0x0f;
  self->code[2] = 0x7e;
  self->code[3] = 0x44;
  self->code[4] = 0x24;
  self->code[5] = offset;
  resin_x86_writer_commit (self, 6);
}

void
resin_x86_writer_put_movq_eax_offset_ptr_xmm0 (ResinX86Writer * self,
                                             gint8 offset)
{
  self->code[0] = 0x66;
  self->code[1] = 0x0f;
  self->code[2] = 0xd6;
  self->code[3] = 0x40;
  self->code[4] = offset;
  resin_x86_writer_commit (self, 5);
}

void
resin_x86_writer_put_movdqu_xmm0_esp_offset_ptr (ResinX86Writer * self,
                                               gint8 offset)
{
  self->code[0] = 0xf3;
  self->code[1] = 0x0f;
  self->code[2] = 0x6f;
  self->code[3] = 0x44;
  self->code[4] = 0x24;
  self->code[5] = offset;
  resin_x86_writer_commit (self, 6);
}

void
resin_x86_writer_put_movdqu_eax_offset_ptr_xmm0 (ResinX86Writer * self,
                                               gint8 offset)
{
  self->code[0] = 0xf3;
  self->code[1] = 0x0f;
  self->code[2] = 0x7f;
  self->code[3] = 0x40;
  self->code[4] = offset;
  resin_x86_writer_commit (self, 5);
}

gboolean
resin_x86_writer_put_lea_reg_reg_offset (ResinX86Writer * self,
                                       ResinX86Reg dst_reg,
                                       ResinX86Reg src_reg,
                                       gssize src_offset)
{
  ResinX86RegInfo dst, src;

  resin_x86_writer_describe_cpu_reg (self, dst_reg, &dst);
  resin_x86_writer_describe_cpu_reg (self, src_reg, &src);

  if (dst.index_is_extended || src.index_is_extended)
    return FALSE;

  if (self->target_cpu == RESIN_CPU_AMD64)
  {
    if (src.width == 32)
      resin_x86_writer_put_u8 (self, 0x67);
    if (dst.width == 64)
      resin_x86_writer_put_u8 (self, 0x48);
  }

  self->code[0] = 0x8d;
  self->code[1] = 0x80 | (dst.index << 3) | src.index;
  resin_x86_writer_commit (self, 2);

  if (resin_x86_base_requires_sib (&src))
    resin_x86_writer_put_u8 (self, 0x24);

  resin_store_s32 (self->code, src_offset);
  resin_x86_writer_commit (self, 4);

  return TRUE;
}

gboolean
resin_x86_writer_put_xchg_reg_reg_ptr (ResinX86Writer * self,
                                     ResinX86Reg left_reg,
                                     ResinX86Reg right_reg)
{
  ResinX86RegInfo left, right;

  resin_x86_writer_describe_cpu_reg (self, left_reg, &left);
  resin_x86_writer_describe_cpu_reg (self, right_reg, &right);

  if (self->target_cpu == RESIN_CPU_IA32)
  {
    if (right.width != 32)
      return FALSE;
  }
  else
  {
    if (right.width != 64)
      return FALSE;
  }

  if (!resin_x86_writer_put_prefix_for_registers (self, &left, 32, &right,
      &left, NULL))
    return FALSE;

  resin_x86_writer_put_u8 (self, 0x87);
  resin_x86_writer_put_base_ptr_operand (self, left.index, &right);

  return TRUE;
}

void
resin_x86_writer_put_push_u32 (ResinX86Writer * self,
                             guint32 imm_value)
{
  self->code[0] = 0x68;
  resin_store_u32 (self->code + 1, imm_value);
  resin_x86_writer_commit (self, 5);
}

gboolean
resin_x86_writer_put_push_near_ptr (ResinX86Writer * self,
                                  ResinAddress address)
{
  self->code[0] = 0xff;
  self->code[1] = 0x35;

  if (self->target_cpu == RESIN_CPU_IA32)
  {
    if (address > G_MAXUINT32)
      return FALSE;
    resin_store_u32 (self->code + 2, (guint32) address);
  }
  else
  {
    gint64 distance = (gint64) address - (gint64) (self->pc + 6);
    if (distance < G_MININT32 || distance > G_MAXINT32)
      return FALSE;
    resin_store_s32 (self->code + 2, (gint32) distance);
  }

  resin_x86_writer_commit (self, 6);
  resin_x86_writer_log_near_ptr_here (self, address);

  return TRUE;
}

gboolean
resin_x86_writer_put_push_reg (ResinX86Writer * self,
                             ResinX86Reg reg)
{
  ResinX86RegInfo ri;

  resin_x86_writer_describe_cpu_reg (self, reg, &ri);

  if (self->target_cpu == RESIN_CPU_IA32)
  {
    if (ri.width != 32)
      return FALSE;
  }
  else
  {
    if (ri.width != 64)
      return FALSE;
  }

  if (!resin_x86_writer_put_prefix_for_registers (self, &ri, 64, &ri, NULL))
    return FALSE;

  resin_x86_writer_put_u8 (self, 0x50 | ri.index);

  return TRUE;
}

gboolean
resin_x86_writer_put_pop_reg (ResinX86Writer * self,
                            ResinX86Reg reg)
{
  ResinX86RegInfo ri;

  resin_x86_writer_describe_cpu_reg (self, reg, &ri);

  if (self->target_cpu == RESIN_CPU_IA32)
  {
    if (ri.width != 32)
      return FALSE;
  }
  else
  {
    if (ri.width != 64)
      return FALSE;
  }

  if (!resin_x86_writer_put_prefix_for_registers (self, &ri, 64, &ri, NULL))
    return FALSE;

  resin_x86_writer_put_u8 (self, 0x58 | ri.index);

  return TRUE;
}

void
resin_x86_writer_put_push_imm_ptr (ResinX86Writer * self,
                                 gconstpointer imm_ptr)
{
  self->code[0] = 0xff;
  self->code[1] = 0x35;
  resin_store_u32 (self->code + 2, RESIN_ADDRESS (imm_ptr));
  resin_x86_writer_commit (self, 6);

  if (self->target_cpu == RESIN_CPU_IA32)
  {
    resin_x86_writer_log_reference_here (self, RESIN_X86_REFERENCE_ADDRESS, 4,
        RESIN_ADDRESS (imm_ptr));
  }
}

void
resin_x86_writer_put_pushax (ResinX86Writer * self)
{
  if (self->target_cpu == RESIN_CPU_IA32)
  {
    resin_x86_writer_put_u8 (self, 0x60);
  }
  else
  {
    resin_x86_writer_put_push_reg (self, RESIN_X86_RAX);
    resin_x86_writer_put_push_reg (self, RESIN_X86_RCX);
    resin_x86_writer_put_push_reg (self, RESIN_X86_RDX);
    resin_x86_writer_put_push_reg (self, RESIN_X86_RBX);

    resin_x86_writer_put_lea_reg_reg_offset (self, RESIN_X86_RAX,
        RESIN_X86_RSP, 4 * 8);
    resin_x86_writer_put_push_reg (self, RESIN_X86_RAX);
    resin_x86_writer_put_mov_reg_reg_offset_ptr (self, RESIN_X86_RAX,
        RESIN_X86_RSP, 4 * 8);

    resin_x86_writer_put_push_reg (self, RESIN_X86_RBP);
    resin_x86_writer_put_push_reg (self, RESIN_X86_RSI);
    resin_x86_writer_put_push_reg (self, RESIN_X86_RDI);

    resin_x86_writer_put_push_reg (self, RESIN_X86_R8);
    resin_x86_writer_put_push_reg (self, RESIN_X86_R9);
    resin_x86_writer_put_push_reg (self, RESIN_X86_R10);
    resin_x86_writer_put_push_reg (self, RESIN_X86_R11);
    resin_x86_writer_put_push_reg (self, RESIN_X86_R12);
    resin_x86_writer_put_push_reg (self, RESIN_X86_R13);
    resin_x86_writer_put_push_reg (self, RESIN_X86_R14);
    resin_x86_writer_put_push_reg (self, RESIN_X86_R15);
  }
}

void
resin_x86_writer_put_popax (ResinX86Writer * self)
{
  if (self->target_cpu == RESIN_CPU_IA32)
  {
    resin_x86_writer_put_u8 (self, 0x61);
  }
  else
  {
    resin_x86_writer_put_pop_reg (self, RESIN_X86_R15);
    resin_x86_writer_put_pop_reg (self, RESIN_X86_R14);
    resin_x86_writer_put_pop_reg (self, RESIN_X86_R13);
    resin_x86_writer_put_pop_reg (self, RESIN_X86_R12);
    resin_x86_writer_put_pop_reg (self, RESIN_X86_R11);
    resin_x86_writer_put_pop_reg (self, RESIN_X86_R10);
    resin_x86_writer_put_pop_reg (self, RESIN_X86_R9);
    resin_x86_writer_put_pop_reg (self, RESIN_X86_R8);

    resin_x86_writer_put_pop_reg (self, RESIN_X86_RDI);
    resin_x86_writer_put_pop_reg (self, RESIN_X86_RSI);
    resin_x86_writer_put_pop_reg (self, RESIN_X86_RBP);
    resin_x86_writer_put_lea_reg_reg_offset (self, RESIN_X86_RSP, RESIN_X86_RSP, 8);
    resin_x86_writer_put_pop_reg (self, RESIN_X86_RBX);
    resin_x86_writer_put_pop_reg (self, RESIN_X86_RDX);
    resin_x86_writer_put_pop_reg (self, RESIN_X86_RCX);
    resin_x86_writer_put_pop_reg (self, RESIN_X86_RAX);
  }
}

void
resin_x86_writer_put_pushfx (ResinX86Writer * self)
{
  resin_x86_writer_put_u8 (self, 0x9c);
}

void
resin_x86_writer_put_popfx (ResinX86Writer * self)
{
  resin_x86_writer_put_u8 (self, 0x9d);
}

void
resin_x86_writer_put_sahf (ResinX86Writer * self)
{
  resin_x86_writer_put_u8 (self, 0x9e);
}

void
resin_x86_writer_put_lahf (ResinX86Writer * self)
{
  resin_x86_writer_put_u8 (self, 0x9f);
}

gboolean
resin_x86_writer_put_test_reg_reg (ResinX86Writer * self,
                                 ResinX86Reg reg_a,
                                 ResinX86Reg reg_b)
{
  ResinX86RegInfo a, b;

  resin_x86_writer_describe_cpu_reg (self, reg_a, &a);
  resin_x86_writer_describe_cpu_reg (self, reg_b, &b);

  if (a.width != b.width)
    return FALSE;

  if (!resin_x86_writer_put_prefix_for_registers (self, &a, 32, &a, &b, NULL))
    return FALSE;

  self->code[0] = 0x85;
  self->code[1] = 0xc0 | (b.index << 3) | a.index;
  resin_x86_writer_commit (self, 2);

  return TRUE;
}

gboolean
resin_x86_writer_put_test_reg_u32 (ResinX86Writer * self,
                                 ResinX86Reg reg,
                                 guint32 imm_value)
{
  ResinX86RegInfo ri;

  resin_x86_writer_describe_cpu_reg (self, reg, &ri);

  if (!resin_x86_writer_put_prefix_for_registers (self, &ri, 32, &ri, NULL))
    return FALSE;

  if (ri.meta == RESIN_X86_META_XAX)
  {
    self->code[0] = 0xa9;
    resin_store_u32 (self->code + 1, imm_value);
    resin_x86_writer_commit (self, 5);
  }
  else
  {
    self->code[0] = 0xf7;
    self->code[1] = 0xc0 | ri.index;
    resin_store_u32 (self->code + 2, imm_value);
    resin_x86_writer_commit (self, 6);
  }

  return TRUE;
}

gboolean
resin_x86_writer_put_cmp_reg_i32 (ResinX86Writer * self,
                                ResinX86Reg reg,
                                gint32 imm_value)
{
  ResinX86RegInfo ri;

  resin_x86_writer_describe_cpu_reg (self, reg, &ri);

  if (!resin_x86_writer_put_prefix_for_registers (self, &ri, 32, &ri, NULL))
    return FALSE;

  if (ri.meta == RESIN_X86_META_XAX)
  {
    resin_x86_writer_put_u8 (self, 0x3d);
  }
  else
  {
    self->code[0] = 0x81;
    self->code[1] = 0xf8 | ri.index;
    resin_x86_writer_commit (self, 2);
  }

  resin_store_s32 (self->code, imm_value);
  resin_x86_writer_commit (self, 4);

  return TRUE;
}

gboolean
resin_x86_writer_put_cmp_reg_offset_ptr_reg (ResinX86Writer * self,
                                           ResinX86Reg reg_a,
                                           gssize offset,
                                           ResinX86Reg reg_b)
{
  ResinX86RegInfo a, b;
  gboolean offset_fits_in_i8;

  resin_x86_writer_describe_cpu_reg (self, reg_a, &a);
  resin_x86_writer_describe_cpu_reg (self, reg_b, &b);

  if (!resin_x86_writer_put_prefix_for_registers (self, &b, 32, &a, &b, NULL))
    return FALSE;

  offset_fits_in_i8 = RESIN_IS_WITHIN_INT8_RANGE (offset);

  self->code[0] = 0x39;
  self->code[1] = (offset_fits_in_i8 ? 0x40 : 0x80) | (b.index << 3) | a.index;
  resin_x86_writer_commit (self, 2);

  if (resin_x86_base_requires_sib (&a))
    resin_x86_writer_put_u8 (self, 0x24);

  if (offset_fits_in_i8)
  {
    resin_x86_writer_put_s8 (self, offset);
  }
  else
  {
    resin_store_s32 (self->code, offset);
    resin_x86_writer_commit (self, 4);
  }

  return TRUE;
}

void
resin_x86_writer_put_cmp_imm_ptr_imm_u32 (ResinX86Writer * self,
                                        gconstpointer imm_ptr,
                                        guint32 imm_value)
{
  self->code[0] = 0x81;
  self->code[1] = 0x3d;
  resin_store_u32 (self->code + 2, RESIN_ADDRESS (imm_ptr));
  resin_store_u32 (self->code + 6, imm_value);
  resin_x86_writer_commit (self, 10);

  if (self->target_cpu == RESIN_CPU_IA32)
  {
    resin_x86_writer_log_reference (self, RESIN_X86_REFERENCE_ADDRESS,
        self->pc - 8, 4, self->pc, RESIN_ADDRESS (imm_ptr));
  }
}

gboolean
resin_x86_writer_put_cmp_reg_reg (ResinX86Writer * self,
                                ResinX86Reg reg_a,
                                ResinX86Reg reg_b)
{
  ResinX86RegInfo a, b;

  resin_x86_writer_describe_cpu_reg (self, reg_a, &a);
  resin_x86_writer_describe_cpu_reg (self, reg_b, &b);

  if (a.width != b.width)
    return FALSE;

  if (!resin_x86_writer_put_prefix_for_registers (self, &a, 32, &a, &b, NULL))
    return FALSE;

  self->code[0] = 0x39;
  self->code[1] = 0xc0 | (b.index << 3) | a.index;
  resin_x86_writer_commit (self, 2);

  return TRUE;
}

void
resin_x86_writer_put_clc (ResinX86Writer * self)
{
  resin_x86_writer_put_u8 (self, 0xf8);
}

void
resin_x86_writer_put_stc (ResinX86Writer * self)
{
  resin_x86_writer_put_u8 (self, 0xf9);
}

void
resin_x86_writer_put_cld (ResinX86Writer * self)
{
  resin_x86_writer_put_u8 (self, 0xfc);
}

void
resin_x86_writer_put_std (ResinX86Writer * self)
{
  resin_x86_writer_put_u8 (self, 0xfd);
}

void
resin_x86_writer_put_cpuid (ResinX86Writer * self)
{
  self->code[0] = 0x0f;
  self->code[1] = 0xa2;
  resin_x86_writer_commit (self, 2);
}

void
resin_x86_writer_put_lfence (ResinX86Writer * self)
{
  self->code[0] = 0x0f;
  self->code[1] = 0xae;
  self->code[2] = 0xe8;
  resin_x86_writer_commit (self, 3);
}

void
resin_x86_writer_put_rdtsc (ResinX86Writer * self)
{
  self->code[0] = 0x0f;
  self->code[1] = 0x31;
  resin_x86_writer_commit (self, 2);
}

void
resin_x86_writer_put_pause (ResinX86Writer * self)
{
  self->code[0] = 0xf3;
  self->code[1] = 0x90;
  resin_x86_writer_commit (self, 2);
}

void
resin_x86_writer_put_nop (ResinX86Writer * self)
{
  resin_x86_writer_put_u8 (self, 0x90);
}

void
resin_x86_writer_put_endbr (ResinX86Writer * self)
{
  self->code[0] = 0xf3;
  self->code[1] = 0x0f;
  self->code[2] = 0x1e;
  self->code[3] = (self->target_cpu == RESIN_CPU_AMD64) ? 0xfa : 0xfb;
  resin_x86_writer_commit (self, 4);
}

void
resin_x86_writer_put_breakpoint (ResinX86Writer * self)
{
  resin_x86_writer_put_u8 (self, 0xcc);
}

void
resin_x86_writer_put_padding (ResinX86Writer * self,
                            guint n)
{
  resin_memset (self->code, 0xcc, n);
  resin_x86_writer_commit (self, n);
}

/*
 * Whilst the 0x90 opcode for NOP is commonly known, the Intel Optimization
 * Manual actually lists a number of different NOP instructions ranging from
 * one to nine bytes in length. By using longer NOP instructions, we can more
 * efficiently pad unused space with the processor being able to skip more
 * bytes per execution cycle.
 */
void
resin_x86_writer_put_nop_padding (ResinX86Writer * self,
                                guint n)
{
  static const struct {
    guint8 one[1];
    guint8 two[2];
    guint8 three[3];
    guint8 four[4];
    guint8 five[5];
    guint8 six[6];
    guint8 seven[7];
    guint8 eight[8];
    guint8 nine[9];
  } nops = {
    /* NOP */
    .one =   { 0x90 },
    /* 66 NOP */
    .two =   { 0x66, 0x90 },
    /* NOP DWORD ptr [EAX] */
    .three = { 0x0f, 0x1f, 0x00 },
    /* NOP DWORD ptr [EAX + 00H] */
    .four =  { 0x0f, 0x1f, 0x40, 0x00 },
    /* NOP DWORD ptr [EAX + EAX*1 + 00H] */
    .five =  { 0x0f, 0x1f, 0x44, 0x00, 0x00 },
    /* 66 NOP DWORD ptr [EAX + EAX*1 + 00H] */
    .six =   { 0x66, 0x0f, 0x1f, 0x44, 0x00, 0x00 },
    /* NOP DWORD ptr [EAX + 00000000H] */
    .seven = { 0x0f, 0x1f, 0x80, 0x00, 0x00, 0x00, 0x00 },
    /* NOP DWORD ptr [EAX + EAX*1 + 00000000H] */
    .eight = { 0x0f, 0x1f, 0x84, 0x00, 0x00, 0x00, 0x00, 0x00 },
    /* 66 NOP DWORD ptr [EAX + EAX*1 + 00000000H] */
    .nine =  { 0x66, 0x0f, 0x1f, 0x84, 0x00, 0x00, 0x00, 0x00, 0x00 },
  };
  static const guint8 * nop_index[9] = {
    nops.one,
    nops.two,
    nops.three,
    nops.four,
    nops.five,
    nops.six,
    nops.seven,
    nops.eight,
    nops.nine,
  };
  static const guint max_nop = G_N_ELEMENTS (nop_index);
  guint remaining;

  for (remaining = n; remaining != 0; remaining -= max_nop)
  {
    if (remaining < max_nop)
    {
      resin_memcpy (self->code, nop_index[remaining - 1], remaining);
      resin_x86_writer_commit (self, remaining);
      break;
    }

    resin_memcpy (self->code, nop_index[max_nop - 1], max_nop);
    resin_x86_writer_commit (self, max_nop);
  }
}

gboolean
resin_x86_writer_put_fxsave_reg_ptr (ResinX86Writer * self,
                                   ResinX86Reg reg)
{
  return resin_x86_writer_put_fx_save_or_restore_reg_ptr (self, 0, reg);
}

gboolean
resin_x86_writer_put_fxrstor_reg_ptr (ResinX86Writer * self,
                                    ResinX86Reg reg)
{
  return resin_x86_writer_put_fx_save_or_restore_reg_ptr (self, 1, reg);
}

static gboolean
resin_x86_writer_put_fx_save_or_restore_reg_ptr (ResinX86Writer * self,
                                               guint8 operation,
                                               ResinX86Reg reg)
{
  ResinX86RegInfo ri;

  resin_x86_writer_describe_cpu_reg (self, reg, &ri);

  if (self->target_cpu == RESIN_CPU_IA32)
  {
    if (ri.width != 32 || ri.index_is_extended)
      return FALSE;
  }
  else
  {
    if (ri.width != 64)
      return FALSE;
  }

  if (!resin_x86_writer_put_prefix_for_registers (self, &ri, 64, &ri, NULL))
    return FALSE;

  self->code[0] = 0x0f;
  self->code[1] = 0xae;
  resin_x86_writer_commit (self, 2);
  resin_x86_writer_put_base_ptr_operand (self, operation, &ri);

  return TRUE;
}

gboolean
resin_x86_writer_put_vmovdqu64_reg_offset_ptr_zmm (ResinX86Writer * self,
                                                 ResinX86Reg dst_base,
                                                 gssize dst_offset,
                                                 guint src_zmm)
{
  return resin_x86_writer_put_vector_base_offset (self, 1, 2, TRUE, 2, 0x7f,
      src_zmm, 0, 64, dst_base, dst_offset, FALSE, 0);
}

gboolean
resin_x86_writer_put_vmovdqu64_zmm_reg_offset_ptr (ResinX86Writer * self,
                                                 guint dst_zmm,
                                                 ResinX86Reg src_base,
                                                 gssize src_offset)
{
  return resin_x86_writer_put_vector_base_offset (self, 1, 2, TRUE, 2, 0x6f,
      dst_zmm, 0, 64, src_base, src_offset, FALSE, 0);
}

gboolean
resin_x86_writer_put_vextracti64x4_reg_offset_ptr_zmm (ResinX86Writer * self,
                                                     ResinX86Reg dst_base,
                                                     gssize dst_offset,
                                                     guint src_zmm,
                                                     guint8 imm)
{
  return resin_x86_writer_put_vector_base_offset (self, 3, 1, TRUE, 2, 0x3b,
      src_zmm, 0, 32, dst_base, dst_offset, TRUE, imm);
}

gboolean
resin_x86_writer_put_vinserti64x4_zmm_reg_offset_ptr (ResinX86Writer * self,
                                                    guint dst_zmm,
                                                    ResinX86Reg src_base,
                                                    gssize src_offset,
                                                    guint8 imm)
{
  return resin_x86_writer_put_vector_base_offset (self, 3, 1, TRUE, 2, 0x3a,
      dst_zmm, dst_zmm, 32, src_base, src_offset, TRUE, imm);
}

gboolean
resin_x86_writer_put_kmovq_reg_offset_ptr_kreg (ResinX86Writer * self,
                                              ResinX86Reg dst_base,
                                              gssize dst_offset,
                                              guint src_kreg)
{
  return resin_x86_writer_put_kmov_base_offset (self, 0x91, src_kreg, dst_base,
      dst_offset);
}

gboolean
resin_x86_writer_put_kmovq_kreg_reg_offset_ptr (ResinX86Writer * self,
                                              guint dst_kreg,
                                              ResinX86Reg src_base,
                                              gssize src_offset)
{
  return resin_x86_writer_put_kmov_base_offset (self, 0x90, dst_kreg, src_base,
      src_offset);
}

static gboolean
resin_x86_writer_put_vector_base_offset (ResinX86Writer * self,
                                       guint map,
                                       guint pp,
                                       gboolean w,
                                       guint length,
                                       guint8 opcode,
                                       guint reg,
                                       guint vvvv,
                                       guint tuple,
                                       ResinX86Reg base_reg,
                                       gssize offset,
                                       gboolean has_imm,
                                       guint8 imm)
{
  ResinX86RegInfo base;
  guint r, x, b, r_prime, vvvv_field, v_prime, mod;
  gboolean base_forces_disp, has_disp, disp_fits_in_i8;

  resin_x86_writer_describe_cpu_reg (self, base_reg, &base);
  if (base.width != 64)
    return FALSE;

  base_forces_disp = resin_x86_base_requires_disp (&base);
  has_disp = offset != 0 || base_forces_disp;
  disp_fits_in_i8 = has_disp && offset % (gssize) tuple == 0 &&
      RESIN_IS_WITHIN_INT8_RANGE (offset / (gssize) tuple);
  mod = !has_disp ? 0 : (disp_fits_in_i8 ? 1 : 2);

  r = (reg & 8) ? 0 : 1;
  x = 1;
  b = base.index_is_extended ? 0 : 1;
  r_prime = (reg & 16) ? 0 : 1;
  vvvv_field = ~vvvv & 0xf;
  v_prime = (vvvv & 16) ? 0 : 1;

  resin_x86_writer_put_u8 (self, 0x62);
  resin_x86_writer_put_u8 (self,
      (r << 7) | (x << 6) | (b << 5) | (r_prime << 4) | (map & 0x3));
  resin_x86_writer_put_u8 (self,
      (w ? 0x80 : 0) | (vvvv_field << 3) | (1 << 2) | (pp & 0x3));
  resin_x86_writer_put_u8 (self, ((length & 0x3) << 5) | (v_prime << 3));
  resin_x86_writer_put_u8 (self, opcode);
  resin_x86_writer_put_u8 (self,
      (mod << 6) | ((reg & 0x7) << 3) | (base.index & 0x7));

  if (resin_x86_base_requires_sib (&base))
    resin_x86_writer_put_u8 (self, 0x24);

  if (mod == 1)
    resin_x86_writer_put_s8 (self, (gint8) (offset / (gssize) tuple));
  else if (mod == 2)
  {
    resin_store_s32 (self->code, offset);
    resin_x86_writer_commit (self, 4);
  }

  if (has_imm)
    resin_x86_writer_put_u8 (self, imm);

  return TRUE;
}

static gboolean
resin_x86_writer_put_kmov_base_offset (ResinX86Writer * self,
                                     guint8 opcode,
                                     guint mask_reg,
                                     ResinX86Reg base_reg,
                                     gssize offset)
{
  ResinX86RegInfo base;
  guint b, mod;
  gboolean base_forces_disp, has_disp, disp_fits_in_i8;

  resin_x86_writer_describe_cpu_reg (self, base_reg, &base);
  if (base.width != 64)
    return FALSE;

  base_forces_disp = resin_x86_base_requires_disp (&base);
  has_disp = offset != 0 || base_forces_disp;
  disp_fits_in_i8 = has_disp && RESIN_IS_WITHIN_INT8_RANGE (offset);
  mod = !has_disp ? 0 : (disp_fits_in_i8 ? 1 : 2);

  b = base.index_is_extended ? 0 : 1;

  resin_x86_writer_put_u8 (self, 0xc4);
  resin_x86_writer_put_u8 (self, (1 << 7) | (1 << 6) | (b << 5) | 0x01);
  resin_x86_writer_put_u8 (self, (1 << 7) | (0xf << 3));
  resin_x86_writer_put_u8 (self, opcode);
  resin_x86_writer_put_u8 (self,
      (mod << 6) | ((mask_reg & 0x7) << 3) | (base.index & 0x7));

  if (resin_x86_base_requires_sib (&base))
    resin_x86_writer_put_u8 (self, 0x24);

  if (mod == 1)
    resin_x86_writer_put_s8 (self, (gint8) offset);
  else if (mod == 2)
  {
    resin_store_s32 (self->code, offset);
    resin_x86_writer_commit (self, 4);
  }

  return TRUE;
}

void
resin_x86_writer_put_u8 (ResinX86Writer * self,
                       guint8 value)
{
  *self->code = value;
  resin_x86_writer_commit (self, 1);
}

void
resin_x86_writer_put_s8 (ResinX86Writer * self,
                       gint8 value)
{
  *((gint8 *) self->code) = value;
  resin_x86_writer_commit (self, 1);
}

void
resin_x86_writer_put_bytes (ResinX86Writer * self,
                          const guint8 * data,
                          guint n)
{
  resin_memcpy (self->code, data, n);
  resin_x86_writer_commit (self, n);
}

static void
resin_x86_writer_describe_cpu_reg (ResinX86Writer * self,
                                 ResinX86Reg reg,
                                 ResinX86RegInfo * ri)
{
  if (reg >= RESIN_X86_XAX && reg <= RESIN_X86_XDI)
  {
    if (self->target_cpu == RESIN_CPU_IA32)
      reg = (ResinX86Reg) (RESIN_X86_EAX + reg - RESIN_X86_XAX);
    else
      reg = (ResinX86Reg) (RESIN_X86_RAX + reg - RESIN_X86_XAX);
  }

  ri->meta = resin_meta_reg_from_cpu_reg (reg);

  if (reg >= RESIN_X86_RAX && reg <= RESIN_X86_R15)
  {
    ri->width = 64;

    if (reg < RESIN_X86_R8)
    {
      ri->index = reg - RESIN_X86_RAX;
      ri->index_is_extended = FALSE;
    }
    else
    {
      ri->index = reg - RESIN_X86_R8;
      ri->index_is_extended = TRUE;
    }
  }
  else
  {
    ri->width = 32;

    if (reg < RESIN_X86_R8D)
    {
      ri->index = reg - RESIN_X86_EAX;
      ri->index_is_extended = FALSE;
    }
    else
    {
      ri->index = reg - RESIN_X86_R8D;
      ri->index_is_extended = TRUE;
    }
  }
}

static void
resin_x86_writer_describe_sib_without_base (const ResinX86RegInfo * operand,
                                          ResinX86RegInfo * ri)
{
  ri->meta = RESIN_X86_META_XAX;
  ri->width = operand->width;
  ri->index = 0;
  ri->index_is_extended = FALSE;
}

static ResinX86MetaReg
resin_meta_reg_from_cpu_reg (ResinX86Reg reg)
{
  if (reg >= RESIN_X86_EAX && reg <= RESIN_X86_R15D)
    return (ResinX86MetaReg) (RESIN_X86_META_XAX + reg - RESIN_X86_EAX);

  if (reg >= RESIN_X86_RAX && reg <= RESIN_X86_R15)
    return (ResinX86MetaReg) (RESIN_X86_META_XAX + reg - RESIN_X86_RAX);

  return (ResinX86MetaReg) (RESIN_X86_META_XAX + reg - RESIN_X86_XAX);
}

static gboolean
resin_x86_writer_put_prefix_for_reg_info (ResinX86Writer * self,
                                        const ResinX86RegInfo * ri,
                                        guint operand_index)
{
  if (self->target_cpu == RESIN_CPU_IA32)
  {
    if (ri->width != 32 || ri->index_is_extended)
      return FALSE;
  }
  else
  {
    guint mask;

    mask = 1 << (operand_index * 2);

    if (ri->width == 32)
    {
      if (ri->index_is_extended)
        resin_x86_writer_put_u8 (self, 0x40 | mask);
    }
    else
    {
      resin_x86_writer_put_u8 (self,
          (ri->index_is_extended) ? 0x48 | mask : 0x48);
    }
  }

  return TRUE;
}

/* TODO: improve this function and get rid of the one above */
static gboolean
resin_x86_writer_put_prefix_for_registers (ResinX86Writer * self,
                                         const ResinX86RegInfo * width_reg,
                                         guint default_width,
                                         ...)
{
  const ResinX86RegInfo * ra, * rb, * rc;
  va_list args;

  va_start (args, default_width);

  ra = va_arg (args, const ResinX86RegInfo *);
  g_assert (ra != NULL);

  rb = va_arg (args, const ResinX86RegInfo *);
  if (rb != NULL)
  {
    rc = va_arg (args, const ResinX86RegInfo *);
  }
  else
  {
    rc = NULL;
  }

  if (self->target_cpu == RESIN_CPU_IA32)
  {
    if (ra->width != 32 || ra->index_is_extended)
      return FALSE;
    if (rb != NULL && (rb->width != 32 || rb->index_is_extended))
      return FALSE;
    if (rc != NULL && (rc->width != 32 || rc->index_is_extended))
      return FALSE;
  }
  else
  {
    guint nibble = 0;

    if (width_reg->width != default_width)
      nibble |= 0x8;
    if (rb != NULL && rb->index_is_extended)
      nibble |= 0x4;
    if (rc != NULL && rc->index_is_extended)
      nibble |= 0x2;
    if (ra->index_is_extended)
      nibble |= 0x1;

    if (nibble != 0)
      resin_x86_writer_put_u8 (self, 0x40 | nibble);
  }

  return TRUE;
}

static void
resin_x86_writer_put_base_ptr_operand (ResinX86Writer * self,
                                     guint reg_field,
                                     const ResinX86RegInfo * base)
{
  if (resin_x86_base_requires_disp (base))
  {
    resin_x86_writer_put_u8 (self, 0x40 | (reg_field << 3) | base->index);
    resin_x86_writer_put_u8 (self, 0x00);
    return;
  }

  resin_x86_writer_put_u8 (self, (reg_field << 3) | base->index);

  if (resin_x86_base_requires_sib (base))
    resin_x86_writer_put_u8 (self, 0x24);
}

static gboolean
resin_x86_base_requires_sib (const ResinX86RegInfo * base)
{
  return base->index == 4;
}

static gboolean
resin_x86_base_requires_disp (const ResinX86RegInfo * base)
{
  return base->index == 5;
}

static void
resin_x86_writer_log_near_ptr_here (ResinX86Writer * self,
                                  ResinAddress address)
{
  resin_x86_writer_log_reference_here (self,
      (self->target_cpu == RESIN_CPU_AMD64)
          ? RESIN_X86_REFERENCE_PC_RELATIVE
          : RESIN_X86_REFERENCE_ADDRESS,
      4, address);
}

static void
resin_x86_writer_log_reference_here (ResinX86Writer * self,
                                   ResinX86ReferenceKind kind,
                                   guint size,
                                   ResinAddress target)
{
  resin_x86_writer_log_reference (self, kind, self->pc - size, size, self->pc,
      target);
}

static void
resin_x86_writer_log_reference (ResinX86Writer * self,
                              ResinX86ReferenceKind kind,
                              ResinAddress field,
                              guint size,
                              ResinAddress pc,
                              ResinAddress target)
{
  ResinX86Reference * reference;

  if (self->reference_log == NULL)
    return;

  reference = resin_metal_array_append (self->reference_log);
  reference->kind = kind;
  reference->size = size;
  reference->field = field;
  reference->pc = pc;
  reference->target = target;
}

static guint8
resin_get_jcc_opcode (x86_insn instruction_id)
{
  switch (instruction_id)
  {
    case X86_INS_JO:
      return 0x70;
    case X86_INS_JNO:
      return 0x71;
    case X86_INS_JB:
      return 0x72;
    case X86_INS_JAE:
      return 0x73;
    case X86_INS_JE:
      return 0x74;
    case X86_INS_JNE:
      return 0x75;
    case X86_INS_JBE:
      return 0x76;
    case X86_INS_JA:
      return 0x77;
    case X86_INS_JS:
      return 0x78;
    case X86_INS_JNS:
      return 0x79;
    case X86_INS_JP:
      return 0x7a;
    case X86_INS_JNP:
      return 0x7b;
    case X86_INS_JL:
      return 0x7c;
    case X86_INS_JGE:
      return 0x7d;
    case X86_INS_JLE:
      return 0x7e;
    case X86_INS_JG:
      return 0x7f;
    case X86_INS_LOOPNE:
      return 0xe0;
    case X86_INS_LOOPE:
      return 0xe1;
    case X86_INS_LOOP:
      return 0xe2;
    case X86_INS_JCXZ:
    case X86_INS_JECXZ:
    case X86_INS_JRCXZ:
    default:
      return 0xe3;
  }
}

ResinX86Reg
resin_x86_reg_from_capstone (x86_reg reg)
{
  switch (reg)
  {
    case X86_REG_EAX: return RESIN_X86_EAX;
    case X86_REG_ECX: return RESIN_X86_ECX;
    case X86_REG_EDX: return RESIN_X86_EDX;
    case X86_REG_EBX: return RESIN_X86_EBX;
    case X86_REG_ESP: return RESIN_X86_ESP;
    case X86_REG_EBP: return RESIN_X86_EBP;
    case X86_REG_ESI: return RESIN_X86_ESI;
    case X86_REG_EDI: return RESIN_X86_EDI;
    case X86_REG_R8D: return RESIN_X86_R8D;
    case X86_REG_R9D: return RESIN_X86_R9D;
    case X86_REG_R10D: return RESIN_X86_R10D;
    case X86_REG_R11D: return RESIN_X86_R11D;
    case X86_REG_R12D: return RESIN_X86_R12D;
    case X86_REG_R13D: return RESIN_X86_R13D;
    case X86_REG_R14D: return RESIN_X86_R14D;
    case X86_REG_R15D: return RESIN_X86_R15D;
    case X86_REG_EIP: return RESIN_X86_EIP;

    case X86_REG_RAX: return RESIN_X86_RAX;
    case X86_REG_RCX: return RESIN_X86_RCX;
    case X86_REG_RDX: return RESIN_X86_RDX;
    case X86_REG_RBX: return RESIN_X86_RBX;
    case X86_REG_RSP: return RESIN_X86_RSP;
    case X86_REG_RBP: return RESIN_X86_RBP;
    case X86_REG_RSI: return RESIN_X86_RSI;
    case X86_REG_RDI: return RESIN_X86_RDI;
    case X86_REG_R8: return RESIN_X86_R8;
    case X86_REG_R9: return RESIN_X86_R9;
    case X86_REG_R10: return RESIN_X86_R10;
    case X86_REG_R11: return RESIN_X86_R11;
    case X86_REG_R12: return RESIN_X86_R12;
    case X86_REG_R13: return RESIN_X86_R13;
    case X86_REG_R14: return RESIN_X86_R14;
    case X86_REG_R15: return RESIN_X86_R15;
    case X86_REG_RIP: return RESIN_X86_RIP;

    default:
      return RESIN_X86_NONE;
  }
}

static void
resin_store_u16 (guint8 * location,
               guint16 value)
{
  location[0] = value & 0xff;
  location[1] = value >> 8;
}

static void
resin_store_s32 (guint8 * location,
               gint32 value)
{
  resin_store_u32 (location, (guint32) value);
}

static void
resin_store_u32 (guint8 * location,
               guint32 value)
{
  location[0] = value & 0xff;
  location[1] = (value >> 8) & 0xff;
  location[2] = (value >> 16) & 0xff;
  location[3] = value >> 24;
}

static void
resin_store_u64 (guint8 * location,
               guint64 value)
{
  resin_store_u32 (location, (guint32) value);
  resin_store_u32 (location + 4, (guint32) (value >> 32));
}
