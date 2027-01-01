/*
 * Copyright (C) 2009-2026 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 * Copyright (C) 2023 Fabian Freyer <fabian.freyer@physik.tu-berlin.de>
 * Copyright (C) 2024 Yannis Juglaret <yjuglaret@mozilla.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#ifndef __RESIN_X86_WRITER_H__
#define __RESIN_X86_WRITER_H__

#include <resin/resindefs.h>
#include <resin/resinmetalarray.h>
#include <resin/resinmetalhash.h>

#include <capstone.h>

G_BEGIN_DECLS

typedef struct _ResinX86Writer ResinX86Writer;
typedef guint ResinX86Addressing;
typedef ResinAddress (* ResinX86SlotFunc) (ResinX86Writer * writer,
    ResinAddress value, gpointer user_data);
typedef struct _ResinX86Reference ResinX86Reference;
typedef guint ResinX86ReferenceKind;
typedef guint ResinX86PtrTarget;

struct _ResinX86Writer
{
  volatile gint ref_count;
  gboolean flush_on_destroy;

  ResinCpuType target_cpu;
  ResinAbiType target_abi;
  ResinCpuFeatures cpu_features;

  guint8 * base;
  guint8 * code;
  ResinAddress pc;

  ResinMetalHashTable * label_defs;
  ResinMetalArray label_refs;

  ResinMetalArray * reference_log;
  ResinX86Addressing addressing;
  ResinX86SlotFunc slot_func;
  gpointer slot_data;
};

enum _ResinX86Addressing
{
  RESIN_X86_ADDRESSING_RELATIVE,
  RESIN_X86_ADDRESSING_ABSOLUTE,
  RESIN_X86_ADDRESSING_SLOTTED,
};

struct _ResinX86Reference
{
  ResinX86ReferenceKind kind;
  guint size;
  ResinAddress field;
  ResinAddress pc;
  ResinAddress target;
};

enum _ResinX86ReferenceKind
{
  RESIN_X86_REFERENCE_ADDRESS,
  RESIN_X86_REFERENCE_PC_RELATIVE,
};

enum _ResinX86Reg
{
  /* 32-bit */
  RESIN_X86_EAX = 0,
  RESIN_X86_ECX,
  RESIN_X86_EDX,
  RESIN_X86_EBX,
  RESIN_X86_ESP,
  RESIN_X86_EBP,
  RESIN_X86_ESI,
  RESIN_X86_EDI,

  RESIN_X86_R8D,
  RESIN_X86_R9D,
  RESIN_X86_R10D,
  RESIN_X86_R11D,
  RESIN_X86_R12D,
  RESIN_X86_R13D,
  RESIN_X86_R14D,
  RESIN_X86_R15D,

  RESIN_X86_EIP,

  /* 64-bit */
  RESIN_X86_RAX,
  RESIN_X86_RCX,
  RESIN_X86_RDX,
  RESIN_X86_RBX,
  RESIN_X86_RSP,
  RESIN_X86_RBP,
  RESIN_X86_RSI,
  RESIN_X86_RDI,

  RESIN_X86_R8,
  RESIN_X86_R9,
  RESIN_X86_R10,
  RESIN_X86_R11,
  RESIN_X86_R12,
  RESIN_X86_R13,
  RESIN_X86_R14,
  RESIN_X86_R15,

  RESIN_X86_RIP,

  /* Meta */
  RESIN_X86_XAX,
  RESIN_X86_XCX,
  RESIN_X86_XDX,
  RESIN_X86_XBX,
  RESIN_X86_XSP,
  RESIN_X86_XBP,
  RESIN_X86_XSI,
  RESIN_X86_XDI,

  RESIN_X86_XIP,

  RESIN_X86_NONE
};

enum _ResinX86PtrTarget
{
  RESIN_X86_PTR_BYTE,
  RESIN_X86_PTR_DWORD,
  RESIN_X86_PTR_QWORD
};

RESIN_API ResinX86Writer * resin_x86_writer_new (gpointer code_address);
RESIN_API ResinX86Writer * resin_x86_writer_ref (ResinX86Writer * writer);
RESIN_API void resin_x86_writer_unref (ResinX86Writer * writer);

RESIN_API void resin_x86_writer_init (ResinX86Writer * writer,
    gpointer code_address);
RESIN_API void resin_x86_writer_clear (ResinX86Writer * writer);

RESIN_API void resin_x86_writer_reset (ResinX86Writer * writer,
    gpointer code_address);
RESIN_API void resin_x86_writer_set_target_cpu (ResinX86Writer * self,
    ResinCpuType cpu_type);
RESIN_API void resin_x86_writer_set_target_abi (ResinX86Writer * self,
    ResinAbiType abi_type);

RESIN_API gpointer resin_x86_writer_cur (ResinX86Writer * self);
RESIN_API guint resin_x86_writer_offset (ResinX86Writer * self);

RESIN_API gboolean resin_x86_writer_flush (ResinX86Writer * self);

#if !defined (RESIN_GIR_COMPILATION)
RESIN_API ResinX86Reg resin_x86_reg_from_capstone (x86_reg reg);
#endif
RESIN_API ResinX86Reg resin_x86_writer_get_cpu_register_for_nth_argument (
    ResinX86Writer * self, guint n);

RESIN_API gboolean resin_x86_writer_put_label (ResinX86Writer * self,
    gconstpointer id);

RESIN_API gboolean resin_x86_writer_can_branch_directly_between (ResinAddress from,
    ResinAddress to);
RESIN_API gboolean resin_x86_writer_put_call_address_with_arguments (
    ResinX86Writer * self, ResinCallingConvention conv, ResinAddress func,
    guint n_args, ...);
RESIN_API gboolean resin_x86_writer_put_call_address_with_arguments_array (
    ResinX86Writer * self, ResinCallingConvention conv, ResinAddress func,
    guint n_args, const ResinArgument * args);
RESIN_API gboolean resin_x86_writer_put_call_address_with_aligned_arguments (
    ResinX86Writer * self, ResinCallingConvention conv, ResinAddress func,
    guint n_args, ...);
RESIN_API gboolean resin_x86_writer_put_call_address_with_aligned_arguments_array (
    ResinX86Writer * self, ResinCallingConvention conv, ResinAddress func,
    guint n_args, const ResinArgument * args);
RESIN_API gboolean resin_x86_writer_put_call_reg_with_arguments (
    ResinX86Writer * self, ResinCallingConvention conv, ResinX86Reg reg,
    guint n_args, ...);
RESIN_API gboolean resin_x86_writer_put_call_reg_with_arguments_array (
    ResinX86Writer * self, ResinCallingConvention conv, ResinX86Reg reg,
    guint n_args, const ResinArgument * args);
RESIN_API gboolean resin_x86_writer_put_call_reg_with_aligned_arguments (
    ResinX86Writer * self, ResinCallingConvention conv, ResinX86Reg reg,
    guint n_args, ...);
RESIN_API gboolean resin_x86_writer_put_call_reg_with_aligned_arguments_array (
    ResinX86Writer * self, ResinCallingConvention conv, ResinX86Reg reg,
    guint n_args, const ResinArgument * args);
RESIN_API gboolean resin_x86_writer_put_call_reg_offset_ptr_with_arguments (
    ResinX86Writer * self, ResinCallingConvention conv, ResinX86Reg reg,
    gssize offset, guint n_args, ...);
RESIN_API gboolean resin_x86_writer_put_call_reg_offset_ptr_with_arguments_array (
    ResinX86Writer * self, ResinCallingConvention conv, ResinX86Reg reg,
    gssize offset, guint n_args, const ResinArgument * args);
RESIN_API gboolean resin_x86_writer_put_call_reg_offset_ptr_with_aligned_arguments (
    ResinX86Writer * self, ResinCallingConvention conv, ResinX86Reg reg,
    gssize offset, guint n_args, ...);
RESIN_API gboolean
    resin_x86_writer_put_call_reg_offset_ptr_with_aligned_arguments_array (
    ResinX86Writer * self, ResinCallingConvention conv, ResinX86Reg reg,
    gssize offset, guint n_args, const ResinArgument * args);
RESIN_API gboolean resin_x86_writer_put_call_address (ResinX86Writer * self,
    ResinAddress address);
RESIN_API gboolean resin_x86_writer_put_call_reg (ResinX86Writer * self,
    ResinX86Reg reg);
RESIN_API gboolean resin_x86_writer_put_call_reg_offset_ptr (ResinX86Writer * self,
    ResinX86Reg reg, gssize offset);
RESIN_API gboolean resin_x86_writer_put_call_indirect (ResinX86Writer * self,
    ResinAddress addr);
RESIN_API gboolean resin_x86_writer_put_call_indirect_label (ResinX86Writer * self,
    gconstpointer label_id);
RESIN_API void resin_x86_writer_put_call_near_label (ResinX86Writer * self,
    gconstpointer label_id);
RESIN_API void resin_x86_writer_put_leave (ResinX86Writer * self);
RESIN_API void resin_x86_writer_put_ret (ResinX86Writer * self);
RESIN_API void resin_x86_writer_put_ret_imm (ResinX86Writer * self,
    guint16 imm_value);
RESIN_API gboolean resin_x86_writer_put_jmp_address (ResinX86Writer * self,
    ResinAddress address);
RESIN_API void resin_x86_writer_put_jmp_short_label (ResinX86Writer * self,
    gconstpointer label_id);
RESIN_API void resin_x86_writer_put_jmp_near_label (ResinX86Writer * self,
    gconstpointer label_id);
RESIN_API gboolean resin_x86_writer_put_jmp_reg (ResinX86Writer * self,
    ResinX86Reg reg);
RESIN_API gboolean resin_x86_writer_put_jmp_reg_ptr (ResinX86Writer * self,
    ResinX86Reg reg);
RESIN_API gboolean resin_x86_writer_put_jmp_reg_offset_ptr (ResinX86Writer * self,
    ResinX86Reg reg, gssize offset);
RESIN_API gboolean resin_x86_writer_put_jmp_near_ptr (ResinX86Writer * self,
    ResinAddress address);
RESIN_API gboolean resin_x86_writer_put_jcc_short (ResinX86Writer * self,
    x86_insn instruction_id, gconstpointer target, ResinBranchHint hint);
RESIN_API gboolean resin_x86_writer_put_jcc_near (ResinX86Writer * self,
    x86_insn instruction_id, gconstpointer target, ResinBranchHint hint);
RESIN_API void resin_x86_writer_put_jcc_short_label (ResinX86Writer * self,
    x86_insn instruction_id, gconstpointer label_id, ResinBranchHint hint);
RESIN_API void resin_x86_writer_put_jcc_near_label (ResinX86Writer * self,
    x86_insn instruction_id, gconstpointer label_id, ResinBranchHint hint);

RESIN_API gboolean resin_x86_writer_put_add_reg_imm (ResinX86Writer * self,
    ResinX86Reg reg, gssize imm_value);
RESIN_API gboolean resin_x86_writer_put_add_reg_reg (ResinX86Writer * self,
    ResinX86Reg dst_reg, ResinX86Reg src_reg);
RESIN_API gboolean resin_x86_writer_put_add_reg_near_ptr (ResinX86Writer * self,
    ResinX86Reg dst_reg, ResinAddress src_address);
RESIN_API gboolean resin_x86_writer_put_sub_reg_imm (ResinX86Writer * self,
    ResinX86Reg reg, gssize imm_value);
RESIN_API gboolean resin_x86_writer_put_sub_reg_reg (ResinX86Writer * self,
    ResinX86Reg dst_reg, ResinX86Reg src_reg);
RESIN_API gboolean resin_x86_writer_put_sub_reg_near_ptr (ResinX86Writer * self,
    ResinX86Reg dst_reg, ResinAddress src_address);
RESIN_API gboolean resin_x86_writer_put_inc_reg (ResinX86Writer * self,
    ResinX86Reg reg);
RESIN_API gboolean resin_x86_writer_put_dec_reg (ResinX86Writer * self,
    ResinX86Reg reg);
RESIN_API gboolean resin_x86_writer_put_inc_reg_ptr (ResinX86Writer * self,
    ResinX86PtrTarget target, ResinX86Reg reg);
RESIN_API gboolean resin_x86_writer_put_dec_reg_ptr (ResinX86Writer * self,
    ResinX86PtrTarget target, ResinX86Reg reg);
RESIN_API gboolean resin_x86_writer_put_lock_xadd_reg_ptr_reg (ResinX86Writer * self,
    ResinX86Reg dst_reg, ResinX86Reg src_reg);
RESIN_API gboolean resin_x86_writer_put_lock_cmpxchg_reg_ptr_reg (
    ResinX86Writer * self, ResinX86Reg dst_reg, ResinX86Reg src_reg);
RESIN_API gboolean resin_x86_writer_put_lock_inc_imm32_ptr (ResinX86Writer * self,
    gpointer target);
RESIN_API gboolean resin_x86_writer_put_lock_dec_imm32_ptr (ResinX86Writer * self,
    gpointer target);

RESIN_API gboolean resin_x86_writer_put_and_reg_reg (ResinX86Writer * self,
    ResinX86Reg dst_reg, ResinX86Reg src_reg);
RESIN_API gboolean resin_x86_writer_put_and_reg_u32 (ResinX86Writer * self,
    ResinX86Reg reg, guint32 imm_value);
RESIN_API gboolean resin_x86_writer_put_shl_reg_u8 (ResinX86Writer * self,
    ResinX86Reg reg, guint8 imm_value);
RESIN_API gboolean resin_x86_writer_put_shr_reg_u8 (ResinX86Writer * self,
    ResinX86Reg reg, guint8 imm_value);
RESIN_API gboolean resin_x86_writer_put_xor_reg_reg (ResinX86Writer * self,
    ResinX86Reg dst_reg, ResinX86Reg src_reg);
RESIN_API gboolean resin_x86_writer_put_bswap_reg (ResinX86Writer * self,
    ResinX86Reg reg);

RESIN_API gboolean resin_x86_writer_put_mov_reg_reg (ResinX86Writer * self,
    ResinX86Reg dst_reg, ResinX86Reg src_reg);
RESIN_API gboolean resin_x86_writer_put_mov_reg_u32 (ResinX86Writer * self,
    ResinX86Reg dst_reg, guint32 imm_value);
RESIN_API gboolean resin_x86_writer_put_mov_reg_u64 (ResinX86Writer * self,
    ResinX86Reg dst_reg, guint64 imm_value);
RESIN_API void resin_x86_writer_put_mov_reg_address (ResinX86Writer * self,
    ResinX86Reg dst_reg, ResinAddress address);
RESIN_API void resin_x86_writer_put_mov_reg_ptr_u32 (ResinX86Writer * self,
    ResinX86Reg dst_reg, guint32 imm_value);
RESIN_API gboolean resin_x86_writer_put_mov_reg_offset_ptr_u32 (ResinX86Writer * self,
    ResinX86Reg dst_reg, gssize dst_offset, guint32 imm_value);
RESIN_API void resin_x86_writer_put_mov_reg_ptr_reg (ResinX86Writer * self,
    ResinX86Reg dst_reg, ResinX86Reg src_reg);
RESIN_API gboolean resin_x86_writer_put_mov_reg_offset_ptr_reg (ResinX86Writer * self,
    ResinX86Reg dst_reg, gssize dst_offset, ResinX86Reg src_reg);
RESIN_API void resin_x86_writer_put_mov_reg_reg_ptr (ResinX86Writer * self,
    ResinX86Reg dst_reg, ResinX86Reg src_reg);
RESIN_API gboolean resin_x86_writer_put_mov_reg_reg_offset_ptr (ResinX86Writer * self,
    ResinX86Reg dst_reg, ResinX86Reg src_reg, gssize src_offset);
RESIN_API gboolean resin_x86_writer_put_mov_reg_base_index_scale_offset_ptr (
    ResinX86Writer * self, ResinX86Reg dst_reg, ResinX86Reg base_reg,
    ResinX86Reg index_reg, guint8 scale, gssize offset);

RESIN_API gboolean resin_x86_writer_put_mov_reg_near_ptr (ResinX86Writer * self,
    ResinX86Reg dst_reg, ResinAddress src_address);
RESIN_API gboolean resin_x86_writer_put_mov_near_ptr_reg (ResinX86Writer * self,
    ResinAddress dst_address, ResinX86Reg src_reg);

RESIN_API gboolean resin_x86_writer_put_mov_reg_u32_ptr (ResinX86Writer * self,
    ResinX86Reg dst_reg, guint32 address);
RESIN_API gboolean resin_x86_writer_put_mov_u32_ptr_reg (ResinX86Writer * self,
    guint32 address, ResinX86Reg src_reg);
RESIN_API gboolean resin_x86_writer_put_mov_fs_u32_ptr_reg (ResinX86Writer * self,
    guint32 fs_offset, ResinX86Reg src_reg);
RESIN_API gboolean resin_x86_writer_put_mov_reg_fs_u32_ptr (ResinX86Writer * self,
    ResinX86Reg dst_reg, guint32 fs_offset);
RESIN_API void resin_x86_writer_put_mov_fs_reg_ptr_reg (ResinX86Writer * self,
    ResinX86Reg fs_offset, ResinX86Reg src_reg);
RESIN_API void resin_x86_writer_put_mov_reg_fs_reg_ptr (ResinX86Writer * self,
    ResinX86Reg dst_reg, ResinX86Reg fs_offset);
RESIN_API gboolean resin_x86_writer_put_mov_gs_u32_ptr_reg (ResinX86Writer * self,
    guint32 fs_offset, ResinX86Reg src_reg);
RESIN_API gboolean resin_x86_writer_put_mov_reg_gs_u32_ptr (ResinX86Writer * self,
    ResinX86Reg dst_reg, guint32 fs_offset);
RESIN_API void resin_x86_writer_put_mov_gs_reg_ptr_reg (ResinX86Writer * self,
    ResinX86Reg gs_offset, ResinX86Reg src_reg);
RESIN_API void resin_x86_writer_put_mov_reg_gs_reg_ptr (ResinX86Writer * self,
    ResinX86Reg dst_reg, ResinX86Reg gs_offset);

RESIN_API void resin_x86_writer_put_movq_xmm0_esp_offset_ptr (ResinX86Writer * self,
    gint8 offset);
RESIN_API void resin_x86_writer_put_movq_eax_offset_ptr_xmm0 (ResinX86Writer * self,
    gint8 offset);
RESIN_API void resin_x86_writer_put_movdqu_xmm0_esp_offset_ptr (ResinX86Writer * self,
    gint8 offset);
RESIN_API void resin_x86_writer_put_movdqu_eax_offset_ptr_xmm0 (ResinX86Writer * self,
    gint8 offset);

RESIN_API gboolean resin_x86_writer_put_lea_reg_reg_offset (ResinX86Writer * self,
    ResinX86Reg dst_reg, ResinX86Reg src_reg, gssize src_offset);

RESIN_API gboolean resin_x86_writer_put_xchg_reg_reg_ptr (ResinX86Writer * self,
    ResinX86Reg left_reg, ResinX86Reg right_reg);

RESIN_API void resin_x86_writer_put_push_u32 (ResinX86Writer * self,
    guint32 imm_value);
RESIN_API gboolean resin_x86_writer_put_push_near_ptr (ResinX86Writer * self,
    ResinAddress address);
RESIN_API gboolean resin_x86_writer_put_push_reg (ResinX86Writer * self,
    ResinX86Reg reg);
RESIN_API gboolean resin_x86_writer_put_pop_reg (ResinX86Writer * self,
    ResinX86Reg reg);
RESIN_API void resin_x86_writer_put_push_imm_ptr (ResinX86Writer * self,
    gconstpointer imm_ptr);
RESIN_API void resin_x86_writer_put_pushax (ResinX86Writer * self);
RESIN_API void resin_x86_writer_put_popax (ResinX86Writer * self);
RESIN_API void resin_x86_writer_put_pushfx (ResinX86Writer * self);
RESIN_API void resin_x86_writer_put_popfx (ResinX86Writer * self);
RESIN_API void resin_x86_writer_put_sahf (ResinX86Writer * self);
RESIN_API void resin_x86_writer_put_lahf (ResinX86Writer * self);

RESIN_API gboolean resin_x86_writer_put_test_reg_reg (ResinX86Writer * self,
    ResinX86Reg reg_a, ResinX86Reg reg_b);
RESIN_API gboolean resin_x86_writer_put_test_reg_u32 (ResinX86Writer * self,
    ResinX86Reg reg, guint32 imm_value);
RESIN_API gboolean resin_x86_writer_put_cmp_reg_i32 (ResinX86Writer * self,
    ResinX86Reg reg, gint32 imm_value);
RESIN_API gboolean resin_x86_writer_put_cmp_reg_offset_ptr_reg (ResinX86Writer * self,
    ResinX86Reg reg_a, gssize offset, ResinX86Reg reg_b);
RESIN_API void resin_x86_writer_put_cmp_imm_ptr_imm_u32 (ResinX86Writer * self,
    gconstpointer imm_ptr, guint32 imm_value);
RESIN_API gboolean resin_x86_writer_put_cmp_reg_reg (ResinX86Writer * self,
    ResinX86Reg reg_a, ResinX86Reg reg_b);
RESIN_API void resin_x86_writer_put_clc (ResinX86Writer * self);
RESIN_API void resin_x86_writer_put_stc (ResinX86Writer * self);
RESIN_API void resin_x86_writer_put_cld (ResinX86Writer * self);
RESIN_API void resin_x86_writer_put_std (ResinX86Writer * self);

RESIN_API void resin_x86_writer_put_cpuid (ResinX86Writer * self);
RESIN_API void resin_x86_writer_put_lfence (ResinX86Writer * self);
RESIN_API void resin_x86_writer_put_rdtsc (ResinX86Writer * self);
RESIN_API void resin_x86_writer_put_pause (ResinX86Writer * self);
RESIN_API void resin_x86_writer_put_nop (ResinX86Writer * self);
RESIN_API void resin_x86_writer_put_endbr (ResinX86Writer * self);
RESIN_API void resin_x86_writer_put_breakpoint (ResinX86Writer * self);
RESIN_API void resin_x86_writer_put_padding (ResinX86Writer * self, guint n);
RESIN_API void resin_x86_writer_put_nop_padding (ResinX86Writer * self, guint n);

RESIN_API gboolean resin_x86_writer_put_fxsave_reg_ptr (ResinX86Writer * self,
    ResinX86Reg reg);
RESIN_API gboolean resin_x86_writer_put_fxrstor_reg_ptr (ResinX86Writer * self,
    ResinX86Reg reg);

RESIN_API gboolean resin_x86_writer_put_vmovdqu64_reg_offset_ptr_zmm (
    ResinX86Writer * self, ResinX86Reg dst_base, gssize dst_offset, guint src_zmm);
RESIN_API gboolean resin_x86_writer_put_vmovdqu64_zmm_reg_offset_ptr (
    ResinX86Writer * self, guint dst_zmm, ResinX86Reg src_base, gssize src_offset);
RESIN_API gboolean resin_x86_writer_put_vextracti64x4_reg_offset_ptr_zmm (
    ResinX86Writer * self, ResinX86Reg dst_base, gssize dst_offset, guint src_zmm,
    guint8 imm);
RESIN_API gboolean resin_x86_writer_put_vinserti64x4_zmm_reg_offset_ptr (
    ResinX86Writer * self, guint dst_zmm, ResinX86Reg src_base, gssize src_offset,
    guint8 imm);
RESIN_API gboolean resin_x86_writer_put_kmovq_reg_offset_ptr_kreg (
    ResinX86Writer * self, ResinX86Reg dst_base, gssize dst_offset, guint src_kreg);
RESIN_API gboolean resin_x86_writer_put_kmovq_kreg_reg_offset_ptr (
    ResinX86Writer * self, guint dst_kreg, ResinX86Reg src_base, gssize src_offset);

RESIN_API void resin_x86_writer_put_u8 (ResinX86Writer * self, guint8 value);
RESIN_API void resin_x86_writer_put_s8 (ResinX86Writer * self, gint8 value);
RESIN_API void resin_x86_writer_put_bytes (ResinX86Writer * self, const guint8 * data,
    guint n);

G_END_DECLS

#endif
