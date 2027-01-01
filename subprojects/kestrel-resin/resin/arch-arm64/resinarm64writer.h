/*
 * Copyright (C) 2014-2026 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 * Copyright (C) 2017 Antonio Ken Iannillo <ak.iannillo@gmail.com>
 * Copyright (C) 2023-2026 Håvard Sørbø <havard@hsorbo.no>
 * Copyright (C) 2023 Fabian Freyer <fabian.freyer@physik.tu-berlin.de>
 * Copyright (C) 2026 inforcqb <fanjiawei080615@qq.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#ifndef __RESIN_ARM64_WRITER_H__
#define __RESIN_ARM64_WRITER_H__

#include <capstone.h>
#include <resin/resindefs.h>
#include <resin/resinmemory.h>
#include <resin/resinmetalarray.h>
#include <resin/resinmetalhash.h>

#define RESIN_ARM64_ADRP_MAX_DISTANCE 0xfffff000
#define RESIN_ARM64_B_MAX_DISTANCE 0x07fffffc

#define RESIN_ARM64_SYSREG(op0, op1, crn, crm, op2) \
    ( \
      (((op0 == 2) ? 0 : 1) << 14) | \
      (op1 << 11) | \
      (crn << 7) | \
      (crm << 3) | \
      op2 \
    )
#define RESIN_ARM64_SYSREG_TPIDR_EL0 RESIN_ARM64_SYSREG (3, 3, 13, 0, 2)
#define RESIN_ARM64_SYSREG_TPIDRRO_EL0 RESIN_ARM64_SYSREG (3, 3, 13, 0, 3)

G_BEGIN_DECLS

typedef struct _ResinArm64Writer ResinArm64Writer;
typedef guint ResinArm64Addressing;
typedef guint ResinArm64IndexMode;
typedef struct _ResinArm64Reference ResinArm64Reference;
typedef guint ResinArm64ReferenceKind;

/*
 * Valid values:
 * - G_LITTLE_ENDIAN
 * - G_BIG_ENDIAN
 * - G_BYTE_ORDER (an alias for one of the above)
 */
typedef int ResinArm64DataEndian;

struct _ResinArm64Writer
{
  volatile gint ref_count;
  gboolean flush_on_destroy;

  /*
   * Whilst instructions in AArch64 are always in little endian (even on
   * big-endian systems), the data is in native endian. Thus since we wish to
   * support writing code for big-endian systems on little-endian targets and
   * vice versa, we need to check the writer configuration before writing data.
   */
  ResinArm64DataEndian data_endian;
  ResinOS target_os;
  ResinPtrauthSupport ptrauth_support;
  ResinAddress (* sign) (ResinAddress value);

  guint32 * base;
  guint32 * code;
  ResinAddress pc;

  ResinMetalHashTable * label_defs;
  ResinMetalArray label_refs;
  ResinMetalArray literal_refs;
  const guint32 * earliest_literal_insn;

  ResinMetalArray * reference_log;
  ResinArm64Addressing call_addressing;
  gpointer literal_pool;
  ResinAddress literal_pool_pc;
};

enum _ResinArm64Addressing
{
  RESIN_ARM64_ADDRESSING_RELATIVE,
  RESIN_ARM64_ADDRESSING_ABSOLUTE,
};

enum _ResinArm64IndexMode
{
  RESIN_INDEX_POST_ADJUST   = 1,
  RESIN_INDEX_SIGNED_OFFSET = 2,
  RESIN_INDEX_PRE_ADJUST    = 3,
};

struct _ResinArm64Reference
{
  ResinArm64ReferenceKind kind;
  ResinAddress pc;
  ResinAddress target;
};

enum _ResinArm64ReferenceKind
{
  RESIN_ARM64_REFERENCE_ADDRESS_LITERAL,
  RESIN_ARM64_REFERENCE_INTEGER_LITERAL,
  RESIN_ARM64_REFERENCE_PC_RELATIVE,
};

RESIN_API ResinArm64Writer * resin_arm64_writer_new (gpointer code_address);
RESIN_API ResinArm64Writer * resin_arm64_writer_ref (ResinArm64Writer * writer);
RESIN_API void resin_arm64_writer_unref (ResinArm64Writer * writer);

RESIN_API void resin_arm64_writer_init (ResinArm64Writer * writer,
    gpointer code_address);
RESIN_API void resin_arm64_writer_clear (ResinArm64Writer * writer);

RESIN_API void resin_arm64_writer_reset (ResinArm64Writer * writer,
    gpointer code_address);

RESIN_API gpointer resin_arm64_writer_cur (ResinArm64Writer * self);
RESIN_API guint resin_arm64_writer_offset (ResinArm64Writer * self);
RESIN_API void resin_arm64_writer_skip (ResinArm64Writer * self, guint n_bytes);

RESIN_API gboolean resin_arm64_writer_flush (ResinArm64Writer * self);

RESIN_API gboolean resin_arm64_writer_put_label (ResinArm64Writer * self,
    gconstpointer id);

RESIN_API void resin_arm64_writer_put_call_address_with_arguments (
    ResinArm64Writer * self, ResinAddress func, guint n_args, ...);
RESIN_API void resin_arm64_writer_put_call_address_with_arguments_array (
    ResinArm64Writer * self, ResinAddress func, guint n_args,
    const ResinArgument * args);
RESIN_API void resin_arm64_writer_put_call_reg_with_arguments (
    ResinArm64Writer * self, arm64_reg reg, guint n_args, ...);
RESIN_API void resin_arm64_writer_put_call_reg_with_arguments_array (
    ResinArm64Writer * self, arm64_reg reg, guint n_args,
    const ResinArgument * args);

RESIN_API void resin_arm64_writer_put_branch_address (ResinArm64Writer * self,
    ResinAddress address);

RESIN_API gboolean resin_arm64_writer_can_branch_directly_between (
    ResinArm64Writer * self, ResinAddress from, ResinAddress to);
RESIN_API gboolean resin_arm64_writer_put_b_imm (ResinArm64Writer * self,
    ResinAddress address);
RESIN_API void resin_arm64_writer_put_b_label (ResinArm64Writer * self,
    gconstpointer label_id);
RESIN_API void resin_arm64_writer_put_b_cond_label (ResinArm64Writer * self,
    arm64_cc cc, gconstpointer label_id);
RESIN_API gboolean resin_arm64_writer_put_bl_imm (ResinArm64Writer * self,
    ResinAddress address);
RESIN_API void resin_arm64_writer_put_bl_label (ResinArm64Writer * self,
    gconstpointer label_id);
RESIN_API gboolean resin_arm64_writer_put_br_reg (ResinArm64Writer * self,
    arm64_reg reg);
RESIN_API gboolean resin_arm64_writer_put_br_reg_no_auth (ResinArm64Writer * self,
    arm64_reg reg);
RESIN_API gboolean resin_arm64_writer_put_jmp_reg (ResinArm64Writer * self,
    arm64_reg reg);
RESIN_API gboolean resin_arm64_writer_put_jmp_reg_no_auth (ResinArm64Writer * self,
    arm64_reg reg);
RESIN_API gboolean resin_arm64_writer_put_blr_reg (ResinArm64Writer * self,
    arm64_reg reg);
RESIN_API gboolean resin_arm64_writer_put_blr_reg_no_auth (ResinArm64Writer * self,
    arm64_reg reg);
RESIN_API void resin_arm64_writer_put_ret (ResinArm64Writer * self);
RESIN_API gboolean resin_arm64_writer_put_ret_reg (ResinArm64Writer * self,
    arm64_reg reg);
RESIN_API gboolean resin_arm64_writer_put_cbz_reg_imm (ResinArm64Writer * self,
    arm64_reg reg, ResinAddress target);
RESIN_API gboolean resin_arm64_writer_put_cbnz_reg_imm (ResinArm64Writer * self,
    arm64_reg reg, ResinAddress target);
RESIN_API void resin_arm64_writer_put_cbz_reg_label (ResinArm64Writer * self,
    arm64_reg reg, gconstpointer label_id);
RESIN_API void resin_arm64_writer_put_cbnz_reg_label (ResinArm64Writer * self,
    arm64_reg reg, gconstpointer label_id);
RESIN_API gboolean resin_arm64_writer_put_tbz_reg_imm_imm (ResinArm64Writer * self,
    arm64_reg reg, guint bit, ResinAddress target);
RESIN_API gboolean resin_arm64_writer_put_tbnz_reg_imm_imm (ResinArm64Writer * self,
    arm64_reg reg, guint bit, ResinAddress target);
RESIN_API void resin_arm64_writer_put_tbz_reg_imm_label (ResinArm64Writer * self,
    arm64_reg reg, guint bit, gconstpointer label_id);
RESIN_API void resin_arm64_writer_put_tbnz_reg_imm_label (ResinArm64Writer * self,
    arm64_reg reg, guint bit, gconstpointer label_id);

RESIN_API gboolean resin_arm64_writer_put_push_reg_reg (ResinArm64Writer * self,
    arm64_reg reg_a, arm64_reg reg_b);
RESIN_API gboolean resin_arm64_writer_put_pop_reg_reg (ResinArm64Writer * self,
    arm64_reg reg_a, arm64_reg reg_b);
RESIN_API void resin_arm64_writer_put_push_all_x_registers (ResinArm64Writer * self);
RESIN_API void resin_arm64_writer_put_pop_all_x_registers (ResinArm64Writer * self);
RESIN_API void resin_arm64_writer_put_push_all_q_registers (ResinArm64Writer * self);
RESIN_API void resin_arm64_writer_put_pop_all_q_registers (ResinArm64Writer * self);

RESIN_API gboolean resin_arm64_writer_put_ldr_reg_address (ResinArm64Writer * self,
    arm64_reg reg, ResinAddress address);
RESIN_API gboolean resin_arm64_writer_put_ldr_reg_u32 (ResinArm64Writer * self,
    arm64_reg reg, guint32 val);
RESIN_API gboolean resin_arm64_writer_put_ldr_reg_u64 (ResinArm64Writer * self,
    arm64_reg reg, guint64 val);
RESIN_API gboolean resin_arm64_writer_put_ldr_reg_u32_ptr (ResinArm64Writer * self,
    arm64_reg reg, ResinAddress src_address);
RESIN_API gboolean resin_arm64_writer_put_ldr_reg_u64_ptr (ResinArm64Writer * self,
    arm64_reg reg, ResinAddress src_address);
RESIN_API guint resin_arm64_writer_put_ldr_reg_ref (ResinArm64Writer * self,
    arm64_reg reg);
RESIN_API void resin_arm64_writer_put_ldr_reg_value (ResinArm64Writer * self,
    guint ref, ResinAddress value);
RESIN_API gboolean resin_arm64_writer_put_ldr_reg_reg (ResinArm64Writer * self,
    arm64_reg dst_reg, arm64_reg src_reg);
RESIN_API gboolean resin_arm64_writer_put_ldr_reg_reg_offset (ResinArm64Writer * self,
    arm64_reg dst_reg, arm64_reg src_reg, gsize src_offset);
RESIN_API gboolean resin_arm64_writer_put_ldr_reg_reg_offset_mode (
    ResinArm64Writer * self, arm64_reg dst_reg, arm64_reg src_reg,
    gssize src_offset, ResinArm64IndexMode mode);
RESIN_API gboolean resin_arm64_writer_put_ldur_reg_reg_offset (
    ResinArm64Writer * self, arm64_reg dst_reg, arm64_reg src_reg,
    gssize src_offset);
RESIN_API gboolean resin_arm64_writer_put_ldrsw_reg_reg_offset (
    ResinArm64Writer * self, arm64_reg dst_reg, arm64_reg src_reg,
    gsize src_offset);
RESIN_API gboolean resin_arm64_writer_put_adrp_reg_address (ResinArm64Writer * self,
    arm64_reg reg, ResinAddress address);
RESIN_API gboolean resin_arm64_writer_put_str_reg_reg (ResinArm64Writer * self,
    arm64_reg src_reg, arm64_reg dst_reg);
RESIN_API gboolean resin_arm64_writer_put_str_reg_reg_offset (ResinArm64Writer * self,
    arm64_reg src_reg, arm64_reg dst_reg, gsize dst_offset);
RESIN_API gboolean resin_arm64_writer_put_str_reg_reg_offset_mode (
    ResinArm64Writer * self, arm64_reg src_reg, arm64_reg dst_reg,
    gssize dst_offset, ResinArm64IndexMode mode);
RESIN_API gboolean resin_arm64_writer_put_ldp_reg_reg_reg_offset (
    ResinArm64Writer * self, arm64_reg reg_a, arm64_reg reg_b, arm64_reg reg_src,
    gssize src_offset, ResinArm64IndexMode mode);
RESIN_API gboolean resin_arm64_writer_put_stp_reg_reg_reg_offset (
    ResinArm64Writer * self, arm64_reg reg_a, arm64_reg reg_b, arm64_reg reg_dst,
    gssize dst_offset, ResinArm64IndexMode mode);
RESIN_API gboolean resin_arm64_writer_put_mov_reg_reg (ResinArm64Writer * self,
    arm64_reg dst_reg, arm64_reg src_reg);
RESIN_API void resin_arm64_writer_put_mov_reg_nzcv (ResinArm64Writer * self,
    arm64_reg reg);
RESIN_API void resin_arm64_writer_put_mov_nzcv_reg (ResinArm64Writer * self,
    arm64_reg reg);
RESIN_API gboolean resin_arm64_writer_put_movk_reg_imm (ResinArm64Writer * self,
    arm64_reg reg, guint16 imm, guint shift);
RESIN_API gboolean resin_arm64_writer_put_uxtw_reg_reg (ResinArm64Writer * self,
    arm64_reg dst_reg, arm64_reg src_reg);
RESIN_API gboolean resin_arm64_writer_put_add_reg_reg_imm (ResinArm64Writer * self,
    arm64_reg dst_reg, arm64_reg left_reg, gsize right_value);
RESIN_API gboolean resin_arm64_writer_put_add_reg_reg_reg (ResinArm64Writer * self,
    arm64_reg dst_reg, arm64_reg left_reg, arm64_reg right_reg);
RESIN_API gboolean resin_arm64_writer_put_sub_reg_reg_imm (ResinArm64Writer * self,
    arm64_reg dst_reg, arm64_reg left_reg, gsize right_value);
RESIN_API gboolean resin_arm64_writer_put_sub_reg_reg_reg (ResinArm64Writer * self,
    arm64_reg dst_reg, arm64_reg left_reg, arm64_reg right_reg);
RESIN_API gboolean resin_arm64_writer_put_and_reg_reg_imm (ResinArm64Writer * self,
    arm64_reg dst_reg, arm64_reg left_reg, guint64 right_value);
RESIN_API gboolean resin_arm64_writer_put_eor_reg_reg_reg (ResinArm64Writer * self,
    arm64_reg dst_reg, arm64_reg left_reg, arm64_reg right_reg);
RESIN_API gboolean resin_arm64_writer_put_eor_reg_reg_imm (ResinArm64Writer * self,
    arm64_reg dst_reg, arm64_reg left_reg, guint64 right_value);
RESIN_API gboolean resin_arm64_writer_put_ubfm (ResinArm64Writer * self,
    arm64_reg dst_reg, arm64_reg src_reg, guint8 imms, guint8 immr);
RESIN_API gboolean resin_arm64_writer_put_lsl_reg_imm (ResinArm64Writer * self,
    arm64_reg dst_reg, arm64_reg src_reg, guint8 shift);
RESIN_API gboolean resin_arm64_writer_put_lsr_reg_imm (ResinArm64Writer * self,
    arm64_reg dst_reg, arm64_reg src_reg, guint8 shift);
RESIN_API gboolean resin_arm64_writer_put_tst_reg_imm (ResinArm64Writer * self,
    arm64_reg reg, guint64 imm_value);
RESIN_API gboolean resin_arm64_writer_put_cmp_reg_reg (ResinArm64Writer * self,
    arm64_reg reg_a, arm64_reg reg_b);

RESIN_API gboolean resin_arm64_writer_put_xpaci_reg (ResinArm64Writer * self,
    arm64_reg reg);
RESIN_API gboolean resin_arm64_writer_put_paciza_reg (ResinArm64Writer * self,
    arm64_reg reg);
RESIN_API gboolean resin_arm64_writer_put_pacia_reg_reg (ResinArm64Writer * self,
    arm64_reg dst_reg, arm64_reg mod_reg);

RESIN_API void resin_arm64_writer_put_svc_imm (ResinArm64Writer * self, guint16 imm);

RESIN_API void resin_arm64_writer_put_nop (ResinArm64Writer * self);
RESIN_API void resin_arm64_writer_put_bti (ResinArm64Writer * self);
RESIN_API void resin_arm64_writer_put_brk_imm (ResinArm64Writer * self, guint16 imm);
RESIN_API gboolean resin_arm64_writer_put_mrs (ResinArm64Writer * self,
    arm64_reg dst_reg, guint16 system_reg);

RESIN_API void resin_arm64_writer_put_instruction (ResinArm64Writer * self,
    guint32 insn);
RESIN_API gboolean resin_arm64_writer_put_bytes (ResinArm64Writer * self,
    const guint8 * data, guint n);

RESIN_API ResinAddress resin_arm64_writer_sign (ResinArm64Writer * self,
    ResinAddress value);

G_END_DECLS

#endif
