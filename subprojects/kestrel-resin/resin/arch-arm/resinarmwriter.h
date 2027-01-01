/*
 * Copyright (C) 2010-2026 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#ifndef __RESIN_ARM_WRITER_H__
#define __RESIN_ARM_WRITER_H__

#include <capstone.h>
#include <resin/resindefs.h>
#include <resin/resinmetalarray.h>
#include <resin/resinmetalhash.h>

#define RESIN_ARM_B_MAX_DISTANCE 0x01fffffc

G_BEGIN_DECLS

typedef struct _ResinArmWriter ResinArmWriter;
typedef guint ResinArmAddressing;
typedef struct _ResinArmReference ResinArmReference;
typedef guint ResinArmReferenceKind;

struct _ResinArmWriter
{
  volatile gint ref_count;
  gboolean flush_on_destroy;

  ResinOS target_os;
  ResinCpuFeatures cpu_features;

  guint32 * base;
  guint32 * code;
  ResinAddress pc;

  ResinMetalHashTable * label_defs;
  ResinMetalArray label_refs;
  ResinMetalArray literal_refs;
  const guint32 * earliest_literal_insn;
  guint literal_commit_inhibit;

  ResinMetalArray * reference_log;
  ResinArmAddressing call_addressing;
};

enum _ResinArmAddressing
{
  RESIN_ARM_ADDRESSING_RELATIVE,
  RESIN_ARM_ADDRESSING_ABSOLUTE,
};

struct _ResinArmReference
{
  ResinArmReferenceKind kind;
  ResinAddress pc;
  ResinAddress target;
};

enum _ResinArmReferenceKind
{
  RESIN_ARM_REFERENCE_ADDRESS_LITERAL,
  RESIN_ARM_REFERENCE_INTEGER_LITERAL,
  RESIN_ARM_REFERENCE_PC_RELATIVE,
};

RESIN_API ResinArmWriter * resin_arm_writer_new (gpointer code_address);
RESIN_API ResinArmWriter * resin_arm_writer_ref (ResinArmWriter * writer);
RESIN_API void resin_arm_writer_unref (ResinArmWriter * writer);

RESIN_API void resin_arm_writer_init (ResinArmWriter * writer, gpointer code_address);
RESIN_API void resin_arm_writer_clear (ResinArmWriter * writer);

RESIN_API void resin_arm_writer_reset (ResinArmWriter * writer,
    gpointer code_address);
RESIN_API void resin_arm_writer_set_target_os (ResinArmWriter * self, ResinOS os);

RESIN_API gpointer resin_arm_writer_cur (ResinArmWriter * self);
RESIN_API guint resin_arm_writer_offset (ResinArmWriter * self);
RESIN_API void resin_arm_writer_skip (ResinArmWriter * self, guint n_bytes);

RESIN_API gboolean resin_arm_writer_flush (ResinArmWriter * self);
RESIN_API void resin_arm_writer_commit_literals (ResinArmWriter * self);

RESIN_API gboolean resin_arm_writer_put_label (ResinArmWriter * self,
    gconstpointer id);

RESIN_API void resin_arm_writer_put_call_address_with_arguments (
    ResinArmWriter * self, ResinAddress func, guint n_args, ...);
RESIN_API void resin_arm_writer_put_call_address_with_arguments_array (
    ResinArmWriter * self, ResinAddress func, guint n_args,
    const ResinArgument * args);
RESIN_API void resin_arm_writer_put_call_reg (ResinArmWriter * self, arm_reg reg);
RESIN_API void resin_arm_writer_put_call_reg_with_arguments (ResinArmWriter * self,
    arm_reg reg, guint n_args, ...);
RESIN_API void resin_arm_writer_put_call_reg_with_arguments_array (
    ResinArmWriter * self, arm_reg reg, guint n_args, const ResinArgument * args);

RESIN_API void resin_arm_writer_put_branch_address (ResinArmWriter * self,
    ResinAddress address);

RESIN_API gboolean resin_arm_writer_can_branch_directly_between (
    ResinArmWriter * self, ResinAddress from, ResinAddress to);
RESIN_API gboolean resin_arm_writer_put_b_imm (ResinArmWriter * self,
    ResinAddress target);
RESIN_API gboolean resin_arm_writer_put_b_cond_imm (ResinArmWriter * self,
    arm_cc cc, ResinAddress target);
RESIN_API void resin_arm_writer_put_b_label (ResinArmWriter * self,
    gconstpointer label_id);
RESIN_API void resin_arm_writer_put_b_cond_label (ResinArmWriter * self,
    arm_cc cc, gconstpointer label_id);
RESIN_API gboolean resin_arm_writer_put_bl_imm (ResinArmWriter * self,
    ResinAddress target);
RESIN_API gboolean resin_arm_writer_put_blx_imm (ResinArmWriter * self,
    ResinAddress target);
RESIN_API void resin_arm_writer_put_bl_label (ResinArmWriter * self,
    gconstpointer label_id);
RESIN_API void resin_arm_writer_put_bx_reg (ResinArmWriter * self, arm_reg reg);
RESIN_API void resin_arm_writer_put_bl_reg (ResinArmWriter * self, arm_reg reg);
RESIN_API void resin_arm_writer_put_blx_reg (ResinArmWriter * self, arm_reg reg);
RESIN_API void resin_arm_writer_put_ret (ResinArmWriter * self);

RESIN_API void resin_arm_writer_put_push_regs (ResinArmWriter * self, guint n, ...);
RESIN_API void resin_arm_writer_put_pop_regs (ResinArmWriter * self, guint n, ...);
RESIN_API gboolean resin_arm_writer_put_vpush_range (ResinArmWriter * self,
    arm_reg first_reg, arm_reg last_reg);
RESIN_API gboolean resin_arm_writer_put_vpop_range (ResinArmWriter * self,
    arm_reg first_reg, arm_reg last_reg);

RESIN_API gboolean resin_arm_writer_put_ldr_reg_address (ResinArmWriter * self,
    arm_reg reg, ResinAddress address);
RESIN_API gboolean resin_arm_writer_put_ldr_reg_u32 (ResinArmWriter * self,
    arm_reg reg, guint32 val);
RESIN_API gboolean resin_arm_writer_put_ldr_reg_reg (ResinArmWriter * self,
    arm_reg dst_reg, arm_reg src_reg);
RESIN_API gboolean resin_arm_writer_put_ldr_reg_reg_offset (ResinArmWriter * self,
    arm_reg dst_reg, arm_reg src_reg, gssize src_offset);
RESIN_API gboolean resin_arm_writer_put_ldr_cond_reg_reg_offset (
    ResinArmWriter * self, arm_cc cc, arm_reg dst_reg, arm_reg src_reg,
    gssize src_offset);
RESIN_API gboolean resin_arm_writer_put_ldrh_reg_reg_offset (ResinArmWriter * self,
    arm_reg dst_reg, arm_reg src_reg, gssize src_offset);
RESIN_API gboolean resin_arm_writer_put_vldr_reg_reg_offset (ResinArmWriter * self,
    arm_reg dst_reg, arm_reg src_reg, gssize src_offset);
RESIN_API void resin_arm_writer_put_ldmia_reg_mask (ResinArmWriter * self,
    arm_reg reg, guint16 mask);
RESIN_API void resin_arm_writer_put_ldmia_reg_mask_wb (ResinArmWriter * self,
    arm_reg reg, guint16 mask);
RESIN_API gboolean resin_arm_writer_put_str_reg_reg (ResinArmWriter * self,
    arm_reg src_reg, arm_reg dst_reg);
RESIN_API gboolean resin_arm_writer_put_str_reg_reg_offset (ResinArmWriter * self,
    arm_reg src_reg, arm_reg dst_reg, gssize dst_offset);
RESIN_API gboolean resin_arm_writer_put_str_cond_reg_reg_offset (
    ResinArmWriter * self, arm_cc cc, arm_reg src_reg,
    arm_reg dst_reg, gssize dst_offset);
RESIN_API void resin_arm_writer_put_mov_reg_reg (ResinArmWriter * self,
    arm_reg dst_reg, arm_reg src_reg);
RESIN_API void resin_arm_writer_put_mov_reg_reg_shift (ResinArmWriter * self,
    arm_reg dst_reg, arm_reg src_reg, arm_shifter shift,
    guint16 shift_value);
RESIN_API void resin_arm_writer_put_mov_reg_cpsr (ResinArmWriter * self, arm_reg reg);
RESIN_API void resin_arm_writer_put_mov_cpsr_reg (ResinArmWriter * self, arm_reg reg);
RESIN_API void resin_arm_writer_put_mrc (ResinArmWriter * self, guint8 coproc,
    guint8 opc1, arm_reg dst_reg, guint8 crn, guint8 crm, guint8 opc2);
RESIN_API void resin_arm_writer_put_rev_reg_reg (ResinArmWriter * self,
    arm_reg dst_reg, arm_reg src_reg);
RESIN_API void resin_arm_writer_put_add_reg_u16 (ResinArmWriter * self,
    arm_reg dst_reg, guint16 val);
RESIN_API void resin_arm_writer_put_add_reg_u32 (ResinArmWriter * self,
    arm_reg dst_reg, guint32 val);
RESIN_API void resin_arm_writer_put_add_reg_reg_imm (ResinArmWriter * self,
    arm_reg dst_reg, arm_reg src_reg, guint32 imm_val);
RESIN_API void resin_arm_writer_put_add_reg_reg_reg (ResinArmWriter * self,
    arm_reg dst_reg, arm_reg src_reg1, arm_reg src_reg2);
RESIN_API void resin_arm_writer_put_add_reg_reg_reg_shift (ResinArmWriter * self,
    arm_reg dst_reg, arm_reg src_reg1, arm_reg src_reg2, arm_shifter shift,
    guint16 shift_value);
RESIN_API void resin_arm_writer_put_sub_reg_u16 (ResinArmWriter * self,
    arm_reg dst_reg, guint16 val);
RESIN_API void resin_arm_writer_put_sub_reg_u32 (ResinArmWriter * self,
    arm_reg dst_reg, guint32 val);
RESIN_API void resin_arm_writer_put_sub_reg_reg_imm (ResinArmWriter * self,
    arm_reg dst_reg, arm_reg src_reg, guint32 imm_val);
RESIN_API void resin_arm_writer_put_sub_reg_reg_reg (ResinArmWriter * self,
    arm_reg dst_reg, arm_reg src_reg1, arm_reg src_reg2);
RESIN_API void resin_arm_writer_put_rsb_reg_reg_imm (ResinArmWriter * self,
    arm_reg dst_reg, arm_reg src_reg, guint32 imm_val);
RESIN_API void resin_arm_writer_put_ands_reg_reg_imm (ResinArmWriter * self,
    arm_reg dst_reg, arm_reg src_reg, guint32 imm_val);
RESIN_API void resin_arm_writer_put_cmp_reg_imm (ResinArmWriter * self,
    arm_reg dst_reg, guint32 imm_val);

RESIN_API void resin_arm_writer_put_nop (ResinArmWriter * self);
RESIN_API void resin_arm_writer_put_breakpoint (ResinArmWriter * self);
RESIN_API void resin_arm_writer_put_brk_imm (ResinArmWriter * self,
    guint16 imm);

RESIN_API void resin_arm_writer_put_instruction (ResinArmWriter * self, guint32 insn);
RESIN_API gboolean resin_arm_writer_put_bytes (ResinArmWriter * self,
    const guint8 * data, guint n);

G_END_DECLS

#endif
