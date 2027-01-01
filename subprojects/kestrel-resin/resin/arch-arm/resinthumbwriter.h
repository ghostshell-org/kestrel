/*
 * Copyright (C) 2010-2022 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#ifndef __RESIN_THUMB_WRITER_H__
#define __RESIN_THUMB_WRITER_H__

#include <capstone.h>
#include <resin/arch-arm/resinarmwriter.h>
#include <resin/resindefs.h>
#include <resin/resinmetalarray.h>
#include <resin/resinmetalhash.h>

#define RESIN_THUMB_B_MAX_DISTANCE 0x00fffffe

G_BEGIN_DECLS

typedef struct _ResinThumbWriter ResinThumbWriter;

struct _ResinThumbWriter
{
  volatile gint ref_count;
  gboolean flush_on_destroy;

  ResinOS target_os;
  ResinCpuFeatures cpu_features;

  guint16 * base;
  guint16 * code;
  ResinAddress pc;

  ResinMetalHashTable * label_defs;
  ResinMetalArray label_refs;
  ResinMetalArray literal_refs;
  const guint16 * earliest_literal_insn;

  ResinMetalArray * reference_log;
  ResinArmAddressing call_addressing;
};

RESIN_API ResinThumbWriter * resin_thumb_writer_new (gpointer code_address);
RESIN_API ResinThumbWriter * resin_thumb_writer_ref (ResinThumbWriter * writer);
RESIN_API void resin_thumb_writer_unref (ResinThumbWriter * writer);

RESIN_API void resin_thumb_writer_init (ResinThumbWriter * writer,
    gpointer code_address);
RESIN_API void resin_thumb_writer_clear (ResinThumbWriter * writer);

RESIN_API void resin_thumb_writer_reset (ResinThumbWriter * writer,
    gpointer code_address);
RESIN_API void resin_thumb_writer_set_target_os (ResinThumbWriter * self, ResinOS os);

RESIN_API gpointer resin_thumb_writer_cur (ResinThumbWriter * self);
RESIN_API guint resin_thumb_writer_offset (ResinThumbWriter * self);
RESIN_API void resin_thumb_writer_skip (ResinThumbWriter * self, guint n_bytes);

RESIN_API gboolean resin_thumb_writer_flush (ResinThumbWriter * self);
RESIN_API void resin_thumb_writer_commit_literals (ResinThumbWriter * self);

RESIN_API gboolean resin_thumb_writer_put_label (ResinThumbWriter * self,
    gconstpointer id);
RESIN_API gboolean resin_thumb_writer_commit_label (ResinThumbWriter * self,
    gconstpointer id);

RESIN_API void resin_thumb_writer_put_call_address_with_arguments (
    ResinThumbWriter * self, ResinAddress func, guint n_args, ...);
RESIN_API void resin_thumb_writer_put_call_address_with_arguments_array (
    ResinThumbWriter * self, ResinAddress func, guint n_args,
    const ResinArgument * args);
RESIN_API void resin_thumb_writer_put_call_reg_with_arguments (
    ResinThumbWriter * self, arm_reg reg, guint n_args, ...);
RESIN_API void resin_thumb_writer_put_call_reg_with_arguments_array (
    ResinThumbWriter * self, arm_reg reg, guint n_args, const ResinArgument * args);

RESIN_API void resin_thumb_writer_put_branch_address (ResinThumbWriter * self,
    ResinAddress address);

RESIN_API void resin_thumb_writer_put_branch_link_address (ResinThumbWriter * self,
    ResinAddress address);
RESIN_API gboolean resin_thumb_writer_can_branch_directly_between (
    ResinThumbWriter * self, ResinAddress from, ResinAddress to);
RESIN_API void resin_thumb_writer_put_b_imm (ResinThumbWriter * self,
    ResinAddress target);
RESIN_API void resin_thumb_writer_put_b_label (ResinThumbWriter * self,
    gconstpointer label_id);
RESIN_API void resin_thumb_writer_put_b_label_wide (ResinThumbWriter * self,
    gconstpointer label_id);
RESIN_API void resin_thumb_writer_put_bx_reg (ResinThumbWriter * self, arm_reg reg);
RESIN_API void resin_thumb_writer_put_bl_imm (ResinThumbWriter * self,
    ResinAddress target);
RESIN_API void resin_thumb_writer_put_bl_label (ResinThumbWriter * self,
    gconstpointer label_id);
RESIN_API void resin_thumb_writer_put_blx_imm (ResinThumbWriter * self,
    ResinAddress target);
RESIN_API void resin_thumb_writer_put_blx_reg (ResinThumbWriter * self, arm_reg reg);
RESIN_API void resin_thumb_writer_put_cmp_reg_imm (ResinThumbWriter * self,
    arm_reg reg, guint8 imm_value);
RESIN_API void resin_thumb_writer_put_beq_label (ResinThumbWriter * self,
    gconstpointer label_id);
RESIN_API void resin_thumb_writer_put_bne_label (ResinThumbWriter * self,
    gconstpointer label_id);
RESIN_API void resin_thumb_writer_put_b_cond_label (ResinThumbWriter * self,
    arm_cc cc, gconstpointer label_id);
RESIN_API void resin_thumb_writer_put_b_cond_label_wide (ResinThumbWriter * self,
    arm_cc cc, gconstpointer label_id);
RESIN_API void resin_thumb_writer_put_cbz_reg_label (ResinThumbWriter * self,
    arm_reg reg, gconstpointer label_id);
RESIN_API void resin_thumb_writer_put_cbnz_reg_label (ResinThumbWriter * self,
    arm_reg reg, gconstpointer label_id);

RESIN_API gboolean resin_thumb_writer_put_push_regs (ResinThumbWriter * self,
    guint n_regs, arm_reg first_reg, ...);
RESIN_API gboolean resin_thumb_writer_put_push_regs_array (ResinThumbWriter * self,
    guint n_regs, const arm_reg * regs);
RESIN_API gboolean resin_thumb_writer_put_pop_regs (ResinThumbWriter * self,
    guint n_regs, arm_reg first_reg, ...);
RESIN_API gboolean resin_thumb_writer_put_pop_regs_array (ResinThumbWriter * self,
    guint n_regs, const arm_reg * regs);
RESIN_API gboolean resin_thumb_writer_put_vpush_range (ResinThumbWriter * self,
    arm_reg first_reg, arm_reg last_reg);
RESIN_API gboolean resin_thumb_writer_put_vpop_range (ResinThumbWriter * self,
    arm_reg first_reg, arm_reg last_reg);
RESIN_API gboolean resin_thumb_writer_put_ldr_reg_address (ResinThumbWriter * self,
    arm_reg reg, ResinAddress address);
RESIN_API gboolean resin_thumb_writer_put_ldr_reg_u32 (ResinThumbWriter * self,
    arm_reg reg, guint32 val);
RESIN_API void resin_thumb_writer_put_ldr_reg_reg (ResinThumbWriter * self,
    arm_reg dst_reg, arm_reg src_reg);
RESIN_API gboolean resin_thumb_writer_put_ldr_reg_reg_offset (ResinThumbWriter * self,
    arm_reg dst_reg, arm_reg src_reg, gsize src_offset);
RESIN_API void resin_thumb_writer_put_ldrb_reg_reg (ResinThumbWriter * self,
    arm_reg dst_reg, arm_reg src_reg);
void resin_thumb_writer_put_ldrh_reg_reg (ResinThumbWriter * self, arm_reg dst_reg,
    arm_reg src_reg);
void resin_thumb_writer_put_ldrsb_reg_reg (ResinThumbWriter * self,
    arm_reg dst_reg, arm_reg src_reg);
void resin_thumb_writer_put_ldrsh_reg_reg (ResinThumbWriter * self,
    arm_reg dst_reg, arm_reg src_reg);
void resin_thumb_writer_put_ldrd_reg_reg_reg (ResinThumbWriter * self,
    arm_reg dst_reg, arm_reg dst_reg2, arm_reg src_reg);
RESIN_API gboolean resin_thumb_writer_put_vldr_reg_reg_offset (
    ResinThumbWriter * self, arm_reg dst_reg, arm_reg src_reg, gssize src_offset);
RESIN_API void resin_thumb_writer_put_ldmia_reg_mask (ResinThumbWriter * self,
    arm_reg reg, guint16 mask);
RESIN_API void resin_thumb_writer_put_str_reg_reg (ResinThumbWriter * self,
    arm_reg src_reg, arm_reg dst_reg);
RESIN_API gboolean resin_thumb_writer_put_str_reg_reg_offset (ResinThumbWriter * self,
    arm_reg src_reg, arm_reg dst_reg, gsize dst_offset);
RESIN_API void resin_thumb_writer_put_mov_reg_reg (ResinThumbWriter * self,
    arm_reg dst_reg, arm_reg src_reg);
RESIN_API void resin_thumb_writer_put_mov_reg_u8 (ResinThumbWriter * self,
    arm_reg dst_reg, guint8 imm_value);
RESIN_API void resin_thumb_writer_put_mov_reg_cpsr (ResinThumbWriter * self,
    arm_reg reg);
RESIN_API void resin_thumb_writer_put_mov_cpsr_reg (ResinThumbWriter * self,
    arm_reg reg);
RESIN_API gboolean resin_thumb_writer_put_mrc (ResinThumbWriter * self,
    guint8 coproc, guint8 opc1, arm_reg dst_reg, guint8 crn, guint8 crm,
    guint8 opc2);
RESIN_API void resin_thumb_writer_put_rev_reg_reg (ResinThumbWriter * self,
    arm_reg dst_reg, arm_reg src_reg);
RESIN_API gboolean resin_thumb_writer_put_add_reg_imm (ResinThumbWriter * self,
    arm_reg dst_reg, gssize imm_value);
RESIN_API void resin_thumb_writer_put_add_reg_reg (ResinThumbWriter * self,
    arm_reg dst_reg, arm_reg src_reg);
RESIN_API void resin_thumb_writer_put_add_reg_reg_reg (ResinThumbWriter * self,
    arm_reg dst_reg, arm_reg left_reg, arm_reg right_reg);
RESIN_API gboolean resin_thumb_writer_put_add_reg_reg_imm (ResinThumbWriter * self,
    arm_reg dst_reg, arm_reg left_reg, gssize right_value);
RESIN_API gboolean resin_thumb_writer_put_addw_reg_reg_imm (
    ResinThumbWriter * self, arm_reg dst_reg, arm_reg left_reg,
    guint16 right_value);
RESIN_API gboolean resin_thumb_writer_put_sub_reg_imm (ResinThumbWriter * self,
    arm_reg dst_reg, gssize imm_value);
RESIN_API void resin_thumb_writer_put_sub_reg_reg (ResinThumbWriter * self,
    arm_reg dst_reg, arm_reg src_reg);
RESIN_API void resin_thumb_writer_put_sub_reg_reg_reg (ResinThumbWriter * self,
    arm_reg dst_reg, arm_reg left_reg, arm_reg right_reg);
RESIN_API gboolean resin_thumb_writer_put_sub_reg_reg_imm (ResinThumbWriter * self,
    arm_reg dst_reg, arm_reg left_reg, gssize right_value);
RESIN_API gboolean resin_thumb_writer_put_subw_reg_reg_imm (
    ResinThumbWriter * self, arm_reg dst_reg, arm_reg left_reg,
    guint16 right_value);
RESIN_API gboolean resin_thumb_writer_put_and_reg_reg_imm (ResinThumbWriter * self,
    arm_reg dst_reg, arm_reg left_reg, gssize right_value);
RESIN_API gboolean resin_thumb_writer_put_or_reg_reg_imm (ResinThumbWriter * self,
    arm_reg dst_reg, arm_reg left_reg, gssize right_value);
RESIN_API gboolean resin_thumb_writer_put_lsl_reg_reg_imm (ResinThumbWriter * self,
    arm_reg dst_reg, arm_reg left_reg, guint8 right_value);
RESIN_API gboolean resin_thumb_writer_put_lsls_reg_reg_imm (ResinThumbWriter * self,
    arm_reg dst_reg, arm_reg left_reg, guint8 right_value);
RESIN_API gboolean resin_thumb_writer_put_lsrs_reg_reg_imm (ResinThumbWriter * self,
    arm_reg dst_reg, arm_reg left_reg, guint8 right_value);
RESIN_API gboolean resin_thumb_writer_put_mrs_reg_reg (ResinThumbWriter * self,
    arm_reg dst_reg, arm_sysreg src_reg);
RESIN_API gboolean resin_thumb_writer_put_msr_reg_reg (ResinThumbWriter * self,
    arm_sysreg dst_reg, arm_reg src_reg);

RESIN_API void resin_thumb_writer_put_nop (ResinThumbWriter * self);
RESIN_API void resin_thumb_writer_put_bkpt_imm (ResinThumbWriter * self, guint8 imm);
RESIN_API void resin_thumb_writer_put_breakpoint (ResinThumbWriter * self);

RESIN_API void resin_thumb_writer_put_instruction (ResinThumbWriter * self,
    guint16 insn);
RESIN_API void resin_thumb_writer_put_instruction_wide (ResinThumbWriter * self,
    guint16 upper, guint16 lower);
RESIN_API void resin_thumb_writer_put_arm_veneer_entry (ResinThumbWriter * self);
RESIN_API void resin_thumb_writer_put_arm_instruction (ResinThumbWriter * self,
    guint32 insn);
RESIN_API gboolean resin_thumb_writer_put_bytes (ResinThumbWriter * self,
    const guint8 * data, guint n);

G_END_DECLS

#endif
