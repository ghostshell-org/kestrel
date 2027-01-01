/*
 * Copyright (C) 2014-2026 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 * Copyright (C)      2019 Jon Wilson <jonwilson@zepler.net>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#ifndef __RESIN_MIPS_WRITER_H__
#define __RESIN_MIPS_WRITER_H__

#include <capstone.h>
#include <resin/resindefs.h>
#include <resin/resinmetalarray.h>
#include <resin/resinmetalhash.h>

#define RESIN_MIPS_J_MAX_DISTANCE (1 << 28)

G_BEGIN_DECLS

typedef struct _ResinMipsWriter ResinMipsWriter;

struct _ResinMipsWriter
{
  volatile gint ref_count;
  gboolean flush_on_destroy;

  guint32 * base;
  guint32 * code;
  ResinAddress pc;

  ResinMetalHashTable * label_defs;
  ResinMetalArray label_refs;
};

RESIN_API ResinMipsWriter * resin_mips_writer_new (gpointer code_address);
RESIN_API ResinMipsWriter * resin_mips_writer_ref (ResinMipsWriter * writer);
RESIN_API void resin_mips_writer_unref (ResinMipsWriter * writer);

RESIN_API void resin_mips_writer_init (ResinMipsWriter * writer,
    gpointer code_address);
RESIN_API void resin_mips_writer_clear (ResinMipsWriter * writer);

RESIN_API void resin_mips_writer_reset (ResinMipsWriter * writer,
    gpointer code_address);

RESIN_API gpointer resin_mips_writer_cur (ResinMipsWriter * self);
RESIN_API guint resin_mips_writer_offset (ResinMipsWriter * self);
RESIN_API void resin_mips_writer_skip (ResinMipsWriter * self, guint n_bytes);

RESIN_API gboolean resin_mips_writer_flush (ResinMipsWriter * self);

RESIN_API gboolean resin_mips_writer_put_label (ResinMipsWriter * self,
    gconstpointer id);

RESIN_API void resin_mips_writer_put_call_address_with_arguments (
    ResinMipsWriter * self, ResinAddress func, guint n_args, ...);
RESIN_API void resin_mips_writer_put_call_address_with_arguments_array (
    ResinMipsWriter * self, ResinAddress func, guint n_args,
    const ResinArgument * args);
RESIN_API void resin_mips_writer_put_call_reg_with_arguments (ResinMipsWriter * self,
    mips_reg reg, guint n_args, ...);
RESIN_API void resin_mips_writer_put_call_reg_with_arguments_array (
    ResinMipsWriter * self, mips_reg reg, guint n_args, const ResinArgument * args);

RESIN_API gboolean resin_mips_writer_can_branch_directly_between (ResinAddress from,
    ResinAddress to);
RESIN_API gboolean resin_mips_writer_put_j_address (ResinMipsWriter * self,
    ResinAddress address);
RESIN_API gboolean resin_mips_writer_put_j_address_without_nop (
    ResinMipsWriter * self, ResinAddress address);
RESIN_API void resin_mips_writer_put_j_label (ResinMipsWriter * self,
    gconstpointer label_id);
RESIN_API void resin_mips_writer_put_jr_reg (ResinMipsWriter * self, mips_reg reg);
RESIN_API void resin_mips_writer_put_jal_address (ResinMipsWriter * self,
    guint32 address);
RESIN_API void resin_mips_writer_put_jalr_reg (ResinMipsWriter * self, mips_reg reg);
RESIN_API void resin_mips_writer_put_b_offset (ResinMipsWriter * self, gint32 offset);
RESIN_API void resin_mips_writer_put_beq_reg_reg_label (ResinMipsWriter * self,
    mips_reg right_reg, mips_reg left_reg, gconstpointer label_id);
RESIN_API void resin_mips_writer_put_ret (ResinMipsWriter * self);

RESIN_API void resin_mips_writer_put_la_reg_address (ResinMipsWriter * self,
    mips_reg reg, ResinAddress address);
RESIN_API void resin_mips_writer_put_lui_reg_imm (ResinMipsWriter * self,
    mips_reg reg, guint imm);
RESIN_API void resin_mips_writer_put_dsll_reg_reg (ResinMipsWriter * self,
    mips_reg dst_reg, mips_reg src_reg, guint amount);
RESIN_API void resin_mips_writer_put_ori_reg_reg_imm (ResinMipsWriter * self,
    mips_reg rt, mips_reg rs, guint imm);
RESIN_API void resin_mips_writer_put_ld_reg_reg_offset (ResinMipsWriter * self,
    mips_reg dst_reg, mips_reg src_reg, gsize src_offset);
RESIN_API void resin_mips_writer_put_lw_reg_reg_offset (ResinMipsWriter * self,
    mips_reg dst_reg, mips_reg src_reg, gsize src_offset);
RESIN_API void resin_mips_writer_put_lw32_reg_reg_offset (ResinMipsWriter * self,
    mips_reg dst_reg, mips_reg src_reg, gsize src_offset);
RESIN_API void resin_mips_writer_put_sw_reg_reg_offset (ResinMipsWriter * self,
    mips_reg src_reg, mips_reg dst_reg, gsize dst_offset);
RESIN_API void resin_mips_writer_put_move_reg_reg (ResinMipsWriter * self,
    mips_reg dst_reg, mips_reg src_reg);
RESIN_API void resin_mips_writer_put_addu_reg_reg_reg (ResinMipsWriter * self,
    mips_reg dst_reg, mips_reg left_reg, mips_reg right_reg);
RESIN_API void resin_mips_writer_put_addi_reg_reg_imm (ResinMipsWriter * self,
    mips_reg dst_reg, mips_reg left_reg, gint32 imm);
RESIN_API void resin_mips_writer_put_addi_reg_imm (ResinMipsWriter * self,
    mips_reg dst_reg, gint32 imm);
RESIN_API void resin_mips_writer_put_sub_reg_reg_imm (ResinMipsWriter * self,
    mips_reg dst_reg, mips_reg left_reg, gint32 imm);

RESIN_API void resin_mips_writer_put_push_reg (ResinMipsWriter * self, mips_reg reg);
RESIN_API void resin_mips_writer_put_pop_reg (ResinMipsWriter * self, mips_reg reg);

RESIN_API void resin_mips_writer_put_mfhi_reg (ResinMipsWriter * self, mips_reg reg);
RESIN_API void resin_mips_writer_put_mflo_reg (ResinMipsWriter * self, mips_reg reg);
RESIN_API void resin_mips_writer_put_mthi_reg (ResinMipsWriter * self, mips_reg reg);
RESIN_API void resin_mips_writer_put_mtlo_reg (ResinMipsWriter * self, mips_reg reg);

RESIN_API void resin_mips_writer_put_nop (ResinMipsWriter * self);
RESIN_API void resin_mips_writer_put_break (ResinMipsWriter * self);

RESIN_API void resin_mips_writer_put_prologue_trampoline (ResinMipsWriter * self,
    mips_reg reg, ResinAddress address);

RESIN_API void resin_mips_writer_put_instruction (ResinMipsWriter * self,
    guint32 insn);
RESIN_API gboolean resin_mips_writer_put_bytes (ResinMipsWriter * self,
    const guint8 * data, guint n);

G_END_DECLS

#endif
