/*
 * Copyright (C) 2010-2017 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#ifndef __RESIN_THUMB_RELOCATOR_H__
#define __RESIN_THUMB_RELOCATOR_H__

#include "resinthumbwriter.h"

#include <capstone.h>

G_BEGIN_DECLS

typedef struct _ResinThumbRelocator ResinThumbRelocator;
typedef struct _ResinITBlock ResinITBlock;
typedef guint ResinITBranchType;

struct _ResinITBlock
{
  gboolean active;
  arm_cc cc;

  const cs_insn * insns[4];
  guint8 offset;
  guint8 size;
  guint8 else_region_size;
  gboolean tests_each_child;

  gpointer then_label;
  gpointer end_label;
  gpointer skip_label;
};

struct _ResinThumbRelocator
{
  volatile gint ref_count;

  csh capstone;

  const guint8 * input_start;
  const guint8 * input_cur;
  ResinAddress input_pc;
  cs_insn ** input_insns;
  ResinThumbWriter * output;

  guint inpos;
  guint outpos;

  gboolean eob;
  gboolean eoi;

  ResinITBlock it_block;
  ResinITBranchType it_branch_type;

  arm_reg scratch_regs[16];
  guint n_scratch_regs;
  guint16 clobbered_regs;
};

enum _ResinITBranchType
{
  RESIN_IT_BRANCH_INVALID,
  RESIN_IT_BRANCH_SHORT,
  RESIN_IT_BRANCH_LONG
};

RESIN_API ResinThumbRelocator * resin_thumb_relocator_new (gconstpointer input_code,
    ResinThumbWriter * output);
RESIN_API ResinThumbRelocator * resin_thumb_relocator_ref (
    ResinThumbRelocator * relocator);
RESIN_API void resin_thumb_relocator_unref (ResinThumbRelocator * relocator);

RESIN_API void resin_thumb_relocator_init (ResinThumbRelocator * relocator,
    gconstpointer input_code, ResinThumbWriter * output);
RESIN_API void resin_thumb_relocator_clear (ResinThumbRelocator * relocator);

RESIN_API void resin_thumb_relocator_reset (ResinThumbRelocator * relocator,
    gconstpointer input_code, ResinThumbWriter * output);
void resin_thumb_relocator_set_it_branch_type (ResinThumbRelocator * self,
    ResinITBranchType type);
RESIN_API void resin_thumb_relocator_set_scratch_regs (ResinThumbRelocator * self,
    const arm_reg * regs, guint n_regs);
RESIN_API guint16 resin_thumb_relocator_get_clobbered_regs (
    ResinThumbRelocator * self);

RESIN_API guint resin_thumb_relocator_read_one (ResinThumbRelocator * self,
    const cs_insn ** instruction);

RESIN_API gboolean resin_thumb_relocator_is_eob_instruction (
    const cs_insn * instruction);

RESIN_API cs_insn * resin_thumb_relocator_peek_next_write_insn (
    ResinThumbRelocator * self);
RESIN_API gpointer resin_thumb_relocator_peek_next_write_source (
    ResinThumbRelocator * self);
RESIN_API void resin_thumb_relocator_skip_one (ResinThumbRelocator * self);
RESIN_API gboolean resin_thumb_relocator_write_one (ResinThumbRelocator * self);
RESIN_API gboolean resin_thumb_relocator_copy_one (ResinThumbRelocator * self);
RESIN_API void resin_thumb_relocator_write_all (ResinThumbRelocator * self);

RESIN_API gboolean resin_thumb_relocator_eob (ResinThumbRelocator * self);
RESIN_API gboolean resin_thumb_relocator_eoi (ResinThumbRelocator * self);

RESIN_API gboolean resin_thumb_relocator_can_relocate (gpointer address,
    guint min_bytes, ResinRelocationScenario scenario, guint * maximum);
RESIN_API guint resin_thumb_relocator_relocate (gpointer from, guint min_bytes,
    gpointer to);

G_END_DECLS

#endif
