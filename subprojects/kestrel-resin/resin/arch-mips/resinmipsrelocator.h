/*
 * Copyright (C) 2014-2026 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#ifndef __RESIN_MIPS_RELOCATOR_H__
#define __RESIN_MIPS_RELOCATOR_H__

#include "resinmipswriter.h"

#include <capstone.h>

G_BEGIN_DECLS

typedef struct _ResinMipsRelocator ResinMipsRelocator;

struct _ResinMipsRelocator
{
  volatile gint ref_count;

  csh capstone;

  const guint8 * input_start;
  const guint8 * input_cur;
  ResinAddress input_pc;
  cs_insn ** input_insns;
  ResinMipsWriter * output;

  guint inpos;
  guint outpos;

  gboolean eob;
  gboolean eoi;
  gboolean delay_slot_pending;
};

RESIN_API ResinMipsRelocator * resin_mips_relocator_new (gconstpointer input_code,
    ResinMipsWriter * output);
RESIN_API ResinMipsRelocator * resin_mips_relocator_ref (
    ResinMipsRelocator * relocator);
RESIN_API void resin_mips_relocator_unref (ResinMipsRelocator * relocator);

RESIN_API void resin_mips_relocator_init (ResinMipsRelocator * relocator,
    gconstpointer input_code, ResinMipsWriter * output);
RESIN_API void resin_mips_relocator_clear (ResinMipsRelocator * relocator);

RESIN_API void resin_mips_relocator_reset (ResinMipsRelocator * relocator,
    gconstpointer input_code, ResinMipsWriter * output);

RESIN_API guint resin_mips_relocator_read_one (ResinMipsRelocator * self,
    const cs_insn ** instruction);

RESIN_API cs_insn * resin_mips_relocator_peek_next_write_insn (
    ResinMipsRelocator * self);
RESIN_API gpointer resin_mips_relocator_peek_next_write_source (
    ResinMipsRelocator * self);
RESIN_API void resin_mips_relocator_skip_one (ResinMipsRelocator * self);
RESIN_API gboolean resin_mips_relocator_write_one (ResinMipsRelocator * self);
RESIN_API void resin_mips_relocator_write_all (ResinMipsRelocator * self);

RESIN_API gboolean resin_mips_relocator_eob (ResinMipsRelocator * self);
RESIN_API gboolean resin_mips_relocator_eoi (ResinMipsRelocator * self);

RESIN_API gboolean resin_mips_relocator_can_relocate (gpointer address,
    guint min_bytes, ResinRelocationScenario scenario, ResinRelocationPolicy policy,
    guint * maximum, mips_reg * available_scratch_reg);
RESIN_API guint resin_mips_relocator_relocate (gpointer from, guint min_bytes,
    gpointer to);

G_END_DECLS

#endif
