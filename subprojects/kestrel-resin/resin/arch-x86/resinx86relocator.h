/*
 * Copyright (C) 2009-2026 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#ifndef __RESIN_X86_RELOCATOR_H__
#define __RESIN_X86_RELOCATOR_H__

#include "resinx86writer.h"

#include <capstone.h>

G_BEGIN_DECLS

typedef struct _ResinX86Relocator ResinX86Relocator;

struct _ResinX86Relocator
{
  volatile gint ref_count;

  csh capstone;

  const guint8 * input_start;
  const guint8 * input_cur;
  ResinAddress input_pc;
  cs_insn ** input_insns;
  ResinX86Writer * output;

  guint inpos;
  guint outpos;

  gboolean eob;
  gboolean eoi;

  gpointer scratch_spill_slot;
};

RESIN_API ResinX86Relocator * resin_x86_relocator_new (gconstpointer input_code,
    ResinX86Writer * output);
RESIN_API ResinX86Relocator * resin_x86_relocator_ref (ResinX86Relocator * relocator);
RESIN_API void resin_x86_relocator_unref (ResinX86Relocator * relocator);

RESIN_API void resin_x86_relocator_init (ResinX86Relocator * relocator,
    gconstpointer input_code, ResinX86Writer * output);
RESIN_API void resin_x86_relocator_clear (ResinX86Relocator * relocator);

RESIN_API void resin_x86_relocator_reset (ResinX86Relocator * relocator,
    gconstpointer input_code, ResinX86Writer * output);
RESIN_API void resin_x86_relocator_set_scratch_spill_slot (
    ResinX86Relocator * self, gpointer slot);

RESIN_API guint resin_x86_relocator_read_one (ResinX86Relocator * self,
    const cs_insn ** instruction);

RESIN_API cs_insn * resin_x86_relocator_peek_next_write_insn (
    ResinX86Relocator * self);
RESIN_API gpointer resin_x86_relocator_peek_next_write_source (
    ResinX86Relocator * self);
RESIN_API void resin_x86_relocator_skip_one (ResinX86Relocator * self);
RESIN_API void resin_x86_relocator_skip_one_no_label (ResinX86Relocator * self);
RESIN_API gboolean resin_x86_relocator_write_one (ResinX86Relocator * self);
RESIN_API gboolean resin_x86_relocator_write_one_no_label (ResinX86Relocator * self);
RESIN_API void resin_x86_relocator_write_all (ResinX86Relocator * self);

RESIN_API gboolean resin_x86_relocator_eob (ResinX86Relocator * self);
RESIN_API gboolean resin_x86_relocator_eoi (ResinX86Relocator * self);

RESIN_API gboolean resin_x86_relocator_can_relocate (gpointer address,
    guint min_bytes, ResinRelocationScenario scenario, guint * maximum);
RESIN_API guint resin_x86_relocator_relocate (gpointer from, guint min_bytes,
    gpointer to);

G_END_DECLS

#endif
