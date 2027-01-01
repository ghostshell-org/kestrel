/*
 * Copyright (C) 2010-2017 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#ifndef __RESIN_ARM_RELOCATOR_H__
#define __RESIN_ARM_RELOCATOR_H__

#include "resinarmwriter.h"

#include <capstone.h>

G_BEGIN_DECLS

typedef struct _ResinArmRelocator ResinArmRelocator;

struct _ResinArmRelocator
{
  volatile gint ref_count;

  csh capstone;

  const guint8 * input_start;
  const guint8 * input_cur;
  ResinAddress input_pc;
  cs_insn ** input_insns;
  ResinArmWriter * output;

  guint inpos;
  guint outpos;

  gboolean eob;
  gboolean eoi;

  arm_reg scratch_regs[16];
  guint n_scratch_regs;
  guint16 clobbered_regs;
};

RESIN_API ResinArmRelocator * resin_arm_relocator_new (gconstpointer input_code,
    ResinArmWriter * output);
RESIN_API ResinArmRelocator * resin_arm_relocator_ref (ResinArmRelocator * relocator);
RESIN_API void resin_arm_relocator_unref (ResinArmRelocator * relocator);

RESIN_API void resin_arm_relocator_init (ResinArmRelocator * relocator,
    gconstpointer input_code, ResinArmWriter * output);
RESIN_API void resin_arm_relocator_clear (ResinArmRelocator * relocator);

RESIN_API void resin_arm_relocator_reset (ResinArmRelocator * relocator,
    gconstpointer input_code, ResinArmWriter * output);
RESIN_API void resin_arm_relocator_set_scratch_regs (ResinArmRelocator * self,
    const arm_reg * regs, guint n_regs);
RESIN_API guint16 resin_arm_relocator_get_clobbered_regs (ResinArmRelocator * self);

RESIN_API guint resin_arm_relocator_read_one (ResinArmRelocator * self,
    const cs_insn ** instruction);

RESIN_API cs_insn * resin_arm_relocator_peek_next_write_insn (
    ResinArmRelocator * self);
RESIN_API gpointer resin_arm_relocator_peek_next_write_source (
    ResinArmRelocator * self);
RESIN_API void resin_arm_relocator_skip_one (ResinArmRelocator * self);
RESIN_API gboolean resin_arm_relocator_write_one (ResinArmRelocator * self);
RESIN_API void resin_arm_relocator_write_all (ResinArmRelocator * self);

RESIN_API gboolean resin_arm_relocator_eob (ResinArmRelocator * self);
RESIN_API gboolean resin_arm_relocator_eoi (ResinArmRelocator * self);

RESIN_API gboolean resin_arm_relocator_can_relocate (gpointer address,
    guint min_bytes, guint * maximum);
RESIN_API guint resin_arm_relocator_relocate (gpointer from, guint min_bytes,
    gpointer to);

G_END_DECLS

#endif
