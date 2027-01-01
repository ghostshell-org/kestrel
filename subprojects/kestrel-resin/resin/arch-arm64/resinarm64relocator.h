/*
 * Copyright (C) 2014-2026 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 * Copyright (C) 2026 Jiska Classen <jclassen@seemoo.tu-darmstadt.de>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#ifndef __RESIN_ARM64_RELOCATOR_H__
#define __RESIN_ARM64_RELOCATOR_H__

#include "resinarm64writer.h"

#include <capstone.h>

G_BEGIN_DECLS

typedef struct _ResinArm64Relocator ResinArm64Relocator;

struct _ResinArm64Relocator
{
  volatile gint ref_count;

  csh capstone;

  const guint8 * input_start;
  const guint8 * input_cur;
  ResinAddress input_pc;
  cs_insn ** input_insns;
  ResinArm64Writer * output;

  guint inpos;
  guint outpos;

  gboolean eob;
  gboolean eoi;

  arm64_reg scratch_reg;
  ResinMemoryRange code_range;
  ResinArm64Addressing addressing;
};

RESIN_API ResinArm64Relocator * resin_arm64_relocator_new (gconstpointer input_code,
    ResinArm64Writer * output);
RESIN_API ResinArm64Relocator * resin_arm64_relocator_ref (
    ResinArm64Relocator * relocator);
RESIN_API void resin_arm64_relocator_unref (ResinArm64Relocator * relocator);

RESIN_API void resin_arm64_relocator_init (ResinArm64Relocator * relocator,
    gconstpointer input_code, ResinArm64Writer * output);
RESIN_API void resin_arm64_relocator_clear (ResinArm64Relocator * relocator);

RESIN_API void resin_arm64_relocator_reset (ResinArm64Relocator * relocator,
    gconstpointer input_code, ResinArm64Writer * output);

RESIN_API void resin_arm64_relocator_set_scratch_reg (
    ResinArm64Relocator * relocator, arm64_reg reg);
RESIN_API void resin_arm64_relocator_set_code_range (ResinArm64Relocator * relocator,
    const ResinMemoryRange * range);

RESIN_API guint resin_arm64_relocator_read_one (ResinArm64Relocator * self,
    const cs_insn ** instruction);
RESIN_API gboolean resin_arm64_relocator_read_until_resumable (
    ResinArm64Relocator * self, ResinRelocationScenario scenario);
RESIN_API arm64_reg resin_arm64_relocator_pick_exit_reg (ResinArm64Relocator * self,
    ResinAddress target);
RESIN_API gboolean resin_arm64_relocator_is_ip_reg_live_at (
    ResinArm64Relocator * self, ResinAddress pc);

RESIN_API cs_insn * resin_arm64_relocator_peek_next_write_insn (
    ResinArm64Relocator * self);
RESIN_API gpointer resin_arm64_relocator_peek_next_write_source (
    ResinArm64Relocator * self);
RESIN_API void resin_arm64_relocator_skip_one (ResinArm64Relocator * self);
RESIN_API gboolean resin_arm64_relocator_write_one (ResinArm64Relocator * self);
RESIN_API void resin_arm64_relocator_write_all (ResinArm64Relocator * self);

RESIN_API gboolean resin_arm64_relocator_eob (ResinArm64Relocator * self);
RESIN_API gboolean resin_arm64_relocator_eoi (ResinArm64Relocator * self);

RESIN_API gboolean resin_arm64_relocator_can_relocate (gpointer address,
    guint min_bytes, ResinRelocationScenario scenario, ResinRelocationPolicy policy,
    guint * maximum, arm64_reg * available_scratch_reg);
RESIN_API gboolean resin_arm64_relocator_can_relocate_within (gpointer address,
    ResinAddress pc, guint min_bytes, ResinRelocationScenario scenario,
    ResinRelocationPolicy policy,
    const ResinMemoryRange * code_range, guint * maximum,
    arm64_reg * available_scratch_reg);
RESIN_API guint resin_arm64_relocator_relocate (gpointer from, guint min_bytes,
    gpointer to);

G_END_DECLS

#endif
