/*
 * Copyright (C) 2024 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 * Copyright (C) 2024 Håvard Sørbø <havard@hsorbo.no>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#include "resinprocess-priv.h"

#define RESIN_WATCHLO_W ((guint32) (1U << 0))
#define RESIN_WATCHLO_R ((guint32) (1U << 1))
#define RESIN_WATCHLO_I ((guint32) (1U << 2))

static void resin_compute_base_and_mask (ResinAddress address, gsize size,
    ResinAddress * base, ResinAddress * mask);
static ResinAddress resin_set_low_bits_in_mask (ResinAddress mask);

void
_resin_mips_set_breakpoint (gsize * watch_lo,
                          guint16 * watch_hi,
                          guint breakpoint_id,
                          ResinAddress address)
{
  ResinAddress base, mask;

  resin_compute_base_and_mask (address, 4, &base, &mask);

  watch_lo[breakpoint_id] = (base << 3) | RESIN_WATCHLO_I;
  watch_hi[breakpoint_id] = mask << 3;
}

void
_resin_mips_unset_breakpoint (gsize * watch_lo,
                            guint16 * watch_hi,
                            guint breakpoint_id)
{
  watch_lo[breakpoint_id] = 0;
  watch_hi[breakpoint_id] = 0;
}

void
_resin_mips_set_watchpoint (gsize * watch_lo,
                          guint16 * watch_hi,
                          guint watchpoint_id,
                          ResinAddress address,
                          gsize size,
                          ResinWatchConditions conditions)
{
  ResinAddress base, mask;

  resin_compute_base_and_mask (address, size, &base, &mask);

  watch_lo[watchpoint_id] =
      (base << 3) |
      (((conditions & RESIN_WATCH_READ) != 0) ? RESIN_WATCHLO_R : 0U) |
      (((conditions & RESIN_WATCH_WRITE) != 0) ? RESIN_WATCHLO_W : 0U);
  watch_hi[watchpoint_id] = mask << 3;
}

void
_resin_mips_unset_watchpoint (gsize * watch_lo,
                            guint16 * watch_hi,
                            guint watchpoint_id)
{
  watch_lo[watchpoint_id] = 0;
  watch_hi[watchpoint_id] = 0;
}

static void
resin_compute_base_and_mask (ResinAddress address,
                           gsize size,
                           ResinAddress * base,
                           ResinAddress * mask)
{
  ResinAddress upper_bound;

  upper_bound = address + size - 1;

  *mask = resin_set_low_bits_in_mask (address ^ upper_bound) >> 3;
  *base = (address >> 3) & ~*mask;
}

static ResinAddress
resin_set_low_bits_in_mask (ResinAddress mask)
{
  ResinAddress result, bit;

  result = mask;
  for (bit = 1; bit != 0 && bit < result; bit <<= 1)
    result |= bit;

  return result;
}
