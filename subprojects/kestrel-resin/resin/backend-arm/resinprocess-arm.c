/*
 * Copyright (C) 2024 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 * Copyright (C) 2024 Håvard Sørbø <havard@hsorbo.no>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#include "resinprocess-priv.h"

#define RESIN_BCR_ENABLE ((guint32) (1U << 0))

#define RESIN_WCR_ENABLE ((guint32) (1U << 0))
#define RESIN_WCR_LOAD   ((guint32) (1U << 3))
#define RESIN_WCR_STORE  ((guint32) (1U << 4))

#define RESIN_BAS_ANY ((guint32) 15U)

#define RESIN_S_USER ((guint32) (2U << 1))

void
_resin_arm_set_breakpoint (guint32 * bcr,
                         guint32 * bvr,
                         guint breakpoint_id,
                         ResinAddress address)
{
  bcr[breakpoint_id] =
      (RESIN_BAS_ANY << 5) |
      RESIN_S_USER |
      RESIN_BCR_ENABLE;
  bvr[breakpoint_id] = address & ~1;
}

void
_resin_arm_unset_breakpoint (guint32 * bcr,
                           guint32 * bvr,
                           guint breakpoint_id)
{
  bcr[breakpoint_id] = 0;
  bvr[breakpoint_id] = 0;
}

void
_resin_arm_set_watchpoint (guint32 * wcr,
                         guint32 * wvr,
                         guint watchpoint_id,
                         ResinAddress address,
                         gsize size,
                         ResinWatchConditions conditions)
{
  guint32 aligned_address;
  guint32 offset, byte_address_select;

  aligned_address = address & ~7U;
  offset = address & 7U;

  byte_address_select = ((1 << size) - 1) << offset;

  wcr[watchpoint_id] =
      (byte_address_select << 5) |
      (((conditions & RESIN_WATCH_WRITE) != 0) ? RESIN_WCR_STORE : 0U) |
      (((conditions & RESIN_WATCH_READ) != 0) ? RESIN_WCR_LOAD : 0U) |
      RESIN_S_USER |
      RESIN_WCR_ENABLE;
  wvr[watchpoint_id] = aligned_address;
}

void
_resin_arm_unset_watchpoint (guint32 * wcr,
                           guint32 * wvr,
                           guint watchpoint_id)
{
  wcr[watchpoint_id] = 0;
  wvr[watchpoint_id] = 0;
}
