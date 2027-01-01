/*
 * Copyright (C) 2024-2026 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 * Copyright (C) 2024 Håvard Sørbø <havard@hsorbo.no>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#include "resinprocess-priv.h"

#define RESIN_DR7_LOCAL_BREAKPOINT_ENABLE            ((gsize) 1U)
#define RESIN_DR7_ENABLE_MASK                        ((gsize) 3U)
#define RESIN_DR7_LE                                 ((gsize) (1U <<  8))
#define RESIN_DR7_RESERVED_BIT10                     ((gsize) (1U << 10))
#define RESIN_DR7_CONFIG_BREAK_DATA_WRITES_ONLY      ((gsize) (1U <<  0))
#define RESIN_DR7_CONFIG_BREAK_DATA_READS_AND_WRITES ((gsize) (3U <<  0))
#define RESIN_DR7_CONFIG_LENGTH_ONE                  ((gsize) (0U <<  2))
#define RESIN_DR7_CONFIG_LENGTH_TWO                  ((gsize) (1U <<  2))
#define RESIN_DR7_CONFIG_LENGTH_FOUR                 ((gsize) (3U <<  2))
#define RESIN_DR7_CONFIG_LENGTH_EIGHT                ((gsize) (2U <<  2))
#define RESIN_DR7_CONFIG_MASK                        ((gsize) 0xf)

void
_resin_x86_set_breakpoint (gsize * dr7,
                         gsize * dr0,
                         guint breakpoint_id,
                         ResinAddress address)
{
  *dr7 &= ~(RESIN_DR7_ENABLE_MASK << (breakpoint_id * 2));
  *dr7 &= ~(RESIN_DR7_CONFIG_MASK << (16 + breakpoint_id * 4));
  *dr7 |=
      RESIN_DR7_RESERVED_BIT10 |
      RESIN_DR7_LE |
      RESIN_DR7_LOCAL_BREAKPOINT_ENABLE << (breakpoint_id * 2);
  dr0[breakpoint_id] = address;
}

void
_resin_x86_unset_breakpoint (gsize * dr7,
                           gsize * dr0,
                           guint breakpoint_id)
{
  *dr7 &= ~(RESIN_DR7_ENABLE_MASK << (breakpoint_id * 2));
  *dr7 &= ~(RESIN_DR7_CONFIG_MASK << (16 + breakpoint_id * 4));
  dr0[breakpoint_id] = 0;
}

void
_resin_x86_set_watchpoint (gsize * dr7,
                         gsize * dr0,
                         guint watchpoint_id,
                         ResinAddress address,
                         gsize size,
                         ResinWatchConditions conditions)
{
  guint32 config = 0;

  if ((conditions & RESIN_WATCH_READ) == 0)
    config |= RESIN_DR7_CONFIG_BREAK_DATA_WRITES_ONLY;
  else
    config |= RESIN_DR7_CONFIG_BREAK_DATA_READS_AND_WRITES;

  switch (size)
  {
    case 1:
      config |= RESIN_DR7_CONFIG_LENGTH_ONE;
      break;
    case 2:
      config |= RESIN_DR7_CONFIG_LENGTH_TWO;
      break;
    case 4:
      config |= RESIN_DR7_CONFIG_LENGTH_FOUR;
      break;
    case 8:
      config |= RESIN_DR7_CONFIG_LENGTH_EIGHT;
      break;
    default:
      g_assert_not_reached ();
  }

  *dr7 &= ~(RESIN_DR7_ENABLE_MASK << (watchpoint_id * 2));
  *dr7 &= ~(RESIN_DR7_CONFIG_MASK << (16 + watchpoint_id * 4));
  *dr7 |=
      config << (16 + watchpoint_id * 4) |
      RESIN_DR7_RESERVED_BIT10 |
      RESIN_DR7_LE |
      RESIN_DR7_LOCAL_BREAKPOINT_ENABLE << (watchpoint_id * 2);
  dr0[watchpoint_id] = address;
}

void
_resin_x86_unset_watchpoint (gsize * dr7,
                           gsize * dr0,
                           guint watchpoint_id)
{
  *dr7 &= ~(RESIN_DR7_ENABLE_MASK << (watchpoint_id * 2));
  *dr7 &= ~(RESIN_DR7_CONFIG_MASK << (16 + watchpoint_id * 4));
  dr0[watchpoint_id] = 0;
}
