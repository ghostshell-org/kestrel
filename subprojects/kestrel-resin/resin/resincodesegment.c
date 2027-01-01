/*
 * Copyright (C) 2016-2022 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#include "resincodesegment.h"

/**
 * ResinCodeSegment: (skip)
 */

#if !(defined (HAVE_DARWIN) && defined (HAVE_JAILBREAK))

gboolean
resin_code_segment_is_supported (void)
{
  return FALSE;
}

ResinCodeSegment *
resin_code_segment_new (gsize size,
                      const ResinAddressSpec * spec)
{
  return NULL;
}

void
resin_code_segment_free (ResinCodeSegment * segment)
{
}

gpointer
resin_code_segment_get_address (ResinCodeSegment * self)
{
  return NULL;
}

gsize
resin_code_segment_get_size (ResinCodeSegment * self)
{
  return 0;
}

gsize
resin_code_segment_get_virtual_size (ResinCodeSegment * self)
{
  return 0;
}

void
resin_code_segment_realize (ResinCodeSegment * self)
{
}

void
resin_code_segment_map (ResinCodeSegment * self,
                      gsize source_offset,
                      gsize source_size,
                      gpointer target_address)
{
}

gboolean
resin_code_segment_mark (gpointer code,
                       gsize size,
                       GError ** error)
{
  g_set_error (error, RESIN_ERROR, RESIN_ERROR_NOT_SUPPORTED, "Not supported");
  return FALSE;
}

#endif
