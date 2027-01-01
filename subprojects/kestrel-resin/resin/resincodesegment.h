/*
 * Copyright (C) 2016-2019 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#ifndef __RESIN_CODE_SEGMENT_H__
#define __RESIN_CODE_SEGMENT_H__

#include <resin/resin.h>

G_BEGIN_DECLS

typedef struct _ResinCodeSegment ResinCodeSegment;

RESIN_API gboolean resin_code_segment_is_supported (void);

RESIN_API ResinCodeSegment * resin_code_segment_new (gsize size,
    const ResinAddressSpec * spec);
RESIN_API void resin_code_segment_free (ResinCodeSegment * segment);

RESIN_API gpointer resin_code_segment_get_address (ResinCodeSegment * self);
RESIN_API gsize resin_code_segment_get_size (ResinCodeSegment * self);
RESIN_API gsize resin_code_segment_get_virtual_size (ResinCodeSegment * self);

RESIN_API void resin_code_segment_realize (ResinCodeSegment * self);
RESIN_API void resin_code_segment_map (ResinCodeSegment * self, gsize source_offset,
    gsize source_size, gpointer target_address);

RESIN_API gboolean resin_code_segment_mark (gpointer code, gsize size,
    GError ** error);

G_END_DECLS

#endif
