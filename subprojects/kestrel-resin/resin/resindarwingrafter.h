/*
 * Copyright (C) 2021-2022 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#ifndef __RESIN_DARWIN_GRAFTER_H__
#define __RESIN_DARWIN_GRAFTER_H__

#include <resin/resindefs.h>

G_BEGIN_DECLS

typedef enum {
  RESIN_DARWIN_GRAFTER_FLAGS_NONE                   = 0,
  RESIN_DARWIN_GRAFTER_FLAGS_INGEST_FUNCTION_STARTS = (1 << 0),
  RESIN_DARWIN_GRAFTER_FLAGS_INGEST_IMPORTS         = (1 << 1),
  RESIN_DARWIN_GRAFTER_FLAGS_TRANSFORM_LAZY_BINDS   = (1 << 2),
} ResinDarwinGrafterFlags;

#define RESIN_TYPE_DARWIN_GRAFTER (resin_darwin_grafter_get_type ())
G_DECLARE_FINAL_TYPE (ResinDarwinGrafter, resin_darwin_grafter, RESIN, DARWIN_GRAFTER,
                      GObject)

RESIN_API ResinDarwinGrafter * resin_darwin_grafter_new_from_file (
    const gchar * path, ResinDarwinGrafterFlags flags);

RESIN_API void resin_darwin_grafter_add (ResinDarwinGrafter * self,
    guint32 code_offset);

RESIN_API gboolean resin_darwin_grafter_graft (ResinDarwinGrafter * self,
    GError ** error);

G_END_DECLS

#endif
