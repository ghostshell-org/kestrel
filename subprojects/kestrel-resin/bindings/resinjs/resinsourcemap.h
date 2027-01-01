/*
 * Copyright (C) 2016-2025 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#ifndef __RESIN_SOURCE_MAP_H__
#define __RESIN_SOURCE_MAP_H__

#include <glib-object.h>

G_BEGIN_DECLS

#define RESIN_TYPE_SOURCE_MAP (resin_source_map_get_type ())
G_DECLARE_FINAL_TYPE (ResinSourceMap, resin_source_map, RESIN, SOURCE_MAP, GObject)

ResinSourceMap * resin_source_map_new (const gchar * json);

gboolean resin_source_map_resolve (ResinSourceMap * self, guint * line,
    guint * column, const gchar ** source, const gchar ** name);

gchar * resin_source_map_try_extract_inline (const gchar * source);

G_END_DECLS

#endif
