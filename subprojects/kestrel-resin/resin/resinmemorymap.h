/*
 * Copyright (C) 2013-2022 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#ifndef __RESIN_MEMORY_MAP_H__
#define __RESIN_MEMORY_MAP_H__

#include <resin/resinmemory.h>

G_BEGIN_DECLS

#define RESIN_TYPE_MEMORY_MAP (resin_memory_map_get_type ())
G_DECLARE_FINAL_TYPE (ResinMemoryMap, resin_memory_map, RESIN, MEMORY_MAP, GObject)

RESIN_API ResinMemoryMap * resin_memory_map_new (ResinPageProtection prot);

RESIN_API gboolean resin_memory_map_contains (ResinMemoryMap * self,
    const ResinMemoryRange * range);

RESIN_API void resin_memory_map_update (ResinMemoryMap * self);

G_END_DECLS

#endif
