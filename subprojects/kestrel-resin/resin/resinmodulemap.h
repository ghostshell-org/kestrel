/*
 * Copyright (C) 2015-2024 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#ifndef __RESIN_MODULE_MAP_H__
#define __RESIN_MODULE_MAP_H__

#include <resin/resinprocess.h>

G_BEGIN_DECLS

#define RESIN_TYPE_MODULE_MAP (resin_module_map_get_type ())
G_DECLARE_FINAL_TYPE (ResinModuleMap, resin_module_map, RESIN, MODULE_MAP, GObject)

typedef gboolean (* ResinModuleMapFilterFunc) (ResinModule * module,
    gpointer user_data);

RESIN_API ResinModuleMap * resin_module_map_new (void);
RESIN_API ResinModuleMap * resin_module_map_new_filtered (ResinModuleMapFilterFunc func,
    gpointer data, GDestroyNotify data_destroy);

RESIN_API ResinModule * resin_module_map_find (ResinModuleMap * self,
    ResinAddress address);

RESIN_API void resin_module_map_update (ResinModuleMap * self);

RESIN_API GPtrArray * resin_module_map_get_values (ResinModuleMap * self);

G_END_DECLS

#endif
