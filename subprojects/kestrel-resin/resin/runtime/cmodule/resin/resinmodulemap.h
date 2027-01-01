#ifndef __RESIN_MODULE_MAP_H__
#define __RESIN_MODULE_MAP_H__

#include "resinmodule.h"

typedef struct _ResinModuleMap ResinModuleMap;

typedef gboolean (* ResinModuleMapFilterFunc) (ResinModule * module,
    gpointer user_data);

ResinModuleMap * resin_module_map_new (void);
ResinModuleMap * resin_module_map_new_filtered (ResinModuleMapFilterFunc func,
    gpointer data, GDestroyNotify data_destroy);

ResinModule * resin_module_map_find (ResinModuleMap * self, ResinAddress address);

void resin_module_map_update (ResinModuleMap * self);

GPtrArray * resin_module_map_get_values (ResinModuleMap * self);

#endif
