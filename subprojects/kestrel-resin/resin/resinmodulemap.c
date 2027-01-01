/*
 * Copyright (C) 2015-2026 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#include "resinmodulemap.h"

#include <stdlib.h>

struct _ResinModuleMap
{
  GObject parent;

  GPtrArray * modules;

  ResinModuleMapFilterFunc filter_func;
  gpointer filter_data;
  GDestroyNotify filter_data_destroy;
};

static void resin_module_map_dispose (GObject * object);

static gboolean resin_add_module (ResinModule * module, gpointer user_data);
static gint resin_module_compare_base (ResinModule ** lhs_module,
    ResinModule ** rhs_module);
static gint resin_module_compare_to_key (const ResinAddress * key_ptr,
    ResinModule ** member);

/**
 * ResinModuleMap:
 *
 * A snapshot of the process's loaded modules, ordered for fast lookup of the
 * module containing a given address.
 *
 * The map is populated when created and can be refreshed with
 * [method@Resin.ModuleMap.update] after modules are loaded or unloaded. A
 * filtered map retains only the modules accepted by a
 * [callback@Resin.ModuleMapFilterFunc], handy for narrowing lookups to a subset
 * such as your own modules.
 */

/**
 * ResinModuleMapFilterFunc:
 * @module: the module being considered
 * @user_data: data passed to [ctor@Resin.ModuleMap.new_filtered]
 *
 * Decides whether @module should be included in a filtered module map.
 *
 * Returns: %TRUE to include @module, %FALSE to skip it
 */

G_DEFINE_TYPE (ResinModuleMap, resin_module_map, G_TYPE_OBJECT)

static void
resin_module_map_class_init (ResinModuleMapClass * klass)
{
  GObjectClass * object_class = G_OBJECT_CLASS (klass);

  object_class->dispose = resin_module_map_dispose;
}

static void
resin_module_map_init (ResinModuleMap * self)
{
  self->modules = g_ptr_array_new_full (0, g_object_unref);
}

static void
resin_module_map_dispose (GObject * object)
{
  ResinModuleMap * self = RESIN_MODULE_MAP (object);

  g_clear_pointer (&self->modules, g_ptr_array_unref);

  if (self->filter_data_destroy != NULL)
    self->filter_data_destroy (self->filter_data);

  self->filter_func = NULL;
  self->filter_data = NULL;
  self->filter_data_destroy = NULL;

  G_OBJECT_CLASS (resin_module_map_parent_class)->dispose (object);
}

/**
 * resin_module_map_new:
 *
 * Creates a module map covering all of the process's currently loaded modules.
 *
 * Returns: (transfer full): a new #ResinModuleMap
 */
ResinModuleMap *
resin_module_map_new (void)
{
  ResinModuleMap * map;

  map = g_object_new (RESIN_TYPE_MODULE_MAP, NULL);

  resin_module_map_update (map);

  return map;
}

/**
 * resin_module_map_new_filtered:
 * @func: (scope notified): filter deciding which modules to include
 * @data: data to pass to @func
 * @data_destroy: (nullable): destroy notify for @data
 *
 * Creates a module map containing only the modules for which @func returns
 * %TRUE.
 *
 * Returns: (transfer full): a new #ResinModuleMap
 */
ResinModuleMap *
resin_module_map_new_filtered (ResinModuleMapFilterFunc func,
                             gpointer data,
                             GDestroyNotify data_destroy)
{
  ResinModuleMap * map;

  map = g_object_new (RESIN_TYPE_MODULE_MAP, NULL);
  map->filter_func = func;
  map->filter_data = data;
  map->filter_data_destroy = data_destroy;

  resin_module_map_update (map);

  return map;
}

/**
 * resin_module_map_find:
 * @self: module map
 * @address: address to look up
 *
 * Finds the module containing the given address.
 *
 * Returns: (transfer none) (nullable): the module, or %NULL
 */
ResinModule *
resin_module_map_find (ResinModuleMap * self,
                     ResinAddress address)
{
  ResinModule ** entry;
  ResinAddress bare_address;

  bare_address = resin_strip_code_address (address);

  entry = bsearch (&bare_address, self->modules->pdata, self->modules->len,
      sizeof (ResinModule *), (GCompareFunc) resin_module_compare_to_key);
  if (entry == NULL)
    return NULL;

  return *entry;
}

/**
 * resin_module_map_update:
 * @self: module map
 *
 * Refreshes the map from the process's current set of loaded modules. Call this
 * after modules may have been loaded or unloaded, since lookups through a stale
 * map can otherwise return wrong results.
 */
void
resin_module_map_update (ResinModuleMap * self)
{
  g_ptr_array_set_size (self->modules, 0);
  resin_process_enumerate_modules (resin_add_module, self);
  g_ptr_array_sort (self->modules, (GCompareFunc) resin_module_compare_base);
}

/**
 * resin_module_map_get_values:
 * @self: module map
 *
 * Returns the modules in the map.
 *
 * Returns: (transfer none) (element-type ResinModule): the modules
 */
GPtrArray *
resin_module_map_get_values (ResinModuleMap * self)
{
  return self->modules;
}

static gboolean
resin_add_module (ResinModule * module,
                gpointer user_data)
{
  ResinModuleMap * self = user_data;

  if (self->filter_func != NULL)
  {
    if (!self->filter_func (module, self->filter_data))
      return TRUE;
  }

  g_ptr_array_add (self->modules, g_object_ref (module));

  return TRUE;
}

static gint
resin_module_compare_base (ResinModule ** lhs_module,
                         ResinModule ** rhs_module)
{
  ResinAddress lhs;
  ResinAddress rhs;

  lhs = resin_module_get_range (*lhs_module)->base_address;
  rhs = resin_module_get_range (*rhs_module)->base_address;

  if (lhs < rhs)
    return -1;

  if (lhs > rhs)
    return 1;

  return 0;
}

static gint
resin_module_compare_to_key (const ResinAddress * key_ptr,
                           ResinModule ** member)
{
  ResinAddress key = *key_ptr;
  const ResinMemoryRange * r;

  r = resin_module_get_range (*member);

  if (key < r->base_address)
    return -1;

  if (key >= r->base_address + r->size)
    return 1;

  return 0;
}
