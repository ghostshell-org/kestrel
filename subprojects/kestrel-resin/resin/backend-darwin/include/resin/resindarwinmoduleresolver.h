/*
 * Copyright (C) 2015-2026 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#ifndef __RESIN_DARWIN_MODULE_RESOLVER_H__
#define __RESIN_DARWIN_MODULE_RESOLVER_H__

#include "resindefs.h"
#include "resinmachomodule.h"

G_BEGIN_DECLS

#define RESIN_DARWIN_TYPE_MODULE_RESOLVER (resin_darwin_module_resolver_get_type ())
G_DECLARE_FINAL_TYPE (ResinDarwinModuleResolver, resin_darwin_module_resolver,
                      RESIN_DARWIN, MODULE_RESOLVER, GObject)

typedef enum {
  RESIN_DARWIN_MODULE_RESOLVER_CREATED,
  RESIN_DARWIN_MODULE_RESOLVER_LOADED,
} ResinDarwinModuleResolverState;

typedef GPtrArray * (* ResinDarwinModuleResolverLoadFunc) (gpointer user_data);
typedef ResinAddress (* ResinDarwinModuleResolverLookupFunc) (const gchar * symbol,
    gpointer user_data);

struct _ResinDarwinModuleResolver
{
  GObject parent;

  GMutex mutex;
  ResinDarwinModuleResolverState state;
  mach_port_t task;
  ResinCpuType cpu_type;
  ResinPtrauthSupport ptrauth_support;
  guint page_size;
  GPtrArray * last_modules;
  GPtrArray * sorted_modules;
  GHashTable * module_by_name;
  gchar * sysroot;

  ResinDarwinModuleResolverLoadFunc load_func;
  gpointer load_data;
  GDestroyNotify load_data_destroy;

  ResinDarwinModuleResolverLookupFunc lookup_dynamic_func;
  gpointer lookup_dynamic_data;
  GDestroyNotify lookup_dynamic_data_destroy;
};

RESIN_API ResinDarwinModuleResolver * resin_darwin_module_resolver_new (
    mach_port_t task, GError ** error);
RESIN_API ResinDarwinModuleResolver * resin_darwin_module_resolver_new_with_loader (
    mach_port_t task, ResinDarwinModuleResolverLoadFunc func, gpointer data,
    GDestroyNotify data_destroy, GError ** error);

RESIN_API gboolean resin_darwin_module_resolver_load (
    ResinDarwinModuleResolver * self, GError ** error);

RESIN_API void resin_darwin_module_resolver_set_dynamic_lookup_handler (
    ResinDarwinModuleResolver * self, ResinDarwinModuleResolverLookupFunc func,
    gpointer data, GDestroyNotify data_destroy);

RESIN_API void resin_darwin_module_resolver_fetch_modules (
    ResinDarwinModuleResolver * self, GPtrArray ** sorted_modules,
    GHashTable ** module_by_name);
RESIN_API ResinMachoModule * resin_darwin_module_resolver_find_macho_module_by_name (
    ResinDarwinModuleResolver * self, const gchar * name);
RESIN_API ResinMachoModule *
    resin_darwin_module_resolver_find_macho_module_by_address (
    ResinDarwinModuleResolver * self, ResinAddress address);
RESIN_API gboolean resin_darwin_module_resolver_find_export (
    ResinDarwinModuleResolver * self, ResinMachoModule * module,
    const gchar * symbol, ResinExportDetails * details);
RESIN_API ResinAddress resin_darwin_module_resolver_find_export_address (
    ResinDarwinModuleResolver * self, ResinMachoModule * module,
    const gchar * symbol);
RESIN_API gboolean resin_darwin_module_resolver_find_export_by_mangled_name (
    ResinDarwinModuleResolver * self, ResinMachoModule * module,
    const gchar * symbol, ResinExportDetails * details);
RESIN_API gboolean resin_darwin_module_resolver_resolve_export (
    ResinDarwinModuleResolver * self, ResinMachoModule * module,
    const ResinMachoExportDetails * exp, ResinExportDetails * result);

G_END_DECLS

#endif
