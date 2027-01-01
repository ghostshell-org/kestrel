/*
 * Copyright (C) 2026 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#include "resinnativemoduleresolver.h"

#include "resinprocess.h"

struct _ResinNativeModuleResolver
{
  GObject parent;

  ResinNativeModuleResolverLookupFunc lookup_func;
  gpointer lookup_data;
  GDestroyNotify lookup_data_destroy;
};

static void resin_native_module_resolver_iface_init (gpointer g_iface,
    gpointer iface_data);
static void resin_native_module_resolver_dispose (GObject * object);
static ResinModule * resin_native_module_resolver_find_module_by_name (
    ResinModuleResolver * resolver, const gchar * name);
static ResinAddress resin_native_module_resolver_find_dynamic_address (
    ResinModuleResolver * resolver, const gchar * symbol);

G_DEFINE_TYPE_WITH_CODE (ResinNativeModuleResolver,
                         resin_native_module_resolver,
                         G_TYPE_OBJECT,
                         G_IMPLEMENT_INTERFACE (RESIN_TYPE_MODULE_RESOLVER,
                             resin_native_module_resolver_iface_init))

static void
resin_native_module_resolver_class_init (ResinNativeModuleResolverClass * klass)
{
  GObjectClass * object_class = G_OBJECT_CLASS (klass);

  object_class->dispose = resin_native_module_resolver_dispose;
}

static void
resin_native_module_resolver_iface_init (gpointer g_iface,
                                       gpointer iface_data)
{
  ResinModuleResolverInterface * iface = g_iface;

  iface->find_module_by_name = resin_native_module_resolver_find_module_by_name;
  iface->find_dynamic_address =
      resin_native_module_resolver_find_dynamic_address;
}

static void
resin_native_module_resolver_init (ResinNativeModuleResolver * self)
{
}

static void
resin_native_module_resolver_dispose (GObject * object)
{
  ResinNativeModuleResolver * self = RESIN_NATIVE_MODULE_RESOLVER (object);

  if (self->lookup_data_destroy != NULL)
    self->lookup_data_destroy (self->lookup_data);
  self->lookup_func = NULL;
  self->lookup_data = NULL;
  self->lookup_data_destroy = NULL;

  G_OBJECT_CLASS (resin_native_module_resolver_parent_class)->dispose (object);
}

ResinNativeModuleResolver *
resin_native_module_resolver_new (void)
{
  return g_object_new (RESIN_TYPE_NATIVE_MODULE_RESOLVER, NULL);
}

void
resin_native_module_resolver_set_dynamic_lookup_handler (
    ResinNativeModuleResolver * self,
    ResinNativeModuleResolverLookupFunc func,
    gpointer data,
    GDestroyNotify data_destroy)
{
  if (self->lookup_data_destroy != NULL)
    self->lookup_data_destroy (self->lookup_data);

  self->lookup_func = func;
  self->lookup_data = data;
  self->lookup_data_destroy = data_destroy;
}

static ResinModule *
resin_native_module_resolver_find_module_by_name (ResinModuleResolver * resolver,
                                                const gchar * name)
{
  ResinModule * module;

  module = resin_process_find_module_by_name (name);
  if (module == NULL)
    module = resin_module_load (name, NULL);

  return module;
}

static ResinAddress
resin_native_module_resolver_find_dynamic_address (ResinModuleResolver * resolver,
                                                 const gchar * symbol)
{
  ResinNativeModuleResolver * self = RESIN_NATIVE_MODULE_RESOLVER (resolver);

  if (self->lookup_func != NULL)
  {
    ResinAddress address = self->lookup_func (symbol, self->lookup_data);
    if (address != 0)
      return address;
  }

  return resin_module_find_global_export_by_name (symbol);
}
