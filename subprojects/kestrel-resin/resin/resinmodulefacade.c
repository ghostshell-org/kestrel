/*
 * Copyright (C) 2024 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 * Copyright (C) 2026 Håvard Sørbø <havard@hsorbo.no>
 * Copyright (C) 2026 lianping <503407184@qq.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#include "resinmodulefacade.h"

struct _ResinModuleFacade
{
  GObject parent;

  ResinModule * module;
  GObject * resolver;
};

static void resin_module_facade_iface_init (gpointer g_iface,
    gpointer iface_data);
static void resin_module_facade_dispose (GObject * object);
static const gchar * resin_module_facade_get_name (ResinModule * module);
static const gchar * resin_module_facade_get_version (ResinModule * module);
static const gchar * resin_module_facade_get_path (ResinModule * module);
static const ResinMemoryRange * resin_module_facade_get_range (ResinModule * module);
static void resin_module_facade_ensure_initialized (ResinModule * module);
static void resin_module_facade_enumerate_imports (ResinModule * module,
    ResinFoundImportFunc func, gpointer user_data);
static void resin_module_facade_enumerate_exports (ResinModule * module,
    ResinFoundExportFunc func, gpointer user_data);
static void resin_module_facade_enumerate_exports_with_prefix (
    ResinModule * module, const gchar * prefix, ResinFoundExportFunc func,
    gpointer user_data);
static void resin_module_facade_enumerate_symbols (ResinModule * module,
    ResinFoundSymbolFunc func, gpointer user_data);
static void resin_module_facade_enumerate_ranges (ResinModule * module,
    ResinPageProtection prot, ResinFoundRangeFunc func, gpointer user_data);
static void resin_module_facade_enumerate_sections (ResinModule * module,
    ResinFoundSectionFunc func, gpointer user_data);
static void resin_module_facade_enumerate_dependencies (ResinModule * module,
    ResinFoundDependencyFunc func, gpointer user_data);
static ResinAddress resin_module_facade_find_export_by_name (ResinModule * module,
    const gchar * symbol_name);
static ResinAddress resin_module_facade_find_symbol_by_name (ResinModule * module,
    const gchar * symbol_name);

G_DEFINE_TYPE_EXTENDED (ResinModuleFacade,
                        resin_module_facade,
                        G_TYPE_OBJECT,
                        0,
                        G_IMPLEMENT_INTERFACE (RESIN_TYPE_MODULE,
                            resin_module_facade_iface_init))

static void
resin_module_facade_class_init (ResinModuleFacadeClass * klass)
{
  GObjectClass * object_class = G_OBJECT_CLASS (klass);

  object_class->dispose = resin_module_facade_dispose;
}

static void
resin_module_facade_iface_init (gpointer g_iface,
                              gpointer iface_data)
{
  ResinModuleInterface * iface = g_iface;

  iface->get_name = resin_module_facade_get_name;
  iface->get_version = resin_module_facade_get_version;
  iface->get_path = resin_module_facade_get_path;
  iface->get_range = resin_module_facade_get_range;
  iface->ensure_initialized = resin_module_facade_ensure_initialized;
  iface->enumerate_imports = resin_module_facade_enumerate_imports;
  iface->enumerate_exports = resin_module_facade_enumerate_exports;
  iface->enumerate_exports_with_prefix =
      resin_module_facade_enumerate_exports_with_prefix;
  iface->enumerate_symbols = resin_module_facade_enumerate_symbols;
  iface->enumerate_ranges = resin_module_facade_enumerate_ranges;
  iface->enumerate_sections = resin_module_facade_enumerate_sections;
  iface->enumerate_dependencies = resin_module_facade_enumerate_dependencies;
  iface->find_export_by_name = resin_module_facade_find_export_by_name;
  iface->find_symbol_by_name = resin_module_facade_find_symbol_by_name;
}

static void
resin_module_facade_init (ResinModuleFacade * self)
{
}

static void
resin_module_facade_dispose (GObject * object)
{
  ResinModuleFacade * self = RESIN_MODULE_FACADE (object);

  g_clear_object (&self->module);
  g_clear_object (&self->resolver);

  G_OBJECT_CLASS (resin_module_facade_parent_class)->dispose (object);
}

ResinModuleFacade *
_resin_module_facade_new (ResinModule * module,
                        GObject * resolver)
{
  ResinModuleFacade * facade;

  facade = g_object_new (RESIN_TYPE_MODULE_FACADE, NULL);
  facade->module = g_object_ref (module);
  facade->resolver = g_object_ref (resolver);

  return facade;
}

ResinModule *
_resin_module_facade_get_module (ResinModuleFacade * self)
{
  return self->module;
}

static const gchar *
resin_module_facade_get_name (ResinModule * module)
{
  return resin_module_get_name (RESIN_MODULE_FACADE (module)->module);
}

static const gchar *
resin_module_facade_get_version (ResinModule * module)
{
  return resin_module_get_version (RESIN_MODULE_FACADE (module)->module);
}

static const gchar *
resin_module_facade_get_path (ResinModule * module)
{
  return resin_module_get_path (RESIN_MODULE_FACADE (module)->module);
}

static const ResinMemoryRange *
resin_module_facade_get_range (ResinModule * module)
{
  return resin_module_get_range (RESIN_MODULE_FACADE (module)->module);
}

static void
resin_module_facade_ensure_initialized (ResinModule * module)
{
  resin_module_ensure_initialized (RESIN_MODULE_FACADE (module)->module);
}

static void
resin_module_facade_enumerate_imports (ResinModule * module,
                                     ResinFoundImportFunc func,
                                     gpointer user_data)
{
  resin_module_enumerate_imports (RESIN_MODULE_FACADE (module)->module, func,
      user_data);
}

static void
resin_module_facade_enumerate_exports (ResinModule * module,
                                     ResinFoundExportFunc func,
                                     gpointer user_data)
{
  resin_module_enumerate_exports (RESIN_MODULE_FACADE (module)->module, func,
      user_data);
}

static void
resin_module_facade_enumerate_exports_with_prefix (ResinModule * module,
                                                 const gchar * prefix,
                                                 ResinFoundExportFunc func,
                                                 gpointer user_data)
{
  resin_module_enumerate_exports_with_prefix (RESIN_MODULE_FACADE (module)->module,
      prefix, func, user_data);
}

static void
resin_module_facade_enumerate_symbols (ResinModule * module,
                                     ResinFoundSymbolFunc func,
                                     gpointer user_data)
{
  resin_module_enumerate_symbols (RESIN_MODULE_FACADE (module)->module, func,
      user_data);
}

static void
resin_module_facade_enumerate_ranges (ResinModule * module,
                                    ResinPageProtection prot,
                                    ResinFoundRangeFunc func,
                                    gpointer user_data)
{
  resin_module_enumerate_ranges (RESIN_MODULE_FACADE (module)->module, prot, func,
      user_data);
}

static void
resin_module_facade_enumerate_sections (ResinModule * module,
                                      ResinFoundSectionFunc func,
                                      gpointer user_data)
{
  resin_module_enumerate_sections (RESIN_MODULE_FACADE (module)->module, func,
      user_data);
}

static void
resin_module_facade_enumerate_dependencies (ResinModule * module,
                                          ResinFoundDependencyFunc func,
                                          gpointer user_data)
{
  resin_module_enumerate_dependencies (RESIN_MODULE_FACADE (module)->module, func,
      user_data);
}

static ResinAddress
resin_module_facade_find_export_by_name (ResinModule * module,
                                       const gchar * symbol_name)
{
  return resin_module_find_export_by_name (RESIN_MODULE_FACADE (module)->module,
      symbol_name);
}

static ResinAddress
resin_module_facade_find_symbol_by_name (ResinModule * module,
                                       const gchar * symbol_name)
{
  return resin_module_find_symbol_by_name (RESIN_MODULE_FACADE (module)->module,
      symbol_name);
}
