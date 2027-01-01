/*
 * Copyright (C) 2010-2026 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 * Copyright (C) 2026 Daniel Baier <admin@remoteshell-security.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#include "resinmodule-elf.h"

#include "resinmoduleregistry-priv.h"
#ifdef HAVE_ANDROID
# include "resin/resinandroid.h"
#endif
#ifdef HAVE_PROSPERO
# include "resinmodule-prospero.h"
#endif

#include <dlfcn.h>

#define RESIN_NATIVE_MODULE_LOCK(o) g_rec_mutex_lock (&(o)->mutex)
#define RESIN_NATIVE_MODULE_UNLOCK(o) g_rec_mutex_unlock (&(o)->mutex)

typedef struct _ResinEnumerateImportsContext ResinEnumerateImportsContext;
typedef struct _ResinEnumerateSymbolsContext ResinEnumerateSymbolsContext;
typedef struct _ResinEnumerateRangesContext ResinEnumerateRangesContext;
typedef struct _ResinEnumerateSectionsContext ResinEnumerateSectionsContext;
typedef struct _ResinFindExportByNameContext ResinFindExportByNameContext;

struct _ResinEnumerateImportsContext
{
  ResinFoundImportFunc func;
  gpointer user_data;
};

struct _ResinEnumerateSymbolsContext
{
  ResinFoundSymbolFunc func;
  gpointer user_data;
};

struct _ResinEnumerateRangesContext
{
  ResinNativeModule * module;
  ResinFoundRangeFunc func;
  gpointer user_data;
};

struct _ResinEnumerateSectionsContext
{
  ResinFoundSectionFunc func;
  gpointer user_data;
};

struct _ResinFindExportByNameContext
{
  const gchar * name;
  ResinAddress address;
};

static void resin_native_module_iface_init (gpointer g_iface,
    gpointer iface_data);
static void resin_native_module_dispose (GObject * object);
static void resin_native_module_finalize (GObject * object);
static const gchar * resin_native_module_get_name (ResinModule * module);
static const gchar * resin_native_module_get_path (ResinModule * module);
static const ResinMemoryRange * resin_native_module_get_range (ResinModule * module);
static void resin_native_module_ensure_initialized (ResinModule * module);
static void resin_native_module_enumerate_imports (ResinModule * module,
    ResinFoundImportFunc func, gpointer user_data);
static gboolean resin_emit_import (const ResinImportDetails * details,
    gpointer user_data);
static void resin_native_module_enumerate_exports (ResinModule * module,
    ResinFoundExportFunc func, gpointer user_data);
static void resin_native_module_enumerate_symbols (ResinModule * module,
    ResinFoundSymbolFunc func, gpointer user_data);
static gboolean resin_emit_symbol (const ResinElfSymbolDetails * details,
    gpointer user_data);
static void resin_native_module_enumerate_ranges (ResinModule * module,
    ResinPageProtection prot, ResinFoundRangeFunc func, gpointer user_data);
static gboolean resin_emit_range_if_module_name_matches (
    const ResinRangeDetails * details, gpointer user_data);
static void resin_native_module_enumerate_sections (ResinModule * module,
    ResinFoundSectionFunc func, gpointer user_data);
static gboolean resin_emit_section (const ResinElfSectionDetails * details,
    gpointer user_data);
static void resin_native_module_enumerate_dependencies (ResinModule * module,
    ResinFoundDependencyFunc func, gpointer user_data);
static ResinAddress resin_native_module_find_export_by_name (ResinModule * module,
    const gchar * symbol_name);
#ifdef HAVE_ANDROID
static ResinAddress resin_native_module_find_export_in_dynamic_symbols (
    ResinNativeModule * self, const gchar * symbol_name);
#endif
static gboolean resin_native_module_try_dlsym (ResinNativeModule * self,
    const gchar * symbol_name, ResinAddress * address);
static gpointer resin_native_module_open_handle (ResinNativeModule * self);
static void resin_native_module_close_handle (ResinNativeModule * self,
    gpointer handle);
static ResinAddress resin_find_export_by_name_in_table (ResinModule * module,
    const gchar * symbol_name);
static gboolean resin_try_resolve_export_by_name (
    const ResinExportDetails * details, gpointer user_data);
static gboolean resin_native_module_defines_symbol (ResinNativeModule * self,
    const gchar * symbol_name);

static ResinAddress resin_dlsym (gpointer module_handle, const gchar * symbol_name);

#ifdef HAVE_ANDROID
static gboolean resin_path_indicates_apk_library (const gchar * path);
#endif

G_DEFINE_TYPE_EXTENDED (ResinNativeModule,
                        resin_native_module,
                        G_TYPE_OBJECT,
                        0,
                        G_IMPLEMENT_INTERFACE (RESIN_TYPE_MODULE,
                            resin_native_module_iface_init))

static void
resin_native_module_class_init (ResinNativeModuleClass * klass)
{
  GObjectClass * object_class = G_OBJECT_CLASS (klass);

  object_class->dispose = resin_native_module_dispose;
  object_class->finalize = resin_native_module_finalize;
}

static void
resin_native_module_iface_init (gpointer g_iface,
                              gpointer iface_data)
{
  ResinModuleInterface * iface = g_iface;

  iface->get_name = resin_native_module_get_name;
  iface->get_path = resin_native_module_get_path;
  iface->get_range = resin_native_module_get_range;
  iface->ensure_initialized = resin_native_module_ensure_initialized;
  iface->enumerate_imports = resin_native_module_enumerate_imports;
  iface->enumerate_exports = resin_native_module_enumerate_exports;
  iface->enumerate_symbols = resin_native_module_enumerate_symbols;
  iface->enumerate_ranges = resin_native_module_enumerate_ranges;
  iface->enumerate_sections = resin_native_module_enumerate_sections;
  iface->enumerate_dependencies = resin_native_module_enumerate_dependencies;
  iface->find_export_by_name = resin_native_module_find_export_by_name;
}

static void
resin_native_module_init (ResinNativeModule * self)
{
  g_rec_mutex_init (&self->mutex);
}

static void
resin_native_module_dispose (GObject * object)
{
  ResinNativeModule * self = RESIN_NATIVE_MODULE (object);

  RESIN_NATIVE_MODULE_LOCK (self);

  g_clear_object (&self->cached_elf);

  RESIN_NATIVE_MODULE_UNLOCK (self);

  G_OBJECT_CLASS (resin_native_module_parent_class)->dispose (object);
}

static void
resin_native_module_finalize (GObject * object)
{
  ResinNativeModule * self = RESIN_NATIVE_MODULE (object);

  g_rec_mutex_clear (&self->mutex);

  g_free (self->path);

  G_OBJECT_CLASS (resin_native_module_parent_class)->finalize (object);
}

ResinNativeModule *
_resin_native_module_make (const gchar * path,
                         const ResinMemoryRange * range,
                         ResinCreateModuleHandleFunc create_handle,
                         gpointer create_handle_data,
                         GDestroyNotify create_handle_data_destroy,
                         GDestroyNotify destroy_handle)
{
  ResinNativeModule * module;
  gchar * name;

  module = g_object_new (RESIN_TYPE_NATIVE_MODULE, NULL);

  module->path = g_strdup (path);
  module->range = *range;
  module->create_handle = create_handle;
  module->create_handle_data = create_handle_data;
  module->create_handle_data_destroy = create_handle_data_destroy;
  module->destroy_handle = destroy_handle;

  name = strrchr (module->path, '/');
  if (name != NULL)
    name++;
  else
    name = module->path;
  module->name = name;

  return module;
}

ResinNativeModule *
_resin_native_module_make_handleless (const gchar * path,
                                    const ResinMemoryRange * range)
{
  return _resin_native_module_make (path, range, NULL, NULL, NULL, NULL);
}

ResinElfModule *
_resin_native_module_get_elf_module (ResinNativeModule * self)
{
  RESIN_NATIVE_MODULE_LOCK (self);

  if (!self->attempted_elf_creation)
  {
    self->attempted_elf_creation = TRUE;

    self->cached_elf = resin_elf_module_new_from_memory (self->path,
        self->range.base_address, NULL);
  }

  RESIN_NATIVE_MODULE_UNLOCK (self);

  return self->cached_elf;
}

static const gchar *
resin_native_module_get_name (ResinModule * module)
{
  return RESIN_NATIVE_MODULE (module)->name;
}

static const gchar *
resin_native_module_get_path (ResinModule * module)
{
  return RESIN_NATIVE_MODULE (module)->path;
}

static const ResinMemoryRange *
resin_native_module_get_range (ResinModule * module)
{
  return &RESIN_NATIVE_MODULE (module)->range;
}

static void
resin_native_module_ensure_initialized (ResinModule * module)
{
  ResinNativeModule * self;
  gpointer handle;

  self = RESIN_NATIVE_MODULE (module);

  if (g_atomic_int_get (&self->initialized))
    return;

  handle = resin_native_module_open_handle (self);
  if (handle != NULL)
  {
    resin_native_module_close_handle (self, handle);
    g_atomic_int_set (&self->initialized, TRUE);
  }
}

static void
resin_native_module_enumerate_imports (ResinModule * module,
                                     ResinFoundImportFunc func,
                                     gpointer user_data)
{
  ResinElfModule * elf_module;
  ResinEnumerateImportsContext ctx;

  elf_module = _resin_native_module_get_elf_module (RESIN_NATIVE_MODULE (module));
  if (elf_module == NULL)
    return;

  ctx.func = func;
  ctx.user_data = user_data;

  resin_elf_module_enumerate_imports (elf_module, resin_emit_import, &ctx);
}

static gboolean
resin_emit_import (const ResinImportDetails * details,
                 gpointer user_data)
{
  ResinEnumerateImportsContext * ctx = user_data;
  gboolean carry_on;
  ResinImportDetails d;

  d.type = details->type;
  d.name = details->name;
  d.slot = details->slot;

  d.address = (d.slot != 0)
      ? RESIN_ADDRESS (*((gpointer *) GSIZE_TO_POINTER (d.slot)))
      : 0;
  d.module = (d.address != 0)
      ? _resin_native_module_find_path_by_address (d.address)
      : NULL;

  carry_on = ctx->func (&d, ctx->user_data);

  g_free ((gpointer) d.module);

  return carry_on;
}

static void
resin_native_module_enumerate_exports (ResinModule * module,
                                     ResinFoundExportFunc func,
                                     gpointer user_data)
{
  ResinNativeModule * self;
  ResinElfModule * elf_module;

  self = RESIN_NATIVE_MODULE (module);

#ifdef HAVE_ANDROID
  if (resin_android_is_linker_module_name (self->path))
  {
    const gchar ** magic_exports;
    guint i;

    magic_exports = resin_android_get_magic_linker_export_names ();

    for (i = 0; magic_exports[i] != NULL; i++)
    {
      const gchar * name = magic_exports[i];
      ResinExportDetails d;

      d.type = RESIN_EXPORT_FUNCTION;
      d.name = name;
      d.address = resin_module_find_export_by_name (module, name);
      g_assert (d.address != 0);
      d.size = -1;

      if (!func (&d, user_data))
        return;
    }
  }
#endif

#ifdef HAVE_PROSPERO
  _resin_prospero_module_enumerate_exports (self->path, func, user_data);
  return;
#endif

  elf_module = _resin_native_module_get_elf_module (self);
  if (elf_module == NULL)
    return;

  resin_elf_module_enumerate_exports (elf_module, func, user_data);
}

static void
resin_native_module_enumerate_symbols (ResinModule * module,
                                     ResinFoundSymbolFunc func,
                                     gpointer user_data)
{
  ResinElfModule * elf_module;
  ResinEnumerateSymbolsContext ctx;

#ifdef HAVE_PROSPERO
  _resin_prospero_module_enumerate_symbols (RESIN_NATIVE_MODULE (module)->path,
      func, user_data);
  return;
#endif

  elf_module = _resin_native_module_get_elf_module (RESIN_NATIVE_MODULE (module));
  if (elf_module == NULL)
    return;

  ctx.func = func;
  ctx.user_data = user_data;

  resin_elf_module_enumerate_symbols (elf_module, resin_emit_symbol, &ctx);
}

static gboolean
resin_emit_symbol (const ResinElfSymbolDetails * details,
                 gpointer user_data)
{
  ResinEnumerateSymbolsContext * ctx = user_data;
  ResinSymbolDetails symbol;
  const ResinElfSectionDetails * section;
  ResinSymbolSection symsect;

  symbol.is_global = details->bind == RESIN_ELF_BIND_GLOBAL ||
      details->bind == RESIN_ELF_BIND_WEAK;

  switch (details->type)
  {
    case RESIN_ELF_SYMBOL_OBJECT:  symbol.type = RESIN_SYMBOL_OBJECT;   break;
    case RESIN_ELF_SYMBOL_FUNC:    symbol.type = RESIN_SYMBOL_FUNCTION; break;
    case RESIN_ELF_SYMBOL_SECTION: symbol.type = RESIN_SYMBOL_SECTION;  break;
    case RESIN_ELF_SYMBOL_FILE:    symbol.type = RESIN_SYMBOL_FILE;     break;
    case RESIN_ELF_SYMBOL_COMMON:  symbol.type = RESIN_SYMBOL_COMMON;   break;
    case RESIN_ELF_SYMBOL_TLS:     symbol.type = RESIN_SYMBOL_TLS;      break;
    default:                     symbol.type = RESIN_SYMBOL_UNKNOWN;  break;
  }

  section = details->section;
  if (section != NULL)
  {
    symsect.id = section->id;
    symsect.protection = section->protection;
    symbol.section = &symsect;
  }
  else
  {
    symbol.section = NULL;
  }

  symbol.name = details->name;
  symbol.address = details->address;
  symbol.size = details->size;

  return ctx->func (&symbol, ctx->user_data);
}

static void
resin_native_module_enumerate_ranges (ResinModule * module,
                                    ResinPageProtection prot,
                                    ResinFoundRangeFunc func,
                                    gpointer user_data)
{
  ResinEnumerateRangesContext ctx;

  ctx.module = RESIN_NATIVE_MODULE (module);
  ctx.func = func;
  ctx.user_data = user_data;

  resin_process_enumerate_ranges (prot, resin_emit_range_if_module_name_matches,
      &ctx);
}

static gboolean
resin_emit_range_if_module_name_matches (const ResinRangeDetails * details,
                                       gpointer user_data)
{
  ResinEnumerateRangesContext * ctx = user_data;
  const gchar * range_path, * module_path;

  if (details->file == NULL)
    return TRUE;

  range_path = details->file->path;
  module_path = ctx->module->path;

  if (strcmp (range_path, module_path) == 0)
    return ctx->func (details, ctx->user_data);

#ifdef HAVE_ANDROID
  /*
   * Android APK-embedded library handling:
   * When android:extractNativeLibs="false", libraries are loaded directly
   * from the APK. /proc/maps shows paths like:
   *   /data/app/.../base.apk!/lib/arm64-v8a/libfoo.so
   *
   * The module's stored path (from soinfo::get_realpath()) may differ.
   * Use address-based matching as a fallback.
   */
  if (resin_path_indicates_apk_library (range_path) ||
      resin_path_indicates_apk_library (module_path))
  {
    if (RESIN_MEMORY_RANGE_INCLUDES (&ctx->module->range,
          details->range->base_address))
    {
      return ctx->func (details, ctx->user_data);
    }
  }
#endif

  return TRUE;
}

static void
resin_native_module_enumerate_sections (ResinModule * module,
                                      ResinFoundSectionFunc func,
                                      gpointer user_data)
{
  ResinElfModule * elf_module;
  ResinEnumerateSectionsContext ctx;

#ifdef HAVE_PROSPERO
  _resin_prospero_module_enumerate_sections (RESIN_NATIVE_MODULE (module)->path,
      func, user_data);
  return;
#endif

  elf_module = _resin_native_module_get_elf_module (RESIN_NATIVE_MODULE (module));
  if (elf_module == NULL)
    return;

  ctx.func = func;
  ctx.user_data = user_data;

  resin_elf_module_enumerate_sections (elf_module, resin_emit_section, &ctx);
}

static gboolean
resin_emit_section (const ResinElfSectionDetails * details,
                  gpointer user_data)
{
  ResinEnumerateSectionsContext * ctx = user_data;
  ResinSectionDetails section;

  section.id = details->id;
  section.name = details->name;
  section.address = details->address;
  section.size = details->size;

  return ctx->func (&section, ctx->user_data);
}

static void
resin_native_module_enumerate_dependencies (ResinModule * module,
                                          ResinFoundDependencyFunc func,
                                          gpointer user_data)
{
  ResinElfModule * elf_module;

  elf_module = _resin_native_module_get_elf_module (RESIN_NATIVE_MODULE (module));
  if (elf_module == NULL)
    return;

  resin_elf_module_enumerate_dependencies (elf_module, func, user_data);
}

static ResinAddress
resin_native_module_find_export_by_name (ResinModule * module,
                                       const gchar * symbol_name)
{
  ResinNativeModule * self;
  ResinAddress address;

  self = RESIN_NATIVE_MODULE (module);

#ifdef HAVE_ANDROID
  if (resin_android_get_linker_flavor () == RESIN_ANDROID_LINKER_NATIVE)
  {
    if (resin_android_try_resolve_magic_export (self->path, symbol_name,
        &address))
    {
      return address;
    }

    return resin_native_module_find_export_in_dynamic_symbols (self,
        symbol_name);
  }
#endif

  if (!resin_native_module_try_dlsym (self, symbol_name, &address))
  {
    if (_resin_module_registry_query_liveness (module) ==
        RESIN_MODULE_LIVENESS_UNLOADED)
    {
      return 0;
    }

    return resin_find_export_by_name_in_table (module, symbol_name);
  }

  if (address != 0 && !RESIN_MEMORY_RANGE_INCLUDES (&self->range, address) &&
      !resin_native_module_defines_symbol (self, symbol_name))
  {
    return 0;
  }

  return address;
}

#ifdef HAVE_ANDROID

static ResinAddress
resin_native_module_find_export_in_dynamic_symbols (ResinNativeModule * self,
                                                  const gchar * symbol_name)
{
  ResinElfModule * elf_module;
  ResinElfSymbolDetails details;
  ResinAddress address;

  elf_module = _resin_native_module_get_elf_module (self);
  if (elf_module == NULL)
    return 0;

  if (!resin_elf_module_find_dynamic_symbol_by_name (elf_module, symbol_name,
      &details))
  {
    return 0;
  }

  if (details.type != RESIN_ELF_SYMBOL_GNU_IFUNC &&
      details.type != RESIN_ELF_SYMBOL_TLS)
  {
    return details.address;
  }

  if (!resin_native_module_try_dlsym (self, symbol_name, &address))
    return 0;

  return address;
}

#endif

static gboolean
resin_native_module_try_dlsym (ResinNativeModule * self,
                             const gchar * symbol_name,
                             ResinAddress * address)
{
  gpointer handle;

  handle = resin_native_module_open_handle (self);
  if (handle == NULL)
    return FALSE;

  *address = resin_dlsym (handle, symbol_name);

  resin_native_module_close_handle (self, handle);

  return TRUE;
}

static gpointer
resin_native_module_open_handle (ResinNativeModule * self)
{
  if (self->create_handle == NULL)
    return NULL;

  return self->create_handle (self, self->create_handle_data);
}

static void
resin_native_module_close_handle (ResinNativeModule * self,
                                gpointer handle)
{
  if (self->destroy_handle != NULL)
    self->destroy_handle (handle);
}

static ResinAddress
resin_find_export_by_name_in_table (ResinModule * module,
                                  const gchar * symbol_name)
{
  ResinFindExportByNameContext ctx;

  ctx.name = symbol_name;
  ctx.address = 0;

  resin_module_enumerate_exports (module, resin_try_resolve_export_by_name, &ctx);

  return ctx.address;
}

static gboolean
resin_try_resolve_export_by_name (const ResinExportDetails * details,
                                gpointer user_data)
{
  ResinFindExportByNameContext * ctx = user_data;

  if (strcmp (details->name, ctx->name) == 0)
  {
    ctx->address = details->address;
    return FALSE;
  }

  return TRUE;
}

static gboolean
resin_native_module_defines_symbol (ResinNativeModule * self,
                                  const gchar * symbol_name)
{
  ResinElfModule * elf_module;
  ResinElfSymbolDetails details;

  elf_module = _resin_native_module_get_elf_module (self);
  if (elf_module == NULL)
    return FALSE;

  return resin_elf_module_find_dynamic_symbol_by_name (elf_module, symbol_name,
      &details);
}

ResinAddress
resin_module_find_global_export_by_name (const gchar * symbol_name)
{
  return resin_dlsym (RTLD_DEFAULT, symbol_name);
}

static ResinAddress
resin_dlsym (gpointer module_handle,
           const gchar * symbol_name)
{
#ifdef HAVE_ANDROID
  ResinGenericDlsymImpl dlsym_impl = dlsym;

  if (resin_android_get_linker_flavor () == RESIN_ANDROID_LINKER_NATIVE)
    resin_android_find_unrestricted_dlsym (&dlsym_impl);

  return RESIN_ADDRESS (dlsym_impl (module_handle, symbol_name));
#else
  return RESIN_ADDRESS (dlsym (module_handle, symbol_name));
#endif
}

#ifdef HAVE_ANDROID

static gboolean
resin_path_indicates_apk_library (const gchar * path)
{
  return strstr (path, ".apk!") != NULL;
}

#endif
