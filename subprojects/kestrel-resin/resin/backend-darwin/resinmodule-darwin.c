/*
 * Copyright (C) 2010-2026 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 * Copyright (C) 2022-2023 Francesco Tamagni <mrmacete@protonmail.ch>
 * Copyright (C) 2026 Håvard Sørbø <havard@hsorbo.no>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#include "resinmodule-darwin.h"

#include "resindarwin-priv.h"
#include "resinleb.h"
#include "resin/resindarwin.h"

#include <dlfcn.h>
#include <unistd.h>
#include <mach-o/dyld.h>
#include <mach-o/nlist.h>

#define RESIN_NATIVE_MODULE_LOCK(o) g_mutex_lock (&(o)->mutex)
#define RESIN_NATIVE_MODULE_UNLOCK(o) g_mutex_unlock (&(o)->mutex)

typedef struct _ResinEnumerateImportsContext ResinEnumerateImportsContext;
typedef struct _ResinEnumerateExportsContext ResinEnumerateExportsContext;
typedef struct _ResinEnumerateSymbolsContext ResinEnumerateSymbolsContext;
typedef struct _ResinEnumerateSectionsContext ResinEnumerateSectionsContext;

struct _ResinNativeModule
{
  GObject parent;

  gchar * name;
  gchar * path;
  ResinMemoryRange range;
  ResinDarwinModuleResolver * resolver;

  GMutex mutex;

  gint initialized;

  ResinMachoModule * cached_macho;
  gboolean attempted_macho_creation;

  GArray * function_starts;
};

struct _ResinEnumerateImportsContext
{
  ResinFoundImportFunc func;
  gpointer user_data;

  ResinDarwinModuleResolver * resolver;
};

struct _ResinEnumerateExportsContext
{
  ResinFoundExportFunc func;
  gpointer user_data;

  ResinDarwinModuleResolver * resolver;
  ResinMachoModule * module;
  gboolean carry_on;
};

struct _ResinEnumerateSymbolsContext
{
  ResinFoundSymbolFunc func;
  gpointer user_data;

  GArray * sections;
};

struct _ResinEnumerateSectionsContext
{
  ResinFoundSectionFunc func;
  gpointer user_data;

  guint next_section_id;
};

static void resin_native_module_iface_init (gpointer g_iface,
    gpointer iface_data);
static void resin_native_module_dispose (GObject * object);
static void resin_native_module_finalize (GObject * object);
static gboolean resin_collect_function_starts (
    const ResinMachoFunctionStartsDetails * details, gpointer user_data);
static gboolean resin_append_end_of_last_function (
    const ResinMachoSectionDetails * details, gpointer user_data);
static const gchar * resin_native_module_get_name (ResinModule * module);
static const gchar * resin_native_module_get_version (ResinModule * module);
static const gchar * resin_native_module_get_path (ResinModule * module);
static const ResinMemoryRange * resin_native_module_get_range (ResinModule * module);
static void resin_native_module_ensure_initialized (ResinModule * module);
static void resin_native_module_enumerate_imports (ResinModule * module,
    ResinFoundImportFunc func, gpointer user_data);
static gboolean resin_emit_import (const ResinImportDetails * details,
    gpointer user_data);
static ResinAddress resin_resolve_export (const char * module_name,
    const char * symbol_name, gpointer user_data);
static void resin_native_module_enumerate_exports (ResinModule * module,
    ResinFoundExportFunc func, gpointer user_data);
static void resin_native_module_enumerate_exports_with_prefix (
    ResinModule * module, const gchar * prefix, ResinFoundExportFunc func,
    gpointer user_data);
static void resin_enumerate_exports_with_prefix (
    ResinEnumerateExportsContext * ctx, const gchar * darwin_prefix,
    const gchar * prefix);
static gboolean resin_emit_export (const ResinMachoExportDetails * details,
    gpointer user_data);
static void resin_native_module_enumerate_symbols (ResinModule * module,
    ResinFoundSymbolFunc func, gpointer user_data);
static gboolean resin_emit_symbol (const ResinMachoSymbolDetails * details,
    gpointer user_data);
static gboolean resin_append_symbol_section (
    const ResinMachoSectionDetails * details, gpointer user_data);
static void resin_symbol_section_destroy (ResinSymbolSection * self);
static void resin_native_module_enumerate_ranges (ResinModule * module,
    ResinPageProtection prot, ResinFoundRangeFunc func, gpointer user_data);
static void resin_native_module_enumerate_sections (ResinModule * module,
    ResinFoundSectionFunc func, gpointer user_data);
static gboolean resin_emit_section (const ResinMachoSectionDetails * details,
    gpointer user_data);
static void resin_native_module_enumerate_dependencies (ResinModule * module,
    ResinFoundDependencyFunc func, gpointer user_data);
static ResinAddress resin_native_module_find_export_by_name (ResinModule * module,
    const gchar * symbol_name);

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
  iface->get_version = resin_native_module_get_version;
  iface->get_path = resin_native_module_get_path;
  iface->get_range = resin_native_module_get_range;
  iface->ensure_initialized = resin_native_module_ensure_initialized;
  iface->enumerate_imports = resin_native_module_enumerate_imports;
  iface->enumerate_exports = resin_native_module_enumerate_exports;
  iface->enumerate_exports_with_prefix =
      resin_native_module_enumerate_exports_with_prefix;
  iface->enumerate_symbols = resin_native_module_enumerate_symbols;
  iface->enumerate_ranges = resin_native_module_enumerate_ranges;
  iface->enumerate_sections = resin_native_module_enumerate_sections;
  iface->enumerate_dependencies = resin_native_module_enumerate_dependencies;
  iface->find_export_by_name = resin_native_module_find_export_by_name;
}

static void
resin_native_module_init (ResinNativeModule * self)
{
  g_mutex_init (&self->mutex);
}

static void
resin_native_module_dispose (GObject * object)
{
  ResinNativeModule * self = RESIN_NATIVE_MODULE (object);

  RESIN_NATIVE_MODULE_LOCK (self);

  g_clear_object (&self->cached_macho);

  RESIN_NATIVE_MODULE_UNLOCK (self);

  G_OBJECT_CLASS (resin_native_module_parent_class)->dispose (object);
}

static void
resin_native_module_finalize (GObject * object)
{
  ResinNativeModule * self = RESIN_NATIVE_MODULE (object);

  g_mutex_clear (&self->mutex);

  g_clear_pointer (&self->function_starts, g_array_unref);

  g_free (self->path);

  G_OBJECT_CLASS (resin_native_module_parent_class)->finalize (object);
}

ResinModule *
resin_module_load (const gchar * module_name,
                 GError ** error)
{
  ResinModule * module;
  gpointer handle;
  static gsize initialized = FALSE;
  static const struct mach_header * (* get_dlopen_image_header) (void * handle);

  handle = dlopen (module_name, RTLD_LAZY);
  if (handle == NULL)
    goto not_found;

  if (g_once_init_enter (&initialized))
  {
    get_dlopen_image_header =
        dlsym (RTLD_DEFAULT, "_dyld_get_dlopen_image_header");

    g_once_init_leave (&initialized, TRUE);
  }

  if (get_dlopen_image_header != NULL)
  {
    module = resin_process_find_module_by_address (
        RESIN_ADDRESS (get_dlopen_image_header (handle)));
  }
  else
  {
    module = resin_process_find_module_by_name (module_name);
  }
  g_assert (module != NULL);

  return module;

not_found:
  {
    g_set_error (error, RESIN_ERROR, RESIN_ERROR_NOT_FOUND, "%s", dlerror ());
    return NULL;
  }
}

ResinNativeModule *
_resin_native_module_make (const gchar * path,
                         const ResinMemoryRange * range,
                         ResinDarwinModuleResolver * resolver)
{
  ResinNativeModule * module;
  gchar * name;

  module = g_object_new (RESIN_TYPE_NATIVE_MODULE, NULL);

  module->path = g_strdup (path);
  module->range = *range;
  module->resolver = resolver;

  name = strrchr (module->path, '/');
  if (name != NULL)
    name++;
  else
    name = module->path;
  module->name = name;

  return module;
}

void
_resin_native_module_detach_resolver (ResinNativeModule * self)
{
  self->resolver = NULL;
}

ResinMachoModule *
_resin_native_module_get_macho_module (ResinNativeModule * self)
{
  RESIN_NATIVE_MODULE_LOCK (self);

  if (!self->attempted_macho_creation)
  {
    self->attempted_macho_creation = TRUE;

    self->cached_macho = resin_macho_module_new_from_memory (self->path,
        self->resolver->task, self->range.base_address,
        RESIN_MACHO_MODULE_FLAGS_NONE, NULL);
    resin_macho_module_ensure_image_loaded (self->cached_macho, NULL);
  }

  RESIN_NATIVE_MODULE_UNLOCK (self);

  return self->cached_macho;
}

GArray *
_resin_native_module_get_function_starts (ResinNativeModule * self)
{
  ResinMachoModule * macho;
  GArray * starts;

  macho = _resin_native_module_get_macho_module (self);

  RESIN_NATIVE_MODULE_LOCK (self);

  if (self->function_starts == NULL)
  {
    starts = g_array_new (FALSE, FALSE, sizeof (ResinAddress));
    g_array_append_val (starts, self->range.base_address);

    resin_macho_module_enumerate_function_starts (macho,
        resin_collect_function_starts, starts);
    g_array_remove_index (starts, 0);

    if (starts->len != 0)
    {
      resin_macho_module_enumerate_sections (macho,
          resin_append_end_of_last_function, starts);
    }

    self->function_starts = starts;
  }

  RESIN_NATIVE_MODULE_UNLOCK (self);

  return self->function_starts;
}

static gboolean
resin_collect_function_starts (const ResinMachoFunctionStartsDetails * details,
                             gpointer user_data)
{
  GArray * starts = user_data;
  const guint8 * p, * end;
  ResinAddress function;

  p = GSIZE_TO_POINTER (details->vm_address);
  end = p + details->size;

  function = g_array_index (starts, ResinAddress, 0);
  while (p != end)
  {
    guint64 delta;

    delta = resin_read_uleb128 (&p, end);
    if (delta == 0)
      break;

    function += delta;
    g_array_append_val (starts, function);
  }

  return FALSE;
}

static gboolean
resin_append_end_of_last_function (const ResinMachoSectionDetails * details,
                                 gpointer user_data)
{
  GArray * starts = user_data;
  ResinAddress last_function, section_end;

  last_function = g_array_index (starts, ResinAddress, starts->len - 1);
  section_end = details->vm_address + details->size;

  if (last_function < details->vm_address || last_function >= section_end)
    return TRUE;

  g_array_append_val (starts, section_end);

  return FALSE;
}

static const gchar *
resin_native_module_get_name (ResinModule * module)
{
  return RESIN_NATIVE_MODULE (module)->name;
}

static const gchar *
resin_native_module_get_version (ResinModule * module)
{
  ResinMachoModule * macho_module =
      _resin_native_module_get_macho_module (RESIN_NATIVE_MODULE (module));
  return macho_module->source_version;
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
  gpointer loaded_handle, handle;

  self = RESIN_NATIVE_MODULE (module);

  if (self->resolver->task != mach_task_self ())
    return;

  if (g_atomic_int_get (&self->initialized))
    return;

  loaded_handle = dlopen (self->path, RTLD_LAZY | RTLD_NOLOAD);
  if (loaded_handle == NULL)
    return;

  handle = dlopen (self->path, RTLD_LAZY);
  if (handle != NULL)
  {
    dlclose (handle);
    g_atomic_int_set (&self->initialized, TRUE);
  }

  dlclose (loaded_handle);
}

static void
resin_native_module_enumerate_imports (ResinModule * module,
                                     ResinFoundImportFunc func,
                                     gpointer user_data)
{
  ResinNativeModule * self;
  ResinEnumerateImportsContext ctx;

  self = RESIN_NATIVE_MODULE (module);

  ctx.func = func;
  ctx.user_data = user_data;

  ctx.resolver = self->resolver;

  resin_macho_module_enumerate_imports (
      _resin_native_module_get_macho_module (self), resin_emit_import,
      resin_resolve_export, &ctx);
}

static gboolean
resin_emit_import (const ResinImportDetails * details,
                 gpointer user_data)
{
  ResinEnumerateImportsContext * ctx = user_data;
  gboolean carry_on;
  ResinImportDetails d;
  ResinMachoModule * module = NULL;

  d.type = RESIN_IMPORT_UNKNOWN;
  d.name = resin_symbol_name_from_darwin (details->name);
  d.module = details->module;
  d.address = details->address;
  d.slot = details->slot;

  if (d.module != NULL)
  {
    module = resin_darwin_module_resolver_find_macho_module_by_name (
        ctx->resolver, d.module);
  }
  else
  {
    const gboolean inprocess = ctx->resolver->task == mach_task_self ();

    if (d.address == 0 && inprocess)
      d.address = RESIN_ADDRESS (dlsym (RTLD_DEFAULT, d.name));

    if (d.address != 0)
    {
      Dl_info info;

      module = resin_darwin_module_resolver_find_macho_module_by_address (
          ctx->resolver, d.address);
      if (module != NULL)
        d.module = module->name;
      else if (inprocess && dladdr (GSIZE_TO_POINTER (d.address), &info))
        d.module = info.dli_fname;
    }
  }

  if (module != NULL)
  {
    ResinExportDetails exp;

    if (resin_darwin_module_resolver_find_export_by_mangled_name (ctx->resolver,
        module, details->name, &exp))
    {
      switch (exp.type)
      {
        case RESIN_EXPORT_FUNCTION:
          d.type = RESIN_IMPORT_FUNCTION;
          break;
        case RESIN_EXPORT_VARIABLE:
          d.type = RESIN_IMPORT_VARIABLE;
          break;
        default:
          g_assert_not_reached ();
      }

      d.address = exp.address;
    }
  }

  carry_on = ctx->func (&d, ctx->user_data);

  g_clear_object (&module);

  return carry_on;
}

static ResinAddress
resin_resolve_export (const char * module_name,
                    const char * symbol_name,
                    gpointer user_data)
{
  ResinEnumerateImportsContext * ctx = user_data;
  ResinMachoModule * module;

  if (module_name == NULL)
  {
    const char * name = resin_symbol_name_from_darwin (symbol_name);
    return RESIN_ADDRESS (dlsym (RTLD_DEFAULT, name));
  }

  module = resin_darwin_module_resolver_find_macho_module_by_name (ctx->resolver,
      module_name);
  if (module != NULL)
  {
    gboolean found;
    ResinExportDetails exp;

    found = resin_darwin_module_resolver_find_export_by_mangled_name (
        ctx->resolver, module, symbol_name, &exp);

    g_object_unref (module);

    if (found)
      return exp.address;
  }

  return 0;
}

static void
resin_native_module_enumerate_exports (ResinModule * module,
                                     ResinFoundExportFunc func,
                                     gpointer user_data)
{
  ResinNativeModule * self;
  ResinMachoModule * macho_module;
  ResinEnumerateExportsContext ctx;

  self = RESIN_NATIVE_MODULE (module);

  macho_module = _resin_native_module_get_macho_module (self);

  ctx.func = func;
  ctx.user_data = user_data;

  ctx.resolver = self->resolver;
  ctx.module = macho_module;
  ctx.carry_on = TRUE;
  if (ctx.module != NULL)
  {
    resin_macho_module_enumerate_exports (ctx.module, resin_emit_export, &ctx);

    if (resin_macho_module_get_lacks_exports_for_reexports (ctx.module))
    {
      GPtrArray * reexports = ctx.module->reexports;
      guint i;

      for (i = 0; ctx.carry_on && i != reexports->len; i++)
      {
        ResinMachoModule * reexport;

        reexport = resin_darwin_module_resolver_find_macho_module_by_name (
            ctx.resolver, g_ptr_array_index (reexports, i));
        if (reexport != NULL)
        {
          ctx.module = reexport;
          resin_macho_module_enumerate_exports (reexport, resin_emit_export, &ctx);

          g_object_unref (reexport);
        }
      }
    }
  }
}

static void
resin_native_module_enumerate_exports_with_prefix (ResinModule * module,
                                                 const gchar * prefix,
                                                 ResinFoundExportFunc func,
                                                 gpointer user_data)
{
  ResinNativeModule * self;
  ResinEnumerateExportsContext ctx;
  gchar * darwin_prefix;

  self = RESIN_NATIVE_MODULE (module);

  ctx.func = func;
  ctx.user_data = user_data;

  ctx.resolver = self->resolver;
  ctx.module = _resin_native_module_get_macho_module (self);
  ctx.carry_on = TRUE;
  if (ctx.module == NULL)
    return;

  darwin_prefix = g_strconcat ("_", prefix, NULL);

  resin_enumerate_exports_with_prefix (&ctx, darwin_prefix, prefix);

  if (ctx.carry_on &&
      resin_macho_module_get_lacks_exports_for_reexports (ctx.module))
  {
    GPtrArray * reexports = ctx.module->reexports;
    guint i;

    for (i = 0; ctx.carry_on && i != reexports->len; i++)
    {
      ResinMachoModule * reexport;

      reexport = resin_darwin_module_resolver_find_macho_module_by_name (
          ctx.resolver, g_ptr_array_index (reexports, i));
      if (reexport != NULL)
      {
        ctx.module = reexport;
        resin_enumerate_exports_with_prefix (&ctx, darwin_prefix, prefix);

        g_object_unref (reexport);
      }
    }
  }

  g_free (darwin_prefix);
}

/*
 * Names are reported without their leading underscore, which most but not all
 * Darwin symbols carry, so both spellings of the prefix are looked up.
 */
static void
resin_enumerate_exports_with_prefix (ResinEnumerateExportsContext * ctx,
                                   const gchar * darwin_prefix,
                                   const gchar * prefix)
{
  resin_macho_module_enumerate_exports_with_prefix (ctx->module, darwin_prefix,
      resin_emit_export, ctx);
  if (!ctx->carry_on)
    return;

  resin_macho_module_enumerate_exports_with_prefix (ctx->module, prefix,
      resin_emit_export, ctx);
}

static gboolean
resin_emit_export (const ResinMachoExportDetails * details,
                 gpointer user_data)
{
  ResinEnumerateExportsContext * ctx = user_data;
  ResinExportDetails export;

  if (!resin_darwin_module_resolver_resolve_export (ctx->resolver, ctx->module,
      details, &export))
  {
    return TRUE;
  }

  ctx->carry_on = ctx->func (&export, ctx->user_data);

  return ctx->carry_on;
}

static void
resin_native_module_enumerate_symbols (ResinModule * module,
                                     ResinFoundSymbolFunc func,
                                     gpointer user_data)
{
  ResinMachoModule * macho_module;
  ResinEnumerateSymbolsContext ctx;

  macho_module =

      _resin_native_module_get_macho_module (RESIN_NATIVE_MODULE (module));

  ctx.func = func;
  ctx.user_data = user_data;

  ctx.sections = g_array_new (FALSE, FALSE, sizeof (ResinSymbolSection));
  g_array_set_clear_func (ctx.sections,
      (GDestroyNotify) resin_symbol_section_destroy);

  resin_macho_module_enumerate_sections (macho_module,
      resin_append_symbol_section, ctx.sections);

  resin_macho_module_enumerate_symbols (macho_module, resin_emit_symbol, &ctx);

  g_array_free (ctx.sections, TRUE);
}

static gboolean
resin_emit_symbol (const ResinMachoSymbolDetails * details,
                 gpointer user_data)
{
  ResinEnumerateSymbolsContext * ctx = user_data;
  ResinSymbolDetails symbol;

  symbol.is_global = (details->type & N_EXT) != 0;

  switch (details->type & N_TYPE)
  {
    case N_UNDF: symbol.type = RESIN_SYMBOL_UNDEFINED;          break;
    case N_ABS:  symbol.type = RESIN_SYMBOL_ABSOLUTE;           break;
    case N_SECT: symbol.type = RESIN_SYMBOL_SECTION;            break;
    case N_PBUD: symbol.type = RESIN_SYMBOL_PREBOUND_UNDEFINED; break;
    case N_INDR: symbol.type = RESIN_SYMBOL_INDIRECT;           break;
    default:     symbol.type = RESIN_SYMBOL_UNKNOWN;            break;
  }

  if (details->section != NO_SECT && details->section <= ctx->sections->len)
  {
    symbol.section = &g_array_index (ctx->sections, ResinSymbolSection,
        details->section - 1);
  }
  else
  {
    symbol.section = NULL;
  }

  symbol.name = resin_symbol_name_from_darwin (details->name);
  symbol.address = details->address;
  symbol.size = -1;

  return ctx->func (&symbol, ctx->user_data);
}

static gboolean
resin_append_symbol_section (const ResinMachoSectionDetails * details,
                           gpointer user_data)
{
  GArray * sections = user_data;
  ResinSymbolSection section;

  section.id = g_strdup_printf ("%u.%s.%s", sections->len,
      details->segment_name, details->section_name);
  section.protection = resin_page_protection_from_mach (details->protection);

  g_array_append_val (sections, section);

  return TRUE;
}

static void
resin_symbol_section_destroy (ResinSymbolSection * self)
{
  g_free ((gpointer) self->id);
}

static void
resin_native_module_enumerate_ranges (ResinModule * module,
                                    ResinPageProtection prot,
                                    ResinFoundRangeFunc func,
                                    gpointer user_data)
{
  ResinMachoModule * macho_module;
  ResinAddress slide;
  gint pid;
  resin_mach_header_t * header;
  guint8 * p;
  guint cmd_index;

  macho_module =
      _resin_native_module_get_macho_module (RESIN_NATIVE_MODULE (module));
  slide = resin_macho_module_get_slide (macho_module);

  pid = getpid ();

  header = GSIZE_TO_POINTER (macho_module->base_address);
  p = (guint8 *) (header + 1);
  for (cmd_index = 0; cmd_index != header->ncmds; cmd_index++)
  {
    struct load_command * lc = (struct load_command *) p;

    if (lc->cmd == RESIN_LC_SEGMENT)
    {
      resin_segment_command_t * segcmd = (resin_segment_command_t *) lc;
      gboolean is_page_zero;
      ResinPageProtection cur_prot;

      is_page_zero = segcmd->vmaddr == 0 &&
          segcmd->filesize == 0 &&
          segcmd->vmsize != 0 &&
          (segcmd->initprot & VM_PROT_ALL) == VM_PROT_NONE &&
          (segcmd->maxprot & VM_PROT_ALL) == VM_PROT_NONE;
      if (is_page_zero)
      {
        p += lc->cmdsize;
        continue;
      }

      cur_prot = resin_page_protection_from_mach (segcmd->initprot);

      if ((cur_prot & prot) == prot)
      {
        ResinMemoryRange range;
        ResinRangeDetails details;
        ResinFileMapping file;
        struct proc_regionwithpathinfo region;

        range.base_address = RESIN_ADDRESS (
            GSIZE_TO_POINTER (segcmd->vmaddr) + slide);
        range.size = segcmd->vmsize;

        details.range = &range;
        details.protection = cur_prot;
        details.file = NULL;

        if (pid != 0 && _resin_darwin_fill_file_mapping (pid, range.base_address,
              &file, &region))
        {
          details.file = &file;
          _resin_darwin_clamp_range_size (&range, &file);
        }

        if (!func (&details, user_data))
          return;
      }
    }

    p += lc->cmdsize;
  }
}

static void
resin_native_module_enumerate_sections (ResinModule * module,
                                      ResinFoundSectionFunc func,
                                      gpointer user_data)
{
  ResinMachoModule * macho_module;
  ResinEnumerateSectionsContext ctx;

  macho_module =

      _resin_native_module_get_macho_module (RESIN_NATIVE_MODULE (module));

  ctx.func = func;
  ctx.user_data = user_data;
  ctx.next_section_id = 0;

  resin_macho_module_enumerate_sections (macho_module, resin_emit_section, &ctx);
}

static gboolean
resin_emit_section (const ResinMachoSectionDetails * details,
                  gpointer user_data)
{
  ResinEnumerateSectionsContext * ctx = user_data;
  gboolean carry_on;
  ResinSectionDetails section;

  section.id = g_strdup_printf ("%u.%s.%s", ctx->next_section_id,
      details->segment_name, details->section_name);
  section.name = details->section_name;
  section.address = details->vm_address;
  section.size = details->size;

  carry_on = ctx->func (&section, ctx->user_data);

  g_free ((gpointer) section.id);

  ctx->next_section_id++;

  return carry_on;
}

static void
resin_native_module_enumerate_dependencies (ResinModule * module,
                                          ResinFoundDependencyFunc func,
                                          gpointer user_data)
{
  resin_macho_module_enumerate_dependencies (
      _resin_native_module_get_macho_module (RESIN_NATIVE_MODULE (module)), func,
      user_data);
}

static ResinAddress
resin_native_module_find_export_by_name (ResinModule * module,
                                       const gchar * symbol_name)
{
  ResinNativeModule * self = RESIN_NATIVE_MODULE (module);

  return resin_darwin_module_resolver_find_export_address (self->resolver,
      _resin_native_module_get_macho_module (self), symbol_name);
}

ResinAddress
resin_module_find_global_export_by_name (const gchar * symbol_name)
{
  return RESIN_ADDRESS (dlsym (RTLD_DEFAULT, symbol_name));
}
