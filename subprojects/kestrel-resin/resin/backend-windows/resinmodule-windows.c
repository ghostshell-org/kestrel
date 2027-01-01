/*
 * Copyright (C) 2009-2026 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 * Copyright (C) 2023 Francesco Tamagni <mrmacete@protonmail.ch>
 * Copyright (C) 2025 William Tan <1284324+Ninja3047@users.noreply.github.com>
 * Copyright (C) 2026 T Shivanesh Kumar <tshivaneshk@users.noreply.github.com>
 * Copyright (C) 2026 lianping <503407184@qq.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#include "resinmodule-windows.h"

#include "resinprocess.h"

#include <psapi.h>

typedef struct _ResinEnumerateImportsContext ResinEnumerateImportsContext;
typedef struct _ResinEnumerateExportsContext ResinEnumerateExportsContext;
typedef struct _ResinEnumerateSymbolsContext ResinEnumerateSymbolsContext;
typedef struct _ResinEnumerateSectionsContext ResinEnumerateSectionsContext;

struct _ResinNativeModule
{
  GObject parent;

  HMODULE handle;
  gchar * name;
  gchar * path;
  ResinMemoryRange range;
  ResinPeModule * pe;

  HANDLE process;
  ResinWindowsModuleResolver * resolver;
  guint8 * image;
};

struct _ResinEnumerateImportsContext
{
  ResinFoundImportFunc func;
  gpointer user_data;
  ResinNativeModule * module;
};

struct _ResinEnumerateExportsContext
{
  ResinFoundExportFunc func;
  gpointer user_data;
  ResinAddress base;
  gsize page_size;
  gsize num_pages;
  guint8 * bitmap;
};

struct _ResinEnumerateSymbolsContext
{
  ResinFoundSymbolFunc func;
  gpointer user_data;
};

struct _ResinEnumerateSectionsContext
{
  ResinFoundSectionFunc func;
  gpointer user_data;
  ResinAddress base;
  guint index;
};

static void resin_native_module_iface_init (gpointer g_iface,
    gpointer iface_data);
static void resin_native_module_dispose (GObject * object);
static void resin_native_module_finalize (GObject * object);
static const gchar * resin_native_module_get_name (ResinModule * module);
static const gchar * resin_native_module_get_version (ResinModule * module);
static const gchar * resin_native_module_get_path (ResinModule * module);
static const ResinMemoryRange * resin_native_module_get_range (ResinModule * module);
static void resin_native_module_ensure_initialized (ResinModule * module);
static void resin_native_module_enumerate_imports (ResinModule * module,
    ResinFoundImportFunc func, gpointer user_data);
static gboolean resin_emit_import (const ResinPeImportDetails * details,
    gpointer user_data);
static void resin_native_module_enumerate_exports (ResinModule * module,
    ResinFoundExportFunc func, gpointer user_data);
static gboolean resin_collect_code_pages (const ResinRangeDetails * details,
    gpointer user_data);
static gboolean resin_emit_export (const ResinPeExportDetails * details,
    gpointer user_data);
static void resin_native_module_enumerate_symbols (ResinModule * module,
    ResinFoundSymbolFunc func, gpointer user_data);
static BOOL CALLBACK resin_emit_symbol (PSYMBOL_INFO info, ULONG symbol_size,
    PVOID user_context);
static void resin_native_module_enumerate_ranges (ResinModule * module,
    ResinPageProtection prot, ResinFoundRangeFunc func, gpointer user_data);
static void resin_native_module_enumerate_sections (ResinModule * module,
    ResinFoundSectionFunc func, gpointer user_data);
static gboolean resin_emit_section (const ResinPeSectionDetails * details,
    gpointer user_data);
static void resin_native_module_enumerate_dependencies (ResinModule * module,
    ResinFoundDependencyFunc func, gpointer user_data);
static ResinAddress resin_native_module_find_export_by_name (ResinModule * module,
    const gchar * symbol_name);
static ResinAddress resin_native_module_find_remote_export (ResinNativeModule * self,
    const gchar * symbol_name);
static gchar * resin_native_module_resolve_api_set_host (ResinNativeModule * self,
    const gchar * symbol_name);
static gboolean resin_collect_module (ResinModule * module, gpointer user_data);

static ResinNativeModule * resin_native_module_new (HMODULE handle,
    HANDLE process, ResinWindowsModuleResolver * resolver);
static gboolean resin_native_module_file_matches_image (ResinNativeModule * self);
static guint8 * resin_native_module_copy_image (ResinNativeModule * self);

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
  iface->enumerate_symbols = resin_native_module_enumerate_symbols;
  iface->enumerate_ranges = resin_native_module_enumerate_ranges;
  iface->enumerate_sections = resin_native_module_enumerate_sections;
  iface->enumerate_dependencies = resin_native_module_enumerate_dependencies;
  iface->find_export_by_name = resin_native_module_find_export_by_name;
}

static void
resin_native_module_init (ResinNativeModule * self)
{
}

static void
resin_native_module_dispose (GObject * object)
{
  ResinNativeModule * self = RESIN_NATIVE_MODULE (object);

  g_clear_object (&self->pe);

  G_OBJECT_CLASS (resin_native_module_parent_class)->dispose (object);
}

static void
resin_native_module_finalize (GObject * object)
{
  ResinNativeModule * self = RESIN_NATIVE_MODULE (object);

  g_free (self->image);
  g_free (self->path);

  G_OBJECT_CLASS (resin_native_module_parent_class)->finalize (object);
}

ResinModule *
resin_module_load (const gchar * module_name,
                 GError ** error)
{
  gunichar2 * wide_name;
  HMODULE handle;

  wide_name = g_utf8_to_utf16 (module_name, -1, NULL, NULL, NULL);
  handle = LoadLibraryW ((LPCWSTR) wide_name);
  g_free (wide_name);

  if (handle == NULL)
    goto not_found;

  return RESIN_MODULE (_resin_native_module_make (handle));

not_found:
  {
    g_set_error (error, RESIN_ERROR, RESIN_ERROR_NOT_FOUND,
        "LoadLibrary failed: 0x%08lx", GetLastError ());
    return NULL;
  }
}

ResinNativeModule *
_resin_native_module_make (HMODULE handle)
{
  return resin_native_module_new (handle, GetCurrentProcess (), NULL);
}

ResinNativeModule *
_resin_native_module_make_remote (HMODULE handle,
                                HANDLE process,
                                ResinWindowsModuleResolver * resolver)
{
  return resin_native_module_new (handle, process, resolver);
}

void
_resin_native_module_detach_resolver (ResinNativeModule * self)
{
  self->process = NULL;
  self->resolver = NULL;
}

ResinPeModule *
_resin_native_module_get_pe_module (ResinNativeModule * self)
{
  return self->pe;
}

static const gchar *
resin_native_module_get_name (ResinModule * module)
{
  return RESIN_NATIVE_MODULE (module)->name;
}

static const gchar *
resin_native_module_get_version (ResinModule * module)
{
  return resin_pe_module_get_version (RESIN_NATIVE_MODULE (module)->pe);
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
}

static void
resin_native_module_enumerate_imports (ResinModule * module,
                                     ResinFoundImportFunc func,
                                     gpointer user_data)
{
  ResinNativeModule * self = RESIN_NATIVE_MODULE (module);
  ResinEnumerateImportsContext ctx;

  ctx.func = func;
  ctx.user_data = user_data;
  ctx.module = self;

  resin_pe_module_enumerate_imports (self->pe, resin_emit_import, &ctx);
}

static gboolean
resin_emit_import (const ResinPeImportDetails * details,
                 gpointer user_data)
{
  ResinEnumerateImportsContext * ctx = user_data;
  ResinAddress slot;
  gpointer value = NULL;
  ResinImportDetails d;

  if (details->type != RESIN_PE_IMPORT_BY_NAME)
    return TRUE;

  slot = ctx->module->range.base_address + details->slot_rva;
  ReadProcessMemory (ctx->module->process, GSIZE_TO_POINTER (slot), &value,
      sizeof (value), NULL);

  d.type = RESIN_IMPORT_FUNCTION;
  d.name = details->name;
  d.module = details->module_name;
  d.address = RESIN_ADDRESS (value);
  d.slot = slot;

  return ctx->func (&d, ctx->user_data);
}

static void
resin_native_module_enumerate_exports (ResinModule * module,
                                     ResinFoundExportFunc func,
                                     gpointer user_data)
{
  ResinNativeModule * self = RESIN_NATIVE_MODULE (module);
  ResinEnumerateExportsContext ctx;

  ctx.func = func;
  ctx.user_data = user_data;
  ctx.base = self->range.base_address;
  ctx.page_size = resin_query_page_size ();
  ctx.num_pages =
      RESIN_ALIGN_SIZE (self->range.size, ctx.page_size) / ctx.page_size;
  ctx.bitmap = g_malloc0 (RESIN_ALIGN_SIZE (ctx.num_pages, 8) / 8);

  resin_module_enumerate_ranges (module, RESIN_PAGE_EXECUTE, resin_collect_code_pages,
      &ctx);

  resin_pe_module_enumerate_exports (self->pe, resin_emit_export, &ctx);

  g_free (ctx.bitmap);
}

static gboolean
resin_collect_code_pages (const ResinRangeDetails * details,
                        gpointer user_data)
{
  ResinEnumerateExportsContext * ctx = user_data;
  gsize start_page, end_page, page;

  start_page = (details->range->base_address - ctx->base) / ctx->page_size;
  end_page = start_page + (details->range->size / ctx->page_size);

  for (page = start_page; page != end_page; page++)
    ctx->bitmap[page / 8] |= 1 << (page % 8);

  return TRUE;
}

static gboolean
resin_emit_export (const ResinPeExportDetails * details,
                 gpointer user_data)
{
  ResinEnumerateExportsContext * ctx = user_data;
  gsize page_index;
  ResinExportDetails d;

  if (details->type != RESIN_PE_EXPORT_REGULAR || details->name == NULL)
    return TRUE;

  page_index = details->rva / ctx->page_size;

  d.type = (page_index < ctx->num_pages &&
      (ctx->bitmap[page_index / 8] & (1 << (page_index % 8))) != 0)
      ? RESIN_EXPORT_FUNCTION
      : RESIN_EXPORT_VARIABLE;
  d.name = details->name;
  d.address = ctx->base + details->rva;
  d.size = -1;

  return ctx->func (&d, ctx->user_data);
}

static void
resin_native_module_enumerate_symbols (ResinModule * module,
                                     ResinFoundSymbolFunc func,
                                     gpointer user_data)
{
  ResinNativeModule * self;
  ResinDbghelpImpl * dbghelp;
  ResinEnumerateSymbolsContext ctx;

  self = RESIN_NATIVE_MODULE (module);

  if (self->resolver != NULL)
    return;

  dbghelp = resin_dbghelp_impl_try_obtain ();
  if (dbghelp == NULL)
    return;

  ctx.func = func;
  ctx.user_data = user_data;
  dbghelp->SymEnumSymbols (GetCurrentProcess (),
      GPOINTER_TO_SIZE (self->handle), NULL, resin_emit_symbol, &ctx);
}

static BOOL CALLBACK
resin_emit_symbol (PSYMBOL_INFO info,
                 ULONG symbol_size,
                 PVOID user_context)
{
  ResinEnumerateSymbolsContext * ctx = user_context;
  ResinSymbolDetails details;

  details.is_global = info->Tag == SymTagPublicSymbol ||
      (info->Flags & SYMFLAG_EXPORT) != 0;

  if (info->Tag == SymTagPublicSymbol || info->Tag == SymTagFunction)
  {
    details.type = RESIN_SYMBOL_FUNCTION;
  }
  else if (info->Tag == SymTagData)
  {
    details.type = ((info->Flags & SYMFLAG_TLSREL) != 0)
        ? RESIN_SYMBOL_TLS
        : RESIN_SYMBOL_OBJECT;
  }
  else
  {
    return TRUE;
  }

  details.section = NULL;
  details.name = info->Name;
  details.address = info->Address;
  details.size = symbol_size;

  return ctx->func (&details, ctx->user_data);
}

static void
resin_native_module_enumerate_ranges (ResinModule * module,
                                    ResinPageProtection prot,
                                    ResinFoundRangeFunc func,
                                    gpointer user_data)
{
  ResinNativeModule * self;
  guint8 * cur_base_address, * end_address;

  self = RESIN_NATIVE_MODULE (module);

  cur_base_address = GSIZE_TO_POINTER (self->range.base_address);
  end_address = cur_base_address + self->range.size;

  do
  {
    MEMORY_BASIC_INFORMATION mbi;
    SIZE_T ret G_GNUC_UNUSED;

    ret = VirtualQueryEx (self->process, cur_base_address, &mbi, sizeof (mbi));
    g_assert (ret != 0);

    if (mbi.Protect != 0)
    {
      ResinPageProtection cur_prot;

      cur_prot = resin_page_protection_from_windows (mbi.Protect);

      if ((cur_prot & prot) == prot)
      {
        ResinMemoryRange range;
        ResinRangeDetails details;

        range.base_address = RESIN_ADDRESS (cur_base_address);
        range.size = mbi.RegionSize;

        details.range = &range;
        details.protection = cur_prot;
        details.file = NULL; /* TODO */

        if (!func (&details, user_data))
          return;
      }
    }

    cur_base_address += mbi.RegionSize;
  }
  while (cur_base_address < end_address);
}

static void
resin_native_module_enumerate_sections (ResinModule * module,
                                      ResinFoundSectionFunc func,
                                      gpointer user_data)
{
  ResinNativeModule * self = RESIN_NATIVE_MODULE (module);
  ResinEnumerateSectionsContext ctx;

  ctx.func = func;
  ctx.user_data = user_data;
  ctx.base = self->range.base_address;
  ctx.index = 0;

  resin_pe_module_enumerate_sections (self->pe, resin_emit_section, &ctx);
}

static gboolean
resin_emit_section (const ResinPeSectionDetails * details,
                  gpointer user_data)
{
  ResinEnumerateSectionsContext * ctx = user_data;
  gboolean carry_on;
  ResinSectionDetails d;

  d.id = g_strdup_printf ("%u.%s", ctx->index++, details->name);
  d.name = details->name;
  d.address = ctx->base + details->virtual_address;
  d.size = (details->virtual_size != 0)
      ? details->virtual_size
      : details->raw_data_size;

  carry_on = ctx->func (&d, ctx->user_data);

  g_free ((gpointer) d.id);

  return carry_on;
}

static void
resin_native_module_enumerate_dependencies (ResinModule * module,
                                          ResinFoundDependencyFunc func,
                                          gpointer user_data)
{
  resin_pe_module_enumerate_dependencies (RESIN_NATIVE_MODULE (module)->pe, func,
      user_data);
}

static ResinAddress
resin_native_module_find_export_by_name (ResinModule * module,
                                       const gchar * symbol_name)
{
  ResinNativeModule * self = RESIN_NATIVE_MODULE (module);

  if (self->resolver != NULL)
    return resin_native_module_find_remote_export (self, symbol_name);

  return RESIN_ADDRESS (GetProcAddress (self->handle, symbol_name));
}

static ResinAddress
resin_native_module_find_remote_export (ResinNativeModule * self,
                                      const gchar * symbol_name)
{
  ResinPeExportDetails details;
  gchar ** forwarder;
  gchar * module_name;
  ResinModule * module;
  ResinAddress address;

  if (!resin_pe_module_find_export_by_name (self->pe, symbol_name, &details))
    return 0;

  if (details.type == RESIN_PE_EXPORT_REGULAR)
    return self->range.base_address + details.rva;

  forwarder = g_strsplit (details.forwarder, ".", 2);
  module_name = (g_ascii_strncasecmp (forwarder[0], "api-", 4) == 0 ||
      g_ascii_strncasecmp (forwarder[0], "ext-", 4) == 0)
      ? resin_native_module_resolve_api_set_host (self, symbol_name)
      : g_strdup (forwarder[0]);

  module = (module_name != NULL)
      ? resin_module_resolver_find_module_by_name (
          RESIN_MODULE_RESOLVER (self->resolver), module_name)
      : NULL;
  address = (module != NULL)
      ? resin_module_find_export_by_name (module, forwarder[1])
      : 0;
  g_clear_object (&module);
  g_free (module_name);
  g_strfreev (forwarder);

  return address;
}

static gchar *
resin_native_module_resolve_api_set_host (ResinNativeModule * self,
                                        const gchar * symbol_name)
{
  gunichar2 * path_utf16;
  HMODULE local_module, host;
  FARPROC implementation;
  WCHAR host_path[MAX_PATH];

  path_utf16 = g_utf8_to_utf16 (self->path, -1, NULL, NULL, NULL);
  local_module = LoadLibraryExW ((LPCWSTR) path_utf16, NULL, 0);
  g_free (path_utf16);
  if (local_module == NULL)
    return NULL;

  implementation = GetProcAddress (local_module, symbol_name);
  if (implementation == NULL ||
      !GetModuleHandleExW (GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS |
          GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
          (LPCWSTR) implementation, &host))
  {
    FreeLibrary (local_module);
    return NULL;
  }

  GetModuleFileNameW (host, host_path, MAX_PATH);
  FreeLibrary (local_module);

  return g_utf16_to_utf8 ((const gunichar2 *) wcsrchr (host_path, L'\\') + 1,
      -1, NULL, NULL, NULL);
}

ResinAddress
resin_module_find_global_export_by_name (const gchar * symbol_name)
{
  ResinAddress result = 0;
  GPtrArray * modules;
  guint i;

  modules = g_ptr_array_new_with_free_func (g_object_unref);
  resin_process_enumerate_modules (resin_collect_module, modules);

  for (i = 0; i != modules->len && result == 0; i++)
  {
    result = resin_module_find_export_by_name (g_ptr_array_index (modules, i),
        symbol_name);
  }

  g_ptr_array_unref (modules);

  return result;
}

static gboolean
resin_collect_module (ResinModule * module,
                    gpointer user_data)
{
  GPtrArray * modules = user_data;

  g_ptr_array_add (modules, g_object_ref (module));

  return TRUE;
}

static ResinNativeModule *
resin_native_module_new (HMODULE handle,
                       HANDLE process,
                       ResinWindowsModuleResolver * resolver)
{
  ResinNativeModule * module;
  WCHAR path_utf16[MAX_PATH];
  MODULEINFO mi;

  module = g_object_new (RESIN_TYPE_NATIVE_MODULE, NULL);
  module->handle = handle;
  module->process = process;
  module->resolver = resolver;

  GetModuleFileNameExW (process, handle, path_utf16, MAX_PATH);
  module->path = g_utf16_to_utf8 ((const gunichar2 *) path_utf16, -1, NULL,
      NULL, NULL);
  module->name = strrchr (module->path, '\\') + 1;

  GetModuleInformation (process, handle, &mi, sizeof (mi));
  module->range.base_address = RESIN_ADDRESS (mi.lpBaseOfDll);
  module->range.size = mi.SizeOfImage;

  if (resolver != NULL)
  {
    module->pe = resin_pe_module_new_from_file (module->path, NULL);
    if (module->pe == NULL || !resin_native_module_file_matches_image (module))
    {
      g_clear_object (&module->pe);
      module->pe = resin_pe_module_new_from_memory (
          RESIN_ADDRESS (resin_native_module_copy_image (module)), NULL);
    }
  }
  else
  {
    module->pe = resin_pe_module_new_from_memory (module->range.base_address,
        NULL);
  }

  return module;
}

static gboolean
resin_native_module_file_matches_image (ResinNativeModule * self)
{
  const IMAGE_DOS_HEADER * dos;
  const IMAGE_NT_HEADERS * nt;
  IMAGE_FILE_HEADER image_header;

  dos = resin_pe_module_get_data_at_rva (self->pe, 0, NULL);
  nt = (const IMAGE_NT_HEADERS *) ((const guint8 *) dos + dos->e_lfanew);

  if (!ReadProcessMemory (self->process,
      GSIZE_TO_POINTER (self->range.base_address + dos->e_lfanew +
          G_STRUCT_OFFSET (IMAGE_NT_HEADERS, FileHeader)),
      &image_header, sizeof (image_header), NULL))
  {
    return FALSE;
  }

  return image_header.Machine == nt->FileHeader.Machine &&
      image_header.TimeDateStamp == nt->FileHeader.TimeDateStamp &&
      resin_pe_module_get_size_of_image (self->pe) == self->range.size;
}

static guint8 *
resin_native_module_copy_image (ResinNativeModule * self)
{
  guint8 * base, * cur, * end;

  self->image = g_malloc0 (self->range.size);

  base = GSIZE_TO_POINTER (self->range.base_address);
  cur = base;
  end = base + self->range.size;

  do
  {
    MEMORY_BASIC_INFORMATION mbi;
    gsize size;

    VirtualQueryEx (self->process, cur, &mbi, sizeof (mbi));
    size = MIN (mbi.RegionSize, end - cur);

    if (mbi.State == MEM_COMMIT &&
        (mbi.Protect & (PAGE_NOACCESS | PAGE_GUARD)) == 0)
    {
      ReadProcessMemory (self->process, cur, self->image + (cur - base), size,
          NULL);
    }

    cur += size;
  }
  while (cur < end);

  return self->image;
}
