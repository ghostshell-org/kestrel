/*
 * Copyright (C) 2025-2026 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 * Copyright (C) 2026 Håvard Sørbø <havard@hsorbo.no>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#include "resinmodule.h"

#include "resinmoduleregistry-priv.h"

#include <string.h>

typedef struct _ResinEmitExportWithPrefixContext
    ResinEmitExportWithPrefixContext;
typedef struct _ResinSymbolEntry ResinSymbolEntry;

struct _ResinEmitExportWithPrefixContext
{
  const gchar * prefix;
  ResinFoundExportFunc func;
  gpointer user_data;
};

struct _ResinSymbolEntry
{
  const gchar * name;
  ResinAddress address;
};

static gboolean resin_emit_export_with_prefix (const ResinExportDetails * details,
    gpointer user_data);
static gboolean resin_store_symbol (const ResinSymbolDetails * details,
    gpointer user_data);
static gint resin_symbol_entry_compare (const ResinSymbolEntry * lhs,
    const ResinSymbolEntry * rhs);

/**
 * ResinModule:
 *
 * Represents a loaded shared library, exposing its metadata and symbols.
 *
 * A module provides its name, version, path and address range, and lets you
 * enumerate its imports, exports, symbols, sections, ranges and dependencies,
 * as well as resolve individual exports and symbols by name. Obtain modules
 * through the Process API — for example `resin_process_find_module_by_name()` or
 * `resin_process_enumerate_modules()` — or load one explicitly with
 * [func@Resin.Module.load].
 */

/**
 * resin_module_load:
 * @module_name: name or path of the module to load
 * @error: (nullable): return location for a #GError
 *
 * Loads the specified module.
 *
 * Returns: (transfer full) (nullable): the loaded module, or %NULL on
 *   error
 */

/**
 * ResinImportDetails:
 * @type: the kind of import
 * @name: name of the imported symbol
 * @module: (nullable): name of the module it is imported from, if known
 * @address: resolved address of the import, or 0 if not resolved
 * @slot: address of the slot holding the import, or 0 if not applicable
 *
 * Details about an imported symbol, as passed to a #ResinFoundImportFunc.
 */

/**
 * ResinImportType:
 * @RESIN_IMPORT_UNKNOWN: the kind of import could not be determined
 * @RESIN_IMPORT_FUNCTION: an imported function
 * @RESIN_IMPORT_VARIABLE: an imported variable
 *
 * The type of an imported symbol.
 */

/**
 * ResinExportDetails:
 * @type: the kind of export
 * @name: name of the exported symbol
 * @address: address of the export
 * @size: size of the export in bytes, or -1 if unknown
 *
 * Details about an exported symbol, as passed to a #ResinFoundExportFunc.
 */

/**
 * ResinExportType:
 * @RESIN_EXPORT_FUNCTION: an exported function
 * @RESIN_EXPORT_VARIABLE: an exported variable
 *
 * The type of an exported symbol.
 */

/**
 * ResinSymbolDetails:
 * @is_global: whether the symbol is global rather than local
 * @type: the kind of symbol
 * @section: (nullable): the section the symbol belongs to, if any
 * @name: name of the symbol
 * @address: address of the symbol
 * @size: size of the symbol in bytes, or -1 if unknown
 *
 * Details about a symbol, as passed to a #ResinFoundSymbolFunc.
 */

/**
 * ResinSymbolType:
 * @RESIN_SYMBOL_UNKNOWN: unknown symbol type
 * @RESIN_SYMBOL_SECTION: a section
 * @RESIN_SYMBOL_UNDEFINED: Mach-O: an undefined symbol
 * @RESIN_SYMBOL_ABSOLUTE: Mach-O: an absolute symbol
 * @RESIN_SYMBOL_PREBOUND_UNDEFINED: Mach-O: a prebound undefined symbol
 * @RESIN_SYMBOL_INDIRECT: Mach-O: an indirect symbol
 * @RESIN_SYMBOL_OBJECT: ELF: a data object
 * @RESIN_SYMBOL_FUNCTION: ELF: a function
 * @RESIN_SYMBOL_FILE: ELF: a source file name
 * @RESIN_SYMBOL_COMMON: ELF: a common block
 * @RESIN_SYMBOL_TLS: ELF: a thread-local storage entry
 *
 * The type of a symbol, spanning both Mach-O and ELF classifications.
 */

/**
 * ResinSymbolSection:
 * @id: stable identifier of the section, e.g. `0.__TEXT.__text`
 * @protection: the section's memory protection
 *
 * The section a symbol belongs to.
 */

/**
 * ResinSectionDetails:
 * @id: stable identifier of the section, e.g. `0.__TEXT.__text`
 * @name: name of the section
 * @address: address of the section in memory
 * @size: size of the section in bytes
 *
 * Details about a section, as passed to a #ResinFoundSectionFunc.
 */

/**
 * ResinDependencyDetails:
 * @name: name of the dependency
 * @type: the kind of dependency
 *
 * Details about a module dependency, passed to a #ResinFoundDependencyFunc.
 */

/**
 * ResinDependencyType:
 * @RESIN_DEPENDENCY_REGULAR: a regular dependency
 * @RESIN_DEPENDENCY_WEAK: a weak dependency
 * @RESIN_DEPENDENCY_REEXPORT: a re-exported dependency
 * @RESIN_DEPENDENCY_UPWARD: an upward dependency
 *
 * The type of a module dependency.
 */

G_DEFINE_INTERFACE (ResinModule, resin_module, G_TYPE_OBJECT)

G_LOCK_DEFINE_STATIC (resin_module_symbol_cache);

static void
resin_module_default_init (ResinModuleInterface * iface)
{
}

/**
 * resin_module_get_name:
 * @self: module
 *
 * Gets the module's short name, e.g. `libc.so.6`.
 *
 * Returns: the name
 */
const gchar *
resin_module_get_name (ResinModule * self)
{
  return RESIN_MODULE_GET_IFACE (self)->get_name (self);
}

/**
 * resin_module_get_version:
 * @self: module
 *
 * Gets the module's version string, where the platform provides one.
 *
 * Returns: (nullable): the version, or %NULL if unavailable
 */
const gchar *
resin_module_get_version (ResinModule * self)
{
  ResinModuleInterface * iface = RESIN_MODULE_GET_IFACE (self);

  if (iface->get_version != NULL)
    return iface->get_version (self);

  return NULL;
}

/**
 * resin_module_get_path:
 * @self: module
 *
 * Gets the module's full filesystem path.
 *
 * Returns: the path
 */
const gchar *
resin_module_get_path (ResinModule * self)
{
  return RESIN_MODULE_GET_IFACE (self)->get_path (self);
}

/**
 * resin_module_get_range:
 * @self: module
 *
 * Gets the module's base address and size in memory.
 *
 * Returns: (transfer none): the memory range
 */
const ResinMemoryRange *
resin_module_get_range (ResinModule * self)
{
  return RESIN_MODULE_GET_IFACE (self)->get_range (self);
}

/**
 * resin_module_ensure_initialized:
 * @self: module
 *
 * Ensures the module's initializers have run, loading it fully if it was only
 * partially loaded, so that calling into its APIs is safe. Does nothing once
 * the module has been unloaded.
 */
void
resin_module_ensure_initialized (ResinModule * self)
{
  ResinModuleInterface * iface = RESIN_MODULE_GET_IFACE (self);

  if (_resin_module_registry_query_liveness (self) ==
      RESIN_MODULE_LIVENESS_UNLOADED)
  {
    return;
  }

  if (iface->ensure_initialized != NULL)
    iface->ensure_initialized (self);
}

/**
 * resin_module_enumerate_imports:
 * @self: module
 * @func: (scope call): function called with #ResinImportDetails
 * @user_data: data to pass to @func
 *
 * Enumerates the module's imports, calling @func for each one. Enumeration
 * stops if @func returns %FALSE.
 */
void
resin_module_enumerate_imports (ResinModule * self,
                              ResinFoundImportFunc func,
                              gpointer user_data)
{
  ResinModuleInterface * iface = RESIN_MODULE_GET_IFACE (self);

  if (iface->enumerate_imports != NULL)
    iface->enumerate_imports (self, func, user_data);
}

/**
 * resin_module_enumerate_exports:
 * @self: module
 * @func: (scope call): function called with #ResinExportDetails
 * @user_data: data to pass to @func
 *
 * Enumerates the module's exports, calling @func for each one. Enumeration
 * stops if @func returns %FALSE.
 */
void
resin_module_enumerate_exports (ResinModule * self,
                              ResinFoundExportFunc func,
                              gpointer user_data)
{
  ResinModuleInterface * iface = RESIN_MODULE_GET_IFACE (self);

  if (iface->enumerate_exports != NULL)
    iface->enumerate_exports (self, func, user_data);
}

/**
 * resin_module_enumerate_exports_with_prefix:
 * @self: module
 * @prefix: name prefix that exports must start with
 * @func: (scope call): function called with #ResinExportDetails
 * @user_data: data to pass to @func
 *
 * Enumerates the module's exports whose names start with @prefix, calling
 * @func for each one. Enumeration stops if @func returns %FALSE. A backend
 * whose export table is organized by name walks only the matching part of it,
 * which is cheaper than enumerating everything and filtering.
 */
void
resin_module_enumerate_exports_with_prefix (ResinModule * self,
                                          const gchar * prefix,
                                          ResinFoundExportFunc func,
                                          gpointer user_data)
{
  ResinModuleInterface * iface = RESIN_MODULE_GET_IFACE (self);

  if (iface->enumerate_exports_with_prefix != NULL)
  {
    iface->enumerate_exports_with_prefix (self, prefix, func, user_data);
  }
  else
  {
    ResinEmitExportWithPrefixContext ctx;

    ctx.prefix = prefix;
    ctx.func = func;
    ctx.user_data = user_data;

    resin_module_enumerate_exports (self, resin_emit_export_with_prefix, &ctx);
  }
}

static gboolean
resin_emit_export_with_prefix (const ResinExportDetails * details,
                             gpointer user_data)
{
  ResinEmitExportWithPrefixContext * ctx = user_data;

  if (!g_str_has_prefix (details->name, ctx->prefix))
    return TRUE;

  return ctx->func (details, ctx->user_data);
}

/**
 * resin_module_enumerate_symbols:
 * @self: module
 * @func: (scope call): function called with #ResinSymbolDetails
 * @user_data: data to pass to @func
 *
 * Enumerates the module's symbols, calling @func for each one. Enumeration
 * stops if @func returns %FALSE. Unlike exports, this includes local and debug
 * symbols where the platform exposes them.
 */
void
resin_module_enumerate_symbols (ResinModule * self,
                              ResinFoundSymbolFunc func,
                              gpointer user_data)
{
  ResinModuleInterface * iface = RESIN_MODULE_GET_IFACE (self);

  if (iface->enumerate_symbols != NULL)
    iface->enumerate_symbols (self, func, user_data);
}

/**
 * resin_module_enumerate_ranges:
 * @self: module
 * @prot: minimum protection of the ranges to include
 * @func: (scope call): function called with #ResinRangeDetails
 * @user_data: data to pass to @func
 *
 * Enumerates the module's memory ranges whose protection includes @prot,
 * calling @func for each one. Enumeration stops if @func returns %FALSE.
 */
void
resin_module_enumerate_ranges (ResinModule * self,
                             ResinPageProtection prot,
                             ResinFoundRangeFunc func,
                             gpointer user_data)
{
  ResinModuleInterface * iface = RESIN_MODULE_GET_IFACE (self);

  if (iface->enumerate_ranges != NULL)
    iface->enumerate_ranges (self, prot, func, user_data);
}

/**
 * resin_module_enumerate_sections:
 * @self: module
 * @func: (scope call): function called with #ResinSectionDetails
 * @user_data: data to pass to @func
 *
 * Enumerates sections of the specified module.
 */
void
resin_module_enumerate_sections (ResinModule * self,
                               ResinFoundSectionFunc func,
                               gpointer user_data)
{
  ResinModuleInterface * iface = RESIN_MODULE_GET_IFACE (self);

  if (iface->enumerate_sections != NULL)
    iface->enumerate_sections (self, func, user_data);
}

/**
 * resin_module_enumerate_dependencies:
 * @self: module
 * @func: (scope call): function called with #ResinDependencyDetails
 * @user_data: data to pass to @func
 *
 * Enumerates dependencies of the specified module.
 */
void
resin_module_enumerate_dependencies (ResinModule * self,
                                   ResinFoundDependencyFunc func,
                                   gpointer user_data)
{
  ResinModuleInterface * iface = RESIN_MODULE_GET_IFACE (self);

  if (iface->enumerate_dependencies != NULL)
    iface->enumerate_dependencies (self, func, user_data);
}

/**
 * resin_module_find_export_by_name:
 * @self: module
 * @symbol_name: name of the export to resolve
 *
 * Resolves an exported symbol in this module.
 *
 * Returns: the export's address, or 0 if not found or once the module has been
 *   unloaded
 */
ResinAddress
resin_module_find_export_by_name (ResinModule * self,
                                const gchar * symbol_name)
{
  ResinModuleInterface * iface = RESIN_MODULE_GET_IFACE (self);

  if (_resin_module_registry_query_liveness (self) ==
      RESIN_MODULE_LIVENESS_UNLOADED)
  {
    return 0;
  }

  if (iface->find_export_by_name != NULL)
    return iface->find_export_by_name (self, symbol_name);

  return 0;
}

/**
 * resin_module_find_symbol_by_name:
 * @self: module
 * @symbol_name: name of the symbol to resolve
 *
 * Resolves a symbol in this module by name. Where the backend offers no direct
 * lookup, the module's symbols are enumerated once and cached for subsequent
 * queries.
 *
 * Returns: the symbol's address, or 0 if not found
 */
ResinAddress
resin_module_find_symbol_by_name (ResinModule * self,
                                const gchar * symbol_name)
{
  ResinModuleInterface * iface;
  GArray * cache;
  ResinSymbolEntry needle;
  guint matched_index;

  iface = RESIN_MODULE_GET_IFACE (self);

  if (iface->find_symbol_by_name != NULL)
    return iface->find_symbol_by_name (self, symbol_name);

  G_LOCK (resin_module_symbol_cache);

  cache = g_object_get_data (G_OBJECT (self), "symbol-cache");
  if (cache == NULL)
  {
    cache = g_array_new (FALSE, FALSE, sizeof (ResinSymbolEntry));
    resin_module_enumerate_symbols (self, resin_store_symbol, cache);
    g_array_sort (cache, (GCompareFunc) resin_symbol_entry_compare);
    g_object_set_data_full (G_OBJECT (self), "symbol-cache", cache,
        (GDestroyNotify) g_array_unref);
  }

  G_UNLOCK (resin_module_symbol_cache);

  needle.name = symbol_name;
  needle.address = 0;

  if (!g_array_binary_search (cache, &needle,
        (GCompareFunc) resin_symbol_entry_compare, &matched_index))
  {
    return 0;
  }

  return g_array_index (cache, ResinSymbolEntry, matched_index).address;
}

static gboolean
resin_store_symbol (const ResinSymbolDetails * details,
                  gpointer user_data)
{
  GArray * cache = user_data;
  ResinSymbolEntry entry;

  /*
   * Implementations guarantee that the lifetime of this string is at least that
   * of the module.
   */
  entry.name = details->name;
  entry.address = details->address;
  g_array_append_val (cache, entry);

  return TRUE;
}

static gint
resin_symbol_entry_compare (const ResinSymbolEntry * lhs,
                          const ResinSymbolEntry * rhs)
{
  return strcmp (lhs->name, rhs->name);
}

/**
 * resin_module_find_global_export_by_name:
 * @symbol_name: name of the export to resolve
 *
 * Resolves an exported symbol across all loaded modules, following the
 * platform's global symbol resolution order. Convenient when you do not already
 * have the owning module in hand.
 *
 * Returns: the export's address, or 0 if not found
 */

/**
 * resin_symbol_type_to_string:
 * @type: a #ResinSymbolType
 *
 * Converts @type to a human-readable string.
 *
 * Returns: a string describing @type
 */
const gchar *
resin_symbol_type_to_string (ResinSymbolType type)
{
  switch (type)
  {
    /* Common */
    case RESIN_SYMBOL_UNKNOWN:            return "unknown";
    case RESIN_SYMBOL_SECTION:            return "section";

    /* Mach-O */
    case RESIN_SYMBOL_UNDEFINED:          return "undefined";
    case RESIN_SYMBOL_ABSOLUTE:           return "absolute";
    case RESIN_SYMBOL_PREBOUND_UNDEFINED: return "prebound-undefined";
    case RESIN_SYMBOL_INDIRECT:           return "indirect";

    /* ELF */
    case RESIN_SYMBOL_OBJECT:             return "object";
    case RESIN_SYMBOL_FUNCTION:           return "function";
    case RESIN_SYMBOL_FILE:               return "file";
    case RESIN_SYMBOL_COMMON:             return "common";
    case RESIN_SYMBOL_TLS:                return "tls";
  }

  g_assert_not_reached ();
  return NULL;
}
