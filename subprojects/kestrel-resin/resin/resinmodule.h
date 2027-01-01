/*
 * Copyright (C) 2008-2025 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#ifndef __RESIN_MODULE_H__
#define __RESIN_MODULE_H__

#include <resin/resinmemory.h>

G_BEGIN_DECLS

#define RESIN_TYPE_MODULE (resin_module_get_type ())
G_DECLARE_INTERFACE (ResinModule, resin_module, RESIN, MODULE, GObject)

typedef struct _ResinImportDetails ResinImportDetails;
typedef struct _ResinExportDetails ResinExportDetails;
typedef struct _ResinSymbolDetails ResinSymbolDetails;
typedef struct _ResinSymbolSection ResinSymbolSection;
typedef struct _ResinSectionDetails ResinSectionDetails;
typedef struct _ResinDependencyDetails ResinDependencyDetails;

typedef gboolean (* ResinFoundImportFunc) (const ResinImportDetails * details,
    gpointer user_data);
typedef gboolean (* ResinFoundExportFunc) (const ResinExportDetails * details,
    gpointer user_data);
typedef gboolean (* ResinFoundSymbolFunc) (const ResinSymbolDetails * details,
    gpointer user_data);
typedef gboolean (* ResinFoundSectionFunc) (const ResinSectionDetails * details,
    gpointer user_data);
typedef gboolean (* ResinFoundDependencyFunc) (
    const ResinDependencyDetails * details, gpointer user_data);
typedef ResinAddress (* ResinResolveExportFunc) (const char * module_name,
    const char * symbol_name, gpointer user_data);

typedef enum {
  RESIN_IMPORT_UNKNOWN,
  RESIN_IMPORT_FUNCTION,
  RESIN_IMPORT_VARIABLE
} ResinImportType;

typedef enum {
  RESIN_EXPORT_FUNCTION = 1,
  RESIN_EXPORT_VARIABLE
} ResinExportType;

typedef enum {
  /* Common */
  RESIN_SYMBOL_UNKNOWN,
  RESIN_SYMBOL_SECTION,

  /* Mach-O */
  RESIN_SYMBOL_UNDEFINED,
  RESIN_SYMBOL_ABSOLUTE,
  RESIN_SYMBOL_PREBOUND_UNDEFINED,
  RESIN_SYMBOL_INDIRECT,

  /* ELF */
  RESIN_SYMBOL_OBJECT,
  RESIN_SYMBOL_FUNCTION,
  RESIN_SYMBOL_FILE,
  RESIN_SYMBOL_COMMON,
  RESIN_SYMBOL_TLS,
} ResinSymbolType;

struct _ResinModuleInterface
{
  GTypeInterface parent;

  const gchar * (* get_name) (ResinModule * self);
  const gchar * (* get_version) (ResinModule * self);
  const gchar * (* get_path) (ResinModule * self);
  const ResinMemoryRange * (* get_range) (ResinModule * self);
  void (* ensure_initialized) (ResinModule * self);
  void (* enumerate_imports) (ResinModule * self, ResinFoundImportFunc func,
      gpointer user_data);
  void (* enumerate_exports) (ResinModule * self, ResinFoundExportFunc func,
      gpointer user_data);
  void (* enumerate_exports_with_prefix) (ResinModule * self,
      const gchar * prefix, ResinFoundExportFunc func, gpointer user_data);
  void (* enumerate_symbols) (ResinModule * self, ResinFoundSymbolFunc func,
      gpointer user_data);
  void (* enumerate_ranges) (ResinModule * self, ResinPageProtection prot,
      ResinFoundRangeFunc func, gpointer user_data);
  void (* enumerate_sections) (ResinModule * self, ResinFoundSectionFunc func,
      gpointer user_data);
  void (* enumerate_dependencies) (ResinModule * self,
      ResinFoundDependencyFunc func, gpointer user_data);
  ResinAddress (* find_export_by_name) (ResinModule * self,
      const gchar * symbol_name);
  ResinAddress (* find_symbol_by_name) (ResinModule * self,
      const gchar * symbol_name);
};

struct _ResinImportDetails
{
  ResinImportType type;
  const gchar * name;
  const gchar * module;
  ResinAddress address;
  ResinAddress slot;
};

struct _ResinExportDetails
{
  ResinExportType type;
  const gchar * name;
  ResinAddress address;
  gssize size;
};

struct _ResinSymbolDetails
{
  gboolean is_global;
  ResinSymbolType type;
  const ResinSymbolSection * section;
  const gchar * name;
  ResinAddress address;
  gssize size;
};

struct _ResinSymbolSection
{
  const gchar * id;
  ResinPageProtection protection;
};

struct _ResinSectionDetails
{
  const gchar * id;
  const gchar * name;
  ResinAddress address;
  gsize size;
};

typedef enum {
  RESIN_DEPENDENCY_REGULAR,
  RESIN_DEPENDENCY_WEAK,
  RESIN_DEPENDENCY_REEXPORT,
  RESIN_DEPENDENCY_UPWARD,
} ResinDependencyType;

struct _ResinDependencyDetails
{
  const gchar * name;
  ResinDependencyType type;
};

RESIN_API ResinModule * resin_module_load (const gchar * module_name,
    GError ** error);

RESIN_API const gchar * resin_module_get_name (ResinModule * self);
RESIN_API const gchar * resin_module_get_version (ResinModule * self);
RESIN_API const gchar * resin_module_get_path (ResinModule * self);
RESIN_API const ResinMemoryRange * resin_module_get_range (ResinModule * self);

RESIN_API void resin_module_ensure_initialized (ResinModule * self);
RESIN_API void resin_module_enumerate_imports (ResinModule * self,
    ResinFoundImportFunc func, gpointer user_data);
RESIN_API void resin_module_enumerate_exports (ResinModule * self,
    ResinFoundExportFunc func, gpointer user_data);
RESIN_API void resin_module_enumerate_exports_with_prefix (ResinModule * self,
    const gchar * prefix, ResinFoundExportFunc func, gpointer user_data);
RESIN_API void resin_module_enumerate_symbols (ResinModule * self,
    ResinFoundSymbolFunc func, gpointer user_data);
RESIN_API void resin_module_enumerate_ranges (ResinModule * self,
    ResinPageProtection prot, ResinFoundRangeFunc func, gpointer user_data);
RESIN_API void resin_module_enumerate_sections (ResinModule * self,
    ResinFoundSectionFunc func, gpointer user_data);
RESIN_API void resin_module_enumerate_dependencies (ResinModule * self,
    ResinFoundDependencyFunc func, gpointer user_data);
RESIN_API ResinAddress resin_module_find_export_by_name (ResinModule * self,
    const gchar * symbol_name);
RESIN_API ResinAddress resin_module_find_global_export_by_name (
    const gchar * symbol_name);
RESIN_API ResinAddress resin_module_find_symbol_by_name (ResinModule * self,
    const gchar * symbol_name);

RESIN_API const gchar * resin_symbol_type_to_string (ResinSymbolType type);

G_END_DECLS

#endif
