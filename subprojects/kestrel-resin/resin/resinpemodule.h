/*
 * Copyright (C) 2026 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 * Copyright (C) 2026 lianping <503407184@qq.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#ifndef __RESIN_PE_MODULE_H__
#define __RESIN_PE_MODULE_H__

#include <resin/resindefs.h>
#include <resin/resinmemory.h>
#include <resin/resinmodule.h>

G_BEGIN_DECLS

#define RESIN_TYPE_PE_MODULE (resin_pe_module_get_type ())
G_DECLARE_FINAL_TYPE (ResinPeModule, resin_pe_module, RESIN, PE_MODULE, GObject)

typedef enum {
  RESIN_PE_MACHINE_UNKNOWN = 0x0000,
  RESIN_PE_MACHINE_I386    = 0x014c,
  RESIN_PE_MACHINE_ARMNT   = 0x01c4,
  RESIN_PE_MACHINE_AMD64   = 0x8664,
  RESIN_PE_MACHINE_ARM64   = 0xaa64,
} ResinPeMachine;

typedef enum {
  RESIN_PE_SOURCE_MODE_OFFLINE,
  RESIN_PE_SOURCE_MODE_ONLINE,
} ResinPeSourceMode;

typedef enum {
  RESIN_PE_DIRECTORY_EXPORT       = 0,
  RESIN_PE_DIRECTORY_IMPORT       = 1,
  RESIN_PE_DIRECTORY_RESOURCE     = 2,
  RESIN_PE_DIRECTORY_EXCEPTION    = 3,
  RESIN_PE_DIRECTORY_BASERELOC    = 5,
  RESIN_PE_DIRECTORY_TLS          = 9,
  RESIN_PE_DIRECTORY_LOAD_CONFIG  = 10,
  RESIN_PE_DIRECTORY_DELAY_IMPORT = 13,
} ResinPeDirectoryIndex;

typedef enum {
  RESIN_PE_RELOCATION_ABSOLUTE = 0,
  RESIN_PE_RELOCATION_HIGH     = 1,
  RESIN_PE_RELOCATION_LOW      = 2,
  RESIN_PE_RELOCATION_HIGHLOW  = 3,
  RESIN_PE_RELOCATION_HIGHADJ  = 4,
  RESIN_PE_RELOCATION_DIR64    = 10,
} ResinPeRelocationType;

typedef enum {
  RESIN_PE_IMPORT_BY_NAME,
  RESIN_PE_IMPORT_BY_ORDINAL,
} ResinPeImportType;

typedef enum {
  RESIN_PE_IMPORT_LOAD_MODE_REGULAR,
  RESIN_PE_IMPORT_LOAD_MODE_DELAYED,
} ResinPeImportLoadMode;

typedef enum {
  RESIN_PE_EXPORT_REGULAR,
  RESIN_PE_EXPORT_FORWARDED,
} ResinPeExportType;

typedef struct _ResinPeDataDirectory ResinPeDataDirectory;
typedef struct _ResinPeSectionDetails ResinPeSectionDetails;
typedef struct _ResinPeRelocationDetails ResinPeRelocationDetails;
typedef struct _ResinPeImportDetails ResinPeImportDetails;
typedef struct _ResinPeExportDetails ResinPeExportDetails;
typedef struct _ResinPeTlsDetails ResinPeTlsDetails;

typedef gboolean (* ResinFoundPeSectionFunc) (
    const ResinPeSectionDetails * details, gpointer user_data);
typedef gboolean (* ResinFoundPeRelocationFunc) (
    const ResinPeRelocationDetails * details, gpointer user_data);
typedef gboolean (* ResinFoundPeImportFunc) (
    const ResinPeImportDetails * details, gpointer user_data);
typedef gboolean (* ResinFoundPeExportFunc) (
    const ResinPeExportDetails * details, gpointer user_data);
typedef gboolean (* ResinFoundPeTlsCallbackFunc) (ResinAddress rva,
    gpointer user_data);
typedef gboolean (* ResinFoundPeFunctionStartFunc) (ResinAddress rva,
    gpointer user_data);

struct _ResinPeDataDirectory
{
  guint32 rva;
  guint32 size;
};

struct _ResinPeSectionDetails
{
  const gchar * name;
  guint32 virtual_address;
  guint32 virtual_size;
  guint32 raw_data_offset;
  guint32 raw_data_size;
  guint32 characteristics;
  ResinPageProtection protection;
};

struct _ResinPeRelocationDetails
{
  guint32 rva;
  ResinPeRelocationType type;
};

struct _ResinPeImportDetails
{
  ResinPeImportType type;
  ResinPeImportLoadMode load_mode;
  const gchar * module_name;
  guint32 slot_rva;

  union
  {
    const gchar * name;
    guint16 ordinal;
  };
};

struct _ResinPeExportDetails
{
  ResinPeExportType type;
  guint16 ordinal;
  const gchar * name;

  union
  {
    guint32 rva;
    const gchar * forwarder;
  };
};

struct _ResinPeTlsDetails
{
  guint32 template_rva;
  gsize template_size;
  gsize zero_fill_size;
  guint32 index_rva;
};

RESIN_API ResinPeModule * resin_pe_module_new_from_file (const gchar * path,
    GError ** error);
RESIN_API ResinPeModule * resin_pe_module_new_from_blob (GBytes * blob,
    GError ** error);
RESIN_API ResinPeModule * resin_pe_module_new_from_memory (ResinAddress base_address,
    GError ** error);

RESIN_API guint resin_pe_module_get_pointer_size (ResinPeModule * self);
RESIN_API ResinPeMachine resin_pe_module_get_machine (ResinPeModule * self);
RESIN_API guint64 resin_pe_module_get_image_base (ResinPeModule * self);
RESIN_API gsize resin_pe_module_get_size_of_image (ResinPeModule * self);
RESIN_API gsize resin_pe_module_get_size_of_headers (ResinPeModule * self);
RESIN_API guint32 resin_pe_module_get_entrypoint (ResinPeModule * self);
RESIN_API GBytes * resin_pe_module_get_source_blob (ResinPeModule * self);
RESIN_API ResinPeSourceMode resin_pe_module_get_source_mode (ResinPeModule * self);
RESIN_API const ResinPeDataDirectory * resin_pe_module_get_directory (
    ResinPeModule * self, ResinPeDirectoryIndex index);
RESIN_API gconstpointer resin_pe_module_get_data_at_rva (ResinPeModule * self,
    guint32 rva, gsize * size);

RESIN_API void resin_pe_module_enumerate_sections (ResinPeModule * self,
    ResinFoundPeSectionFunc func, gpointer user_data);
RESIN_API void resin_pe_module_enumerate_relocations (ResinPeModule * self,
    ResinFoundPeRelocationFunc func, gpointer user_data);
RESIN_API void resin_pe_module_enumerate_imports (ResinPeModule * self,
    ResinFoundPeImportFunc func, gpointer user_data);
RESIN_API gboolean resin_pe_module_find_export_by_name (ResinPeModule * self,
    const gchar * name, ResinPeExportDetails * details);
RESIN_API void resin_pe_module_enumerate_exports (ResinPeModule * self,
    ResinFoundPeExportFunc func, gpointer user_data);
RESIN_API gboolean resin_pe_module_get_tls_details (ResinPeModule * self,
    ResinPeTlsDetails * details);
RESIN_API void resin_pe_module_enumerate_tls_callbacks (ResinPeModule * self,
    ResinFoundPeTlsCallbackFunc func, gpointer user_data);
RESIN_API guint32 resin_pe_module_get_security_cookie_rva (ResinPeModule * self);
RESIN_API guint32 resin_pe_module_get_chpe_metadata_rva (ResinPeModule * self);
RESIN_API void resin_pe_module_enumerate_dependencies (ResinPeModule * self,
    ResinFoundDependencyFunc func, gpointer user_data);
RESIN_API guint resin_pe_module_get_function_count (ResinPeModule * self);
RESIN_API void resin_pe_module_enumerate_function_starts (ResinPeModule * self,
    ResinFoundPeFunctionStartFunc func, gpointer user_data);
RESIN_API const gchar * resin_pe_module_get_version (ResinPeModule * self);

G_END_DECLS

#endif
