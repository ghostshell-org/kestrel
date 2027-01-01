/*
 * Copyright (C) 2015-2026 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 * Copyright (C) 2023 Fabian Freyer <fabian.freyer@physik.tu-berlin.de>
 * Copyright (C) 2026 Håvard Sørbø <havard@hsorbo.no>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#ifndef __RESIN_MACHO_MODULE_H__
#define __RESIN_MACHO_MODULE_H__

#include <resin/resin.h>

G_BEGIN_DECLS

#define RESIN_TYPE_MACHO_MODULE (resin_macho_module_get_type ())
G_DECLARE_FINAL_TYPE (ResinMachoModule, resin_macho_module, RESIN, MACHO_MODULE,
                      GObject)

#define RESIN_TYPE_MACHO_MODULE_IMAGE (resin_macho_module_image_get_type ())

#define RESIN_DARWIN_PORT_NULL 0
#define RESIN_MACHO_EXPORT_KIND_MASK 3

typedef guint ResinMachoModuleFiletype;
typedef gint ResinMachoCpuType;
typedef gint ResinMachoCpuSubtype;

typedef struct _ResinMachoModuleImage ResinMachoModuleImage;

typedef struct _ResinMachoModuleImageSegment ResinMachoModuleImageSegment;
typedef struct _ResinMachoSectionDetails ResinMachoSectionDetails;
typedef struct _ResinMachoChainedFixupsDetails ResinMachoChainedFixupsDetails;
typedef struct _ResinMachoRebaseDetails ResinMachoRebaseDetails;
typedef struct _ResinMachoBindDetails ResinMachoBindDetails;
typedef struct _ResinMachoThreadedItem ResinMachoThreadedItem;
typedef struct _ResinMachoTlvParameters ResinMachoTlvParameters;
typedef struct _ResinMachoTlvDescriptorDetails ResinMachoTlvDescriptorDetails;
typedef struct _ResinMachoInitPointersDetails ResinMachoInitPointersDetails;
typedef struct _ResinMachoInitOffsetsDetails ResinMachoInitOffsetsDetails;
typedef struct _ResinMachoTermPointersDetails ResinMachoTermPointersDetails;
typedef struct _ResinMachoFunctionStartsDetails ResinMachoFunctionStartsDetails;
typedef struct _ResinMachoSegment ResinMachoSegment;
typedef struct _ResinMachoExportDetails ResinMachoExportDetails;
typedef struct _ResinMachoSymbolDetails ResinMachoSymbolDetails;

typedef guint8 ResinMachoRebaseType;
typedef guint8 ResinMachoBindType;
typedef guint8 ResinMachoThreadedItemType;
typedef gint ResinMachoBindOrdinal;
typedef guint8 ResinMachoBindSymbolFlags;
typedef guint8 ResinMachoExportSymbolKind;
typedef guint8 ResinMachoExportSymbolFlags;

typedef guint ResinDarwinPort;
typedef gint ResinDarwinPageProtection;

typedef gboolean (* ResinFoundMachoExportFunc) (
    const ResinMachoExportDetails * details, gpointer user_data);
typedef gboolean (* ResinFoundMachoSymbolFunc) (
    const ResinMachoSymbolDetails * details, gpointer user_data);
typedef gboolean (* ResinFoundMachoSectionFunc) (
    const ResinMachoSectionDetails * details, gpointer user_data);
typedef gboolean (* ResinFoundMachoChainedFixupsFunc) (
    const ResinMachoChainedFixupsDetails * details, gpointer user_data);
typedef gboolean (* ResinFoundMachoRebaseFunc) (
    const ResinMachoRebaseDetails * details, gpointer user_data);
typedef gboolean (* ResinFoundMachoBindFunc) (
    const ResinMachoBindDetails * details, gpointer user_data);

typedef gboolean (* ResinFoundMachoTlvDescriptorFunc) (
    const ResinMachoTlvDescriptorDetails * details, gpointer user_data);

typedef gboolean (* ResinFoundMachoInitPointersFunc) (
    const ResinMachoInitPointersDetails * details, gpointer user_data);
typedef gboolean (* ResinFoundMachoInitOffsetsFunc) (
    const ResinMachoInitOffsetsDetails * details, gpointer user_data);
typedef gboolean (* ResinFoundMachoTermPointersFunc) (
    const ResinMachoTermPointersDetails * details, gpointer user_data);
typedef gboolean (* ResinFoundMachoFunctionStartsFunc) (
    const ResinMachoFunctionStartsDetails * details, gpointer user_data);

typedef struct _ResinDyldInfoCommand ResinDyldInfoCommand;
typedef struct _ResinSymtabCommand ResinSymtabCommand;
typedef struct _ResinDysymtabCommand ResinDysymtabCommand;

typedef enum {
  RESIN_MACHO_MODULE_FLAGS_NONE        = 0,
  RESIN_MACHO_MODULE_FLAGS_HEADER_ONLY = (1 << 0),
} ResinMachoModuleFlags;

typedef struct _ResinChainedFixupsHeader ResinChainedFixupsHeader;
typedef struct _ResinChainedStartsInImage ResinChainedStartsInImage;
typedef struct _ResinChainedStartsInSegment ResinChainedStartsInSegment;

typedef guint32 ResinChainedImportFormat;
typedef guint32 ResinChainedSymbolFormat;
typedef guint16 ResinChainedPtrFormat;

typedef struct _ResinChainedImport ResinChainedImport;
typedef struct _ResinChainedImportAddend ResinChainedImportAddend;
typedef struct _ResinChainedImportAddend64 ResinChainedImportAddend64;

typedef struct _ResinChainedPtr64Rebase ResinChainedPtr64Rebase;
typedef struct _ResinChainedPtr64Bind ResinChainedPtr64Bind;
typedef struct _ResinChainedPtrArm64eRebase ResinChainedPtrArm64eRebase;
typedef struct _ResinChainedPtrArm64eBind ResinChainedPtrArm64eBind;
typedef struct _ResinChainedPtrArm64eBind24 ResinChainedPtrArm64eBind24;
typedef struct _ResinChainedPtrArm64eAuthRebase ResinChainedPtrArm64eAuthRebase;
typedef struct _ResinChainedPtrArm64eAuthBind ResinChainedPtrArm64eAuthBind;
typedef struct _ResinChainedPtrArm64eAuthBind24 ResinChainedPtrArm64eAuthBind24;

struct _ResinMachoModule
{
  GObject parent;

  ResinMachoModuleFiletype filetype;
  gchar * name;
  gchar * uuid;
  gchar * source_version;

  ResinDarwinPort task;
  gboolean is_local;
  gboolean is_kernel;
  ResinCpuType cpu_type;
  ResinPtrauthSupport ptrauth_support;
  gsize pointer_size;
  ResinAddress base_address;
  gchar * source_path;
  GBytes * source_blob;
  ResinMachoModuleFlags flags;

  ResinMachoModuleImage * image;

  const ResinDyldInfoCommand * info;
  const ResinSymtabCommand * symtab;
  const ResinDysymtabCommand * dysymtab;

  ResinAddress preferred_address;

  GArray * segments;
  GArray * text_ranges;
  gsize text_size;

  const guint8 * rebases;
  const guint8 * rebases_end;
  gpointer rebases_malloc_data;

  const guint8 * binds;
  const guint8 * binds_end;
  gpointer binds_malloc_data;

  const guint8 * lazy_binds;
  const guint8 * lazy_binds_end;
  gpointer lazy_binds_malloc_data;

  const guint8 * exports;
  const guint8 * exports_end;
  gpointer exports_malloc_data;

  GArray * dependencies;
  GPtrArray * reexports;
};

enum _ResinMachoModuleFiletype
{
  RESIN_MACHO_MODULE_FILETYPE_OBJECT = 1,
  RESIN_MACHO_MODULE_FILETYPE_EXECUTE,
  RESIN_MACHO_MODULE_FILETYPE_FVMLIB,
  RESIN_MACHO_MODULE_FILETYPE_CORE,
  RESIN_MACHO_MODULE_FILETYPE_PRELOAD,
  RESIN_MACHO_MODULE_FILETYPE_DYLIB,
  RESIN_MACHO_MODULE_FILETYPE_DYLINKER,
  RESIN_MACHO_MODULE_FILETYPE_BUNDLE,
  RESIN_MACHO_MODULE_FILETYPE_DYLIB_STUB,
  RESIN_MACHO_MODULE_FILETYPE_DSYM,
  RESIN_MACHO_MODULE_FILETYPE_KEXT_BUNDLE,
  RESIN_MACHO_MODULE_FILETYPE_FILESET,
};

enum _ResinMachoCpuArchType
{
  RESIN_MACHO_CPU_ARCH_ABI64    = 0x01000000,
  RESIN_MACHO_CPU_ARCH_ABI64_32 = 0x02000000,
};

enum _ResinMachoCpuType
{
  RESIN_MACHO_CPU_X86      =  7,
  RESIN_MACHO_CPU_X86_64   =  7 | RESIN_MACHO_CPU_ARCH_ABI64,
  RESIN_MACHO_CPU_ARM      = 12,
  RESIN_MACHO_CPU_ARM64    = 12 | RESIN_MACHO_CPU_ARCH_ABI64,
  RESIN_MACHO_CPU_ARM64_32 = 12 | RESIN_MACHO_CPU_ARCH_ABI64_32,
};

enum _ResinMachoCpuSubtype
{
  RESIN_MACHO_CPU_SUBTYPE_ARM64E = 2,

  RESIN_MACHO_CPU_SUBTYPE_MASK = 0x00ffffff,
};

struct _ResinMachoModuleImage
{
  gpointer data;
  guint64 size;
  gconstpointer linkedit;

  guint64 source_offset;
  guint64 source_size;
  guint64 shared_offset;
  guint64 shared_size;
  GArray * shared_segments;

  GBytes * bytes;
  gpointer malloc_data;
};

struct _ResinMachoModuleImageSegment
{
  guint64 offset;
  guint64 size;
  ResinDarwinPageProtection protection;
};

struct _ResinMachoSectionDetails
{
  gchar segment_name[17];
  gchar section_name[17];
  ResinAddress vm_address;
  guint64 size;
  ResinDarwinPageProtection protection;
  guint32 file_offset;
  guint32 flags;
};

struct _ResinMachoChainedFixupsDetails
{
  ResinAddress vm_address;
  guint64 file_offset;
  guint32 size;
};

struct _ResinMachoRebaseDetails
{
  const ResinMachoSegment * segment;
  guint64 offset;
  ResinMachoRebaseType type;
  ResinAddress slide;
};

struct _ResinMachoBindDetails
{
  const ResinMachoSegment * segment;
  guint64 offset;
  ResinMachoBindType type;
  ResinMachoBindOrdinal library_ordinal;
  const gchar * symbol_name;
  ResinMachoBindSymbolFlags symbol_flags;
  gint64 addend;
  guint16 threaded_table_size;
};

struct _ResinMachoThreadedItem
{
  gboolean is_authenticated;
  ResinMachoThreadedItemType type;
  guint16 delta;
  guint8 key;
  gboolean has_address_diversity;
  guint16 diversity;

  guint16 bind_ordinal;

  ResinAddress rebase_address;
};

struct _ResinMachoTlvParameters
{
  guint num_descriptors;
  guint descriptors_offset;
  guint data_offset;
  gsize data_size;
  gsize bss_size;
};

struct _ResinMachoTlvDescriptorDetails
{
  guint64 file_offset;
  ResinAddress thunk;
  guint64 key;
  gsize offset;
};

struct _ResinMachoInitPointersDetails
{
  ResinAddress address;
  guint64 count;
};

struct _ResinMachoInitOffsetsDetails
{
  ResinAddress address;
  guint64 count;
};

struct _ResinMachoTermPointersDetails
{
  ResinAddress address;
  guint64 count;
};

struct _ResinMachoFunctionStartsDetails
{
  ResinAddress vm_address;
  guint64 file_offset;
  guint32 size;
};

struct _ResinMachoSegment
{
  gchar name[17];
  ResinAddress vm_address;
  guint64 vm_size;
  guint64 file_offset;
  guint64 file_size;
  ResinDarwinPageProtection protection;
};

struct _ResinMachoExportDetails
{
  const gchar * name;
  guint64 flags;

  union
  {
    struct
    {
      guint64 offset;
    };

    struct
    {
      guint64 stub;
      guint64 resolver;
    };

    struct
    {
      gint reexport_library_ordinal;
      const gchar * reexport_symbol;
    };
  };
};

struct _ResinMachoSymbolDetails
{
  const gchar * name;
  ResinAddress address;

  /* These map 1:1 to their struct nlist / nlist_64 equivalents. */
  guint8 type;
  guint8 section;
  guint16 description;
};

enum _ResinMachoRebaseType
{
  RESIN_MACHO_REBASE_POINTER = 1,
  RESIN_MACHO_REBASE_TEXT_ABSOLUTE32,
  RESIN_MACHO_REBASE_TEXT_PCREL32,
};

enum _ResinMachoBindType
{
  RESIN_MACHO_BIND_POINTER = 1,
  RESIN_MACHO_BIND_TEXT_ABSOLUTE32,
  RESIN_MACHO_BIND_TEXT_PCREL32,
  RESIN_MACHO_BIND_THREADED_TABLE,
  RESIN_MACHO_BIND_THREADED_ITEMS,
};

enum _ResinMachoThreadedItemType
{
  RESIN_MACHO_THREADED_REBASE,
  RESIN_MACHO_THREADED_BIND
};

enum _ResinMachoBindOrdinal
{
  RESIN_MACHO_BIND_SELF            =  0,
  RESIN_MACHO_BIND_MAIN_EXECUTABLE = -1,
  RESIN_MACHO_BIND_FLAT_LOOKUP     = -2,
  RESIN_MACHO_BIND_WEAK_LOOKUP     = -3,
};

enum _ResinMachoBindSymbolFlags
{
  RESIN_MACHO_BIND_WEAK_IMPORT         = 0x1,
  RESIN_MACHO_BIND_NON_WEAK_DEFINITION = 0x8,
};

enum _ResinMachoExportSymbolKind
{
  RESIN_MACHO_EXPORT_REGULAR,
  RESIN_MACHO_EXPORT_THREAD_LOCAL,
  RESIN_MACHO_EXPORT_ABSOLUTE
};

enum _ResinMachoExportSymbolFlags
{
  RESIN_MACHO_EXPORT_WEAK_DEFINITION   = 0x04,
  RESIN_MACHO_EXPORT_REEXPORT          = 0x08,
  RESIN_MACHO_EXPORT_STUB_AND_RESOLVER = 0x10,
};

#ifdef _MSC_VER
# pragma warning (push)
# pragma warning (disable: 4214)
#endif

struct _ResinChainedFixupsHeader
{
  guint32 fixups_version;
  guint32 starts_offset;
  guint32 imports_offset;
  guint32 symbols_offset;
  guint32 imports_count;
  ResinChainedImportFormat imports_format;
  ResinChainedSymbolFormat symbols_format;
};

enum _ResinChainedImportFormat
{
  RESIN_CHAINED_IMPORT          = 1,
  RESIN_CHAINED_IMPORT_ADDEND   = 2,
  RESIN_CHAINED_IMPORT_ADDEND64 = 3,
};

struct _ResinChainedImport
{
  guint32 lib_ordinal :  8,
          weak_import :  1,
          name_offset : 23;
};

struct _ResinChainedImportAddend
{
  guint32 lib_ordinal :  8,
          weak_import :  1,
          name_offset : 23;
  gint32 addend;
};

struct _ResinChainedImportAddend64
{
  guint64 lib_ordinal : 16,
          weak_import :  1,
          reserved    : 15,
          name_offset : 32;
  guint64 addend;
};

struct _ResinChainedStartsInImage
{
  guint32 seg_count;
  guint32 seg_info_offset[1];
};

struct _ResinChainedStartsInSegment
{
  guint32 size;
  guint16 page_size;
  ResinChainedPtrFormat pointer_format;
  guint64 segment_offset;
  guint32 max_valid_pointer;
  guint16 page_count;
  guint16 page_start[1];
};

enum _ResinChainedPtrStart
{
  RESIN_CHAINED_PTR_START_NONE  = 0xffff,
  RESIN_CHAINED_PTR_START_MULTI = 0x8000,
  RESIN_CHAINED_PTR_START_LAST  = 0x8000,
};

enum _ResinChainedPtrFormat
{
  RESIN_CHAINED_PTR_ARM64E              =  1,
  RESIN_CHAINED_PTR_64                  =  2,
  RESIN_CHAINED_PTR_32                  =  3,
  RESIN_CHAINED_PTR_32_CACHE            =  4,
  RESIN_CHAINED_PTR_32_FIRMWARE         =  5,
  RESIN_CHAINED_PTR_64_OFFSET           =  6,
  RESIN_CHAINED_PTR_ARM64E_OFFSET       =  7,
  RESIN_CHAINED_PTR_ARM64E_KERNEL       =  7,
  RESIN_CHAINED_PTR_64_KERNEL_CACHE     =  8,
  RESIN_CHAINED_PTR_ARM64E_USERLAND     =  9,
  RESIN_CHAINED_PTR_ARM64E_FIRMWARE     = 10,
  RESIN_CHAINED_PTR_X86_64_KERNEL_CACHE = 11,
  RESIN_CHAINED_PTR_ARM64E_USERLAND24   = 12,
};

struct _ResinChainedPtr64Rebase
{
  guint64 target   : 36,
          high8    :  8,
          reserved :  7,
          next     : 12,
          bind     :  1;
};

struct _ResinChainedPtr64Bind
{
  guint64 ordinal  : 24,
          addend   :  8,
          reserved : 19,
          next     : 12,
          bind     :  1;
};

struct _ResinChainedPtrArm64eRebase
{
  guint64 target : 43,
          high8  :  8,
          next   : 11,
          bind   :  1,
          auth   :  1;
};

struct _ResinChainedPtrArm64eBind
{
  guint64 ordinal : 16,
          zero    : 16,
          addend  : 19,
          next    : 11,
          bind    :  1,
          auth    :  1;
};

struct _ResinChainedPtrArm64eBind24
{
  guint64 ordinal : 24,
          zero    :  8,
          addend  : 19,
          next    : 11,
          bind    :  1,
          auth    :  1;
};

struct _ResinChainedPtrArm64eAuthRebase
{
  guint64 target    : 32,
          diversity : 16,
          addr_div  :  1,
          key       :  2,
          next      : 11,
          bind      :  1,
          auth      :  1;
};

struct _ResinChainedPtrArm64eAuthBind
{
  guint64 ordinal   : 16,
          zero      : 16,
          diversity : 16,
          addr_div  :  1,
          key       :  2,
          next      : 11,
          bind      :  1,
          auth      :  1;
};

struct _ResinChainedPtrArm64eAuthBind24
{
  guint64 ordinal   : 24,
          zero      :  8,
          diversity : 16,
          addr_div  :  1,
          key       :  2,
          next      : 11,
          bind      :  1,
          auth      :  1;
};

#ifdef _MSC_VER
# pragma warning (pop)
#endif

RESIN_API ResinMachoModule * resin_macho_module_new_from_file (const gchar * path,
    ResinCpuType cpu_type, ResinPtrauthSupport ptrauth_support,
    ResinMachoModuleFlags flags, GError ** error);
RESIN_API ResinMachoModule * resin_macho_module_new_from_blob (GBytes * blob,
    ResinCpuType cpu_type, ResinPtrauthSupport ptrauth_support,
    ResinMachoModuleFlags flags, GError ** error);
RESIN_API ResinMachoModule * resin_macho_module_new_from_memory (const gchar * name,
    ResinDarwinPort task, ResinAddress base_address, ResinMachoModuleFlags flags,
    GError ** error);

RESIN_API gboolean resin_macho_module_load (ResinMachoModule * self,
    GError ** error);

RESIN_API gboolean resin_macho_module_resolve_export (ResinMachoModule * self,
    const gchar * symbol, ResinMachoExportDetails * details);
RESIN_API ResinAddress resin_macho_module_resolve_symbol_address (
    ResinMachoModule * self, const gchar * symbol);
RESIN_API gboolean resin_macho_module_get_lacks_exports_for_reexports (
    ResinMachoModule * self);
RESIN_API void resin_macho_module_enumerate_imports (ResinMachoModule * self,
    ResinFoundImportFunc func, ResinResolveExportFunc resolver, gpointer user_data);
RESIN_API void resin_macho_module_enumerate_exports (ResinMachoModule * self,
    ResinFoundMachoExportFunc func, gpointer user_data);
RESIN_API void resin_macho_module_enumerate_exports_with_prefix (
    ResinMachoModule * self, const gchar * prefix,
    ResinFoundMachoExportFunc func, gpointer user_data);
RESIN_API void resin_macho_module_enumerate_symbols (ResinMachoModule * self,
    ResinFoundMachoSymbolFunc func, gpointer user_data);
RESIN_API ResinAddress resin_macho_module_get_slide (ResinMachoModule * self);
RESIN_API const ResinMachoSegment * resin_macho_module_get_nth_segment (
    ResinMachoModule * self, gsize index);
RESIN_API void resin_macho_module_enumerate_sections (ResinMachoModule * self,
    ResinFoundMachoSectionFunc func, gpointer user_data);
RESIN_API gboolean resin_macho_module_is_address_in_text_section (
    ResinMachoModule * self, ResinAddress address);
RESIN_API void resin_macho_module_enumerate_chained_fixups (ResinMachoModule * self,
    ResinFoundMachoChainedFixupsFunc func, gpointer user_data);
RESIN_API void resin_macho_module_enumerate_rebases (ResinMachoModule * self,
    ResinFoundMachoRebaseFunc func, gpointer user_data);
RESIN_API void resin_macho_module_enumerate_binds (ResinMachoModule * self,
    ResinFoundMachoBindFunc func, gpointer user_data);
RESIN_API void resin_macho_module_enumerate_lazy_binds (ResinMachoModule * self,
    ResinFoundMachoBindFunc func, gpointer user_data);
RESIN_API void resin_macho_module_query_tlv_parameters (ResinMachoModule * self,
    ResinMachoTlvParameters * params);
RESIN_API void resin_macho_module_enumerate_tlv_descriptors (
    ResinMachoModule * self, ResinFoundMachoTlvDescriptorFunc func,
    gpointer user_data);
RESIN_API void resin_macho_module_enumerate_init_pointers (ResinMachoModule * self,
    ResinFoundMachoInitPointersFunc func, gpointer user_data);
RESIN_API void resin_macho_module_enumerate_init_offsets (ResinMachoModule * self,
    ResinFoundMachoInitOffsetsFunc func, gpointer user_data);
RESIN_API void resin_macho_module_enumerate_term_pointers (ResinMachoModule * self,
    ResinFoundMachoTermPointersFunc func, gpointer user_data);
RESIN_API void resin_macho_module_enumerate_dependencies (ResinMachoModule * self,
    ResinFoundDependencyFunc func, gpointer user_data);
RESIN_API void resin_macho_module_enumerate_function_starts (
    ResinMachoModule * self, ResinFoundMachoFunctionStartsFunc func,
    gpointer user_data);
RESIN_API const gchar * resin_macho_module_get_dependency_by_ordinal (
    ResinMachoModule * self, gint ordinal);
RESIN_API gboolean resin_macho_module_ensure_image_loaded (ResinMachoModule * self,
    GError ** error);

RESIN_API void resin_macho_threaded_item_parse (guint64 value,
    ResinMachoThreadedItem * result);

RESIN_API GType resin_macho_module_image_get_type (void) G_GNUC_CONST;
RESIN_API ResinMachoModuleImage * resin_macho_module_image_new (void);
RESIN_API ResinMachoModuleImage * resin_macho_module_image_dup (
    const ResinMachoModuleImage * other);
RESIN_API void resin_macho_module_image_free (ResinMachoModuleImage * image);

G_END_DECLS

#endif
