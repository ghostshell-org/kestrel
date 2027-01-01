/*
 * Copyright (C) 2026 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 * Copyright (C) 2026 lianping <503407184@qq.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#include "resinpemodule.h"

#include "resincloak.h"

#define RESIN_PE_DOS_MAGIC 0x5a4d
#define RESIN_PE_NT_SIGNATURE 0x00004550
#define RESIN_PE_OPTIONAL_MAGIC_PE32 0x010b
#define RESIN_PE_OPTIONAL_MAGIC_PE32_PLUS 0x020b
#define RESIN_PE_ORDINAL_FLAG_32 0x80000000UL
#define RESIN_PE_ORDINAL_FLAG_64 G_GUINT64_CONSTANT (0x8000000000000000)

#define RESIN_PE_SCN_MEM_EXECUTE 0x20000000
#define RESIN_PE_SCN_MEM_READ 0x40000000
#define RESIN_PE_SCN_MEM_WRITE 0x80000000

#define RESIN_PE_LOAD_CONFIG_SECURITY_COOKIE_OFFSET_32 0x3c
#define RESIN_PE_LOAD_CONFIG_SECURITY_COOKIE_OFFSET_64 0x58
#define RESIN_PE_LOAD_CONFIG_CHPE_METADATA_OFFSET_32 0x7c
#define RESIN_PE_LOAD_CONFIG_CHPE_METADATA_OFFSET_64 0xc8

#define RESIN_PE_UNWIND_DATA_INDIRECT 0x1
#define RESIN_PE_UNWIND_FLAG_CHAININFO 0x4

#define RESIN_PE_ARM_UNWIND_TYPE_MASK 0x3
#define RESIN_PE_ARM_UNWIND_TYPE_XDATA 0
#define RESIN_PE_ARM_UNWIND_TYPE_PACKED_FRAGMENT 2
#define RESIN_PE_ARM64_UNWIND_TYPE_LINK 3
#define RESIN_PE_ARM_XDATA_FRAGMENT (1U << 22)
#define RESIN_PE_ARM64_XDATA_SINGLE_EPILOG (1U << 21)
#define RESIN_PE_ARM64_UNWIND_CODE_END_C 0xe5

#define RESIN_PE_RESOURCE_TYPE_VERSION 16
#define RESIN_PE_RESOURCE_SUBDIRECTORY_FLAG 0x80000000U
#define RESIN_PE_FIXED_FILE_INFO_SIGNATURE 0xfeef04bd

typedef struct _ResinPeDosHeader ResinPeDosHeader;
typedef struct _ResinPeFileHeader ResinPeFileHeader;
typedef struct _ResinPeOptionalHeader32 ResinPeOptionalHeader32;
typedef struct _ResinPeOptionalHeader64 ResinPeOptionalHeader64;
typedef struct _ResinPeSectionHeader ResinPeSectionHeader;
typedef struct _ResinPeBaseRelocationBlock ResinPeBaseRelocationBlock;
typedef struct _ResinPeImportDescriptor ResinPeImportDescriptor;
typedef struct _ResinPeDelayDescriptor ResinPeDelayDescriptor;
typedef struct _ResinPeExportDirectory ResinPeExportDirectory;
typedef struct _ResinPeTlsDirectory32 ResinPeTlsDirectory32;
typedef struct _ResinPeTlsDirectory64 ResinPeTlsDirectory64;
typedef struct _ResinPeResourceDirectory ResinPeResourceDirectory;
typedef struct _ResinPeResourceDirectoryEntry ResinPeResourceDirectoryEntry;
typedef struct _ResinPeResourceDataEntry ResinPeResourceDataEntry;
typedef struct _ResinPeVersionInfo ResinPeVersionInfo;
typedef struct _ResinPeFixedFileInfo ResinPeFixedFileInfo;

typedef struct _ResinPeFindExportContext ResinPeFindExportContext;
typedef struct _ResinPeResources ResinPeResources;

struct _ResinPeDosHeader
{
  guint16 e_magic;
  guint16 e_cblp;
  guint16 e_cp;
  guint16 e_crlc;
  guint16 e_cparhdr;
  guint16 e_minalloc;
  guint16 e_maxalloc;
  guint16 e_ss;
  guint16 e_sp;
  guint16 e_csum;
  guint16 e_ip;
  guint16 e_cs;
  guint16 e_lfarlc;
  guint16 e_ovno;
  guint16 e_res[4];
  guint16 e_oemid;
  guint16 e_oeminfo;
  guint16 e_res2[10];
  guint32 e_lfanew;
};

struct _ResinPeFileHeader
{
  guint16 machine;
  guint16 number_of_sections;
  guint32 time_date_stamp;
  guint32 pointer_to_symbol_table;
  guint32 number_of_symbols;
  guint16 size_of_optional_header;
  guint16 characteristics;
};

struct _ResinPeOptionalHeader32
{
  guint16 magic;
  guint8 major_linker_version;
  guint8 minor_linker_version;
  guint32 size_of_code;
  guint32 size_of_initialized_data;
  guint32 size_of_uninitialized_data;
  guint32 address_of_entry_point;
  guint32 base_of_code;
  guint32 base_of_data;
  guint32 image_base;
  guint32 section_alignment;
  guint32 file_alignment;
  guint16 major_operating_system_version;
  guint16 minor_operating_system_version;
  guint16 major_image_version;
  guint16 minor_image_version;
  guint16 major_subsystem_version;
  guint16 minor_subsystem_version;
  guint32 win32_version_value;
  guint32 size_of_image;
  guint32 size_of_headers;
  guint32 checksum;
  guint16 subsystem;
  guint16 dll_characteristics;
  guint32 size_of_stack_reserve;
  guint32 size_of_stack_commit;
  guint32 size_of_heap_reserve;
  guint32 size_of_heap_commit;
  guint32 loader_flags;
  guint32 number_of_rva_and_sizes;
  ResinPeDataDirectory data_directory[16];
};

struct _ResinPeOptionalHeader64
{
  guint16 magic;
  guint8 major_linker_version;
  guint8 minor_linker_version;
  guint32 size_of_code;
  guint32 size_of_initialized_data;
  guint32 size_of_uninitialized_data;
  guint32 address_of_entry_point;
  guint32 base_of_code;
  guint64 image_base;
  guint32 section_alignment;
  guint32 file_alignment;
  guint16 major_operating_system_version;
  guint16 minor_operating_system_version;
  guint16 major_image_version;
  guint16 minor_image_version;
  guint16 major_subsystem_version;
  guint16 minor_subsystem_version;
  guint32 win32_version_value;
  guint32 size_of_image;
  guint32 size_of_headers;
  guint32 checksum;
  guint16 subsystem;
  guint16 dll_characteristics;
  guint64 size_of_stack_reserve;
  guint64 size_of_stack_commit;
  guint64 size_of_heap_reserve;
  guint64 size_of_heap_commit;
  guint32 loader_flags;
  guint32 number_of_rva_and_sizes;
  ResinPeDataDirectory data_directory[16];
};

struct _ResinPeSectionHeader
{
  gchar name[8];
  guint32 virtual_size;
  guint32 virtual_address;
  guint32 size_of_raw_data;
  guint32 pointer_to_raw_data;
  guint32 pointer_to_relocations;
  guint32 pointer_to_linenumbers;
  guint16 number_of_relocations;
  guint16 number_of_linenumbers;
  guint32 characteristics;
};

struct _ResinPeBaseRelocationBlock
{
  guint32 virtual_address;
  guint32 size_of_block;
};

struct _ResinPeImportDescriptor
{
  guint32 original_first_thunk;
  guint32 time_date_stamp;
  guint32 forwarder_chain;
  guint32 name;
  guint32 first_thunk;
};

struct _ResinPeDelayDescriptor
{
  guint32 attributes;
  guint32 name;
  guint32 module_handle;
  guint32 import_address_table;
  guint32 import_name_table;
  guint32 bound_import_address_table;
  guint32 unload_information_table;
  guint32 time_date_stamp;
};

struct _ResinPeExportDirectory
{
  guint32 characteristics;
  guint32 time_date_stamp;
  guint16 major_version;
  guint16 minor_version;
  guint32 name;
  guint32 base;
  guint32 number_of_functions;
  guint32 number_of_names;
  guint32 address_of_functions;
  guint32 address_of_names;
  guint32 address_of_name_ordinals;
};

struct _ResinPeTlsDirectory32
{
  guint32 start_address_of_raw_data;
  guint32 end_address_of_raw_data;
  guint32 address_of_index;
  guint32 address_of_callbacks;
  guint32 size_of_zero_fill;
  guint32 characteristics;
};

struct _ResinPeTlsDirectory64
{
  guint64 start_address_of_raw_data;
  guint64 end_address_of_raw_data;
  guint64 address_of_index;
  guint64 address_of_callbacks;
  guint32 size_of_zero_fill;
  guint32 characteristics;
};

struct _ResinPeResourceDirectory
{
  guint32 characteristics;
  guint32 time_date_stamp;
  guint16 major_version;
  guint16 minor_version;
  guint16 number_of_named_entries;
  guint16 number_of_id_entries;
};

struct _ResinPeResourceDirectoryEntry
{
  guint32 name;
  guint32 offset_to_data;
};

struct _ResinPeResourceDataEntry
{
  guint32 offset_to_data;
  guint32 size;
  guint32 code_page;
  guint32 reserved;
};

struct _ResinPeFixedFileInfo
{
  guint32 signature;
  guint32 struc_version;
  guint32 file_version_ms;
  guint32 file_version_ls;
  guint32 product_version_ms;
  guint32 product_version_ls;
  guint32 file_flags_mask;
  guint32 file_flags;
  guint32 file_os;
  guint32 file_type;
  guint32 file_subtype;
  guint32 file_date_ms;
  guint32 file_date_ls;
};

struct _ResinPeVersionInfo
{
  guint16 length;
  guint16 value_length;
  guint16 type;
  gunichar2 key[16];
  guint16 padding;
  ResinPeFixedFileInfo value;
};

struct _ResinPeModule
{
  GObject parent;

  GBytes * blob;
  const guint8 * data;
  gsize size;
  ResinAddress online_base;
  ResinPeSourceMode source_mode;
  ResinMemoryRange file_mapped_range;

  ResinPeMachine machine;
  guint pointer_size;
  guint64 image_base;
  gsize size_of_image;
  gsize size_of_headers;
  guint32 entrypoint;
  const ResinPeSectionHeader * sections;
  guint16 num_sections;
  ResinPeDataDirectory data_directory[16];

  gsize version_initialized;
  gchar * version;
};

struct _ResinPeFindExportContext
{
  const gchar * name;
  ResinPeExportDetails * details;
  gboolean found;
};

struct _ResinPeResources
{
  const guint8 * data;
  gsize size;
};

static void resin_pe_module_finalize (GObject * object);
static ResinPeModule * resin_pe_module_new (GBytes * blob, ResinAddress online_base,
    ResinPeSourceMode mode, GError ** error);
static gboolean resin_pe_module_load (ResinPeModule * self, GError ** error);
static gconstpointer resin_pe_module_get_header_data (ResinPeModule * self,
    gsize offset, gsize size);
static gboolean resin_emit_import (ResinPeModule * self, const gchar * module_name,
    guint64 value, ResinPeImportLoadMode load_mode, guint32 slot_rva,
    ResinFoundPeImportFunc func, gpointer user_data);
static gboolean resin_store_export (const ResinPeExportDetails * details,
    gpointer user_data);
static guint32 resin_pe_module_read_load_config_rva (ResinPeModule * self,
    guint offset_32, guint offset_64);
static gboolean resin_pe_module_read_tls_directory (ResinPeModule * self,
    ResinPeTlsDirectory64 * tls);
static guint resin_pe_module_get_function_entry_size (ResinPeModule * self);
static gboolean resin_pe_module_is_function_fragment (ResinPeModule * self,
    const guint32 * entry);
static gboolean resin_pe_module_is_amd64_function_fragment (ResinPeModule * self,
    const guint32 * entry);
static gboolean resin_pe_module_is_arm64_function_fragment (ResinPeModule * self,
    const guint32 * entry);
static gboolean resin_pe_module_is_arm_function_fragment (ResinPeModule * self,
    const guint32 * entry);
static gchar * resin_pe_module_read_version (ResinPeModule * self);
static const ResinPeVersionInfo * resin_pe_module_find_version_info (
    ResinPeModule * self);
static gconstpointer resin_pe_module_get_data_range_at_rva (ResinPeModule * self,
    guint32 rva, gsize size);
static gconstpointer resin_pe_module_get_array_at_rva (ResinPeModule * self,
    guint32 rva, gsize count, gsize element_size);
static const gchar * resin_pe_module_get_string_at_rva (ResinPeModule * self,
    guint32 rva);
static gconstpointer resin_pe_module_resolve_rva (ResinPeModule * self,
    guint32 rva, gsize * available);

static ResinPageProtection resin_protection_from_characteristics (
    guint32 characteristics);
static const ResinPeResourceDirectoryEntry * resin_pe_resources_find_entry (
    const ResinPeResources * self, guint32 directory_offset, guint32 id);
static const ResinPeResourceDirectoryEntry * resin_pe_resources_get_first_child (
    const ResinPeResources * self, const ResinPeResourceDirectoryEntry * entry);
static const ResinPeResourceDataEntry * resin_pe_resources_get_data_entry (
    const ResinPeResources * self, const ResinPeResourceDirectoryEntry * entry);
static const ResinPeResourceDirectory * resin_pe_resources_get_directory (
    const ResinPeResources * self, guint32 offset);
static gconstpointer resin_pe_resources_get_data (const ResinPeResources * self,
    guint32 offset, gsize size);
static guint resin_resource_directory_count_entries (
    const ResinPeResourceDirectory * directory);
static gboolean resin_span_contains (gsize span_size, gsize offset, gsize size);

G_DEFINE_TYPE (ResinPeModule, resin_pe_module, G_TYPE_OBJECT)

static void
resin_pe_module_class_init (ResinPeModuleClass * klass)
{
  GObjectClass * object_class = G_OBJECT_CLASS (klass);

  object_class->finalize = resin_pe_module_finalize;
}

static void
resin_pe_module_init (ResinPeModule * self)
{
}

static void
resin_pe_module_finalize (GObject * object)
{
  ResinPeModule * self = RESIN_PE_MODULE (object);

  g_free (self->version);
  g_clear_pointer (&self->blob, g_bytes_unref);

  if (self->file_mapped_range.size != 0)
    resin_cloak_remove_range (&self->file_mapped_range);

  G_OBJECT_CLASS (resin_pe_module_parent_class)->finalize (object);
}

ResinPeModule *
resin_pe_module_new_from_file (const gchar * path,
                             GError ** error)
{
  ResinPeModule * module;
  GMappedFile * file;
  GBytes * blob;
  gsize size;
  ResinMemoryRange range;

  file = g_mapped_file_new (path, FALSE, error);
  if (file == NULL)
    return NULL;

  blob = g_mapped_file_get_bytes (file);
  g_mapped_file_unref (file);

  range.base_address = RESIN_ADDRESS (g_bytes_get_data (blob, &size));
  range.size = RESIN_ALIGN_SIZE (size, resin_query_page_size ());
  resin_cloak_add_range (&range);

  module = resin_pe_module_new (blob, 0, RESIN_PE_SOURCE_MODE_OFFLINE, error);
  if (module == NULL)
  {
    resin_cloak_remove_range (&range);
    return NULL;
  }

  module->file_mapped_range = range;

  return module;
}

ResinPeModule *
resin_pe_module_new_from_blob (GBytes * blob,
                             GError ** error)
{
  return resin_pe_module_new (g_bytes_ref (blob), 0, RESIN_PE_SOURCE_MODE_OFFLINE,
      error);
}

ResinPeModule *
resin_pe_module_new_from_memory (ResinAddress base_address,
                               GError ** error)
{
  return resin_pe_module_new (NULL, base_address, RESIN_PE_SOURCE_MODE_ONLINE,
      error);
}

static ResinPeModule *
resin_pe_module_new (GBytes * blob,
                   ResinAddress online_base,
                   ResinPeSourceMode mode,
                   GError ** error)
{
  ResinPeModule * module;

  module = g_object_new (RESIN_TYPE_PE_MODULE, NULL);
  module->blob = blob;
  module->online_base = online_base;
  module->source_mode = mode;

  if (blob != NULL)
    module->data = g_bytes_get_data (blob, &module->size);
  else
    module->data = GSIZE_TO_POINTER (online_base);

  if (!resin_pe_module_load (module, error))
  {
    g_object_unref (module);
    return NULL;
  }

  return module;
}

static gboolean
resin_pe_module_load (ResinPeModule * self,
                    GError ** error)
{
  const ResinPeDosHeader * dos;
  gsize nt_offset, optional_header_offset, directories_offset;
  const guint32 * signature;
  const ResinPeFileHeader * file_header;
  guint16 optional_header_size;
  const guint8 * optional_header;
  guint16 magic;
  guint num_directories, i;
  const ResinPeDataDirectory * directories;

  dos = resin_pe_module_get_header_data (self, 0, sizeof (ResinPeDosHeader));
  if (dos == NULL || GUINT16_FROM_LE (dos->e_magic) != RESIN_PE_DOS_MAGIC)
    goto invalid_data;

  nt_offset = GUINT32_FROM_LE (dos->e_lfanew);
  signature = resin_pe_module_get_header_data (self, nt_offset,
      sizeof (guint32) + sizeof (ResinPeFileHeader));
  if (signature == NULL || GUINT32_FROM_LE (*signature) != RESIN_PE_NT_SIGNATURE)
    goto invalid_data;

  file_header = (const ResinPeFileHeader *) (signature + 1);
  optional_header_offset =
      nt_offset + sizeof (guint32) + sizeof (ResinPeFileHeader);
  optional_header_size =
      GUINT16_FROM_LE (file_header->size_of_optional_header);
  optional_header = resin_pe_module_get_header_data (self,
      optional_header_offset, optional_header_size);
  if (optional_header == NULL || optional_header_size < sizeof (guint16))
    goto invalid_data;
  magic = GUINT16_FROM_LE (*((const guint16 *) optional_header));

  self->machine = GUINT16_FROM_LE (file_header->machine);
  self->num_sections = GUINT16_FROM_LE (file_header->number_of_sections);
  self->sections = resin_pe_module_get_header_data (self,
      optional_header_offset + optional_header_size,
      self->num_sections * sizeof (ResinPeSectionHeader));
  if (self->sections == NULL)
    goto invalid_data;

  if (magic == RESIN_PE_OPTIONAL_MAGIC_PE32_PLUS)
  {
    const ResinPeOptionalHeader64 * oh =
        (const ResinPeOptionalHeader64 *) optional_header;

    directories_offset =
        G_STRUCT_OFFSET (ResinPeOptionalHeader64, data_directory);
    if (optional_header_size < directories_offset)
      goto invalid_data;

    self->pointer_size = 8;
    self->image_base = GUINT64_FROM_LE (oh->image_base);
    self->size_of_image = GUINT32_FROM_LE (oh->size_of_image);
    self->size_of_headers = GUINT32_FROM_LE (oh->size_of_headers);
    self->entrypoint = GUINT32_FROM_LE (oh->address_of_entry_point);
    num_directories = GUINT32_FROM_LE (oh->number_of_rva_and_sizes);
    directories = oh->data_directory;
  }
  else if (magic == RESIN_PE_OPTIONAL_MAGIC_PE32)
  {
    const ResinPeOptionalHeader32 * oh =
        (const ResinPeOptionalHeader32 *) optional_header;

    directories_offset =
        G_STRUCT_OFFSET (ResinPeOptionalHeader32, data_directory);
    if (optional_header_size < directories_offset)
      goto invalid_data;

    self->pointer_size = 4;
    self->image_base = GUINT32_FROM_LE (oh->image_base);
    self->size_of_image = GUINT32_FROM_LE (oh->size_of_image);
    self->size_of_headers = GUINT32_FROM_LE (oh->size_of_headers);
    self->entrypoint = GUINT32_FROM_LE (oh->address_of_entry_point);
    num_directories = GUINT32_FROM_LE (oh->number_of_rva_and_sizes);
    directories = oh->data_directory;
  }
  else
  {
    goto invalid_data;
  }

  if (resin_pe_module_get_header_data (self, 0, self->size_of_headers) == NULL)
    goto invalid_data;

  num_directories = MIN (num_directories,
      (optional_header_size - directories_offset) /
          sizeof (ResinPeDataDirectory));
  num_directories = MIN (num_directories, G_N_ELEMENTS (self->data_directory));
  for (i = 0; i != num_directories; i++)
  {
    self->data_directory[i].rva = GUINT32_FROM_LE (directories[i].rva);
    self->data_directory[i].size = GUINT32_FROM_LE (directories[i].size);
  }

  return TRUE;

invalid_data:
  {
    g_set_error (error, RESIN_ERROR, RESIN_ERROR_INVALID_DATA,
        "Not a valid PE image");
    return FALSE;
  }
}

static gconstpointer
resin_pe_module_get_header_data (ResinPeModule * self,
                               gsize offset,
                               gsize size)
{
  if (self->source_mode == RESIN_PE_SOURCE_MODE_OFFLINE &&
      !resin_span_contains (self->size, offset, size))
  {
    return NULL;
  }

  return self->data + offset;
}

guint
resin_pe_module_get_pointer_size (ResinPeModule * self)
{
  return self->pointer_size;
}

ResinPeMachine
resin_pe_module_get_machine (ResinPeModule * self)
{
  return self->machine;
}

guint64
resin_pe_module_get_image_base (ResinPeModule * self)
{
  return self->image_base;
}

gsize
resin_pe_module_get_size_of_image (ResinPeModule * self)
{
  return self->size_of_image;
}

gsize
resin_pe_module_get_size_of_headers (ResinPeModule * self)
{
  return self->size_of_headers;
}

guint32
resin_pe_module_get_entrypoint (ResinPeModule * self)
{
  return self->entrypoint;
}

GBytes *
resin_pe_module_get_source_blob (ResinPeModule * self)
{
  return self->blob;
}

ResinPeSourceMode
resin_pe_module_get_source_mode (ResinPeModule * self)
{
  return self->source_mode;
}

const ResinPeDataDirectory *
resin_pe_module_get_directory (ResinPeModule * self,
                             ResinPeDirectoryIndex index)
{
  return &self->data_directory[index];
}

gconstpointer
resin_pe_module_get_data_at_rva (ResinPeModule * self,
                               guint32 rva,
                               gsize * size)
{
  gconstpointer data;
  gsize available;

  data = resin_pe_module_resolve_rva (self, rva, &available);

  if (size != NULL)
    *size = available;

  return data;
}

void
resin_pe_module_enumerate_sections (ResinPeModule * self,
                                  ResinFoundPeSectionFunc func,
                                  gpointer user_data)
{
  guint16 i;

  for (i = 0; i != self->num_sections; i++)
  {
    const ResinPeSectionHeader * s = &self->sections[i];
    gchar name[9];
    ResinPeSectionDetails details;

    memcpy (name, s->name, 8);
    name[8] = '\0';

    details.name = name;
    details.virtual_address = GUINT32_FROM_LE (s->virtual_address);
    details.virtual_size = GUINT32_FROM_LE (s->virtual_size);
    details.raw_data_offset = GUINT32_FROM_LE (s->pointer_to_raw_data);
    details.raw_data_size = GUINT32_FROM_LE (s->size_of_raw_data);
    details.characteristics = GUINT32_FROM_LE (s->characteristics);
    details.protection =
        resin_protection_from_characteristics (details.characteristics);

    if (!func (&details, user_data))
      return;
  }
}

void
resin_pe_module_enumerate_relocations (ResinPeModule * self,
                                     ResinFoundPeRelocationFunc func,
                                     gpointer user_data)
{
  const ResinPeDataDirectory * dir =
      &self->data_directory[RESIN_PE_DIRECTORY_BASERELOC];
  const guint8 * cursor;
  const guint8 * end;

  if (dir->size == 0)
    return;

  cursor = resin_pe_module_get_data_range_at_rva (self, dir->rva, dir->size);
  if (cursor == NULL)
    return;
  end = cursor + dir->size;

  while ((gsize) (end - cursor) >= sizeof (ResinPeBaseRelocationBlock))
  {
    const ResinPeBaseRelocationBlock * block =
        (const ResinPeBaseRelocationBlock *) cursor;
    guint32 block_size = GUINT32_FROM_LE (block->size_of_block);
    guint32 virtual_address = GUINT32_FROM_LE (block->virtual_address);
    guint count, i;
    const guint16 * entries = (const guint16 *) (block + 1);

    if (block_size < sizeof (ResinPeBaseRelocationBlock) ||
        block_size > (gsize) (end - cursor))
      return;

    count = (block_size - sizeof (ResinPeBaseRelocationBlock)) /
        sizeof (guint16);

    for (i = 0; i != count; i++)
    {
      guint16 entry = GUINT16_FROM_LE (entries[i]);
      ResinPeRelocationDetails details;

      details.rva = virtual_address + (entry & 0xfff);
      details.type = entry >> 12;

      if (!func (&details, user_data))
        return;
    }

    cursor += block_size;
  }
}

void
resin_pe_module_enumerate_imports (ResinPeModule * self,
                                 ResinFoundPeImportFunc func,
                                 gpointer user_data)
{
  const ResinPeDataDirectory * imports =
      &self->data_directory[RESIN_PE_DIRECTORY_IMPORT];
  guint pointer_size = self->pointer_size;
  const ResinPeDataDirectory * delay =
      &self->data_directory[RESIN_PE_DIRECTORY_DELAY_IMPORT];

  if (imports->size != 0)
  {
    gsize available, num_descs, i;
    const ResinPeImportDescriptor * descs =
        resin_pe_module_resolve_rva (self, imports->rva, &available);

    num_descs = available / sizeof (ResinPeImportDescriptor);
    for (i = 0; i != num_descs && GUINT32_FROM_LE (descs[i].name) != 0; i++)
    {
      const ResinPeImportDescriptor * desc = &descs[i];
      guint32 lookup_rva =
          (GUINT32_FROM_LE (desc->original_first_thunk) != 0)
          ? GUINT32_FROM_LE (desc->original_first_thunk)
          : GUINT32_FROM_LE (desc->first_thunk);
      gsize lookup_size, num_slots, j;
      const guint8 * lookup =
          resin_pe_module_resolve_rva (self, lookup_rva, &lookup_size);
      const gchar * module_name =
          resin_pe_module_get_string_at_rva (self, GUINT32_FROM_LE (desc->name));

      if (GUINT32_FROM_LE (desc->original_first_thunk) == 0 &&
          self->source_mode == RESIN_PE_SOURCE_MODE_ONLINE)
        continue;

      if (module_name == NULL)
        continue;

      num_slots = lookup_size / pointer_size;
      for (j = 0; j != num_slots; j++)
      {
        guint64 value;

        value = (pointer_size == 8)
            ? GUINT64_FROM_LE (((const guint64 *) lookup)[j])
            : GUINT32_FROM_LE (((const guint32 *) lookup)[j]);
        if (value == 0)
          break;

        if (!resin_emit_import (self, module_name, value,
            RESIN_PE_IMPORT_LOAD_MODE_REGULAR,
            GUINT32_FROM_LE (desc->first_thunk) + (j * pointer_size), func,
            user_data))
          return;
      }
    }
  }

  if (delay->size != 0)
  {
    gsize available, num_descs, i;
    const ResinPeDelayDescriptor * descs =
        resin_pe_module_resolve_rva (self, delay->rva, &available);

    num_descs = available / sizeof (ResinPeDelayDescriptor);
    for (i = 0; i != num_descs && GUINT32_FROM_LE (descs[i].name) != 0; i++)
    {
      const ResinPeDelayDescriptor * desc = &descs[i];
      gsize lookup_size, num_slots, j;
      const guint8 * lookup = resin_pe_module_resolve_rva (self,
          GUINT32_FROM_LE (desc->import_name_table), &lookup_size);
      const gchar * module_name =
          resin_pe_module_get_string_at_rva (self, GUINT32_FROM_LE (desc->name));

      if (module_name == NULL)
        continue;

      num_slots = lookup_size / pointer_size;
      for (j = 0; j != num_slots; j++)
      {
        guint64 value;

        value = (pointer_size == 8)
            ? GUINT64_FROM_LE (((const guint64 *) lookup)[j])
            : GUINT32_FROM_LE (((const guint32 *) lookup)[j]);
        if (value == 0)
          break;

        if (!resin_emit_import (self, module_name, value,
            RESIN_PE_IMPORT_LOAD_MODE_DELAYED,
            GUINT32_FROM_LE (desc->import_address_table) +
            (j * pointer_size), func, user_data))
          return;
      }
    }
  }
}

static gboolean
resin_emit_import (ResinPeModule * self,
                 const gchar * module_name,
                 guint64 value,
                 ResinPeImportLoadMode load_mode,
                 guint32 slot_rva,
                 ResinFoundPeImportFunc func,
                 gpointer user_data)
{
  ResinPeImportDetails details;
  guint64 ordinal_flag = (self->pointer_size == 8)
      ? RESIN_PE_ORDINAL_FLAG_64
      : RESIN_PE_ORDINAL_FLAG_32;

  details.type = ((value & ordinal_flag) == 0)
      ? RESIN_PE_IMPORT_BY_NAME
      : RESIN_PE_IMPORT_BY_ORDINAL;
  details.load_mode = load_mode;
  details.module_name = module_name;
  details.slot_rva = slot_rva;

  if (details.type == RESIN_PE_IMPORT_BY_NAME)
  {
    details.name = resin_pe_module_get_string_at_rva (self,
        (guint32) value + 2);
    if (details.name == NULL)
      return TRUE;
  }
  else
  {
    details.ordinal = value & 0xffff;
  }

  return func (&details, user_data);
}

gboolean
resin_pe_module_find_export_by_name (ResinPeModule * self,
                                   const gchar * name,
                                   ResinPeExportDetails * details)
{
  ResinPeFindExportContext ctx;

  ctx.name = name;
  ctx.details = details;
  ctx.found = FALSE;

  resin_pe_module_enumerate_exports (self, resin_store_export, &ctx);

  return ctx.found;
}

static gboolean
resin_store_export (const ResinPeExportDetails * details,
                  gpointer user_data)
{
  ResinPeFindExportContext * ctx = user_data;

  if (details->name == NULL || strcmp (details->name, ctx->name) != 0)
    return TRUE;

  *ctx->details = *details;
  ctx->found = TRUE;

  return FALSE;
}

void
resin_pe_module_enumerate_exports (ResinPeModule * self,
                                 ResinFoundPeExportFunc func,
                                 gpointer user_data)
{
  const ResinPeDataDirectory * dir =
      &self->data_directory[RESIN_PE_DIRECTORY_EXPORT];
  const ResinPeExportDirectory * exp;
  guint32 number_of_functions;
  const guint32 * functions;
  guint32 number_of_names;
  const guint32 * names;
  const guint16 * ordinals;
  const gchar ** name_by_index;
  guint32 i;

  if (dir->size == 0)
    return;

  exp = resin_pe_module_get_data_range_at_rva (self, dir->rva,
      sizeof (ResinPeExportDirectory));
  if (exp == NULL)
    return;

  number_of_functions = GUINT32_FROM_LE (exp->number_of_functions);
  functions = resin_pe_module_get_array_at_rva (self,
      GUINT32_FROM_LE (exp->address_of_functions), number_of_functions,
      sizeof (guint32));
  if (functions == NULL)
    return;

  number_of_names = GUINT32_FROM_LE (exp->number_of_names);
  names = resin_pe_module_get_array_at_rva (self,
      GUINT32_FROM_LE (exp->address_of_names), number_of_names,
      sizeof (guint32));
  ordinals = resin_pe_module_get_array_at_rva (self,
      GUINT32_FROM_LE (exp->address_of_name_ordinals), number_of_names,
      sizeof (guint16));
  if (names == NULL || ordinals == NULL)
    number_of_names = 0;

  name_by_index = g_new0 (const gchar *, number_of_functions);
  for (i = 0; i != number_of_names; i++)
  {
    guint16 index = GUINT16_FROM_LE (ordinals[i]);

    if (index < number_of_functions)
    {
      name_by_index[index] =
          resin_pe_module_get_string_at_rva (self, GUINT32_FROM_LE (names[i]));
    }
  }

  for (i = 0; i != number_of_functions; i++)
  {
    guint32 func_rva = GUINT32_FROM_LE (functions[i]);
    ResinPeExportDetails details;

    if (func_rva == 0)
      continue;

    details.type = (func_rva >= dir->rva && func_rva < dir->rva + dir->size)
        ? RESIN_PE_EXPORT_FORWARDED
        : RESIN_PE_EXPORT_REGULAR;
    details.ordinal = GUINT32_FROM_LE (exp->base) + i;
    details.name = name_by_index[i];

    if (details.type == RESIN_PE_EXPORT_REGULAR)
    {
      details.rva = func_rva;
    }
    else
    {
      details.forwarder = resin_pe_module_get_string_at_rva (self, func_rva);
      if (details.forwarder == NULL)
        continue;
    }

    if (!func (&details, user_data))
      break;
  }

  g_free (name_by_index);
}

gboolean
resin_pe_module_get_tls_details (ResinPeModule * self,
                               ResinPeTlsDetails * details)
{
  ResinPeTlsDirectory64 tls;

  if (!resin_pe_module_read_tls_directory (self, &tls))
    return FALSE;

  details->template_rva = tls.start_address_of_raw_data - self->image_base;
  details->template_size =
      tls.end_address_of_raw_data - tls.start_address_of_raw_data;
  details->zero_fill_size = tls.size_of_zero_fill;
  details->index_rva = tls.address_of_index - self->image_base;

  return TRUE;
}

void
resin_pe_module_enumerate_tls_callbacks (ResinPeModule * self,
                                       ResinFoundPeTlsCallbackFunc func,
                                       gpointer user_data)
{
  ResinPeTlsDirectory64 tls;
  guint32 callbacks_rva;
  gsize available, num_callbacks, i;
  const guint8 * callbacks;

  if (!resin_pe_module_read_tls_directory (self, &tls) ||
      tls.address_of_callbacks == 0)
    return;

  callbacks_rva = tls.address_of_callbacks - self->image_base;
  callbacks = resin_pe_module_resolve_rva (self, callbacks_rva, &available);

  num_callbacks = available / self->pointer_size;
  for (i = 0; i != num_callbacks; i++)
  {
    guint64 callback_va = (self->pointer_size == 8)
        ? GUINT64_FROM_LE (((const guint64 *) callbacks)[i])
        : GUINT32_FROM_LE (((const guint32 *) callbacks)[i]);

    if (callback_va == 0)
      break;

    if (!func (callback_va - self->image_base, user_data))
      return;
  }
}

static gboolean
resin_pe_module_read_tls_directory (ResinPeModule * self,
                                  ResinPeTlsDirectory64 * tls)
{
  const ResinPeDataDirectory * dir = &self->data_directory[RESIN_PE_DIRECTORY_TLS];
  gconstpointer raw;

  if (dir->size == 0)
    return FALSE;

  raw = resin_pe_module_get_data_range_at_rva (self, dir->rva,
      (self->pointer_size == 8)
          ? sizeof (ResinPeTlsDirectory64)
          : sizeof (ResinPeTlsDirectory32));
  if (raw == NULL)
    return FALSE;

  if (self->pointer_size == 8)
  {
    const ResinPeTlsDirectory64 * tls64 = raw;

    tls->start_address_of_raw_data =
        GUINT64_FROM_LE (tls64->start_address_of_raw_data);
    tls->end_address_of_raw_data =
        GUINT64_FROM_LE (tls64->end_address_of_raw_data);
    tls->address_of_index = GUINT64_FROM_LE (tls64->address_of_index);
    tls->address_of_callbacks = GUINT64_FROM_LE (tls64->address_of_callbacks);
    tls->size_of_zero_fill = GUINT32_FROM_LE (tls64->size_of_zero_fill);
    tls->characteristics = GUINT32_FROM_LE (tls64->characteristics);
  }
  else
  {
    const ResinPeTlsDirectory32 * tls32 = raw;

    tls->start_address_of_raw_data =
        GUINT32_FROM_LE (tls32->start_address_of_raw_data);
    tls->end_address_of_raw_data =
        GUINT32_FROM_LE (tls32->end_address_of_raw_data);
    tls->address_of_index = GUINT32_FROM_LE (tls32->address_of_index);
    tls->address_of_callbacks = GUINT32_FROM_LE (tls32->address_of_callbacks);
    tls->size_of_zero_fill = GUINT32_FROM_LE (tls32->size_of_zero_fill);
    tls->characteristics = GUINT32_FROM_LE (tls32->characteristics);
  }

  return TRUE;
}

guint32
resin_pe_module_get_security_cookie_rva (ResinPeModule * self)
{
  return resin_pe_module_read_load_config_rva (self,
      RESIN_PE_LOAD_CONFIG_SECURITY_COOKIE_OFFSET_32,
      RESIN_PE_LOAD_CONFIG_SECURITY_COOKIE_OFFSET_64);
}

guint32
resin_pe_module_get_chpe_metadata_rva (ResinPeModule * self)
{
  return resin_pe_module_read_load_config_rva (self,
      RESIN_PE_LOAD_CONFIG_CHPE_METADATA_OFFSET_32,
      RESIN_PE_LOAD_CONFIG_CHPE_METADATA_OFFSET_64);
}

static guint32
resin_pe_module_read_load_config_rva (ResinPeModule * self,
                                    guint offset_32,
                                    guint offset_64)
{
  const ResinPeDataDirectory * dir =
      &self->data_directory[RESIN_PE_DIRECTORY_LOAD_CONFIG];
  const guint8 * load_config;
  gsize available;
  guint offset, end;
  guint64 va;

  if (dir->size == 0)
    return 0;

  load_config = resin_pe_module_resolve_rva (self, dir->rva, &available);

  offset = (self->pointer_size == 8) ? offset_64 : offset_32;
  end = offset + self->pointer_size;
  if (available < end ||
      GUINT32_FROM_LE (*((const guint32 *) load_config)) < end)
    return 0;

  va = (self->pointer_size == 8)
      ? GUINT64_FROM_LE (*((const guint64 *) (load_config + offset)))
      : GUINT32_FROM_LE (*((const guint32 *) (load_config + offset)));
  if (va == 0)
    return 0;

  return va - self->image_base;
}

void
resin_pe_module_enumerate_dependencies (ResinPeModule * self,
                                      ResinFoundDependencyFunc func,
                                      gpointer user_data)
{
  const ResinPeDataDirectory * imports =
      &self->data_directory[RESIN_PE_DIRECTORY_IMPORT];
  ResinDependencyDetails details;
  const ResinPeDataDirectory * delay =
      &self->data_directory[RESIN_PE_DIRECTORY_DELAY_IMPORT];

  if (imports->size != 0)
  {
    gsize available, num_descs, i;
    const ResinPeImportDescriptor * descs =
        resin_pe_module_resolve_rva (self, imports->rva, &available);

    details.type = RESIN_DEPENDENCY_REGULAR;

    num_descs = available / sizeof (ResinPeImportDescriptor);
    for (i = 0; i != num_descs && GUINT32_FROM_LE (descs[i].name) != 0; i++)
    {
      details.name = resin_pe_module_get_string_at_rva (self,
          GUINT32_FROM_LE (descs[i].name));
      if (details.name == NULL)
        continue;

      if (!func (&details, user_data))
        return;
    }
  }

  if (delay->size != 0)
  {
    gsize available, num_descs, i;
    const ResinPeDelayDescriptor * descs =
        resin_pe_module_resolve_rva (self, delay->rva, &available);

    details.type = RESIN_DEPENDENCY_WEAK;

    num_descs = available / sizeof (ResinPeDelayDescriptor);
    for (i = 0; i != num_descs && GUINT32_FROM_LE (descs[i].name) != 0; i++)
    {
      details.name = resin_pe_module_get_string_at_rva (self,
          GUINT32_FROM_LE (descs[i].name));
      if (details.name == NULL)
        continue;

      if (!func (&details, user_data))
        return;
    }
  }
}

guint
resin_pe_module_get_function_count (ResinPeModule * self)
{
  return self->data_directory[RESIN_PE_DIRECTORY_EXCEPTION].size /
      resin_pe_module_get_function_entry_size (self);
}

void
resin_pe_module_enumerate_function_starts (ResinPeModule * self,
                                         ResinFoundPeFunctionStartFunc func,
                                         gpointer user_data)
{
  guint count = resin_pe_module_get_function_count (self);
  guint entry_size;
  const guint8 * entries;
  guint i;

  if (count == 0)
    return;

  entry_size = resin_pe_module_get_function_entry_size (self);
  entries = resin_pe_module_get_array_at_rva (self,
      self->data_directory[RESIN_PE_DIRECTORY_EXCEPTION].rva, count, entry_size);
  if (entries == NULL)
    return;

  for (i = 0; i != count; i++)
  {
    const guint32 * entry = (const guint32 *) (entries + (i * entry_size));

    if (resin_pe_module_is_function_fragment (self, entry))
      continue;

    if (!func (GUINT32_FROM_LE (entry[0]), user_data))
      return;
  }
}

static guint
resin_pe_module_get_function_entry_size (ResinPeModule * self)
{
  return (self->machine == RESIN_PE_MACHINE_AMD64) ? 12 : 8;
}

static gboolean
resin_pe_module_is_function_fragment (ResinPeModule * self,
                                    const guint32 * entry)
{
  switch (self->machine)
  {
    case RESIN_PE_MACHINE_AMD64:
      return resin_pe_module_is_amd64_function_fragment (self, entry);
    case RESIN_PE_MACHINE_ARM64:
      return resin_pe_module_is_arm64_function_fragment (self, entry);
    case RESIN_PE_MACHINE_ARMNT:
      return resin_pe_module_is_arm_function_fragment (self, entry);
    default:
      return FALSE;
  }
}

static gboolean
resin_pe_module_is_amd64_function_fragment (ResinPeModule * self,
                                          const guint32 * entry)
{
  guint32 unwind_data;
  const guint8 * unwind_info;

  unwind_data = GUINT32_FROM_LE (entry[2]);
  if ((unwind_data & RESIN_PE_UNWIND_DATA_INDIRECT) != 0)
    return TRUE;

  unwind_info = resin_pe_module_get_data_range_at_rva (self, unwind_data, 1);
  if (unwind_info == NULL)
    return FALSE;

  return ((unwind_info[0] >> 3) & RESIN_PE_UNWIND_FLAG_CHAININFO) != 0;
}

static gboolean
resin_pe_module_is_arm64_function_fragment (ResinPeModule * self,
                                          const guint32 * entry)
{
  guint32 unwind_data = GUINT32_FROM_LE (entry[1]);
  const guint32 * xdata;
  gsize available;
  guint32 header;
  guint epilog_count, code_words;
  gsize scopes_offset;
  guint num_epilog_scopes;
  gsize codes_offset;

  switch (unwind_data & RESIN_PE_ARM_UNWIND_TYPE_MASK)
  {
    case RESIN_PE_ARM_UNWIND_TYPE_XDATA:
      break;
    case RESIN_PE_ARM_UNWIND_TYPE_PACKED_FRAGMENT:
    case RESIN_PE_ARM64_UNWIND_TYPE_LINK:
      return TRUE;
    default:
      return FALSE;
  }

  xdata = (const guint32 *)
      resin_pe_module_resolve_rva (self, unwind_data, &available);
  if (available < sizeof (guint32))
    return FALSE;
  header = GUINT32_FROM_LE (xdata[0]);

  epilog_count = (header >> 22) & 0x1f;
  code_words = header >> 27;
  scopes_offset = 1;
  if (epilog_count == 0 && code_words == 0)
  {
    if (available < 2 * sizeof (guint32))
      return FALSE;
    epilog_count = GUINT32_FROM_LE (xdata[1]) & 0xffff;
    scopes_offset++;
  }

  num_epilog_scopes = ((header & RESIN_PE_ARM64_XDATA_SINGLE_EPILOG) != 0)
      ? 0
      : epilog_count;

  codes_offset = (scopes_offset + num_epilog_scopes) * sizeof (guint32);
  if (codes_offset >= available)
    return FALSE;

  return ((const guint8 *) xdata)[codes_offset] ==
      RESIN_PE_ARM64_UNWIND_CODE_END_C;
}

static gboolean
resin_pe_module_is_arm_function_fragment (ResinPeModule * self,
                                        const guint32 * entry)
{
  guint32 unwind_data = GUINT32_FROM_LE (entry[1]);
  const guint32 * xdata;

  switch (unwind_data & RESIN_PE_ARM_UNWIND_TYPE_MASK)
  {
    case RESIN_PE_ARM_UNWIND_TYPE_XDATA:
      break;
    case RESIN_PE_ARM_UNWIND_TYPE_PACKED_FRAGMENT:
      return TRUE;
    default:
      return FALSE;
  }

  xdata = resin_pe_module_get_data_range_at_rva (self, unwind_data,
      sizeof (guint32));
  if (xdata == NULL)
    return FALSE;

  return (GUINT32_FROM_LE (xdata[0]) & RESIN_PE_ARM_XDATA_FRAGMENT) != 0;
}

const gchar *
resin_pe_module_get_version (ResinPeModule * self)
{
  if (g_once_init_enter (&self->version_initialized))
  {
    self->version = resin_pe_module_read_version (self);
    g_once_init_leave (&self->version_initialized, TRUE);
  }

  return self->version;
}

static gchar *
resin_pe_module_read_version (ResinPeModule * self)
{
  const ResinPeVersionInfo * info;
  const ResinPeFixedFileInfo * fixed;
  guint32 ms, ls;

  info = resin_pe_module_find_version_info (self);
  if (info == NULL || GUINT16_FROM_LE (info->value_length) == 0)
    return NULL;

  fixed = &info->value;
  if (GUINT32_FROM_LE (fixed->signature) != RESIN_PE_FIXED_FILE_INFO_SIGNATURE)
    return NULL;

  ms = GUINT32_FROM_LE (fixed->file_version_ms);
  ls = GUINT32_FROM_LE (fixed->file_version_ls);

  return g_strdup_printf ("%u.%u.%u.%u",
      ms >> 16, ms & 0xffff,
      ls >> 16, ls & 0xffff);
}

static const ResinPeVersionInfo *
resin_pe_module_find_version_info (ResinPeModule * self)
{
  const ResinPeDataDirectory * dir =
      &self->data_directory[RESIN_PE_DIRECTORY_RESOURCE];
  ResinPeResources resources;
  const ResinPeResourceDirectoryEntry * type, * name, * language;
  const ResinPeResourceDataEntry * data;

  if (dir->size == 0)
    return NULL;

  resources.data =
      resin_pe_module_get_data_range_at_rva (self, dir->rva, dir->size);
  resources.size = dir->size;
  if (resources.data == NULL)
    return NULL;

  type = resin_pe_resources_find_entry (&resources, 0,
      RESIN_PE_RESOURCE_TYPE_VERSION);
  if (type == NULL)
    return NULL;

  name = resin_pe_resources_get_first_child (&resources, type);
  if (name == NULL)
    return NULL;

  language = resin_pe_resources_get_first_child (&resources, name);
  if (language == NULL)
    return NULL;

  data = resin_pe_resources_get_data_entry (&resources, language);
  if (data == NULL || GUINT32_FROM_LE (data->size) < sizeof (ResinPeVersionInfo))
    return NULL;

  return resin_pe_module_get_data_range_at_rva (self,
      GUINT32_FROM_LE (data->offset_to_data), sizeof (ResinPeVersionInfo));
}

static gconstpointer
resin_pe_module_get_data_range_at_rva (ResinPeModule * self,
                                     guint32 rva,
                                     gsize size)
{
  gconstpointer data;
  gsize available;

  data = resin_pe_module_resolve_rva (self, rva, &available);
  if (available < size)
    return NULL;

  return data;
}

static gconstpointer
resin_pe_module_get_array_at_rva (ResinPeModule * self,
                                guint32 rva,
                                gsize count,
                                gsize element_size)
{
  gconstpointer data;
  gsize available;

  data = resin_pe_module_resolve_rva (self, rva, &available);
  if (available / element_size < count)
    return NULL;

  return data;
}

static const gchar *
resin_pe_module_get_string_at_rva (ResinPeModule * self,
                                 guint32 rva)
{
  const gchar * str;
  gsize available;

  str = (const gchar *) resin_pe_module_resolve_rva (self, rva, &available);
  if (str == NULL || memchr (str, '\0', available) == NULL)
    return NULL;

  return str;
}

static gconstpointer
resin_pe_module_resolve_rva (ResinPeModule * self,
                           guint32 rva,
                           gsize * available)
{
  guint16 i;

  if (self->source_mode == RESIN_PE_SOURCE_MODE_ONLINE)
  {
    if (rva >= self->size_of_image)
      goto unresolved;

    *available = self->size_of_image - rva;
    return self->data + rva;
  }

  if (rva < self->size_of_headers)
  {
    *available = self->size_of_headers - rva;
    return self->data + rva;
  }

  for (i = 0; i != self->num_sections; i++)
  {
    const ResinPeSectionHeader * s = &self->sections[i];
    guint32 virtual_address = GUINT32_FROM_LE (s->virtual_address);
    guint32 raw_size = GUINT32_FROM_LE (s->size_of_raw_data);
    gsize delta, offset;

    if (rva < virtual_address || rva - virtual_address >= raw_size)
      continue;

    delta = rva - virtual_address;
    offset = (gsize) GUINT32_FROM_LE (s->pointer_to_raw_data) + delta;
    if (offset >= self->size)
      goto unresolved;

    *available = MIN (raw_size - delta, self->size - offset);
    return self->data + offset;
  }

unresolved:
  {
    *available = 0;
    return NULL;
  }
}

static ResinPageProtection
resin_protection_from_characteristics (guint32 characteristics)
{
  ResinPageProtection prot = RESIN_PAGE_NO_ACCESS;

  if ((characteristics & RESIN_PE_SCN_MEM_READ) != 0)
    prot |= RESIN_PAGE_READ;
  if ((characteristics & RESIN_PE_SCN_MEM_WRITE) != 0)
    prot |= RESIN_PAGE_WRITE;
  if ((characteristics & RESIN_PE_SCN_MEM_EXECUTE) != 0)
    prot |= RESIN_PAGE_EXECUTE;

  return prot;
}

static const ResinPeResourceDirectoryEntry *
resin_pe_resources_find_entry (const ResinPeResources * self,
                             guint32 directory_offset,
                             guint32 id)
{
  const ResinPeResourceDirectory * directory;
  const ResinPeResourceDirectoryEntry * entries;
  guint first_id_index, end_index, i;

  directory = resin_pe_resources_get_directory (self, directory_offset);
  if (directory == NULL)
    return NULL;

  entries = (const ResinPeResourceDirectoryEntry *) (directory + 1);
  first_id_index = GUINT16_FROM_LE (directory->number_of_named_entries);
  end_index = resin_resource_directory_count_entries (directory);

  for (i = first_id_index; i != end_index; i++)
  {
    if (GUINT32_FROM_LE (entries[i].name) == id)
      return &entries[i];
  }

  return NULL;
}

static const ResinPeResourceDirectoryEntry *
resin_pe_resources_get_first_child (const ResinPeResources * self,
                                  const ResinPeResourceDirectoryEntry * entry)
{
  guint32 offset = GUINT32_FROM_LE (entry->offset_to_data);
  const ResinPeResourceDirectory * directory;

  if ((offset & RESIN_PE_RESOURCE_SUBDIRECTORY_FLAG) == 0)
    return NULL;

  directory = resin_pe_resources_get_directory (self,
      offset & ~RESIN_PE_RESOURCE_SUBDIRECTORY_FLAG);
  if (directory == NULL ||
      resin_resource_directory_count_entries (directory) == 0)
  {
    return NULL;
  }

  return (const ResinPeResourceDirectoryEntry *) (directory + 1);
}

static const ResinPeResourceDataEntry *
resin_pe_resources_get_data_entry (const ResinPeResources * self,
                                 const ResinPeResourceDirectoryEntry * entry)
{
  guint32 offset = GUINT32_FROM_LE (entry->offset_to_data);

  if ((offset & RESIN_PE_RESOURCE_SUBDIRECTORY_FLAG) != 0)
    return NULL;

  return resin_pe_resources_get_data (self, offset,
      sizeof (ResinPeResourceDataEntry));
}

static const ResinPeResourceDirectory *
resin_pe_resources_get_directory (const ResinPeResources * self,
                                guint32 offset)
{
  const ResinPeResourceDirectory * directory;

  directory = resin_pe_resources_get_data (self, offset,
      sizeof (ResinPeResourceDirectory));
  if (directory == NULL)
    return NULL;

  return resin_pe_resources_get_data (self, offset,
      sizeof (ResinPeResourceDirectory) +
      (resin_resource_directory_count_entries (directory) *
          sizeof (ResinPeResourceDirectoryEntry)));
}

static gconstpointer
resin_pe_resources_get_data (const ResinPeResources * self,
                           guint32 offset,
                           gsize size)
{
  if (!resin_span_contains (self->size, offset, size))
    return NULL;

  return self->data + offset;
}

static guint
resin_resource_directory_count_entries (const ResinPeResourceDirectory * directory)
{
  return GUINT16_FROM_LE (directory->number_of_named_entries) +
      GUINT16_FROM_LE (directory->number_of_id_entries);
}

static gboolean
resin_span_contains (gsize span_size,
                   gsize offset,
                   gsize size)
{
  return offset <= span_size && size <= span_size - offset;
}
