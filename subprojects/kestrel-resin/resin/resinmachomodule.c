/*
 * Copyright (C) 2015-2026 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 * Copyright (C) 2022 Francesco Tamagni <mrmacete@protonmail.ch>
 * Copyright (C) 2023 Fabian Freyer <fabian.freyer@physik.tu-berlin.de>
 * Copyright (C) 2026 Håvard Sørbø <havard@hsorbo.no>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#include "resinmachomodule.h"

#include "resincloak.h"
#include "resinkernel.h"
#include "resinleb.h"
#include "resinmachomodule-priv.h"
#ifdef HAVE_DARWIN
# include "resin/resindarwin.h"
#endif

#define RESIN_MAX_MACHO_METADATA_SIZE   (64 * 1024)

#define RESIN_MACHO_MODULE_HAS_HEADER_ONLY(self) \
    ((self->flags & RESIN_MACHO_MODULE_FLAGS_HEADER_ONLY) != 0)

typedef struct _ResinResolveSymbolContext ResinResolveSymbolContext;

typedef struct _ResinEmitImportContext ResinEmitImportContext;
typedef struct _ResinEmitExportFromSymbolContext ResinEmitExportFromSymbolContext;
typedef struct _ResinQueryTlvParamsContext ResinQueryTlvParamsContext;
typedef struct _ResinEmitInitPointersContext ResinEmitInitPointersContext;
typedef struct _ResinEmitInitOffsetsContext ResinEmitInitOffsetsContext;
typedef struct _ResinEmitTermPointersContext ResinEmitTermPointersContext;

typedef struct _ResinExportsTrieForeachContext ResinExportsTrieForeachContext;
typedef struct _ResinExportsTrieCursor ResinExportsTrieCursor;
typedef struct _ResinPageAllocation ResinPageAllocation;

enum
{
  PROP_0,
  PROP_NAME,
  PROP_UUID,
  PROP_SOURCE_VERSION,
  PROP_TASK,
  PROP_CPU_TYPE,
  PROP_PTRAUTH_SUPPORT,
  PROP_BASE_ADDRESS,
  PROP_SOURCE_PATH,
  PROP_SOURCE_BLOB,
  PROP_FLAGS,
};

struct _ResinResolveSymbolContext
{
  const gchar * name;
  ResinAddress result;
};

struct _ResinEmitImportContext
{
  ResinFoundImportFunc func;
  ResinResolveExportFunc resolver;
  gpointer user_data;

  ResinMachoModule * module;
  GArray * threaded_binds;
  const guint8 * source_start;
  const guint8 * source_end;
  GMappedFile * source_file;
  gboolean carry_on;
};

struct _ResinEmitExportFromSymbolContext
{
  ResinFoundMachoExportFunc func;
  gpointer user_data;
  const gchar * prefix;
};

struct _ResinQueryTlvParamsContext
{
  ResinMachHeader32 * header;
  ResinMachoTlvParameters * params;
};

struct _ResinEmitInitPointersContext
{
  ResinFoundMachoInitPointersFunc func;
  gpointer user_data;
  gsize pointer_size;
};

struct _ResinEmitInitOffsetsContext
{
  ResinFoundMachoInitOffsetsFunc func;
  gpointer user_data;
};

struct _ResinEmitTermPointersContext
{
  ResinFoundMachoTermPointersFunc func;
  gpointer user_data;
  gsize pointer_size;
};

struct _ResinExportsTrieForeachContext
{
  ResinFoundMachoExportFunc func;
  gpointer user_data;

  GString * prefix;
  const guint8 * exports;
  const guint8 * exports_end;
};

struct _ResinExportsTrieCursor
{
  const guint8 * next_child;
  guint remaining_children;
  gsize prefix_length;
};

struct _ResinPageAllocation
{
  ResinMemoryRange range;
};

static void resin_macho_module_constructed (GObject * object);
static void resin_macho_module_finalize (GObject * object);
static void resin_macho_module_get_property (GObject * object,
    guint property_id, GValue * value, GParamSpec * pspec);
static void resin_macho_module_set_property (GObject * object,
    guint property_id, const GValue * value, GParamSpec * pspec);

static gboolean resin_store_address_if_name_matches (
    const ResinMachoSymbolDetails * details, gpointer user_data);
static gboolean resin_emit_import (const ResinMachoBindDetails * details,
    gpointer user_data);
static gboolean resin_emit_export_from_symbol (
    const ResinMachoSymbolDetails * details, gpointer user_data);
static gboolean resin_collect_tlv_params (const ResinMachoSectionDetails * section,
    gpointer user_data);
static gboolean resin_emit_section_init_pointers (
    const ResinMachoSectionDetails * details, gpointer user_data);
static gboolean resin_emit_section_init_offsets (
    const ResinMachoSectionDetails * details, gpointer user_data);
static gboolean resin_emit_section_term_pointers (
    const ResinMachoSectionDetails * details, gpointer user_data);
static gboolean resin_macho_module_load_image_from_filesystem (
    ResinMachoModule * self, const gchar * path, GError ** error);
static gboolean resin_macho_module_load_image_header_from_filesystem (
    ResinMachoModule * self, const gchar * path, GError ** error);
static gboolean resin_macho_module_load_image_from_blob (ResinMachoModule * self,
    GBytes * blob, GError ** error);
static gboolean resin_macho_module_load_image_from_memory (
    ResinMachoModule * self, GError ** error);
static GBytes * resin_page_allocation_new_bytes (gpointer data,
    gsize content_size, gsize allocation_size);
static void resin_page_allocation_free (ResinPageAllocation * self);
static gboolean resin_macho_module_can_load (ResinMachoModule * self,
    ResinMachoCpuType cpu_type, ResinMachoCpuSubtype cpu_subtype);
static gboolean resin_macho_module_take_image (ResinMachoModule * self,
    ResinMachoModuleImage * image, GError ** error);
static gboolean resin_macho_module_check_load_commands (
    const ResinMachoModuleImage * image);
static gboolean resin_macho_module_check_load_command (
    const ResinLoadCommand * lc);
static gboolean resin_macho_module_check_segment (const ResinLoadCommand * lc);
static gboolean resin_macho_module_check_string (const ResinLoadCommand * lc,
    guint32 offset);
static gboolean resin_macho_module_get_header_offset_size (
    ResinMachoModule * self, gpointer data, gsize data_size, gsize * out_offset,
    gsize * out_size, GError ** error);
static void resin_macho_module_image_resolve_linkedit_range (
    const ResinMachoModuleImage * image, guint32 offset, guint32 size,
    const guint8 ** start, const guint8 ** end);
static gboolean resin_macho_module_image_has_linkedit_range (
    const ResinMachoModuleImage * image, guint64 offset, guint64 size);
static void resin_macho_module_read_and_assign (ResinMachoModule * self,
    ResinAddress address, gsize size, const guint8 ** start, const guint8 ** end,
    gpointer * malloc_data);
static const gchar * resin_macho_string_table_lookup (const guint8 * strings,
    gsize size, guint32 offset);
static gboolean resin_find_linkedit (const guint8 * module, gsize module_size,
    ResinAddress * linkedit);
static gboolean resin_macho_module_section_data_is_valid (
    ResinMachoModule * self, const ResinMachoSectionDetails * details);
static gboolean resin_macho_module_image_has_linkedit_data (
    const ResinMachoModuleImage * image, const ResinLinkeditDataCommand * data);
static gboolean resin_add_text_range_if_text_section (
    const ResinMachoSectionDetails * details, gpointer user_data);
static gboolean resin_section_flags_indicate_text_section (guint32 flags);

static gboolean resin_exports_trie_find (const guint8 * exports,
    const guint8 * exports_end, const gchar * name,
    ResinMachoExportDetails * details);
static gboolean resin_exports_trie_foreach (const guint8 * exports,
    const guint8 * exports_end, ResinFoundMachoExportFunc func,
    gpointer user_data);
static gboolean resin_exports_trie_foreach_with_prefix (const guint8 * exports,
    const guint8 * exports_end, const gchar * prefix,
    ResinFoundMachoExportFunc func, gpointer user_data);
static gboolean resin_exports_trie_traverse (const guint8 * root,
    ResinExportsTrieForeachContext * ctx);
static gboolean resin_exports_trie_visit (const guint8 * node,
    ResinExportsTrieForeachContext * ctx, GHashTable * visited,
    ResinExportsTrieCursor * cursor, gboolean * carry_on);
static gboolean resin_exports_trie_read_node (const guint8 * node,
    const guint8 * exports_end, const guint8 ** terminal,
    const guint8 ** terminal_end, guint8 * child_count,
    const guint8 ** children);
static gboolean resin_exports_trie_read_edge (const guint8 ** p,
    const guint8 * exports_end, const gchar ** edge, gsize * length);
static const guint8 * resin_exports_trie_read_child (const guint8 ** p,
    const guint8 * exports, const guint8 * exports_end);

static gboolean resin_macho_export_details_init_from_node (
    ResinMachoExportDetails * details, const gchar * name,
    const guint8 * terminal, const guint8 * terminal_end);

static void resin_macho_module_enumerate_chained_binds (ResinMachoModule * self,
    ResinFoundMachoBindFunc func, gpointer user_data);
static gboolean resin_emit_chained_imports (
    const ResinMachoChainedFixupsDetails * details, ResinEmitImportContext * ctx);

static ResinCpuType resin_cpu_type_from_darwin (ResinMachoCpuType cpu_type);
static ResinPtrauthSupport resin_ptrauth_support_from_darwin (
    ResinMachoCpuType cpu_type, ResinMachoCpuSubtype cpu_subtype);
static guint resin_pointer_size_from_cpu_type (ResinMachoCpuType cpu_type);

G_DEFINE_TYPE (ResinMachoModule, resin_macho_module, G_TYPE_OBJECT)

G_DEFINE_BOXED_TYPE (ResinMachoModuleImage, resin_macho_module_image,
                     resin_macho_module_image_dup, resin_macho_module_image_free)

static void
resin_macho_module_class_init (ResinMachoModuleClass * klass)
{
  GObjectClass * object_class = G_OBJECT_CLASS (klass);

  object_class->constructed = resin_macho_module_constructed;
  object_class->finalize = resin_macho_module_finalize;
  object_class->get_property = resin_macho_module_get_property;
  object_class->set_property = resin_macho_module_set_property;

  g_object_class_install_property (object_class, PROP_NAME,
      g_param_spec_string ("name", "Name", "Name", NULL,
      G_PARAM_READWRITE | G_PARAM_STATIC_STRINGS));
  g_object_class_install_property (object_class, PROP_UUID,
      g_param_spec_string ("uuid", "UUID", "UUID", NULL,
      G_PARAM_READABLE | G_PARAM_STATIC_STRINGS));
  g_object_class_install_property (object_class, PROP_SOURCE_VERSION,
      g_param_spec_string ("source-version", "Source Version",
      "Version of the sources used to build the binary", NULL,
      G_PARAM_READABLE | G_PARAM_STATIC_STRINGS));
  g_object_class_install_property (object_class, PROP_TASK,
      g_param_spec_uint ("task", "Task", "Mach task", 0, G_MAXUINT,
      RESIN_DARWIN_PORT_NULL, G_PARAM_READWRITE | G_PARAM_CONSTRUCT_ONLY |
      G_PARAM_STATIC_STRINGS));
  g_object_class_install_property (object_class, PROP_CPU_TYPE,
      g_param_spec_uint ("cpu-type", "CpuType", "CPU type", 0, G_MAXUINT,
      RESIN_CPU_INVALID, G_PARAM_READWRITE | G_PARAM_CONSTRUCT_ONLY |
      G_PARAM_STATIC_STRINGS));
  g_object_class_install_property (object_class, PROP_PTRAUTH_SUPPORT,
      g_param_spec_uint ("ptrauth-support", "PtrauthSupport",
      "Pointer authentication support", 0, G_MAXUINT, RESIN_PTRAUTH_INVALID,
      G_PARAM_READWRITE | G_PARAM_CONSTRUCT_ONLY | G_PARAM_STATIC_STRINGS));
  g_object_class_install_property (object_class, PROP_BASE_ADDRESS,
      g_param_spec_uint64 ("base-address", "BaseAddress", "Base address", 0,
      G_MAXUINT64, 0, G_PARAM_READWRITE | G_PARAM_STATIC_STRINGS));
  g_object_class_install_property (object_class, PROP_SOURCE_PATH,
      g_param_spec_string ("source-path", "SourcePath", "Source path", NULL,
      G_PARAM_READWRITE | G_PARAM_CONSTRUCT_ONLY | G_PARAM_STATIC_STRINGS));
  g_object_class_install_property (object_class, PROP_SOURCE_BLOB,
      g_param_spec_boxed ("source-blob", "SourceBlob", "Source blob",
      G_TYPE_BYTES,
      G_PARAM_READWRITE | G_PARAM_CONSTRUCT_ONLY | G_PARAM_STATIC_STRINGS));
  g_object_class_install_property (object_class, PROP_FLAGS,
      g_param_spec_flags ("flags", "Flags", "Optional flags",
      RESIN_TYPE_MACHO_MODULE_FLAGS, RESIN_MACHO_MODULE_FLAGS_NONE,
      G_PARAM_READWRITE | G_PARAM_CONSTRUCT_ONLY | G_PARAM_STATIC_STRINGS));
}

static void
resin_macho_module_init (ResinMachoModule * self)
{
  self->segments = g_array_new (FALSE, FALSE, sizeof (ResinMachoSegment));
  self->text_ranges = g_array_new (FALSE, FALSE, sizeof (ResinMemoryRange));
  self->dependencies =
      g_array_new (FALSE, FALSE, sizeof (ResinDependencyDetails));
  self->reexports = g_ptr_array_sized_new (5);
}

static void
resin_macho_module_constructed (GObject * object)
{
  ResinMachoModule * self = RESIN_MACHO_MODULE (object);

#ifdef HAVE_DARWIN
  if (self->task != RESIN_DARWIN_PORT_NULL)
  {
    self->is_local = self->task == mach_task_self ();
    self->is_kernel = self->task == resin_kernel_get_task ();
  }
#else
  self->is_local = self->source_path == NULL && self->source_blob == NULL;
#endif
}

static void
resin_macho_module_finalize (GObject * object)
{
  ResinMachoModule * self = RESIN_MACHO_MODULE (object);

  g_array_unref (self->dependencies);
  g_ptr_array_unref (self->reexports);

  g_free (self->rebases_malloc_data);
  g_free (self->binds_malloc_data);
  g_free (self->lazy_binds_malloc_data);
  g_free (self->exports_malloc_data);

  g_array_unref (self->segments);
  g_array_unref (self->text_ranges);

  if (self->image != NULL)
    resin_macho_module_image_free (self->image);

  g_free (self->source_path);
  g_bytes_unref (self->source_blob);

  g_free (self->name);
  g_free (self->uuid);
  g_free (self->source_version);

  G_OBJECT_CLASS (resin_macho_module_parent_class)->finalize (object);
}

static void
resin_macho_module_get_property (GObject * object,
                               guint property_id,
                               GValue * value,
                               GParamSpec * pspec)
{
  ResinMachoModule * self = RESIN_MACHO_MODULE (object);

  switch (property_id)
  {
    case PROP_NAME:
      g_value_set_string (value, self->name);
      break;
    case PROP_UUID:
      if (self->uuid == NULL)
        resin_macho_module_ensure_image_loaded (self, NULL);
      g_value_set_string (value, self->uuid);
      break;
    case PROP_SOURCE_VERSION:
      if (self->source_version == NULL)
        resin_macho_module_ensure_image_loaded (self, NULL);
      g_value_set_string (value, self->source_version);
      break;
    case PROP_TASK:
      g_value_set_uint (value, self->task);
      break;
    case PROP_CPU_TYPE:
      g_value_set_uint (value, self->cpu_type);
      break;
    case PROP_PTRAUTH_SUPPORT:
      g_value_set_uint (value, self->ptrauth_support);
      break;
    case PROP_BASE_ADDRESS:
      g_value_set_uint64 (value, self->base_address);
      break;
    case PROP_SOURCE_PATH:
      g_value_set_string (value, self->source_path);
      break;
    case PROP_SOURCE_BLOB:
      g_value_set_boxed (value, self->source_blob);
      break;
    case PROP_FLAGS:
      g_value_set_flags (value, self->flags);
      break;
    default:
      G_OBJECT_WARN_INVALID_PROPERTY_ID (object, property_id, pspec);
  }
}

static void
resin_macho_module_set_property (GObject * object,
                               guint property_id,
                               const GValue * value,
                               GParamSpec * pspec)
{
  ResinMachoModule * self = RESIN_MACHO_MODULE (object);

  switch (property_id)
  {
    case PROP_NAME:
      g_free (self->name);
      self->name = g_value_dup_string (value);
      break;
    case PROP_TASK:
      self->task = g_value_get_uint (value);
      break;
    case PROP_CPU_TYPE:
      self->cpu_type = g_value_get_uint (value);
      break;
    case PROP_PTRAUTH_SUPPORT:
      self->ptrauth_support = g_value_get_uint (value);
      break;
    case PROP_BASE_ADDRESS:
      self->base_address = g_value_get_uint64 (value);
      break;
    case PROP_SOURCE_PATH:
      g_free (self->source_path);
      self->source_path = g_value_dup_string (value);
      break;
    case PROP_SOURCE_BLOB:
      g_clear_pointer (&self->source_blob, g_bytes_unref);
      self->source_blob = g_value_dup_boxed (value);
      break;
    case PROP_FLAGS:
      self->flags = g_value_get_flags (value);
      break;
    default:
      G_OBJECT_WARN_INVALID_PROPERTY_ID (object, property_id, pspec);
  }
}

ResinMachoModule *
resin_macho_module_new_from_file (const gchar * path,
                                ResinCpuType cpu_type,
                                ResinPtrauthSupport ptrauth_support,
                                ResinMachoModuleFlags flags,
                                GError ** error)
{
  ResinMachoModule * module;

  module = g_object_new (RESIN_TYPE_MACHO_MODULE,
      "cpu-type", cpu_type,
      "ptrauth-support", ptrauth_support,
      "source-path", path,
      "flags", flags,
      NULL);
  if (!resin_macho_module_load (module, error))
  {
    g_object_unref (module);
    module = NULL;
  }

  return module;
}

ResinMachoModule *
resin_macho_module_new_from_blob (GBytes * blob,
                                ResinCpuType cpu_type,
                                ResinPtrauthSupport ptrauth_support,
                                ResinMachoModuleFlags flags,
                                GError ** error)
{
  ResinMachoModule * module;

  module = g_object_new (RESIN_TYPE_MACHO_MODULE,
      "cpu-type", cpu_type,
      "ptrauth-support", ptrauth_support,
      "source-blob", blob,
      "flags", flags,
      NULL);
  if (!resin_macho_module_load (module, error))
  {
    g_object_unref (module);
    module = NULL;
  }

  return module;
}

ResinMachoModule *
resin_macho_module_new_from_memory (const gchar * name,
                                  ResinDarwinPort task,
                                  ResinAddress base_address,
                                  ResinMachoModuleFlags flags,
                                  GError ** error)
{
  ResinMachoModule * module;

  module = g_object_new (RESIN_TYPE_MACHO_MODULE,
      "name", name,
      "task", task,
      "base-address", base_address,
      "flags", flags,
      NULL);
  if (!resin_macho_module_load (module, error))
  {
    g_object_unref (module);
    module = NULL;
  }

  return module;
}

gboolean
resin_macho_module_load (ResinMachoModule * self,
                       GError ** error)
{
  if (self->image != NULL)
    return TRUE;

  if (self->source_path != NULL)
  {
    if (RESIN_MACHO_MODULE_HAS_HEADER_ONLY (self))
    {
      if (!resin_macho_module_load_image_header_from_filesystem (self,
          self->source_path, error))
      {
        return FALSE;
      }
    }
    else
    {
      if (!resin_macho_module_load_image_from_filesystem (self,
          self->source_path, error))
      {
        return FALSE;
      }
    }
  }
  else if (self->source_blob != NULL)
  {
    if (!resin_macho_module_load_image_from_blob (self, self->source_blob,
        error))
    {
      return FALSE;
    }
  }

  if (self->name == NULL)
    return resin_macho_module_ensure_image_loaded (self, error);

  return TRUE;
}

static guint8 *
resin_macho_module_read_from_task (ResinMachoModule * self,
                                 ResinAddress address,
                                 gsize len,
                                 gsize * n_bytes_read)
{
#ifdef HAVE_DARWIN
  return self->is_kernel
      ? resin_kernel_read (address, len, n_bytes_read)
      : resin_darwin_read (self->task, address, len, n_bytes_read);
#else
  return NULL;
#endif
}

gboolean
resin_macho_module_resolve_export (ResinMachoModule * self,
                                 const gchar * name,
                                 ResinMachoExportDetails * details)
{
  if (!resin_macho_module_ensure_image_loaded (self, NULL))
    return FALSE;

  if (self->exports != NULL)
  {
    return resin_exports_trie_find (self->exports, self->exports_end, name,
        details);
  }
  else if (self->filetype == RESIN_MACHO_MODULE_FILETYPE_DYLINKER)
  {
    ResinAddress address;

    address = resin_macho_module_resolve_symbol_address (self, name);
    if (address == 0)
      return FALSE;

    details->name = name;
    details->flags = RESIN_MACHO_EXPORT_ABSOLUTE;
    details->offset = address;

    return TRUE;
  }

  return FALSE;
}

ResinAddress
resin_macho_module_resolve_symbol_address (ResinMachoModule * self,
                                         const gchar * name)
{
  ResinResolveSymbolContext ctx;

  ctx.name = name;
  ctx.result = 0;

  resin_macho_module_enumerate_symbols (self, resin_store_address_if_name_matches,
      &ctx);

  return ctx.result;
}

static gboolean
resin_store_address_if_name_matches (const ResinMachoSymbolDetails * details,
                                   gpointer user_data)
{
  ResinResolveSymbolContext * ctx = user_data;
  gboolean carry_on = TRUE;

  if (strcmp (details->name, ctx->name) == 0)
  {
    ctx->result = details->address;
    carry_on = FALSE;
  }

  return carry_on;
}

gboolean
resin_macho_module_get_lacks_exports_for_reexports (ResinMachoModule * self)
{
  guint32 flags;

  if (!resin_macho_module_ensure_image_loaded (self, NULL))
    return FALSE;

  /*
   * FIXME: There must be a better way to detect this behavioral change
   *        introduced in macOS 10.11 and iOS 9.0, but this will have to
   *        do for now.
   */
  flags = ((ResinMachHeader32 *) self->image->data)->flags;

  return (flags & RESIN_MH_PREBOUND) == 0;
}

/**
 * resin_macho_module_enumerate_imports:
 * @self: module
 * @func: (scope call): function called with each import
 * @resolver: (scope call) (nullable): function to resolve exports
 * @user_data: data to pass to @func and @resolver
 *
 * Enumerates imports of the module.
 */
void
resin_macho_module_enumerate_imports (ResinMachoModule * self,
                                    ResinFoundImportFunc func,
                                    ResinResolveExportFunc resolver,
                                    gpointer user_data)
{
  ResinEmitImportContext ctx;

  ctx.func = func;
  ctx.resolver = resolver;
  ctx.user_data = user_data;

  ctx.module = self;
  ctx.threaded_binds = NULL;
  ctx.source_start = NULL;
  ctx.source_end = NULL;
  ctx.source_file = NULL;
  ctx.carry_on = TRUE;

  resin_macho_module_enumerate_binds (self, resin_emit_import, &ctx);
  if (ctx.carry_on)
    resin_macho_module_enumerate_lazy_binds (self, resin_emit_import, &ctx);
  if (ctx.carry_on)
    resin_macho_module_enumerate_chained_binds (self, resin_emit_import, &ctx);

  g_clear_pointer (&ctx.source_file, g_mapped_file_unref);
  g_clear_pointer (&ctx.threaded_binds, g_array_unref);
}

static gboolean
resin_emit_import (const ResinMachoBindDetails * details,
                 gpointer user_data)
{
  ResinEmitImportContext * ctx = user_data;
  ResinMachoModule * self = ctx->module;
  const ResinMachoSegment * segment = details->segment;
  ResinAddress vm_base;

  vm_base = segment->vm_address + resin_macho_module_get_slide (self);

  switch (details->type)
  {
    case RESIN_MACHO_BIND_POINTER:
    {
      ResinImportDetails d;

      d.type = RESIN_IMPORT_UNKNOWN;
      d.name = details->symbol_name;
      switch (details->library_ordinal)
      {
        case RESIN_BIND_SPECIAL_DYLIB_MAIN_EXECUTABLE:
        case RESIN_BIND_SPECIAL_DYLIB_SELF:
          return TRUE;
        case RESIN_BIND_SPECIAL_DYLIB_FLAT_LOOKUP:
        {
          d.module = NULL;
          break;
        }
        default:
          d.module = resin_macho_module_get_dependency_by_ordinal (self,
              details->library_ordinal);
          break;
      }
      d.address = 0;
      d.slot = vm_base + details->offset;

      if (ctx->threaded_binds != NULL)
        g_array_append_val (ctx->threaded_binds, d);
      else
        ctx->carry_on = ctx->func (&d, ctx->user_data);

      break;
    }
    case RESIN_MACHO_BIND_THREADED_TABLE:
    {
      g_clear_pointer (&ctx->threaded_binds, g_array_unref);
      ctx->threaded_binds = g_array_sized_new (FALSE, FALSE,
          sizeof (ResinImportDetails), details->threaded_table_size);

      break;
    }
    case RESIN_MACHO_BIND_THREADED_ITEMS:
    {
      GArray * threaded_binds = ctx->threaded_binds;
      guint64 cursor;
      ResinMachoThreadedItem item;

      if (threaded_binds == NULL)
        return TRUE;

      if (ctx->source_start == NULL)
      {
        gchar * source_path = NULL;
        GMappedFile * file;

#ifdef HAVE_DARWIN
        if (self->task != RESIN_DARWIN_PORT_NULL)
        {
          ResinDarwinMappingDetails mapping;
          if (resin_darwin_query_mapped_address (self->task, vm_base, &mapping))
            source_path = g_strdup (mapping.path);
        }
#endif
        if (source_path == NULL)
        {
          source_path = g_strdup (self->name);
          if (source_path == NULL)
            return TRUE;
        }
        file = g_mapped_file_new (source_path, FALSE, NULL);
        g_free (source_path);
        if (file == NULL)
          return TRUE;

        ctx->source_start = (const guint8 *) g_mapped_file_get_contents (file);
        ctx->source_end = ctx->source_start + g_mapped_file_get_length (file);
        ctx->source_file = file;
      }

      cursor = details->offset;

      do
      {
        const guint8 * raw_slot;

        raw_slot = ctx->source_start + segment->file_offset + cursor;
        if (raw_slot < ctx->source_start ||
            raw_slot + sizeof (guint64) > ctx->source_end)
        {
          return FALSE;
        }

        resin_macho_threaded_item_parse (*((const guint64 *) raw_slot), &item);

        if (item.type == RESIN_MACHO_THREADED_BIND)
        {
          guint ordinal = item.bind_ordinal;
          ResinImportDetails * d;

          if (ordinal >= threaded_binds->len)
            return TRUE;
          d = &g_array_index (threaded_binds, ResinImportDetails, ordinal);
          d->slot = vm_base + cursor;

          ctx->carry_on = ctx->func (d, ctx->user_data);
        }

        cursor += item.delta * sizeof (guint64);
      }
      while (item.delta != 0 && ctx->carry_on);

      break;
    }
    default:
      g_assert_not_reached ();
  }

  return ctx->carry_on;
}

/**
 * resin_macho_module_enumerate_exports:
 * @self: module
 * @func: (scope call): function called with each export
 * @user_data: data to pass to @func
 *
 * Enumerates exports of the module.
 */
void
resin_macho_module_enumerate_exports (ResinMachoModule * self,
                                    ResinFoundMachoExportFunc func,
                                    gpointer user_data)
{
  if (!resin_macho_module_ensure_image_loaded (self, NULL))
    return;

  if (self->exports != NULL)
  {
    resin_exports_trie_foreach (self->exports, self->exports_end, func,
        user_data);
  }
  else if (self->filetype == RESIN_MACHO_MODULE_FILETYPE_DYLINKER)
  {
    ResinEmitExportFromSymbolContext ctx;

    ctx.func = func;
    ctx.user_data = user_data;
    ctx.prefix = NULL;

    resin_macho_module_enumerate_symbols (self, resin_emit_export_from_symbol,
        &ctx);
  }
}

/**
 * resin_macho_module_enumerate_exports_with_prefix:
 * @self: module
 * @prefix: name prefix that exports must start with
 * @func: (scope call): function called with each export
 * @user_data: data to pass to @func
 *
 * Enumerates exports of the module whose names start with @prefix, by
 * descending the export trie only along the path that @prefix spells.
 */
void
resin_macho_module_enumerate_exports_with_prefix (ResinMachoModule * self,
                                                const gchar * prefix,
                                                ResinFoundMachoExportFunc func,
                                                gpointer user_data)
{
  if (!resin_macho_module_ensure_image_loaded (self, NULL))
    return;

  if (self->exports != NULL)
  {
    resin_exports_trie_foreach_with_prefix (self->exports, self->exports_end,
        prefix, func, user_data);
  }
  else if (self->filetype == RESIN_MACHO_MODULE_FILETYPE_DYLINKER)
  {
    ResinEmitExportFromSymbolContext ctx;

    ctx.func = func;
    ctx.user_data = user_data;
    ctx.prefix = prefix;

    resin_macho_module_enumerate_symbols (self, resin_emit_export_from_symbol,
        &ctx);
  }
}

static gboolean
resin_emit_export_from_symbol (const ResinMachoSymbolDetails * details,
                             gpointer user_data)
{
  ResinEmitExportFromSymbolContext * ctx = user_data;
  ResinMachoExportDetails d;

  if ((details->type & RESIN_N_EXT) == 0)
    return TRUE;

  if ((details->type & RESIN_N_TYPE) != RESIN_N_SECT)
    return TRUE;

  if (ctx->prefix != NULL && !g_str_has_prefix (details->name, ctx->prefix))
    return TRUE;

  d.name = details->name;
  d.flags = RESIN_MACHO_EXPORT_ABSOLUTE;
  d.offset = details->address;

  return ctx->func (&d, ctx->user_data);
}

/**
 * resin_macho_module_enumerate_symbols:
 * @self: module
 * @func: (scope call): function called with each symbol
 * @user_data: data to pass to @func
 *
 * Enumerates symbols of the module.
 */
void
resin_macho_module_enumerate_symbols (ResinMachoModule * self,
                                    ResinFoundMachoSymbolFunc func,
                                    gpointer user_data)
{
  ResinMachoModuleImage * image;
  const ResinSymtabCommand * symtab;
  ResinAddress slide;
  gsize symbol_size;
  const guint8 * symbols, * strings;
  gpointer symbols_malloc_data = NULL;
  gpointer strings_malloc_data = NULL;
  gsize symbol_index;

  if (RESIN_MACHO_MODULE_HAS_HEADER_ONLY (self) ||
      !resin_macho_module_ensure_image_loaded (self, NULL))
  {
    goto beach;
  }

  image = self->image;

  symtab = self->symtab;
  if (symtab == NULL)
    goto beach;

  slide = resin_macho_module_get_slide (self);

  symbol_size = (self->pointer_size == 8)
      ? sizeof (ResinNList64)
      : sizeof (ResinNList32);

  if (image->linkedit != NULL)
  {
    if (!resin_macho_module_image_has_linkedit_range (image, symtab->symoff,
        (guint64) symtab->nsyms * symbol_size))
    {
      goto beach;
    }
    if (!resin_macho_module_image_has_linkedit_range (image, symtab->stroff,
        symtab->strsize))
    {
      goto beach;
    }

    symbols = (guint8 *) image->linkedit + symtab->symoff;
    strings = (guint8 *) image->linkedit + symtab->stroff;
  }
  else
  {
    ResinAddress linkedit;

    if (!resin_find_linkedit (image->data, image->size, &linkedit))
      goto beach;
    linkedit += slide;

    resin_macho_module_read_and_assign (self, linkedit + symtab->symoff,
        symtab->nsyms * symbol_size, &symbols, NULL, &symbols_malloc_data);
    resin_macho_module_read_and_assign (self, linkedit + symtab->stroff,
        symtab->strsize, &strings, NULL, &strings_malloc_data);
    if (symbols == NULL || strings == NULL)
      goto beach;
  }

  for (symbol_index = 0; symbol_index != symtab->nsyms; symbol_index++)
  {
    ResinMachoSymbolDetails details;
    guint32 name_offset;
    gboolean carry_on;

    if (self->pointer_size == 8)
    {
      const ResinNList64 * symbol;

      symbol = (ResinNList64 *) (symbols + (symbol_index * sizeof (ResinNList64)));

      name_offset = symbol->n_strx;
      details.address = (symbol->n_value != 0) ? symbol->n_value + slide : 0;

      details.type = symbol->n_type;
      details.section = symbol->n_sect;
      details.description = symbol->n_desc;
    }
    else
    {
      const ResinNList32 * symbol;

      symbol = (ResinNList32 *) (symbols + (symbol_index * sizeof (ResinNList32)));

      name_offset = symbol->n_strx;
      details.address = (symbol->n_value != 0) ? symbol->n_value + slide : 0;

      details.type = symbol->n_type;
      details.section = symbol->n_sect;
      details.description = symbol->n_desc;
    }

    details.name =
        resin_macho_string_table_lookup (strings, symtab->strsize, name_offset);
    if (details.name == NULL)
      continue;

    carry_on = func (&details, user_data);
    if (!carry_on)
      goto beach;
  }

beach:
  g_free (strings_malloc_data);
  g_free (symbols_malloc_data);
}

static const gchar *
resin_macho_string_table_lookup (const guint8 * strings,
                               gsize size,
                               guint32 offset)
{
  const gchar * str;

  if (offset >= size)
    return NULL;

  str = (const gchar *) strings + offset;
  if (memchr (str, '\0', size - offset) == NULL)
    return NULL;

  return str;
}

ResinAddress
resin_macho_module_get_slide (ResinMachoModule * self)
{
  return self->base_address - self->preferred_address;
}

const ResinMachoSegment *
resin_macho_module_get_nth_segment (ResinMachoModule * self,
                                  gsize index)
{
  if (!resin_macho_module_ensure_image_loaded (self, NULL))
    return NULL;

  if (index >= self->segments->len)
    return NULL;

  return &g_array_index (self->segments, ResinMachoSegment, index);
}

/**
 * resin_macho_module_enumerate_sections:
 * @self: module
 * @func: (scope call): function called with each section
 * @user_data: data to pass to @func
 *
 * Enumerates sections of the module.
 */
void
resin_macho_module_enumerate_sections (ResinMachoModule * self,
                                     ResinFoundMachoSectionFunc func,
                                     gpointer user_data)
{
  const ResinMachHeader32 * header;
  gconstpointer command;
  gsize command_index;
  ResinAddress slide;

  if (!resin_macho_module_ensure_image_loaded (self, NULL))
    return;

  header = (ResinMachHeader32 *) self->image->data;
  if (header->magic == RESIN_MH_MAGIC_32)
    command = (ResinMachHeader32 *) self->image->data + 1;
  else
    command = (ResinMachHeader64 *) self->image->data + 1;
  slide = resin_macho_module_get_slide (self);
  for (command_index = 0; command_index != header->ncmds; command_index++)
  {
    const ResinLoadCommand * lc = command;

    if (lc->cmd == RESIN_LC_SEGMENT_32 || lc->cmd == RESIN_LC_SEGMENT_64)
    {
      ResinMachoSectionDetails details;
      const guint8 * sections;
      gsize section_count, section_index;

      if (lc->cmd == RESIN_LC_SEGMENT_32)
      {
        const ResinSegmentCommand32 * sc = command;

        details.protection = sc->initprot;

        sections = (const guint8 *) (sc + 1);
        section_count = sc->nsects;
      }
      else
      {
        const ResinSegmentCommand64 * sc = command;

        details.protection = sc->initprot;

        sections = (const guint8 *) (sc + 1);
        section_count = sc->nsects;
      }

      for (section_index = 0; section_index != section_count; section_index++)
      {
        if (lc->cmd == RESIN_LC_SEGMENT_32)
        {
          const ResinSection32 * s =
              (const ResinSection32 *) sections + section_index;

          g_strlcpy (details.segment_name, s->segname,
              sizeof (details.segment_name));
          g_strlcpy (details.section_name, s->sectname,
              sizeof (details.section_name));

          details.vm_address = s->addr + (guint32) slide;
          details.size = s->size;
          details.file_offset = s->offset;
          details.flags = s->flags;
        }
        else
        {
          const ResinSection64 * s =
              (const ResinSection64 *) sections + section_index;

          g_strlcpy (details.segment_name, s->segname,
              sizeof (details.segment_name));
          g_strlcpy (details.section_name, s->sectname,
              sizeof (details.section_name));

          details.vm_address = s->addr + (guint64) slide;
          details.size = s->size;
          details.file_offset = s->offset;
          details.flags = s->flags;
        }

        if (!resin_macho_module_section_data_is_valid (self, &details))
          continue;

        if (!func (&details, user_data))
          return;
      }
    }

    command = (const guint8 *) command + lc->cmdsize;
  }
}

static gboolean
resin_macho_module_section_data_is_valid (ResinMachoModule * self,
                                        const ResinMachoSectionDetails * details)
{
  const ResinMachoModuleImage * image = self->image;
  gboolean is_file_backed = image->bytes != NULL;

  if (!is_file_backed)
    return TRUE;

  switch (details->flags & RESIN_SECTION_TYPE_MASK)
  {
    case RESIN_S_ZEROFILL:
    case RESIN_S_GB_ZEROFILL:
    case RESIN_S_THREAD_LOCAL_ZEROFILL:
      return TRUE;
    default:
      return details->file_offset <= image->size &&
          details->size <= image->size - details->file_offset;
  }
}

gboolean
resin_macho_module_is_address_in_text_section (ResinMachoModule * self,
                                             ResinAddress address)
{
  gboolean metadata_is_offline;
  ResinAddress normalized_address;
  guint i;

  if (!resin_macho_module_ensure_image_loaded (self, NULL))
    return FALSE;

  metadata_is_offline = self->source_path != NULL || self->source_blob != NULL;

  normalized_address = metadata_is_offline
      ? address - self->base_address
      : address;

  for (i = 0; i != self->text_ranges->len; i++)
  {
    ResinMemoryRange * r = &g_array_index (self->text_ranges, ResinMemoryRange, i);
    if (RESIN_MEMORY_RANGE_INCLUDES (r, normalized_address))
      return TRUE;
  }

  return FALSE;
}

/**
 * resin_macho_module_enumerate_chained_fixups:
 * @self: module
 * @func: (scope call): function called with each fixup
 * @user_data: data to pass to @func
 *
 * Enumerates chained fixups of the module.
 */
void
resin_macho_module_enumerate_chained_fixups (
    ResinMachoModule * self,
    ResinFoundMachoChainedFixupsFunc func,
    gpointer user_data)
{
  ResinMachoModuleImage * image;
  const ResinMachHeader32 * header;
  gconstpointer command;
  gsize command_index;

  if (!resin_macho_module_ensure_image_loaded (self, NULL))
    return;

  image = self->image;

  header = image->data;
  if (header->magic == RESIN_MH_MAGIC_32)
    command = (ResinMachHeader32 *) image->data + 1;
  else
    command = (ResinMachHeader64 *) image->data + 1;
  for (command_index = 0; command_index != header->ncmds; command_index++)
  {
    const ResinLoadCommand * lc = command;

    if (lc->cmd == RESIN_LC_DYLD_CHAINED_FIXUPS &&
        resin_macho_module_image_has_linkedit_data (image, command))
    {
      const ResinLinkeditDataCommand * fixups = command;
      ResinAddress linkedit;
      ResinMachoChainedFixupsDetails details;

      if (!resin_find_linkedit (image->data, image->size, &linkedit))
        return;

      linkedit += resin_macho_module_get_slide (self);

      details.vm_address = linkedit + fixups->dataoff;
      details.file_offset = fixups->dataoff;
      details.size = fixups->datasize;

      if (!func (&details, user_data))
        return;
    }

    command = (const guint8 *) command + lc->cmdsize;
  }
}

static gboolean
resin_macho_module_image_has_linkedit_data (const ResinMachoModuleImage * image,
                                          const ResinLinkeditDataCommand * data)
{
  if (image->linkedit == NULL)
    return TRUE;

  return resin_macho_module_image_has_linkedit_range (image, data->dataoff,
      data->datasize);
}

/**
 * resin_macho_module_enumerate_rebases:
 * @self: module
 * @func: (scope call): function called with each rebase
 * @user_data: data to pass to @func
 *
 * Enumerates rebases of the module.
 */
void
resin_macho_module_enumerate_rebases (ResinMachoModule * self,
                                    ResinFoundMachoRebaseFunc func,
                                    gpointer user_data)
{
  const guint8 * start, * end, * p;
  gboolean done;
  ResinMachoRebaseDetails details;

  if (RESIN_MACHO_MODULE_HAS_HEADER_ONLY (self) ||
      !resin_macho_module_ensure_image_loaded (self, NULL))
  {
    return;
  }

  start = self->rebases;
  end = self->rebases_end;
  p = start;
  done = FALSE;

  details.segment = resin_macho_module_get_nth_segment (self, 0);
  details.offset = 0;
  details.type = 0;
  details.slide = resin_macho_module_get_slide (self);

  while (!done && p != end)
  {
    guint8 opcode = *p & RESIN_REBASE_OPCODE_MASK;
    guint8 immediate = *p & RESIN_REBASE_IMMEDIATE_MASK;

    p++;

    switch (opcode)
    {
      case RESIN_REBASE_OPCODE_DONE:
        done = TRUE;
        break;
      case RESIN_REBASE_OPCODE_SET_TYPE_IMM:
        details.type = immediate;
        break;
      case RESIN_REBASE_OPCODE_SET_SEGMENT_AND_OFFSET_ULEB:
      {
        gint segment_index = immediate;
        details.segment =
            resin_macho_module_get_nth_segment (self, segment_index);
        if (details.segment == NULL)
          return;
        details.offset = resin_read_uleb128 (&p, end);
        break;
      }
      case RESIN_REBASE_OPCODE_ADD_ADDR_ULEB:
        details.offset += resin_read_uleb128 (&p, end);
        break;
      case RESIN_REBASE_OPCODE_ADD_ADDR_IMM_SCALED:
        details.offset += immediate * self->pointer_size;
        break;
      case RESIN_REBASE_OPCODE_DO_REBASE_IMM_TIMES:
      {
        guint8 i;

        for (i = 0; i != immediate; i++)
        {
          if (!func (&details, user_data))
            return;
          details.offset += self->pointer_size;
        }

        break;
      }
      case RESIN_REBASE_OPCODE_DO_REBASE_ULEB_TIMES:
      {
        guint64 count, i;

        count = resin_read_uleb128 (&p, end);
        for (i = 0; i != count; i++)
        {
          if (details.offset >= details.segment->vm_size)
            return;
          if (!func (&details, user_data))
            return;
          details.offset += self->pointer_size;
        }

        break;
      }
      case RESIN_REBASE_OPCODE_DO_REBASE_ADD_ADDR_ULEB:
        if (!func (&details, user_data))
          return;
        details.offset += self->pointer_size + resin_read_uleb128 (&p, end);
        break;
      case RESIN_REBASE_OPCODE_DO_REBASE_ULEB_TIMES_SKIPPING_ULEB:
      {
        gsize count, skip, i;

        count = resin_read_uleb128 (&p, end);
        skip = resin_read_uleb128 (&p, end);
        for (i = 0; i != count; ++i)
        {
          if (details.offset >= details.segment->vm_size)
            return;
          if (!func (&details, user_data))
            return;
          details.offset += self->pointer_size + skip;
        }

        break;
      }
      default:
        return;
    }
  }
}

/**
 * resin_macho_module_enumerate_binds:
 * @self: module
 * @func: (scope call): function called with each bind
 * @user_data: data to pass to @func
 *
 * Enumerates binds of the module.
 */
void
resin_macho_module_enumerate_binds (ResinMachoModule * self,
                                  ResinFoundMachoBindFunc func,
                                  gpointer user_data)
{
  const guint8 * start, * end, * p;
  gboolean done;
  ResinMachoBindDetails details;

  if (RESIN_MACHO_MODULE_HAS_HEADER_ONLY (self) ||
      !resin_macho_module_ensure_image_loaded (self, NULL))
  {
    return;
  }

  start = self->binds;
  end = self->binds_end;
  p = start;
  done = FALSE;

  details.segment = resin_macho_module_get_nth_segment (self, 0);
  details.offset = 0;
  details.type = 0;
  details.library_ordinal = 0;
  details.symbol_name = NULL;
  details.symbol_flags = 0;
  details.addend = 0;
  details.threaded_table_size = 0;

  while (!done && p != end)
  {
    guint8 opcode = *p & RESIN_BIND_OPCODE_MASK;
    guint8 immediate = *p & RESIN_BIND_IMMEDIATE_MASK;

    p++;

    switch (opcode)
    {
      case RESIN_BIND_OPCODE_DONE:
        done = TRUE;
        break;
      case RESIN_BIND_OPCODE_SET_DYLIB_ORDINAL_IMM:
        details.library_ordinal = immediate;
        break;
      case RESIN_BIND_OPCODE_SET_DYLIB_ORDINAL_ULEB:
        details.library_ordinal = resin_read_uleb128 (&p, end);
        break;
      case RESIN_BIND_OPCODE_SET_DYLIB_SPECIAL_IMM:
        if (immediate == 0)
        {
          details.library_ordinal = 0;
        }
        else
        {
          gint8 value = RESIN_BIND_OPCODE_MASK | immediate;
          details.library_ordinal = value;
        }
        break;
      case RESIN_BIND_OPCODE_SET_SYMBOL_TRAILING_FLAGS_IMM:
        details.symbol_name = (gchar *) p;
        details.symbol_flags = immediate;
        p = memchr (p, '\0', end - p);
        if (p == NULL)
          return;
        p++;
        break;
      case RESIN_BIND_OPCODE_SET_TYPE_IMM:
        details.type = immediate;
        break;
      case RESIN_BIND_OPCODE_SET_ADDEND_SLEB:
        details.addend = resin_read_sleb128 (&p, end);
        break;
      case RESIN_BIND_OPCODE_SET_SEGMENT_AND_OFFSET_ULEB:
      {
        gint segment_index = immediate;
        details.segment =
            resin_macho_module_get_nth_segment (self, segment_index);
        if (details.segment == NULL)
          return;
        details.offset = resin_read_uleb128 (&p, end);
        break;
      }
      case RESIN_BIND_OPCODE_ADD_ADDR_ULEB:
        details.offset += resin_read_uleb128 (&p, end);
        break;
      case RESIN_BIND_OPCODE_DO_BIND:
        if (!func (&details, user_data))
          return;
        details.offset += self->pointer_size;
        break;
      case RESIN_BIND_OPCODE_DO_BIND_ADD_ADDR_ULEB:
        if (!func (&details, user_data))
          return;
        details.offset += self->pointer_size + resin_read_uleb128 (&p, end);
        break;
      case RESIN_BIND_OPCODE_DO_BIND_ADD_ADDR_IMM_SCALED:
        if (!func (&details, user_data))
          return;
        details.offset += self->pointer_size + (immediate * self->pointer_size);
        break;
      case RESIN_BIND_OPCODE_DO_BIND_ULEB_TIMES_SKIPPING_ULEB:
      {
        guint64 count, skip, i;

        count = resin_read_uleb128 (&p, end);
        skip = resin_read_uleb128 (&p, end);
        for (i = 0; i != count; ++i)
        {
          if (details.offset >= details.segment->vm_size)
            return;
          if (!func (&details, user_data))
            return;
          details.offset += self->pointer_size + skip;
        }

        break;
      }
      case RESIN_BIND_OPCODE_THREADED:
      {
        switch (immediate)
        {
          case RESIN_BIND_SUBOPCODE_THREADED_SET_BIND_ORDINAL_TABLE_SIZE_ULEB:
          {
            guint64 size;

            size = resin_read_uleb128 (&p, end);
            if (size > G_MAXUINT16)
              return;

            details.type = RESIN_MACHO_BIND_THREADED_TABLE;
            details.threaded_table_size = size;

            if (!func (&details, user_data))
              return;

            break;
          }
          case RESIN_BIND_SUBOPCODE_THREADED_APPLY:
          {
            details.type = RESIN_MACHO_BIND_THREADED_ITEMS;

            if (!func (&details, user_data))
              return;

            break;
          }
          default:
            return;
        }

        break;
      }
      default:
        return;
    }
  }
}

/**
 * resin_macho_module_enumerate_lazy_binds:
 * @self: module
 * @func: (scope call): function called with each lazy bind
 * @user_data: data to pass to @func
 *
 * Enumerates lazy binds of the module.
 */
void
resin_macho_module_enumerate_lazy_binds (ResinMachoModule * self,
                                       ResinFoundMachoBindFunc func,
                                       gpointer user_data)
{
  const guint8 * start, * end, * p;
  ResinMachoBindDetails details;

  if (RESIN_MACHO_MODULE_HAS_HEADER_ONLY (self) ||
      !resin_macho_module_ensure_image_loaded (self, NULL))
  {
    return;
  }

  start = self->lazy_binds;
  end = self->lazy_binds_end;
  p = start;

  details.segment = resin_macho_module_get_nth_segment (self, 0);
  details.offset = 0;
  details.type = RESIN_MACHO_BIND_POINTER;
  details.library_ordinal = 0;
  details.symbol_name = NULL;
  details.symbol_flags = 0;
  details.addend = 0;

  while (p != end)
  {
    guint8 opcode = *p & RESIN_BIND_OPCODE_MASK;
    guint8 immediate = *p & RESIN_BIND_IMMEDIATE_MASK;

    p++;

    switch (opcode)
    {
      case RESIN_BIND_OPCODE_DONE:
        break;
      case RESIN_BIND_OPCODE_SET_DYLIB_ORDINAL_IMM:
        details.library_ordinal = immediate;
        break;
      case RESIN_BIND_OPCODE_SET_DYLIB_ORDINAL_ULEB:
        details.library_ordinal = resin_read_uleb128 (&p, end);
        break;
      case RESIN_BIND_OPCODE_SET_DYLIB_SPECIAL_IMM:
        if (immediate == 0)
        {
          details.library_ordinal = 0;
        }
        else
        {
          gint8 value = RESIN_BIND_OPCODE_MASK | immediate;
          details.library_ordinal = value;
        }
        break;
      case RESIN_BIND_OPCODE_SET_SYMBOL_TRAILING_FLAGS_IMM:
        details.symbol_name = (gchar *) p;
        details.symbol_flags = immediate;
        p = memchr (p, '\0', end - p);
        if (p == NULL)
          return;
        p++;
        break;
      case RESIN_BIND_OPCODE_SET_TYPE_IMM:
        details.type = immediate;
        break;
      case RESIN_BIND_OPCODE_SET_ADDEND_SLEB:
        details.addend = resin_read_sleb128 (&p, end);
        break;
      case RESIN_BIND_OPCODE_SET_SEGMENT_AND_OFFSET_ULEB:
      {
        gint segment_index = immediate;
        details.segment =
            resin_macho_module_get_nth_segment (self, segment_index);
        if (details.segment == NULL)
          return;
        details.offset = resin_read_uleb128 (&p, end);
        break;
      }
      case RESIN_BIND_OPCODE_ADD_ADDR_ULEB:
        details.offset += resin_read_uleb128 (&p, end);
        break;
      case RESIN_BIND_OPCODE_DO_BIND:
        if (!func (&details, user_data))
          return;
        details.offset += self->pointer_size;
        break;
      case RESIN_BIND_OPCODE_DO_BIND_ADD_ADDR_ULEB:
      case RESIN_BIND_OPCODE_DO_BIND_ADD_ADDR_IMM_SCALED:
      case RESIN_BIND_OPCODE_DO_BIND_ULEB_TIMES_SKIPPING_ULEB:
      default:
        return;
    }
  }
}

static void
resin_macho_module_enumerate_chained_binds (ResinMachoModule * self,
                                          ResinFoundMachoBindFunc func,
                                          gpointer user_data)
{
  ResinEmitImportContext * ctx = user_data;

  g_assert (ctx->resolver != NULL);

  if (RESIN_MACHO_MODULE_HAS_HEADER_ONLY (self))
    return;

  resin_macho_module_enumerate_chained_fixups (self,
      (ResinFoundMachoChainedFixupsFunc) resin_emit_chained_imports,
      ctx);
}

static gboolean
resin_emit_chained_imports (const ResinMachoChainedFixupsDetails * details,
                          ResinEmitImportContext * ctx)
{
  ResinMachoModule * self = ctx->module;
  const guint8 * fixups_start, * fixups_end;
  gpointer malloc_data;
  const ResinChainedFixupsHeader * fixups_header;
  const gchar * symbols;
  GHashTable * targets;
  guint imp_index;
  const ResinChainedStartsInImage * image_starts;
  gsize slide;
  guint seg_index;

  resin_macho_module_read_and_assign (self, details->vm_address, details->size,
      &fixups_start, &fixups_end, &malloc_data);
  if (fixups_start == NULL)
    return ctx->carry_on;

  fixups_header = (const ResinChainedFixupsHeader *) fixups_start;

  symbols = (const gchar *) fixups_start + fixups_header->symbols_offset;
  targets = g_hash_table_new_full (g_direct_hash, g_direct_equal, NULL, g_free);

  for (imp_index = 0; imp_index != fixups_header->imports_count; imp_index++)
  {
    guint name_offset;
    gint8 lib_ordinal;
    ResinImportDetails * d;
    gpointer key;

    switch (fixups_header->imports_format)
    {
      case RESIN_CHAINED_IMPORT:
      {
        const ResinChainedImport * imports = (const ResinChainedImport *)
            (fixups_start + fixups_header->imports_offset);
        const ResinChainedImport * import = &imports[imp_index];

        name_offset = import->name_offset;
        lib_ordinal = import->lib_ordinal;

        break;
      }
      case RESIN_CHAINED_IMPORT_ADDEND:
      {
        const ResinChainedImportAddend * imports =
            (const ResinChainedImportAddend *) (fixups_start +
                fixups_header->imports_offset);
        const ResinChainedImportAddend * import = &imports[imp_index];

        name_offset = import->name_offset;
        lib_ordinal = import->lib_ordinal;

        break;
      }
      case RESIN_CHAINED_IMPORT_ADDEND64:
      {
        const ResinChainedImportAddend64 * imports =
            (const ResinChainedImportAddend64 *) (fixups_start +
                fixups_header->imports_offset);
        const ResinChainedImportAddend64 * import = &imports[imp_index];

        name_offset = import->name_offset;
        lib_ordinal = import->lib_ordinal;

        break;
      }
      default:
        goto skip;
    }

    d = g_new (ResinImportDetails, 1);
    d->type = RESIN_IMPORT_UNKNOWN;
    d->name = symbols + name_offset;
    d->module = resin_macho_module_get_dependency_by_ordinal (self, lib_ordinal);
    d->address = ctx->resolver (d->module, d->name, ctx->user_data);
    d->slot = 0;

    key = GSIZE_TO_POINTER (resin_strip_code_address (d->address));

    g_hash_table_replace (targets, key, d);
  }

  image_starts = (const ResinChainedStartsInImage *) (fixups_start +
      fixups_header->starts_offset);

  slide = resin_macho_module_get_slide (self);

  for (seg_index = 0; seg_index != image_starts->seg_count; seg_index++)
  {
    const guint seg_offset = image_starts->seg_info_offset[seg_index];
    const ResinChainedStartsInSegment * seg_starts;
    const ResinMachoSegment * current_seg;
    guint16 page_index;

    if (seg_offset == 0)
      continue;

    seg_starts = (const ResinChainedStartsInSegment *)
        ((const guint8 *) image_starts + seg_offset);

    current_seg = resin_macho_module_get_nth_segment (self, seg_index);

    for (page_index = 0; page_index != seg_starts->page_count; page_index++)
    {
      guint16 start;
      ResinAddress page_address;
      const guint8 * page_start, * page_end, * cursor;
      gpointer page_malloc_data;

      start = seg_starts->page_start[page_index];
      if (start == RESIN_CHAINED_PTR_START_NONE)
        continue;

      page_address = current_seg->vm_address +
          (page_index * seg_starts->page_size) + start + slide;

      resin_macho_module_read_and_assign (self, page_address,
          seg_starts->page_size - start, &page_start, &page_end,
          &page_malloc_data);
      if (page_start == NULL)
        continue;

      cursor = page_start;

      for (; cursor != page_end; cursor += GLIB_SIZEOF_VOID_P)
      {
        ResinAddress candidate = *(guint64 *) cursor;
        gpointer key;
        ResinImportDetails * d;

        if (candidate == 0)
          continue;

        key = GSIZE_TO_POINTER (resin_strip_code_address (candidate));

        d = g_hash_table_lookup (targets, key);
        if (d == NULL)
          continue;

        d->slot = page_address + (cursor - page_start);

        ctx->carry_on = ctx->func (d, ctx->user_data);
        if (!ctx->carry_on)
          break;
      }

      g_free (page_malloc_data);

      if (!ctx->carry_on)
        break;
    }

    if (!ctx->carry_on)
      break;
  }

skip:
  g_hash_table_unref (targets);
  g_free (malloc_data);

  return ctx->carry_on;
}

void
resin_macho_module_query_tlv_parameters (ResinMachoModule * self,
                                       ResinMachoTlvParameters * params)
{
  ResinMachHeader32 * header;
  guint32 flags;
  ResinQueryTlvParamsContext ctx;

  params->num_descriptors = 0;
  params->descriptors_offset = 0;
  params->data_offset = 0;
  params->data_size = 0;
  params->bss_size = 0;

  if (!resin_macho_module_ensure_image_loaded (self, NULL))
    return;

  header = self->image->data;

  if (header->magic == RESIN_MH_MAGIC_32)
    flags = header->flags;
  else
    flags = ((ResinMachHeader64 *) header)->flags;
  if ((flags & RESIN_MH_HAS_TLV_DESCRIPTORS) == 0)
    return;

  ctx.header = header;
  ctx.params = params;
  resin_macho_module_enumerate_sections (self, resin_collect_tlv_params, &ctx);
}

static gboolean
resin_collect_tlv_params (const ResinMachoSectionDetails * section,
                        gpointer user_data)
{
  ResinQueryTlvParamsContext * ctx = user_data;
  ResinMachoTlvParameters * params = ctx->params;

  switch (section->flags & RESIN_SECTION_TYPE_MASK)
  {
    case RESIN_S_THREAD_LOCAL_VARIABLES:
    {
      gsize descriptor_size = (ctx->header->magic == RESIN_MH_MAGIC_64)
          ? sizeof (ResinTlvThunk64)
          : sizeof (ResinTlvThunk32);
      params->num_descriptors = section->size / descriptor_size;
      params->descriptors_offset = section->file_offset;
      break;
    }
    case RESIN_S_THREAD_LOCAL_REGULAR:
      params->data_offset = section->file_offset;
      params->data_size = section->size;
      break;
    case RESIN_S_THREAD_LOCAL_ZEROFILL:
      params->bss_size = section->size;
      break;
    default:
      break;
  }

  return TRUE;
}

/**
 * resin_macho_module_enumerate_tlv_descriptors:
 * @self: module
 * @func: (scope call): function called with each TLV descriptor
 * @user_data: data to pass to @func
 *
 * Enumerates TLV descriptors of the module.
 */
void
resin_macho_module_enumerate_tlv_descriptors (
    ResinMachoModule * self,
    ResinFoundMachoTlvDescriptorFunc func,
    gpointer user_data)
{
  ResinMachoTlvParameters tlv;
  gconstpointer descriptors;
  gsize i;
  guint32 format;

  resin_macho_module_query_tlv_parameters (self, &tlv);
  if (tlv.num_descriptors == 0)
    return;

  descriptors =
      (const guint8 *) self->image->data + tlv.descriptors_offset;
  format = ((ResinMachHeader32 *) self->image->data)->magic;

  for (i = 0; i != tlv.num_descriptors; i++)
  {
    ResinMachoTlvDescriptorDetails details;

    if (format == RESIN_MH_MAGIC_32)
    {
      const ResinTlvThunk32 * d = &((const ResinTlvThunk32 *) descriptors)[i];
      details.file_offset =
          tlv.descriptors_offset + (i * sizeof (ResinTlvThunk32));
      details.thunk = d->thunk;
      details.key = d->key;
      details.offset = d->offset;
    }
    else
    {
      const ResinTlvThunk64 * d = &((const ResinTlvThunk64 *) descriptors)[i];
      details.file_offset =
          tlv.descriptors_offset + (i * sizeof (ResinTlvThunk64));
      details.thunk = d->thunk;
      details.key = d->key;
      details.offset = d->offset;
    }

    if (!func (&details, user_data))
      return;
  }
}

/**
 * resin_macho_module_enumerate_init_pointers:
 * @self: module
 * @func: (scope call): function called with each init pointer
 * @user_data: data to pass to @func
 *
 * Enumerates initialization pointers of the module.
 */
void
resin_macho_module_enumerate_init_pointers (ResinMachoModule * self,
                                          ResinFoundMachoInitPointersFunc func,
                                          gpointer user_data)
{
  ResinEmitInitPointersContext ctx;

  if (RESIN_MACHO_MODULE_HAS_HEADER_ONLY (self) ||
      !resin_macho_module_ensure_image_loaded (self, NULL))
  {
    return;
  }

  ctx.func = func;
  ctx.user_data = user_data;
  ctx.pointer_size = self->pointer_size;
  resin_macho_module_enumerate_sections (self, resin_emit_section_init_pointers,
      &ctx);
}

/**
 * resin_macho_module_enumerate_init_offsets:
 * @self: module
 * @func: (scope call): function called with each init offset
 * @user_data: data to pass to @func
 *
 * Enumerates initialization offsets of the module.
 */
void
resin_macho_module_enumerate_init_offsets (ResinMachoModule * self,
                                         ResinFoundMachoInitOffsetsFunc func,
                                         gpointer user_data)
{
  ResinEmitInitOffsetsContext ctx;

  if (RESIN_MACHO_MODULE_HAS_HEADER_ONLY (self) ||
      !resin_macho_module_ensure_image_loaded (self, NULL))
  {
    return;
  }

  ctx.func = func;
  ctx.user_data = user_data;
  resin_macho_module_enumerate_sections (self, resin_emit_section_init_offsets,
      &ctx);
}

/**
 * resin_macho_module_enumerate_term_pointers:
 * @self: module
 * @func: (scope call): function called with each term pointer
 * @user_data: data to pass to @func
 *
 * Enumerates termination pointers of the module.
 */
void
resin_macho_module_enumerate_term_pointers (ResinMachoModule * self,
                                          ResinFoundMachoTermPointersFunc func,
                                          gpointer user_data)
{
  ResinEmitTermPointersContext ctx;

  if (RESIN_MACHO_MODULE_HAS_HEADER_ONLY (self) ||
      !resin_macho_module_ensure_image_loaded (self, NULL))
  {
    return;
  }

  ctx.func = func;
  ctx.user_data = user_data;
  ctx.pointer_size = self->pointer_size;
  resin_macho_module_enumerate_sections (self, resin_emit_section_term_pointers,
      &ctx);
}

static gboolean
resin_emit_section_init_pointers (const ResinMachoSectionDetails * details,
                                gpointer user_data)
{
  if ((details->flags & RESIN_SECTION_TYPE_MASK) == RESIN_S_MOD_INIT_FUNC_POINTERS)
  {
    ResinEmitInitPointersContext * ctx = user_data;
    ResinMachoInitPointersDetails d;

    d.address = details->vm_address;
    d.count = details->size / ctx->pointer_size;

    return ctx->func (&d, ctx->user_data);
  }

  return TRUE;
}

static gboolean
resin_emit_section_init_offsets (const ResinMachoSectionDetails * details,
                               gpointer user_data)
{
  if ((details->flags & RESIN_SECTION_TYPE_MASK) == RESIN_S_INIT_FUNC_OFFSETS)
  {
    ResinEmitInitOffsetsContext * ctx = user_data;
    ResinMachoInitOffsetsDetails d;

    d.address = details->vm_address;
    d.count = details->size / sizeof (guint32);

    return ctx->func (&d, ctx->user_data);
  }

  return TRUE;
}

static gboolean
resin_emit_section_term_pointers (const ResinMachoSectionDetails * details,
                                gpointer user_data)
{
  if ((details->flags & RESIN_SECTION_TYPE_MASK) == RESIN_S_MOD_TERM_FUNC_POINTERS)
  {
    ResinEmitTermPointersContext * ctx = user_data;
    ResinMachoTermPointersDetails d;

    d.address = details->vm_address;
    d.count = details->size / ctx->pointer_size;

    return ctx->func (&d, ctx->user_data);
  }

  return TRUE;
}

/**
 * resin_macho_module_enumerate_dependencies:
 * @self: module
 * @func: (scope call): function called with each dependency
 * @user_data: data to pass to @func
 *
 * Enumerates dependencies of the module.
 */
void
resin_macho_module_enumerate_dependencies (ResinMachoModule * self,
                                         ResinFoundDependencyFunc func,
                                         gpointer user_data)
{
  guint i;

  if (!resin_macho_module_ensure_image_loaded (self, NULL))
    return;

  for (i = 0; i != self->dependencies->len; i++)
  {
    const ResinDependencyDetails * d =
        &g_array_index (self->dependencies, ResinDependencyDetails, i);

    if (!func (d, user_data))
      return;
  }
}

/**
 * resin_macho_module_enumerate_function_starts:
 * @self: module
 * @func: (scope call): function called with each function start
 * @user_data: data to pass to @func
 *
 * Enumerates function starts of the module.
 */
void
resin_macho_module_enumerate_function_starts (
    ResinMachoModule * self,
    ResinFoundMachoFunctionStartsFunc func,
    gpointer user_data)
{
  ResinMachoModuleImage * image;
  const ResinMachHeader32 * header;
  gconstpointer command;
  gsize command_index;

  if (!resin_macho_module_ensure_image_loaded (self, NULL))
    return;

  image = self->image;

  header = (ResinMachHeader32 *) image->data;
  if (header->magic == RESIN_MH_MAGIC_32)
    command = (ResinMachHeader32 *) image->data + 1;
  else
    command = (ResinMachHeader64 *) image->data + 1;
  for (command_index = 0; command_index != header->ncmds; command_index++)
  {
    const ResinLoadCommand * lc = command;

    if (lc->cmd == RESIN_LC_FUNCTION_STARTS &&
        resin_macho_module_image_has_linkedit_data (image, command))
    {
      const ResinLinkeditDataCommand * starts = command;
      ResinAddress linkedit;
      ResinMachoFunctionStartsDetails details;

      if (!resin_find_linkedit (image->data, image->size, &linkedit))
        return;

      linkedit += resin_macho_module_get_slide (self);

      details.vm_address = linkedit + starts->dataoff;
      details.file_offset = starts->dataoff;
      details.size = starts->datasize;

      if (!func (&details, user_data))
        return;
    }

    command = (const guint8 *) command + lc->cmdsize;
  }
}

const gchar *
resin_macho_module_get_dependency_by_ordinal (ResinMachoModule * self,
                                            gint ordinal)
{
  gint i;

  if (!resin_macho_module_ensure_image_loaded (self, NULL))
    return NULL;

  switch (ordinal)
  {
    case RESIN_BIND_SPECIAL_DYLIB_SELF:
      return self->name;
    case RESIN_BIND_SPECIAL_DYLIB_MAIN_EXECUTABLE:
    case RESIN_BIND_SPECIAL_DYLIB_FLAT_LOOKUP:
    case RESIN_BIND_SPECIAL_DYLIB_WEAK_LOOKUP:
      return NULL;
  }

  i = ordinal - 1;

  if (i < 0 || i >= (gint) self->dependencies->len)
    return NULL;

  return g_array_index (self->dependencies, ResinDependencyDetails, i).name;
}

gboolean
resin_macho_module_ensure_image_loaded (ResinMachoModule * self,
                                      GError ** error)
{
  if (self->image != NULL)
    return TRUE;

  return resin_macho_module_load_image_from_memory (self, error);
}

void
resin_macho_threaded_item_parse (guint64 value,
                               ResinMachoThreadedItem * result)
{
  result->is_authenticated      = (value >> 63) & 1;
  result->type                  = (value >> 62) & 1;
  result->delta                 = (value >> 51) & RESIN_INT11_MASK;
  result->key                   = (value >> 49) & RESIN_INT2_MASK;
  result->has_address_diversity = (value >> 48) & 1;
  result->diversity             = (value >> 32) & RESIN_INT16_MASK;

  if (result->type == RESIN_MACHO_THREADED_BIND)
  {
    result->bind_ordinal = value & RESIN_INT16_MASK;
  }
  else if (result->type == RESIN_MACHO_THREADED_REBASE)
  {
    if (result->is_authenticated)
    {
      result->rebase_address = value & RESIN_INT32_MASK;
    }
    else
    {
      guint64 top_8_bits, bottom_43_bits, sign_bits;
      gboolean sign_bit_set;

      top_8_bits = (value << 13) & G_GUINT64_CONSTANT (0xff00000000000000);
      bottom_43_bits = value     & G_GUINT64_CONSTANT (0x000007ffffffffff);

      sign_bit_set = (value >> 42) & 1;
      if (sign_bit_set)
        sign_bits = G_GUINT64_CONSTANT (0x00fff80000000000);
      else
        sign_bits = 0;

      result->rebase_address = top_8_bits | sign_bits | bottom_43_bits;
    }
  }
}

static gboolean
resin_macho_module_load_image_from_filesystem (ResinMachoModule * self,
                                             const gchar * path,
                                             GError ** error)
{
  gboolean success;
  GMappedFile * file;
  gsize size, size_in_pages, page_size;
  gpointer data;
  GBytes * blob;

  file = g_mapped_file_new (path, FALSE, NULL);
  if (file == NULL)
    goto not_found;

  size = g_mapped_file_get_length (file);
  page_size = resin_query_page_size ();
  size_in_pages = size / page_size;
  if (size % page_size != 0)
    size_in_pages++;

  data = resin_memory_allocate (NULL, size_in_pages * page_size, page_size,
      RESIN_PAGE_RW);
  memcpy (data, g_mapped_file_get_contents (file), size);

  g_clear_pointer (&file, g_mapped_file_unref);

  blob = resin_page_allocation_new_bytes (data, size, size_in_pages * page_size);

  success = resin_macho_module_load_image_from_blob (self, blob, error);

  g_bytes_unref (blob);

  return success;

not_found:
  {
    g_set_error (error, RESIN_ERROR, RESIN_ERROR_NOT_FOUND,
        "Module not found at \"%s\"", path);
    return FALSE;
  }
}

static gboolean
resin_macho_module_load_image_header_from_filesystem (ResinMachoModule * self,
                                                    const gchar * path,
                                                    GError ** error)
{
  gboolean success;
  GMappedFile * file;
  const guint8 * contents;
  gsize file_size, page_size;
  gpointer data;
  gsize data_size, header_size, cursor;
  gboolean is_fat;
  gsize size_in_pages;
  GBytes * blob;

  file = g_mapped_file_new (path, FALSE, NULL);
  if (file == NULL)
    goto not_found;
  contents = (const guint8 *) g_mapped_file_get_contents (file);
  file_size = g_mapped_file_get_length (file);

  page_size = resin_query_page_size ();
  data = resin_memory_allocate (NULL, page_size, page_size, RESIN_PAGE_RW);
  data_size = page_size;

  header_size = 0;
  cursor = 0;
  do
  {
    gsize available;
    gsize header_offset = 0;

    if (cursor >= file_size)
      goto invalid_image;
    available = MIN (file_size - cursor, page_size);

    memcpy (data, contents + cursor, available);
    if (!resin_macho_module_get_header_offset_size (self, data, available,
        &header_offset, &header_size, error))
    {
      goto propagate_error;
    }

    cursor += header_offset;
    is_fat = header_offset > 0;
  }
  while (is_fat);

  if (header_size > file_size - cursor)
    goto invalid_image;

  size_in_pages = header_size / page_size;
  if (header_size % page_size != 0)
    size_in_pages++;

  if (size_in_pages != 1)
  {
    resin_memory_free (data, data_size);
    data_size = size_in_pages * page_size;
    data = resin_memory_allocate (NULL, data_size, page_size, RESIN_PAGE_RW);
  }

  memcpy (data, contents + cursor, header_size);

  g_clear_pointer (&file, g_mapped_file_unref);

  blob = resin_page_allocation_new_bytes (data, header_size, data_size);

  success = resin_macho_module_load_image_from_blob (self, blob, error);

  g_bytes_unref (blob);

  return success;

not_found:
  {
    g_set_error (error, RESIN_ERROR, RESIN_ERROR_NOT_FOUND,
        "Module not found at \"%s\"", path);
    return FALSE;
  }
invalid_image:
  {
    g_set_error (error, RESIN_ERROR, RESIN_ERROR_INVALID_ARGUMENT,
        "Invalid Mach-O image");
    goto propagate_error;
  }
propagate_error:
  {
    resin_memory_free (data, data_size);
    g_mapped_file_unref (file);
    return FALSE;
  }
}

static gboolean
resin_macho_module_get_header_offset_size (ResinMachoModule * self,
                                         gpointer data,
                                         gsize data_size,
                                         gsize * out_offset,
                                         gsize * out_size,
                                         GError ** error)
{
  ResinFatHeader * fat_header;
  gpointer data_end;
  gboolean found;

  fat_header = data;
  data_end = (guint8 *) data + data_size;

  found = FALSE;
  switch (fat_header->magic)
  {
    case RESIN_FAT_CIGAM_32:
    {
      guint32 count, i;

      count = GUINT32_FROM_BE (fat_header->nfat_arch);
      for (i = 0; i != count && !found; i++)
      {
        ResinFatArch32 * fat_arch;
        guint32 offset;
        ResinMachoCpuType cpu_type;
        ResinMachoCpuSubtype cpu_subtype;

        fat_arch = ((ResinFatArch32 *) (fat_header + 1)) + i;
        if ((gpointer) (fat_arch + 1) > data_end)
          goto invalid_blob;

        offset = GUINT32_FROM_BE (fat_arch->offset);
        cpu_type = GUINT32_FROM_BE (fat_arch->cputype);
        cpu_subtype = GUINT32_FROM_BE (fat_arch->cpusubtype);

        found = resin_macho_module_can_load (self, cpu_type, cpu_subtype);
        if (found)
        {
          *out_offset = offset;
          *out_size = (resin_pointer_size_from_cpu_type (cpu_type) == 8)
              ? sizeof (ResinMachHeader64)
              : sizeof (ResinMachHeader32);
        }
      }

      break;
    }
    case RESIN_MH_MAGIC_32:
    {
      ResinMachHeader32 * header = data;

      if ((gpointer) (header + 1) > data_end)
        goto invalid_blob;

      found = resin_macho_module_can_load (self, header->cputype,
          header->cpusubtype);
      if (found)
      {
        *out_offset = 0;
        *out_size = sizeof (ResinMachHeader32) + header->sizeofcmds;
      }

      break;
    }
    case RESIN_MH_MAGIC_64:
    {
      ResinMachHeader64 * header = data;

      if ((gpointer) (header + 1) > data_end)
        goto invalid_blob;

      found = resin_macho_module_can_load (self, header->cputype,
          header->cpusubtype);
      if (found)
      {
        *out_offset = 0;
        *out_size = sizeof (ResinMachHeader64) + header->sizeofcmds;
      }

      break;
    }
    default:
      goto invalid_blob;
  }

  if (!found)
    goto incompatible_image;

  return TRUE;

invalid_blob:
  {
    g_set_error (error, RESIN_ERROR, RESIN_ERROR_INVALID_ARGUMENT,
        "Invalid Mach-O image");
    return FALSE;
  }
incompatible_image:
  {
    g_set_error (error, RESIN_ERROR, RESIN_ERROR_INVALID_ARGUMENT,
        "Incompatible Mach-O image");
    return FALSE;
  }
}

static gboolean
resin_macho_module_load_image_from_blob (ResinMachoModule * self,
                                       GBytes * blob,
                                       GError ** error)
{
  ResinMachoModuleImage * image;
  guint8 * blob_start, * blob_end;
  gsize blob_size;
  gsize page_size;
  gboolean is_page_aligned;
  gpointer data;
  gsize size;
  guint32 magic;

  image = resin_macho_module_image_new ();
  image->bytes = g_bytes_ref (blob);

  blob_start = (guint8 *) g_bytes_get_data (blob, &blob_size);
  blob_end = blob_start + blob_size;

  page_size = resin_query_page_size ();
  is_page_aligned = (GPOINTER_TO_SIZE (blob_start) % page_size) == 0;
  if (!is_page_aligned)
  {
    gsize size_in_pages;
    gpointer copy;

    size_in_pages = blob_size / page_size;
    if (blob_size % page_size != 0)
      size_in_pages++;

    copy = resin_memory_allocate (NULL, size_in_pages * page_size, page_size,
        RESIN_PAGE_RW);
    memcpy (copy, blob_start, blob_size);

    blob = resin_page_allocation_new_bytes (copy, blob_size,
        size_in_pages * page_size);
    blob_start = copy;
    blob_end = blob_start + blob_size;

    g_bytes_unref (image->bytes);
    image->bytes = blob;
  }

  data = blob_start;
  size = blob_size;

  if (blob_size < 4)
    goto invalid_blob;
  magic = *((guint32 *) data);

  if (magic == RESIN_FAT_CIGAM_32)
  {
    ResinFatHeader * fat_header;
    guint32 count, i;
    gboolean found;

    fat_header = (ResinFatHeader *) blob_start;

    count = GUINT32_FROM_BE (fat_header->nfat_arch);
    found = FALSE;
    for (i = 0; i != count && !found; i++)
    {
      ResinFatArch32 * fat_arch;
      ResinMachoCpuType cpu_type;
      ResinMachoCpuSubtype cpu_subtype;

      fat_arch = ((ResinFatArch32 *) (fat_header + 1)) + i;
      if ((guint8 *) (fat_arch + 1) > blob_end)
        goto invalid_blob;

      cpu_type = GUINT32_FROM_BE (fat_arch->cputype);
      cpu_subtype = GUINT32_FROM_BE (fat_arch->cpusubtype);

      found = resin_macho_module_can_load (self, cpu_type, cpu_subtype);
      if (found)
      {
        guint32 offset = GUINT32_FROM_BE (fat_arch->offset);

        size = GUINT32_FROM_BE (fat_arch->size);
        if (offset > blob_size || size > blob_size - offset)
          goto invalid_blob;

        data = blob_start + offset;
      }
    }

    if (!found)
      goto incompatible_image;

    if ((guint8 *) data + 4 > blob_end)
      goto invalid_blob;
    magic = *((guint32 *) data);
  }

  switch (magic)
  {
    case RESIN_MH_MAGIC_32:
    {
      ResinMachHeader32 * header = data;

      if ((guint8 *) (header + 1) > blob_end)
        goto invalid_blob;

      if (!resin_macho_module_can_load (self, header->cputype,
          header->cpusubtype))
      {
        goto incompatible_image;
      }

      break;
    }
    case RESIN_MH_MAGIC_64:
    {
      ResinMachHeader64 * header = data;

      if ((guint8 *) (header + 1) > blob_end)
        goto invalid_blob;

      if (!resin_macho_module_can_load (self, header->cputype,
          header->cpusubtype))
      {
        goto incompatible_image;
      }

      break;
    }
    default:
      goto invalid_blob;
  }

  image->data = data;
  image->size = size;
  image->linkedit = data;

  return resin_macho_module_take_image (self, image, error);

invalid_blob:
  {
    resin_macho_module_image_free (image);

    g_set_error (error, RESIN_ERROR, RESIN_ERROR_INVALID_ARGUMENT,
        "Invalid Mach-O image");
    return FALSE;
  }
incompatible_image:
  {
    resin_macho_module_image_free (image);

    g_set_error (error, RESIN_ERROR, RESIN_ERROR_INVALID_ARGUMENT,
        "Incompatible Mach-O image");
    return FALSE;
  }
}

static gboolean
resin_macho_module_load_image_from_memory (ResinMachoModule * self,
                                         GError ** error)
{
  guint8 * start, * end;
  gpointer malloc_data;
  ResinMachoModuleImage * image;

  g_assert (self->base_address != 0);

  resin_macho_module_read_and_assign (self, self->base_address,
      RESIN_MAX_MACHO_METADATA_SIZE, (const guint8 **) &start,
      (const guint8 **) &end, &malloc_data);
  if (start == NULL)
    goto invalid_task;

  image = resin_macho_module_image_new ();

  image->data = start;
  image->size = end - start;

  image->malloc_data = malloc_data;

  return resin_macho_module_take_image (self, image, error);

invalid_task:
  {
    g_set_error (error, RESIN_ERROR, RESIN_ERROR_INVALID_ARGUMENT,
        "Process is dead");
    return FALSE;
  }
}

static GBytes *
resin_page_allocation_new_bytes (gpointer data,
                               gsize content_size,
                               gsize allocation_size)
{
  ResinPageAllocation * allocation;

  allocation = g_slice_new (ResinPageAllocation);
  allocation->range.base_address = RESIN_ADDRESS (data);
  allocation->range.size = allocation_size;
  resin_cloak_add_range (&allocation->range);

  return g_bytes_new_with_free_func (data, content_size,
      (GDestroyNotify) resin_page_allocation_free, allocation);
}

static void
resin_page_allocation_free (ResinPageAllocation * self)
{
  resin_memory_free (GSIZE_TO_POINTER (self->range.base_address),
      self->range.size);
  resin_cloak_remove_range (&self->range);

  g_slice_free (ResinPageAllocation, self);
}

static gboolean
resin_macho_module_can_load (ResinMachoModule * self,
                           ResinMachoCpuType cpu_type,
                           ResinMachoCpuSubtype cpu_subtype)
{
  ResinCpuType canonical_cpu_type;
  gboolean allow_any_cpu, allow_any_ptrauth;

  canonical_cpu_type = resin_cpu_type_from_darwin (cpu_type);

  allow_any_cpu = self->cpu_type == RESIN_CPU_INVALID;
  if (allow_any_cpu)
  {
    gboolean is_supported = canonical_cpu_type != RESIN_CPU_INVALID;
    if (!is_supported)
      return FALSE;
  }
  else
  {
    gboolean matches_selected_cpu = canonical_cpu_type == self->cpu_type;
    if (!matches_selected_cpu)
      return FALSE;
  }

  allow_any_ptrauth = self->ptrauth_support == RESIN_PTRAUTH_INVALID;
  if (!allow_any_ptrauth)
  {
    gboolean matches_selected_ptrauth =
        resin_ptrauth_support_from_darwin (cpu_type, cpu_subtype)
        == self->ptrauth_support;
    if (!matches_selected_ptrauth)
      return FALSE;
  }

  return TRUE;
}

static gboolean
resin_macho_module_take_image (ResinMachoModule * self,
                             ResinMachoModuleImage * image,
                             GError ** error)
{
  gboolean success = FALSE;
  const ResinMachHeader32 * header;
  gconstpointer command;
  gsize command_index;
  const ResinLinkeditDataCommand * exports_trie = NULL;

  g_assert (self->image == NULL);
  self->image = image;

  header = (ResinMachHeader32 *) image->data;

  if (!resin_macho_module_check_load_commands (image))
    goto beach;

  self->filetype = header->filetype;

  if (self->cpu_type == RESIN_CPU_INVALID)
    self->cpu_type = resin_cpu_type_from_darwin (header->cputype);

  if (self->ptrauth_support == RESIN_PTRAUTH_INVALID)
  {
    self->ptrauth_support =
        resin_ptrauth_support_from_darwin (header->cputype, header->cpusubtype);
  }

  self->pointer_size = resin_pointer_size_from_cpu_type (header->cputype);

  if (header->magic == RESIN_MH_MAGIC_32)
    command = (ResinMachHeader32 *) image->data + 1;
  else
    command = (ResinMachHeader64 *) image->data + 1;
  for (command_index = 0; command_index != header->ncmds; command_index++)
  {
    const ResinLoadCommand * lc = (ResinLoadCommand *) command;

    switch (lc->cmd)
    {
      case RESIN_LC_ID_DYLIB:
      {
        if (self->name == NULL)
        {
          const ResinDylib * dl = &((ResinDylibCommand *) lc)->dylib;
          const gchar * raw_path;
          guint raw_path_len;

          raw_path = (const gchar *) command + dl->name.offset;
          raw_path_len = lc->cmdsize - dl->name.offset;

          self->name = g_strndup (raw_path, raw_path_len);
        }

        break;
      }
      case RESIN_LC_ID_DYLINKER:
      {
        if (self->name == NULL)
        {
          const ResinDylinkerCommand * dl = (const ResinDylinkerCommand *) lc;
          const gchar * raw_path;
          guint raw_path_len;

          raw_path = (const gchar *) command + dl->name.offset;
          raw_path_len = lc->cmdsize - dl->name.offset;

          self->name = g_strndup (raw_path, raw_path_len);
        }

        break;
      }
      case RESIN_LC_UUID:
      {
        if (self->uuid == NULL)
        {
          const ResinUUIDCommand * uc = command;
          const uint8_t * u = uc->uuid;

          self->uuid = g_strdup_printf ("%02X%02X%02X%02X-%02X%02X-%02X%02X-"
              "%02X%02X-%02X%02X%02X%02X%02X%02X", u[0], u[1], u[2], u[3],
              u[4], u[5], u[6], u[7], u[8], u[9], u[10], u[11], u[12], u[13],
              u[14], u[15]);
        }

        break;
      }
      case RESIN_LC_SOURCE_VERSION:
      {
        if (self->source_version == NULL)
        {
          const ResinSourceVersionCommand * vc = command;
          const guint64 version = vc->version;
          guint a, b, c, d, e;
          GString * s;

          a = (version >> 40) & RESIN_INT24_MASK;
          b = (version >> 30) & RESIN_INT10_MASK;
          c = (version >> 20) & RESIN_INT10_MASK;
          d = (version >> 10) & RESIN_INT10_MASK;
          e = (version >>  0) & RESIN_INT10_MASK;

          s = g_string_sized_new (28);

          g_string_append_printf (s, "%u.%u", a, b);

          if (c != 0 || d != 0 || e != 0)
              g_string_append_printf (s, ".%u", c);

          if (d != 0 || e != 0)
              g_string_append_printf (s, ".%u", d);

          if (e != 0)
              g_string_append_printf (s, ".%u", e);

          self->source_version = g_string_free (s, FALSE);
        }

        break;
      }
      case RESIN_LC_SEGMENT_32:
      case RESIN_LC_SEGMENT_64:
      {
        ResinMachoSegment segment;

        if (lc->cmd == RESIN_LC_SEGMENT_32)
        {
          const ResinSegmentCommand32 * sc = command;

          g_strlcpy (segment.name, sc->segname, sizeof (segment.name));
          segment.vm_address = sc->vmaddr;
          segment.vm_size = sc->vmsize;
          segment.file_offset = sc->fileoff;
          segment.file_size = sc->filesize;
          segment.protection = sc->initprot;
        }
        else
        {
          const ResinSegmentCommand64 * sc = command;

          g_strlcpy (segment.name, sc->segname, sizeof (segment.name));
          segment.vm_address = sc->vmaddr;
          segment.vm_size = sc->vmsize;
          segment.file_offset = sc->fileoff;
          segment.file_size = sc->filesize;
          segment.protection = sc->initprot;
        }

        g_array_append_val (self->segments, segment);

        if (strcmp (segment.name, "__TEXT") == 0)
        {
          self->preferred_address = segment.vm_address;
          self->text_size = segment.vm_size;
        }

        break;
      }
      case RESIN_LC_LOAD_DYLIB:
      case RESIN_LC_LOAD_WEAK_DYLIB:
      case RESIN_LC_REEXPORT_DYLIB:
      case RESIN_LC_LOAD_UPWARD_DYLIB:
      {
        const ResinDylibCommand * dc = command;
        ResinDependencyDetails dep;

        dep.name = (const gchar *) command + dc->dylib.name.offset;
        switch (lc->cmd)
        {
          case RESIN_LC_LOAD_DYLIB:
            dep.type = RESIN_DEPENDENCY_REGULAR;
            break;
          case RESIN_LC_LOAD_WEAK_DYLIB:
            dep.type = RESIN_DEPENDENCY_WEAK;
            break;
          case RESIN_LC_REEXPORT_DYLIB:
            dep.type = RESIN_DEPENDENCY_REEXPORT;
            break;
          case RESIN_LC_LOAD_UPWARD_DYLIB:
            dep.type = RESIN_DEPENDENCY_UPWARD;
            break;
          default:
            g_assert_not_reached ();
        }
        g_array_append_val (self->dependencies, dep);

        if (lc->cmd == RESIN_LC_REEXPORT_DYLIB)
          g_ptr_array_add (self->reexports, (gpointer) dep.name);

        break;
      }
      case RESIN_LC_DYLD_INFO_ONLY:
        self->info = command;
        break;
      case RESIN_LC_DYLD_EXPORTS_TRIE:
        exports_trie = command;
        break;
      case RESIN_LC_SYMTAB:
        self->symtab = command;
        break;
      case RESIN_LC_DYSYMTAB:
        self->dysymtab = command;
        break;
      default:
        break;
    }

    command = (const guint8 *) command + lc->cmdsize;
  }

  resin_macho_module_enumerate_sections (self,
      resin_add_text_range_if_text_section, self->text_ranges);

  if (self->info == NULL)
  {
    if (exports_trie != NULL)
    {
      if (image->linkedit != NULL)
      {
        resin_macho_module_image_resolve_linkedit_range (image,
            exports_trie->dataoff, exports_trie->datasize,
            &self->exports, &self->exports_end);
        self->exports_malloc_data = NULL;
      }
      else
      {
        ResinAddress linkedit;

        if (!resin_find_linkedit (image->data, image->size, &linkedit))
          goto beach;
        linkedit += resin_macho_module_get_slide (self);

        resin_macho_module_read_and_assign (self,
            linkedit + exports_trie->dataoff,
            exports_trie->datasize,
            &self->exports,
            &self->exports_end,
            &self->exports_malloc_data);
      }
    }
  }
  else if (image->linkedit != NULL)
  {
    resin_macho_module_image_resolve_linkedit_range (image,
        self->info->rebase_off, self->info->rebase_size,
        &self->rebases, &self->rebases_end);
    self->rebases_malloc_data = NULL;

    resin_macho_module_image_resolve_linkedit_range (image,
        self->info->bind_off, self->info->bind_size,
        &self->binds, &self->binds_end);
    self->binds_malloc_data = NULL;

    resin_macho_module_image_resolve_linkedit_range (image,
        self->info->lazy_bind_off, self->info->lazy_bind_size,
        &self->lazy_binds, &self->lazy_binds_end);
    self->lazy_binds_malloc_data = NULL;

    resin_macho_module_image_resolve_linkedit_range (image,
        self->info->export_off, self->info->export_size,
        &self->exports, &self->exports_end);
    self->exports_malloc_data = NULL;
  }
  else
  {
    ResinAddress linkedit;

    if (!resin_find_linkedit (image->data, image->size, &linkedit))
      goto beach;
    linkedit += resin_macho_module_get_slide (self);

    resin_macho_module_read_and_assign (self,
        linkedit + self->info->rebase_off,
        self->info->rebase_size,
        &self->rebases,
        &self->rebases_end,
        &self->rebases_malloc_data);

    resin_macho_module_read_and_assign (self,
        linkedit + self->info->bind_off,
        self->info->bind_size,
        &self->binds,
        &self->binds_end,
        &self->binds_malloc_data);

    resin_macho_module_read_and_assign (self,
        linkedit + self->info->lazy_bind_off,
        self->info->lazy_bind_size,
        &self->lazy_binds,
        &self->lazy_binds_end,
        &self->lazy_binds_malloc_data);

    resin_macho_module_read_and_assign (self,
        linkedit + self->info->export_off,
        self->info->export_size,
        &self->exports,
        &self->exports_end,
        &self->exports_malloc_data);
  }

  success = self->segments->len != 0;

beach:
  if (!success)
  {
    self->image = NULL;
    resin_macho_module_image_free (image);

    g_set_error (error, RESIN_ERROR, RESIN_ERROR_INVALID_ARGUMENT,
        "Invalid Mach-O image");
  }

  return success;
}

static gboolean
resin_macho_module_check_load_commands (const ResinMachoModuleImage * image)
{
  const ResinMachHeader32 * header = image->data;
  gsize header_size;
  gboolean is_local_memory;
  const guint8 * cursor, * end;
  guint32 i;

  header_size = (header->magic == RESIN_MH_MAGIC_32)
      ? sizeof (ResinMachHeader32)
      : sizeof (ResinMachHeader64);

  is_local_memory = image->bytes == NULL && image->malloc_data == NULL;
  if (!is_local_memory &&
      (header_size > image->size ||
       header->sizeofcmds > image->size - header_size))
  {
    return FALSE;
  }

  cursor = (const guint8 *) image->data + header_size;
  end = cursor + header->sizeofcmds;

  for (i = 0; i != header->ncmds; i++)
  {
    const ResinLoadCommand * lc = (const ResinLoadCommand *) cursor;

    if ((gsize) (end - cursor) < sizeof (ResinLoadCommand))
      return FALSE;
    if (lc->cmdsize < sizeof (ResinLoadCommand) ||
        lc->cmdsize > (gsize) (end - cursor))
    {
      return FALSE;
    }

    if (!resin_macho_module_check_load_command (lc))
      return FALSE;

    cursor += lc->cmdsize;
  }

  return TRUE;
}

static gboolean
resin_macho_module_check_load_command (const ResinLoadCommand * lc)
{
  switch (lc->cmd)
  {
    case RESIN_LC_SEGMENT_32:
    case RESIN_LC_SEGMENT_64:
      return resin_macho_module_check_segment (lc);
    case RESIN_LC_ID_DYLIB:
    case RESIN_LC_LOAD_DYLIB:
    case RESIN_LC_LOAD_WEAK_DYLIB:
    case RESIN_LC_REEXPORT_DYLIB:
    case RESIN_LC_LOAD_UPWARD_DYLIB:
      return lc->cmdsize >= sizeof (ResinDylibCommand) &&
          resin_macho_module_check_string (lc,
              ((const ResinDylibCommand *) lc)->dylib.name.offset);
    case RESIN_LC_ID_DYLINKER:
      return lc->cmdsize >= sizeof (ResinDylinkerCommand) &&
          resin_macho_module_check_string (lc,
              ((const ResinDylinkerCommand *) lc)->name.offset);
    case RESIN_LC_UUID:
      return lc->cmdsize >= sizeof (ResinUUIDCommand);
    case RESIN_LC_SOURCE_VERSION:
      return lc->cmdsize >= sizeof (ResinSourceVersionCommand);
    case RESIN_LC_DYLD_INFO_ONLY:
      return lc->cmdsize >= sizeof (ResinDyldInfoCommand);
    case RESIN_LC_SYMTAB:
      return lc->cmdsize >= sizeof (ResinSymtabCommand);
    case RESIN_LC_DYSYMTAB:
      return lc->cmdsize >= sizeof (ResinDysymtabCommand);
    case RESIN_LC_DYLD_EXPORTS_TRIE:
    case RESIN_LC_DYLD_CHAINED_FIXUPS:
    case RESIN_LC_FUNCTION_STARTS:
      return lc->cmdsize >= sizeof (ResinLinkeditDataCommand);
    default:
      return TRUE;
  }
}

static gboolean
resin_macho_module_check_segment (const ResinLoadCommand * lc)
{
  if (lc->cmd == RESIN_LC_SEGMENT_32)
  {
    const ResinSegmentCommand32 * sc = (const ResinSegmentCommand32 *) lc;

    return lc->cmdsize >= sizeof (ResinSegmentCommand32) &&
        sc->nsects <= (lc->cmdsize - sizeof (ResinSegmentCommand32)) /
            sizeof (ResinSection32) &&
        sc->vmsize <= G_MAXUINT32 - sc->vmaddr;
  }
  else
  {
    const ResinSegmentCommand64 * sc = (const ResinSegmentCommand64 *) lc;

    return lc->cmdsize >= sizeof (ResinSegmentCommand64) &&
        sc->nsects <= (lc->cmdsize - sizeof (ResinSegmentCommand64)) /
            sizeof (ResinSection64) &&
        sc->vmsize <= G_MAXUINT64 - sc->vmaddr;
  }
}

static gboolean
resin_macho_module_check_string (const ResinLoadCommand * lc,
                               guint32 offset)
{
  return offset < lc->cmdsize &&
      memchr ((const guint8 *) lc + offset, '\0', lc->cmdsize - offset) != NULL;
}

static void
resin_macho_module_image_resolve_linkedit_range (
    const ResinMachoModuleImage * image,
    guint32 offset,
    guint32 size,
    const guint8 ** start,
    const guint8 ** end)
{
  if (!resin_macho_module_image_has_linkedit_range (image, offset, size))
  {
    *start = NULL;
    *end = NULL;
    return;
  }

  *start = (const guint8 *) image->linkedit + offset;
  *end = *start + size;
}

static gboolean
resin_macho_module_image_has_linkedit_range (const ResinMachoModuleImage * image,
                                           guint64 offset,
                                           guint64 size)
{
  const guint8 * linkedit = image->linkedit;
  const guint8 * end;
  guint64 available;

  end = (const guint8 *) image->data + image->size;
  if (image->bytes != NULL)
  {
    const guint8 * bytes_start;
    gsize bytes_size;

    bytes_start = g_bytes_get_data (image->bytes, &bytes_size);
    if (linkedit >= bytes_start && linkedit < bytes_start + bytes_size)
      end = bytes_start + bytes_size;
  }

  available = end - linkedit;

  return offset <= available && size <= available - offset;
}

static void
resin_macho_module_read_and_assign (ResinMachoModule * self,
                                  ResinAddress address,
                                  gsize size,
                                  const guint8 ** start,
                                  const guint8 ** end,
                                  gpointer * malloc_data)
{
  guint8 * data;

  if (size == 0)
    goto empty_read;

  if (self->is_local)
  {
    *start = GSIZE_TO_POINTER (address);
    if (end != NULL)
      *end = GSIZE_TO_POINTER (address + size);

    *malloc_data = NULL;
  }
  else
  {
    gsize n_bytes_read;

    n_bytes_read = 0;
    data = resin_macho_module_read_from_task (self, address, size,
        &n_bytes_read);

    *start = data;
    if (end != NULL)
      *end = (data != NULL) ? data + n_bytes_read : NULL;
    else if (n_bytes_read != size)
      goto short_read;

    *malloc_data = data;
  }

  return;

empty_read:
  {
    *start = NULL;
    if (end != NULL)
      *end = NULL;

    *malloc_data = NULL;

    return;
  }
short_read:
  {
    g_free (data);
    *start = NULL;

    *malloc_data = NULL;

    return;
  }
}

static gboolean
resin_find_linkedit (const guint8 * module,
                   gsize module_size,
                   ResinAddress * linkedit)
{
  ResinMachHeader32 * header;
  const guint8 * p;
  guint cmd_index;

  header = (ResinMachHeader32 *) module;
  if (header->magic == RESIN_MH_MAGIC_32)
    p = module + sizeof (ResinMachHeader32);
  else
    p = module + sizeof (ResinMachHeader64);
  for (cmd_index = 0; cmd_index != header->ncmds; cmd_index++)
  {
    ResinLoadCommand * lc = (ResinLoadCommand *) p;

    if (lc->cmd == RESIN_LC_SEGMENT_32 || lc->cmd == RESIN_LC_SEGMENT_64)
    {
      ResinSegmentCommand32 * sc32 = (ResinSegmentCommand32 *) lc;
      ResinSegmentCommand64 * sc64 = (ResinSegmentCommand64 *) lc;
      if (strncmp (sc32->segname, "__LINKEDIT", 10) == 0)
      {
        if (header->magic == RESIN_MH_MAGIC_32)
          *linkedit = sc32->vmaddr - sc32->fileoff;
        else
          *linkedit = sc64->vmaddr - sc64->fileoff;
        return TRUE;
      }
    }

    p += lc->cmdsize;
  }

  return FALSE;
}

static gboolean
resin_add_text_range_if_text_section (const ResinMachoSectionDetails * details,
                                    gpointer user_data)
{
  GArray * ranges = user_data;

  if (resin_section_flags_indicate_text_section (details->flags))
  {
    ResinMemoryRange r;
    r.base_address = details->vm_address;
    r.size = details->size;
    g_array_append_val (ranges, r);
  }

  return TRUE;
}

static gboolean
resin_section_flags_indicate_text_section (guint32 flags)
{
  return (flags & (RESIN_S_ATTR_PURE_INSTRUCTIONS | RESIN_S_ATTR_SOME_INSTRUCTIONS))
      != 0;
}

ResinMachoModuleImage *
resin_macho_module_image_new (void)
{
  ResinMachoModuleImage * image;

  image = g_slice_new0 (ResinMachoModuleImage);
  image->shared_segments = g_array_new (FALSE, FALSE,
      sizeof (ResinMachoModuleImageSegment));

  return image;
}

ResinMachoModuleImage *
resin_macho_module_image_dup (const ResinMachoModuleImage * other)
{
  ResinMachoModuleImage * image;

  image = g_slice_new0 (ResinMachoModuleImage);

  image->size = other->size;

  image->source_offset = other->source_offset;
  image->source_size = other->source_size;
  image->shared_offset = other->shared_offset;
  image->shared_size = other->shared_size;
  image->shared_segments = g_array_ref (other->shared_segments);

  if (other->bytes != NULL)
    image->bytes = g_bytes_ref (other->bytes);

  if (other->shared_segments->len > 0)
  {
    guint i;

    image->malloc_data = g_malloc (other->size);
    image->data = image->malloc_data;

    g_assert (other->source_size != 0);
    memcpy (image->data, other->data, other->source_size);

    for (i = 0; i != other->shared_segments->len; i++)
    {
      ResinMachoModuleImageSegment * s = &g_array_index (other->shared_segments,
          ResinMachoModuleImageSegment, i);
      memcpy ((guint8 *) image->data + s->offset,
          (const guint8 *) other->data + s->offset, s->size);
    }
  }
  else
  {
    image->malloc_data = g_memdup2 (other->data, other->size);
    image->data = image->malloc_data;
  }

  if (other->bytes != NULL)
  {
    gconstpointer data;
    gsize size;

    data = g_bytes_get_data (other->bytes, &size);
    if (other->linkedit >= data &&
        other->linkedit < (gconstpointer) ((const guint8 *) data + size))
    {
      image->linkedit = other->linkedit;
    }
  }

  if (image->linkedit == NULL && other->linkedit != NULL)
  {
    g_assert (other->linkedit >= other->data && other->linkedit <
        (gconstpointer) ((guint8 *) other->data + other->size));
    image->linkedit = (guint8 *) image->data +
        ((guint8 *) other->linkedit - (guint8 *) other->data);
  }

  return image;
}

void
resin_macho_module_image_free (ResinMachoModuleImage * image)
{
  if (image == NULL)
    return;

  g_free (image->malloc_data);
  g_bytes_unref (image->bytes);

  g_array_unref (image->shared_segments);

  g_slice_free (ResinMachoModuleImage, image);
}

static gboolean
resin_exports_trie_find (const guint8 * exports,
                       const guint8 * exports_end,
                       const gchar * name,
                       ResinMachoExportDetails * details)
{
  const gchar * s;
  const guint8 * node;

  if (exports == exports_end)
    return FALSE;

  s = name;
  node = exports;
  while (node != NULL)
  {
    const guint8 * terminal, * terminal_end;
    guint8 child_count;
    const guint8 * p, * next;
    guint8 i;

    if (!resin_exports_trie_read_node (node, exports_end, &terminal,
        &terminal_end, &child_count, &p))
    {
      return FALSE;
    }

    if (*s == '\0' && terminal != terminal_end)
    {
      return resin_macho_export_details_init_from_node (details, name, terminal,
          terminal_end);
    }

    next = NULL;
    for (i = 0; i != child_count; i++)
    {
      const gchar * edge;
      gsize edge_length;
      gboolean matching_edge;

      if (!resin_exports_trie_read_edge (&p, exports_end, &edge, &edge_length))
        return FALSE;

      matching_edge = edge_length != 0 && strncmp (edge, s, edge_length) == 0;
      if (matching_edge)
      {
        next = resin_exports_trie_read_child (&p, exports, exports_end);
        s += edge_length;
        break;
      }

      resin_skip_leb128 (&p, exports_end);
    }

    node = next;
  }

  return FALSE;
}

static gboolean
resin_exports_trie_foreach (const guint8 * exports,
                          const guint8 * exports_end,
                          ResinFoundMachoExportFunc func,
                          gpointer user_data)
{
  ResinExportsTrieForeachContext ctx;
  gboolean carry_on;

  if (exports == exports_end)
    return TRUE;

  ctx.func = func;
  ctx.user_data = user_data;

  ctx.prefix = g_string_sized_new (1024);
  ctx.exports = exports;
  ctx.exports_end = exports_end;

  carry_on = resin_exports_trie_traverse (exports, &ctx);

  g_string_free (ctx.prefix, TRUE);

  return carry_on;
}

static gboolean
resin_exports_trie_foreach_with_prefix (const guint8 * exports,
                                      const guint8 * exports_end,
                                      const gchar * prefix,
                                      ResinFoundMachoExportFunc func,
                                      gpointer user_data)
{
  ResinExportsTrieForeachContext ctx;
  gboolean carry_on;
  const gchar * s;
  const guint8 * node;

  if (exports == exports_end)
    return TRUE;

  ctx.func = func;
  ctx.user_data = user_data;

  ctx.prefix = g_string_sized_new (1024);
  ctx.exports = exports;
  ctx.exports_end = exports_end;

  carry_on = TRUE;

  s = prefix;
  node = exports;
  while (node != NULL)
  {
    const guint8 * terminal, * terminal_end;
    guint8 child_count;
    const guint8 * p, * next;
    guint8 i;

    if (*s == '\0')
    {
      carry_on = resin_exports_trie_traverse (node, &ctx);
      break;
    }

    if (!resin_exports_trie_read_node (node, exports_end, &terminal,
        &terminal_end, &child_count, &p))
    {
      break;
    }

    next = NULL;
    for (i = 0; i != child_count; i++)
    {
      const gchar * edge;
      gsize edge_length, prefix_length;

      if (!resin_exports_trie_read_edge (&p, exports_end, &edge, &edge_length))
        break;

      prefix_length = MIN (edge_length, strlen (s));
      if (edge_length != 0 && strncmp (edge, s, prefix_length) == 0)
      {
        g_string_append_len (ctx.prefix, edge, edge_length);
        next = resin_exports_trie_read_child (&p, exports, exports_end);
        s += prefix_length;
        break;
      }

      resin_skip_leb128 (&p, exports_end);
    }

    node = next;
  }

  g_string_free (ctx.prefix, TRUE);

  return carry_on;
}

static gboolean
resin_exports_trie_traverse (const guint8 * root,
                           ResinExportsTrieForeachContext * ctx)
{
  gboolean carry_on = TRUE;
  GHashTable * visited;
  GArray * pending;
  ResinExportsTrieCursor cursor;

  visited = g_hash_table_new (NULL, NULL);
  pending = g_array_new (FALSE, FALSE, sizeof (ResinExportsTrieCursor));

  if (!resin_exports_trie_visit (root, ctx, visited, &cursor, &carry_on))
    goto beach;
  g_array_append_val (pending, cursor);

  while (carry_on && pending->len != 0)
  {
    ResinExportsTrieCursor * top;
    const gchar * edge;
    gsize edge_length;
    const guint8 * child;

    top = &g_array_index (pending, ResinExportsTrieCursor, pending->len - 1);
    if (top->remaining_children == 0 ||
        !resin_exports_trie_read_edge (&top->next_child, ctx->exports_end,
            &edge, &edge_length))
    {
      g_array_set_size (pending, pending->len - 1);
      continue;
    }
    top->remaining_children--;

    g_string_truncate (ctx->prefix, top->prefix_length);
    g_string_append_len (ctx->prefix, edge, edge_length);

    child = resin_exports_trie_read_child (&top->next_child, ctx->exports,
        ctx->exports_end);
    if (child == NULL)
      continue;

    if (resin_exports_trie_visit (child, ctx, visited, &cursor, &carry_on))
      g_array_append_val (pending, cursor);
  }

beach:
  g_array_free (pending, TRUE);
  g_hash_table_unref (visited);

  return carry_on;
}

static gboolean
resin_exports_trie_visit (const guint8 * node,
                        ResinExportsTrieForeachContext * ctx,
                        GHashTable * visited,
                        ResinExportsTrieCursor * cursor,
                        gboolean * carry_on)
{
  const guint8 * terminal, * terminal_end;
  guint8 child_count;
  ResinMachoExportDetails details;

  if (!g_hash_table_add (visited, (gpointer) node))
    return FALSE;

  if (!resin_exports_trie_read_node (node, ctx->exports_end, &terminal,
      &terminal_end, &child_count, &cursor->next_child))
  {
    return FALSE;
  }
  cursor->remaining_children = child_count;
  cursor->prefix_length = ctx->prefix->len;

  if (terminal != terminal_end &&
      resin_macho_export_details_init_from_node (&details, ctx->prefix->str,
          terminal, terminal_end))
  {
    *carry_on = ctx->func (&details, ctx->user_data);
  }

  return *carry_on;
}

static gboolean
resin_exports_trie_read_node (const guint8 * node,
                            const guint8 * exports_end,
                            const guint8 ** terminal,
                            const guint8 ** terminal_end,
                            guint8 * child_count,
                            const guint8 ** children)
{
  const guint8 * p = node;
  guint64 terminal_size;

  terminal_size = resin_read_uleb128 (&p, exports_end);
  if (terminal_size >= (guint64) (exports_end - p))
    return FALSE;

  *terminal = p;
  *terminal_end = p + terminal_size;
  *child_count = **terminal_end;
  *children = *terminal_end + 1;

  return TRUE;
}

static gboolean
resin_exports_trie_read_edge (const guint8 ** p,
                            const guint8 * exports_end,
                            const gchar ** edge,
                            gsize * length)
{
  const guint8 * terminator;

  terminator = memchr (*p, '\0', exports_end - *p);
  if (terminator == NULL)
    return FALSE;

  *edge = (const gchar *) *p;
  *length = terminator - *p;
  *p = terminator + 1;

  return TRUE;
}

static const guint8 *
resin_exports_trie_read_child (const guint8 ** p,
                             const guint8 * exports,
                             const guint8 * exports_end)
{
  guint64 offset;

  offset = resin_read_uleb128 (p, exports_end);
  if (offset == 0 || offset >= (guint64) (exports_end - exports))
    return NULL;

  return exports + offset;
}

static gboolean
resin_macho_export_details_init_from_node (ResinMachoExportDetails * details,
                                         const gchar * name,
                                         const guint8 * terminal,
                                         const guint8 * terminal_end)
{
  const guint8 * p = terminal;

  details->name = name;
  details->flags = resin_read_uleb128 (&p, terminal_end);
  if ((details->flags & RESIN_EXPORT_SYMBOL_FLAGS_REEXPORT) != 0)
  {
    const guint8 * reexport_symbol;

    details->reexport_library_ordinal = resin_read_uleb128 (&p, terminal_end);

    reexport_symbol = p;
    if (memchr (reexport_symbol, '\0', terminal_end - reexport_symbol) == NULL)
      return FALSE;
    details->reexport_symbol =
        (*reexport_symbol != '\0') ? (const gchar *) reexport_symbol : name;
  }
  else if ((details->flags & RESIN_EXPORT_SYMBOL_FLAGS_STUB_AND_RESOLVER) != 0)
  {
    details->stub = resin_read_uleb128 (&p, terminal_end);
    details->resolver = resin_read_uleb128 (&p, terminal_end);
  }
  else
  {
    details->offset = resin_read_uleb128 (&p, terminal_end);
  }

  return TRUE;
}

static ResinCpuType
resin_cpu_type_from_darwin (ResinMachoCpuType cpu_type)
{
  switch (cpu_type)
  {
    case RESIN_MACHO_CPU_X86:
      return RESIN_CPU_IA32;
    case RESIN_MACHO_CPU_X86_64:
      return RESIN_CPU_AMD64;
    case RESIN_MACHO_CPU_ARM:
      return RESIN_CPU_ARM;
    case RESIN_MACHO_CPU_ARM64:
      return RESIN_CPU_ARM64;
    default:
      return RESIN_CPU_INVALID;
  }
}

static ResinPtrauthSupport
resin_ptrauth_support_from_darwin (ResinMachoCpuType cpu_type,
                                 ResinMachoCpuSubtype cpu_subtype)
{
  if (cpu_type == RESIN_MACHO_CPU_ARM64)
  {
    return ((cpu_subtype & RESIN_MACHO_CPU_SUBTYPE_MASK) ==
            RESIN_MACHO_CPU_SUBTYPE_ARM64E)
        ? RESIN_PTRAUTH_SUPPORTED
        : RESIN_PTRAUTH_UNSUPPORTED;
  }

  return RESIN_PTRAUTH_UNSUPPORTED;
}

static guint
resin_pointer_size_from_cpu_type (ResinMachoCpuType cpu_type)
{
  switch (cpu_type)
  {
    case RESIN_MACHO_CPU_X86:
    case RESIN_MACHO_CPU_ARM:
      return 4;
    case RESIN_MACHO_CPU_X86_64:
    case RESIN_MACHO_CPU_ARM64:
      return 8;
    default:
      return 0;
  }
}
