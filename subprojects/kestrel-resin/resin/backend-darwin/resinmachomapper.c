/*
 * Copyright (C) 2015-2026 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 * Copyright (C) 2023 Fabian Freyer <fabian.freyer@physik.tu-berlin.de>
 * Copyright (C) 2026 Håvard Sørbø <havard@hsorbo.no>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#include "resinmachomodule.h"
#include "resinmapper.h"
#include "resinnativeprocessmemory.h"
#include "resin/resindarwin.h"
#include "resin/resindarwinmoduleresolver.h"
#include "helpers/fixupchainprocessor.h"
#ifdef HAVE_I386
# include "resinx86writer.h"
#else
# include "resinarm64writer.h"
# include "resinthumbwriter.h"
#endif

#include <dlfcn.h>
#include <string.h>
#include <gio/gio.h>

#define RESIN_MAPPER_HEADER_BASE_SIZE         64
#define RESIN_MAPPER_CODE_BASE_SIZE           80
#define RESIN_MAPPER_DEPENDENCY_SIZE          32
#define RESIN_MAPPER_CHAINED_FIXUP_CALL_SIZE  64
#define RESIN_MAPPER_THREADED_BINDS_CALL_SIZE 64
#define RESIN_MAPPER_RESOLVER_SIZE            40
#define RESIN_MAPPER_INIT_SIZE               128
#define RESIN_MAPPER_TERM_SIZE                64
#define RESIN_MAPPER_TLV_THUNK_SIZE          448
#define RESIN_MAPPER_INIT_TLV_SIZE           256
#define RESIN_MAPPER_FXSAVE_AREA_SIZE        512

#define RESIN_TYPE_MACHO_MAPPER (resin_macho_mapper_get_type ())
G_DECLARE_FINAL_TYPE (ResinMachoMapper, resin_macho_mapper, RESIN, MACHO_MAPPER,
    GObject)

typedef struct _ResinMachoMapping ResinMachoMapping;
typedef struct _ResinMachoSymbolValue ResinMachoSymbolValue;

typedef struct _ResinAccumulateFootprintContext ResinAccumulateFootprintContext;

typedef struct _ResinMapContext ResinMapContext;
typedef struct _ResinEnumerateExportsContext ResinEnumerateExportsContext;

struct _ResinMachoMapper
{
  GObject object;

  gchar * name;
  gchar * path;
  GBytes * blob;
  ResinMachoModule * module;
  ResinMachoModuleImage * image;
  ResinDarwinModuleResolver * resolver;
  ResinDarwinModuleResolver * local_resolver;
  ResinProcessMemory * target;
  ResinMachoMapper * parent;

  gboolean mapped;
  ResinMemoryRange range;
  GPtrArray * dependencies;
  GPtrArray * apple_parameters;

  gsize vm_size;
  gpointer runtime;
  ResinAddress runtime_address;
  ResinAddress empty_strv;
  ResinAddress apple_strv;
  ResinAddress process_chained_fixups;
  ResinAddress chained_symbols_vector;
  ResinAddress pthread_key;
  ResinAddress pthread_key_create;
  ResinAddress pthread_key_delete;
  ResinAddress pthread_setspecific;
  ResinAddress calloc;
  ResinAddress memcpy;
  ResinAddress free;
  gsize runtime_vm_size;
  gsize runtime_file_size;
  gsize runtime_header_size;
  gsize constructor_offset;
  gsize destructor_offset;
  guint chained_fixups_count;
  ResinMemoryRange shared_cache_range;
  ResinMachoTlvParameters tlv;

  GArray * chained_symbols;
  GArray * threaded_symbols;
  GArray * threaded_regions;

  GSList * children;
  GHashTable * mappings;
};

enum
{
  PROP_0,
  PROP_NAME,
  PROP_PATH,
  PROP_BLOB,
  PROP_MODULE,
  PROP_RESOLVER,
  PROP_PARENT
};

struct _ResinMachoMapping
{
  gint ref_count;
  ResinMachoModule * module;
  ResinMachoMapper * mapper;
};

struct _ResinMachoSymbolValue
{
  ResinAddress address;
  ResinAddress resolver;
};

struct _ResinAccumulateFootprintContext
{
  ResinMachoMapper * mapper;
  gsize total;
  guint chained_fixups_count;
  guint chained_imports_count;
  guint threaded_regions_count;
};

struct _ResinMapContext
{
  ResinMachoMapper * mapper;
  gboolean success;
  GError ** error;
};

struct _ResinEnumerateExportsContext
{
  ResinFoundExportFunc func;
  gpointer user_data;

  ResinMachoMapper * mapper;
};

static void resin_macho_mapper_initable_iface_init (gpointer g_iface,
    gpointer iface_data);
static void resin_macho_mapper_iface_init (gpointer g_iface, gpointer iface_data);
static void resin_macho_mapper_dispose (GObject * object);
static void resin_macho_mapper_finalize (GObject * object);
static void resin_macho_mapper_get_property (GObject * object, guint property_id,
    GValue * value, GParamSpec * pspec);
static void resin_macho_mapper_set_property (GObject * object, guint property_id,
    const GValue * value, GParamSpec * pspec);

static gboolean resin_macho_mapper_initable_init (GInitable * initable,
    GCancellable * cancellable, GError ** error);
static ResinAddress resin_macho_mapper_find_export (ResinMachoMapper * self,
    const gchar * module_name, const gchar * symbol);
static gboolean resin_macho_mapper_load (ResinMachoMapper * self, GError ** error);
static void resin_macho_mapper_set_target (ResinMapper * mapper,
    ResinProcessMemory * target);
static void resin_macho_mapper_add_apple_parameter (ResinMapper * mapper,
    const gchar * key, const gchar * value);
static gboolean resin_macho_mapper_map (ResinMapper * mapper, gsize extra_size,
    ResinAddress * extra_address, GError ** error);
static gsize resin_macho_mapper_get_total_size (ResinMachoMapper * self);
static gsize resin_macho_mapper_get_footprint_budget (ResinMachoMapper * self);
static void resin_macho_mapper_discard_footprint_budget (ResinMachoMapper * self);
static void resin_macho_mapper_init_footprint_budget (ResinMachoMapper * self);
static gboolean resin_macho_mapper_map_at (ResinMachoMapper * self,
    ResinAddress base_address, GError ** error);
static void resin_macho_mapper_unmap (ResinMapper * mapper);
static const ResinMemoryRange * resin_macho_mapper_get_range (ResinMapper * mapper);
static ResinAddress resin_macho_mapper_constructor (ResinMapper * mapper);
static ResinAddress resin_macho_mapper_destructor (ResinMapper * mapper);
static ResinAddress resin_macho_mapper_resolve (ResinMapper * mapper,
    const gchar * symbol);
static void resin_macho_mapper_enumerate_exports (ResinMapper * mapper,
    ResinFoundExportFunc func, gpointer user_data);
static ResinAddress resin_macho_mapper_make_code_address (ResinMachoMapper * self,
    ResinAddress value);
static gboolean resin_emit_export (const ResinMachoExportDetails * details,
    gpointer user_data);

static void resin_macho_mapper_alloc_and_emit_runtime (ResinMachoMapper * self,
    ResinAddress base_address, gsize size);
static void resin_emit_runtime (ResinMachoMapper * self, gpointer output_buffer,
    ResinAddress pc, gsize * size);
static gboolean resin_accumulate_chained_fixups_size (
    const ResinMachoChainedFixupsDetails * details, gpointer user_data);
static gboolean resin_accumulate_bind_footprint_size (
    const ResinMachoBindDetails * details, gpointer user_data);
static void resin_accumulate_bind_pointer_footprint_size (
    ResinAccumulateFootprintContext * ctx, const ResinMachoBindDetails * details);
static void resin_accumulate_bind_threaded_table_footprint_size (
    ResinAccumulateFootprintContext * ctx, const ResinMachoBindDetails * details);
static void resin_accumulate_bind_threaded_items_footprint_size (
    ResinAccumulateFootprintContext * ctx, const ResinMachoBindDetails * details);
static gboolean resin_accumulate_init_pointers_footprint_size (
    const ResinMachoInitPointersDetails * details, gpointer user_data);
static gboolean resin_accumulate_init_offsets_footprint_size (
    const ResinMachoInitOffsetsDetails * details, gpointer user_data);
static gboolean resin_accumulate_term_footprint_size (
    const ResinMachoTermPointersDetails * details, gpointer user_data);

static gpointer resin_macho_mapper_data_from_offset (ResinMachoMapper * self,
    guint64 offset, guint size);
static ResinMachoMapping * resin_macho_mapper_get_dependency_by_ordinal (
    ResinMachoMapper * self, gint ordinal, GError ** error);
static ResinMachoMapping * resin_macho_mapper_get_dependency_by_name (
    ResinMachoMapper * self, const gchar * name, GError ** error);
static gboolean resin_macho_mapper_resolve_import (ResinMachoMapper * self,
    gint library_ordinal, const gchar * symbol_name, gboolean is_weak,
    ResinMachoSymbolValue * value, GError ** error);
static gboolean resin_macho_mapper_resolve_symbol (ResinMachoMapper * self,
    ResinMachoModule * module, const gchar * symbol,
    ResinMachoSymbolValue * value);
static ResinMachoMapping * resin_macho_mapper_add_existing_mapping (
    ResinMachoMapper * self, ResinMachoModule * module);
static ResinMachoMapping * resin_macho_mapper_add_pending_mapping (
    ResinMachoMapper * self, const gchar * name, ResinMachoMapper * mapper);
static ResinMachoMapping * resin_macho_mapper_add_alias_mapping (
    ResinMachoMapper * self, const gchar * name, const ResinMachoMapping * to);
static gboolean resin_macho_mapper_resolve_chained_imports (
    const ResinMachoChainedFixupsDetails * details, gpointer user_data);
static gboolean resin_macho_mapper_append_chained_symbol (ResinMachoMapper * self,
    gint library_ordinal, const gchar * symbol_name, gboolean is_weak,
    gint64 addend, GError ** error);
static gboolean resin_macho_mapper_rebase (
    const ResinMachoRebaseDetails * details, gpointer user_data);
static gboolean resin_macho_mapper_bind (const ResinMachoBindDetails * details,
    gpointer user_data);
static gboolean resin_macho_mapper_bind_pointer (ResinMachoMapper * self,
    const ResinMachoBindDetails * bind, GError ** error);
static gboolean resin_macho_mapper_bind_table (ResinMachoMapper * self,
    const ResinMachoBindDetails * bind, GError ** error);
static gboolean resin_macho_mapper_bind_items (ResinMachoMapper * self,
    const ResinMachoBindDetails * bind, GError ** error);

static void resin_macho_mapping_free (ResinMachoMapping * self);

G_DEFINE_TYPE_WITH_CODE (ResinMachoMapper,
                         resin_macho_mapper,
                         G_TYPE_OBJECT,
                         G_IMPLEMENT_INTERFACE (G_TYPE_INITABLE,
                             resin_macho_mapper_initable_iface_init)
                         G_IMPLEMENT_INTERFACE (RESIN_TYPE_MAPPER,
                             resin_macho_mapper_iface_init))

#if defined (HAVE_ARM) || defined (HAVE_ARM64)
/* Compiled from helpers/threadedbindprocessor.c */
const guint32 resin_threaded_bind_processor_code[] = {
  0xd2800008U, 0x2a0403e9U, 0xeb09011fU, 0x54000620U, 0xf86878aaU, 0xf940014bU,
  0xb7f001ebU, 0xd36bfd6cU, 0x9240a96dU, 0x936aa96eU, 0x925531ceU, 0xb3481d8dU,
  0xaa0e01acU, 0x92407d6dU, 0xf241017fU, 0x9a8003eeU, 0x9a8d018cU, 0x8b0101cdU,
  0x8b0c01acU, 0xb6f8036bU, 0x14000004U, 0x92403d6cU, 0xf86c786cU, 0xb6f802ebU,
  0xd371fd6eU, 0xd360bd6dU, 0xaa0a03efU, 0xb3503dafU, 0xf250017fU, 0x9a8f01adU,
  0x924005d0U, 0xf1000e1fU, 0x9a9f9210U, 0x10000291U, 0xd503201fU, 0xb8b07a30U,
  0x10000011U, 0x8b100230U, 0xd61f0200U, 0xdac101acU, 0x14000006U, 0xdac109acU,
  0x14000004U, 0xdac105acU, 0x14000002U, 0xdac10dacU, 0xd373f56bU, 0xf900014cU,
  0x8b2b4d4aU, 0x35fffa8bU, 0x91000508U, 0x17ffffcfU, 0xd65f03c0U, 0x0000000cU,
  0x0000001cU, 0x00000014U, 0x00000024U
};
#endif

/* Compiled from helpers/fixupchainprocessor.c */
#if defined (HAVE_ARM) || defined (HAVE_ARM64)
const guint32 resin_fixup_chain_processor_code[] = {
  0xd10283ffU, 0xa9046ffcU, 0xa90567faU, 0xa9065ff8U, 0xa90757f6U, 0xa9084ff4U,
  0xa9097bfdU, 0x910243fdU, 0xaa0303f3U, 0xaa0103f5U, 0xd2800009U, 0xb9400408U,
  0x8b080008U, 0xa9000be8U, 0xb840450aU, 0xa9012be8U, 0xb26db3fcU, 0xf9400fe8U,
  0xeb08013fU, 0x54000c80U, 0xf90013e9U, 0xf9400be8U, 0xb8697908U, 0x34000ba8U,
  0xd2800018U, 0xf94003e9U, 0x8b08013aU, 0x79400f48U, 0x79402b4aU, 0x91005b49U,
  0xa9032be9U, 0x121d7909U, 0xb9002fe9U, 0x7100311fU, 0x529fffe9U, 0x12bfe00aU,
  0x9a89015bU, 0x7100051fU, 0xf94007eaU, 0x9a9f0149U, 0xcb0902b7U, 0x7100191fU,
  0x9a8a03e8U, 0xcb0802b4U, 0xf9401fe8U, 0xeb08031fU, 0x540008c0U, 0xf9401be8U,
  0x78787908U, 0x529fffe9U, 0xeb09011fU, 0x540007e0U, 0xf9400749U, 0x8b0902a9U,
  0x79400b4aU, 0x9b0a2709U, 0x8b080136U, 0xb9402fe8U, 0x7100091fU, 0x54000241U,
  0xf94002c8U, 0xb7f800e8U, 0xd36cad09U, 0x92481d29U, 0x92408d0aU, 0x8b0a028aU,
  0x8b090149U, 0x14000005U, 0x92405d09U, 0xf8697a69U, 0xd358fd0aU, 0x8b2a0129U,
  0xf90002c9U, 0xd373f908U, 0x8b080ad6U, 0xb5fffe28U, 0x14000026U, 0xf94002d9U,
  0xd37eff30U, 0xd360bf22U, 0xd370c323U, 0xd371cb21U, 0xf1000e1fU, 0x9a9f9210U,
  0x10000571U, 0xd503201fU, 0xb8b07a30U, 0x10000011U, 0x8b100230U, 0xd61f0200U,
  0xd373cb28U, 0x92481d08U, 0x9240ab29U, 0x8b0902e9U, 0x8b080120U, 0x1400000fU,
  0x8a1b0328U, 0xf8687a68U, 0xd360cb29U, 0xf141013fU, 0x9a9c33e9U, 0xb360cb29U,
  0x8b090100U, 0x14000007U, 0x8b3942a0U, 0x14000003U, 0x8a1b0328U, 0xf8687a60U,
  0xaa1603e4U, 0x94000016U, 0xf90002c0U, 0xd373f728U, 0x8b080ed6U, 0xb5fffb88U,
  0x91000718U, 0x17ffffb9U, 0xf94013e9U, 0x91000529U, 0x17ffff9bU, 0xa9497bfdU,
  0xa9484ff4U, 0xa94757f6U, 0xa9465ff8U, 0xa94567faU, 0xa9446ffcU, 0x910283ffU,
  0xd65f03c0U, 0x0000000cU, 0x00000024U, 0x00000044U, 0x0000004cU, 0xb3503c44U,
  0x7100007fU, 0x9a840048U, 0x71000c3fU, 0x54000228U, 0x2a0103f0U, 0xf1000e1fU,
  0x9a9f9210U, 0x100001d1U, 0xd503201fU, 0xb8b07a30U, 0x10000011U, 0x8b100230U,
  0xd61f0200U, 0xdac10100U, 0xd65f03c0U, 0xdac10500U, 0xd65f03c0U, 0xdac10900U,
  0xd65f03c0U, 0xdac10d00U, 0xd65f03c0U, 0x0000000cU, 0x00000014U, 0x0000001cU,
  0x00000024U
};
#else
const guint8 resin_fixup_chain_processor_code[] = {
  0x55, 0x48, 0x89, 0xe5, 0x41, 0x57, 0x41, 0x56, 0x41, 0x55, 0x41, 0x54, 0x53,
  0x48, 0x89, 0x55, 0xd0, 0x8b, 0x47, 0x04, 0x4c, 0x8d, 0x14, 0x07, 0x8b, 0x04,
  0x07, 0x48, 0x89, 0x45, 0xc8, 0x49, 0xbd, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
  0x00, 0xff, 0x48, 0xb8, 0xff, 0xff, 0xff, 0xff, 0x0f, 0x00, 0x00, 0x00, 0x45,
  0x31, 0xdb, 0x4c, 0x3b, 0x5d, 0xc8, 0x0f, 0x84, 0xb4, 0x00, 0x00, 0x00, 0x43,
  0x8b, 0x7c, 0x9a, 0x04, 0x48, 0x85, 0xff, 0x0f, 0x84, 0x9e, 0x00, 0x00, 0x00,
  0x4d, 0x8d, 0x3c, 0x3a, 0x45, 0x0f, 0xb7, 0x74, 0x3a, 0x14, 0x66, 0x41, 0x83,
  0x7c, 0x3a, 0x06, 0x06, 0x48, 0x8b, 0x7d, 0xd0, 0xba, 0x00, 0x00, 0x00, 0x00,
  0x48, 0x0f, 0x44, 0xfa, 0x48, 0x89, 0xf3, 0x48, 0x29, 0xfb, 0x45, 0x31, 0xe4,
  0x4d, 0x39, 0xf4, 0x74, 0x72, 0x43, 0x0f, 0xb7, 0x7c, 0x67, 0x16, 0x48, 0x81,
  0xff, 0xff, 0xff, 0x00, 0x00, 0x74, 0x5e, 0x41, 0x0f, 0xb7, 0x57, 0x04, 0x49,
  0x0f, 0xaf, 0xd4, 0x49, 0x03, 0x7f, 0x08, 0x48, 0x01, 0xd7, 0x48, 0x01, 0xf7,
  0x4c, 0x8b, 0x0f, 0x4d, 0x85, 0xc9, 0x78, 0x18, 0x4c, 0x89, 0xca, 0x48, 0xc1,
  0xe2, 0x14, 0x4c, 0x21, 0xea, 0x4d, 0x89, 0xc8, 0x49, 0x21, 0xc0, 0x49, 0x01,
  0xd8, 0x49, 0x01, 0xd0, 0xeb, 0x14, 0x44, 0x89, 0xca, 0x81, 0xe2, 0xff, 0xff,
  0xff, 0x00, 0x45, 0x89, 0xc8, 0x41, 0xc1, 0xe8, 0x18, 0x4c, 0x03, 0x04, 0xd1,
  0x4c, 0x89, 0x07, 0x49, 0xc1, 0xe9, 0x33, 0x41, 0x81, 0xe1, 0xff, 0x0f, 0x00,
  0x00, 0x4a, 0x8d, 0x3c, 0x8f, 0x4d, 0x85, 0xc9, 0x75, 0xb5, 0x49, 0xff, 0xc4,
  0xeb, 0x89, 0x49, 0xff, 0xc3, 0xe9, 0x42, 0xff, 0xff, 0xff, 0x5b, 0x41, 0x5c,
  0x41, 0x5d, 0x41, 0x5e, 0x41, 0x5f, 0x5d, 0xc3
};
#endif

static void
resin_macho_mapper_class_init (ResinMachoMapperClass * klass)
{
  GObjectClass * object_class = G_OBJECT_CLASS (klass);

  object_class->dispose = resin_macho_mapper_dispose;
  object_class->finalize = resin_macho_mapper_finalize;
  object_class->get_property = resin_macho_mapper_get_property;
  object_class->set_property = resin_macho_mapper_set_property;

  g_object_class_install_property (object_class, PROP_NAME,
      g_param_spec_string ("name", "Name", "Name", NULL,
      G_PARAM_READWRITE | G_PARAM_CONSTRUCT_ONLY | G_PARAM_STATIC_STRINGS));
  g_object_class_install_property (object_class, PROP_PATH,
      g_param_spec_string ("path", "Path", "Path", NULL,
      G_PARAM_WRITABLE | G_PARAM_CONSTRUCT_ONLY | G_PARAM_STATIC_STRINGS));
  g_object_class_install_property (object_class, PROP_BLOB,
      g_param_spec_boxed ("blob", "Blob", "Blob", G_TYPE_BYTES,
      G_PARAM_WRITABLE | G_PARAM_CONSTRUCT_ONLY | G_PARAM_STATIC_STRINGS));
  g_object_class_install_property (object_class, PROP_MODULE,
      g_param_spec_object ("module", "Module", "Module",
      RESIN_TYPE_MACHO_MODULE, G_PARAM_READABLE | G_PARAM_STATIC_STRINGS));
  g_object_class_install_property (object_class, PROP_RESOLVER,
      g_param_spec_object ("resolver", "Resolver", "Module resolver",
      RESIN_DARWIN_TYPE_MODULE_RESOLVER, G_PARAM_READWRITE |
      G_PARAM_CONSTRUCT_ONLY | G_PARAM_STATIC_STRINGS));
  g_object_class_install_property (object_class, PROP_PARENT,
      g_param_spec_object ("parent", "Parent", "Parent mapper",
      RESIN_TYPE_MACHO_MAPPER, G_PARAM_READWRITE | G_PARAM_CONSTRUCT_ONLY |
      G_PARAM_STATIC_STRINGS));
}

static void
resin_macho_mapper_initable_iface_init (gpointer g_iface,
                                      gpointer iface_data)
{
  GInitableIface * iface = g_iface;

  iface->init = resin_macho_mapper_initable_init;
}

static void
resin_macho_mapper_iface_init (gpointer g_iface,
                             gpointer iface_data)
{
  ResinMapperInterface * iface = g_iface;

  iface->set_target = resin_macho_mapper_set_target;
  iface->add_apple_parameter = resin_macho_mapper_add_apple_parameter;
  iface->map = resin_macho_mapper_map;
  iface->unmap = resin_macho_mapper_unmap;
  iface->get_range = resin_macho_mapper_get_range;
  iface->constructor = resin_macho_mapper_constructor;
  iface->destructor = resin_macho_mapper_destructor;
  iface->resolve = resin_macho_mapper_resolve;
  iface->enumerate_exports = resin_macho_mapper_enumerate_exports;
}

static void
resin_macho_mapper_init (ResinMachoMapper * self)
{
  self->local_resolver =
      resin_darwin_module_resolver_new (mach_task_self (), NULL);
  self->target = RESIN_PROCESS_MEMORY (resin_native_process_memory_new_local ());

  self->mapped = FALSE;
  self->apple_parameters = g_ptr_array_new_with_free_func (g_free);
}

static void
resin_macho_mapper_dispose (GObject * object)
{
  ResinMachoMapper * self = RESIN_MACHO_MAPPER (object);

  g_clear_object (&self->local_resolver);
  g_clear_object (&self->target);
  g_clear_object (&self->resolver);
  g_clear_object (&self->module);

  G_OBJECT_CLASS (resin_macho_mapper_parent_class)->dispose (object);
}

static void
resin_macho_mapper_finalize (GObject * object)
{
  ResinMachoMapper * self = RESIN_MACHO_MAPPER (object);

  g_clear_pointer (&self->mappings, g_hash_table_unref);
  g_slist_free_full (self->children, g_object_unref);

  g_clear_pointer (&self->threaded_regions, g_array_unref);
  g_clear_pointer (&self->threaded_symbols, g_array_unref);
  g_clear_pointer (&self->chained_symbols, g_array_unref);

  g_free (self->runtime);

  g_ptr_array_unref (self->apple_parameters);
  g_clear_pointer (&self->dependencies, g_ptr_array_unref);

  g_clear_pointer (&self->blob, g_bytes_unref);
  g_free (self->path);
  g_free (self->name);

  G_OBJECT_CLASS (resin_macho_mapper_parent_class)->finalize (object);
}

static void
resin_macho_mapper_get_property (GObject * object,
                               guint property_id,
                               GValue * value,
                               GParamSpec * pspec)
{
  ResinMachoMapper * self = RESIN_MACHO_MAPPER (object);

  switch (property_id)
  {
    case PROP_NAME:
      g_value_set_string (value, self->name);
      break;
    case PROP_MODULE:
      g_value_set_object (value, self->module);
      break;
    case PROP_RESOLVER:
      g_value_set_object (value, self->resolver);
      break;
    case PROP_PARENT:
      g_value_set_object (value, self->parent);
      break;
    default:
      G_OBJECT_WARN_INVALID_PROPERTY_ID (object, property_id, pspec);
  }
}

static void
resin_macho_mapper_set_property (GObject * object,
                               guint property_id,
                               const GValue * value,
                               GParamSpec * pspec)
{
  ResinMachoMapper * self = RESIN_MACHO_MAPPER (object);

  switch (property_id)
  {
    case PROP_NAME:
      g_free (self->name);
      self->name = g_value_dup_string (value);
      break;
    case PROP_PATH:
      g_free (self->path);
      self->path = g_value_dup_string (value);
      break;
    case PROP_BLOB:
      g_clear_pointer (&self->blob, g_bytes_unref);
      self->blob = g_value_dup_boxed (value);
      break;
    case PROP_RESOLVER:
      g_clear_object (&self->resolver);
      self->resolver = g_value_dup_object (value);
      break;
    case PROP_PARENT:
      self->parent = g_value_get_object (value);
      break;
    default:
      G_OBJECT_WARN_INVALID_PROPERTY_ID (object, property_id, pspec);
  }
}

ResinMapper *
resin_mapper_new_from_file (const gchar * path,
                          ResinModuleResolver * resolver,
                          GError ** error)
{
  return g_initable_new (RESIN_TYPE_MACHO_MAPPER, NULL, error,
      "name", path,
      "path", path,
      "resolver", resolver,
      NULL);
}

ResinMapper *
resin_mapper_new_take_blob (const gchar * name,
                          GBytes * blob,
                          ResinModuleResolver * resolver,
                          GError ** error)
{
  ResinMapper * mapper;

  mapper = g_initable_new (RESIN_TYPE_MACHO_MAPPER, NULL, error,
      "name", name,
      "blob", blob,
      "resolver", resolver,
      NULL);
  g_bytes_unref (blob);

  return mapper;
}

static gboolean
resin_macho_mapper_initable_init (GInitable * initable,
                                GCancellable * cancellable,
                                GError ** error)
{
  ResinMachoMapper * self = RESIN_MACHO_MAPPER (initable);
  ResinDarwinModuleResolver * resolver = self->resolver;
  ResinMachoMapper * parent = self->parent;

  self->module = (self->path != NULL)
      ? resin_macho_module_new_from_file (self->path, resolver->cpu_type,
          resolver->ptrauth_support, RESIN_MACHO_MODULE_FLAGS_NONE, error)
      : resin_macho_module_new_from_blob (self->blob, resolver->cpu_type,
          resolver->ptrauth_support, RESIN_MACHO_MODULE_FLAGS_NONE, error);
  if (self->module == NULL)
    return FALSE;

  if (self->module->name == NULL)
    g_object_set (self->module, "name", self->name, NULL);
  self->image = self->module->image;

  resin_darwin_query_shared_cache_range (resolver->task,
      &self->shared_cache_range);

  resin_macho_module_query_tlv_parameters (self->module, &self->tlv);

  if (self->tlv.num_descriptors != 0)
  {
    self->pthread_key_create = resin_macho_mapper_find_export (self,
        "/usr/lib/system/libsystem_pthread.dylib", "pthread_key_create");
    self->pthread_key_delete = resin_macho_mapper_find_export (self,
        "/usr/lib/system/libsystem_pthread.dylib", "pthread_key_delete");
    self->pthread_setspecific = resin_macho_mapper_find_export (self,
        "/usr/lib/system/libsystem_pthread.dylib", "pthread_setspecific");
    self->calloc = resin_macho_mapper_find_export (self,
        "/usr/lib/system/libsystem_malloc.dylib", "calloc");
    self->memcpy = resin_macho_mapper_find_export (self,
        "/usr/lib/system/libsystem_c.dylib", "memcpy");
    self->free = resin_macho_mapper_find_export (self,
        "/usr/lib/system/libsystem_malloc.dylib", "free");
  }

  if (parent != NULL)
    resin_macho_mapper_add_pending_mapping (parent, self->name, self);

  return resin_macho_mapper_load (self, error);
}

static ResinAddress
resin_macho_mapper_find_export (ResinMachoMapper * self,
                              const gchar * module_name,
                              const gchar * symbol)
{
  ResinDarwinModuleResolver * resolver = self->resolver;
  ResinMachoModule * module;
  ResinAddress address;

  module = resin_darwin_module_resolver_find_macho_module_by_name (resolver,
      module_name);
  address = resin_strip_code_address (
      resin_darwin_module_resolver_find_export_address (resolver, module,
          symbol));
  g_object_unref (module);

  return address;
}

static gboolean
resin_macho_mapper_load (ResinMachoMapper * self,
                       GError ** error)
{
  ResinMachoModule * module = self->module;
  GArray * dependencies;
  guint i;

  self->dependencies = g_ptr_array_sized_new (5);

  if (self->parent == NULL)
  {
    self->mappings = g_hash_table_new_full (g_str_hash, g_str_equal, g_free,
        (GDestroyNotify) resin_macho_mapping_free);
    resin_macho_mapper_add_pending_mapping (self, module->name, self);
  }

  dependencies = module->dependencies;
  for (i = 0; i != dependencies->len; i++)
  {
    ResinMachoMapping * dependency;

    dependency = resin_macho_mapper_get_dependency_by_name (self,
        g_array_index (dependencies, ResinDependencyDetails, i).name,
        error);
    if (dependency == NULL)
      return FALSE;
    g_ptr_array_add (self->dependencies, dependency);
  }

  return TRUE;
}

static void
resin_macho_mapper_set_target (ResinMapper * mapper,
                             ResinProcessMemory * target)
{
  ResinMachoMapper * self = RESIN_MACHO_MAPPER (mapper);
  GSList * cur;

  g_set_object (&self->target, target);

  for (cur = self->children; cur != NULL; cur = cur->next)
    resin_macho_mapper_set_target (RESIN_MAPPER (cur->data), target);
}

static void
resin_macho_mapper_add_apple_parameter (ResinMapper * mapper,
                                      const gchar * key,
                                      const gchar * value)
{
  ResinMachoMapper * self = RESIN_MACHO_MAPPER (mapper);

  g_ptr_array_add (self->apple_parameters, g_strconcat (key, "=", value, NULL));

  resin_macho_mapper_discard_footprint_budget (self);
}

static gboolean
resin_macho_mapper_map (ResinMapper * mapper,
                      gsize extra_size,
                      ResinAddress * extra_address,
                      GError ** error)
{
  ResinMachoMapper * self = RESIN_MACHO_MAPPER (mapper);
  gsize mapped_size, extra_vm_size;
  ResinAddress base_address;

  mapped_size = resin_macho_mapper_get_total_size (self);
  extra_vm_size = RESIN_ALIGN_SIZE (extra_size, self->resolver->page_size);

  base_address = resin_process_memory_alloc (self->target,
      mapped_size + extra_vm_size, self->resolver->page_size);
  if (base_address == 0)
    goto alloc_failed;
  self->range.base_address = base_address;
  self->range.size = mapped_size + extra_vm_size;
  if (extra_address != NULL)
    *extra_address = base_address + mapped_size;

  if (!resin_macho_mapper_map_at (self, base_address, error))
    goto map_failed;

  return TRUE;

alloc_failed:
  {
    g_set_error (error, RESIN_ERROR, RESIN_ERROR_FAILED,
        "Unable to allocate target memory");
    return FALSE;
  }
map_failed:
  {
    resin_macho_mapper_unmap (mapper);
    return FALSE;
  }
}

static gsize
resin_macho_mapper_get_total_size (ResinMachoMapper * self)
{
  gsize total;
  GSList * cur;

  total = 0;

  for (cur = self->children; cur != NULL; cur = cur->next)
  {
    ResinMachoMapper * child = cur->data;

    total += resin_macho_mapper_get_footprint_budget (child);
  }

  total += resin_macho_mapper_get_footprint_budget (self);

  return total;
}

static gsize
resin_macho_mapper_get_footprint_budget (ResinMachoMapper * self)
{
  if (self->vm_size == 0)
    resin_macho_mapper_init_footprint_budget (self);

  return self->vm_size;
}

static void
resin_macho_mapper_discard_footprint_budget (ResinMachoMapper * self)
{
  self->vm_size = 0;
}

static void
resin_macho_mapper_init_footprint_budget (ResinMachoMapper * self)
{
  ResinMachoModule * module = self->module;
  ResinMachoModuleImage * image = self->image;
  gsize pointer_size = self->module->pointer_size;
  guint page_size = self->resolver->page_size;
  gsize segments_size;
  guint i;
  ResinAccumulateFootprintContext runtime;
  gsize header_size;
  GPtrArray * params;
  const gsize rounded_alignment_padding_for_code = 4;
  const gsize rounded_alignment_padding_for_pointers = pointer_size;

  if (image->shared_segments->len == 0)
  {
    segments_size = 0;
    for (i = 0; i != module->segments->len; i++)
    {
      ResinMachoSegment * segment =
          &g_array_index (module->segments, ResinMachoSegment, i);

      segments_size += segment->vm_size;
      if (segment->vm_size % page_size != 0)
        segments_size += page_size - (segment->vm_size % page_size);
    }
  }
  else
  {
    segments_size = image->size;
  }

  runtime.mapper = self;
  runtime.total = 0;
  runtime.chained_fixups_count = 0;
  runtime.chained_imports_count = 0;
  runtime.threaded_regions_count = 0;

  header_size = RESIN_MAPPER_HEADER_BASE_SIZE;
  params = self->apple_parameters;
  header_size += params->len * pointer_size;
  for (i = 0; i != params->len; i++)
  {
    const gchar * param = g_ptr_array_index (params, i);
    header_size += strlen (param) + 1;
  }
  header_size = RESIN_ALIGN_SIZE (header_size, 16);

  resin_macho_module_enumerate_chained_fixups (module,
      resin_accumulate_chained_fixups_size, &runtime);
  resin_macho_module_enumerate_binds (module,
      resin_accumulate_bind_footprint_size, &runtime);
  resin_macho_module_enumerate_lazy_binds (module,
      resin_accumulate_bind_footprint_size, &runtime);
  resin_macho_module_enumerate_init_pointers (module,
      resin_accumulate_init_pointers_footprint_size, &runtime);
  resin_macho_module_enumerate_init_offsets (module,
      resin_accumulate_init_offsets_footprint_size, &runtime);
  resin_macho_module_enumerate_term_pointers (module,
      resin_accumulate_term_footprint_size, &runtime);

  if (self->tlv.num_descriptors != 0)
    runtime.total += RESIN_MAPPER_TLV_THUNK_SIZE + RESIN_MAPPER_INIT_TLV_SIZE;

  if (runtime.chained_fixups_count != 0)
  {
    header_size += rounded_alignment_padding_for_code;
    header_size += sizeof (resin_fixup_chain_processor_code);
  }

  if (runtime.chained_imports_count != 0)
  {
    header_size += rounded_alignment_padding_for_pointers;
    header_size += runtime.chained_imports_count * pointer_size;
  }

  runtime.total += header_size;
  runtime.total += g_slist_length (self->children) * RESIN_MAPPER_DEPENDENCY_SIZE;
  runtime.total += RESIN_MAPPER_CODE_BASE_SIZE;
  if (runtime.threaded_regions_count != 0)
    runtime.total += RESIN_MAPPER_THREADED_BINDS_CALL_SIZE;

  self->runtime_vm_size = runtime.total;
  if (runtime.total % page_size != 0)
    self->runtime_vm_size += page_size - (runtime.total % page_size);
  self->runtime_file_size = runtime.total;
  self->runtime_header_size = header_size;

  self->vm_size = segments_size + self->runtime_vm_size;

  self->chained_fixups_count = runtime.chained_fixups_count;
}

static gboolean
resin_macho_mapper_map_at (ResinMachoMapper * self,
                         ResinAddress base_address,
                         GError ** error)
{
  ResinMapContext ctx;
  gsize total_vm_size;
  ResinAddress macho_base_address, child_base_address;
  GSList * cur;
  ResinMachoModule * module = self->module;
  guint i;
  GArray * shared_segments;

  g_assert (!self->mapped);

  ctx.mapper = self;
  ctx.success = TRUE;
  ctx.error = error;

  total_vm_size = resin_macho_mapper_get_total_size (self);

  macho_base_address = base_address;
  self->runtime_address =
      base_address + (self->vm_size - self->runtime_vm_size);

  child_base_address = self->runtime_address + self->runtime_vm_size;
  for (cur = self->children; cur != NULL; cur = cur->next)
  {
    ResinMachoMapper * child = cur->data;

    ctx.success = resin_macho_mapper_map_at (child, child_base_address, error);
    if (!ctx.success)
      goto beach;
    child_base_address += child->vm_size;
  }

  g_object_set (module, "base-address", macho_base_address, NULL);

  resin_macho_module_enumerate_chained_fixups (module,
      resin_macho_mapper_resolve_chained_imports, &ctx);
  if (!ctx.success)
    goto beach;

  resin_macho_module_enumerate_rebases (module, resin_macho_mapper_rebase, &ctx);
  if (!ctx.success)
    goto beach;

  resin_macho_module_enumerate_binds (module, resin_macho_mapper_bind, &ctx);
  if (!ctx.success)
    goto beach;

  resin_macho_module_enumerate_lazy_binds (module, resin_macho_mapper_bind, &ctx);
  if (!ctx.success)
    goto beach;

  resin_macho_mapper_alloc_and_emit_runtime (self, base_address, total_vm_size);

  for (i = 0; i != module->segments->len; i++)
  {
    ResinMachoSegment * s =
        &g_array_index (module->segments, ResinMachoSegment, i);
    ResinAddress segment_address;
    guint64 file_offset;

    if (s->file_size == 0)
      continue;

    segment_address =
        macho_base_address + s->vm_address - module->preferred_address;
    file_offset =
        (s->file_offset != 0) ? s->file_offset - self->image->source_offset : 0;

    if (!resin_process_memory_map (self->target, segment_address, s->vm_size,
        self->image->data + file_offset, s->file_size,
        resin_page_protection_from_mach (s->protection)))
    {
      goto map_failed;
    }
  }

  shared_segments = self->image->shared_segments;
  for (i = 0; i != shared_segments->len; i++)
  {
    ResinMachoModuleImageSegment * s =
        &g_array_index (shared_segments, ResinMachoModuleImageSegment, i);
    ResinAddress segment_address = macho_base_address + s->offset;

    if (!resin_process_memory_map (self->target, segment_address, s->size,
        self->image->data + s->offset, s->size,
        resin_page_protection_from_mach (s->protection)))
    {
      goto map_failed;
    }
  }

  if (!resin_process_memory_write (self->target, self->runtime_address,
      self->runtime, self->runtime_file_size))
  {
    goto write_failed;
  }

  if (!resin_process_memory_mark_code (self->target, self->runtime_address,
      self->runtime_vm_size))
  {
    goto protect_failed;
  }

  self->mapped = TRUE;

beach:
  return ctx.success;

map_failed:
  {
    g_set_error (error, RESIN_ERROR, RESIN_ERROR_FAILED,
        "Unable to map segment into target memory");
    return FALSE;
  }
write_failed:
  {
    g_set_error (error, RESIN_ERROR, RESIN_ERROR_FAILED,
        "Unable to write to target memory");
    return FALSE;
  }
protect_failed:
  {
    g_set_error (error, RESIN_ERROR, RESIN_ERROR_FAILED,
        "Unable to change protection of target memory");
    return FALSE;
  }
}

static void
resin_macho_mapper_unmap (ResinMapper * mapper)
{
  ResinMachoMapper * self = RESIN_MACHO_MAPPER (mapper);

  resin_process_memory_free (self->target, self->range.base_address,
      self->range.size);
  self->range.base_address = 0;
  self->range.size = 0;
}

static const ResinMemoryRange *
resin_macho_mapper_get_range (ResinMapper * mapper)
{
  ResinMachoMapper * self = RESIN_MACHO_MAPPER (mapper);

  return &self->range;
}

static ResinAddress
resin_macho_mapper_constructor (ResinMapper * mapper)
{
  ResinMachoMapper * self = RESIN_MACHO_MAPPER (mapper);

  g_assert (self->mapped);

  return resin_macho_mapper_make_code_address (self, self->runtime_address +
      self->runtime_header_size + self->constructor_offset);
}

static ResinAddress
resin_macho_mapper_destructor (ResinMapper * mapper)
{
  ResinMachoMapper * self = RESIN_MACHO_MAPPER (mapper);

  g_assert (self->mapped);

  return resin_macho_mapper_make_code_address (self, self->runtime_address +
      self->runtime_header_size + self->destructor_offset);
}

static ResinAddress
resin_macho_mapper_resolve (ResinMapper * mapper,
                          const gchar * symbol)
{
  ResinMachoMapper * self = RESIN_MACHO_MAPPER (mapper);
  ResinMachoModule * module = self->module;
  gchar * mangled_symbol;
  ResinMachoSymbolValue v;
  gboolean success;

  g_assert (self->mapped);

  mangled_symbol = g_strconcat ("_", symbol, NULL);
  success = resin_macho_mapper_resolve_symbol (self, module, mangled_symbol, &v);
  g_free (mangled_symbol);

  if (!success)
    return 0;

  if (v.resolver != 0)
    return 0;

  if (resin_macho_module_is_address_in_text_section (module, v.address))
    v.address = resin_macho_mapper_make_code_address (self, v.address);

  return v.address;
}

static void
resin_macho_mapper_enumerate_exports (ResinMapper * mapper,
                                    ResinFoundExportFunc func,
                                    gpointer user_data)
{
  ResinMachoMapper * self = RESIN_MACHO_MAPPER (mapper);
  ResinEnumerateExportsContext ctx;

  ctx.func = func;
  ctx.user_data = user_data;
  ctx.mapper = self;

  resin_macho_module_enumerate_exports (self->module, resin_emit_export, &ctx);
}

static ResinAddress
resin_macho_mapper_make_code_address (ResinMachoMapper * self,
                                    ResinAddress value)
{
  ResinAddress result = value;

  if (self->resolver->ptrauth_support == RESIN_PTRAUTH_SUPPORTED)
    result = resin_sign_code_address (result);

  return result;
}

static gboolean
resin_emit_export (const ResinMachoExportDetails * details,
                 gpointer user_data)
{
  ResinEnumerateExportsContext * ctx = user_data;
  ResinMachoMapper * self = ctx->mapper;
  ResinExportDetails export;

  if (!resin_darwin_module_resolver_resolve_export (self->resolver, self->module,
      details, &export))
  {
    return TRUE;
  }

  return ctx->func (&export, ctx->user_data);
}

static void
resin_macho_mapper_alloc_and_emit_runtime (ResinMachoMapper * self,
                                         ResinAddress base_address,
                                         gsize size)
{
  GPtrArray * params = self->apple_parameters;
  gsize header_size = self->runtime_header_size;
  gsize pointer_size = self->module->pointer_size;
  const ResinMachoTlvParameters * tlv = &self->tlv;
  gpointer runtime;
  guint strv_length, strv_size;
  gint * strv_offsets;
  GString * strv_blob;
  guint i;
  gpointer cursor;
  ResinAddress pc, alignment_offset;
  gsize code_size;

  runtime = g_malloc0 (self->runtime_file_size);

  strv_length = 1 + params->len;
  strv_size = (strv_length + 1) * pointer_size;
  strv_offsets = g_newa (gint, strv_length);
  strv_blob = g_string_new ("");

  strv_offsets[0] = 0;
  g_string_append_printf (strv_blob,
      "kestrel_dylib_range=0x%" G_GINT64_MODIFIER "x,0x%" G_GSIZE_MODIFIER "x",
      base_address, size);

  for (i = 0; i != params->len; i++)
  {
    g_string_append_c (strv_blob, '\0');

    strv_offsets[1 + i] = strv_blob->len;
    g_string_append (strv_blob, g_ptr_array_index (params, i));
  }

  cursor = runtime;
  pc = self->runtime_address;

#define RESIN_ADVANCE_BY(n) \
    G_STMT_START \
    { \
      cursor += n; \
      pc += n; \
    } \
    G_STMT_END

  self->apple_strv = pc;

  for (i = 0; i != strv_length; i++)
  {
    gint offset = strv_offsets[i];
    ResinAddress str_address;

    str_address = self->runtime_address + strv_size + offset;

    if (pointer_size == 4)
      *((guint32 *) cursor) = str_address;
    else
      *((guint64 *) cursor) = str_address;

    RESIN_ADVANCE_BY (pointer_size);
  }

  /* String vector terminator goes here. */
  self->empty_strv = pc;
  RESIN_ADVANCE_BY (pointer_size);

  memcpy (cursor, strv_blob->str, strv_blob->len);
  RESIN_ADVANCE_BY (strv_blob->len + 1);

  g_string_free (strv_blob, TRUE);

  if (self->chained_fixups_count != 0)
  {
    alignment_offset = pc % 4;
    if (alignment_offset != 0)
      RESIN_ADVANCE_BY (4 - alignment_offset);

    self->process_chained_fixups = pc;
    memcpy (cursor, resin_fixup_chain_processor_code,
        sizeof (resin_fixup_chain_processor_code));
    RESIN_ADVANCE_BY (sizeof (resin_fixup_chain_processor_code));
  }
  else
  {
    self->process_chained_fixups = 0;
  }

  if (self->chained_symbols != NULL && self->chained_symbols->len != 0)
  {
    alignment_offset = pc % pointer_size;
    if (alignment_offset != 0)
      RESIN_ADVANCE_BY (pointer_size - alignment_offset);

    self->chained_symbols_vector = pc;
    memcpy (cursor, self->chained_symbols->data,
        self->chained_symbols->len * pointer_size);
    RESIN_ADVANCE_BY (self->chained_symbols->len * pointer_size);
  }
  else
  {
    self->chained_symbols_vector = 0;
  }

  if (tlv->num_descriptors != 0)
  {
    self->pthread_key =
        self->module->base_address + tlv->descriptors_offset + pointer_size;
  }

#undef RESIN_ADVANCE_BY

  resin_emit_runtime (self, runtime + header_size,
      self->runtime_address + header_size, &code_size);
  g_assert (header_size + code_size <= self->runtime_file_size);

  g_free (self->runtime);
  self->runtime = runtime;
}

#if defined (HAVE_I386)

typedef struct _ResinEmitX86Context ResinEmitX86Context;

struct _ResinEmitX86Context
{
  ResinMachoMapper * mapper;
  ResinX86Writer * cw;
  ResinAddress tlv_thunk;
};

static void resin_emit_child_constructor_call (ResinMachoMapper * child,
    ResinEmitX86Context * ctx);
static void resin_emit_child_destructor_call (ResinMachoMapper * child,
    ResinEmitX86Context * ctx);
static gboolean resin_emit_chained_fixup_call (
    const ResinMachoChainedFixupsDetails * details, ResinEmitX86Context * ctx);
static gboolean resin_emit_resolve_if_needed (
    const ResinMachoBindDetails * details, ResinEmitX86Context * ctx);
static gboolean resin_emit_init_calls (
    const ResinMachoInitPointersDetails * details, ResinEmitX86Context * ctx);
static gboolean resin_emit_term_calls (
    const ResinMachoTermPointersDetails * details, ResinEmitX86Context * ctx);
static void resin_emit_tlv_thunk (ResinEmitX86Context * ctx);
static void resin_emit_tlv_init_code (ResinEmitX86Context * ctx);

static void
resin_emit_runtime (ResinMachoMapper * self,
                  gpointer output_buffer,
                  ResinAddress pc,
                  gsize * size)
{
  ResinMachoModule * module = self->module;
  const ResinMachoTlvParameters * tlv = &self->tlv;
  ResinX86Writer cw;
  ResinEmitX86Context ctx;
  GSList * children_reversed;

  resin_x86_writer_init (&cw, output_buffer);
  cw.pc = pc;
  resin_x86_writer_set_target_cpu (&cw, self->module->cpu_type);

  ctx.mapper = self;
  ctx.cw = &cw;

  if (self->parent == NULL)
  {
    /* atexit stub */
    resin_x86_writer_put_xor_reg_reg (&cw, RESIN_X86_XAX, RESIN_X86_XAX);
    resin_x86_writer_put_ret (&cw);
  }

  if (tlv->num_descriptors != 0)
  {
    ctx.tlv_thunk = cw.pc;
    resin_emit_tlv_thunk (&ctx);
  }

  self->constructor_offset = resin_x86_writer_offset (&cw);
  resin_x86_writer_put_push_reg (&cw, RESIN_X86_XBP);
  resin_x86_writer_put_push_reg (&cw, RESIN_X86_XBX);
  resin_x86_writer_put_sub_reg_imm (&cw, RESIN_X86_XSP, self->module->pointer_size);

  g_slist_foreach (self->children, (GFunc) resin_emit_child_constructor_call,
      &ctx);
  resin_macho_module_enumerate_chained_fixups (module,
      (ResinFoundMachoChainedFixupsFunc) resin_emit_chained_fixup_call, &ctx);
  resin_macho_module_enumerate_binds (module,
      (ResinFoundMachoBindFunc) resin_emit_resolve_if_needed, &ctx);
  resin_macho_module_enumerate_lazy_binds (module,
      (ResinFoundMachoBindFunc) resin_emit_resolve_if_needed, &ctx);

  if (tlv->num_descriptors != 0)
    resin_emit_tlv_init_code (&ctx);

  resin_macho_module_enumerate_init_pointers (module,
      (ResinFoundMachoInitPointersFunc) resin_emit_init_calls, &ctx);

  resin_x86_writer_put_add_reg_imm (&cw, RESIN_X86_XSP, self->module->pointer_size);
  resin_x86_writer_put_pop_reg (&cw, RESIN_X86_XBX);
  resin_x86_writer_put_pop_reg (&cw, RESIN_X86_XBP);
  resin_x86_writer_put_ret (&cw);

  self->destructor_offset = resin_x86_writer_offset (&cw);
  resin_x86_writer_put_push_reg (&cw, RESIN_X86_XBP);
  resin_x86_writer_put_push_reg (&cw, RESIN_X86_XBX);
  resin_x86_writer_put_sub_reg_imm (&cw, RESIN_X86_XSP, self->module->pointer_size);

  resin_macho_module_enumerate_term_pointers (module,
      (ResinFoundMachoTermPointersFunc) resin_emit_term_calls, &ctx);
  children_reversed = g_slist_reverse (g_slist_copy (self->children));
  g_slist_foreach (children_reversed, (GFunc) resin_emit_child_destructor_call,
      &ctx);
  g_slist_free (children_reversed);

  if (tlv->num_descriptors != 0)
  {
    resin_x86_writer_put_mov_reg_address (&cw, RESIN_X86_XBX, self->pthread_key);
    resin_x86_writer_put_mov_reg_reg_ptr (&cw, RESIN_X86_XBX, RESIN_X86_XBX);
    resin_x86_writer_put_shl_reg_u8 (&cw, RESIN_X86_XBX, 3);

    resin_x86_writer_put_mov_reg_gs_reg_ptr (&cw, RESIN_X86_XAX, RESIN_X86_XBX);
    resin_x86_writer_put_call_address_with_arguments (&cw, RESIN_CALL_CAPI,
        self->free, 1,
        RESIN_ARG_REGISTER, RESIN_X86_XAX);
    resin_x86_writer_put_xor_reg_reg (&cw, RESIN_X86_XAX, RESIN_X86_XAX);
    resin_x86_writer_put_mov_gs_reg_ptr_reg (&cw, RESIN_X86_XBX, RESIN_X86_XAX);

    resin_x86_writer_put_shr_reg_u8 (&cw, RESIN_X86_XBX, 3);
    resin_x86_writer_put_call_address_with_arguments (&cw, RESIN_CALL_CAPI,
        self->pthread_key_delete, 1,
        RESIN_ARG_REGISTER, RESIN_X86_XBX);
  }

  resin_x86_writer_put_add_reg_imm (&cw, RESIN_X86_XSP, self->module->pointer_size);
  resin_x86_writer_put_pop_reg (&cw, RESIN_X86_XBX);
  resin_x86_writer_put_pop_reg (&cw, RESIN_X86_XBP);
  resin_x86_writer_put_ret (&cw);

  resin_x86_writer_flush (&cw);
  *size = resin_x86_writer_offset (&cw);
  resin_x86_writer_clear (&cw);
}

static void
resin_emit_child_constructor_call (ResinMachoMapper * child,
                                 ResinEmitX86Context * ctx)
{
  ResinX86Writer * cw = ctx->cw;

  resin_x86_writer_put_mov_reg_address (cw, RESIN_X86_XCX,
      resin_macho_mapper_constructor (RESIN_MAPPER (child)));
  resin_x86_writer_put_call_reg (cw, RESIN_X86_XCX);
}

static void
resin_emit_child_destructor_call (ResinMachoMapper * child,
                                ResinEmitX86Context * ctx)
{
  ResinX86Writer * cw = ctx->cw;

  resin_x86_writer_put_mov_reg_address (cw, RESIN_X86_XCX,
      resin_macho_mapper_destructor (RESIN_MAPPER (child)));
  resin_x86_writer_put_call_reg (cw, RESIN_X86_XCX);
}

static gboolean
resin_emit_chained_fixup_call (const ResinMachoChainedFixupsDetails * details,
                             ResinEmitX86Context * ctx)
{
  ResinMachoMapper * mapper = ctx->mapper;
  ResinMachoModule * module = mapper->module;

  resin_x86_writer_put_call_address_with_aligned_arguments (ctx->cw,
      RESIN_CALL_CAPI, mapper->process_chained_fixups, 4,
      RESIN_ARG_ADDRESS, details->vm_address,
      RESIN_ARG_ADDRESS, module->base_address,
      RESIN_ARG_ADDRESS, module->preferred_address,
      RESIN_ARG_ADDRESS, mapper->chained_symbols_vector);

  return TRUE;
}

static gboolean
resin_emit_resolve_if_needed (const ResinMachoBindDetails * details,
                            ResinEmitX86Context * ctx)
{
  ResinMachoMapper * self = ctx->mapper;
  ResinX86Writer * cw = ctx->cw;
  ResinMachoMapping * dependency;
  ResinMachoSymbolValue value;
  gboolean success;
  ResinAddress entry;

  if (details->type != RESIN_MACHO_BIND_POINTER)
    return TRUE;

  dependency = resin_macho_mapper_get_dependency_by_ordinal (self,
      details->library_ordinal, NULL);
  if (dependency == NULL)
    return TRUE;
  success = resin_macho_mapper_resolve_symbol (self, dependency->module,
      details->symbol_name, &value);
  if (!success || value.resolver == 0)
    return TRUE;

  entry = self->module->base_address + details->segment->vm_address +
      details->offset;

  resin_x86_writer_put_mov_reg_address (cw, RESIN_X86_XCX, value.resolver);
  resin_x86_writer_put_call_reg (cw, RESIN_X86_XCX);
  resin_x86_writer_put_mov_reg_address (cw, RESIN_X86_XCX, details->addend);
  resin_x86_writer_put_add_reg_reg (cw, RESIN_X86_XAX, RESIN_X86_XCX);
  resin_x86_writer_put_mov_reg_address (cw, RESIN_X86_XCX, entry);
  resin_x86_writer_put_mov_reg_ptr_reg (cw, RESIN_X86_XCX, RESIN_X86_XAX);

  return TRUE;
}

static gboolean
resin_emit_init_calls (const ResinMachoInitPointersDetails * details,
                     ResinEmitX86Context * ctx)
{
  ResinMachoMapper * self = ctx->mapper;
  ResinX86Writer * cw = ctx->cw;
  gconstpointer next_label = GSIZE_TO_POINTER (details->address);

  resin_x86_writer_put_mov_reg_address (cw, RESIN_X86_XBP, details->address);
  resin_x86_writer_put_mov_reg_address (cw, RESIN_X86_XBX, details->count);

  resin_x86_writer_put_label (cw, next_label);

  resin_x86_writer_put_mov_reg_reg_ptr (cw, RESIN_X86_XAX, RESIN_X86_XBP);
  resin_x86_writer_put_call_reg_with_aligned_arguments (cw, RESIN_CALL_CAPI,
      RESIN_X86_XAX, 5,
      /*   argc */ RESIN_ARG_ADDRESS, RESIN_ADDRESS (0),
      /*   argv */ RESIN_ARG_ADDRESS, RESIN_ADDRESS (self->empty_strv),
      /*   envp */ RESIN_ARG_ADDRESS, RESIN_ADDRESS (self->empty_strv),
      /*  apple */ RESIN_ARG_ADDRESS, RESIN_ADDRESS (self->apple_strv),
      /* result */ RESIN_ARG_ADDRESS, RESIN_ADDRESS (0));

  resin_x86_writer_put_add_reg_imm (cw, RESIN_X86_XBP, self->module->pointer_size);
  resin_x86_writer_put_dec_reg (cw, RESIN_X86_XBX);
  resin_x86_writer_put_jcc_short_label (cw, X86_INS_JNE, next_label, RESIN_NO_HINT);

  return TRUE;
}

static gboolean
resin_emit_term_calls (const ResinMachoTermPointersDetails * details,
                     ResinEmitX86Context * ctx)
{
  ResinMachoMapper * self = ctx->mapper;
  ResinX86Writer * cw = ctx->cw;
  gconstpointer next_label = GSIZE_TO_POINTER (details->address);

  resin_x86_writer_put_mov_reg_address (cw, RESIN_X86_XBP, details->address +
      ((details->count - 1) * self->module->pointer_size));
  resin_x86_writer_put_mov_reg_address (cw, RESIN_X86_XBX, details->count);

  resin_x86_writer_put_label (cw, next_label);

  resin_x86_writer_put_mov_reg_reg_ptr (cw, RESIN_X86_XAX, RESIN_X86_XBP);
  resin_x86_writer_put_call_reg (cw, RESIN_X86_XAX);

  resin_x86_writer_put_sub_reg_imm (cw, RESIN_X86_XBP, self->module->pointer_size);
  resin_x86_writer_put_dec_reg (cw, RESIN_X86_XBX);
  resin_x86_writer_put_jcc_short_label (cw, X86_INS_JNE, next_label, RESIN_NO_HINT);

  return TRUE;
}

static void
resin_emit_tlv_thunk (ResinEmitX86Context * ctx)
{
  ResinMachoMapper * self = ctx->mapper;
  ResinX86Writer * cw = ctx->cw;
  const ResinMachoTlvParameters * tlv = &self->tlv;
  ResinAddress thread_data = self->module->base_address + tlv->data_offset;
  gconstpointer lookup_label = GSIZE_TO_POINTER (cw->code + 1);
  gconstpointer found_label = GSIZE_TO_POINTER (cw->code + 2);

  resin_x86_writer_put_label (cw, lookup_label);
  resin_x86_writer_put_mov_reg_reg_offset_ptr (cw, RESIN_X86_XAX, RESIN_X86_XDI, 8);
  resin_x86_writer_put_shl_reg_u8 (cw, RESIN_X86_XAX, 3);
  resin_x86_writer_put_mov_reg_gs_reg_ptr (cw, RESIN_X86_XAX, RESIN_X86_XAX);
  resin_x86_writer_put_test_reg_reg (cw, RESIN_X86_XAX, RESIN_X86_XAX);
  resin_x86_writer_put_jcc_near_label (cw, X86_INS_JNE, found_label,
      RESIN_NO_HINT);

  resin_x86_writer_put_push_reg (cw, RESIN_X86_XCX);
  resin_x86_writer_put_push_reg (cw, RESIN_X86_XDX);
  resin_x86_writer_put_push_reg (cw, RESIN_X86_XSI);
  resin_x86_writer_put_push_reg (cw, RESIN_X86_R8);
  resin_x86_writer_put_push_reg (cw, RESIN_X86_R9);
  resin_x86_writer_put_push_reg (cw, RESIN_X86_R10);
  resin_x86_writer_put_push_reg (cw, RESIN_X86_R11);
  resin_x86_writer_put_push_reg (cw, RESIN_X86_XDI);
  resin_x86_writer_put_sub_reg_imm (cw, RESIN_X86_XSP, 8);
  resin_x86_writer_put_sub_reg_imm (cw, RESIN_X86_XSP,
      RESIN_MAPPER_FXSAVE_AREA_SIZE);
  resin_x86_writer_put_fxsave_reg_ptr (cw, RESIN_X86_XSP);

  resin_x86_writer_put_mov_reg_address (cw, RESIN_X86_XDI, 1);
  resin_x86_writer_put_mov_reg_address (cw, RESIN_X86_XSI,
      tlv->data_size + tlv->bss_size);
  resin_x86_writer_put_mov_reg_address (cw, RESIN_X86_XAX, self->calloc);
  resin_x86_writer_put_call_reg (cw, RESIN_X86_XAX);

  resin_x86_writer_put_mov_reg_reg (cw, RESIN_X86_XDI, RESIN_X86_XAX);
  resin_x86_writer_put_mov_reg_address (cw, RESIN_X86_XSI, thread_data);
  resin_x86_writer_put_mov_reg_address (cw, RESIN_X86_XDX, tlv->data_size);
  resin_x86_writer_put_mov_reg_address (cw, RESIN_X86_XAX, self->memcpy);
  resin_x86_writer_put_call_reg (cw, RESIN_X86_XAX);

  resin_x86_writer_put_mov_reg_reg_offset_ptr (cw, RESIN_X86_XDI, RESIN_X86_XSP,
      RESIN_MAPPER_FXSAVE_AREA_SIZE + 8);
  resin_x86_writer_put_mov_reg_reg_offset_ptr (cw, RESIN_X86_XDI, RESIN_X86_XDI, 8);
  resin_x86_writer_put_mov_reg_reg (cw, RESIN_X86_XSI, RESIN_X86_XAX);
  resin_x86_writer_put_mov_reg_address (cw, RESIN_X86_XAX,
      self->pthread_setspecific);
  resin_x86_writer_put_call_reg (cw, RESIN_X86_XAX);

  resin_x86_writer_put_fxrstor_reg_ptr (cw, RESIN_X86_XSP);
  resin_x86_writer_put_add_reg_imm (cw, RESIN_X86_XSP,
      RESIN_MAPPER_FXSAVE_AREA_SIZE);
  resin_x86_writer_put_add_reg_imm (cw, RESIN_X86_XSP, 8);
  resin_x86_writer_put_pop_reg (cw, RESIN_X86_XDI);
  resin_x86_writer_put_pop_reg (cw, RESIN_X86_R11);
  resin_x86_writer_put_pop_reg (cw, RESIN_X86_R10);
  resin_x86_writer_put_pop_reg (cw, RESIN_X86_R9);
  resin_x86_writer_put_pop_reg (cw, RESIN_X86_R8);
  resin_x86_writer_put_pop_reg (cw, RESIN_X86_XSI);
  resin_x86_writer_put_pop_reg (cw, RESIN_X86_XDX);
  resin_x86_writer_put_pop_reg (cw, RESIN_X86_XCX);
  resin_x86_writer_put_jmp_near_label (cw, lookup_label);

  resin_x86_writer_put_label (cw, found_label);
  resin_x86_writer_put_mov_reg_reg_offset_ptr (cw, RESIN_X86_XDI, RESIN_X86_XDI, 16);
  resin_x86_writer_put_add_reg_reg (cw, RESIN_X86_XAX, RESIN_X86_XDI);
  resin_x86_writer_put_ret (cw);
}

static void
resin_emit_tlv_init_code (ResinEmitX86Context * ctx)
{
  ResinMachoMapper * self = ctx->mapper;
  ResinX86Writer * cw = ctx->cw;
  ResinMachoModule * module = self->module;
  gsize pointer_size = module->pointer_size;
  const ResinMachoTlvParameters * tlv = &self->tlv;
  ResinAddress tlv_section = module->base_address + tlv->descriptors_offset;
  gconstpointer next_label = GSIZE_TO_POINTER (cw->code + 1);

  resin_x86_writer_put_call_address_with_arguments (cw, RESIN_CALL_CAPI,
      self->pthread_key_create, 2,
      RESIN_ARG_ADDRESS, self->pthread_key,
      RESIN_ARG_ADDRESS, self->free);

  resin_x86_writer_put_mov_reg_address (cw, RESIN_X86_XAX, self->pthread_key);
  resin_x86_writer_put_mov_reg_reg_ptr (cw, RESIN_X86_XAX, RESIN_X86_XAX);
  resin_x86_writer_put_mov_reg_address (cw, RESIN_X86_XDX, ctx->tlv_thunk);
  resin_x86_writer_put_mov_reg_address (cw, RESIN_X86_XCX, tlv->num_descriptors);
  resin_x86_writer_put_mov_reg_address (cw, RESIN_X86_XBX, tlv_section);

  resin_x86_writer_put_label (cw, next_label);
  resin_x86_writer_put_mov_reg_ptr_reg (cw, RESIN_X86_XBX, RESIN_X86_XDX);
  resin_x86_writer_put_mov_reg_offset_ptr_reg (cw, RESIN_X86_XBX, pointer_size,
      RESIN_X86_XAX);
  resin_x86_writer_put_add_reg_imm (cw, RESIN_X86_XBX, 3 * pointer_size);
  resin_x86_writer_put_dec_reg (cw, RESIN_X86_XCX);
  resin_x86_writer_put_jcc_short_label (cw, X86_INS_JNE, next_label, RESIN_NO_HINT);
}

#elif defined (HAVE_ARM) || defined (HAVE_ARM64)

typedef struct _ResinEmitArmContext ResinEmitArmContext;
typedef struct _ResinEmitArm64Context ResinEmitArm64Context;

struct _ResinEmitArmContext
{
  ResinMachoMapper * mapper;
  ResinThumbWriter * tw;
};

struct _ResinEmitArm64Context
{
  ResinMachoMapper * mapper;
  ResinArm64Writer * aw;
  ResinAddress tlv_thunk;
};

static void resin_emit_arm_runtime (ResinMachoMapper * self,
    gpointer output_buffer, ResinAddress pc, gsize * size);
static void resin_emit_arm_child_constructor_call (ResinMachoMapper * child,
    ResinEmitArmContext * ctx);
static void resin_emit_arm_child_destructor_call (ResinMachoMapper * child,
    ResinEmitArmContext * ctx);
static gboolean resin_emit_arm_resolve_if_needed (
    const ResinMachoBindDetails * details, ResinEmitArmContext * ctx);
static gboolean resin_emit_arm_init_calls (
    const ResinMachoInitPointersDetails * details, ResinEmitArmContext * ctx);
static gboolean resin_emit_arm_term_calls (
    const ResinMachoTermPointersDetails * details, ResinEmitArmContext * ctx);

static void resin_emit_arm64_runtime (ResinMachoMapper * self,
    gpointer output_buffer, ResinAddress pc, gsize * size);
static void resin_emit_arm64_child_constructor_call (ResinMachoMapper * child,
    ResinEmitArm64Context * ctx);
static void resin_emit_arm64_child_destructor_call (ResinMachoMapper * child,
    ResinEmitArm64Context * ctx);
static gboolean resin_emit_arm64_chained_fixup_call (
    const ResinMachoChainedFixupsDetails * details, ResinEmitArm64Context * ctx);
static gboolean resin_emit_arm64_resolve_if_needed (
    const ResinMachoBindDetails * details, ResinEmitArm64Context * ctx);
static gboolean resin_emit_arm64_init_pointer_calls (
    const ResinMachoInitPointersDetails * details, ResinEmitArm64Context * ctx);
static gboolean resin_emit_arm64_init_offset_calls (
    const ResinMachoInitOffsetsDetails * details, ResinEmitArm64Context * ctx);
static gboolean resin_emit_arm64_term_calls (
    const ResinMachoTermPointersDetails * details, ResinEmitArm64Context * ctx);
static void resin_emit_arm64_tlv_thunk (ResinEmitArm64Context * ctx);
static void resin_emit_arm64_tlv_init_code (ResinEmitArm64Context * ctx);

static void
resin_emit_runtime (ResinMachoMapper * self,
                  gpointer output_buffer,
                  ResinAddress pc,
                  gsize * size)
{
  if (self->module->cpu_type == RESIN_CPU_ARM)
    resin_emit_arm_runtime (self, output_buffer, pc, size);
  else
    resin_emit_arm64_runtime (self, output_buffer, pc, size);
}

static void
resin_emit_arm_runtime (ResinMachoMapper * self,
                      gpointer output_buffer,
                      ResinAddress pc,
                      gsize * size)
{
  ResinMachoModule * module = self->module;
  const ResinMachoTlvParameters * tlv = &self->tlv;
  ResinThumbWriter tw;
  ResinEmitArmContext ctx;
  GSList * children_reversed;

  resin_thumb_writer_init (&tw, output_buffer);
  tw.pc = pc;

  ctx.mapper = self;
  ctx.tw = &tw;

  if (self->parent == NULL)
  {
    /* atexit stub */
    resin_thumb_writer_put_ldr_reg_u32 (&tw, ARM_REG_R0, 0);
    resin_thumb_writer_put_bx_reg (&tw, ARM_REG_LR);
  }

  self->constructor_offset = resin_thumb_writer_offset (&tw) + 1;
  resin_thumb_writer_put_push_regs (&tw, 5, ARM_REG_R4, ARM_REG_R5, ARM_REG_R6,
      ARM_REG_R7, ARM_REG_LR);

  g_slist_foreach (self->children, (GFunc) resin_emit_arm_child_constructor_call,
      &ctx);
  resin_macho_module_enumerate_binds (module,
      (ResinFoundMachoBindFunc) resin_emit_arm_resolve_if_needed, &ctx);
  resin_macho_module_enumerate_lazy_binds (module,
      (ResinFoundMachoBindFunc) resin_emit_arm_resolve_if_needed, &ctx);

  if (tlv->num_descriptors != 0)
  {
    resin_thumb_writer_put_call_address_with_arguments (&tw,
        self->pthread_key_create, 2,
        RESIN_ARG_ADDRESS, self->pthread_key,
        RESIN_ARG_ADDRESS, RESIN_ADDRESS (0) /* destructor */);
  }

  resin_macho_module_enumerate_init_pointers (module,
      (ResinFoundMachoInitPointersFunc) resin_emit_arm_init_calls, &ctx);

  resin_thumb_writer_put_pop_regs (&tw, 5, ARM_REG_R4, ARM_REG_R5, ARM_REG_R6,
      ARM_REG_R7, ARM_REG_PC);

  self->destructor_offset = resin_thumb_writer_offset (&tw) + 1;
  resin_thumb_writer_put_push_regs (&tw, 5, ARM_REG_R4, ARM_REG_R5, ARM_REG_R6,
      ARM_REG_R7, ARM_REG_LR);

  resin_macho_module_enumerate_term_pointers (module,
      (ResinFoundMachoTermPointersFunc) resin_emit_arm_term_calls, &ctx);
  children_reversed = g_slist_reverse (g_slist_copy (self->children));
  g_slist_foreach (children_reversed,
      (GFunc) resin_emit_arm_child_destructor_call, &ctx);
  g_slist_free (children_reversed);

  if (tlv->num_descriptors != 0)
  {
    resin_thumb_writer_put_ldr_reg_address (&tw, ARM_REG_R4, self->pthread_key);
    resin_thumb_writer_put_ldr_reg_reg (&tw, ARM_REG_R4, ARM_REG_R4);

    resin_thumb_writer_put_call_address_with_arguments (&tw,
        self->pthread_key_delete, 1,
        RESIN_ARG_REGISTER, ARM_REG_R4);
  }

  resin_thumb_writer_put_pop_regs (&tw, 5, ARM_REG_R4, ARM_REG_R5, ARM_REG_R6,
      ARM_REG_R7, ARM_REG_PC);

  resin_thumb_writer_flush (&tw);
  *size = resin_thumb_writer_offset (&tw);
  resin_thumb_writer_clear (&tw);
}

static void
resin_emit_arm_child_constructor_call (ResinMachoMapper * child,
                                     ResinEmitArmContext * ctx)
{
  ResinThumbWriter * tw = ctx->tw;

  resin_thumb_writer_put_ldr_reg_address (tw, ARM_REG_R0,
      resin_macho_mapper_constructor (RESIN_MAPPER (child)));
  resin_thumb_writer_put_blx_reg (tw, ARM_REG_R0);
}

static void
resin_emit_arm_child_destructor_call (ResinMachoMapper * child,
                                    ResinEmitArmContext * ctx)
{
  ResinThumbWriter * tw = ctx->tw;

  resin_thumb_writer_put_ldr_reg_address (tw, ARM_REG_R0,
      resin_macho_mapper_destructor (RESIN_MAPPER (child)));
  resin_thumb_writer_put_blx_reg (tw, ARM_REG_R0);
}

static gboolean
resin_emit_arm_resolve_if_needed (const ResinMachoBindDetails * details,
                                ResinEmitArmContext * ctx)
{
  ResinMachoMapper * self = ctx->mapper;
  ResinThumbWriter * tw = ctx->tw;
  ResinMachoMapping * dependency;
  ResinMachoSymbolValue value;
  gboolean success;
  ResinAddress entry;

  if (details->type != RESIN_MACHO_BIND_POINTER)
    return TRUE;

  dependency = resin_macho_mapper_get_dependency_by_ordinal (self,
      details->library_ordinal, NULL);
  if (dependency == NULL)
    return TRUE;
  success = resin_macho_mapper_resolve_symbol (self, dependency->module,
      details->symbol_name, &value);
  if (!success || value.resolver == 0)
    return TRUE;

  entry = self->module->base_address + details->segment->vm_address +
      details->offset;

  resin_thumb_writer_put_ldr_reg_address (tw, ARM_REG_R1, value.resolver);
  resin_thumb_writer_put_blx_reg (tw, ARM_REG_R1);
  resin_thumb_writer_put_ldr_reg_address (tw, ARM_REG_R1, details->addend);
  resin_thumb_writer_put_add_reg_reg_reg (tw, ARM_REG_R0, ARM_REG_R0, ARM_REG_R1);
  resin_thumb_writer_put_ldr_reg_address (tw, ARM_REG_R1, entry);
  resin_thumb_writer_put_str_reg_reg_offset (tw, ARM_REG_R0, ARM_REG_R1, 0);

  return TRUE;
}

static gboolean
resin_emit_arm_init_calls (const ResinMachoInitPointersDetails * details,
                         ResinEmitArmContext * ctx)
{
  ResinMachoMapper * self = ctx->mapper;
  ResinThumbWriter * tw = ctx->tw;
  gconstpointer next_label = GSIZE_TO_POINTER (details->address);

  resin_thumb_writer_put_ldr_reg_address (tw, ARM_REG_R4, details->address);
  resin_thumb_writer_put_ldr_reg_address (tw, ARM_REG_R5, details->count);

  resin_thumb_writer_put_label (tw, next_label);

  resin_thumb_writer_put_ldr_reg_reg (tw, ARM_REG_R6, ARM_REG_R4);
  resin_thumb_writer_put_call_reg_with_arguments (tw, ARM_REG_R6, 5,
      /*   argc */ RESIN_ARG_ADDRESS, RESIN_ADDRESS (0),
      /*   argv */ RESIN_ARG_ADDRESS, RESIN_ADDRESS (self->empty_strv),
      /*   envp */ RESIN_ARG_ADDRESS, RESIN_ADDRESS (self->empty_strv),
      /*  apple */ RESIN_ARG_ADDRESS, RESIN_ADDRESS (self->apple_strv),
      /* result */ RESIN_ARG_ADDRESS, RESIN_ADDRESS (0));

  resin_thumb_writer_put_add_reg_reg_imm (tw, ARM_REG_R4, ARM_REG_R4, 4);
  resin_thumb_writer_put_sub_reg_reg_imm (tw, ARM_REG_R5, ARM_REG_R5, 1);
  resin_thumb_writer_put_cmp_reg_imm (tw, ARM_REG_R5, 0);
  resin_thumb_writer_put_bne_label (tw, next_label);

  return TRUE;
}

static gboolean
resin_emit_arm_term_calls (const ResinMachoTermPointersDetails * details,
                         ResinEmitArmContext * ctx)
{
  ResinThumbWriter * tw = ctx->tw;
  gconstpointer next_label = GSIZE_TO_POINTER (details->address);

  resin_thumb_writer_put_ldr_reg_address (tw, ARM_REG_R4, details->address +
      ((details->count - 1) * 4));
  resin_thumb_writer_put_ldr_reg_address (tw, ARM_REG_R5, details->count);

  resin_thumb_writer_put_label (tw, next_label);

  resin_thumb_writer_put_ldr_reg_reg (tw, ARM_REG_R0, ARM_REG_R4);
  resin_thumb_writer_put_blx_reg (tw, ARM_REG_R0);

  resin_thumb_writer_put_sub_reg_reg_imm (tw, ARM_REG_R4, ARM_REG_R4, 4);
  resin_thumb_writer_put_sub_reg_reg_imm (tw, ARM_REG_R5, ARM_REG_R5, 1);
  resin_thumb_writer_put_cmp_reg_imm (tw, ARM_REG_R5, 0);
  resin_thumb_writer_put_bne_label (tw, next_label);

  return TRUE;
}

static void
resin_emit_arm64_runtime (ResinMachoMapper * self,
                        gpointer output_buffer,
                        ResinAddress pc,
                        gsize * size)
{
  ResinMachoModule * module = self->module;
  const ResinMachoTlvParameters * tlv = &self->tlv;
  ResinArm64Writer aw;
  ResinEmitArm64Context ctx;
  ResinAddress process_threaded_items, threaded_symbols, threaded_regions;
  GSList * children_reversed;

  resin_arm64_writer_init (&aw, output_buffer);
  aw.pc = pc;

  ctx.mapper = self;
  ctx.aw = &aw;

  if (self->parent == NULL)
  {
    /* atexit stub */
    resin_arm64_writer_put_ldr_reg_u64 (&aw, ARM64_REG_X0, 0);
    resin_arm64_writer_put_ret (&aw);
  }

  if (self->threaded_regions != NULL)
  {
    process_threaded_items = aw.pc;
    resin_arm64_writer_put_bytes (&aw,
        (const guint8 *) resin_threaded_bind_processor_code,
        sizeof (resin_threaded_bind_processor_code));

    threaded_symbols = aw.pc;
    resin_arm64_writer_put_bytes (&aw,
        (const guint8 *) self->threaded_symbols->data,
        self->threaded_symbols->len * sizeof (ResinAddress));

    threaded_regions = aw.pc;
    resin_arm64_writer_put_bytes (&aw,
        (const guint8 *) self->threaded_regions->data,
        self->threaded_regions->len * sizeof (ResinAddress));
  }

  if (tlv->num_descriptors != 0)
  {
    ctx.tlv_thunk = aw.pc;
    resin_emit_arm64_tlv_thunk (&ctx);
  }

  self->constructor_offset = resin_arm64_writer_offset (&aw);
  resin_arm64_writer_put_push_reg_reg (&aw, ARM64_REG_FP, ARM64_REG_LR);
  resin_arm64_writer_put_mov_reg_reg (&aw, ARM64_REG_FP, ARM64_REG_SP);
  resin_arm64_writer_put_push_reg_reg (&aw, ARM64_REG_X19, ARM64_REG_X20);
  resin_arm64_writer_put_push_reg_reg (&aw, ARM64_REG_X21, ARM64_REG_X22);

  g_slist_foreach (self->children,
      (GFunc) resin_emit_arm64_child_constructor_call, &ctx);
  if (self->threaded_regions != NULL)
  {
    resin_arm64_writer_put_call_address_with_arguments (&aw,
        process_threaded_items,
        6,
        RESIN_ARG_ADDRESS, module->preferred_address,
        RESIN_ARG_ADDRESS, resin_macho_module_get_slide (module),
        RESIN_ARG_ADDRESS, (ResinAddress) self->threaded_symbols->len,
        RESIN_ARG_ADDRESS, threaded_symbols,
        RESIN_ARG_ADDRESS, (ResinAddress) self->threaded_regions->len,
        RESIN_ARG_ADDRESS, threaded_regions);
  }
  resin_macho_module_enumerate_chained_fixups (module,
      (ResinFoundMachoChainedFixupsFunc) resin_emit_arm64_chained_fixup_call,
      &ctx);
  resin_macho_module_enumerate_binds (module,
      (ResinFoundMachoBindFunc) resin_emit_arm64_resolve_if_needed, &ctx);
  resin_macho_module_enumerate_lazy_binds (module,
      (ResinFoundMachoBindFunc) resin_emit_arm64_resolve_if_needed, &ctx);

  if (tlv->num_descriptors != 0)
    resin_emit_arm64_tlv_init_code (&ctx);

  resin_macho_module_enumerate_init_pointers (module,
      (ResinFoundMachoInitPointersFunc) resin_emit_arm64_init_pointer_calls, &ctx);
  resin_macho_module_enumerate_init_offsets (module,
      (ResinFoundMachoInitOffsetsFunc) resin_emit_arm64_init_offset_calls, &ctx);

  resin_arm64_writer_put_pop_reg_reg (&aw, ARM64_REG_X21, ARM64_REG_X22);
  resin_arm64_writer_put_pop_reg_reg (&aw, ARM64_REG_X19, ARM64_REG_X20);
  resin_arm64_writer_put_pop_reg_reg (&aw, ARM64_REG_FP, ARM64_REG_LR);
  resin_arm64_writer_put_ret (&aw);

  self->destructor_offset = resin_arm64_writer_offset (&aw);
  resin_arm64_writer_put_push_reg_reg (&aw, ARM64_REG_FP, ARM64_REG_LR);
  resin_arm64_writer_put_mov_reg_reg (&aw, ARM64_REG_FP, ARM64_REG_SP);
  resin_arm64_writer_put_push_reg_reg (&aw, ARM64_REG_X19, ARM64_REG_X20);
  resin_arm64_writer_put_push_reg_reg (&aw, ARM64_REG_X21, ARM64_REG_X22);

  resin_macho_module_enumerate_term_pointers (module,
      (ResinFoundMachoTermPointersFunc) resin_emit_arm64_term_calls, &ctx);
  children_reversed = g_slist_reverse (g_slist_copy (self->children));
  g_slist_foreach (children_reversed,
      (GFunc) resin_emit_arm64_child_destructor_call, &ctx);
  g_slist_free (children_reversed);

  if (tlv->num_descriptors != 0)
  {
    resin_arm64_writer_put_ldr_reg_address (&aw, ARM64_REG_X19,
        self->pthread_key);
    resin_arm64_writer_put_ldr_reg_reg (&aw, ARM64_REG_X19, ARM64_REG_X19);

    resin_arm64_writer_put_lsl_reg_imm (&aw, ARM64_REG_X20, ARM64_REG_X19, 3);
    resin_arm64_writer_put_mrs (&aw, ARM64_REG_X21,
        RESIN_ARM64_SYSREG_TPIDRRO_EL0);
    resin_arm64_writer_put_and_reg_reg_imm (&aw, ARM64_REG_X21, ARM64_REG_X21,
        (guint64) -8);
    resin_arm64_writer_put_add_reg_reg_reg (&aw, ARM64_REG_X20, ARM64_REG_X21,
        ARM64_REG_X20);

    resin_arm64_writer_put_ldr_reg_reg (&aw, ARM64_REG_X0, ARM64_REG_X20);
    resin_arm64_writer_put_ldr_reg_address (&aw, ARM64_REG_X1, self->free);
    resin_arm64_writer_put_blr_reg_no_auth (&aw, ARM64_REG_X1);
    resin_arm64_writer_put_str_reg_reg (&aw, ARM64_REG_XZR, ARM64_REG_X20);

    resin_arm64_writer_put_mov_reg_reg (&aw, ARM64_REG_X0, ARM64_REG_X19);
    resin_arm64_writer_put_ldr_reg_address (&aw, ARM64_REG_X1,
        self->pthread_key_delete);
    resin_arm64_writer_put_blr_reg_no_auth (&aw, ARM64_REG_X1);
  }

  resin_arm64_writer_put_pop_reg_reg (&aw, ARM64_REG_X21, ARM64_REG_X22);
  resin_arm64_writer_put_pop_reg_reg (&aw, ARM64_REG_X19, ARM64_REG_X20);
  resin_arm64_writer_put_pop_reg_reg (&aw, ARM64_REG_FP, ARM64_REG_LR);
  resin_arm64_writer_put_ret (&aw);

  resin_arm64_writer_flush (&aw);
  *size = resin_arm64_writer_offset (&aw);
  resin_arm64_writer_clear (&aw);
}

static void
resin_emit_arm64_child_constructor_call (ResinMachoMapper * child,
                                       ResinEmitArm64Context * ctx)
{
  ResinArm64Writer * aw = ctx->aw;

  resin_arm64_writer_put_ldr_reg_address (aw, ARM64_REG_X0,
      resin_macho_mapper_constructor (RESIN_MAPPER (child)));
  resin_arm64_writer_put_blr_reg (aw, ARM64_REG_X0);
}

static void
resin_emit_arm64_child_destructor_call (ResinMachoMapper * child,
                                      ResinEmitArm64Context * ctx)
{
  ResinArm64Writer * aw = ctx->aw;

  resin_arm64_writer_put_ldr_reg_address (aw, ARM64_REG_X0,
      resin_macho_mapper_destructor (RESIN_MAPPER (child)));
  resin_arm64_writer_put_blr_reg (aw, ARM64_REG_X0);
}

static gboolean
resin_emit_arm64_chained_fixup_call (
    const ResinMachoChainedFixupsDetails * details,
    ResinEmitArm64Context * ctx)
{
  ResinMachoMapper * mapper = ctx->mapper;
  ResinMachoModule * module = mapper->module;

  resin_arm64_writer_put_call_address_with_arguments (ctx->aw,
      mapper->process_chained_fixups, 4,
      RESIN_ARG_ADDRESS, details->vm_address,
      RESIN_ARG_ADDRESS, module->base_address,
      RESIN_ARG_ADDRESS, module->preferred_address,
      RESIN_ARG_ADDRESS, mapper->chained_symbols_vector);

  return TRUE;
}

static gboolean
resin_emit_arm64_resolve_if_needed (const ResinMachoBindDetails * details,
                                  ResinEmitArm64Context * ctx)
{
  ResinMachoMapper * self = ctx->mapper;
  ResinArm64Writer * aw = ctx->aw;
  gboolean bind_target_stored_by_chain_processor;
  ResinMachoMapping * dependency;
  ResinMachoSymbolValue value;
  gboolean success;
  ResinAddress entry;

  if (details->type != RESIN_MACHO_BIND_POINTER)
    return TRUE;

  bind_target_stored_by_chain_processor = self->threaded_symbols != NULL;
  if (bind_target_stored_by_chain_processor)
    return TRUE;

  dependency = resin_macho_mapper_get_dependency_by_ordinal (self,
      details->library_ordinal, NULL);
  if (dependency == NULL)
    return TRUE;
  success = resin_macho_mapper_resolve_symbol (self, dependency->module,
      details->symbol_name, &value);
  if (!success || value.resolver == 0)
    return TRUE;

  entry = self->module->base_address + details->segment->vm_address +
      details->offset;

  resin_arm64_writer_put_ldr_reg_address (aw, ARM64_REG_X1, value.resolver);
  resin_arm64_writer_put_blr_reg_no_auth (aw, ARM64_REG_X1);
  resin_arm64_writer_put_ldr_reg_address (aw, ARM64_REG_X1, details->addend);
  resin_arm64_writer_put_add_reg_reg_reg (aw, ARM64_REG_X0, ARM64_REG_X0,
      ARM64_REG_X1);
  resin_arm64_writer_put_ldr_reg_address (aw, ARM64_REG_X1, entry);
  resin_arm64_writer_put_str_reg_reg_offset (aw, ARM64_REG_X0, ARM64_REG_X1, 0);

  return TRUE;
}

static gboolean
resin_emit_arm64_init_pointer_calls (const ResinMachoInitPointersDetails * details,
                                   ResinEmitArm64Context * ctx)
{
  ResinMachoMapper * self = ctx->mapper;
  ResinArm64Writer * aw = ctx->aw;
  gconstpointer next_label = GSIZE_TO_POINTER (details->address);

  resin_arm64_writer_put_ldr_reg_address (aw, ARM64_REG_X19, details->address);
  resin_arm64_writer_put_ldr_reg_address (aw, ARM64_REG_X20, details->count);
  resin_arm64_writer_put_ldr_reg_address (aw, ARM64_REG_X21, self->empty_strv);
  resin_arm64_writer_put_ldr_reg_address (aw, ARM64_REG_X22, self->apple_strv);

  resin_arm64_writer_put_label (aw, next_label);

  /* init (argc, argv, envp, apple, result) */
  resin_arm64_writer_put_mov_reg_reg (aw, ARM64_REG_X0, ARM64_REG_XZR);
  resin_arm64_writer_put_mov_reg_reg (aw, ARM64_REG_X1, ARM64_REG_X21);
  resin_arm64_writer_put_mov_reg_reg (aw, ARM64_REG_X2, ARM64_REG_X21);
  resin_arm64_writer_put_mov_reg_reg (aw, ARM64_REG_X3, ARM64_REG_X22);
  resin_arm64_writer_put_mov_reg_reg (aw, ARM64_REG_X4, ARM64_REG_XZR);
  resin_arm64_writer_put_ldr_reg_reg_offset (aw, ARM64_REG_X5, ARM64_REG_X19, 0);
  resin_arm64_writer_put_blr_reg_no_auth (aw, ARM64_REG_X5);

  resin_arm64_writer_put_add_reg_reg_imm (aw, ARM64_REG_X19, ARM64_REG_X19, 8);
  resin_arm64_writer_put_sub_reg_reg_imm (aw, ARM64_REG_X20, ARM64_REG_X20, 1);
  resin_arm64_writer_put_cbnz_reg_label (aw, ARM64_REG_X20, next_label);

  return TRUE;
}

static gboolean
resin_emit_arm64_init_offset_calls (const ResinMachoInitOffsetsDetails * details,
                                  ResinEmitArm64Context * ctx)
{
  ResinMachoMapper * self = ctx->mapper;
  ResinArm64Writer * aw = ctx->aw;
  gconstpointer next_label = GSIZE_TO_POINTER (details->address);

  resin_arm64_writer_put_ldr_reg_address (aw, ARM64_REG_X19, details->address);
  resin_arm64_writer_put_ldr_reg_address (aw, ARM64_REG_X20, details->count);
  resin_arm64_writer_put_ldr_reg_address (aw, ARM64_REG_X21, self->empty_strv);
  resin_arm64_writer_put_ldr_reg_address (aw, ARM64_REG_X22, self->apple_strv);

  resin_arm64_writer_put_label (aw, next_label);

  /* init (argc, argv, envp, apple, result) */
  resin_arm64_writer_put_mov_reg_reg (aw, ARM64_REG_X0, ARM64_REG_XZR);
  resin_arm64_writer_put_mov_reg_reg (aw, ARM64_REG_X1, ARM64_REG_X21);
  resin_arm64_writer_put_mov_reg_reg (aw, ARM64_REG_X2, ARM64_REG_X21);
  resin_arm64_writer_put_mov_reg_reg (aw, ARM64_REG_X3, ARM64_REG_X22);
  resin_arm64_writer_put_mov_reg_reg (aw, ARM64_REG_X4, ARM64_REG_XZR);
  resin_arm64_writer_put_ldr_reg_address (aw, ARM64_REG_X5,
      self->module->base_address);
  resin_arm64_writer_put_ldr_reg_reg_offset (aw, ARM64_REG_W6, ARM64_REG_X19, 0);
  resin_arm64_writer_put_add_reg_reg_reg (aw, ARM64_REG_X5, ARM64_REG_X5,
      ARM64_REG_X6);
  resin_arm64_writer_put_blr_reg_no_auth (aw, ARM64_REG_X5);

  resin_arm64_writer_put_add_reg_reg_imm (aw, ARM64_REG_X19, ARM64_REG_X19, 4);
  resin_arm64_writer_put_sub_reg_reg_imm (aw, ARM64_REG_X20, ARM64_REG_X20, 1);
  resin_arm64_writer_put_cbnz_reg_label (aw, ARM64_REG_X20, next_label);

  return TRUE;
}

static gboolean
resin_emit_arm64_term_calls (const ResinMachoTermPointersDetails * details,
                           ResinEmitArm64Context * ctx)
{
  ResinArm64Writer * aw = ctx->aw;
  gconstpointer next_label = GSIZE_TO_POINTER (details->address);

  resin_arm64_writer_put_ldr_reg_address (aw, ARM64_REG_X19, details->address +
      ((details->count - 1) * 8));
  resin_arm64_writer_put_ldr_reg_address (aw, ARM64_REG_X20, details->count);

  resin_arm64_writer_put_label (aw, next_label);

  resin_arm64_writer_put_ldr_reg_reg_offset (aw, ARM64_REG_X0,
      ARM64_REG_X19, 0);
  resin_arm64_writer_put_blr_reg_no_auth (aw, ARM64_REG_X0);

  resin_arm64_writer_put_sub_reg_reg_imm (aw, ARM64_REG_X19, ARM64_REG_X19, 8);
  resin_arm64_writer_put_sub_reg_reg_imm (aw, ARM64_REG_X20, ARM64_REG_X20, 1);
  resin_arm64_writer_put_cbnz_reg_label (aw, ARM64_REG_X20, next_label);

  return TRUE;
}

static void
resin_emit_arm64_tlv_thunk (ResinEmitArm64Context * ctx)
{
  ResinMachoMapper * self = ctx->mapper;
  ResinMachoModule * module = self->module;
  gsize pointer_size = module->pointer_size;
  const ResinMachoTlvParameters * tlv = &self->tlv;
  ResinAddress thread_data = module->base_address + tlv->data_offset;
  ResinArm64Writer * aw = ctx->aw;
  gconstpointer lookup_label = GSIZE_TO_POINTER (aw->code + 1);
  gconstpointer found_label = GSIZE_TO_POINTER (aw->code + 2);

  resin_arm64_writer_put_label (aw, lookup_label);
  resin_arm64_writer_put_ldr_reg_reg_offset (aw, ARM64_REG_X16, ARM64_REG_X0,
      pointer_size);
  resin_arm64_writer_put_lsl_reg_imm (aw, ARM64_REG_X16, ARM64_REG_X16, 3);
  resin_arm64_writer_put_mrs (aw, ARM64_REG_X17, RESIN_ARM64_SYSREG_TPIDRRO_EL0);
  resin_arm64_writer_put_and_reg_reg_imm (aw, ARM64_REG_X17, ARM64_REG_X17,
      (guint64) -8);
  resin_arm64_writer_put_add_reg_reg_reg (aw, ARM64_REG_X17, ARM64_REG_X17,
      ARM64_REG_X16);
  resin_arm64_writer_put_ldr_reg_reg (aw, ARM64_REG_X16, ARM64_REG_X17);
  resin_arm64_writer_put_cbnz_reg_label (aw, ARM64_REG_X16, found_label);

  resin_arm64_writer_put_push_all_x_registers (aw);
  resin_arm64_writer_put_push_all_q_registers (aw);
  resin_arm64_writer_put_mov_reg_reg (aw, ARM64_REG_X19, ARM64_REG_X0);
  resin_arm64_writer_put_ldr_reg_u64 (aw, ARM64_REG_X0, 1);
  resin_arm64_writer_put_ldr_reg_u64 (aw, ARM64_REG_X1,
      tlv->data_size + tlv->bss_size);
  resin_arm64_writer_put_ldr_reg_address (aw, ARM64_REG_X2, self->calloc);
  resin_arm64_writer_put_blr_reg_no_auth (aw, ARM64_REG_X2);
  resin_arm64_writer_put_mov_reg_reg (aw, ARM64_REG_X20, ARM64_REG_X0);
  resin_arm64_writer_put_ldr_reg_address (aw, ARM64_REG_X1, thread_data);
  resin_arm64_writer_put_ldr_reg_u64 (aw, ARM64_REG_X2, tlv->data_size);
  resin_arm64_writer_put_ldr_reg_address (aw, ARM64_REG_X3, self->memcpy);
  resin_arm64_writer_put_blr_reg_no_auth (aw, ARM64_REG_X3);
  resin_arm64_writer_put_ldr_reg_reg_offset (aw, ARM64_REG_X0, ARM64_REG_X19,
      pointer_size);
  resin_arm64_writer_put_mov_reg_reg (aw, ARM64_REG_X1, ARM64_REG_X20);
  resin_arm64_writer_put_ldr_reg_address (aw, ARM64_REG_X2,
      self->pthread_setspecific);
  resin_arm64_writer_put_blr_reg_no_auth (aw, ARM64_REG_X2);
  resin_arm64_writer_put_pop_all_q_registers (aw);
  resin_arm64_writer_put_pop_all_x_registers (aw);
  resin_arm64_writer_put_b_label (aw, lookup_label);

  resin_arm64_writer_put_label (aw, found_label);
  resin_arm64_writer_put_ldr_reg_reg_offset (aw, ARM64_REG_X17, ARM64_REG_X0,
      2 * pointer_size);
  resin_arm64_writer_put_add_reg_reg_reg (aw, ARM64_REG_X0, ARM64_REG_X16,
      ARM64_REG_X17);
  resin_arm64_writer_put_ret (aw);
}

static void
resin_emit_arm64_tlv_init_code (ResinEmitArm64Context * ctx)
{
  ResinMachoMapper * self = ctx->mapper;
  ResinMachoModule * module = self->module;
  gsize pointer_size = module->pointer_size;
  const ResinMachoTlvParameters * tlv = &self->tlv;
  ResinAddress tlv_section = module->base_address + tlv->descriptors_offset;
  gboolean sign_pointers =
      self->resolver->ptrauth_support == RESIN_PTRAUTH_SUPPORTED;
  ResinArm64Writer * aw = ctx->aw;
  gconstpointer next_label = GSIZE_TO_POINTER (aw->code + 1);

  resin_arm64_writer_put_ldr_reg_address (aw, ARM64_REG_X0, self->pthread_key);
  resin_arm64_writer_put_ldr_reg_address (aw, ARM64_REG_X1, self->free);
  if (sign_pointers)
    resin_arm64_writer_put_paciza_reg (aw, ARM64_REG_X1);
  resin_arm64_writer_put_ldr_reg_address (aw, ARM64_REG_X2,
      self->pthread_key_create);
  resin_arm64_writer_put_blr_reg_no_auth (aw, ARM64_REG_X2);

  resin_arm64_writer_put_ldr_reg_u64 (aw, ARM64_REG_X19, ctx->tlv_thunk);
  if (sign_pointers)
    resin_arm64_writer_put_paciza_reg (aw, ARM64_REG_X19);
  resin_arm64_writer_put_ldr_reg_address (aw, ARM64_REG_X20, self->pthread_key);
  resin_arm64_writer_put_ldr_reg_reg (aw, ARM64_REG_X20, ARM64_REG_X20);
  resin_arm64_writer_put_ldr_reg_u64 (aw, ARM64_REG_X21, tlv_section);
  resin_arm64_writer_put_ldr_reg_address (aw, ARM64_REG_X22,
      tlv->num_descriptors);

  resin_arm64_writer_put_label (aw, next_label);
  resin_arm64_writer_put_str_reg_reg (aw, ARM64_REG_X19, ARM64_REG_X21);
  resin_arm64_writer_put_str_reg_reg_offset (aw, ARM64_REG_X20, ARM64_REG_X21,
      pointer_size);
  resin_arm64_writer_put_add_reg_reg_imm (aw, ARM64_REG_X21, ARM64_REG_X21,
      3 * pointer_size);
  resin_arm64_writer_put_sub_reg_reg_imm (aw, ARM64_REG_X22, ARM64_REG_X22, 1);
  resin_arm64_writer_put_cbnz_reg_label (aw, ARM64_REG_X22, next_label);
}

#endif

static gboolean
resin_accumulate_chained_fixups_size (
    const ResinMachoChainedFixupsDetails * details,
    gpointer user_data)
{
  ResinAccumulateFootprintContext * ctx = user_data;
  ResinMachoMapper * self = ctx->mapper;
  gsize pointer_size = self->module->pointer_size;
  const ResinChainedFixupsHeader * fixups_header;

  fixups_header = resin_macho_mapper_data_from_offset (self,
      details->file_offset, pointer_size);
  if (fixups_header == NULL)
    return TRUE;

  ctx->chained_fixups_count++;
  ctx->chained_imports_count += fixups_header->imports_count;

  ctx->total += RESIN_MAPPER_CHAINED_FIXUP_CALL_SIZE;

  return TRUE;
}

static gboolean
resin_accumulate_bind_footprint_size (const ResinMachoBindDetails * details,
                                    gpointer user_data)
{
  ResinAccumulateFootprintContext * ctx = user_data;

  switch (details->type)
  {
    case RESIN_MACHO_BIND_POINTER:
      resin_accumulate_bind_pointer_footprint_size (ctx, details);
      break;
    case RESIN_MACHO_BIND_THREADED_TABLE:
      resin_accumulate_bind_threaded_table_footprint_size (ctx, details);
      break;
    case RESIN_MACHO_BIND_THREADED_ITEMS:
      resin_accumulate_bind_threaded_items_footprint_size (ctx, details);
      break;
    default:
      break;
  }

  return TRUE;
}

static void
resin_accumulate_bind_pointer_footprint_size (
    ResinAccumulateFootprintContext * ctx,
    const ResinMachoBindDetails * details)
{
  ResinMachoMapper * self = ctx->mapper;
  ResinMachoMapping * dependency;
  ResinMachoSymbolValue value;

  dependency = resin_macho_mapper_get_dependency_by_ordinal (self,
      details->library_ordinal, NULL);
  if (dependency == NULL)
    return;

  if (resin_macho_mapper_resolve_symbol (self, dependency->module,
      details->symbol_name, &value))
  {
    if (value.resolver != 0)
      ctx->total += RESIN_MAPPER_RESOLVER_SIZE;
  }
}

static void
resin_accumulate_bind_threaded_table_footprint_size (
    ResinAccumulateFootprintContext * ctx,
    const ResinMachoBindDetails * details)
{
#if defined (HAVE_ARM) || defined (HAVE_ARM64)
  ctx->total += sizeof (resin_threaded_bind_processor_code);
  ctx->total += details->threaded_table_size * sizeof (ResinAddress);
#endif
}

static void
resin_accumulate_bind_threaded_items_footprint_size (
    ResinAccumulateFootprintContext * ctx,
    const ResinMachoBindDetails * details)
{
  ctx->threaded_regions_count++;

  ctx->total += sizeof (ResinAddress);
}

static gboolean
resin_accumulate_init_pointers_footprint_size (
    const ResinMachoInitPointersDetails * details,
    gpointer user_data)
{
  ResinAccumulateFootprintContext * ctx = user_data;

  ctx->total += RESIN_MAPPER_INIT_SIZE;

  return TRUE;
}

static gboolean
resin_accumulate_init_offsets_footprint_size (
    const ResinMachoInitOffsetsDetails * details,
    gpointer user_data)
{
  ResinAccumulateFootprintContext * ctx = user_data;

  ctx->total += RESIN_MAPPER_INIT_SIZE;

  return TRUE;
}

static gboolean
resin_accumulate_term_footprint_size (
    const ResinMachoTermPointersDetails * details,
    gpointer user_data)
{
  ResinAccumulateFootprintContext * ctx = user_data;

  ctx->total += RESIN_MAPPER_TERM_SIZE;

  return TRUE;
}

static gpointer
resin_macho_mapper_data_from_offset (ResinMachoMapper * self,
                                   guint64 offset,
                                   guint size)
{
  ResinMachoModuleImage * image = self->image;
  guint64 source_offset = image->source_offset;

  if (source_offset != 0)
  {
    if (offset < source_offset)
      return NULL;
    if (offset + size > source_offset + image->shared_offset +
        image->shared_size)
      return NULL;
  }
  else
  {
    if (offset + size > image->size)
      return NULL;
  }

  return image->data + (offset - source_offset);
}

static ResinMachoMapping *
resin_macho_mapper_get_dependency_by_ordinal (ResinMachoMapper * self,
                                            gint ordinal,
                                            GError ** error)
{
  ResinMachoMapping * result;

  switch (ordinal)
  {
    case RESIN_MACHO_BIND_SELF:
      result = resin_macho_mapper_get_dependency_by_name (self,
          self->module->name, error);
      break;
    case RESIN_MACHO_BIND_MAIN_EXECUTABLE:
    case RESIN_MACHO_BIND_FLAT_LOOKUP:
    case RESIN_MACHO_BIND_WEAK_LOOKUP:
      goto invalid_ordinal;
    default:
    {
      gint i = ordinal - 1;

      if (i >= 0 && i < self->dependencies->len)
        result = g_ptr_array_index (self->dependencies, i);
      else
        goto invalid_ordinal;

      break;
    }
  }

  return result;

invalid_ordinal:
  {
    g_set_error (error, RESIN_ERROR, RESIN_ERROR_INVALID_DATA,
        "Malformed dependency ordinal");
    return NULL;
  }
}

static ResinMachoMapping *
resin_macho_mapper_get_dependency_by_name (ResinMachoMapper * self,
                                         const gchar * name,
                                         GError ** error)
{
  ResinDarwinModuleResolver * resolver = self->resolver;
  ResinMachoMapping * mapping;

  if (self->parent != NULL)
    return resin_macho_mapper_get_dependency_by_name (self->parent, name, error);

  mapping = g_hash_table_lookup (self->mappings, name);

  if (mapping == NULL)
  {
    ResinMachoModule * module =
        resin_darwin_module_resolver_find_macho_module_by_name (resolver, name);
    if (module != NULL)
    {
      mapping = resin_macho_mapper_add_existing_mapping (self, module);
      g_object_unref (module);
    }
  }

  if (mapping == NULL)
  {
    gchar * full_name;
    ResinMachoMapper * mapper;

    if (resolver->sysroot != NULL)
      full_name = g_strconcat (resolver->sysroot, name, NULL);
    else
      full_name = g_strdup (name);

    mapper = g_initable_new (RESIN_TYPE_MACHO_MAPPER, NULL, error,
        "name", full_name,
        "path", full_name,
        "resolver", resolver,
        "parent", self,
        NULL);
    if (mapper != NULL)
    {
      self->children = g_slist_append (self->children, mapper);

      mapping = g_hash_table_lookup (self->mappings, full_name);
      g_assert (mapping != NULL);

      if (resolver->sysroot != NULL)
        resin_macho_mapper_add_alias_mapping (self, name, mapping);
    }

    g_free (full_name);
  }

  return mapping;
}

static gboolean
resin_macho_mapper_resolve_import (ResinMachoMapper * self,
                                 gint library_ordinal,
                                 const gchar * symbol_name,
                                 gboolean is_weak,
                                 ResinMachoSymbolValue * value,
                                 GError ** error)
{
  gboolean success;
  ResinMachoMapping * dependency;

  if (library_ordinal == RESIN_MACHO_BIND_FLAT_LOOKUP)
  {
    dependency = NULL;

    value->address = resin_strip_code_address (
        resin_module_resolver_find_dynamic_address (
          RESIN_MODULE_RESOLVER (self->resolver),
          resin_symbol_name_from_darwin (symbol_name)));
    value->resolver = 0;

    success = value->address != 0;
  }
  else
  {
    dependency = resin_macho_mapper_get_dependency_by_ordinal (self,
        library_ordinal, error);
    if (dependency == NULL)
      goto module_not_found;

    success = resin_macho_mapper_resolve_symbol (self, dependency->module,
        symbol_name, value);
    if (!success && !is_weak && self->resolver->sysroot != NULL &&
        g_str_has_suffix (symbol_name, "$INODE64"))
    {
      gchar * plain_name;

      plain_name = g_strndup (symbol_name, strlen (symbol_name) - 8);
      success = resin_macho_mapper_resolve_symbol (self, dependency->module,
          plain_name, value);
      g_free (plain_name);
    }
  }

  if (!success && !is_weak)
    goto symbol_not_found;

  return TRUE;

module_not_found:
  {
    return FALSE;
  }
symbol_not_found:
  {
    if (dependency != NULL)
    {
      g_set_error (error, RESIN_ERROR, RESIN_ERROR_NOT_FOUND,
          "Unable to bind, “%s” not found in “%s”",
          resin_symbol_name_from_darwin (symbol_name),
          dependency->module->name);
    }
    else
    {
      g_set_error (error, RESIN_ERROR, RESIN_ERROR_NOT_FOUND,
          "Unable to bind, “%s” cannot be resolved through flat lookup",
          resin_symbol_name_from_darwin (symbol_name));
    }
    return FALSE;
  }
}

static gboolean
resin_macho_mapper_resolve_symbol (ResinMachoMapper * self,
                                 ResinMachoModule * module,
                                 const gchar * name,
                                 ResinMachoSymbolValue * value)
{
  ResinMachoExportDetails details;

  if (self->parent != NULL)
  {
    return resin_macho_mapper_resolve_symbol (self->parent, module, name, value);
  }

  if (strcmp (name, "_atexit") == 0 ||
      strcmp (name, "_atexit_b") == 0 ||
      strcmp (name, "___cxa_atexit") == 0 ||
      strcmp (name, "___cxa_thread_atexit") == 0 ||
      strcmp (name, "__tlv_atexit") == 0)
  {
    /*
     * We pretend we install the handler by resolving to a dummy function that
     * does nothing. Memory for handlers isn't released, so we shouldn't let
     * our libraries register them. In our case atexit is only for debugging
     * purposes anyway (GLib installs a handler to print statistics when
     * debugging is enabled).
     */
    if (self->runtime_address != 0)
    {
      value->address = self->runtime_address + self->runtime_header_size;
      if (self->module->cpu_type == RESIN_CPU_ARM)
        value->address |= 1;
    }
    else
    {
      /* Resolving before mapped; we will handle it later. */
      value->address = 0xdeadbeef;
    }
    value->resolver = 0;
    return TRUE;
  }

  if (RESIN_MEMORY_RANGE_INCLUDES (&self->shared_cache_range,
        module->base_address))
  {
    ResinMachoModule * local_module;
    ResinExportDetails d;

    local_module = resin_darwin_module_resolver_find_macho_module_by_name (
        self->local_resolver, module->name);
    if (local_module != NULL &&
        resin_darwin_module_resolver_find_export_by_mangled_name (
          self->local_resolver, local_module, name, &d))
    {
      value->address = d.address;
    }
    else
    {
      value->address = 0;
    }
    g_clear_object (&local_module);

#ifdef HAVE_ARM64
    if (value->address != 0)
    {
      /*
       * XXX: Symbols with a resolver, such as strcmp() on macOS Sequoia, have
       *      an invalid signature. Asking the CPU to strip the ptrauth bits
       *      in such a case thus results in more junk being added.
       */
      if (value->address >> 47 == 0x100)
        value->address &= 0x7fffffffffffff;
      else
        value->address = resin_strip_code_address (value->address);
    }
#endif

    if (value->address != 0 &&
        !RESIN_MEMORY_RANGE_INCLUDES (&self->shared_cache_range, value->address))
    {
      value->address = 0;
    }

    value->resolver = 0;

    if (value->address != 0)
      return TRUE;
  }

  if (!resin_macho_module_resolve_export (module, name, &details))
  {
    if (resin_macho_module_get_lacks_exports_for_reexports (module))
    {
      GPtrArray * reexports = module->reexports;
      guint i;

      for (i = 0; i != reexports->len; i++)
      {
        ResinMachoMapping * target;

        target = resin_macho_mapper_get_dependency_by_name (self,
            g_ptr_array_index (reexports, i), NULL);
        if (target == NULL)
          continue;

        if (resin_macho_mapper_resolve_symbol (self, target->module, name,
            value))
        {
          return TRUE;
        }
      }
    }

    return FALSE;
  }

  if ((details.flags & RESIN_MACHO_EXPORT_REEXPORT) != 0)
  {
    const gchar * target_name;
    ResinMachoMapping * target;

    target_name = resin_macho_module_get_dependency_by_ordinal (module,
        details.reexport_library_ordinal);

    target = resin_macho_mapper_get_dependency_by_name (self, target_name, NULL);
    if (target == NULL)
      return FALSE;

    return resin_macho_mapper_resolve_symbol (self, target->module,
        details.reexport_symbol, value);
  }

  switch (details.flags & RESIN_MACHO_EXPORT_KIND_MASK)
  {
    case RESIN_MACHO_EXPORT_REGULAR:
      if ((details.flags & RESIN_MACHO_EXPORT_STUB_AND_RESOLVER) != 0)
      {
        /* XXX: we ignore interposing */
        value->address = module->base_address + details.stub;
        value->resolver = module->base_address + details.resolver;
        return TRUE;
      }
      value->address = module->base_address + details.offset;
      value->resolver = 0;
      return TRUE;
    case RESIN_MACHO_EXPORT_THREAD_LOCAL:
      value->address = module->base_address + details.offset;
      value->resolver = 0;
      return TRUE;
    case RESIN_MACHO_EXPORT_ABSOLUTE:
      value->address = details.offset;
      value->resolver = 0;
      return TRUE;
    default:
      return FALSE;
  }
}

static ResinMachoMapping *
resin_macho_mapper_add_existing_mapping (ResinMachoMapper * self,
                                       ResinMachoModule * module)
{
  ResinMachoMapping * mapping;

  mapping = g_slice_new (ResinMachoMapping);
  mapping->module = g_object_ref (module);
  mapping->mapper = NULL;

  g_hash_table_insert (self->mappings, g_strdup (module->name), mapping);

  return mapping;
}

static ResinMachoMapping *
resin_macho_mapper_add_pending_mapping (ResinMachoMapper * self,
                                      const gchar * name,
                                      ResinMachoMapper * mapper)
{
  ResinMachoMapping * mapping;

  mapping = g_slice_new (ResinMachoMapping);
  mapping->module = g_object_ref (mapper->module);
  mapping->mapper = mapper;

  g_hash_table_insert (self->mappings, g_strdup (name), mapping);

  return mapping;
}

static ResinMachoMapping *
resin_macho_mapper_add_alias_mapping (ResinMachoMapper * self,
                                    const gchar * name,
                                    const ResinMachoMapping * to)
{
  ResinMachoMapping * mapping;

  mapping = g_slice_dup (ResinMachoMapping, to);
  g_object_ref (mapping->module);

  g_hash_table_insert (self->mappings, g_strdup (name), mapping);

  return mapping;
}

static gboolean
resin_macho_mapper_resolve_chained_imports (
    const ResinMachoChainedFixupsDetails * details,
    gpointer user_data)
{
  ResinMapContext * ctx = user_data;
  ResinMachoMapper * self = ctx->mapper;
  gsize pointer_size = self->module->pointer_size;
  const ResinChainedFixupsHeader * fixups_header;
  const gchar * symbols;
  uint32_t count, i;

  fixups_header = resin_macho_mapper_data_from_offset (self,
      details->file_offset, pointer_size);
  if (fixups_header == NULL)
    goto invalid_data;

  symbols = (const gchar *) fixups_header + fixups_header->symbols_offset;
  count = fixups_header->imports_count;

  g_clear_pointer (&self->chained_symbols, g_array_unref);
  self->chained_symbols = g_array_sized_new (FALSE, FALSE, pointer_size, count);

  switch (fixups_header->imports_format)
  {
    case RESIN_CHAINED_IMPORT:
    {
      const ResinChainedImport * imports =
          ((const void *) fixups_header + fixups_header->imports_offset);

      for (i = 0; i != count; i++)
      {
        const ResinChainedImport * import = &imports[i];
        gint library_ordinal = (gint8) import->lib_ordinal;

        if (!resin_macho_mapper_append_chained_symbol (self, library_ordinal,
              symbols + import->name_offset, import->weak_import, 0,
              ctx->error))
        {
          goto propagate_error;
        }
      }

      break;
    }
    case RESIN_CHAINED_IMPORT_ADDEND:
    {
      const ResinChainedImportAddend * imports =
          ((const void *) fixups_header + fixups_header->imports_offset);

      for (i = 0; i != count; i++)
      {
        const ResinChainedImportAddend * import = &imports[i];
        gint library_ordinal = (gint8) import->lib_ordinal;

        if (!resin_macho_mapper_append_chained_symbol (self, library_ordinal,
              symbols + import->name_offset, import->weak_import,
              import->addend, ctx->error))
        {
          goto propagate_error;
        }
      }

      break;
    }
    case RESIN_CHAINED_IMPORT_ADDEND64:
    {
      const ResinChainedImportAddend64 * imports =
          ((const void *) fixups_header + fixups_header->imports_offset);

      for (i = 0; i != count; i++)
      {
        const ResinChainedImportAddend64 * import = &imports[i];
        gint library_ordinal = (gint16) import->lib_ordinal;

        if (!resin_macho_mapper_append_chained_symbol (self, library_ordinal,
              symbols + import->name_offset, import->weak_import,
              import->addend, ctx->error))
        {
          goto propagate_error;
        }
      }

      break;
    }
  }

  return TRUE;

invalid_data:
  {
    ctx->success = FALSE;
    g_set_error (ctx->error, RESIN_ERROR, RESIN_ERROR_INVALID_DATA,
        "Malformed chained fixups");
    return FALSE;
  }
propagate_error:
  {
    ctx->success = FALSE;
    return FALSE;
  }
}

static gboolean
resin_macho_mapper_append_chained_symbol (ResinMachoMapper * self,
                                        gint library_ordinal,
                                        const gchar * symbol_name,
                                        gboolean is_weak,
                                        gint64 addend,
                                        GError ** error)
{
  ResinMachoSymbolValue value;

  if (!resin_macho_mapper_resolve_import (self, library_ordinal, symbol_name,
        is_weak, &value, error))
  {
    return FALSE;
  }

  if (value.address != 0)
    value.address += addend;

  g_array_append_val (self->chained_symbols, value.address);

  return TRUE;
}

static gboolean
resin_macho_mapper_rebase (const ResinMachoRebaseDetails * details,
                         gpointer user_data)
{
  ResinMapContext * ctx = user_data;
  ResinMachoMapper * self = ctx->mapper;
  gsize pointer_size = self->module->pointer_size;
  gpointer entry;

  if (details->offset >= details->segment->file_size)
    goto invalid_data;

  entry = resin_macho_mapper_data_from_offset (self,
      details->segment->file_offset + details->offset, pointer_size);
  if (entry == NULL)
    goto invalid_data;

  switch (details->type)
  {
    case RESIN_MACHO_REBASE_POINTER:
    case RESIN_MACHO_REBASE_TEXT_ABSOLUTE32:
      if (pointer_size == 4)
        *((guint32 *) entry) += (guint32) details->slide;
      else
        *((guint64 *) entry) += (guint64) details->slide;
      break;
    case RESIN_MACHO_REBASE_TEXT_PCREL32:
    default:
      goto invalid_data;
  }

  return TRUE;

invalid_data:
  {
    ctx->success = FALSE;
    g_set_error (ctx->error, RESIN_ERROR, RESIN_ERROR_INVALID_DATA,
        "Malformed rebase entry");
    return FALSE;
  }
}

static gboolean
resin_macho_mapper_bind (const ResinMachoBindDetails * details,
                       gpointer user_data)
{
  ResinMapContext * ctx = user_data;
  ResinMachoMapper * self = ctx->mapper;

  switch (details->type)
  {
    case RESIN_MACHO_BIND_POINTER:
      ctx->success = resin_macho_mapper_bind_pointer (self, details, ctx->error);
      break;
    case RESIN_MACHO_BIND_THREADED_TABLE:
      ctx->success = resin_macho_mapper_bind_table (self, details, ctx->error);
      break;
    case RESIN_MACHO_BIND_THREADED_ITEMS:
      ctx->success = resin_macho_mapper_bind_items (self, details, ctx->error);
      break;
    default:
      goto invalid_data;
  }

  return ctx->success;

invalid_data:
  {
    ctx->success = FALSE;
    g_set_error (ctx->error, RESIN_ERROR, RESIN_ERROR_INVALID_DATA,
        "Malformed bind entry");
    return FALSE;
  }
}

static gboolean
resin_macho_mapper_bind_pointer (ResinMachoMapper * self,
                               const ResinMachoBindDetails * bind,
                               GError ** error)
{
  ResinMachoSymbolValue value;

  if (!resin_macho_mapper_resolve_import (self, bind->library_ordinal,
        bind->symbol_name,
        (bind->symbol_flags & RESIN_MACHO_BIND_WEAK_IMPORT) != 0,
        &value, error))
  {
    return FALSE;
  }

  if (value.address != 0)
    value.address += bind->addend;

  if (self->threaded_symbols != NULL)
  {
    g_array_append_val (self->threaded_symbols, value.address);
  }
  else
  {
    gsize pointer_size = self->module->pointer_size;
    gpointer entry;

    entry = resin_macho_mapper_data_from_offset (self,
        bind->segment->file_offset + bind->offset, pointer_size);
    if (entry == NULL)
      goto invalid_data;

    if (pointer_size == 4)
      *((guint32 *) entry) = value.address;
    else
      *((guint64 *) entry) = value.address;
  }

  return TRUE;

invalid_data:
  {
    g_set_error (error, RESIN_ERROR, RESIN_ERROR_INVALID_DATA,
        "Malformed bind entry");
    return FALSE;
  }
}

static gboolean
resin_macho_mapper_bind_table (ResinMachoMapper * self,
                             const ResinMachoBindDetails * bind,
                             GError ** error)
{
  g_clear_pointer (&self->threaded_symbols, g_array_unref);
  g_clear_pointer (&self->threaded_regions, g_array_unref);
  self->threaded_symbols = g_array_sized_new (FALSE, FALSE, sizeof (ResinAddress),
      bind->threaded_table_size);
  self->threaded_regions = g_array_sized_new (FALSE, FALSE, sizeof (ResinAddress),
      256);

  return TRUE;
}

static gboolean
resin_macho_mapper_bind_items (ResinMachoMapper * self,
                             const ResinMachoBindDetails * bind,
                             GError ** error)
{
  GArray * threaded_regions = self->threaded_regions;
  ResinAddress region_start;

  if (threaded_regions == NULL)
    goto invalid_data;

  region_start =
      self->module->base_address + bind->segment->vm_address + bind->offset;

  g_array_append_val (threaded_regions, region_start);

  return TRUE;

invalid_data:
  {
    g_set_error (error, RESIN_ERROR, RESIN_ERROR_INVALID_DATA,
        "Malformed bind items");
    return FALSE;
  }
}

static void
resin_macho_mapping_free (ResinMachoMapping * self)
{
  g_object_unref (self->module);
  g_slice_free (ResinMachoMapping, self);
}
