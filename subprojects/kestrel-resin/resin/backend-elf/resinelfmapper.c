/*
 * Copyright (C) 2026 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#include "resinelfmodule.h"
#include "resinmapper.h"
#include "resinnativeprocessmemory.h"
#if defined (HAVE_I386)
# include "resinx86writer.h"
#elif defined (HAVE_ARM)
# include "resinarmwriter.h"
#elif defined (HAVE_ARM64)
# include "resinarm64writer.h"
#elif defined (HAVE_MIPS)
# include "resinmipswriter.h"
#endif

#include <string.h>
#include <gio/gio.h>

#define RESIN_ELF_MAPPER_CODE_BASE_SIZE 512
#define RESIN_ELF_MAPPER_CALL_SIZE 128
#define RESIN_ELF_MAPPER_TLS_CODE_SIZE 1024
#define RESIN_ELF_MAPPER_INDIRECT_BASE_SIZE 256
#define RESIN_ELF_MAPPER_INDIRECT_STORE_SIZE 48
#define RESIN_ELF_TLS_MODULE_ID 1

#define RESIN_ELF_STAGED(self, address) \
    ((self)->staging + ((address) - (self)->image_address))

#define RESIN_ELF_R_386_32 1
#define RESIN_ELF_R_386_GLOB_DAT 6
#define RESIN_ELF_R_386_JMP_SLOT 7
#define RESIN_ELF_R_386_RELATIVE 8
#define RESIN_ELF_R_386_TLS_DTPMOD32 35
#define RESIN_ELF_R_386_TLS_DTPOFF32 36

#define RESIN_ELF_R_X86_64_64 1
#define RESIN_ELF_R_X86_64_GLOB_DAT 6
#define RESIN_ELF_R_X86_64_JUMP_SLOT 7
#define RESIN_ELF_R_X86_64_RELATIVE 8
#define RESIN_ELF_R_X86_64_DTPMOD64 16
#define RESIN_ELF_R_X86_64_DTPOFF64 17

#define RESIN_ELF_R_ARM_ABS32 2
#define RESIN_ELF_R_ARM_GLOB_DAT 21
#define RESIN_ELF_R_ARM_JUMP_SLOT 22
#define RESIN_ELF_R_ARM_RELATIVE 23
#define RESIN_ELF_R_ARM_TLS_DTPMOD32 17
#define RESIN_ELF_R_ARM_TLS_DTPOFF32 18

#define RESIN_ELF_R_AARCH64_ABS64 257
#define RESIN_ELF_R_AARCH64_GLOB_DAT 1025
#define RESIN_ELF_R_AARCH64_JUMP_SLOT 1026
#define RESIN_ELF_R_AARCH64_RELATIVE 1027
#define RESIN_ELF_R_AARCH64_TLS_DTPMOD 1028
#define RESIN_ELF_R_AARCH64_TLS_DTPREL 1029
#define RESIN_ELF_R_AARCH64_TLSDESC 1031

#define RESIN_ELF_R_MIPS_32 2
#define RESIN_ELF_R_MIPS_REL32 3
#define RESIN_ELF_R_MIPS_64 18
#define RESIN_ELF_R_MIPS_GLOB_DAT 51
#define RESIN_ELF_R_MIPS_TLS_DTPMOD32 38
#define RESIN_ELF_R_MIPS_TLS_DTPREL32 39
#define RESIN_ELF_R_MIPS_TLS_DTPMOD64 40
#define RESIN_ELF_R_MIPS_TLS_DTPREL64 41
#define RESIN_ELF_R_MIPS_JUMP_SLOT 127
#define RESIN_ELF_MIPS_GOT1_RESERVED_MASK 0x80000000
#define RESIN_ELF_MIPS_DTP_OFFSET 0x8000

#define RESIN_ELF_SHN_UNDEF 0

#define RESIN_ELF_AT_NULL 0
#define RESIN_ELF_AT_HWCAP 16
#define RESIN_ELF_AT_HWCAP2 26
#define RESIN_ELF_IFUNC_ARG_HWCAP (G_GUINT64_CONSTANT (1) << 62)

#if defined (HAVE_MIPS)
# define RESIN_ELF_MIPS_FRAME_ARG_AREA_SIZE \
    ((GLIB_SIZEOF_VOID_P == 8) ? 0 : 16)
# define RESIN_ELF_MIPS_FRAME_SIZE(n_saved) \
    RESIN_ALIGN_SIZE (RESIN_ELF_MIPS_FRAME_ARG_AREA_SIZE + \
        ((n_saved) * GLIB_SIZEOF_VOID_P), 16)
# define RESIN_ELF_MIPS_FRAME_SLOT(index) \
    (RESIN_ELF_MIPS_FRAME_ARG_AREA_SIZE + ((index) * GLIB_SIZEOF_VOID_P))
#endif

#define RESIN_TYPE_ELF_MAPPER (resin_elf_mapper_get_type ())
G_DECLARE_FINAL_TYPE (ResinElfMapper, resin_elf_mapper, RESIN, ELF_MAPPER, GObject)

typedef struct _ResinElfInitFini ResinElfInitFini;
typedef struct _ResinElfRelocationKind ResinElfRelocationKind;
typedef struct _ResinElfIndirectBinding ResinElfIndirectBinding;
typedef struct _ResinElfMipsGot ResinElfMipsGot;
typedef struct _ResinElfIndirectSlot ResinElfIndirectSlot;
typedef struct _ResinElfTlsLayout ResinElfTlsLayout;
typedef struct _ResinElfTlsApi ResinElfTlsApi;

struct _ResinElfTlsLayout
{
  gsize image_size;
  gsize memory_size;
  gsize template_rva;
};

struct _ResinElfTlsApi
{
  ResinAddress key_create;
  ResinAddress key_delete;
  ResinAddress getspecific;
  ResinAddress setspecific;
  ResinAddress calloc;
  const ResinDynamicSymbolDetails * memcpy;
  ResinAddress free;
};

struct _ResinElfMapper
{
  GObject parent;

  gchar * name;
  gchar * path;
  GBytes * blob;
  ResinElfModule * module;
  ResinModuleResolver * resolver;
  ResinProcessMemory * target;
  guint8 * staging;
  ResinMemoryRange range;

  ResinCpuType cpu_type;
  ResinElfMachine machine;
  guint pointer_size;
  ResinAddress preferred_address;

  gsize vm_size;
  gsize runtime_code_size;
  gsize runtime_vm_size;
  gsize runtime_file_size;
  guint init_count;
  guint fini_count;
  ResinElfTlsLayout tls;

  gpointer runtime;
  ResinAddress runtime_address;
  ResinAddress image_address;
  ResinAddress load_bias;
  gsize constructor_offset;
  gsize destructor_offset;
  ResinAddress tls_get_addr;
  ResinAddress tls_desc_resolver;
  ResinAddress tls_key;
  ResinAddress tls_memcpy;
  ResinAddress tls_template;
  ResinElfTlsApi tls_api;
  guint64 hwcap;
  guint64 hwcap2;
  const gchar * unresolved_symbol;

  GHashTable * symbols;
  GPtrArray * indirect_bindings;
  GHashTable * indirect_binding_by_resolver;
  guint indirect_slot_count;

  GArray * init_functions;
  GArray * fini_functions;
  GArray * tls_desc_slots;
};

enum
{
  PROP_0,
  PROP_NAME,
  PROP_PATH,
  PROP_BLOB,
  PROP_RESOLVER
};

struct _ResinElfInitFini
{
  ResinElfMapper * mapper;
  ResinAddress init_function;
  ResinAddress init_array;
  gsize init_array_size;
  ResinAddress fini_function;
  ResinAddress fini_array;
  gsize fini_array_size;
};

struct _ResinElfRelocationKind
{
  gboolean is_relative;
  gboolean is_symbol;
  gboolean is_absolute;
  gboolean is_tls_module;
  gboolean is_tls_offset;
  gboolean is_tls_desc;
  gboolean has_addend;
  guint64 dtp_offset;
};

struct _ResinElfIndirectBinding
{
  ResinAddress resolver;
  GArray * slots;
};

struct _ResinElfMipsGot
{
  ResinElfMapper * mapper;
  ResinAddress address;
  guint local_count;
  guint first_global_symbol;
  guint symbol_index;
};

struct _ResinElfIndirectSlot
{
  ResinAddress address;
  ResinAddress addend;
};

static void resin_elf_mapper_initable_iface_init (gpointer g_iface,
    gpointer iface_data);
static void resin_elf_mapper_iface_init (gpointer g_iface, gpointer iface_data);
static void resin_elf_mapper_dispose (GObject * object);
static void resin_elf_mapper_finalize (GObject * object);
static void resin_elf_mapper_get_property (GObject * object, guint property_id,
    GValue * value, GParamSpec * pspec);
static void resin_elf_mapper_set_property (GObject * object, guint property_id,
    const GValue * value, GParamSpec * pspec);

static gboolean resin_elf_mapper_initable_init (GInitable * initable,
    GCancellable * cancellable, GError ** error);
static void resin_elf_mapper_set_target (ResinMapper * mapper,
    ResinProcessMemory * target);
static gboolean resin_elf_mapper_map (ResinMapper * mapper, gsize extra_size,
    ResinAddress * extra_address, GError ** error);
static void resin_elf_mapper_unmap (ResinMapper * mapper);
static const ResinMemoryRange * resin_elf_mapper_get_range (ResinMapper * mapper);
static ResinAddress resin_elf_mapper_constructor (ResinMapper * mapper);
static ResinAddress resin_elf_mapper_destructor (ResinMapper * mapper);
static ResinAddress resin_elf_mapper_resolve (ResinMapper * mapper,
    const gchar * symbol);
static void resin_elf_mapper_enumerate_exports (ResinMapper * mapper,
    ResinFoundExportFunc func, gpointer user_data);
static void resin_elf_mapper_init_footprint_budget (ResinElfMapper * self);
static gboolean resin_collect_init_fini_counts (
    const ResinElfDynamicEntryDetails * details, gpointer user_data);
static gboolean resin_collect_tls_section (const ResinElfSectionDetails * details,
    gpointer user_data);
static gboolean resin_count_indirect_relocation (
    const ResinElfRelocationDetails * details, gpointer user_data);
static void resin_elf_mapper_count_indirect_mips_got_entries (
    ResinElfMapper * self);
static gboolean resin_count_indirect_mips_got_entry (
    const ResinElfSymbolDetails * details, gpointer user_data);
static void resin_elf_mapper_read_hwcaps (ResinElfMapper * self);
static void resin_elf_mapper_resolve_tls_api (ResinElfMapper * self);
static gboolean resin_copy_segment (const ResinElfSegmentDetails * details,
    gpointer user_data);
static gboolean resin_apply_relocation (const ResinElfRelocationDetails * details,
    gpointer user_data);
static void resin_elf_mapper_classify_relocation (ResinElfMapper * self,
    const ResinElfRelocationDetails * details, ResinElfRelocationKind * kind);
static gboolean resin_apply_relative_relocations (
    const ResinElfSectionDetails * details, gpointer user_data);
static void resin_elf_mapper_apply_relative_relocation (ResinElfMapper * self,
    ResinAddress address);
static void resin_elf_mapper_fill_mips_got (ResinElfMapper * self);
static gboolean resin_collect_mips_got_layout (
    const ResinElfDynamicEntryDetails * details, gpointer user_data);
static gboolean resin_fill_mips_got_entry (const ResinElfSymbolDetails * details,
    gpointer user_data);
static ResinAddress resin_elf_mapper_resolve_symbol (ResinElfMapper * self,
    const ResinElfSymbolDetails * symbol, ResinElfIndirectBinding ** binding);
static const ResinDynamicSymbolDetails * resin_elf_mapper_lookup_dynamic_symbol (
    ResinElfMapper * self, const gchar * name);
static ResinElfIndirectBinding * resin_elf_mapper_get_indirect_binding (
    ResinElfMapper * self, ResinAddress resolver);
static void resin_elf_mapper_add_indirect_slot (ResinElfMapper * self,
    ResinElfIndirectBinding * binding, ResinAddress address, ResinAddress addend);
static void resin_elf_indirect_binding_free (ResinElfIndirectBinding * binding);
static void resin_elf_mapper_write_staged_pointer (ResinElfMapper * self,
    ResinAddress address, ResinAddress value);
static gboolean resin_collect_init_fini (
    const ResinElfDynamicEntryDetails * details, gpointer user_data);
static void resin_elf_mapper_read_function_vector (ResinElfMapper * self,
    GArray * functions, ResinAddress array, gsize size, gboolean reversed);
static void resin_elf_mapper_alloc_and_emit_runtime (ResinElfMapper * self);
static void resin_emit_runtime (ResinElfMapper * self, gpointer output_buffer,
    ResinAddress pc, gsize * size);
#if defined (HAVE_I386)
static void resin_emit_indirect_bindings (ResinElfMapper * self, ResinX86Writer * cw);
static void resin_emit_tls_get_addr (ResinElfMapper * self, ResinX86Writer * cw);
static void resin_emit_tls_key_load (ResinElfMapper * self, ResinX86Writer * cw);
#elif defined (HAVE_ARM)
static void resin_emit_indirect_bindings (ResinElfMapper * self, ResinArmWriter * cw);
static void resin_emit_tls_get_addr (ResinElfMapper * self, ResinArmWriter * cw);
static void resin_emit_tls_key_load (ResinElfMapper * self, ResinArmWriter * cw);
#elif defined (HAVE_ARM64)
static void resin_emit_indirect_bindings (ResinElfMapper * self,
    ResinArm64Writer * cw);
static void resin_emit_tls_get_addr (ResinElfMapper * self, ResinArm64Writer * cw);
static void resin_emit_tls_desc_resolver (ResinElfMapper * self,
    ResinArm64Writer * cw);
static void resin_emit_tls_key_load (ResinElfMapper * self, ResinArm64Writer * cw);
#elif defined (HAVE_MIPS)
static void resin_emit_indirect_bindings (ResinElfMapper * self,
    ResinMipsWriter * cw);
static void resin_emit_tls_get_addr (ResinElfMapper * self, ResinMipsWriter * cw);
static void resin_emit_tls_key_load (ResinElfMapper * self, ResinMipsWriter * cw);
#endif
static void resin_elf_mapper_bind_tls_descriptors (ResinElfMapper * self);
static gboolean resin_commit_segment (const ResinElfSegmentDetails * details,
    gpointer user_data);
static gboolean resin_store_export (const ResinExportDetails * details,
    gpointer user_data);
static gboolean resin_elf_mapper_has_tls (ResinElfMapper * self);

static ResinCpuType resin_cpu_type_from_elf (ResinElfMachine machine);

G_DEFINE_TYPE_WITH_CODE (ResinElfMapper,
                         resin_elf_mapper,
                         G_TYPE_OBJECT,
                         G_IMPLEMENT_INTERFACE (G_TYPE_INITABLE,
                             resin_elf_mapper_initable_iface_init)
                         G_IMPLEMENT_INTERFACE (RESIN_TYPE_MAPPER,
                             resin_elf_mapper_iface_init))

static void
resin_elf_mapper_class_init (ResinElfMapperClass * klass)
{
  GObjectClass * object_class = G_OBJECT_CLASS (klass);

  object_class->dispose = resin_elf_mapper_dispose;
  object_class->finalize = resin_elf_mapper_finalize;
  object_class->get_property = resin_elf_mapper_get_property;
  object_class->set_property = resin_elf_mapper_set_property;

  g_object_class_install_property (object_class, PROP_NAME,
      g_param_spec_string ("name", "Name", "Name", NULL,
      G_PARAM_READWRITE | G_PARAM_CONSTRUCT_ONLY | G_PARAM_STATIC_STRINGS));
  g_object_class_install_property (object_class, PROP_PATH,
      g_param_spec_string ("path", "Path", "Path", NULL,
      G_PARAM_READWRITE | G_PARAM_CONSTRUCT_ONLY | G_PARAM_STATIC_STRINGS));
  g_object_class_install_property (object_class, PROP_BLOB,
      g_param_spec_boxed ("blob", "Blob", "Blob", G_TYPE_BYTES,
      G_PARAM_READWRITE | G_PARAM_CONSTRUCT_ONLY | G_PARAM_STATIC_STRINGS));
  g_object_class_install_property (object_class, PROP_RESOLVER,
      g_param_spec_object ("resolver", "Resolver", "Module resolver",
      RESIN_TYPE_MODULE_RESOLVER, G_PARAM_READWRITE | G_PARAM_CONSTRUCT_ONLY |
      G_PARAM_STATIC_STRINGS));
}

static void
resin_elf_mapper_initable_iface_init (gpointer g_iface,
                                    gpointer iface_data)
{
  GInitableIface * iface = g_iface;

  iface->init = resin_elf_mapper_initable_init;
}

static void
resin_elf_mapper_iface_init (gpointer g_iface,
                           gpointer iface_data)
{
  ResinMapperInterface * iface = g_iface;

  iface->set_target = resin_elf_mapper_set_target;
  iface->map = resin_elf_mapper_map;
  iface->unmap = resin_elf_mapper_unmap;
  iface->get_range = resin_elf_mapper_get_range;
  iface->constructor = resin_elf_mapper_constructor;
  iface->destructor = resin_elf_mapper_destructor;
  iface->resolve = resin_elf_mapper_resolve;
  iface->enumerate_exports = resin_elf_mapper_enumerate_exports;
}

static void
resin_elf_mapper_init (ResinElfMapper * self)
{
  self->init_functions = g_array_new (FALSE, FALSE, sizeof (ResinAddress));
  self->fini_functions = g_array_new (FALSE, FALSE, sizeof (ResinAddress));
  self->tls_desc_slots = g_array_new (FALSE, FALSE, sizeof (ResinAddress));
  self->symbols = g_hash_table_new_full (g_str_hash, g_str_equal, NULL, g_free);
  self->indirect_bindings = g_ptr_array_new_with_free_func (
      (GDestroyNotify) resin_elf_indirect_binding_free);
  self->indirect_binding_by_resolver =
      g_hash_table_new (g_int64_hash, g_int64_equal);
  self->target =
      RESIN_PROCESS_MEMORY (resin_native_process_memory_new_local ());
}

static void
resin_elf_mapper_dispose (GObject * object)
{
  ResinElfMapper * self = RESIN_ELF_MAPPER (object);

  g_clear_object (&self->target);
  g_clear_object (&self->resolver);
  g_clear_object (&self->module);

  G_OBJECT_CLASS (resin_elf_mapper_parent_class)->dispose (object);
}

static void
resin_elf_mapper_finalize (GObject * object)
{
  ResinElfMapper * self = RESIN_ELF_MAPPER (object);

  g_hash_table_unref (self->indirect_binding_by_resolver);
  g_ptr_array_unref (self->indirect_bindings);
  g_hash_table_unref (self->symbols);
  g_array_unref (self->tls_desc_slots);
  g_array_unref (self->fini_functions);
  g_array_unref (self->init_functions);
  g_free (self->staging);
  g_free (self->runtime);
  g_clear_pointer (&self->blob, g_bytes_unref);
  g_free (self->path);
  g_free (self->name);

  G_OBJECT_CLASS (resin_elf_mapper_parent_class)->finalize (object);
}

static void
resin_elf_mapper_get_property (GObject * object,
                             guint property_id,
                             GValue * value,
                             GParamSpec * pspec)
{
  ResinElfMapper * self = RESIN_ELF_MAPPER (object);

  switch (property_id)
  {
    case PROP_NAME:
      g_value_set_string (value, self->name);
      break;
    case PROP_PATH:
      g_value_set_string (value, self->path);
      break;
    case PROP_BLOB:
      g_value_set_boxed (value, self->blob);
      break;
    case PROP_RESOLVER:
      g_value_set_object (value, self->resolver);
      break;
    default:
      G_OBJECT_WARN_INVALID_PROPERTY_ID (object, property_id, pspec);
  }
}

static void
resin_elf_mapper_set_property (GObject * object,
                             guint property_id,
                             const GValue * value,
                             GParamSpec * pspec)
{
  ResinElfMapper * self = RESIN_ELF_MAPPER (object);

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
    default:
      G_OBJECT_WARN_INVALID_PROPERTY_ID (object, property_id, pspec);
  }
}

ResinMapper *
resin_mapper_new_from_file (const gchar * path,
                          ResinModuleResolver * resolver,
                          GError ** error)
{
  return g_initable_new (RESIN_TYPE_ELF_MAPPER, NULL, error,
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

  mapper = g_initable_new (RESIN_TYPE_ELF_MAPPER, NULL, error,
      "name", name,
      "blob", blob,
      "resolver", resolver,
      NULL);
  g_bytes_unref (blob);

  return mapper;
}

static gboolean
resin_elf_mapper_initable_init (GInitable * initable,
                              GCancellable * cancellable,
                              GError ** error)
{
  ResinElfMapper * self = RESIN_ELF_MAPPER (initable);

  self->module = (self->path != NULL)
      ? resin_elf_module_new_from_file (self->path, error)
      : resin_elf_module_new_from_blob (self->blob, error);
  if (self->module == NULL)
    return FALSE;

  self->machine = resin_elf_module_get_machine (self->module);
  self->cpu_type = resin_cpu_type_from_elf (self->machine);
  self->pointer_size = resin_elf_module_get_pointer_size (self->module);
  self->preferred_address = resin_elf_module_get_preferred_address (self->module);

  return TRUE;
}

static void
resin_elf_mapper_set_target (ResinMapper * mapper,
                           ResinProcessMemory * target)
{
  ResinElfMapper * self = RESIN_ELF_MAPPER (mapper);

  g_set_object (&self->target, target);
}

static gboolean
resin_elf_mapper_map (ResinMapper * mapper,
                    gsize extra_size,
                    ResinAddress * extra_address,
                    GError ** error)
{
  ResinElfMapper * self = RESIN_ELF_MAPPER (mapper);
  ResinElfModule * module = self->module;
  gsize image_vm_size, extra_vm_size;
  ResinAddress base_address;
  ResinElfInitFini layout = { 0, };

  resin_elf_mapper_init_footprint_budget (self);

  image_vm_size = self->vm_size - self->runtime_vm_size;
  extra_vm_size = RESIN_ALIGN_SIZE (extra_size, resin_query_page_size ());

  base_address = resin_process_memory_alloc (self->target,
      self->vm_size + extra_vm_size, resin_query_page_size ());
  if (base_address == 0)
    goto alloc_failed;
  self->range.base_address = base_address;
  self->range.size = self->vm_size + extra_vm_size;

  self->image_address = base_address;
  self->runtime_address = base_address + image_vm_size;
  if (extra_address != NULL)
    *extra_address = self->runtime_address + self->runtime_vm_size;

  self->load_bias = self->image_address - self->preferred_address;
  self->staging = g_malloc0 (self->vm_size);

  if (resin_elf_mapper_has_tls (self))
  {
    self->tls_get_addr = self->runtime_address;
    self->tls_key = self->runtime_address + self->runtime_code_size;
    self->tls_memcpy = self->tls_key + self->pointer_size;
    self->tls_template = self->image_address + self->tls.template_rva;
    resin_elf_mapper_resolve_tls_api (self);
  }

  g_object_set (module, "base-address", self->image_address, NULL);

  resin_elf_module_enumerate_segments (module, resin_copy_segment, self);

  resin_elf_module_enumerate_relocations (module, resin_apply_relocation, self);
  resin_elf_module_enumerate_sections (module, resin_apply_relative_relocations,
      self);
  if (self->machine == RESIN_ELF_MACHINE_MIPS)
    resin_elf_mapper_fill_mips_got (self);
  if (self->unresolved_symbol != NULL)
    goto unresolved_symbol;

  layout.mapper = self;
  resin_elf_module_enumerate_dynamic_entries (module, resin_collect_init_fini,
      &layout);

  if (layout.init_function != 0)
  {
    ResinAddress f = layout.init_function + self->load_bias;
    g_array_append_val (self->init_functions, f);
  }
  resin_elf_mapper_read_function_vector (self, self->init_functions,
      layout.init_array + self->load_bias, layout.init_array_size, FALSE);

  resin_elf_mapper_read_function_vector (self, self->fini_functions,
      layout.fini_array + self->load_bias, layout.fini_array_size, TRUE);
  if (layout.fini_function != 0)
  {
    ResinAddress f = layout.fini_function + self->load_bias;
    g_array_append_val (self->fini_functions, f);
  }

  resin_elf_mapper_alloc_and_emit_runtime (self);
  resin_elf_mapper_bind_tls_descriptors (self);

  memcpy (RESIN_ELF_STAGED (self, self->runtime_address), self->runtime,
      self->runtime_file_size);

  resin_process_memory_write (self->target, self->runtime_address,
      RESIN_ELF_STAGED (self, self->runtime_address), self->runtime_vm_size);

  resin_elf_module_enumerate_segments (module, resin_commit_segment, self);

  resin_process_memory_mark_code (self->target, self->runtime_address,
      self->runtime_code_size);

  g_clear_pointer (&self->staging, g_free);

  return TRUE;

alloc_failed:
  {
    g_set_error (error, RESIN_ERROR, RESIN_ERROR_FAILED,
        "Unable to allocate target memory");
    return FALSE;
  }
unresolved_symbol:
  {
    g_set_error (error, RESIN_ERROR, RESIN_ERROR_NOT_FOUND,
        "Unable to resolve “%s”", self->unresolved_symbol);
    g_clear_pointer (&self->staging, g_free);
    resin_elf_mapper_unmap (RESIN_MAPPER (self));
    return FALSE;
  }
}

static void
resin_elf_mapper_unmap (ResinMapper * mapper)
{
  ResinElfMapper * self = RESIN_ELF_MAPPER (mapper);

  resin_process_memory_free (self->target, self->range.base_address,
      self->range.size);
  self->range.base_address = 0;
  self->range.size = 0;
}

static const ResinMemoryRange *
resin_elf_mapper_get_range (ResinMapper * mapper)
{
  ResinElfMapper * self = RESIN_ELF_MAPPER (mapper);

  return &self->range;
}

static ResinAddress
resin_elf_mapper_constructor (ResinMapper * mapper)
{
  ResinElfMapper * self = RESIN_ELF_MAPPER (mapper);

  return self->runtime_address + self->constructor_offset;
}

static ResinAddress
resin_elf_mapper_destructor (ResinMapper * mapper)
{
  ResinElfMapper * self = RESIN_ELF_MAPPER (mapper);

  return self->runtime_address + self->destructor_offset;
}

static ResinAddress
resin_elf_mapper_resolve (ResinMapper * mapper,
                        const gchar * symbol)
{
  ResinElfMapper * self = RESIN_ELF_MAPPER (mapper);
  ResinExportDetails details = { 0, };

  details.name = symbol;
  resin_elf_module_enumerate_exports (self->module, resin_store_export, &details);

  return details.address;
}

static void
resin_elf_mapper_enumerate_exports (ResinMapper * mapper,
                                  ResinFoundExportFunc func,
                                  gpointer user_data)
{
  ResinElfMapper * self = RESIN_ELF_MAPPER (mapper);

  resin_elf_module_enumerate_exports (self->module, func, user_data);
}

static void
resin_elf_mapper_init_footprint_budget (ResinElfMapper * self)
{
  guint page_size = resin_query_page_size ();
  gsize image_vm_size;
  ResinElfInitFini counts = { 0, };
  gboolean has_tls;
  gsize runtime_size;

  image_vm_size = RESIN_ALIGN_SIZE (
      resin_elf_module_get_mapped_size (self->module), page_size);

  counts.mapper = self;
  resin_elf_module_enumerate_dynamic_entries (self->module,
      resin_collect_init_fini_counts, &counts);

  self->init_count = (counts.init_function != 0 ? 1 : 0) +
      (counts.init_array_size / self->pointer_size);
  self->fini_count = (counts.fini_function != 0 ? 1 : 0) +
      (counts.fini_array_size / self->pointer_size);

  resin_elf_module_enumerate_sections (self->module, resin_collect_tls_section,
      self);
  has_tls = resin_elf_mapper_has_tls (self);

  g_hash_table_remove_all (self->indirect_binding_by_resolver);
  g_ptr_array_set_size (self->indirect_bindings, 0);
  g_hash_table_remove_all (self->symbols);
  self->indirect_slot_count = 0;

  resin_elf_module_enumerate_relocations (self->module,
      resin_count_indirect_relocation, self);
  if (self->machine == RESIN_ELF_MACHINE_MIPS)
    resin_elf_mapper_count_indirect_mips_got_entries (self);
  if (has_tls)
  {
    self->tls_api.memcpy =
        resin_elf_mapper_lookup_dynamic_symbol (self, "memcpy");
    if (self->tls_api.memcpy->indirect)
    {
      resin_elf_mapper_get_indirect_binding (self,
          self->tls_api.memcpy->address);
      self->indirect_slot_count++;
    }
  }

  runtime_size = RESIN_ELF_MAPPER_CODE_BASE_SIZE +
      ((self->init_count + self->fini_count) * RESIN_ELF_MAPPER_CALL_SIZE);
  if (has_tls)
    runtime_size += RESIN_ELF_MAPPER_TLS_CODE_SIZE;
  if (self->indirect_bindings->len != 0)
  {
    runtime_size += RESIN_ELF_MAPPER_INDIRECT_BASE_SIZE +
        (self->indirect_bindings->len * RESIN_ELF_MAPPER_CALL_SIZE) +
        (self->indirect_slot_count * RESIN_ELF_MAPPER_INDIRECT_STORE_SIZE);

    resin_elf_mapper_read_hwcaps (self);
  }

  self->runtime_file_size = runtime_size;
  self->runtime_code_size = RESIN_ALIGN_SIZE (runtime_size, page_size);
  self->runtime_vm_size = self->runtime_code_size;
  if (has_tls)
    self->runtime_vm_size += page_size;

  self->vm_size = image_vm_size + self->runtime_vm_size;
}

static gboolean
resin_collect_init_fini_counts (const ResinElfDynamicEntryDetails * details,
                              gpointer user_data)
{
  ResinElfInitFini * ctx = user_data;

  switch (details->tag)
  {
    case RESIN_ELF_DYNAMIC_INIT:
      ctx->init_function = details->val;
      break;
    case RESIN_ELF_DYNAMIC_INIT_ARRAYSZ:
      ctx->init_array_size = details->val;
      break;
    case RESIN_ELF_DYNAMIC_FINI:
      ctx->fini_function = details->val;
      break;
    case RESIN_ELF_DYNAMIC_FINI_ARRAYSZ:
      ctx->fini_array_size = details->val;
      break;
    default:
      break;
  }

  return TRUE;
}

static gboolean
resin_collect_tls_section (const ResinElfSectionDetails * details,
                         gpointer user_data)
{
  ResinElfMapper * self = user_data;
  ResinElfTlsLayout * layout = &self->tls;

  if ((details->flags & RESIN_ELF_SECTION_FLAG_TLS) == 0)
    return TRUE;

  layout->memory_size += details->size;
  if (details->type != RESIN_ELF_SECTION_NOBITS)
  {
    layout->image_size = details->size;
    layout->template_rva =
        details->address - resin_elf_module_get_base_address (self->module);
  }

  return TRUE;
}

static gboolean
resin_count_indirect_relocation (const ResinElfRelocationDetails * details,
                               gpointer user_data)
{
  ResinElfMapper * self = user_data;
  ResinElfRelocationKind kind;
  ResinElfIndirectBinding * binding;

  resin_elf_mapper_classify_relocation (self, details, &kind);
  if (!kind.is_symbol && !kind.is_absolute)
    return TRUE;

  resin_elf_mapper_resolve_symbol (self, details->symbol, &binding);
  if (binding != NULL)
    self->indirect_slot_count++;

  return TRUE;
}

static void
resin_elf_mapper_count_indirect_mips_got_entries (ResinElfMapper * self)
{
  ResinElfMipsGot got = { 0, };

  got.mapper = self;
  resin_elf_module_enumerate_dynamic_entries (self->module,
      resin_collect_mips_got_layout, &got);

  resin_elf_module_enumerate_dynamic_symbols (self->module,
      resin_count_indirect_mips_got_entry, &got);
}

static gboolean
resin_count_indirect_mips_got_entry (const ResinElfSymbolDetails * details,
                                   gpointer user_data)
{
  ResinElfMipsGot * got = user_data;
  ResinElfMapper * self = got->mapper;
  ResinElfIndirectBinding * binding;

  if (got->symbol_index++ < got->first_global_symbol)
    return TRUE;

  resin_elf_mapper_resolve_symbol (self, details, &binding);
  if (binding != NULL)
    self->indirect_slot_count++;

  return TRUE;
}

static void
resin_elf_mapper_read_hwcaps (ResinElfMapper * self)
{
  gchar * path, * auxv;
  gsize size, offset;

  self->hwcap = 0;
  self->hwcap2 = 0;

  path = g_strdup_printf ("/proc/%u/auxv",
      resin_process_memory_get_pid (self->target));
  if (!g_file_get_contents (path, &auxv, &size, NULL))
    goto beach;

  for (offset = 0; offset + (2 * self->pointer_size) <= size;
      offset += 2 * self->pointer_size)
  {
    guint64 type, value;

    if (self->pointer_size == 8)
    {
      type = *((guint64 *) (auxv + offset));
      value = *((guint64 *) (auxv + offset + 8));
    }
    else
    {
      type = *((guint32 *) (auxv + offset));
      value = *((guint32 *) (auxv + offset + 4));
    }

    if (type == RESIN_ELF_AT_NULL)
      break;
    if (type == RESIN_ELF_AT_HWCAP)
      self->hwcap = value;
    else if (type == RESIN_ELF_AT_HWCAP2)
      self->hwcap2 = value;
  }

  g_free (auxv);

beach:
  g_free (path);
}

static void
resin_elf_mapper_resolve_tls_api (ResinElfMapper * self)
{
  ResinModuleResolver * resolver = self->resolver;
  ResinElfTlsApi * api = &self->tls_api;

  api->key_create =
      resin_module_resolver_find_dynamic_address (resolver, "pthread_key_create");
  api->key_delete =
      resin_module_resolver_find_dynamic_address (resolver, "pthread_key_delete");
  api->getspecific = resin_module_resolver_find_dynamic_address (resolver,
      "pthread_getspecific");
  api->setspecific = resin_module_resolver_find_dynamic_address (resolver,
      "pthread_setspecific");
  api->calloc = resin_module_resolver_find_dynamic_address (resolver, "calloc");
  api->free = resin_module_resolver_find_dynamic_address (resolver, "free");

  if (api->memcpy->indirect)
  {
    resin_elf_mapper_add_indirect_slot (self,
        resin_elf_mapper_get_indirect_binding (self, api->memcpy->address),
        self->tls_memcpy, 0);
  }
  else
  {
    resin_elf_mapper_write_staged_pointer (self, self->tls_memcpy,
        api->memcpy->address);
  }
}

static gboolean
resin_copy_segment (const ResinElfSegmentDetails * details,
                  gpointer user_data)
{
  ResinElfMapper * self = user_data;
  gsize file_size;
  gconstpointer file_data;
  guint8 * dst = RESIN_ELF_STAGED (self, details->vm_address + self->load_bias);

  if (details->file_size == 0)
    return TRUE;

  file_data = resin_elf_module_get_file_data (self->module, &file_size);
  memcpy (dst, (const guint8 *) file_data + details->file_offset,
      details->file_size);

  return TRUE;
}

static gboolean
resin_apply_relocation (const ResinElfRelocationDetails * details,
                      gpointer user_data)
{
  ResinElfMapper * self = user_data;
  guint8 * target = RESIN_ELF_STAGED (self, details->address);
  ResinElfRelocationKind kind;
  ResinAddress sym;
  ResinElfIndirectBinding * binding;
  guint64 current, addend, value;

  resin_elf_mapper_classify_relocation (self, details, &kind);

  sym = resin_elf_mapper_resolve_symbol (self, details->symbol, &binding);

  current = (self->pointer_size == 8)
      ? *((guint64 *) target)
      : *((guint32 *) target);

  if (kind.has_addend)
    addend = details->addend;
  else if (kind.is_symbol)
    addend = 0;
  else
    addend = current;

  if (binding != NULL && (kind.is_symbol || kind.is_absolute))
  {
    resin_elf_mapper_add_indirect_slot (self, binding, details->address,
        addend);
    return TRUE;
  }

  if (kind.is_relative)
    value = self->load_bias + addend;
  else if (kind.is_symbol || kind.is_absolute)
    value = sym + addend;
  else if (kind.is_tls_offset)
    value = sym + addend - kind.dtp_offset;
  else if (kind.is_tls_module)
    value = RESIN_ELF_TLS_MODULE_ID;
  else if (kind.is_tls_desc)
  {
    ((guint64 *) target)[1] = sym + addend;
    g_array_append_val (self->tls_desc_slots, details->address);
    return TRUE;
  }
  else
    return TRUE;

  if (self->pointer_size == 8)
    *((guint64 *) target) = value;
  else
    *((guint32 *) target) = value;

  return TRUE;
}

static void
resin_elf_mapper_classify_relocation (ResinElfMapper * self,
                                    const ResinElfRelocationDetails * details,
                                    ResinElfRelocationKind * kind)
{
  guint32 type = details->type;

  memset (kind, 0, sizeof (ResinElfRelocationKind));

  switch (self->machine)
  {
    case RESIN_ELF_MACHINE_386:
      kind->is_relative = type == RESIN_ELF_R_386_RELATIVE;
      kind->is_symbol = type == RESIN_ELF_R_386_GLOB_DAT ||
          type == RESIN_ELF_R_386_JMP_SLOT;
      kind->is_absolute = type == RESIN_ELF_R_386_32;
      kind->is_tls_module = type == RESIN_ELF_R_386_TLS_DTPMOD32;
      kind->is_tls_offset = type == RESIN_ELF_R_386_TLS_DTPOFF32;
      break;
    case RESIN_ELF_MACHINE_X86_64:
      kind->is_relative = type == RESIN_ELF_R_X86_64_RELATIVE;
      kind->is_symbol = type == RESIN_ELF_R_X86_64_GLOB_DAT ||
          type == RESIN_ELF_R_X86_64_JUMP_SLOT;
      kind->is_absolute = type == RESIN_ELF_R_X86_64_64;
      kind->is_tls_module = type == RESIN_ELF_R_X86_64_DTPMOD64;
      kind->is_tls_offset = type == RESIN_ELF_R_X86_64_DTPOFF64;
      kind->has_addend = TRUE;
      break;
    case RESIN_ELF_MACHINE_ARM:
      kind->is_relative = type == RESIN_ELF_R_ARM_RELATIVE;
      kind->is_symbol = type == RESIN_ELF_R_ARM_GLOB_DAT ||
          type == RESIN_ELF_R_ARM_JUMP_SLOT;
      kind->is_absolute = type == RESIN_ELF_R_ARM_ABS32;
      kind->is_tls_module = type == RESIN_ELF_R_ARM_TLS_DTPMOD32;
      kind->is_tls_offset = type == RESIN_ELF_R_ARM_TLS_DTPOFF32;
      break;
    case RESIN_ELF_MACHINE_AARCH64:
      kind->is_relative = type == RESIN_ELF_R_AARCH64_RELATIVE;
      kind->is_symbol = type == RESIN_ELF_R_AARCH64_GLOB_DAT ||
          type == RESIN_ELF_R_AARCH64_JUMP_SLOT;
      kind->is_absolute = type == RESIN_ELF_R_AARCH64_ABS64;
      kind->is_tls_module = type == RESIN_ELF_R_AARCH64_TLS_DTPMOD;
      kind->is_tls_offset = type == RESIN_ELF_R_AARCH64_TLS_DTPREL;
      kind->is_tls_desc = type == RESIN_ELF_R_AARCH64_TLSDESC;
      kind->has_addend = TRUE;
      break;
    case RESIN_ELF_MACHINE_MIPS:
      type &= 0xff;
      kind->is_relative =
          type == RESIN_ELF_R_MIPS_REL32 && details->symbol == NULL;
      kind->is_symbol = type == RESIN_ELF_R_MIPS_GLOB_DAT ||
          type == RESIN_ELF_R_MIPS_JUMP_SLOT;
      kind->is_absolute =
          (type == RESIN_ELF_R_MIPS_REL32 && details->symbol != NULL) ||
          type == RESIN_ELF_R_MIPS_32 || type == RESIN_ELF_R_MIPS_64;
      kind->is_tls_module = type == RESIN_ELF_R_MIPS_TLS_DTPMOD32 ||
          type == RESIN_ELF_R_MIPS_TLS_DTPMOD64;
      kind->is_tls_offset = type == RESIN_ELF_R_MIPS_TLS_DTPREL32 ||
          type == RESIN_ELF_R_MIPS_TLS_DTPREL64;
      kind->dtp_offset = RESIN_ELF_MIPS_DTP_OFFSET;
      break;
    default:
      break;
  }
}

static gboolean
resin_apply_relative_relocations (const ResinElfSectionDetails * details,
                                gpointer user_data)
{
  ResinElfMapper * self = user_data;
  gsize file_size;
  gconstpointer file_data;
  const guint8 * entries;
  guint pointer_size = self->pointer_size;
  guint count, i;
  ResinAddress where = 0;
  guint bitmap_width = (pointer_size * 8) - 1;

  if (details->type != RESIN_ELF_SECTION_RELR &&
      details->type != RESIN_ELF_SECTION_ANDROID_RELR)
  {
    return TRUE;
  }

  file_data = resin_elf_module_get_file_data (self->module, &file_size);
  entries = (const guint8 *) file_data + details->offset;
  count = details->size / pointer_size;

  for (i = 0; i != count; i++)
  {
    guint64 entry = (pointer_size == 8)
        ? ((const guint64 *) entries)[i]
        : ((const guint32 *) entries)[i];

    if ((entry & 1) == 0)
    {
      where = entry;
      resin_elf_mapper_apply_relative_relocation (self, where);
      where += pointer_size;
    }
    else
    {
      guint bit;

      for (bit = 0; bit != bitmap_width; bit++)
      {
        if (((entry >> (bit + 1)) & 1) != 0)
        {
          resin_elf_mapper_apply_relative_relocation (self,
              where + (bit * pointer_size));
        }
      }
      where += bitmap_width * pointer_size;
    }
  }

  return TRUE;
}

static void
resin_elf_mapper_apply_relative_relocation (ResinElfMapper * self,
                                          ResinAddress address)
{
  guint8 * target = RESIN_ELF_STAGED (self, address + self->load_bias);

  if (self->pointer_size == 8)
    *((guint64 *) target) += self->load_bias;
  else
    *((guint32 *) target) += self->load_bias;
}

static void
resin_elf_mapper_fill_mips_got (ResinElfMapper * self)
{
  ResinElfMipsGot got = { 0, };
  guint8 * entries;
  guint first_local_entry, i;

  got.mapper = self;
  resin_elf_module_enumerate_dynamic_entries (self->module,
      resin_collect_mips_got_layout, &got);

  got.address += self->load_bias;
  entries = RESIN_ELF_STAGED (self, got.address);

  if (self->pointer_size == 8)
  {
    guint64 * slots = (guint64 *) entries;

    first_local_entry =
        ((slots[1] >> 32) & RESIN_ELF_MIPS_GOT1_RESERVED_MASK) != 0 ? 2 : 1;
    for (i = first_local_entry; i != got.local_count; i++)
      slots[i] += self->load_bias;
  }
  else
  {
    guint32 * slots = (guint32 *) entries;

    first_local_entry =
        (slots[1] & RESIN_ELF_MIPS_GOT1_RESERVED_MASK) != 0 ? 2 : 1;
    for (i = first_local_entry; i != got.local_count; i++)
      slots[i] += self->load_bias;
  }

  got.symbol_index = 1;
  resin_elf_module_enumerate_dynamic_symbols (self->module,
      resin_fill_mips_got_entry, &got);
}

static gboolean
resin_collect_mips_got_layout (const ResinElfDynamicEntryDetails * details,
                             gpointer user_data)
{
  ResinElfMipsGot * got = user_data;

  switch (details->tag)
  {
    case RESIN_ELF_DYNAMIC_PLTGOT:
      got->address = details->val;
      break;
    case RESIN_ELF_DYNAMIC_MIPS_LOCAL_GOTNO:
      got->local_count = details->val;
      break;
    case RESIN_ELF_DYNAMIC_MIPS_GOTSYM:
      got->first_global_symbol = details->val;
      break;
    default:
      break;
  }

  return TRUE;
}

static gboolean
resin_fill_mips_got_entry (const ResinElfSymbolDetails * details,
                         gpointer user_data)
{
  ResinElfMipsGot * got = user_data;
  guint index = got->symbol_index++;
  ResinElfMapper * self = got->mapper;
  ResinAddress slot, address;
  ResinElfIndirectBinding * binding;

  if (index < got->first_global_symbol)
    return TRUE;

  slot = got->address +
      ((got->local_count + index - got->first_global_symbol) *
        self->pointer_size);

  address = resin_elf_mapper_resolve_symbol (self, details, &binding);
  if (binding != NULL)
    resin_elf_mapper_add_indirect_slot (self, binding, slot, 0);
  else
    resin_elf_mapper_write_staged_pointer (self, slot, address);

  return TRUE;
}

static ResinAddress
resin_elf_mapper_resolve_symbol (ResinElfMapper * self,
                               const ResinElfSymbolDetails * symbol,
                               ResinElfIndirectBinding ** binding)
{
  const gchar * tls_get_addr_name;
  const ResinDynamicSymbolDetails * details;

  *binding = NULL;

  if (symbol == NULL)
    return 0;

  if (symbol->shdr_index != RESIN_ELF_SHN_UNDEF)
    return symbol->address;

  tls_get_addr_name = (self->machine == RESIN_ELF_MACHINE_386)
      ? "___tls_get_addr"
      : "__tls_get_addr";
  if (strcmp (symbol->name, tls_get_addr_name) == 0)
    return self->tls_get_addr;

  details = resin_elf_mapper_lookup_dynamic_symbol (self, symbol->name);
  if (details->address == 0 && symbol->bind != RESIN_ELF_BIND_WEAK)
    self->unresolved_symbol = symbol->name;

  if (details->indirect)
    *binding = resin_elf_mapper_get_indirect_binding (self, details->address);

  return details->address;
}

static const ResinDynamicSymbolDetails *
resin_elf_mapper_lookup_dynamic_symbol (ResinElfMapper * self,
                                      const gchar * name)
{
  ResinDynamicSymbolDetails * details;

  details = g_hash_table_lookup (self->symbols, name);
  if (details == NULL)
  {
    details = g_new0 (ResinDynamicSymbolDetails, 1);
    resin_module_resolver_find_dynamic_symbol (self->resolver, name, details);
    g_hash_table_insert (self->symbols, (gpointer) name, details);
  }

  return details;
}

static ResinElfIndirectBinding *
resin_elf_mapper_get_indirect_binding (ResinElfMapper * self,
                                     ResinAddress resolver)
{
  ResinElfIndirectBinding * binding;

  binding = g_hash_table_lookup (self->indirect_binding_by_resolver,
      &resolver);
  if (binding == NULL)
  {
    binding = g_slice_new (ResinElfIndirectBinding);
    binding->resolver = resolver;
    binding->slots = g_array_new (FALSE, FALSE, sizeof (ResinElfIndirectSlot));

    g_ptr_array_add (self->indirect_bindings, binding);
    g_hash_table_insert (self->indirect_binding_by_resolver,
        &binding->resolver, binding);
  }

  return binding;
}

static void
resin_elf_mapper_add_indirect_slot (ResinElfMapper * self,
                                  ResinElfIndirectBinding * binding,
                                  ResinAddress address,
                                  ResinAddress addend)
{
  ResinElfIndirectSlot slot;

  slot.address = address;
  slot.addend = addend;
  g_array_append_val (binding->slots, slot);
}

static void
resin_elf_indirect_binding_free (ResinElfIndirectBinding * binding)
{
  g_array_unref (binding->slots);

  g_slice_free (ResinElfIndirectBinding, binding);
}

static void
resin_elf_mapper_write_staged_pointer (ResinElfMapper * self,
                                     ResinAddress address,
                                     ResinAddress value)
{
  guint8 * slot = RESIN_ELF_STAGED (self, address);

  if (self->pointer_size == 8)
    *((guint64 *) slot) = value;
  else
    *((guint32 *) slot) = value;
}

static gboolean
resin_collect_init_fini (const ResinElfDynamicEntryDetails * details,
                       gpointer user_data)
{
  ResinElfInitFini * ctx = user_data;

  switch (details->tag)
  {
    case RESIN_ELF_DYNAMIC_INIT:
      ctx->init_function = details->val;
      break;
    case RESIN_ELF_DYNAMIC_INIT_ARRAY:
      ctx->init_array = details->val;
      break;
    case RESIN_ELF_DYNAMIC_INIT_ARRAYSZ:
      ctx->init_array_size = details->val;
      break;
    case RESIN_ELF_DYNAMIC_FINI:
      ctx->fini_function = details->val;
      break;
    case RESIN_ELF_DYNAMIC_FINI_ARRAY:
      ctx->fini_array = details->val;
      break;
    case RESIN_ELF_DYNAMIC_FINI_ARRAYSZ:
      ctx->fini_array_size = details->val;
      break;
    default:
      break;
  }

  return TRUE;
}

static void
resin_elf_mapper_read_function_vector (ResinElfMapper * self,
                                     GArray * functions,
                                     ResinAddress array,
                                     gsize size,
                                     gboolean reversed)
{
  guint i;
  guint count = size / self->pointer_size;
  ResinAddress all_ones = (self->pointer_size == 8) ? G_MAXUINT64 : G_MAXUINT32;

  for (i = 0; i != count; i++)
  {
    guint index = reversed ? (count - 1 - i) : i;
    ResinAddress slot = array + (index * self->pointer_size);
    ResinAddress function = (self->pointer_size == 8)
        ? *((const guint64 *) RESIN_ELF_STAGED (self, slot))
        : *((const guint32 *) RESIN_ELF_STAGED (self, slot));

    if (function == 0 || function == all_ones)
      continue;

    g_array_append_val (functions, function);
  }
}

static void
resin_elf_mapper_alloc_and_emit_runtime (ResinElfMapper * self)
{
  gsize code_size;

  self->runtime = g_malloc0 (self->runtime_file_size);

  resin_emit_runtime (self, self->runtime, self->runtime_address, &code_size);

  g_assert (code_size <= self->runtime_file_size);
}

#if defined (HAVE_I386)

static void
resin_emit_runtime (ResinElfMapper * self,
                  gpointer output_buffer,
                  ResinAddress pc,
                  gsize * size)
{
  ResinX86Writer cw;
  gboolean has_tls = resin_elf_mapper_has_tls (self);
  const ResinElfTlsApi * api = &self->tls_api;
  guint i;

  resin_x86_writer_init (&cw, output_buffer);
  cw.pc = pc;
  resin_x86_writer_set_target_cpu (&cw, self->cpu_type);
  resin_x86_writer_set_target_abi (&cw, RESIN_ABI_UNIX);

  if (has_tls)
    resin_emit_tls_get_addr (self, &cw);

  self->constructor_offset = resin_x86_writer_offset (&cw);
  resin_x86_writer_put_push_reg (&cw, RESIN_X86_XBP);
  resin_emit_indirect_bindings (self, &cw);
  if (has_tls)
  {
    resin_x86_writer_put_call_address_with_aligned_arguments (&cw,
        RESIN_CALL_CAPI, api->key_create, 2,
        RESIN_ARG_ADDRESS, self->tls_key,
        RESIN_ARG_ADDRESS, api->free);
  }
  for (i = 0; i != self->init_functions->len; i++)
  {
    ResinAddress f = g_array_index (self->init_functions, ResinAddress, i);

    resin_x86_writer_put_call_address_with_aligned_arguments (&cw,
        RESIN_CALL_CAPI, f, 3,
        RESIN_ARG_ADDRESS, (ResinAddress) 0,
        RESIN_ARG_ADDRESS, (ResinAddress) 0,
        RESIN_ARG_ADDRESS, (ResinAddress) 0);
  }
  resin_x86_writer_put_pop_reg (&cw, RESIN_X86_XBP);
  resin_x86_writer_put_ret (&cw);

  self->destructor_offset = resin_x86_writer_offset (&cw);
  resin_x86_writer_put_push_reg (&cw, RESIN_X86_XBP);
  for (i = 0; i != self->fini_functions->len; i++)
  {
    ResinAddress f = g_array_index (self->fini_functions, ResinAddress, i);

    resin_x86_writer_put_call_address_with_aligned_arguments (&cw,
        RESIN_CALL_CAPI, f, 0);
  }
  if (has_tls)
  {
    resin_emit_tls_key_load (self, &cw);
    resin_x86_writer_put_call_address_with_aligned_arguments (&cw,
        RESIN_CALL_CAPI, api->getspecific, 1,
        RESIN_ARG_REGISTER, RESIN_X86_EAX);
    resin_x86_writer_put_call_address_with_aligned_arguments (&cw,
        RESIN_CALL_CAPI, api->free, 1,
        RESIN_ARG_REGISTER, RESIN_X86_XAX);
    resin_emit_tls_key_load (self, &cw);
    resin_x86_writer_put_call_address_with_aligned_arguments (&cw,
        RESIN_CALL_CAPI, api->key_delete, 1,
        RESIN_ARG_REGISTER, RESIN_X86_EAX);
  }
  resin_x86_writer_put_pop_reg (&cw, RESIN_X86_XBP);
  resin_x86_writer_put_ret (&cw);

  resin_x86_writer_flush (&cw);
  *size = resin_x86_writer_offset (&cw);
  resin_x86_writer_clear (&cw);
}

static void
resin_emit_indirect_bindings (ResinElfMapper * self,
                            ResinX86Writer * cw)
{
  guint i, j;

  for (i = 0; i != self->indirect_bindings->len; i++)
  {
    ResinElfIndirectBinding * binding =
        g_ptr_array_index (self->indirect_bindings, i);

    resin_x86_writer_put_call_address_with_aligned_arguments (cw,
        RESIN_CALL_CAPI, binding->resolver, 0);

    for (j = 0; j != binding->slots->len; j++)
    {
      ResinElfIndirectSlot * slot =
          &g_array_index (binding->slots, ResinElfIndirectSlot, j);

      resin_x86_writer_put_mov_reg_address (cw, RESIN_X86_XCX, slot->address);
      resin_x86_writer_put_lea_reg_reg_offset (cw, RESIN_X86_XDX, RESIN_X86_XAX,
          slot->addend);
      resin_x86_writer_put_mov_reg_offset_ptr_reg (cw, RESIN_X86_XCX, 0,
          RESIN_X86_XDX);
    }
  }
}

static void
resin_emit_tls_get_addr (ResinElfMapper * self,
                       ResinX86Writer * cw)
{
  ResinX86Reg index_reg = RESIN_X86_XBX;
  gboolean is_ia32 = self->cpu_type == RESIN_CPU_IA32;
  ResinX86Reg block_reg = is_ia32 ? RESIN_X86_XSI : RESIN_X86_R12;
  const ResinElfTlsApi * api = &self->tls_api;
  gconstpointer have_block = cw->code + 1;

  resin_x86_writer_put_push_reg (cw, RESIN_X86_XBP);
  resin_x86_writer_put_push_reg (cw, index_reg);
  resin_x86_writer_put_push_reg (cw, block_reg);
  resin_x86_writer_put_mov_reg_reg (cw, index_reg,
      is_ia32 ? RESIN_X86_XAX : RESIN_X86_XDI);

  resin_emit_tls_key_load (self, cw);
  resin_x86_writer_put_call_address_with_aligned_arguments (cw,
      RESIN_CALL_CAPI, api->getspecific, 1,
      RESIN_ARG_REGISTER, RESIN_X86_EAX);
  resin_x86_writer_put_test_reg_reg (cw, RESIN_X86_XAX, RESIN_X86_XAX);
  resin_x86_writer_put_jcc_near_label (cw, X86_INS_JNE, have_block, RESIN_NO_HINT);

  resin_x86_writer_put_call_address_with_aligned_arguments (cw,
      RESIN_CALL_CAPI, api->calloc, 2,
      RESIN_ARG_ADDRESS, (ResinAddress) 1,
      RESIN_ARG_ADDRESS, (ResinAddress) self->tls.memory_size);
  resin_x86_writer_put_mov_reg_reg (cw, block_reg, RESIN_X86_XAX);
  resin_x86_writer_put_mov_reg_near_ptr (cw, RESIN_X86_XAX, self->tls_memcpy);
  resin_x86_writer_put_call_reg_with_aligned_arguments (cw,
      RESIN_CALL_CAPI, RESIN_X86_XAX, 3,
      RESIN_ARG_REGISTER, block_reg,
      RESIN_ARG_ADDRESS, self->tls_template,
      RESIN_ARG_ADDRESS, (ResinAddress) self->tls.image_size);
  resin_emit_tls_key_load (self, cw);
  resin_x86_writer_put_call_address_with_aligned_arguments (cw,
      RESIN_CALL_CAPI, api->setspecific, 2,
      RESIN_ARG_REGISTER, RESIN_X86_EAX,
      RESIN_ARG_REGISTER, block_reg);
  resin_x86_writer_put_mov_reg_reg (cw, RESIN_X86_XAX, block_reg);

  resin_x86_writer_put_label (cw, have_block);
  resin_x86_writer_put_mov_reg_reg_offset_ptr (cw, RESIN_X86_XCX, index_reg,
      self->pointer_size);
  resin_x86_writer_put_add_reg_reg (cw, RESIN_X86_XAX, RESIN_X86_XCX);

  resin_x86_writer_put_pop_reg (cw, block_reg);
  resin_x86_writer_put_pop_reg (cw, index_reg);
  resin_x86_writer_put_pop_reg (cw, RESIN_X86_XBP);
  resin_x86_writer_put_ret (cw);
}

static void
resin_emit_tls_key_load (ResinElfMapper * self,
                       ResinX86Writer * cw)
{
  resin_x86_writer_put_mov_reg_near_ptr (cw, RESIN_X86_EAX, self->tls_key);
}

#elif defined (HAVE_ARM)

static void
resin_emit_runtime (ResinElfMapper * self,
                  gpointer output_buffer,
                  ResinAddress pc,
                  gsize * size)
{
  ResinArmWriter cw;
  gboolean has_tls = resin_elf_mapper_has_tls (self);
  const ResinElfTlsApi * api = &self->tls_api;
  guint i;

  resin_arm_writer_init (&cw, output_buffer);
  cw.pc = pc;

  if (has_tls)
    resin_emit_tls_get_addr (self, &cw);

  self->constructor_offset = resin_arm_writer_offset (&cw);
  resin_arm_writer_put_push_regs (&cw, 2, ARM_REG_R11, ARM_REG_LR);
  resin_emit_indirect_bindings (self, &cw);
  if (has_tls)
  {
    resin_arm_writer_put_call_address_with_arguments (&cw, api->key_create, 2,
        RESIN_ARG_ADDRESS, self->tls_key,
        RESIN_ARG_ADDRESS, api->free);
  }
  for (i = 0; i != self->init_functions->len; i++)
  {
    ResinAddress f = g_array_index (self->init_functions, ResinAddress, i);

    resin_arm_writer_put_call_address_with_arguments (&cw, f, 3,
        RESIN_ARG_ADDRESS, (ResinAddress) 0,
        RESIN_ARG_ADDRESS, (ResinAddress) 0,
        RESIN_ARG_ADDRESS, (ResinAddress) 0);
  }
  resin_arm_writer_put_pop_regs (&cw, 2, ARM_REG_R11, ARM_REG_LR);
  resin_arm_writer_put_ret (&cw);

  self->destructor_offset = resin_arm_writer_offset (&cw);
  resin_arm_writer_put_push_regs (&cw, 2, ARM_REG_R11, ARM_REG_LR);
  for (i = 0; i != self->fini_functions->len; i++)
  {
    ResinAddress f = g_array_index (self->fini_functions, ResinAddress, i);

    resin_arm_writer_put_call_address_with_arguments (&cw, f, 0);
  }
  if (has_tls)
  {
    resin_emit_tls_key_load (self, &cw);
    resin_arm_writer_put_call_address_with_arguments (&cw, api->getspecific, 1,
        RESIN_ARG_REGISTER, ARM_REG_R3);
    resin_arm_writer_put_call_address_with_arguments (&cw, api->free, 1,
        RESIN_ARG_REGISTER, ARM_REG_R0);
    resin_emit_tls_key_load (self, &cw);
    resin_arm_writer_put_call_address_with_arguments (&cw, api->key_delete, 1,
        RESIN_ARG_REGISTER, ARM_REG_R3);
  }
  resin_arm_writer_put_pop_regs (&cw, 2, ARM_REG_R11, ARM_REG_LR);
  resin_arm_writer_put_ret (&cw);

  resin_arm_writer_flush (&cw);
  *size = resin_arm_writer_offset (&cw);
  resin_arm_writer_clear (&cw);
}

static void
resin_emit_indirect_bindings (ResinElfMapper * self,
                            ResinArmWriter * cw)
{
  guint i, j;

  for (i = 0; i != self->indirect_bindings->len; i++)
  {
    ResinElfIndirectBinding * binding =
        g_ptr_array_index (self->indirect_bindings, i);

    resin_arm_writer_put_call_address_with_arguments (cw, binding->resolver, 1,
        RESIN_ARG_ADDRESS, (ResinAddress) self->hwcap);

    for (j = 0; j != binding->slots->len; j++)
    {
      ResinElfIndirectSlot * slot =
          &g_array_index (binding->slots, ResinElfIndirectSlot, j);

      resin_arm_writer_put_ldr_reg_address (cw, ARM_REG_R1, slot->address);
      resin_arm_writer_put_ldr_reg_address (cw, ARM_REG_R2, slot->addend);
      resin_arm_writer_put_add_reg_reg_reg (cw, ARM_REG_R2, ARM_REG_R0,
          ARM_REG_R2);
      resin_arm_writer_put_str_reg_reg_offset (cw, ARM_REG_R2, ARM_REG_R1, 0);
    }
  }
}

static void
resin_emit_tls_get_addr (ResinElfMapper * self,
                       ResinArmWriter * cw)
{
  const arm_reg index_reg = ARM_REG_R4;
  const arm_reg block_reg = ARM_REG_R5;
  const ResinElfTlsApi * api = &self->tls_api;
  gconstpointer have_block = cw->code + 1;

  resin_arm_writer_put_push_regs (cw, 4, index_reg, block_reg, ARM_REG_R11,
      ARM_REG_LR);
  resin_arm_writer_put_mov_reg_reg (cw, index_reg, ARM_REG_R0);

  resin_emit_tls_key_load (self, cw);
  resin_arm_writer_put_call_address_with_arguments (cw, api->getspecific, 1,
      RESIN_ARG_REGISTER, ARM_REG_R3);
  resin_arm_writer_put_cmp_reg_imm (cw, ARM_REG_R0, 0);
  resin_arm_writer_put_b_cond_label (cw, ARM_CC_NE, have_block);

  resin_arm_writer_put_call_address_with_arguments (cw, api->calloc, 2,
      RESIN_ARG_ADDRESS, (ResinAddress) 1,
      RESIN_ARG_ADDRESS, (ResinAddress) self->tls.memory_size);
  resin_arm_writer_put_mov_reg_reg (cw, block_reg, ARM_REG_R0);
  resin_arm_writer_put_ldr_reg_address (cw, ARM_REG_R12, self->tls_memcpy);
  resin_arm_writer_put_ldr_reg_reg (cw, ARM_REG_R12, ARM_REG_R12);
  resin_arm_writer_put_call_reg_with_arguments (cw, ARM_REG_R12, 3,
      RESIN_ARG_REGISTER, block_reg,
      RESIN_ARG_ADDRESS, self->tls_template,
      RESIN_ARG_ADDRESS, (ResinAddress) self->tls.image_size);
  resin_emit_tls_key_load (self, cw);
  resin_arm_writer_put_call_address_with_arguments (cw, api->setspecific, 2,
      RESIN_ARG_REGISTER, ARM_REG_R3,
      RESIN_ARG_REGISTER, block_reg);
  resin_arm_writer_put_mov_reg_reg (cw, ARM_REG_R0, block_reg);

  resin_arm_writer_put_label (cw, have_block);
  resin_arm_writer_put_ldr_reg_reg_offset (cw, ARM_REG_R1, index_reg,
      self->pointer_size);
  resin_arm_writer_put_add_reg_reg_reg (cw, ARM_REG_R0, ARM_REG_R0, ARM_REG_R1);

  resin_arm_writer_put_pop_regs (cw, 4, index_reg, block_reg, ARM_REG_R11,
      ARM_REG_LR);
  resin_arm_writer_put_ret (cw);
}

static void
resin_emit_tls_key_load (ResinElfMapper * self,
                       ResinArmWriter * cw)
{
  resin_arm_writer_put_ldr_reg_address (cw, ARM_REG_R3, self->tls_key);
  resin_arm_writer_put_ldr_reg_reg_offset (cw, ARM_REG_R3, ARM_REG_R3, 0);
}

#elif defined (HAVE_ARM64)

static void
resin_emit_runtime (ResinElfMapper * self,
                  gpointer output_buffer,
                  ResinAddress pc,
                  gsize * size)
{
  ResinArm64Writer cw;
  gboolean has_tls = resin_elf_mapper_has_tls (self);
  const ResinElfTlsApi * api = &self->tls_api;
  guint i;

  resin_arm64_writer_init (&cw, output_buffer);
  cw.pc = pc;

  if (has_tls)
    resin_emit_tls_get_addr (self, &cw);
  if (self->tls_desc_slots->len != 0)
    resin_emit_tls_desc_resolver (self, &cw);

  self->constructor_offset = resin_arm64_writer_offset (&cw);
  resin_arm64_writer_put_push_reg_reg (&cw, ARM64_REG_FP, ARM64_REG_LR);
  resin_emit_indirect_bindings (self, &cw);
  if (has_tls)
  {
    resin_arm64_writer_put_call_address_with_arguments (&cw, api->key_create, 2,
        RESIN_ARG_ADDRESS, self->tls_key,
        RESIN_ARG_ADDRESS, api->free);
  }
  for (i = 0; i != self->init_functions->len; i++)
  {
    ResinAddress f = g_array_index (self->init_functions, ResinAddress, i);

    resin_arm64_writer_put_call_address_with_arguments (&cw, f, 3,
        RESIN_ARG_ADDRESS, (ResinAddress) 0,
        RESIN_ARG_ADDRESS, (ResinAddress) 0,
        RESIN_ARG_ADDRESS, (ResinAddress) 0);
  }
  resin_arm64_writer_put_pop_reg_reg (&cw, ARM64_REG_FP, ARM64_REG_LR);
  resin_arm64_writer_put_ret (&cw);

  self->destructor_offset = resin_arm64_writer_offset (&cw);
  resin_arm64_writer_put_push_reg_reg (&cw, ARM64_REG_FP, ARM64_REG_LR);
  for (i = 0; i != self->fini_functions->len; i++)
  {
    ResinAddress f = g_array_index (self->fini_functions, ResinAddress, i);

    resin_arm64_writer_put_call_address_with_arguments (&cw, f, 0);
  }
  if (has_tls)
  {
    resin_emit_tls_key_load (self, &cw);
    resin_arm64_writer_put_call_address_with_arguments (&cw, api->getspecific, 1,
        RESIN_ARG_REGISTER, ARM64_REG_W3);
    resin_arm64_writer_put_call_address_with_arguments (&cw, api->free, 1,
        RESIN_ARG_REGISTER, ARM64_REG_X0);
    resin_emit_tls_key_load (self, &cw);
    resin_arm64_writer_put_call_address_with_arguments (&cw, api->key_delete, 1,
        RESIN_ARG_REGISTER, ARM64_REG_W3);
  }
  resin_arm64_writer_put_pop_reg_reg (&cw, ARM64_REG_FP, ARM64_REG_LR);
  resin_arm64_writer_put_ret (&cw);

  resin_arm64_writer_flush (&cw);
  *size = resin_arm64_writer_offset (&cw);
  resin_arm64_writer_clear (&cw);
}

static void
resin_emit_indirect_bindings (ResinElfMapper * self,
                            ResinArm64Writer * cw)
{
  guint i, j;

  if (self->indirect_bindings->len == 0)
    return;

  resin_arm64_writer_put_sub_reg_reg_imm (cw, ARM64_REG_SP, ARM64_REG_SP, 32);
  resin_arm64_writer_put_ldr_reg_u64 (cw, ARM64_REG_X0, 24);
  resin_arm64_writer_put_str_reg_reg_offset (cw, ARM64_REG_X0, ARM64_REG_SP, 0);
  resin_arm64_writer_put_ldr_reg_u64 (cw, ARM64_REG_X0, self->hwcap);
  resin_arm64_writer_put_str_reg_reg_offset (cw, ARM64_REG_X0, ARM64_REG_SP, 8);
  resin_arm64_writer_put_ldr_reg_u64 (cw, ARM64_REG_X0, self->hwcap2);
  resin_arm64_writer_put_str_reg_reg_offset (cw, ARM64_REG_X0, ARM64_REG_SP,
      16);

  for (i = 0; i != self->indirect_bindings->len; i++)
  {
    ResinElfIndirectBinding * binding =
        g_ptr_array_index (self->indirect_bindings, i);

    resin_arm64_writer_put_add_reg_reg_imm (cw, ARM64_REG_X1, ARM64_REG_SP, 0);
    resin_arm64_writer_put_call_address_with_arguments (cw, binding->resolver,
        2,
        RESIN_ARG_ADDRESS, self->hwcap | RESIN_ELF_IFUNC_ARG_HWCAP,
        RESIN_ARG_REGISTER, ARM64_REG_X1);

    for (j = 0; j != binding->slots->len; j++)
    {
      ResinElfIndirectSlot * slot =
          &g_array_index (binding->slots, ResinElfIndirectSlot, j);

      resin_arm64_writer_put_ldr_reg_address (cw, ARM64_REG_X1, slot->address);
      resin_arm64_writer_put_ldr_reg_u64 (cw, ARM64_REG_X2, slot->addend);
      resin_arm64_writer_put_add_reg_reg_reg (cw, ARM64_REG_X2, ARM64_REG_X0,
          ARM64_REG_X2);
      resin_arm64_writer_put_str_reg_reg_offset (cw, ARM64_REG_X2, ARM64_REG_X1,
          0);
    }
  }

  resin_arm64_writer_put_add_reg_reg_imm (cw, ARM64_REG_SP, ARM64_REG_SP, 32);
}

static void
resin_emit_tls_get_addr (ResinElfMapper * self,
                       ResinArm64Writer * cw)
{
  const arm64_reg index_reg = ARM64_REG_X19;
  const arm64_reg block_reg = ARM64_REG_X20;
  const ResinElfTlsApi * api = &self->tls_api;
  gconstpointer have_block = cw->code + 1;

  resin_arm64_writer_put_push_reg_reg (cw, ARM64_REG_FP, ARM64_REG_LR);
  resin_arm64_writer_put_push_reg_reg (cw, index_reg, block_reg);
  resin_arm64_writer_put_mov_reg_reg (cw, index_reg, ARM64_REG_X0);

  resin_emit_tls_key_load (self, cw);
  resin_arm64_writer_put_call_address_with_arguments (cw, api->getspecific, 1,
      RESIN_ARG_REGISTER, ARM64_REG_W3);
  resin_arm64_writer_put_cbnz_reg_label (cw, ARM64_REG_X0, have_block);

  resin_arm64_writer_put_call_address_with_arguments (cw, api->calloc, 2,
      RESIN_ARG_ADDRESS, (ResinAddress) 1,
      RESIN_ARG_ADDRESS, (ResinAddress) self->tls.memory_size);
  resin_arm64_writer_put_mov_reg_reg (cw, block_reg, ARM64_REG_X0);
  resin_arm64_writer_put_ldr_reg_address (cw, ARM64_REG_X16, self->tls_memcpy);
  resin_arm64_writer_put_ldr_reg_reg_offset (cw, ARM64_REG_X16, ARM64_REG_X16,
      0);
  resin_arm64_writer_put_call_reg_with_arguments (cw, ARM64_REG_X16, 3,
      RESIN_ARG_REGISTER, block_reg,
      RESIN_ARG_ADDRESS, self->tls_template,
      RESIN_ARG_ADDRESS, (ResinAddress) self->tls.image_size);
  resin_emit_tls_key_load (self, cw);
  resin_arm64_writer_put_call_address_with_arguments (cw, api->setspecific, 2,
      RESIN_ARG_REGISTER, ARM64_REG_W3,
      RESIN_ARG_REGISTER, block_reg);
  resin_arm64_writer_put_mov_reg_reg (cw, ARM64_REG_X0, block_reg);

  resin_arm64_writer_put_label (cw, have_block);
  resin_arm64_writer_put_ldr_reg_reg_offset (cw, ARM64_REG_X1, index_reg,
      self->pointer_size);
  resin_arm64_writer_put_add_reg_reg_reg (cw, ARM64_REG_X0, ARM64_REG_X0,
      ARM64_REG_X1);

  resin_arm64_writer_put_pop_reg_reg (cw, index_reg, block_reg);
  resin_arm64_writer_put_pop_reg_reg (cw, ARM64_REG_FP, ARM64_REG_LR);
  resin_arm64_writer_put_ret (cw);
}

static void
resin_emit_tls_desc_resolver (ResinElfMapper * self,
                            ResinArm64Writer * cw)
{
  guint i;
  const guint n_pairs = 9;

  self->tls_desc_resolver = cw->pc;

  resin_arm64_writer_put_push_reg_reg (cw, ARM64_REG_FP, ARM64_REG_LR);
  for (i = 0; i != n_pairs; i++)
  {
    resin_arm64_writer_put_push_reg_reg (cw, ARM64_REG_X1 + (2 * i),
        ARM64_REG_X2 + (2 * i));
  }
  resin_arm64_writer_put_push_all_q_registers (cw);

  resin_arm64_writer_put_bl_imm (cw, self->tls_get_addr);
  resin_arm64_writer_put_mrs (cw, ARM64_REG_X1, RESIN_ARM64_SYSREG_TPIDR_EL0);
  resin_arm64_writer_put_sub_reg_reg_reg (cw, ARM64_REG_X0, ARM64_REG_X0,
      ARM64_REG_X1);

  resin_arm64_writer_put_pop_all_q_registers (cw);
  for (i = n_pairs; i != 0; i--)
  {
    resin_arm64_writer_put_pop_reg_reg (cw, ARM64_REG_X1 + (2 * (i - 1)),
        ARM64_REG_X2 + (2 * (i - 1)));
  }
  resin_arm64_writer_put_pop_reg_reg (cw, ARM64_REG_FP, ARM64_REG_LR);
  resin_arm64_writer_put_ret (cw);
}

static void
resin_emit_tls_key_load (ResinElfMapper * self,
                       ResinArm64Writer * cw)
{
  resin_arm64_writer_put_ldr_reg_address (cw, ARM64_REG_X3, self->tls_key);
  resin_arm64_writer_put_ldr_reg_reg_offset (cw, ARM64_REG_W3, ARM64_REG_X3, 0);
}

#elif defined (HAVE_MIPS)

static void
resin_emit_runtime (ResinElfMapper * self,
                  gpointer output_buffer,
                  ResinAddress pc,
                  gsize * size)
{
  ResinMipsWriter cw;
  gboolean has_tls = resin_elf_mapper_has_tls (self);
  const gsize frame_size = RESIN_ELF_MIPS_FRAME_SIZE (1);
  const gsize ra_slot = RESIN_ELF_MIPS_FRAME_SLOT (0);
  const ResinElfTlsApi * api = &self->tls_api;
  guint i;

  resin_mips_writer_init (&cw, output_buffer);
  cw.pc = pc;

  if (has_tls)
    resin_emit_tls_get_addr (self, &cw);

  self->constructor_offset = resin_mips_writer_offset (&cw);
  resin_mips_writer_put_addi_reg_imm (&cw, MIPS_REG_SP, -frame_size);
  resin_mips_writer_put_sw_reg_reg_offset (&cw, MIPS_REG_RA, MIPS_REG_SP,
      ra_slot);
  resin_emit_indirect_bindings (self, &cw);
  if (has_tls)
  {
    resin_mips_writer_put_call_address_with_arguments (&cw, api->key_create, 2,
        RESIN_ARG_ADDRESS, self->tls_key,
        RESIN_ARG_ADDRESS, api->free);
  }
  for (i = 0; i != self->init_functions->len; i++)
  {
    ResinAddress f = g_array_index (self->init_functions, ResinAddress, i);

    resin_mips_writer_put_call_address_with_arguments (&cw, f, 3,
        RESIN_ARG_ADDRESS, (ResinAddress) 0,
        RESIN_ARG_ADDRESS, (ResinAddress) 0,
        RESIN_ARG_ADDRESS, (ResinAddress) 0);
  }
  resin_mips_writer_put_lw_reg_reg_offset (&cw, MIPS_REG_RA, MIPS_REG_SP,
      ra_slot);
  resin_mips_writer_put_addi_reg_imm (&cw, MIPS_REG_SP, frame_size);
  resin_mips_writer_put_ret (&cw);

  self->destructor_offset = resin_mips_writer_offset (&cw);
  resin_mips_writer_put_addi_reg_imm (&cw, MIPS_REG_SP, -frame_size);
  resin_mips_writer_put_sw_reg_reg_offset (&cw, MIPS_REG_RA, MIPS_REG_SP,
      ra_slot);
  for (i = 0; i != self->fini_functions->len; i++)
  {
    ResinAddress f = g_array_index (self->fini_functions, ResinAddress, i);

    resin_mips_writer_put_call_address_with_arguments (&cw, f, 0);
  }
  if (has_tls)
  {
    resin_emit_tls_key_load (self, &cw);
    resin_mips_writer_put_call_address_with_arguments (&cw, api->getspecific, 1,
        RESIN_ARG_REGISTER, MIPS_REG_T0);
    resin_mips_writer_put_call_address_with_arguments (&cw, api->free, 1,
        RESIN_ARG_REGISTER, MIPS_REG_V0);
    resin_emit_tls_key_load (self, &cw);
    resin_mips_writer_put_call_address_with_arguments (&cw, api->key_delete, 1,
        RESIN_ARG_REGISTER, MIPS_REG_T0);
  }
  resin_mips_writer_put_lw_reg_reg_offset (&cw, MIPS_REG_RA, MIPS_REG_SP,
      ra_slot);
  resin_mips_writer_put_addi_reg_imm (&cw, MIPS_REG_SP, frame_size);
  resin_mips_writer_put_ret (&cw);

  resin_mips_writer_flush (&cw);
  *size = resin_mips_writer_offset (&cw);
  resin_mips_writer_clear (&cw);
}

static void
resin_emit_indirect_bindings (ResinElfMapper * self,
                            ResinMipsWriter * cw)
{
  guint i, j;

  for (i = 0; i != self->indirect_bindings->len; i++)
  {
    ResinElfIndirectBinding * binding =
        g_ptr_array_index (self->indirect_bindings, i);

    resin_mips_writer_put_call_address_with_arguments (cw, binding->resolver, 0);

    for (j = 0; j != binding->slots->len; j++)
    {
      ResinElfIndirectSlot * slot =
          &g_array_index (binding->slots, ResinElfIndirectSlot, j);

      resin_mips_writer_put_la_reg_address (cw, MIPS_REG_T1, slot->address);
      resin_mips_writer_put_la_reg_address (cw, MIPS_REG_T2, slot->addend);
      resin_mips_writer_put_addu_reg_reg_reg (cw, MIPS_REG_T2, MIPS_REG_V0,
          MIPS_REG_T2);
      resin_mips_writer_put_sw_reg_reg_offset (cw, MIPS_REG_T2, MIPS_REG_T1, 0);
    }
  }
}

static void
resin_emit_tls_get_addr (ResinElfMapper * self,
                       ResinMipsWriter * cw)
{
  const gsize frame_size = RESIN_ELF_MIPS_FRAME_SIZE (3);
  const mips_reg index_reg = MIPS_REG_S0;
  const gsize index_slot = RESIN_ELF_MIPS_FRAME_SLOT (0);
  const mips_reg block_reg = MIPS_REG_S1;
  const gsize block_slot = RESIN_ELF_MIPS_FRAME_SLOT (1);
  const gsize ra_slot = RESIN_ELF_MIPS_FRAME_SLOT (2);
  const ResinElfTlsApi * api = &self->tls_api;
  gconstpointer need_block = cw->code + 1;
  gconstpointer have_block = cw->code + 2;

  resin_mips_writer_put_addi_reg_imm (cw, MIPS_REG_SP, -frame_size);
  resin_mips_writer_put_sw_reg_reg_offset (cw, index_reg, MIPS_REG_SP,
      index_slot);
  resin_mips_writer_put_sw_reg_reg_offset (cw, block_reg, MIPS_REG_SP,
      block_slot);
  resin_mips_writer_put_sw_reg_reg_offset (cw, MIPS_REG_RA, MIPS_REG_SP,
      ra_slot);
  resin_mips_writer_put_move_reg_reg (cw, index_reg, MIPS_REG_A0);

  resin_emit_tls_key_load (self, cw);
  resin_mips_writer_put_call_address_with_arguments (cw, api->getspecific, 1,
      RESIN_ARG_REGISTER, MIPS_REG_T0);
  resin_mips_writer_put_beq_reg_reg_label (cw, MIPS_REG_V0, MIPS_REG_ZERO,
      need_block);
  resin_mips_writer_put_beq_reg_reg_label (cw, MIPS_REG_ZERO, MIPS_REG_ZERO,
      have_block);

  resin_mips_writer_put_label (cw, need_block);
  resin_mips_writer_put_call_address_with_arguments (cw, api->calloc, 2,
      RESIN_ARG_ADDRESS, (ResinAddress) 1,
      RESIN_ARG_ADDRESS, (ResinAddress) self->tls.memory_size);
  resin_mips_writer_put_move_reg_reg (cw, block_reg, MIPS_REG_V0);
  resin_mips_writer_put_la_reg_address (cw, MIPS_REG_T9, self->tls_memcpy);
  resin_mips_writer_put_lw_reg_reg_offset (cw, MIPS_REG_T9, MIPS_REG_T9, 0);
  resin_mips_writer_put_call_reg_with_arguments (cw, MIPS_REG_T9, 3,
      RESIN_ARG_REGISTER, block_reg,
      RESIN_ARG_ADDRESS, self->tls_template,
      RESIN_ARG_ADDRESS, (ResinAddress) self->tls.image_size);
  resin_emit_tls_key_load (self, cw);
  resin_mips_writer_put_call_address_with_arguments (cw, api->setspecific, 2,
      RESIN_ARG_REGISTER, MIPS_REG_T0,
      RESIN_ARG_REGISTER, block_reg);
  resin_mips_writer_put_move_reg_reg (cw, MIPS_REG_V0, block_reg);

  resin_mips_writer_put_label (cw, have_block);
  resin_mips_writer_put_lw_reg_reg_offset (cw, MIPS_REG_T1, index_reg,
      self->pointer_size);
  resin_mips_writer_put_addu_reg_reg_reg (cw, MIPS_REG_V0, MIPS_REG_V0,
      MIPS_REG_T1);
  resin_mips_writer_put_ori_reg_reg_imm (cw, MIPS_REG_T2, MIPS_REG_ZERO,
      RESIN_ELF_MIPS_DTP_OFFSET);
  resin_mips_writer_put_addu_reg_reg_reg (cw, MIPS_REG_V0, MIPS_REG_V0,
      MIPS_REG_T2);

  resin_mips_writer_put_lw_reg_reg_offset (cw, index_reg, MIPS_REG_SP,
      index_slot);
  resin_mips_writer_put_lw_reg_reg_offset (cw, block_reg, MIPS_REG_SP,
      block_slot);
  resin_mips_writer_put_lw_reg_reg_offset (cw, MIPS_REG_RA, MIPS_REG_SP,
      ra_slot);
  resin_mips_writer_put_addi_reg_imm (cw, MIPS_REG_SP, frame_size);
  resin_mips_writer_put_ret (cw);
}

static void
resin_emit_tls_key_load (ResinElfMapper * self,
                       ResinMipsWriter * cw)
{
  resin_mips_writer_put_la_reg_address (cw, MIPS_REG_T0, self->tls_key);
  resin_mips_writer_put_lw32_reg_reg_offset (cw, MIPS_REG_T0, MIPS_REG_T0, 0);
}

#else

static void
resin_emit_runtime (ResinElfMapper * self,
                  gpointer output_buffer,
                  ResinAddress pc,
                  gsize * size)
{
  g_assert_not_reached ();
}

#endif

static void
resin_elf_mapper_bind_tls_descriptors (ResinElfMapper * self)
{
  guint i;

  for (i = 0; i != self->tls_desc_slots->len; i++)
  {
    ResinAddress slot = g_array_index (self->tls_desc_slots, ResinAddress, i);

    *((guint64 *) RESIN_ELF_STAGED (self, slot)) = self->tls_desc_resolver;
  }
}

static gboolean
resin_commit_segment (const ResinElfSegmentDetails * details,
                    gpointer user_data)
{
  ResinElfMapper * self = user_data;
  ResinProcessMemory * target = self->target;
  guint page_size = resin_query_page_size ();
  ResinAddress start = details->vm_address + self->load_bias;
  ResinAddress aligned_start = start & ~((ResinAddress) page_size - 1);
  gsize aligned_size = RESIN_ALIGN_SIZE (
      details->vm_size + (start - aligned_start), page_size);
  const guint8 * staged = RESIN_ELF_STAGED (self, aligned_start);

  if (details->vm_size == 0)
    return TRUE;

  if ((details->protection & RESIN_PAGE_WRITE) != 0)
  {
    resin_process_memory_write (target, aligned_start, staged,
        (start + details->file_size) - aligned_start);
    resin_process_memory_protect (target, aligned_start, aligned_size,
        details->protection);
  }
  else
  {
    resin_process_memory_map (target, aligned_start, aligned_size, staged,
        aligned_size, details->protection);
  }

  return TRUE;
}

static gboolean
resin_store_export (const ResinExportDetails * details,
                  gpointer user_data)
{
  ResinExportDetails * wanted = user_data;

  if (strcmp (details->name, wanted->name) != 0)
    return TRUE;

  wanted->address = details->address;

  return FALSE;
}

static gboolean
resin_elf_mapper_has_tls (ResinElfMapper * self)
{
  return self->tls.memory_size != 0;
}

static ResinCpuType
resin_cpu_type_from_elf (ResinElfMachine machine)
{
  switch (machine)
  {
    case RESIN_ELF_MACHINE_386:
      return RESIN_CPU_IA32;
    case RESIN_ELF_MACHINE_X86_64:
      return RESIN_CPU_AMD64;
    case RESIN_ELF_MACHINE_ARM:
      return RESIN_CPU_ARM;
    case RESIN_ELF_MACHINE_AARCH64:
      return RESIN_CPU_ARM64;
    case RESIN_ELF_MACHINE_MIPS:
      return RESIN_CPU_MIPS;
    default:
      return RESIN_CPU_INVALID;
  }
}
