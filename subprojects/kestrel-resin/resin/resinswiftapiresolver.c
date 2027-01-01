/*
 * Copyright (C) 2024 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 * Copyright (C) 2023-2026 Håvard Sørbø <havard@hsorbo.no>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

/**
 * ResinSwiftApiResolver:
 *
 * Resolves APIs by searching currently loaded Swift modules. Functions are
 * matched by demangled name, e.g. `functions:*!Swift.String.hasPrefix*`.
 * Nominal types and protocols are matched by full name, e.g.
 * `types:*!Swift.Int` and `protocols:libswiftCore.dylib!Swift.*`, where each
 * match is the address of the context descriptor. Protocol conformances are
 * matched by type and protocol name, e.g. `conformances:Swift.Int!Swift.*`,
 * where each match is the address of the conformance descriptor.
 *
 * See [iface@Resin.ApiResolver] for more information.
 */

#include "resinswiftapiresolver.h"

#include "resinmodulemap.h"
#include "resinprocess.h"
#include "resinswiftapiresolver-priv.h"

#include <capstone.h>
#include <string.h>

#define RESIN_DESCRIPTOR_FLAGS_KIND(flags) \
    (flags & 0x1f)
#define RESIN_DESCRIPTOR_FLAGS_KIND_FLAGS(flags) \
    (flags >> 16)
#define RESIN_DESCRIPTOR_FLAGS_IS_GENERIC(flags) \
    ((flags & RESIN_DESCRIPTOR_IS_GENERIC) != 0)
#define RESIN_DESCRIPTOR_FLAGS_IS_UNIQUE(flags) \
    ((flags & RESIN_DESCRIPTOR_IS_UNIQUE) != 0)

#define RESIN_ANONYMOUS_DESCRIPTOR_FLAGS_HAS_MANGLED_NAME(flags) \
    ((flags & RESIN_ANONYMOUS_DESCRIPTOR_HAS_MANGLED_NAME) != 0)

#define RESIN_TYPE_FLAGS_METADATA_INITIALIZATION_MASK(flags) \
    (flags & 3)
#define RESIN_TYPE_FLAGS_CLASS_HAS_VTABLE(flags) \
    ((flags & RESIN_CLASS_HAS_VTABLE) != 0)
#define RESIN_TYPE_FLAGS_CLASS_HAS_OVERRIDE_TABLE(flags) \
    ((flags & RESIN_CLASS_HAS_OVERRIDE_TABLE) != 0)
#define RESIN_TYPE_FLAGS_CLASS_HAS_RESILIENT_SUPERCLASS(flags) \
    ((flags & RESIN_CLASS_HAS_RESILIENT_SUPERCLASS) != 0)

#define RESIN_GENERIC_DESCRIPTOR_FLAGS_HAS_TYPE_PACKS(flags) \
    ((flags & RESIN_GENERIC_DESCRIPTOR_HAS_TYPE_PACKS) != 0)

#define RESIN_METHOD_DESCRIPTOR_IS_ASYNC(desc) \
    (((desc)->flags & RESIN_METHOD_ASYNC) != 0)

#define RESIN_CONFORMANCE_FLAGS_TYPE_REFERENCE_KIND(flags) \
    (((flags) >> 3) & 7)

#define RESIN_PROTOCOL_RECORD_RESERVED_BIT 2

#if defined (HAVE_WINDOWS)
# define RESIN_SWIFT_CORE_MODULE "swiftCore.dll"
# define RESIN_SWIFT_TYPES_SECTION ".sw5tymd"
# define RESIN_SWIFT_TYPES2_SECTION ".sw5tym2"
# define RESIN_SWIFT_PROTOCOLS_SECTION ".sw5prt"
# define RESIN_SWIFT_CONFORMANCES_SECTION ".sw5prtc"
#elif defined (HAVE_DARWIN)
# define RESIN_SWIFT_CORE_MODULE "libswiftCore.dylib"
# define RESIN_SWIFT_TYPES_SECTION "__swift5_types"
# define RESIN_SWIFT_TYPES2_SECTION "__swift5_types2"
# define RESIN_SWIFT_PROTOCOLS_SECTION "__swift5_protos"
# define RESIN_SWIFT_CONFORMANCES_SECTION "__swift5_proto"
#else
# define RESIN_SWIFT_CORE_MODULE "libswiftCore.so"
# define RESIN_SWIFT_TYPES_SECTION "swift5_type_metadata"
# define RESIN_SWIFT_TYPES2_SECTION "swift5_type_metadata_2"
# define RESIN_SWIFT_PROTOCOLS_SECTION "swift5_protocols"
# define RESIN_SWIFT_CONFORMANCES_SECTION "swift5_protocol_conformances"
#endif

#define RESIN_ALIGN(ptr, type) \
    RESIN_ALIGN_POINTER (type *, ptr, G_ALIGNOF (type))

typedef struct _ResinModuleMetadata ResinModuleMetadata;
typedef struct _ResinFunctionMetadata ResinFunctionMetadata;
typedef struct _ResinDescriptorMetadata ResinDescriptorMetadata;
typedef struct _ResinConformanceMetadata ResinConformanceMetadata;
typedef struct _ResinCollectFunctionsContext ResinCollectFunctionsContext;
typedef const gchar * (* ResinClassGetName) (gpointer klass);
typedef gchar * (* ResinSwiftDemangle) (const gchar * mangled_name,
    gsize mangled_name_length, gchar * output_buffer,
    gsize * output_buffer_size, guint32 flags);
typedef void (* ResinLibcFreeFunc) (gpointer mem);

typedef struct _ResinClass ResinClass;

typedef guint ResinContextDescriptorKind;
typedef struct _ResinContextDescriptor ResinContextDescriptor;
typedef struct _ResinModuleContextDescriptor ResinModuleContextDescriptor;
typedef struct _ResinExtensionContextDescriptor ResinExtensionContextDescriptor;
typedef struct _ResinTypeContextDescriptor ResinTypeContextDescriptor;
typedef struct _ResinProtocolDescriptor ResinProtocolDescriptor;
typedef struct _ResinProtocolConformanceDescriptor
    ResinProtocolConformanceDescriptor;
typedef guint ResinTypeReferenceKind;
typedef struct _ResinClassDescriptor ResinClassDescriptor;
typedef struct _ResinGenericContextDescriptorHeader
    ResinGenericContextDescriptorHeader;
typedef struct _ResinGenericParamDescriptor ResinGenericParamDescriptor;
typedef struct _ResinGenericRequirementDescriptor ResinGenericRequirementDescriptor;
typedef struct _ResinTypeGenericContextDescriptorHeader
    ResinTypeGenericContextDescriptorHeader;
typedef struct _ResinGenericPackShapeHeader ResinGenericPackShapeHeader;
typedef struct _ResinGenericPackShapeDescriptor ResinGenericPackShapeDescriptor;
typedef guint16 ResinGenericPackKind;
typedef struct _ResinResilientSuperclass ResinResilientSuperclass;
typedef struct _ResinSingletonMetadataInitialization
    ResinSingletonMetadataInitialization;
typedef struct _ResinForeignMetadataInitialization
    ResinForeignMetadataInitialization;
typedef struct _ResinVTableDescriptorHeader ResinVTableDescriptorHeader;
typedef struct _ResinMethodDescriptor ResinMethodDescriptor;
typedef struct _ResinOverrideTableHeader ResinOverrideTableHeader;
typedef struct _ResinMethodOverrideDescriptor ResinMethodOverrideDescriptor;

typedef gint32 ResinRelativeDirectPtr;
typedef gint32 ResinRelativeIndirectPtr;
typedef gint32 ResinRelativeIndirectablePtr;

struct _ResinSwiftApiResolver
{
  GObject parent;

  GRegex * query_pattern;

  GHashTable * modules;
  ResinModuleMap * all_modules;
  GHashTable * context_names;

  ResinSwiftDemangle swift_demangle;
  ResinLibcFreeFunc libc_free;
};

struct _ResinModuleMetadata
{
  gint ref_count;

  ResinModule * module;

  GArray * functions;
  GHashTable * vtables;
  GArray * types;
  GArray * protocols;
  GArray * conformances;
  ResinSwiftApiResolver * resolver;
};

struct _ResinFunctionMetadata
{
  gchar * name;
  ResinAddress address;
};

struct _ResinDescriptorMetadata
{
  const gchar * name;
  ResinAddress address;
};

struct _ResinConformanceMetadata
{
  const gchar * type_name;
  const gchar * protocol_name;
  ResinAddress descriptor;
};

struct _ResinCollectFunctionsContext
{
  ResinModuleMetadata * module;
  GHashTable * collected_addresses;
};

struct _ResinClass
{
  gchar * name;

  const ResinMethodDescriptor * methods;
  guint num_methods;
  guint vtable_offset;

  const ResinMethodOverrideDescriptor * overrides;
  guint num_overrides;
};

enum _ResinContextDescriptorKind
{
  RESIN_CONTEXT_DESCRIPTOR_MODULE,
  RESIN_CONTEXT_DESCRIPTOR_EXTENSION,
  RESIN_CONTEXT_DESCRIPTOR_ANONYMOUS,
  RESIN_CONTEXT_DESCRIPTOR_PROTOCOL,
  RESIN_CONTEXT_DESCRIPTOR_OPAQUE_TYPE,

  RESIN_CONTEXT_DESCRIPTOR_TYPE_FIRST = 16,

  RESIN_CONTEXT_DESCRIPTOR_CLASS = RESIN_CONTEXT_DESCRIPTOR_TYPE_FIRST,
  RESIN_CONTEXT_DESCRIPTOR_STRUCT = RESIN_CONTEXT_DESCRIPTOR_TYPE_FIRST + 1,
  RESIN_CONTEXT_DESCRIPTOR_ENUM = RESIN_CONTEXT_DESCRIPTOR_TYPE_FIRST + 2,

  RESIN_CONTEXT_DESCRIPTOR_TYPE_LAST = 31,
};

enum _ResinContextDescriptorFlags
{
  RESIN_DESCRIPTOR_IS_GENERIC = (1 << 7),
  RESIN_DESCRIPTOR_IS_UNIQUE  = (1 << 6),
};

enum _ResinAnonymousContextDescriptorFlags
{
  RESIN_ANONYMOUS_DESCRIPTOR_HAS_MANGLED_NAME = (1 << 0),
};

enum _ResinTypeContextDescriptorFlags
{
  RESIN_CLASS_HAS_VTABLE               = (1 << 15),
  RESIN_CLASS_HAS_OVERRIDE_TABLE       = (1 << 14),
  RESIN_CLASS_HAS_RESILIENT_SUPERCLASS = (1 << 13),
};

enum _ResinTypeMetadataInitializationKind
{
  RESIN_METADATA_INITIALIZATION_NONE,
  RESIN_METADATA_INITIALIZATION_SINGLETON,
  RESIN_METADATA_INITIALIZATION_FOREIGN,
};

struct _ResinContextDescriptor
{
  guint32 flags;
  ResinRelativeIndirectablePtr parent;
};

struct _ResinModuleContextDescriptor
{
  ResinContextDescriptor context;
  ResinRelativeDirectPtr name;
};

struct _ResinExtensionContextDescriptor
{
  ResinContextDescriptor context;
  ResinRelativeDirectPtr extended_context;
};

struct _ResinTypeContextDescriptor
{
  ResinContextDescriptor context;
  ResinRelativeDirectPtr name;
  ResinRelativeDirectPtr access_function_ptr;
  ResinRelativeDirectPtr fields;
};

struct _ResinProtocolDescriptor
{
  ResinContextDescriptor context;
  ResinRelativeDirectPtr name;
  guint32 num_requirements_in_signature;
  guint32 num_requirements;
  ResinRelativeDirectPtr associated_type_names;
};

struct _ResinProtocolConformanceDescriptor
{
  ResinRelativeIndirectablePtr protocol;
  ResinRelativeDirectPtr type_ref;
  ResinRelativeDirectPtr witness_table_pattern;
  guint32 flags;
};

enum _ResinTypeReferenceKind
{
  RESIN_TYPE_REFERENCE_DIRECT_TYPE_DESCRIPTOR,
  RESIN_TYPE_REFERENCE_INDIRECT_TYPE_DESCRIPTOR,
  RESIN_TYPE_REFERENCE_DIRECT_OBJC_CLASS_NAME,
  RESIN_TYPE_REFERENCE_INDIRECT_OBJC_CLASS,
};

struct _ResinClassDescriptor
{
  ResinTypeContextDescriptor type_context;
  ResinRelativeDirectPtr superclass_type;
  guint32 metadata_negative_size_in_words_or_resilient_metadata_bounds;
  guint32 metadata_positive_size_in_words_or_extra_class_flags;
  guint32 num_immediate_members;
  guint32 num_fields;
  guint32 field_offset_vector_offset;
};

struct _ResinGenericContextDescriptorHeader
{
  guint16 num_params;
  guint16 num_requirements;
  guint16 num_key_arguments;
  guint16 flags;
};

enum _ResinGenericContextDescriptorFlags
{
  RESIN_GENERIC_DESCRIPTOR_HAS_TYPE_PACKS = (1 << 0),
};

struct _ResinGenericParamDescriptor
{
  guint8 value;
};

struct _ResinGenericRequirementDescriptor
{
  guint32 flags;
  ResinRelativeDirectPtr param;
  ResinRelativeDirectPtr type_or_protocol_or_conformance_or_layout;
};

struct _ResinTypeGenericContextDescriptorHeader
{
  ResinRelativeDirectPtr instantiation_cache;
  ResinRelativeDirectPtr default_instantiation_pattern;
  ResinGenericContextDescriptorHeader base;
};

struct _ResinGenericPackShapeHeader
{
  guint16 num_packs;
  guint16 num_shape_classes;
};

struct _ResinGenericPackShapeDescriptor
{
  ResinGenericPackKind kind;
  guint16 index;
  guint16 shape_class;
  guint16 unused;
};

enum _ResinGenericPackKind
{
  RESIN_GENERIC_PACK_METADATA,
  RESIN_GENERIC_PACK_WITNESS_TABLE,
};

struct _ResinResilientSuperclass
{
  ResinRelativeDirectPtr superclass;
};

struct _ResinSingletonMetadataInitialization
{
  ResinRelativeDirectPtr initialization_cache;
  ResinRelativeDirectPtr incomplete_metadata_or_resilient_pattern;
  ResinRelativeDirectPtr completion_function;
};

struct _ResinForeignMetadataInitialization
{
  ResinRelativeDirectPtr completion_function;
};

struct _ResinVTableDescriptorHeader
{
  guint32 vtable_offset;
  guint32 vtable_size;
};

struct _ResinMethodDescriptor
{
  guint32 flags;
  ResinRelativeDirectPtr impl;
};

enum _ResinMethodDescriptorFlags
{
  RESIN_METHOD_ASYNC = (1 << 6),
};

struct _ResinOverrideTableHeader
{
  guint32 num_entries;
};

struct _ResinMethodOverrideDescriptor
{
  ResinRelativeIndirectablePtr class;
  ResinRelativeIndirectablePtr method;
  ResinRelativeDirectPtr impl;
};

static void resin_swift_api_resolver_iface_init (gpointer g_iface,
    gpointer iface_data);
static ResinModuleMetadata * resin_swift_api_resolver_register_module (
    ResinSwiftApiResolver * self, ResinModule * module);
static void resin_swift_api_resolver_dispose (GObject * object);
static void resin_swift_api_resolver_finalize (GObject * object);
static void resin_swift_api_resolver_enumerate_matches (
    ResinApiResolver * resolver, const gchar * query, ResinFoundApiFunc func,
    gpointer user_data, GError ** error);
static void resin_swift_api_resolver_enumerate_functions (
    ResinSwiftApiResolver * self, GPatternSpec * module_spec,
    GPatternSpec * func_spec, gboolean ignore_case, ResinFoundApiFunc func,
    gpointer user_data);
static void resin_swift_api_resolver_enumerate_descriptors (
    ResinSwiftApiResolver * self, GArray * (* get_descriptors) (
    ResinModuleMetadata * module), GPatternSpec * module_spec,
    GPatternSpec * name_spec, gboolean ignore_case, ResinFoundApiFunc func,
    gpointer user_data);
static void resin_swift_api_resolver_enumerate_conformances (
    ResinSwiftApiResolver * self, GPatternSpec * type_spec,
    GPatternSpec * protocol_spec, gboolean ignore_case, ResinFoundApiFunc func,
    gpointer user_data);

static void resin_module_metadata_unref (ResinModuleMetadata * module);
static gboolean resin_module_metadata_matches (ResinModuleMetadata * self,
    GPatternSpec * spec, gboolean ignore_case);
static GArray * resin_module_metadata_get_functions (ResinModuleMetadata * self);
static gboolean resin_module_metadata_collect_export (
    const ResinExportDetails * details, gpointer user_data);
static gboolean resin_module_metadata_collect_symbol (
    const ResinSymbolDetails * details, gpointer user_data);
static gboolean resin_symbol_is_code (const ResinSymbolDetails * details);
static void resin_module_metadata_collect_function (
    ResinCollectFunctionsContext * ctx, const gchar * symbol_name,
    ResinAddress address);
static gboolean resin_module_metadata_collect_section (
    const ResinSectionDetails * details, gpointer user_data);
static void resin_module_metadata_collect_class (ResinModuleMetadata * self,
    const ResinTypeContextDescriptor * type);
static void resin_module_metadata_maybe_ingest_thunk (ResinModuleMetadata * self,
    const gchar * name, ResinAddress address);
#if defined (HAVE_I386) && GLIB_SIZEOF_VOID_P == 8
static gboolean resin_x86_operand_may_be_vtable_slot (const cs_x86_op * op);
#endif
#if defined (HAVE_ARM64) || (defined (HAVE_I386) && GLIB_SIZEOF_VOID_P == 8)
static gchar * resin_extract_class_name (const gchar * full_name);
static const gchar * resin_find_character_backwards (const gchar * starting_point,
    char needle, const gchar * start);
#endif

static GArray * resin_module_metadata_get_types (ResinModuleMetadata * self);
static gboolean resin_module_metadata_collect_type_section (
    const ResinSectionDetails * details, gpointer user_data);
static GArray * resin_module_metadata_get_protocols (ResinModuleMetadata * self);
static gboolean resin_module_metadata_collect_protocol_section (
    const ResinSectionDetails * details, gpointer user_data);
static void resin_module_metadata_add_descriptor (ResinModuleMetadata * self,
    GArray * descriptors, const ResinContextDescriptor * cd);
static GArray * resin_module_metadata_get_conformances (
    ResinModuleMetadata * self);
static gboolean resin_module_metadata_collect_conformance_section (
    const ResinSectionDetails * details, gpointer user_data);
static const gchar * resin_module_metadata_resolve_conforming_type_name (
    ResinModuleMetadata * self, const ResinProtocolConformanceDescriptor * cd);
static const gchar * resin_swift_api_resolver_get_context_name (
    ResinSwiftApiResolver * self, const ResinContextDescriptor * cd);
static gboolean resin_swift_api_resolver_ensure_demangler (
    ResinSwiftApiResolver * self);
static gchar * resin_swift_api_resolver_demangle (ResinSwiftApiResolver * self,
    const gchar * name);

static void resin_function_metadata_free (ResinFunctionMetadata * function);

static void resin_class_parse (ResinSwiftApiResolver * resolver, ResinClass * klass,
    const ResinClassDescriptor * cd);
static void resin_class_clear (ResinClass * klass);

static gconstpointer resin_resolve_method_implementation (
    const ResinRelativeDirectPtr * impl, const ResinMethodDescriptor * method);

static gchar * resin_compute_context_descriptor_name (
    ResinSwiftApiResolver * resolver, const ResinContextDescriptor * cd);
static void resin_append_demangled_context_name (ResinSwiftApiResolver * resolver,
    GString * result, const gchar * mangled_name);

static void resin_skip_generic_type_trailers (gconstpointer * trailer_ptr,
    const ResinTypeContextDescriptor * t);
static void resin_skip_generic_parts (gconstpointer * trailer_ptr,
    const ResinGenericContextDescriptorHeader * h);
static void resin_skip_resilient_superclass_trailer (gconstpointer * trailer_ptr,
    const ResinTypeContextDescriptor * t);
static void resin_skip_metadata_initialization_trailers (
    gconstpointer * trailer_ptr, const ResinTypeContextDescriptor * t);

static gconstpointer resin_resolve_relative_direct_ptr (
    const ResinRelativeDirectPtr * delta);
static gconstpointer resin_resolve_relative_indirect_ptr (
    const ResinRelativeIndirectPtr * delta);
static gconstpointer resin_resolve_relative_indirectable_ptr (
    const ResinRelativeIndirectablePtr * delta);
static gconstpointer resin_resolve_protocol_record (
    const ResinRelativeIndirectablePtr * record);

G_DEFINE_TYPE_EXTENDED (ResinSwiftApiResolver,
                        resin_swift_api_resolver,
                        G_TYPE_OBJECT,
                        0,
                        G_IMPLEMENT_INTERFACE (RESIN_TYPE_API_RESOLVER,
                            resin_swift_api_resolver_iface_init))

static void
resin_swift_api_resolver_class_init (ResinSwiftApiResolverClass * klass)
{
  GObjectClass * object_class = G_OBJECT_CLASS (klass);

  object_class->dispose = resin_swift_api_resolver_dispose;
  object_class->finalize = resin_swift_api_resolver_finalize;
}

static void
resin_swift_api_resolver_iface_init (gpointer g_iface,
                                   gpointer iface_data)
{
  ResinApiResolverInterface * iface = g_iface;

  iface->enumerate_matches = resin_swift_api_resolver_enumerate_matches;
}

static void
resin_swift_api_resolver_init (ResinSwiftApiResolver * self)
{
  GPtrArray * entries;
  guint i;

  self->query_pattern = g_regex_new (
      "(functions|types|protocols|conformances):(.+)!([^\\n\\r\\/]+)(\\/i)?",
      0, 0, NULL);

  self->modules = g_hash_table_new_full (g_str_hash, g_str_equal, NULL,
      (GDestroyNotify) resin_module_metadata_unref);

  self->all_modules = resin_module_map_new ();

  self->context_names = g_hash_table_new_full (NULL, NULL, NULL, g_free);

  entries = resin_module_map_get_values (self->all_modules);
  for (i = 0; i != entries->len; i++)
  {
    ResinModule * m = g_ptr_array_index (entries, i);

    resin_swift_api_resolver_register_module (self, m);
  }
}

static ResinModuleMetadata *
resin_swift_api_resolver_register_module (ResinSwiftApiResolver * self,
                                        ResinModule * module)
{
  ResinModuleMetadata * meta;

  meta = g_slice_new0 (ResinModuleMetadata);
  meta->ref_count = 2;
  meta->module = module;
  meta->functions = NULL;
  meta->vtables = g_hash_table_new_full (g_str_hash, g_str_equal,
      g_free, (GDestroyNotify) g_ptr_array_unref);
  meta->types = NULL;
  meta->protocols = NULL;
  meta->conformances = NULL;
  meta->resolver = self;

  g_hash_table_insert (self->modules, (gpointer) resin_module_get_name (module),
      meta);
  g_hash_table_insert (self->modules, (gpointer) resin_module_get_path (module),
      meta);

  return meta;
}

static void
resin_swift_api_resolver_dispose (GObject * object)
{
  ResinSwiftApiResolver * self = RESIN_SWIFT_API_RESOLVER (object);

  g_clear_object (&self->all_modules);

  g_clear_pointer (&self->modules, g_hash_table_unref);
  g_clear_pointer (&self->context_names, g_hash_table_unref);

  G_OBJECT_CLASS (resin_swift_api_resolver_parent_class)->dispose (object);
}

static void
resin_swift_api_resolver_finalize (GObject * object)
{
  ResinSwiftApiResolver * self = RESIN_SWIFT_API_RESOLVER (object);

  g_regex_unref (self->query_pattern);

  G_OBJECT_CLASS (resin_swift_api_resolver_parent_class)->finalize (object);
}

/**
 * resin_swift_api_resolver_new:
 *
 * Creates a new resolver that searches exports and imports of currently loaded
 * modules.
 *
 * Returns: (transfer full): the newly created resolver instance
 */
ResinApiResolver *
resin_swift_api_resolver_new (void)
{
  return g_object_new (RESIN_TYPE_SWIFT_API_RESOLVER, NULL);
}

static void
resin_swift_api_resolver_enumerate_matches (ResinApiResolver * resolver,
                                          const gchar * query,
                                          ResinFoundApiFunc func,
                                          gpointer user_data,
                                          GError ** error)
{
  ResinSwiftApiResolver * self = RESIN_SWIFT_API_RESOLVER (resolver);
  GMatchInfo * query_info;
  gboolean ignore_case;
  gchar * collection, * module_query, * func_query;
  GPatternSpec * module_spec, * func_spec;

  if (!resin_swift_api_resolver_ensure_demangler (self))
    goto unsupported_runtime;

  g_regex_match (self->query_pattern, query, 0, &query_info);
  if (!g_match_info_matches (query_info))
    goto invalid_query;

  ignore_case = g_match_info_get_match_count (query_info) >= 5;

  collection = g_match_info_fetch (query_info, 1);
  module_query = g_match_info_fetch (query_info, 2);
  func_query = g_match_info_fetch (query_info, 3);

  g_match_info_free (query_info);

  if (ignore_case)
  {
    gchar * str;

    str = g_utf8_strdown (module_query, -1);
    g_free (module_query);
    module_query = str;

    str = g_utf8_strdown (func_query, -1);
    g_free (func_query);
    func_query = str;
  }

  module_spec = g_pattern_spec_new (module_query);
  func_spec = g_pattern_spec_new (func_query);

  if (strcmp (collection, "functions") == 0)
  {
    resin_swift_api_resolver_enumerate_functions (self, module_spec, func_spec,
        ignore_case, func, user_data);
  }
  else if (strcmp (collection, "types") == 0)
  {
    resin_swift_api_resolver_enumerate_descriptors (self,
        resin_module_metadata_get_types, module_spec, func_spec, ignore_case,
        func, user_data);
  }
  else if (strcmp (collection, "protocols") == 0)
  {
    resin_swift_api_resolver_enumerate_descriptors (self,
        resin_module_metadata_get_protocols, module_spec, func_spec,
        ignore_case, func, user_data);
  }
  else
  {
    resin_swift_api_resolver_enumerate_conformances (self, module_spec,
        func_spec, ignore_case, func, user_data);
  }

  g_pattern_spec_free (func_spec);
  g_pattern_spec_free (module_spec);

  g_free (func_query);
  g_free (module_query);
  g_free (collection);

  return;

unsupported_runtime:
  {
    g_set_error (error, RESIN_ERROR, RESIN_ERROR_NOT_SUPPORTED,
        "unsupported Swift runtime; please file a bug");
  }
invalid_query:
  {
    g_set_error (error, RESIN_ERROR, RESIN_ERROR_INVALID_ARGUMENT,
        "invalid query; format is: "
        "functions:*someModule*!SomeClassPrefix*.*secret*(), "
        "types:*!Swift.Int, protocols:*!Swift.Hashable, "
        "or conformances:Swift.Int!Swift.*");
  }
}

static void
resin_swift_api_resolver_enumerate_functions (ResinSwiftApiResolver * self,
                                            GPatternSpec * module_spec,
                                            GPatternSpec * func_spec,
                                            gboolean ignore_case,
                                            ResinFoundApiFunc func,
                                            gpointer user_data)
{
  GHashTableIter module_iter;
  GHashTable * seen_modules;
  gboolean carry_on;
  ResinModuleMetadata * module;

  g_hash_table_iter_init (&module_iter, self->modules);
  seen_modules = g_hash_table_new (NULL, NULL);
  carry_on = TRUE;

  while (carry_on &&
      g_hash_table_iter_next (&module_iter, NULL, (gpointer *) &module))
  {
    const gchar * module_path;

    if (g_hash_table_contains (seen_modules, module))
      continue;
    g_hash_table_add (seen_modules, module);

    module_path = resin_module_get_path (module->module);

    if (resin_module_metadata_matches (module, module_spec, ignore_case))
    {
      GArray * functions;
      guint i;

      functions = resin_module_metadata_get_functions (module);

      for (i = 0; carry_on && i != functions->len; i++)
      {
        const ResinFunctionMetadata * f =
            &g_array_index (functions, ResinFunctionMetadata, i);

        if (g_pattern_spec_match_string (func_spec, f->name))
        {
          ResinApiDetails details;

          details.name = g_strconcat (
              module_path,
              "!",
              f->name,
              NULL);
          details.address = f->address;
          details.size = RESIN_API_SIZE_NONE;

          carry_on = func (&details, user_data);

          g_free ((gpointer) details.name);
        }
      }
    }
  }

  g_hash_table_unref (seen_modules);
}

static void
resin_swift_api_resolver_enumerate_descriptors (
    ResinSwiftApiResolver * self,
    GArray * (* get_descriptors) (ResinModuleMetadata * module),
    GPatternSpec * module_spec,
    GPatternSpec * name_spec,
    gboolean ignore_case,
    ResinFoundApiFunc func,
    gpointer user_data)
{
  GHashTableIter module_iter;
  GHashTable * seen_modules;
  gboolean carry_on;
  ResinModuleMetadata * module;

  g_hash_table_iter_init (&module_iter, self->modules);
  seen_modules = g_hash_table_new (NULL, NULL);
  carry_on = TRUE;

  while (carry_on &&
      g_hash_table_iter_next (&module_iter, NULL, (gpointer *) &module))
  {
    const gchar * module_path;
    GArray * descriptors;
    guint i;

    if (g_hash_table_contains (seen_modules, module))
      continue;
    g_hash_table_add (seen_modules, module);

    if (!resin_module_metadata_matches (module, module_spec, ignore_case))
      continue;

    module_path = resin_module_get_path (module->module);

    descriptors = get_descriptors (module);

    for (i = 0; carry_on && i != descriptors->len; i++)
    {
      const ResinDescriptorMetadata * d =
          &g_array_index (descriptors, ResinDescriptorMetadata, i);
      const gchar * name = d->name;
      gchar * name_copy = NULL;

      if (ignore_case)
      {
        name_copy = g_utf8_strdown (name, -1);
        name = name_copy;
      }

      if (g_pattern_spec_match_string (name_spec, name))
      {
        ResinApiDetails details;

        details.name = g_strconcat (module_path, "!", d->name, NULL);
        details.address = d->address;
        details.size = RESIN_API_SIZE_NONE;

        carry_on = func (&details, user_data);

        g_free ((gpointer) details.name);
      }

      g_free (name_copy);
    }
  }

  g_hash_table_unref (seen_modules);
}

static void
resin_swift_api_resolver_enumerate_conformances (ResinSwiftApiResolver * self,
                                               GPatternSpec * type_spec,
                                               GPatternSpec * protocol_spec,
                                               gboolean ignore_case,
                                               ResinFoundApiFunc func,
                                               gpointer user_data)
{
  GHashTableIter module_iter;
  GHashTable * seen_modules;
  gboolean carry_on;
  ResinModuleMetadata * module;

  g_hash_table_iter_init (&module_iter, self->modules);
  seen_modules = g_hash_table_new (NULL, NULL);
  carry_on = TRUE;

  while (carry_on &&
      g_hash_table_iter_next (&module_iter, NULL, (gpointer *) &module))
  {
    GArray * conformances;
    guint i;

    if (g_hash_table_contains (seen_modules, module))
      continue;
    g_hash_table_add (seen_modules, module);

    conformances = resin_module_metadata_get_conformances (module);

    for (i = 0; carry_on && i != conformances->len; i++)
    {
      const ResinConformanceMetadata * c =
          &g_array_index (conformances, ResinConformanceMetadata, i);
      const gchar * type_name = c->type_name;
      const gchar * protocol_name = c->protocol_name;
      gchar * type_name_copy = NULL;
      gchar * protocol_name_copy = NULL;

      if (ignore_case)
      {
        type_name_copy = g_utf8_strdown (type_name, -1);
        type_name = type_name_copy;

        protocol_name_copy = g_utf8_strdown (protocol_name, -1);
        protocol_name = protocol_name_copy;
      }

      if (g_pattern_spec_match_string (type_spec, type_name) &&
          g_pattern_spec_match_string (protocol_spec, protocol_name))
      {
        ResinApiDetails details;

        details.name = g_strconcat (c->type_name, "!", c->protocol_name, NULL);
        details.address = c->descriptor;
        details.size = RESIN_API_SIZE_NONE;

        carry_on = func (&details, user_data);

        g_free ((gpointer) details.name);
      }

      g_free (protocol_name_copy);
      g_free (type_name_copy);
    }
  }

  g_hash_table_unref (seen_modules);
}

static void
resin_module_metadata_unref (ResinModuleMetadata * module)
{
  module->ref_count--;
  if (module->ref_count == 0)
  {
    if (module->vtables != NULL)
      g_hash_table_unref (module->vtables);

    if (module->functions != NULL)
      g_array_unref (module->functions);

    if (module->types != NULL)
      g_array_unref (module->types);

    if (module->protocols != NULL)
      g_array_unref (module->protocols);

    if (module->conformances != NULL)
      g_array_unref (module->conformances);

    g_slice_free (ResinModuleMetadata, module);
  }
}

static gboolean
resin_module_metadata_matches (ResinModuleMetadata * self,
                             GPatternSpec * spec,
                             gboolean ignore_case)
{
  const gchar * name, * path;
  gchar * name_copy = NULL;
  gchar * path_copy = NULL;
  gboolean matches;

  name = resin_module_get_name (self->module);
  path = resin_module_get_path (self->module);

  if (ignore_case)
  {
    name_copy = g_utf8_strdown (name, -1);
    name = name_copy;

    path_copy = g_utf8_strdown (path, -1);
    path = path_copy;
  }

  matches = g_pattern_spec_match_string (spec, name) ||
      g_pattern_spec_match_string (spec, path);

  g_free (path_copy);
  g_free (name_copy);

  return matches;
}

static GArray *
resin_module_metadata_get_functions (ResinModuleMetadata * self)
{
  if (self->functions == NULL)
  {
    ResinCollectFunctionsContext ctx;

    self->functions = g_array_new (FALSE, FALSE, sizeof (ResinFunctionMetadata));
    g_array_set_clear_func (self->functions,
        (GDestroyNotify) resin_function_metadata_free);

    ctx.module = self;
    ctx.collected_addresses = g_hash_table_new (NULL, NULL);
    resin_module_enumerate_exports (self->module,
        resin_module_metadata_collect_export, &ctx);
    resin_module_enumerate_symbols (self->module,
        resin_module_metadata_collect_symbol, &ctx);
    g_hash_table_unref (ctx.collected_addresses);

    resin_module_enumerate_sections (self->module,
        resin_module_metadata_collect_section, self);
  }

  return self->functions;
}

static gboolean
resin_module_metadata_collect_export (const ResinExportDetails * details,
                                    gpointer user_data)
{
  if (details->type == RESIN_EXPORT_FUNCTION)
  {
    resin_module_metadata_collect_function (user_data, details->name,
        details->address);
  }

  return TRUE;
}

static gboolean
resin_module_metadata_collect_symbol (const ResinSymbolDetails * details,
                                    gpointer user_data)
{
  gboolean has_unmangled_suffix;

  has_unmangled_suffix = strchr (details->name, '.') != NULL;

  if (resin_symbol_is_code (details) && !has_unmangled_suffix)
  {
    resin_module_metadata_collect_function (user_data, details->name,
        details->address);
  }

  return TRUE;
}

static gboolean
resin_symbol_is_code (const ResinSymbolDetails * details)
{
  const ResinSymbolSection * section = details->section;

  if (section == NULL)
    return FALSE;

  switch (details->type)
  {
    case RESIN_SYMBOL_FUNCTION:
      return TRUE;
    case RESIN_SYMBOL_SECTION:
      return g_str_has_suffix (section->id, ".__TEXT.__text");
    default:
      return FALSE;
  }
}

static void
resin_module_metadata_collect_function (ResinCollectFunctionsContext * ctx,
                                      const gchar * symbol_name,
                                      ResinAddress address)
{
  ResinModuleMetadata * self = ctx->module;
  gpointer code_address;
  gchar * name;
  ResinFunctionMetadata func;

  code_address = GSIZE_TO_POINTER (resin_strip_code_address (address));
  if (g_hash_table_contains (ctx->collected_addresses, code_address))
    return;

  name = resin_swift_api_resolver_demangle (self->resolver, symbol_name);
  if (name == NULL)
    return;

  g_hash_table_add (ctx->collected_addresses, code_address);

  func.name = name;
  func.address = address;
  g_array_append_val (self->functions, func);

  resin_module_metadata_maybe_ingest_thunk (self, name,
      GPOINTER_TO_SIZE (code_address));
}

static gboolean
resin_module_metadata_collect_section (const ResinSectionDetails * details,
                                     gpointer user_data)
{
  ResinModuleMetadata * module = user_data;
  gsize n, i;
  ResinRelativeDirectPtr * types;

  if (strcmp (details->name, RESIN_SWIFT_TYPES_SECTION) != 0)
    return TRUE;

  n = details->size / sizeof (gint32);

  types = GSIZE_TO_POINTER (details->address);

  for (i = 0; i != n; i++)
  {
    const ResinTypeContextDescriptor * type;
    guint32 descriptor_flags;

    if (types[i] == 0)
      continue;

    type = resin_resolve_relative_indirectable_ptr (&types[i]);
    descriptor_flags = type->context.flags;

    switch (RESIN_DESCRIPTOR_FLAGS_KIND (descriptor_flags))
    {
      case RESIN_CONTEXT_DESCRIPTOR_CLASS:
        resin_module_metadata_collect_class (module, type);
        break;
      default:
        break;
    }
  }

  return TRUE;
}

static void
resin_module_metadata_collect_class (ResinModuleMetadata * self,
                                   const ResinTypeContextDescriptor * type)
{
  ResinClass klass;
  guint i;

  resin_class_parse (self->resolver, &klass, (const ResinClassDescriptor *) type);

  if (klass.num_methods != 0)
  {
    GPtrArray * vtable;

    vtable = g_hash_table_lookup (self->vtables, klass.name);

    for (i = 0; i != klass.num_methods; i++)
    {
      const ResinMethodDescriptor * method = &klass.methods[i];
      guint vtable_index = klass.vtable_offset + i;
      gconstpointer impl;
      ResinFunctionMetadata func;

      impl = resin_resolve_method_implementation (&method->impl, method);
      if (impl == NULL)
        continue;

      func.name = NULL;
      if (vtable != NULL && vtable_index < vtable->len)
        func.name = g_strdup (g_ptr_array_index (vtable, vtable_index));
      if (func.name == NULL)
        func.name = g_strdup_printf ("%s.vtable[%u]", klass.name, i);

      func.address = RESIN_ADDRESS (impl);

      g_array_append_val (self->functions, func);
    }
  }

  for (i = 0; i != klass.num_overrides; i++)
  {
    const ResinMethodOverrideDescriptor * od = &klass.overrides[i];
    ResinClass parent_class;
    const ResinMethodDescriptor * parent_method;
    guint vtable_index;
    gconstpointer impl;
    GPtrArray * parent_vtable;
    ResinFunctionMetadata func;

    resin_class_parse (self->resolver, &parent_class,
        resin_resolve_relative_indirectable_ptr (&od->class));
    parent_method = resin_resolve_relative_indirectable_ptr (&od->method);
    vtable_index =
        parent_class.vtable_offset + (parent_method - parent_class.methods);

    impl = resin_resolve_method_implementation (&od->impl, parent_method);
    if (impl == NULL)
      continue;

    parent_vtable = g_hash_table_lookup (self->vtables, parent_class.name);

    func.name = NULL;
    if (parent_vtable != NULL && vtable_index < parent_vtable->len)
    {
      const gchar * name = g_ptr_array_index (parent_vtable, vtable_index);
      if (name != NULL)
      {
        func.name = g_strconcat (
            klass.name,
            name + strlen (parent_class.name),
            NULL);
      }
    }
    if (func.name == NULL)
      func.name = g_strdup_printf ("%s.overrides[%u]", klass.name, i);

    func.address = RESIN_ADDRESS (impl);

    g_array_append_val (self->functions, func);

    resin_class_clear (&parent_class);
  }

  resin_class_clear (&klass);
}

#if defined (HAVE_ARM64) || (defined (HAVE_I386) && GLIB_SIZEOF_VOID_P == 8)

static void
resin_module_metadata_maybe_ingest_thunk (ResinModuleMetadata * self,
                                        const gchar * name,
                                        ResinAddress address)
{
  gint vtable_index;
  const gchar * full_name;
  gchar * class_name;
  GPtrArray * vtable;

  if (!g_str_has_prefix (name, "dispatch thunk of "))
    return;

  vtable_index = _resin_swift_api_resolver_find_vtable_index_in_thunk (
      GSIZE_TO_POINTER (address));
  if (vtable_index == -1)
    return;

  full_name = name + strlen ("dispatch thunk of ");
  class_name = resin_extract_class_name (full_name);
  if (class_name == NULL)
    return;

  vtable = g_hash_table_lookup (self->vtables, class_name);
  if (vtable == NULL)
  {
    vtable = g_ptr_array_new_full (64, g_free);
    g_hash_table_insert (self->vtables, g_steal_pointer (&class_name),
        vtable);
  }

  if (vtable_index >= vtable->len)
    g_ptr_array_set_size (vtable, vtable_index + 1);
  g_free (g_ptr_array_index (vtable, vtable_index));
  g_ptr_array_index (vtable, vtable_index) = g_strdup (full_name);

  g_free (class_name);
}

#ifdef HAVE_ARM64

gint
_resin_swift_api_resolver_find_vtable_index_in_thunk (gconstpointer thunk)
{
  csh capstone;
  const uint8_t * code;
  size_t size;
  uint64_t address;
  cs_insn * insn;
  gint vtable_index, vtable_offsets[18];
  gboolean end_of_thunk;
  guint i;

  resin_cs_arch_register_native ();
  cs_open (RESIN_DEFAULT_CS_ARCH, RESIN_DEFAULT_CS_MODE, &capstone);
  cs_option (capstone, CS_OPT_DETAIL, CS_OPT_ON);

  code = thunk;
  size = 1024;
  address = GPOINTER_TO_SIZE (thunk);

  insn = cs_malloc (capstone);

  vtable_index = -1;
  for (i = 0; i != G_N_ELEMENTS (vtable_offsets); i++)
    vtable_offsets[i] = -1;
  end_of_thunk = FALSE;

  while (vtable_index == -1 && !end_of_thunk &&
      cs_disasm_iter (capstone, &code, &size, &address, insn))
  {
    const cs_arm64_op * ops = insn->detail->arm64.operands;

#define RESIN_REG_IS_TRACKED(reg) (reg >= ARM64_REG_X0 && reg <= ARM64_REG_X17)
#define RESIN_REG_INDEX(reg) (reg - ARM64_REG_X0)
#define RESIN_REG_IS_32BIT(reg) (reg >= ARM64_REG_W0 && reg <= ARM64_REG_W30)
#define RESIN_PAGE_ADDRESS -2

    switch (insn->id)
    {
      case ARM64_INS_LDR:
      case ARM64_INS_LDRSW:
      case ARM64_INS_LDP:
      {
        arm64_reg dst = ops[0].reg;
        const arm64_op_mem * src =
            &ops[(insn->id == ARM64_INS_LDP) ? 2 : 1].mem;
        gint base_offset = RESIN_REG_IS_TRACKED (src->base)
            ? vtable_offsets[RESIN_REG_INDEX (src->base)]
            : -1;
        gboolean reads_async_function_pointer = base_offset >= 0 &&
            (insn->id == ARM64_INS_LDRSW || RESIN_REG_IS_32BIT (dst));

        if (reads_async_function_pointer)
        {
          vtable_index = base_offset / sizeof (gpointer);
        }
        else if (insn->id == ARM64_INS_LDR && RESIN_REG_IS_TRACKED (dst))
        {
          /*
           * ldr x3, [x16, #0xd0]!
           * ...
           * braa x3, x16
           */
          gboolean loads_slot = base_offset != RESIN_PAGE_ADDRESS &&
              !(src->base == ARM64_REG_X20 && src->disp == 0);

          vtable_offsets[RESIN_REG_INDEX (dst)] = loads_slot ? src->disp : -1;
        }

        break;
      }
      case ARM64_INS_MOV:
      {
        arm64_reg dst = ops[0].reg;
        const cs_arm64_op * src = &ops[1];

        if (!RESIN_REG_IS_TRACKED (dst))
          break;

        /*
         * mov x17, #0x3b0
         * add x16, x16, x17
         * ldr x7, [x16]
         * ...
         * braa x7, x16
         */
        if (src->type == ARM64_OP_IMM)
          vtable_offsets[RESIN_REG_INDEX (dst)] = src->imm;
        else if (RESIN_REG_IS_TRACKED (src->reg))
          vtable_offsets[RESIN_REG_INDEX (dst)] =
              vtable_offsets[RESIN_REG_INDEX (src->reg)];
        else
          vtable_offsets[RESIN_REG_INDEX (dst)] = -1;

        break;
      }
      case ARM64_INS_ADRP:
      {
        arm64_reg dst = ops[0].reg;

        if (RESIN_REG_IS_TRACKED (dst))
          vtable_offsets[RESIN_REG_INDEX (dst)] = RESIN_PAGE_ADDRESS;

        break;
      }
      case ARM64_INS_ADD:
      {
        arm64_reg dst = ops[0].reg;
        arm64_reg left = ops[1].reg;
        const cs_arm64_op * right = &ops[2];
        gint offset;

        if (left == dst)
        {
          if (right->type == ARM64_OP_REG &&
              RESIN_REG_IS_TRACKED (right->reg) &&
              (offset = vtable_offsets[RESIN_REG_INDEX (right->reg)]) >= 0)
          {
            vtable_index = offset / sizeof (gpointer);
          }

          if (right->type == ARM64_OP_IMM)
          {
            vtable_index = right->imm / sizeof (gpointer);
          }
        }

        break;
      }
      case ARM64_INS_BR:
      case ARM64_INS_BRAA:
      case ARM64_INS_BRAAZ:
      case ARM64_INS_BRAB:
      case ARM64_INS_BRABZ:
      case ARM64_INS_BLR:
      case ARM64_INS_BLRAA:
      case ARM64_INS_BLRAAZ:
      case ARM64_INS_BLRAB:
      case ARM64_INS_BLRABZ:
      {
        arm64_reg target = ops[0].reg;
        gint offset;

        end_of_thunk = TRUE;

        if (RESIN_REG_IS_TRACKED (target) &&
            (offset = vtable_offsets[RESIN_REG_INDEX (target)]) >= 0)
        {
          vtable_index = offset / sizeof (gpointer);
        }

        break;
      }
      case ARM64_INS_B:
        if (insn->detail->arm64.cc == ARM64_CC_INVALID)
          end_of_thunk = TRUE;
        break;
      case ARM64_INS_BL:
      case ARM64_INS_RET:
      case ARM64_INS_RETAA:
      case ARM64_INS_RETAB:
        end_of_thunk = TRUE;
        break;
    }

#undef RESIN_REG_IS_TRACKED
#undef RESIN_REG_INDEX
#undef RESIN_REG_IS_32BIT
#undef RESIN_PAGE_ADDRESS
  }

  cs_free (insn, 1);

  cs_close (&capstone);

  return vtable_index;
}

#else

gint
_resin_swift_api_resolver_find_vtable_index_in_thunk (gconstpointer thunk)
{
  csh capstone;
  const uint8_t * code;
  size_t size;
  uint64_t address;
  cs_insn * insn;
  gint vtable_index, vtable_offsets[X86_REG_ENDING];
  gboolean end_of_thunk;
  guint i;

  resin_cs_arch_register_native ();
  cs_open (RESIN_DEFAULT_CS_ARCH, RESIN_DEFAULT_CS_MODE, &capstone);
  cs_option (capstone, CS_OPT_DETAIL, CS_OPT_ON);

  code = thunk;
  size = 1024;
  address = GPOINTER_TO_SIZE (thunk);

  insn = cs_malloc (capstone);

  vtable_index = -1;
  for (i = 0; i != G_N_ELEMENTS (vtable_offsets); i++)
    vtable_offsets[i] = -1;
  end_of_thunk = FALSE;

  while (vtable_index == -1 && !end_of_thunk &&
      cs_disasm_iter (capstone, &code, &size, &address, insn))
  {
    const cs_x86_op * ops = insn->detail->x86.operands;

    switch (insn->id)
    {
      case X86_INS_MOV:
      {
        const cs_x86_op * dst = &ops[0];
        const cs_x86_op * src = &ops[1];

        if (dst->type != X86_OP_REG)
          break;

        if (src->type == X86_OP_REG)
        {
          vtable_offsets[dst->reg] = vtable_offsets[src->reg];
        }
        else if (resin_x86_operand_may_be_vtable_slot (src))
        {
          gboolean dereferences_slot_value = src->mem.disp == 0 &&
              src->mem.index == X86_REG_INVALID &&
              vtable_offsets[src->mem.base] != -1;

          vtable_offsets[dst->reg] = dereferences_slot_value
              ? vtable_offsets[src->mem.base]
              : src->mem.disp;
        }
        else
        {
          vtable_offsets[dst->reg] = -1;
        }

        break;
      }
      case X86_INS_MOVSXD:
      {
        const cs_x86_op * src = &ops[1];
        gint offset;

        if (src->type == X86_OP_MEM &&
            (offset = vtable_offsets[src->mem.base]) != -1)
        {
          vtable_index = offset / sizeof (gpointer);
        }

        break;
      }
      case X86_INS_JMP:
      case X86_INS_CALL:
      {
        const cs_x86_op * target = &ops[0];
        gint offset;

        end_of_thunk = TRUE;

        if (resin_x86_operand_may_be_vtable_slot (target))
        {
          vtable_index = target->mem.disp / sizeof (gpointer);
        }
        else if (target->type == X86_OP_REG &&
            (offset = vtable_offsets[target->reg]) != -1)
        {
          vtable_index = offset / sizeof (gpointer);
        }

        break;
      }
      case X86_INS_RET:
        end_of_thunk = TRUE;
        break;
    }
  }

  cs_free (insn, 1);

  cs_close (&capstone);

  return vtable_index;
}

static gboolean
resin_x86_operand_may_be_vtable_slot (const cs_x86_op * op)
{
  return op->type == X86_OP_MEM &&
      op->mem.base != X86_REG_RIP &&
      op->mem.base != X86_REG_RBP &&
      op->mem.base != X86_REG_RSP;
}

#endif

static gchar *
resin_extract_class_name (const gchar * full_name)
{
  const gchar * ch;

  if (g_str_has_prefix (full_name, "static "))
    full_name += strlen ("static ");

  ch = strstr (full_name, " : ");
  if (ch != NULL)
  {
    ch = resin_find_character_backwards (ch, '.', full_name);
    if (ch == NULL)
      return NULL;
  }
  else
  {
    const gchar * start;

    start = g_str_has_prefix (full_name, "(extension in ")
        ? full_name + strlen ("(extension in ")
        : full_name;

    ch = strchr (start, '(');
    if (ch == NULL)
      return NULL;
  }

  ch = resin_find_character_backwards (ch, '.', full_name);
  if (ch == NULL)
    return NULL;

  return g_strndup (full_name, ch - full_name);
}

static const gchar *
resin_find_character_backwards (const gchar * starting_point,
                              char needle,
                              const gchar * start)
{
  const gchar * ch = starting_point;

  while (ch != start)
  {
    ch--;
    if (*ch == needle)
      return ch;
  }

  return NULL;
}

#else

static void
resin_module_metadata_maybe_ingest_thunk (ResinModuleMetadata * self,
                                        const gchar * name,
                                        ResinAddress address)
{
}

#endif

static GArray *
resin_module_metadata_get_types (ResinModuleMetadata * self)
{
  if (self->types == NULL)
  {
    self->types = g_array_new (FALSE, FALSE, sizeof (ResinDescriptorMetadata));

    resin_module_enumerate_sections (self->module,
        resin_module_metadata_collect_type_section, self);
  }

  return self->types;
}

static gboolean
resin_module_metadata_collect_type_section (const ResinSectionDetails * details,
                                          gpointer user_data)
{
  ResinModuleMetadata * self = user_data;
  gsize n, i;
  const ResinRelativeIndirectablePtr * records;

  if (strcmp (details->name, RESIN_SWIFT_TYPES_SECTION) != 0 &&
      strcmp (details->name, RESIN_SWIFT_TYPES2_SECTION) != 0)
  {
    return TRUE;
  }

  n = details->size / sizeof (gint32);

  records = GSIZE_TO_POINTER (details->address);

  for (i = 0; i != n; i++)
  {
    if (records[i] == 0)
      continue;

    resin_module_metadata_add_descriptor (self, self->types,
        resin_resolve_relative_indirectable_ptr (&records[i]));
  }

  return TRUE;
}

static GArray *
resin_module_metadata_get_protocols (ResinModuleMetadata * self)
{
  if (self->protocols == NULL)
  {
    self->protocols =
        g_array_new (FALSE, FALSE, sizeof (ResinDescriptorMetadata));

    resin_module_enumerate_sections (self->module,
        resin_module_metadata_collect_protocol_section, self);
  }

  return self->protocols;
}

static gboolean
resin_module_metadata_collect_protocol_section (
    const ResinSectionDetails * details,
    gpointer user_data)
{
  ResinModuleMetadata * self = user_data;
  gsize n, i;
  const ResinRelativeIndirectablePtr * records;

  if (strcmp (details->name, RESIN_SWIFT_PROTOCOLS_SECTION) != 0)
    return TRUE;

  n = details->size / sizeof (gint32);

  records = GSIZE_TO_POINTER (details->address);

  for (i = 0; i != n; i++)
  {
    if (records[i] == 0)
      continue;

    resin_module_metadata_add_descriptor (self, self->protocols,
        resin_resolve_protocol_record (&records[i]));
  }

  return TRUE;
}

static void
resin_module_metadata_add_descriptor (ResinModuleMetadata * self,
                                    GArray * descriptors,
                                    const ResinContextDescriptor * cd)
{
  ResinDescriptorMetadata d;

  d.name = resin_swift_api_resolver_get_context_name (self->resolver, cd);
  d.address = RESIN_ADDRESS (cd);

  g_array_append_val (descriptors, d);
}

static GArray *
resin_module_metadata_get_conformances (ResinModuleMetadata * self)
{
  if (self->conformances == NULL)
  {
    self->conformances =
        g_array_new (FALSE, FALSE, sizeof (ResinConformanceMetadata));

    resin_module_enumerate_sections (self->module,
        resin_module_metadata_collect_conformance_section, self);
  }

  return self->conformances;
}

static gboolean
resin_module_metadata_collect_conformance_section (
    const ResinSectionDetails * details,
    gpointer user_data)
{
  ResinModuleMetadata * self = user_data;
  gsize n, i;
  const ResinRelativeIndirectablePtr * records;

  if (strcmp (details->name, RESIN_SWIFT_CONFORMANCES_SECTION) != 0)
    return TRUE;

  n = details->size / sizeof (gint32);

  records = GSIZE_TO_POINTER (details->address);

  for (i = 0; i != n; i++)
  {
    const ResinProtocolConformanceDescriptor * cd;
    const ResinContextDescriptor * protocol;
    ResinConformanceMetadata c;

    if (records[i] == 0)
      continue;

    cd = resin_resolve_relative_indirectable_ptr (&records[i]);

    protocol = resin_resolve_relative_indirectable_ptr (&cd->protocol);
    if (protocol == NULL)
      continue;

    c.type_name = resin_module_metadata_resolve_conforming_type_name (self, cd);
    if (c.type_name == NULL)
      continue;
    c.protocol_name =
        resin_swift_api_resolver_get_context_name (self->resolver, protocol);
    c.descriptor = RESIN_ADDRESS (cd);

    g_array_append_val (self->conformances, c);
  }

  return TRUE;
}

static const gchar *
resin_module_metadata_resolve_conforming_type_name (
    ResinModuleMetadata * self,
    const ResinProtocolConformanceDescriptor * cd)
{
  static ResinClassGetName class_get_name = NULL;
  gconstpointer target;

  target = resin_resolve_relative_direct_ptr (&cd->type_ref);

  switch (RESIN_CONFORMANCE_FLAGS_TYPE_REFERENCE_KIND (cd->flags))
  {
    case RESIN_TYPE_REFERENCE_DIRECT_TYPE_DESCRIPTOR:
      return resin_swift_api_resolver_get_context_name (self->resolver, target);
    case RESIN_TYPE_REFERENCE_INDIRECT_TYPE_DESCRIPTOR:
      target = resin_strip_code_pointer (*(gpointer *) target);
      if (target == NULL)
        return NULL;
      return resin_swift_api_resolver_get_context_name (self->resolver, target);
    case RESIN_TYPE_REFERENCE_DIRECT_OBJC_CLASS_NAME:
      return target;
    case RESIN_TYPE_REFERENCE_INDIRECT_OBJC_CLASS:
    {
      gpointer klass;

      if (class_get_name == NULL)
      {
        class_get_name = RESIN_POINTER_TO_FUNCPTR (ResinClassGetName,
            resin_module_find_global_export_by_name ("class_getName"));
      }

      klass = resin_strip_code_pointer (*(gpointer *) target);
      if (klass == NULL)
        return NULL;

      return class_get_name (klass);
    }
    default:
      g_assert_not_reached ();
  }

  return NULL;
}

static const gchar *
resin_swift_api_resolver_get_context_name (ResinSwiftApiResolver * self,
                                         const ResinContextDescriptor * cd)
{
  gchar * name;

  name = g_hash_table_lookup (self->context_names, cd);
  if (name == NULL)
  {
    name = resin_compute_context_descriptor_name (self, cd);
    g_hash_table_insert (self->context_names, (gpointer) cd, name);
  }

  return name;
}

static gboolean
resin_swift_api_resolver_ensure_demangler (ResinSwiftApiResolver * self)
{
  ResinModule * swift_core, * allocator;

  if (self->swift_demangle != NULL)
    return TRUE;

  swift_core = resin_process_find_module_by_name (RESIN_SWIFT_CORE_MODULE);
  if (swift_core == NULL)
    return FALSE;

#if defined (HAVE_WINDOWS)
  allocator = resin_process_find_module_by_name ("ucrtbase.dll");
#elif defined (HAVE_DARWIN)
  allocator = resin_process_find_module_by_name (
      "/usr/lib/system/libsystem_malloc.dylib");
#else
  allocator = g_object_ref (resin_process_get_libc_module ());
#endif
  self->libc_free = RESIN_POINTER_TO_FUNCPTR (ResinLibcFreeFunc,
      resin_module_find_export_by_name (allocator, "free"));
  g_object_unref (allocator);

  self->swift_demangle = RESIN_POINTER_TO_FUNCPTR (ResinSwiftDemangle,
      resin_module_find_export_by_name (swift_core, "swift_demangle"));

  g_object_unref (swift_core);

  return self->swift_demangle != NULL;
}

static gchar *
resin_swift_api_resolver_demangle (ResinSwiftApiResolver * self,
                                 const gchar * name)
{
  gchar * raw, * result;

  raw = self->swift_demangle (name, strlen (name), NULL, NULL, 0);
  if (raw == NULL)
    return NULL;

  result = g_strdup (raw);
  self->libc_free (raw);

  return result;
}

static void
resin_function_metadata_free (ResinFunctionMetadata * function)
{
  g_free (function->name);
}

static void
resin_class_parse (ResinSwiftApiResolver * resolver,
                 ResinClass * klass,
                 const ResinClassDescriptor * cd)
{
  const ResinTypeContextDescriptor * type;
  gconstpointer trailer;
  guint16 type_flags;

  memset (klass, 0, sizeof (ResinClass));

  type = &cd->type_context;

  klass->name = resin_compute_context_descriptor_name (resolver, &type->context);

  trailer = cd + 1;

  resin_skip_generic_type_trailers (&trailer, type);

  resin_skip_resilient_superclass_trailer (&trailer, type);

  resin_skip_metadata_initialization_trailers (&trailer, type);

  type_flags = RESIN_DESCRIPTOR_FLAGS_KIND_FLAGS (type->context.flags);

  if (RESIN_TYPE_FLAGS_CLASS_HAS_VTABLE (type_flags))
  {
    const ResinVTableDescriptorHeader * vth;
    const ResinMethodDescriptor * methods;

    vth = RESIN_ALIGN (trailer, ResinVTableDescriptorHeader);
    methods = RESIN_ALIGN ((const ResinMethodDescriptor *) (vth + 1),
        ResinMethodDescriptor);

    klass->methods = methods;
    klass->num_methods = vth->vtable_size;
    klass->vtable_offset = vth->vtable_offset;

    trailer = methods + vth->vtable_size;
  }

  if (RESIN_TYPE_FLAGS_CLASS_HAS_OVERRIDE_TABLE (type_flags))
  {
    const ResinOverrideTableHeader * oth;
    const ResinMethodOverrideDescriptor * overrides;

    oth = RESIN_ALIGN (trailer, ResinOverrideTableHeader);
    overrides = RESIN_ALIGN ((const ResinMethodOverrideDescriptor *) (oth + 1),
        ResinMethodOverrideDescriptor);

    klass->overrides = overrides;
    klass->num_overrides = oth->num_entries;

    trailer = overrides + oth->num_entries;
  }
}

static void
resin_class_clear (ResinClass * klass)
{
  g_free (klass->name);
}

static gconstpointer
resin_resolve_method_implementation (const ResinRelativeDirectPtr * impl,
                                   const ResinMethodDescriptor * method)
{
  gconstpointer address;

  address = resin_resolve_relative_direct_ptr (impl);
  if (address == NULL)
    return NULL;

  if (RESIN_METHOD_DESCRIPTOR_IS_ASYNC (method))
    address = resin_resolve_relative_direct_ptr (address);

  return address;
}

static gchar *
resin_compute_context_descriptor_name (ResinSwiftApiResolver * resolver,
                                     const ResinContextDescriptor * cd)
{
  GString * name;
  const ResinContextDescriptor * cur;
  gboolean reached_toplevel;

  name = g_string_sized_new (16);

  for (cur = cd, reached_toplevel = FALSE;
      cur != NULL && !reached_toplevel;
      cur = resin_resolve_relative_indirectable_ptr (&cur->parent))
  {
    ResinContextDescriptorKind kind = RESIN_DESCRIPTOR_FLAGS_KIND (cur->flags);

    switch (kind)
    {
      case RESIN_CONTEXT_DESCRIPTOR_MODULE:
      {
        const ResinModuleContextDescriptor * m =
            (const ResinModuleContextDescriptor *) cur;
        if (name->len != 0)
          g_string_prepend_c (name, '.');
        g_string_prepend (name, resin_resolve_relative_direct_ptr (&m->name));
        break;
      }
      case RESIN_CONTEXT_DESCRIPTOR_EXTENSION:
      {
        const ResinExtensionContextDescriptor * e =
            (const ResinExtensionContextDescriptor *) cur;
        GString * part;
        gchar * parent;

        part = g_string_sized_new (64);
        g_string_append (part, "(extension in ");

        parent = resin_compute_context_descriptor_name (resolver,
            resin_resolve_relative_indirectable_ptr (&cur->parent));
        g_string_append (part, parent);
        g_free (parent);

        g_string_append (part, "):");

        resin_append_demangled_context_name (resolver, part,
            resin_resolve_relative_direct_ptr (&e->extended_context));

        if (name->len != 0)
          g_string_append_c (part, '.');

        g_string_prepend (name, part->str);

        g_string_free (part, TRUE);

        reached_toplevel = TRUE;

        break;
      }
      case RESIN_CONTEXT_DESCRIPTOR_ANONYMOUS:
        break;
      case RESIN_CONTEXT_DESCRIPTOR_PROTOCOL:
      {
        const ResinProtocolDescriptor * p = (const ResinProtocolDescriptor *) cur;
        if (name->len != 0)
          g_string_prepend_c (name, '.');
        g_string_prepend (name, resin_resolve_relative_direct_ptr (&p->name));
        break;
      }
      default:
        if (kind >= RESIN_CONTEXT_DESCRIPTOR_TYPE_FIRST &&
            kind <= RESIN_CONTEXT_DESCRIPTOR_TYPE_LAST)
        {
          const ResinTypeContextDescriptor * t =
              (const ResinTypeContextDescriptor *) cur;
          if (name->len != 0)
            g_string_prepend_c (name, '.');
          g_string_prepend (name, resin_resolve_relative_direct_ptr (&t->name));
          break;
        }

        break;
    }
  }

  return g_string_free (name, FALSE);
}

static void
resin_append_demangled_context_name (ResinSwiftApiResolver * resolver,
                                   GString * result,
                                   const gchar * mangled_name)
{
  switch (mangled_name[0])
  {
    case '\x01':
    {
      const ResinContextDescriptor * cd;
      gchar * name;

      cd = resin_resolve_relative_direct_ptr (
          (const ResinRelativeDirectPtr *) (mangled_name + 1));
      name = resin_compute_context_descriptor_name (resolver, cd);
      g_string_append (result, name);
      g_free (name);

      break;
    }
    case '\x02':
    {
      const ResinContextDescriptor * cd;
      gchar * name;

      cd = resin_resolve_relative_indirect_ptr (
          (const ResinRelativeIndirectPtr *) (mangled_name + 1));
      name = resin_compute_context_descriptor_name (resolver, cd);
      g_string_append (result, name);
      g_free (name);

      break;
    }
    default:
    {
      GString * buf;
      gchar * name;

      buf = g_string_sized_new (32);
      g_string_append (buf, "$s");
      g_string_append (buf, mangled_name);

      name = resin_swift_api_resolver_demangle (resolver, buf->str);
      if (name != NULL)
      {
        g_string_append (result, name);
        g_free (name);
      }
      else
      {
        g_string_append (result, "<unsupported mangled name>");
      }

      g_string_free (buf, TRUE);

      break;
    }
  }
}

static void
resin_skip_generic_type_trailers (gconstpointer * trailer_ptr,
                                const ResinTypeContextDescriptor * t)
{
  gconstpointer trailer = *trailer_ptr;

  if (RESIN_DESCRIPTOR_FLAGS_IS_GENERIC (t->context.flags))
  {
    const ResinTypeGenericContextDescriptorHeader * th;

    th = RESIN_ALIGN (trailer, ResinTypeGenericContextDescriptorHeader);
    trailer = th + 1;

    resin_skip_generic_parts (&trailer, &th->base);
  }

  *trailer_ptr = trailer;
}

static void
resin_skip_generic_parts (gconstpointer * trailer_ptr,
                        const ResinGenericContextDescriptorHeader * h)
{
  gconstpointer trailer = *trailer_ptr;

  if (h->num_params != 0)
  {
    const ResinGenericParamDescriptor * params = trailer;
    trailer = params + h->num_params;
  }

  {
    const ResinGenericRequirementDescriptor * reqs =
        RESIN_ALIGN (trailer, ResinGenericRequirementDescriptor);
    trailer = reqs + h->num_requirements;
  }

  if (RESIN_GENERIC_DESCRIPTOR_FLAGS_HAS_TYPE_PACKS (h->flags))
  {
    const ResinGenericPackShapeHeader * sh =
        RESIN_ALIGN (trailer, ResinGenericPackShapeHeader);
    trailer = sh + 1;

    if (sh->num_packs != 0)
    {
      const ResinGenericPackShapeDescriptor * d =
          RESIN_ALIGN (trailer, ResinGenericPackShapeDescriptor);
      trailer = d + sh->num_packs;
    }
  }

  *trailer_ptr = trailer;
}

static void
resin_skip_resilient_superclass_trailer (gconstpointer * trailer_ptr,
                                       const ResinTypeContextDescriptor * t)
{
  gconstpointer trailer = *trailer_ptr;

  if (RESIN_TYPE_FLAGS_CLASS_HAS_RESILIENT_SUPERCLASS (
        RESIN_DESCRIPTOR_FLAGS_KIND_FLAGS (t->context.flags)))
  {
    const ResinResilientSuperclass * rs =
        RESIN_ALIGN (trailer, ResinResilientSuperclass);
    trailer = rs + 1;
  }

  *trailer_ptr = trailer;
}

static void
resin_skip_metadata_initialization_trailers (gconstpointer * trailer_ptr,
                                           const ResinTypeContextDescriptor * t)
{
  gconstpointer trailer = *trailer_ptr;

  switch (RESIN_TYPE_FLAGS_METADATA_INITIALIZATION_MASK (
        RESIN_DESCRIPTOR_FLAGS_KIND_FLAGS (t->context.flags)))
  {
    case RESIN_METADATA_INITIALIZATION_NONE:
      break;
    case RESIN_METADATA_INITIALIZATION_SINGLETON:
    {
      const ResinSingletonMetadataInitialization * smi =
          RESIN_ALIGN (trailer, ResinSingletonMetadataInitialization);
      trailer = smi + 1;
      break;
    }
    case RESIN_METADATA_INITIALIZATION_FOREIGN:
    {
      const ResinForeignMetadataInitialization * fmi =
          RESIN_ALIGN (trailer, ResinForeignMetadataInitialization);
      trailer = fmi + 1;
      break;
    }
  }

  *trailer_ptr = trailer;
}

static gconstpointer
resin_resolve_relative_direct_ptr (const ResinRelativeDirectPtr * delta)
{
  ResinRelativeDirectPtr val = *delta;

  if (val == 0)
    return NULL;

  return (const guint8 *) delta + val;
}

static gconstpointer
resin_resolve_relative_indirect_ptr (const ResinRelativeIndirectPtr * delta)
{
  ResinRelativeIndirectablePtr val = *delta;
  gconstpointer * target;

  target = (gconstpointer *) ((const guint8 *) delta + val);

  return resin_strip_code_pointer ((gpointer) *target);
}

static gconstpointer
resin_resolve_relative_indirectable_ptr (const ResinRelativeIndirectablePtr * delta)
{
  ResinRelativeIndirectablePtr val = *delta;
  gconstpointer * target;

  if ((val & 1) == 0)
    return resin_resolve_relative_direct_ptr (delta);

  target = (gconstpointer *) ((const guint8 *) delta + (val & ~1));

  return resin_strip_code_pointer ((gpointer) *target);
}

static gconstpointer
resin_resolve_protocol_record (const ResinRelativeIndirectablePtr * record)
{
  ResinRelativeIndirectablePtr val = *record & ~RESIN_PROTOCOL_RECORD_RESERVED_BIT;
  gconstpointer * target;

  if ((val & 1) == 0)
    return (const guint8 *) record + val;

  target = (gconstpointer *) ((const guint8 *) record + (val & ~1));

  return resin_strip_code_pointer ((gpointer) *target);
}
