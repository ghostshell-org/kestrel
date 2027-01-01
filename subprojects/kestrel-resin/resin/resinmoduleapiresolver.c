/*
 * Copyright (C) 2016-2024 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 * Copyright (C)      2020 Grant Douglas <grant@reconditorium.uk>
 * Copyright (C) 2026 Håvard Sørbø <havard@hsorbo.no>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

/**
 * ResinModuleApiResolver:
 *
 * Resolves APIs by searching exports, imports, and sections of currently loaded
 * modules.
 *
 * See [iface@Resin.ApiResolver] for more information.
 */

#include "resinmoduleapiresolver.h"

#include "resinmodulemap.h"
#include "resinprocess.h"

#include <string.h>

typedef struct _ResinModuleMetadata ResinModuleMetadata;
typedef struct _ResinFunctionMetadata ResinFunctionMetadata;
typedef struct _ResinEmitPrefixedExportContext ResinEmitPrefixedExportContext;

struct _ResinModuleApiResolver
{
  GObject parent;

  GRegex * query_pattern;

  ResinModuleMap * all_modules;
  GHashTable * module_by_name;
};

struct _ResinModuleMetadata
{
  gint ref_count;

  ResinModule * module;

  GHashTable * import_by_name;
  GHashTable * export_by_name;
  GArray * sections;
};

struct _ResinFunctionMetadata
{
  gchar * name;
  ResinAddress address;
  gchar * module;
};

struct _ResinEmitPrefixedExportContext
{
  const gchar * module_path;
  ResinFoundApiFunc func;
  gpointer user_data;
  gboolean carry_on;
};

static void resin_module_api_resolver_iface_init (gpointer g_iface,
    gpointer iface_data);
static void resin_module_api_resolver_finalize (GObject * object);
static void resin_module_api_resolver_enumerate_matches (
    ResinApiResolver * resolver, const gchar * query, ResinFoundApiFunc func,
    gpointer user_data, GError ** error);

static gboolean resin_is_prefix_pattern (const gchar * pattern);
static gboolean resin_emit_prefixed_export (const ResinExportDetails * details,
    gpointer user_data);
static gboolean resin_emit_api (const gchar * module_path, const gchar * name,
    ResinAddress address, ResinFoundApiFunc func, gpointer user_data);

static void resin_module_metadata_unref (ResinModuleMetadata * module);
static GHashTable * resin_module_metadata_get_imports (ResinModuleMetadata * self);
static GHashTable * resin_module_metadata_get_exports (ResinModuleMetadata * self);
static GArray * resin_module_metadata_get_sections (ResinModuleMetadata * self);
static gboolean resin_module_metadata_collect_import (
    const ResinImportDetails * details, gpointer user_data);
static gboolean resin_module_metadata_collect_export (
    const ResinExportDetails * details, gpointer user_data);
static gboolean resin_module_metadata_collect_section (
    const ResinSectionDetails * details, gpointer user_data);

static ResinFunctionMetadata * resin_function_metadata_new (const gchar * name,
    ResinAddress address, const gchar * module);
static void resin_function_metadata_free (ResinFunctionMetadata * function);

static void resin_section_details_free (ResinSectionDetails * self);

G_DEFINE_TYPE_EXTENDED (ResinModuleApiResolver,
                        resin_module_api_resolver,
                        G_TYPE_OBJECT,
                        0,
                        G_IMPLEMENT_INTERFACE (RESIN_TYPE_API_RESOLVER,
                            resin_module_api_resolver_iface_init))

static void
resin_module_api_resolver_class_init (ResinModuleApiResolverClass * klass)
{
  GObjectClass * object_class = G_OBJECT_CLASS (klass);

  object_class->finalize = resin_module_api_resolver_finalize;
}

static void
resin_module_api_resolver_iface_init (gpointer g_iface,
                                    gpointer iface_data)
{
  ResinApiResolverInterface * iface = g_iface;

  iface->enumerate_matches = resin_module_api_resolver_enumerate_matches;
}

static void
resin_module_api_resolver_init (ResinModuleApiResolver * self)
{
  GPtrArray * entries;
  guint i;

  self->query_pattern =
      g_regex_new ("(imports|exports|sections):(.+)!([^\\n\\r\\/]+)(\\/i)?",
          0, 0, NULL);

  self->all_modules = resin_module_map_new ();
  self->module_by_name = g_hash_table_new_full (g_str_hash, g_str_equal, NULL,
      (GDestroyNotify) resin_module_metadata_unref);
  entries = resin_module_map_get_values (self->all_modules);
  for (i = 0; i != entries->len; i++)
  {
    ResinModule * module;
    ResinModuleMetadata * meta;

    module = g_ptr_array_index (entries, i);

    meta = g_slice_new (ResinModuleMetadata);
    meta->ref_count = 2;
    meta->module = g_object_ref (module);
    meta->import_by_name = NULL;
    meta->export_by_name = NULL;
    meta->sections = NULL;

    g_hash_table_insert (self->module_by_name,
        (gpointer) resin_module_get_name (module), meta);
    g_hash_table_insert (self->module_by_name,
        (gpointer) resin_module_get_path (module), meta);
  }
}

static void
resin_module_api_resolver_finalize (GObject * object)
{
  ResinModuleApiResolver * self = RESIN_MODULE_API_RESOLVER (object);

  g_hash_table_unref (self->module_by_name);
  g_object_unref (self->all_modules);

  g_regex_unref (self->query_pattern);

  G_OBJECT_CLASS (resin_module_api_resolver_parent_class)->finalize (object);
}

/**
 * resin_module_api_resolver_new:
 *
 * Creates a new resolver that searches exports and imports of currently loaded
 * modules.
 *
 * Returns: (transfer full): the newly created resolver instance
 */
ResinApiResolver *
resin_module_api_resolver_new (void)
{
  return g_object_new (RESIN_TYPE_MODULE_API_RESOLVER, NULL);
}

static void
resin_module_api_resolver_enumerate_matches (ResinApiResolver * resolver,
                                           const gchar * query,
                                           ResinFoundApiFunc func,
                                           gpointer user_data,
                                           GError ** error)
{
  ResinModuleApiResolver * self = RESIN_MODULE_API_RESOLVER (resolver);
  GMatchInfo * query_info;
  gboolean ignore_case;
  gchar * collection, * module_query, * item_query;
  gboolean no_patterns_in_item_query;
  gchar * item_prefix = NULL;
  GPatternSpec * module_spec, * item_spec;
  GHashTableIter module_iter;
  GHashTable * seen_modules;
  gboolean carry_on;
  ResinModuleMetadata * module;

  g_regex_match (self->query_pattern, query, 0, &query_info);
  if (!g_match_info_matches (query_info))
    goto invalid_query;

  ignore_case = g_match_info_get_match_count (query_info) >= 5;

  collection = g_match_info_fetch (query_info, 1);
  module_query = g_match_info_fetch (query_info, 2);
  item_query = g_match_info_fetch (query_info, 3);

  g_match_info_free (query_info);

  if (ignore_case)
  {
    gchar * str;

    str = g_utf8_strdown (module_query, -1);
    g_free (module_query);
    module_query = str;

    str = g_utf8_strdown (item_query, -1);
    g_free (item_query);
    item_query = str;
  }

  no_patterns_in_item_query =
      !ignore_case &&
      strchr (item_query, '*') == NULL &&
      strchr (item_query, '?') == NULL;

  if (collection[0] == 'e' && !ignore_case &&
      resin_is_prefix_pattern (item_query))
  {
    item_prefix = g_strndup (item_query, strlen (item_query) - 1);
  }

  module_spec = g_pattern_spec_new (module_query);
  item_spec = g_pattern_spec_new (item_query);

  g_hash_table_iter_init (&module_iter, self->module_by_name);
  seen_modules = g_hash_table_new (NULL, NULL);
  carry_on = TRUE;

  while (carry_on &&
      g_hash_table_iter_next (&module_iter, NULL, (gpointer *) &module))
  {
    const gchar * module_name, * module_path;
    const gchar * normalized_module_name, * normalized_module_path;
    gchar * module_name_copy = NULL;
    gchar * module_path_copy = NULL;

    if (g_hash_table_contains (seen_modules, module))
      continue;
    g_hash_table_add (seen_modules, module);

    module_name = resin_module_get_name (module->module);
    module_path = resin_module_get_path (module->module);

    if (ignore_case)
    {
      module_name_copy = g_utf8_strdown (module_name, -1);
      normalized_module_name = module_name_copy;

      module_path_copy = g_utf8_strdown (module_path, -1);
      normalized_module_path = module_path_copy;
    }
    else
    {
      normalized_module_name = module_name;
      normalized_module_path = module_path;
    }

    if (g_pattern_spec_match_string (module_spec, normalized_module_name) ||
        g_pattern_spec_match_string (module_spec, normalized_module_path))
    {
      GHashTable * functions;
      GHashTableIter function_iter;
      ResinFunctionMetadata * function;

      if (collection[0] == 's')
      {
        GArray * sections;
        guint i;

        sections = resin_module_metadata_get_sections (module);
        for (i = 0; i != sections->len; i++)
        {
          const ResinSectionDetails * section = &g_array_index (sections,
              ResinSectionDetails, i);

          if (g_pattern_spec_match_string (item_spec, section->name))
          {
            ResinApiDetails details;

            details.name = g_strconcat (
                module_path,
                "!",
                section->id,
                NULL);
            details.address = section->address;
            details.size = section->size;

            carry_on = func (&details, user_data);

            g_free ((gpointer) details.name);
          }
        }

        continue;
      }

      if (collection[0] == 'e' && no_patterns_in_item_query)
      {
        ResinApiDetails details;

        details.address =
            resin_module_find_export_by_name (module->module, item_query);
        details.size = RESIN_API_SIZE_NONE;

#ifndef HAVE_WINDOWS
        if (details.address != 0)
        {
          if (resin_module_map_find (self->all_modules, details.address) !=
              module->module)
            details.address = 0;
        }
#endif

        if (details.address != 0)
        {
          details.name = g_strconcat (module_path, "!", item_query, NULL);

          carry_on = func (&details, user_data);

          g_free ((gpointer) details.name);
        }

        g_assert (module_name_copy == NULL && module_path_copy == NULL);

        continue;
      }

      if (item_prefix != NULL &&
          RESIN_MODULE_GET_IFACE (module->module)->enumerate_exports_with_prefix
              != NULL)
      {
        ResinEmitPrefixedExportContext ctx;

        ctx.module_path = module_path;
        ctx.func = func;
        ctx.user_data = user_data;
        ctx.carry_on = TRUE;

        resin_module_enumerate_exports_with_prefix (module->module, item_prefix,
            resin_emit_prefixed_export, &ctx);

        carry_on = ctx.carry_on;

        g_assert (module_name_copy == NULL && module_path_copy == NULL);

        continue;
      }

      functions = (collection[0] == 'i')
          ? resin_module_metadata_get_imports (module)
          : resin_module_metadata_get_exports (module);

      g_hash_table_iter_init (&function_iter, functions);
      while (carry_on &&
          g_hash_table_iter_next (&function_iter, NULL, (gpointer *) &function))
      {
        const gchar * function_name = function->name;
        gchar * function_name_copy = NULL;

        if (ignore_case)
        {
          function_name_copy = g_utf8_strdown (function_name, -1);
          function_name = function_name_copy;
        }

        if (g_pattern_spec_match_string (item_spec, function_name))
        {
          carry_on = resin_emit_api (
              (function->module != NULL) ? function->module : module_path,
              function->name, function->address, func, user_data);
        }

        g_free (function_name_copy);
      }
    }

    g_free (module_path_copy);
    g_free (module_name_copy);
  }

  g_hash_table_unref (seen_modules);

  g_pattern_spec_free (item_spec);
  g_pattern_spec_free (module_spec);

  g_free (item_prefix);
  g_free (item_query);
  g_free (module_query);
  g_free (collection);

  return;

invalid_query:
  {
    g_set_error (error, RESIN_ERROR, RESIN_ERROR_INVALID_ARGUMENT,
        "invalid query; format is: "
        "exports:*!open*, exports:libc.so!*, imports:notepad.exe!*, "
        "or sections:libc.so!*data*");
  }
}

static gboolean
resin_is_prefix_pattern (const gchar * pattern)
{
  gsize length = strlen (pattern);

  return length >= 2 &&
      pattern[length - 1] == '*' &&
      strcspn (pattern, "*?") == length - 1;
}

static gboolean
resin_emit_prefixed_export (const ResinExportDetails * details,
                          gpointer user_data)
{
  ResinEmitPrefixedExportContext * ctx = user_data;

  if (details->type != RESIN_EXPORT_FUNCTION)
    return TRUE;

  ctx->carry_on = resin_emit_api (ctx->module_path, details->name,
      details->address, ctx->func, ctx->user_data);

  return ctx->carry_on;
}

static gboolean
resin_emit_api (const gchar * module_path,
              const gchar * name,
              ResinAddress address,
              ResinFoundApiFunc func,
              gpointer user_data)
{
  ResinApiDetails details;
  gboolean carry_on;

  details.name = g_strconcat (module_path, "!", name, NULL);
  details.address = address;
  details.size = RESIN_API_SIZE_NONE;

  carry_on = func (&details, user_data);

  g_free ((gpointer) details.name);

  return carry_on;
}

static void
resin_module_metadata_unref (ResinModuleMetadata * meta)
{
  meta->ref_count--;
  if (meta->ref_count == 0)
  {
    if (meta->sections != NULL)
      g_array_unref (meta->sections);

    if (meta->export_by_name != NULL)
      g_hash_table_unref (meta->export_by_name);

    if (meta->import_by_name != NULL)
      g_hash_table_unref (meta->import_by_name);

    g_object_unref (meta->module);

    g_slice_free (ResinModuleMetadata, meta);
  }
}

static GHashTable *
resin_module_metadata_get_imports (ResinModuleMetadata * self)
{
  if (self->import_by_name == NULL)
  {
    self->import_by_name = g_hash_table_new_full (g_str_hash, g_str_equal,
        g_free, (GDestroyNotify) resin_function_metadata_free);
    resin_module_enumerate_imports (self->module,
        resin_module_metadata_collect_import, self->import_by_name);
  }

  return self->import_by_name;
}

static GHashTable *
resin_module_metadata_get_exports (ResinModuleMetadata * self)
{
  if (self->export_by_name == NULL)
  {
    self->export_by_name = g_hash_table_new_full (g_str_hash, g_str_equal,
        g_free, (GDestroyNotify) resin_function_metadata_free);
    resin_module_enumerate_exports (self->module,
        resin_module_metadata_collect_export, self->export_by_name);
  }

  return self->export_by_name;
}

static GArray *
resin_module_metadata_get_sections (ResinModuleMetadata * self)
{
  if (self->sections == NULL)
  {
    self->sections = g_array_new (FALSE, FALSE, sizeof (ResinSectionDetails));
    g_array_set_clear_func (self->sections,
        (GDestroyNotify) resin_section_details_free);
    resin_module_enumerate_sections (self->module,
        resin_module_metadata_collect_section, self->sections);
  }

  return self->sections;
}

static gboolean
resin_module_metadata_collect_import (const ResinImportDetails * details,
                                    gpointer user_data)
{
  GHashTable * import_by_name = user_data;

  if (details->type == RESIN_IMPORT_FUNCTION && details->address != 0)
  {
    ResinFunctionMetadata * function;

    function = resin_function_metadata_new (details->name, details->address,
        details->module);
    g_hash_table_insert (import_by_name, g_strdup (function->name), function);
  }

  return TRUE;
}

static gboolean
resin_module_metadata_collect_export (const ResinExportDetails * details,
                                    gpointer user_data)
{
  GHashTable * export_by_name = user_data;

  if (details->type == RESIN_EXPORT_FUNCTION)
  {
    ResinFunctionMetadata * function;

    function = resin_function_metadata_new (details->name, details->address,
        NULL);
    g_hash_table_insert (export_by_name, g_strdup (function->name), function);
  }

  return TRUE;
}

static gboolean
resin_module_metadata_collect_section (const ResinSectionDetails * details,
                                     gpointer user_data)
{
  GArray * sections = user_data;
  ResinSectionDetails d;

  d = *details;
  d.id = g_strdup (d.id);
  d.name = g_strdup (d.name);
  g_array_append_val (sections, d);

  return TRUE;
}

static ResinFunctionMetadata *
resin_function_metadata_new (const gchar * name,
                           ResinAddress address,
                           const gchar * module)
{
  ResinFunctionMetadata * function;

  function = g_slice_new (ResinFunctionMetadata);
  function->name = g_strdup (name);
  function->address = address;
  function->module = g_strdup (module);

  return function;
}

static void
resin_function_metadata_free (ResinFunctionMetadata * meta)
{
  g_free (meta->module);
  g_free (meta->name);

  g_slice_free (ResinFunctionMetadata, meta);
}

static void
resin_section_details_free (ResinSectionDetails * section)
{
  g_free ((gpointer) section->id);
  g_free ((gpointer) section->name);
}
