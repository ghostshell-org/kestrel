/*
 * Copyright (C) 2015-2026 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#include "resin/resindarwinmoduleresolver.h"

#include "resindarwin-priv.h"
#include "resinmodule-darwin.h"
#include "resin/resindarwin.h"
#include "resin/resinmoduleresolver.h"

#include <stdlib.h>
#include <mach-o/loader.h>

#define RESIN_DARWIN_MODULE_RESOLVER_LOCK(o) g_mutex_lock (&(o)->mutex)
#define RESIN_DARWIN_MODULE_RESOLVER_UNLOCK(o) g_mutex_unlock (&(o)->mutex)

enum
{
  PROP_0,
  PROP_TASK
};

static void resin_darwin_module_resolver_iface_init (gpointer g_iface,
    gpointer iface_data);
static void resin_darwin_module_resolver_dispose (GObject * object);
static void resin_darwin_module_resolver_finalize (GObject * object);
static void resin_darwin_module_resolver_get_property (GObject * object,
    guint property_id, GValue * value, GParamSpec * pspec);
static void resin_darwin_module_resolver_set_property (GObject * object,
    guint property_id, const GValue * value, GParamSpec * pspec);
static GPtrArray * resin_darwin_module_resolver_do_load (
    ResinDarwinModuleResolver * self, GError ** error);
static void resin_darwin_module_resolver_rebuild_indexes (
    ResinDarwinModuleResolver * self, GPtrArray * latest_modules);
static ResinMachoModule * resin_darwin_module_resolver_find_reexport_exporting (
    ResinDarwinModuleResolver * self, ResinMachoModule * module,
    const gchar * symbol, ResinMachoExportDetails * details);
static void resin_enqueue_unseen_reexports (ResinMachoModule * module,
    GQueue * pending, GHashTable * seen);
static ResinModule * resin_darwin_module_resolver_find_module_by_name (
    ResinModuleResolver * resolver, const gchar * name);
static ResinAddress resin_darwin_module_resolver_find_dynamic_address (
    ResinModuleResolver * resolver, const gchar * symbol);

static gint resin_macho_module_compare_base (ResinMachoModule ** lhs_module,
    ResinMachoModule ** rhs_module);
static gint resin_macho_module_compare_to_key (const ResinAddress * key_ptr,
    ResinMachoModule ** member);

G_DEFINE_TYPE_WITH_CODE (ResinDarwinModuleResolver,
                         resin_darwin_module_resolver,
                         G_TYPE_OBJECT,
                         G_IMPLEMENT_INTERFACE (RESIN_TYPE_MODULE_RESOLVER,
                             resin_darwin_module_resolver_iface_init))

static void
resin_darwin_module_resolver_class_init (ResinDarwinModuleResolverClass * klass)
{
  GObjectClass * object_class = G_OBJECT_CLASS (klass);

  object_class->dispose = resin_darwin_module_resolver_dispose;
  object_class->finalize = resin_darwin_module_resolver_finalize;
  object_class->get_property = resin_darwin_module_resolver_get_property;
  object_class->set_property = resin_darwin_module_resolver_set_property;

  g_object_class_install_property (object_class, PROP_TASK,
      g_param_spec_uint ("task", "task", "Mach task", 0, G_MAXUINT,
      MACH_PORT_NULL, G_PARAM_READWRITE | G_PARAM_CONSTRUCT_ONLY |
      G_PARAM_STATIC_STRINGS));
}

static void
resin_darwin_module_resolver_iface_init (gpointer g_iface,
                                       gpointer iface_data)
{
  ResinModuleResolverInterface * iface = g_iface;

  iface->find_module_by_name = resin_darwin_module_resolver_find_module_by_name;
  iface->find_dynamic_address =
      resin_darwin_module_resolver_find_dynamic_address;
}

static void
resin_darwin_module_resolver_init (ResinDarwinModuleResolver * self)
{
  g_mutex_init (&self->mutex);

  self->state = RESIN_DARWIN_MODULE_RESOLVER_CREATED;
}

static void
resin_darwin_module_resolver_dispose (GObject * object)
{
  ResinDarwinModuleResolver * self = RESIN_DARWIN_MODULE_RESOLVER (object);

  resin_darwin_module_resolver_set_dynamic_lookup_handler (self, NULL, NULL,
      NULL);

  if (self->load_data_destroy != NULL)
    self->load_data_destroy (self->load_data);
  self->load_func = NULL;
  self->load_data = NULL;
  self->load_data_destroy = NULL;

  g_clear_pointer (&self->module_by_name, g_hash_table_unref);
  g_clear_pointer (&self->sorted_modules, g_ptr_array_unref);
  g_clear_pointer (&self->last_modules, g_ptr_array_unref);

  G_OBJECT_CLASS (resin_darwin_module_resolver_parent_class)->dispose (object);
}

static void
resin_darwin_module_resolver_finalize (GObject * object)
{
  ResinDarwinModuleResolver * self = RESIN_DARWIN_MODULE_RESOLVER (object);

  g_free (self->sysroot);

  g_mutex_clear (&self->mutex);

  G_OBJECT_CLASS (resin_darwin_module_resolver_parent_class)->finalize (object);
}

static void
resin_darwin_module_resolver_get_property (GObject * object,
                                         guint property_id,
                                         GValue * value,
                                         GParamSpec * pspec)
{
  ResinDarwinModuleResolver * self = RESIN_DARWIN_MODULE_RESOLVER (object);

  switch (property_id)
  {
    case PROP_TASK:
      g_value_set_uint (value, self->task);
      break;
    default:
      G_OBJECT_WARN_INVALID_PROPERTY_ID (object, property_id, pspec);
  }
}

static void
resin_darwin_module_resolver_set_property (GObject * object,
                                         guint property_id,
                                         const GValue * value,
                                         GParamSpec * pspec)
{
  ResinDarwinModuleResolver * self = RESIN_DARWIN_MODULE_RESOLVER (object);

  switch (property_id)
  {
    case PROP_TASK:
      self->task = g_value_get_uint (value);
      break;
    default:
      G_OBJECT_WARN_INVALID_PROPERTY_ID (object, property_id, pspec);
  }
}

ResinDarwinModuleResolver *
resin_darwin_module_resolver_new (mach_port_t task,
                                GError ** error)
{
  ResinDarwinModuleResolver * resolver;

  resolver = g_object_new (RESIN_DARWIN_TYPE_MODULE_RESOLVER,
      "task", task,
      NULL);

  if (!resin_darwin_module_resolver_load (resolver, error))
  {
    g_object_unref (resolver);
    resolver = NULL;
  }

  return resolver;
}

ResinDarwinModuleResolver *
resin_darwin_module_resolver_new_with_loader (
    mach_port_t task,
    ResinDarwinModuleResolverLoadFunc func,
    gpointer data,
    GDestroyNotify data_destroy,
    GError ** error)
{
  ResinDarwinModuleResolver * resolver;

  resolver = g_object_new (RESIN_DARWIN_TYPE_MODULE_RESOLVER,
      "task", task,
      NULL);
  resolver->load_func = func;
  resolver->load_data = data;
  resolver->load_data_destroy = data_destroy;

  if (!resin_darwin_module_resolver_load (resolver, error))
  {
    g_object_unref (resolver);
    resolver = NULL;
  }

  return resolver;
}

gboolean
resin_darwin_module_resolver_load (ResinDarwinModuleResolver * self,
                                 GError ** error)
{
  gboolean success = FALSE;
  int pid;

  RESIN_DARWIN_MODULE_RESOLVER_LOCK (self);

  if (self->state != RESIN_DARWIN_MODULE_RESOLVER_CREATED)
    goto beach;

  if (!resin_darwin_query_ptrauth_support (self->task, &self->ptrauth_support))
    goto invalid_task;

  if (!resin_darwin_query_page_size (self->task, &self->page_size))
    goto invalid_task;

  if (self->task == mach_task_self ())
  {
    self->cpu_type = RESIN_NATIVE_CPU;
  }
  else
  {
    if (pid_for_task (self->task, &pid) != KERN_SUCCESS)
      goto invalid_task;

    if (!resin_darwin_cpu_type_from_pid (pid, &self->cpu_type))
      goto invalid_task;
  }

  if (self->load_func == NULL)
  {
    GPtrArray * modules = resin_darwin_module_resolver_do_load (self, error);
    if (modules == NULL)
      goto beach;

    self->load_func = (ResinDarwinModuleResolverLoadFunc) g_ptr_array_ref;
    self->load_data = modules;
    self->load_data_destroy = (GDestroyNotify) g_ptr_array_unref;
  }

  self->state = RESIN_DARWIN_MODULE_RESOLVER_LOADED;

  success = TRUE;
  goto beach;

invalid_task:
  {
    g_set_error (error, RESIN_ERROR, RESIN_ERROR_INVALID_ARGUMENT,
        "Process is dead");
    goto beach;
  }
beach:
  {
    RESIN_DARWIN_MODULE_RESOLVER_UNLOCK (self);

    return success;
  }
}

static GPtrArray *
resin_darwin_module_resolver_do_load (ResinDarwinModuleResolver * self,
                                    GError ** error)
{
  GPtrArray * modules;
  ResinDarwinImageSnapshot * snapshot;
  ResinDarwinImageIter iter;
  const ResinDarwinImage * image;

  snapshot = resin_darwin_snapshot_images (self->task, error);
  if (snapshot == NULL)
    return NULL;

  self->sysroot = resin_darwin_image_snapshot_infer_sysroot (snapshot);

  modules = g_ptr_array_new_full (64, g_object_unref);

  resin_darwin_image_iter_init (&iter, snapshot);
  while (resin_darwin_image_iter_next (&iter, &image))
  {
    g_ptr_array_add (modules,
        _resin_native_module_make (image->path, &image->range, self));
  }

  resin_darwin_image_snapshot_unref (snapshot);

  return modules;
}

void
resin_darwin_module_resolver_set_dynamic_lookup_handler (
    ResinDarwinModuleResolver * self,
    ResinDarwinModuleResolverLookupFunc func,
    gpointer data,
    GDestroyNotify data_destroy)
{
  if (self->lookup_dynamic_data_destroy != NULL)
    self->lookup_dynamic_data_destroy (self->lookup_dynamic_data);

  self->lookup_dynamic_func = func;
  self->lookup_dynamic_data = data;
  self->lookup_dynamic_data_destroy = data_destroy;
}

void
resin_darwin_module_resolver_fetch_modules (ResinDarwinModuleResolver * self,
                                          GPtrArray ** sorted_modules,
                                          GHashTable ** module_by_name)
{
  GPtrArray * latest;

  latest = self->load_func (self->load_data);

  RESIN_DARWIN_MODULE_RESOLVER_LOCK (self);

  if (latest == self->last_modules)
  {
    g_ptr_array_unref (latest);
  }
  else
  {
    resin_darwin_module_resolver_rebuild_indexes (self, latest);
    g_clear_pointer (&self->last_modules, g_ptr_array_unref);
    self->last_modules = latest;
  }

  if (sorted_modules != NULL)
    *sorted_modules = g_ptr_array_ref (self->sorted_modules);

  if (module_by_name != NULL)
    *module_by_name = g_hash_table_ref (self->module_by_name);

  RESIN_DARWIN_MODULE_RESOLVER_UNLOCK (self);
}

static void
resin_darwin_module_resolver_rebuild_indexes (ResinDarwinModuleResolver * self,
                                            GPtrArray * latest_modules)
{
  GPtrArray * sorted;
  GHashTable * by_name;
  gsize sysroot_length;
  guint i;

  sorted = g_ptr_array_new_full (latest_modules->len, g_object_unref);
  by_name = g_hash_table_new_full (g_str_hash, g_str_equal, g_free, NULL);

  sysroot_length = (self->sysroot != NULL) ? strlen (self->sysroot) : 0;

  for (i = 0; i != latest_modules->len; i++)
  {
    ResinModule * mod;
    const gchar * path;

    mod = g_ptr_array_index (latest_modules, i);
    path = resin_module_get_path (mod);

    g_ptr_array_add (sorted, g_object_ref (mod));

    g_hash_table_insert (by_name, g_strdup (resin_module_get_name (mod)), mod);
    g_hash_table_insert (by_name, g_strdup (path), mod);
  }

  if (sysroot_length != 0)
  {
    for (i = 0; i != latest_modules->len; i++)
    {
      ResinModule * mod;
      const gchar * path;

      mod = g_ptr_array_index (latest_modules, i);
      path = resin_module_get_path (mod);

      if (g_str_has_prefix (path, self->sysroot))
      {
        g_hash_table_insert (by_name,
            g_strdup (resin_module_get_name (mod)), mod);
        g_hash_table_insert (by_name, g_strdup (path + sysroot_length), mod);
      }
    }
  }

  g_ptr_array_sort (sorted, (GCompareFunc) resin_macho_module_compare_base);

  g_clear_pointer (&self->sorted_modules, g_ptr_array_unref);
  self->sorted_modules = sorted;

  g_clear_pointer (&self->module_by_name, g_hash_table_unref);
  self->module_by_name = by_name;
}

ResinMachoModule *
resin_darwin_module_resolver_find_macho_module_by_name (
    ResinDarwinModuleResolver * self,
    const gchar * name)
{
  ResinMachoModule * result = NULL;
  ResinModule * module;

  module = resin_darwin_module_resolver_find_module_by_name (
      RESIN_MODULE_RESOLVER (self), name);
  if (module != NULL)
  {
    result = g_object_ref (
        _resin_native_module_get_macho_module (RESIN_NATIVE_MODULE (module)));
    g_object_unref (module);
  }

  return result;
}

ResinMachoModule *
resin_darwin_module_resolver_find_macho_module_by_address (
    ResinDarwinModuleResolver * self,
    ResinAddress address)
{
  ResinMachoModule * result;
  GPtrArray * modules;
  ResinAddress bare_address;
  ResinNativeModule ** entry;

  resin_darwin_module_resolver_fetch_modules (self, &modules, NULL);

  bare_address = resin_strip_code_address (address);

  entry = bsearch (&bare_address, modules->pdata, modules->len,
      sizeof (ResinModule *), (GCompareFunc) resin_macho_module_compare_to_key);
  result = (entry != NULL)
      ? g_object_ref (_resin_native_module_get_macho_module (*entry))
      : NULL;

  g_ptr_array_unref (modules);

  return result;
}

gboolean
resin_darwin_module_resolver_find_export (ResinDarwinModuleResolver * self,
                                        ResinMachoModule * module,
                                        const gchar * symbol,
                                        ResinExportDetails * details)
{
  gchar * mangled_symbol;
  gboolean success;

  mangled_symbol = g_strconcat ("_", symbol, NULL);
  success = resin_darwin_module_resolver_find_export_by_mangled_name (self,
      module, mangled_symbol, details);
  g_free (mangled_symbol);

  return success;
}

ResinAddress
resin_darwin_module_resolver_find_export_address (ResinDarwinModuleResolver * self,
                                                ResinMachoModule * module,
                                                const gchar * symbol)
{
  ResinExportDetails details;

  if (!resin_darwin_module_resolver_find_export (self, module, symbol, &details))
    return 0;

  return details.address;
}

gboolean
resin_darwin_module_resolver_find_export_by_mangled_name (
    ResinDarwinModuleResolver * self,
    ResinMachoModule * module,
    const gchar * symbol,
    ResinExportDetails * details)
{
  gboolean success;
  ResinMachoExportDetails d;
  ResinMachoModule * reexport;

  if (resin_macho_module_resolve_export (module, symbol, &d))
  {
    return resin_darwin_module_resolver_resolve_export (self, module, &d,
        details);
  }

  if (!resin_macho_module_get_lacks_exports_for_reexports (module))
    return FALSE;

  reexport = resin_darwin_module_resolver_find_reexport_exporting (self, module,
      symbol, &d);
  if (reexport == NULL)
    return FALSE;

  success = resin_darwin_module_resolver_resolve_export (self, reexport, &d,
      details);

  g_object_unref (reexport);

  return success;
}

static ResinMachoModule *
resin_darwin_module_resolver_find_reexport_exporting (
    ResinDarwinModuleResolver * self,
    ResinMachoModule * module,
    const gchar * symbol,
    ResinMachoExportDetails * details)
{
  ResinMachoModule * result = NULL;
  GHashTable * seen;
  GQueue pending = G_QUEUE_INIT;

  seen = g_hash_table_new_full (g_str_hash, g_str_equal, g_free, NULL);

  resin_enqueue_unseen_reexports (module, &pending, seen);

  while (result == NULL && !g_queue_is_empty (&pending))
  {
    ResinMachoModule * candidate;

    candidate = resin_darwin_module_resolver_find_macho_module_by_name (self,
        g_queue_pop_head (&pending));
    if (candidate == NULL)
      continue;

    if (resin_macho_module_resolve_export (candidate, symbol, details))
    {
      result = candidate;
    }
    else
    {
      if (resin_macho_module_get_lacks_exports_for_reexports (candidate))
        resin_enqueue_unseen_reexports (candidate, &pending, seen);

      g_object_unref (candidate);
    }
  }

  g_queue_clear (&pending);
  g_hash_table_unref (seen);

  return result;
}

static void
resin_enqueue_unseen_reexports (ResinMachoModule * module,
                              GQueue * pending,
                              GHashTable * seen)
{
  GPtrArray * reexports = module->reexports;
  guint i;

  for (i = 0; i != reexports->len; i++)
  {
    const gchar * name = g_ptr_array_index (reexports, i);
    gchar * unseen_name;

    if (g_hash_table_contains (seen, name))
      continue;

    unseen_name = g_strdup (name);
    g_hash_table_add (seen, unseen_name);
    g_queue_push_tail (pending, unseen_name);
  }
}

gboolean
resin_darwin_module_resolver_resolve_export (
    ResinDarwinModuleResolver * self,
    ResinMachoModule * module,
    const ResinMachoExportDetails * export,
    ResinExportDetails * result)
{
  if ((export->flags & EXPORT_SYMBOL_FLAGS_REEXPORT) != 0)
  {
    const gchar * target_module_name;
    ResinMachoModule * target_module;
    gboolean is_reexporting_itself, success;

    target_module_name = resin_macho_module_get_dependency_by_ordinal (module,
        export->reexport_library_ordinal);
    target_module = resin_darwin_module_resolver_find_macho_module_by_name (self,
        target_module_name);
    if (target_module == NULL)
      return FALSE;

    is_reexporting_itself = (target_module == module &&
        strcmp (export->reexport_symbol, export->name) == 0);
    if (is_reexporting_itself)
    {
      /*
       * Happens with a few of the Security.framework exports on High Sierra
       * beta 4, and seems like a bug given that dlsym() crashes with a
       * stack-overflow when asked to resolve these.
       */
      success = FALSE;
    }
    else
    {
      success = resin_darwin_module_resolver_find_export_by_mangled_name (self,
          target_module, export->reexport_symbol, result);
    }

    g_object_unref (target_module);

    return success;
  }

  result->name = resin_symbol_name_from_darwin (export->name);

  switch (export->flags & RESIN_MACHO_EXPORT_KIND_MASK)
  {
    case RESIN_MACHO_EXPORT_REGULAR:
      if ((export->flags & EXPORT_SYMBOL_FLAGS_STUB_AND_RESOLVER) != 0)
      {
        /* XXX: we ignore resolver and interposing */
        result->address = module->base_address + export->stub;
      }
      else
      {
        result->address = module->base_address + export->offset;
      }
      break;
    case RESIN_MACHO_EXPORT_THREAD_LOCAL:
      result->address = module->base_address + export->offset;
      break;
    case RESIN_MACHO_EXPORT_ABSOLUTE:
      result->address = export->offset;
      break;
    default:
      g_assert_not_reached ();
      break;
  }

  result->type =
      resin_macho_module_is_address_in_text_section (module, result->address)
      ? RESIN_EXPORT_FUNCTION
      : RESIN_EXPORT_VARIABLE;

  if (result->type == RESIN_EXPORT_FUNCTION &&
      self->ptrauth_support == RESIN_PTRAUTH_SUPPORTED)
  {
    result->address = resin_sign_code_address (result->address);
  }

  result->size = -1;

  return TRUE;
}

static ResinModule *
resin_darwin_module_resolver_find_module_by_name (ResinModuleResolver * resolver,
                                                const gchar * name)
{
  ResinDarwinModuleResolver * self = RESIN_DARWIN_MODULE_RESOLVER (resolver);
  ResinModule * result;
  GHashTable * module_by_name;
  ResinNativeModule * module;

  resin_darwin_module_resolver_fetch_modules (self, NULL, &module_by_name);

  module = g_hash_table_lookup (module_by_name, name);
  if (module == NULL && g_str_has_prefix (name, "/usr/lib/system/"))
  {
    gchar * alias =
        g_strconcat ("/usr/lib/system/introspection/", name + 16, NULL);

    module = g_hash_table_lookup (module_by_name, alias);

    g_free (alias);
  }

  result = (module != NULL) ? g_object_ref (RESIN_MODULE (module)) : NULL;

  g_hash_table_unref (module_by_name);

  return result;
}

static ResinAddress
resin_darwin_module_resolver_find_dynamic_address (ResinModuleResolver * resolver,
                                                 const gchar * symbol)
{
  ResinDarwinModuleResolver * self = RESIN_DARWIN_MODULE_RESOLVER (resolver);

  if (self->lookup_dynamic_func != NULL)
    return self->lookup_dynamic_func (symbol, self->lookup_dynamic_data);

  return 0;
}

static gint
resin_macho_module_compare_base (ResinMachoModule ** lhs_module,
                               ResinMachoModule ** rhs_module)
{
  ResinAddress lhs;
  ResinAddress rhs;

  lhs = (*lhs_module)->base_address;
  rhs = (*rhs_module)->base_address;

  if (lhs < rhs)
    return -1;

  if (lhs > rhs)
    return 1;

  return 0;
}

static gint
resin_macho_module_compare_to_key (const ResinAddress * key_ptr,
                                 ResinMachoModule ** member)
{
  ResinAddress key = *key_ptr;
  ResinMachoModule * module = *member;

  if (key < module->base_address)
    return -1;

  if (key >= module->base_address + module->text_size)
    return 1;

  return 0;
}
