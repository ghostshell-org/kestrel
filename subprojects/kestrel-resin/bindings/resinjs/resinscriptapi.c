/*
 * Copyright (C) 2026 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#include "resinscriptapi.h"

#include "resin-init.h"
#include "resinscriptapi-priv.h"

#define RESIN_SCRIPT_API_REGISTRY_LOCK(r) g_mutex_lock (&(r)->mutex)
#define RESIN_SCRIPT_API_REGISTRY_UNLOCK(r) g_mutex_unlock (&(r)->mutex)

struct _ResinScriptApiRegistry
{
  GObject parent;

  GMutex mutex;
  GPtrArray * apis;
};

struct _ResinScriptApi
{
  gint ref_count;

  gchar * name;
  GArray * functions;
  gchar * prelude;
};

static void resin_script_api_registry_finalize (GObject * object);
static void resin_deinit_script_api_registry (void);

static void resin_script_api_free (ResinScriptApi * self);
static void resin_script_api_clear_function (ResinScriptApiFunction * function);
static ResinScriptApiType * resin_script_api_types_from_spec (const gchar * spec,
    guint * length);
static ResinScriptApiType resin_script_api_type_from_char (gchar c);

G_DEFINE_TYPE (ResinScriptApiRegistry, resin_script_api_registry, G_TYPE_OBJECT)

G_DEFINE_BOXED_TYPE (ResinScriptApi, resin_script_api, resin_script_api_ref,
    resin_script_api_unref)

static void
resin_script_api_registry_class_init (ResinScriptApiRegistryClass * klass)
{
  GObjectClass * object_class = G_OBJECT_CLASS (klass);

  object_class->finalize = resin_script_api_registry_finalize;
}

static void
resin_script_api_registry_init (ResinScriptApiRegistry * self)
{
  g_mutex_init (&self->mutex);
  self->apis = g_ptr_array_new_full (0, (GDestroyNotify) resin_script_api_unref);
}

static void
resin_script_api_registry_finalize (GObject * object)
{
  ResinScriptApiRegistry * self = RESIN_SCRIPT_API_REGISTRY (object);

  g_ptr_array_unref (self->apis);
  g_mutex_clear (&self->mutex);

  G_OBJECT_CLASS (resin_script_api_registry_parent_class)->finalize (object);
}

/**
 * resin_script_api_registry_obtain:
 *
 * Obtains the script API registry singleton, which holds the namespaces that
 * every script created from here on gets to see, in every runtime.
 *
 * Returns: (transfer none): the script API registry
 */
ResinScriptApiRegistry *
resin_script_api_registry_obtain (void)
{
  static gsize cached_result = 0;

  if (g_once_init_enter (&cached_result))
  {
    ResinScriptApiRegistry * registry;

    registry = g_object_new (RESIN_TYPE_SCRIPT_API_REGISTRY, NULL);
    _resin_register_destructor (resin_deinit_script_api_registry);

    g_once_init_leave (&cached_result, GPOINTER_TO_SIZE (registry));
  }

  return GSIZE_TO_POINTER (cached_result);
}

static void
resin_deinit_script_api_registry (void)
{
  g_object_unref (resin_script_api_registry_obtain ());
}

/**
 * resin_script_api_registry_add:
 * @self: a registry
 * @api: (transfer none): namespace to expose to scripts
 *
 * Adds a namespace, which scripts created after this point will see.
 */
void
resin_script_api_registry_add (ResinScriptApiRegistry * self,
                             ResinScriptApi * api)
{
  RESIN_SCRIPT_API_REGISTRY_LOCK (self);

  g_ptr_array_add (self->apis, resin_script_api_ref (api));

  RESIN_SCRIPT_API_REGISTRY_UNLOCK (self);
}

/**
 * resin_script_api_registry_remove:
 * @self: a registry
 * @api: (transfer none): namespace to stop exposing
 *
 * Removes a namespace. Scripts that already have it keep it.
 */
void
resin_script_api_registry_remove (ResinScriptApiRegistry * self,
                                ResinScriptApi * api)
{
  RESIN_SCRIPT_API_REGISTRY_LOCK (self);

  g_ptr_array_remove (self->apis, api);

  RESIN_SCRIPT_API_REGISTRY_UNLOCK (self);
}

GPtrArray *
_resin_script_api_registry_snapshot (ResinScriptApiRegistry * self)
{
  GPtrArray * apis;
  guint i;

  apis = g_ptr_array_new_full (0, (GDestroyNotify) resin_script_api_unref);

  RESIN_SCRIPT_API_REGISTRY_LOCK (self);

  for (i = 0; i != self->apis->len; i++)
  {
    g_ptr_array_add (apis,
        resin_script_api_ref (g_ptr_array_index (self->apis, i)));
  }

  RESIN_SCRIPT_API_REGISTRY_UNLOCK (self);

  return apis;
}

/**
 * resin_script_api_new:
 * @name: name of the namespace to expose, e.g. `Btf`
 *
 * Creates a namespace of native functions that scripts can call. Add functions
 * to it with [method@Resin.ScriptApi.add_function], then hand it to
 * [method@Resin.ScriptApiRegistry.add] to make it visible to scripts.
 *
 * Returns: (transfer full): the newly created namespace
 */
ResinScriptApi *
resin_script_api_new (const gchar * name)
{
  ResinScriptApi * api;

  api = g_slice_new (ResinScriptApi);
  api->ref_count = 1;
  api->name = g_strdup (name);
  api->functions = g_array_new (FALSE, FALSE, sizeof (ResinScriptApiFunction));
  g_array_set_clear_func (api->functions,
      (GDestroyNotify) resin_script_api_clear_function);
  api->prelude = NULL;

  return api;
}

ResinScriptApi *
resin_script_api_ref (ResinScriptApi * api)
{
  g_atomic_int_inc (&api->ref_count);

  return api;
}

void
resin_script_api_unref (ResinScriptApi * api)
{
  if (g_atomic_int_dec_and_test (&api->ref_count))
    resin_script_api_free (api);
}

static void
resin_script_api_free (ResinScriptApi * self)
{
  g_free (self->prelude);
  g_array_unref (self->functions);
  g_free (self->name);

  g_slice_free (ResinScriptApi, self);
}

static void
resin_script_api_clear_function (ResinScriptApiFunction * function)
{
  g_free (function->arg_types);
  g_free (function->name);
}

/**
 * resin_script_api_add_function:
 * @self: a namespace
 * @name: name the function is called by, e.g. `fieldOffset`
 * @arg_types: one character per argument: `t` boolean, `i` int, `u` uint,
 *             `q` int64, `Q` uint64, `n` number, `s` string, `p` pointer
 * @retval_type: what the function answers with
 * @func: (scope notified): implementation
 * @user_data: data to pass to @func
 *
 * Adds a function to the namespace.
 */
void
resin_script_api_add_function (ResinScriptApi * self,
                             const gchar * name,
                             const gchar * arg_types,
                             ResinScriptApiType retval_type,
                             ResinScriptApiFunc func,
                             gpointer user_data)
{
  ResinScriptApiFunction function;

  function.name = g_strdup (name);
  function.arg_types = resin_script_api_types_from_spec (arg_types,
      &function.arity);
  function.retval_type = retval_type;
  function.func = func;
  function.user_data = user_data;

  g_array_append_val (self->functions, function);
}

/**
 * resin_script_api_set_prelude:
 * @self: a namespace
 * @source: JavaScript run once the namespace is in place
 *
 * Sets JavaScript that runs in every script's global scope right after the
 * namespaces are installed, so an embedder can shape its native functions into
 * whatever reads best. Keep declarations out of the global scope by assigning
 * to the namespace itself.
 */
void
resin_script_api_set_prelude (ResinScriptApi * self,
                            const gchar * source)
{
  g_free (self->prelude);
  self->prelude = g_strdup (source);
}

static ResinScriptApiType *
resin_script_api_types_from_spec (const gchar * spec,
                                guint * length)
{
  ResinScriptApiType * types;
  guint n, i;

  n = (guint) strlen (spec);
  types = g_new (ResinScriptApiType, n);

  for (i = 0; i != n; i++)
    types[i] = resin_script_api_type_from_char (spec[i]);

  *length = n;

  return types;
}

static ResinScriptApiType
resin_script_api_type_from_char (gchar c)
{
  switch (c)
  {
    case 't': return RESIN_SCRIPT_API_BOOLEAN;
    case 'i': return RESIN_SCRIPT_API_INT;
    case 'u': return RESIN_SCRIPT_API_UINT;
    case 'q': return RESIN_SCRIPT_API_INT64;
    case 'Q': return RESIN_SCRIPT_API_UINT64;
    case 'n': return RESIN_SCRIPT_API_NUMBER;
    case 's': return RESIN_SCRIPT_API_STRING;
    case 'p': return RESIN_SCRIPT_API_POINTER;
    default:  g_assert_not_reached ();
  }
}

const gchar *
_resin_script_api_get_name (ResinScriptApi * self)
{
  return self->name;
}

GArray *
_resin_script_api_peek_functions (ResinScriptApi * self)
{
  return self->functions;
}

const gchar *
_resin_script_api_get_prelude (ResinScriptApi * self)
{
  return self->prelude;
}
