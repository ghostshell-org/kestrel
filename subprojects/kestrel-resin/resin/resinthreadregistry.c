/*
 * Copyright (C) 2025-2026 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#include "resinthreadregistry.h"

#include "resin-init.h"
#include "resincloak.h"
#include "resinthreadregistry-priv.h"

#define RESIN_THREAD_REGISTRY_LOCK(r) g_rec_mutex_lock (&(r)->mutex)
#define RESIN_THREAD_REGISTRY_UNLOCK(r) g_rec_mutex_unlock (&(r)->mutex)

typedef enum {
  RESIN_THREAD_REGISTRY_CREATED,
  RESIN_THREAD_REGISTRY_ACTIVATED,
} ResinThreadRegistryState;

struct _ResinThreadRegistry
{
  GObject parent;

  GRecMutex mutex;
  ResinThreadRegistryState state;
  GPtrArray * threads;
  ResinThreadProvider * provider;
};

enum
{
  THREAD_ADDED,
  THREAD_REMOVED,
  THREAD_RENAMED,
  LAST_SIGNAL
};

static void resin_thread_registry_dispose (GObject * object);
static void resin_thread_registry_finalize (GObject * object);

static void resin_deinit_thread_provider (void);
static void resin_deinit_thread_registry (void);

static gboolean resin_thread_is_cloaked (const ResinThreadDetails * thread);
static gboolean resin_thread_registry_index_of (ResinThreadRegistry * self,
    ResinThreadId id, guint * idx);

G_DEFINE_TYPE (ResinThreadRegistry, resin_thread_registry, G_TYPE_OBJECT)
G_DEFINE_INTERFACE (ResinThreadProvider, resin_thread_provider, G_TYPE_OBJECT)

static guint resin_thread_registry_signals[LAST_SIGNAL] = { 0, };

static ResinThreadProvider * resin_thread_provider = NULL;

static void
resin_thread_registry_class_init (ResinThreadRegistryClass * klass)
{
  GObjectClass * object_class = G_OBJECT_CLASS (klass);

  object_class->dispose = resin_thread_registry_dispose;
  object_class->finalize = resin_thread_registry_finalize;

  resin_thread_registry_signals[THREAD_ADDED] = g_signal_new ("thread-added",
      G_TYPE_FROM_CLASS (klass), G_SIGNAL_RUN_LAST, 0, NULL, NULL,
      g_cclosure_marshal_VOID__BOXED, G_TYPE_NONE, 1, RESIN_TYPE_THREAD_DETAILS);
  resin_thread_registry_signals[THREAD_REMOVED] = g_signal_new ("thread-removed",
      G_TYPE_FROM_CLASS (klass), G_SIGNAL_RUN_LAST, 0, NULL, NULL,
      g_cclosure_marshal_VOID__BOXED, G_TYPE_NONE, 1, RESIN_TYPE_THREAD_DETAILS);
  resin_thread_registry_signals[THREAD_RENAMED] = g_signal_new ("thread-renamed",
      G_TYPE_FROM_CLASS (klass), G_SIGNAL_RUN_LAST, 0, NULL, NULL,
      NULL, G_TYPE_NONE, 2, RESIN_TYPE_THREAD_DETAILS, G_TYPE_STRING);
}

static void
resin_thread_registry_init (ResinThreadRegistry * self)
{
  g_rec_mutex_init (&self->mutex);
  self->state = RESIN_THREAD_REGISTRY_CREATED;
  self->threads =
      g_ptr_array_new_full (8, (GDestroyNotify) resin_thread_details_free);

  RESIN_THREAD_REGISTRY_LOCK (self);

  if (resin_thread_provider != NULL)
  {
    self->provider = g_object_ref (resin_thread_provider);
    resin_thread_provider_activate (self->provider, self);
  }
  else
  {
    _resin_thread_registry_activate (self);
  }
  self->state = RESIN_THREAD_REGISTRY_ACTIVATED;

  RESIN_THREAD_REGISTRY_UNLOCK (self);
}

static void
resin_thread_registry_dispose (GObject * object)
{
  ResinThreadRegistry * self = RESIN_THREAD_REGISTRY (object);

  if (self->provider != NULL)
    resin_thread_provider_deactivate (self->provider);
  else
    _resin_thread_registry_deactivate (self);

  G_OBJECT_CLASS (resin_thread_registry_parent_class)->dispose (object);
}

static void
resin_thread_registry_finalize (GObject * object)
{
  ResinThreadRegistry * self = RESIN_THREAD_REGISTRY (object);

  g_clear_object (&self->provider);
  g_ptr_array_unref (self->threads);
  g_rec_mutex_clear (&self->mutex);

  G_OBJECT_CLASS (resin_thread_registry_parent_class)->finalize (object);
}

/**
 * resin_thread_registry_set_provider:
 * @provider: (nullable): provider to use instead of the built-in backend
 *
 * Makes the thread registry rely on @provider to learn about threads. Must be
 * called before the registry is first obtained.
 */
void
resin_thread_registry_set_provider (ResinThreadProvider * provider)
{
  if (resin_thread_provider == NULL)
    _resin_register_destructor (resin_deinit_thread_provider);

  g_set_object (&resin_thread_provider, provider);
}

static void
resin_deinit_thread_provider (void)
{
  g_clear_object (&resin_thread_provider);
}

/**
 * resin_thread_registry_obtain:
 *
 * Obtains the thread registry singleton.
 *
 * Returns: (transfer none): the thread registry
 */
ResinThreadRegistry *
resin_thread_registry_obtain (void)
{
  static gsize cached_result = 0;

  if (g_once_init_enter (&cached_result))
  {
    ResinThreadRegistry * registry;

    registry = g_object_new (RESIN_TYPE_THREAD_REGISTRY, NULL);

    _resin_register_early_destructor (resin_deinit_thread_registry);

    g_once_init_leave (&cached_result, GPOINTER_TO_SIZE (registry));
  }

  return GSIZE_TO_POINTER (cached_result);
}

static void
resin_deinit_thread_registry (void)
{
  g_object_unref (resin_thread_registry_obtain ());
}

/**
 * resin_thread_registry_enumerate_threads:
 * @self: thread registry
 * @func: (scope call): function called with each thread
 * @user_data: data to pass to @func
 *
 * Enumerates all registered threads.
 */
void
resin_thread_registry_enumerate_threads (ResinThreadRegistry * self,
                                       ResinFoundThreadFunc func,
                                       gpointer user_data)
{
  guint n, i;

  RESIN_THREAD_REGISTRY_LOCK (self);

  n = self->threads->len;
  for (i = 0; i != n; i++)
  {
    ResinThreadDetails * thread = g_ptr_array_index (self->threads, i);

    if (resin_thread_is_cloaked (thread))
      continue;

    if (!func (thread, user_data))
      break;
  }

  RESIN_THREAD_REGISTRY_UNLOCK (self);
}

void
resin_thread_registry_lock (ResinThreadRegistry * self)
{
  RESIN_THREAD_REGISTRY_LOCK (self);
}

void
resin_thread_registry_unlock (ResinThreadRegistry * self)
{
  RESIN_THREAD_REGISTRY_UNLOCK (self);
}

void
resin_thread_registry_register (ResinThreadRegistry * self,
                              const ResinThreadDetails * thread)
{
  gboolean being_observed;

  RESIN_THREAD_REGISTRY_LOCK (self);

  if (resin_thread_registry_index_of (self, thread->id, NULL))
    goto already_registered;

  g_ptr_array_add (self->threads, resin_thread_details_copy (thread));

  being_observed = self->state != RESIN_THREAD_REGISTRY_CREATED;

  RESIN_THREAD_REGISTRY_UNLOCK (self);

  if (being_observed && !resin_thread_is_cloaked (thread))
    g_signal_emit (self, resin_thread_registry_signals[THREAD_ADDED], 0, thread);

  return;

already_registered:
  {
    RESIN_THREAD_REGISTRY_UNLOCK (self);
    return;
  }
}

void
resin_thread_registry_unregister (ResinThreadRegistry * self,
                                ResinThreadId id)
{
  guint i;
  ResinThreadDetails * thread;

  RESIN_THREAD_REGISTRY_LOCK (self);

  if (!resin_thread_registry_index_of (self, id, &i))
    goto not_registered;

  thread = g_ptr_array_steal_index (self->threads, i);

  RESIN_THREAD_REGISTRY_UNLOCK (self);

  if (!resin_thread_is_cloaked (thread))
    g_signal_emit (self, resin_thread_registry_signals[THREAD_REMOVED], 0,
        thread);

  resin_thread_details_free (thread);

  return;

not_registered:
  {
    RESIN_THREAD_REGISTRY_UNLOCK (self);
    return;
  }
}

void
resin_thread_registry_rename (ResinThreadRegistry * self,
                            ResinThreadId id,
                            const gchar * name)
{
  guint i;
  ResinThreadDetails * existing_thread, * thread;
  gchar * previous_name;

  RESIN_THREAD_REGISTRY_LOCK (self);

  if (!resin_thread_registry_index_of (self, id, &i))
    goto not_registered;

  existing_thread = g_ptr_array_index (self->threads, i);
  previous_name = g_strdup (existing_thread->name);

  thread = g_slice_dup (ResinThreadDetails, existing_thread);
  if (name != NULL)
    thread->flags |= RESIN_THREAD_FLAGS_NAME;
  else
    thread->flags &= ~RESIN_THREAD_FLAGS_NAME;
  thread->name = g_strdup (name);
  g_ptr_array_remove_index (self->threads, i);
  g_ptr_array_insert (self->threads, i, thread);

  thread = resin_thread_details_copy (thread);

  RESIN_THREAD_REGISTRY_UNLOCK (self);

  if (!resin_thread_is_cloaked (thread))
  {
    g_signal_emit (self, resin_thread_registry_signals[THREAD_RENAMED], 0,
        thread, previous_name);
  }

  resin_thread_details_free (thread);
  g_free (previous_name);

  return;

not_registered:
  {
    RESIN_THREAD_REGISTRY_UNLOCK (self);
    return;
  }
}

static gboolean
resin_thread_is_cloaked (const ResinThreadDetails * thread)
{
  if (resin_cloak_has_thread (thread->id))
    return TRUE;

#ifdef HAVE_KESTREL_GLIB
  return (thread->flags & RESIN_THREAD_FLAGS_ENTRYPOINT_ROUTINE) != 0 &&
      thread->entrypoint.routine ==
          RESIN_ADDRESS (g_thread_get_system_entrypoint ());
#else
  return FALSE;
#endif
}

static gboolean
resin_thread_registry_index_of (ResinThreadRegistry * self,
                              ResinThreadId id,
                              guint * idx)
{
  guint n, i;

  n = self->threads->len;
  for (i = 0; i != n; i++)
  {
    ResinThreadDetails * thread = g_ptr_array_index (self->threads, i);

    if (thread->id == id)
    {
      if (idx != NULL)
        *idx = i;
      return TRUE;
    }
  }

  return FALSE;
}

static void
resin_thread_provider_default_init (ResinThreadProviderInterface * iface)
{
}

void
resin_thread_provider_activate (ResinThreadProvider * self,
                              ResinThreadRegistry * registry)
{
  RESIN_THREAD_PROVIDER_GET_IFACE (self)->activate (self, registry);
}

void
resin_thread_provider_deactivate (ResinThreadProvider * self)
{
  RESIN_THREAD_PROVIDER_GET_IFACE (self)->deactivate (self);
}
