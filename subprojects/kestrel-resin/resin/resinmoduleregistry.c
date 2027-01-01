/*
 * Copyright (C) 2025-2026 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 * Copyright (C) 2026 Sam Sun <samsun@nvidia.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#include "resinmoduleregistry.h"

#include "resin-init.h"
#include "resincloak.h"
#include "resininterceptor-priv.h"
#include "resinmoduleregistry-priv.h"

#define RESIN_MODULE_REGISTRY_LOCK(r) g_rec_mutex_lock (&(r)->mutex)
#define RESIN_MODULE_REGISTRY_UNLOCK(r) g_rec_mutex_unlock (&(r)->mutex)

typedef enum {
  RESIN_MODULE_REGISTRY_CREATED,
  RESIN_MODULE_REGISTRY_ACTIVATED,
} ResinModuleRegistryState;

struct _ResinModuleRegistry
{
  GObject parent;

  GRecMutex mutex;
  ResinModuleRegistryState state;
  GPtrArray * modules;

  GMutex replay_mutex;
  GCond replay_cond;
  ResinThreadId replay_owner;
  guint replay_depth;
};

enum
{
  MODULE_ADDED,
  MODULE_REMOVED,
  LAST_SIGNAL
};

typedef enum {
  RESIN_MODULE_VISIBILITY_UNDECIDED,
  RESIN_MODULE_VISIBILITY_ANNOUNCED,
  RESIN_MODULE_VISIBILITY_CLOAKED,
} ResinModuleVisibility;

static void resin_module_registry_dispose (GObject * object);
static void resin_module_registry_finalize (GObject * object);
static void resin_module_registry_activate (ResinModuleRegistry * self);

static void resin_deinit_module_registry (void);
static void resin_deinit_rtld_notifier_offsets (void);

static void resin_module_registry_lock_outside_replay (ResinModuleRegistry * self);
static void resin_module_registry_wait_for_replay (ResinModuleRegistry * self);
static void resin_module_set_liveness (ResinModule * module,
    ResinModuleLiveness liveness);
static gboolean resin_module_removal_is_visible (ResinModule * module);
static gboolean resin_is_cloaked_module (ResinModule * module);

/**
 * ResinModuleRegistry:
 *
 * Low-level registry of the process's loaded modules, emitting signals as
 * libraries are loaded and unloaded.
 *
 * Most code should reach for the higher-level Process API, such as
 * `resin_process_enumerate_modules()`, or a [class@Resin.ModuleMap] snapshot. Use
 * the registry directly when you need to know *when* modules come and go:
 * obtain it with [method@Resin.ModuleRegistry.obtain] and connect to its
 * [signal@Resin.ModuleRegistry::module-added] and
 * [signal@Resin.ModuleRegistry::module-removed] signals. Hold
 * [method@Resin.ModuleRegistry.lock] across a sequence of operations that need a
 * stable view, and use [method@Resin.ModuleRegistry.begin_replay] to hand the
 * modules already loaded to a new observer without holding the lock while it
 * runs.
 */

/**
 * ResinModuleRegistry::module-added:
 * @self: the module registry
 * @module: the module that was loaded
 *
 * Emitted when a module is loaded into the process.
 */

/**
 * ResinModuleRegistry::module-removed:
 * @self: the module registry
 * @module: the module that was unloaded
 *
 * Emitted when a module is unloaded from the process.
 */

G_DEFINE_TYPE (ResinModuleRegistry, resin_module_registry, G_TYPE_OBJECT)

static guint resin_module_registry_signals[LAST_SIGNAL] = { 0, };
static GQuark resin_module_visibility_quark;
static GQuark resin_module_liveness_quark;

static guint * resin_rtld_notifier_offsets = NULL;
static guint resin_rtld_notifier_n_offsets = 0;

static void
resin_module_registry_class_init (ResinModuleRegistryClass * klass)
{
  GObjectClass * object_class = G_OBJECT_CLASS (klass);

  object_class->dispose = resin_module_registry_dispose;
  object_class->finalize = resin_module_registry_finalize;

  resin_module_registry_signals[MODULE_ADDED] = g_signal_new ("module-added",
      G_TYPE_FROM_CLASS (klass), G_SIGNAL_RUN_LAST, 0, NULL, NULL,
      g_cclosure_marshal_VOID__OBJECT, G_TYPE_NONE, 1, RESIN_TYPE_MODULE);
  resin_module_registry_signals[MODULE_REMOVED] = g_signal_new ("module-removed",
      G_TYPE_FROM_CLASS (klass), G_SIGNAL_RUN_LAST, 0, NULL, NULL,
      g_cclosure_marshal_VOID__OBJECT, G_TYPE_NONE, 1, RESIN_TYPE_MODULE);

  resin_module_visibility_quark =
      g_quark_from_static_string ("resin-module-visibility");
  resin_module_liveness_quark =
      g_quark_from_static_string ("resin-module-liveness");
}

static void
resin_module_registry_init (ResinModuleRegistry * self)
{
  g_rec_mutex_init (&self->mutex);
  self->state = RESIN_MODULE_REGISTRY_CREATED;
  self->modules = g_ptr_array_new_full (0, g_object_unref);

  g_mutex_init (&self->replay_mutex);
  g_cond_init (&self->replay_cond);
  self->replay_owner = RESIN_THREAD_ID_INVALID;
  self->replay_depth = 0;
}

static void
resin_module_registry_dispose (GObject * object)
{
  ResinModuleRegistry * self = RESIN_MODULE_REGISTRY (object);

  RESIN_MODULE_REGISTRY_LOCK (self);

  _resin_module_registry_deactivate (self);

  g_ptr_array_unref (self->modules);
  self->modules = g_ptr_array_new_full (0, g_object_unref);

  RESIN_MODULE_REGISTRY_UNLOCK (self);

  G_OBJECT_CLASS (resin_module_registry_parent_class)->dispose (object);
}

static void
resin_module_registry_finalize (GObject * object)
{
  ResinModuleRegistry * self = RESIN_MODULE_REGISTRY (object);

  g_cond_clear (&self->replay_cond);
  g_mutex_clear (&self->replay_mutex);

  g_ptr_array_unref (self->modules);
  g_rec_mutex_clear (&self->mutex);

  G_OBJECT_CLASS (resin_module_registry_parent_class)->finalize (object);
}

/**
 * resin_module_registry_obtain:
 *
 * Obtains the module registry singleton.
 *
 * Returns: (transfer none): the module registry
 */
ResinModuleRegistry *
resin_module_registry_obtain (void)
{
  ResinModuleRegistry * registry;
  static gsize cached_result = 0;
  gboolean activate = FALSE;

  if (g_once_init_enter (&cached_result))
  {
    ResinModuleRegistry * registry;

    registry = g_object_new (RESIN_TYPE_MODULE_REGISTRY, NULL);
    _resin_register_early_destructor (resin_deinit_module_registry);

    RESIN_MODULE_REGISTRY_LOCK (registry);

    activate = TRUE;

    g_once_init_leave (&cached_result, GPOINTER_TO_SIZE (registry));
  }

  registry = GSIZE_TO_POINTER (cached_result);

  if (activate)
  {
    resin_module_registry_activate (registry);

    RESIN_MODULE_REGISTRY_UNLOCK (registry);
  }

  return registry;
}

static void
resin_module_registry_activate (ResinModuleRegistry * self)
{
  _resin_module_registry_activate (self);
  self->state = RESIN_MODULE_REGISTRY_ACTIVATED;
}

static void
resin_deinit_module_registry (void)
{
  g_object_unref (resin_module_registry_obtain ());
}

/**
 * resin_module_registry_set_rtld_notifier_offsets:
 * @offsets: (array length=n_offsets) (element-type guint): offsets, relative to
 *           the dynamic linker base, of call sites that invoke the rtld notifier
 * @n_offsets: number of entries in @offsets
 *
 * Overrides the dynamic-linker notifier hook location(s) used when the registry
 * is activated. Instead of hooking the well-known notifier stub, Kestrel hooks the
 * given call sites, each computed as the dynamic linker base plus an offset.
 *
 * Must be called before the first resin_module_registry_obtain(), as activation
 * (and thus notifier hooking) happens on first obtain.
 */
void
resin_module_registry_set_rtld_notifier_offsets (const guint * offsets,
                                               guint n_offsets)
{
  static gsize registered = FALSE;

  if (g_once_init_enter (&registered))
  {
    _resin_register_destructor (resin_deinit_rtld_notifier_offsets);

    g_once_init_leave (&registered, TRUE);
  }

  g_free (resin_rtld_notifier_offsets);

  resin_rtld_notifier_offsets = (n_offsets != 0)
      ? g_memdup2 (offsets, n_offsets * sizeof (guint))
      : NULL;
  resin_rtld_notifier_n_offsets = n_offsets;
}

static void
resin_deinit_rtld_notifier_offsets (void)
{
  g_free (resin_rtld_notifier_offsets);
}

const guint *
_resin_module_registry_get_rtld_notifier_offsets (guint * n_offsets)
{
  *n_offsets = resin_rtld_notifier_n_offsets;
  return resin_rtld_notifier_offsets;
}

GPtrArray *
_resin_module_registry_get_modules (ResinModuleRegistry * self)
{
  GPtrArray * result;

  RESIN_MODULE_REGISTRY_LOCK (self);

  result = g_ptr_array_ref (self->modules);

  RESIN_MODULE_REGISTRY_UNLOCK (self);

  return result;
}

/**
 * resin_module_registry_enumerate_modules:
 * @self: module registry
 * @func: (scope call): function called with each #ResinModule
 * @user_data: data to pass to @func
 *
 * Enumerates all registered modules.
 */
void
resin_module_registry_enumerate_modules (ResinModuleRegistry * self,
                                       ResinFoundModuleFunc func,
                                       gpointer user_data)
{
  guint n, i;

  RESIN_MODULE_REGISTRY_LOCK (self);

  n = self->modules->len;
  for (i = 0; i != n; i++)
  {
    ResinModule * mod = g_ptr_array_index (self->modules, i);

    if (resin_is_cloaked_module (mod))
      continue;

    if (!func (mod, user_data))
      break;
  }

  RESIN_MODULE_REGISTRY_UNLOCK (self);
}

/**
 * resin_module_registry_lock:
 * @self: module registry
 *
 * Acquires the registry lock, preventing concurrent modification while held.
 * Use this to keep the module set stable across several operations, for example
 * while holding on to a #ResinModule obtained from it. Balance with
 * [method@Resin.ModuleRegistry.unlock]. Enumeration already takes the lock
 * internally. Waits while another thread is replaying modules, see
 * [method@Resin.ModuleRegistry.begin_replay].
 */
void
resin_module_registry_lock (ResinModuleRegistry * self)
{
  resin_module_registry_lock_outside_replay (self);
}

/**
 * resin_module_registry_unlock:
 * @self: module registry
 *
 * Releases the registry lock acquired with [method@Resin.ModuleRegistry.lock].
 */
void
resin_module_registry_unlock (ResinModuleRegistry * self)
{
  RESIN_MODULE_REGISTRY_UNLOCK (self);
}

/**
 * resin_module_registry_begin_replay:
 * @self: module registry
 *
 * Acquires the registry lock like [method@Resin.ModuleRegistry.lock], and makes
 * the calling thread the one replaying modules until the matching
 * [method@Resin.ModuleRegistry.end_replay]. Use this to connect to the signals
 * and take the modules already loaded under the lock, then release it with
 * [method@Resin.ModuleRegistry.unlock] before handing them to the observer.
 *
 * Until the replay ends, signals for modules loaded or unloaded on other
 * threads, and [method@Resin.ModuleRegistry.lock] on other threads, wait for it,
 * so the observer sees them after the replay and before the loading thread
 * goes on. Enumeration and lookups do not wait. Replays nest, and only one
 * thread replays at a time.
 */
void
resin_module_registry_begin_replay (ResinModuleRegistry * self)
{
  resin_module_registry_lock_outside_replay (self);

  g_mutex_lock (&self->replay_mutex);
  self->replay_owner = resin_process_get_current_thread_id ();
  self->replay_depth++;
  g_mutex_unlock (&self->replay_mutex);
}

/**
 * resin_module_registry_end_replay:
 * @self: module registry
 *
 * Ends a replay started with [method@Resin.ModuleRegistry.begin_replay], letting
 * the signals and lock holders waiting for it go on.
 */
void
resin_module_registry_end_replay (ResinModuleRegistry * self)
{
  g_mutex_lock (&self->replay_mutex);

  self->replay_depth--;
  if (self->replay_depth == 0)
  {
    self->replay_owner = RESIN_THREAD_ID_INVALID;
    g_cond_broadcast (&self->replay_cond);
  }

  g_mutex_unlock (&self->replay_mutex);
}

static void
resin_module_registry_lock_outside_replay (ResinModuleRegistry * self)
{
  ResinThreadId current_thread;

  current_thread = resin_process_get_current_thread_id ();

  RESIN_MODULE_REGISTRY_LOCK (self);
  g_mutex_lock (&self->replay_mutex);

  while (self->replay_owner != RESIN_THREAD_ID_INVALID &&
      self->replay_owner != current_thread)
  {
    RESIN_MODULE_REGISTRY_UNLOCK (self);
    g_cond_wait (&self->replay_cond, &self->replay_mutex);
    g_mutex_unlock (&self->replay_mutex);

    RESIN_MODULE_REGISTRY_LOCK (self);
    g_mutex_lock (&self->replay_mutex);
  }

  g_mutex_unlock (&self->replay_mutex);
}

static void
resin_module_registry_wait_for_replay (ResinModuleRegistry * self)
{
  ResinThreadId current_thread;

  current_thread = resin_process_get_current_thread_id ();

  g_mutex_lock (&self->replay_mutex);

  while (self->replay_owner != RESIN_THREAD_ID_INVALID &&
      self->replay_owner != current_thread)
  {
    g_cond_wait (&self->replay_cond, &self->replay_mutex);
  }

  g_mutex_unlock (&self->replay_mutex);
}

void
_resin_module_registry_reset (ResinModuleRegistry * self)
{
  guint i;

  RESIN_MODULE_REGISTRY_LOCK (self);

  for (i = 0; i != self->modules->len; i++)
  {
    resin_module_set_liveness (g_ptr_array_index (self->modules, i),
        RESIN_MODULE_LIVENESS_UNTRACKED);
  }

  g_ptr_array_remove_range (self->modules, 0, self->modules->len);

  RESIN_MODULE_REGISTRY_UNLOCK (self);
}

void
_resin_module_registry_register (ResinModuleRegistry * self,
                               ResinModule * mod)
{
  gboolean being_observed;
  GPtrArray * modules;
  gboolean announce;

  RESIN_MODULE_REGISTRY_LOCK (self);

  being_observed = self->state != RESIN_MODULE_REGISTRY_CREATED;

  modules = being_observed
      ? g_ptr_array_copy (self->modules, (GCopyFunc) g_object_ref, NULL)
      : self->modules;
  g_ptr_array_add (modules, g_object_ref (mod));
  resin_module_set_liveness (mod, RESIN_MODULE_LIVENESS_LOADED);

  announce = FALSE;
  if (being_observed)
  {
    g_ptr_array_unref (self->modules);
    self->modules = modules;

    announce = !resin_is_cloaked_module (mod);
    g_object_set_qdata (G_OBJECT (mod), resin_module_visibility_quark,
        GINT_TO_POINTER (announce
            ? RESIN_MODULE_VISIBILITY_ANNOUNCED
            : RESIN_MODULE_VISIBILITY_CLOAKED));
  }

  RESIN_MODULE_REGISTRY_UNLOCK (self);

  if (announce)
  {
    resin_module_registry_wait_for_replay (self);
    g_signal_emit (self, resin_module_registry_signals[MODULE_ADDED], 0, mod);
  }
}

void
_resin_module_registry_unregister (ResinModuleRegistry * self,
                                 ResinAddress base_address)
{
  gboolean being_observed;
  GPtrArray * modules;
  ResinModule * mod;
  guint i;

  RESIN_MODULE_REGISTRY_LOCK (self);

  being_observed = self->state != RESIN_MODULE_REGISTRY_CREATED;

  modules = being_observed
      ? g_ptr_array_copy (self->modules, (GCopyFunc) g_object_ref, NULL)
      : self->modules;

  mod = NULL;
  for (i = 0; i != self->modules->len; i++)
  {
    ResinModule * candidate = g_ptr_array_index (self->modules, i);

    if (resin_module_get_range (candidate)->base_address == base_address)
    {
      mod = g_object_ref (candidate);
      g_ptr_array_remove_index (modules, i);
      break;
    }
  }
  g_assert (mod != NULL);

  resin_module_set_liveness (mod, RESIN_MODULE_LIVENESS_UNLOADED);

  if (being_observed)
  {
    g_ptr_array_unref (self->modules);
    self->modules = modules;
  }

  RESIN_MODULE_REGISTRY_UNLOCK (self);

  _resin_interceptor_forget_all_hooks_in_range (resin_module_get_range (mod));

  if (being_observed && resin_module_removal_is_visible (mod))
  {
    resin_module_registry_wait_for_replay (self);
    g_signal_emit (self, resin_module_registry_signals[MODULE_REMOVED], 0, mod);
  }

  g_object_unref (mod);
}

ResinModuleLiveness
_resin_module_registry_query_liveness (ResinModule * module)
{
  return GPOINTER_TO_INT (g_object_get_qdata (G_OBJECT (module),
      resin_module_liveness_quark));
}

static void
resin_module_set_liveness (ResinModule * module,
                         ResinModuleLiveness liveness)
{
  g_object_set_qdata (G_OBJECT (module), resin_module_liveness_quark,
      GINT_TO_POINTER (liveness));
}

static gboolean
resin_module_removal_is_visible (ResinModule * module)
{
  ResinModuleVisibility visibility;

  visibility = GPOINTER_TO_INT (g_object_get_qdata (G_OBJECT (module),
      resin_module_visibility_quark));

  if (visibility == RESIN_MODULE_VISIBILITY_UNDECIDED)
    return !resin_is_cloaked_module (module);

  return visibility == RESIN_MODULE_VISIBILITY_ANNOUNCED;
}

static gboolean
resin_is_cloaked_module (ResinModule * module)
{
  const ResinMemoryRange * range;

  range = resin_module_get_range (module);

  return resin_cloak_has_range_containing (range->base_address);
}
