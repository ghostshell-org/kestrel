/*
 * Copyright (C) 2008-2026 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#include "resininstancetracker.h"

#include "resininterceptor.h"
#include "resinprocess.h"

typedef enum _FunctionId FunctionId;

struct _ResinInstanceTracker
{
  GObject parent;

  gboolean disposed;

  GMutex mutex;
  GHashTable * counter_ht;
  GHashTable * instances_ht;
  ResinInterceptor * interceptor;

  gboolean is_active;
  ResinInstanceVTable vtable;

  ResinFilterInstanceTypeFunc type_filter_func;
  gpointer type_filter_func_user_data;
};

enum _FunctionId
{
  FUNCTION_ID_CREATE_INSTANCE,
  FUNCTION_ID_FREE_INSTANCE
};

#define RESIN_INSTANCE_TRACKER_LOCK() g_mutex_lock (&self->mutex)
#define RESIN_INSTANCE_TRACKER_UNLOCK() g_mutex_unlock (&self->mutex)

#define COUNTER_TABLE_GET(gtype) GPOINTER_TO_UINT (g_hash_table_lookup (\
    self->counter_ht, GUINT_TO_POINTER (gtype)))
#define COUNTER_TABLE_SET(gtype, count) g_hash_table_insert (\
    self->counter_ht, GUINT_TO_POINTER (gtype), GUINT_TO_POINTER (count))

static void resin_instance_tracker_listener_iface_init (gpointer g_iface,
    gpointer iface_data);
static void resin_instance_tracker_dispose (GObject * object);
static void resin_instance_tracker_finalize (GObject * object);

static void resin_instance_tracker_on_enter (ResinInvocationListener * listener,
    ResinInvocationContext * context);
static void resin_instance_tracker_on_leave (ResinInvocationListener * listener,
    ResinInvocationContext * context);

G_DEFINE_TYPE_EXTENDED (ResinInstanceTracker,
                        resin_instance_tracker,
                        G_TYPE_OBJECT,
                        0,
                        G_IMPLEMENT_INTERFACE (RESIN_TYPE_INVOCATION_LISTENER,
                            resin_instance_tracker_listener_iface_init))

static void
resin_instance_tracker_class_init (ResinInstanceTrackerClass * klass)
{
  GObjectClass * gobject_class = G_OBJECT_CLASS (klass);

  gobject_class->dispose = resin_instance_tracker_dispose;
  gobject_class->finalize = resin_instance_tracker_finalize;
}

static void
resin_instance_tracker_listener_iface_init (gpointer g_iface,
                                          gpointer iface_data)
{
  ResinInvocationListenerInterface * iface = g_iface;

  iface->on_enter = resin_instance_tracker_on_enter;
  iface->on_leave = resin_instance_tracker_on_leave;
}

static void
resin_instance_tracker_init (ResinInstanceTracker * self)
{
  g_mutex_init (&self->mutex);

  self->counter_ht = g_hash_table_new_full (g_direct_hash, g_direct_equal,
      NULL, NULL);
  g_assert (self->counter_ht != NULL);

  self->instances_ht = g_hash_table_new_full (g_direct_hash, g_direct_equal,
      NULL, NULL);

  self->interceptor = resin_interceptor_obtain ();
}

static void
resin_instance_tracker_dispose (GObject * object)
{
  ResinInstanceTracker * self = RESIN_INSTANCE_TRACKER (object);

  if (!self->disposed)
  {
    self->disposed = TRUE;

    if (self->is_active)
      resin_instance_tracker_end (self);

    g_object_unref (self->interceptor);

    g_hash_table_unref (self->counter_ht);
    self->counter_ht = NULL;

    g_hash_table_unref (self->instances_ht);
    self->instances_ht = NULL;
  }

  G_OBJECT_CLASS (resin_instance_tracker_parent_class)->dispose (object);
}

static void
resin_instance_tracker_finalize (GObject * object)
{
  ResinInstanceTracker * self = RESIN_INSTANCE_TRACKER (object);

  g_mutex_clear (&self->mutex);

  G_OBJECT_CLASS (resin_instance_tracker_parent_class)->finalize (object);
}

ResinInstanceTracker *
resin_instance_tracker_new (void)
{
  return g_object_new (RESIN_TYPE_INSTANCE_TRACKER, NULL);
}

static gboolean
resin_instance_tracker_fill_vtable_if_module_is_gobject (
    ResinModule * module,
    gpointer user_data)
{
  ResinInstanceTracker * self;
  ResinInstanceVTable * vtable;
  gchar * name_lowercase;

  self = RESIN_INSTANCE_TRACKER (user_data);
  vtable = &self->vtable;

  name_lowercase = g_ascii_strdown (resin_module_get_name (module), -1);

  if (g_strstr_len (name_lowercase, -1, "gobject-2.0") != NULL)
  {
#define RESIN_ASSIGN(type, field, name) \
    vtable->field = RESIN_POINTER_TO_FUNCPTR (type, \
        resin_module_find_export_by_name (module, G_STRINGIFY (name)))

    RESIN_ASSIGN (ResinCreateInstanceFunc, create_instance, g_type_create_instance);
    RESIN_ASSIGN (ResinFreeInstanceFunc, free_instance, g_type_free_instance);
    RESIN_ASSIGN (ResinTypeIdToNameFunc, type_id_to_name, g_type_name);

#undef RESIN_ASSIGN
  }

  g_free (name_lowercase);

  return TRUE;
}

void
resin_instance_tracker_begin (ResinInstanceTracker * self,
                            ResinInstanceVTable * vtable)
{
  ResinAttachOptions options = { 0, };

  g_assert (!self->is_active);

  if (vtable != NULL)
  {
    self->vtable = *vtable;
  }
  else
  {
    resin_process_enumerate_modules (
        resin_instance_tracker_fill_vtable_if_module_is_gobject, self);

    if (self->vtable.create_instance == NULL)
    {
      self->vtable.create_instance = g_type_create_instance;
      self->vtable.free_instance = g_type_free_instance;
      self->vtable.type_id_to_name = g_type_name;
    }
  }

  resin_interceptor_begin_transaction (self->interceptor);

  options.listener_function_data =
      GUINT_TO_POINTER (FUNCTION_ID_CREATE_INSTANCE);
  resin_interceptor_attach (self->interceptor,
      RESIN_FUNCPTR_TO_POINTER (self->vtable.create_instance),
      RESIN_INVOCATION_LISTENER (self), &options);

  options.listener_function_data =
      GUINT_TO_POINTER (FUNCTION_ID_FREE_INSTANCE);
  resin_interceptor_attach (self->interceptor,
      RESIN_FUNCPTR_TO_POINTER (self->vtable.free_instance),
      RESIN_INVOCATION_LISTENER (self), &options);

  resin_interceptor_end_transaction (self->interceptor);

  self->is_active = TRUE;
}

void
resin_instance_tracker_end (ResinInstanceTracker * self)
{
  g_assert (self->is_active);

  resin_interceptor_detach (self->interceptor, RESIN_INVOCATION_LISTENER (self));

  self->is_active = FALSE;
}

const ResinInstanceVTable *
resin_instance_tracker_get_current_vtable (ResinInstanceTracker * self)
{
  return &self->vtable;
}

void
resin_instance_tracker_set_type_filter_function (ResinInstanceTracker * self,
                                               ResinFilterInstanceTypeFunc filter,
                                               gpointer user_data)
{
  self->type_filter_func = filter;
  self->type_filter_func_user_data = user_data;
}

guint
resin_instance_tracker_peek_total_count (ResinInstanceTracker * self,
                                       const gchar * type_name)
{
  guint result = 0;

  if (type_name != NULL)
  {
    GType gtype = g_type_from_name (type_name);

    if (gtype != 0)
    {
      RESIN_INSTANCE_TRACKER_LOCK ();
      result = COUNTER_TABLE_GET (gtype);
      RESIN_INSTANCE_TRACKER_UNLOCK ();
    }
  }
  else
  {
    RESIN_INSTANCE_TRACKER_LOCK ();
    result = g_hash_table_size (self->instances_ht);
    RESIN_INSTANCE_TRACKER_UNLOCK ();
  }

  return result;
}

GList *
resin_instance_tracker_peek_instances (ResinInstanceTracker * self)
{
  GList * result;

  RESIN_INSTANCE_TRACKER_LOCK ();
  result = g_hash_table_get_keys (self->instances_ht);
  RESIN_INSTANCE_TRACKER_UNLOCK ();

  return result;
}

void
resin_instance_tracker_walk_instances (ResinInstanceTracker * self,
                                     ResinWalkInstanceFunc func,
                                     gpointer user_data)
{
  GHashTableIter iter;
  gpointer key, value;
  GType gobject_type;

  gobject_type = G_TYPE_OBJECT;

  RESIN_INSTANCE_TRACKER_LOCK ();

  g_hash_table_iter_init (&iter, self->instances_ht);
  while (g_hash_table_iter_next (&iter, &key, &value))
  {
    const GTypeInstance * instance = (const GTypeInstance *) key;
    GType type;
    ResinInstanceDetails details;

    type = G_TYPE_FROM_INSTANCE (instance);

    details.address = instance;
    if (g_type_is_a (type, gobject_type))
      details.ref_count = ((const GObject *) instance)->ref_count;
    else
      details.ref_count = 1;
    details.type_name = self->vtable.type_id_to_name (type);

    func (&details, user_data);
  }

  RESIN_INSTANCE_TRACKER_UNLOCK ();
}

void
resin_instance_tracker_add_instance (ResinInstanceTracker * self,
                                   gpointer instance,
                                   GType instance_type)
{
  guint count;

  if (instance_type == G_TYPE_FROM_INSTANCE (self))
    return;

  if (self->type_filter_func != NULL)
  {
    if (!self->type_filter_func (self, instance_type,
        self->type_filter_func_user_data))
    {
      return;
    }
  }

  RESIN_INSTANCE_TRACKER_LOCK ();

  g_assert (g_hash_table_lookup (self->instances_ht, instance) == NULL);
  g_hash_table_add (self->instances_ht, instance);

  count = COUNTER_TABLE_GET (instance_type);
  COUNTER_TABLE_SET (instance_type, count + 1);

  RESIN_INSTANCE_TRACKER_UNLOCK ();
}

void
resin_instance_tracker_remove_instance (ResinInstanceTracker * self,
                                      gpointer instance,
                                      GType instance_type)
{
  guint count;

  RESIN_INSTANCE_TRACKER_LOCK ();

  if (g_hash_table_remove (self->instances_ht, instance))
  {
    count = COUNTER_TABLE_GET (instance_type);
    if (count > 0)
      COUNTER_TABLE_SET (instance_type, count - 1);
  }

  RESIN_INSTANCE_TRACKER_UNLOCK ();
}

static void
resin_instance_tracker_on_enter (ResinInvocationListener * listener,
                               ResinInvocationContext * context)
{
  ResinInstanceTracker * self;
  FunctionId function_id;

  self = RESIN_INSTANCE_TRACKER (listener);
  function_id = GPOINTER_TO_INT (
      resin_invocation_context_get_listener_function_data (context));

  if (function_id == FUNCTION_ID_FREE_INSTANCE)
  {
    GTypeInstance * instance;
    GType gtype;

    instance = (GTypeInstance *)
        resin_invocation_context_get_nth_argument (context, 0);
    gtype = G_TYPE_FROM_INSTANCE (instance);

    resin_instance_tracker_remove_instance (self, instance, gtype);
  }
}

static void
resin_instance_tracker_on_leave (ResinInvocationListener * listener,
                               ResinInvocationContext * context)
{
  ResinInstanceTracker * self;
  FunctionId function_id;

  self = RESIN_INSTANCE_TRACKER (listener);
  function_id = GPOINTER_TO_INT (
      resin_invocation_context_get_listener_function_data (context));

  if (function_id == FUNCTION_ID_CREATE_INSTANCE)
  {
    GTypeInstance * instance;
    GType gtype;

    instance = (GTypeInstance *)
        resin_invocation_context_get_return_value (context);
    gtype = G_TYPE_FROM_INSTANCE (instance);

    resin_instance_tracker_add_instance (self, instance, gtype);
  }
}
