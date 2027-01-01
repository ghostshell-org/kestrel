/*
 * Copyright (C) 2016-2022 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#include "resinv8object.h"

#include "resinv8scope.h"

using namespace v8;

typedef ResinV8Object<void, void> ResinV8AnyObject;
typedef ResinV8ObjectOperation<void, void> ResinV8AnyObjectOperation;
typedef ResinV8ModuleOperation<void> ResinV8AnyModuleOperation;

struct ResinV8TryScheduleIfIdleOperation : public ResinV8ObjectOperation<void, void>
{
  ResinV8AnyObjectOperation * blocked_operation;
};

static void resin_v8_object_on_weak_notify (
    const WeakCallbackInfo<ResinV8AnyObject> & info);
static void resin_v8_object_free (ResinV8AnyObject * self);

static void resin_v8_object_operation_free (ResinV8AnyObjectOperation * self);
static void resin_v8_object_operation_try_schedule_when_idle (
    ResinV8AnyObjectOperation * self);
static void resin_v8_try_schedule_if_idle_operation_perform (
    ResinV8TryScheduleIfIdleOperation * self);

static void resin_v8_module_operation_free (ResinV8AnyModuleOperation * self);

void
resin_v8_object_manager_init (ResinV8ObjectManager * self)
{
  self->object_by_handle = g_hash_table_new_full (NULL, NULL, NULL,
      (GDestroyNotify) resin_v8_object_free);
  self->cancellable = g_cancellable_new ();
}

void
resin_v8_object_manager_flush (ResinV8ObjectManager * self)
{
  auto cancellables = g_ptr_array_new_full (
      g_hash_table_size (self->object_by_handle), g_object_unref);

  GHashTableIter iter;
  ResinV8AnyObject * object;
  g_hash_table_iter_init (&iter, self->object_by_handle);
  while (g_hash_table_iter_next (&iter, NULL, (gpointer *) &object))
  {
    g_ptr_array_add (cancellables, g_object_ref (object->cancellable));
  }

  g_ptr_array_foreach (cancellables, (GFunc) g_cancellable_cancel, NULL);
  g_ptr_array_unref (cancellables);

  g_cancellable_cancel (self->cancellable);
}

void
resin_v8_object_manager_free (ResinV8ObjectManager * self)
{
  g_hash_table_remove_all (self->object_by_handle);

  g_object_unref (self->cancellable);
  g_hash_table_unref (self->object_by_handle);
}

gpointer
_resin_v8_object_manager_add (ResinV8ObjectManager * self,
                            Local<Object> wrapper,
                            gpointer handle,
                            gpointer module,
                            ResinV8Core * core)
{
  auto object = g_slice_new (ResinV8AnyObject);

  auto * w = new Global<Object> (core->isolate, wrapper);
  w->SetWeak (object, resin_v8_object_on_weak_notify,
      WeakCallbackType::kParameter);
  object->wrapper = w;
  object->handle = handle;
  object->cancellable = g_cancellable_new ();

  object->core = core;
  object->module = module;

  object->manager = self;
  object->num_active_operations = 0;
  object->pending_operations = g_queue_new ();

  wrapper->SetAlignedPointerInInternalField (0, object,
      kEmbedderDataTypeTagDefault);

  g_hash_table_insert (self->object_by_handle, handle, object);

  return object;
}

gpointer
_resin_v8_object_manager_lookup (ResinV8ObjectManager * self,
                               gpointer handle)
{
  return g_hash_table_lookup (self->object_by_handle, handle);
}

static void
resin_v8_object_on_weak_notify (
    const WeakCallbackInfo<ResinV8AnyObject> & info)
{
  HandleScope handle_scope (info.GetIsolate ());
  auto object = info.GetParameter ();
  g_hash_table_remove (object->manager->object_by_handle, object->handle);
}

static void
resin_v8_object_free (ResinV8AnyObject * self)
{
  g_assert (self->num_active_operations == 0);
  g_assert (g_queue_is_empty (self->pending_operations));
  g_queue_free (self->pending_operations);

  g_object_unref (self->cancellable);
  g_object_unref (self->handle);
  delete self->wrapper;

  g_slice_free (ResinV8AnyObject, self);
}

gpointer
_resin_v8_object_operation_new (gsize size,
                              gpointer opaque_object,
                              Local<Value> callback,
                              GCallback perform,
                              GDestroyNotify dispose,
                              ResinV8Core * core)
{
  auto object = (ResinV8AnyObject *) opaque_object;
  auto isolate = core->isolate;

  auto op = (ResinV8AnyObjectOperation *) g_slice_alloc (size);

  op->object = object;
  op->callback = new Global<Function> (isolate, callback.As<Function> ());

  op->core = core;

  op->wrapper = new Global<Object> (isolate, *object->wrapper);
  op->job = resin_script_job_new (core->scheduler, (ResinScriptJobFunc) perform, op,
      (GDestroyNotify) resin_v8_object_operation_free);
  op->pending_dependencies = NULL;
  op->size = size;
  op->dispose = (void (*) (ResinV8AnyObjectOperation * op)) dispose;

  _resin_v8_core_pin (core);

  return op;
}

static void
resin_v8_object_operation_free (ResinV8AnyObjectOperation * self)
{
  auto object = self->object;
  auto core = object->core;

  g_assert (self->pending_dependencies == NULL);

  if (self->dispose != NULL)
    self->dispose (self);

  {
    ScriptScope scope (core->script);

    delete self->wrapper;
    delete self->callback;

    if (--object->num_active_operations == 0)
    {
      auto next = g_queue_pop_head (object->pending_operations);
      if (next != NULL)
        _resin_v8_object_operation_schedule (next);
    }

    _resin_v8_core_unpin (core);
  }

  g_slice_free1 (self->size, self);
}

void
_resin_v8_object_operation_schedule (gpointer opaque_self)
{
  auto self = (ResinV8AnyObjectOperation *) opaque_self;

  self->object->num_active_operations++;
  resin_script_job_start_on_js_thread (self->job);
}

void
_resin_v8_object_operation_schedule_when_idle (gpointer opaque_self,
                                             GPtrArray * dependencies)
{
  auto self = (ResinV8AnyObjectOperation *) opaque_self;

  if (dependencies != NULL)
  {
    for (guint i = 0; i != dependencies->len; i++)
    {
      auto dependency = (ResinV8AnyObject *) g_ptr_array_index (dependencies, i);
      if (dependency->num_active_operations > 0)
      {
        auto op = resin_v8_object_operation_new (dependency, Local<Value> (),
            resin_v8_try_schedule_if_idle_operation_perform);
        op->blocked_operation = self;
        self->pending_dependencies =
            g_slist_prepend (self->pending_dependencies, op);
        resin_v8_object_operation_schedule_when_idle (op);
      }
    }
  }

  resin_v8_object_operation_try_schedule_when_idle (self);
}

static void
resin_v8_object_operation_try_schedule_when_idle (ResinV8AnyObjectOperation * self)
{
  ResinV8AnyObject * object = self->object;

  if (self->pending_dependencies != NULL)
    return;

  if (object->num_active_operations == 0)
    _resin_v8_object_operation_schedule (self);
  else
    g_queue_push_tail (object->pending_operations, self);
}

static void
resin_v8_try_schedule_if_idle_operation_perform (
    ResinV8TryScheduleIfIdleOperation * self)
{
  ResinV8AnyObjectOperation * op = self->blocked_operation;

  {
    ScriptScope scope (self->core->script);

    op->pending_dependencies = g_slist_remove (op->pending_dependencies, self);
    resin_v8_object_operation_try_schedule_when_idle (op);
  }

  resin_v8_object_operation_finish (self);
}

gpointer
_resin_v8_module_operation_new (gsize size,
                              gpointer module,
                              ResinV8ObjectManager * manager,
                              Local<Value> callback,
                              GCallback perform,
                              GDestroyNotify dispose,
                              ResinV8Core * core)
{
  auto isolate = core->isolate;

  auto op = (ResinV8AnyModuleOperation *) g_slice_alloc (size);

  op->module = module;
  op->cancellable = manager->cancellable;
  op->callback = new Global<Function> (isolate, callback.As<Function> ());

  op->core = core;

  op->job = resin_script_job_new (core->scheduler, (ResinScriptJobFunc) perform, op,
      (GDestroyNotify) resin_v8_module_operation_free);
  op->size = size;
  op->dispose = (void (*) (ResinV8AnyModuleOperation * op)) dispose;

  _resin_v8_core_pin (core);

  return op;
}

static void
resin_v8_module_operation_free (ResinV8AnyModuleOperation * self)
{
  auto core = self->core;

  if (self->dispose != NULL)
    self->dispose (self);

  {
    ScriptScope scope (core->script);

    delete self->callback;

    _resin_v8_core_unpin (core);
  }

  g_slice_free1 (self->size, self);
}
