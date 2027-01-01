/*
 * Copyright (C) 2016-2022 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#ifndef __RESIN_V8_OBJECT_H__
#define __RESIN_V8_OBJECT_H__

#include "resinv8core.h"

struct ResinV8ObjectManager
{
  GHashTable * object_by_handle;
  GCancellable * cancellable;
};

template<typename O, typename M>
struct ResinV8Object
{
  v8::Global<v8::Object> * wrapper;
  O * handle;
  GCancellable * cancellable;

  ResinV8Core * core;
  M * module;

  ResinV8ObjectManager * manager;
  guint num_active_operations;
  GQueue * pending_operations;
};

template<typename O, typename M>
struct ResinV8ObjectOperation
{
  ResinV8Object<O, M> * object;
  v8::Global<v8::Function> * callback;

  ResinV8Core * core;

  v8::Global<v8::Object> * wrapper;
  ResinScriptJob * job;
  GSList * pending_dependencies;
  gsize size;
  void (* dispose) (ResinV8ObjectOperation<O, M> * op);
};

template<typename M>
struct ResinV8ModuleOperation
{
  M * module;
  GCancellable * cancellable;
  v8::Global<v8::Function> * callback;

  ResinV8Core * core;

  ResinScriptJob * job;
  gsize size;
  void (* dispose) (ResinV8ModuleOperation<M> * op);
};

G_GNUC_INTERNAL void resin_v8_object_manager_init (ResinV8ObjectManager * self);
G_GNUC_INTERNAL void resin_v8_object_manager_flush (ResinV8ObjectManager * self);
G_GNUC_INTERNAL void resin_v8_object_manager_free (ResinV8ObjectManager * self);
G_GNUC_INTERNAL gpointer _resin_v8_object_manager_add (ResinV8ObjectManager * self,
    v8::Local<v8::Object> wrapper, gpointer handle, gpointer module,
    ResinV8Core * core);
G_GNUC_INTERNAL gpointer _resin_v8_object_manager_lookup (
    ResinV8ObjectManager * self, gpointer handle);

G_GNUC_INTERNAL gpointer _resin_v8_object_operation_new (gsize size,
    gpointer opaque_object, v8::Local<v8::Value> callback, GCallback perform,
    GDestroyNotify dispose, ResinV8Core * core);
G_GNUC_INTERNAL void _resin_v8_object_operation_schedule (gpointer opaque_self);
G_GNUC_INTERNAL void _resin_v8_object_operation_schedule_when_idle (
    gpointer opaque_self, GPtrArray * dependencies);

G_GNUC_INTERNAL gpointer _resin_v8_module_operation_new (gsize size,
    gpointer module, ResinV8ObjectManager * manager,
    v8::Local<v8::Value> callback, GCallback perform, GDestroyNotify dispose,
    ResinV8Core * core);

template<typename T>
T *
resin_v8_object_get (const v8::FunctionCallbackInfo<v8::Value> & info)
{
  return (T *) info.This ()->GetAlignedPointerFromInternalField (0,
      v8::kEmbedderDataTypeTagDefault);
}

template<typename O, typename M>
ResinV8Object<O, M> *
resin_v8_object_manager_add (ResinV8ObjectManager * self,
                           v8::Local<v8::Object> wrapper,
                           O * handle,
                           M * module)
{
  return (ResinV8Object<O, M> *) _resin_v8_object_manager_add (self, wrapper,
      handle, module, module->core);
}

template<typename O, typename M>
ResinV8Object<O, M> *
resin_v8_object_manager_lookup (ResinV8ObjectManager * self,
                              O * handle)
{
  return (ResinV8Object<O, M> *) _resin_v8_object_manager_lookup (self, handle);
}

template<typename T, typename O, typename M>
T *
resin_v8_object_operation_new (ResinV8Object<O, M> * object,
                             v8::Local<v8::Value> callback,
                             void (* perform) (T * operation),
                             void (* dispose) (T * operation) = nullptr)
{
  return (T *) _resin_v8_object_operation_new (sizeof (T), object, callback,
      (GCallback) perform, (GDestroyNotify) dispose, object->core);
}

template<typename O, typename M>
void
resin_v8_object_operation_schedule (ResinV8ObjectOperation<O, M> * self)
{
  _resin_v8_object_operation_schedule (self);
}

template<typename O, typename M>
void
resin_v8_object_operation_schedule_when_idle (ResinV8ObjectOperation<O, M> * self)
{
  _resin_v8_object_operation_schedule_when_idle (self, NULL);
}

template<typename O, typename M>
void
resin_v8_object_operation_schedule_when_idle (ResinV8ObjectOperation<O, M> * self,
                                            GPtrArray * dependencies)
{
  _resin_v8_object_operation_schedule_when_idle (self, dependencies);
}

template<typename O, typename M>
void
resin_v8_object_operation_finish (ResinV8ObjectOperation<O, M> * self)
{
  resin_script_job_free (self->job);
}

template<typename T, typename M>
T *
resin_v8_module_operation_new (M * module,
                             v8::Local<v8::Value> callback,
                             void (* perform) (T * operation),
                             void (* dispose) (T * operation) = nullptr)
{
  return (T *) _resin_v8_module_operation_new (sizeof (T), module,
      &module->objects, callback, (GCallback) perform, (GDestroyNotify) dispose,
      module->core);
}

template<typename M>
void
resin_v8_module_operation_schedule (ResinV8ModuleOperation<M> * self)
{
  resin_script_job_start_on_js_thread (self->job);
}

template<typename M>
void
resin_v8_module_operation_finish (ResinV8ModuleOperation<M> * self)
{
  resin_script_job_free (self->job);
}

#endif
