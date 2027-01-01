/*
 * Copyright (C) 2020 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#ifndef __RESIN_QUICK_OBJECT_H__
#define __RESIN_QUICK_OBJECT_H__

#include "resinquickvalue.h"

#define RESIN_QUICK_OBJECT_OPERATION(o) ((ResinQuickObjectOperation *) (o))
#define RESIN_QUICK_MODULE_OPERATION(o) ((ResinQuickModuleOperation *) (o))

G_BEGIN_DECLS

typedef struct _ResinQuickObjectManager ResinQuickObjectManager;
typedef struct _ResinQuickObject ResinQuickObject;
typedef struct _ResinQuickObjectOperation ResinQuickObjectOperation;
typedef struct _ResinQuickModuleOperation ResinQuickModuleOperation;

typedef void (* ResinQuickObjectOperationFunc) (ResinQuickObjectOperation * op);
typedef void (* ResinQuickModuleOperationFunc) (ResinQuickModuleOperation * op);

struct _ResinQuickObjectManager
{
  gpointer module;
  ResinQuickCore * core;
  GHashTable * object_by_handle;
  GCancellable * cancellable;
};

struct _ResinQuickObject
{
  JSValue wrapper;
  gpointer handle;
  GCancellable * cancellable;

  ResinQuickCore * core;

  ResinQuickObjectManager * manager;
  guint num_active_operations;
  GQueue * pending_operations;
};

struct _ResinQuickObjectOperation
{
  ResinQuickObject * object;
  JSValue callback;

  ResinQuickCore * core;

  JSValue wrapper;
  ResinScriptJob * job;
  GSList * pending_dependencies;
  gsize size;
  ResinQuickObjectOperationFunc dispose;
};

struct _ResinQuickModuleOperation
{
  gpointer module;
  GCancellable * cancellable;
  JSValue callback;

  ResinQuickCore * core;

  ResinScriptJob * job;
  gsize size;
  ResinQuickModuleOperationFunc dispose;
};

G_GNUC_INTERNAL void _resin_quick_object_manager_init (
    ResinQuickObjectManager * self, gpointer module, ResinQuickCore * core);
G_GNUC_INTERNAL void _resin_quick_object_manager_flush (
    ResinQuickObjectManager * self);
G_GNUC_INTERNAL void _resin_quick_object_manager_free (
    ResinQuickObjectManager * self);
G_GNUC_INTERNAL gpointer _resin_quick_object_manager_add (
    ResinQuickObjectManager * self, JSContext * ctx, JSValue wrapper,
    gpointer handle);
G_GNUC_INTERNAL gpointer _resin_quick_object_manager_lookup (
    ResinQuickObjectManager * self, gpointer handle);

#define _resin_quick_object_operation_new(type, object, callback, perform, \
    dispose) _resin_quick_object_operation_alloc (sizeof (type), object, \
        callback, (ResinQuickObjectOperationFunc) perform, \
        (ResinQuickObjectOperationFunc) dispose)
G_GNUC_INTERNAL gpointer _resin_quick_object_operation_alloc (gsize size,
    ResinQuickObject * object, JSValue callback,
    ResinQuickObjectOperationFunc perform, ResinQuickObjectOperationFunc dispose);
G_GNUC_INTERNAL void _resin_quick_object_operation_schedule (gpointer self);
G_GNUC_INTERNAL void _resin_quick_object_operation_schedule_when_idle (
    gpointer self, GPtrArray * dependencies);
G_GNUC_INTERNAL void _resin_quick_object_operation_finish (
    ResinQuickObjectOperation * self);

#define _resin_quick_module_operation_new(type, module, callback, perform, \
    dispose) _resin_quick_module_operation_alloc (sizeof (type), module, \
        &(module)->objects, callback, (ResinQuickModuleOperationFunc) perform, \
        (ResinQuickModuleOperationFunc) dispose)
G_GNUC_INTERNAL gpointer _resin_quick_module_operation_alloc (gsize size,
    gpointer module, ResinQuickObjectManager * manager, JSValue callback,
    ResinQuickModuleOperationFunc perform, ResinQuickModuleOperationFunc dispose);
G_GNUC_INTERNAL void _resin_quick_module_operation_schedule (gpointer self);
G_GNUC_INTERNAL void _resin_quick_module_operation_finish (
    ResinQuickModuleOperation * self);

G_END_DECLS

#endif
