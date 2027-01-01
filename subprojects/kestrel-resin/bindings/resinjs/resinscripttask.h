/*
 * Copyright (C) 2015-2018 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#ifndef __RESIN_SCRIPT_TASK_H__
#define __RESIN_SCRIPT_TASK_H__

#include "resinscriptscheduler.h"

#include <gio/gio.h>

G_BEGIN_DECLS

#define RESIN_TYPE_SCRIPT_TASK (resin_script_task_get_type ())
G_DECLARE_FINAL_TYPE (ResinScriptTask, resin_script_task, RESIN, SCRIPT_TASK, GObject)

typedef void (* ResinScriptTaskFunc) (ResinScriptTask * task,
    gpointer source_object, gpointer task_data, GCancellable * cancellable);

G_GNUC_INTERNAL ResinScriptTask * resin_script_task_new (ResinScriptTaskFunc func,
    gpointer source_object, GCancellable * cancellable,
    GAsyncReadyCallback callback, gpointer callback_data);
G_GNUC_INTERNAL gpointer resin_script_task_get_source_object (
    ResinScriptTask * self);
G_GNUC_INTERNAL gpointer resin_script_task_get_source_tag (ResinScriptTask * self);
G_GNUC_INTERNAL void resin_script_task_set_source_tag (ResinScriptTask * self,
    gpointer source_tag);
G_GNUC_INTERNAL GMainContext * resin_script_task_get_context (
    ResinScriptTask * self);
G_GNUC_INTERNAL void resin_script_task_set_task_data (ResinScriptTask * self,
    gpointer task_data, GDestroyNotify task_data_destroy);

G_GNUC_INTERNAL void resin_script_task_return_pointer (ResinScriptTask * self,
    gpointer result, GDestroyNotify result_destroy);
G_GNUC_INTERNAL void resin_script_task_return_error (ResinScriptTask * self,
    GError * error);

G_GNUC_INTERNAL gpointer resin_script_task_propagate_pointer (
    ResinScriptTask * self, GError ** error);

G_GNUC_INTERNAL void resin_script_task_run_in_js_thread (ResinScriptTask * self,
    ResinScriptScheduler * scheduler);
G_GNUC_INTERNAL void resin_script_task_run_in_js_thread_sync (
    ResinScriptTask * self, ResinScriptScheduler * scheduler);

G_END_DECLS

#endif
