/*
 * Copyright (C) 2015-2017 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#ifndef __RESIN_SCRIPT_SCHEDULER_H__
#define __RESIN_SCRIPT_SCHEDULER_H__

#include <glib-object.h>
#include <resin/resindefs.h>

G_BEGIN_DECLS

#define RESIN_TYPE_SCRIPT_SCHEDULER (resin_script_scheduler_get_type ())
G_DECLARE_FINAL_TYPE (ResinScriptScheduler, resin_script_scheduler, RESIN,
    SCRIPT_SCHEDULER, GObject)

typedef struct _ResinScriptJob ResinScriptJob;
typedef void (* ResinScriptJobFunc) (gpointer data);

RESIN_API ResinScriptScheduler * resin_script_scheduler_new (void);

RESIN_API void resin_script_scheduler_enable_background_thread (
    ResinScriptScheduler * self);
RESIN_API void resin_script_scheduler_disable_background_thread (
    ResinScriptScheduler * self);
RESIN_API void resin_script_scheduler_start (ResinScriptScheduler * self);
RESIN_API void resin_script_scheduler_stop (ResinScriptScheduler * self);

RESIN_API GMainContext * resin_script_scheduler_get_js_context (
    ResinScriptScheduler * self);

RESIN_API void resin_script_scheduler_push_job_on_js_thread (
    ResinScriptScheduler * self, gint priority, ResinScriptJobFunc func,
    gpointer data, GDestroyNotify data_destroy);
RESIN_API void resin_script_scheduler_push_job_on_thread_pool (
    ResinScriptScheduler * self, ResinScriptJobFunc func, gpointer data,
    GDestroyNotify data_destroy);

RESIN_API ResinScriptJob * resin_script_job_new (ResinScriptScheduler * scheduler,
    ResinScriptJobFunc func, gpointer data, GDestroyNotify data_destroy);
RESIN_API void resin_script_job_free (ResinScriptJob * job);
RESIN_API void resin_script_job_start_on_js_thread (ResinScriptJob * job);

G_END_DECLS

#endif
