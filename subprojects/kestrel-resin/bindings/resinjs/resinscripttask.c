/*
 * Copyright (C) 2015-2018 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#include "resinscripttask.h"

struct _ResinScriptTask
{
  GObject parent;

  gboolean disposed;

  ResinScriptTaskFunc func;
  gpointer source_object;
  gpointer source_tag;
  GCancellable * cancellable;
  GAsyncReadyCallback callback;
  gpointer callback_data;
  gpointer task_data;
  GDestroyNotify task_data_destroy;

  GMainContext * context;

  gboolean synchronous;
  GMutex mutex;
  GCond cond;

  volatile gboolean completed;
  gpointer result;
  GDestroyNotify result_destroy;
  GError * error;
};

static void resin_script_task_iface_init (GAsyncResultIface * iface);
static void resin_script_task_dispose (GObject * obj);
static void resin_script_task_finalize (GObject * obj);

static gpointer resin_script_task_get_user_data (GAsyncResult * res);
static GObject * resin_script_task_ref_source_object (GAsyncResult * res);
static gboolean resin_script_task_is_tagged (GAsyncResult * res,
    gpointer source_tag);

static void resin_script_task_return (ResinScriptTask * self);

static gboolean resin_script_task_propagate_error (ResinScriptTask * self,
    GError ** error);

static void resin_script_task_run (ResinScriptTask * self);
static void resin_script_task_wait_until_requester_parked (ResinScriptTask * self);
static gboolean resin_script_task_complete (ResinScriptTask * self);

G_DEFINE_TYPE_EXTENDED (ResinScriptTask,
                        resin_script_task,
                        G_TYPE_OBJECT,
                        0,
                        G_IMPLEMENT_INTERFACE (G_TYPE_ASYNC_RESULT,
                            resin_script_task_iface_init))

static void
resin_script_task_class_init (ResinScriptTaskClass * klass)
{
  GObjectClass * object_class = G_OBJECT_CLASS (klass);

  object_class->dispose = resin_script_task_dispose;
  object_class->finalize = resin_script_task_finalize;
}

static void
resin_script_task_iface_init (GAsyncResultIface * iface)
{
  iface->get_user_data = resin_script_task_get_user_data;
  iface->get_source_object = resin_script_task_ref_source_object;
  iface->is_tagged = resin_script_task_is_tagged;
}

static void
resin_script_task_init (ResinScriptTask * self)
{
}

static void
resin_script_task_dispose (GObject * obj)
{
  ResinScriptTask * self = RESIN_SCRIPT_TASK (obj);

  if (!self->disposed)
  {
    self->disposed = TRUE;

    g_main_context_unref (self->context);
    self->context = NULL;

    g_clear_object (&self->cancellable);

    g_clear_object (&self->source_object);
  }

  G_OBJECT_CLASS (resin_script_task_parent_class)->dispose (obj);
}

static void
resin_script_task_finalize (GObject * obj)
{
  ResinScriptTask * self = RESIN_SCRIPT_TASK (obj);

  if (self->error != NULL)
    g_error_free (self->error);

  if (self->result_destroy != NULL)
    self->result_destroy (self->result);

  if (self->task_data_destroy != NULL)
    self->task_data_destroy (self->task_data);

  G_OBJECT_CLASS (resin_script_task_parent_class)->finalize (obj);
}

ResinScriptTask *
resin_script_task_new (ResinScriptTaskFunc func,
                     gpointer source_object,
                     GCancellable * cancellable,
                     GAsyncReadyCallback callback,
                     gpointer callback_data)
{
  ResinScriptTask * task;

  task = g_object_new (RESIN_TYPE_SCRIPT_TASK, NULL);

  task->func = func;
  task->source_object =
      (source_object != NULL) ? g_object_ref (source_object) : NULL;
  task->cancellable =
      (cancellable != NULL) ? g_object_ref (cancellable) : NULL;
  task->callback = callback;
  task->callback_data = callback_data;

  task->context = g_main_context_ref_thread_default ();

  return task;
}

static gpointer
resin_script_task_get_user_data (GAsyncResult * res)
{
  return RESIN_SCRIPT_TASK (res)->callback_data;
}

static GObject *
resin_script_task_ref_source_object (GAsyncResult * res)
{
  ResinScriptTask * self = RESIN_SCRIPT_TASK (res);

  if (self->source_object == NULL)
    return NULL;

  return g_object_ref (self->source_object);
}

static gboolean
resin_script_task_is_tagged (GAsyncResult * res,
                           gpointer source_tag)
{
  return RESIN_SCRIPT_TASK (res)->source_tag == source_tag;
}

gpointer
resin_script_task_get_source_object (ResinScriptTask * self)
{
  return self->source_object;
}

gpointer
resin_script_task_get_source_tag (ResinScriptTask * self)
{
  return self->source_tag;
}

void
resin_script_task_set_source_tag (ResinScriptTask * self,
                                gpointer source_tag)
{
  self->source_tag = source_tag;
}

GMainContext *
resin_script_task_get_context (ResinScriptTask * self)
{
  return self->context;
}

void
resin_script_task_set_task_data (ResinScriptTask * self,
                               gpointer task_data,
                               GDestroyNotify task_data_destroy)
{
  self->task_data = task_data;
  self->task_data_destroy = task_data_destroy;
}

void
resin_script_task_return_pointer (ResinScriptTask * self,
                                gpointer result,
                                GDestroyNotify result_destroy)
{
  self->result = result;
  self->result_destroy = result_destroy;

  resin_script_task_return (self);
}

void
resin_script_task_return_error (ResinScriptTask * self,
                              GError * error)
{
  self->error = error;

  resin_script_task_return (self);
}

static void
resin_script_task_return (ResinScriptTask * self)
{
  if (self->synchronous)
  {
    g_mutex_lock (&self->mutex);
    self->completed = TRUE;
    g_cond_signal (&self->cond);
    g_mutex_unlock (&self->mutex);
  }
  else
  {
    GSource * source;

    source = g_idle_source_new ();
    g_source_set_callback (source, (GSourceFunc) resin_script_task_complete,
        g_object_ref (self), g_object_unref);
    g_source_attach (source, self->context);
    g_source_unref (source);
  }
}

gpointer
resin_script_task_propagate_pointer (ResinScriptTask * self,
                                   GError ** error)
{
  if (resin_script_task_propagate_error (self, error))
    return NULL;

  self->result_destroy = NULL;

  return self->result;
}

static gboolean
resin_script_task_propagate_error (ResinScriptTask * self,
                                 GError ** error)
{
  if (g_cancellable_set_error_if_cancelled (self->cancellable, error))
    return TRUE;

  if (self->error != NULL)
  {
    g_propagate_error (error, self->error);
    self->error = NULL;
    return TRUE;
  }

  return FALSE;
}

void
resin_script_task_run_in_js_thread (ResinScriptTask * self,
                                  ResinScriptScheduler * scheduler)
{
  resin_script_scheduler_push_job_on_js_thread (scheduler, G_PRIORITY_DEFAULT,
      (ResinScriptJobFunc) resin_script_task_run, g_object_ref (self),
      g_object_unref);
}

void
resin_script_task_run_in_js_thread_sync (ResinScriptTask * self,
                                       ResinScriptScheduler * scheduler)
{
  self->synchronous = TRUE;

  g_mutex_init (&self->mutex);
  g_cond_init (&self->cond);

  g_mutex_lock (&self->mutex);

  resin_script_scheduler_push_job_on_js_thread (scheduler, G_PRIORITY_DEFAULT,
      (ResinScriptJobFunc) resin_script_task_run, g_object_ref (self),
      g_object_unref);

  while (!self->completed)
    g_cond_wait (&self->cond, &self->mutex);
  g_mutex_unlock (&self->mutex);

  g_cond_clear (&self->cond);
  g_mutex_clear (&self->mutex);
}

static void
resin_script_task_run (ResinScriptTask * self)
{
  if (self->synchronous)
    resin_script_task_wait_until_requester_parked (self);

  if (self->cancellable == NULL ||
      !g_cancellable_is_cancelled (self->cancellable))
  {
    self->func (self, self->source_object, self->task_data, self->cancellable);
  }
}

static void
resin_script_task_wait_until_requester_parked (ResinScriptTask * self)
{
  g_mutex_lock (&self->mutex);
  g_mutex_unlock (&self->mutex);
}

static gboolean
resin_script_task_complete (ResinScriptTask * self)
{
  if (self->callback != NULL)
  {
    self->callback (self->source_object, G_ASYNC_RESULT (self),
        self->callback_data);
  }

  return FALSE;
}
