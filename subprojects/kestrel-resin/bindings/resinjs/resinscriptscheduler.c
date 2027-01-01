/*
 * Copyright (C) 2015-2021 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#include "resinscriptscheduler.h"

struct _ResinScriptScheduler
{
  GObject parent;

  gboolean disposed;

  gboolean enable_background_thread;
  GThread * js_thread;
  GMainLoop * js_loop;
  GMainContext * js_context;
  volatile gint start_request_seqno;

  GThreadPool * thread_pool;
};

struct _ResinScriptJob
{
  ResinScriptJobFunc func;
  gpointer data;
  GDestroyNotify data_destroy;

  ResinScriptScheduler * scheduler;
};

static void resin_script_scheduler_dispose (GObject * obj);

static gboolean resin_script_scheduler_perform_js_job (
    ResinScriptJob * job);
static void resin_script_scheduler_perform_pool_job (ResinScriptJob * job,
    ResinScriptScheduler * self);

static gpointer resin_script_scheduler_run_js_loop (ResinScriptScheduler * self);

G_DEFINE_TYPE (ResinScriptScheduler, resin_script_scheduler, G_TYPE_OBJECT)

static void
resin_script_scheduler_class_init (ResinScriptSchedulerClass * klass)
{
  GObjectClass * object_class = G_OBJECT_CLASS (klass);

  object_class->dispose = resin_script_scheduler_dispose;
}

static void
resin_script_scheduler_init (ResinScriptScheduler * self)
{
  self->enable_background_thread = TRUE;

  self->js_context = g_main_context_new ();
}

static void
resin_script_scheduler_dispose (GObject * obj)
{
  ResinScriptScheduler * self = RESIN_SCRIPT_SCHEDULER (obj);

  if (!self->disposed)
  {
    self->disposed = TRUE;

    if (self->thread_pool != NULL)
    {
      g_thread_pool_free (self->thread_pool, FALSE, TRUE);
      self->thread_pool = NULL;
    }

    resin_script_scheduler_stop (self);

    g_main_context_unref (self->js_context);
    self->js_context = NULL;
  }

  G_OBJECT_CLASS (resin_script_scheduler_parent_class)->dispose (obj);
}

ResinScriptScheduler *
resin_script_scheduler_new (void)
{
  return g_object_new (RESIN_TYPE_SCRIPT_SCHEDULER, NULL);
}

void
resin_script_scheduler_enable_background_thread (ResinScriptScheduler * self)
{
  self->enable_background_thread = TRUE;

  resin_script_scheduler_start (self);
}

void
resin_script_scheduler_disable_background_thread (ResinScriptScheduler * self)
{
  resin_script_scheduler_stop (self);

  self->enable_background_thread = FALSE;
}

void
resin_script_scheduler_start (ResinScriptScheduler * self)
{
  if (self->disposed)
    return;

  if (self->enable_background_thread && self->js_thread == NULL &&
      g_atomic_int_add (&self->start_request_seqno, 1) == 0)
  {
    self->js_loop = g_main_loop_new (self->js_context, TRUE);

    self->js_thread = g_thread_new (NULL,
        (GThreadFunc) resin_script_scheduler_run_js_loop, self);
  }
}

void
resin_script_scheduler_stop (ResinScriptScheduler * self)
{
  if (self->js_thread != NULL)
  {
    resin_script_scheduler_push_job_on_js_thread (self, G_PRIORITY_LOW,
        (ResinScriptJobFunc) g_main_loop_quit, self->js_loop, NULL);
    g_thread_join (self->js_thread);
    self->js_thread = NULL;

    g_main_loop_unref (self->js_loop);
    self->js_loop = NULL;

    g_atomic_int_set (&self->start_request_seqno, 0);
  }
}

GMainContext *
resin_script_scheduler_get_js_context (ResinScriptScheduler * self)
{
  return self->js_context;
}

void
resin_script_scheduler_push_job_on_js_thread (ResinScriptScheduler * self,
                                            gint priority,
                                            ResinScriptJobFunc func,
                                            gpointer data,
                                            GDestroyNotify data_destroy)
{
  ResinScriptJob * job;
  GSource * source;

  job = resin_script_job_new (self, func, data, data_destroy);

  source = g_idle_source_new ();
  g_source_set_priority (source, priority);
  g_source_set_callback (source,
      (GSourceFunc) resin_script_scheduler_perform_js_job,
      job,
      (GDestroyNotify) resin_script_job_free);
  g_source_attach (source, self->js_context);
  g_source_unref (source);

  resin_script_scheduler_start (self);
}

void
resin_script_scheduler_push_job_on_thread_pool (ResinScriptScheduler * self,
                                              ResinScriptJobFunc func,
                                              gpointer data,
                                              GDestroyNotify data_destroy)
{
  if (self->thread_pool == NULL)
  {
    self->thread_pool = g_thread_pool_new (
        (GFunc) resin_script_scheduler_perform_pool_job,
        self,
        4,
        FALSE,
        NULL);
  }

  g_thread_pool_push (self->thread_pool,
      resin_script_job_new (self, func, data, data_destroy),
      NULL);
}

static gboolean
resin_script_scheduler_perform_js_job (ResinScriptJob * job)
{
  job->func (job->data);

  return FALSE;
}

static void
resin_script_scheduler_perform_pool_job (ResinScriptJob * job,
                                       ResinScriptScheduler * self)
{
  job->func (job->data);

  resin_script_job_free (job);
}

static gpointer
resin_script_scheduler_run_js_loop (ResinScriptScheduler * self)
{
  g_main_context_push_thread_default (self->js_context);
  g_main_loop_run (self->js_loop);
  g_main_context_pop_thread_default (self->js_context);

  return NULL;
}

ResinScriptJob *
resin_script_job_new (ResinScriptScheduler * scheduler,
                    ResinScriptJobFunc func,
                    gpointer data,
                    GDestroyNotify data_destroy)
{
  ResinScriptJob * job;

  job = g_slice_new (ResinScriptJob);
  job->func = func;
  job->data = data;
  job->data_destroy = data_destroy;

  job->scheduler = scheduler;

  return job;
}

void
resin_script_job_free (ResinScriptJob * job)
{
  if (job->data_destroy != NULL)
    job->data_destroy (job->data);

  g_slice_free (ResinScriptJob, job);
}

void
resin_script_job_start_on_js_thread (ResinScriptJob * job)
{
  GMainContext * js_context = job->scheduler->js_context;

  if (g_main_context_is_owner (js_context))
  {
    job->func (job->data);
  }
  else
  {
    GSource * source;

    source = g_idle_source_new ();
    g_source_set_callback (source,
        (GSourceFunc) resin_script_scheduler_perform_js_job,
        job,
        NULL);
    g_source_attach (source, js_context);
    g_source_unref (source);

    resin_script_scheduler_start (job->scheduler);
  }
}
