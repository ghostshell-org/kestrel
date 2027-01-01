/*
 * Copyright (C) 2012-2024 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 * Copyright (C) 2024 Alex Soler <asoler@nowsecure.com>
 * Copyright (C) 2024 Francesco Tamagni <mrmacete@protonmail.ch>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#include "resinv8eventsink.h"

#include "resinv8scope.h"
#include "resinv8value.h"

#include <glib/gprintf.h>
#include <resin/resinspinlock.h>
#include <string.h>

using namespace v8;

struct _ResinV8JSEventSink
{
  GObject parent;

  ResinSpinlock lock;
  GArray * queue;
  guint queue_capacity;
  guint queue_drain_interval;

  ResinV8Core * core;
  GMainContext * main_context;
  ResinEventType event_mask;
  Global<Function> * on_receive;
  Global<Function> * on_call_summary;
  GSource * source;
};

struct _ResinV8NativeEventSink
{
  GObject parent;

  ResinEventType event_mask;
  ResinV8OnEvent on_event;
  gpointer user_data;
};

static void resin_v8_js_event_sink_iface_init (gpointer g_iface,
    gpointer iface_data);
static void resin_v8_js_event_sink_dispose (GObject * obj);
static void resin_v8_js_event_sink_finalize (GObject * obj);
static ResinEventType resin_v8_js_event_sink_query_mask (ResinEventSink * sink);
static void resin_v8_js_event_sink_start (ResinEventSink * sink);
static void resin_v8_js_event_sink_process (ResinEventSink * sink,
    const ResinEvent * event, ResinCpuContext * cpu_context);
static void resin_v8_js_event_sink_flush (ResinEventSink * sink);
static void resin_v8_js_event_sink_stop (ResinEventSink * sink);
static gboolean resin_v8_js_event_sink_stop_when_idle (ResinV8JSEventSink * self);
static gboolean resin_v8_js_event_sink_drain (ResinV8JSEventSink * self);

static void resin_v8_native_event_sink_iface_init (gpointer g_iface,
    gpointer iface_data);
static ResinEventType resin_v8_native_event_sink_query_mask (ResinEventSink * sink);
static void resin_v8_native_event_sink_process (ResinEventSink * sink,
    const ResinEvent * event, ResinCpuContext * cpu_context);

G_DEFINE_TYPE_EXTENDED (ResinV8JSEventSink,
                        resin_v8_js_event_sink,
                        G_TYPE_OBJECT,
                        0,
                        G_IMPLEMENT_INTERFACE (RESIN_TYPE_EVENT_SINK,
                            resin_v8_js_event_sink_iface_init))

G_DEFINE_TYPE_EXTENDED (ResinV8NativeEventSink,
                        resin_v8_native_event_sink,
                        G_TYPE_OBJECT,
                        0,
                        G_IMPLEMENT_INTERFACE (RESIN_TYPE_EVENT_SINK,
                            resin_v8_native_event_sink_iface_init))

ResinEventSink *
resin_v8_event_sink_new (const ResinV8EventSinkOptions * options)
{
  if (options->on_event != NULL)
  {
    auto sink = RESIN_V8_NATIVE_EVENT_SINK (
        g_object_new (RESIN_V8_TYPE_NATIVE_EVENT_SINK, NULL));

    sink->event_mask = options->event_mask;
    sink->on_event = options->on_event;
    sink->user_data = options->user_data;

    return RESIN_EVENT_SINK (sink);
  }
  else
  {
    auto isolate = options->core->isolate;

    auto sink = RESIN_V8_JS_EVENT_SINK (
        g_object_new (RESIN_V8_TYPE_JS_EVENT_SINK, NULL));

    sink->queue = g_array_sized_new (FALSE, FALSE, sizeof (ResinEvent),
        options->queue_capacity);
    sink->queue_capacity = options->queue_capacity;
    sink->queue_drain_interval = options->queue_drain_interval;

    g_object_ref (options->core->script);
    sink->core = options->core;
    sink->main_context = options->main_context;
    sink->event_mask = options->event_mask;
    if (!options->on_receive.IsEmpty ())
    {
      sink->on_receive =
          new Global<Function> (isolate, options->on_receive);
    }
    if (!options->on_call_summary.IsEmpty ())
    {
      sink->on_call_summary =
          new Global<Function> (isolate, options->on_call_summary);
    }

    return RESIN_EVENT_SINK (sink);
  }
}

static void
resin_v8_js_event_sink_class_init (ResinV8JSEventSinkClass * klass)
{
  auto object_class = G_OBJECT_CLASS (klass);

  object_class->dispose = resin_v8_js_event_sink_dispose;
  object_class->finalize = resin_v8_js_event_sink_finalize;
}

static void
resin_v8_js_event_sink_iface_init (gpointer g_iface,
                                 gpointer iface_data)
{
  auto iface = (ResinEventSinkInterface *) g_iface;

  iface->query_mask = resin_v8_js_event_sink_query_mask;
  iface->start = resin_v8_js_event_sink_start;
  iface->process = resin_v8_js_event_sink_process;
  iface->flush = resin_v8_js_event_sink_flush;
  iface->stop = resin_v8_js_event_sink_stop;
}

static void
resin_v8_js_event_sink_init (ResinV8JSEventSink * self)
{
  resin_spinlock_init (&self->lock);
}

static void
resin_v8_js_event_sink_release_core (ResinV8JSEventSink * self)
{
  ResinV8Core * core = (ResinV8Core *) g_steal_pointer (&self->core);
  if (core == NULL)
    return;

  auto script = core->script;

  {
    ScriptScope scope (script);

    delete self->on_receive;
    self->on_receive = nullptr;

    delete self->on_call_summary;
    self->on_call_summary = nullptr;
  }

  g_object_unref (script);
}

static void
resin_v8_js_event_sink_dispose (GObject * obj)
{
  resin_v8_js_event_sink_release_core (RESIN_V8_JS_EVENT_SINK (obj));

  G_OBJECT_CLASS (resin_v8_js_event_sink_parent_class)->dispose (obj);
}

static void
resin_v8_js_event_sink_finalize (GObject * obj)
{
  auto self = RESIN_V8_JS_EVENT_SINK (obj);

  g_assert (self->source == NULL);

  g_array_free (self->queue, TRUE);

  G_OBJECT_CLASS (resin_v8_js_event_sink_parent_class)->finalize (obj);
}

static ResinEventType
resin_v8_js_event_sink_query_mask (ResinEventSink * sink)
{
  return RESIN_V8_JS_EVENT_SINK (sink)->event_mask;
}

static void
resin_v8_js_event_sink_start (ResinEventSink * sink)
{
  auto self = RESIN_V8_JS_EVENT_SINK (sink);

  if (self->queue_drain_interval != 0)
  {
    self->source = g_timeout_source_new (self->queue_drain_interval);
    g_source_set_callback (self->source,
        (GSourceFunc) resin_v8_js_event_sink_drain, g_object_ref (self),
        g_object_unref);
    g_source_attach (self->source, self->main_context);
  }
}

static void
resin_v8_js_event_sink_process (ResinEventSink * sink,
                              const ResinEvent * event,
                              ResinCpuContext * cpu_context)
{
  auto self = RESIN_V8_JS_EVENT_SINK_CAST (sink);

  resin_spinlock_acquire (&self->lock);
  if (self->queue->len != self->queue_capacity)
    g_array_append_val (self->queue, *event);
  resin_spinlock_release (&self->lock);
}

static void
resin_v8_js_event_sink_flush (ResinEventSink * sink)
{
  auto self = RESIN_V8_JS_EVENT_SINK (sink);

  if (self->core == NULL)
    return;

  resin_v8_js_event_sink_drain (self);
}

static void
resin_v8_js_event_sink_stop (ResinEventSink * sink)
{
  auto self = RESIN_V8_JS_EVENT_SINK (sink);

  if (g_main_context_is_owner (self->main_context))
  {
    resin_v8_js_event_sink_stop_when_idle (self);
  }
  else
  {
    auto source = g_idle_source_new ();
    g_source_set_callback (source,
        (GSourceFunc) resin_v8_js_event_sink_stop_when_idle, g_object_ref (self),
        g_object_unref);
    g_source_attach (source, self->main_context);
    g_source_unref (source);
  }
}

static gboolean
resin_v8_js_event_sink_stop_when_idle (ResinV8JSEventSink * self)
{
  resin_v8_js_event_sink_drain (self);

  g_object_ref (self);

  if (self->source != NULL)
  {
    g_source_destroy (self->source);
    g_source_unref (self->source);
    self->source = NULL;
  }

  resin_v8_js_event_sink_release_core (self);

  g_object_unref (self);

  return FALSE;
}

static gboolean
resin_v8_js_event_sink_drain (ResinV8JSEventSink * self)
{
  gpointer buffer = NULL;
  guint len, size;

  auto core = self->core;
  if (core == NULL)
    return FALSE;

  resin_spinlock_acquire (&self->lock);
  len = self->queue->len;
  size = len * sizeof (ResinEvent);
  if (len != 0)
  {
    buffer = g_memdup2 (self->queue->data, size);
    g_array_remove_range (self->queue, 0, len);
  }
  resin_spinlock_release (&self->lock);

  if (buffer != NULL)
  {
    GHashTable * frequencies = NULL;

    if (self->on_call_summary != nullptr)
    {
      frequencies = g_hash_table_new (NULL, NULL);

      auto ev = (ResinCallEvent *) buffer;
      for (guint i = 0; i != len; i++)
      {
        if (ev->type == RESIN_CALL)
        {
          auto count = GPOINTER_TO_SIZE (
              g_hash_table_lookup (frequencies, ev->target));
          count++;
          g_hash_table_insert (frequencies, ev->target,
              GSIZE_TO_POINTER (count));
        }

        ev++;
      }
    }

    ScriptScope scope (core->script);
    auto isolate = core->isolate;
    auto context = isolate->GetCurrentContext ();
    auto recv = Undefined (isolate);

    if (frequencies != NULL)
    {
      auto summary = Object::New (isolate);

      GHashTableIter iter;
      g_hash_table_iter_init (&iter, frequencies);
      gpointer target, count;
      gchar target_str[32];
      while (g_hash_table_iter_next (&iter, &target, &count))
      {
        g_sprintf (target_str, "0x%" G_GSIZE_MODIFIER "x",
            GPOINTER_TO_SIZE (target));
        _resin_v8_object_set (summary, target_str,
            Number::New (isolate, GPOINTER_TO_SIZE (count)), core);
      }

      g_hash_table_unref (frequencies);

      Local<Value> argv[] = { summary };
      auto on_call_summary =
          Local<Function>::New (isolate, *self->on_call_summary);
      auto result =
          on_call_summary->Call (context, recv, G_N_ELEMENTS (argv), argv);
      if (result.IsEmpty ())
        scope.ProcessAnyPendingException ();
    }

    if (self->on_receive != nullptr)
    {
      auto on_receive = Local<Function>::New (isolate, *self->on_receive);
      Local<Value> argv[] = {
        _resin_v8_array_buffer_new_take (isolate, g_steal_pointer (&buffer),
            size),
      };
      auto result = on_receive->Call (context, recv, G_N_ELEMENTS (argv), argv);
      if (result.IsEmpty ())
        scope.ProcessAnyPendingException ();
    }

    g_free (buffer);
  }

  return TRUE;
}

static void
resin_v8_native_event_sink_class_init (ResinV8NativeEventSinkClass * klass)
{
}

static void
resin_v8_native_event_sink_iface_init (gpointer g_iface,
                                     gpointer iface_data)
{
  auto iface = (ResinEventSinkInterface *) g_iface;

  iface->query_mask = resin_v8_native_event_sink_query_mask;
  iface->process = resin_v8_native_event_sink_process;
}

static void
resin_v8_native_event_sink_init (ResinV8NativeEventSink * self)
{
}

static ResinEventType
resin_v8_native_event_sink_query_mask (ResinEventSink * sink)
{
  return RESIN_V8_NATIVE_EVENT_SINK (sink)->event_mask;
}

static void
resin_v8_native_event_sink_process (ResinEventSink * sink,
                                  const ResinEvent * event,
                                  ResinCpuContext * cpu_context)
{
  auto self = RESIN_V8_NATIVE_EVENT_SINK_CAST (sink);

  self->on_event (event, cpu_context, self->user_data);
}
