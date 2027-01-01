/*
 * Copyright (C) 2020-2024 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 * Copyright (C) 2024 Alex Soler <asoler@nowsecure.com>
 * Copyright (C) 2024 Francesco Tamagni <mrmacete@protonmail.ch>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#include "resinquickeventsink.h"

#include "resinquickvalue.h"

#include <glib/gprintf.h>
#include <resin/resinspinlock.h>
#include <string.h>

struct _ResinQuickJSEventSink
{
  GObject parent;

  ResinSpinlock lock;
  GArray * queue;
  guint queue_capacity;
  guint queue_drain_interval;

  ResinQuickCore * core;
  GMainContext * main_context;
  ResinEventType event_mask;
  JSValue on_receive;
  JSValue on_call_summary;
  GSource * source;
};

struct _ResinQuickNativeEventSink
{
  GObject parent;

  ResinEventType event_mask;
  ResinQuickOnEvent on_event;
  gpointer user_data;
};

static void resin_quick_js_event_sink_iface_init (gpointer g_iface,
    gpointer iface_data);
static void resin_quick_js_event_sink_dispose (GObject * obj);
static void resin_quick_js_event_sink_finalize (GObject * obj);
static ResinEventType resin_quick_js_event_sink_query_mask (ResinEventSink * sink);
static void resin_quick_js_event_sink_start (ResinEventSink * sink);
static void resin_quick_js_event_sink_process (ResinEventSink * sink,
    const ResinEvent * event, ResinCpuContext * cpu_context);
static void resin_quick_js_event_sink_flush (ResinEventSink * sink);
static void resin_quick_js_event_sink_stop (ResinEventSink * sink);
static gboolean resin_quick_js_event_sink_stop_when_idle (
    ResinQuickJSEventSink * self);
static gboolean resin_quick_js_event_sink_drain (ResinQuickJSEventSink * self);

static void resin_quick_native_event_sink_iface_init (gpointer g_iface,
    gpointer iface_data);
static ResinEventType resin_quick_native_event_sink_query_mask (
    ResinEventSink * sink);
static void resin_quick_native_event_sink_process (ResinEventSink * sink,
    const ResinEvent * event, ResinCpuContext * cpu_context);

G_DEFINE_TYPE_EXTENDED (ResinQuickJSEventSink,
                        resin_quick_js_event_sink,
                        G_TYPE_OBJECT,
                        0,
                        G_IMPLEMENT_INTERFACE (RESIN_TYPE_EVENT_SINK,
                            resin_quick_js_event_sink_iface_init))

G_DEFINE_TYPE_EXTENDED (ResinQuickNativeEventSink,
                        resin_quick_native_event_sink,
                        G_TYPE_OBJECT,
                        0,
                        G_IMPLEMENT_INTERFACE (RESIN_TYPE_EVENT_SINK,
                            resin_quick_native_event_sink_iface_init))

ResinEventSink *
resin_quick_event_sink_new (JSContext * ctx,
                          const ResinQuickEventSinkOptions * options)
{
  if (options->on_event != NULL)
  {
    ResinQuickNativeEventSink * sink;

    sink = g_object_new (RESIN_QUICK_TYPE_NATIVE_EVENT_SINK, NULL);

    sink->event_mask = options->event_mask;
    sink->on_event = options->on_event;
    sink->user_data = options->user_data;

    return RESIN_EVENT_SINK (sink);
  }
  else
  {
    ResinQuickJSEventSink * sink;

    sink = g_object_new (RESIN_QUICK_TYPE_JS_EVENT_SINK, NULL);

    sink->queue = g_array_sized_new (FALSE, FALSE, sizeof (ResinEvent),
        options->queue_capacity);
    sink->queue_capacity = options->queue_capacity;
    sink->queue_drain_interval = options->queue_drain_interval;

    g_object_ref (options->core->script);
    sink->core = options->core;
    sink->main_context = options->main_context;
    sink->event_mask = options->event_mask;

    sink->on_receive = JS_DupValue (ctx, options->on_receive);
    sink->on_call_summary = JS_DupValue (ctx, options->on_call_summary);

    return RESIN_EVENT_SINK (sink);
  }
}

static void
resin_quick_js_event_sink_class_init (ResinQuickJSEventSinkClass * klass)
{
  GObjectClass * object_class = G_OBJECT_CLASS (klass);

  object_class->dispose = resin_quick_js_event_sink_dispose;
  object_class->finalize = resin_quick_js_event_sink_finalize;
}

static void
resin_quick_js_event_sink_iface_init (gpointer g_iface,
                                    gpointer iface_data)
{
  ResinEventSinkInterface * iface = g_iface;

  iface->query_mask = resin_quick_js_event_sink_query_mask;
  iface->start = resin_quick_js_event_sink_start;
  iface->process = resin_quick_js_event_sink_process;
  iface->flush = resin_quick_js_event_sink_flush;
  iface->stop = resin_quick_js_event_sink_stop;
}

static void
resin_quick_js_event_sink_init (ResinQuickJSEventSink * self)
{
  resin_spinlock_init (&self->lock);
}

static void
resin_quick_js_event_sink_release_core (ResinQuickJSEventSink * self)
{
  ResinQuickCore * core;

  core = g_steal_pointer (&self->core);
  if (core == NULL)
    return;

  {
    JSContext * ctx = core->ctx;
    ResinQuickScope scope;

    _resin_quick_scope_enter (&scope, core);

    JS_FreeValue (ctx, self->on_receive);
    JS_FreeValue (ctx, self->on_call_summary);
    self->on_receive = JS_NULL;
    self->on_call_summary = JS_NULL;

    _resin_quick_scope_leave (&scope);
  }

  g_object_unref (core->script);
}

static void
resin_quick_js_event_sink_dispose (GObject * obj)
{
  resin_quick_js_event_sink_release_core (RESIN_QUICK_JS_EVENT_SINK (obj));

  G_OBJECT_CLASS (resin_quick_js_event_sink_parent_class)->dispose (obj);
}

static void
resin_quick_js_event_sink_finalize (GObject * obj)
{
  ResinQuickJSEventSink * self = RESIN_QUICK_JS_EVENT_SINK (obj);

  g_assert (self->source == NULL);

  g_array_free (self->queue, TRUE);

  G_OBJECT_CLASS (resin_quick_js_event_sink_parent_class)->finalize (obj);
}

static ResinEventType
resin_quick_js_event_sink_query_mask (ResinEventSink * sink)
{
  return RESIN_QUICK_JS_EVENT_SINK (sink)->event_mask;
}

static void
resin_quick_js_event_sink_start (ResinEventSink * sink)
{
  ResinQuickJSEventSink * self = RESIN_QUICK_JS_EVENT_SINK (sink);

  if (self->queue_drain_interval != 0)
  {
    self->source = g_timeout_source_new (self->queue_drain_interval);
    g_source_set_callback (self->source,
        (GSourceFunc) resin_quick_js_event_sink_drain, g_object_ref (self),
        g_object_unref);
    g_source_attach (self->source, self->main_context);
  }
}

static void
resin_quick_js_event_sink_process (ResinEventSink * sink,
                                 const ResinEvent * event,
                                 ResinCpuContext * cpu_context)
{
  ResinQuickJSEventSink * self = RESIN_QUICK_JS_EVENT_SINK_CAST (sink);

  resin_spinlock_acquire (&self->lock);
  if (self->queue->len != self->queue_capacity)
    g_array_append_val (self->queue, *event);
  resin_spinlock_release (&self->lock);
}

static void
resin_quick_js_event_sink_flush (ResinEventSink * sink)
{
  ResinQuickJSEventSink * self = RESIN_QUICK_JS_EVENT_SINK (sink);

  if (self->core == NULL)
    return;

  resin_quick_js_event_sink_drain (self);
}

static void
resin_quick_js_event_sink_stop (ResinEventSink * sink)
{
  ResinQuickJSEventSink * self = RESIN_QUICK_JS_EVENT_SINK (sink);

  if (g_main_context_is_owner (self->main_context))
  {
    resin_quick_js_event_sink_stop_when_idle (self);
  }
  else
  {
    GSource * source;

    source = g_idle_source_new ();
    g_source_set_callback (source,
        (GSourceFunc) resin_quick_js_event_sink_stop_when_idle,
        g_object_ref (self), g_object_unref);
    g_source_attach (source, self->main_context);
    g_source_unref (source);
  }
}

static gboolean
resin_quick_js_event_sink_stop_when_idle (ResinQuickJSEventSink * self)
{
  resin_quick_js_event_sink_drain (self);

  g_object_ref (self);

  if (self->source != NULL)
  {
    g_source_destroy (self->source);
    g_source_unref (self->source);
    self->source = NULL;
  }

  resin_quick_js_event_sink_release_core (self);

  g_object_unref (self);

  return FALSE;
}

static gboolean
resin_quick_js_event_sink_drain (ResinQuickJSEventSink * self)
{
  ResinQuickCore * core = self->core;
  JSContext * ctx = core->ctx;
  gpointer buffer_data;
  JSValue buffer_val;
  guint len, size;
  ResinQuickScope scope;

  if (core == NULL)
    return FALSE;

  resin_spinlock_acquire (&self->lock);
  len = self->queue->len;
  size = len * sizeof (ResinEvent);
  if (len != 0)
  {
    buffer_data = g_memdup2 (self->queue->data, size);
    g_array_remove_range (self->queue, 0, len);
  }
  resin_spinlock_release (&self->lock);

  if (len == 0)
    return TRUE;

  _resin_quick_scope_enter (&scope, core);

  buffer_val = JS_NewArrayBuffer (ctx, buffer_data, size,
      _resin_quick_array_buffer_free, buffer_data, FALSE);

  if (!JS_IsNull (self->on_call_summary))
  {
    JSValue callback;
    JSValue summary;
    GHashTable * frequencies;
    ResinCallEvent * ev;
    guint i;
    GHashTableIter iter;
    gpointer target, count;
    gchar target_str[32];

    callback = JS_DupValue (ctx, self->on_call_summary);

    summary = JS_NewObject (ctx);

    frequencies = g_hash_table_new (NULL, NULL);

    ev = buffer_data;
    for (i = 0; i != len; i++)
    {
      if (ev->type == RESIN_CALL)
      {
        gsize n;

        n = GPOINTER_TO_SIZE (g_hash_table_lookup (frequencies, ev->target));
        n++;
        g_hash_table_insert (frequencies, ev->target, GSIZE_TO_POINTER (n));
      }

      ev++;
    }

    g_hash_table_iter_init (&iter, frequencies);
    while (g_hash_table_iter_next (&iter, &target, &count))
    {
      g_sprintf (target_str, "0x%" G_GSIZE_MODIFIER "x",
          GPOINTER_TO_SIZE (target));
      JS_DefinePropertyValueStr (ctx, summary,
          target_str,
          JS_NewInt32 (ctx, GPOINTER_TO_SIZE (count)),
          JS_PROP_C_W_E);
    }

    g_hash_table_unref (frequencies);

    _resin_quick_scope_call_void (&scope, callback, JS_UNDEFINED, 1, &summary);

    JS_FreeValue (ctx, summary);
    JS_FreeValue (ctx, callback);
  }

  if (!JS_IsNull (self->on_receive))
  {
    JSValue callback = JS_DupValue (ctx, self->on_receive);

    _resin_quick_scope_call_void (&scope, callback, JS_UNDEFINED, 1, &buffer_val);

    JS_FreeValue (ctx, callback);
  }

  JS_FreeValue (ctx, buffer_val);

  _resin_quick_scope_leave (&scope);

  return TRUE;
}

static void
resin_quick_native_event_sink_class_init (ResinQuickNativeEventSinkClass * klass)
{
}

static void
resin_quick_native_event_sink_iface_init (gpointer g_iface,
                                        gpointer iface_data)
{
  ResinEventSinkInterface * iface = g_iface;

  iface->query_mask = resin_quick_native_event_sink_query_mask;
  iface->process = resin_quick_native_event_sink_process;
}

static void
resin_quick_native_event_sink_init (ResinQuickNativeEventSink * self)
{
}

static ResinEventType
resin_quick_native_event_sink_query_mask (ResinEventSink * sink)
{
  return RESIN_QUICK_NATIVE_EVENT_SINK (sink)->event_mask;
}

static void
resin_quick_native_event_sink_process (ResinEventSink * sink,
                                     const ResinEvent * event,
                                     ResinCpuContext * cpu_context)
{
  ResinQuickNativeEventSink * self = RESIN_QUICK_NATIVE_EVENT_SINK_CAST (sink);

  self->on_event (event, cpu_context, self->user_data);
}
