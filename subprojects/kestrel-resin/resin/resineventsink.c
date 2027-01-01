/*
 * Copyright (C) 2009-2022 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#include "resineventsink.h"

struct _ResinDefaultEventSink
{
  GObject parent;
};

struct _ResinCallbackEventSink
{
  GObject parent;

  ResinEventType mask;
  ResinEventSinkCallback callback;
  gpointer data;
  GDestroyNotify data_destroy;
};

static void resin_default_event_sink_iface_init (gpointer g_iface,
    gpointer iface_data);
static ResinEventType resin_default_event_sink_query_mask (ResinEventSink * sink);
static void resin_default_event_sink_process (ResinEventSink * sink,
    const ResinEvent * event, ResinCpuContext * cpu_context);

static void resin_callback_event_sink_iface_init (gpointer g_iface,
    gpointer iface_data);
static void resin_callback_event_sink_finalize (GObject * object);
static ResinEventType resin_callback_event_sink_query_mask (ResinEventSink * sink);
static void resin_callback_event_sink_process (ResinEventSink * sink,
    const ResinEvent * event, ResinCpuContext * cpu_context);

G_DEFINE_INTERFACE (ResinEventSink, resin_event_sink, G_TYPE_OBJECT)

G_DEFINE_TYPE_EXTENDED (ResinDefaultEventSink,
                        resin_default_event_sink,
                        G_TYPE_OBJECT,
                        0,
                        G_IMPLEMENT_INTERFACE (RESIN_TYPE_EVENT_SINK,
                            resin_default_event_sink_iface_init))

G_DEFINE_TYPE_EXTENDED (ResinCallbackEventSink,
                        resin_callback_event_sink,
                        G_TYPE_OBJECT,
                        0,
                        G_IMPLEMENT_INTERFACE (RESIN_TYPE_EVENT_SINK,
                            resin_callback_event_sink_iface_init))

static void
resin_event_sink_default_init (ResinEventSinkInterface * iface)
{
}

ResinEventType
resin_event_sink_query_mask (ResinEventSink * self)
{
  ResinEventSinkInterface * iface = RESIN_EVENT_SINK_GET_IFACE (self);

  g_assert (iface->query_mask != NULL);

  return iface->query_mask (self);
}

void
resin_event_sink_start (ResinEventSink * self)
{
  ResinEventSinkInterface * iface = RESIN_EVENT_SINK_GET_IFACE (self);

  if (iface->start != NULL)
    iface->start (self);
}

void
resin_event_sink_process (ResinEventSink * self,
                        const ResinEvent * event,
                        ResinCpuContext * cpu_context)
{
  ResinEventSinkInterface * iface = RESIN_EVENT_SINK_GET_IFACE (self);

  g_assert (iface->process != NULL);

  iface->process (self, event, cpu_context);
}

void
resin_event_sink_flush (ResinEventSink * self)
{
  ResinEventSinkInterface * iface = RESIN_EVENT_SINK_GET_IFACE (self);

  if (iface->flush != NULL)
    iface->flush (self);
}

void
resin_event_sink_stop (ResinEventSink * self)
{
  ResinEventSinkInterface * iface = RESIN_EVENT_SINK_GET_IFACE (self);

  if (iface->stop != NULL)
    iface->stop (self);
}

/**
 * resin_event_sink_make_default:
 *
 * Creates a default #ResinEventSink that throws away any events directed at it.
 *
 * Returns: (transfer full): a newly created #ResinEventSink
 */
ResinEventSink *
resin_event_sink_make_default (void)
{
  return g_object_new (RESIN_TYPE_DEFAULT_EVENT_SINK, NULL);
}

/**
 * resin_event_sink_make_from_callback:
 * @mask: bitfield specifying event types that are of interest
 * @callback: (not nullable): function called with each event
 * @data: data to pass to @callback
 * @data_destroy: (destroy data): function to destroy @data
 *
 * Creates a #ResinEventSink that delivers events to @callback.
 *
 * Returns: (transfer full): a newly created #ResinEventSink
 */
ResinEventSink *
resin_event_sink_make_from_callback (ResinEventType mask,
                                   ResinEventSinkCallback callback,
                                   gpointer data,
                                   GDestroyNotify data_destroy)
{
  ResinCallbackEventSink * sink;

  sink = g_object_new (RESIN_TYPE_CALLBACK_EVENT_SINK, NULL);
  sink->mask = mask;
  sink->callback = callback;
  sink->data = data;
  sink->data_destroy = data_destroy;

  return RESIN_EVENT_SINK (sink);
}

static void
resin_default_event_sink_class_init (ResinDefaultEventSinkClass * klass)
{
}

static void
resin_default_event_sink_iface_init (gpointer g_iface,
                                   gpointer iface_data)
{
  ResinEventSinkInterface * iface = g_iface;

  iface->query_mask = resin_default_event_sink_query_mask;
  iface->process = resin_default_event_sink_process;
}

static void
resin_default_event_sink_init (ResinDefaultEventSink * self)
{
}

static ResinEventType
resin_default_event_sink_query_mask (ResinEventSink * sink)
{
  return RESIN_NOTHING;
}

static void
resin_default_event_sink_process (ResinEventSink * sink,
                                const ResinEvent * event,
                                ResinCpuContext * cpu_context)
{
}

static void
resin_callback_event_sink_class_init (ResinCallbackEventSinkClass * klass)
{
  GObjectClass * object_class = G_OBJECT_CLASS (klass);

  object_class->finalize = resin_callback_event_sink_finalize;
}

static void
resin_callback_event_sink_iface_init (gpointer g_iface,
                                    gpointer iface_data)
{
  ResinEventSinkInterface * iface = g_iface;

  iface->query_mask = resin_callback_event_sink_query_mask;
  iface->process = resin_callback_event_sink_process;
}

static void
resin_callback_event_sink_init (ResinCallbackEventSink * self)
{
}

static void
resin_callback_event_sink_finalize (GObject * object)
{
  ResinCallbackEventSink * self = RESIN_CALLBACK_EVENT_SINK (object);

  if (self->data_destroy != NULL)
    self->data_destroy (self->data);

  G_OBJECT_CLASS (resin_callback_event_sink_parent_class)->finalize (object);
}

static ResinEventType
resin_callback_event_sink_query_mask (ResinEventSink * sink)
{
  return RESIN_CALLBACK_EVENT_SINK (sink)->mask;
}

static void
resin_callback_event_sink_process (ResinEventSink * sink,
                                 const ResinEvent * event,
                                 ResinCpuContext * cpu_context)
{
  ResinCallbackEventSink * self = (ResinCallbackEventSink *) sink;

  self->callback (event, cpu_context, self->data);
}
