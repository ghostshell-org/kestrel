/*
 * Copyright (C) 2009-2026 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#include "fakeeventsink.h"

static void resin_fake_event_sink_iface_init (gpointer g_iface,
    gpointer iface_data);
static void resin_fake_event_sink_finalize (GObject * obj);
static ResinEventType resin_fake_event_sink_query_mask (ResinEventSink * sink);
static void resin_fake_event_sink_process (ResinEventSink * sink,
    const ResinEvent * event, ResinCpuContext * cpu_context);

G_DEFINE_TYPE_EXTENDED (ResinFakeEventSink,
                        resin_fake_event_sink,
                        G_TYPE_OBJECT,
                        0,
                        G_IMPLEMENT_INTERFACE (RESIN_TYPE_EVENT_SINK,
                                               resin_fake_event_sink_iface_init))

static void
resin_fake_event_sink_class_init (ResinFakeEventSinkClass * klass)
{
  GObjectClass * object_class = G_OBJECT_CLASS (klass);

  object_class->finalize = resin_fake_event_sink_finalize;
}

static void
resin_fake_event_sink_iface_init (gpointer g_iface,
                                gpointer iface_data)
{
  ResinEventSinkInterface * iface = g_iface;

  iface->query_mask = resin_fake_event_sink_query_mask;
  iface->process = resin_fake_event_sink_process;
}

static void
resin_fake_event_sink_init (ResinFakeEventSink * self)
{
  self->events = g_slice_new (ResinMetalArray);
  resin_metal_array_init (self->events, sizeof (ResinEvent));
  resin_metal_array_ensure_capacity (self->events, 16384);
}

static void
resin_fake_event_sink_finalize (GObject * obj)
{
  ResinFakeEventSink * self = RESIN_FAKE_EVENT_SINK (obj);

  resin_metal_array_free (self->events);
  g_slice_free (ResinMetalArray, self->events);

  G_OBJECT_CLASS (resin_fake_event_sink_parent_class)->finalize (obj);
}

ResinEventSink *
resin_fake_event_sink_new (void)
{
  ResinFakeEventSink * sink;

  sink = g_object_new (RESIN_TYPE_FAKE_EVENT_SINK, NULL);

  return RESIN_EVENT_SINK (sink);
}

void
resin_fake_event_sink_reset (ResinFakeEventSink * self)
{
  self->mask = 0;
  resin_metal_array_remove_all (self->events);
}

const ResinCallEvent *
resin_fake_event_sink_get_nth_event_as_call (ResinFakeEventSink * self,
                                           guint n)
{
  const ResinEvent * ev;

  ev = resin_metal_array_element_at (self->events, n);
  g_assert_cmpint (ev->type, ==, RESIN_CALL);
  return &ev->call;
}

const ResinRetEvent *
resin_fake_event_sink_get_nth_event_as_ret (ResinFakeEventSink * self,
                                          guint n)
{
  const ResinEvent * ev;

  ev = resin_metal_array_element_at (self->events, n);
  g_assert_cmpint (ev->type, ==, RESIN_RET);
  return &ev->ret;
}

const ResinExecEvent *
resin_fake_event_sink_get_nth_event_as_exec (ResinFakeEventSink * self,
                                           guint n)
{
  const ResinEvent * ev;

  ev = resin_metal_array_element_at (self->events, n);
  g_assert_cmpint (ev->type, ==, RESIN_EXEC);
  return &ev->exec;
}

void
resin_fake_event_sink_dump (ResinFakeEventSink * self)
{
  guint i;

  g_print ("%u events\n", self->events->length);

  for (i = 0; i < self->events->length; i++)
  {
    ResinEvent * ev = resin_metal_array_element_at (self->events, i);

    switch (ev->type)
    {
      case RESIN_EXEC:
        g_print ("RESIN_EXEC at %p\n", ev->exec.location);
        break;
      case RESIN_CALL:
        g_print ("RESIN_CALL at %p, target=%p\n", ev->call.location,
            ev->call.target);
        break;
      case RESIN_RET:
        g_print ("RESIN_RET at %p, target=%p\n", ev->ret.location,
            ev->ret.target);
        break;
      default:
        g_print ("UNKNOWN EVENT\n");
        break;
    }
  }
}

static ResinEventType
resin_fake_event_sink_query_mask (ResinEventSink * sink)
{
  ResinFakeEventSink * self = RESIN_FAKE_EVENT_SINK (sink);

  return self->mask;
}

static void
resin_fake_event_sink_process (ResinEventSink * sink,
                             const ResinEvent * event,
                             ResinCpuContext * cpu_context)
{
  ResinFakeEventSink * self = RESIN_FAKE_EVENT_SINK (sink);

  *((ResinEvent *) resin_metal_array_append (self->events)) = *event;
}
