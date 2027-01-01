/*
 * Copyright (C) 2009-2026 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#ifndef __FAKE_EVENT_SINK_H__
#define __FAKE_EVENT_SINK_H__

#include <glib-object.h>
#include <resin/resin.h>
#include <resin/resinmetalarray.h>

G_BEGIN_DECLS

#define RESIN_TYPE_FAKE_EVENT_SINK (resin_fake_event_sink_get_type ())
G_DECLARE_FINAL_TYPE (ResinFakeEventSink, resin_fake_event_sink, RESIN,
    FAKE_EVENT_SINK, GObject)

struct _ResinFakeEventSink
{
  GObject parent;

  ResinEventType mask;
  /*
   * Page-backed (ResinMetalArray uses resin_memory_allocate()), so appending an
   * event never re-enters the heap allocator. The sink's process() runs on
   * the stalked thread, which may be executing instrumented allocator code
   * while holding the heap lock -- a g_array_append() there would deadlock.
   */
  ResinMetalArray * events;
};

ResinEventSink * resin_fake_event_sink_new (void);

void resin_fake_event_sink_reset (ResinFakeEventSink * self);

const ResinCallEvent * resin_fake_event_sink_get_nth_event_as_call (
    ResinFakeEventSink * self, guint n);
const ResinRetEvent * resin_fake_event_sink_get_nth_event_as_ret (
    ResinFakeEventSink * self, guint n);
const ResinExecEvent * resin_fake_event_sink_get_nth_event_as_exec (
    ResinFakeEventSink * self, guint n);

void resin_fake_event_sink_dump (ResinFakeEventSink * self);

G_END_DECLS

#endif
