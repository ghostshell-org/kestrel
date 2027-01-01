/*
 * Copyright (C) 2009-2022 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#ifndef __RESIN_EVENT_SINK_H__
#define __RESIN_EVENT_SINK_H__

#include <resin/resindefs.h>
#include <resin/resinevent.h>

G_BEGIN_DECLS

#define RESIN_TYPE_EVENT_SINK (resin_event_sink_get_type ())
G_DECLARE_INTERFACE (ResinEventSink, resin_event_sink, RESIN, EVENT_SINK, GObject)

#define RESIN_TYPE_DEFAULT_EVENT_SINK (resin_default_event_sink_get_type ())
G_DECLARE_FINAL_TYPE (ResinDefaultEventSink, resin_default_event_sink, RESIN,
                      DEFAULT_EVENT_SINK, GObject)

#define RESIN_TYPE_CALLBACK_EVENT_SINK (resin_callback_event_sink_get_type ())
G_DECLARE_FINAL_TYPE (ResinCallbackEventSink, resin_callback_event_sink, RESIN,
                      CALLBACK_EVENT_SINK, GObject)

typedef void (* ResinEventSinkCallback) (const ResinEvent * event,
    ResinCpuContext * cpu_context, gpointer user_data);

struct _ResinEventSinkInterface
{
  GTypeInterface parent;

  ResinEventType (* query_mask) (ResinEventSink * self);
  void (* start) (ResinEventSink * self);
  void (* process) (ResinEventSink * self, const ResinEvent * event,
      ResinCpuContext * cpu_context);
  void (* flush) (ResinEventSink * self);
  void (* stop) (ResinEventSink * self);
};

RESIN_API ResinEventType resin_event_sink_query_mask (ResinEventSink * self);
RESIN_API void resin_event_sink_start (ResinEventSink * self);
RESIN_API void resin_event_sink_process (ResinEventSink * self,
    const ResinEvent * event, ResinCpuContext * cpu_context);
RESIN_API void resin_event_sink_flush (ResinEventSink * self);
RESIN_API void resin_event_sink_stop (ResinEventSink * self);

RESIN_API ResinEventSink * resin_event_sink_make_default (void);
RESIN_API ResinEventSink * resin_event_sink_make_from_callback (ResinEventType mask,
    ResinEventSinkCallback callback, gpointer data, GDestroyNotify data_destroy);

G_END_DECLS

#endif
