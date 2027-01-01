/*
 * Copyright (C) 2020 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#ifndef __RESIN_QUICK_EVENT_SINK_H__
#define __RESIN_QUICK_EVENT_SINK_H__

#include "resinquickcore.h"

#include <resin/resineventsink.h>

G_BEGIN_DECLS

#define RESIN_QUICK_TYPE_JS_EVENT_SINK (resin_quick_js_event_sink_get_type ())
#define RESIN_QUICK_JS_EVENT_SINK_CAST(obj) ((ResinQuickJSEventSink *) (obj))
G_DECLARE_FINAL_TYPE (ResinQuickJSEventSink, resin_quick_js_event_sink, RESIN_QUICK,
    JS_EVENT_SINK, GObject)

#define RESIN_QUICK_TYPE_NATIVE_EVENT_SINK \
    (resin_quick_native_event_sink_get_type ())
#define RESIN_QUICK_NATIVE_EVENT_SINK_CAST(obj) \
    ((ResinQuickNativeEventSink *) (obj))
G_DECLARE_FINAL_TYPE (ResinQuickNativeEventSink, resin_quick_native_event_sink,
    RESIN_QUICK, NATIVE_EVENT_SINK, GObject)

typedef struct _ResinQuickEventSinkOptions ResinQuickEventSinkOptions;

typedef void (* ResinQuickOnEvent) (const ResinEvent * event,
    ResinCpuContext * cpu_context, gpointer user_data);

struct _ResinQuickEventSinkOptions
{
  ResinQuickCore * core;
  GMainContext * main_context;

  ResinEventType event_mask;

  guint queue_capacity;
  guint queue_drain_interval;
  JSValue on_receive;
  JSValue on_call_summary;

  ResinQuickOnEvent on_event;
  gpointer user_data;
};

G_GNUC_INTERNAL ResinEventSink * resin_quick_event_sink_new (JSContext * ctx,
    const ResinQuickEventSinkOptions * options);

G_END_DECLS

#endif
