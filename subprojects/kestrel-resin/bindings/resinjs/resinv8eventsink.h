/*
 * Copyright (C) 2012-2020 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#ifndef __RESIN_V8_EVENT_SINK_H__
#define __RESIN_V8_EVENT_SINK_H__

#include "resinv8core.h"

#include <resin/resineventsink.h>

#define RESIN_V8_TYPE_JS_EVENT_SINK (resin_v8_js_event_sink_get_type ())
#define RESIN_V8_JS_EVENT_SINK_CAST(obj) ((ResinV8JSEventSink *) (obj))
G_DECLARE_FINAL_TYPE (ResinV8JSEventSink, resin_v8_js_event_sink, RESIN_V8,
    JS_EVENT_SINK, GObject)

#define RESIN_V8_TYPE_NATIVE_EVENT_SINK (resin_v8_native_event_sink_get_type ())
#define RESIN_V8_NATIVE_EVENT_SINK_CAST(obj) ((ResinV8NativeEventSink *) (obj))
G_DECLARE_FINAL_TYPE (ResinV8NativeEventSink, resin_v8_native_event_sink, RESIN_V8,
    NATIVE_EVENT_SINK, GObject)

typedef void (* ResinV8OnEvent) (const ResinEvent * event,
    ResinCpuContext * cpu_context, gpointer user_data);

struct ResinV8EventSinkOptions
{
  ResinV8Core * core;
  GMainContext * main_context;

  ResinEventType event_mask;

  guint queue_capacity;
  guint queue_drain_interval;
  v8::Local<v8::Function> on_receive;
  v8::Local<v8::Function> on_call_summary;

  ResinV8OnEvent on_event;
  gpointer user_data;
};

G_GNUC_INTERNAL ResinEventSink * resin_v8_event_sink_new (
    const ResinV8EventSinkOptions * options);

#endif
