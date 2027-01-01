/*
 * Copyright (C) 2010-2024 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 * Copyright (C) 2024 Håvard Sørbø <havard@hsorbo.no>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#ifndef __RESIN_V8_THREAD_H__
#define __RESIN_V8_THREAD_H__

#include "resinv8core.h"

#include <resin/resinbacktracer.h>

struct ResinV8Thread
{
  ResinV8Core * core;

  v8::Global<v8::FunctionTemplate> * klass;

  ResinBacktracer * accurate_backtracer;
  ResinBacktracer * fuzzy_backtracer;

  v8::Global<v8::Symbol> * accurate_enum_value;
  v8::Global<v8::Symbol> * fuzzy_enum_value;
};

G_GNUC_INTERNAL void _resin_v8_thread_init (ResinV8Thread * self,
    ResinV8Core * core, v8::Local<v8::ObjectTemplate> scope);
G_GNUC_INTERNAL void _resin_v8_thread_realize (ResinV8Thread * self);
G_GNUC_INTERNAL void _resin_v8_thread_dispose (ResinV8Thread * self);
G_GNUC_INTERNAL void _resin_v8_thread_finalize (ResinV8Thread * self);

G_GNUC_INTERNAL v8::Local<v8::Object> _resin_v8_thread_new (
    const ResinThreadDetails * details, ResinV8Thread * module);

#endif
