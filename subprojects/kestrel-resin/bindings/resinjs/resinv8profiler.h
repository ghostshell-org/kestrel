/*
 * Copyright (C) 2025 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#ifndef __RESIN_V8_PROFILER_H__
#define __RESIN_V8_PROFILER_H__

#include "resinv8interceptor.h"
#include "resinv8object.h"
#include "resinv8sampler.h"

struct ResinV8Profiler
{
  ResinV8Sampler * sampler;
  ResinV8Interceptor * interceptor;
  ResinV8Core * core;

  ResinV8ObjectManager objects;
};

G_GNUC_INTERNAL void _resin_v8_profiler_init (ResinV8Profiler * self,
    ResinV8Sampler * sampler, ResinV8Interceptor * interceptor, ResinV8Core * core,
    v8::Local<v8::ObjectTemplate> scope);
G_GNUC_INTERNAL void _resin_v8_profiler_realize (ResinV8Profiler * self);
G_GNUC_INTERNAL void _resin_v8_profiler_flush (ResinV8Profiler * self);
G_GNUC_INTERNAL void _resin_v8_profiler_dispose (ResinV8Profiler * self);
G_GNUC_INTERNAL void _resin_v8_profiler_finalize (ResinV8Profiler * self);

#endif
