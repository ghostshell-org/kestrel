/*
 * Copyright (C) 2025 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#ifndef __RESIN_V8_SAMPLER_H__
#define __RESIN_V8_SAMPLER_H__

#include "resinv8object.h"

#include <resin/resin-prof.h>

struct ResinV8Sampler
{
  ResinV8Core * core;

  v8::Global<v8::FunctionTemplate> * klass;

  ResinV8ObjectManager objects;
};

G_GNUC_INTERNAL void _resin_v8_sampler_init (ResinV8Sampler * self,
    ResinV8Core * core, v8::Local<v8::ObjectTemplate> scope);
G_GNUC_INTERNAL void _resin_v8_sampler_realize (ResinV8Sampler * self);
G_GNUC_INTERNAL void _resin_v8_sampler_flush (ResinV8Sampler * self);
G_GNUC_INTERNAL void _resin_v8_sampler_dispose (ResinV8Sampler * self);
G_GNUC_INTERNAL void _resin_v8_sampler_finalize (ResinV8Sampler * self);

G_GNUC_INTERNAL gboolean _resin_v8_sampler_get (v8::Local<v8::Value> value,
    ResinSampler ** sampler, ResinV8Sampler * module);

#endif
