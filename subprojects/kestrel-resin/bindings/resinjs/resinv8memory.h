/*
 * Copyright (C) 2010-2022 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#ifndef __RESIN_V8_MEMORY_H__
#define __RESIN_V8_MEMORY_H__

#include "resinv8core.h"

#include <resin/resinmemoryaccessmonitor.h>

struct ResinV8Memory
{
  ResinV8Core * core;

  ResinMemoryAccessMonitor * monitor;
  v8::Global<v8::Function> * on_access;
};

G_GNUC_INTERNAL void _resin_v8_memory_init (ResinV8Memory * self,
    ResinV8Core * core, v8::Local<v8::ObjectTemplate> scope);
G_GNUC_INTERNAL void _resin_v8_memory_realize (ResinV8Memory * self);
G_GNUC_INTERNAL void _resin_v8_memory_dispose (ResinV8Memory * self);
G_GNUC_INTERNAL void _resin_v8_memory_finalize (ResinV8Memory * self);

#endif
