/*
 * Copyright (C) 2026 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#ifndef __RESIN_V8_API_H__
#define __RESIN_V8_API_H__

#include "resinv8core.h"

struct ResinV8Api
{
  ResinV8Core * core;

  GPtrArray * apis;
  GPtrArray * entries;
};

G_GNUC_INTERNAL void _resin_v8_api_init (ResinV8Api * self, ResinV8Core * core,
    v8::Local<v8::ObjectTemplate> scope);
G_GNUC_INTERNAL void _resin_v8_api_realize (ResinV8Api * self);
G_GNUC_INTERNAL void _resin_v8_api_finalize (ResinV8Api * self);

#endif
