/*
 * Copyright (C) 2015-2022 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#ifndef __RESIN_V8_SYMBOL_H__
#define __RESIN_V8_SYMBOL_H__

#include "resinv8core.h"

struct ResinV8Symbol
{
  ResinV8Core * core;

  GHashTable * symbols;

  v8::Global<v8::FunctionTemplate> * klass;
  v8::Global<v8::Object> * template_object;
};

G_GNUC_INTERNAL void _resin_v8_symbol_init (ResinV8Symbol * self,
    ResinV8Core * core, v8::Local<v8::ObjectTemplate> scope);
G_GNUC_INTERNAL void _resin_v8_symbol_realize (ResinV8Symbol * self);
G_GNUC_INTERNAL void _resin_v8_symbol_dispose (ResinV8Symbol * self);
G_GNUC_INTERNAL void _resin_v8_symbol_finalize (ResinV8Symbol * self);

#endif
