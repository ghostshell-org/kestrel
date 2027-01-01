/*
 * Copyright (C) 2010-2024 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#ifndef __RESIN_V8_MODULE_H__
#define __RESIN_V8_MODULE_H__

#include "resinv8core.h"

struct ResinV8Module
{
  ResinV8Core * core;

  GHashTable * values;
  GHashTable * maps;

  v8::Global<v8::FunctionTemplate> * klass;

  v8::Global<v8::Object> * import_value;
  v8::Global<v8::Object> * export_value;

  v8::Global<v8::String> * type_key;
  v8::Global<v8::String> * name_key;
  v8::Global<v8::String> * module_key;
  v8::Global<v8::String> * address_key;
  v8::Global<v8::String> * slot_key;
  v8::Global<v8::String> * variable_value;
};

G_GNUC_INTERNAL void _resin_v8_module_init (ResinV8Module * self,
    ResinV8Core * core, v8::Local<v8::ObjectTemplate> scope);
G_GNUC_INTERNAL void _resin_v8_module_realize (ResinV8Module * self);
G_GNUC_INTERNAL void _resin_v8_module_dispose (ResinV8Module * self);
G_GNUC_INTERNAL void _resin_v8_module_finalize (ResinV8Module * self);

G_GNUC_INTERNAL v8::Local<v8::Object> _resin_v8_module_new_from_handle (
    ResinModule * handle, ResinV8Module * parent);
G_GNUC_INTERNAL v8::Local<v8::Object> _resin_v8_module_new_take_handle (
    ResinModule * handle, ResinV8Module * parent);

#endif
