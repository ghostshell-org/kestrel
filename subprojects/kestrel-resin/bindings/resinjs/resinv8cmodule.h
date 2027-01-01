/*
 * Copyright (C) 2019-2026 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#ifndef __RESIN_V8_CMODULE_H__
#define __RESIN_V8_CMODULE_H__

#include "resinv8core.h"

struct ResinV8CModuleEntry;

struct ResinV8CModule
{
  ResinV8Core * core;

  GHashTable * cmodules;

  v8::Global<v8::String> * toolchain_key;
};

G_GNUC_INTERNAL void _resin_v8_cmodule_init (ResinV8CModule * self,
    ResinV8Core * core, v8::Local<v8::ObjectTemplate> scope);
G_GNUC_INTERNAL void _resin_v8_cmodule_realize (ResinV8CModule * self);
G_GNUC_INTERNAL void _resin_v8_cmodule_dispose (ResinV8CModule * self);
G_GNUC_INTERNAL void _resin_v8_cmodule_finalize (ResinV8CModule * self);

G_GNUC_INTERNAL ResinV8CModuleEntry * _resin_v8_cmodule_find_entry (
    ResinV8CModule * self, gconstpointer address);
G_GNUC_INTERNAL ResinV8CModuleEntry * _resin_v8_cmodule_entry_ref (
    ResinV8CModuleEntry * self);
G_GNUC_INTERNAL void _resin_v8_cmodule_entry_unref (ResinV8CModuleEntry * self);

#endif
