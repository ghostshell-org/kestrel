/*
 * Copyright (C) 2017-2022 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#ifndef __RESIN_V8_DATABASE_H__
#define __RESIN_V8_DATABASE_H__

#include "resinv8core.h"
#include "resinmemoryvfs.h"

struct ResinV8Database
{
  ResinV8Core * core;

  GHashTable * databases;
  GHashTable * statements;
  v8::Global<v8::FunctionTemplate> * database;
  v8::Global<v8::FunctionTemplate> * statement;

  ResinMemoryVfs * memory_vfs;
};

G_GNUC_INTERNAL void _resin_v8_database_init (ResinV8Database * self,
    ResinV8Core * core, v8::Local<v8::ObjectTemplate> scope);
G_GNUC_INTERNAL void _resin_v8_database_realize (ResinV8Database * self);
G_GNUC_INTERNAL void _resin_v8_database_dispose (ResinV8Database * self);
G_GNUC_INTERNAL void _resin_v8_database_finalize (ResinV8Database * self);

#endif
