/*
 * Copyright (C) 2013-2020 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#ifndef __RESIN_V8_FILE_H__
#define __RESIN_V8_FILE_H__

#include "resinv8core.h"

struct ResinV8File
{
  ResinV8Core * core;

  GHashTable * files;
};

G_GNUC_INTERNAL void _resin_v8_file_init (ResinV8File * self,
    ResinV8Core * core, v8::Local<v8::ObjectTemplate> scope);
G_GNUC_INTERNAL void _resin_v8_file_realize (ResinV8File * self);
G_GNUC_INTERNAL void _resin_v8_file_dispose (ResinV8File * self);
G_GNUC_INTERNAL void _resin_v8_file_finalize (ResinV8File * self);

#endif
