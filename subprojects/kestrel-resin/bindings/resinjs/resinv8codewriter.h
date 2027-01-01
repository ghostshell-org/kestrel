/*
 * Copyright (C) 2017-2020 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#ifndef __RESIN_V8_CODE_WRITER_H__
#define __RESIN_V8_CODE_WRITER_H__

#include "resinv8core.h"

struct ResinV8CodeWriter
{
  ResinV8Core * core;

#include "resinv8codewriter-fields.inc"
};

G_GNUC_INTERNAL void _resin_v8_code_writer_init (ResinV8CodeWriter * self,
    ResinV8Core * core, v8::Local<v8::ObjectTemplate> scope);
G_GNUC_INTERNAL void _resin_v8_code_writer_realize (ResinV8CodeWriter * self);
G_GNUC_INTERNAL void _resin_v8_code_writer_dispose (ResinV8CodeWriter * self);
G_GNUC_INTERNAL void _resin_v8_code_writer_finalize (ResinV8CodeWriter * self);

#include "resinv8codewriter-methods.inc"

#endif
