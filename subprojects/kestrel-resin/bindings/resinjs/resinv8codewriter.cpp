/*
 * Copyright (C) 2017-2020 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#include "resinv8codewriter.h"

#include "resinv8macros.h"

#define RESINJS_MODULE_NAME CodeWriter

using namespace v8;

#include "resinv8codewriter.inc"

void
_resin_v8_code_writer_init (ResinV8CodeWriter * self,
                          ResinV8Core * core,
                          Local<ObjectTemplate> scope)
{
  auto isolate = core->isolate;

  self->core = core;

  auto module = External::New (isolate, self, kExternalPointerTypeTagDefault);

#include "resinv8codewriter-init.inc"
}

void
_resin_v8_code_writer_realize (ResinV8CodeWriter * self)
{
}

void
_resin_v8_code_writer_dispose (ResinV8CodeWriter * self)
{
#include "resinv8codewriter-dispose.inc"
}

void
_resin_v8_code_writer_finalize (ResinV8CodeWriter * self)
{
}
