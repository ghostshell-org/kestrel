/*
 * Copyright (C) 2017-2020 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#include "resinv8coderelocator.h"

#include "resinv8macros.h"

#define RESINJS_MODULE_NAME CodeRelocator

using namespace v8;

#include "resinv8coderelocator.inc"

void
_resin_v8_code_relocator_init (ResinV8CodeRelocator * self,
                             ResinV8CodeWriter * writer,
                             ResinV8Instruction * instruction,
                             ResinV8Core * core,
                             Local<ObjectTemplate> scope)
{
  auto isolate = core->isolate;

  self->writer = writer;
  self->instruction = instruction;
  self->core = core;

  auto module = External::New (isolate, self, kExternalPointerTypeTagDefault);

#include "resinv8coderelocator-init.inc"
}

void
_resin_v8_code_relocator_realize (ResinV8CodeRelocator * self)
{
}

void
_resin_v8_code_relocator_dispose (ResinV8CodeRelocator * self)
{
#include "resinv8coderelocator-dispose.inc"
}

void
_resin_v8_code_relocator_finalize (ResinV8CodeRelocator * self)
{
}
