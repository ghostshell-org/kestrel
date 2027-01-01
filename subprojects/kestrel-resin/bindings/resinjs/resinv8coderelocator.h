/*
 * Copyright (C) 2017-2020 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#ifndef __RESIN_V8_CODE_RELOCATOR_H__
#define __RESIN_V8_CODE_RELOCATOR_H__

#include "resinv8codewriter.h"
#include "resinv8instruction.h"

struct ResinV8CodeRelocator
{
  ResinV8CodeWriter * writer;
  ResinV8Instruction * instruction;
  ResinV8Core * core;

#include "resinv8coderelocator-fields.inc"
};

G_GNUC_INTERNAL void _resin_v8_code_relocator_init (ResinV8CodeRelocator * self,
    ResinV8CodeWriter * writer, ResinV8Instruction * instruction, ResinV8Core * core,
    v8::Local<v8::ObjectTemplate> scope);
G_GNUC_INTERNAL void _resin_v8_code_relocator_realize (ResinV8CodeRelocator * self);
G_GNUC_INTERNAL void _resin_v8_code_relocator_dispose (ResinV8CodeRelocator * self);
G_GNUC_INTERNAL void _resin_v8_code_relocator_finalize (
    ResinV8CodeRelocator * self);

#include "resinv8coderelocator-methods.inc"

#endif
