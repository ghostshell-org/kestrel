/*
 * Copyright (C) 2014-2022 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#ifndef __RESIN_V8_INSTRUCTION_H__
#define __RESIN_V8_INSTRUCTION_H__

#include "resinv8core.h"

#include <capstone.h>

struct ResinV8Instruction
{
  ResinV8Core * core;

  csh capstone;
  GHashTable * instructions;

  v8::Global<v8::FunctionTemplate> * klass;
  v8::Global<v8::Object> * template_object;
};

struct ResinV8InstructionValue
{
  v8::Global<v8::Object> * object;
  const cs_insn * insn;
  gboolean owns_memory;
  gconstpointer target;

  ResinV8Instruction * module;
};

G_GNUC_INTERNAL void _resin_v8_instruction_init (ResinV8Instruction * self,
    ResinV8Core * core, v8::Local<v8::ObjectTemplate> scope);
G_GNUC_INTERNAL void _resin_v8_instruction_realize (ResinV8Instruction * self);
G_GNUC_INTERNAL void _resin_v8_instruction_dispose (ResinV8Instruction * self);
G_GNUC_INTERNAL void _resin_v8_instruction_finalize (ResinV8Instruction * self);

G_GNUC_INTERNAL v8::Local<v8::Object> _resin_v8_instruction_new (
    csh capstone, const cs_insn * insn, gboolean is_owned, gconstpointer target,
    ResinV8Instruction * module);

G_GNUC_INTERNAL ResinV8InstructionValue * _resin_v8_instruction_new_persistent (
    ResinV8Instruction * module);
G_GNUC_INTERNAL void _resin_v8_instruction_release_persistent (
    ResinV8InstructionValue * value);

#endif
