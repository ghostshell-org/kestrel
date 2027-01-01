/*
 * Copyright (C) 2010-2026 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#ifndef __RESIN_V8_STALKER_H__
#define __RESIN_V8_STALKER_H__

#include "resinv8cmodule.h"
#include "resinv8codewriter.h"
#include "resinv8core.h"
#include "resinv8instruction.h"

struct ResinV8StalkerDefaultIterator;
struct ResinV8StalkerSpecialIterator;

struct ResinV8Stalker
{
  ResinV8CodeWriter * writer;
  ResinV8Instruction * instruction;
  ResinV8CModule * cmodule;
  ResinV8Core * core;

  ResinStalker * stalker;
  guint queue_capacity;
  guint queue_drain_interval;

  GSource * flush_timer;

  GHashTable * default_iterators;
  GHashTable * special_iterators;

  v8::Global<v8::FunctionTemplate> * default_iterator;
  v8::Global<v8::FunctionTemplate> * special_iterator;
  v8::Global<v8::ObjectTemplate> * probe_args;

  v8::Global<v8::Object> * default_iterator_value;
  v8::Global<v8::Object> * special_iterator_value;

  ResinV8StalkerDefaultIterator * cached_default_iterator;
  gboolean cached_default_iterator_in_use;

  ResinV8StalkerSpecialIterator * cached_special_iterator;
  gboolean cached_special_iterator_in_use;

  ResinV8InstructionValue * cached_instruction;
  gboolean cached_instruction_in_use;
};

G_GNUC_INTERNAL void _resin_v8_stalker_init (ResinV8Stalker * self,
    ResinV8CodeWriter * writer, ResinV8Instruction * instruction,
    ResinV8CModule * cmodule, ResinV8Core * core,
    v8::Local<v8::ObjectTemplate> scope);
G_GNUC_INTERNAL void _resin_v8_stalker_realize (ResinV8Stalker * self);
G_GNUC_INTERNAL void _resin_v8_stalker_flush (ResinV8Stalker * self);
G_GNUC_INTERNAL void _resin_v8_stalker_dispose (ResinV8Stalker * self);
G_GNUC_INTERNAL void _resin_v8_stalker_finalize (ResinV8Stalker * self);

G_GNUC_INTERNAL ResinStalker * _resin_v8_stalker_get (ResinV8Stalker * self);
G_GNUC_INTERNAL void _resin_v8_stalker_process_pending (
    ResinV8Stalker * self, ScriptStalkerScope * scope);

#endif
