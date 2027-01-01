/*
 * Copyright (C) 2010-2025 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 * Copyright (C) 2023 Francesco Tamagni <mrmacete@protonmail.ch>
 * Copyright (C) 2024 Håvard Sørbø <havard@hsorbo.no>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#ifndef __RESIN_V8_PROCESS_H__
#define __RESIN_V8_PROCESS_H__

#include "resinv8core.h"
#include "resinv8module.h"
#include "resinv8thread.h"

struct ResinV8ExceptionHandler;

struct ResinV8Process
{
  ResinV8Module * module;
  ResinV8Thread * thread;
  ResinV8Core * core;

  GHashTable * thread_observers;
  GHashTable * module_observers;

  v8::Global<v8::FunctionTemplate> * thread_observer;
  v8::Global<v8::FunctionTemplate> * module_observer;

  v8::Global<v8::Object> * thread_observer_value;
  v8::Global<v8::Object> * module_observer_value;
  v8::Global<v8::Object> * main_module_value;

  ResinStalker * stalker;
  GSource * stalker_gc_timer;

  ResinV8ExceptionHandler * exception_handler;
};

G_GNUC_INTERNAL void _resin_v8_process_init (ResinV8Process * self,
    ResinV8Module * module, ResinV8Thread * thread, ResinV8Core * core,
    v8::Local<v8::ObjectTemplate> scope);
G_GNUC_INTERNAL void _resin_v8_process_realize (ResinV8Process * self);
G_GNUC_INTERNAL void _resin_v8_process_flush (ResinV8Process * self);
G_GNUC_INTERNAL void _resin_v8_process_dispose (ResinV8Process * self);
G_GNUC_INTERNAL void _resin_v8_process_finalize (ResinV8Process * self);

#endif
