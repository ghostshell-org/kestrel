/*
 * Copyright (C) 2020-2025 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 * Copyright (C) 2023 Francesco Tamagni <mrmacete@protonmail.ch>
 * Copyright (C) 2024 Håvard Sørbø <havard@hsorbo.no>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#ifndef __RESIN_QUICK_PROCESS_H__
#define __RESIN_QUICK_PROCESS_H__

#include "resinquickcore.h"
#include "resinquickmodule.h"
#include "resinquickthread.h"

G_BEGIN_DECLS

typedef struct _ResinQuickProcess ResinQuickProcess;
typedef struct _ResinQuickExceptionHandler ResinQuickExceptionHandler;

struct _ResinQuickProcess
{
  ResinQuickModule * module;
  ResinQuickThread * thread;
  ResinQuickCore * core;

  GHashTable * thread_observers;
  GHashTable * module_observers;

  JSClassID thread_observer_class;
  JSClassID module_observer_class;

  JSValue main_module_value;

  ResinStalker * stalker;
  GSource * stalker_gc_timer;

  ResinQuickExceptionHandler * exception_handler;
};

G_GNUC_INTERNAL void _resin_quick_process_init (ResinQuickProcess * self,
    JSValue ns, ResinQuickModule * module, ResinQuickThread * thread,
    ResinQuickCore * core);
G_GNUC_INTERNAL void _resin_quick_process_flush (ResinQuickProcess * self);
G_GNUC_INTERNAL void _resin_quick_process_dispose (ResinQuickProcess * self);
G_GNUC_INTERNAL void _resin_quick_process_finalize (ResinQuickProcess * self);

G_END_DECLS

#endif
