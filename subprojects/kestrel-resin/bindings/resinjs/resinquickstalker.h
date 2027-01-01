/*
 * Copyright (C) 2020-2026 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#ifndef __RESIN_QUICK_STALKER_H__
#define __RESIN_QUICK_STALKER_H__

#include "resinquickcmodule.h"
#include "resinquickcodewriter.h"
#include "resinquickinstruction.h"

G_BEGIN_DECLS

typedef struct _ResinQuickDefaultIterator ResinQuickDefaultIterator;
typedef struct _ResinQuickSpecialIterator ResinQuickSpecialIterator;
typedef struct _ResinQuickProbeArgs ResinQuickProbeArgs;

struct _ResinQuickStalker
{
  ResinQuickCodeWriter * writer;
  ResinQuickInstruction * instruction;
  ResinQuickCModule * cmodule;
  ResinQuickCore * core;

  ResinStalker * stalker;
  guint queue_capacity;
  guint queue_drain_interval;

  GSource * flush_timer;

  JSClassID default_iterator_class;
  JSClassID special_iterator_class;
  JSClassID probe_args_class;

  ResinQuickDefaultIterator * cached_default_iterator;
  gboolean cached_default_iterator_in_use;

  ResinQuickSpecialIterator * cached_special_iterator;
  gboolean cached_special_iterator_in_use;

  ResinQuickInstructionValue * cached_instruction;
  gboolean cached_instruction_in_use;

  ResinQuickCpuContext * cached_cpu_context;
  gboolean cached_cpu_context_in_use;

  ResinQuickProbeArgs * cached_probe_args;
  gboolean cached_probe_args_in_use;
};

G_GNUC_INTERNAL void _resin_quick_stalker_init (ResinQuickStalker * self,
    JSValue ns, ResinQuickCodeWriter * writer, ResinQuickInstruction * instruction,
    ResinQuickCModule * cmodule, ResinQuickCore * core);
G_GNUC_INTERNAL void _resin_quick_stalker_flush (ResinQuickStalker * self);
G_GNUC_INTERNAL void _resin_quick_stalker_dispose (ResinQuickStalker * self);
G_GNUC_INTERNAL void _resin_quick_stalker_finalize (ResinQuickStalker * self);

G_GNUC_INTERNAL ResinStalker * _resin_quick_stalker_get (ResinQuickStalker * self);
G_GNUC_INTERNAL void _resin_quick_stalker_process_pending (ResinQuickStalker * self,
    ResinQuickScope * scope);

G_END_DECLS

#endif
