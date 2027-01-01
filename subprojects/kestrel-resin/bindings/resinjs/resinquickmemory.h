/*
 * Copyright (C) 2020 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#ifndef __RESIN_QUICK_MEMORY_H__
#define __RESIN_QUICK_MEMORY_H__

#include "resinquickcore.h"

#include <resin/resinmemoryaccessmonitor.h>

G_BEGIN_DECLS

typedef struct _ResinQuickMemory ResinQuickMemory;

struct _ResinQuickMemory
{
  ResinQuickCore * core;

  ResinMemoryAccessMonitor * monitor;
  JSValue on_access;

  JSClassID memory_access_details_class;
};

G_GNUC_INTERNAL void _resin_quick_memory_init (ResinQuickMemory * self, JSValue ns,
    ResinQuickCore * core);
G_GNUC_INTERNAL void _resin_quick_memory_dispose (ResinQuickMemory * self);
G_GNUC_INTERNAL void _resin_quick_memory_finalize (ResinQuickMemory * self);

G_END_DECLS

#endif
