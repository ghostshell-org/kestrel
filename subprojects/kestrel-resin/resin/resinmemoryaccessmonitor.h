/*
 * Copyright (C) 2010-2022 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#ifndef __RESIN_MEMORY_ACCESS_MONITOR_H__
#define __RESIN_MEMORY_ACCESS_MONITOR_H__

#include <resin/resinprocess.h>

G_BEGIN_DECLS

#define RESIN_TYPE_MEMORY_ACCESS_MONITOR (resin_memory_access_monitor_get_type ())
G_DECLARE_FINAL_TYPE (ResinMemoryAccessMonitor, resin_memory_access_monitor, RESIN,
                      MEMORY_ACCESS_MONITOR, GObject)

typedef struct _ResinMemoryAccessDetails ResinMemoryAccessDetails;

typedef void (* ResinMemoryAccessNotify) (ResinMemoryAccessMonitor * monitor,
    const ResinMemoryAccessDetails * details, gpointer user_data);

struct _ResinMemoryAccessDetails
{
  ResinThreadId thread_id;
  ResinMemoryOperation operation;
  gpointer from;
  gpointer address;

  guint range_index;
  guint page_index;
  guint pages_completed;
  guint pages_total;

  ResinCpuContext * context;
};

RESIN_API ResinMemoryAccessMonitor * resin_memory_access_monitor_new (
    const ResinMemoryRange * ranges, guint num_ranges,
    ResinPageProtection access_mask, gboolean auto_reset,
    ResinMemoryAccessNotify func, gpointer data,
    GDestroyNotify data_destroy);

RESIN_API gboolean resin_memory_access_monitor_enable (
    ResinMemoryAccessMonitor * self, GError ** error);
RESIN_API void resin_memory_access_monitor_disable (ResinMemoryAccessMonitor * self);

G_END_DECLS

#endif
