/*
 * Copyright (C) 2025 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#include "resinmemoryaccessmonitor.h"

struct _ResinMemoryAccessMonitor
{
  GObject parent;
};

G_DEFINE_TYPE (ResinMemoryAccessMonitor, resin_memory_access_monitor, G_TYPE_OBJECT)

static void
resin_memory_access_monitor_class_init (ResinMemoryAccessMonitorClass * klass)
{
}

static void
resin_memory_access_monitor_init (ResinMemoryAccessMonitor * self)
{
}

ResinMemoryAccessMonitor *
resin_memory_access_monitor_new (const ResinMemoryRange * ranges,
                               guint num_ranges,
                               ResinPageProtection access_mask,
                               gboolean auto_reset,
                               ResinMemoryAccessNotify func,
                               gpointer data,
                               GDestroyNotify data_destroy)
{
  if (data_destroy != NULL)
    data_destroy (data);

  return g_object_new (RESIN_TYPE_MEMORY_ACCESS_MONITOR, NULL);
}

gboolean
resin_memory_access_monitor_enable (ResinMemoryAccessMonitor * self,
                                  GError ** error)
{
  g_set_error (error, RESIN_ERROR, RESIN_ERROR_NOT_SUPPORTED,
      "Not supported by the Barebone backend");
  return FALSE;
}

void
resin_memory_access_monitor_disable (ResinMemoryAccessMonitor * self)
{
}
