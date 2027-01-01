/*
 * Copyright (C) 2026 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#ifndef __RESIN_PROCESS_MEMORY_H__
#define __RESIN_PROCESS_MEMORY_H__

#include <resin/resinmemory.h>
#include <resin/resinprocess.h>

G_BEGIN_DECLS

#define RESIN_TYPE_PROCESS_MEMORY (resin_process_memory_get_type ())
G_DECLARE_INTERFACE (ResinProcessMemory, resin_process_memory, RESIN, PROCESS_MEMORY,
                     GObject)

struct _ResinProcessMemoryInterface
{
  GTypeInterface parent;

  ResinProcessId (* get_pid) (ResinProcessMemory * self);
  ResinAddress (* alloc) (ResinProcessMemory * self, gsize size, gsize alignment);
  ResinAddress (* alloc_near) (ResinProcessMemory * self, ResinAddress near_address,
      gsize max_distance, gsize size, gsize alignment);
  void (* free) (ResinProcessMemory * self, ResinAddress address, gsize size);
  gboolean (* read) (ResinProcessMemory * self, ResinAddress address,
      gpointer buffer, gsize size);
  gboolean (* write) (ResinProcessMemory * self, ResinAddress address,
      gconstpointer data, gsize size);
  gboolean (* map) (ResinProcessMemory * self, ResinAddress address, gsize size,
      gconstpointer data, gsize data_size, ResinPageProtection prot);
  gboolean (* protect) (ResinProcessMemory * self, ResinAddress address,
      gsize size, ResinPageProtection prot);
  gboolean (* mark_code) (ResinProcessMemory * self, ResinAddress address,
      gsize size);
};

RESIN_API ResinProcessId resin_process_memory_get_pid (ResinProcessMemory * self);
RESIN_API ResinAddress resin_process_memory_alloc (ResinProcessMemory * self,
    gsize size, gsize alignment);
RESIN_API ResinAddress resin_process_memory_alloc_near (ResinProcessMemory * self,
    ResinAddress near_address, gsize max_distance, gsize size,
    gsize alignment);
RESIN_API void resin_process_memory_free (ResinProcessMemory * self,
    ResinAddress address, gsize size);
RESIN_API gboolean resin_process_memory_read (ResinProcessMemory * self,
    ResinAddress address, gpointer buffer, gsize size);
RESIN_API gboolean resin_process_memory_write (ResinProcessMemory * self,
    ResinAddress address, gconstpointer data, gsize size);
RESIN_API gboolean resin_process_memory_map (ResinProcessMemory * self,
    ResinAddress address, gsize size, gconstpointer data, gsize data_size,
    ResinPageProtection prot);
RESIN_API gboolean resin_process_memory_protect (ResinProcessMemory * self,
    ResinAddress address, gsize size, ResinPageProtection prot);
RESIN_API gboolean resin_process_memory_mark_code (ResinProcessMemory * self,
    ResinAddress address, gsize size);

G_END_DECLS

#endif
