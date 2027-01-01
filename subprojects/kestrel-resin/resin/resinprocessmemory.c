/*
 * Copyright (C) 2026 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#include "resinprocessmemory.h"

G_DEFINE_INTERFACE (ResinProcessMemory, resin_process_memory, G_TYPE_OBJECT)

static void
resin_process_memory_default_init (ResinProcessMemoryInterface * iface)
{
}

ResinProcessId
resin_process_memory_get_pid (ResinProcessMemory * self)
{
  return RESIN_PROCESS_MEMORY_GET_IFACE (self)->get_pid (self);
}

ResinAddress
resin_process_memory_alloc (ResinProcessMemory * self,
                          gsize size,
                          gsize alignment)
{
  return RESIN_PROCESS_MEMORY_GET_IFACE (self)->alloc (self, size, alignment);
}

ResinAddress
resin_process_memory_alloc_near (ResinProcessMemory * self,
                               ResinAddress near_address,
                               gsize max_distance,
                               gsize size,
                               gsize alignment)
{
  return RESIN_PROCESS_MEMORY_GET_IFACE (self)->alloc_near (self, near_address,
      max_distance, size, alignment);
}

void
resin_process_memory_free (ResinProcessMemory * self,
                         ResinAddress address,
                         gsize size)
{
  RESIN_PROCESS_MEMORY_GET_IFACE (self)->free (self, address, size);
}

gboolean
resin_process_memory_read (ResinProcessMemory * self,
                         ResinAddress address,
                         gpointer buffer,
                         gsize size)
{
  return RESIN_PROCESS_MEMORY_GET_IFACE (self)->read (self, address, buffer,
      size);
}

gboolean
resin_process_memory_write (ResinProcessMemory * self,
                          ResinAddress address,
                          gconstpointer data,
                          gsize size)
{
  return RESIN_PROCESS_MEMORY_GET_IFACE (self)->write (self, address, data,
      size);
}

gboolean
resin_process_memory_map (ResinProcessMemory * self,
                        ResinAddress address,
                        gsize size,
                        gconstpointer data,
                        gsize data_size,
                        ResinPageProtection prot)
{
  ResinProcessMemoryInterface * iface = RESIN_PROCESS_MEMORY_GET_IFACE (self);

  if (iface->map != NULL)
    return iface->map (self, address, size, data, data_size, prot);

  return resin_process_memory_write (self, address, data, data_size) &&
      resin_process_memory_protect (self, address, size, prot);
}

gboolean
resin_process_memory_protect (ResinProcessMemory * self,
                            ResinAddress address,
                            gsize size,
                            ResinPageProtection prot)
{
  return RESIN_PROCESS_MEMORY_GET_IFACE (self)->protect (self, address, size,
      prot);
}

gboolean
resin_process_memory_mark_code (ResinProcessMemory * self,
                              ResinAddress address,
                              gsize size)
{
  return RESIN_PROCESS_MEMORY_GET_IFACE (self)->mark_code (self, address, size);
}
