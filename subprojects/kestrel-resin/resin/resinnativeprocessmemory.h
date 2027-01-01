/*
 * Copyright (C) 2026 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#ifndef __RESIN_NATIVE_PROCESS_MEMORY_H__
#define __RESIN_NATIVE_PROCESS_MEMORY_H__

#include <resin/resinprocess.h>
#include <resin/resinprocessmemory.h>

G_BEGIN_DECLS

#define RESIN_TYPE_NATIVE_PROCESS_MEMORY (resin_native_process_memory_get_type ())
G_DECLARE_FINAL_TYPE (ResinNativeProcessMemory, resin_native_process_memory, RESIN,
                      NATIVE_PROCESS_MEMORY, GObject)

RESIN_API ResinNativeProcessMemory * resin_native_process_memory_new_local (void);
RESIN_API ResinNativeProcessMemory * resin_native_process_memory_new_remote (
    ResinProcessId pid, gpointer handle);

RESIN_API gpointer resin_native_process_memory_get_handle (
    ResinNativeProcessMemory * self);

G_END_DECLS

#endif
