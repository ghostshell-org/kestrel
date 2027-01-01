/*
 * Copyright (C) 2010-2026 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#ifndef __RESIN_WINDOWS_H__
#define __RESIN_WINDOWS_H__

#include <resin/resinmemory.h>
#include <resin/resinwindowsmoduleresolver.h>

#include <glib.h>
#ifndef WIN32_LEAN_AND_MEAN
# define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>

G_BEGIN_DECLS

RESIN_API ResinCpuType resin_windows_query_native_cpu_type (void);
RESIN_API ResinCpuType resin_windows_cpu_type_from_pid (guint pid, GError ** error);

RESIN_API gchar * resin_windows_query_thread_name (HANDLE thread);
RESIN_API ResinAddress resin_windows_query_thread_entrypoint_routine (HANDLE thread);
RESIN_API void resin_windows_parse_context (const CONTEXT * context,
    ResinCpuContext * cpu_context);
RESIN_API void resin_windows_unparse_context (const ResinCpuContext * cpu_context,
    CONTEXT * context);
RESIN_API CONTEXT * resin_windows_get_active_exceptor_context (void);

RESIN_API GBytes * resin_windows_bytes_new_from_section (HANDLE section,
    guint64 offset, gsize size, GError ** error);

RESIN_API ResinPageProtection resin_page_protection_from_windows (DWORD native_prot);
RESIN_API DWORD resin_page_protection_to_windows (ResinPageProtection prot);

G_END_DECLS

#endif
