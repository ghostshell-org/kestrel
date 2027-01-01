/*
 * Copyright (C) 2026 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#ifndef __RESIN_WINDOWS_MODULE_RESOLVER_H__
#define __RESIN_WINDOWS_MODULE_RESOLVER_H__

#include <resin/resinmoduleresolver.h>

#ifndef WIN32_LEAN_AND_MEAN
# define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>

G_BEGIN_DECLS

#define RESIN_WINDOWS_TYPE_MODULE_RESOLVER \
    (resin_windows_module_resolver_get_type ())
G_DECLARE_FINAL_TYPE (ResinWindowsModuleResolver, resin_windows_module_resolver,
                      RESIN_WINDOWS, MODULE_RESOLVER, GObject)

RESIN_API ResinWindowsModuleResolver * resin_windows_module_resolver_new (
    HANDLE process);

RESIN_API void resin_windows_module_resolver_set_impersonation_token (
    ResinWindowsModuleResolver * self, HANDLE token);

G_END_DECLS

#endif
