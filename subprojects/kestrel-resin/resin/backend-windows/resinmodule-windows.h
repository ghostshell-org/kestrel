/*
 * Copyright (C) 2024-2026 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#ifndef __RESIN_MODULE_WINDOWS_H__
#define __RESIN_MODULE_WINDOWS_H__

#include <resin/resindbghelp.h>
#include <resin/resinmodule.h>
#include <resin/resinpemodule.h>
#include <resin/resinwindows.h>

G_BEGIN_DECLS

#define RESIN_TYPE_NATIVE_MODULE (resin_native_module_get_type ())
G_DECLARE_FINAL_TYPE (ResinNativeModule, resin_native_module, RESIN, NATIVE_MODULE,
                      GObject)

G_GNUC_INTERNAL ResinNativeModule * _resin_native_module_make (HMODULE handle);
G_GNUC_INTERNAL ResinNativeModule * _resin_native_module_make_remote (
    HMODULE handle, HANDLE process, ResinWindowsModuleResolver * resolver);
G_GNUC_INTERNAL void _resin_native_module_detach_resolver (
    ResinNativeModule * self);

G_GNUC_INTERNAL ResinPeModule * _resin_native_module_get_pe_module (
    ResinNativeModule * self);

G_END_DECLS

#endif
