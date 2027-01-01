/*
 * Copyright (C) 2024-2026 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#ifndef __RESIN_MODULE_DARWIN_H__
#define __RESIN_MODULE_DARWIN_H__

#include "resinmodule.h"
#include "resin/resindarwinmoduleresolver.h"

G_BEGIN_DECLS

#define RESIN_TYPE_NATIVE_MODULE (resin_native_module_get_type ())
G_DECLARE_FINAL_TYPE (ResinNativeModule, resin_native_module, RESIN, NATIVE_MODULE,
                      GObject)

G_GNUC_INTERNAL ResinNativeModule * _resin_native_module_make (const gchar * path,
    const ResinMemoryRange * range, ResinDarwinModuleResolver * resolver);

G_GNUC_INTERNAL void _resin_native_module_detach_resolver (
    ResinNativeModule * self);

G_GNUC_INTERNAL ResinMachoModule * _resin_native_module_get_macho_module (
    ResinNativeModule * self);
G_GNUC_INTERNAL GArray * _resin_native_module_get_function_starts (
    ResinNativeModule * self);

G_END_DECLS

#endif
