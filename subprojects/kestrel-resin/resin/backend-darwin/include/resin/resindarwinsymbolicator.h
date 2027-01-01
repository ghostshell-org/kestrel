/*
 * Copyright (C) 2018-2022 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#ifndef __RESIN_DARWIN_SYMBOLICATOR_H__
#define __RESIN_DARWIN_SYMBOLICATOR_H__

#include "resindarwin.h"

G_BEGIN_DECLS

#define RESIN_DARWIN_TYPE_SYMBOLICATOR (resin_darwin_symbolicator_get_type ())
G_DECLARE_FINAL_TYPE (ResinDarwinSymbolicator, resin_darwin_symbolicator,
                      RESIN_DARWIN, SYMBOLICATOR, GObject)

RESIN_API ResinDarwinSymbolicator * resin_darwin_symbolicator_new_with_path (
    const gchar * path, ResinCpuType cpu_type, GError ** error);
RESIN_API ResinDarwinSymbolicator * resin_darwin_symbolicator_new_with_task (
    mach_port_t task, GError ** error);

RESIN_API gboolean resin_darwin_symbolicator_load (ResinDarwinSymbolicator * self,
    GError ** error);

RESIN_API gboolean resin_darwin_symbolicator_details_from_address (
    ResinDarwinSymbolicator * self, ResinAddress address,
    ResinDebugSymbolDetails * details);
RESIN_API gchar * resin_darwin_symbolicator_name_from_address (
    ResinDarwinSymbolicator * self, ResinAddress address);

RESIN_API ResinAddress resin_darwin_symbolicator_find_function (
    ResinDarwinSymbolicator * self, const gchar * name);
RESIN_API ResinAddress * resin_darwin_symbolicator_find_functions_named (
    ResinDarwinSymbolicator * self, const gchar * name, gsize * len);
RESIN_API ResinAddress * resin_darwin_symbolicator_find_functions_matching (
    ResinDarwinSymbolicator * self, const gchar * str, gsize * len);

G_END_DECLS

#endif
