/*
 * Copyright (C) 2026 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#ifndef __RESIN_NATIVE_MODULE_RESOLVER_H__
#define __RESIN_NATIVE_MODULE_RESOLVER_H__

#include <resin/resinmoduleresolver.h>

G_BEGIN_DECLS

#define RESIN_TYPE_NATIVE_MODULE_RESOLVER \
    (resin_native_module_resolver_get_type ())
G_DECLARE_FINAL_TYPE (ResinNativeModuleResolver, resin_native_module_resolver, RESIN,
                      NATIVE_MODULE_RESOLVER, GObject)

typedef ResinAddress (* ResinNativeModuleResolverLookupFunc) (const gchar * symbol,
    gpointer user_data);

RESIN_API ResinNativeModuleResolver * resin_native_module_resolver_new (void);

RESIN_API void resin_native_module_resolver_set_dynamic_lookup_handler (
    ResinNativeModuleResolver * self, ResinNativeModuleResolverLookupFunc func,
    gpointer data, GDestroyNotify data_destroy);

G_END_DECLS

#endif
