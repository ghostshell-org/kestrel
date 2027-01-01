/*
 * Copyright (C) 2025-2026 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#ifndef __RESIN_MODULE_REGISTRY_H__
#define __RESIN_MODULE_REGISTRY_H__

#include <resin/resinprocess.h>

G_BEGIN_DECLS

#define RESIN_TYPE_MODULE_REGISTRY (resin_module_registry_get_type ())
G_DECLARE_FINAL_TYPE (ResinModuleRegistry, resin_module_registry, RESIN,
                      MODULE_REGISTRY, GObject)

RESIN_API void resin_module_registry_set_rtld_notifier_offsets (
    const guint * offsets, guint n_offsets);

RESIN_API ResinModuleRegistry * resin_module_registry_obtain (void);

RESIN_API void resin_module_registry_enumerate_modules (ResinModuleRegistry * self,
    ResinFoundModuleFunc func, gpointer user_data);

RESIN_API void resin_module_registry_lock (ResinModuleRegistry * self);
RESIN_API void resin_module_registry_unlock (ResinModuleRegistry * self);

RESIN_API void resin_module_registry_begin_replay (ResinModuleRegistry * self);
RESIN_API void resin_module_registry_end_replay (ResinModuleRegistry * self);

G_END_DECLS

#endif
