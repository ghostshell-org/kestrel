/*
 * Copyright (C) 2025-2026 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#ifndef __RESIN_MODULE_REGISTRY_PRIV_H__
#define __RESIN_MODULE_REGISTRY_PRIV_H__

#include "resinmoduleregistry.h"

G_BEGIN_DECLS

typedef enum {
  RESIN_MODULE_LIVENESS_UNTRACKED,
  RESIN_MODULE_LIVENESS_LOADED,
  RESIN_MODULE_LIVENESS_UNLOADED,
} ResinModuleLiveness;

G_GNUC_INTERNAL RESIN_API GPtrArray * _resin_module_registry_get_modules (
    ResinModuleRegistry * self);

G_GNUC_INTERNAL const guint * _resin_module_registry_get_rtld_notifier_offsets (
    guint * n_offsets);

G_GNUC_INTERNAL void _resin_module_registry_activate (ResinModuleRegistry * self);
G_GNUC_INTERNAL void _resin_module_registry_deactivate (ResinModuleRegistry * self);

G_GNUC_INTERNAL void _resin_module_registry_reset (ResinModuleRegistry * self);
G_GNUC_INTERNAL void _resin_module_registry_register (ResinModuleRegistry * self,
    ResinModule * mod);
G_GNUC_INTERNAL void _resin_module_registry_unregister (ResinModuleRegistry * self,
    ResinAddress base_address);

G_GNUC_INTERNAL ResinModuleLiveness _resin_module_registry_query_liveness (
    ResinModule * module);

G_END_DECLS

#endif
