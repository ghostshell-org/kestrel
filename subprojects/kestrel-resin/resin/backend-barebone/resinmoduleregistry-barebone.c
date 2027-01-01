/*
 * Copyright (C) 2025-2026 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#include "resinmoduleregistry-priv.h"

#include "resin/resinbarebone.h"

void
_resin_module_registry_activate (ResinModuleRegistry * self)
{
  resin_barebone_on_registry_activating (self);
}

void
_resin_module_registry_deactivate (ResinModuleRegistry * self)
{
  resin_barebone_on_registry_deactivating (self);
}

G_GNUC_WEAK void
resin_barebone_on_registry_activating (ResinModuleRegistry * registry)
{
}

G_GNUC_WEAK void
resin_barebone_on_registry_deactivating (ResinModuleRegistry * registry)
{
}

void
resin_barebone_register_module (ResinModuleRegistry * registry,
                              ResinModule * module)
{
  _resin_module_registry_register (registry, module);
}

void
resin_barebone_unregister_module (ResinModuleRegistry * registry,
                                ResinAddress base_address)
{
  _resin_module_registry_unregister (registry, base_address);
}
