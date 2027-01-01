/*
 * Copyright (C) 2025 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#include "resinthreadregistry-priv.h"

#include "resin/resinbarebone.h"

void
_resin_thread_registry_activate (ResinThreadRegistry * self)
{
  resin_barebone_on_thread_registry_activating (self);
}

void
_resin_thread_registry_deactivate (ResinThreadRegistry * self)
{
  resin_barebone_on_thread_registry_deactivating (self);
}

G_GNUC_WEAK void
resin_barebone_on_thread_registry_activating (ResinThreadRegistry * registry)
{
}

G_GNUC_WEAK void
resin_barebone_on_thread_registry_deactivating (ResinThreadRegistry * registry)
{
}

void
resin_barebone_register_thread (ResinThreadRegistry * registry,
                              const ResinThreadDetails * thread)
{
  resin_thread_registry_register (registry, thread);
}

void
resin_barebone_unregister_thread (ResinThreadRegistry * registry,
                                ResinThreadId id)
{
  resin_thread_registry_unregister (registry, id);
}

void
resin_barebone_rename_thread (ResinThreadRegistry * registry,
                            ResinThreadId id,
                            const gchar * name)
{
  resin_thread_registry_rename (registry, id, name);
}
