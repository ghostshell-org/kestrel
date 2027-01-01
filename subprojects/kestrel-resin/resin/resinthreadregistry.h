/*
 * Copyright (C) 2025-2026 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#ifndef __RESIN_THREAD_REGISTRY_H__
#define __RESIN_THREAD_REGISTRY_H__

#include <resin/resinprocess.h>

G_BEGIN_DECLS

#define RESIN_TYPE_THREAD_REGISTRY (resin_thread_registry_get_type ())
G_DECLARE_FINAL_TYPE (ResinThreadRegistry, resin_thread_registry, RESIN,
                      THREAD_REGISTRY, GObject)

#define RESIN_TYPE_THREAD_PROVIDER (resin_thread_provider_get_type ())
G_DECLARE_INTERFACE (ResinThreadProvider, resin_thread_provider, RESIN,
                     THREAD_PROVIDER, GObject)

struct _ResinThreadProviderInterface
{
  GTypeInterface parent;

  void (* activate) (ResinThreadProvider * self, ResinThreadRegistry * registry);
  void (* deactivate) (ResinThreadProvider * self);
};

RESIN_API void resin_thread_registry_set_provider (ResinThreadProvider * provider);

RESIN_API ResinThreadRegistry * resin_thread_registry_obtain (void);

RESIN_API void resin_thread_registry_enumerate_threads (ResinThreadRegistry * self,
    ResinFoundThreadFunc func, gpointer user_data);

RESIN_API void resin_thread_registry_lock (ResinThreadRegistry * self);
RESIN_API void resin_thread_registry_unlock (ResinThreadRegistry * self);

RESIN_API void resin_thread_registry_register (ResinThreadRegistry * self,
    const ResinThreadDetails * thread);
RESIN_API void resin_thread_registry_unregister (ResinThreadRegistry * self,
    ResinThreadId id);
RESIN_API void resin_thread_registry_rename (ResinThreadRegistry * self,
    ResinThreadId id, const gchar * name);

RESIN_API void resin_thread_provider_activate (ResinThreadProvider * self,
    ResinThreadRegistry * registry);
RESIN_API void resin_thread_provider_deactivate (ResinThreadProvider * self);

G_END_DECLS

#endif
