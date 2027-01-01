/*
 * Copyright (C) 2017-2026 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 * Copyright (C) 2024 Francesco Tamagni <mrmacete@protonmail.ch>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#ifndef __RESIN_CLOAK_H__
#define __RESIN_CLOAK_H__

#include <resin/resinmemory.h>
#include <resin/resinprocess.h>

G_BEGIN_DECLS

typedef struct _ResinCloak ResinCloak;

#define RESIN_TYPE_CLOAK_OBSERVER (resin_cloak_observer_get_type ())
G_DECLARE_INTERFACE (ResinCloakObserver, resin_cloak_observer, RESIN,
                     CLOAK_OBSERVER, GObject)

struct _ResinCloakObserverInterface
{
  GTypeInterface parent;

  void (* thread_added) (ResinCloakObserver * self, ResinThreadId id);
  void (* thread_removed) (ResinCloakObserver * self, ResinThreadId id);
};

typedef gboolean (* ResinCloakFoundThreadFunc) (ResinThreadId id,
    gpointer user_data);
typedef gboolean (* ResinCloakFoundRangeFunc) (const ResinMemoryRange * range,
    gpointer user_data);
typedef gboolean (* ResinCloakFoundFDFunc) (gint fd, gpointer user_data);
typedef void (* ResinCloakLockedFunc) (gpointer user_data);

RESIN_API void resin_cloak_add_thread (ResinThreadId id);
RESIN_API void resin_cloak_remove_thread (ResinThreadId id);
RESIN_API gboolean resin_cloak_has_thread (ResinThreadId id);
RESIN_API void resin_cloak_enumerate_threads (ResinCloakFoundThreadFunc func,
    gpointer user_data);

RESIN_API void resin_cloak_add_range (const ResinMemoryRange * range);
RESIN_API void resin_cloak_remove_range (const ResinMemoryRange * range);
RESIN_API gboolean resin_cloak_has_range_containing (ResinAddress address);
RESIN_API GArray * resin_cloak_clip_range (const ResinMemoryRange * range);
RESIN_API void resin_cloak_enumerate_ranges (ResinCloakFoundRangeFunc func,
    gpointer user_data);

RESIN_API void resin_cloak_add_file_descriptor (gint fd);
RESIN_API void resin_cloak_remove_file_descriptor (gint fd);
RESIN_API gboolean resin_cloak_has_file_descriptor (gint fd);
RESIN_API void resin_cloak_enumerate_file_descriptors (ResinCloakFoundFDFunc func,
    gpointer user_data);

RESIN_API void resin_cloak_with_lock_held (ResinCloakLockedFunc func,
    gpointer user_data);
RESIN_API gboolean resin_cloak_is_locked (void);

RESIN_API void resin_cloak_add_observer (ResinCloakObserver * observer);
RESIN_API void resin_cloak_remove_observer (ResinCloakObserver * observer);

RESIN_API void resin_cloak_observer_thread_added (ResinCloakObserver * self,
    ResinThreadId id);
RESIN_API void resin_cloak_observer_thread_removed (ResinCloakObserver * self,
    ResinThreadId id);

G_END_DECLS

#endif
