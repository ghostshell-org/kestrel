/*
 * Copyright (C) 2008-2018 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#ifndef __RESIN_ALLOCATION_TRACKER_H__
#define __RESIN_ALLOCATION_TRACKER_H__

#include <glib-object.h>
#include <resin/resindefs.h>
#include <resin/resinbacktracer.h>

G_BEGIN_DECLS

#define RESIN_TYPE_ALLOCATION_TRACKER (resin_allocation_tracker_get_type ())
G_DECLARE_FINAL_TYPE (ResinAllocationTracker, resin_allocation_tracker, RESIN,
    ALLOCATION_TRACKER, GObject)

typedef gboolean (* ResinAllocationTrackerFilterFunction) (
    ResinAllocationTracker * tracker, gpointer address, guint size,
    gpointer user_data);

RESIN_API ResinAllocationTracker * resin_allocation_tracker_new (void);
RESIN_API ResinAllocationTracker * resin_allocation_tracker_new_with_backtracer (
    ResinBacktracer * backtracer);

RESIN_API void resin_allocation_tracker_set_filter_function (
    ResinAllocationTracker * self, ResinAllocationTrackerFilterFunction filter,
    gpointer user_data);

RESIN_API void resin_allocation_tracker_begin (ResinAllocationTracker * self);
RESIN_API void resin_allocation_tracker_end (ResinAllocationTracker * self);

RESIN_API guint resin_allocation_tracker_peek_block_count (
    ResinAllocationTracker * self);
RESIN_API guint resin_allocation_tracker_peek_block_total_size (
    ResinAllocationTracker * self);
RESIN_API GList * resin_allocation_tracker_peek_block_list (
    ResinAllocationTracker * self);
RESIN_API GList * resin_allocation_tracker_peek_block_groups (
    ResinAllocationTracker * self);

/*< Internal API */
void resin_allocation_tracker_on_malloc (ResinAllocationTracker * self,
    gpointer address, guint size);
void resin_allocation_tracker_on_free (ResinAllocationTracker * self,
    gpointer address);
void resin_allocation_tracker_on_realloc (ResinAllocationTracker * self,
    gpointer old_address, gpointer new_address, guint new_size);

void resin_allocation_tracker_on_malloc_full (
    ResinAllocationTracker * self, gpointer address, guint size,
    const ResinCpuContext * cpu_context);
void resin_allocation_tracker_on_free_full (ResinAllocationTracker * self,
    gpointer address, const ResinCpuContext * cpu_context);
void resin_allocation_tracker_on_realloc_full (
    ResinAllocationTracker * self, gpointer old_address, gpointer new_address,
    guint new_size, const ResinCpuContext * cpu_context);

G_END_DECLS

#endif
