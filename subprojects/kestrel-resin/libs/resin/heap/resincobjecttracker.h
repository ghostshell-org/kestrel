/*
 * Copyright (C) 2008-2018 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#ifndef __RESIN_COBJECT_TRACKER_H__
#define __RESIN_COBJECT_TRACKER_H__

#include <glib-object.h>
#include <resin/resinbacktracer.h>

G_BEGIN_DECLS

#define RESIN_TYPE_COBJECT_TRACKER (resin_cobject_tracker_get_type ())
G_DECLARE_FINAL_TYPE (ResinCObjectTracker, resin_cobject_tracker, RESIN,
    COBJECT_TRACKER, GObject)

RESIN_API ResinCObjectTracker * resin_cobject_tracker_new (void);
RESIN_API ResinCObjectTracker * resin_cobject_tracker_new_with_backtracer (
    ResinBacktracer * backtracer);

RESIN_API void resin_cobject_tracker_track (ResinCObjectTracker * self,
    const gchar * type_name, gpointer type_constructor);

RESIN_API void resin_cobject_tracker_begin (ResinCObjectTracker * self);
RESIN_API void resin_cobject_tracker_end (ResinCObjectTracker * self);

RESIN_API guint resin_cobject_tracker_peek_total_count (ResinCObjectTracker * self,
    const gchar * type_name);
RESIN_API GList * resin_cobject_tracker_peek_object_list (ResinCObjectTracker * self);

G_END_DECLS

#endif
