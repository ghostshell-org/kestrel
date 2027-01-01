/*
 * Copyright (C) 2008-2021 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#ifndef __RESIN_INSTANCE_TRACKER_H__
#define __RESIN_INSTANCE_TRACKER_H__

#include <glib-object.h>
#include <resin/resindefs.h>

G_BEGIN_DECLS

#define RESIN_TYPE_INSTANCE_TRACKER (resin_instance_tracker_get_type ())
G_DECLARE_FINAL_TYPE (ResinInstanceTracker, resin_instance_tracker, RESIN,
    INSTANCE_TRACKER, GObject)

typedef struct _ResinInstanceVTable ResinInstanceVTable;
typedef struct _ResinInstanceDetails ResinInstanceDetails;

typedef GTypeInstance * (* ResinCreateInstanceFunc) (GType type);
typedef void (* ResinFreeInstanceFunc) (GTypeInstance * instance);
typedef const gchar * (* ResinTypeIdToNameFunc) (GType type);
typedef gboolean (* ResinFilterInstanceTypeFunc) (
    ResinInstanceTracker * tracker, GType gtype, gpointer user_data);
typedef void (* ResinWalkInstanceFunc) (ResinInstanceDetails * id,
    gpointer user_data);

struct _ResinInstanceVTable
{
  ResinCreateInstanceFunc create_instance;
  ResinFreeInstanceFunc free_instance;

  ResinTypeIdToNameFunc type_id_to_name;
};

struct _ResinInstanceDetails
{
  gconstpointer address;
  guint ref_count;
  const gchar * type_name;
};

RESIN_API ResinInstanceTracker * resin_instance_tracker_new (void);

RESIN_API void resin_instance_tracker_begin (ResinInstanceTracker * self,
    ResinInstanceVTable * vtable);
RESIN_API void resin_instance_tracker_end (ResinInstanceTracker * self);

RESIN_API const ResinInstanceVTable * resin_instance_tracker_get_current_vtable (
    ResinInstanceTracker * self);

RESIN_API void resin_instance_tracker_set_type_filter_function (
    ResinInstanceTracker * self, ResinFilterInstanceTypeFunc filter,
    gpointer user_data);

RESIN_API guint resin_instance_tracker_peek_total_count (ResinInstanceTracker * self,
    const gchar * type_name);
RESIN_API GList * resin_instance_tracker_peek_instances (ResinInstanceTracker * self);
RESIN_API void resin_instance_tracker_walk_instances (ResinInstanceTracker * self,
    ResinWalkInstanceFunc func, gpointer user_data);

/*< Internal API */
void resin_instance_tracker_add_instance (ResinInstanceTracker * self,
    gpointer instance, GType instance_type);
void resin_instance_tracker_remove_instance (ResinInstanceTracker * self,
    gpointer instance, GType instance_type);

G_END_DECLS

#endif
