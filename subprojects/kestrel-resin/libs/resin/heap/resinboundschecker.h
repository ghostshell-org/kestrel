/*
 * Copyright (C) 2008-2019 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#ifndef __RESIN_BOUNDS_CHECKER_H__
#define __RESIN_BOUNDS_CHECKER_H__

#include <glib-object.h>
#include <resin/resinbacktracer.h>
#include <resin/resinheapapi.h>

G_BEGIN_DECLS

#define RESIN_TYPE_BOUNDS_CHECKER (resin_bounds_checker_get_type ())
G_DECLARE_FINAL_TYPE (ResinBoundsChecker, resin_bounds_checker, RESIN, BOUNDS_CHECKER,
    GObject)

typedef void (* ResinBoundsOutputFunc) (const gchar * text, gpointer user_data);

RESIN_API ResinBoundsChecker * resin_bounds_checker_new (ResinBacktracer * backtracer,
    ResinBoundsOutputFunc func, gpointer user_data);

RESIN_API guint resin_bounds_checker_get_pool_size (ResinBoundsChecker * self);
RESIN_API void resin_bounds_checker_set_pool_size (ResinBoundsChecker * self,
  guint pool_size);
RESIN_API guint resin_bounds_checker_get_front_alignment (ResinBoundsChecker * self);
RESIN_API void resin_bounds_checker_set_front_alignment (ResinBoundsChecker * self,
  guint pool_size);

RESIN_API void resin_bounds_checker_attach (ResinBoundsChecker * self);
RESIN_API void resin_bounds_checker_attach_to_apis (ResinBoundsChecker * self,
    const ResinHeapApiList * apis);
RESIN_API void resin_bounds_checker_detach (ResinBoundsChecker * self);

G_END_DECLS

#endif
