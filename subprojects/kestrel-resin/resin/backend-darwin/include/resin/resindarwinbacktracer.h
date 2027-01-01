/*
 * Copyright (C) 2015-2022 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#ifndef __RESIN_DARWIN_BACKTRACER_H__
#define __RESIN_DARWIN_BACKTRACER_H__

#include <resin/resinbacktracer.h>

G_BEGIN_DECLS

#define RESIN_TYPE_DARWIN_BACKTRACER (resin_darwin_backtracer_get_type ())
G_DECLARE_FINAL_TYPE (ResinDarwinBacktracer, resin_darwin_backtracer, RESIN,
                      DARWIN_BACKTRACER, GObject)

RESIN_API ResinBacktracer * resin_darwin_backtracer_new (void);

G_END_DECLS

#endif
