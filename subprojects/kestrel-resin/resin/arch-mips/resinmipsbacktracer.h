/*
 * Copyright (C) 2015-2022 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#ifndef __RESIN_MIPS_BACKTRACER_H__
#define __RESIN_MIPS_BACKTRACER_H__

#include <resin/resinbacktracer.h>

G_BEGIN_DECLS

#define RESIN_TYPE_MIPS_BACKTRACER (resin_mips_backtracer_get_type ())
G_DECLARE_FINAL_TYPE (ResinMipsBacktracer, resin_mips_backtracer, RESIN,
                      MIPS_BACKTRACER, GObject)

RESIN_API ResinBacktracer * resin_mips_backtracer_new (void);

G_END_DECLS

#endif
