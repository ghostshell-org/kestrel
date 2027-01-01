/*
 * Copyright (C) 2015-2022 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#ifndef __RESIN_ARM64_BACKTRACER_H__
#define __RESIN_ARM64_BACKTRACER_H__

#include <resin/resinbacktracer.h>

G_BEGIN_DECLS

#define RESIN_TYPE_ARM64_BACKTRACER (resin_arm64_backtracer_get_type ())
G_DECLARE_FINAL_TYPE (ResinArm64Backtracer, resin_arm64_backtracer, RESIN,
                      ARM64_BACKTRACER, GObject)

RESIN_API ResinBacktracer * resin_arm64_backtracer_new (void);

G_END_DECLS

#endif
