/*
 * Copyright (C) 2013-2022 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#ifndef __RESIN_ARM_BACKTRACER_H__
#define __RESIN_ARM_BACKTRACER_H__

#include <resin/resinbacktracer.h>

G_BEGIN_DECLS

#define RESIN_TYPE_ARM_BACKTRACER (resin_arm_backtracer_get_type ())
G_DECLARE_FINAL_TYPE (ResinArmBacktracer, resin_arm_backtracer, RESIN, ARM_BACKTRACER,
                      GObject)

RESIN_API ResinBacktracer * resin_arm_backtracer_new (void);

G_END_DECLS

#endif
