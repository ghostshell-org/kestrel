/*
 * Copyright (C) 2008-2022 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#ifndef __RESIN_X86_BACKTRACER_H__
#define __RESIN_X86_BACKTRACER_H__

#include <resin/resinbacktracer.h>

G_BEGIN_DECLS

#define RESIN_TYPE_X86_BACKTRACER (resin_x86_backtracer_get_type ())
G_DECLARE_FINAL_TYPE (ResinX86Backtracer, resin_x86_backtracer, RESIN, X86_BACKTRACER,
                      GObject)

RESIN_API ResinBacktracer * resin_x86_backtracer_new (void);

G_END_DECLS

#endif
