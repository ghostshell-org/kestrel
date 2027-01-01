/*
 * Copyright (C) 2008-2022 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#ifndef __RESIN_DBGHELP_BACKTRACER_H__
#define __RESIN_DBGHELP_BACKTRACER_H__

#include "resindbghelp.h"

#include <resin/resin.h>

G_BEGIN_DECLS

#define RESIN_TYPE_DBGHELP_BACKTRACER (resin_dbghelp_backtracer_get_type ())
G_DECLARE_FINAL_TYPE (ResinDbghelpBacktracer, resin_dbghelp_backtracer, RESIN,
                      DBGHELP_BACKTRACER, GObject)

RESIN_API ResinBacktracer * resin_dbghelp_backtracer_new (ResinDbghelpImpl * dbghelp);

G_END_DECLS

#endif
