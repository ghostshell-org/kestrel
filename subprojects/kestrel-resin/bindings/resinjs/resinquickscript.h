/*
 * Copyright (C) 2020 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#ifndef __RESIN_QUICK_SCRIPT_H__
#define __RESIN_QUICK_SCRIPT_H__

#include "resinscript.h"

G_BEGIN_DECLS

#define RESIN_QUICK_TYPE_SCRIPT (resin_quick_script_get_type ())
G_DECLARE_FINAL_TYPE (ResinQuickScript, resin_quick_script, RESIN_QUICK, SCRIPT,
    GObject)

G_GNUC_INTERNAL gboolean resin_quick_script_create_context (ResinQuickScript * self,
    GError ** error);

G_END_DECLS

#endif
