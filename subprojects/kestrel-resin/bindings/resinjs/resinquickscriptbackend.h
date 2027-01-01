/*
 * Copyright (C) 2020 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#ifndef __RESIN_QUICK_SCRIPT_BACKEND_H__
#define __RESIN_QUICK_SCRIPT_BACKEND_H__

#include "resinscriptbackend.h"

G_BEGIN_DECLS

#define RESIN_QUICK_TYPE_SCRIPT_BACKEND (resin_quick_script_backend_get_type ())
G_DECLARE_FINAL_TYPE (ResinQuickScriptBackend, resin_quick_script_backend,
    RESIN_QUICK, SCRIPT_BACKEND, GObject)

G_END_DECLS

#endif
