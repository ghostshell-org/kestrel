/*
 * Copyright (C) 2015-2018 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#ifndef __RESIN_V8_SCRIPT_H__
#define __RESIN_V8_SCRIPT_H__

#include "resinscript.h"

G_BEGIN_DECLS

#define RESIN_V8_TYPE_SCRIPT (resin_v8_script_get_type ())
G_DECLARE_FINAL_TYPE (ResinV8Script, resin_v8_script, RESIN_V8, SCRIPT, GObject)

G_GNUC_INTERNAL gboolean resin_v8_script_create_context (ResinV8Script * self,
    GError ** error);

G_END_DECLS

#endif
