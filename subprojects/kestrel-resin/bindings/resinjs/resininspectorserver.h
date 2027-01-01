/*
 * Copyright (C) 2018-2022 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#ifndef __RESIN_INSPECTOR_SERVER_H__
#define __RESIN_INSPECTOR_SERVER_H__

#include <glib-object.h>
#include <resin/resindefs.h>

G_BEGIN_DECLS

#define RESIN_TYPE_INSPECTOR_SERVER (resin_inspector_server_get_type ())
G_DECLARE_FINAL_TYPE (ResinInspectorServer, resin_inspector_server, RESIN,
    INSPECTOR_SERVER, GObject)

RESIN_API ResinInspectorServer * resin_inspector_server_new (void);
RESIN_API ResinInspectorServer * resin_inspector_server_new_with_port (guint port);

RESIN_API gboolean resin_inspector_server_start (ResinInspectorServer * self,
    GError ** error);
RESIN_API void resin_inspector_server_stop (ResinInspectorServer * self);

RESIN_API void resin_inspector_server_post_message (ResinInspectorServer * self,
    const gchar * message);

G_END_DECLS

#endif
