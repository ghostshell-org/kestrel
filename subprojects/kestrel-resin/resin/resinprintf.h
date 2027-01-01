/*
 * Copyright (C) 2014 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#ifndef __RESIN_PRINTF_H__
#define __RESIN_PRINTF_H__

#include <glib.h>

G_BEGIN_DECLS

gint resin_vsnprintf (gchar * str, gsize size, const gchar * format,
    va_list args);
gint resin_snprintf (gchar * str, gsize size, const gchar * format, ...);
gint resin_vasprintf (gchar ** ret, const gchar * format, va_list ap);
gint resin_asprintf (gchar ** ret, const gchar * format, ...);

G_END_DECLS

#endif
