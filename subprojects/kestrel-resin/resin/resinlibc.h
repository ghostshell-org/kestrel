/*
 * Copyright (C) 2015-2021 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#ifndef __RESIN_LIBC_H__
#define __RESIN_LIBC_H__

#include <resin/resindefs.h>

G_BEGIN_DECLS

RESIN_API gpointer resin_memset (gpointer dst, gint c, gsize n);
RESIN_API gpointer resin_memcpy (gpointer dst, gconstpointer src, gsize n);
RESIN_API gpointer resin_memmove (gpointer dst, gconstpointer src, gsize n);

G_END_DECLS

#endif
