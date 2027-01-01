/*
 * Copyright (C) 2015-2021 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#ifndef __RESIN_LEB_H__
#define __RESIN_LEB_H__

#include <glib.h>

G_BEGIN_DECLS

G_GNUC_INTERNAL gint64 resin_read_sleb128 (const guint8 ** data,
    const guint8 * end);
G_GNUC_INTERNAL guint64 resin_read_uleb128 (const guint8 ** data,
    const guint8 * end);
G_GNUC_INTERNAL void resin_skip_leb128 (const guint8 ** data, const guint8 * end);

G_END_DECLS

#endif
