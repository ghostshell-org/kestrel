/*
 * Copyright (C) 2026 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#ifndef __RESIN_THUMB_WRITER_PRIV_H__
#define __RESIN_THUMB_WRITER_PRIV_H__

#include "resinthumbwriter.h"

G_BEGIN_DECLS

G_GNUC_INTERNAL void _resin_thumb_writer_log_pending_literals (
    ResinThumbWriter * self, ResinMetalArray * log);
G_GNUC_INTERNAL void _resin_thumb_writer_put_address (ResinThumbWriter * self,
    ResinAddress address);

G_END_DECLS

#endif
