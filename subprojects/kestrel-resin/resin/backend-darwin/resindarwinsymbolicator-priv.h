/*
 * Copyright (C) 2026 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#ifndef __RESIN_DARWIN_SYMBOLICATOR_PRIV_H__
#define __RESIN_DARWIN_SYMBOLICATOR_PRIV_H__

#include "resin/resindarwinsymbolicator.h"

G_BEGIN_DECLS

G_GNUC_INTERNAL gboolean _resin_darwin_symbolicator_add_modules (
    ResinDarwinSymbolicator * self, GPtrArray * paths);

G_END_DECLS

#endif
