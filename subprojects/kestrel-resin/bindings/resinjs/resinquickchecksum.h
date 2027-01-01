/*
 * Copyright (C) 2022 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#ifndef __RESIN_QUICK_CHECKSUM_H__
#define __RESIN_QUICK_CHECKSUM_H__

#include "resinquickcore.h"

G_BEGIN_DECLS

typedef struct _ResinQuickChecksum ResinQuickChecksum;

struct _ResinQuickChecksum
{
  ResinQuickCore * core;

  JSClassID checksum_class;
};

G_GNUC_INTERNAL void _resin_quick_checksum_init (ResinQuickChecksum * self,
    JSValue ns, ResinQuickCore * core);
G_GNUC_INTERNAL void _resin_quick_checksum_dispose (ResinQuickChecksum * self);
G_GNUC_INTERNAL void _resin_quick_checksum_finalize (ResinQuickChecksum * self);

G_END_DECLS

#endif
