/*
 * Copyright (C) 2026 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#ifndef __RESIN_QUICK_API_H__
#define __RESIN_QUICK_API_H__

#include "resinquickcore.h"

G_BEGIN_DECLS

typedef struct _ResinQuickApi ResinQuickApi;

struct _ResinQuickApi
{
  ResinQuickCore * core;

  GPtrArray * apis;
  GPtrArray * entries;
};

G_GNUC_INTERNAL void _resin_quick_api_init (ResinQuickApi * self, JSValue ns,
    ResinQuickCore * core);
G_GNUC_INTERNAL void _resin_quick_api_finalize (ResinQuickApi * self);

G_END_DECLS

#endif
