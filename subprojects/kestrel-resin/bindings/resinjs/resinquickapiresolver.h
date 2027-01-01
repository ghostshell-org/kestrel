/*
 * Copyright (C) 2020 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#ifndef __RESIN_QUICK_API_RESOLVER_H__
#define __RESIN_QUICK_API_RESOLVER_H__

#include "resinquickobject.h"

G_BEGIN_DECLS

typedef struct _ResinQuickApiResolver ResinQuickApiResolver;

struct _ResinQuickApiResolver
{
  ResinQuickCore * core;

  ResinQuickObjectManager objects;

  JSClassID api_resolver_class;
};

G_GNUC_INTERNAL void _resin_quick_api_resolver_init (ResinQuickApiResolver * self,
    JSValue ns, ResinQuickCore * core);
G_GNUC_INTERNAL void _resin_quick_api_resolver_dispose (
    ResinQuickApiResolver * self);
G_GNUC_INTERNAL void _resin_quick_api_resolver_finalize (
    ResinQuickApiResolver * self);

G_END_DECLS

#endif
