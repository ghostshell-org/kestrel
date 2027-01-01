/*
 * Copyright (C) 2020-2024 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#ifndef __RESIN_QUICK_MODULE_H__
#define __RESIN_QUICK_MODULE_H__

#include "resinquickcore.h"

G_BEGIN_DECLS

typedef struct _ResinQuickModule ResinQuickModule;

struct _ResinQuickModule
{
  ResinQuickCore * core;

  JSClassID module_class;
  JSClassID module_map_class;
};

G_GNUC_INTERNAL void _resin_quick_module_init (ResinQuickModule * self,
    JSValue ns, ResinQuickCore * core);
G_GNUC_INTERNAL void _resin_quick_module_dispose (ResinQuickModule * self);
G_GNUC_INTERNAL void _resin_quick_module_finalize (ResinQuickModule * self);

G_GNUC_INTERNAL JSValue _resin_quick_module_new_from_handle (JSContext * ctx,
    ResinModule * handle, ResinQuickModule * parent);
G_GNUC_INTERNAL JSValue _resin_quick_module_new_take_handle (JSContext * ctx,
    ResinModule * handle, ResinQuickModule * parent);

G_END_DECLS

#endif
