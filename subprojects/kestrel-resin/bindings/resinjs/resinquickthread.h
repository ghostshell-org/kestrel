/*
 * Copyright (C) 2020-2024 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 * Copyright (C) 2024 Håvard Sørbø <havard@hsorbo.no>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#ifndef __RESIN_QUICK_THREAD_H__
#define __RESIN_QUICK_THREAD_H__

#include "resinquickcore.h"

#include <resin/resinbacktracer.h>

G_BEGIN_DECLS

typedef struct _ResinQuickThread ResinQuickThread;

struct _ResinQuickThread
{
  ResinQuickCore * core;

  JSClassID thread_class;

  ResinBacktracer * accurate_backtracer;
  ResinBacktracer * fuzzy_backtracer;
};

G_GNUC_INTERNAL void _resin_quick_thread_init (ResinQuickThread * self,
    JSValue ns, ResinQuickCore * core);
G_GNUC_INTERNAL void _resin_quick_thread_dispose (ResinQuickThread * self);
G_GNUC_INTERNAL void _resin_quick_thread_finalize (ResinQuickThread * self);

G_GNUC_INTERNAL JSValue _resin_quick_thread_new (JSContext * ctx,
    const ResinThreadDetails * details, ResinQuickThread * parent);

G_END_DECLS

#endif
