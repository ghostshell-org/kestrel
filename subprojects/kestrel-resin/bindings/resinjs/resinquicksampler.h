/*
 * Copyright (C) 2025 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#ifndef __RESIN_QUICK_SAMPLER_H__
#define __RESIN_QUICK_SAMPLER_H__

#include "resinquickcore.h"

#include <resin/resin-prof.h>

G_BEGIN_DECLS

typedef struct _ResinQuickSampler ResinQuickSampler;

struct _ResinQuickSampler
{
  ResinQuickCore * core;

  JSClassID sampler_class;
  JSClassID cycle_sampler_class;
  JSClassID busy_cycle_sampler_class;
  JSClassID wall_clock_sampler_class;
  JSClassID user_time_sampler_class;
  JSClassID malloc_count_sampler_class;
  JSClassID call_count_sampler_class;
};

G_GNUC_INTERNAL void _resin_quick_sampler_init (ResinQuickSampler * self,
    JSValue ns, ResinQuickCore * core);
G_GNUC_INTERNAL void _resin_quick_sampler_dispose (ResinQuickSampler * self);
G_GNUC_INTERNAL void _resin_quick_sampler_finalize (ResinQuickSampler * self);

G_GNUC_INTERNAL gboolean _resin_quick_sampler_get (JSContext * ctx, JSValue val,
    ResinQuickSampler * parent, ResinSampler ** sampler);

G_END_DECLS

#endif
