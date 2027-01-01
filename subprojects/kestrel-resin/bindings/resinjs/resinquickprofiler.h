/*
 * Copyright (C) 2025 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#ifndef __RESIN_QUICK_PROFILER_H__
#define __RESIN_QUICK_PROFILER_H__

#include "resinquickinterceptor.h"
#include "resinquicksampler.h"

G_BEGIN_DECLS

typedef struct _ResinQuickProfiler ResinQuickProfiler;

struct _ResinQuickProfiler
{
  ResinQuickSampler * sampler;
  ResinQuickInterceptor * interceptor;
  ResinQuickCore * core;

  JSClassID profiler_class;
};

G_GNUC_INTERNAL void _resin_quick_profiler_init (ResinQuickProfiler * self,
    JSValue ns, ResinQuickSampler * sampler, ResinQuickInterceptor * interceptor,
    ResinQuickCore * core);
G_GNUC_INTERNAL void _resin_quick_profiler_dispose (ResinQuickProfiler * self);
G_GNUC_INTERNAL void _resin_quick_profiler_finalize (ResinQuickProfiler * self);

G_END_DECLS

#endif
