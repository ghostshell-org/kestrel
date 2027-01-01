/*
 * Copyright (C) 2008-2019 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 * Copyright (C) 2008 Christian Berentsen <jc.berentsen@gmail.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#ifndef __RESIN_MALLOC_COUNT_SAMPLER_H__
#define __RESIN_MALLOC_COUNT_SAMPLER_H__

#include "resinsampler.h"

#include <resin/resinheapapi.h>

G_BEGIN_DECLS

RESIN_API ResinSampler * resin_malloc_count_sampler_new (void);
RESIN_API ResinSampler * resin_malloc_count_sampler_new_with_heap_apis (
    const ResinHeapApiList * heap_apis);

G_END_DECLS

#endif
