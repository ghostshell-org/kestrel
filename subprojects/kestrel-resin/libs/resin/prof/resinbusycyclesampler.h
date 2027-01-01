/*
 * Copyright (C) 2008-2018 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 * Copyright (C) 2008 Christian Berentsen <jc.berentsen@gmail.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#ifndef __RESIN_BUSY_CYCLE_SAMPLER_H__
#define __RESIN_BUSY_CYCLE_SAMPLER_H__

#include "resinsampler.h"

G_BEGIN_DECLS

#define RESIN_TYPE_BUSY_CYCLE_SAMPLER (resin_busy_cycle_sampler_get_type ())
G_DECLARE_FINAL_TYPE (ResinBusyCycleSampler, resin_busy_cycle_sampler, RESIN,
    BUSY_CYCLE_SAMPLER, GObject)

RESIN_API ResinSampler * resin_busy_cycle_sampler_new (void);

RESIN_API gboolean resin_busy_cycle_sampler_is_available (
    ResinBusyCycleSampler * self);

G_END_DECLS

#endif
