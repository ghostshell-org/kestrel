/*
 * Copyright (C) 2008-2018 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 * Copyright (C) 2008 Christian Berentsen <jc.berentsen@gmail.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#ifndef __RESIN_CYCLE_SAMPLER_H__
#define __RESIN_CYCLE_SAMPLER_H__

#include "resinsampler.h"

G_BEGIN_DECLS

#define RESIN_TYPE_CYCLE_SAMPLER (resin_cycle_sampler_get_type ())
G_DECLARE_FINAL_TYPE (ResinCycleSampler, resin_cycle_sampler, RESIN, CYCLE_SAMPLER,
    GObject)

RESIN_API ResinSampler * resin_cycle_sampler_new (void);

RESIN_API gboolean resin_cycle_sampler_is_available (ResinCycleSampler * self);

G_END_DECLS

#endif
