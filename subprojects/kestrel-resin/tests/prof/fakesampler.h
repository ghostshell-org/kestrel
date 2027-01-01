/*
 * Copyright (C) 2008-2018 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 * Copyright (C) 2008 Christian Berentsen <jc.berentsen@gmail.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#ifndef __FAKE_SAMPLER_H__
#define __FAKE_SAMPLER_H__

#include <glib-object.h>
#include <resin/prof/resinsampler.h>

G_BEGIN_DECLS

#define RESIN_TYPE_FAKE_SAMPLER (resin_fake_sampler_get_type ())
G_DECLARE_FINAL_TYPE (ResinFakeSampler, resin_fake_sampler, RESIN, FAKE_SAMPLER,
    GObject)

ResinSampler * resin_fake_sampler_new (void);

void resin_fake_sampler_advance (ResinFakeSampler * self, ResinSample delta);

G_END_DECLS

#endif
