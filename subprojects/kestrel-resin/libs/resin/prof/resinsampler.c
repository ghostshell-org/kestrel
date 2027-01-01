/*
 * Copyright (C) 2008-2018 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 * Copyright (C) 2008 Christian Berentsen <jc.berentsen@gmail.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#include "resinsampler.h"

G_DEFINE_INTERFACE (ResinSampler, resin_sampler, G_TYPE_OBJECT)

static void
resin_sampler_default_init (ResinSamplerInterface * iface)
{
}

ResinSample
resin_sampler_sample (ResinSampler * self)
{
  ResinSamplerInterface * iface = RESIN_SAMPLER_GET_IFACE (self);

  g_assert (iface->sample != NULL);

  return iface->sample (self);
}
