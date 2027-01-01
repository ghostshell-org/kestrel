/*
 * Copyright (C) 2009-2018 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 * Copyright (C) 2009 Christian Berentsen <jc.berentsen@gmail.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#include "resinwallclocksampler.h"

struct _ResinWallClockSampler
{
  GObject parent;
};

static void resin_wall_clock_sampler_iface_init (gpointer g_iface,
    gpointer iface_data);
static ResinSample resin_wall_clock_sampler_sample (ResinSampler * sampler);

G_DEFINE_TYPE_EXTENDED (ResinWallClockSampler,
                        resin_wall_clock_sampler,
                        G_TYPE_OBJECT,
                        0,
                        G_IMPLEMENT_INTERFACE (RESIN_TYPE_SAMPLER,
                            resin_wall_clock_sampler_iface_init))

static void
resin_wall_clock_sampler_class_init (ResinWallClockSamplerClass * klass)
{
}

static void
resin_wall_clock_sampler_iface_init (gpointer g_iface,
                                   gpointer iface_data)
{
  ResinSamplerInterface * iface = g_iface;

  iface->sample = resin_wall_clock_sampler_sample;
}

static void
resin_wall_clock_sampler_init (ResinWallClockSampler * self)
{
}

ResinSampler *
resin_wall_clock_sampler_new (void)
{
  return g_object_new (RESIN_TYPE_WALL_CLOCK_SAMPLER, NULL);
}

static ResinSample
resin_wall_clock_sampler_sample (ResinSampler * sampler)
{
  return g_get_monotonic_time ();
}
