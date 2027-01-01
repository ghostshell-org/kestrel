/*
 * Copyright (C) 2022 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#include "resincyclesampler.h"

#include <time.h>

struct _ResinCycleSampler
{
  GObject parent;
};

static void resin_cycle_sampler_iface_init (gpointer g_iface,
    gpointer iface_data);
static ResinSample resin_cycle_sampler_sample (ResinSampler * sampler);

G_DEFINE_TYPE_EXTENDED (ResinCycleSampler,
                        resin_cycle_sampler,
                        G_TYPE_OBJECT,
                        0,
                        G_IMPLEMENT_INTERFACE (RESIN_TYPE_SAMPLER,
                                               resin_cycle_sampler_iface_init))

static void
resin_cycle_sampler_class_init (ResinCycleSamplerClass * klass)
{
}

static void
resin_cycle_sampler_iface_init (gpointer g_iface,
                              gpointer iface_data)
{
  ResinSamplerInterface * iface = g_iface;

  iface->sample = resin_cycle_sampler_sample;
}

static void
resin_cycle_sampler_init (ResinCycleSampler * self)
{
}

ResinSampler *
resin_cycle_sampler_new (void)
{
  return g_object_new (RESIN_TYPE_CYCLE_SAMPLER, NULL);
}

gboolean
resin_cycle_sampler_is_available (ResinCycleSampler * self)
{
  return TRUE;
}

static ResinSample
resin_cycle_sampler_sample (ResinSampler * sampler)
{
  struct timespec t;

  if (clock_gettime (CLOCK_PROF, &t) != 0)
    return 0;

  return (t.tv_sec * G_GUINT64_CONSTANT (1000000000)) + t.tv_nsec;
}
