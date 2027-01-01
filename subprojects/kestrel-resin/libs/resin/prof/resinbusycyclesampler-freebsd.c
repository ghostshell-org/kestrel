/*
 * Copyright (C) 2022 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#include "resinbusycyclesampler.h"

#include <sys/resource.h>
#include <sys/time.h>
#include <sys/types.h>

struct _ResinBusyCycleSampler
{
  GObject parent;
};

static void resin_busy_cycle_sampler_iface_init (gpointer g_iface,
    gpointer iface_data);
static ResinSample resin_busy_cycle_sampler_sample (ResinSampler * sampler);

G_DEFINE_TYPE_EXTENDED (ResinBusyCycleSampler,
                        resin_busy_cycle_sampler,
                        G_TYPE_OBJECT,
                        0,
                        G_IMPLEMENT_INTERFACE (RESIN_TYPE_SAMPLER,
                            resin_busy_cycle_sampler_iface_init))

static void
resin_busy_cycle_sampler_class_init (ResinBusyCycleSamplerClass * klass)
{
}

static void
resin_busy_cycle_sampler_iface_init (gpointer g_iface,
                                   gpointer iface_data)
{
  ResinSamplerInterface * iface = g_iface;

  iface->sample = resin_busy_cycle_sampler_sample;
}

static void
resin_busy_cycle_sampler_init (ResinBusyCycleSampler * self)
{
}

ResinSampler *
resin_busy_cycle_sampler_new (void)
{
  return g_object_new (RESIN_TYPE_BUSY_CYCLE_SAMPLER, NULL);
}

gboolean
resin_busy_cycle_sampler_is_available (ResinBusyCycleSampler * self)
{
  return TRUE;
}

static ResinSample
resin_busy_cycle_sampler_sample (ResinSampler * sampler)
{
  struct rusage usage;
  const struct timeval * u, * s;

  getrusage (RUSAGE_THREAD, &usage);

  u = &usage.ru_utime;
  s = &usage.ru_stime;

  return ((u->tv_sec + s->tv_sec) * G_USEC_PER_SEC) + u->tv_usec + s->tv_usec;
}
