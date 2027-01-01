/*
 * Copyright (C) 2008-2024 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 * Copyright (C) 2008 Christian Berentsen <jc.berentsen@gmail.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#include "resinbusycyclesampler.h"

#define _WIN32_LEAN_AND_MEAN
#undef WINVER
#undef _WIN32_WINNT
#define WINVER 0x0600
#define _WIN32_WINNT 0x0600
#include <windows.h>

typedef BOOL (WINAPI * QueryThreadCycleTimeFunc) (HANDLE ThreadHandle,
    PULONG64 CycleTime);

struct _ResinBusyCycleSampler
{
  GObject parent;

  QueryThreadCycleTimeFunc query_thread_cycle_time;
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
  self->query_thread_cycle_time = (QueryThreadCycleTimeFunc) GetProcAddress (
      GetModuleHandleW (L"kernel32.dll"), "QueryThreadCycleTime");
}

ResinSampler *
resin_busy_cycle_sampler_new (void)
{
  return g_object_new (RESIN_TYPE_BUSY_CYCLE_SAMPLER, NULL);
}

gboolean
resin_busy_cycle_sampler_is_available (ResinBusyCycleSampler * self)
{
  return (self->query_thread_cycle_time != NULL);
}

static ResinSample
resin_busy_cycle_sampler_sample (ResinSampler * sampler)
{
  ResinBusyCycleSampler * self = (ResinBusyCycleSampler *) sampler;
  ResinSample result = 0;

  self->query_thread_cycle_time (GetCurrentThread (), &result);

  return result;
}
