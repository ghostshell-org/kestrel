/*
 * Copyright (C) 2011-2022 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#include "resinbusycyclesampler.h"

#include <mach/mach.h>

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
  ResinBusyCycleSampler * sampler;

  sampler = g_object_new (RESIN_TYPE_BUSY_CYCLE_SAMPLER, NULL);

  return RESIN_SAMPLER (sampler);
}

gboolean
resin_busy_cycle_sampler_is_available (ResinBusyCycleSampler * self)
{
  return TRUE;
}

static ResinSample
resin_busy_cycle_sampler_sample (ResinSampler * sampler)
{
  mach_port_t port;
  thread_basic_info_data_t info;
  mach_msg_type_number_t info_count = THREAD_BASIC_INFO_COUNT;
  G_GNUC_UNUSED kern_return_t kr;

  port = mach_thread_self ();
  kr = thread_info (port, THREAD_BASIC_INFO,
      (thread_info_t) &info, &info_count);
  g_assert (kr == KERN_SUCCESS);
  mach_port_deallocate (mach_task_self (), port);

  /*
   * We could convert this to actual cycles, but doing so would be a waste
   * of time, because ResinSample is an abstract unit anyway.
   */
  return ((ResinSample) info.user_time.seconds * G_USEC_PER_SEC) +
      info.user_time.microseconds;
}
