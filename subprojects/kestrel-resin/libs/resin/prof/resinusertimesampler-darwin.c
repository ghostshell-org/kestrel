/*
 * Copyright (C) 2025 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#include "resinusertimesampler.h"

#include <mach/mach.h>

enum
{
  PROP_0,
  PROP_THREAD_ID,
};

struct _ResinUserTimeSampler
{
  GObject parent;

  ResinThreadId thread_id;
};

static void resin_user_time_sampler_iface_init (gpointer g_iface,
    gpointer iface_data);
static void resin_user_time_sampler_get_property (GObject * object,
    guint property_id, GValue * value, GParamSpec * pspec);
static void resin_user_time_sampler_set_property (GObject * object,
    guint property_id, const GValue * value, GParamSpec * pspec);
static ResinSample resin_user_time_sampler_sample (ResinSampler * sampler);

G_DEFINE_TYPE_EXTENDED (ResinUserTimeSampler,
                        resin_user_time_sampler,
                        G_TYPE_OBJECT,
                        0,
                        G_IMPLEMENT_INTERFACE (RESIN_TYPE_SAMPLER,
                        resin_user_time_sampler_iface_init))

static void
resin_user_time_sampler_class_init (ResinUserTimeSamplerClass * klass)
{
  GObjectClass * object_class = G_OBJECT_CLASS (klass);

  object_class->get_property = resin_user_time_sampler_get_property;
  object_class->set_property = resin_user_time_sampler_set_property;

  g_object_class_install_property (object_class, PROP_THREAD_ID,
      g_param_spec_uint64 ("thread-id", "ThreadID", "Thread ID to sample", 0,
      G_MAXUINT64, 0, G_PARAM_READWRITE | G_PARAM_CONSTRUCT_ONLY |
      G_PARAM_STATIC_STRINGS));
}

static void
resin_user_time_sampler_iface_init (gpointer g_iface,
                                  gpointer iface_data)
{
  ResinSamplerInterface * iface = g_iface;

  iface->sample = resin_user_time_sampler_sample;
}

static void
resin_user_time_sampler_init (ResinUserTimeSampler * self)
{
}

static void
resin_user_time_sampler_get_property (GObject * object,
                                    guint property_id,
                                    GValue * value,
                                    GParamSpec * pspec)
{
  ResinUserTimeSampler * self = RESIN_USER_TIME_SAMPLER (object);

  switch (property_id)
  {
    case PROP_THREAD_ID:
      g_value_set_uint64 (value, self->thread_id);
      break;
    default:
      G_OBJECT_WARN_INVALID_PROPERTY_ID (object, property_id, pspec);
  }
}

static void
resin_user_time_sampler_set_property (GObject * object,
                                    guint property_id,
                                    const GValue * value,
                                    GParamSpec * pspec)
{
  ResinUserTimeSampler * self = RESIN_USER_TIME_SAMPLER (object);

  switch (property_id)
  {
    case PROP_THREAD_ID:
      self->thread_id = g_value_get_uint64 (value);
      break;
    default:
      G_OBJECT_WARN_INVALID_PROPERTY_ID (object, property_id, pspec);
  }
}

ResinSampler *
resin_user_time_sampler_new (void)
{
  return g_object_new (RESIN_TYPE_USER_TIME_SAMPLER,
      "thread-id", (guint64) resin_process_get_current_thread_id (),
      NULL);
}

ResinSampler *
resin_user_time_sampler_new_with_thread_id (ResinThreadId thread_id)
{
  return g_object_new (RESIN_TYPE_USER_TIME_SAMPLER,
      "thread-id", (guint64) thread_id,
      NULL);
}

gboolean
resin_user_time_sampler_is_available (ResinUserTimeSampler * self)
{
  return TRUE;
}

static ResinSample
resin_user_time_sampler_sample (ResinSampler * sampler)
{
  ResinUserTimeSampler * self;
  thread_basic_info_data_t info;
  mach_msg_type_number_t info_count;

  self = RESIN_USER_TIME_SAMPLER (sampler);

  info_count = THREAD_BASIC_INFO_COUNT;
  if (thread_info (self->thread_id, THREAD_BASIC_INFO, (thread_info_t) &info,
        &info_count) != KERN_SUCCESS)
  {
    return 0;
  }

  return ((ResinSample) info.user_time.seconds * G_USEC_PER_SEC) +
      info.user_time.microseconds;
}
