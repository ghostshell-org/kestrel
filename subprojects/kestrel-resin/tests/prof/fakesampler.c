/*
 * Copyright (C) 2008-2018 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 * Copyright (C) 2008 Christian Berentsen <jc.berentsen@gmail.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#include "fakesampler.h"

struct _ResinFakeSampler
{
  GObject parent;

  ResinSample now;
};

static void resin_fake_sampler_iface_init (gpointer g_iface,
    gpointer iface_data);
static ResinSample resin_fake_sampler_sample (ResinSampler * sampler);

G_DEFINE_TYPE_EXTENDED (ResinFakeSampler,
                        resin_fake_sampler,
                        G_TYPE_OBJECT,
                        0,
                        G_IMPLEMENT_INTERFACE (RESIN_TYPE_SAMPLER,
                                               resin_fake_sampler_iface_init))

static void
resin_fake_sampler_class_init (ResinFakeSamplerClass * klass)
{
}

static void
resin_fake_sampler_iface_init (gpointer g_iface,
                             gpointer iface_data)
{
  ResinSamplerInterface * iface = g_iface;

  iface->sample = resin_fake_sampler_sample;
}

static void
resin_fake_sampler_init (ResinFakeSampler * self)
{
  self->now = 0;
}

ResinSampler *
resin_fake_sampler_new (void)
{
  ResinFakeSampler * sampler;

  sampler = g_object_new (RESIN_TYPE_FAKE_SAMPLER, NULL);

  return RESIN_SAMPLER (sampler);
}

void
resin_fake_sampler_advance (ResinFakeSampler * self,
                          ResinSample delta)
{
  self->now += delta;
}

static ResinSample
resin_fake_sampler_sample (ResinSampler * sampler)
{
  ResinFakeSampler * self = RESIN_FAKE_SAMPLER (sampler);
  return self->now;
}
