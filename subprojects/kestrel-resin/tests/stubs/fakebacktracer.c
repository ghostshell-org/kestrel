/*
 * Copyright (C) 2008-2018 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 * Copyright (C) 2021 Francesco Tamagni <mrmacete@protonmail.ch>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#include "fakebacktracer.h"
#include <string.h>

static void resin_fake_backtracer_iface_init (gpointer g_iface,
    gpointer iface_data);
static void resin_fake_backtracer_generate (ResinBacktracer * backtracer,
    const ResinCpuContext * cpu_context,
    ResinReturnAddressArray * return_addresses, guint limit);

G_DEFINE_TYPE_EXTENDED (ResinFakeBacktracer,
                        resin_fake_backtracer,
                        G_TYPE_OBJECT,
                        0,
                        G_IMPLEMENT_INTERFACE (RESIN_TYPE_BACKTRACER,
                                               resin_fake_backtracer_iface_init))

static void
resin_fake_backtracer_class_init (ResinFakeBacktracerClass * klass)
{
}

static void
resin_fake_backtracer_iface_init (gpointer g_iface,
                                gpointer iface_data)
{
  ResinBacktracerInterface * iface = g_iface;

  iface->generate = resin_fake_backtracer_generate;
}

static void
resin_fake_backtracer_init (ResinFakeBacktracer * self)
{
}

ResinBacktracer *
resin_fake_backtracer_new (const ResinReturnAddress * ret_addrs,
                         guint num_ret_addrs)
{
  ResinFakeBacktracer * backtracer;

  backtracer = g_object_new (RESIN_TYPE_FAKE_BACKTRACER, NULL);
  backtracer->ret_addrs = ret_addrs;
  backtracer->num_ret_addrs = num_ret_addrs;

  return RESIN_BACKTRACER (backtracer);
}

static void
resin_fake_backtracer_generate (ResinBacktracer * backtracer,
                              const ResinCpuContext * cpu_context,
                              ResinReturnAddressArray * return_addresses,
                              guint limit)
{
  ResinFakeBacktracer * self = RESIN_FAKE_BACKTRACER (backtracer);
  guint depth = MIN (limit, self->num_ret_addrs);

  memcpy (return_addresses->items, self->ret_addrs,
      depth * sizeof (ResinReturnAddress));
  return_addresses->len = depth;
}
