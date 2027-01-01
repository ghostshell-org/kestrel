/*
 * Copyright (C) 2008-2018 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#ifndef __FAKE_BACKTRACER_H__
#define __FAKE_BACKTRACER_H__

#include <glib-object.h>
#include <resin/resin.h>

G_BEGIN_DECLS

#define RESIN_TYPE_FAKE_BACKTRACER (resin_fake_backtracer_get_type ())
G_DECLARE_FINAL_TYPE (ResinFakeBacktracer, resin_fake_backtracer, RESIN,
    FAKE_BACKTRACER, GObject)

struct _ResinFakeBacktracer
{
  GObject parent;

  const ResinReturnAddress * ret_addrs;
  guint num_ret_addrs;
};

ResinBacktracer * resin_fake_backtracer_new (const ResinReturnAddress * ret_addrs,
    guint num_ret_addrs);

G_END_DECLS

#endif
