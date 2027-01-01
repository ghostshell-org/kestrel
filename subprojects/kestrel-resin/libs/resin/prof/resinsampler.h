/*
 * Copyright (C) 2008-2018 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 * Copyright (C) 2008 Christian Berentsen <jc.berentsen@gmail.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#ifndef __RESIN_SAMPLER_H__
#define __RESIN_SAMPLER_H__

#include <glib-object.h>
#include <resin/resindefs.h>

G_BEGIN_DECLS

#define RESIN_TYPE_SAMPLER (resin_sampler_get_type ())
G_DECLARE_INTERFACE (ResinSampler, resin_sampler, RESIN, SAMPLER, GObject)

typedef guint64 ResinSample;

struct _ResinSamplerInterface
{
  GTypeInterface parent;

  ResinSample (* sample) (ResinSampler * self);
};

RESIN_API ResinSample resin_sampler_sample (ResinSampler * self);

G_END_DECLS

#endif
