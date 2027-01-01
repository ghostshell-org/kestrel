/*
 * Copyright (C) 2008-2022 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 * Copyright (C) 2021 Francesco Tamagni <mrmacete@protonmail.ch>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#ifndef __RESIN_BACKTRACER_H__
#define __RESIN_BACKTRACER_H__

#include <resin/resindefs.h>
#include <resin/resinreturnaddress.h>

G_BEGIN_DECLS

#define RESIN_TYPE_BACKTRACER (resin_backtracer_get_type ())
G_DECLARE_INTERFACE (ResinBacktracer, resin_backtracer, RESIN, BACKTRACER, GObject)

struct _ResinBacktracerInterface
{
  GTypeInterface parent;

  void (* generate) (ResinBacktracer * self, const ResinCpuContext * cpu_context,
      ResinReturnAddressArray * return_addresses, guint limit);
};

RESIN_API ResinBacktracer * resin_backtracer_make_accurate (void);
RESIN_API ResinBacktracer * resin_backtracer_make_fuzzy (void);

RESIN_API void resin_backtracer_generate (ResinBacktracer * self,
    const ResinCpuContext * cpu_context,
    ResinReturnAddressArray * return_addresses);
RESIN_API void resin_backtracer_generate_with_limit (ResinBacktracer * self,
    const ResinCpuContext * cpu_context,
    ResinReturnAddressArray * return_addresses, guint limit);

G_END_DECLS

#endif
