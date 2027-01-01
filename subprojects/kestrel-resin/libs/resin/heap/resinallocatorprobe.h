/*
 * Copyright (C) 2008-2019 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 * Copyright (C) 2008 Christian Berentsen <jc.berentsen@gmail.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#ifndef __RESIN_ALLOCATOR_PROBE_H__
#define __RESIN_ALLOCATOR_PROBE_H__

#include "resinallocationtracker.h"

#include <resin/resinheapapi.h>

G_BEGIN_DECLS

#define RESIN_TYPE_ALLOCATOR_PROBE (resin_allocator_probe_get_type ())
G_DECLARE_FINAL_TYPE (ResinAllocatorProbe, resin_allocator_probe, RESIN,
    ALLOCATOR_PROBE, GObject)

RESIN_API ResinAllocatorProbe * resin_allocator_probe_new (void);

RESIN_API void resin_allocator_probe_attach (ResinAllocatorProbe * self);
RESIN_API void resin_allocator_probe_attach_to_apis (ResinAllocatorProbe * self,
    const ResinHeapApiList * apis);
RESIN_API void resin_allocator_probe_detach (ResinAllocatorProbe * self);

RESIN_API void resin_allocator_probe_suppress (ResinAllocatorProbe * self,
    gpointer function_address);

G_END_DECLS

#endif
