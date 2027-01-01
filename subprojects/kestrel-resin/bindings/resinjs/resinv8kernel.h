/*
 * Copyright (C) 2015-2020 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#ifndef __RESIN_V8_KERNEL_H__
#define __RESIN_V8_KERNEL_H__

#include "resinv8core.h"

struct ResinV8Kernel
{
  ResinV8Core * core;
};

G_GNUC_INTERNAL void _resin_v8_kernel_init (ResinV8Kernel * self,
    ResinV8Core * core, v8::Local<v8::ObjectTemplate> scope);
G_GNUC_INTERNAL void _resin_v8_kernel_realize (ResinV8Kernel * self);
G_GNUC_INTERNAL void _resin_v8_kernel_dispose (ResinV8Kernel * self);
G_GNUC_INTERNAL void _resin_v8_kernel_finalize (ResinV8Kernel * self);

#endif
