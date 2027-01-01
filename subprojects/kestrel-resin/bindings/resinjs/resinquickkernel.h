/*
 * Copyright (C) 2020 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#ifndef __RESIN_QUICK_KERNEL_H__
#define __RESIN_QUICK_KERNEL_H__

#include "resinquickcore.h"

G_BEGIN_DECLS

typedef struct _ResinQuickKernel ResinQuickKernel;

struct _ResinQuickKernel
{
  ResinQuickCore * core;
};

G_GNUC_INTERNAL void _resin_quick_kernel_init (ResinQuickKernel * self,
    JSValue ns, ResinQuickCore * core);
G_GNUC_INTERNAL void _resin_quick_kernel_dispose (ResinQuickKernel * self);
G_GNUC_INTERNAL void _resin_quick_kernel_finalize (ResinQuickKernel * self);

G_END_DECLS

#endif
