/*
 * Copyright (C) 2010-2024 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 * Copyright (C) 2024 Francesco Tamagni <mrmacete@protonmail.ch>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#ifndef __RESIN_SPINLOCK_H__
#define __RESIN_SPINLOCK_H__

#include <resin/resindefs.h>

#define RESIN_SPINLOCK_INIT { NULL }

G_BEGIN_DECLS

typedef struct _ResinSpinlock ResinSpinlock;

struct _ResinSpinlock
{
  gpointer data;
};

RESIN_API void resin_spinlock_init (ResinSpinlock * spinlock);

RESIN_API void resin_spinlock_acquire (ResinSpinlock * spinlock);
RESIN_API gboolean resin_spinlock_try_acquire (ResinSpinlock * spinlock);
RESIN_API void resin_spinlock_release (ResinSpinlock * spinlock);

G_END_DECLS

#endif
