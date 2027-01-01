/*
 * Copyright (C) 2010-2026 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 * Copyright (C) 2024 Francesco Tamagni <mrmacete@protonmail.ch>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#include "resinspinlock.h"

typedef struct _ResinSpinlockImpl ResinSpinlockImpl;

struct _ResinSpinlockImpl
{
  volatile gint is_held;
};

void
resin_spinlock_init (ResinSpinlock * spinlock)
{
  ResinSpinlockImpl * self = (ResinSpinlockImpl *) spinlock;

  self->is_held = FALSE;
}

void
resin_spinlock_acquire (ResinSpinlock * spinlock)
{
  ResinSpinlockImpl * self = (ResinSpinlockImpl *) spinlock;

  while (!g_atomic_int_compare_and_exchange (&self->is_held, FALSE, TRUE))
    ;
}

gboolean
resin_spinlock_try_acquire (ResinSpinlock * spinlock)
{
  ResinSpinlockImpl * self = (ResinSpinlockImpl *) spinlock;

  return g_atomic_int_compare_and_exchange (&self->is_held, FALSE, TRUE);
}

void
resin_spinlock_release (ResinSpinlock * spinlock)
{
  ResinSpinlockImpl * self = (ResinSpinlockImpl *) spinlock;

  g_atomic_int_set (&self->is_held, FALSE);
}
