#ifndef __RESIN_SPINLOCK_H__
#define __RESIN_SPINLOCK_H__

#include <glib.h>

#define RESIN_SPINLOCK_INIT { NULL }

typedef struct _ResinSpinlock ResinSpinlock;

struct _ResinSpinlock
{
  gpointer data;
};

void resin_spinlock_init (ResinSpinlock * spinlock);

void resin_spinlock_acquire (ResinSpinlock * spinlock);
void resin_spinlock_release (ResinSpinlock * spinlock);

#endif
