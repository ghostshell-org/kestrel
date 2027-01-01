/*
 * Copyright (C) 2010-2026 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#include "resindefs.h"

G_DEFINE_BOXED_TYPE (ResinCpuContext, resin_cpu_context, resin_cpu_context_copy,
    resin_cpu_context_free)

ResinCpuContext *
resin_cpu_context_copy (const ResinCpuContext * cpu_context)
{
  return g_memdup2 (cpu_context, sizeof (ResinCpuContext));
}

void
resin_cpu_context_free (ResinCpuContext * cpu_context)
{
  g_free (cpu_context);
}

gpointer
resin_cpu_context_get_nth_argument (ResinCpuContext * self,
                                  guint n)
{
  if (n < 4)
  {
    return (gpointer) self->r[n];
  }
  else
  {
    gpointer * stack_argument = (gpointer *) self->sp;

    return stack_argument[n - 4];
  }
}

void
resin_cpu_context_replace_nth_argument (ResinCpuContext * self,
                                      guint n,
                                      gpointer value)
{
  if (n < 4)
  {
    self->r[n] = (guint32) value;
  }
  else
  {
    gpointer * stack_argument = (gpointer *) self->sp;

    stack_argument[n - 4] = value;
  }
}

gpointer
resin_cpu_context_get_return_value (ResinCpuContext * self)
{
  return (gpointer) self->r[0];
}

void
resin_cpu_context_replace_return_value (ResinCpuContext * self,
                                      gpointer value)
{
  self->r[0] = (guint32) value;
}
