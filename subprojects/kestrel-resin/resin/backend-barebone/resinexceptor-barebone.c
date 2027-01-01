/*
 * Copyright (C) 2025-2026 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#include "resinexceptorbackend.h"

#include "resinprocess.h"
#include "resin/resinbarebone.h"

struct _ResinExceptorBackend
{
  GObject parent;

  ResinExceptionHandler handler;
  gpointer handler_data;
};

static void resin_exceptor_backend_finalize (GObject * object);

G_DEFINE_TYPE (ResinExceptorBackend, resin_exceptor_backend, G_TYPE_OBJECT)

static ResinExceptorBackend * the_backend = NULL;

void
_resin_exceptor_backend_prepare_to_fork (void)
{
}

void
_resin_exceptor_backend_recover_from_fork_in_parent (void)
{
}

void
_resin_exceptor_backend_recover_from_fork_in_child (void)
{
}

static void
resin_exceptor_backend_class_init (ResinExceptorBackendClass * klass)
{
  G_OBJECT_CLASS (klass)->finalize = resin_exceptor_backend_finalize;
}

static void
resin_exceptor_backend_init (ResinExceptorBackend * self)
{
}

static void
resin_exceptor_backend_finalize (GObject * object)
{
  if (the_backend == RESIN_EXCEPTOR_BACKEND (object))
    the_backend = NULL;

  G_OBJECT_CLASS (resin_exceptor_backend_parent_class)->finalize (object);
}

ResinExceptorBackend *
resin_exceptor_backend_new (ResinExceptionHandler handler,
                          gpointer user_data)
{
  ResinExceptorBackend * backend;

  backend = g_object_new (RESIN_TYPE_EXCEPTOR_BACKEND, NULL);
  backend->handler = handler;
  backend->handler_data = user_data;

  the_backend = backend;

  return backend;
}

gboolean
resin_barebone_handle_exception (ResinExceptionType type,
                               gpointer pc,
                               gpointer accessed_address,
                               ResinCpuContext * cpu_context)
{
  ResinExceptorBackend * self = the_backend;
  ResinExceptionDetails details;
  ResinExceptionMemoryDetails * md = &details.memory;

  if (self == NULL)
    return FALSE;

  details.thread_id = resin_process_get_current_thread_id ();
  details.type = type;
  details.address = pc;
  if (details.type == RESIN_EXCEPTION_ACCESS_VIOLATION)
  {
    md->operation = RESIN_MEMOP_INVALID;
    md->address = accessed_address;
  }
  else
  {
    md->operation = RESIN_MEMOP_INVALID;
    md->address = NULL;
  }
  details.context = *cpu_context;
  details.native_context = cpu_context;

  if (!self->handler (&details, self->handler_data))
    return FALSE;

  *cpu_context = details.context;

  return TRUE;
}
