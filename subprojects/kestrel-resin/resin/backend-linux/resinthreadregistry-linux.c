/*
 * Copyright (C) 2025-2026 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#include "resinthreadregistry-priv.h"

#include "resininterceptor.h"
#include "resinlinux-priv.h"
#include "resin/resinlinux.h"

#ifdef HAVE_MUSL
# define RESIN_PTHREAD_FROM_PTR(p) (p)
#else
# define RESIN_PTHREAD_FROM_PTR(p) GPOINTER_TO_SIZE (p)
#endif

static void resin_thread_registry_on_pthread_start (ResinInvocationContext * ic,
    gpointer user_data);
static void resin_thread_registry_on_pthread_terminate (ResinInvocationContext * ic,
    gpointer user_data);
static void resin_thread_registry_on_pthread_setname (ResinInvocationContext * ic,
    gpointer user_data);

static void resin_compute_thread_details_from_pthread (pthread_t thread,
    const ResinLinuxPThreadSpec * spec, ResinThreadDetails * details,
    gpointer * storage);

static ResinThreadRegistry * resin_registry;
static const ResinLinuxPThreadSpec * resin_pthread;

static ResinInterceptor * resin_thread_interceptor;
static ResinInvocationListener * resin_start_handler;
static ResinInvocationListener * resin_terminate_handler;
static ResinInvocationListener * resin_rename_handler = NULL;

void
_resin_thread_registry_activate (ResinThreadRegistry * self)
{
  ResinLinuxPThreadIter iter;
  pthread_t thread;
  ResinAttachOptions options = { .ignorability = RESIN_INVOCATION_UNIGNORABLE };

  resin_registry = self;
  resin_pthread = resin_linux_query_pthread_spec ();

  resin_start_handler = resin_make_probe_listener (
      resin_thread_registry_on_pthread_start, resin_registry, NULL);
  resin_terminate_handler = resin_make_probe_listener (
      resin_thread_registry_on_pthread_terminate, resin_registry, NULL);
  if (resin_pthread->set_name != NULL)
  {
    resin_rename_handler = resin_make_probe_listener (
        resin_thread_registry_on_pthread_setname, resin_registry, NULL);
  }

  resin_thread_interceptor = resin_interceptor_obtain ();
  resin_interceptor_begin_transaction (resin_thread_interceptor);

  resin_linux_lock_pthread_list (resin_pthread);

  resin_interceptor_attach (resin_thread_interceptor, resin_pthread->start_impl,
      resin_start_handler, &options);
  if (resin_pthread->start_c11_impl != NULL)
  {
    resin_interceptor_attach (resin_thread_interceptor, resin_pthread->start_c11_impl,
        resin_start_handler, &options);
  }
  resin_interceptor_attach (resin_thread_interceptor, resin_pthread->terminate_impl,
      resin_terminate_handler, &options);
  if (resin_pthread->set_name != NULL)
  {
    resin_interceptor_attach (resin_thread_interceptor, resin_pthread->set_name,
        resin_rename_handler, &options);
  }

  resin_interceptor_end_transaction (resin_thread_interceptor);

  resin_linux_pthread_iter_init (&iter, resin_pthread);
  while (resin_linux_pthread_iter_next (&iter, &thread))
  {
    ResinThreadDetails t;
    gpointer storage;

    resin_compute_thread_details_from_pthread (thread, resin_pthread, &t, &storage);

    resin_thread_registry_register (self, &t);

    g_free (storage);
  }

  resin_linux_unlock_pthread_list (resin_pthread);
}

void
_resin_thread_registry_deactivate (ResinThreadRegistry * self)
{
  ResinInvocationListener ** handlers[] = {
    &resin_start_handler,
    &resin_terminate_handler,
    &resin_rename_handler,
  };
  guint i;

  for (i = 0; i != G_N_ELEMENTS (handlers); i++)
  {
    if (*handlers[i] != NULL)
      resin_interceptor_detach (resin_thread_interceptor, *handlers[i]);
  }

  for (i = 0; i != G_N_ELEMENTS (handlers); i++)
  {
    if (*handlers[i] == NULL)
      continue;

    while (!resin_interceptor_flush_listener (resin_thread_interceptor,
          *handlers[i]))
      g_thread_yield ();
  }

  for (i = 0; i != G_N_ELEMENTS (handlers); i++)
  {
    ResinInvocationListener ** handler = handlers[i];

    if (*handler != NULL)
    {
      g_object_unref (*handler);
      *handler = NULL;
    }
  }

  g_clear_object (&resin_thread_interceptor);
}

static void
resin_thread_registry_on_pthread_start (ResinInvocationContext * ic,
                                      gpointer user_data)
{
  ResinThreadRegistry * registry = user_data;
  ResinThreadDetails thread;
  gpointer storage;

  resin_compute_thread_details_from_pthread (pthread_self (), resin_pthread,
      &thread, &storage);

  resin_thread_registry_register (registry, &thread);

  g_free (storage);
}

static void
resin_thread_registry_on_pthread_terminate (ResinInvocationContext * ic,
                                          gpointer user_data)
{
  ResinThreadRegistry * registry = user_data;

  resin_thread_registry_unregister (registry,
      resin_process_get_current_thread_id ());
}

static void
resin_thread_registry_on_pthread_setname (ResinInvocationContext * ic,
                                        gpointer user_data)
{
  ResinThreadRegistry * registry = user_data;
  pthread_t pthread;
  const char * name;

  pthread =
      RESIN_PTHREAD_FROM_PTR (resin_invocation_context_get_nth_argument (ic, 0));
  name = resin_invocation_context_get_nth_argument (ic, 1);

  resin_thread_registry_rename (registry,
      resin_linux_query_pthread_tid (pthread, resin_pthread), name);
}

static void
resin_compute_thread_details_from_pthread (pthread_t thread,
                                         const ResinLinuxPThreadSpec * spec,
                                         ResinThreadDetails * details,
                                         gpointer * storage)
{
  gchar * name;
  gpointer start_routine;

  bzero (details, sizeof (ResinThreadDetails));
  *storage = NULL;

  details->id = resin_linux_query_pthread_tid (thread, spec);

  name = resin_linux_query_thread_name (details->id);
  if (name != NULL)
  {
    details->name = name;
    details->flags |= RESIN_THREAD_FLAGS_NAME;

    *storage = g_steal_pointer (&name);
  }

  start_routine = resin_linux_query_pthread_start_routine (thread, spec);
  if (start_routine != NULL)
  {
    details->entrypoint.routine = RESIN_ADDRESS (start_routine);
    details->entrypoint.parameter = RESIN_ADDRESS (
        resin_linux_query_pthread_start_parameter (thread, spec));
    details->flags |=
        RESIN_THREAD_FLAGS_ENTRYPOINT_ROUTINE |
        RESIN_THREAD_FLAGS_ENTRYPOINT_PARAMETER;
  }
}
