/*
 * Copyright (C) 2025-2026 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 * Copyright (C) 2025 Håvard Sørbø <havard@hsorbo.no>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#include "resinthreadregistry-priv.h"

#include "resininterceptor.h"
#include "resin/resindarwin.h"

#include <strings.h>
#include <pthread/introspection.h>

static void resin_thread_registry_on_thread_event (unsigned int event,
    pthread_t thread, void * addr, size_t size);
static void resin_thread_registry_on_setname (ResinInvocationContext * ic,
    gpointer user_data);

static void resin_compute_thread_details_from_pthread (pthread_t thread,
    const ResinDarwinPThreadSpec * spec, ResinThreadDetails * details);

static ResinThreadRegistry * resin_registry;
static const ResinDarwinPThreadSpec * resin_pthread;

static gboolean resin_hook_installed = FALSE;
static pthread_introspection_hook_t resin_previous_hook;

static ResinInterceptor * resin_thread_interceptor;
static ResinInvocationListener * resin_rename_handler;

void
_resin_thread_registry_activate (ResinThreadRegistry * self)
{
  ResinDarwinPThreadIter iter;
  pthread_t thread;
  ResinAttachOptions options = { .ignorability = RESIN_INVOCATION_UNIGNORABLE };

  resin_registry = self;

  resin_pthread = resin_darwin_query_pthread_spec ();

  resin_rename_handler = resin_make_call_listener (NULL,
      resin_thread_registry_on_setname, resin_registry, NULL);

  resin_thread_interceptor = resin_interceptor_obtain ();

  resin_darwin_lock_pthread_list (resin_pthread);

  resin_previous_hook =
      pthread_introspection_hook_install (resin_thread_registry_on_thread_event);
  resin_hook_installed = TRUE;

  resin_interceptor_attach (resin_thread_interceptor,
      GSIZE_TO_POINTER (resin_module_find_export_by_name (
          resin_process_get_libc_module (), "pthread_setname_np")),
      resin_rename_handler, &options);

  resin_darwin_pthread_iter_init (&iter, resin_pthread);
  while (resin_darwin_pthread_iter_next (&iter, &thread))
  {
    ResinThreadDetails t;

    resin_compute_thread_details_from_pthread (thread, resin_pthread, &t);

    resin_thread_registry_register (self, &t);
  }

  resin_darwin_unlock_pthread_list (resin_pthread);
}

void
_resin_thread_registry_deactivate (ResinThreadRegistry * self)
{
  if (resin_rename_handler != NULL)
  {
    resin_interceptor_detach (resin_thread_interceptor, resin_rename_handler);

    g_object_unref (resin_rename_handler);
    resin_rename_handler = NULL;

    g_object_unref (resin_thread_interceptor);
    resin_thread_interceptor = NULL;
  }

  if (resin_hook_installed)
  {
    (void) pthread_introspection_hook_install (resin_previous_hook);
    resin_previous_hook = NULL;

    resin_hook_installed = FALSE;
  }
}

static void
resin_thread_registry_on_thread_event (unsigned int event,
                                     pthread_t thread,
                                     void * addr,
                                     size_t size)
{
  switch (event)
  {
    case PTHREAD_INTROSPECTION_THREAD_START:
    {
      ResinThreadDetails t;

      resin_compute_thread_details_from_pthread (thread, resin_pthread, &t);

      resin_thread_registry_register (resin_registry, &t);

      break;
    }
    case PTHREAD_INTROSPECTION_THREAD_TERMINATE:
    {
      resin_thread_registry_unregister (resin_registry,
          pthread_mach_thread_np (thread));
      break;
    }
    default:
      break;
  }

  if (resin_previous_hook != NULL)
    resin_previous_hook (event, thread, addr, size);
}

static void
resin_thread_registry_on_setname (ResinInvocationContext * ic,
                                gpointer user_data)
{
  ResinThreadRegistry * registry = user_data;
  pthread_t thread;
  ResinThreadId id;
  const char * name;

  thread = pthread_self ();

  id = pthread_mach_thread_np (thread);

  name = (char *) pthread_self () + resin_pthread->name_offset;
  if (name[0] == '\0')
    name = NULL;

  resin_thread_registry_rename (registry, id, name);
}

static void
resin_compute_thread_details_from_pthread (pthread_t thread,
                                         const ResinDarwinPThreadSpec * spec,
                                         ResinThreadDetails * details)
{
  gpointer start_routine;

  bzero (details, sizeof (ResinThreadDetails));

  details->id = resin_darwin_query_pthread_port (thread, spec);

  details->name = resin_darwin_query_pthread_name (thread, spec);
  if (details->name != NULL)
    details->flags |= RESIN_THREAD_FLAGS_NAME;

  start_routine = resin_darwin_query_pthread_start_routine (thread, spec);
  if (start_routine != NULL)
  {
    details->entrypoint.routine = RESIN_ADDRESS (start_routine);
    details->entrypoint.parameter = RESIN_ADDRESS (
        resin_darwin_query_pthread_start_parameter (thread, spec));
    details->flags |=
        RESIN_THREAD_FLAGS_ENTRYPOINT_ROUTINE |
        RESIN_THREAD_FLAGS_ENTRYPOINT_PARAMETER;
  }
}
