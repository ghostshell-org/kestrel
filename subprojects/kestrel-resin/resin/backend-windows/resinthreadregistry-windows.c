/*
 * Copyright (C) 2025-2026 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#include "resinthreadregistry-priv.h"

#include "resininterceptor.h"
#include "resin/resinwindows.h"

#include <tlhelp32.h>
#include <winternl.h>

#if GLIB_SIZEOF_VOID_P == 4
# define RESIN_THREAD_PARAM_DETECT_MAGIC 0x11223344U
#else
# define RESIN_THREAD_PARAM_DETECT_MAGIC G_GUINT64_CONSTANT (0x1122334455667788)
#endif

typedef DWORD (WINAPI * ResinGetThreadIdFunc) (HANDLE thread);

static gboolean resin_add_existing_thread (const ResinThreadDetails * thread,
    gpointer user_data);
static void resin_thread_registry_on_thread_start (ResinInvocationContext * ic,
    gpointer user_data);
static void resin_thread_registry_on_thread_terminate (ResinInvocationContext * ic,
    gpointer user_data);
static void resin_thread_registry_on_set_thread_description (
    ResinInvocationContext * ic, gpointer user_data);

static void resin_enumerate_threads (ResinFoundThreadFunc func, gpointer user_data);

static ResinInterceptor * resin_thread_interceptor;
static ResinInvocationListener * resin_start_handler;
static ResinInvocationListener * resin_terminate_handler;
static ResinInvocationListener * resin_rename_handler = NULL;
static ResinGetThreadIdFunc resin_get_thread_id;

void
_resin_thread_registry_activate (ResinThreadRegistry * self)
{
  ResinModule * ntdll, * kernel32;
  gpointer set_description_impl;
  ResinAttachOptions options = { .ignorability = RESIN_INVOCATION_UNIGNORABLE };

  resin_thread_interceptor = resin_interceptor_obtain ();

  ntdll = resin_process_find_module_by_name ("ntdll.dll");
  kernel32 = resin_process_find_module_by_name ("kernel32.dll");

  set_description_impl = GSIZE_TO_POINTER (
      resin_module_find_export_by_name (kernel32, "SetThreadDescription"));

  resin_start_handler = resin_make_probe_listener (
      resin_thread_registry_on_thread_start, self, NULL);
  resin_terminate_handler = resin_make_probe_listener (
      resin_thread_registry_on_thread_terminate, self, NULL);
  if (set_description_impl != NULL)
  {
    resin_get_thread_id = GSIZE_TO_POINTER (
        resin_module_find_export_by_name (kernel32, "GetThreadId"));
    resin_rename_handler = resin_make_probe_listener (
        resin_thread_registry_on_set_thread_description, self, NULL);
  }

  resin_interceptor_begin_transaction (resin_thread_interceptor);

  resin_interceptor_attach (resin_thread_interceptor,
      GSIZE_TO_POINTER (resin_module_find_export_by_name (kernel32,
          "BaseThreadInitThunk")),
      resin_start_handler, &options);
  resin_interceptor_attach (resin_thread_interceptor,
      GSIZE_TO_POINTER (resin_module_find_export_by_name (ntdll,
          "RtlExitUserThread")),
      resin_terminate_handler, &options);
  if (set_description_impl != NULL)
  {
    resin_interceptor_attach (resin_thread_interceptor, set_description_impl,
        resin_rename_handler, &options);
  }

  resin_interceptor_end_transaction (resin_thread_interceptor);

  resin_enumerate_threads (resin_add_existing_thread, self);

  g_object_unref (kernel32);
  g_object_unref (ntdll);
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
    ResinInvocationListener ** handler = handlers[i];

    if (*handler != NULL)
    {
      resin_interceptor_detach (resin_thread_interceptor, *handler);

      g_object_unref (*handler);
      *handler = NULL;
    }
  }

  g_clear_object (&resin_thread_interceptor);
}

static gboolean
resin_add_existing_thread (const ResinThreadDetails * thread,
                         gpointer user_data)
{
  ResinThreadRegistry * registry = user_data;

  resin_thread_registry_register (registry, thread);

  return TRUE;
}

static void
resin_thread_registry_on_thread_start (ResinInvocationContext * ic,
                                     gpointer user_data)
{
  ResinThreadRegistry * registry = user_data;
  ResinThreadDetails thread = { 0, };

  thread.id = resin_process_get_current_thread_id ();

  thread.entrypoint.routine =
      RESIN_ADDRESS (resin_invocation_context_get_nth_argument (ic, 1));
  thread.entrypoint.parameter =
      RESIN_ADDRESS (resin_invocation_context_get_nth_argument (ic, 2));
  thread.flags |=
      RESIN_THREAD_FLAGS_ENTRYPOINT_ROUTINE |
      RESIN_THREAD_FLAGS_ENTRYPOINT_PARAMETER;

  resin_thread_registry_register (registry, &thread);
}

static void
resin_thread_registry_on_thread_terminate (ResinInvocationContext * ic,
                                         gpointer user_data)
{
  ResinThreadRegistry * registry = user_data;

  resin_thread_registry_unregister (registry,
      resin_process_get_current_thread_id ());
}

static void
resin_thread_registry_on_set_thread_description (ResinInvocationContext * ic,
                                               gpointer user_data)
{
  ResinThreadRegistry * registry = user_data;
  HANDLE thread;
  gunichar2 * name_utf16;
  gchar * name;

  thread = resin_invocation_context_get_nth_argument (ic, 0);

  name_utf16 = resin_invocation_context_get_nth_argument (ic, 1);
  name = g_utf16_to_utf8 (name_utf16, -1, NULL, NULL, NULL);

  resin_thread_registry_rename (registry, resin_get_thread_id (thread), name);

  g_free (name);
}

static void
resin_enumerate_threads (ResinFoundThreadFunc func,
                       gpointer user_data)
{
  DWORD this_process_id;
  HANDLE snapshot;
  THREADENTRY32 entry;
  gboolean carry_on;

  this_process_id = GetCurrentProcessId ();

  snapshot = CreateToolhelp32Snapshot (TH32CS_SNAPTHREAD, 0);
  if (snapshot == INVALID_HANDLE_VALUE)
    goto beach;

  entry.dwSize = sizeof (entry);
  if (!Thread32First (snapshot, &entry))
    goto beach;

  carry_on = TRUE;
  do
  {
    if (RTL_CONTAINS_FIELD (&entry, entry.dwSize, th32OwnerProcessID) &&
        entry.th32OwnerProcessID == this_process_id)
    {
      HANDLE handle;

      handle = OpenThread (THREAD_QUERY_INFORMATION, FALSE, entry.th32ThreadID);
      if (handle != NULL)
      {
        ResinThreadDetails thread = { 0, };

        thread.id = entry.th32ThreadID;

        thread.name = resin_windows_query_thread_name (handle);
        if (thread.name != NULL)
          thread.flags |= RESIN_THREAD_FLAGS_NAME;

        thread.entrypoint.routine =
            resin_windows_query_thread_entrypoint_routine (handle);
        thread.flags |= RESIN_THREAD_FLAGS_ENTRYPOINT_ROUTINE;

        carry_on = func (&thread, user_data);

        g_free ((gpointer) thread.name);
        CloseHandle (handle);
      }
    }

    entry.dwSize = sizeof (entry);
  }
  while (carry_on && Thread32Next (snapshot, &entry));

beach:
  if (snapshot != INVALID_HANDLE_VALUE)
    CloseHandle (snapshot);
}
