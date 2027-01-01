/*
 * Copyright (C) 2025-2026 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 * Copyright (C) 2026 Håvard Sørbø <havard@hsorbo.no>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#include "resinmoduleregistry-priv.h"

#include "resinmodule-windows.h"
#include "resinprocess-priv.h"
#include "resin/resininterceptor.h"

#include <psapi.h>
#include <winternl.h>

#define RESIN_DLL_NOTIFICATION_REASON_LOADED 1
#define RESIN_DLL_NOTIFICATION_REASON_UNLOADED 2

typedef struct _ResinDllNotificationData ResinDllNotificationData;
typedef void (CALLBACK * ResinDllNotificationFunc) (ULONG reason,
    const ResinDllNotificationData * data, PVOID context);
typedef NTSTATUS (NTAPI * ResinLdrRegisterDllNotificationFunc) (ULONG flags,
    ResinDllNotificationFunc func, PVOID context, PVOID * cookie);
typedef NTSTATUS (NTAPI * ResinLdrUnregisterDllNotificationFunc) (PVOID cookie);

struct _ResinDllNotificationData
{
  ULONG flags;
  PCUNICODE_STRING full_dll_name;
  PCUNICODE_STRING base_dll_name;
  PVOID dll_base;
  ULONG size_of_image;
};

static void resin_subscribe_to_loader (ResinModuleRegistry * registry);
static void resin_unsubscribe_from_loader (void);
static void CALLBACK resin_module_registry_on_dll_notification (ULONG reason,
    const ResinDllNotificationData * data, PVOID context);
static void resin_hook_loader (ResinModuleRegistry * registry);
static void resin_unhook_loader (void);
static void resin_module_registry_on_loader_leave (ResinInvocationContext * ic,
    gpointer user_data);
static void resin_module_registry_synchronize_modules (
    ResinModuleRegistry * registry);
static GPtrArray * resin_snapshot_loaded_modules (void);
static void resin_module_registry_add_module (ResinModuleRegistry * registry,
    HMODULE handle);
static void resin_module_registry_remove_module (ResinModuleRegistry * registry,
    HMODULE handle);

static GHashTable * resin_current_modules;

static gpointer resin_loader_subscription;

static ResinInterceptor * resin_ldr_interceptor;
static ResinInvocationListener * resin_loader_handler;

void
_resin_module_registry_activate (ResinModuleRegistry * self)
{
  resin_current_modules = g_hash_table_new (NULL, NULL);

  resin_subscribe_to_loader (self);
  resin_hook_loader (self);
  resin_module_registry_synchronize_modules (self);
}

void
_resin_module_registry_deactivate (ResinModuleRegistry * self)
{
  if (resin_loader_subscription != NULL)
    resin_unsubscribe_from_loader ();
  resin_unhook_loader ();

  g_clear_pointer (&resin_current_modules, g_hash_table_unref);
}

static void
resin_subscribe_to_loader (ResinModuleRegistry * registry)
{
  ResinLdrRegisterDllNotificationFunc register_impl;

  register_impl = (ResinLdrRegisterDllNotificationFunc) GetProcAddress (
      GetModuleHandleW (L"ntdll.dll"), "LdrRegisterDllNotification");
  if (register_impl == NULL)
    return;

  register_impl (0, resin_module_registry_on_dll_notification, registry,
      &resin_loader_subscription);
}

static void
resin_unsubscribe_from_loader (void)
{
  ResinLdrUnregisterDllNotificationFunc unregister_impl;

  unregister_impl = (ResinLdrUnregisterDllNotificationFunc) GetProcAddress (
      GetModuleHandleW (L"ntdll.dll"), "LdrUnregisterDllNotification");

  unregister_impl (resin_loader_subscription);
  resin_loader_subscription = NULL;
}

static void CALLBACK
resin_module_registry_on_dll_notification (ULONG reason,
                                         const ResinDllNotificationData * data,
                                         PVOID context)
{
  ResinModuleRegistry * registry = context;
  HMODULE handle = data->dll_base;

  if (_resin_windows_is_process_terminating ())
    return;

  if (reason == RESIN_DLL_NOTIFICATION_REASON_LOADED)
    resin_module_registry_add_module (registry, handle);
  else
    resin_module_registry_remove_module (registry, handle);
}

static void
resin_hook_loader (ResinModuleRegistry * registry)
{
  HMODULE ntdll;
  gpointer load_impl, unload_impl;
  ResinAttachOptions options = { .ignorability = RESIN_INVOCATION_UNIGNORABLE };

  ntdll = GetModuleHandleW (L"ntdll.dll");
  load_impl = GetProcAddress (ntdll, "LdrLoadDll");
  unload_impl = GetProcAddress (ntdll, "LdrUnloadDll");
  if (load_impl == NULL || unload_impl == NULL)
    g_error ("Unsupported Windows version; please file a bug");

  resin_ldr_interceptor = resin_interceptor_obtain ();
  resin_loader_handler = resin_make_call_listener (NULL,
      resin_module_registry_on_loader_leave, registry, NULL);

  resin_interceptor_begin_transaction (resin_ldr_interceptor);
  resin_interceptor_attach (resin_ldr_interceptor, load_impl, resin_loader_handler,
      &options);
  resin_interceptor_attach (resin_ldr_interceptor, unload_impl, resin_loader_handler,
      &options);
  resin_interceptor_end_transaction (resin_ldr_interceptor);
}

static void
resin_unhook_loader (void)
{
  resin_interceptor_detach (resin_ldr_interceptor, resin_loader_handler);

  g_object_unref (resin_loader_handler);
  g_object_unref (resin_ldr_interceptor);
  resin_loader_handler = NULL;
  resin_ldr_interceptor = NULL;
}

static void
resin_module_registry_on_loader_leave (ResinInvocationContext * ic,
                                     gpointer user_data)
{
  resin_module_registry_synchronize_modules (user_data);
}

static void
resin_module_registry_synchronize_modules (ResinModuleRegistry * registry)
{
  GPtrArray * handles;
  GHashTable * modules;
  guint i;
  GHashTableIter iter;
  gpointer handle;
  GQueue removed = G_QUEUE_INIT;

  resin_module_registry_lock (registry);

  handles = resin_snapshot_loaded_modules ();
  if (handles == NULL)
    goto beach;

  modules = g_hash_table_new (NULL, NULL);
  for (i = 0; i != handles->len; i++)
    g_hash_table_add (modules, g_ptr_array_index (handles, i));

  g_hash_table_iter_init (&iter, resin_current_modules);
  while (g_hash_table_iter_next (&iter, &handle, NULL))
  {
    if (!g_hash_table_contains (modules, handle))
      g_queue_push_tail (&removed, handle);
  }

  while ((handle = g_queue_pop_head (&removed)) != NULL)
    resin_module_registry_remove_module (registry, handle);

  for (i = 0; i != handles->len; i++)
    resin_module_registry_add_module (registry, g_ptr_array_index (handles, i));

  g_hash_table_unref (modules);
  g_ptr_array_unref (handles);

beach:
  resin_module_registry_unlock (registry);
}

static GPtrArray *
resin_snapshot_loaded_modules (void)
{
  GPtrArray * modules;
  HANDLE this_process;
  DWORD needed;

  modules = g_ptr_array_sized_new (1);
  g_ptr_array_set_size (modules, 1);

  this_process = GetCurrentProcess ();

  while (TRUE)
  {
    if (!EnumProcessModules (this_process, (HMODULE *) modules->pdata,
          modules->len * sizeof (HMODULE), &needed))
      goto failure;

    if (needed <= modules->len * sizeof (HMODULE))
      break;

    g_ptr_array_set_size (modules, needed / sizeof (HMODULE));
  }

  g_ptr_array_set_size (modules, needed / sizeof (HMODULE));

  return modules;

failure:
  {
    g_ptr_array_unref (modules);
    return NULL;
  }
}

static void
resin_module_registry_add_module (ResinModuleRegistry * registry,
                                HMODULE handle)
{
  ResinNativeModule * module;

  resin_module_registry_lock (registry);

  if (g_hash_table_contains (resin_current_modules, handle))
    goto beach;

  g_hash_table_add (resin_current_modules, handle);

  module = _resin_native_module_make (handle);
  _resin_module_registry_register (registry, RESIN_MODULE (module));
  g_object_unref (module);

beach:
  resin_module_registry_unlock (registry);
}

static void
resin_module_registry_remove_module (ResinModuleRegistry * registry,
                                   HMODULE handle)
{
  resin_module_registry_lock (registry);

  if (g_hash_table_remove (resin_current_modules, handle))
    _resin_module_registry_unregister (registry, RESIN_ADDRESS (handle));

  resin_module_registry_unlock (registry);
}
