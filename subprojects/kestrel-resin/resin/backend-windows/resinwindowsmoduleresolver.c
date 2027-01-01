/*
 * Copyright (C) 2026 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#include "resin/resinwindowsmoduleresolver.h"

#include "resinmodule-windows.h"

#include <psapi.h>
#include <string.h>

struct _ResinWindowsModuleResolver
{
  GObject parent;

  HANDLE process;
  HANDLE impersonation_token;
  GHashTable * modules;
  ResinAddress load_library;
};

static void resin_windows_module_resolver_iface_init (gpointer g_iface,
    gpointer iface_data);
static void resin_windows_module_resolver_dispose (GObject * object);
static void resin_windows_module_resolver_finalize (GObject * object);
static ResinModule * resin_windows_module_resolver_find_module_by_name (
    ResinModuleResolver * resolver, const gchar * name);
static ResinAddress resin_windows_module_resolver_find_dynamic_address (
    ResinModuleResolver * resolver, const gchar * symbol);
static ResinNativeModule * resin_windows_module_resolver_find_loaded_module (
    ResinWindowsModuleResolver * self, const gchar * name, guint32 handle);
static guint32 resin_windows_module_resolver_load_module (
    ResinWindowsModuleResolver * self, const gchar * name);
static ResinNativeModule * resin_windows_module_resolver_get_module (
    ResinWindowsModuleResolver * self, HMODULE handle);

static gchar * resin_normalize_module_name (const gchar * name);

G_DEFINE_TYPE_WITH_CODE (ResinWindowsModuleResolver,
                         resin_windows_module_resolver,
                         G_TYPE_OBJECT,
                         G_IMPLEMENT_INTERFACE (RESIN_TYPE_MODULE_RESOLVER,
                             resin_windows_module_resolver_iface_init))

static void
resin_windows_module_resolver_class_init (ResinWindowsModuleResolverClass * klass)
{
  GObjectClass * object_class = G_OBJECT_CLASS (klass);

  object_class->dispose = resin_windows_module_resolver_dispose;
  object_class->finalize = resin_windows_module_resolver_finalize;
}

static void
resin_windows_module_resolver_iface_init (gpointer g_iface,
                                        gpointer iface_data)
{
  ResinModuleResolverInterface * iface = g_iface;

  iface->find_module_by_name = resin_windows_module_resolver_find_module_by_name;
  iface->find_dynamic_address =
      resin_windows_module_resolver_find_dynamic_address;
}

static void
resin_windows_module_resolver_init (ResinWindowsModuleResolver * self)
{
  self->modules = g_hash_table_new_full (NULL, NULL, NULL, g_object_unref);
  self->load_library = RESIN_ADDRESS (
      GetProcAddress (GetModuleHandleW (L"kernel32.dll"), "LoadLibraryW"));
}

static void
resin_windows_module_resolver_dispose (GObject * object)
{
  ResinWindowsModuleResolver * self = RESIN_WINDOWS_MODULE_RESOLVER (object);
  GHashTableIter iter;
  ResinNativeModule * module;

  g_hash_table_iter_init (&iter, self->modules);
  while (g_hash_table_iter_next (&iter, NULL, (gpointer *) &module))
    _resin_native_module_detach_resolver (module);
  g_hash_table_remove_all (self->modules);

  G_OBJECT_CLASS (resin_windows_module_resolver_parent_class)->dispose (object);
}

static void
resin_windows_module_resolver_finalize (GObject * object)
{
  ResinWindowsModuleResolver * self = RESIN_WINDOWS_MODULE_RESOLVER (object);

  g_hash_table_unref (self->modules);
  if (self->impersonation_token != NULL)
    CloseHandle (self->impersonation_token);
  CloseHandle (self->process);

  G_OBJECT_CLASS (resin_windows_module_resolver_parent_class)->finalize (
      object);
}

ResinWindowsModuleResolver *
resin_windows_module_resolver_new (HANDLE process)
{
  ResinWindowsModuleResolver * resolver;

  resolver = g_object_new (RESIN_WINDOWS_TYPE_MODULE_RESOLVER, NULL);
  DuplicateHandle (GetCurrentProcess (), process, GetCurrentProcess (),
      &resolver->process, 0, FALSE, DUPLICATE_SAME_ACCESS);

  return resolver;
}

void
resin_windows_module_resolver_set_impersonation_token (
    ResinWindowsModuleResolver * self,
    HANDLE token)
{
  DuplicateHandle (GetCurrentProcess (), token, GetCurrentProcess (),
      &self->impersonation_token, 0, FALSE, DUPLICATE_SAME_ACCESS);
}

static ResinModule *
resin_windows_module_resolver_find_module_by_name (ResinModuleResolver * resolver,
                                                 const gchar * name)
{
  ResinWindowsModuleResolver * self = RESIN_WINDOWS_MODULE_RESOLVER (resolver);
  gchar * normalized_name;
  ResinNativeModule * module;

  normalized_name = resin_normalize_module_name (name);

  module = resin_windows_module_resolver_find_loaded_module (self,
      normalized_name, 0);
  if (module == NULL)
  {
    guint32 handle = resin_windows_module_resolver_load_module (self, name);

    if (handle != 0)
    {
      module = resin_windows_module_resolver_find_loaded_module (self, NULL,
          handle);
    }
  }

  g_free (normalized_name);

  return (module != NULL) ? g_object_ref (RESIN_MODULE (module)) : NULL;
}

static ResinAddress
resin_windows_module_resolver_find_dynamic_address (ResinModuleResolver * resolver,
                                                  const gchar * symbol)
{
  ResinWindowsModuleResolver * self = RESIN_WINDOWS_MODULE_RESOLVER (resolver);
  ResinAddress address = 0;
  HMODULE handles[1024];
  DWORD size_needed;
  guint i;

  if (!EnumProcessModules (self->process, handles, sizeof (handles),
      &size_needed))
  {
    return 0;
  }

  for (i = 0; i != MIN (size_needed, sizeof (handles)) / sizeof (HMODULE) &&
      address == 0; i++)
  {
    ResinNativeModule * module;

    module = resin_windows_module_resolver_get_module (self, handles[i]);
    address = resin_module_find_export_by_name (RESIN_MODULE (module), symbol);
  }

  return address;
}

static ResinNativeModule *
resin_windows_module_resolver_find_loaded_module (ResinWindowsModuleResolver * self,
                                                const gchar * name,
                                                guint32 handle)
{
  HMODULE handles[1024];
  DWORD size_needed;
  guint i;

  if (!EnumProcessModules (self->process, handles, sizeof (handles),
      &size_needed))
  {
    return NULL;
  }

  for (i = 0; i != MIN (size_needed, sizeof (handles)) / sizeof (HMODULE); i++)
  {
    ResinNativeModule * module;
    gchar * module_name;
    gboolean matches;

    if (name != NULL)
    {
      module = resin_windows_module_resolver_get_module (self, handles[i]);
      module_name = resin_normalize_module_name (
          resin_module_get_name (RESIN_MODULE (module)));
      matches = strcmp (module_name, name) == 0;
      g_free (module_name);
    }
    else
    {
      matches = (guint32) GPOINTER_TO_SIZE (handles[i]) == handle;
    }

    if (matches)
      return resin_windows_module_resolver_get_module (self, handles[i]);
  }

  return NULL;
}

static guint32
resin_windows_module_resolver_load_module (ResinWindowsModuleResolver * self,
                                         const gchar * name)
{
  DWORD result = 0;
  gunichar2 * name_utf16;
  glong name_length;
  gsize name_size;
  gpointer remote_name;
  HANDLE thread;

  name_utf16 = g_utf8_to_utf16 (name, -1, NULL, &name_length, NULL);
  name_size = (name_length + 1) * sizeof (gunichar2);

  remote_name = VirtualAllocEx (self->process, NULL, name_size,
      MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
  if (remote_name == NULL)
    goto beach;

  if (!WriteProcessMemory (self->process, remote_name, name_utf16, name_size,
      NULL))
  {
    goto beach;
  }

  thread = CreateRemoteThread (self->process, NULL, 0,
      RESIN_POINTER_TO_FUNCPTR (LPTHREAD_START_ROUTINE,
          GSIZE_TO_POINTER (self->load_library)),
      remote_name, CREATE_SUSPENDED, NULL);
  if (thread == NULL)
    goto beach;

  if (self->impersonation_token != NULL)
    SetThreadToken (&thread, self->impersonation_token);
  ResumeThread (thread);

  WaitForSingleObject (thread, INFINITE);
  GetExitCodeThread (thread, &result);
  CloseHandle (thread);

beach:
  if (remote_name != NULL)
    VirtualFreeEx (self->process, remote_name, 0, MEM_RELEASE);
  g_free (name_utf16);

  return result;
}

static ResinNativeModule *
resin_windows_module_resolver_get_module (ResinWindowsModuleResolver * self,
                                        HMODULE handle)
{
  ResinNativeModule * module;

  module = g_hash_table_lookup (self->modules, handle);
  if (module == NULL)
  {
    module = _resin_native_module_make_remote (handle, self->process, self);
    g_hash_table_insert (self->modules, handle, module);
  }

  return module;
}

static gchar *
resin_normalize_module_name (const gchar * name)
{
  const gchar * base_name;
  gchar * result;

  base_name = strrchr (name, '\\');
  base_name = (base_name != NULL) ? base_name + 1 : name;

  result = g_ascii_strdown (base_name, -1);
  if (strchr (result, '.') == NULL)
  {
    gchar * with_extension = g_strconcat (result, ".dll", NULL);
    g_free (result);
    result = with_extension;
  }

  return result;
}
