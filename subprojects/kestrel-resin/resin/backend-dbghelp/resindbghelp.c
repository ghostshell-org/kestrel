/*
 * Copyright (C) 2008-2026 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 * Copyright (C) 2020 Matt Oh <oh.jeongwook@gmail.com>
 * Copyright (C) 2026 Zephyr Lykos <git@mochaa.ws>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#include "resin/resindbghelp.h"

#include "resin-init.h"
#include "resinpemodule.h"
#include "resinprocess.h"

#include <string.h>

typedef struct _ResinImportRedirect ResinImportRedirect;

struct _ResinDbghelpImplPrivate
{
  HMODULE module;
  gboolean owns_module;
};

struct _ResinImportRedirect
{
  const gchar * name;
  GCallback replacement;
};

static gpointer do_init (gpointer data);
static void do_deinit (void);

static HMODULE load_dbghelp (void);
static gpointer resin_dbghelp_find_export (HMODULE module, const gchar * name);
static gpointer resin_find_mapped_export (HMODULE module, ResinPeModule * pe,
    const gchar * name);
static void resin_dbghelp_redirect_symsrv_loading (HMODULE dbghelp);
static gboolean resin_redirect_import (const ResinPeImportDetails * details,
    gpointer user_data);
static void resin_write_import_slot (gpointer * slot, gpointer value);
static HMODULE WINAPI resin_load_library_a (LPCSTR name);
static HMODULE WINAPI resin_load_library_w (LPCWSTR name);
static HMODULE WINAPI resin_load_library_ex_a (LPCSTR name, HANDLE file,
    DWORD flags);
static HMODULE WINAPI resin_load_library_ex_w (LPCWSTR name, HANDLE file,
    DWORD flags);
static FARPROC WINAPI resin_get_proc_address (HMODULE module, LPCSTR name);
static DWORD WINAPI resin_get_module_file_name_w (HMODULE module, LPWSTR name,
    DWORD size);
static BOOL WINAPI resin_free_library (HMODULE module);
static gboolean resin_is_symsrv (const gchar * name);
static gboolean resin_is_symsrv_utf16 (LPCWSTR name);

static void resin_dbghelp_impl_lock (void);
static void resin_dbghelp_impl_unlock (void);

#define INIT_IMPL_FUNC(func) \
    *((gpointer *) (&impl->func)) = \
        resin_dbghelp_find_export (mod, G_STRINGIFY (func)); \
    g_assert (impl->func != NULL)

static HMODULE resin_mapped_dbghelp = NULL;
static HMODULE resin_mapped_symsrv = NULL;
static ResinPeModule * resin_mapped_symsrv_pe = NULL;

static const ResinImportRedirect resin_symsrv_redirects[] =
{
  { "LoadLibraryA", G_CALLBACK (resin_load_library_a) },
  { "LoadLibraryW", G_CALLBACK (resin_load_library_w) },
  { "LoadLibraryExA", G_CALLBACK (resin_load_library_ex_a) },
  { "LoadLibraryExW", G_CALLBACK (resin_load_library_ex_w) },
  { "GetProcAddress", G_CALLBACK (resin_get_proc_address) },
  { "GetModuleFileNameW", G_CALLBACK (resin_get_module_file_name_w) },
  { "FreeLibrary", G_CALLBACK (resin_free_library) },
};

void
resin_dbghelp_impl_use_modules (HMODULE dbghelp,
                              HMODULE symsrv)
{
  resin_mapped_dbghelp = dbghelp;
  resin_mapped_symsrv = symsrv;
  if (symsrv != NULL)
  {
    resin_mapped_symsrv_pe = resin_pe_module_new_from_memory (
        RESIN_ADDRESS (symsrv), NULL);
  }
}

ResinDbghelpImpl *
resin_dbghelp_impl_try_obtain (void)
{
  static GOnce init_once = G_ONCE_INIT;

  g_once (&init_once, do_init, NULL);

  return init_once.retval;
}

static gpointer
do_init (gpointer data)
{
  HMODULE mod;
  gboolean owns_module;
  ResinDbghelpImpl * impl;

  if (resin_mapped_dbghelp != NULL)
  {
    mod = resin_mapped_dbghelp;
    owns_module = FALSE;
    resin_dbghelp_redirect_symsrv_loading (mod);
  }
  else
  {
    mod = load_dbghelp ();
    if (mod == NULL)
      return NULL;
    owns_module = TRUE;
  }

  impl = g_slice_new0 (ResinDbghelpImpl);
  impl->priv = g_slice_new (ResinDbghelpImplPrivate);
  impl->priv->module = mod;
  impl->priv->owns_module = owns_module;

  INIT_IMPL_FUNC (StackWalk64);
  INIT_IMPL_FUNC (SymSetOptions);
  INIT_IMPL_FUNC (SymInitialize);
  INIT_IMPL_FUNC (SymCleanup);
  INIT_IMPL_FUNC (SymEnumSymbols);
  INIT_IMPL_FUNC (SymFromAddr);
  INIT_IMPL_FUNC (SymFunctionTableAccess64);
  INIT_IMPL_FUNC (SymGetLineFromAddr64);
  INIT_IMPL_FUNC (SymLoadModuleExW);
  INIT_IMPL_FUNC (SymGetModuleBase64);
  INIT_IMPL_FUNC (SymGetModuleInfo);
  INIT_IMPL_FUNC (SymGetTypeInfo);

  impl->Lock = resin_dbghelp_impl_lock;
  impl->Unlock = resin_dbghelp_impl_unlock;

  impl->SymInitialize (GetCurrentProcess (), NULL, TRUE);

  _resin_register_destructor (do_deinit);

  return impl;
}

static void
do_deinit (void)
{
  ResinDbghelpImpl * impl;

  impl = resin_dbghelp_impl_try_obtain ();
  g_assert (impl != NULL);

  impl->SymCleanup (GetCurrentProcess ());

  if (impl->priv->owns_module)
    FreeLibrary (impl->priv->module);
  g_slice_free (ResinDbghelpImplPrivate, impl->priv);
  g_slice_free (ResinDbghelpImpl, impl);
}

static HMODULE
load_dbghelp (void)
{
  HMODULE mod;
  BOOL success G_GNUC_UNUSED;
  DWORD length G_GNUC_UNUSED;
  WCHAR path[MAX_PATH + 1] = { 0, };
  WCHAR * filename;

  if (GetModuleHandleExW (0, L"dbghelp.dll", &mod))
    return mod;

  success = GetModuleHandleExW (
      GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS |
      GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
      RESIN_FUNCPTR_TO_POINTER (load_dbghelp),
      &mod);
  g_assert (success);

  length = GetModuleFileNameW (mod, path, MAX_PATH);
  g_assert (length != 0);

  filename = wcsrchr (path, L'\\');
  g_assert (filename != NULL);
  filename++;
  wcscpy (filename, L"dbghelp.dll");

  return LoadLibraryW (path);
}

static gpointer
resin_dbghelp_find_export (HMODULE module,
                         const gchar * name)
{
  ResinPeModule * pe;
  gpointer address;

  if (module != resin_mapped_dbghelp)
    return GSIZE_TO_POINTER (GetProcAddress (module, name));

  pe = resin_pe_module_new_from_memory (RESIN_ADDRESS (module), NULL);
  address = resin_find_mapped_export (module, pe, name);
  g_object_unref (pe);

  return address;
}

static gpointer
resin_find_mapped_export (HMODULE module,
                        ResinPeModule * pe,
                        const gchar * name)
{
  ResinPeExportDetails details;

  if (!resin_pe_module_find_export_by_name (pe, name, &details) ||
      details.type != RESIN_PE_EXPORT_REGULAR)
  {
    return NULL;
  }

  return (guint8 *) module + details.rva;
}

static void
resin_dbghelp_redirect_symsrv_loading (HMODULE dbghelp)
{
  ResinPeModule * pe;

  pe = resin_pe_module_new_from_memory (RESIN_ADDRESS (dbghelp), NULL);
  resin_pe_module_enumerate_imports (pe, resin_redirect_import, dbghelp);
  g_object_unref (pe);
}

static gboolean
resin_redirect_import (const ResinPeImportDetails * details,
                     gpointer user_data)
{
  guint8 * dbghelp = user_data;
  guint i;

  if (details->type != RESIN_PE_IMPORT_BY_NAME)
    return TRUE;

  for (i = 0; i != G_N_ELEMENTS (resin_symsrv_redirects); i++)
  {
    const ResinImportRedirect * redirect = &resin_symsrv_redirects[i];

    if (strcmp (details->name, redirect->name) == 0)
    {
      resin_write_import_slot ((gpointer *) (dbghelp + details->slot_rva),
          RESIN_FUNCPTR_TO_POINTER (redirect->replacement));
      break;
    }
  }

  return TRUE;
}

static void
resin_write_import_slot (gpointer * slot,
                       gpointer value)
{
  MEMORY_BASIC_INFORMATION mbi;
  DWORD old_protect;

  VirtualQuery (slot, &mbi, sizeof (mbi));
  VirtualProtect (slot, sizeof (gpointer),
      (mbi.Type == MEM_MAPPED) ? PAGE_WRITECOPY : PAGE_READWRITE,
      &old_protect);
  *slot = value;
  VirtualProtect (slot, sizeof (gpointer), old_protect, &old_protect);
}

static HMODULE WINAPI
resin_load_library_a (LPCSTR name)
{
  if (resin_is_symsrv (name))
    return resin_mapped_symsrv;

  return LoadLibraryA (name);
}

static HMODULE WINAPI
resin_load_library_w (LPCWSTR name)
{
  if (resin_is_symsrv_utf16 (name))
    return resin_mapped_symsrv;

  return LoadLibraryW (name);
}

static HMODULE WINAPI
resin_load_library_ex_a (LPCSTR name,
                       HANDLE file,
                       DWORD flags)
{
  if (resin_is_symsrv (name))
    return resin_mapped_symsrv;

  return LoadLibraryExA (name, file, flags);
}

static HMODULE WINAPI
resin_load_library_ex_w (LPCWSTR name,
                       HANDLE file,
                       DWORD flags)
{
  if (resin_is_symsrv_utf16 (name))
    return resin_mapped_symsrv;

  return LoadLibraryExW (name, file, flags);
}

static FARPROC WINAPI
resin_get_proc_address (HMODULE module,
                      LPCSTR name)
{
  if (module == resin_mapped_symsrv && !IS_INTRESOURCE (name))
  {
    return RESIN_POINTER_TO_FUNCPTR (FARPROC,
        resin_find_mapped_export (module, resin_mapped_symsrv_pe, name));
  }

  return GetProcAddress (module, name);
}

static DWORD WINAPI
resin_get_module_file_name_w (HMODULE module,
                            LPWSTR name,
                            DWORD size)
{
  if (module == resin_mapped_dbghelp)
    return GetModuleFileNameW (NULL, name, size);

  return GetModuleFileNameW (module, name, size);
}

static BOOL WINAPI
resin_free_library (HMODULE module)
{
  if (module == resin_mapped_symsrv)
    return TRUE;

  return FreeLibrary (module);
}

static gboolean
resin_is_symsrv (const gchar * name)
{
  const gchar * base_name;

  base_name = strrchr (name, '\\');
  base_name = (base_name != NULL) ? base_name + 1 : name;

  return g_ascii_strcasecmp (base_name, "symsrv.dll") == 0;
}

static gboolean
resin_is_symsrv_utf16 (LPCWSTR name)
{
  gchar * name_utf8;
  gboolean result;

  name_utf8 = g_utf16_to_utf8 ((const gunichar2 *) name, -1, NULL, NULL, NULL);
  result = resin_is_symsrv (name_utf8);
  g_free (name_utf8);

  return result;
}

static GMutex _resin_dbghelp_mutex;

static void
resin_dbghelp_impl_lock (void)
{
  g_mutex_lock (&_resin_dbghelp_mutex);
}

static void
resin_dbghelp_impl_unlock (void)
{
  g_mutex_unlock (&_resin_dbghelp_mutex);
}
