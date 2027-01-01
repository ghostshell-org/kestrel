/*
 * Copyright (C) 2010-2024 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#include "resinmodule-elf.h"

#include "resin/resinandroid.h"

#include <dlfcn.h>

ResinModule *
resin_module_load (const gchar * module_name,
                 GError ** error)
{
  ResinModule * module;
  ResinGenericDlopenImpl dlopen_impl = dlopen;
  gpointer handle;

#ifdef HAVE_ANDROID
  module = resin_process_find_module_by_name (module_name);
  if (module != NULL)
    return module;

  if (resin_android_get_linker_flavor () == RESIN_ANDROID_LINKER_NATIVE)
    resin_android_find_unrestricted_dlopen (&dlopen_impl);
#endif

  handle = dlopen_impl (module_name, RTLD_LAZY);
  if (handle == NULL)
    goto not_found;

  module = resin_process_find_module_by_name (module_name);
  g_assert (module != NULL);

  return module;

not_found:
  {
    g_set_error (error, RESIN_ERROR, RESIN_ERROR_NOT_FOUND, "%s", dlerror ());
    return FALSE;
  }
}

gchar *
_resin_native_module_find_path_by_address (ResinAddress address)
{
  Dl_info info;

  if (dladdr (GSIZE_TO_POINTER (address), &info) == 0)
    return NULL;

  return g_strdup (info.dli_fname);
}
