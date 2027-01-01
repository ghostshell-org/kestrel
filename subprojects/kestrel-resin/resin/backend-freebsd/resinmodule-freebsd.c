/*
 * Copyright (C) 2022-2025 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#include "resinmodule-elf.h"

#include <dlfcn.h>

ResinModule *
resin_module_load (const gchar * module_name,
                 GError ** error)
{
  ResinModule * module;
  gpointer handle;

  handle = dlopen (module_name, RTLD_LAZY);
  if (handle == NULL)
    goto not_found;

  module = resin_process_find_module_by_name (module_name);
  g_assert (module != NULL);

  return module;

not_found:
  {
    g_set_error (error, RESIN_ERROR, RESIN_ERROR_NOT_FOUND, "%s", dlerror ());
    return NULL;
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
