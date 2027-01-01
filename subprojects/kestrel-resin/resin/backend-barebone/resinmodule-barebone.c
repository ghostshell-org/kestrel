/*
 * Copyright (C) 2025 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#include "resinmodule.h"

G_GNUC_WEAK ResinModule *
resin_module_load (const gchar * module_name,
                 GError ** error)
{
  g_set_error (error, RESIN_ERROR, RESIN_ERROR_NOT_SUPPORTED,
      "Not supported by the Barebone backend");
  return NULL;
}

G_GNUC_WEAK ResinAddress
resin_module_find_global_export_by_name (const gchar * symbol_name)
{
  return 0;
}
