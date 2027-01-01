/*
 * Copyright (C) 2025 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#include "resinsymbolutil.h"

static GArray * resin_pointer_array_new_empty (void);

G_GNUC_WEAK gboolean
resin_symbol_details_from_address (gpointer address,
                                 ResinDebugSymbolDetails * details)
{
  return FALSE;
}

G_GNUC_WEAK gchar *
resin_symbol_name_from_address (gpointer address)
{
  return NULL;
}

G_GNUC_WEAK gpointer
resin_find_function (const gchar * name)
{
  return NULL;
}

G_GNUC_WEAK GArray *
resin_find_functions_named (const gchar * name)
{
  return resin_pointer_array_new_empty ();
}

G_GNUC_WEAK GArray *
resin_find_functions_matching (const gchar * str)
{
  return resin_pointer_array_new_empty ();
}

G_GNUC_WEAK gboolean
resin_load_symbols (const gchar * path)
{
  return FALSE;
}

static GArray *
resin_pointer_array_new_empty (void)
{
  return g_array_new (FALSE, FALSE, sizeof (gpointer));
}
