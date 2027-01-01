/*
 * Copyright (C) 2008-2010 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 * Copyright (C) 2008 Christian Berentsen <jc.berentsen@gmail.com>
 * Copyright (C) 2020 Matt Oh <oh.jeongwook@gmail.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#ifndef __RESIN_SYMBOL_UTIL_H__
#define __RESIN_SYMBOL_UTIL_H__

#include <resin/resinmemory.h>

typedef struct _ResinDebugSymbolDetails ResinDebugSymbolDetails;

struct _ResinDebugSymbolDetails
{
  ResinAddress address;
  gchar module_name[RESIN_MAX_PATH + 1];
  gchar symbol_name[RESIN_MAX_SYMBOL_NAME + 1];
  gchar file_name[RESIN_MAX_PATH + 1];
  guint line_number;
  guint column;
};

G_BEGIN_DECLS

RESIN_API gboolean resin_symbol_details_from_address (gpointer address,
    ResinDebugSymbolDetails * details);
RESIN_API gchar * resin_symbol_name_from_address (gpointer address);

RESIN_API gpointer resin_find_function (const gchar * name);
RESIN_API GArray * resin_find_functions_named (const gchar * name);
RESIN_API GArray * resin_find_functions_matching (const gchar * str);
RESIN_API gboolean resin_load_symbols (const gchar * path);

G_END_DECLS

#endif
