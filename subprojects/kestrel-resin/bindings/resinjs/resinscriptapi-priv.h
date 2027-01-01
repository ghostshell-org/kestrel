/*
 * Copyright (C) 2026 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#ifndef __RESIN_SCRIPT_API_PRIV_H__
#define __RESIN_SCRIPT_API_PRIV_H__

#include "resinscriptapi.h"

G_BEGIN_DECLS

typedef struct _ResinScriptApiFunction ResinScriptApiFunction;

struct _ResinScriptApiFunction
{
  gchar * name;
  ResinScriptApiType * arg_types;
  guint arity;
  ResinScriptApiType retval_type;
  ResinScriptApiFunc func;
  gpointer user_data;
};

G_GNUC_INTERNAL GPtrArray * _resin_script_api_registry_snapshot (
    ResinScriptApiRegistry * self);

G_GNUC_INTERNAL const gchar * _resin_script_api_get_name (ResinScriptApi * self);
G_GNUC_INTERNAL GArray * _resin_script_api_peek_functions (ResinScriptApi * self);
G_GNUC_INTERNAL const gchar * _resin_script_api_get_prelude (ResinScriptApi * self);

G_END_DECLS

#endif
