/*
 * Copyright (C) 2026 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#ifndef __RESIN_SCRIPT_API_H__
#define __RESIN_SCRIPT_API_H__

#include <resin/resin.h>

G_BEGIN_DECLS

#define RESIN_TYPE_SCRIPT_API_REGISTRY (resin_script_api_registry_get_type ())
G_DECLARE_FINAL_TYPE (ResinScriptApiRegistry, resin_script_api_registry, RESIN,
    SCRIPT_API_REGISTRY, GObject)

typedef struct _ResinScriptApi ResinScriptApi;
typedef struct _ResinScriptApiValue ResinScriptApiValue;
typedef guint ResinScriptApiType;

typedef gboolean (* ResinScriptApiFunc) (const ResinScriptApiValue * args,
    ResinScriptApiValue * retval, gpointer user_data, GError ** error);

enum _ResinScriptApiType
{
  RESIN_SCRIPT_API_VOID,
  RESIN_SCRIPT_API_BOOLEAN,
  RESIN_SCRIPT_API_INT,
  RESIN_SCRIPT_API_UINT,
  RESIN_SCRIPT_API_INT64,
  RESIN_SCRIPT_API_UINT64,
  RESIN_SCRIPT_API_NUMBER,
  RESIN_SCRIPT_API_STRING,
  RESIN_SCRIPT_API_POINTER,
};

struct _ResinScriptApiValue
{
  ResinScriptApiType type;

  union
  {
    gboolean b;
    gint i;
    guint u;
    gint64 i64;
    guint64 u64;
    gdouble n;
    const gchar * s;
    gpointer p;
  };
};

RESIN_API ResinScriptApiRegistry * resin_script_api_registry_obtain (void);
RESIN_API void resin_script_api_registry_add (ResinScriptApiRegistry * self,
    ResinScriptApi * api);
RESIN_API void resin_script_api_registry_remove (ResinScriptApiRegistry * self,
    ResinScriptApi * api);

RESIN_API ResinScriptApi * resin_script_api_new (const gchar * name);
RESIN_API ResinScriptApi * resin_script_api_ref (ResinScriptApi * api);
RESIN_API void resin_script_api_unref (ResinScriptApi * api);
RESIN_API void resin_script_api_add_function (ResinScriptApi * self,
    const gchar * name, const gchar * arg_types, ResinScriptApiType retval_type,
    ResinScriptApiFunc func, gpointer user_data);
RESIN_API void resin_script_api_set_prelude (ResinScriptApi * self,
    const gchar * source);

G_END_DECLS

#endif
