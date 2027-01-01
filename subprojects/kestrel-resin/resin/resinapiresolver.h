/*
 * Copyright (C) 2016-2023 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#ifndef __RESIN_API_RESOLVER_H__
#define __RESIN_API_RESOLVER_H__

#include <resin/resindefs.h>

G_BEGIN_DECLS

#define RESIN_API_SIZE_NONE -1

#define RESIN_TYPE_API_RESOLVER (resin_api_resolver_get_type ())
G_DECLARE_INTERFACE (ResinApiResolver, resin_api_resolver, RESIN, API_RESOLVER,
                     GObject)

typedef struct _ResinApiDetails ResinApiDetails;

typedef gboolean (* ResinFoundApiFunc) (const ResinApiDetails * details,
    gpointer user_data);

struct _ResinApiResolverInterface
{
  GTypeInterface parent;

  void (* enumerate_matches) (ResinApiResolver * self, const gchar * query,
      ResinFoundApiFunc func, gpointer user_data, GError ** error);
};

struct _ResinApiDetails
{
  const gchar * name;
  ResinAddress address;
  gssize size;
};

RESIN_API ResinApiResolver * resin_api_resolver_make (const gchar * type);

RESIN_API void resin_api_resolver_enumerate_matches (ResinApiResolver * self,
    const gchar * query, ResinFoundApiFunc func, gpointer user_data,
    GError ** error);

G_END_DECLS

#endif
