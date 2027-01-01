/*
 * Copyright (C) 2008 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#ifndef __RESIN_COBJECT_H__
#define __RESIN_COBJECT_H__

#include <resin/resindefs.h>
#include <resin/resinreturnaddress.h>

typedef struct _ResinCObject ResinCObject;

struct _ResinCObject
{
  gpointer address;
  gchar type_name[RESIN_MAX_TYPE_NAME + 1];
  ResinReturnAddressArray return_addresses;

  /*< private */
  gpointer data;
};

#define RESIN_COBJECT(b) ((ResinCObject *) (b))

G_BEGIN_DECLS

RESIN_API ResinCObject * resin_cobject_new (gpointer address,
    const gchar * type_name);
RESIN_API ResinCObject * resin_cobject_copy (
    const ResinCObject * cobject);
RESIN_API void resin_cobject_free (ResinCObject * cobject);

RESIN_API void resin_cobject_list_free (GList * cobject_list);

G_END_DECLS

#endif
