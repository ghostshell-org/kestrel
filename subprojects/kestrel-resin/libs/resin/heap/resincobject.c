/*
 * Copyright (C) 2008 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#include "resincobject.h"
#include "resinmemory.h"
#include "resinreturnaddress.h"

#include <string.h>

ResinCObject *
resin_cobject_new (gpointer address,
                 const gchar * type_name)
{
  ResinCObject * cobject;

  cobject = g_slice_new (ResinCObject);
  cobject->address = address;
  g_strlcpy (cobject->type_name, type_name, sizeof (cobject->type_name));
  cobject->return_addresses.len = 0;
  cobject->data = NULL;

  return cobject;
}

ResinCObject *
resin_cobject_copy (const ResinCObject * cobject)
{
  return g_slice_dup (ResinCObject, cobject);
}

void
resin_cobject_free (ResinCObject * cobject)
{
  g_slice_free (ResinCObject, cobject);
}

void
resin_cobject_list_free (GList * cobject_list)
{
  GList * cur;

  for (cur = cobject_list; cur != NULL; cur = cur->next)
  {
    ResinCObject * cobject = cur->data;
    resin_cobject_free (cobject);
  }

  g_list_free (cobject_list);
}
