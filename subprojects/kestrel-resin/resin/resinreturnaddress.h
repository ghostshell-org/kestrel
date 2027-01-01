/*
 * Copyright (C) 2008-2010 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#ifndef __RESIN_RETURN_ADDRESS_H__
#define __RESIN_RETURN_ADDRESS_H__

#include <resin/resindefs.h>

typedef struct _ResinReturnAddressDetails ResinReturnAddressDetails;
typedef gpointer ResinReturnAddress;
typedef struct _ResinReturnAddressArray ResinReturnAddressArray;

struct _ResinReturnAddressDetails
{
  ResinReturnAddress address;
  gchar module_name[RESIN_MAX_PATH + 1];
  gchar function_name[RESIN_MAX_SYMBOL_NAME + 1];
  gchar file_name[RESIN_MAX_PATH + 1];
  guint line_number;
  guint column;
};

struct _ResinReturnAddressArray
{
  guint len;
  ResinReturnAddress items[RESIN_MAX_BACKTRACE_DEPTH];
};

G_BEGIN_DECLS

RESIN_API gboolean resin_return_address_details_from_address (
    ResinReturnAddress address, ResinReturnAddressDetails * details);

RESIN_API gboolean resin_return_address_array_is_equal (
    const ResinReturnAddressArray * array1,
    const ResinReturnAddressArray * array2);

G_END_DECLS

#endif
