/*
 * Copyright (C) 2008 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#ifndef __RESIN_ALLOCATION_BLOCK_H__
#define __RESIN_ALLOCATION_BLOCK_H__

#include <resin/resindefs.h>
#include <resin/resinreturnaddress.h>

typedef struct _ResinAllocationBlock ResinAllocationBlock;

struct _ResinAllocationBlock
{
  gpointer address;
  guint size;
  ResinReturnAddressArray return_addresses;
};

#define RESIN_ALLOCATION_BLOCK(b) ((ResinAllocationBlock *) (b))

G_BEGIN_DECLS

RESIN_API ResinAllocationBlock * resin_allocation_block_new (gpointer address,
    guint size);
RESIN_API ResinAllocationBlock * resin_allocation_block_copy (
    const ResinAllocationBlock * block);
RESIN_API void resin_allocation_block_free (ResinAllocationBlock * block);

RESIN_API void resin_allocation_block_list_free (GList * block_list);

G_END_DECLS

#endif
