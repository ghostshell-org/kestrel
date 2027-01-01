/*
 * Copyright (C) 2008 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#include "resinallocationblock.h"

#include "resinmemory.h"
#include "resinreturnaddress.h"

#include <string.h>

ResinAllocationBlock *
resin_allocation_block_new (gpointer address,
                          guint size)
{
  ResinAllocationBlock * block;

  block = g_slice_new (ResinAllocationBlock);
  block->address = address;
  block->size = size;
  block->return_addresses.len = 0;

  return block;
}

ResinAllocationBlock *
resin_allocation_block_copy (const ResinAllocationBlock * block)
{
  return g_slice_dup (ResinAllocationBlock, block);
}

void
resin_allocation_block_free (ResinAllocationBlock * block)
{
  g_slice_free (ResinAllocationBlock, block);
}

void
resin_allocation_block_list_free (GList * block_list)
{
  GList * cur;

  for (cur = block_list; cur != NULL; cur = cur->next)
  {
    ResinAllocationBlock * block = cur->data;
    resin_allocation_block_free (block);
  }

  g_list_free (block_list);
}
