/*
 * Copyright (C) 2008 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#include "resinallocationgroup.h"
#include "resinmemory.h"

ResinAllocationGroup *
resin_allocation_group_new (guint size)
{
  ResinAllocationGroup * group;

  group = g_slice_new0 (ResinAllocationGroup);
  group->size = size;

  return group;
}

ResinAllocationGroup *
resin_allocation_group_copy (const ResinAllocationGroup * group)
{
  return g_slice_dup (ResinAllocationGroup, group);
}

void
resin_allocation_group_free (ResinAllocationGroup * group)
{
  g_slice_free (ResinAllocationGroup, group);
}

void
resin_allocation_group_list_free (GList * groups)
{
  GList * cur;

  for (cur = groups; cur != NULL; cur = cur->next)
    resin_allocation_group_free (cur->data);

  g_list_free (groups);
}
