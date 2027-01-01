/*
 * Copyright (C) 2008 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#ifndef __RESIN_ALLOCATION_GROUP_H__
#define __RESIN_ALLOCATION_GROUP_H__

#include <resin/resindefs.h>

typedef struct _ResinAllocationGroup ResinAllocationGroup;

struct _ResinAllocationGroup
{
  guint size;
  guint alive_now;
  guint alive_peak;
  guint total_peak;
};

G_BEGIN_DECLS

RESIN_API ResinAllocationGroup * resin_allocation_group_new (guint size);
RESIN_API ResinAllocationGroup * resin_allocation_group_copy (
    const ResinAllocationGroup * group);
RESIN_API void resin_allocation_group_free (ResinAllocationGroup * group);

RESIN_API void resin_allocation_group_list_free (GList * groups);

G_END_DECLS

#endif
