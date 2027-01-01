/*
 * Copyright (C) 2010-2021 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#ifndef __RESIN_HEAP_API_H__
#define __RESIN_HEAP_API_H__

#include <resin/resindefs.h>

G_BEGIN_DECLS

typedef struct _ResinHeapApi ResinHeapApi;
typedef GArray ResinHeapApiList;

typedef gpointer (* ResinMallocFunc) (gsize size);
typedef gpointer (* ResinCallocFunc) (gsize num, gsize size);
typedef gpointer (* ResinReallocFunc) (gpointer old_address, gsize new_size);
typedef void (* ResinFreeFunc) (gpointer address);
typedef gpointer (* ResinMallocDbgFunc) (gsize size, gint block_type,
    const gchar * filename, gint linenumber);
typedef gpointer (* ResinCallocDbgFunc) (gsize num, gsize size, gint block_type,
    const gchar * filename, gint linenumber);
typedef gpointer (* ResinReallocDbgFunc) (gpointer old_address, gsize new_size,
    gint block_type, const gchar * filename, gint linenumber);
typedef void (* ResinFreeDbgFunc) (gpointer address, gint block_type);
typedef gint (* ResinCrtReportBlockTypeFunc) (gpointer block);

struct _ResinHeapApi
{
  ResinMallocFunc malloc;
  ResinCallocFunc calloc;
  ResinReallocFunc realloc;
  ResinFreeFunc free;

  /* For Microsoft's Debug CRT: */
  ResinMallocDbgFunc _malloc_dbg;
  ResinCallocDbgFunc _calloc_dbg;
  ResinReallocDbgFunc _realloc_dbg;
  ResinFreeDbgFunc _free_dbg;
  ResinCrtReportBlockTypeFunc _CrtReportBlockType;
};

RESIN_API ResinHeapApiList * resin_process_find_heap_apis (void);

RESIN_API ResinHeapApiList * resin_heap_api_list_new (void);
RESIN_API ResinHeapApiList * resin_heap_api_list_copy (const ResinHeapApiList * list);
RESIN_API void resin_heap_api_list_free (ResinHeapApiList * list);

RESIN_API void resin_heap_api_list_add (ResinHeapApiList * self,
    const ResinHeapApi * api);
RESIN_API const ResinHeapApi * resin_heap_api_list_get_nth (
    const ResinHeapApiList * self, guint n);

G_END_DECLS

#endif
