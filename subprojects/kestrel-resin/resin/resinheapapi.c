/*
 * Copyright (C) 2010-2024 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#include "resinheapapi.h"

#include "resinprocess.h"

#include <string.h>
#ifdef _MSC_VER
# include <malloc.h>
# include <stdlib.h>
# ifdef _DEBUG
#  include <crtdbg.h>
# endif
#endif

/**
 * ResinHeapApiList: (skip)
 */

#ifdef HAVE_WINDOWS
static gboolean resin_collect_module_if_crt (ResinModule * module,
    gpointer user_data);
#endif
static void resin_collect_heap_api_from_libc_module (ResinModule * libc,
    ResinHeapApiList * list);

ResinHeapApiList *
resin_process_find_heap_apis (void)
{
  ResinHeapApiList * list;

  list = resin_heap_api_list_new ();

#ifdef _MSC_VER
  /* XXX: For now we assume that the static CRT is being used. */
  {
    ResinHeapApi api = { 0, };

    api.malloc = (gpointer (*) (gsize)) malloc;
    api.calloc = (gpointer (*) (gsize, gsize)) calloc;
    api.realloc = (gpointer (*) (gpointer, gsize)) realloc;
    api.free = free;

# ifdef _DEBUG
    api._malloc_dbg = _malloc_dbg;
    api._calloc_dbg = _calloc_dbg;
    api._realloc_dbg = _realloc_dbg;
    api._free_dbg = _free_dbg;
    api._CrtReportBlockType = _CrtReportBlockType;
# endif

    resin_heap_api_list_add (list, &api);
  }
#endif

#ifdef HAVE_WINDOWS
  {
    GPtrArray * crt_modules;
    guint i;

    crt_modules = g_ptr_array_new_with_free_func (g_object_unref);
    resin_process_enumerate_modules (resin_collect_module_if_crt, crt_modules);

    for (i = 0; i != crt_modules->len; i++)
    {
      resin_collect_heap_api_from_libc_module (
          g_ptr_array_index (crt_modules, i), list);
    }

    g_ptr_array_unref (crt_modules);
  }
#else
  resin_collect_heap_api_from_libc_module (resin_process_get_libc_module (), list);
#endif

  return list;
}

#ifdef HAVE_WINDOWS

static gboolean
resin_collect_module_if_crt (ResinModule * module,
                           gpointer user_data)
{
  GPtrArray * crt_modules = user_data;
  const gchar * module_name;

  module_name = resin_module_get_name (module);

  if (g_ascii_strncasecmp (module_name, "msvcr", 5) == 0)
    g_ptr_array_add (crt_modules, g_object_ref (module));

  return TRUE;
}

#endif

static void
resin_collect_heap_api_from_libc_module (ResinModule * libc,
                                       ResinHeapApiList * list)
{
  ResinHeapApi api = { 0, };

#define RESIN_ASSIGN(type, name) \
    api.name = RESIN_POINTER_TO_FUNCPTR (type, resin_module_find_export_by_name ( \
        libc, G_STRINGIFY (name)))

  RESIN_ASSIGN (ResinMallocFunc, malloc);
  RESIN_ASSIGN (ResinCallocFunc, calloc);
  RESIN_ASSIGN (ResinReallocFunc, realloc);
  RESIN_ASSIGN (ResinFreeFunc, free);

#ifdef HAVE_WINDOWS
  if (g_str_has_suffix (resin_module_get_name (libc), "d.dll"))
  {
    RESIN_ASSIGN (ResinMallocDbgFunc, _malloc_dbg);
    RESIN_ASSIGN (ResinCallocDbgFunc, _calloc_dbg);
    RESIN_ASSIGN (ResinReallocDbgFunc, _realloc_dbg);
    RESIN_ASSIGN (ResinFreeDbgFunc, _free_dbg);
    RESIN_ASSIGN (ResinCrtReportBlockTypeFunc, _CrtReportBlockType);
  }
#endif

#undef RESIN_ASSIGN

  resin_heap_api_list_add (list, &api);
}

ResinHeapApiList *
resin_heap_api_list_new (void)
{
  return g_array_new (FALSE, FALSE, sizeof (ResinHeapApi));
}

ResinHeapApiList *
resin_heap_api_list_copy (const ResinHeapApiList * list)
{
  ResinHeapApiList * copy;

  copy = g_array_sized_new (FALSE, FALSE, sizeof (ResinHeapApi), list->len);
  g_array_append_vals (copy, list->data, list->len);

  return copy;
}

void
resin_heap_api_list_free (ResinHeapApiList * list)
{
  g_array_free (list, TRUE);
}

void
resin_heap_api_list_add (ResinHeapApiList * self,
                       const ResinHeapApi * api)
{
  ResinHeapApi api_copy = *api;

  g_array_append_val (self, api_copy);
}

const ResinHeapApi *
resin_heap_api_list_get_nth (const ResinHeapApiList * self,
                           guint n)
{
  return &g_array_index (self, ResinHeapApi, n);
}
