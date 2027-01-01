/*
 * Copyright (C) 2017-2019 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#ifndef __RESIN_METAL_ARRAY_H__
#define __RESIN_METAL_ARRAY_H__

#include <resin/resindefs.h>

typedef struct _ResinMetalArray ResinMetalArray;

struct _ResinMetalArray
{
  gpointer data;
  guint length;
  guint capacity;

  guint element_size;
};

G_BEGIN_DECLS

RESIN_API void resin_metal_array_init (ResinMetalArray * array, guint element_size);
RESIN_API void resin_metal_array_free (ResinMetalArray * array);

RESIN_API gpointer resin_metal_array_element_at (ResinMetalArray * self,
    guint index_);
RESIN_API gpointer resin_metal_array_insert_at (ResinMetalArray * self, guint index_);
RESIN_API void resin_metal_array_remove_at (ResinMetalArray * self, guint index_);
RESIN_API void resin_metal_array_remove_all (ResinMetalArray * self);
RESIN_API gpointer resin_metal_array_append (ResinMetalArray * self);

RESIN_API void resin_metal_array_get_extents (ResinMetalArray * self,
    gpointer * start, gpointer * end);
RESIN_API void resin_metal_array_ensure_capacity (ResinMetalArray * self,
    guint capacity);

G_END_DECLS

#endif
