#ifndef __RESIN_METAL_ARRAY_H__
#define __RESIN_METAL_ARRAY_H__

#include <glib.h>

typedef struct _ResinMetalArray ResinMetalArray;

struct _ResinMetalArray
{
  gpointer data;
  guint length;
  guint capacity;

  guint element_size;
};

#endif
