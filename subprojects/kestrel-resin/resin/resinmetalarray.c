/*
 * Copyright (C) 2017-2026 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#include "resinmetalarray.h"

#include "resinlibc.h"
#include "resinmemory.h"

#include <string.h>

static gsize resin_metal_array_storage_size (ResinMetalArray * self);
static guint resin_round_up_to_page_size (guint size);

void
resin_metal_array_init (ResinMetalArray * array,
                      guint element_size)
{
  guint page_size = resin_query_page_size ();

  array->data = resin_memory_allocate_bookkeeping (page_size, page_size);
  array->length = 0;
  array->capacity = page_size / element_size;

  array->element_size = element_size;
}

void
resin_metal_array_free (ResinMetalArray * array)
{
  resin_memory_free (array->data, resin_metal_array_storage_size (array));

  array->element_size = 0;
  array->capacity = 0;
  array->length = 0;
  array->data = NULL;
}

gpointer
resin_metal_array_element_at (ResinMetalArray * self,
                            guint index_)
{
  return ((guint8 *) self->data) + (index_ * self->element_size);
}

gpointer
resin_metal_array_insert_at (ResinMetalArray * self,
                           guint index_)
{
  gpointer element;

  resin_metal_array_ensure_capacity (self, self->length + 1);

  element = resin_metal_array_element_at (self, index_);

  resin_memmove (resin_metal_array_element_at (self, index_ + 1), element,
      (self->length - index_) * self->element_size);

  self->length++;

  return element;
}

void
resin_metal_array_remove_at (ResinMetalArray * self,
                           guint index_)
{
  if (index_ != self->length - 1)
  {
    resin_memmove (resin_metal_array_element_at (self, index_),
        resin_metal_array_element_at (self, index_ + 1),
        (self->length - index_ - 1) * self->element_size);
  }
  self->length--;
}

void
resin_metal_array_remove_all (ResinMetalArray * self)
{
  self->length = 0;
}

gpointer
resin_metal_array_append (ResinMetalArray * self)
{
  resin_metal_array_ensure_capacity (self, self->length + 1);

  return resin_metal_array_element_at (self, self->length++);
}

void
resin_metal_array_get_extents (ResinMetalArray * self,
                             gpointer * start,
                             gpointer * end)
{
  gsize size = resin_metal_array_storage_size (self);

  *start = self->data;
  *end = (guint8 *) self->data + size;
}

void
resin_metal_array_ensure_capacity (ResinMetalArray * self,
                                 guint capacity)
{
  guint size_in_bytes, page_size, size_in_pages;
  gpointer new_data;

  if (self->capacity >= capacity)
    return;

  size_in_bytes = capacity * self->element_size;
  page_size = resin_query_page_size ();
  size_in_pages = size_in_bytes / page_size;
  if (size_in_bytes % page_size != 0)
    size_in_pages++;

  new_data = resin_memory_allocate_bookkeeping (size_in_pages * page_size,
      page_size);
  resin_memcpy (new_data, self->data, self->length * self->element_size);

  resin_memory_free (self->data, resin_metal_array_storage_size (self));
  self->data = new_data;
  self->capacity = (size_in_pages * page_size) / self->element_size;
}

static gsize
resin_metal_array_storage_size (ResinMetalArray * self)
{
  return resin_round_up_to_page_size (self->capacity * self->element_size);
}

static guint
resin_round_up_to_page_size (guint size)
{
  guint page_mask = resin_query_page_size () - 1;

  return (size + page_mask) & ~page_mask;
}
