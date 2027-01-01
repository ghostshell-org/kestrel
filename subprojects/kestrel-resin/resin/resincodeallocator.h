/*
 * Copyright (C) 2010-2021 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 * Copyright (C) 2025 Francesco Tamagni <mrmacete@protonmail.ch>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#ifndef __RESIN_CODE_ALLOCATOR_H__
#define __RESIN_CODE_ALLOCATOR_H__

#include "resinmemory.h"

#define RESIN_TYPE_CODE_SLICE (resin_code_slice_get_type ())
#define RESIN_TYPE_CODE_DEFLECTOR (resin_code_deflector_get_type ())

G_BEGIN_DECLS

typedef struct _ResinCodeAllocator ResinCodeAllocator;
typedef struct _ResinCodeSlice ResinCodeSlice;
typedef struct _ResinCodeDeflector ResinCodeDeflector;

struct _ResinCodeAllocator
{
  gsize slice_size;
  gsize pages_per_batch;
  gsize slices_per_batch;
  gsize pages_metadata_size;

  GSList * uncommitted_pages;
  GHashTable * dirty_pages;
  GList * free_slices;

  GSList * dispatchers;
};

struct _ResinCodeSlice
{
  gpointer data;
  gpointer pc;
  guint size;

  /*< private >*/
  gint ref_count;
};

struct _ResinCodeDeflector
{
  gpointer return_address;
  gpointer target;
  gpointer trampoline;

  /*< private >*/
  gint ref_count;
};

RESIN_API void resin_code_allocator_init (ResinCodeAllocator * allocator,
    gsize slice_size);
RESIN_API void resin_code_allocator_free (ResinCodeAllocator * allocator);

RESIN_API ResinCodeSlice * resin_code_allocator_alloc_slice (ResinCodeAllocator * self);
RESIN_API ResinCodeSlice * resin_code_allocator_try_alloc_slice_near (
    ResinCodeAllocator * self, const ResinAddressSpec * spec, gsize alignment);
RESIN_API void resin_code_allocator_commit (ResinCodeAllocator * self);
RESIN_API GType resin_code_slice_get_type (void) G_GNUC_CONST;
RESIN_API ResinCodeSlice * resin_code_slice_ref (ResinCodeSlice * slice);
RESIN_API void resin_code_slice_unref (ResinCodeSlice * slice);

RESIN_API ResinCodeDeflector * resin_code_allocator_alloc_deflector (
    ResinCodeAllocator * self, const ResinAddressSpec * caller,
    gpointer return_address, gpointer target, gboolean dedicated);
RESIN_API GType resin_code_deflector_get_type (void) G_GNUC_CONST;
RESIN_API ResinCodeDeflector * resin_code_deflector_ref (
    ResinCodeDeflector * deflector);
RESIN_API void resin_code_deflector_unref (ResinCodeDeflector * deflector);

G_END_DECLS

#endif
