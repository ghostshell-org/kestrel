/*
 * Copyright (C) 2008-2026 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#include "resinmemory.h"

#include "resinmemory-priv.h"
#include "resinprocess-priv.h"

#include <errno.h>
#include <unistd.h>
#include <sys/mman.h>
#ifdef HAVE_PROSPERO
# include <ps5/kernel.h>
#endif

typedef struct _ResinAllocNearContext ResinAllocNearContext;
typedef struct _ResinEnumerateFreeRangesContext ResinEnumerateFreeRangesContext;

struct _ResinAllocNearContext
{
  const ResinAddressSpec * spec;
  gsize size;
  gsize alignment;
  gsize page_size;
  ResinPageProtection prot;

  gpointer result;
};

struct _ResinEnumerateFreeRangesContext
{
  ResinFoundRangeFunc func;
  gpointer user_data;
  ResinAddress prev_end;
};

static gpointer resin_memory_allocate_internal (gpointer address, gsize size,
    gsize alignment, ResinPageProtection prot, gint extra_flags);
static gboolean resin_try_alloc_in_range_if_near_enough (
    const ResinRangeDetails * details, gpointer user_data);
static gboolean resin_try_suggest_allocation_base (const ResinMemoryRange * range,
    const ResinAllocNearContext * ctx, gpointer * allocation_base);
static gpointer resin_allocate_page_aligned (gpointer address, gsize size,
    gint prot, gint extra_flags);
static void resin_enumerate_free_ranges (ResinFoundRangeFunc func,
    gpointer user_data);
static gboolean resin_emit_free_range (const ResinRangeDetails * details,
    gpointer user_data);

void
_resin_memory_backend_init (void)
{
}

void
_resin_memory_backend_deinit (void)
{
}

guint
_resin_memory_backend_query_page_size (void)
{
  return sysconf (_SC_PAGE_SIZE);
}

gpointer
resin_memory_allocate (gpointer address,
                     gsize size,
                     gsize alignment,
                     ResinPageProtection prot)
{
  if (_resin_memory_is_allocation_hooked (prot))
    return _resin_memory_allocate_via_hooks (NULL, size, alignment, prot);

  return resin_memory_allocate_internal (address, size, alignment, prot, 0);
}

static gpointer
resin_memory_allocate_internal (gpointer address,
                              gsize size,
                              gsize alignment,
                              ResinPageProtection prot,
                              gint extra_flags)
{
  gsize page_size, allocation_size;
  guint8 * base, * aligned_base;

  address = RESIN_ALIGN_POINTER (gpointer, address, alignment);

  page_size = resin_query_page_size ();
  allocation_size = size + (alignment - page_size);
  allocation_size = RESIN_ALIGN_SIZE (allocation_size, page_size);

  base = resin_allocate_page_aligned (address, allocation_size,
      _resin_page_protection_to_posix (prot), extra_flags);
  if (base == NULL)
    return NULL;

  aligned_base = RESIN_ALIGN_POINTER (guint8 *, base, alignment);

  if (aligned_base != base)
  {
    gsize prefix_size = aligned_base - base;
    resin_memory_free (base, prefix_size);
    allocation_size -= prefix_size;
  }

  if (allocation_size != size)
  {
    gsize suffix_size = allocation_size - size;
    resin_memory_free (aligned_base + size, suffix_size);
    allocation_size -= suffix_size;
  }

  g_assert (allocation_size == size);

  return aligned_base;
}

gpointer
resin_memory_allocate_near (const ResinAddressSpec * spec,
                          gsize size,
                          gsize alignment,
                          ResinPageProtection prot)
{
  gpointer suggested_base, received_base;
  ResinAllocNearContext ctx;

  if (_resin_memory_is_allocation_hooked (prot))
    return _resin_memory_allocate_via_hooks (spec, size, alignment,
        prot);

  suggested_base = (spec != NULL) ? spec->near_address : NULL;

  received_base = resin_memory_allocate (suggested_base, size, alignment, prot);
  if (received_base == NULL)
    return NULL;
  if (spec == NULL || resin_address_spec_is_satisfied_by (spec, received_base))
    return received_base;
  resin_memory_free (received_base, size);

  ctx.spec = spec;
  ctx.size = size;
  ctx.alignment = alignment;
  ctx.page_size = resin_query_page_size ();
  ctx.prot = prot;
  ctx.result = NULL;

  resin_enumerate_free_ranges (resin_try_alloc_in_range_if_near_enough, &ctx);

  return ctx.result;
}

static gboolean
resin_try_alloc_in_range_if_near_enough (const ResinRangeDetails * details,
                                       gpointer user_data)
{
  ResinAllocNearContext * ctx = user_data;
  gpointer suggested_base, received_base;

  if (!resin_try_suggest_allocation_base (details->range, ctx, &suggested_base))
    goto keep_looking;

#ifdef HAVE_FREEBSD
  received_base = resin_memory_allocate_internal (suggested_base, ctx->size,
      ctx->alignment, ctx->prot, MAP_FIXED | MAP_EXCL);
  if (received_base != NULL)
  {
    ctx->result = received_base;
    return FALSE;
  }
#endif

  received_base = resin_memory_allocate (suggested_base, ctx->size,
      ctx->alignment, ctx->prot);
  if (received_base == NULL)
    goto keep_looking;

  if (!resin_address_spec_is_satisfied_by (ctx->spec, received_base))
  {
    resin_memory_free (received_base, ctx->size);
    goto keep_looking;
  }

  ctx->result = received_base;
  return FALSE;

keep_looking:
  return TRUE;
}

static gboolean
resin_try_suggest_allocation_base (const ResinMemoryRange * range,
                                 const ResinAllocNearContext * ctx,
                                 gpointer * allocation_base)
{
  const gsize allocation_size = ctx->size + (ctx->alignment - ctx->page_size);
  gpointer base;
  gsize mask;

  if (range->size < allocation_size)
    return FALSE;

  mask = ~(ctx->alignment - 1);

  base = GSIZE_TO_POINTER ((range->base_address + ctx->alignment - 1) & mask);
  if (!resin_address_spec_is_satisfied_by (ctx->spec, base))
  {
    base = GSIZE_TO_POINTER ((range->base_address + range->size -
        allocation_size) & mask);
    if (!resin_address_spec_is_satisfied_by (ctx->spec, base))
      return FALSE;
  }

  *allocation_base = base;
  return TRUE;
}

static gpointer
resin_allocate_page_aligned (gpointer address,
                           gsize size,
                           gint prot,
                           gint extra_flags)
{
  gpointer result;
  const gint base_flags = MAP_PRIVATE | MAP_ANONYMOUS | extra_flags;
  gint region_flags = 0;

#if defined (HAVE_FREEBSD) && GLIB_SIZEOF_VOID_P == 8
  if (address != NULL &&
      GPOINTER_TO_SIZE (address) + size < G_MAXUINT32)
  {
    region_flags |= MAP_32BIT;
  }
#endif

  result = mmap (address, size, prot, base_flags | region_flags, -1, 0);

#ifdef HAVE_PROSPERO
  if (result == MAP_FAILED && (prot & PROT_EXEC) != 0)
  {
    result = mmap (address, size, prot & ~PROT_EXEC, base_flags | region_flags,
        -1, 0);
    if (result != MAP_FAILED)
      kernel_mprotect (getpid (), GPOINTER_TO_SIZE (result), size, prot);
  }
#endif

#if defined (HAVE_FREEBSD) && GLIB_SIZEOF_VOID_P == 8
  if (result == MAP_FAILED && (region_flags & MAP_32BIT) != 0)
  {
    result = mmap (NULL, size, prot, base_flags | region_flags, -1, 0);
    if (result == MAP_FAILED)
      result = mmap (address, size, prot, base_flags, -1, 0);
  }
#endif

  return (result != MAP_FAILED) ? result : NULL;
}

gpointer
resin_memory_allocate_bookkeeping (gsize size,
                                 gsize alignment)
{
  return resin_memory_allocate (NULL, size, alignment, RESIN_PAGE_RW);
}

gboolean
resin_memory_free (gpointer address,
                 gsize size)
{
  return munmap (address, size) == 0;
}

gboolean
resin_memory_release (gpointer address,
                    gsize size)
{
  return resin_memory_free (address, size);
}

gboolean
resin_memory_recommit (gpointer address,
                     gsize size,
                     ResinPageProtection prot)
{
  gboolean success;

  success = resin_try_mprotect (address, size, prot);

  if (success && prot == RESIN_PAGE_NO_ACCESS)
    resin_memory_discard (address, size);

  return TRUE;
}

gboolean
resin_memory_discard (gpointer address,
                    gsize size)
{
#if defined (HAVE_MADVISE)
  return madvise (address, size, MADV_DONTNEED) == 0;
#elif defined (HAVE_POSIX_MADVISE)
  int advice;

# ifdef POSIX_MADV_DISCARD_NP
  advice = POSIX_MADV_DISCARD_NP;
# else
  advice = POSIX_MADV_DONTNEED;
# endif

  return posix_madvise (address, size, advice) == 0;
#else
# error FIXME
#endif
}

gboolean
resin_memory_decommit (gpointer address,
                     gsize size)
{
  return mmap (address, size, PROT_NONE,
      MAP_FIXED | MAP_PRIVATE | MAP_ANONYMOUS, -1, 0) == address;
}

static void
resin_enumerate_free_ranges (ResinFoundRangeFunc func,
                           gpointer user_data)
{
  ResinEnumerateFreeRangesContext ctx = { func, user_data, 0 };

  _resin_process_enumerate_ranges (RESIN_PAGE_NO_ACCESS, resin_emit_free_range, &ctx);
}

static gboolean
resin_emit_free_range (const ResinRangeDetails * details,
                     gpointer user_data)
{
  ResinEnumerateFreeRangesContext * ctx =
      (ResinEnumerateFreeRangesContext *) user_data;
  const ResinMemoryRange * range = details->range;
  ResinAddress start = range->base_address;
  ResinAddress end = start + range->size;
  gboolean carry_on = TRUE;

  if (ctx->prev_end != 0)
  {
    ResinAddress gap_size;

    gap_size = start - ctx->prev_end;

    if (gap_size > 0)
    {
      ResinRangeDetails d;
      ResinMemoryRange r;

      d.range = &r;
      d.protection = RESIN_PAGE_NO_ACCESS;
      d.file = NULL;

      r.base_address = ctx->prev_end;
      r.size = gap_size;

      carry_on = ctx->func (&d, ctx->user_data);
    }
  }

  ctx->prev_end = end;

  return carry_on;
}

gint
_resin_page_protection_to_posix (ResinPageProtection prot)
{
  gint posix_prot = PROT_NONE;

  if ((prot & RESIN_PAGE_READ) != 0)
    posix_prot |= PROT_READ;
  if ((prot & RESIN_PAGE_WRITE) != 0)
    posix_prot |= PROT_WRITE;
  if ((prot & RESIN_PAGE_EXECUTE) != 0)
    posix_prot |= PROT_EXEC;

  return posix_prot;
}

