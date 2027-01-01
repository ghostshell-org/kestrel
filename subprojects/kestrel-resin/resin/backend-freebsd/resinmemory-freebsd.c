/*
 * Copyright (C) 2022-2026 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 * Copyright (C) 2025 Francesco Tamagni <mrmacete@protonmail.ch>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#include "resinmemory.h"

#include "resinmemory-priv.h"
#include "resinprocess-priv.h"
#include "valgrind.h"

#include <sys/mman.h>
#ifdef HAVE_PROSPERO
# include <unistd.h>
# include <ps5/kernel.h>
#endif

typedef struct _ResinFindRangeContext ResinFindRangeContext;

struct _ResinFindRangeContext
{
  ResinAddress address;

  gboolean found;
  ResinMemoryRange range;
  ResinPageProtection protection;
};

static gboolean resin_memory_get_protection (gconstpointer address, gsize n,
    gsize * size, ResinPageProtection * prot);
static gboolean resin_store_range_if_containing_address (
    const ResinRangeDetails * details, ResinFindRangeContext * ctx);
static gint resin_mprotect_pages (gpointer address, gsize size, gint prot);

gboolean
resin_memory_is_readable (gconstpointer address,
                        gsize len)
{
  gsize size;
  ResinPageProtection prot;

  if (!resin_memory_get_protection (address, len, &size, &prot))
    return FALSE;

  return size >= len && (prot & RESIN_PAGE_READ) != 0;
}

static gboolean
resin_memory_is_writable (gconstpointer address,
                        gsize len)
{
  gsize size;
  ResinPageProtection prot;

  if (!resin_memory_get_protection (address, len, &size, &prot))
    return FALSE;

  return size >= len && (prot & RESIN_PAGE_WRITE) != 0;
}

gboolean
resin_memory_query_region (gconstpointer address,
                         ResinMemoryRange * range,
                         ResinPageProtection * prot)
{
  ResinFindRangeContext ctx;

  ctx.address = RESIN_ADDRESS (address);
  ctx.found = FALSE;

  _resin_process_enumerate_ranges (RESIN_PAGE_NO_ACCESS,
      (ResinFoundRangeFunc) resin_store_range_if_containing_address, &ctx);

  if (!ctx.found)
    return FALSE;

  *range = ctx.range;
  *prot = ctx.protection;

  return TRUE;
}

guint8 *
resin_memory_read (gconstpointer address,
                 gsize len,
                 gsize * n_bytes_read)
{
  guint8 * result = NULL;
  gsize result_len = 0;
  gsize size;
  ResinPageProtection prot;

  if (resin_memory_get_protection (address, len, &size, &prot)
      && (prot & RESIN_PAGE_READ) != 0)
  {
    result_len = MIN (len, size);
    result = g_memdup (address, result_len);
  }

  if (n_bytes_read != NULL)
    *n_bytes_read = result_len;

  return result;
}

gboolean
_resin_memory_read_page_into (gconstpointer address,
                            gsize len,
                            guint8 * buffer)
{
  gsize readable_size;
  ResinPageProtection prot;

  if (!resin_memory_get_protection (address, len, &readable_size, &prot) ||
      readable_size != len ||
      (prot & RESIN_PAGE_READ) == 0)
    return FALSE;

  memcpy (buffer, address, len);

  return TRUE;
}

gboolean
resin_memory_write (gpointer address,
                  const guint8 * bytes,
                  gsize len)
{
  gboolean success = FALSE;

  if (resin_memory_is_writable (address, len))
  {
    memcpy (address, bytes, len);
    success = TRUE;
  }

  return success;
}

gboolean
resin_memory_can_remap_writable (void)
{
  return FALSE;
}

gboolean
resin_memory_can_alias_writable (void)
{
  return FALSE;
}

gpointer
resin_memory_try_remap_writable_pages (gpointer first_page,
                                     guint n_pages)
{
  return NULL;
}

void
resin_memory_dispose_writable_pages (gpointer first_page,
                                   guint n_pages)
{
}

gboolean
resin_try_mprotect (gpointer address,
                  gsize size,
                  ResinPageProtection prot)
{
  gsize page_size;
  gpointer aligned_address;
  gsize aligned_size;
  gint posix_prot;
  gint result;

  g_assert (size != 0);

  page_size = resin_query_page_size ();
  aligned_address = GSIZE_TO_POINTER (
      GPOINTER_TO_SIZE (address) & ~(page_size - 1));
  aligned_size =
      (1 + ((address + size - 1 - aligned_address) / page_size)) * page_size;

  if (_resin_memory_is_protection_hooked ())
    return _resin_memory_protect_via_hooks (aligned_address, aligned_size, prot);

  posix_prot = _resin_page_protection_to_posix (prot);

  result = resin_mprotect_pages (aligned_address, aligned_size, posix_prot);

  return result == 0;
}

void
resin_clear_cache (gpointer address,
                 gsize size)
{
  msync (address, size, MS_INVALIDATE);
  __builtin___clear_cache (address, address + size);

  VALGRIND_DISCARD_TRANSLATIONS (address, size);
}

static gboolean
resin_memory_get_protection (gconstpointer address,
                           gsize n,
                           gsize * size,
                           ResinPageProtection * prot)
{
  ResinFindRangeContext ctx;

  if (size == NULL || prot == NULL)
  {
    gsize ignored_size;
    ResinPageProtection ignored_prot;

    return resin_memory_get_protection (address, n,
        (size != NULL) ? size : &ignored_size,
        (prot != NULL) ? prot : &ignored_prot);
  }

  if (n > 1)
  {
    gboolean success;
    gsize page_size, start_page, end_page, cur_page;

    page_size = resin_query_page_size ();

    start_page = GPOINTER_TO_SIZE (address) & ~(page_size - 1);
    end_page = (GPOINTER_TO_SIZE (address) + n - 1) & ~(page_size - 1);

    success = resin_memory_get_protection (GSIZE_TO_POINTER (start_page), 1, NULL,
        prot);
    if (success)
    {
      *size = page_size - (GPOINTER_TO_SIZE (address) - start_page);
      for (cur_page = start_page + page_size;
          cur_page != end_page + page_size;
          cur_page += page_size)
      {
        ResinPageProtection cur_prot;

        if (resin_memory_get_protection (GSIZE_TO_POINTER (cur_page), 1, NULL,
            &cur_prot) && (cur_prot != RESIN_PAGE_NO_ACCESS ||
            *prot == RESIN_PAGE_NO_ACCESS))
        {
          *size += page_size;
          *prot &= cur_prot;
        }
        else
        {
          break;
        }
      }
      *size = MIN (*size, n);
    }

    return success;
  }

  ctx.address = RESIN_ADDRESS (address);
  ctx.found = FALSE;

  _resin_process_enumerate_ranges (RESIN_PAGE_NO_ACCESS,
      (ResinFoundRangeFunc) resin_store_range_if_containing_address, &ctx);

  if (ctx.found)
  {
    *size = 1;
    *prot = ctx.protection;
  }

  return ctx.found;
}

static gboolean
resin_store_range_if_containing_address (const ResinRangeDetails * details,
                                       ResinFindRangeContext * ctx)
{
  gboolean proceed = TRUE;

  if (RESIN_MEMORY_RANGE_INCLUDES (details->range, ctx->address))
  {
    ctx->found = TRUE;
    ctx->range = *details->range;
    ctx->protection = details->protection;

    proceed = FALSE;
  }

  return proceed;
}

static gint
resin_mprotect_pages (gpointer address,
                    gsize size,
                    gint prot)
{
#ifdef HAVE_PROSPERO
  return kernel_mprotect (getpid (), GPOINTER_TO_SIZE (address), size, prot);
#else
  return mprotect (address, size, prot);
#endif
}
