/*
 * Copyright (C) 2025-2026 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 * Copyright (C) 2025 Francesco Tamagni <mrmacete@protonmail.ch>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#include "resinmemory.h"

#include "resinexceptor.h"
#include "resinmemory-priv.h"
#include "resin/resinbarebone.h"

#include <string.h>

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
  return resin_barebone_query_page_size ();
}

G_GNUC_WEAK guint
resin_barebone_query_page_size (void)
{
  G_PANIC_MISSING_IMPLEMENTATION ();
  return 0;
}

gboolean
resin_memory_is_readable (gconstpointer address,
                        gsize len)
{
  ResinPageProtection prot;

  if (!resin_memory_query_protection (address, &prot))
    return FALSE;

  return (prot & RESIN_PAGE_READ) != 0;
}

G_GNUC_WEAK gboolean
resin_memory_query_region (gconstpointer address,
                         ResinMemoryRange * range,
                         ResinPageProtection * prot)
{
  return FALSE;
}

G_GNUC_WEAK guint8 *
resin_memory_read (gconstpointer address,
                 gsize len,
                 gsize * n_bytes_read)
{
  guint8 * result;
  gsize n = 0;
  guint page_size;
  ResinExceptor * exceptor;
  ResinExceptorScope scope;

  result = g_malloc (len);
  page_size = resin_query_page_size ();
  exceptor = resin_exceptor_obtain ();

  while (n != len)
  {
    const guint8 * cursor = (const guint8 *) address + n;
    gsize available = page_size - (GPOINTER_TO_SIZE (cursor) & (page_size - 1));
    gsize chunk = MIN (len - n, available);

    if (resin_exceptor_try (exceptor, &scope))
      memcpy (result + n, cursor, chunk);

    if (resin_exceptor_catch (exceptor, &scope))
      break;

    n += chunk;
  }

  g_object_unref (exceptor);

  if (n == 0)
  {
    g_free (result);
    result = NULL;
  }

  if (n_bytes_read != NULL)
    *n_bytes_read = n;

  return result;
}

G_GNUC_WEAK gboolean
_resin_memory_read_page_into (gconstpointer address,
                            gsize len,
                            guint8 * buffer)
{
  gboolean success = TRUE;
  ResinExceptor * exceptor;
  ResinExceptorScope scope;

  exceptor = resin_exceptor_obtain ();

  if (resin_exceptor_try (exceptor, &scope))
    memcpy (buffer, address, len);

  if (resin_exceptor_catch (exceptor, &scope))
    success = FALSE;

  g_object_unref (exceptor);

  return success;
}

G_GNUC_WEAK gboolean
resin_memory_write (gpointer address,
                  const guint8 * bytes,
                  gsize len)
{
  gboolean success = FALSE;
  ResinExceptor * exceptor;
  ResinExceptorScope scope;

  exceptor = resin_exceptor_obtain ();

  if (resin_exceptor_try (exceptor, &scope))
  {
    memcpy (address, bytes, len);
    success = TRUE;
  }

  if (resin_exceptor_catch (exceptor, &scope))
    success = FALSE;

  g_object_unref (exceptor);

  return success;
}

G_GNUC_WEAK gboolean
resin_memory_can_remap_writable (void)
{
  return FALSE;
}

G_GNUC_WEAK gboolean
resin_memory_can_alias_writable (void)
{
  return FALSE;
}

G_GNUC_WEAK gpointer
resin_memory_try_remap_writable_pages (gpointer first_page,
                                     guint n_pages)
{
  return NULL;
}

G_GNUC_WEAK gpointer
resin_barebone_try_remap_writable_pages (gconstpointer * addrs,
                                       guint n_addrs)
{
  return NULL;
}

G_GNUC_WEAK void
resin_memory_dispose_writable_pages (gpointer first_page,
                                   guint n_pages)
{
}

G_GNUC_WEAK gboolean
resin_try_mprotect (gpointer address,
                  gsize size,
                  ResinPageProtection prot)
{
  G_PANIC_MISSING_IMPLEMENTATION ();
  return FALSE;
}

G_GNUC_WEAK void
resin_clear_cache (gpointer address,
                 gsize size)
{
  G_PANIC_MISSING_IMPLEMENTATION ();
}

G_GNUC_WEAK gpointer
resin_memory_allocate (gpointer address,
                     gsize size,
                     gsize alignment,
                     ResinPageProtection prot)
{
  G_PANIC_MISSING_IMPLEMENTATION ();
  return NULL;
}

G_GNUC_WEAK gpointer
resin_memory_allocate_near (const ResinAddressSpec * spec,
                          gsize size,
                          gsize alignment,
                          ResinPageProtection prot)
{
  gpointer result;

  result = resin_memory_allocate (NULL, size, alignment, prot);
  if (result == NULL)
    return NULL;
  if (spec == NULL || resin_address_spec_is_satisfied_by (spec, result))
    return result;
  resin_memory_free (result, size);

  return NULL;
}

G_GNUC_WEAK gpointer
resin_memory_allocate_bookkeeping (gsize size,
                                 gsize alignment)
{
  return resin_memory_allocate (NULL, size, alignment, RESIN_PAGE_RW);
}

G_GNUC_WEAK gboolean
resin_memory_free (gpointer address,
                 gsize size)
{
  G_PANIC_MISSING_IMPLEMENTATION ();
  return FALSE;
}

G_GNUC_WEAK gboolean
resin_memory_release (gpointer address,
                    gsize size)
{
  return FALSE;
}

G_GNUC_WEAK gboolean
resin_memory_recommit (gpointer address,
                     gsize size,
                     ResinPageProtection prot)
{
  return FALSE;
}

G_GNUC_WEAK gboolean
resin_memory_discard (gpointer address,
                    gsize size)
{
  return FALSE;
}

G_GNUC_WEAK gboolean
resin_memory_decommit (gpointer address,
                     gsize size)
{
  return FALSE;
}
