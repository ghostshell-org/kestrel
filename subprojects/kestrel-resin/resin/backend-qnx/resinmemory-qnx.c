/*
 * Copyright (C) 2015-2026 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 * Copyright (C) 2025 Francesco Tamagni <mrmacete@protonmail.ch>
 * Copyright (C) 2026 Kaz Wolfe <root@kazwolfe.io>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#include "resinmemory.h"

#include "resinmemory-priv.h"
#include "resinqnx-priv.h"

#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/neutrino.h>
#include <sys/procfs.h>

static gboolean resin_memory_get_protection (gconstpointer address, gsize n,
    gsize * size, ResinPageProtection * prot);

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
  gboolean found = FALSE;
  gint fd, res G_GNUC_UNUSED;
  procfs_mapinfo * mapinfos;
  gint num_mapinfos, i;

  fd = open ("/proc/self/as", O_RDONLY);
  g_assert (fd != -1);

  res = devctl (fd, DCMD_PROC_PAGEDATA, 0, 0, &num_mapinfos);
  g_assert (res == 0);

  mapinfos = g_malloc (num_mapinfos * sizeof (procfs_mapinfo));

  res = devctl (fd, DCMD_PROC_PAGEDATA, mapinfos,
      sizeof (procfs_mapinfo) * num_mapinfos, &num_mapinfos);
  g_assert (res == 0);

  for (i = 0; i != num_mapinfos; i++)
  {
    gpointer start, end;

    start = GSIZE_TO_POINTER (mapinfos[i].vaddr & 0xffffffff);
    end = start + mapinfos[i].size;

    if (start > address)
      break;

    if (address < end)
    {
      range->base_address = RESIN_ADDRESS (start);
      range->size = mapinfos[i].size;
      *prot = _resin_page_protection_from_posix (mapinfos[i].flags);
      found = TRUE;
      break;
    }
  }

  g_free (mapinfos);
  close (fd);

  return found;
}

guint8 *
resin_memory_read (gconstpointer address,
                 gsize len,
                 gsize * n_bytes_read)
{
  int fd = -1;
  guint8 * buffer = NULL;
  gint num_read = 0;
  gint res G_GNUC_UNUSED;

  fd = open ("/proc/self/as", O_RDONLY);
  g_assert (fd != -1);
  res = lseek (fd, GPOINTER_TO_SIZE (address), SEEK_SET);
  g_assert (GINT_TO_POINTER (res) == address);

  buffer = g_malloc (len);
  num_read = read (fd, buffer, len);
  if (num_read == -1)
  {
    g_free (buffer);
    buffer = NULL;
  }
  if (n_bytes_read != NULL)
    *n_bytes_read = num_read;

  close (fd);

  return buffer;
}

gboolean
_resin_memory_read_page_into (gconstpointer address,
                            gsize len,
                            guint8 * buffer)
{
  gboolean success = FALSE;
  gint saved_errno = errno;
  int fd;

  fd = open ("/proc/self/as", O_RDONLY);
  if (fd == -1)
    goto beach;

  if (lseek (fd, GPOINTER_TO_SIZE (address), SEEK_SET) != -1)
    success = read (fd, buffer, len) == (gssize) len;

  close (fd);

beach:
  errno = saved_errno;

  return success;
}

gboolean
resin_memory_write (gpointer address,
                  const guint8 * bytes,
                  gsize len)
{
  gboolean success = FALSE;
  int fd = -1;
  gint res G_GNUC_UNUSED;
  gint num_written = 0;

  if (!resin_memory_is_writable (address, len))
    return success;

  fd = open ("/proc/self/as", O_RDWR);
  g_assert (fd != -1);
  res = lseek (fd, GPOINTER_TO_SIZE (address), SEEK_SET);
  g_assert (GINT_TO_POINTER (res) == address);

  num_written = write (fd, bytes, len);
  if (num_written == len)
    success = TRUE;

  close (fd);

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

  result = mprotect (aligned_address, aligned_size, posix_prot);
  if (result == -1 && errno == EACCES &&
      (prot & RESIN_PAGE_WRITE) == RESIN_PAGE_WRITE)
  {
    int fd = -1;
    char * buffer;
    gsize total_read_count = 0;
    sigset_t all_signals, saved_signals;
    gpointer address_mmapped G_GNUC_UNUSED;

    fd = open ("/proc/self/as", O_RDONLY);
    g_assert (fd != -1);

    buffer = g_alloca (aligned_size);
    g_assert (buffer != NULL);

    lseek (fd, GPOINTER_TO_SIZE (aligned_address), SEEK_SET);

    while (total_read_count < aligned_size)
    {
      gssize read_count = read (fd, &buffer[total_read_count],
          aligned_size - total_read_count);
      if (read_count <= 0)
        break;
      total_read_count += read_count;
    }

    if (total_read_count == aligned_size)
    {
      sigfillset (&all_signals);
      pthread_sigmask (SIG_SETMASK, &all_signals, &saved_signals);
      ThreadCtl (_NTO_TCTL_THREADS_HOLD, 0);

      address_mmapped = mmap (aligned_address, aligned_size,
          PROT_READ | PROT_WRITE | PROT_EXEC, MAP_PRIVATE | MAP_FIXED, NOFD,
          0);
      g_assert (address_mmapped == aligned_address);

      memcpy (aligned_address, buffer, aligned_size);
      resin_clear_cache (aligned_address, aligned_size);

      result = mprotect (aligned_address, aligned_size, posix_prot);

      ThreadCtl (_NTO_TCTL_THREADS_CONT, 0);
      pthread_sigmask (SIG_SETMASK, &saved_signals, NULL);
    }

    close (fd);
  }

  return result == 0;
}

void
resin_clear_cache (gpointer address,
                 gsize size)
{
  msync (address, size, MS_INVALIDATE_ICACHE);
}

static gboolean
resin_memory_get_protection (gconstpointer address,
                           gsize n,
                           gsize * size,
                           ResinPageProtection * prot)
{
  gboolean success;
  ResinMemoryRange range;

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

  success = resin_memory_query_region (address, &range, prot);
  *size = success ? 1 : 0;
  if (!success)
    *prot = RESIN_PAGE_NO_ACCESS;

  return success;
}

ResinPageProtection
_resin_page_protection_from_posix (const gint flags)
{
  ResinPageProtection prot = RESIN_PAGE_NO_ACCESS;

  if (flags & PROT_READ)
    prot |= RESIN_PAGE_READ;
  if (flags & PROT_WRITE)
    prot |= RESIN_PAGE_WRITE;
  if (flags & PROT_EXEC)
    prot |= RESIN_PAGE_EXECUTE;

  return prot;
}
