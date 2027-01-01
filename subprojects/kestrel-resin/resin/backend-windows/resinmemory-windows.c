/*
 * Copyright (C) 2008-2026 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 * Copyright (C) 2008 Christian Berentsen <jc.berentsen@gmail.com>
 * Copyright (C) 2025 Francesco Tamagni <mrmacete@protonmail.ch>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#include "resinmemory.h"

#include "resinmemory-priv.h"
#include "resin/resinwindows.h"

#include <stdlib.h>

typedef struct _ResinSectionView ResinSectionView;

struct _ResinSectionView
{
  gpointer base;
  gsize size;
  HANDLE section;
  guint64 offset;
};

static gpointer resin_virtual_alloc (gpointer address, gsize size,
    DWORD allocation_type, DWORD page_protection);
static gboolean resin_memory_get_protection (gconstpointer address, gsize len,
    ResinPageProtection * prot);
static void resin_section_view_free (ResinSectionView * view);

static GMutex resin_section_views_lock;
static GSList * resin_section_views = NULL;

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
  SYSTEM_INFO si;

  GetSystemInfo (&si);

  return si.dwPageSize;
}

gboolean
resin_memory_is_readable (gconstpointer address,
                        gsize len)
{
  ResinPageProtection prot;

  if (!resin_memory_get_protection (address, len, &prot))
    return FALSE;

  return (prot & RESIN_PAGE_READ) != 0;
}

gboolean
resin_memory_query_region (gconstpointer address,
                         ResinMemoryRange * range,
                         ResinPageProtection * prot)
{
  MEMORY_BASIC_INFORMATION mbi;

  if (VirtualQuery (address, &mbi, sizeof (mbi)) == 0)
    return FALSE;

  range->base_address = RESIN_ADDRESS (mbi.BaseAddress);
  range->size = mbi.RegionSize;
  *prot = resin_page_protection_from_windows (mbi.Protect);

  return TRUE;
}

guint8 *
resin_memory_read (gconstpointer address,
                 gsize len,
                 gsize * n_bytes_read)
{
  guint8 * result;
  gsize offset;
  HANDLE self;
  gsize page_size;

  result = g_malloc (len);
  offset = 0;

  self = GetCurrentProcess ();
  page_size = resin_query_page_size ();

  while (offset != len)
  {
    const guint8 * chunk_address, * page_address;
    gsize page_offset, chunk_size;
    SIZE_T n;
    BOOL success;

    chunk_address = (const guint8 *) address + offset;
    page_address = GSIZE_TO_POINTER (
        GPOINTER_TO_SIZE (chunk_address) & ~(page_size - 1));
    page_offset = chunk_address - page_address;
    chunk_size = MIN (len - offset, page_size - page_offset);

    success = ReadProcessMemory (self, chunk_address, result + offset,
        chunk_size, &n);
    if (!success)
      break;
    offset += n;
  }

  if (offset == 0)
  {
    g_free (result);
    result = NULL;
  }

  if (n_bytes_read != NULL)
    *n_bytes_read = offset;

  return result;
}

gboolean
_resin_memory_read_page_into (gconstpointer address,
                            gsize len,
                            guint8 * buffer)
{
  BOOL success;
  DWORD saved_error;
  SIZE_T n;

  saved_error = GetLastError ();

  success = ReadProcessMemory (GetCurrentProcess (), address, buffer, len, &n);

  SetLastError (saved_error);

  return success && n == len;
}

gboolean
resin_memory_write (gpointer address,
                  const guint8 * bytes,
                  gsize len)
{
  return WriteProcessMemory (GetCurrentProcess (), address, bytes, len, NULL);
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
  DWORD win_prot, old_protect;

  if (_resin_memory_is_protection_hooked ())
    return _resin_memory_protect_via_hooks (address, size, prot);

  win_prot = resin_page_protection_to_windows (prot);

  return VirtualProtect (address, size, win_prot, &old_protect);
}

void
resin_clear_cache (gpointer address,
                 gsize size)
{
  FlushInstructionCache (GetCurrentProcess (), address, size);
}

gpointer
resin_memory_allocate (gpointer address,
                     gsize size,
                     gsize alignment,
                     ResinPageProtection prot)
{
  DWORD allocation_type, win_prot;
  gpointer base, aligned_base;
  gsize padded_size;
  gint retries = 3;

  if (_resin_memory_is_allocation_hooked (prot))
    return _resin_memory_allocate_via_hooks (NULL, size, alignment, prot);

  allocation_type = (prot == RESIN_PAGE_NO_ACCESS)
      ? MEM_RESERVE
      : MEM_RESERVE | MEM_COMMIT;

  win_prot = resin_page_protection_to_windows (prot);

  base = resin_virtual_alloc (address, size, allocation_type, win_prot);
  if (base == NULL)
    return NULL;

  aligned_base = RESIN_ALIGN_POINTER (gpointer, base, alignment);
  if (aligned_base == base)
    return base;

  resin_memory_free (base, size);
  base = NULL;
  aligned_base = NULL;
  address = NULL;

  padded_size = size + (alignment - resin_query_page_size ());

  while (retries-- != 0)
  {
    base = resin_virtual_alloc (address, padded_size, allocation_type, win_prot);
    if (base == NULL)
      return NULL;

    resin_memory_free (base, padded_size);
    aligned_base = RESIN_ALIGN_POINTER (gpointer, base, alignment);
    base = VirtualAlloc (aligned_base, size, allocation_type, win_prot);
    if (base != NULL)
      break;
  }

  return base;
}

gpointer
resin_memory_allocate_near (const ResinAddressSpec * spec,
                          gsize size,
                          gsize alignment,
                          ResinPageProtection prot)
{
  gpointer result;
  SYSTEM_INFO si;
  gsize step_size;
  DWORD win_prot;
  gsize near_address, min_address, max_address, low_address, high_address;

  if (_resin_memory_is_allocation_hooked (prot))
    return _resin_memory_allocate_via_hooks (spec, size, alignment,
        prot);

  result = resin_memory_allocate (NULL, size, alignment, prot);
  if (result == NULL)
    return NULL;
  if (spec == NULL || resin_address_spec_is_satisfied_by (spec, result))
    return result;
  resin_memory_free (result, size);

  GetSystemInfo (&si);
  step_size = MAX (si.dwAllocationGranularity,
      RESIN_ALIGN_SIZE (alignment, si.dwAllocationGranularity));
  win_prot = resin_page_protection_to_windows (prot);

  near_address = GPOINTER_TO_SIZE (spec->near_address);
  min_address = GPOINTER_TO_SIZE (si.lpMinimumApplicationAddress);
  max_address = GPOINTER_TO_SIZE (si.lpMaximumApplicationAddress);
  if (near_address > spec->max_distance)
    min_address = MAX (min_address, near_address - spec->max_distance);
  if (G_MAXSIZE - near_address >= spec->max_distance)
    max_address = MIN (max_address, near_address + spec->max_distance);
  if (min_address > max_address)
    return NULL;

  low_address = CLAMP (near_address, min_address, max_address) &
      ~(step_size - 1);
  high_address = low_address;

  while (TRUE)
  {
    gboolean low_in_range, high_in_range;

    low_in_range = low_address >= min_address;
    high_in_range = max_address - high_address >= step_size;
    if (!low_in_range && !high_in_range)
      return NULL;

    if (low_in_range)
    {
      result = VirtualAlloc (GSIZE_TO_POINTER (low_address), size,
          MEM_COMMIT | MEM_RESERVE, win_prot);
      if (result != NULL)
        return result;
      low_address -= step_size;
    }

    if (high_in_range)
    {
      high_address += step_size;
      result = VirtualAlloc (GSIZE_TO_POINTER (high_address), size,
          MEM_COMMIT | MEM_RESERVE, win_prot);
      if (result != NULL)
        return result;
    }
  }
}

static gpointer
resin_virtual_alloc (gpointer address,
                   gsize size,
                   DWORD allocation_type,
                   DWORD page_protection)
{
  gpointer result = NULL;

  if (address != NULL)
  {
    result = VirtualAlloc (address, size, allocation_type, page_protection);
  }

  if (result == NULL)
  {
    result = VirtualAlloc (NULL, size, allocation_type, page_protection);
  }

  return result;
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
  return VirtualFree (address, 0, MEM_RELEASE);
}

gboolean
resin_memory_release (gpointer address,
                    gsize size)
{
  return VirtualFree (address, size, MEM_DECOMMIT);
}

gboolean
resin_memory_recommit (gpointer address,
                     gsize size,
                     ResinPageProtection prot)
{
  return VirtualAlloc (address, size, MEM_COMMIT,
      resin_page_protection_to_windows (prot)) != NULL;
}

gboolean
resin_memory_discard (gpointer address,
                    gsize size)
{
  static gboolean initialized = FALSE;
  static DWORD (WINAPI * discard_impl) (PVOID address, SIZE_T size);

  if (!initialized)
  {
    discard_impl = RESIN_POINTER_TO_FUNCPTR (DWORD (WINAPI *) (PVOID, SIZE_T),
        GetProcAddress (GetModuleHandleW (L"kernel32.dll"),
          "DiscardVirtualMemory"));
    initialized = TRUE;
  }

  if (discard_impl != NULL)
  {
    if (discard_impl (address, size) == ERROR_SUCCESS)
      return TRUE;
  }

  return VirtualAlloc (address, size, MEM_RESET, PAGE_READWRITE) != NULL;
}

gboolean
resin_memory_decommit (gpointer address,
                     gsize size)
{
  return VirtualFree (address, size, MEM_DECOMMIT);
}

static gboolean
resin_memory_get_protection (gconstpointer address,
                           gsize len,
                           ResinPageProtection * prot)
{
  gboolean success = FALSE;
  MEMORY_BASIC_INFORMATION mbi;

  if (prot == NULL)
  {
    ResinPageProtection ignored_prot;

    return resin_memory_get_protection (address, len, &ignored_prot);
  }

  *prot = RESIN_PAGE_NO_ACCESS;

  if (len > 1)
  {
    gsize page_size, start_page, end_page, cur_page;

    page_size = resin_query_page_size ();

    start_page = GPOINTER_TO_SIZE (address) & ~(page_size - 1);
    end_page = (GPOINTER_TO_SIZE (address) + len - 1) & ~(page_size - 1);

    success = resin_memory_get_protection (GSIZE_TO_POINTER (start_page), 1,
        prot);

    for (cur_page = start_page + page_size;
        cur_page != end_page + page_size;
        cur_page += page_size)
    {
      ResinPageProtection cur_prot;

      if (resin_memory_get_protection (GSIZE_TO_POINTER (cur_page), 1, &cur_prot))
      {
        success = TRUE;
        *prot &= cur_prot;
      }
      else
      {
        *prot = RESIN_PAGE_NO_ACCESS;
        break;
      }
    }

    return success;
  }

  success = VirtualQuery (address, &mbi, sizeof (mbi)) != 0;
  if (success)
    *prot = resin_page_protection_from_windows (mbi.Protect);

  return success;
}

GBytes *
resin_windows_bytes_new_from_section (HANDLE section,
                                    guint64 offset,
                                    gsize size,
                                    GError ** error)
{
  HANDLE own_section;
  gpointer base;
  ResinSectionView * view;

  if (!DuplicateHandle (GetCurrentProcess (), section, GetCurrentProcess (),
      &own_section, 0, FALSE, DUPLICATE_SAME_ACCESS))
  {
    goto failure;
  }

  base = MapViewOfFile (own_section, FILE_MAP_READ, (DWORD) (offset >> 32),
      (DWORD) offset, size);
  if (base == NULL)
  {
    CloseHandle (own_section);
    goto failure;
  }

  view = g_slice_new (ResinSectionView);
  view->base = base;
  view->size = size;
  view->section = own_section;
  view->offset = offset;

  g_mutex_lock (&resin_section_views_lock);
  resin_section_views = g_slist_prepend (resin_section_views, view);
  g_mutex_unlock (&resin_section_views_lock);

  return g_bytes_new_with_free_func (base, size,
      (GDestroyNotify) resin_section_view_free, view);

failure:
  {
    g_set_error (error, RESIN_ERROR, RESIN_ERROR_FAILED,
        "Unable to map section: 0x%08lx", GetLastError ());
    return NULL;
  }
}

static void
resin_section_view_free (ResinSectionView * view)
{
  g_mutex_lock (&resin_section_views_lock);
  resin_section_views = g_slist_remove (resin_section_views, view);
  g_mutex_unlock (&resin_section_views_lock);

  UnmapViewOfFile (view->base);
  CloseHandle (view->section);

  g_slice_free (ResinSectionView, view);
}

gboolean
_resin_windows_find_section_view (gconstpointer data,
                                gpointer * section,
                                guint64 * offset)
{
  gboolean found = FALSE;
  const guint8 * address = data;
  GSList * cur;

  g_mutex_lock (&resin_section_views_lock);

  for (cur = resin_section_views; cur != NULL; cur = cur->next)
  {
    ResinSectionView * view = cur->data;
    const guint8 * base = view->base;

    if (address >= base && address < base + view->size)
    {
      *section = view->section;
      *offset = view->offset + (address - base);
      found = TRUE;
      break;
    }
  }

  g_mutex_unlock (&resin_section_views_lock);

  return found;
}

ResinPageProtection
resin_page_protection_from_windows (DWORD native_prot)
{
  switch (native_prot & 0xff)
  {
    case PAGE_NOACCESS:
      return RESIN_PAGE_NO_ACCESS;
    case PAGE_READONLY:
      return RESIN_PAGE_READ;
    case PAGE_READWRITE:
    case PAGE_WRITECOPY:
      return RESIN_PAGE_RW;
    case PAGE_EXECUTE:
      return RESIN_PAGE_EXECUTE;
    case PAGE_EXECUTE_READ:
      return RESIN_PAGE_RX;
    case PAGE_EXECUTE_READWRITE:
    case PAGE_EXECUTE_WRITECOPY:
      return RESIN_PAGE_RWX;
  }

  g_assert_not_reached ();
}

DWORD
resin_page_protection_to_windows (ResinPageProtection prot)
{
  switch (prot)
  {
    case RESIN_PAGE_NO_ACCESS:
      return PAGE_NOACCESS;
    case RESIN_PAGE_READ:
      return PAGE_READONLY;
    case RESIN_PAGE_READ | RESIN_PAGE_WRITE:
      return PAGE_READWRITE;
    case RESIN_PAGE_READ | RESIN_PAGE_EXECUTE:
      return PAGE_EXECUTE_READ;
    case RESIN_PAGE_EXECUTE | RESIN_PAGE_READ | RESIN_PAGE_WRITE:
      return PAGE_EXECUTE_READWRITE;
  }

#ifndef G_DISABLE_ASSERT
  g_assert_not_reached ();
#else
  abort ();
#endif
}
