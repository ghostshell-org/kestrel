/*
 * Copyright (C) 2015-2024 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#include "resinkernel.h"

/**
 * resin_kernel_scan:
 * @range: the #ResinMemoryRange to scan
 * @pattern: the #ResinMatchPattern to look for occurrences of
 * @func: (scope call): function to process each match
 * @user_data: data to pass to @func
 *
 * Scans the specified kernel memory @range for occurrences of @pattern,
 * calling @func with each match.
 */

/**
 * resin_kernel_enumerate_ranges:
 * @prot: bitfield specifying the minimum protection
 * @func: (scope call): function called with #ResinRangeDetails
 * @user_data: data to pass to @func
 *
 * Enumerates kernel memory ranges satisfying @prot, calling @func with
 * #ResinRangeDetails about each such range found.
 */

/**
 * resin_kernel_enumerate_module_ranges:
 * @module_name: (nullable): name of module, or %NULL for the kernel itself
 * @prot: bitfield specifying the minimum protection
 * @func: (scope call): function called with #ResinKernelModuleRangeDetails
 * @user_data: data to pass to @func
 *
 * Enumerates kernel memory ranges of the specified module that satisfy @prot,
 * calling @func with #ResinKernelModuleRangeDetails about each such range found.
 */

/**
 * resin_kernel_enumerate_modules:
 * @func: (scope call): function called with #ResinModuleDetails
 * @user_data: data to pass to @func
 *
 * Enumerates kernel modules loaded right now, calling @func with
 * #ResinModuleDetails about each module found.
 */

#ifndef HAVE_DARWIN

gboolean
resin_kernel_api_is_available (void)
{
  return FALSE;
}

guint
resin_kernel_query_page_size (void)
{
  return 0;
}

ResinAddress
resin_kernel_alloc_n_pages (guint n_pages)
{
  return 0;
}

void
resin_kernel_free_pages (ResinAddress mem)
{
}

gboolean
resin_kernel_try_mprotect (ResinAddress address,
                         gsize size,
                         ResinPageProtection prot)
{
  return FALSE;
}

guint8 *
resin_kernel_read (ResinAddress address,
                 gsize len,
                 gsize * n_bytes_read)
{
  return NULL;
}

gboolean
resin_kernel_write (ResinAddress address,
                  const guint8 * bytes,
                  gsize len)
{
  return FALSE;
}

void
resin_kernel_scan (const ResinMemoryRange * range,
                 const ResinMatchPattern * pattern,
                 ResinMemoryScanMatchFunc func,
                 gpointer user_data)
{
}

void
resin_kernel_enumerate_ranges (ResinPageProtection prot,
                             ResinFoundRangeFunc func,
                             gpointer user_data)
{
}

void
resin_kernel_enumerate_module_ranges (const gchar * module_name,
                                    ResinPageProtection prot,
                                    ResinFoundKernelModuleRangeFunc func,
                                    gpointer user_data)
{
}

void
resin_kernel_enumerate_modules (ResinFoundKernelModuleFunc func,
                              gpointer user_data)
{
}

ResinAddress
resin_kernel_find_base_address (void)
{
  return 0;
}

void
resin_kernel_set_base_address (ResinAddress base)
{
}

#endif

