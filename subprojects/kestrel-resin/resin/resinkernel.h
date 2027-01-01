/*
 * Copyright (C) 2015-2024 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#ifndef __RESIN_KERNEL_H__
#define __RESIN_KERNEL_H__

#include <resin/resinprocess.h>

G_BEGIN_DECLS

typedef struct _ResinKernelModuleRangeDetails ResinKernelModuleRangeDetails;
typedef struct _ResinKernelModuleDetails ResinKernelModuleDetails;

struct _ResinKernelModuleRangeDetails
{
  gchar name[48];
  ResinAddress address;
  guint64 size;
  ResinPageProtection protection;
};

struct _ResinKernelModuleDetails
{
  const gchar * name;
  const ResinMemoryRange * range;
  const gchar * path;
};

typedef gboolean (* ResinFoundKernelModuleRangeFunc) (
    const ResinKernelModuleRangeDetails * details, gpointer user_data);
typedef gboolean (* ResinFoundKernelModuleFunc) (
    const ResinKernelModuleDetails * details, gpointer user_data);

RESIN_API gboolean resin_kernel_api_is_available (void);
RESIN_API guint resin_kernel_query_page_size (void);
RESIN_API ResinAddress resin_kernel_alloc_n_pages (guint n_pages);
RESIN_API void resin_kernel_free_pages (ResinAddress mem);
RESIN_API gboolean resin_kernel_try_mprotect (ResinAddress address, gsize size,
    ResinPageProtection prot);
RESIN_API guint8 * resin_kernel_read (ResinAddress address, gsize len,
    gsize * n_bytes_read);
RESIN_API gboolean resin_kernel_write (ResinAddress address, const guint8 * bytes,
    gsize len);
RESIN_API void resin_kernel_scan (const ResinMemoryRange * range,
    const ResinMatchPattern * pattern, ResinMemoryScanMatchFunc func,
    gpointer user_data);
RESIN_API void resin_kernel_enumerate_ranges (ResinPageProtection prot,
    ResinFoundRangeFunc func, gpointer user_data);
RESIN_API void resin_kernel_enumerate_module_ranges (const gchar * module_name,
    ResinPageProtection prot, ResinFoundKernelModuleRangeFunc func,
    gpointer user_data);
RESIN_API void resin_kernel_enumerate_modules (ResinFoundKernelModuleFunc func,
    gpointer user_data);
RESIN_API ResinAddress resin_kernel_find_base_address (void);
RESIN_API void resin_kernel_set_base_address (ResinAddress base);

G_END_DECLS

#endif
