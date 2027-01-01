/*
 * Copyright (C) 2010-2026 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#ifndef __RESIN_MEMORY_PRIV_H__
#define __RESIN_MEMORY_PRIV_H__

#include "resinmemory.h"

typedef struct _ResinMatchToken ResinMatchToken;
typedef enum _ResinMatchType ResinMatchType;

enum _ResinMatchType
{
  RESIN_MATCH_EXACT,
  RESIN_MATCH_WILDCARD,
  RESIN_MATCH_MASK
};

struct _ResinMatchToken
{
  ResinMatchType type;
  GArray * bytes;
  GArray * masks;
  guint offset;
};

G_BEGIN_DECLS

G_GNUC_INTERNAL void _resin_memory_backend_init (void);
G_GNUC_INTERNAL void _resin_memory_backend_deinit (void);
G_GNUC_INTERNAL guint _resin_memory_backend_query_page_size (void);
G_GNUC_INTERNAL gboolean _resin_memory_is_allocation_hooked (
    ResinPageProtection prot);
G_GNUC_INTERNAL gpointer _resin_memory_allocate_via_hooks (
    const ResinAddressSpec * spec, gsize size, gsize alignment,
    ResinPageProtection prot);
G_GNUC_INTERNAL gboolean _resin_memory_is_protection_hooked (void);
G_GNUC_INTERNAL gboolean _resin_memory_protect_via_hooks (gpointer address,
    gsize size, ResinPageProtection prot);
G_GNUC_INTERNAL gint _resin_page_protection_to_posix (ResinPageProtection prot);
G_GNUC_INTERNAL gboolean _resin_memory_read_page_into (gconstpointer address,
    gsize len, guint8 * buffer);
#ifdef HAVE_LINUX
# include <sys/types.h>

G_GNUC_INTERNAL void _resin_memory_query_protections (GPtrArray * sorted_pages,
    ResinPageProtection * protections);
G_GNUC_INTERNAL gboolean _resin_try_read_process_memory (pid_t pid,
    ResinAddress address, gpointer buffer, gsize size);
G_GNUC_INTERNAL gboolean _resin_try_write_process_memory (pid_t pid,
    ResinAddress address, gconstpointer data, gsize size);
#endif
#ifdef HAVE_WINDOWS
G_GNUC_INTERNAL gboolean _resin_windows_find_section_view (gconstpointer data,
    gpointer * section, guint64 * offset);
#endif

G_GNUC_INTERNAL gpointer resin_internal_malloc (size_t size);
G_GNUC_INTERNAL gpointer resin_internal_calloc (size_t count, size_t size);
G_GNUC_INTERNAL gpointer resin_internal_realloc (gpointer mem, size_t size);
G_GNUC_INTERNAL void resin_internal_free (gpointer mem);

G_END_DECLS

#endif
