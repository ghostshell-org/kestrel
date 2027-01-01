/*
 * Copyright (C) 2008-2026 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 * Copyright (C) 2008 Christian Berentsen <jc.berentsen@gmail.com>
 * Copyright (C) 2025 Francesco Tamagni <mrmacete@protonmail.ch>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#ifndef __RESIN_MEMORY_H__
#define __RESIN_MEMORY_H__

#include <resin/resindefs.h>

#define RESIN_TYPE_MATCH_PATTERN (resin_match_pattern_get_type ())
#define RESIN_TYPE_MEMORY_RANGE (resin_memory_range_get_type ())
#define RESIN_MEMORY_RANGE_INCLUDES(r, a) ((a) >= (r)->base_address && \
    (a) < ((r)->base_address + (r)->size))

#define RESIN_PAGE_RW ((ResinPageProtection) (RESIN_PAGE_READ | RESIN_PAGE_WRITE))
#define RESIN_PAGE_RX ((ResinPageProtection) (RESIN_PAGE_READ | RESIN_PAGE_EXECUTE))
#define RESIN_PAGE_RWX ((ResinPageProtection) (RESIN_PAGE_READ | RESIN_PAGE_WRITE | \
    RESIN_PAGE_EXECUTE))

G_BEGIN_DECLS

typedef guint ResinPtrauthSupport;
typedef guint ResinRwxSupport;
typedef guint ResinMemoryOperation;
typedef guint ResinPageProtection;
typedef struct _ResinMemoryHooks ResinMemoryHooks;
typedef struct _ResinAddressSpec ResinAddressSpec;
typedef struct _ResinRangeDetails ResinRangeDetails;
typedef struct _ResinMemoryRange ResinMemoryRange;
typedef struct _ResinFileMapping ResinFileMapping;
typedef struct _ResinMatchPattern ResinMatchPattern;
typedef struct _ResinPointerMatch ResinPointerMatch;

typedef gboolean (* ResinMemoryIsNearFunc) (gpointer memory, gpointer address);

enum _ResinPtrauthSupport
{
  RESIN_PTRAUTH_INVALID,
  RESIN_PTRAUTH_UNSUPPORTED,
  RESIN_PTRAUTH_SUPPORTED
};

enum _ResinRwxSupport
{
  RESIN_RWX_NONE,
  RESIN_RWX_ALLOCATIONS_ONLY,
  RESIN_RWX_FULL
};

enum _ResinMemoryOperation
{
  RESIN_MEMOP_INVALID,
  RESIN_MEMOP_READ,
  RESIN_MEMOP_WRITE,
  RESIN_MEMOP_EXECUTE
};

enum _ResinPageProtection
{
  RESIN_PAGE_NO_ACCESS = 0,
  RESIN_PAGE_READ      = (1 << 0),
  RESIN_PAGE_WRITE     = (1 << 1),
  RESIN_PAGE_EXECUTE   = (1 << 2),
};

struct _ResinMemoryHooks
{
  gpointer (* allocate) (const ResinAddressSpec * spec, gsize size,
      gsize alignment, ResinPageProtection prot, gpointer user_data);
  gboolean (* protect) (gpointer address, gsize size, ResinPageProtection prot,
      gpointer user_data);
  gboolean (* patch_code) (gpointer address, gconstpointer data, gsize size,
      gpointer user_data);
  gpointer user_data;
};

struct _ResinAddressSpec
{
  gpointer near_address;
  gsize max_distance;
};

struct _ResinRangeDetails
{
  const ResinMemoryRange * range;
  ResinPageProtection protection;
  const ResinFileMapping * file;
};

struct _ResinMemoryRange
{
  ResinAddress base_address;
  gsize size;
};

struct _ResinFileMapping
{
  const gchar * path;
  guint64 offset;
  gsize size;
};

struct _ResinPointerMatch
{
  ResinAddress address;
  gsize value;
};

typedef gboolean (* ResinFoundRangeFunc) (const ResinRangeDetails * details,
    gpointer user_data);
typedef void (* ResinMemoryPatchApplyFunc) (gpointer mem, gpointer user_data);
typedef void (* ResinMemoryPatchPagesApplyFunc) (gpointer mem,
    gpointer target_page, guint n_pages, gpointer user_data);
typedef gboolean (* ResinMemoryScanMatchFunc) (ResinAddress address, gsize size,
    gpointer user_data);

RESIN_API void resin_internal_heap_ref (void);
RESIN_API void resin_internal_heap_unref (void);

RESIN_API void resin_memory_set_hooks (const ResinMemoryHooks * hooks);

RESIN_API gpointer resin_sign_code_pointer (gpointer value);
RESIN_API gpointer resin_strip_code_pointer (gpointer value);
RESIN_API ResinAddress resin_sign_code_address (ResinAddress value);
RESIN_API ResinAddress resin_strip_code_address (ResinAddress value);
RESIN_API ResinPtrauthSupport resin_query_ptrauth_support (void);
RESIN_API guint resin_query_page_size (void);
RESIN_API gboolean resin_query_is_rwx_supported (void);
RESIN_API ResinRwxSupport resin_query_rwx_support (void);
RESIN_API gboolean resin_memory_is_readable (gconstpointer address, gsize len);
RESIN_API gboolean resin_memory_query_protection (gconstpointer address,
    ResinPageProtection * prot);
RESIN_API gboolean resin_memory_query_region (gconstpointer address,
    ResinMemoryRange * range, ResinPageProtection * prot);
RESIN_API guint8 * resin_memory_read (gconstpointer address, gsize len,
    gsize * n_bytes_read);
RESIN_API gsize resin_memory_read_into (gconstpointer address, gsize len,
    guint8 * buffer);
RESIN_API gboolean resin_memory_write (gpointer address, const guint8 * bytes,
    gsize len);
RESIN_API gboolean resin_memory_patch_code (gpointer address, gsize size,
    ResinMemoryPatchApplyFunc apply, gpointer apply_data);
RESIN_API gboolean resin_memory_patch_code_pages (GPtrArray * sorted_addresses,
    gboolean coalesce, ResinMemoryPatchPagesApplyFunc apply,
    gpointer apply_data);
RESIN_API gboolean resin_memory_can_remap_writable (void);
RESIN_API gboolean resin_memory_can_alias_writable (void);
RESIN_API gpointer resin_memory_try_remap_writable_pages (gpointer first_page,
    guint n_pages);
RESIN_API void resin_memory_dispose_writable_pages (gpointer first_page,
    guint n_pages);
RESIN_API gboolean resin_memory_mark_code (gpointer address, gsize size);

RESIN_API void resin_memory_scan (const ResinMemoryRange * range,
    const ResinMatchPattern * pattern, ResinMemoryScanMatchFunc func,
    gpointer user_data);
RESIN_API GArray * resin_memory_find_pointers (const ResinMemoryRange * ranges,
    guint n_ranges, const gsize * values, guint n_values, gsize mask);

RESIN_API GType resin_match_pattern_get_type (void) G_GNUC_CONST;
RESIN_API ResinMatchPattern * resin_match_pattern_new_from_string (
    const gchar * pattern_str);
RESIN_API ResinMatchPattern * resin_match_pattern_ref (ResinMatchPattern * pattern);
RESIN_API void resin_match_pattern_unref (ResinMatchPattern * pattern);
RESIN_API guint resin_match_pattern_get_size (const ResinMatchPattern * pattern);
RESIN_API GPtrArray * resin_match_pattern_get_tokens (
    const ResinMatchPattern * pattern);

RESIN_API void resin_ensure_code_readable (gconstpointer address, gsize size);

RESIN_API void resin_suspend_tag_checks (void);
RESIN_API void resin_resume_tag_checks (void);

RESIN_API void resin_mprotect (gpointer address, gsize size,
    ResinPageProtection prot);
RESIN_API gboolean resin_try_mprotect (gpointer address, gsize size,
    ResinPageProtection prot);

RESIN_API void resin_clear_cache (gpointer address, gsize size);

#define resin_new(struct_type, n_structs) \
    ((struct_type *) resin_malloc (n_structs * sizeof (struct_type)))
#define resin_new0(struct_type, n_structs) \
    ((struct_type *) resin_malloc0 (n_structs * sizeof (struct_type)))

RESIN_API guint resin_peek_private_memory_usage (void);

RESIN_API gpointer resin_malloc (gsize size);
RESIN_API gpointer resin_malloc0 (gsize size);
RESIN_API gsize resin_malloc_usable_size (gconstpointer mem);
RESIN_API gpointer resin_calloc (gsize count, gsize size);
RESIN_API gpointer resin_realloc (gpointer mem, gsize size);
RESIN_API gpointer resin_memalign (gsize alignment, gsize size);
RESIN_API gpointer resin_memdup (gconstpointer mem, gsize byte_size);
RESIN_API void resin_free (gpointer mem);

RESIN_API gpointer resin_memory_allocate (gpointer address, gsize size,
    gsize alignment, ResinPageProtection prot);
RESIN_API gpointer resin_memory_allocate_near (const ResinAddressSpec * spec,
    gsize size, gsize alignment, ResinPageProtection prot);
RESIN_API gpointer resin_memory_allocate_bookkeeping (gsize size, gsize alignment);
RESIN_API gboolean resin_memory_free (gpointer address, gsize size);
RESIN_API gboolean resin_memory_release (gpointer address, gsize size);
RESIN_API gboolean resin_memory_recommit (gpointer address, gsize size,
    ResinPageProtection prot);
RESIN_API gboolean resin_memory_discard (gpointer address, gsize size);
RESIN_API gboolean resin_memory_decommit (gpointer address, gsize size);

RESIN_API gboolean resin_address_spec_is_satisfied_by (const ResinAddressSpec * spec,
    gconstpointer address);

RESIN_API GType resin_memory_range_get_type (void) G_GNUC_CONST;
RESIN_API ResinMemoryRange * resin_memory_range_copy (const ResinMemoryRange * range);
RESIN_API void resin_memory_range_free (ResinMemoryRange * range);

G_END_DECLS

#endif
