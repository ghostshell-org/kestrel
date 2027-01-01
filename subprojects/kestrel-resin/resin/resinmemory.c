/*
 * Copyright (C) 2010-2026 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 * Copyright (C) 2021 Abdelrahman Eid <hot3eed@gmail.com>
 * Copyright (C) 2025 Francesco Tamagni <mrmacete@protonmail.ch>
 * Copyright (C) 2026 Håvard Sørbø <havard@hsorbo.no>
 * Copyright (C) 2026 Ricardo Marques <marquessricardo@gmail.com>
 * Copyright (C) 2026 IPMegladon <ipmegladon@gmail.com>
 * Copyright (C) 2026 Paul de Terrasson de Montleau <devnoname120@gmail.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#include "resinmemory.h"

#include "resincloak-priv.h"
#include "resincodesegment.h"
#include "resinexceptor.h"
#include "resinlibc.h"
#include "resinmemory-priv.h"
#include "resinprocess-priv.h"
#ifdef HAVE_DARWIN
# include "backend-darwin/resindarwin-priv.h"
# include "resin/resindarwin.h"
#endif
#ifdef HAVE_ANDROID
# include "resin/resinandroid.h"
#endif
#ifdef HAVE_PROSPERO
# include "resinmemory-prospero.h"
#endif

#ifdef HAVE_PTRAUTH
# include <ptrauth.h>
#endif
#include <stdlib.h>
#include <string.h>

#ifndef RESIN_USE_SYSTEM_ALLOC
# ifdef HAVE_DARWIN
#  define DARWIN                   1
# endif
# define MSPACES                   1
# define ONLY_MSPACES              1
# define USE_LOCKS                 1
# define FOOTERS                   0
# define INSECURE                  1
# define NO_MALLINFO               0
# define REALLOC_ZERO_BYTES_FREES  1
# ifdef HAVE_LIBC_MALLINFO
#  include <malloc.h>
#  define STRUCT_MALLINFO_DECLARED 1
# endif
# ifdef _MSC_VER
#  pragma warning (push)
#  pragma warning (disable: 4267 4702)
# endif
# ifdef _GNU_SOURCE
#  undef _GNU_SOURCE
# endif
# include "dlmalloc.c"
# ifdef _MSC_VER
#  pragma warning (pop)
# endif
#endif

#if defined (HAVE_I386) && GLIB_SIZEOF_VOID_P == 8 && defined (__SSE2__)
# include <emmintrin.h>
# define RESIN_HAVE_POINTER_SCAN_SIMD
#elif defined (HAVE_ARM64) && defined (__ARM_NEON)
# include <arm_neon.h>
# define RESIN_HAVE_POINTER_SCAN_SIMD
#endif

#ifdef RESIN_HAVE_POINTER_SCAN_SIMD
# if defined (HAVE_I386)
typedef __m128i ResinScanVec;
#  define RESIN_SCAN_VEC_SET1(value) _mm_set1_epi64x (value)
#  define RESIN_SCAN_VEC_LOAD(p) _mm_loadu_si128 ((const __m128i *) (p))
#  define RESIN_SCAN_VEC_AND(a, b) _mm_and_si128 (a, b)
#  define RESIN_SCAN_VEC_OR(a, b) _mm_or_si128 (a, b)
# elif defined (HAVE_ARM64)
typedef uint64x2_t ResinScanVec;
#  define RESIN_SCAN_VEC_SET1(value) vdupq_n_u64 (value)
#  define RESIN_SCAN_VEC_LOAD(p) vld1q_u64 ((const guint64 *) (p))
#  define RESIN_SCAN_VEC_AND(a, b) vandq_u64 (a, b)
#  define RESIN_SCAN_VEC_OR(a, b) vorrq_u64 (a, b)
# endif
#endif

#define RESIN_POINTER_SCAN_TILE_WORDS \
    ((4 * 1024 * 1024) / sizeof (gpointer))
#define RESIN_POINTER_SCAN_INLINE_LIMIT RESIN_POINTER_SCAN_TILE_WORDS
#define RESIN_POINTER_SCAN_MAX_WORKERS 4

typedef struct _ResinPatchCodeContext ResinPatchCodeContext;
typedef struct _ResinPageLump ResinPageLump;
typedef struct _ResinSuspendOperation ResinSuspendOperation;
typedef struct _ResinPointerScan ResinPointerScan;
typedef struct _ResinPointerScanTile ResinPointerScanTile;
typedef struct _ResinPointerScanTask ResinPointerScanTask;

struct _ResinMatchPattern
{
  gint ref_count;
  GPtrArray * tokens;
  guint size;
  GRegex * regex;
};

struct _ResinPatchCodeContext
{
  gsize page_offset;
  ResinMemoryPatchApplyFunc func;
  gpointer user_data;
};

struct _ResinPageLump
{
  gpointer start;
  gpointer end;
  gpointer writable_start;
  guint n_pages;
};

struct _ResinSuspendOperation
{
  ResinThreadId current_thread_id;
  ResinMetalArray suspended_threads;
};

struct _ResinPointerScan
{
  const gsize * values;
  guint n_values;
  gsize mask;
  GArray * tiles;
  ResinExceptor * exceptor;

  GArray * worker_ranges;
  GMutex mutex;
  GCond cond;
  guint n_workers_registering;
};

struct _ResinPointerScanTile
{
  const gsize * words;
  gsize n_words;
};

struct _ResinPointerScanTask
{
  ResinPointerScan * scan;
  const ResinPointerScanTile * tile;
  GArray * matches;
};

static void resin_apply_patch_code (gpointer mem, gpointer target_page,
    guint n_pages, gpointer user_data);
static gboolean resin_memory_patch_code_pages_via_remap (
    GPtrArray * sorted_addresses, gboolean coalesce, gsize page_size,
    ResinMemoryPatchPagesApplyFunc apply, gpointer apply_data);
static gboolean resin_memory_patch_code_pages_via_mprotect (
    GPtrArray * sorted_addresses, gboolean coalesce, gsize page_size,
    gboolean rwx_supported, ResinMemoryPatchPagesApplyFunc apply,
    gpointer apply_data);
static gboolean resin_memory_patch_code_pages_via_code_segment (
    GPtrArray * sorted_addresses, gboolean coalesce, gsize page_size,
    ResinMemoryPatchPagesApplyFunc apply, gpointer apply_data);
static gboolean resin_memory_patch_code_pages_via_hooks (
    GPtrArray * sorted_addresses, gboolean coalesce,
    ResinMemoryPatchPagesApplyFunc apply, gpointer apply_data);
#if defined (HAVE_MACOS) && defined (HAVE_ARM64)
static guint resin_swap_in_code_pages (guint8 * scratch,
    GPtrArray * sorted_addresses, gsize page_size);
static gboolean resin_try_swap_in_code_run (gpointer source_pages,
    gpointer target_pages, gsize size);
#endif
static gboolean resin_maybe_suspend_thread (const ResinThreadDetails * details,
    gpointer user_data);

static void resin_memory_scan_raw (const ResinMemoryRange * range,
    const ResinMatchPattern * pattern, ResinMemoryScanMatchFunc func,
    gpointer user_data);
static void resin_memory_scan_regex (const ResinMemoryRange * range,
    const GRegex * regex, ResinMemoryScanMatchFunc func, gpointer user_data);
static ResinMatchPattern * resin_match_pattern_new_from_hexstring (
    const gchar * match_combined_str);
static ResinMatchPattern * resin_match_pattern_new_from_regex (
    const gchar * regex_str);
static ResinMatchPattern * resin_match_pattern_new (void);
static void resin_match_pattern_update_computed_size (ResinMatchPattern * self);
static ResinMatchToken * resin_match_pattern_get_longest_token (
    const ResinMatchPattern * self, ResinMatchType type);
static gboolean resin_match_pattern_try_match_on (const ResinMatchPattern * self,
    guint8 * bytes);
static gint resin_memcmp_mask (const guint8 * haystack, const guint8 * needle,
    const guint8 * mask, guint len);
static ResinMatchToken * resin_match_pattern_push_token (ResinMatchPattern * self,
    ResinMatchType type);
static gboolean resin_match_pattern_seal (ResinMatchPattern * self);

static ResinMatchToken * resin_match_token_new (ResinMatchType type);
static void resin_match_token_free (ResinMatchToken * token);
static void resin_match_token_append (ResinMatchToken * self, guint8 byte);
static void resin_match_token_append_with_mask (ResinMatchToken * self,
    guint8 byte, guint8 mask);

static GArray * resin_pointer_scan_tiles_from_ranges (
    const ResinMemoryRange * ranges, guint n_ranges);
static gsize resin_pointer_scan_count_words (GArray * tiles);
static void resin_pointer_scan_run_parallel (ResinPointerScan * self,
    GArray * matches);
static void resin_pointer_scan_process_task (gpointer data, gpointer user_data);
static void resin_pointer_scan_register_worker (ResinPointerScan * self);
static void resin_pointer_scan_process_tile (ResinPointerScan * self,
    const ResinPointerScanTile * tile, GArray * matches);
static void resin_pointer_scan_run_inline (ResinPointerScan * self,
    GArray * matches);
static void resin_pointer_scan_process_words (ResinPointerScan * self,
    const gsize * words, gsize n_words, GArray * matches);
#ifdef RESIN_HAVE_POINTER_SCAN_SIMD
static gsize resin_pointer_scan_process_vectors (ResinPointerScan * self,
    const gsize * words, gsize n_words, GArray * matches);
static void resin_pointer_scan_process_single (ResinPointerScan * self,
    const gsize * words, gsize n_vectors, GArray * matches);
static void resin_pointer_scan_process_few (ResinPointerScan * self,
    const gsize * words, gsize n_vectors, GArray * matches);
static void resin_pointer_scan_process_many (ResinPointerScan * self,
    const gsize * words, gsize n_vectors, GArray * matches);
static ResinScanVec resin_pointer_scan_cmpeq (ResinScanVec value, ResinScanVec masked);
static void resin_pointer_scan_emit (GArray * matches, const gsize * pair,
    ResinScanVec cmp);
#endif
static void resin_pointer_scan_check_word (ResinPointerScan * self,
    const gsize * word, GArray * matches);
static void resin_pointer_scan_record_match (GArray * matches,
    const gsize * word);
static gint resin_pointer_match_compare (gconstpointer a, gconstpointer b);

static guint resin_heap_ref_count = 0;
#ifndef RESIN_USE_SYSTEM_ALLOC
static mspace resin_mspace_main = NULL;
static mspace resin_mspace_internal = NULL;
#endif
static guint resin_cached_page_size;
static ResinMemoryHooks resin_memory_hooks;

#ifdef HAVE_ANDROID
G_LOCK_DEFINE_STATIC (resin_softened_code_pages);
static GHashTable * resin_softened_code_pages;
#endif

G_DEFINE_BOXED_TYPE (ResinMatchPattern, resin_match_pattern, resin_match_pattern_ref,
                     resin_match_pattern_unref)
G_DEFINE_BOXED_TYPE (ResinMemoryRange, resin_memory_range, resin_memory_range_copy,
                     resin_memory_range_free)

void
resin_internal_heap_ref (void)
{
  if (resin_heap_ref_count++ > 0)
    return;

  _resin_memory_backend_init ();

  resin_cached_page_size = _resin_memory_backend_query_page_size ();

  _resin_cloak_init ();

#ifndef RESIN_USE_SYSTEM_ALLOC
  resin_mspace_main = create_mspace (0, TRUE);
  resin_mspace_internal = create_mspace (0, TRUE);
#endif
}

void
resin_internal_heap_unref (void)
{
  g_assert (resin_heap_ref_count != 0);
  if (--resin_heap_ref_count > 0)
    return;

#ifndef RESIN_USE_SYSTEM_ALLOC
  destroy_mspace (resin_mspace_internal);
  resin_mspace_internal = NULL;

  destroy_mspace (resin_mspace_main);
  resin_mspace_main = NULL;

  (void) DESTROY_LOCK (&malloc_global_mutex);
#endif

  _resin_cloak_deinit ();

  _resin_memory_backend_deinit ();

  resin_memory_set_hooks (NULL);
}

void
resin_memory_set_hooks (const ResinMemoryHooks * hooks)
{
  static const ResinMemoryHooks no_hooks = { NULL, };

  resin_memory_hooks = (hooks != NULL) ? *hooks : no_hooks;
}

gboolean
_resin_memory_is_allocation_hooked (ResinPageProtection prot)
{
  return resin_memory_hooks.allocate != NULL && (prot & RESIN_PAGE_EXECUTE) != 0;
}

gpointer
_resin_memory_allocate_via_hooks (const ResinAddressSpec * spec,
                                gsize size,
                                gsize alignment,
                                ResinPageProtection prot)
{
  return resin_memory_hooks.allocate (spec, size, alignment, prot,
      resin_memory_hooks.user_data);
}

gboolean
_resin_memory_is_protection_hooked (void)
{
  return resin_memory_hooks.protect != NULL;
}

gboolean
_resin_memory_protect_via_hooks (gpointer address,
                               gsize size,
                               ResinPageProtection prot)
{
  return resin_memory_hooks.protect (address, size, prot,
      resin_memory_hooks.user_data);
}

gpointer
resin_sign_code_pointer (gpointer value)
{
#ifdef HAVE_PTRAUTH
  return ptrauth_sign_unauthenticated (value, ptrauth_key_asia, 0);
#else
  return value;
#endif
}

gpointer
resin_strip_code_pointer (gpointer value)
{
#ifdef HAVE_PTRAUTH
  return ptrauth_strip (value, ptrauth_key_asia);
#else
  return value;
#endif
}

ResinAddress
resin_sign_code_address (ResinAddress value)
{
#ifdef HAVE_PTRAUTH
  return GPOINTER_TO_SIZE (ptrauth_sign_unauthenticated (
      GSIZE_TO_POINTER (value), ptrauth_key_asia, 0));
#else
  return value;
#endif
}

ResinAddress
resin_strip_code_address (ResinAddress value)
{
#ifdef HAVE_PTRAUTH
  return GPOINTER_TO_SIZE (ptrauth_strip (
      GSIZE_TO_POINTER (value), ptrauth_key_asia));
#else
  return value;
#endif
}

ResinPtrauthSupport
resin_query_ptrauth_support (void)
{
#ifdef HAVE_PTRAUTH
  return RESIN_PTRAUTH_SUPPORTED;
#else
  return RESIN_PTRAUTH_UNSUPPORTED;
#endif
}

guint
resin_query_page_size (void)
{
  return resin_cached_page_size;
}

gboolean
resin_query_is_rwx_supported (void)
{
  return resin_query_rwx_support () == RESIN_RWX_FULL;
}

#ifdef G_OS_NONE
G_GNUC_WEAK
#endif
ResinRwxSupport
resin_query_rwx_support (void)
{
#if defined (HAVE_DARWIN) && !defined (HAVE_I386)
  return RESIN_RWX_NONE;
#else
  return RESIN_RWX_FULL;
#endif
}

/**
 * resin_memory_query_protection:
 * @address: address to query
 * @prot: (out): return location for the page protection
 *
 * Queries the page protection in effect at @address. Use
 * [func@Resin.memory_query_region] to also learn how far it extends.
 *
 * Returns: whether the query was successful
 */
gboolean
resin_memory_query_protection (gconstpointer address,
                             ResinPageProtection * prot)
{
  ResinMemoryRange range;

  return resin_memory_query_region (address, &range, prot);
}

/**
 * resin_memory_read_into:
 * @address: address to read from
 * @len: number of bytes to read
 * @buffer: (out caller-allocates) (array length=len): where to copy the bytes
 *
 * Like [func@Resin.memory_read], but copies into @buffer instead of allocating.
 * Copying stops at the first page that cannot be read. On Windows, Apple OSes,
 * GNU/Linux and Android it also leaves the thread's last error as it found it,
 * so it may be called from code that runs on behalf of an instrumented thread,
 * such as a [callback@Resin.StalkerCallout].
 *
 * Returns: the number of bytes copied
 */
gsize
resin_memory_read_into (gconstpointer address,
                      gsize len,
                      guint8 * buffer)
{
  gsize n;
  gsize page_size;

  n = 0;
  page_size = resin_query_page_size ();

  while (n != len)
  {
    const guint8 * chunk_address = (const guint8 *) address + n;
    gsize page_offset = GPOINTER_TO_SIZE (chunk_address) & (page_size - 1);
    gsize chunk_size = MIN (len - n, page_size - page_offset);

    if (!_resin_memory_read_page_into (chunk_address, chunk_size, buffer + n))
      break;

    n += chunk_size;
  }

  return n;
}

/**
 * resin_memory_patch_code:
 * @address: address to modify from
 * @size: number of bytes to modify
 * @apply: (scope call): function to apply the modifications
 *
 * Safely modifies @size bytes at @address. The supplied function @apply gets
 * called with a writable pointer where you must write the desired
 * modifications before returning. Do not make any assumptions about this being
 * the same location as @address, as some systems require modifications to be
 * written to a temporary location before being mapped into memory on top of the
 * original memory page (e.g. on iOS, where directly modifying in-memory code
 * may result in the process losing its CS_VALID status).
 *
 * Returns: whether the modifications were successfully applied
 */
gboolean
resin_memory_patch_code (gpointer address,
                       gsize size,
                       ResinMemoryPatchApplyFunc apply,
                       gpointer apply_data)
{
  gboolean result;
  gsize page_size;
  guint8 * start_page, * end_page;
  gsize page_offset;
  GPtrArray * page_addresses;
  ResinPatchCodeContext context;

  address = resin_strip_code_pointer (address);

  page_size = resin_query_page_size ();
  start_page = GSIZE_TO_POINTER (GPOINTER_TO_SIZE (address) & ~(page_size - 1));
  end_page = GSIZE_TO_POINTER (
      (GPOINTER_TO_SIZE (address) + size - 1) & ~(page_size - 1));
  page_offset = ((guint8 *) address) - start_page;

  page_addresses =
      g_ptr_array_sized_new (((end_page - start_page) / page_size) + 1);

  g_ptr_array_add (page_addresses, start_page);

  if (end_page != start_page)
  {
    guint8 * cur;

    for (cur = start_page + page_size;
        cur != end_page + page_size;
        cur += page_size)
    {
      g_ptr_array_add (page_addresses, cur);
    }
  }

  context.page_offset = page_offset;
  context.func = apply;
  context.user_data = apply_data;

  result = resin_memory_patch_code_pages (page_addresses, TRUE,
      resin_apply_patch_code, &context);

  g_ptr_array_unref (page_addresses);

  return result;
}

static void
resin_apply_patch_code (gpointer mem,
                      gpointer target_page,
                      guint n_pages,
                      gpointer user_data)
{
  ResinPatchCodeContext * context = user_data;

  context->func ((guint8 *) mem + context->page_offset, context->user_data);
}

/**
 * resin_memory_patch_code_pages: (skip)
 *
 * Safely modifies code pages at the given addresses.
 */
gboolean
resin_memory_patch_code_pages (GPtrArray * sorted_addresses,
                             gboolean coalesce,
                             ResinMemoryPatchPagesApplyFunc apply,
                             gpointer apply_data)
{
  gsize page_size;
  gboolean rwx_supported;

  if (sorted_addresses->len == 0)
    return TRUE;

  if (resin_memory_hooks.patch_code != NULL)
  {
    return resin_memory_patch_code_pages_via_hooks (sorted_addresses, coalesce,
        apply, apply_data);
  }

  rwx_supported = resin_query_is_rwx_supported ();
  page_size = resin_query_page_size ();

  if (resin_memory_can_remap_writable ())
  {
    return resin_memory_patch_code_pages_via_remap (sorted_addresses, coalesce,
        page_size, apply, apply_data);
  }
  else if (rwx_supported || !resin_code_segment_is_supported ())
  {
    return resin_memory_patch_code_pages_via_mprotect (sorted_addresses,
        coalesce, page_size, rwx_supported, apply, apply_data);
  }
  else
  {
    return resin_memory_patch_code_pages_via_code_segment (sorted_addresses,
        coalesce, page_size, apply, apply_data);
  }
}

static gboolean
resin_memory_patch_code_pages_via_remap (GPtrArray * sorted_addresses,
                                       gboolean coalesce,
                                       gsize page_size,
                                       ResinMemoryPatchPagesApplyFunc apply,
                                       gpointer apply_data)
{
  gboolean result = TRUE;
  guint i;
  GArray * plumps;
  ResinPageLump * last;

#ifdef HAVE_DARWIN
  if (resin_darwin_is_debugger_mapping_enforced ())
  {
    ResinPagePlanBuilder plan;
    gboolean success;

    _resin_page_plan_builder_init (&plan);

    for (i = 0; i != sorted_addresses->len; i++)
    {
      gpointer target_page = g_ptr_array_index (sorted_addresses, i);

      _resin_page_plan_builder_add_page (&plan, target_page);
    }

    success = _resin_page_plan_builder_post (&plan);

    _resin_page_plan_builder_free (&plan);

    if (!success)
      return FALSE;
  }
#endif

  plumps = g_array_new (FALSE, FALSE, sizeof (ResinPageLump));
  last = NULL;

  for (i = 0; i != sorted_addresses->len; i++)
  {
    guint8 * target_page = g_ptr_array_index (sorted_addresses, i);

    last = (plumps->len != 0)
        ? &g_array_index (plumps, ResinPageLump, plumps->len - 1)
        : NULL;

    if (last == NULL || last->end != target_page)
    {
      ResinPageLump lump;

      if (last != NULL)
      {
        gpointer writable;

        writable = resin_memory_try_remap_writable_pages (last->start,
            last->n_pages);
        if (writable == NULL)
        {
          result = FALSE;
          goto cleanup;
        }

        last->writable_start = writable;
      }

      lump.start = target_page;
      lump.end = target_page;
      lump.writable_start = NULL;
      lump.n_pages = 0;

      g_array_append_val (plumps, lump);
    }

    last = &g_array_index (plumps, ResinPageLump, plumps->len - 1);
    last->end = target_page + page_size;
    last->n_pages++;
  }

  if (plumps->len == 0)
    goto cleanup;

  last->writable_start =
      resin_memory_try_remap_writable_pages (last->start, last->n_pages);
  if (last->writable_start == NULL)
  {
    result = FALSE;
    goto cleanup;
  }

  if (coalesce)
  {
    for (i = 0; i != plumps->len; i++)
    {
      const ResinPageLump * plump = &g_array_index (plumps, ResinPageLump, i);

      apply (plump->writable_start, plump->start, plump->n_pages, apply_data);
    }
  }
  else
  {
    guint plump_index = 0;

    for (i = 0; i != sorted_addresses->len; i++)
    {
      guint8 * target_page;
      const ResinPageLump * plump;
      gsize offset;

      target_page = g_ptr_array_index (sorted_addresses, i);

      plump = &g_array_index (plumps, ResinPageLump, plump_index);

      if (target_page >= (guint8 *) plump->end)
      {
        plump_index++;
        g_assert (plump_index != plumps->len);
        plump = &g_array_index (plumps, ResinPageLump, plump_index);
      }

      g_assert (target_page >= (guint8 *) plump->start);
      g_assert (target_page < (guint8 *) plump->end);
      offset = target_page - (guint8 *) plump->start;

      apply ((guint8 *) plump->writable_start + offset, target_page, 1,
          apply_data);
    }
  }

  for (i = 0; i != sorted_addresses->len; i++)
  {
    gpointer target_page = g_ptr_array_index (sorted_addresses, i);

    resin_clear_cache (target_page, page_size);
  }

cleanup:
  for (i = 0; i != plumps->len; i++)
  {
    const ResinPageLump * plump = &g_array_index (plumps, ResinPageLump, i);

    if (plump->writable_start != NULL)
    {
      resin_memory_dispose_writable_pages (plump->writable_start,
          plump->n_pages);
    }
  }

  g_array_unref (plumps);

  return result;
}

static gboolean
resin_memory_patch_code_pages_via_mprotect (GPtrArray * sorted_addresses,
                                          gboolean coalesce,
                                          gsize page_size,
                                          gboolean rwx_supported,
                                          ResinMemoryPatchPagesApplyFunc apply,
                                          gpointer apply_data)
{
  gboolean result = TRUE;
  guint i;
  guint8 * apply_start, * apply_target_start;
  guint apply_num_pages;
  guint first_unswapped;
  ResinSuspendOperation suspend_op = { 0, };
  guint num_suspended;
  guint8 * scratch, * source_page, * pristine, * pristine_page;
  ResinPageProtection * original_protections;

  if (rwx_supported)
  {
    original_protections = g_newa (ResinPageProtection, sorted_addresses->len);

#ifdef HAVE_LINUX
    _resin_memory_query_protections (sorted_addresses, original_protections);
#else
    for (i = 0; i != sorted_addresses->len; i++)
    {
      gpointer target_page = g_ptr_array_index (sorted_addresses, i);

      if (!resin_memory_query_protection (target_page, &original_protections[i]))
        original_protections[i] = RESIN_PAGE_RX;
    }
#endif

    for (i = 0; i != sorted_addresses->len; i++)
    {
      gpointer target_page = g_ptr_array_index (sorted_addresses, i);

      if (!resin_try_mprotect (target_page, page_size, RESIN_PAGE_RWX))
        return FALSE;
    }

    apply_start = NULL;
    apply_num_pages = 0;
    for (i = 0; i != sorted_addresses->len; i++)
    {
      gpointer target_page = g_ptr_array_index (sorted_addresses, i);

      if (coalesce)
      {
        if (apply_start != 0)
        {
          if (target_page == apply_start + (page_size * apply_num_pages))
          {
            apply_num_pages++;
          }
          else
          {
            apply (apply_start, apply_target_start, apply_num_pages,
                apply_data);
            apply_start = 0;
          }
        }

        if (apply_start == 0)
        {
          apply_start = target_page;
          apply_target_start = target_page;
          apply_num_pages = 1;
        }
      }
      else
      {
        apply (target_page, target_page, 1, apply_data);
      }
    }

    if (apply_num_pages != 0)
      apply (apply_start, apply_target_start, apply_num_pages, apply_data);

    for (i = 0; i != sorted_addresses->len; i++)
    {
      gpointer target_page = g_ptr_array_index (sorted_addresses, i);
      ResinPageProtection restored;

      restored = ((original_protections[i] & RESIN_PAGE_WRITE) != 0)
          ? RESIN_PAGE_RWX
          : RESIN_PAGE_RX;

      if (!resin_try_mprotect (target_page, page_size, restored))
        return FALSE;
    }

    for (i = 0; i != sorted_addresses->len; i++)
    {
      gpointer target_page = g_ptr_array_index (sorted_addresses, i);

      resin_clear_cache (target_page, page_size);
    }

    return TRUE;
  }

  scratch = resin_memory_allocate (NULL, sorted_addresses->len * page_size,
      page_size, RESIN_PAGE_RW);
  pristine = resin_memory_allocate (NULL, sorted_addresses->len * page_size,
      page_size, RESIN_PAGE_RW);

  source_page = scratch;
  for (i = 0; i != sorted_addresses->len; i++)
  {
    gpointer target_page = g_ptr_array_index (sorted_addresses, i);

    memcpy (source_page, target_page, page_size);

    source_page += page_size;
  }

  memcpy (pristine, scratch, sorted_addresses->len * page_size);

  apply_start = NULL;
  apply_num_pages = 0;
  source_page = scratch;
  for (i = 0; i != sorted_addresses->len; i++)
  {
    guint8 * target_page = g_ptr_array_index (sorted_addresses, i);

    if (coalesce)
    {
      if (apply_start != NULL)
      {
        if (target_page == apply_target_start + (page_size * apply_num_pages))
        {
          apply_num_pages++;
        }
        else
        {
          apply (apply_start, apply_target_start, apply_num_pages,
              apply_data);
          apply_start = NULL;
        }
      }

      if (apply_start == NULL)
      {
        apply_start = source_page;
        apply_target_start = target_page;
        apply_num_pages = 1;
      }
    }
    else
    {
      apply (source_page, target_page, 1, apply_data);
    }

    source_page += page_size;
  }

  if (apply_num_pages != 0)
    apply (apply_start, apply_target_start, apply_num_pages, apply_data);

#if defined (HAVE_MACOS) && defined (HAVE_ARM64)
  first_unswapped = resin_swap_in_code_pages (scratch, sorted_addresses,
      page_size);
#else
  first_unswapped = 0;
#endif

  resin_metal_array_init (&suspend_op.suspended_threads, sizeof (ResinThreadId));
  if (first_unswapped != sorted_addresses->len)
  {
    suspend_op.current_thread_id = resin_process_get_current_thread_id ();
    _resin_process_enumerate_threads (resin_maybe_suspend_thread, &suspend_op,
        RESIN_THREAD_FLAGS_NONE);
  }

  for (i = first_unswapped; i != sorted_addresses->len; i++)
  {
    gpointer target_page = g_ptr_array_index (sorted_addresses, i);

    if (!resin_try_mprotect (target_page, page_size, RESIN_PAGE_RW))
    {
      guint j;

      for (j = first_unswapped; j != i; j++)
      {
        resin_try_mprotect (g_ptr_array_index (sorted_addresses, j), page_size,
            RESIN_PAGE_RX);
      }

      result = FALSE;
      break;
    }
  }

  if (result)
  {
    source_page = scratch + first_unswapped * page_size;
    pristine_page = pristine + first_unswapped * page_size;
    for (i = first_unswapped; i != sorted_addresses->len; i++)
    {
      guint8 * target_page = g_ptr_array_index (sorted_addresses, i);
      gsize offset;

      for (offset = 0; offset != page_size; offset++)
      {
        if (source_page[offset] != pristine_page[offset])
          target_page[offset] = source_page[offset];
      }

      if (!resin_try_mprotect (target_page, page_size, RESIN_PAGE_RX))
      {
        result = FALSE;
        break;
      }

      source_page += page_size;
      pristine_page += page_size;
    }
  }

  if (result)
  {
    for (i = 0; i != sorted_addresses->len; i++)
      resin_clear_cache (g_ptr_array_index (sorted_addresses, i), page_size);
  }

  num_suspended = suspend_op.suspended_threads.length;

  for (i = 0; i != num_suspended; i++)
  {
    ResinThreadId * raw_id = resin_metal_array_element_at (
        &suspend_op.suspended_threads, i);

    resin_thread_resume (*raw_id, NULL);
#ifdef HAVE_DARWIN
    mach_port_mod_refs (mach_task_self (), *raw_id, MACH_PORT_RIGHT_SEND, -1);
#endif
  }

  resin_metal_array_free (&suspend_op.suspended_threads);

  resin_memory_free (scratch, sorted_addresses->len * page_size);
  resin_memory_free (pristine, sorted_addresses->len * page_size);

  return result;
}

static gboolean
resin_memory_patch_code_pages_via_code_segment (
    GPtrArray * sorted_addresses,
    gboolean coalesce,
    gsize page_size,
    ResinMemoryPatchPagesApplyFunc apply,
    gpointer apply_data)
{
  guint i;
  guint8 * apply_start, * apply_target_start;
  guint apply_num_pages;
  ResinCodeSegment * segment;
  guint8 * source_page, * current_page;
  gsize source_offset;

  segment = resin_code_segment_new (sorted_addresses->len * page_size, NULL);

  source_page = resin_code_segment_get_address (segment);

  current_page = source_page;
  for (i = 0; i != sorted_addresses->len; i++)
  {
    guint8 * target_page = g_ptr_array_index (sorted_addresses, i);

    memcpy (current_page, target_page, page_size);

    current_page += page_size;
  }

  apply_start = NULL;
  apply_num_pages = 0;
  for (i = 0; i != sorted_addresses->len; i++)
  {
    guint8 * target_page = g_ptr_array_index (sorted_addresses, i);

    if (coalesce)
    {
      if (apply_start != NULL)
      {
        if (target_page == apply_target_start + (page_size * apply_num_pages))
        {
          apply_num_pages++;
        }
        else
        {
          apply (apply_start, apply_target_start, apply_num_pages,
              apply_data);
          apply_start = NULL;
        }
      }

      if (apply_start == NULL)
      {
        apply_start = source_page;
        apply_target_start = target_page;
        apply_num_pages = 1;
      }
    }
    else
    {
      apply (source_page, target_page, 1, apply_data);
    }

    source_page += page_size;
  }

  if (apply_num_pages != 0)
    apply (apply_start, apply_target_start, apply_num_pages, apply_data);

  resin_code_segment_realize (segment);

  source_offset = 0;
  for (i = 0; i != sorted_addresses->len; i++)
  {
    gpointer target_page = g_ptr_array_index (sorted_addresses, i);

    resin_code_segment_map (segment, source_offset, page_size, target_page);

    resin_clear_cache (target_page, page_size);

    source_offset += page_size;
  }

  resin_code_segment_free (segment);

  return TRUE;
}

static gboolean
resin_memory_patch_code_pages_via_hooks (GPtrArray * sorted_addresses,
                                       gboolean coalesce,
                                       ResinMemoryPatchPagesApplyFunc apply,
                                       gpointer apply_data)
{
  gboolean success = FALSE;
  gsize page_size, size;
  guint8 * scratch, * pristine;
  guint i;
  ResinSuspendOperation suspend_op = { 0, };

  page_size = resin_query_page_size ();
  size = sorted_addresses->len * page_size;

  scratch = g_malloc (2 * size);
  pristine = scratch + size;

  for (i = 0; i != sorted_addresses->len; i++)
  {
    memcpy (pristine + i * page_size,
        g_ptr_array_index (sorted_addresses, i), page_size);
  }
  memcpy (scratch, pristine, size);

  for (i = 0; i != sorted_addresses->len;)
  {
    guint first, count;
    guint8 * target;

    first = i++;
    target = g_ptr_array_index (sorted_addresses, first);
    if (coalesce)
    {
      while (i != sorted_addresses->len &&
          g_ptr_array_index (sorted_addresses, i) ==
              target + (i - first) * page_size)
        i++;
    }
    count = i - first;

    apply (scratch + first * page_size, target, count, apply_data);
  }

  resin_metal_array_init (&suspend_op.suspended_threads, sizeof (ResinThreadId));
  if (!resin_query_is_rwx_supported ())
  {
    suspend_op.current_thread_id = resin_process_get_current_thread_id ();
    _resin_process_enumerate_threads (resin_maybe_suspend_thread, &suspend_op,
        RESIN_THREAD_FLAGS_NONE);
  }

  for (i = 0; i != sorted_addresses->len; i++)
  {
    guint8 * target, * source, * original;
    gsize offset;

    target = g_ptr_array_index (sorted_addresses, i);
    source = scratch + i * page_size;
    original = pristine + i * page_size;

    for (offset = 0; offset != page_size;)
    {
      const gsize granule_size = 4;
      gsize start;

      if (memcmp (source + offset, original + offset, granule_size) == 0)
      {
        offset += granule_size;
        continue;
      }

      start = offset;
      do
      {
        offset += granule_size;
      }
      while (offset != page_size &&
          memcmp (source + offset, original + offset, granule_size) != 0);

      if (!resin_memory_hooks.patch_code (target + start, source + start,
          offset - start, resin_memory_hooks.user_data))
      {
        goto beach;
      }
    }
  }

  success = TRUE;

beach:
  for (i = 0; i != suspend_op.suspended_threads.length; i++)
  {
    ResinThreadId * id = resin_metal_array_element_at (
        &suspend_op.suspended_threads, i);

    resin_thread_resume (*id, NULL);
#ifdef HAVE_DARWIN
    mach_port_mod_refs (mach_task_self (), *id, MACH_PORT_RIGHT_SEND, -1);
#endif
  }
  resin_metal_array_free (&suspend_op.suspended_threads);
  g_free (scratch);

  return success;
}

#if defined (HAVE_MACOS) && defined (HAVE_ARM64)

static guint
resin_swap_in_code_pages (guint8 * scratch,
                        GPtrArray * sorted_addresses,
                        gsize page_size)
{
  guint num_swapped;
  guint8 * run_start;
  guint run_length;

  if (!resin_try_mprotect (scratch, sorted_addresses->len * page_size,
      RESIN_PAGE_RX))
  {
    return 0;
  }

  resin_clear_cache (scratch, sorted_addresses->len * page_size);

  num_swapped = 0;
  while (num_swapped != sorted_addresses->len)
  {
    run_start = g_ptr_array_index (sorted_addresses, num_swapped);

    run_length = 1;
    while (num_swapped + run_length != sorted_addresses->len &&
        (guint8 *) g_ptr_array_index (sorted_addresses,
            num_swapped + run_length) == run_start + run_length * page_size)
    {
      run_length++;
    }

    if (!resin_try_swap_in_code_run (scratch + num_swapped * page_size,
        run_start, run_length * page_size))
    {
      break;
    }

    num_swapped += run_length;
  }

  return num_swapped;
}

static gboolean
resin_try_swap_in_code_run (gpointer source_pages,
                          gpointer target_pages,
                          gsize size)
{
  mach_vm_address_t address;
  vm_prot_t cur_prot, max_prot;

  address = GPOINTER_TO_SIZE (target_pages);
  if (mach_vm_remap (mach_task_self (), &address, size, 0,
      VM_FLAGS_FIXED | VM_FLAGS_OVERWRITE, mach_task_self (),
      GPOINTER_TO_SIZE (source_pages), TRUE, &cur_prot, &max_prot,
      VM_INHERIT_COPY) != KERN_SUCCESS)
  {
    return FALSE;
  }

  resin_clear_cache (target_pages, size);

  return TRUE;
}

#endif

static gboolean
resin_maybe_suspend_thread (const ResinThreadDetails * details,
                          gpointer user_data)
{
  ResinSuspendOperation * op = user_data;
  ResinThreadId * suspended_id;

  if (details->id == op->current_thread_id)
    goto skip;

  if (!resin_thread_suspend (details->id, NULL))
    goto skip;

#ifdef HAVE_DARWIN
  mach_port_mod_refs (mach_task_self (), details->id, MACH_PORT_RIGHT_SEND, 1);
#endif
  suspended_id = resin_metal_array_append (&op->suspended_threads);
  *suspended_id = details->id;

skip:
  return TRUE;
}

gboolean
resin_memory_mark_code (gpointer address,
                      gsize size)
{
  gboolean success;

  if (resin_code_segment_is_supported ())
  {
    gsize page_size;
    guint8 * start_page, * end_page;

    page_size = resin_query_page_size ();
    start_page =
        GSIZE_TO_POINTER (GPOINTER_TO_SIZE (address) & ~(page_size - 1));
    end_page = GSIZE_TO_POINTER (
        (GPOINTER_TO_SIZE (address) + size - 1) & ~(page_size - 1));

    success = resin_code_segment_mark (start_page,
        end_page - start_page + page_size, NULL);
  }
  else
  {
    success = resin_try_mprotect (address, size, RESIN_PAGE_RX);
  }

  resin_clear_cache (address, size);

  return success;
}

/**
 * resin_memory_scan:
 * @range: the #ResinMemoryRange to scan
 * @pattern: the #ResinMatchPattern to look for occurrences of
 * @func: (scope call): function to process each match
 * @user_data: data to pass to @func
 *
 * Scans @range for occurrences of @pattern, calling @func with each match.
 */
void
resin_memory_scan (const ResinMemoryRange * range,
                 const ResinMatchPattern * pattern,
                 ResinMemoryScanMatchFunc func,
                 gpointer user_data)
{
  if (pattern->regex == NULL)
    resin_memory_scan_raw (range, pattern, func, user_data);
  else
    resin_memory_scan_regex (range, pattern->regex, func, user_data);
}

static void
resin_memory_scan_raw (const ResinMemoryRange * range,
                     const ResinMatchPattern * pattern,
                     ResinMemoryScanMatchFunc func,
                     gpointer user_data)
{
  ResinMatchToken * needle;
  guint8 * needle_data, * mask_data = NULL;
  guint needle_len, pattern_size;
  guint8 * cur, * end_address;

  needle = resin_match_pattern_get_longest_token (pattern, RESIN_MATCH_EXACT);
  if (needle == NULL)
  {
    needle = resin_match_pattern_get_longest_token (pattern, RESIN_MATCH_MASK);
    mask_data = (guint8 *) needle->masks->data;
  }

  needle_data = (guint8 *) needle->bytes->data;
  needle_len = needle->bytes->len;
  pattern_size = resin_match_pattern_get_size (pattern);

  cur = (guint8 *) GSIZE_TO_POINTER (range->base_address) + needle->offset;
  end_address = cur + range->size - pattern_size + 1;

  resin_suspend_tag_checks ();

  for (; cur < end_address; cur++)
  {
    guint8 * start;

    if (mask_data == NULL)
    {
      if (cur[0] != needle_data[0] ||
          memcmp (cur, needle_data, needle_len) != 0)
      {
        continue;
      }
    }
    else
    {
      if ((cur[0] & mask_data[0]) != (needle_data[0] & mask_data[0]) ||
          resin_memcmp_mask ((guint8 *) cur, (guint8 *) needle_data,
              (guint8 *) mask_data, needle_len) != 0)
      {
        continue;
      }
    }

    start = cur - needle->offset;

    if (resin_match_pattern_try_match_on (pattern, start))
    {
      if (!func (RESIN_ADDRESS (start), pattern_size, user_data))
      {
        resin_resume_tag_checks ();
        return;
      }

      cur = start + pattern_size + needle->offset - 1;
    }
  }

  resin_resume_tag_checks ();
}

static void
resin_memory_scan_regex (const ResinMemoryRange * range,
                       const GRegex * regex,
                       ResinMemoryScanMatchFunc func,
                       gpointer user_data)
{
  GMatchInfo * info;

  g_regex_match_full (regex, GSIZE_TO_POINTER (range->base_address),
      range->size, 0, 0, &info, NULL);

  while (g_match_info_matches (info))
  {
    gint start_pos, end_pos;

    if (!g_match_info_fetch_pos (info, 0, &start_pos, &end_pos) ||
        (gsize) end_pos > range->size ||
        !func (RESIN_ADDRESS (range->base_address + start_pos),
            end_pos - start_pos, user_data))
    {
      break;
    }

    g_match_info_next (info, NULL);
  }

  g_match_info_free (info);
}

ResinMatchPattern *
resin_match_pattern_new_from_string (const gchar * pattern_str)
{
  ResinMatchPattern * result;

  if (g_str_has_prefix (pattern_str, "/") &&
      g_str_has_suffix (pattern_str, "/"))
  {
    gchar * regex_str = g_strndup (pattern_str + 1, strlen (pattern_str) - 2);
    result = resin_match_pattern_new_from_regex (regex_str);
    g_free (regex_str);
  }
  else
  {
    result = resin_match_pattern_new_from_hexstring (pattern_str);
  }

  return result;
}

static ResinMatchPattern *
resin_match_pattern_new_from_hexstring (const gchar * match_combined_str)
{
  ResinMatchPattern * pattern = NULL;
  gchar ** parts;
  const gchar * match_str, * mask_str;
  gboolean has_mask = FALSE;
  ResinMatchToken * token = NULL;
  const gchar * ch, * mh;

  parts = g_strsplit (match_combined_str, ":", 2);
  match_str = parts[0];
  if (match_str == NULL)
    goto parse_error;

  mask_str = parts[1];
  has_mask = mask_str != NULL;
  if (has_mask && strlen (mask_str) != strlen (match_str))
    goto parse_error;

  pattern = resin_match_pattern_new ();

  for (ch = match_str, mh = mask_str;
       *ch != '\0' && (!has_mask || *mh != '\0');
       ch++, mh++)
  {
    gint upper, lower;
    gint mask = 0xff;
    guint8 value;

    if (ch[0] == ' ')
      continue;

    if (has_mask)
    {
      while (mh[0] == ' ')
        mh++;
      if ((upper = g_ascii_xdigit_value (mh[0])) == -1)
        goto parse_error;
      if ((lower = g_ascii_xdigit_value (mh[1])) == -1)
        goto parse_error;
      mask = (upper << 4) | lower;
    }

    if (ch[0] == '?')
    {
      upper = 4;
      mask &= 0x0f;
    }
    else if ((upper = g_ascii_xdigit_value (ch[0])) == -1)
    {
      goto parse_error;
    }

    if (ch[1] == '?')
    {
      lower = 2;
      mask &= 0xf0;
    }
    else if ((lower = g_ascii_xdigit_value (ch[1])) == -1)
    {
      goto parse_error;
    }

    value = (upper << 4) | lower;

    if (mask == 0xff)
    {
      if (token == NULL || token->type != RESIN_MATCH_EXACT)
        token = resin_match_pattern_push_token (pattern, RESIN_MATCH_EXACT);
      resin_match_token_append (token, value);
    }
    else if (mask == 0x00)
    {
      if (token == NULL || token->type != RESIN_MATCH_WILDCARD)
        token = resin_match_pattern_push_token (pattern, RESIN_MATCH_WILDCARD);
      resin_match_token_append (token, 0x42);
    }
    else
    {
      if (token == NULL || token->type != RESIN_MATCH_MASK)
        token = resin_match_pattern_push_token (pattern, RESIN_MATCH_MASK);
      resin_match_token_append_with_mask (token, value, mask);
    }

    ch++;
    mh++;
  }

  if (!resin_match_pattern_seal (pattern))
    goto parse_error;

  g_strfreev (parts);

  return pattern;

  /* ERRORS */
parse_error:
  {
    g_strfreev (parts);
    if (pattern != NULL)
      resin_match_pattern_unref (pattern);

    return NULL;
  }
}

static ResinMatchPattern *
resin_match_pattern_new_from_regex (const gchar * regex_str)
{
  ResinMatchPattern * pattern;
  GRegex * regex;

  regex = g_regex_new (regex_str, G_REGEX_OPTIMIZE | G_REGEX_RAW,
      G_REGEX_MATCH_NOTEMPTY, NULL);
  if (regex == NULL)
    return NULL;

  pattern = resin_match_pattern_new ();
  pattern->regex = regex;

  return pattern;
}

static ResinMatchPattern *
resin_match_pattern_new (void)
{
  ResinMatchPattern * pattern;

  pattern = g_slice_new (ResinMatchPattern);
  pattern->ref_count = 1;
  pattern->tokens =
      g_ptr_array_new_with_free_func ((GDestroyNotify) resin_match_token_free);
  pattern->size = 0;
  pattern->regex = NULL;

  return pattern;
}

ResinMatchPattern *
resin_match_pattern_ref (ResinMatchPattern * pattern)
{
  g_atomic_int_inc (&pattern->ref_count);

  return pattern;
}

void
resin_match_pattern_unref (ResinMatchPattern * pattern)
{
  if (g_atomic_int_dec_and_test (&pattern->ref_count))
  {
    if (pattern->regex != NULL)
      g_regex_unref (pattern->regex);

    g_ptr_array_free (pattern->tokens, TRUE);

    g_slice_free (ResinMatchPattern, pattern);
  }
}

guint
resin_match_pattern_get_size (const ResinMatchPattern * pattern)
{
  return pattern->size;
}

/**
 * resin_match_pattern_get_tokens: (skip)
 */
GPtrArray *
resin_match_pattern_get_tokens (const ResinMatchPattern * pattern)
{
  return pattern->tokens;
}

static void
resin_match_pattern_update_computed_size (ResinMatchPattern * self)
{
  guint i;

  self->size = 0;

  for (i = 0; i != self->tokens->len; i++)
  {
    ResinMatchToken * token;

    token = (ResinMatchToken *) g_ptr_array_index (self->tokens, i);
    self->size += token->bytes->len;
  }
}

static ResinMatchToken *
resin_match_pattern_get_longest_token (const ResinMatchPattern * self,
                                     ResinMatchType type)
{
  ResinMatchToken * longest = NULL;
  guint i;

  for (i = 0; i != self->tokens->len; i++)
  {
    ResinMatchToken * token;

    token = (ResinMatchToken *) g_ptr_array_index (self->tokens, i);
    if (token->type == type && (longest == NULL
        || token->bytes->len > longest->bytes->len))
    {
      longest = token;
    }
  }

  return longest;
}

static gboolean
resin_match_pattern_try_match_on (const ResinMatchPattern * self,
                                guint8 * bytes)
{
  guint i;
  gboolean no_masks = TRUE;

  for (i = 0; i != self->tokens->len; i++)
  {
    ResinMatchToken * token;

    token = (ResinMatchToken *) g_ptr_array_index (self->tokens, i);
    if (token->type == RESIN_MATCH_EXACT)
    {
      gchar * p;

      p = (gchar *) bytes + token->offset;
      if (p == token->bytes->data ||
          memcmp (p, token->bytes->data, token->bytes->len) != 0)
      {
        return FALSE;
      }
    }
    else if (token->type == RESIN_MATCH_MASK)
    {
      no_masks = FALSE;
    }
  }

  if (no_masks)
    return TRUE;

  for (i = 0; i != self->tokens->len; i++)
  {
    ResinMatchToken * token;

    token = (ResinMatchToken *) g_ptr_array_index (self->tokens, i);
    if (token->type == RESIN_MATCH_MASK)
    {
      gchar * p;

      p = (gchar *) bytes + token->offset;
      if (resin_memcmp_mask ((guint8 *) p, (guint8 *) token->bytes->data,
          (guint8 *) token->masks->data, token->masks->len) != 0)
      {
        return FALSE;
      }
    }
  }

  return TRUE;
}

static gint
resin_memcmp_mask (const guint8 * haystack,
                 const guint8 * needle,
                 const guint8 * mask,
                 guint len)
{
  guint i;

  for (i = 0; i != len; i++)
  {
    guint8 value = *(haystack++) & mask[i];
    guint8 test_value = needle[i] & mask[i];
    if (value != test_value)
      return value - test_value;
  }

  return 0;
}

static ResinMatchToken *
resin_match_pattern_push_token (ResinMatchPattern * self,
                              ResinMatchType type)
{
  ResinMatchToken * token;

  resin_match_pattern_update_computed_size (self);

  token = resin_match_token_new (type);
  token->offset = self->size;
  g_ptr_array_add (self->tokens, token);

  return token;
}

static gboolean
resin_match_pattern_seal (ResinMatchPattern * self)
{
  resin_match_pattern_update_computed_size (self);

  if (self->size == 0)
    return FALSE;

  return resin_match_pattern_get_longest_token (self, RESIN_MATCH_EXACT) != NULL ||
      resin_match_pattern_get_longest_token (self, RESIN_MATCH_MASK) != NULL;
}

static ResinMatchToken *
resin_match_token_new (ResinMatchType type)
{
  ResinMatchToken * token;

  token = g_slice_new (ResinMatchToken);
  token->type = type;
  token->bytes = g_array_new (FALSE, FALSE, sizeof (guint8));
  token->masks = NULL;
  token->offset = 0;

  return token;
}

static void
resin_match_token_free (ResinMatchToken * token)
{
  g_array_free (token->bytes, TRUE);
  if (token->masks != NULL)
    g_array_free (token->masks, TRUE);
  g_slice_free (ResinMatchToken, token);
}

static void
resin_match_token_append (ResinMatchToken * self,
                        guint8 byte)
{
  g_array_append_val (self->bytes, byte);
}

static void
resin_match_token_append_with_mask (ResinMatchToken * self,
                                  guint8 byte,
                                  guint8 mask)
{
  g_array_append_val (self->bytes, byte);

  if (self->masks == NULL)
    self->masks = g_array_new (FALSE, FALSE, sizeof (guint8));

  g_array_append_val (self->masks, mask);
}

/**
 * resin_memory_find_pointers:
 * @ranges: (array length=n_ranges): the #ResinMemoryRange instances to scan
 * @n_ranges: the number of @ranges
 * @values: (array length=n_values): the pointer-width values to look for
 * @n_values: the number of @values
 * @mask: bitmask applied to each scanned word and each value before comparing
 *
 * Scans @ranges for pointer-aligned words matching any of @values, comparing
 * under @mask. Use %G_MAXSIZE for an exact match, or e.g.
 * 0x00007ffffffffff8 to strip arm64e PAC and non-pointer-isa bits. Memory that
 * is or becomes inaccessible while scanning is skipped, as are the stacks of
 * the worker threads the scan spawns.
 *
 * Returns: (element-type ResinPointerMatch) (transfer full): the matches, sorted
 *          by address
 */
GArray *
resin_memory_find_pointers (const ResinMemoryRange * ranges,
                          guint n_ranges,
                          const gsize * values,
                          guint n_values,
                          gsize mask)
{
  GArray * matches;
  gsize * masked_values;
  ResinPointerScan scan;
  guint i;

  matches = g_array_new (FALSE, FALSE, sizeof (ResinPointerMatch));

  masked_values = g_newa (gsize, n_values);
  for (i = 0; i != n_values; i++)
    masked_values[i] = values[i] & mask;

  scan.values = masked_values;
  scan.n_values = n_values;
  scan.mask = mask;
  scan.tiles = resin_pointer_scan_tiles_from_ranges (ranges, n_ranges);
  scan.exceptor = resin_exceptor_obtain ();

  if (resin_pointer_scan_count_words (scan.tiles) < RESIN_POINTER_SCAN_INLINE_LIMIT)
    resin_pointer_scan_run_inline (&scan, matches);
  else
    resin_pointer_scan_run_parallel (&scan, matches);

  g_array_sort (matches, resin_pointer_match_compare);

  g_object_unref (scan.exceptor);
  g_array_free (scan.tiles, TRUE);

  return matches;
}

static GArray *
resin_pointer_scan_tiles_from_ranges (const ResinMemoryRange * ranges,
                                    guint n_ranges)
{
  GArray * tiles;
  guint range_index;

  tiles = g_array_new (FALSE, FALSE, sizeof (ResinPointerScanTile));

  for (range_index = 0; range_index != n_ranges; range_index++)
  {
    const ResinMemoryRange * range = &ranges[range_index];
    gsize start, end;
    const gsize * words;
    gsize n_words, offset;

    start = RESIN_ALIGN_SIZE (range->base_address, sizeof (gpointer));
    end = (range->base_address + range->size) & ~(sizeof (gpointer) - 1);
    if (end <= start)
      continue;

    words = GSIZE_TO_POINTER (start);
    n_words = (end - start) / sizeof (gpointer);

    for (offset = 0; offset < n_words; offset += RESIN_POINTER_SCAN_TILE_WORDS)
    {
      ResinPointerScanTile tile;

      tile.words = words + offset;
      tile.n_words = MIN (RESIN_POINTER_SCAN_TILE_WORDS, n_words - offset);

      g_array_append_val (tiles, tile);
    }
  }

  return tiles;
}

static gsize
resin_pointer_scan_count_words (GArray * tiles)
{
  gsize n_words;
  guint i;

  n_words = 0;
  for (i = 0; i != tiles->len; i++)
    n_words += g_array_index (tiles, ResinPointerScanTile, i).n_words;

  return n_words;
}

static void
resin_pointer_scan_run_parallel (ResinPointerScan * self,
                               GArray * matches)
{
  guint max_threads, n_workers, i;
  GThreadPool * pool;
  ResinPointerScanTask registration;
  GArray * tasks;

  max_threads = MIN (g_get_num_processors (), RESIN_POINTER_SCAN_MAX_WORKERS);
  self->worker_ranges = g_array_sized_new (FALSE, FALSE,
      sizeof (ResinMemoryRange), RESIN_MAX_THREAD_RANGES * max_threads);
  g_mutex_init (&self->mutex);
  g_cond_init (&self->cond);

  pool = g_thread_pool_new (resin_pointer_scan_process_task, NULL, max_threads,
      TRUE, NULL);
  n_workers = g_thread_pool_get_num_threads (pool);

  registration.scan = self;
  registration.tile = NULL;
  registration.matches = NULL;

  self->n_workers_registering = n_workers;
  for (i = 0; i != n_workers; i++)
    g_thread_pool_push (pool, &registration, NULL);

  tasks = g_array_sized_new (FALSE, FALSE, sizeof (ResinPointerScanTask),
      self->tiles->len);
  g_array_set_size (tasks, self->tiles->len);

  for (i = 0; i != self->tiles->len; i++)
  {
    ResinPointerScanTask * task = &g_array_index (tasks, ResinPointerScanTask, i);

    task->scan = self;
    task->tile = &g_array_index (self->tiles, ResinPointerScanTile, i);
    task->matches = g_array_new (FALSE, FALSE, sizeof (ResinPointerMatch));

    g_thread_pool_push (pool, task, NULL);
  }

  g_thread_pool_free (pool, FALSE, TRUE);

  for (i = 0; i != tasks->len; i++)
  {
    GArray * task_matches =
        g_array_index (tasks, ResinPointerScanTask, i).matches;

    g_array_append_vals (matches, task_matches->data, task_matches->len);

    g_array_free (task_matches, TRUE);
  }

  g_array_free (tasks, TRUE);

  g_cond_clear (&self->cond);
  g_mutex_clear (&self->mutex);
  g_array_free (self->worker_ranges, TRUE);
}

static void
resin_pointer_scan_process_task (gpointer data,
                               gpointer user_data)
{
  ResinPointerScanTask * task = data;

  if (task->tile == NULL)
    resin_pointer_scan_register_worker (task->scan);
  else
    resin_pointer_scan_process_tile (task->scan, task->tile, task->matches);
}

static void
resin_pointer_scan_register_worker (ResinPointerScan * self)
{
  ResinMemoryRange ranges[RESIN_MAX_THREAD_RANGES];
  guint n;

  n = resin_thread_try_get_ranges (ranges, G_N_ELEMENTS (ranges));

  g_mutex_lock (&self->mutex);

  g_array_append_vals (self->worker_ranges, ranges, n);

  if (--self->n_workers_registering == 0)
    g_cond_broadcast (&self->cond);
  while (self->n_workers_registering != 0)
    g_cond_wait (&self->cond, &self->mutex);

  g_mutex_unlock (&self->mutex);
}

static void
resin_pointer_scan_process_tile (ResinPointerScan * self,
                               const ResinPointerScanTile * tile,
                               GArray * matches)
{
  GArray * worker_ranges = self->worker_ranges;
  gsize cursor, end;

  cursor = GPOINTER_TO_SIZE (tile->words);
  end = cursor + (tile->n_words * sizeof (gsize));

  while (cursor < end)
  {
    gsize stop = end;
    gboolean inside_worker_range = FALSE;
    guint i;

    for (i = 0; i != worker_ranges->len; i++)
    {
      const ResinMemoryRange * range =
          &g_array_index (worker_ranges, ResinMemoryRange, i);
      gsize range_start = range->base_address;
      gsize range_end = range_start + range->size;

      if (range_start <= cursor && cursor < range_end)
      {
        cursor = range_end;
        inside_worker_range = TRUE;
        break;
      }

      if (range_start > cursor && range_start < stop)
        stop = range_start;
    }

    if (inside_worker_range)
      continue;

    resin_pointer_scan_process_words (self, GSIZE_TO_POINTER (cursor),
        (stop - cursor) / sizeof (gsize), matches);
    cursor = stop;
  }
}

static void
resin_pointer_scan_run_inline (ResinPointerScan * self,
                             GArray * matches)
{
  guint i;

  for (i = 0; i != self->tiles->len; i++)
  {
    const ResinPointerScanTile * tile =
        &g_array_index (self->tiles, ResinPointerScanTile, i);

    resin_pointer_scan_process_words (self, tile->words, tile->n_words, matches);
  }
}

static void
resin_pointer_scan_process_words (ResinPointerScan * self,
                                const gsize * words,
                                gsize n_words,
                                GArray * matches)
{
  ResinExceptorScope scope;

  resin_suspend_tag_checks ();

  if (resin_exceptor_try (self->exceptor, &scope))
  {
    gsize i = 0;

#ifdef RESIN_HAVE_POINTER_SCAN_SIMD
    i = resin_pointer_scan_process_vectors (self, words, n_words, matches);
#endif

    for (; i != n_words; i++)
      resin_pointer_scan_check_word (self, words + i, matches);
  }

  resin_resume_tag_checks ();

  resin_exceptor_catch (self->exceptor, &scope);
}

#ifdef RESIN_HAVE_POINTER_SCAN_SIMD

static gsize
resin_pointer_scan_process_vectors (ResinPointerScan * self,
                                  const gsize * words,
                                  gsize n_words,
                                  GArray * matches)
{
  gsize n_vectors = n_words / 2;
  guint n_values = self->n_values;

  if (n_values == 1)
    resin_pointer_scan_process_single (self, words, n_vectors, matches);
  else if (n_values >= 2 && n_values <= 4)
    resin_pointer_scan_process_few (self, words, n_vectors, matches);
  else if (n_values > 4)
    resin_pointer_scan_process_many (self, words, n_vectors, matches);

  return n_vectors * 2;
}

static void
resin_pointer_scan_process_single (ResinPointerScan * self,
                                 const gsize * words,
                                 gsize n_vectors,
                                 GArray * matches)
{
  ResinScanVec mask = RESIN_SCAN_VEC_SET1 (self->mask);
  ResinScanVec value = RESIN_SCAN_VEC_SET1 (self->values[0]);
  gsize i;

  for (i = 0; i != n_vectors; i++)
  {
    const gsize * pair = words + i * 2;
    ResinScanVec masked = RESIN_SCAN_VEC_AND (RESIN_SCAN_VEC_LOAD (pair), mask);

    resin_pointer_scan_emit (matches, pair,
        resin_pointer_scan_cmpeq (value, masked));
  }
}

static void
resin_pointer_scan_process_few (ResinPointerScan * self,
                              const gsize * words,
                              gsize n_vectors,
                              GArray * matches)
{
  const gsize * values = self->values;
  guint n = self->n_values;
  ResinScanVec mask = RESIN_SCAN_VEC_SET1 (self->mask);
  ResinScanVec v0 = RESIN_SCAN_VEC_SET1 (values[0]);
  ResinScanVec v1 = RESIN_SCAN_VEC_SET1 (values[1]);
  ResinScanVec v2 = RESIN_SCAN_VEC_SET1 (values[(n > 2) ? 2 : 0]);
  ResinScanVec v3 = RESIN_SCAN_VEC_SET1 (values[(n > 3) ? 3 : 0]);
  gsize i;

  for (i = 0; i != n_vectors; i++)
  {
    const gsize * pair = words + i * 2;
    ResinScanVec masked = RESIN_SCAN_VEC_AND (RESIN_SCAN_VEC_LOAD (pair), mask);
    ResinScanVec cmp = RESIN_SCAN_VEC_OR (
        RESIN_SCAN_VEC_OR (resin_pointer_scan_cmpeq (v0, masked),
            resin_pointer_scan_cmpeq (v1, masked)),
        RESIN_SCAN_VEC_OR (resin_pointer_scan_cmpeq (v2, masked),
            resin_pointer_scan_cmpeq (v3, masked)));

    resin_pointer_scan_emit (matches, pair, cmp);
  }
}

static void
resin_pointer_scan_process_many (ResinPointerScan * self,
                               const gsize * words,
                               gsize n_vectors,
                               GArray * matches)
{
  const gsize * values = self->values;
  guint n_values = self->n_values;
  ResinScanVec mask = RESIN_SCAN_VEC_SET1 (self->mask);
  ResinScanVec * value_vecs = g_newa (ResinScanVec, n_values);
  guint v;
  gsize i;

  for (v = 0; v != n_values; v++)
    value_vecs[v] = RESIN_SCAN_VEC_SET1 (values[v]);

  for (i = 0; i != n_vectors; i++)
  {
    const gsize * pair = words + i * 2;
    ResinScanVec masked = RESIN_SCAN_VEC_AND (RESIN_SCAN_VEC_LOAD (pair), mask);
    ResinScanVec cmp = resin_pointer_scan_cmpeq (value_vecs[0], masked);

    for (v = 1; v != n_values; v++)
    {
      cmp = RESIN_SCAN_VEC_OR (cmp,
          resin_pointer_scan_cmpeq (value_vecs[v], masked));
    }

    resin_pointer_scan_emit (matches, pair, cmp);
  }
}

# if defined (HAVE_I386)

static ResinScanVec
resin_pointer_scan_cmpeq (ResinScanVec value,
                        ResinScanVec masked)
{
  ResinScanVec eq = _mm_cmpeq_epi32 (masked, value);

  return _mm_and_si128 (eq, _mm_shuffle_epi32 (eq, _MM_SHUFFLE (2, 3, 0, 1)));
}

static void
resin_pointer_scan_emit (GArray * matches,
                       const gsize * pair,
                       ResinScanVec cmp)
{
  int lanes = _mm_movemask_epi8 (cmp);

  if ((lanes & 0x00ff) != 0)
    resin_pointer_scan_record_match (matches, pair);
  if ((lanes & 0xff00) != 0)
    resin_pointer_scan_record_match (matches, pair + 1);
}

# elif defined (HAVE_ARM64)

static ResinScanVec
resin_pointer_scan_cmpeq (ResinScanVec value,
                        ResinScanVec masked)
{
  return vceqq_u64 (masked, value);
}

static void
resin_pointer_scan_emit (GArray * matches,
                       const gsize * pair,
                       ResinScanVec cmp)
{
  if (vgetq_lane_u64 (cmp, 0) != 0)
    resin_pointer_scan_record_match (matches, pair);
  if (vgetq_lane_u64 (cmp, 1) != 0)
    resin_pointer_scan_record_match (matches, pair + 1);
}

# endif

#endif

static void
resin_pointer_scan_check_word (ResinPointerScan * self,
                             const gsize * word,
                             GArray * matches)
{
  gsize masked = *word & self->mask;
  guint v;

  for (v = 0; v != self->n_values; v++)
  {
    if (masked == self->values[v])
    {
      resin_pointer_scan_record_match (matches, word);
      break;
    }
  }
}

static void
resin_pointer_scan_record_match (GArray * matches,
                               const gsize * word)
{
  ResinPointerMatch match;

  match.address = RESIN_ADDRESS (word);
  match.value = *word;

  g_array_append_val (matches, match);
}

static gint
resin_pointer_match_compare (gconstpointer a,
                           gconstpointer b)
{
  const ResinPointerMatch * ma = a;
  const ResinPointerMatch * mb = b;

  if (ma->address < mb->address)
    return -1;

  if (ma->address > mb->address)
    return 1;

  return 0;
}

void
resin_ensure_code_readable (gconstpointer address,
                          gsize size)
{
#if defined (HAVE_ANDROID)
  gsize page_size;
  gconstpointer start_page, end_page, cur_page;

  if (resin_android_get_api_level () < 29)
    return;

  page_size = resin_query_page_size ();
  start_page = GSIZE_TO_POINTER (
      GPOINTER_TO_SIZE (address) & ~(page_size - 1));
  end_page = GSIZE_TO_POINTER (
      GPOINTER_TO_SIZE (address + size - 1) & ~(page_size - 1)) + page_size;

  G_LOCK (resin_softened_code_pages);

  if (resin_softened_code_pages == NULL)
    resin_softened_code_pages = g_hash_table_new (NULL, NULL);

  for (cur_page = start_page; cur_page != end_page; cur_page += page_size)
  {
    ResinPageProtection prot;

    if (g_hash_table_contains (resin_softened_code_pages, cur_page))
      continue;

    if (!resin_memory_query_protection (cur_page, &prot))
      continue;

    if ((prot & RESIN_PAGE_READ) != 0)
    {
      g_hash_table_add (resin_softened_code_pages, (gpointer) cur_page);
      continue;
    }

    if (resin_try_mprotect ((gpointer) cur_page, page_size,
        prot | RESIN_PAGE_READ))
      g_hash_table_add (resin_softened_code_pages, (gpointer) cur_page);
  }

  G_UNLOCK (resin_softened_code_pages);
#elif defined (HAVE_PROSPERO)
  _resin_prospero_make_code_readable (address, size);
#endif
}

void
resin_suspend_tag_checks (void)
{
#if defined (HAVE_ARM64) && !defined (_MSC_VER)
  if ((resin_query_cpu_features () & RESIN_CPU_MTE) != 0)
    asm volatile (".inst 0xd503419f" ::: "memory");
#endif
}

void
resin_resume_tag_checks (void)
{
#if defined (HAVE_ARM64) && !defined (_MSC_VER)
  if ((resin_query_cpu_features () & RESIN_CPU_MTE) != 0)
    asm volatile (".inst 0xd503409f" ::: "memory");
#endif
}

void
resin_mprotect (gpointer address,
              gsize size,
              ResinPageProtection prot)
{
  gboolean success;

  success = resin_try_mprotect (address, size, prot);
  if (!success)
    g_abort ();
}

#ifndef RESIN_USE_SYSTEM_ALLOC

guint
resin_peek_private_memory_usage (void)
{
  guint total = 0;
  struct mallinfo info;

  info = mspace_mallinfo (resin_mspace_main);
  total += (guint) info.uordblks;

  info = mspace_mallinfo (resin_mspace_internal);
  total += (guint) info.uordblks;

  return total;
}

gpointer
resin_malloc (gsize size)
{
  return mspace_malloc (resin_mspace_main, size);
}

gpointer
resin_malloc0 (gsize size)
{
  return mspace_calloc (resin_mspace_main, 1, size);
}

gsize
resin_malloc_usable_size (gconstpointer mem)
{
  return mspace_usable_size (mem);
}

gpointer
resin_calloc (gsize count,
            gsize size)
{
  return mspace_calloc (resin_mspace_main, count, size);
}

gpointer
resin_realloc (gpointer mem,
             gsize size)
{
  return mspace_realloc (resin_mspace_main, mem, size);
}

gpointer
resin_memalign (gsize alignment,
              gsize size)
{
  return mspace_memalign (resin_mspace_main, alignment, size);
}

gpointer
resin_memdup (gconstpointer mem,
            gsize byte_size)
{
  gpointer result;

  result = mspace_malloc (resin_mspace_main, byte_size);
  memcpy (result, mem, byte_size);

  return result;
}

void
resin_free (gpointer mem)
{
  mspace_free (resin_mspace_main, mem);
}

gpointer
resin_internal_malloc (size_t size)
{
  return mspace_malloc (resin_mspace_internal, size);
}

gpointer
resin_internal_calloc (size_t count,
                     size_t size)
{
  return mspace_calloc (resin_mspace_internal, count, size);
}

gpointer
resin_internal_realloc (gpointer mem,
                      size_t size)
{
  return mspace_realloc (resin_mspace_internal, mem, size);
}

void
resin_internal_free (gpointer mem)
{
  mspace_free (resin_mspace_internal, mem);
}

#else

guint
resin_peek_private_memory_usage (void)
{
  return 0;
}

gpointer
resin_malloc (gsize size)
{
  return malloc (size);
}

gpointer
resin_malloc0 (gsize size)
{
  return calloc (1, size);
}

gsize
resin_malloc_usable_size (gconstpointer mem)
{
  return 0;
}

gpointer
resin_calloc (gsize count,
            gsize size)
{
  return calloc (count, size);
}

gpointer
resin_realloc (gpointer mem,
             gsize size)
{
  return realloc (mem, size);
}

gpointer
resin_memalign (gsize alignment,
              gsize size)
{
  /* TODO: Implement this. */
  g_assert_not_reached ();

  return NULL;
}

gpointer
resin_memdup (gconstpointer mem,
            gsize byte_size)
{
  gpointer result;

  result = malloc (byte_size);
  memcpy (result, mem, byte_size);

  return result;
}

void
resin_free (gpointer mem)
{
  free (mem);
}

gpointer
resin_internal_malloc (size_t size)
{
  return resin_malloc (size);
}

gpointer
resin_internal_calloc (size_t count,
                     size_t size)
{
  return resin_calloc (count, size);
}

gpointer
resin_internal_realloc (gpointer mem,
                      size_t size)
{
  return resin_realloc (mem, size);
}

void
resin_internal_free (gpointer mem)
{
  resin_free (mem);
}

#endif

gboolean
resin_address_spec_is_satisfied_by (const ResinAddressSpec * spec,
                                  gconstpointer address)
{
  gsize near_address, candidate_address, distance;

  near_address = GPOINTER_TO_SIZE (spec->near_address);
  candidate_address = GPOINTER_TO_SIZE (address);
  distance = MAX (near_address, candidate_address) -
      MIN (near_address, candidate_address);

  return distance <= spec->max_distance;
}

ResinMemoryRange *
resin_memory_range_copy (const ResinMemoryRange * range)
{
  return g_slice_dup (ResinMemoryRange, range);
}

void
resin_memory_range_free (ResinMemoryRange * range)
{
  g_slice_free (ResinMemoryRange, range);
}
