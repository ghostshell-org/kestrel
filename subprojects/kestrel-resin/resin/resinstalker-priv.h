/*
 * Copyright (C) 2024-2026 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#ifndef __RESIN_STALKER_PRIV_H__
#define __RESIN_STALKER_PRIV_H__

#include "resinstalker.h"

#ifdef HAVE_ARM
# define RESIN_STALKER_PRIVATE_BRANCH_TARGET_INDEX_BITS 14
# define RESIN_STALKER_SHARED_BRANCH_TARGET_INDEX_BITS  18

# if defined (HAVE_GLIBC) || (defined (HAVE_ANDROID) && __ARM_ARCH >= 7) || \
    defined (HAVE_QNX) || defined (G_OS_NONE)
#  define RESIN_HAVE_THREAD_AGNOSTIC_CODE 1
#  define RESIN_HAVE_SHARED_CODE_STORES 1
# endif
#endif

#ifdef HAVE_ARM64
# define RESIN_STALKER_PRIVATE_BRANCH_TARGET_INDEX_BITS 14
# define RESIN_STALKER_SHARED_BRANCH_TARGET_INDEX_BITS  20

# if defined (HAVE_WINDOWS) || defined (HAVE_DARWIN) || \
    defined (HAVE_GLIBC) || defined (HAVE_ANDROID) || \
    defined (HAVE_FREEBSD) || defined (G_OS_NONE)
#  define RESIN_HAVE_THREAD_AGNOSTIC_CODE 1
# endif
# define RESIN_HAVE_SHARED_CODE_STORES 1
# define RESIN_HAVE_EXCLUSIVE_ACCESS_REGIONS 1
#endif

#ifdef HAVE_I386
# if GLIB_SIZEOF_VOID_P == 8
#  define RESIN_STALKER_PRIVATE_BRANCH_TARGET_INDEX_BITS 16
# else
#  define RESIN_STALKER_PRIVATE_BRANCH_TARGET_INDEX_BITS 14
# endif
# define RESIN_STALKER_SHARED_BRANCH_TARGET_INDEX_BITS  20

# if GLIB_SIZEOF_VOID_P == 8 && \
    (defined (HAVE_PROSPERO) || defined (RESIN_VALIDATE_SEGMENT_BASE_CELLS))
#  define RESIN_HAVE_SEGMENT_BASE_CELLS 1
# endif
# if defined (HAVE_WINDOWS) || defined (HAVE_DARWIN) || \
    defined (HAVE_GLIBC) || defined (HAVE_FREEBSD) || defined (G_OS_NONE)
#  define RESIN_HAVE_THREAD_AGNOSTIC_CODE 1
# endif
# define RESIN_HAVE_SHARED_CODE_STORES 1
#endif

#define RESIN_STALKER_INSTRUCTION_DATA_CAPACITY 4096

G_BEGIN_DECLS

typedef enum {
  RESIN_STALKER_CACHE_LOAD_AUTOMATIC,
  RESIN_STALKER_CACHE_LOAD_COPY,
} ResinStalkerCacheLoadMode;

typedef enum {
  RESIN_STALKER_CACHE_OBSTACLE_NONE,
  RESIN_STALKER_CACHE_OBSTACLE_EXEC_CTX_SLOT_LAYOUT,
  RESIN_STALKER_CACHE_OBSTACLE_OWN_UNIT,
} ResinStalkerCacheObstacle;

typedef struct _ResinStalkerCacheSpanDetails ResinStalkerCacheSpanDetails;
typedef gboolean (* ResinFoundStalkerCacheSpanFunc) (
    const ResinStalkerCacheSpanDetails * details, gpointer user_data);

struct _ResinStalkerCacheSpanDetails
{
  ResinAddress unit_base;
  gconstpointer code;
  guint32 code_offset;
  guint32 size;
  gboolean mapped;
};

G_GNUC_INTERNAL gboolean _resin_stalker_run_on_thread (ResinStalker * self,
    ResinThreadId thread_id, ResinStalkerRunOnThreadFunc func, gpointer data);
G_GNUC_INTERNAL void _resin_stalker_back_off_run_retry (gint64 started);
G_GNUC_INTERNAL gboolean _resin_stalker_run_retry_has_expired (gint64 started,
    guint attempts);
G_GNUC_INTERNAL ResinStalkerTransformer * _resin_stalker_get_current_transformer (
    void);
G_GNUC_INTERNAL ResinStalkerTransformer *
    _resin_stalker_get_current_store_transformer (void);
G_GNUC_INTERNAL ResinThreadId _resin_stalker_iterator_get_thread_id (
    ResinStalkerIterator * self);
G_GNUC_INTERNAL gpointer _resin_stalker_iterator_reserve_data (
    ResinStalkerIterator * self, gsize size);
G_GNUC_INTERNAL gboolean _resin_stalker_iterator_note_address (
    ResinStalkerIterator * self, gconstpointer * field);

G_GNUC_INTERNAL gboolean resin_stalker_get_current_stack_range (ResinStalker * self,
    gpointer * base, gpointer * top, gpointer * suspended_sp);

#ifdef HAVE_ARM
G_GNUC_INTERNAL void _resin_stalker_enumerate_code (ResinStalker * self,
    ResinThreadId thread_id, cs_mode mode, ResinFoundRangeFunc func,
    gpointer user_data);
G_GNUC_INTERNAL void _resin_stalker_enumerate_exec_ctx_memory (
    ResinStalker * self, ResinThreadId thread_id, ResinFoundRangeFunc func,
    gpointer user_data);
G_GNUC_INTERNAL void _resin_stalker_route_entry (ResinStalker * self,
    ResinThreadId thread_id, gconstpointer address, gconstpointer target);
G_GNUC_INTERNAL guint _resin_stalker_count_code_ranges (ResinStalker * self,
    ResinThreadId thread_id);
G_GNUC_INTERNAL void _resin_stalker_set_code_range_size (ResinStalker * self,
    gsize size);
G_GNUC_INTERNAL void _resin_stalker_set_entry_reach (ResinStalker * self,
    gsize reach);
G_GNUC_INTERNAL guint _resin_stalker_get_entry_gate_visits (ResinStalker * self);
G_GNUC_INTERNAL guint _resin_stalker_get_current_branch_target_index_bits (void);
G_GNUC_INTERNAL gboolean _resin_stalker_is_holding_departures (
    ResinStalker * self);
G_GNUC_INTERNAL gboolean _resin_stalker_generated_code_is_thread_agnostic (
    void);
G_GNUC_INTERNAL void _resin_stalker_force_thumb1_code (ResinStalker * self);
G_GNUC_INTERNAL void _resin_stalker_force_absolute_addressing (
    ResinStalker * self);
#endif

#ifdef HAVE_ARM64
G_GNUC_INTERNAL void _resin_stalker_enumerate_current_code (
    ResinFoundRangeFunc func, gpointer user_data);
G_GNUC_INTERNAL guint _resin_stalker_get_current_branch_target_index_bits (void);
G_GNUC_INTERNAL void _resin_stalker_set_code_range_size (ResinStalker * self,
    gsize size);
G_GNUC_INTERNAL void _resin_stalker_force_embedded_cells (ResinStalker * self);
G_GNUC_INTERNAL void _resin_stalker_set_entry_reach (ResinStalker * self,
    gsize reach);
G_GNUC_INTERNAL guint _resin_stalker_get_entry_gate_visits (ResinStalker * self);
G_GNUC_INTERNAL guint _resin_stalker_get_block_revivals (ResinStalker * self);
G_GNUC_INTERNAL gboolean _resin_stalker_is_holding_departures (
    ResinStalker * self);
G_GNUC_INTERNAL guint _resin_stalker_get_pending_calls (ResinStalker * self,
    ResinThreadId thread_id);
G_GNUC_INTERNAL gboolean _resin_stalker_generated_code_is_thread_agnostic (
    void);
#endif

#ifdef HAVE_I386
G_GNUC_INTERNAL void _resin_stalker_enumerate_code (ResinStalker * self,
    ResinThreadId thread_id, ResinFoundRangeFunc func, gpointer user_data);
G_GNUC_INTERNAL void _resin_stalker_enumerate_exec_ctx_memory (
    ResinStalker * self, ResinThreadId thread_id, ResinFoundRangeFunc func,
    gpointer user_data);
G_GNUC_INTERNAL void _resin_stalker_route_entry (ResinStalker * self,
    ResinThreadId thread_id, gconstpointer address, gconstpointer target);
G_GNUC_INTERNAL void _resin_stalker_set_code_range_size (ResinStalker * self,
    gsize size);
G_GNUC_INTERNAL void _resin_stalker_set_jump_reach (gsize reach);
G_GNUC_INTERNAL void _resin_stalker_set_entry_reach (ResinStalker * self,
    gsize reach);
G_GNUC_INTERNAL void _resin_stalker_force_embedded_cells (ResinStalker * self);
G_GNUC_INTERNAL void _resin_stalker_force_slotted_code (ResinStalker * self);
G_GNUC_INTERNAL guint _resin_stalker_count_code_ranges (ResinStalker * self,
    ResinThreadId thread_id);
G_GNUC_INTERNAL guint _resin_stalker_get_entry_gate_visits (ResinStalker * self);
G_GNUC_INTERNAL guint _resin_stalker_get_current_entry_gate_visits (void);
G_GNUC_INTERNAL guint _resin_stalker_get_current_branch_target_index_bits (void);
G_GNUC_INTERNAL gboolean _resin_stalker_is_holding_departures (
    ResinStalker * self);
G_GNUC_INTERNAL guint _resin_stalker_get_pending_calls (ResinStalker * self,
    ResinThreadId thread_id);
G_GNUC_INTERNAL void _resin_stalker_acquire_code_lock (ResinStalker * self,
    ResinThreadId thread_id);
G_GNUC_INTERNAL void _resin_stalker_release_code_lock (ResinStalker * self,
    ResinThreadId thread_id);
G_GNUC_INTERNAL gboolean _resin_stalker_generated_code_is_thread_agnostic (
    void);
#endif

G_GNUC_INTERNAL void _resin_stalker_finalize_cache (ResinStalker * self);
G_GNUC_INTERNAL void _resin_stalker_flush_caches (ResinStalker * self);
G_GNUC_INTERNAL void _resin_stalker_set_cache_image_span_size (
    ResinStalker * self, gsize size);
G_GNUC_INTERNAL void _resin_stalker_set_cache_journal_threshold (
    ResinStalker * self, gsize size);
G_GNUC_INTERNAL void _resin_stalker_set_cache_image_growth_limit (
    ResinStalker * self, gsize size);
G_GNUC_INTERNAL void _resin_stalker_set_cache_load_mode (ResinStalker * self,
    ResinStalkerCacheLoadMode mode);
G_GNUC_INTERNAL void _resin_stalker_set_cache_obstacle (ResinStalker * self,
    ResinStalkerCacheObstacle obstacle);
G_GNUC_INTERNAL guint _resin_stalker_get_cached_block_loads (ResinStalker * self);
G_GNUC_INTERNAL gboolean _resin_stalker_iterator_find_uncacheable_address (
    ResinStalkerIterator * self, ResinAddress * address);
G_GNUC_INTERNAL gboolean _resin_stalker_can_cache_generated_code (
    GError ** error);
G_GNUC_INTERNAL guint _resin_stalker_count_summoned_image_blocks (
    ResinStalker * self, ResinThreadId thread_id, guint * n_blocks);
G_GNUC_INTERNAL void _resin_stalker_enumerate_current_cache_spans (
    ResinFoundStalkerCacheSpanFunc func, gpointer user_data);

G_GNUC_INTERNAL gboolean _resin_stalker_shares_code_stores (ResinStalker * self);

G_END_DECLS

#endif
