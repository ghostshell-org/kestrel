/*
 * Copyright (C) 2026 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#ifndef __RESIN_CODE_STORE_PRIV_H__
#define __RESIN_CODE_STORE_PRIV_H__

#include "resincacheimage-priv.h"
#include "resinmetalarray.h"
#include "resinspinlock.h"
#include "resinmetalhash.h"

#define RESIN_EXCLUSIVE_ACCESS_MAX_DEPTH 8

G_BEGIN_DECLS

typedef struct _ResinBlockRecorder ResinBlockRecorder;
typedef struct _ResinPoolGeometry ResinPoolGeometry;
typedef struct _ResinAddressMap ResinAddressMap;
typedef struct _ResinAddressMapEntry ResinAddressMapEntry;
typedef struct _ResinPendingActivation ResinPendingActivation;
typedef struct _ResinStoreRange ResinStoreRange;
typedef struct _ResinSlowSlab ResinSlowSlab;
typedef struct _ResinDataSlab ResinDataSlab;
typedef struct _ResinSlab ResinSlab;
typedef struct _ResinCalloutEntry ResinCalloutEntry;
typedef guint ResinCachedBlockLookup;
typedef struct _ResinCachedBlock ResinCachedBlock;
typedef struct _ResinStoreImage ResinStoreImage;
typedef guint ResinImageBlockFlags;
typedef guint ResinImageAdoption;
typedef struct _ResinStoreImageSpan ResinStoreImageSpan;
typedef struct _ResinStoreImageDataGroup ResinStoreImageDataGroup;

enum _ResinCodeWriteMode
{
  RESIN_CODE_WRITE_IN_PLACE,
  RESIN_CODE_WRITE_VIA_ALIAS,
  RESIN_CODE_WRITE_WHILE_THAWED,
};

struct _ResinBlockRecorder
{
  ResinCodeStore * store;
  gboolean active;
  gboolean cacheable;
  const ResinStalkerCacheUnit * unit;
  guint8 * pool_start;
  gsize pool_size;

  ResinMetalArray references;
  ResinCodeReferenceMark kept_mark;
  ResinMetalArray kept_references;
  ResinMetalArray ic_tables;
  ResinMetalArray excluded_calls;
  ResinMetalArray links;
  ResinMetalArray data_ranges;
  ResinMetalArray cache_data;
  guint flags;
  gconstpointer call_target;

  ResinMetalArray fixups;
  ResinMetalArray units;
  ResinMetalArray regions;
  ResinMetalArray record;
};

struct _ResinCodeStoreKey
{
  ResinStalkerTransformer * transformer;
  const gchar * cache_key;
  const ResinStalkerCacheRegion * cache_regions;
  guint n_cache_regions;
  const ResinMemoryRange * exclusions;
  guint n_exclusions;
  ResinEventType sink_mask;
  ResinStalkerUserDataUse user_data_use;
  gpointer user_data;
  gint trust_class;
  ResinStalkerCache * cache;
};

struct _ResinPoolGeometry
{
  gsize initial_size;
  gsize dynamic_size;
  gsize block_reserve;
};

struct _ResinAddressMap
{
  ResinCodeStore * store;
  ResinAddressMapEntry ** buckets;
  gsize mask;
  gsize size;
  ResinAddressMapEntry * spare_entries;
  gsize n_spare_entries;
};

struct _ResinAddressMapEntry
{
  gconstpointer key;
  gpointer value;
  ResinAddressMapEntry * next;
};

struct _ResinCodeStore
{
  ResinStalker * stalker;
  ResinCodeStoreKey key;
  ResinExecCtx * owner;
  guint ref_count;
  const ResinExecCtxSlot * ctx_slot;

  ResinCodeStoreWriters writers;

  void (* transform_block_impl) (ResinStalkerTransformer * self,
      ResinStalkerIterator * iterator, ResinStalkerOutput * output);

  ResinSpinlock code_lock;
  volatile gint summon_requested;
  volatile gint held_departures;
  volatile gint unsummoned_departure_holds;
  volatile gint departure_hold_expiry;
  ResinStoreRange * range;
  gsize unit_size;
  gsize pool_slab_size_dynamic;
  gsize block_pool_reserve;
  ResinCodeSlab * code_slab;
  ResinSlowSlab * slow_slab;
  ResinDataSlab * data_slab;
  ResinCodeSlab * scratch_slab;
  ResinAddressMap mappings;
  ResinAddressMap detached_blocks;
  guint branch_target_index_bits;
  ResinIcEntry ** branch_targets;
  ResinAddressMap excluded_call_targets;
#ifdef RESIN_STALKER_EXCLUDED_CALL_RETURN_INDEX_BITS
  ResinExcludedCallReturn ** excluded_call_returns;
#endif

  gpointer helpers[RESIN_STALKER_N_HELPERS];

  /*
   * ResinExecBlocks are attached to a singly linked list when they are generated,
   * this allows us to store other data in the data slab (rather than relying on
   * them being found in there in sequential order).
   */
  ResinExecBlock * block_list;

  ResinMetalArray pending_activations;
  ResinTailSlot * tails;
  ResinTailSlot * free_tails;

#ifdef RESIN_HAVE_UNWIND_PC_TRANSLATION
  ResinAddressMap excluded_calls;
#endif

  ResinStalkerCache * cache;
  ResinStalkerCacheRecipe * cache_recipe;
  ResinBlockRecorder recorder;
  ResinMetalHashTable * images;
};

struct _ResinPendingActivation
{
  ResinExecCtx * ctx;
  gconstpointer target;
};

struct _ResinTailSlot
{
  ResinTailSlot * next;
  ResinTailSlot * sibling;
  gpointer code;
  gssize writable_delta;
};

struct _ResinStoreRange
{
  guint8 * base;
  gsize code_size;
  gsize data_size;
  gssize writable_delta;
  ResinPageProtection code_prot;
  gsize code_used;
  gsize data_used;
  ResinStalkerCacheView view;
  ResinStoreRange * next;
};

struct _ResinIcEntry
{
  gpointer real_start;
  gpointer code_start;
};

#ifdef RESIN_HAVE_VACANT_IC_ENTRY
# define RESIN_VACANT_IC_ENTRY (&_resin_vacant_ic_entry)
#else
# define RESIN_VACANT_IC_ENTRY NULL
#endif

struct _ResinExecBlock
{
  /*
   * ResinExecBlock instances are held in a singly linked list to allow them to be
   * disposed. This is necessary since other data may also be stored in the data
   * slab (e.g. inline caches) and hence we cannot simply rely on them being
   * contiguous.
   */
  ResinExecBlock * next;

  ResinCodeStore * store;
  ResinCodeSlab * code_slab;
  ResinSlowSlab * slow_slab;
  ResinExecBlock * storage_block;
  gconstpointer far_target;

  guint8 * real_start;
  guint8 * code_start;
  guint8 * slow_start;
  guint real_size;
  guint code_size;
  guint slow_size;
  guint capacity;
  ResinCalloutEntry * last_callout;

  ResinExecBlockFlags flags;
  gint recycle_count;
  gboolean invalidated;

  ResinIcEntry ** ic_entries;
#ifdef RESIN_HAVE_ENCODED_IC_ENTRIES
  ResinIcEntry ic_entry;
#endif
};

enum _ResinExecBlockFlags
{
  RESIN_EXEC_BLOCK_ACTIVATION_TARGET     = 1 << 0,
  RESIN_EXEC_BLOCK_HAS_EXCLUSIVE_LOAD    = 1 << 1,
  RESIN_EXEC_BLOCK_HAS_EXCLUSIVE_STORE   = 1 << 2,
  RESIN_EXEC_BLOCK_USES_EXCLUSIVE_ACCESS = 1 << 3,
  RESIN_EXEC_BLOCK_FOLLOWS_EXCLUDED_CALL = 1 << 4,
  RESIN_EXEC_BLOCK_DETACHED              = 1 << 5,
  RESIN_EXEC_BLOCK_THUMB                 = 1 << 6,
};

#define RESIN_EXEC_BLOCK_MODE_MASK RESIN_EXEC_BLOCK_THUMB

enum _ResinFieldWriteMode
{
  RESIN_FIELD_WRITE_PATCH,
  RESIN_FIELD_WRITE_THAW,
  RESIN_FIELD_WRITE_DIRECT,
};

struct _ResinSlab
{
  guint8 * data;
  gssize writable_delta;
  guint offset;
  guint size;
  ResinSlab * next;
  gboolean is_mapped;
};

struct _ResinCodeSlab
{
  ResinSlab slab;

  ResinDataSlab * pool;
  gpointer invalidators[RESIN_STALKER_N_INVALIDATORS];
};

struct _ResinSlowSlab
{
  ResinSlab slab;

  ResinDataSlab * pool;
  gpointer invalidators[RESIN_STALKER_N_INVALIDATORS];
};

struct _ResinDataSlab
{
  ResinSlab slab;
};

struct _ResinCalloutEntry
{
  ResinStalkerCallout callout;
  gpointer data;
  GDestroyNotify data_destroy;
  gboolean uses_user_data;

  gpointer pc;

  ResinCalloutEntry * next;
};

#ifdef RESIN_STALKER_EXCLUDED_CALL_RETURN_INDEX_BITS
struct _ResinExcludedCallReturn
{
  gpointer real_address;
  gpointer continuation;
  ResinExcludedCallReturn * next;
};
#endif

enum _ResinCachedBlockLookup
{
  RESIN_CACHED_BLOCK_MISSING,
  RESIN_CACHED_BLOCK_LOADED,
  RESIN_CACHED_BLOCK_WITHHOLDING,
  RESIN_CACHED_BLOCK_DEFERRED,
};

struct _ResinCachedBlock
{
  const ResinCachedBlockHeader * header;
  const guint8 * unit_ids;
  const gchar * region_names;
  const ResinCachedFixup * fixups;
  const ResinCachedExcludedCall * excluded_calls;
  const ResinCachedLink * links;
  const ResinCachedDataRange * data_ranges;
  const guint8 * cache_data;
  const guint8 * real_code;
  const guint8 * code;
  const guint8 * slow_code;
  const guint8 * pool;
};

enum _ResinImageBlockFlags
{
  RESIN_IMAGE_BLOCK_FAILED   = 1 << 0,
  RESIN_IMAGE_BLOCK_REJECTED = 1 << 1,
  RESIN_IMAGE_BLOCK_LISTED   = 1 << 2,
  RESIN_IMAGE_BLOCK_DEFERRED = 1 << 3,
};

enum _ResinImageAdoption
{
  RESIN_IMAGE_ADOPTION_UNAVAILABLE,
  RESIN_IMAGE_ADOPTION_FAILED,
  RESIN_IMAGE_ADOPTION_REJECTED,
  RESIN_IMAGE_ADOPTION_DEFERRED,
  RESIN_IMAGE_ADOPTION_DONE,
};

struct _ResinStoreImage
{
  const ResinStalkerCacheUnit * unit;
  ResinAddress unit_base;
  ResinStalkerCacheRecord file;

  const ResinCacheImageBlock * blocks;
  guint n_blocks;
  const ResinCacheImageLookupEntry * lookup;
  guint n_lookup_entries;
  const ResinCacheImageLink * links;
  guint n_links;
  const ResinCacheImageLateLink * late_links;
  guint n_late_links;
  gboolean writable_code;
  const ResinCachedExcludedCall * excluded_calls;
  const guint8 * cache_data;

  ResinStoreImageSpan * spans;
  guint n_spans;
  ResinStoreImageDataGroup * data_groups;
  guint n_data_groups;
  guint8 * block_flags;

  const guint8 * unit_ids;
  guint n_units;
  guint unit_generation;
  const ResinStalkerCacheUnit * units[RESIN_CACHE_IMAGE_MAX_UNITS];
  ResinAddress unit_bases[RESIN_CACHE_IMAGE_MAX_UNITS];
  const ResinStalkerCacheRegion * regions[RESIN_CACHE_IMAGE_MAX_REGIONS];
  guint64 unresolved_units;
  guint64 unresolved_regions;
};

struct _ResinStoreImageSpan
{
  guint8 * code;
  guint8 * origin;
  guint32 size;

  ResinCodeSlab code_slab;
  ResinSlowSlab slow_slab;
  ResinDataSlab pool;
};

struct _ResinCodeWriteBatch
{
  gsize page_size;
  ResinMetalArray patches;
};

#ifdef RESIN_HAVE_VACANT_IC_ENTRY
G_GNUC_INTERNAL extern ResinIcEntry _resin_vacant_ic_entry;
#endif

G_GNUC_INTERNAL void _resin_stalker_compute_pool_geometry (ResinStalker * self,
    const ResinCodeStoreKey * key, ResinPoolGeometry * geometry);

G_GNUC_INTERNAL void _resin_code_store_join (ResinStalker * stalker,
    ResinExecCtx * ctx, ResinCodeStoreKey * key);
G_GNUC_INTERNAL void _resin_code_store_leave (ResinStalker * stalker,
    ResinExecCtx * ctx);
G_GNUC_INTERNAL void _resin_code_store_unref (ResinStalker * stalker,
    ResinCodeStore * store);
G_GNUC_INTERNAL const ResinStalkerCacheUnit * _resin_code_store_find_cache_unit (
    ResinCodeStore * store, ResinExecCtx * ctx, gconstpointer real_start,
    ResinExecBlockFlags flags);
G_GNUC_INTERNAL ResinImageAdoption _resin_code_store_adopt_image_block (
    ResinCodeStore * store, ResinExecCtx * ctx, const ResinStalkerCacheUnit * unit,
    gpointer real_address, ResinExecBlock ** block);
G_GNUC_INTERNAL gboolean _resin_code_store_link (ResinCodeStore * store,
    ResinExecCtx * ctx, ResinExecBlock * from, gsize code_offset, gpointer target);
G_GNUC_INTERNAL gboolean _resin_code_store_publish_ic_entry (ResinCodeStore * store,
    ResinIcEntry ** table, ResinIcEntry * entry);
G_GNUC_INTERNAL gboolean _resin_code_store_publish_new_ic_entry (
    ResinCodeStore * store, ResinIcEntry ** table, gpointer real_start,
    gpointer code_start);
G_GNUC_INTERNAL gboolean _resin_code_store_is_shareable (ResinCodeStore * store);
#ifdef RESIN_HAVE_THREAD_AGNOSTIC_CODE
G_GNUC_INTERNAL gboolean _resin_code_store_is_thread_agnostic (
    ResinCodeStore * store);
#endif
G_GNUC_INTERNAL void _resin_code_store_unlock (ResinCodeStore * store);
G_GNUC_INTERNAL void _resin_code_store_request_summon (ResinCodeStore * store);
G_GNUC_INTERNAL void _resin_code_store_hold_departure (ResinCodeStore * store);
G_GNUC_INTERNAL void _resin_code_store_renew_departure_hold (
    ResinCodeStore * store);
G_GNUC_INTERNAL void _resin_code_store_release_departure (ResinCodeStore * store);
G_GNUC_INTERNAL gboolean _resin_code_store_is_holding_departures (
    ResinCodeStore * store);
G_GNUC_INTERNAL ResinExecBlock * _resin_code_store_lookup_image_block (
    ResinCodeStore * store, gconstpointer address);
G_GNUC_INTERNAL ResinExecBlock * _resin_code_store_lookup_block (
    ResinCodeStore * store, gconstpointer address);
G_GNUC_INTERNAL gboolean _resin_code_store_is_replacing_block (
    ResinCodeStore * store, ResinExecBlock * block, ResinExecBlock * replaced);
G_GNUC_INTERNAL gboolean _resin_code_store_contains (ResinCodeStore * store,
    gconstpointer address);
G_GNUC_INTERNAL ResinTailSlot * _resin_code_store_try_take_tail (
    ResinCodeStore * store, gconstpointer target, gsize size,
    ResinTailSlot ** spare);
G_GNUC_INTERNAL void _resin_code_store_give_back_tail (ResinCodeStore * store,
    ResinTailSlot * slot);
G_GNUC_INTERNAL gboolean _resin_code_store_has_tail_at (ResinCodeStore * store,
    gconstpointer address, gsize size);
G_GNUC_INTERNAL gboolean _resin_code_store_is_excluding_call (
    ResinCodeStore * store, gconstpointer target);
G_GNUC_INTERNAL ResinIcEntry * _resin_code_store_obtain_excluded_call_target (
    ResinCodeStore * store, gpointer target);
G_GNUC_INTERNAL void _resin_code_store_withhold_block (ResinCodeStore * store,
    ResinExecBlock * block);
G_GNUC_INTERNAL void _resin_code_store_spread_exclusive_access (
    ResinCodeStore * store, ResinExecBlock * block);
G_GNUC_INTERNAL gboolean _resin_code_store_reconsider_image_block (
    ResinCodeStore * store, ResinExecBlock * block, ResinExecCtx * ctx,
    gboolean * compiled);
G_GNUC_INTERNAL void _resin_code_store_enumerate_image_spans (
    ResinCodeStore * store, ResinFoundStalkerCacheSpanFunc func,
    gpointer user_data);
G_GNUC_INTERNAL gboolean _resin_code_store_can_enter_directly (
    ResinCodeStore * store, gconstpointer field, gconstpointer target);
G_GNUC_INTERNAL void _resin_code_store_update_field (ResinCodeStore * store,
    ResinSlab * slab, gpointer location, guint32 value, ResinFieldWriteMode mode,
    ResinCodeWriteBatch * batch);
G_GNUC_INTERNAL void _resin_code_write_batch_init (ResinCodeWriteBatch * self);
G_GNUC_INTERNAL void _resin_code_write_batch_write_code (ResinCodeWriteBatch * self,
    ResinSlab * slab, gconstpointer location, guint32 value);
G_GNUC_INTERNAL void _resin_code_write_batch_finish (ResinCodeWriteBatch * self);
G_GNUC_INTERNAL void _resin_code_store_await_activation (ResinCodeStore * store,
    ResinExecCtx * ctx, gconstpointer target);
G_GNUC_INTERNAL void _resin_code_store_forget_activation (ResinCodeStore * store,
    ResinExecCtx * ctx);
G_GNUC_INTERNAL gboolean _resin_code_store_awaits_activation_at (
    ResinCodeStore * store, gconstpointer address);
G_GNUC_INTERNAL ResinExecBlock * _resin_code_store_lookup_detached_block (
    ResinCodeStore * store, gconstpointer address);
G_GNUC_INTERNAL void _resin_code_store_add_detached_block (ResinCodeStore * store,
    ResinExecBlock * block);
G_GNUC_INTERNAL void _resin_code_store_forget_detached_block (
    ResinCodeStore * store, gconstpointer address);
G_GNUC_INTERNAL ResinIcEntry ** _resin_code_store_new_ic_table (
    ResinCodeStore * store);
G_GNUC_INTERNAL void _resin_code_store_vacate_ic_slots (ResinIcEntry ** slots,
    gsize n);
G_GNUC_INTERNAL void _resin_code_store_key_init (ResinCodeStoreKey * self,
    ResinStalker * stalker, ResinStalkerTransformer * transformer,
    ResinEventType sink_mask, ResinThreadId thread_id);
G_GNUC_INTERNAL void _resin_code_store_maybe_create_new_code_slabs (
    ResinCodeStore * store, ResinExecCtx * ctx);
G_GNUC_INTERNAL gpointer _resin_code_store_reserve_data (ResinCodeStore * store,
    gsize size);
G_GNUC_INTERNAL void _resin_code_store_maybe_create_new_data_slab (
    ResinCodeStore * store);
G_GNUC_INTERNAL void _resin_code_slab_init_scratch (ResinCodeSlab * scratch_slab,
    gsize slab_size);
G_GNUC_INTERNAL gsize _resin_code_slab_compute_entry_padding (
    ResinCodeSlab * self);
G_GNUC_INTERNAL gsize _resin_slab_available (ResinSlab * self);
G_GNUC_INTERNAL gpointer _resin_slab_end (ResinSlab * self);
G_GNUC_INTERNAL gpointer _resin_slab_cursor (ResinSlab * self);
G_GNUC_INTERNAL gpointer _resin_slab_writable (ResinSlab * self,
    gconstpointer code);
G_GNUC_INTERNAL gpointer _resin_slab_reserve (ResinSlab * self, gsize size);
G_GNUC_INTERNAL gboolean _resin_slab_list_enumerate (ResinSlab * head,
    ResinFoundRangeFunc func, gpointer user_data);
G_GNUC_INTERNAL gpointer _resin_address_map_lookup (ResinAddressMap * self,
    gconstpointer key);
G_GNUC_INTERNAL void _resin_address_map_insert (ResinAddressMap * self,
    gconstpointer key, gpointer value);
G_GNUC_INTERNAL ResinStoreRange * _resin_store_range_new (ResinStalker * stalker,
    gsize code_size);
G_GNUC_INTERNAL gpointer _resin_store_range_take_code (ResinStoreRange * self,
    gsize size);
G_GNUC_INTERNAL gpointer _resin_store_range_take_data (ResinStoreRange * self,
    gsize size);
G_GNUC_INTERNAL gboolean _resin_store_range_contains_code (ResinStoreRange * self,
    gconstpointer address);
G_GNUC_INTERNAL gboolean _resin_code_store_publish_branch_target (
    ResinCodeStore * store, ResinIcEntry ** targets, ResinIcEntry * entry);
G_GNUC_INTERNAL gsize _resin_code_store_branch_target_index (ResinCodeStore * store,
    gconstpointer real_address);
G_GNUC_INTERNAL gsize _resin_code_store_compute_branch_targets_size (
    guint index_bits);

G_GNUC_INTERNAL void _resin_exec_block_replace (ResinExecBlock * block,
    ResinExecCtx * ctx);
G_GNUC_INTERNAL void _resin_exec_block_forward (ResinExecBlock * block,
    ResinExecBlock * target);
G_GNUC_INTERNAL ResinStalkerRestoreResult _resin_exec_block_restore (
    ResinExecBlock * block, ResinExecCtx * ctx, gconstpointer cache_data,
    gsize cache_data_size);
G_GNUC_INTERNAL void _resin_exec_block_describe_cached (ResinExecBlock * block,
    gconstpointer cache_data, gsize cache_data_size,
    ResinStalkerCachedBlock * details);
G_GNUC_INTERNAL void _resin_exec_block_restore_excluded_calls (
    ResinExecBlock * block, const ResinCachedExcludedCall * calls, guint n_calls);
G_GNUC_INTERNAL gboolean _resin_exec_block_find_code_part (ResinExecBlock * block,
    ResinAddress address, ResinCodePart * part, gsize * offset);
G_GNUC_INTERNAL gpointer _resin_exec_block_get_entry (ResinExecBlock * block);
G_GNUC_INTERNAL gconstpointer _resin_exec_block_get_real_address (
    ResinExecBlock * block);
G_GNUC_INTERNAL ResinExecBlock * _resin_exec_block_build (ResinExecCtx * ctx,
    gpointer real_address, ResinExecBlockFlags flags);
G_GNUC_INTERNAL ResinExecBlock * _resin_exec_block_new (ResinExecCtx * ctx,
    gpointer real_address, ResinExecBlockFlags flags);
G_GNUC_INTERNAL gpointer _resin_exec_block_get_trampoline (ResinExecBlock * block);
G_GNUC_INTERNAL void _resin_exec_block_clear (ResinExecBlock * block);
G_GNUC_INTERNAL void _resin_exec_block_release_callouts (ResinExecBlock * block);
G_GNUC_INTERNAL void _resin_exec_block_commit (ResinExecBlock * block);
G_GNUC_INTERNAL void _resin_exec_block_invalidate (ResinExecBlock * block);
G_GNUC_INTERNAL void _resin_exec_block_update_patch_point (ResinExecBlock * block);
G_GNUC_INTERNAL gconstpointer _resin_exec_block_compute_entry_target (
    ResinExecBlock * block);
G_GNUC_INTERNAL gconstpointer _resin_exec_block_resolve_entry (
    ResinExecBlock * block, gconstpointer target);
G_GNUC_INTERNAL gpointer _resin_exec_block_get_patch_point (ResinExecBlock * block);
G_GNUC_INTERNAL gpointer _resin_exec_block_get_body (ResinExecBlock * block);
G_GNUC_INTERNAL gpointer _resin_exec_block_get_snapshot_start (
    ResinExecBlock * block);
G_GNUC_INTERNAL gboolean _resin_exec_block_matches_real_code (
    ResinExecBlock * block);
G_GNUC_INTERNAL void _resin_exec_block_add_flags (ResinExecBlock * block,
    ResinExecBlockFlags flags);
G_GNUC_INTERNAL ResinIcEntry * _resin_exec_block_get_ic_entry (
    ResinExecBlock * block);
#ifdef RESIN_HAVE_ENCODED_IC_ENTRIES
G_GNUC_INTERNAL void _resin_exec_block_encode_ic_entry (ResinExecBlock * block);
#endif
#ifdef RESIN_HAVE_UNWIND_PC_TRANSLATION
G_GNUC_INTERNAL void _resin_exec_block_add_excluded_call (ResinExecBlock * block,
    ResinAddress return_address, gsize code_offset, gpointer real_return_address);
#endif

G_GNUC_INTERNAL void _resin_store_image_load (ResinStoreImage * self,
    ResinCodeStore * store, ResinExecCtx * ctx, gconstpointer requested_address);
G_GNUC_INTERNAL void _resin_store_image_free (ResinStoreImage * self);
G_GNUC_INTERNAL gboolean _resin_store_image_find_block (ResinStoreImage * self,
    guint64 real_offset, guint * index);
G_GNUC_INTERNAL gboolean _resin_store_image_find_code (ResinStoreImage * self,
    ResinAddress offset, guint * index);
G_GNUC_INTERNAL ResinExecBlock * _resin_store_image_get_block (ResinStoreImage * self,
    guint index);
G_GNUC_INTERNAL void _resin_store_image_list_block (ResinStoreImage * self,
    guint index, ResinCodeStore * store);
G_GNUC_INTERNAL void _resin_store_image_verify_units (ResinStoreImage * self,
    ResinStalkerCache * cache);
G_GNUC_INTERNAL gboolean _resin_store_image_reconsider_block (
    ResinStoreImage * self, guint index, ResinExecCtx * ctx);
G_GNUC_INTERNAL gboolean _resin_store_image_link_late (ResinStoreImage * self,
    guint source, gsize code_offset, gpointer target, ResinCodeStore * store);
G_GNUC_INTERNAL gboolean _resin_store_image_call_verdict_holds (
    ResinCodeStore * store, ResinCachedBlockFlags flags, ResinAddress target);
G_GNUC_INTERNAL void _resin_store_image_mark_exclusive_successors (
    ResinStoreImage * self, guint index, guint depth);

G_GNUC_INTERNAL ResinCachedBlockLookup _resin_cached_block_load (ResinExecCtx * ctx,
    ResinExecBlock * block, const ResinStalkerCacheUnit * unit);
G_GNUC_INTERNAL gboolean _resin_cached_block_parse (ResinCachedBlock * self,
    gconstpointer data, gsize size);
G_GNUC_INTERNAL guint64 _resin_cached_block_measure (
    const ResinCachedBlockHeader * header);
G_GNUC_INTERNAL gboolean _resin_cached_block_is_well_formed (
    const ResinCachedBlock * self);
G_GNUC_INTERNAL ResinExecBlockFlags _resin_cached_block_flags_to_mode (
    guint32 flags);
G_GNUC_INTERNAL guint32 _resin_cached_block_flags_from_mode (
    ResinExecBlockFlags mode);
G_GNUC_INTERNAL gboolean _resin_cached_block_owns_slot (
    const ResinCachedBlock * self, guint fixup_index);
G_GNUC_INTERNAL gboolean _resin_cached_fixup_form_suits_target (
    const ResinCachedFixup * self);
G_GNUC_INTERNAL gboolean _resin_cached_fixup_is_slot (
    const ResinCachedFixup * self);
G_GNUC_INTERNAL guint _resin_cached_fixup_get_slot_kind (
    const ResinCachedFixup * self);
G_GNUC_INTERNAL guint _resin_cached_fixup_measure (const ResinCachedFixup * self);

G_GNUC_INTERNAL void _resin_block_recorder_start (ResinBlockRecorder * self,
    const ResinStalkerCacheUnit * unit);
G_GNUC_INTERNAL void _resin_block_recorder_note_callout (ResinBlockRecorder * self,
    ResinAddress location, const ResinCalloutEntry * entry);
G_GNUC_INTERNAL gboolean _resin_block_recorder_note_address (
    ResinBlockRecorder * self, ResinAddress location, ResinAddress value);
G_GNUC_INTERNAL void _resin_block_recorder_note_call_check (
    ResinBlockRecorder * self, gconstpointer target, gboolean is_excluded);
G_GNUC_INTERNAL void _resin_block_recorder_note_link (ResinBlockRecorder * self,
    ResinExecBlock * block, ResinAddress field, gconstpointer target);
G_GNUC_INTERNAL void _resin_block_recorder_note_ic_table (ResinBlockRecorder * self,
    ResinIcEntry ** table);
G_GNUC_INTERNAL void _resin_block_recorder_set_cache_data (
    ResinBlockRecorder * self, gconstpointer data, gsize size);
G_GNUC_INTERNAL void _resin_block_recorder_mark_uncacheable (
    ResinBlockRecorder * self);
G_GNUC_INTERNAL void _resin_block_recorder_begin_kept_instruction (
    ResinBlockRecorder * self);
G_GNUC_INTERNAL void _resin_block_recorder_end_kept_instruction (
    ResinBlockRecorder * self);
G_GNUC_INTERNAL gboolean _resin_block_recorder_find_uncacheable_address (
    ResinBlockRecorder * self, ResinAddress * address);
G_GNUC_INTERNAL void _resin_block_recorder_finish (ResinBlockRecorder * self,
    ResinExecBlock * block);
G_GNUC_INTERNAL void _resin_block_recorder_maybe_store (ResinBlockRecorder * self,
    ResinExecBlock * block);

G_END_DECLS

#endif
