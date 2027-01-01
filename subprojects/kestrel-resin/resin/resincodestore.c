/*
 * Copyright (C) 2014-2026 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#include "resincodestore-priv.h"

#include "resinmemory-priv.h"

#include <stdlib.h>
#include <string.h>

#define RESIN_DATA_BLOCK_MIN_CAPACITY (sizeof (ResinExecBlock) + 1024)
#define RESIN_DEPARTURE_HOLD_MSEC 100
#ifdef RESIN_STALKER_EXCLUDED_CALL_RETURN_INDEX_BITS
# define RESIN_EXCLUDED_CALL_RETURNS_SIZE \
    (((gsize) 1 << RESIN_STALKER_EXCLUDED_CALL_RETURN_INDEX_BITS) * \
     sizeof (ResinExcludedCallReturn *))
#endif

static ResinCodeStore * resin_code_store_find_shared (ResinStalker * stalker,
    const ResinCodeStoreKey * key);
static ResinCodeStore * resin_code_store_new (ResinStalker * stalker,
    ResinCodeStoreKey * key, ResinExecCtx * owner);
static void resin_code_store_setup_cache (ResinCodeStore * store);
static ResinCodeSlab * resin_code_store_add_code_slab (ResinCodeStore * store,
    ResinCodeSlab * code_slab);
static ResinSlowSlab * resin_code_store_add_slow_slab (ResinCodeStore * store,
    ResinSlowSlab * slow_slab);
static ResinDataSlab * resin_code_store_add_data_slab (ResinCodeStore * store,
    ResinDataSlab * data_slab);
static void resin_code_store_write_helpers (ResinCodeStore * store,
    ResinExecCtx * ctx);
static void resin_code_store_dispose (ResinCodeStore * store);
static void resin_code_store_clear_image_blocks (ResinCodeStore * store);
static void resin_code_store_free (ResinCodeStore * store);
static void resin_code_store_teardown_cache (ResinCodeStore * store);
static void resin_code_store_try_summon (ResinCodeStore * store);
static void resin_code_store_summon_blocks (ResinCodeStore * store);
static void resin_code_store_summon_blocks_on_thread (ResinThreadId thread_id,
    ResinCpuContext * cpu_context, gpointer user_data);
static void resin_code_store_patch_summons (ResinCodeStore * store);
static void resin_code_store_start_departure_hold_clock (ResinCodeStore * store);
static void resin_code_store_ensure_data_capacity (ResinCodeStore * store,
    gsize size);
static void resin_code_store_summon_image_blocks (ResinCodeStore * store);
static ResinStoreImage * resin_code_store_find_image_block (ResinCodeStore * store,
    gconstpointer address, guint * index);
static gboolean resin_tail_slot_can_reach (gconstpointer code, gsize size,
    gconstpointer target);
static gboolean resin_code_store_is_excluding (ResinCodeStore * store,
    gconstpointer address);
static gboolean resin_code_store_has_exclusions (ResinCodeStore * store);
static gboolean resin_code_store_ic_table_contains (ResinCodeStore * store,
    ResinIcEntry ** table, gconstpointer real_start);
static void resin_code_store_insert_ic_entry (ResinCodeStore * store,
    ResinIcEntry ** table, ResinIcEntry * entry);
static gpointer resin_code_store_write_far_link_stub (ResinCodeStore * store,
    ResinExecCtx * ctx, gconstpointer link_site, gpointer target);
static void resin_code_store_patch_field (ResinCodeStore * store, ResinSlab * slab,
    gpointer location, guint32 value);
static void resin_code_store_write_field (ResinCodeStore * store, ResinSlab * slab,
    gpointer location, guint32 value);
static void resin_code_store_write_code (ResinSlab * slab, gconstpointer location,
    guint32 value);
static void resin_code_store_update_entries_at (ResinCodeStore * store,
    gconstpointer address);
static gpointer resin_code_store_take_data (ResinCodeStore * store, gsize size);
static void resin_code_store_add_range (ResinCodeStore * store,
    gsize min_code_size);
static gpointer resin_code_store_take_code (ResinCodeStore * store, gsize size);
static gboolean resin_code_store_is_foreign_libresin (ResinCodeStore * store,
    const ResinStalkerCacheUnit * unit);
static ResinStoreImage * resin_code_store_obtain_image (ResinCodeStore * store,
    ResinExecCtx * ctx, const ResinStalkerCacheUnit * unit,
    gconstpointer requested_address);
static gboolean resin_code_store_key_is_shareable (const ResinCodeStoreKey * self,
    ResinStalker * stalker);
static void resin_code_store_key_clear (ResinCodeStoreKey * self);
static gboolean resin_code_store_key_equals (const ResinCodeStoreKey * self,
    const ResinCodeStoreKey * other);
static gboolean resin_code_store_key_cache_regions_equal (
    const ResinStalkerCacheRegion * a, guint n_a, const ResinStalkerCacheRegion * b,
    guint n_b);
static gboolean resin_code_store_key_exclusions_equal (const ResinMemoryRange * a,
    guint n_a, const ResinMemoryRange * b, guint n_b);
static gint resin_code_store_key_classify_trust (gint trust_threshold);
static void resin_store_range_commit (gpointer address, gsize size,
    ResinPageProtection prot);
static void resin_store_range_free (ResinStoreRange * self);
static void resin_data_slab_init (ResinDataSlab * data_slab, gsize slab_size);
static ResinDataSlab * resin_data_slab_new (ResinCodeStore * store, gsize slab_size);
static void resin_code_slab_init (ResinCodeSlab * code_slab, gsize slab_size,
    gssize writable_delta, ResinDataSlab * pool, ResinStalker * stalker);
static ResinCodeSlab * resin_code_slab_new (ResinCodeStore * store);
static void resin_slow_slab_init (ResinSlowSlab * slow_slab, gsize slab_size,
    gssize writable_delta, ResinDataSlab * pool, ResinStalker * stalker);
static void resin_address_map_init (ResinAddressMap * self, ResinCodeStore * store);
static ResinAddressMapEntry * resin_address_map_find (ResinAddressMap * self,
    gconstpointer key);
static gsize resin_address_map_hash (ResinAddressMap * self, gconstpointer key);
static void resin_address_map_grow (ResinAddressMap * self);
static ResinAddressMapEntry * resin_address_map_new_entry (ResinAddressMap * self);
static gpointer resin_slab_try_reserve (ResinSlab * self, gsize size);
static gpointer resin_slab_start (ResinSlab * self);
static void resin_slab_init (ResinSlab * slab, gsize slab_size, gsize header_size);
static gint resin_compare_code_patches (gconstpointer a, gconstpointer b);
static gpointer resin_code_write_batch_find_page (ResinCodeWriteBatch * self,
    const ResinStalkerCacheCodePatch * patch);
static void resin_code_write_batch_queue (ResinCodeWriteBatch * self,
    gconstpointer location, guint32 value);

#ifdef RESIN_HAVE_VACANT_IC_ENTRY
ResinIcEntry _resin_vacant_ic_entry = { GSIZE_TO_POINTER (G_MAXSIZE), NULL };
#endif

void
_resin_code_store_join (ResinStalker * stalker,
                      ResinExecCtx * ctx,
                      ResinCodeStoreKey * key)
{
  ResinCodeStore * store;
  gboolean shareable;

  shareable = resin_code_store_key_is_shareable (key, stalker);

  RESIN_STALKER_LOCK (stalker);

  store = shareable ? resin_code_store_find_shared (stalker, key) : NULL;
  if (store != NULL)
  {
    store->ref_count++;
    ctx->store = store;

    resin_code_store_key_clear (key);
  }
  else
  {
    store = resin_code_store_new (stalker, key, shareable ? NULL : ctx);
    ctx->store = store;

    resin_code_store_write_helpers (store, ctx);

    if (shareable)
      stalker->shared_stores = g_slist_prepend (stalker->shared_stores, store);
  }

  RESIN_STALKER_UNLOCK (stalker);
}

static ResinCodeStore *
resin_code_store_find_shared (ResinStalker * stalker,
                            const ResinCodeStoreKey * key)
{
  GSList * cur;

  for (cur = stalker->shared_stores; cur != NULL; cur = cur->next)
  {
    ResinCodeStore * store = cur->data;

    if (resin_code_store_key_equals (&store->key, key))
      return store;
  }

  return NULL;
}

static ResinCodeStore *
resin_code_store_new (ResinStalker * stalker,
                    ResinCodeStoreKey * key,
                    ResinExecCtx * owner)
{
  ResinCodeStore * store;
  ResinPoolGeometry pool_geometry;
  goffset slow_slab_offset, scratch_slab_offset;
  ResinStoreRange * range;
  guint8 * base;
  ResinDataSlab * pool_slab;
  ResinCodeSlab * code_slab;
  ResinSlowSlab * slow_slab;

  _resin_stalker_compute_pool_geometry (stalker, key, &pool_geometry);
  slow_slab_offset = stalker->pool_slab_offset + pool_geometry.initial_size;
  scratch_slab_offset = slow_slab_offset + stalker->slow_slab_size_initial;

  range = _resin_store_range_new (stalker, (owner == NULL)
      ? stalker->shared_code_range_size
      : stalker->private_code_range_size);
  base = _resin_store_range_take_code (range,
      scratch_slab_offset + stalker->scratch_slab_size);

  store = (ResinCodeStore *) base;

  store->stalker = g_object_ref (stalker);
  store->key = *key;
  store->owner = owner;
  store->ref_count = 1;
  store->ctx_slot = &_resin_stalker_exec_ctx_slot;

  _resin_code_store_writers_init (&store->writers, stalker, key);

  store->transform_block_impl =
      RESIN_STALKER_TRANSFORMER_GET_IFACE (key->transformer)->transform_block;
  store->branch_target_index_bits = (owner == NULL)
      ? RESIN_STALKER_SHARED_BRANCH_TARGET_INDEX_BITS
      : RESIN_STALKER_PRIVATE_BRANCH_TARGET_INDEX_BITS;
  store->range = range;
  store->unit_size = stalker->code_slab_size_dynamic +
      pool_geometry.dynamic_size + stalker->slow_slab_size_dynamic;
  store->pool_slab_size_dynamic = pool_geometry.dynamic_size;
  store->block_pool_reserve = pool_geometry.block_reserve;
  resin_code_store_setup_cache (store);

  resin_spinlock_init (&store->code_lock);

  pool_slab = (ResinDataSlab *) (base + stalker->pool_slab_offset);
  resin_data_slab_init (pool_slab, pool_geometry.initial_size);

  code_slab = (ResinCodeSlab *) (base + stalker->code_slab_offset);
  resin_code_slab_init (code_slab, stalker->code_slab_size_initial,
      range->writable_delta, pool_slab, stalker);
  resin_code_store_add_code_slab (store, code_slab);

  slow_slab = (ResinSlowSlab *) (base + slow_slab_offset);
  resin_slow_slab_init (slow_slab, stalker->slow_slab_size_initial,
      range->writable_delta, pool_slab, stalker);
  resin_code_store_add_slow_slab (store, slow_slab);

  resin_code_store_add_data_slab (store,
      resin_data_slab_new (store, stalker->data_slab_size_initial));

  store->scratch_slab = (ResinCodeSlab *) (base + scratch_slab_offset);
  _resin_code_slab_init_scratch (store->scratch_slab, stalker->scratch_slab_size);

  resin_address_map_init (&store->mappings, store);
  resin_address_map_init (&store->detached_blocks, store);
  store->branch_targets = resin_memory_allocate (NULL,
      _resin_code_store_compute_branch_targets_size (
        store->branch_target_index_bits),
      stalker->page_size, RESIN_PAGE_RW);
  _resin_code_store_vacate_ic_slots (store->branch_targets,
      ((gsize) 1 << store->branch_target_index_bits) + 1);
  resin_address_map_init (&store->excluded_call_targets, store);
#ifdef RESIN_STALKER_EXCLUDED_CALL_RETURN_INDEX_BITS
  store->excluded_call_returns = resin_memory_allocate (NULL,
      RESIN_EXCLUDED_CALL_RETURNS_SIZE, stalker->page_size, RESIN_PAGE_RW);
#endif

  resin_metal_array_init (&store->pending_activations,
      sizeof (ResinPendingActivation));
  store->tails = NULL;
  store->free_tails = NULL;

#ifdef RESIN_HAVE_UNWIND_PC_TRANSLATION
  resin_address_map_init (&store->excluded_calls, store);
#endif

  return store;
}

static void
resin_code_store_setup_cache (ResinCodeStore * store)
{
  ResinCodeStoreKey * key = &store->key;
  ResinBlockRecorder * recorder = &store->recorder;
  ResinStalker * stalker = store->stalker;
  const ResinStalkerCacheUnit * libresin;
  ResinCacheRecipe recipe;
  guint i;
  GByteArray * recipe_bytes;

  store->cache = NULL;
  recorder->store = store;
  recorder->active = FALSE;

  if (key->cache == NULL || key->cache_key == NULL)
    return;

  libresin = _resin_stalker_cache_get_own_unit (key->cache);

  memset (&recipe, 0, sizeof (recipe));
  recipe.format_version = RESIN_CACHED_BLOCK_FORMAT_VERSION;
  recipe.cpu_type = RESIN_STALKER_CPU_TYPE;
  recipe.code_version = RESIN_STALKER_CODE_VERSION;
  memcpy (recipe.libresin_id, libresin->id, sizeof (recipe.libresin_id));
  recipe.sink_mask = key->sink_mask & ~RESIN_COMPILE;
  recipe.user_data_use = key->user_data_use;
  recipe.ic_entries = stalker->ic_entries;
  recipe.branch_target_index_bits = store->branch_target_index_bits;
  recipe.trust_class = key->trust_class;
  recipe.code_features = _resin_stalker_query_code_features (stalker);
  recipe.n_exec_ctx_cells = store->ctx_slot->n_cells;
  for (i = 0; i != store->ctx_slot->n_cells; i++)
    recipe.exec_ctx_cells[i] = store->ctx_slot->cells[i].layout;
  recipe.recompile_impl_offset =
      resin_strip_code_address (_resin_stalker_get_recompile_impl ()) -
      libresin->base;
  recipe.image_span_size =
      MIN (stalker->cache_image_span_size, store->range->code_size);
  recipe.image_data_group_size =
      (recipe.image_span_size / 2) - stalker->range_header_size;

  recipe_bytes = g_byte_array_new ();
  g_byte_array_append (recipe_bytes, (const guint8 *) &recipe,
      sizeof (recipe));
  g_byte_array_append (recipe_bytes, (const guint8 *) key->cache_key,
      strlen (key->cache_key));

  store->cache = key->cache;
  store->cache_recipe = _resin_stalker_cache_obtain_recipe (key->cache,
      recipe_bytes->data, recipe_bytes->len,
      _resin_cache_image_builder_build_image);
  store->images = resin_metal_hash_table_new_full (NULL, NULL, NULL,
      (GDestroyNotify) _resin_store_image_free);

  g_byte_array_unref (recipe_bytes);

  _resin_code_store_writers_init_logs (&store->writers);
  resin_metal_array_init (&recorder->references, sizeof (ResinCodeReference));
  resin_metal_array_init (&recorder->kept_references, sizeof (ResinCodeReference));
  resin_metal_array_init (&recorder->ic_tables, sizeof (ResinIcEntry **));
  resin_metal_array_init (&recorder->excluded_calls,
      sizeof (ResinCachedExcludedCall));
  resin_metal_array_init (&recorder->links, sizeof (ResinCachedLink));
  resin_metal_array_init (&recorder->data_ranges, sizeof (ResinCachedDataRange));
  resin_metal_array_init (&recorder->cache_data, sizeof (guint8));
  resin_metal_array_init (&recorder->fixups, sizeof (ResinCachedFixup));
  resin_metal_array_init (&recorder->units, sizeof (ResinStalkerCacheUnit *));
  resin_metal_array_init (&recorder->regions, sizeof (guint));
  resin_metal_array_init (&recorder->record, sizeof (guint8));
}

static ResinCodeSlab *
resin_code_store_add_code_slab (ResinCodeStore * store,
                              ResinCodeSlab * code_slab)
{
  code_slab->slab.next = &store->code_slab->slab;
  g_atomic_pointer_set (&store->code_slab, code_slab);
  return code_slab;
}

static ResinSlowSlab *
resin_code_store_add_slow_slab (ResinCodeStore * store,
                              ResinSlowSlab * slow_slab)
{
  slow_slab->slab.next = &store->slow_slab->slab;
  g_atomic_pointer_set (&store->slow_slab, slow_slab);
  return slow_slab;
}

static ResinDataSlab *
resin_code_store_add_data_slab (ResinCodeStore * store,
                              ResinDataSlab * data_slab)
{
  data_slab->slab.next = &store->data_slab->slab;
  g_atomic_pointer_set (&store->data_slab, data_slab);
  return data_slab;
}

gsize
_resin_code_store_compute_branch_targets_size (guint index_bits)
{
  return RESIN_ALIGN_SIZE ((((gsize) 1 << index_bits) + 1) *
      sizeof (ResinIcEntry *), resin_query_page_size ());
}

static void
resin_code_store_write_helpers (ResinCodeStore * store,
                              ResinExecCtx * ctx)
{
  ResinCodeSlab * code_slab = store->code_slab;
  ResinSlab * slab = &code_slab->slab;
  guint i;

  for (i = 0; i != RESIN_STALKER_N_HELPERS; i++)
  {
    gpointer start = _resin_slab_cursor (slab);
    gsize size;

    _resin_stalker_thaw (store->stalker, start, _resin_slab_available (slab));

    size = _resin_exec_ctx_put_helper (ctx, i, code_slab, start);
    store->helpers[i] = (size != 0) ? start : NULL;

    _resin_stalker_freeze (store->stalker, start, size);
    _resin_slab_reserve (slab, size);
  }

  for (i = 0; i != RESIN_STALKER_N_INVALIDATORS; i++)
  {
    gpointer invalidator = store->helpers[RESIN_STALKER_FIRST_INVALIDATOR + i];

    code_slab->invalidators[i] = invalidator;
    store->slow_slab->invalidators[i] = invalidator;
  }
}

void
_resin_code_store_leave (ResinStalker * stalker,
                       ResinExecCtx * ctx)
{
  _resin_code_store_unref (stalker, ctx->store);
}

void
_resin_code_store_unref (ResinStalker * stalker,
                       ResinCodeStore * store)
{
  gboolean was_last_user;

  RESIN_STALKER_LOCK (stalker);

  was_last_user = --store->ref_count == 0;
  if (was_last_user && store->owner == NULL)
    stalker->shared_stores = g_slist_remove (stalker->shared_stores, store);

  RESIN_STALKER_UNLOCK (stalker);

  if (!was_last_user)
    return;

  resin_code_store_dispose (store);
  resin_code_store_free (store);
}

static void
resin_code_store_dispose (ResinCodeStore * store)
{
  ResinStalker * stalker = store->stalker;
  ResinSlab * slab;
  ResinExecBlock * block;

  for (slab = &store->code_slab->slab; slab != NULL; slab = slab->next)
  {
    _resin_stalker_thaw (stalker, resin_slab_start (slab), slab->offset);
  }

  for (slab = &store->slow_slab->slab; slab != NULL; slab = slab->next)
  {
    _resin_stalker_thaw (stalker, resin_slab_start (slab), slab->offset);
  }

  for (block = store->block_list; block != NULL; block = block->next)
  {
    _resin_exec_block_clear (block);
  }

  resin_code_store_clear_image_blocks (store);
}

static void
resin_code_store_clear_image_blocks (ResinCodeStore * store)
{
  ResinMetalHashTableIter iter;
  ResinStoreImage * image;

  if (store->cache == NULL)
    return;

  resin_metal_hash_table_iter_init (&iter, store->images);
  while (resin_metal_hash_table_iter_next (&iter, NULL, (gpointer *) &image))
  {
    guint i;

    if (image->spans == NULL)
      continue;

    for (i = 0; i != image->n_blocks; i++)
      _resin_exec_block_clear (_resin_store_image_get_block (image, i));
  }
}

static void
resin_code_store_free (ResinCodeStore * store)
{
  ResinStalker * stalker = store->stalker;
  ResinStoreRange * range;

  resin_code_store_teardown_cache (store);

  resin_code_store_key_clear (&store->key);

  resin_metal_array_free (&store->pending_activations);

  while (store->tails != NULL)
  {
    ResinTailSlot * slot = store->tails;

    store->tails = slot->sibling;
    g_free (slot);
  }

  _resin_code_store_writers_clear (&store->writers);

  resin_memory_free (store->branch_targets,
      _resin_code_store_compute_branch_targets_size (
        store->branch_target_index_bits));
#ifdef RESIN_STALKER_EXCLUDED_CALL_RETURN_INDEX_BITS
  resin_memory_free (store->excluded_call_returns,
      RESIN_EXCLUDED_CALL_RETURNS_SIZE);
#endif

  range = store->range;
  while (range != NULL)
  {
    ResinStoreRange * next = range->next;
    resin_store_range_free (range);
    range = next;
  }

  g_object_unref (stalker);
}

static void
resin_code_store_teardown_cache (ResinCodeStore * store)
{
  ResinBlockRecorder * recorder = &store->recorder;

  if (store->cache == NULL)
    return;

  resin_metal_array_free (&recorder->record);
  resin_metal_array_free (&recorder->regions);
  resin_metal_array_free (&recorder->units);
  resin_metal_array_free (&recorder->fixups);
  resin_metal_array_free (&recorder->cache_data);
  resin_metal_array_free (&recorder->data_ranges);
  resin_metal_array_free (&recorder->links);
  resin_metal_array_free (&recorder->excluded_calls);
  resin_metal_array_free (&recorder->ic_tables);
  resin_metal_array_free (&recorder->kept_references);
  resin_metal_array_free (&recorder->references);
  _resin_code_store_writers_clear_logs (&store->writers);

  resin_metal_hash_table_unref (store->images);

  _resin_stalker_cache_flush (store->cache);
  store->cache = NULL;
}

gboolean
_resin_code_store_is_shareable (ResinCodeStore * store)
{
  return store->owner == NULL;
}

#ifdef RESIN_HAVE_THREAD_AGNOSTIC_CODE
gboolean
_resin_code_store_is_thread_agnostic (ResinCodeStore * store)
{
  if (store->cache != NULL)
    return TRUE;

  return _resin_code_store_is_shareable (store);
}
#endif

void
_resin_code_store_unlock (ResinCodeStore * store)
{
  resin_spinlock_release (&store->code_lock);

  if (g_atomic_int_get (&store->summon_requested))
    resin_code_store_try_summon (store);
}

static void
resin_code_store_try_summon (ResinCodeStore * store)
{
  if (!resin_spinlock_try_acquire (&store->code_lock))
    return;

  if (g_atomic_int_compare_and_exchange (&store->summon_requested, TRUE,
        FALSE))
  {
    resin_code_store_summon_blocks (store);
  }

  resin_spinlock_release (&store->code_lock);
}

static void
resin_code_store_summon_blocks (ResinCodeStore * store)
{
  ResinExecCtx * owner = store->owner;

  if (owner != NULL &&
      owner->thread_id != resin_process_get_current_thread_id ())
  {
    resin_process_modify_thread (owner->thread_id,
        resin_code_store_summon_blocks_on_thread, store,
        RESIN_MODIFY_THREAD_FLAGS_NONE);
  }
  else
  {
    resin_code_store_patch_summons (store);
  }
}

static void
resin_code_store_summon_blocks_on_thread (ResinThreadId thread_id,
                                        ResinCpuContext * cpu_context,
                                        gpointer user_data)
{
  ResinCodeStore * store = user_data;

  resin_code_store_patch_summons (store);
}

static void
resin_code_store_patch_summons (ResinCodeStore * store)
{
  ResinExecBlock * block;
  ResinSlab * slab;

  resin_code_store_summon_image_blocks (store);

  for (block = store->block_list; block != NULL; block = block->next)
  {
    _resin_exec_block_route_entry (block, _resin_exec_block_get_trampoline (block),
        RESIN_FIELD_WRITE_THAW, NULL);
  }

  for (slab = &store->code_slab->slab; slab != NULL; slab = slab->next)
    _resin_stalker_freeze (store->stalker, resin_slab_start (slab), slab->offset);

  resin_code_store_start_departure_hold_clock (store);
}

static void
resin_code_store_start_departure_hold_clock (ResinCodeStore * store)
{
  gint unsummoned;

  unsummoned = g_atomic_int_get (&store->unsummoned_departure_holds);
  if (unsummoned == 0)
    return;

  g_atomic_int_set (&store->departure_hold_expiry,
      (guint) (g_get_monotonic_time () / 1000) + RESIN_DEPARTURE_HOLD_MSEC);
  g_atomic_int_add (&store->unsummoned_departure_holds, -unsummoned);
}

static void
resin_code_store_summon_image_blocks (ResinCodeStore * store)
{
  ResinCodeWriteBatch batch;
  ResinMetalHashTableIter iter;
  ResinStoreImage * image;

  if (store->cache == NULL)
    return;

  _resin_code_write_batch_init (&batch);

  resin_metal_hash_table_iter_init (&iter, store->images);
  while (resin_metal_hash_table_iter_next (&iter, NULL, (gpointer *) &image))
  {
    guint i;

    if (image->spans == NULL)
      continue;

    for (i = 0; i != image->n_blocks; i++)
    {
      ResinExecBlock * block = _resin_store_image_get_block (image, i);

      _resin_exec_block_route_entry (block,
          _resin_exec_block_get_trampoline (block), RESIN_FIELD_WRITE_THAW,
          &batch);
    }
  }

  _resin_code_write_batch_finish (&batch);
}

void
_resin_code_store_request_summon (ResinCodeStore * store)
{
  g_atomic_int_set (&store->summon_requested, TRUE);

  resin_code_store_try_summon (store);
}

void
_resin_code_store_hold_departure (ResinCodeStore * store)
{
  _resin_code_store_renew_departure_hold (store);
  g_atomic_int_inc (&store->held_departures);
}

void
_resin_code_store_renew_departure_hold (ResinCodeStore * store)
{
  g_atomic_int_inc (&store->unsummoned_departure_holds);
}

void
_resin_code_store_release_departure (ResinCodeStore * store)
{
  g_atomic_int_dec_and_test (&store->held_departures);
}

gboolean
_resin_code_store_is_holding_departures (ResinCodeStore * store)
{
  guint expiry, now;

  if (g_atomic_int_get (&store->held_departures) == 0)
    return FALSE;

  if (g_atomic_int_get (&store->unsummoned_departure_holds) != 0)
    return TRUE;

  expiry = g_atomic_int_get (&store->departure_hold_expiry);
  now = g_get_monotonic_time () / 1000;

  return (gint) (expiry - now) > 0;
}

void
_resin_code_store_maybe_create_new_code_slabs (ResinCodeStore * store,
                                             ResinExecCtx * ctx)
{
  gsize code_available, pool_available, slow_available;
  gboolean enough_code, enough_pool, enough_slow;

  code_available = _resin_slab_available (&store->code_slab->slab);
  pool_available = _resin_slab_available (&store->code_slab->pool->slab);
  slow_available = _resin_slab_available (&store->slow_slab->slab);

  /*
   * Whilst we don't write the inline cache entry into the code slab any more,
   * we do write an unrolled loop which walks the table looking for the right
   * entry, so we need to ensure we have some extra space for that anyway.
   */
  enough_code = code_available >=
      _resin_code_slab_compute_entry_padding (store->code_slab) +
      RESIN_STALKER_TRAMPOLINE_SIZE +
      RESIN_STALKER_BLOCK_WORST_CASE_CAPACITY +
      _resin_stalker_get_ic_entry_size (store->stalker);
  enough_pool = pool_available >= store->block_pool_reserve;
  enough_slow = slow_available >= RESIN_STALKER_BLOCK_WORST_CASE_CAPACITY;
  if (enough_code && enough_pool && enough_slow)
    return;

  resin_code_store_add_code_slab (store, resin_code_slab_new (store));
  resin_code_store_add_slow_slab (store,
      _resin_slab_end (&store->code_slab->pool->slab));

  resin_code_store_write_helpers (store, ctx);
}

gpointer
_resin_code_store_reserve_data (ResinCodeStore * store,
                              gsize size)
{
  resin_code_store_ensure_data_capacity (store, size);

  return _resin_slab_reserve (&store->data_slab->slab, size);
}

void
_resin_code_store_maybe_create_new_data_slab (ResinCodeStore * store)
{
  resin_code_store_ensure_data_capacity (store, 0);
}

static void
resin_code_store_ensure_data_capacity (ResinCodeStore * store,
                                     gsize size)
{
  ResinDataSlab * data_slab = store->data_slab;
  gsize data_available;

  data_available = _resin_slab_available (&data_slab->slab);

  if (data_available >= size + RESIN_DATA_BLOCK_MIN_CAPACITY +
      _resin_stalker_get_ic_entry_size (store->stalker))
    return;

  resin_code_store_add_data_slab (store,
      resin_data_slab_new (store, store->stalker->data_slab_size_dynamic));
}

ResinExecBlock *
_resin_code_store_lookup_block (ResinCodeStore * store,
                              gconstpointer address)
{
  ResinExecBlock * block;

  block = _resin_address_map_lookup (&store->mappings, address);
  if (block == NULL)
    block = _resin_code_store_lookup_image_block (store, address);

  return block;
}

ResinExecBlock *
_resin_code_store_lookup_image_block (ResinCodeStore * store,
                                    gconstpointer address)
{
  ResinStoreImage * image;
  guint index;

  image = resin_code_store_find_image_block (store, address, &index);
  if (image == NULL)
    return NULL;

  return _resin_store_image_get_block (image, index);
}

static ResinStoreImage *
resin_code_store_find_image_block (ResinCodeStore * store,
                                 gconstpointer address,
                                 guint * index)
{
  const ResinStalkerCacheUnit * unit;
  ResinStoreImage * image;

  if (store->cache == NULL)
    return NULL;

  unit = _resin_stalker_cache_find_unit (store->cache, RESIN_ADDRESS (address));
  if (unit == NULL)
    return NULL;

  image = resin_metal_hash_table_lookup (store->images, unit);
  if (image == NULL || image->spans == NULL || unit->base != image->unit_base)
    return NULL;

  if (!_resin_store_image_find_code (image, RESIN_ADDRESS (address) - unit->base,
      index))
  {
    return NULL;
  }

  return image;
}

gboolean
_resin_code_store_is_replacing_block (ResinCodeStore * store,
                                    ResinExecBlock * block,
                                    ResinExecBlock * replaced)
{
  if (_resin_address_map_lookup (&store->mappings,
        _resin_exec_block_get_real_address (block)) != NULL)
  {
    return TRUE;
  }

  return replaced != NULL &&
      _resin_code_store_lookup_image_block (store,
          _resin_exec_block_get_real_address (block)) ==
          replaced;
}

gboolean
_resin_code_store_contains (ResinCodeStore * store,
                          gconstpointer address)
{
  ResinStoreRange * range;

  for (range = g_atomic_pointer_get (&store->range);
      range != NULL;
      range = range->next)
  {
    if (_resin_store_range_contains_code (range, address))
      return TRUE;
  }

  return FALSE;
}

ResinTailSlot *
_resin_code_store_try_take_tail (ResinCodeStore * store,
                               gconstpointer target,
                               gsize size,
                               ResinTailSlot ** spare)
{
  ResinTailSlot ** link, * slot;
  ResinSlab * slab;

  for (link = &store->free_tails; *link != NULL; link = &(*link)->next)
  {
    slot = *link;

    if (resin_tail_slot_can_reach (slot->code, size, target))
    {
      *link = slot->next;
      return slot;
    }
  }

  for (slab = &store->code_slab->slab; slab != NULL; slab = slab->next)
  {
    ResinCodeSlab * code_slab = (ResinCodeSlab *) slab;
    guint8 * cursor = _resin_slab_cursor (slab);
    gsize padding = RESIN_ALIGN_SIZE (GPOINTER_TO_SIZE (cursor), 8) -
        GPOINTER_TO_SIZE (cursor);

    if (_resin_slab_available (slab) < padding + size ||
        _resin_slab_available (&code_slab->pool->slab) < padding + size ||
        !resin_tail_slot_can_reach (cursor + padding, size, target))
    {
      continue;
    }

    slot = g_steal_pointer (spare);
    slot->next = NULL;
    slot->sibling = store->tails;
    slot->code = (guint8 *) _resin_slab_reserve (slab, padding + size) + padding;
    slot->writable_delta = slab->writable_delta;
    store->tails = slot;

    return slot;
  }

  return NULL;
}

static gboolean
resin_tail_slot_can_reach (gconstpointer code,
                         gsize size,
                         gconstpointer target)
{
  return _resin_stalker_can_jump (RESIN_ADDRESS (code), RESIN_ADDRESS (target)) &&
      _resin_stalker_can_jump (RESIN_ADDRESS (code) + size, RESIN_ADDRESS (target));
}

void
_resin_code_store_give_back_tail (ResinCodeStore * store,
                                ResinTailSlot * slot)
{
  resin_spinlock_acquire (&store->code_lock);
  slot->next = store->free_tails;
  store->free_tails = slot;
  resin_spinlock_release (&store->code_lock);
}

gboolean
_resin_code_store_has_tail_at (ResinCodeStore * store,
                             gconstpointer address,
                             gsize size)
{
  ResinTailSlot * slot;

  for (slot = store->tails; slot != NULL; slot = slot->sibling)
  {
    if ((const guint8 *) address >= (const guint8 *) slot->code &&
        (const guint8 *) address < (const guint8 *) slot->code + size)
    {
      return TRUE;
    }
  }

  return FALSE;
}

gboolean
_resin_code_store_is_excluding_call (ResinCodeStore * store,
                                   gconstpointer target)
{
  gpointer stub_target;

  if (!resin_code_store_has_exclusions (store))
    return FALSE;

  stub_target = resin_strip_code_pointer (
      _resin_stalker_resolve_indirect_jump (target));
  if (stub_target != NULL)
    return resin_code_store_is_excluding (store, stub_target);

  return resin_code_store_is_excluding (store, target);
}

static gboolean
resin_code_store_is_excluding (ResinCodeStore * store,
                             gconstpointer address)
{
  guint i;

  if (_resin_stalker_is_excluding (store->stalker, address))
    return TRUE;

  for (i = 0; i != store->key.n_exclusions; i++)
  {
    if (RESIN_MEMORY_RANGE_INCLUDES (&store->key.exclusions[i],
        RESIN_ADDRESS (address)))
    {
      return TRUE;
    }
  }

  return FALSE;
}

static gboolean
resin_code_store_has_exclusions (ResinCodeStore * store)
{
  return store->stalker->exclusions->len != 0 || store->key.n_exclusions != 0;
}

ResinIcEntry *
_resin_code_store_obtain_excluded_call_target (ResinCodeStore * store,
                                             gpointer target)
{
  ResinIcEntry * entry;

  resin_spinlock_acquire (&store->code_lock);

  entry = _resin_address_map_lookup (&store->excluded_call_targets, target);
  if (entry == NULL)
  {
    entry = resin_slab_try_reserve (&store->data_slab->slab, sizeof (ResinIcEntry));
    if (entry != NULL)
    {
      entry->real_start = target;
      entry->code_start = RESIN_STALKER_TAG_EXCLUDED_CALL (target);
      _resin_address_map_insert (&store->excluded_call_targets, target, entry);
    }
  }

  _resin_code_store_unlock (store);

  return entry;
}

ResinIcEntry **
_resin_code_store_new_ic_table (ResinCodeStore * store)
{
  ResinStalker * stalker = store->stalker;
  ResinIcEntry ** table;

  table = _resin_slab_reserve (&store->data_slab->slab,
      _resin_stalker_get_ic_entry_size (stalker));

  _resin_code_store_vacate_ic_slots (table, stalker->ic_entries);

  return table;
}

void
_resin_code_store_vacate_ic_slots (ResinIcEntry ** slots,
                                 gsize n)
{
  gsize i;

  for (i = 0; i != n; i++)
    slots[i] = RESIN_VACANT_IC_ENTRY;
}

gboolean
_resin_code_store_publish_ic_entry (ResinCodeStore * store,
                                  ResinIcEntry ** table,
                                  ResinIcEntry * entry)
{
  gboolean published;

  resin_spinlock_acquire (&store->code_lock);

  published =
      !resin_code_store_ic_table_contains (store, table, entry->real_start);
  if (published)
    resin_code_store_insert_ic_entry (store, table, entry);

  _resin_code_store_unlock (store);

  return published;
}

static gboolean
resin_code_store_ic_table_contains (ResinCodeStore * store,
                                  ResinIcEntry ** table,
                                  gconstpointer real_start)
{
  const guint n = store->stalker->ic_entries;
  guint i;

  for (i = 0; i != n && table[i] != RESIN_VACANT_IC_ENTRY; i++)
  {
    if (table[i]->real_start == real_start)
      return TRUE;
  }

  return FALSE;
}

static void
resin_code_store_insert_ic_entry (ResinCodeStore * store,
                                ResinIcEntry ** table,
                                ResinIcEntry * entry)
{
  guint i;

  for (i = store->stalker->ic_entries - 1; i != 0; i--)
  {
    if (table[i - 1] != RESIN_VACANT_IC_ENTRY)
      g_atomic_pointer_set (&table[i], table[i - 1]);
  }

  g_atomic_pointer_set (&table[0], entry);
}

gboolean
_resin_code_store_publish_new_ic_entry (ResinCodeStore * store,
                                      ResinIcEntry ** table,
                                      gpointer real_start,
                                      gpointer code_start)
{
  ResinIcEntry * entry = NULL;
  gboolean table_has_room;

  resin_spinlock_acquire (&store->code_lock);

  table_has_room =
      table[store->stalker->ic_entries - 1] == RESIN_VACANT_IC_ENTRY;
  if (table_has_room &&
      !resin_code_store_ic_table_contains (store, table, real_start))
  {
    entry = resin_slab_try_reserve (&store->data_slab->slab,
        sizeof (ResinIcEntry));
    if (entry != NULL)
    {
      entry->real_start = real_start;
      entry->code_start = code_start;
      resin_code_store_insert_ic_entry (store, table, entry);
    }
  }

  _resin_code_store_unlock (store);

  return entry != NULL;
}

gboolean
_resin_code_store_link (ResinCodeStore * store,
                      ResinExecCtx * ctx,
                      ResinExecBlock * from,
                      gsize code_offset,
                      gpointer target)
{
  guint8 * link_site = from->code_start + code_offset;
  const ResinAddress body = RESIN_ADDRESS (target) + RESIN_STALKER_BODY_OFFSET;
  gboolean linked;
  gpointer destination;
  ResinStoreImage * image;
  guint index;

  resin_spinlock_acquire (&store->code_lock);

  image = resin_code_store_find_image_block (store,
      _resin_exec_block_get_real_address (from), &index);
  if (image != NULL && !image->writable_code &&
      _resin_store_image_get_block (image, index) == from)
  {
    linked = _resin_store_image_link_late (image, index, code_offset, target,
        store);
    _resin_code_store_unlock (store);

    return linked;
  }

  if (_resin_stalker_can_jump (RESIN_ADDRESS (link_site), body))
  {
    destination = GSIZE_TO_POINTER (body);
  }
  else
  {
    destination = resin_code_store_write_far_link_stub (store, ctx, link_site,
        target);
  }

  linked = destination != NULL;
  if (linked)
  {
    resin_code_store_patch_field (store, &from->code_slab->slab, link_site,
        _resin_stalker_encode_jump (RESIN_ADDRESS (link_site),
          RESIN_ADDRESS (destination)));
  }

  _resin_code_store_unlock (store);

  return linked;
}

static gpointer
resin_code_store_write_far_link_stub (ResinCodeStore * store,
                                    ResinExecCtx * ctx,
                                    gconstpointer link_site,
                                    gpointer target)
{
  ResinStalker * stalker = store->stalker;
  ResinSlab * slab;

  for (slab = &store->code_slab->slab; slab != NULL; slab = slab->next)
  {
    gpointer stub = _resin_slab_cursor (slab);
    ResinCodeSlab * code_slab = (ResinCodeSlab *) slab;
    gsize size;

    if (_resin_slab_available (slab) < RESIN_STALKER_FAR_LINK_STUB_MAX_SIZE ||
        _resin_slab_available (&code_slab->pool->slab) <
          RESIN_STALKER_FAR_LINK_STUB_MAX_SIZE ||
        !_resin_stalker_can_jump (RESIN_ADDRESS (link_site), RESIN_ADDRESS (stub)))
    {
      continue;
    }

    _resin_stalker_thaw (stalker, stub, RESIN_STALKER_FAR_LINK_STUB_MAX_SIZE);
    size = _resin_exec_ctx_put_far_link_stub (ctx, code_slab, stub, target);
    _resin_stalker_freeze (stalker, stub, size);

    _resin_slab_reserve (slab, size);

    return stub;
  }

  return NULL;
}

static void
resin_code_store_patch_field (ResinCodeStore * store,
                            ResinSlab * slab,
                            gpointer location,
                            guint32 value)
{
  resin_code_store_write_field (store, slab, location, value);
  _resin_stalker_freeze (store->stalker, location, sizeof (value));
}

static void
resin_code_store_write_field (ResinCodeStore * store,
                            ResinSlab * slab,
                            gpointer location,
                            guint32 value)
{
  if (!slab->is_mapped)
    _resin_stalker_thaw (store->stalker, location, sizeof (value));
  resin_code_store_write_code (slab, location, value);
}

static void
resin_code_store_write_code (ResinSlab * slab,
                           gconstpointer location,
                           guint32 value)
{
  if (slab->is_mapped)
  {
    const gsize page_size = resin_query_page_size ();
    ResinStalkerCacheCodePatch patch;

    if (*((const guint32 *) location) == value)
      return;

    patch.location = (guint32 *) location;
    patch.value = value;

    _resin_stalker_cache_fs_patch_code (
        GSIZE_TO_POINTER (GPOINTER_TO_SIZE (location) & ~(page_size - 1)),
        page_size, &patch, 1);
    return;
  }

  g_atomic_int_set ((gint *) _resin_slab_writable (slab, (gpointer) location),
      value);
}

void
_resin_code_store_withhold_block (ResinCodeStore * store,
                                ResinExecBlock * block)
{
  const ResinStalkerCacheUnit * unit;
  ResinCachedBlockHeader header;

  if (store->cache == NULL)
    return;

  unit = _resin_stalker_cache_find_unit (store->cache,
      RESIN_ADDRESS (block->real_start));
  if (unit == NULL)
    return;

  memset (&header, 0, sizeof (header));
  header.flags = RESIN_CACHED_BLOCK_WITHHELD |
      _resin_cached_block_flags_from_mode (block->flags);

  _resin_stalker_cache_store (store->cache, store->cache_recipe, unit,
      RESIN_ADDRESS (block->real_start) - unit->base, &header, sizeof (header));

  if (_resin_code_store_lookup_image_block (store,
        _resin_exec_block_get_real_address (block)) != NULL)
  {
    _resin_stalker_cache_outdate_image (store->cache, store->cache_recipe, unit);
  }
}

gboolean
_resin_code_store_can_enter_directly (ResinCodeStore * store,
                                    gconstpointer field,
                                    gconstpointer target)
{
  const gint64 distance = (gint64) GPOINTER_TO_SIZE (target) -
      (gint64) GPOINTER_TO_SIZE (field);

  return _resin_stalker_can_jump (RESIN_ADDRESS (field), RESIN_ADDRESS (target)) &&
      (guint64) ABS (distance) < store->stalker->entry_reach;
}

void
_resin_code_store_update_field (ResinCodeStore * store,
                              ResinSlab * slab,
                              gpointer location,
                              guint32 value,
                              ResinFieldWriteMode mode,
                              ResinCodeWriteBatch * batch)
{
  if (batch != NULL && slab->is_mapped)
  {
    resin_code_write_batch_queue (batch, location, value);
    return;
  }

  switch (mode)
  {
    case RESIN_FIELD_WRITE_PATCH:
      resin_code_store_patch_field (store, slab, location, value);
      break;
    case RESIN_FIELD_WRITE_THAW:
      resin_code_store_write_field (store, slab, location, value);
      break;
    case RESIN_FIELD_WRITE_DIRECT:
      resin_code_store_write_code (slab, location, value);
      break;
  }
}

void
_resin_code_store_await_activation (ResinCodeStore * store,
                                  ResinExecCtx * ctx,
                                  gconstpointer target)
{
  ResinPendingActivation * activation;

  _resin_code_store_forget_activation (store, ctx);

  activation = resin_metal_array_append (&store->pending_activations);
  activation->ctx = ctx;
  activation->target = target;

  resin_code_store_update_entries_at (store, target);
}

void
_resin_code_store_forget_activation (ResinCodeStore * store,
                                   ResinExecCtx * ctx)
{
  ResinMetalArray * activations = &store->pending_activations;
  guint i;

  for (i = 0; i != activations->length; i++)
  {
    const ResinPendingActivation * activation =
        resin_metal_array_element_at (activations, i);
    gconstpointer target = activation->target;

    if (activation->ctx != ctx)
      continue;

    resin_metal_array_remove_at (activations, i);
    resin_code_store_update_entries_at (store, target);
    return;
  }
}

static void
resin_code_store_update_entries_at (ResinCodeStore * store,
                                  gconstpointer address)
{
  ResinExecBlock * block;
  ResinExecBlock * image_block;

  block = _resin_address_map_lookup (&store->mappings, address);
  if (block != NULL)
    _resin_exec_block_update_patch_point (block);

  image_block = _resin_code_store_lookup_image_block (store, address);
  if (image_block != NULL && image_block != block)
    _resin_exec_block_update_patch_point (image_block);
}

gboolean
_resin_code_store_awaits_activation_at (ResinCodeStore * store,
                                      gconstpointer address)
{
  ResinMetalArray * activations = &store->pending_activations;
  guint i;

  for (i = 0; i != activations->length; i++)
  {
    const ResinPendingActivation * activation =
        resin_metal_array_element_at (activations, i);

    if (activation->target == address)
      return TRUE;
  }

  return FALSE;
}

ResinExecBlock *
_resin_code_store_lookup_detached_block (ResinCodeStore * store,
                                       gconstpointer address)
{
  const gint trust_threshold = store->stalker->trust_threshold;
  ResinExecBlock * block;
  gboolean still_up_to_date;

  block = _resin_address_map_lookup (&store->detached_blocks, address);
  if (block == NULL)
    return NULL;

  still_up_to_date =
      (trust_threshold >= 0 && block->recycle_count >= trust_threshold) ||
      _resin_exec_block_matches_real_code (block);
  if (!still_up_to_date)
    return NULL;

  return block;
}

void
_resin_code_store_add_detached_block (ResinCodeStore * store,
                                    ResinExecBlock * block)
{
  _resin_address_map_insert (&store->detached_blocks,
      _resin_exec_block_get_real_address (block), block);
}

void
_resin_code_store_forget_detached_block (ResinCodeStore * store,
                                       gconstpointer address)
{
  if (_resin_address_map_lookup (&store->detached_blocks, address) != NULL)
    _resin_address_map_insert (&store->detached_blocks, address, NULL);
}

gboolean
_resin_code_store_publish_branch_target (ResinCodeStore * store,
                                       ResinIcEntry ** targets,
                                       ResinIcEntry * entry)
{
  ResinIcEntry ** slot;

  slot =
      &targets[_resin_code_store_branch_target_index (store, entry->real_start)];
  if (g_atomic_pointer_get (slot) == entry)
    return FALSE;

  g_atomic_pointer_set (slot, entry);

  return TRUE;
}

gsize
_resin_code_store_branch_target_index (ResinCodeStore * store,
                                     gconstpointer real_address)
{
  return (GPOINTER_TO_SIZE (real_address) >>
      RESIN_STALKER_BRANCH_TARGET_SHIFT) &
      (((gsize) 1 << store->branch_target_index_bits) - 1);
}

gboolean
_resin_code_store_reconsider_image_block (ResinCodeStore * store,
                                        ResinExecBlock * block,
                                        ResinExecCtx * ctx,
                                        gboolean * compiled)
{
  ResinStoreImage * image;
  guint index;

  image = resin_code_store_find_image_block (store,
      _resin_exec_block_get_real_address (block), &index);
  if (image == NULL ||
      _resin_store_image_get_block (image, index) != block ||
      (image->block_flags[index] & RESIN_IMAGE_BLOCK_DEFERRED) == 0)
  {
    return FALSE;
  }

  *compiled = _resin_store_image_reconsider_block (image, index, ctx);

  return TRUE;
}

void
_resin_code_store_enumerate_image_spans (ResinCodeStore * store,
                                       ResinFoundStalkerCacheSpanFunc func,
                                       gpointer user_data)
{
  ResinMetalHashTableIter iter;
  ResinStoreImage * image;
  gboolean carry_on = TRUE;

  resin_spinlock_acquire (&store->code_lock);

  resin_metal_hash_table_iter_init (&iter, store->images);
  while (carry_on &&
      resin_metal_hash_table_iter_next (&iter, NULL, (gpointer *) &image))
  {
    guint i;

    if (image->spans == NULL)
      continue;

    for (i = 0; carry_on && i != image->n_spans; i++)
    {
      const ResinStoreImageSpan * span = &image->spans[i];
      ResinStalkerCacheSpanDetails details;

      details.unit_base = image->unit_base;
      details.code = span->code;
      details.code_offset = span->code - span->origin;
      details.size = span->size;
      details.mapped = span->code_slab.slab.is_mapped;

      carry_on = func (&details, user_data);
    }
  }

  _resin_code_store_unlock (store);
}

static gpointer
resin_code_store_take_data (ResinCodeStore * store,
                          gsize size)
{
  gpointer data;

  data = _resin_store_range_take_data (store->range, size);
  if (data == NULL)
  {
    resin_code_store_add_range (store,
        2 * (store->stalker->range_header_size + size));
    data = _resin_store_range_take_data (store->range, size);
  }

  return data;
}

static void
resin_code_store_add_range (ResinCodeStore * store,
                          gsize min_code_size)
{
  ResinStalker * stalker = store->stalker;
  ResinStoreRange * range;

  range = _resin_store_range_new (stalker, MAX (store->range->code_size,
      RESIN_ALIGN_SIZE (min_code_size, 2 * stalker->page_size)));
  range->next = store->range;
  g_atomic_pointer_set (&store->range, range);
}

static gpointer
resin_code_store_take_code (ResinCodeStore * store,
                          gsize size)
{
  gpointer code;

  code = _resin_store_range_take_code (store->range, size);
  if (code == NULL)
  {
    resin_code_store_add_range (store, size);
    code = _resin_store_range_take_code (store->range, size);
  }

  return code;
}

const ResinStalkerCacheUnit *
_resin_code_store_find_cache_unit (ResinCodeStore * store,
                                 ResinExecCtx * ctx,
                                 gconstpointer real_start,
                                 ResinExecBlockFlags flags)
{
  ResinStalker * stalker = store->stalker;
  const ResinStalkerCacheUnit * unit;

  if (store->cache == NULL ||
      ctx->activation_target != NULL ||
      (flags & ~RESIN_EXEC_BLOCK_MODE_MASK) != 0 ||
      resin_code_store_key_classify_trust (stalker->trust_threshold) !=
          store->key.trust_class)
  {
    return NULL;
  }

  if (_resin_stalker_has_call_probes_at (stalker,
      GSIZE_TO_POINTER (_resin_stalker_encode_code_address (
        RESIN_ADDRESS (real_start), flags))))
  {
    return NULL;
  }

  unit = _resin_stalker_cache_find_unit (store->cache, RESIN_ADDRESS (real_start));
  if (unit == NULL || resin_code_store_is_foreign_libresin (store, unit))
    return NULL;

  return unit;
}

static gboolean
resin_code_store_is_foreign_libresin (ResinCodeStore * store,
                                  const ResinStalkerCacheUnit * unit)
{
  const ResinStalkerCacheUnit * libresin =
      _resin_stalker_cache_get_own_unit (store->cache);

  return unit != libresin &&
      memcmp (unit->id, libresin->id, sizeof (unit->id)) == 0;
}

ResinImageAdoption
_resin_code_store_adopt_image_block (ResinCodeStore * store,
                                   ResinExecCtx * ctx,
                                   const ResinStalkerCacheUnit * unit,
                                   gpointer real_address,
                                   ResinExecBlock ** block)
{
  ResinStoreImage * image;
  guint index;
  ResinExecBlock * candidate;
  guint8 flags;

  image = resin_code_store_obtain_image (store, ctx, unit, real_address);
  if (image == NULL || unit->base != image->unit_base)
    return RESIN_IMAGE_ADOPTION_UNAVAILABLE;

  _resin_store_image_verify_units (image, store->cache);

  if (!_resin_store_image_find_code (image,
      RESIN_ADDRESS (real_address) - unit->base, &index))
  {
    return RESIN_IMAGE_ADOPTION_UNAVAILABLE;
  }

  candidate = _resin_store_image_get_block (image, index);
  flags = image->block_flags[index];

  *block = candidate;

  if ((flags & (RESIN_IMAGE_BLOCK_FAILED | RESIN_IMAGE_BLOCK_DEFERRED)) ==
      RESIN_IMAGE_BLOCK_FAILED &&
      candidate->storage_block == NULL)
  {
    return ((flags & RESIN_IMAGE_BLOCK_REJECTED) != 0)
        ? RESIN_IMAGE_ADOPTION_REJECTED
        : RESIN_IMAGE_ADOPTION_FAILED;
  }

  _resin_store_image_list_block (image, index, store);

  return ((flags & RESIN_IMAGE_BLOCK_DEFERRED) != 0)
      ? RESIN_IMAGE_ADOPTION_DEFERRED
      : RESIN_IMAGE_ADOPTION_DONE;
}

static ResinStoreImage *
resin_code_store_obtain_image (ResinCodeStore * store,
                             ResinExecCtx * ctx,
                             const ResinStalkerCacheUnit * unit,
                             gconstpointer requested_address)
{
  ResinStoreImage * image;

  image = resin_metal_hash_table_lookup (store->images, unit);
  if (image == NULL)
  {
    image = resin_internal_calloc (1, sizeof (ResinStoreImage));
    image->unit = unit;
    resin_metal_hash_table_insert (store->images, (gpointer) unit, image);

    _resin_store_image_load (image, store, ctx, requested_address);
  }

  return (image->spans != NULL) ? image : NULL;
}

void
_resin_code_store_spread_exclusive_access (ResinCodeStore * store,
                                         ResinExecBlock * block)
{
  ResinStoreImage * image;
  guint index;

  image = resin_code_store_find_image_block (store,
      _resin_exec_block_get_real_address (block), &index);
  if (image == NULL || _resin_store_image_get_block (image, index) != block)
    return;

  _resin_store_image_mark_exclusive_successors (image, index, 0);
}

static gboolean
resin_code_store_key_is_shareable (const ResinCodeStoreKey * self,
                                 ResinStalker * stalker)
{
  return self->cache_key != NULL && _resin_stalker_shares_code_stores (stalker);
}

static void
resin_code_store_key_clear (ResinCodeStoreKey * self)
{
  if (self->cache != NULL)
    _resin_stalker_cache_unref (self->cache);

  g_object_unref (self->transformer);
}

static gboolean
resin_code_store_key_equals (const ResinCodeStoreKey * self,
                           const ResinCodeStoreKey * other)
{
  if (self->transformer != other->transformer &&
      (strcmp (self->cache_key, other->cache_key) != 0 ||
       !resin_code_store_key_cache_regions_equal (self->cache_regions,
          self->n_cache_regions, other->cache_regions,
          other->n_cache_regions)))
  {
    return FALSE;
  }

  return resin_code_store_key_exclusions_equal (self->exclusions,
          self->n_exclusions, other->exclusions, other->n_exclusions) &&
      self->sink_mask == other->sink_mask &&
      self->user_data_use == other->user_data_use &&
      (self->user_data_use == RESIN_STALKER_USER_DATA_INDIRECT ||
       self->user_data == other->user_data) &&
      self->trust_class == other->trust_class
      && self->cache == other->cache
      ;
}

static gboolean
resin_code_store_key_cache_regions_equal (const ResinStalkerCacheRegion * a,
                                        guint n_a,
                                        const ResinStalkerCacheRegion * b,
                                        guint n_b)
{
  guint i;

  if (n_a != n_b)
    return FALSE;

  for (i = 0; i != n_a; i++)
  {
    if (strcmp (a[i].name, b[i].name) != 0 ||
        a[i].range.base_address != b[i].range.base_address ||
        a[i].range.size != b[i].range.size)
    {
      return FALSE;
    }
  }

  return TRUE;
}

static gboolean
resin_code_store_key_exclusions_equal (const ResinMemoryRange * a,
                                     guint n_a,
                                     const ResinMemoryRange * b,
                                     guint n_b)
{
  if (n_a != n_b)
    return FALSE;

  return n_a == 0 || memcmp (a, b, n_a * sizeof (ResinMemoryRange)) == 0;
}

void
_resin_code_store_key_init (ResinCodeStoreKey * self,
                          ResinStalker * stalker,
                          ResinStalkerTransformer * transformer,
                          ResinEventType sink_mask,
                          ResinThreadId thread_id)
{
  ResinStalkerTransformerInterface * iface;

  self->transformer = (transformer != NULL)
      ? g_object_ref (transformer)
      : resin_stalker_transformer_make_default ();
  iface = RESIN_STALKER_TRANSFORMER_GET_IFACE (self->transformer);

  self->cache_key = resin_stalker_transformer_get_cache_key (self->transformer);

  self->cache_regions = NULL;
  self->n_cache_regions = 0;
  if (iface->get_cache_regions != NULL)
  {
    self->cache_regions = iface->get_cache_regions (self->transformer,
        &self->n_cache_regions);
  }

  self->exclusions = NULL;
  self->n_exclusions = 0;
  if (iface->get_exclusions != NULL)
  {
    self->exclusions = iface->get_exclusions (self->transformer, thread_id,
        &self->n_exclusions);
  }

  self->sink_mask = sink_mask &
      (RESIN_EXEC | RESIN_CALL | RESIN_RET | RESIN_BLOCK | RESIN_COMPILE);

  self->user_data_use = (iface->get_user_data_use != NULL)
      ? iface->get_user_data_use (self->transformer)
      : RESIN_STALKER_USER_DATA_EMBEDDED;
  self->user_data = (iface->get_user_data != NULL)
      ? iface->get_user_data (self->transformer, thread_id)
      : NULL;

  self->trust_class =
      resin_code_store_key_classify_trust (stalker->trust_threshold);

  RESIN_STALKER_LOCK (stalker);
  self->cache = (stalker->cache != NULL)
      ? _resin_stalker_cache_ref (stalker->cache)
      : NULL;
  RESIN_STALKER_UNLOCK (stalker);
}

static gint
resin_code_store_key_classify_trust (gint trust_threshold)
{
  if (trust_threshold < 0)
    return -1;

  return (trust_threshold == 0) ? 0 : 1;
}

ResinStoreRange *
_resin_store_range_new (ResinStalker * stalker,
                      gsize code_size)
{
  ResinStoreRange * range;
  ResinPageProtection code_prot, reservation_prot;
  gsize data_size;
  guint8 * base;

  code_prot = (stalker->code_write_mode == RESIN_CODE_WRITE_IN_PLACE)
      ? RESIN_PAGE_RWX
      : RESIN_PAGE_RW;
  reservation_prot = _resin_memory_is_allocation_hooked (code_prot)
      ? code_prot
      : RESIN_PAGE_NO_ACCESS;
  data_size = code_size / 2;

  base = resin_memory_allocate (NULL, code_size + data_size, stalker->page_size,
      reservation_prot);

  range = (ResinStoreRange *) (base + code_size);
  resin_store_range_commit (range, stalker->range_header_size, RESIN_PAGE_RW);

  range->base = base;
  range->code_size = code_size;
  range->data_size = data_size;
  range->writable_delta = _resin_stalker_alias_code (stalker, base, code_size);
  range->code_prot = code_prot;
  range->code_used = 0;
  range->data_used = stalker->range_header_size;
  range->view.base = NULL;
  range->view.size = 0;
  range->next = NULL;

  return range;
}

static void
resin_store_range_commit (gpointer address,
                        gsize size,
                        ResinPageProtection prot)
{
  resin_memory_recommit (address, size, prot);
  resin_mprotect (address, size, prot);
}

gpointer
_resin_store_range_take_code (ResinStoreRange * self,
                            gsize size)
{
  guint8 * code;

  if (self->code_size - self->code_used < size)
    return NULL;

  code = self->base + self->code_used;
  resin_store_range_commit (code, size, self->code_prot);
  self->code_used += size;

  return code;
}

static void
resin_store_range_free (ResinStoreRange * self)
{
  guint8 * base = self->base;
  gsize code_size = self->code_size;
  gsize data_size = self->data_size;

  if (self->view.base != NULL)
  {
    _resin_stalker_cache_fs_unmap (self->view.base, self->view.size);
    resin_internal_free (self);
    return;
  }

  _resin_stalker_unalias_code (base, code_size, self->writable_delta);
  resin_memory_free (base, code_size + data_size);
}

gboolean
_resin_store_range_contains_code (ResinStoreRange * self,
                                gconstpointer address)
{
  return (const guint8 *) address >= self->base &&
      (const guint8 *) address < self->base + self->code_size;
}

gpointer
_resin_store_range_take_data (ResinStoreRange * self,
                            gsize size)
{
  guint8 * data;

  if (self->data_size - self->data_used < size)
    return NULL;

  data = self->base + self->code_size + self->data_used;
  resin_store_range_commit (data, size, RESIN_PAGE_RW);
  self->data_used += size;

  return data;
}

static void
resin_data_slab_init (ResinDataSlab * data_slab,
                    gsize slab_size)
{
  ResinSlab * slab = &data_slab->slab;
  const gsize header_size = sizeof (ResinDataSlab);

  resin_slab_init (slab, slab_size, header_size);
}

static ResinDataSlab *
resin_data_slab_new (ResinCodeStore * store,
                   gsize slab_size)
{
  ResinDataSlab * slab;

  slab = resin_code_store_take_data (store, slab_size);
  resin_data_slab_init (slab, slab_size);

  return slab;
}

static void
resin_code_slab_init (ResinCodeSlab * code_slab,
                    gsize slab_size,
                    gssize writable_delta,
                    ResinDataSlab * pool,
                    ResinStalker * stalker)
{
  /*
   * We don't want to thaw and freeze the header just to update the offset,
   * so we trade a little memory for speed.
   */
  const gsize header_size =
      RESIN_ALIGN_SIZE (sizeof (ResinCodeSlab), stalker->page_size);
  ResinSlab * slab = &code_slab->slab;

  resin_slab_init (slab, slab_size, header_size);
  slab->writable_delta = writable_delta;
  _resin_stalker_seal_code (stalker, resin_slab_start (slab), slab->size);

  code_slab->pool = pool;
  memset (code_slab->invalidators, 0, sizeof (code_slab->invalidators));
}

void
_resin_code_slab_init_scratch (ResinCodeSlab * scratch_slab,
                             gsize slab_size)
{
  const gsize header_size = sizeof (ResinCodeSlab);

  resin_slab_init (&scratch_slab->slab, slab_size, header_size);

  scratch_slab->pool = NULL;
  memset (scratch_slab->invalidators, 0, sizeof (scratch_slab->invalidators));
}

gsize
_resin_code_slab_compute_entry_padding (ResinCodeSlab * self)
{
  guint8 * entry_field = (guint8 *) _resin_slab_cursor (&self->slab) +
      RESIN_STALKER_TRAMPOLINE_SIZE + RESIN_STALKER_ENTRY_FIELD_OFFSET;

  return RESIN_ALIGN_POINTER (guint8 *, entry_field, 4) - entry_field;
}

static ResinCodeSlab *
resin_code_slab_new (ResinCodeStore * store)
{
  ResinStalker * stalker = store->stalker;
  guint8 * base;
  gssize writable_delta;
  ResinDataSlab * pool_slab;
  ResinCodeSlab * code_slab;
  ResinSlowSlab * slow_slab;

  base = resin_code_store_take_code (store, store->unit_size);
  writable_delta = store->range->writable_delta;

  pool_slab = (ResinDataSlab *) (base + stalker->code_slab_size_dynamic);
  resin_data_slab_init (pool_slab, store->pool_slab_size_dynamic);

  code_slab = (ResinCodeSlab *) base;
  resin_code_slab_init (code_slab, stalker->code_slab_size_dynamic,
      writable_delta, pool_slab, stalker);

  slow_slab = _resin_slab_end (&pool_slab->slab);
  resin_slow_slab_init (slow_slab, stalker->slow_slab_size_dynamic,
      writable_delta, pool_slab, stalker);

  return code_slab;
}

static void
resin_slow_slab_init (ResinSlowSlab * slow_slab,
                    gsize slab_size,
                    gssize writable_delta,
                    ResinDataSlab * pool,
                    ResinStalker * stalker)
{
  /*
   * We don't want to thaw and freeze the header just to update the offset,
   * so we trade a little memory for speed.
   */
  const gsize header_size =
      RESIN_ALIGN_SIZE (sizeof (ResinCodeSlab), stalker->page_size);
  ResinSlab * slab = &slow_slab->slab;

  resin_slab_init (slab, slab_size, header_size);
  slab->writable_delta = writable_delta;
  _resin_stalker_seal_code (stalker, resin_slab_start (slab), slab->size);

  slow_slab->pool = pool;
  memset (slow_slab->invalidators, 0, sizeof (slow_slab->invalidators));
}

static void
resin_address_map_init (ResinAddressMap * self,
                      ResinCodeStore * store)
{
  self->store = store;
  self->buckets = NULL;
  self->mask = 0;
  self->size = 0;
  self->spare_entries = NULL;
  self->n_spare_entries = 0;
}

gpointer
_resin_address_map_lookup (ResinAddressMap * self,
                         gconstpointer key)
{
  ResinAddressMapEntry * entry;

  entry = resin_address_map_find (self, key);
  if (entry == NULL)
    return NULL;

  return entry->value;
}

static ResinAddressMapEntry *
resin_address_map_find (ResinAddressMap * self,
                      gconstpointer key)
{
  ResinAddressMapEntry * entry;

  if (self->buckets == NULL)
    return NULL;

  for (entry = self->buckets[resin_address_map_hash (self, key)];
      entry != NULL;
      entry = entry->next)
  {
    if (entry->key == key)
      return entry;
  }

  return NULL;
}

static gsize
resin_address_map_hash (ResinAddressMap * self,
                      gconstpointer key)
{
  guint64 hash;

  hash = (GPOINTER_TO_SIZE (key) >> 2) *
      G_GUINT64_CONSTANT (0x9e3779b97f4a7c15);

  return (hash >> 32) & self->mask;
}

void
_resin_address_map_insert (ResinAddressMap * self,
                         gconstpointer key,
                         gpointer value)
{
  ResinAddressMapEntry * entry;
  ResinAddressMapEntry ** bucket;

  entry = resin_address_map_find (self, key);
  if (entry != NULL)
  {
    entry->value = value;
    return;
  }

  if (self->buckets == NULL || self->size > self->mask)
    resin_address_map_grow (self);

  bucket = &self->buckets[resin_address_map_hash (self, key)];

  entry = resin_address_map_new_entry (self);
  entry->key = key;
  entry->value = value;
  entry->next = *bucket;
  *bucket = entry;

  self->size++;
}

static void
resin_address_map_grow (ResinAddressMap * self)
{
  ResinAddressMapEntry ** old_buckets = self->buckets;
  gsize old_n_buckets = (old_buckets != NULL) ? self->mask + 1 : 0;
  gsize page_size = self->store->stalker->page_size;
  gsize n_buckets, i;

  n_buckets = MAX (old_n_buckets * 2,
      page_size / sizeof (ResinAddressMapEntry *));

  self->buckets = resin_code_store_take_data (self->store,
      n_buckets * sizeof (ResinAddressMapEntry *));
  self->mask = n_buckets - 1;

  for (i = 0; i != old_n_buckets; i++)
  {
    ResinAddressMapEntry * entry = old_buckets[i];

    while (entry != NULL)
    {
      ResinAddressMapEntry * next = entry->next;
      ResinAddressMapEntry ** bucket =
          &self->buckets[resin_address_map_hash (self, entry->key)];

      entry->next = *bucket;
      *bucket = entry;

      entry = next;
    }
  }
}

static ResinAddressMapEntry *
resin_address_map_new_entry (ResinAddressMap * self)
{
  if (self->n_spare_entries == 0)
  {
    gsize page_size = self->store->stalker->page_size;

    self->spare_entries = resin_code_store_take_data (self->store, page_size);
    self->n_spare_entries = page_size / sizeof (ResinAddressMapEntry);
  }

  self->n_spare_entries--;

  return self->spare_entries++;
}

gpointer
_resin_slab_cursor (ResinSlab * self)
{
  return self->data + self->offset;
}

gsize
_resin_slab_available (ResinSlab * self)
{
  return self->size - self->offset;
}

gpointer
_resin_slab_reserve (ResinSlab * self,
                   gsize size)
{
  gpointer cursor;

  cursor = resin_slab_try_reserve (self, size);
  g_assert (cursor != NULL);

  return cursor;
}

static gpointer
resin_slab_try_reserve (ResinSlab * self,
                      gsize size)
{
  gpointer cursor;

  if (_resin_slab_available (self) < size)
    return NULL;

  cursor = _resin_slab_cursor (self);
  self->offset += size;

  return cursor;
}

static gpointer
resin_slab_start (ResinSlab * self)
{
  return self->data;
}

gpointer
_resin_slab_end (ResinSlab * self)
{
  return self->data + self->size;
}

gpointer
_resin_slab_writable (ResinSlab * self,
                    gconstpointer code)
{
  return (guint8 *) code + self->writable_delta;
}

static void
resin_slab_init (ResinSlab * slab,
               gsize slab_size,
               gsize header_size)
{
  slab->data = (guint8 *) slab + header_size;
  slab->writable_delta = 0;
  slab->offset = 0;
  slab->size = slab_size - header_size;
  slab->next = NULL;
  slab->is_mapped = FALSE;
}

gboolean
_resin_slab_list_enumerate (ResinSlab * head,
                          ResinFoundRangeFunc func,
                          gpointer user_data)
{
  ResinSlab * cur;

  for (cur = head; cur != NULL; cur = cur->next)
  {
    ResinMemoryRange range;
    ResinRangeDetails details;

    range.base_address = RESIN_ADDRESS (resin_slab_start (cur));
    range.size = cur->offset;

    details.range = &range;
    details.protection = RESIN_PAGE_RX;
    details.file = NULL;

    if (!func (&details, user_data))
      return FALSE;
  }

  return TRUE;
}

void
_resin_code_write_batch_init (ResinCodeWriteBatch * self)
{
  self->page_size = resin_query_page_size ();
  resin_metal_array_init (&self->patches, sizeof (ResinStalkerCacheCodePatch));
}

void
_resin_code_write_batch_finish (ResinCodeWriteBatch * self)
{
  ResinStalkerCacheCodePatch * patches = self->patches.data;
  const guint n_patches = self->patches.length;
  guint first, end;

  qsort (patches, n_patches, sizeof (ResinStalkerCacheCodePatch),
      resin_compare_code_patches);

  for (first = 0; first != n_patches; first = end)
  {
    gpointer page = resin_code_write_batch_find_page (self, &patches[first]);

    end = first + 1;
    while (end != n_patches &&
        resin_code_write_batch_find_page (self, &patches[end]) == page)
    {
      end++;
    }

    _resin_stalker_cache_fs_patch_code (page, self->page_size, &patches[first],
        end - first);
  }

  resin_metal_array_free (&self->patches);
}

static gint
resin_compare_code_patches (gconstpointer a,
                          gconstpointer b)
{
  const ResinStalkerCacheCodePatch * patch_a = a;
  const ResinStalkerCacheCodePatch * patch_b = b;

  if (patch_a->location < patch_b->location)
    return -1;
  if (patch_a->location > patch_b->location)
    return 1;
  return 0;
}

static gpointer
resin_code_write_batch_find_page (ResinCodeWriteBatch * self,
                                const ResinStalkerCacheCodePatch * patch)
{
  return GSIZE_TO_POINTER (
      GPOINTER_TO_SIZE (patch->location) & ~(self->page_size - 1));
}

static void
resin_code_write_batch_queue (ResinCodeWriteBatch * self,
                            gconstpointer location,
                            guint32 value)
{
  ResinStalkerCacheCodePatch * patch;

  if (*((const guint32 *) location) == value)
    return;

  patch = resin_metal_array_append (&self->patches);
  patch->location = (guint32 *) location;
  patch->value = value;
}

void
_resin_code_write_batch_write_code (ResinCodeWriteBatch * self,
                                  ResinSlab * slab,
                                  gconstpointer location,
                                  guint32 value)
{
  if (slab->is_mapped)
    resin_code_write_batch_queue (self, location, value);
  else
    resin_code_store_write_code (slab, location, value);
}
