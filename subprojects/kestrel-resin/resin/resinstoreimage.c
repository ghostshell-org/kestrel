/*
 * Copyright (C) 2014-2026 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#include "resincodestore-priv.h"

#include "resinmemory-priv.h"

#include <string.h>

struct _ResinStoreImageDataGroup
{
  guint32 first_block;
  guint32 first_ic_table;
  ResinExecBlock * exec_blocks;
  guint8 * ic_tables;
};

static gboolean resin_store_image_can_place (ResinCodeStore * store,
    const ResinCacheImageHeader * header);
static guint64 resin_store_image_measure_data_group (ResinCodeStore * store,
    const ResinCacheImageDataGroup * entry);
static void resin_store_image_resolve_units (ResinStoreImage * self,
    ResinStalkerCache * cache, const ResinCacheImageHeader * header);
static void resin_store_image_resolve_regions (ResinStoreImage * self,
    ResinCodeStore * store, const ResinCacheImageHeader * header);
static void resin_store_image_place_data_group (ResinCodeStore * store,
    const ResinCacheImageDataGroup * entry, ResinStoreImageDataGroup * group);
static ResinStoreRange * resin_store_image_find_range (ResinCodeStore * store,
    gsize code_size, gsize data_size);
static gboolean resin_store_image_map_spans (ResinStoreImage * self,
    ResinCodeStore * store, const ResinCacheImageHeader * header,
    const ResinCacheImageSpan * entries);
static gboolean resin_store_image_code_holds_slots (void);
static guint8 * resin_store_image_map_span (ResinStoreImage * self,
    ResinCodeStore * store, const ResinCacheImageHeader * header,
    const ResinCacheImageSpan * entry, ResinStalkerCacheView * view);
static gboolean resin_store_image_protect_span (guint8 * code,
    const ResinCacheImageHeader * header, const ResinCacheImageSpan * entry);
static void resin_store_image_unmap_span (guint8 * code, gsize size,
    const ResinStalkerCacheView * view);
static void resin_store_image_add_view_range (ResinCodeStore * store, guint8 * code,
    gsize size, const ResinStalkerCacheView * view);
static void resin_store_image_place_span (ResinStoreImage * self,
    ResinCodeStore * store, const ResinCacheImageHeader * header,
    const ResinCacheImageSpan * entry, ResinStoreImageSpan * span);
static void resin_store_image_unlink (ResinStoreImage * self,
    const ResinCacheImageHeader * header);
static void resin_store_image_apply_slots (ResinStoreImage * self,
    ResinCodeStore * store, const ResinCacheImageHeader * header);
static gboolean resin_store_image_resolve_slot_base (ResinStoreImage * self,
    ResinCodeStore * store, const ResinCacheImageSlotGroup * group,
    ResinAddress * base);
static void resin_store_image_prepare_blocks (ResinStoreImage * self,
    ResinExecCtx * ctx, gconstpointer requested_address);
static ResinStoreImageDataGroup * resin_store_image_find_data_group (
    ResinStoreImage * self, guint index);
static ResinStoreImageSpan * resin_store_image_find_span (ResinStoreImage * self,
    guint32 code_offset);
static void resin_store_image_prepare_block (ResinStoreImage * self,
    ResinStoreImageSpan * span, ResinStoreImageDataGroup * data,
    const ResinCacheImageBlock * entry, ResinExecBlock * block,
    ResinCodeStore * store, gpointer real_address);
static gboolean resin_store_image_block_is_valid (ResinStoreImage * self,
    ResinStoreImageSpan * span, const ResinCacheImageBlock * entry,
    ResinCodeStore * store, gpointer real_address);
static guint8 resin_store_image_block_flags_for_restore_result (
    ResinStalkerRestoreResult result);
static void resin_store_image_activate_block (ResinStoreImage * self, guint index,
    ResinCodeStore * store);
static void resin_store_image_divert_failed_blocks (ResinStoreImage * self,
    ResinCodeStore * store);
static gconstpointer resin_store_image_find_diversion (ResinStoreImage * self,
    guint index);
static gboolean resin_store_image_find_replacement (ResinStoreImage * self,
    guint index, guint * replacement);
static void resin_store_image_route_activation_targets (ResinStoreImage * self,
    ResinCodeStore * store);
static void resin_store_image_apply_late_links (ResinStoreImage * self,
    const ResinCacheImageHeader * header);
static void resin_store_image_publish_branch_targets (ResinStoreImage * self,
    ResinCodeStore * store);
static void resin_store_image_publish_branch_target (ResinStoreImage * self,
    guint index, ResinCodeStore * store);
static void resin_store_image_invalidate_units (ResinStoreImage * self,
    guint64 unit_mask);
static gboolean resin_store_image_retire_block (ResinStoreImage * self, guint index,
    ResinExecCtx * ctx);
static void resin_store_image_admit_block (ResinStoreImage * self, guint index,
    ResinCodeStore * store);
static guint resin_store_image_find_first_late_link (ResinStoreImage * self,
    guint source);
static guint resin_store_image_find_first_link (ResinStoreImage * self,
    guint source);
static void resin_store_image_mark_exclusive_successor (ResinStoreImage * self,
    guint index, guint depth);
static guint resin_store_image_follow_diversion (ResinStoreImage * self,
    guint index);
static void resin_store_image_span_init (ResinStoreImageSpan * self,
    ResinCodeStore * store, const ResinCacheImageHeader * header,
    const ResinCacheImageSpan * entry, guint8 * code, gssize writable_delta,
    gboolean is_mapped);

void
_resin_store_image_load (ResinStoreImage * self,
                       ResinCodeStore * store,
                       ResinExecCtx * ctx,
                       gconstpointer requested_address)
{
  ResinStalker * stalker = store->stalker;
  const ResinCacheImageHeader * header;
  gboolean intact;
  const ResinCacheImageDataGroup * group_entries;
  const ResinCacheImageSpan * span_entries;
  guint i;

  if (!_resin_stalker_cache_map_image (store->cache, store->cache_recipe,
      self->unit, &self->file))
  {
    return;
  }

  header = self->file.data;
  intact = _resin_cache_image_header_is_valid (header, self->file.size);
  if (!intact)
  {
    _resin_stalker_cache_reject_image (store->cache, store->cache_recipe,
        self->unit);
  }

  if (!intact || !resin_store_image_can_place (store, header))
  {
    _resin_stalker_cache_record_release (&self->file);
    self->file.blob = NULL;
    return;
  }

  self->unit_base = self->unit->base;

  self->blocks =
      _resin_cache_image_section_data (header, RESIN_CACHE_IMAGE_SECTION_BLOCKS);
  self->n_blocks = _resin_cache_image_section_length (header,
      RESIN_CACHE_IMAGE_SECTION_BLOCKS, sizeof (ResinCacheImageBlock));
  self->lookup =
      _resin_cache_image_section_data (header, RESIN_CACHE_IMAGE_SECTION_LOOKUP);
  self->n_lookup_entries = _resin_cache_image_section_length (header,
      RESIN_CACHE_IMAGE_SECTION_LOOKUP, sizeof (ResinCacheImageLookupEntry));
  self->excluded_calls = _resin_cache_image_section_data (header,
      RESIN_CACHE_IMAGE_SECTION_EXCLUDED_CALLS);
  self->cache_data = _resin_cache_image_section_data (header,
      RESIN_CACHE_IMAGE_SECTION_CACHE_DATA);

  resin_store_image_resolve_units (self, store->cache, header);
  resin_store_image_resolve_regions (self, store, header);

  group_entries = _resin_cache_image_section_data (header,
      RESIN_CACHE_IMAGE_SECTION_DATA_GROUPS);
  self->n_data_groups = _resin_cache_image_section_length (header,
      RESIN_CACHE_IMAGE_SECTION_DATA_GROUPS, sizeof (ResinCacheImageDataGroup));
  self->data_groups = resin_internal_calloc (self->n_data_groups,
      sizeof (ResinStoreImageDataGroup));
  for (i = 0; i != self->n_data_groups; i++)
  {
    resin_store_image_place_data_group (store, &group_entries[i],
        &self->data_groups[i]);
  }

  self->writable_code = !_resin_exec_ctx_may_link_image (ctx);

  span_entries =
      _resin_cache_image_section_data (header, RESIN_CACHE_IMAGE_SECTION_SPANS);
  self->n_spans = _resin_cache_image_section_length (header,
      RESIN_CACHE_IMAGE_SECTION_SPANS, sizeof (ResinCacheImageSpan));
  self->spans = resin_internal_calloc (self->n_spans,
      sizeof (ResinStoreImageSpan));
  if (!resin_store_image_map_spans (self, store, header, span_entries))
  {
    for (i = 0; i != self->n_spans; i++)
    {
      resin_store_image_place_span (self, store, header, &span_entries[i],
          &self->spans[i]);
    }
  }

  if (self->writable_code)
    resin_store_image_unlink (self, header);
  resin_store_image_apply_slots (self, store, header);

  self->block_flags = resin_internal_calloc (self->n_blocks, sizeof (guint8));
  resin_store_image_prepare_blocks (self, ctx, requested_address);
  resin_store_image_divert_failed_blocks (self, store);
  resin_store_image_route_activation_targets (self, store);

  if (!self->writable_code)
    resin_store_image_apply_late_links (self, header);

  for (i = 0; i != self->n_spans; i++)
  {
    const ResinStoreImageSpan * span = &self->spans[i];

    if (span->code_slab.slab.is_mapped)
      continue;

    _resin_stalker_seal_code (stalker, span->code, span->size);
    _resin_stalker_freeze (stalker, span->code, span->size);
  }

  if ((store->key.sink_mask & RESIN_COMPILE) == 0)
    resin_store_image_publish_branch_targets (self, store);
}

static gboolean
resin_store_image_can_place (ResinCodeStore * store,
                           const ResinCacheImageHeader * header)
{
  ResinStalker * stalker = store->stalker;
  ResinStoreRange * range = store->range;
  const ResinCacheImageSpan * spans;
  const ResinCacheImageDataGroup * groups;
  guint n_spans, n_groups, i;

  spans = _resin_cache_image_section_data (header, RESIN_CACHE_IMAGE_SECTION_SPANS);
  n_spans = _resin_cache_image_section_length (header,
      RESIN_CACHE_IMAGE_SECTION_SPANS, sizeof (ResinCacheImageSpan));
  for (i = 0; i != n_spans; i++)
  {
    if (spans[i].code_size > range->code_size)
      return FALSE;
  }

  groups = _resin_cache_image_section_data (header,
      RESIN_CACHE_IMAGE_SECTION_DATA_GROUPS);
  n_groups = _resin_cache_image_section_length (header,
      RESIN_CACHE_IMAGE_SECTION_DATA_GROUPS, sizeof (ResinCacheImageDataGroup));
  for (i = 0; i != n_groups; i++)
  {
    if (resin_store_image_measure_data_group (store, &groups[i]) >
        range->data_size - stalker->range_header_size)
    {
      return FALSE;
    }
  }

  return TRUE;
}

static guint64
resin_store_image_measure_data_group (ResinCodeStore * store,
                                    const ResinCacheImageDataGroup * entry)
{
  ResinStalker * stalker = store->stalker;

  return RESIN_ALIGN_UINT64 (
      ((guint64) entry->n_blocks * sizeof (ResinExecBlock)) +
      ((guint64) entry->n_ic_tables * _resin_stalker_get_ic_entry_size (stalker)),
      stalker->page_size);
}

static void
resin_store_image_resolve_units (ResinStoreImage * self,
                               ResinStalkerCache * cache,
                               const ResinCacheImageHeader * header)
{
  const guint8 * ids;
  guint n_units, i;

  ids = _resin_cache_image_section_data (header, RESIN_CACHE_IMAGE_SECTION_UNITS);
  n_units = _resin_cache_image_section_length (header,
      RESIN_CACHE_IMAGE_SECTION_UNITS, RESIN_STALKER_CACHE_UNIT_ID_SIZE);

  self->unit_ids = ids;
  self->n_units = n_units;
  self->unit_generation = _resin_stalker_cache_get_unit_generation (cache);
  self->unresolved_units = G_MAXUINT64;

  for (i = 0; i != n_units; i++)
  {
    const ResinStalkerCacheUnit * unit;

    unit = _resin_stalker_cache_resolve_unit (cache, self->unit,
        ids + (i * RESIN_STALKER_CACHE_UNIT_ID_SIZE));
    if (unit == NULL)
      continue;

    self->units[i] = unit;
    self->unit_bases[i] = unit->base;
    self->unresolved_units &= ~(G_GUINT64_CONSTANT (1) << i);
  }
}

static void
resin_store_image_resolve_regions (ResinStoreImage * self,
                                 ResinCodeStore * store,
                                 const ResinCacheImageHeader * header)
{
  const gchar * name, * end;
  const guint64 * extents;
  guint i;

  name = _resin_cache_image_section_data (header,
      RESIN_CACHE_IMAGE_SECTION_REGION_NAMES);
  end = name + header->sections[RESIN_CACHE_IMAGE_SECTION_REGION_NAMES].size;
  extents = _resin_cache_image_section_data (header,
      RESIN_CACHE_IMAGE_SECTION_REGION_EXTENTS);

  self->unresolved_regions = G_MAXUINT64;

  for (i = 0; name != end; i++)
  {
    guint j;

    for (j = 0; j != store->key.n_cache_regions; j++)
    {
      const ResinStalkerCacheRegion * region = &store->key.cache_regions[j];

      if (strcmp (region->name, name) == 0 &&
          extents[i] <= region->range.size)
      {
        self->regions[i] = region;
        self->unresolved_regions &= ~(G_GUINT64_CONSTANT (1) << i);
        break;
      }
    }

    name += strlen (name) + 1;
  }
}

static void
resin_store_image_place_data_group (ResinCodeStore * store,
                                  const ResinCacheImageDataGroup * entry,
                                  ResinStoreImageDataGroup * group)
{
  gsize size;
  guint8 * data;

  size = (gsize) resin_store_image_measure_data_group (store, entry);
  data = _resin_store_range_take_data (
      resin_store_image_find_range (store, 0, size), size);
  memset (data, 0, size);

  group->first_block = entry->first_block;
  group->first_ic_table = entry->first_ic_table;
  group->exec_blocks = (ResinExecBlock *) data;
  group->ic_tables = data + (entry->n_blocks * sizeof (ResinExecBlock));
#ifdef RESIN_HAVE_VACANT_IC_ENTRY
  _resin_code_store_vacate_ic_slots ((ResinIcEntry **) group->ic_tables,
      (gsize) entry->n_ic_tables * store->stalker->ic_entries);
#endif
}

static ResinStoreRange *
resin_store_image_find_range (ResinCodeStore * store,
                            gsize code_size,
                            gsize data_size)
{
  ResinStoreRange * current = store->range;
  ResinStoreRange * range;

  for (range = current; range != NULL; range = range->next)
  {
    if (range->code_size - range->code_used >= code_size &&
        range->data_size - range->data_used >= data_size)
    {
      return range;
    }
  }

  range = _resin_store_range_new (store->stalker, current->code_size);
  range->next = current->next;
  g_atomic_pointer_set (&current->next, range);

  return range;
}

static gboolean
resin_store_image_map_spans (ResinStoreImage * self,
                           ResinCodeStore * store,
                           const ResinCacheImageHeader * header,
                           const ResinCacheImageSpan * entries)
{
  ResinStalker * stalker = store->stalker;
  guint8 ** codes;
  ResinStalkerCacheView * views;
  gboolean mapped;
  guint i;

  if (resin_store_image_code_holds_slots () ||
      self->writable_code ||
      stalker->cache_load_mode != RESIN_STALKER_CACHE_LOAD_AUTOMATIC ||
      RESIN_CACHE_IMAGE_PAGE_SIZE % stalker->page_size != 0)
  {
    return FALSE;
  }

  codes = resin_internal_calloc (self->n_spans, sizeof (guint8 *));
  views = resin_internal_calloc (self->n_spans, sizeof (ResinStalkerCacheView));

  for (i = 0; i != self->n_spans; i++)
  {
    codes[i] = resin_store_image_map_span (self, store, header,
        &entries[i], &views[i]);
    if (codes[i] == NULL)
      break;
  }

  mapped = i == self->n_spans;
  if (mapped)
  {
    for (i = 0; i != self->n_spans; i++)
    {
      if (views[i].base != NULL)
      {
        resin_store_image_add_view_range (store, codes[i], entries[i].code_size,
            &views[i]);
      }
      resin_store_image_span_init (&self->spans[i], store, header, &entries[i],
          codes[i], 0, TRUE);
    }
  }
  else
  {
    while (i != 0)
    {
      i--;
      resin_store_image_unmap_span (codes[i], entries[i].code_size, &views[i]);
    }
  }

  resin_internal_free (views);
  resin_internal_free (codes);

  return mapped;
}

static gboolean
resin_store_image_code_holds_slots (void)
{
#ifdef RESIN_HAVE_SLOTS_IN_CODE
  return TRUE;
#else
  return FALSE;
#endif
}

static guint8 *
resin_store_image_map_span (ResinStoreImage * self,
                          ResinCodeStore * store,
                          const ResinCacheImageHeader * header,
                          const ResinCacheImageSpan * entry,
                          ResinStalkerCacheView * view)
{
  ResinStoreRange * range;
  guint8 * code;

  range = resin_store_image_find_range (store, entry->code_size, 0);

  code = _resin_stalker_cache_record_map_private (&self->file,
      (const guint8 *) _resin_cache_image_section_data (header,
        RESIN_CACHE_IMAGE_SECTION_CODE) + entry->code_offset,
      entry->code_size, range->base + range->code_used, view);
  if (code == NULL)
    return NULL;

  if (view->base == NULL)
    range->code_used += entry->code_size;

  if (!resin_store_image_protect_span (code, header, entry))
  {
    resin_store_image_unmap_span (code, entry->code_size, view);
    return NULL;
  }

  return code;
}

static gboolean
resin_store_image_protect_span (guint8 * code,
                              const ResinCacheImageHeader * header,
                              const ResinCacheImageSpan * entry)
{
  const ResinCacheImageDataRun * runs;
  guint32 cursor;
  guint i;

  runs = (const ResinCacheImageDataRun *) _resin_cache_image_section_data (header,
      RESIN_CACHE_IMAGE_SECTION_DATA_RUNS) + entry->first_data_run;
  cursor = 0;
  for (i = 0; i <= entry->n_data_runs; i++)
  {
    guint32 run_start, run_end;

    if (i != entry->n_data_runs)
    {
      run_start = runs[i].offset - entry->code_offset;
      run_end = run_start + runs[i].size;
    }
    else
    {
      run_start = entry->code_size;
      run_end = entry->code_size;
    }

    if ((run_start != cursor && !_resin_stalker_cache_fs_protect (code + cursor,
          run_start - cursor, RESIN_STALKER_CACHE_FS_CODE)) ||
        (run_end != run_start && !_resin_stalker_cache_fs_protect (
          code + run_start, run_end - run_start, RESIN_STALKER_CACHE_FS_DATA)))
    {
      return FALSE;
    }

    cursor = run_end;
  }

  return TRUE;
}

static void
resin_store_image_unmap_span (guint8 * code,
                            gsize size,
                            const ResinStalkerCacheView * view)
{
  if (view->base != NULL)
    _resin_stalker_cache_fs_unmap (view->base, view->size);
  else
    resin_memory_decommit (code, size);
}

static void
resin_store_image_add_view_range (ResinCodeStore * store,
                                guint8 * code,
                                gsize size,
                                const ResinStalkerCacheView * view)
{
  ResinStoreRange * head = store->range;
  ResinStoreRange * range;

  range = resin_internal_calloc (1, sizeof (ResinStoreRange));
  range->base = code;
  range->code_size = size;
  range->code_prot = RESIN_PAGE_RX;
  range->code_used = size;
  range->view = *view;
  range->next = head->next;
  g_atomic_pointer_set (&head->next, range);
}

static void
resin_store_image_place_span (ResinStoreImage * self,
                            ResinCodeStore * store,
                            const ResinCacheImageHeader * header,
                            const ResinCacheImageSpan * entry,
                            ResinStoreImageSpan * span)
{
  ResinStoreRange * range;
  guint8 * code;

  range = resin_store_image_find_range (store, entry->code_size, 0);

  code = _resin_store_range_take_code (range, entry->code_size);

  memcpy (code + range->writable_delta,
      (const guint8 *) _resin_cache_image_section_data (header,
        RESIN_CACHE_IMAGE_SECTION_CODE) + entry->code_offset,
      entry->code_size);

  resin_store_image_span_init (span, store, header, entry, code,
      range->writable_delta, FALSE);
}

static void
resin_store_image_unlink (ResinStoreImage * self,
                        const ResinCacheImageHeader * header)
{
  const ResinCacheImageLink * links;
  guint n_links, i;
  ResinCodeWriteBatch batch;

  links = _resin_cache_image_section_data (header, RESIN_CACHE_IMAGE_SECTION_LINKS);
  n_links = _resin_cache_image_section_length (header,
      RESIN_CACHE_IMAGE_SECTION_LINKS, sizeof (ResinCacheImageLink));

  _resin_code_write_batch_init (&batch);

  for (i = 0; i != n_links; i++)
  {
    const ResinCacheImageLink * link = &links[i];
    ResinStoreImageSpan * span = resin_store_image_find_span (self, link->field);

    _resin_code_write_batch_write_code (&batch, &span->code_slab.slab,
        span->origin + link->field, link->original);
  }

  _resin_code_write_batch_finish (&batch);
}

static void
resin_store_image_apply_slots (ResinStoreImage * self,
                             ResinCodeStore * store,
                             const ResinCacheImageHeader * header)
{
  const ResinCacheImageSlotGroup * groups;
  guint n_groups, i;
  const guint32 * slots;

  groups = _resin_cache_image_section_data (header,
      RESIN_CACHE_IMAGE_SECTION_SLOT_GROUPS);
  n_groups = _resin_cache_image_section_length (header,
      RESIN_CACHE_IMAGE_SECTION_SLOT_GROUPS, sizeof (ResinCacheImageSlotGroup));
  slots = _resin_cache_image_section_data (header, RESIN_CACHE_IMAGE_SECTION_SLOTS);

  for (i = 0; i != n_groups; i++)
  {
    const ResinCacheImageSlotGroup * group = &groups[i];
    ResinStoreImageSpan * span = &self->spans[group->span];
    guint8 * code;
    ResinAddress base;

    code = span->origin + span->code_slab.slab.writable_delta;

    if (resin_store_image_resolve_slot_base (self, store, group, &base))
    {
      gboolean is_signed;
      guint j;

      is_signed = RESIN_CACHE_SLOT_KIND_IS_SIGNED (group->kind);

      for (j = 0; j != group->n_slots; j++)
      {
        ResinCacheSlot * slot = (ResinCacheSlot *) (code + slots[j]);
        ResinCacheSlot value = *slot + base;

        *slot = is_signed ? resin_sign_code_address (value) : value;
      }
    }

    slots += group->n_slots;
  }
}

static gboolean
resin_store_image_resolve_slot_base (ResinStoreImage * self,
                                   ResinCodeStore * store,
                                   const ResinCacheImageSlotGroup * group,
                                   ResinAddress * base)
{
  const ResinStoreImageDataGroup * data;

  switch (RESIN_CACHE_SLOT_KIND_TARGET (group->kind))
  {
    case RESIN_CACHED_FIXUP_TARGET_BLOCK:
      data = &self->data_groups[group->arg];
      *base = RESIN_ADDRESS (data->exec_blocks) -
          ((ResinAddress) data->first_block * sizeof (ResinExecBlock));
      return TRUE;
    case RESIN_CACHED_FIXUP_TARGET_IC:
      data = &self->data_groups[group->arg];
      *base = RESIN_ADDRESS (data->ic_tables) -
          ((ResinAddress) data->first_ic_table *
           _resin_stalker_get_ic_entry_size (store->stalker));
      return TRUE;
    case RESIN_CACHED_FIXUP_TARGET_CODE:
      *base = RESIN_ADDRESS (self->spans[group->span].origin);
      return TRUE;
    case RESIN_CACHED_FIXUP_TARGET_IMAGE:
      if (((self->unresolved_units >> group->arg) & 1) != 0)
        return FALSE;
      *base = self->units[group->arg]->base;
      return TRUE;
    case RESIN_CACHED_FIXUP_TARGET_REGION:
      if (((self->unresolved_regions >> group->arg) & 1) != 0)
        return FALSE;
      *base = self->regions[group->arg]->range.base_address;
      return TRUE;
    default:
      *base = RESIN_ADDRESS (store->key.user_data);
      return TRUE;
  }
}

static void
resin_store_image_prepare_blocks (ResinStoreImage * self,
                                ResinExecCtx * ctx,
                                gconstpointer requested_address)
{
  ResinCodeStore * store = ctx->store;
  ResinStalkerCachedBlock * available_blocks;
  ResinStalkerRestoreResult * results;
  guint n_available, i;
  const ResinStalkerCachedBlock * requested_block;

  available_blocks =
      resin_internal_malloc (self->n_blocks * sizeof (ResinStalkerCachedBlock));
  results =
      resin_internal_malloc (self->n_blocks * sizeof (ResinStalkerRestoreResult));
  n_available = 0;
  requested_block = NULL;

  for (i = 0; i != self->n_blocks; i++)
  {
    const ResinCacheImageBlock * entry = &self->blocks[i];
    ResinStoreImageDataGroup * data;
    ResinExecBlock * block;
    ResinStoreImageSpan * span;
    gpointer real_address;

    data = resin_store_image_find_data_group (self, i);
    block = &data->exec_blocks[i - data->first_block];
    span = resin_store_image_find_span (self, entry->code_offset);
    real_address = GSIZE_TO_POINTER (self->unit_base + entry->real_offset);

    resin_store_image_prepare_block (self, span, data, entry, block, store,
        real_address);

    if ((entry->flags & RESIN_CACHED_BLOCK_DEAD) != 0 ||
        !resin_store_image_block_is_valid (self, span, entry, store,
          real_address))
    {
      self->block_flags[i] = RESIN_IMAGE_BLOCK_FAILED;
      continue;
    }

    _resin_exec_block_describe_cached (block,
        self->cache_data + entry->cache_data_offset, entry->cache_data_size,
        &available_blocks[n_available]);
    if (_resin_exec_block_get_real_address (block) == requested_address)
      requested_block = &available_blocks[n_available];
    results[n_available] = RESIN_STALKER_RESTORE_ACCEPTED;
    n_available++;
  }

  _resin_exec_ctx_restore_blocks (ctx, available_blocks, n_available,
      requested_block, results);

  n_available = 0;
  for (i = 0; i != self->n_blocks; i++)
  {
    guint8 * flags = &self->block_flags[i];
    ResinExecBlock * block;

    if (*flags == 0)
    {
      *flags = resin_store_image_block_flags_for_restore_result (
          results[n_available++]);
    }

    if (*flags == 0)
    {
      resin_store_image_activate_block (self, i, store);
      continue;
    }

    block = _resin_store_image_get_block (self, i);
    if ((*flags & RESIN_IMAGE_BLOCK_DEFERRED) == 0)
      block->last_callout = NULL;
    block->invalidated = TRUE;
  }

  resin_internal_free (results);
  resin_internal_free (available_blocks);
}

static ResinStoreImageDataGroup *
resin_store_image_find_data_group (ResinStoreImage * self,
                                 guint index)
{
  guint i = self->n_data_groups - 1;

  while (index < self->data_groups[i].first_block)
    i--;

  return &self->data_groups[i];
}

static ResinStoreImageSpan *
resin_store_image_find_span (ResinStoreImage * self,
                           guint32 code_offset)
{
  guint i;

  for (i = self->n_spans - 1; i != 0; i--)
  {
    const ResinStoreImageSpan * span = &self->spans[i];

    if (code_offset >= (guint32) (span->code - span->origin))
      break;
  }

  return &self->spans[i];
}

static void
resin_store_image_prepare_block (ResinStoreImage * self,
                               ResinStoreImageSpan * span,
                               ResinStoreImageDataGroup * data,
                               const ResinCacheImageBlock * entry,
                               ResinExecBlock * block,
                               ResinCodeStore * store,
                               gpointer real_address)
{
  ResinStalker * stalker = store->stalker;

  block->next = NULL;
  block->store = store;
  block->code_slab = &span->code_slab;
  block->slow_slab = &span->slow_slab;
  block->storage_block = NULL;
  block->real_start = real_address;
  block->code_start = span->origin + entry->code_offset;
  block->slow_start = span->origin + entry->slow_offset;
  block->real_size = entry->real_size;
  block->code_size = entry->code_size;
  block->slow_size = entry->slow_size;
  block->capacity = entry->code_size +
      _resin_stalker_snapshot_space_needed_for (stalker, entry->real_size);
  block->last_callout =
      (entry->last_callout_offset != RESIN_CACHED_BLOCK_NO_CALLOUT)
      ? (ResinCalloutEntry *) (span->origin + entry->last_callout_offset)
      : NULL;
  block->flags = _resin_cached_block_flags_to_mode (entry->flags);
#ifdef RESIN_HAVE_ENCODED_IC_ENTRIES
  _resin_exec_block_encode_ic_entry (block);
#endif
  block->recycle_count = 0;
  block->invalidated = FALSE;
  block->ic_entries = (entry->n_ic_tables != 0)
      ? (ResinIcEntry **) (data->ic_tables +
          ((entry->first_ic_table - data->first_ic_table +
            entry->n_ic_tables - 1) *
           _resin_stalker_get_ic_entry_size (stalker)))
      : NULL;
}

static gboolean
resin_store_image_block_is_valid (ResinStoreImage * self,
                                ResinStoreImageSpan * span,
                                const ResinCacheImageBlock * entry,
                                ResinCodeStore * store,
                                gpointer real_address)
{
  ResinStalker * stalker = store->stalker;
  const ResinStalkerCacheUnit * unit = self->unit;

  if (!_resin_stalker_cache_unit_covers (unit, entry->real_offset,
        entry->real_size) ||
      (entry->unit_mask & self->unresolved_units) != 0 ||
      (entry->region_mask & self->unresolved_regions) != 0)
  {
    return FALSE;
  }

  resin_ensure_code_readable (real_address, stalker->page_size);
  if (memcmp (real_address,
      span->origin + entry->code_offset + entry->code_size,
      entry->real_size) != 0)
  {
    return FALSE;
  }

  if ((entry->flags & RESIN_CACHED_BLOCK_CALL_CHECKED) != 0 &&
      !_resin_store_image_call_verdict_holds (store, entry->flags,
        self->units[entry->call_target_unit]->base +
        entry->call_target_offset))
  {
    return FALSE;
  }

  return !_resin_stalker_has_call_probes_at (stalker,
      GSIZE_TO_POINTER (_resin_stalker_encode_code_address (
        RESIN_ADDRESS (real_address),
        _resin_cached_block_flags_to_mode (entry->flags))));
}

gboolean
_resin_store_image_call_verdict_holds (ResinCodeStore * store,
                                     ResinCachedBlockFlags flags,
                                     ResinAddress target)
{
  gboolean was_excluded = (flags & RESIN_CACHED_BLOCK_CALL_EXCLUDED) != 0;

  return _resin_code_store_is_excluding_call (store, GSIZE_TO_POINTER (target)) ==
      was_excluded;
}

static guint8
resin_store_image_block_flags_for_restore_result (ResinStalkerRestoreResult result)
{
  if (result == RESIN_STALKER_RESTORE_ACCEPTED)
    return 0;

  if (result == RESIN_STALKER_RESTORE_REJECTED)
    return RESIN_IMAGE_BLOCK_FAILED | RESIN_IMAGE_BLOCK_REJECTED;

  return RESIN_IMAGE_BLOCK_FAILED | RESIN_IMAGE_BLOCK_DEFERRED;
}

static void
resin_store_image_activate_block (ResinStoreImage * self,
                                guint index,
                                ResinCodeStore * store)
{
  const ResinCacheImageBlock * entry = &self->blocks[index];
  ResinExecBlock * block = _resin_store_image_get_block (self, index);

  block->recycle_count = MAX (store->stalker->trust_threshold, 0);

  _resin_exec_block_restore_excluded_calls (block,
      self->excluded_calls + entry->first_excluded_call,
      entry->n_excluded_calls);
}

ResinExecBlock *
_resin_store_image_get_block (ResinStoreImage * self,
                            guint index)
{
  ResinStoreImageDataGroup * data = resin_store_image_find_data_group (self, index);

  return &data->exec_blocks[index - data->first_block];
}

static void
resin_store_image_divert_failed_blocks (ResinStoreImage * self,
                                      ResinCodeStore * store)
{
  ResinCodeWriteBatch batch;
  guint i;

  _resin_code_write_batch_init (&batch);

  for (i = 0; i != self->n_blocks; i++)
  {
    if ((self->block_flags[i] & RESIN_IMAGE_BLOCK_FAILED) == 0)
      continue;

    _resin_exec_block_route_entry (_resin_store_image_get_block (self, i),
        resin_store_image_find_diversion (self, i), RESIN_FIELD_WRITE_DIRECT,
        &batch);
  }

  _resin_code_write_batch_finish (&batch);
}

static gconstpointer
resin_store_image_find_diversion (ResinStoreImage * self,
                                guint index)
{
  guint replacement;

  if (!resin_store_image_find_replacement (self, index, &replacement))
    return _resin_exec_block_get_trampoline (_resin_store_image_get_block (self,
        index));

  return _resin_exec_block_get_body (
      _resin_store_image_get_block (self, replacement));
}

static gboolean
resin_store_image_find_replacement (ResinStoreImage * self,
                                  guint index,
                                  guint * replacement)
{
  return (self->blocks[index].flags & RESIN_CACHED_BLOCK_DEAD) != 0 &&
      (self->block_flags[index] & RESIN_IMAGE_BLOCK_FAILED) != 0 &&
      _resin_store_image_find_block (self, self->blocks[index].real_offset,
        replacement) &&
      (self->block_flags[*replacement] &
        (RESIN_IMAGE_BLOCK_FAILED | RESIN_IMAGE_BLOCK_DEFERRED)) !=
        RESIN_IMAGE_BLOCK_FAILED;
}

gboolean
_resin_store_image_find_code (ResinStoreImage * self,
                            ResinAddress offset,
                            guint * index)
{
  ResinExecBlockFlags mode;
  guint64 real_offset;

  real_offset = _resin_stalker_decode_code_address (offset, &mode);

  return _resin_store_image_find_block (self, real_offset, index) &&
      _resin_cached_block_flags_to_mode (self->blocks[*index].flags) == mode;
}

gboolean
_resin_store_image_find_block (ResinStoreImage * self,
                             guint64 real_offset,
                             guint * index)
{
  guint low, high;

  low = 0;
  high = self->n_lookup_entries;

  while (low != high)
  {
    guint mid = low + ((high - low) / 2);
    const ResinCacheImageLookupEntry * entry = &self->lookup[mid];

    if (entry->real_offset == real_offset)
    {
      *index = entry->block;
      return TRUE;
    }

    if (entry->real_offset < real_offset)
      low = mid + 1;
    else
      high = mid;
  }

  return FALSE;
}

static void
resin_store_image_route_activation_targets (ResinStoreImage * self,
                                          ResinCodeStore * store)
{
  ResinMetalArray * activations = &store->pending_activations;
  ResinCodeWriteBatch batch;
  guint i;

  _resin_code_write_batch_init (&batch);

  for (i = 0; i != activations->length; i++)
  {
    const ResinPendingActivation * activation =
        resin_metal_array_element_at (activations, i);
    guint index;
    ResinExecBlock * block;

    if (!_resin_store_image_find_code (self,
        RESIN_ADDRESS (activation->target) - self->unit_base, &index))
    {
      continue;
    }

    block = _resin_store_image_get_block (self, index);

    _resin_exec_block_route_entry (block, _resin_exec_block_get_trampoline (block),
        RESIN_FIELD_WRITE_DIRECT, &batch);
  }

  _resin_code_write_batch_finish (&batch);
}

static void
resin_store_image_apply_late_links (ResinStoreImage * self,
                                  const ResinCacheImageHeader * header)
{
  guint i;

  self->links =
      _resin_cache_image_section_data (header, RESIN_CACHE_IMAGE_SECTION_LINKS);
  self->n_links = _resin_cache_image_section_length (header,
      RESIN_CACHE_IMAGE_SECTION_LINKS, sizeof (ResinCacheImageLink));
  self->late_links = _resin_cache_image_section_data (header,
      RESIN_CACHE_IMAGE_SECTION_LATE_LINKS);
  self->n_late_links = _resin_cache_image_section_length (header,
      RESIN_CACHE_IMAGE_SECTION_LATE_LINKS, sizeof (ResinCacheImageLateLink));

  for (i = 0; i != self->n_late_links; i++)
  {
    const ResinCacheImageLateLink * link = &self->late_links[i];
    ResinStoreImageSpan * span;
    gpointer * cell;

    if (link->target == G_MAXUINT32 ||
        (self->block_flags[link->target] & RESIN_IMAGE_BLOCK_FAILED) != 0)
    {
      continue;
    }

    span = resin_store_image_find_span (self, link->cell);
    cell = (gpointer *) (span->origin + link->cell +
        span->code_slab.slab.writable_delta);
    *cell = _resin_exec_block_get_entry (
        _resin_store_image_get_block (self, link->target));
  }
}

static void
resin_store_image_publish_branch_targets (ResinStoreImage * self,
                                        ResinCodeStore * store)
{
  guint i;

  for (i = 0; i != self->n_blocks; i++)
  {
    if ((self->block_flags[i] & RESIN_IMAGE_BLOCK_FAILED) != 0)
      continue;

    resin_store_image_publish_branch_target (self, i, store);
  }
}

static void
resin_store_image_publish_branch_target (ResinStoreImage * self,
                                       guint index,
                                       ResinCodeStore * store)
{
  ResinIcEntry * entry;
  ResinIcEntry ** slot;

  entry =
      _resin_exec_block_get_ic_entry (_resin_store_image_get_block (self, index));
  slot = &store->branch_targets[_resin_code_store_branch_target_index (store,
      entry->real_start)];
  if (g_atomic_pointer_get (slot) == RESIN_VACANT_IC_ENTRY)
    g_atomic_pointer_set (slot, entry);
}

void
_resin_store_image_free (ResinStoreImage * self)
{
  if (self->file.blob != NULL)
    _resin_stalker_cache_record_release (&self->file);

  resin_internal_free (self->block_flags);
  resin_internal_free (self->data_groups);
  resin_internal_free (self->spans);
  resin_internal_free (self);
}

void
_resin_store_image_list_block (ResinStoreImage * self,
                             guint index,
                             ResinCodeStore * store)
{
  guint8 * flags = &self->block_flags[index];
  ResinExecBlock * block;

  if ((*flags & RESIN_IMAGE_BLOCK_LISTED) != 0)
    return;

  block = _resin_store_image_get_block (self, index);
  block->next = store->block_list;
  store->block_list = block;
  *flags |= RESIN_IMAGE_BLOCK_LISTED;
}

void
_resin_store_image_verify_units (ResinStoreImage * self,
                               ResinStalkerCache * cache)
{
  guint generation;
  guint64 moved_units;
  guint i;

  generation = _resin_stalker_cache_get_unit_generation (cache);
  if (generation == self->unit_generation)
    return;
  self->unit_generation = generation;

  moved_units = 0;
  for (i = 0; i != self->n_units; i++)
  {
    const guint64 bit = G_GUINT64_CONSTANT (1) << i;
    const ResinStalkerCacheUnit * unit;

    if ((self->unresolved_units & bit) != 0)
      continue;

    unit = _resin_stalker_cache_resolve_unit (cache, self->unit,
        self->unit_ids + (i * RESIN_STALKER_CACHE_UNIT_ID_SIZE));
    if (unit != self->units[i] || unit->base != self->unit_bases[i])
      moved_units |= bit;
  }

  if (moved_units != 0)
  {
    self->unresolved_units |= moved_units;
    resin_store_image_invalidate_units (self, moved_units);
  }
}

static void
resin_store_image_invalidate_units (ResinStoreImage * self,
                                  guint64 unit_mask)
{
  ResinCodeWriteBatch batch;
  guint i;

  _resin_code_write_batch_init (&batch);

  for (i = 0; i != self->n_blocks; i++)
  {
    ResinExecBlock * block;

    if ((self->blocks[i].unit_mask & unit_mask) == 0 ||
        (self->block_flags[i] & RESIN_IMAGE_BLOCK_FAILED) != 0)
    {
      continue;
    }

    block = _resin_store_image_get_block (self, i);

    block->invalidated = TRUE;
    _resin_exec_block_route_entry (block,
        _resin_exec_block_compute_entry_target (block), RESIN_FIELD_WRITE_PATCH,
        &batch);
  }

  _resin_code_write_batch_finish (&batch);
}

gboolean
_resin_store_image_reconsider_block (ResinStoreImage * self,
                                   guint index,
                                   ResinExecCtx * ctx)
{
  ResinCodeStore * store = ctx->store;
  const ResinCacheImageBlock * entry = &self->blocks[index];
  ResinExecBlock * block = _resin_store_image_get_block (self, index);
  ResinExecBlock * stand_in = block->storage_block;
  ResinStalkerRestoreResult result;

  _resin_store_image_verify_units (self, store->cache);

  if (!resin_store_image_block_is_valid (self,
        resin_store_image_find_span (self, entry->code_offset), entry, store,
        block->real_start) ||
      (stand_in != NULL &&
       (stand_in->flags & RESIN_EXEC_BLOCK_USES_EXCLUSIVE_ACCESS) != 0))
  {
    return resin_store_image_retire_block (self, index, ctx);
  }

  result = _resin_exec_block_restore (block, ctx,
      self->cache_data + entry->cache_data_offset, entry->cache_data_size);

  if (result == RESIN_STALKER_RESTORE_ACCEPTED)
  {
    resin_store_image_admit_block (self, index, store);
    g_atomic_int_inc (&ctx->stalker->cached_block_loads);
    return FALSE;
  }

  if (result == RESIN_STALKER_RESTORE_REJECTED)
  {
    self->block_flags[index] |= RESIN_IMAGE_BLOCK_REJECTED;
    return resin_store_image_retire_block (self, index, ctx);
  }

  if (stand_in != NULL)
    return FALSE;

  block->storage_block = _resin_exec_ctx_compile_storage_block (ctx, block);

  return TRUE;
}

static gboolean
resin_store_image_retire_block (ResinStoreImage * self,
                              guint index,
                              ResinExecCtx * ctx)
{
  ResinExecBlock * block = _resin_store_image_get_block (self, index);

  self->block_flags[index] &= ~RESIN_IMAGE_BLOCK_DEFERRED;
  block->last_callout = NULL;

  if (block->storage_block != NULL)
  {
    _resin_exec_block_forward (block, block->storage_block);
    return FALSE;
  }

  _resin_exec_block_replace (block, ctx);

  return TRUE;
}

static void
resin_store_image_admit_block (ResinStoreImage * self,
                             guint index,
                             ResinCodeStore * store)
{
  ResinExecBlock * block = _resin_store_image_get_block (self, index);

  self->block_flags[index] &=
      ~(RESIN_IMAGE_BLOCK_FAILED | RESIN_IMAGE_BLOCK_DEFERRED);
  resin_store_image_activate_block (self, index, store);
  _resin_store_image_list_block (self, index, store);

  block->storage_block = NULL;
  block->invalidated = FALSE;
  _resin_exec_block_update_patch_point (block);

  if ((store->key.sink_mask & RESIN_COMPILE) == 0)
    resin_store_image_publish_branch_target (self, index, store);
}

gboolean
_resin_store_image_link_late (ResinStoreImage * self,
                            guint source,
                            gsize code_offset,
                            gpointer target,
                            ResinCodeStore * store)
{
  const guint32 field = self->blocks[source].code_offset + code_offset;
  guint i;
  ResinStoreImageSpan * span;
  gpointer * cell;

  for (i = resin_store_image_find_first_late_link (self, source);
      i != self->n_late_links && self->late_links[i].source == source;
      i++)
  {
    if (self->late_links[i].field == field)
      break;
  }
  if (i == self->n_late_links || self->late_links[i].field != field)
    return FALSE;

  span = resin_store_image_find_span (self, self->late_links[i].cell);
  cell = (gpointer *) (span->origin + self->late_links[i].cell);

  if (span->code_slab.slab.is_mapped)
  {
    g_atomic_pointer_set (cell, target);
    return TRUE;
  }

  _resin_stalker_thaw (store->stalker, cell, sizeof (gpointer));
  g_atomic_pointer_set (
      (gpointer *) _resin_slab_writable (&span->code_slab.slab, cell), target);
  _resin_stalker_freeze (store->stalker, cell, sizeof (gpointer));

  return TRUE;
}

static guint
resin_store_image_find_first_late_link (ResinStoreImage * self,
                                      guint source)
{
  guint low, high;

  low = 0;
  high = self->n_late_links;

  while (low != high)
  {
    guint mid = low + ((high - low) / 2);

    if (self->late_links[mid].source < source)
      low = mid + 1;
    else
      high = mid;
  }

  return low;
}

void
_resin_store_image_mark_exclusive_successors (ResinStoreImage * self,
                                            guint index,
                                            guint depth)
{
  guint i;

  if (depth == RESIN_EXCLUSIVE_ACCESS_MAX_DEPTH)
    return;

  for (i = resin_store_image_find_first_link (self, index);
      i != self->n_links && self->links[i].source == index;
      i++)
  {
    resin_store_image_mark_exclusive_successor (self,
        resin_store_image_follow_diversion (self, self->links[i].target), depth);
  }

  for (i = resin_store_image_find_first_late_link (self, index);
      i != self->n_late_links && self->late_links[i].source == index;
      i++)
  {
    const guint target = self->late_links[i].target;

    if (target != G_MAXUINT32)
      resin_store_image_mark_exclusive_successor (self, target, depth);
  }
}

static guint
resin_store_image_find_first_link (ResinStoreImage * self,
                                 guint source)
{
  guint low, high;

  low = 0;
  high = self->n_links;

  while (low != high)
  {
    guint mid = low + ((high - low) / 2);

    if (self->links[mid].source < source)
      low = mid + 1;
    else
      high = mid;
  }

  return low;
}

static void
resin_store_image_mark_exclusive_successor (ResinStoreImage * self,
                                          guint index,
                                          guint depth)
{
  ResinExecBlock * successor = _resin_store_image_get_block (self, index);
  guint8 * flags = &self->block_flags[index];

  if ((successor->flags & RESIN_EXEC_BLOCK_USES_EXCLUSIVE_ACCESS) != 0)
    return;

  if ((*flags & RESIN_IMAGE_BLOCK_DEFERRED) == 0 &&
      ((*flags & RESIN_IMAGE_BLOCK_FAILED) != 0 ||
       successor->invalidated ||
       successor->storage_block != NULL))
  {
    return;
  }

  *flags &= ~RESIN_IMAGE_BLOCK_DEFERRED;
  _resin_exec_block_add_flags (successor, RESIN_EXEC_BLOCK_USES_EXCLUSIVE_ACCESS);
  _resin_exec_block_invalidate (successor);
  _resin_code_store_withhold_block (successor->store, successor);

  _resin_store_image_mark_exclusive_successors (self, index, depth + 1);
}

static guint
resin_store_image_follow_diversion (ResinStoreImage * self,
                                  guint index)
{
  guint replacement;

  if (resin_store_image_find_replacement (self, index, &replacement))
    return replacement;

  return index;
}

static void
resin_store_image_span_init (ResinStoreImageSpan * self,
                           ResinCodeStore * store,
                           const ResinCacheImageHeader * header,
                           const ResinCacheImageSpan * entry,
                           guint8 * code,
                           gssize writable_delta,
                           gboolean is_mapped)
{
  ResinSlab * code_slab = &self->code_slab.slab;
  ResinSlab * slow = &self->slow_slab.slab;
  ResinSlab * pool = &self->pool.slab;
  ResinSlab * head = &store->code_slab->slab;
  guint i;

  self->code = code;
  self->origin = code - entry->code_offset;
  self->size = entry->code_size;

  pool->data = code;
  pool->writable_delta = 0;
  pool->offset = 0;
  pool->size = 0;
  pool->next = NULL;
  pool->is_mapped = is_mapped;

  code_slab->data = code;
  code_slab->writable_delta = writable_delta;
  code_slab->offset = entry->code_size;
  code_slab->size = entry->code_size;
  code_slab->is_mapped = is_mapped;
  self->code_slab.pool = &self->pool;

  *slow = *code_slab;
  slow->next = NULL;
  self->slow_slab.pool = &self->pool;

  for (i = 0; i != RESIN_STALKER_N_INVALIDATORS; i++)
  {
    gpointer invalidator =
        code + header->helpers[RESIN_STALKER_FIRST_INVALIDATOR + i];

    self->code_slab.invalidators[i] = invalidator;
    self->slow_slab.invalidators[i] = invalidator;
  }

  code_slab->next = head->next;
  head->next = code_slab;
}
