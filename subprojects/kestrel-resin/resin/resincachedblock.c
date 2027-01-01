/*
 * Copyright (C) 2014-2026 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#include "resincodestore-priv.h"

#include <string.h>

typedef struct _ResinCacheLoad ResinCacheLoad;

struct _ResinCacheLoad
{
  ResinCodeStore * store;
  ResinExecBlock * block;
  const ResinStalkerCacheUnit * unit;
  const ResinCachedBlock * cached;

  const ResinStalkerCacheUnit * units[RESIN_CACHED_BLOCK_MAX_UNITS];
  const ResinStalkerCacheRegion * regions[RESIN_CACHED_BLOCK_MAX_REGIONS];
  guint8 * ic_tables;
  guint8 * parts[RESIN_N_CODE_PARTS];
  gsize part_sizes[RESIN_N_CODE_PARTS];
  gssize writable_deltas[RESIN_N_CODE_PARTS];
};

G_STATIC_ASSERT (sizeof (ResinCachedBlockHeader) == 72);
G_STATIC_ASSERT (G_STRUCT_OFFSET (ResinCachedBlockHeader, call_target_offset) ==
    64);

static ResinCachedBlockLookup resin_cached_block_place (const ResinCachedBlock * self,
    ResinExecCtx * ctx, ResinExecBlock * block, const ResinStalkerCacheUnit * unit);
static gboolean resin_cache_load_init (ResinCacheLoad * self, ResinExecBlock * block,
    const ResinStalkerCacheUnit * unit, const ResinCachedBlock * cached);
static gboolean resin_cache_load_resolve_units (ResinCacheLoad * self);
static gboolean resin_cache_load_resolve_regions (ResinCacheLoad * self);
static gboolean resin_cache_load_apply_fixup (ResinCacheLoad * self,
    const ResinCachedFixup * fixup);
static gboolean resin_cache_load_resolve (ResinCacheLoad * self,
    const ResinCachedFixup * fixup, ResinAddress * value);

ResinCachedBlockLookup
_resin_cached_block_load (ResinExecCtx * ctx,
                        ResinExecBlock * block,
                        const ResinStalkerCacheUnit * unit)
{
  ResinCachedBlockLookup lookup;
  ResinCodeStore * store = ctx->store;
  ResinStalkerCacheRecord record;
  ResinCachedBlock cached;

  if (!_resin_stalker_cache_lookup (store->cache, store->cache_recipe, unit,
      RESIN_ADDRESS (block->real_start) - unit->base, &record))
  {
    return RESIN_CACHED_BLOCK_MISSING;
  }

  if (!_resin_cached_block_parse (&cached, record.data, record.size) ||
      _resin_cached_block_flags_to_mode (cached.header->flags) !=
        (block->flags & RESIN_EXEC_BLOCK_MODE_MASK))
  {
    lookup = RESIN_CACHED_BLOCK_MISSING;
  }
  else if ((cached.header->flags & RESIN_CACHED_BLOCK_WITHHELD) != 0)
    lookup = RESIN_CACHED_BLOCK_WITHHOLDING;
  else
    lookup = resin_cached_block_place (&cached, ctx, block, unit);

  _resin_stalker_cache_record_release (&record);

  return lookup;
}

gboolean
_resin_cached_block_parse (ResinCachedBlock * self,
                         gconstpointer data,
                         gsize size)
{
  const ResinCachedBlockHeader * header = data;
  const guint8 * cursor;

  if (size < sizeof (ResinCachedBlockHeader) ||
      _resin_cached_block_measure (header) != size)
  {
    return FALSE;
  }

  cursor = (const guint8 *) (header + 1);

  self->header = header;

  self->unit_ids = cursor;
  cursor += header->n_units * RESIN_STALKER_CACHE_UNIT_ID_SIZE;

  self->region_names = (const gchar *) cursor;
  cursor += RESIN_ALIGN_SIZE (header->region_names_size, 8);

  self->fixups = (const ResinCachedFixup *) cursor;
  cursor += header->n_fixups * sizeof (ResinCachedFixup);

  self->excluded_calls = (const ResinCachedExcludedCall *) cursor;
  cursor += header->n_excluded_calls * sizeof (ResinCachedExcludedCall);

  self->links = (const ResinCachedLink *) cursor;
  cursor += header->n_links * sizeof (ResinCachedLink);

  self->data_ranges = (const ResinCachedDataRange *) cursor;
  cursor += header->n_data_ranges * sizeof (ResinCachedDataRange);

  self->cache_data = cursor;
  cursor += RESIN_ALIGN_SIZE (header->cache_data_size, 8);

  self->real_code = cursor;
  cursor += RESIN_ALIGN_SIZE (header->real_size, 8);

  self->code = cursor;
  cursor += RESIN_ALIGN_SIZE (header->code_size, 8);

  self->slow_code = cursor;
  cursor += RESIN_ALIGN_SIZE (header->slow_size, 8);

  self->pool = cursor;

  return TRUE;
}

guint64
_resin_cached_block_measure (const ResinCachedBlockHeader * header)
{
  return sizeof (ResinCachedBlockHeader) +
      ((guint64) header->n_units * RESIN_STALKER_CACHE_UNIT_ID_SIZE) +
      RESIN_ALIGN_UINT64 (header->region_names_size, 8) +
      ((guint64) header->n_fixups * sizeof (ResinCachedFixup)) +
      ((guint64) header->n_excluded_calls * sizeof (ResinCachedExcludedCall)) +
      ((guint64) header->n_links * sizeof (ResinCachedLink)) +
      ((guint64) header->n_data_ranges * sizeof (ResinCachedDataRange)) +
      RESIN_ALIGN_UINT64 (header->cache_data_size, 8) +
      RESIN_ALIGN_UINT64 (header->real_size, 8) +
      RESIN_ALIGN_UINT64 (header->code_size, 8) +
      RESIN_ALIGN_UINT64 (header->slow_size, 8) +
      header->pool_size;
}

static ResinCachedBlockLookup
resin_cached_block_place (const ResinCachedBlock * self,
                        ResinExecCtx * ctx,
                        ResinExecBlock * block,
                        const ResinStalkerCacheUnit * unit)
{
  const ResinCachedBlockHeader * header = self->header;
  ResinCacheLoad load;
  guint i;
  ResinStalkerRestoreResult result;

  if (!resin_cache_load_init (&load, block, unit, self))
    return RESIN_CACHED_BLOCK_MISSING;

  memcpy (block->code_start + load.writable_deltas[RESIN_CODE_PART_FAST],
      self->code, header->code_size);
  memcpy (block->slow_start + load.writable_deltas[RESIN_CODE_PART_SLOW],
      self->slow_code, header->slow_size);
  memcpy (load.parts[RESIN_CODE_PART_POOL], self->pool, header->pool_size);

  for (i = 0; i != header->n_fixups; i++)
  {
    if (!resin_cache_load_apply_fixup (&load, &self->fixups[i]))
      return RESIN_CACHED_BLOCK_MISSING;
  }

  block->real_size = header->real_size;
  block->code_size = header->code_size;
  block->slow_size = header->slow_size;

  result = _resin_exec_block_restore (block, ctx, self->cache_data,
      header->cache_data_size);
  if (result == RESIN_STALKER_RESTORE_REJECTED)
    return RESIN_CACHED_BLOCK_MISSING;
  if (result == RESIN_STALKER_RESTORE_DEFERRED)
    return RESIN_CACHED_BLOCK_DEFERRED;

  block->last_callout =
      (header->last_callout_offset != RESIN_CACHED_BLOCK_NO_CALLOUT)
      ? (ResinCalloutEntry *) (load.parts[RESIN_CODE_PART_POOL] +
          header->last_callout_offset)
      : NULL;
  _resin_slab_reserve (&block->code_slab->pool->slab, header->pool_size);

  for (i = 0; i != header->n_ic_tables; i++)
    block->ic_entries = _resin_code_store_new_ic_table (block->store);

  _resin_exec_block_restore_excluded_calls (block, self->excluded_calls,
      header->n_excluded_calls);

  return RESIN_CACHED_BLOCK_LOADED;
}

gboolean
_resin_cached_block_is_well_formed (const ResinCachedBlock * self)
{
  const ResinCachedBlockHeader * header = self->header;
  guint i;

  if (header->real_size == 0 ||
      header->code_size % RESIN_STALKER_CODE_ALIGNMENT != 0 ||
      header->slow_size % RESIN_STALKER_CODE_ALIGNMENT != 0 ||
      header->pool_size % RESIN_STALKER_SLOT_ALIGNMENT != 0)
  {
    return FALSE;
  }

  if (header->last_callout_offset != RESIN_CACHED_BLOCK_NO_CALLOUT &&
      (header->last_callout_offset % RESIN_STALKER_SLOT_ALIGNMENT != 0 ||
       header->last_callout_offset > header->pool_size ||
       header->pool_size - header->last_callout_offset <
          sizeof (ResinCalloutEntry)))
  {
    return FALSE;
  }

  if (header->n_units > RESIN_CACHED_BLOCK_MAX_UNITS ||
      header->n_regions > RESIN_CACHED_BLOCK_MAX_REGIONS)
  {
    return FALSE;
  }

  if ((header->flags & RESIN_CACHED_BLOCK_CALL_CHECKED) != 0 &&
      header->call_target_unit >= header->n_units)
  {
    return FALSE;
  }

  for (i = 0; i != header->n_excluded_calls; i++)
  {
    const ResinCachedExcludedCall * call = &self->excluded_calls[i];

    if (call->code_offset > header->code_size ||
        call->real_offset > header->real_size)
    {
      return FALSE;
    }
  }

  for (i = 0; i != header->n_links; i++)
  {
    const ResinCachedLink * link = &self->links[i];

    if ((link->code_offset - RESIN_STALKER_ENTRY_FIELD_OFFSET) %
          RESIN_STALKER_FIELD_ALIGNMENT != 0 ||
        link->code_offset >= header->code_size ||
        link->target_unit >= header->n_units)
    {
      return FALSE;
    }
  }

  for (i = 0; i != header->n_data_ranges; i++)
  {
    const ResinCachedDataRange * range = &self->data_ranges[i];
    guint32 part_size;

    if (range->part == RESIN_CODE_PART_FAST)
      part_size = header->code_size;
    else if (range->part == RESIN_CODE_PART_SLOW)
      part_size = header->slow_size;
    else
      return FALSE;

    if (range->offset % RESIN_STALKER_SLOT_ALIGNMENT != 0 ||
        range->offset > part_size ||
        part_size - range->offset < range->size)
    {
      return FALSE;
    }
  }

  return TRUE;
}

ResinExecBlockFlags
_resin_cached_block_flags_to_mode (guint32 flags)
{
  return ((flags & RESIN_CACHED_BLOCK_THUMB) != 0) ? RESIN_EXEC_BLOCK_THUMB : 0;
}

guint32
_resin_cached_block_flags_from_mode (ResinExecBlockFlags mode)
{
  return ((mode & RESIN_EXEC_BLOCK_THUMB) != 0) ? RESIN_CACHED_BLOCK_THUMB : 0;
}

gboolean
_resin_cached_block_owns_slot (const ResinCachedBlock * self,
                             guint fixup_index)
{
  const ResinCachedFixup * fixup = &self->fixups[fixup_index];
  guint i;

  if (!_resin_cached_fixup_is_slot (fixup))
    return FALSE;

  for (i = 0; i != fixup_index; i++)
  {
    const ResinCachedFixup * other = &self->fixups[i];

    if (other->part == fixup->part && other->offset == fixup->offset)
      return FALSE;
  }

  return TRUE;
}

static gboolean
resin_cache_load_init (ResinCacheLoad * self,
                     ResinExecBlock * block,
                     const ResinStalkerCacheUnit * unit,
                     const ResinCachedBlock * cached)
{
  ResinCodeStore * store = block->store;
  ResinStalker * stalker = store->stalker;
  const ResinCachedBlockHeader * header = cached->header;
  const gsize ic_size = _resin_stalker_get_ic_entry_size (stalker);
  ResinAddress real_offset;

  self->store = store;
  self->block = block;
  self->unit = unit;
  self->cached = cached;

  real_offset = RESIN_ADDRESS (block->real_start) - unit->base;
  if (!_resin_cached_block_is_well_formed (cached) ||
      !_resin_stalker_cache_unit_covers (unit, real_offset, header->real_size))
  {
    return FALSE;
  }

  if ((guint64) header->code_size +
      _resin_stalker_snapshot_space_needed_for (stalker, header->real_size) >
      _resin_slab_available (&block->code_slab->slab))
  {
    return FALSE;
  }

  if (header->slow_size > _resin_slab_available (&block->slow_slab->slab))
    return FALSE;

  if (block->slow_slab->pool != block->code_slab->pool ||
      header->pool_size > _resin_slab_available (&block->code_slab->pool->slab))
  {
    return FALSE;
  }

  if ((guint64) header->n_ic_tables * ic_size >
      _resin_slab_available (&store->data_slab->slab))
  {
    return FALSE;
  }

  resin_ensure_code_readable (block->real_start, stalker->page_size);
  if (memcmp (block->real_start, cached->real_code, header->real_size) != 0)
    return FALSE;

  if (!resin_cache_load_resolve_units (self) ||
      !resin_cache_load_resolve_regions (self))
  {
    return FALSE;
  }

  if ((header->flags & RESIN_CACHED_BLOCK_CALL_CHECKED) != 0)
  {
    const ResinStalkerCacheUnit * target_unit;

    target_unit = self->units[header->call_target_unit];
    if (!_resin_stalker_cache_unit_covers (target_unit,
          header->call_target_offset, 1) ||
        !_resin_store_image_call_verdict_holds (store, header->flags,
          target_unit->base + header->call_target_offset))
    {
      return FALSE;
    }
  }

  self->ic_tables = _resin_slab_cursor (&store->data_slab->slab);

  self->parts[RESIN_CODE_PART_FAST] = block->code_start;
  self->part_sizes[RESIN_CODE_PART_FAST] = header->code_size;
  self->writable_deltas[RESIN_CODE_PART_FAST] =
      block->code_slab->slab.writable_delta;
  self->parts[RESIN_CODE_PART_SLOW] = block->slow_start;
  self->part_sizes[RESIN_CODE_PART_SLOW] = header->slow_size;
  self->writable_deltas[RESIN_CODE_PART_SLOW] =
      block->slow_slab->slab.writable_delta;
  self->parts[RESIN_CODE_PART_POOL] =
      _resin_slab_cursor (&block->code_slab->pool->slab);
  self->part_sizes[RESIN_CODE_PART_POOL] = header->pool_size;
  self->writable_deltas[RESIN_CODE_PART_POOL] = 0;

  return TRUE;
}

static gboolean
resin_cache_load_resolve_units (ResinCacheLoad * self)
{
  const ResinCachedBlock * cached = self->cached;
  guint n_units = cached->header->n_units;
  guint i;

  for (i = 0; i != n_units; i++)
  {
    self->units[i] = _resin_stalker_cache_resolve_unit (self->store->cache,
        self->unit, cached->unit_ids + (i * RESIN_STALKER_CACHE_UNIT_ID_SIZE));
    if (self->units[i] == NULL)
      return FALSE;
  }

  return TRUE;
}

static gboolean
resin_cache_load_resolve_regions (ResinCacheLoad * self)
{
  ResinCodeStore * store = self->store;
  const ResinCachedBlockHeader * header = self->cached->header;
  const gchar * name = self->cached->region_names;
  const gchar * end = name + header->region_names_size;
  guint i;

  for (i = 0; i != header->n_regions; i++)
  {
    const gchar * terminator;
    guint j;

    terminator = memchr (name, '\0', end - name);
    if (terminator == NULL)
      return FALSE;

    self->regions[i] = NULL;
    for (j = 0; j != store->key.n_cache_regions; j++)
    {
      const ResinStalkerCacheRegion * region = &store->key.cache_regions[j];

      if (strcmp (region->name, name) == 0)
      {
        self->regions[i] = region;
        break;
      }
    }
    if (self->regions[i] == NULL)
      return FALSE;

    name = terminator + 1;
  }

  return TRUE;
}

static gboolean
resin_cache_load_apply_fixup (ResinCacheLoad * self,
                            const ResinCachedFixup * fixup)
{
  guint8 * part;
  gsize part_size;
  gssize writable_delta;
  guint field_size;
  ResinAddress value;
  guint8 * field;

  if (fixup->part >= RESIN_N_CODE_PARTS ||
      !_resin_cached_fixup_form_suits_target (fixup))
  {
    return FALSE;
  }

  part = self->parts[fixup->part];
  part_size = self->part_sizes[fixup->part];
  writable_delta = self->writable_deltas[fixup->part];

  field_size = _resin_cached_fixup_measure (fixup);
  if (field_size == 0 ||
      (!_resin_cached_fixup_is_slot (fixup) &&
       fixup->offset % RESIN_STALKER_CODE_ALIGNMENT != 0) ||
      fixup->offset > part_size ||
      part_size - fixup->offset < field_size ||
      !resin_cache_load_resolve (self, fixup, &value))
  {
    return FALSE;
  }

  field = part + writable_delta + fixup->offset;

  if (_resin_cached_fixup_is_slot (fixup))
  {
    ResinCacheSlot slot;

    if (fixup->form == RESIN_CACHED_FIXUP_FORM_SIGNED_SLOT)
      value = resin_sign_code_address (value);
    slot = value;
    memcpy (field, &slot, sizeof (slot));

    return TRUE;
  }

  return _resin_stalker_apply_fixup_form (fixup->form, field,
      RESIN_ADDRESS (part + fixup->offset), value);
}

static gboolean
resin_cache_load_resolve (ResinCacheLoad * self,
                        const ResinCachedFixup * fixup,
                        ResinAddress * value)
{
  const ResinCachedBlockHeader * header = self->cached->header;
  const gsize ic_size = _resin_stalker_get_ic_entry_size (self->store->stalker);

  switch (fixup->target)
  {
    case RESIN_CACHED_FIXUP_TARGET_BLOCK:
      if (fixup->value > sizeof (ResinExecBlock))
        return FALSE;
      *value = RESIN_ADDRESS (self->block) + fixup->value;
      return TRUE;
    case RESIN_CACHED_FIXUP_TARGET_IC:
      if (fixup->arg >= header->n_ic_tables || fixup->value > ic_size)
        return FALSE;
      *value = RESIN_ADDRESS (self->ic_tables) + (fixup->arg * ic_size) +
          fixup->value;
      return TRUE;
    case RESIN_CACHED_FIXUP_TARGET_CODE:
      if (fixup->arg >= RESIN_N_CODE_PARTS ||
          fixup->value > self->part_sizes[fixup->arg])
      {
        return FALSE;
      }
      *value = RESIN_ADDRESS (self->parts[fixup->arg]) + fixup->value;
      return TRUE;
    case RESIN_CACHED_FIXUP_TARGET_IMAGE:
    {
      const ResinStalkerCacheUnit * unit;

      if (fixup->arg >= header->n_units)
        return FALSE;
      unit = self->units[fixup->arg];
      if (!_resin_stalker_cache_unit_covers (unit, fixup->value, 1))
        return FALSE;
      *value = unit->base + fixup->value;
      return TRUE;
    }
    case RESIN_CACHED_FIXUP_TARGET_REGION:
    {
      const ResinStalkerCacheRegion * region;

      if (fixup->arg >= header->n_regions)
        return FALSE;
      region = self->regions[fixup->arg];
      if (fixup->value > region->range.size)
        return FALSE;
      *value = region->range.base_address + fixup->value;
      return TRUE;
    }
    case RESIN_CACHED_FIXUP_TARGET_USER_DATA:
      *value = RESIN_ADDRESS (self->store->key.user_data);
      return TRUE;
    case RESIN_CACHED_FIXUP_TARGET_HELPER:
      if (fixup->arg >= RESIN_STALKER_N_HELPERS)
        return FALSE;
      *value = RESIN_ADDRESS (self->store->helpers[fixup->arg]);
      return TRUE;
    default:
      return FALSE;
  }
}

gboolean
_resin_cached_fixup_is_slot (const ResinCachedFixup * self)
{
  return self->form == RESIN_CACHED_FIXUP_FORM_SLOT ||
      self->form == RESIN_CACHED_FIXUP_FORM_SIGNED_SLOT;
}

guint
_resin_cached_fixup_get_slot_kind (const ResinCachedFixup * self)
{
  if (self->target == RESIN_CACHED_FIXUP_TARGET_HELPER)
    return RESIN_CACHE_SLOT_KIND (RESIN_CACHED_FIXUP_TARGET_CODE, self->form);

  return RESIN_CACHE_SLOT_KIND (self->target, self->form);
}

gboolean
_resin_cached_fixup_form_suits_target (const ResinCachedFixup * self)
{
  switch (self->target)
  {
    case RESIN_CACHED_FIXUP_TARGET_BLOCK:
    case RESIN_CACHED_FIXUP_TARGET_IC:
    case RESIN_CACHED_FIXUP_TARGET_USER_DATA:
      return self->form == RESIN_CACHED_FIXUP_FORM_SLOT;
    case RESIN_CACHED_FIXUP_TARGET_CODE:
    case RESIN_CACHED_FIXUP_TARGET_HELPER:
      return self->form != RESIN_CACHED_FIXUP_FORM_SIGNED_SLOT;
    case RESIN_CACHED_FIXUP_TARGET_IMAGE:
    case RESIN_CACHED_FIXUP_TARGET_REGION:
      return TRUE;
    default:
      return FALSE;
  }
}

guint
_resin_cached_fixup_measure (const ResinCachedFixup * self)
{
  if (_resin_cached_fixup_is_slot (self))
    return RESIN_CACHE_SLOT_SIZE;

  return _resin_stalker_measure_fixup_form (self->form);
}
