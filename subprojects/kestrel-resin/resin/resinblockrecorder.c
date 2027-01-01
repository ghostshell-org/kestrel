/*
 * Copyright (C) 2014-2026 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#include "resincodestore-priv.h"

#include <string.h>

#define RESIN_CACHE_CONSTANT_LIMIT (1024 * 1024)

static guint resin_count_matching_references (ResinMetalArray * references,
    const ResinCodeReference * reference);
static gboolean resin_block_recorder_can_resolve_reference (
    ResinBlockRecorder * self, const ResinCodeReference * reference);
static gboolean resin_block_recorder_owns_address (ResinBlockRecorder * self,
    ResinAddress address);
static gboolean resin_block_recorder_classify_references (ResinBlockRecorder * self,
    ResinExecBlock * block);
#ifdef RESIN_HAVE_SLOTS_IN_CODE
static void resin_block_recorder_add_data_word (ResinBlockRecorder * self,
    ResinCodePart part, gsize offset);
#endif
static gboolean resin_block_recorder_classify_address (ResinBlockRecorder * self,
    ResinExecBlock * block, ResinAddress value, ResinCachedFixup * fixup);
static gboolean resin_block_recorder_find_ic_table (ResinBlockRecorder * self,
    ResinAddress address, guint * index, gsize * offset);
static gboolean resin_block_recorder_find_cache_region (ResinBlockRecorder * self,
    ResinAddress address, guint * index, gsize * offset);
static gboolean resin_block_recorder_lookup_cache_region (ResinBlockRecorder * self,
    ResinAddress address, guint * key_index, gsize * offset);
static gboolean resin_block_recorder_index_cache_unit (ResinBlockRecorder * self,
    const ResinStalkerCacheUnit * unit, guint * index);
static gboolean resin_block_recorder_classify_branch_target (
    ResinBlockRecorder * self, ResinExecBlock * block, ResinCodePart part,
    const ResinCodeReference * reference, ResinCachedFixup * fixup);
static gboolean resin_block_recorder_find_helper (ResinBlockRecorder * self,
    ResinAddress address, guint * index);
static void resin_block_recorder_serialize (ResinBlockRecorder * self,
    ResinExecBlock * block);
static void resin_block_recorder_resolve_links (ResinBlockRecorder * self);

void
_resin_block_recorder_start (ResinBlockRecorder * self,
                           const ResinStalkerCacheUnit * unit)
{
  ResinCodeStore * store = self->store;

  self->active = TRUE;
  self->cacheable = TRUE;
  self->unit = unit;
  self->pool_start = _resin_slab_cursor (&store->code_slab->pool->slab);
  self->pool_size = 0;
  self->flags = 0;
  self->call_target = NULL;

  resin_metal_array_remove_all (&self->kept_references);
  resin_metal_array_remove_all (&self->ic_tables);
  resin_metal_array_remove_all (&self->excluded_calls);
  resin_metal_array_remove_all (&self->links);
  resin_metal_array_remove_all (&self->data_ranges);
  resin_metal_array_remove_all (&self->cache_data);
  resin_metal_array_remove_all (&self->fixups);
  resin_metal_array_remove_all (&self->units);
  resin_metal_array_remove_all (&self->regions);
  resin_metal_array_remove_all (&self->record);

  _resin_code_store_start_logging_references (store);
}

void
_resin_block_recorder_note_callout (ResinBlockRecorder * self,
                                  ResinAddress location,
                                  const ResinCalloutEntry * entry)
{
  ResinCodeStore * store = self->store;

  if (!self->active)
    return;

  if (entry->data_destroy != NULL)
  {
    self->cacheable = FALSE;
    return;
  }

  _resin_code_store_log_address (store,
      location + G_STRUCT_OFFSET (ResinCalloutEntry, callout),
      RESIN_ADDRESS (entry->callout));
  _resin_code_store_log_address (store,
      location + G_STRUCT_OFFSET (ResinCalloutEntry, data),
      RESIN_ADDRESS (entry->data));
  _resin_code_store_log_address (store,
      location + G_STRUCT_OFFSET (ResinCalloutEntry, pc),
      RESIN_ADDRESS (entry->pc));
  _resin_code_store_log_address (store,
      location + G_STRUCT_OFFSET (ResinCalloutEntry, next),
      RESIN_ADDRESS (entry->next));
}

gboolean
_resin_block_recorder_note_address (ResinBlockRecorder * self,
                                  ResinAddress location,
                                  ResinAddress value)
{
  ResinCodeReference reference;

  if (!self->active)
    return TRUE;

  _resin_code_store_log_address (self->store, location, value);

  reference.kind = RESIN_CODE_REFERENCE_ADDRESS;
  reference.form = RESIN_CACHED_FIXUP_FORM_SLOT;
  reference.field = location;
  reference.target = value;

  return resin_block_recorder_can_resolve_reference (self, &reference);
}

void
_resin_block_recorder_note_call_check (ResinBlockRecorder * self,
                                     gconstpointer target,
                                     gboolean is_excluded)
{
  if (!self->active)
    return;

  if ((self->flags & RESIN_CACHED_BLOCK_CALL_CHECKED) != 0)
  {
    self->cacheable = FALSE;
    return;
  }

  self->flags |= RESIN_CACHED_BLOCK_CALL_CHECKED;
  if (is_excluded)
    self->flags |= RESIN_CACHED_BLOCK_CALL_EXCLUDED;
  self->call_target = target;
}

void
_resin_block_recorder_note_link (ResinBlockRecorder * self,
                               ResinExecBlock * block,
                               ResinAddress field,
                               gconstpointer target)
{
  ResinCachedLink * link;

  if (!self->active)
    return;

  link = resin_metal_array_append (&self->links);
  link->code_offset = field - RESIN_ADDRESS (block->code_start);
  link->target_unit = 0;
  link->target_offset = RESIN_ADDRESS (target);
}

void
_resin_block_recorder_note_ic_table (ResinBlockRecorder * self,
                                   ResinIcEntry ** table)
{
  if (!self->active)
    return;

  *((ResinIcEntry ***) resin_metal_array_append (&self->ic_tables)) = table;
}

void
_resin_block_recorder_set_cache_data (ResinBlockRecorder * self,
                                    gconstpointer data,
                                    gsize size)
{
  if (!self->active)
    return;

  if (size > G_MAXUINT32)
  {
    self->cacheable = FALSE;
    return;
  }

  resin_metal_array_ensure_capacity (&self->cache_data, size);
  memcpy (self->cache_data.data, data, size);
  self->cache_data.length = size;
}

void
_resin_block_recorder_mark_uncacheable (ResinBlockRecorder * self)
{
  self->cacheable = FALSE;
}

void
_resin_block_recorder_begin_kept_instruction (ResinBlockRecorder * self)
{
  if (!self->active)
    return;

  _resin_code_store_mark_references (self->store, &self->kept_mark);
}

void
_resin_block_recorder_end_kept_instruction (ResinBlockRecorder * self)
{
  if (!self->active)
    return;

  _resin_code_store_collect_references_since (self->store, &self->kept_mark,
      &self->kept_references);
}

gboolean
_resin_block_recorder_find_uncacheable_address (ResinBlockRecorder * self,
                                              ResinAddress * address)
{
  ResinMetalArray * references = &self->references;
  guint i;

  if (!self->active || !self->cacheable)
    return FALSE;

  _resin_code_store_peek_references (self->store, references);

  for (i = 0; i != references->length; i++)
  {
    const ResinCodeReference * reference =
        resin_metal_array_element_at (references, i);

    if (!resin_block_recorder_can_resolve_reference (self, reference) &&
        resin_count_matching_references (references, reference) >
        resin_count_matching_references (&self->kept_references, reference))
    {
      *address = reference->target;
      return TRUE;
    }
  }

  return FALSE;
}

static guint
resin_count_matching_references (ResinMetalArray * references,
                               const ResinCodeReference * reference)
{
  guint count, i;

  count = 0;

  for (i = 0; i != references->length; i++)
  {
    const ResinCodeReference * candidate =
        resin_metal_array_element_at (references, i);

    if (candidate->kind == reference->kind &&
        candidate->target == reference->target)
    {
      count++;
    }
  }

  return count;
}

static gboolean
resin_block_recorder_can_resolve_reference (ResinBlockRecorder * self,
                                          const ResinCodeReference * reference)
{
  const ResinAddress value = reference->target;
  const ResinAddress address = resin_strip_code_address (value);
  ResinCodeStore * store = self->store;
  guint key_index;
  gsize offset;
  ResinPageProtection prot;

  if (reference->kind == RESIN_CODE_REFERENCE_INTEGER)
    return TRUE;

  if (resin_block_recorder_owns_address (self, address) ||
      resin_block_recorder_lookup_cache_region (self, address, &key_index,
          &offset) ||
      _resin_stalker_cache_find_unit (store->cache, address) != NULL)
  {
    return TRUE;
  }

  if (reference->kind == RESIN_CODE_REFERENCE_PC_RELATIVE)
    return FALSE;

  if (store->key.user_data_use == RESIN_STALKER_USER_DATA_EMBEDDED &&
      store->key.user_data != NULL &&
      value == RESIN_ADDRESS (store->key.user_data))
  {
    return TRUE;
  }

  if (address < RESIN_CACHE_CONSTANT_LIMIT)
    return TRUE;

  return address == value &&
      !resin_memory_query_protection (GSIZE_TO_POINTER (address), &prot);
}

static gboolean
resin_block_recorder_owns_address (ResinBlockRecorder * self,
                                 ResinAddress address)
{
  ResinStoreRange * range;

  for (range = g_atomic_pointer_get (&self->store->range);
      range != NULL;
      range = range->next)
  {
    const ResinAddress base = RESIN_ADDRESS (range->base);

    if (address >= base &&
        address - base < range->code_size + range->data_size)
    {
      return TRUE;
    }
  }

  return FALSE;
}

void
_resin_block_recorder_finish (ResinBlockRecorder * self,
                            ResinExecBlock * block)
{
  self->active = FALSE;

  _resin_code_store_stop_logging_references (self->store, &self->references);

  if (!self->cacheable || (block->flags & ~RESIN_EXEC_BLOCK_MODE_MASK) != 0)
    return;

  self->pool_size =
      (guint8 *) _resin_slab_cursor (&block->code_slab->pool->slab) -
      self->pool_start;

  if (!resin_block_recorder_classify_references (self, block))
    return;

  resin_block_recorder_serialize (self, block);
}

static gboolean
resin_block_recorder_classify_references (ResinBlockRecorder * self,
                                        ResinExecBlock * block)
{
  ResinMetalArray * references = &self->references;
  guint i, j;

  for (i = 0; i != references->length; i++)
  {
    const ResinCodeReference * reference =
        resin_metal_array_element_at (references, i);
    ResinCodePart part;
    gsize offset;
    ResinCachedFixup fixup;
    gboolean classified;

    if (!_resin_exec_block_find_code_part (block, reference->field, &part,
          &offset))
    {
      return FALSE;
    }

#ifdef RESIN_HAVE_SLOTS_IN_CODE
    if (reference->kind != RESIN_CODE_REFERENCE_PC_RELATIVE &&
        part != RESIN_CODE_PART_POOL)
    {
      resin_block_recorder_add_data_word (self, part, offset);
    }
#endif

    fixup.target = RESIN_CACHED_FIXUP_TARGET_NONE;
    fixup.form = RESIN_CACHED_FIXUP_FORM_SLOT;
    fixup.part = part;
    fixup.arg = 0;
    fixup.offset = offset;
    fixup.value = 0;

    switch (reference->kind)
    {
      case RESIN_CODE_REFERENCE_ADDRESS:
        classified = resin_block_recorder_classify_address (self, block,
            reference->target, &fixup);
        break;
      case RESIN_CODE_REFERENCE_INTEGER:
        classified = TRUE;
        break;
      case RESIN_CODE_REFERENCE_PC_RELATIVE:
        classified = resin_block_recorder_classify_branch_target (self, block,
            part, reference, &fixup);
        break;
      default:
        classified = FALSE;
        break;
    }

    if (!classified)
      return FALSE;

    if (fixup.target != RESIN_CACHED_FIXUP_TARGET_NONE)
      *((ResinCachedFixup *) resin_metal_array_append (&self->fixups)) = fixup;
  }

  for (i = 0; i != references->length; i++)
  {
    const ResinCodeReference * reference =
        resin_metal_array_element_at (references, i);
    ResinCodePart part;
    gsize offset;

    if (reference->kind != RESIN_CODE_REFERENCE_INTEGER)
      continue;

    _resin_exec_block_find_code_part (block, reference->field, &part, &offset);

    for (j = 0; j != self->fixups.length; j++)
    {
      const ResinCachedFixup * fixup =
          resin_metal_array_element_at (&self->fixups, j);

      if (fixup->part == part && fixup->offset == offset)
        return FALSE;
    }
  }

  return TRUE;
}

#ifdef RESIN_HAVE_SLOTS_IN_CODE
static void
resin_block_recorder_add_data_word (ResinBlockRecorder * self,
                                  ResinCodePart part,
                                  gsize offset)
{
  ResinMetalArray * ranges = &self->data_ranges;
  ResinCachedDataRange * range;

  if (ranges->length != 0)
  {
    range = resin_metal_array_element_at (ranges, ranges->length - 1);
    if (range->part == part && range->offset + range->size == offset)
    {
      range->size += sizeof (guint32);
      return;
    }
  }

  range = resin_metal_array_append (ranges);
  range->offset = offset;
  range->size = sizeof (guint32);
  range->part = part;
  range->padding = 0;
}
#endif

static gboolean
resin_block_recorder_classify_address (ResinBlockRecorder * self,
                                     ResinExecBlock * block,
                                     ResinAddress value,
                                     ResinCachedFixup * fixup)
{
  const ResinAddress address = resin_strip_code_address (value);
  const gboolean is_signed = address != value;
  ResinCodeStore * store = self->store;
  guint index;
  gsize offset;
  ResinCodePart part;
  const ResinStalkerCacheUnit * unit;
  ResinPageProtection prot;

  if (address >= RESIN_ADDRESS (block) &&
      address - RESIN_ADDRESS (block) < sizeof (ResinExecBlock))
  {
    fixup->target = RESIN_CACHED_FIXUP_TARGET_BLOCK;
    fixup->value = address - RESIN_ADDRESS (block);
    return !is_signed;
  }

  if (resin_block_recorder_find_ic_table (self, address, &index, &offset))
  {
    fixup->target = RESIN_CACHED_FIXUP_TARGET_IC;
    fixup->arg = index;
    fixup->value = offset;
    return !is_signed;
  }

  if (_resin_exec_block_find_code_part (block, address, &part, &offset))
  {
    fixup->target = RESIN_CACHED_FIXUP_TARGET_CODE;
    fixup->arg = part;
    fixup->value = offset;
    return !is_signed;
  }

  if (resin_block_recorder_find_helper (self, address, &index))
  {
    fixup->target = RESIN_CACHED_FIXUP_TARGET_HELPER;
    fixup->arg = index;
    return !is_signed;
  }

  if (store->key.user_data_use == RESIN_STALKER_USER_DATA_EMBEDDED &&
      store->key.user_data != NULL &&
      value == RESIN_ADDRESS (store->key.user_data))
  {
    fixup->target = RESIN_CACHED_FIXUP_TARGET_USER_DATA;
    return value >= RESIN_CACHE_CONSTANT_LIMIT;
  }

  if (resin_block_recorder_find_cache_region (self, address, &index, &offset))
  {
    fixup->target = RESIN_CACHED_FIXUP_TARGET_REGION;
    fixup->form = is_signed
        ? RESIN_CACHED_FIXUP_FORM_SIGNED_SLOT
        : RESIN_CACHED_FIXUP_FORM_SLOT;
    fixup->arg = index;
    fixup->value = offset;
    return TRUE;
  }

  unit = _resin_stalker_cache_find_unit (store->cache, address);
  if (unit != NULL)
  {
    if (!resin_block_recorder_index_cache_unit (self, unit, &index))
      return FALSE;

    fixup->target = RESIN_CACHED_FIXUP_TARGET_IMAGE;
    fixup->form = is_signed
        ? RESIN_CACHED_FIXUP_FORM_SIGNED_SLOT
        : RESIN_CACHED_FIXUP_FORM_SLOT;
    fixup->arg = index;
    fixup->value = address - unit->base;
    return TRUE;
  }

  if (address < RESIN_CACHE_CONSTANT_LIMIT)
    return TRUE;

  return !is_signed &&
      !resin_memory_query_protection (GSIZE_TO_POINTER (address), &prot);
}

static gboolean
resin_block_recorder_find_ic_table (ResinBlockRecorder * self,
                                  ResinAddress address,
                                  guint * index,
                                  gsize * offset)
{
  ResinMetalArray * tables = &self->ic_tables;
  const gsize ic_size = _resin_stalker_get_ic_entry_size (self->store->stalker);
  guint i;

  for (i = 0; i != tables->length; i++)
  {
    ResinIcEntry *** element = resin_metal_array_element_at (tables, i);
    ResinAddress table = RESIN_ADDRESS (*element);

    if (address >= table && address - table <= ic_size)
    {
      *index = i;
      *offset = address - table;
      return TRUE;
    }
  }

  return FALSE;
}

static gboolean
resin_block_recorder_find_cache_region (ResinBlockRecorder * self,
                                      ResinAddress address,
                                      guint * index,
                                      gsize * offset)
{
  ResinMetalArray * regions = &self->regions;
  guint key_index, i;

  if (!resin_block_recorder_lookup_cache_region (self, address, &key_index,
      offset))
  {
    return FALSE;
  }

  for (i = 0; i != regions->length; i++)
  {
    if (*((guint *) resin_metal_array_element_at (regions, i)) == key_index)
    {
      *index = i;
      return TRUE;
    }
  }

  if (regions->length == RESIN_CACHED_BLOCK_MAX_REGIONS)
    return FALSE;

  *index = regions->length;
  *((guint *) resin_metal_array_append (regions)) = key_index;
  return TRUE;
}

static gboolean
resin_block_recorder_lookup_cache_region (ResinBlockRecorder * self,
                                        ResinAddress address,
                                        guint * key_index,
                                        gsize * offset)
{
  ResinCodeStore * store = self->store;
  guint i;

  for (i = 0; i != store->key.n_cache_regions; i++)
  {
    const ResinMemoryRange * range = &store->key.cache_regions[i].range;

    if (address >= range->base_address &&
        address - range->base_address <= range->size)
    {
      *key_index = i;
      *offset = address - range->base_address;
      return TRUE;
    }
  }

  return FALSE;
}

static gboolean
resin_block_recorder_index_cache_unit (ResinBlockRecorder * self,
                                     const ResinStalkerCacheUnit * unit,
                                     guint * index)
{
  ResinMetalArray * units = &self->units;
  guint i;

  if (unit->duplicated && unit != self->unit &&
      unit != _resin_stalker_cache_get_own_unit (self->store->cache))
  {
    return FALSE;
  }

  for (i = 0; i != units->length; i++)
  {
    if (*((const ResinStalkerCacheUnit **)
          resin_metal_array_element_at (units, i)) == unit)
    {
      *index = i;
      return TRUE;
    }
  }

  if (units->length == RESIN_CACHED_BLOCK_MAX_UNITS)
    return FALSE;

  *index = units->length;
  *((const ResinStalkerCacheUnit **) resin_metal_array_append (units)) = unit;
  return TRUE;
}

static gboolean
resin_block_recorder_classify_branch_target (ResinBlockRecorder * self,
                                           ResinExecBlock * block,
                                           ResinCodePart part,
                                           const ResinCodeReference * reference,
                                           ResinCachedFixup * fixup)
{
  const ResinAddress target = reference->target;
  ResinCodePart target_part;
  gsize offset;
  guint index;
  const ResinStalkerCacheUnit * unit;

  if (_resin_exec_block_find_code_part (block, target, &target_part, &offset))
  {
    if (target_part != part)
    {
      fixup->target = RESIN_CACHED_FIXUP_TARGET_CODE;
      fixup->form = reference->form;
      fixup->arg = target_part;
      fixup->value = offset;
    }
    return TRUE;
  }

  if (resin_block_recorder_find_helper (self, target, &index))
  {
    fixup->target = RESIN_CACHED_FIXUP_TARGET_HELPER;
    fixup->form = reference->form;
    fixup->arg = index;
    return TRUE;
  }

  if (resin_block_recorder_find_cache_region (self, target, &index, &offset))
  {
    fixup->target = RESIN_CACHED_FIXUP_TARGET_REGION;
    fixup->form = reference->form;
    fixup->arg = index;
    fixup->value = offset;
    return TRUE;
  }

  unit = _resin_stalker_cache_find_unit (self->store->cache, target);
  if (unit != NULL)
  {
    if (!resin_block_recorder_index_cache_unit (self, unit, &index))
      return FALSE;

    fixup->target = RESIN_CACHED_FIXUP_TARGET_IMAGE;
    fixup->form = reference->form;
    fixup->arg = index;
    fixup->value = target - unit->base;
    return TRUE;
  }

  return FALSE;
}

static gboolean
resin_block_recorder_find_helper (ResinBlockRecorder * self,
                                ResinAddress address,
                                guint * index)
{
  guint i;

  for (i = 0; i != RESIN_STALKER_N_HELPERS; i++)
  {
    const gpointer helper = self->store->helpers[i];

    if (helper != NULL && RESIN_ADDRESS (helper) == address)
    {
      *index = i;
      return TRUE;
    }
  }

  return FALSE;
}

static void
resin_block_recorder_serialize (ResinBlockRecorder * self,
                              ResinExecBlock * block)
{
  ResinCodeStore * store = self->store;
  guint call_target_unit = 0;
  guint64 call_target_offset = 0;
  ResinCachedBlockHeader header = { 0, };
  guint i;
  guint64 size;
  guint8 * cursor;
  guint8 * parts[RESIN_N_CODE_PARTS];
  ResinAddress part_starts[RESIN_N_CODE_PARTS];

  if (!_resin_stalker_cache_unit_covers (self->unit,
      RESIN_ADDRESS (block->real_start) - self->unit->base, block->real_size))
  {
    return;
  }

  if ((self->flags & RESIN_CACHED_BLOCK_CALL_CHECKED) != 0)
  {
    const ResinStalkerCacheUnit * unit;

    unit = _resin_stalker_cache_find_unit (store->cache,
        RESIN_ADDRESS (self->call_target));
    if (unit == NULL ||
        !resin_block_recorder_index_cache_unit (self, unit, &call_target_unit))
    {
      return;
    }
    call_target_offset = RESIN_ADDRESS (self->call_target) - unit->base;
  }

  resin_block_recorder_resolve_links (self);

  header.real_size = block->real_size;
  header.code_size = block->code_size;
  header.slow_size = block->slow_size;
  header.pool_size = self->pool_size;
  header.last_callout_offset = (block->last_callout != NULL)
      ? (guint8 *) block->last_callout - self->pool_start
      : RESIN_CACHED_BLOCK_NO_CALLOUT;
  header.flags = self->flags | _resin_cached_block_flags_from_mode (block->flags);
  header.n_ic_tables = self->ic_tables.length;
  header.n_units = self->units.length;
  header.n_regions = self->regions.length;
  header.region_names_size = 0;
  for (i = 0; i != self->regions.length; i++)
  {
    guint region_index =
        *((guint *) resin_metal_array_element_at (&self->regions, i));

    header.region_names_size +=
        strlen (store->key.cache_regions[region_index].name) + 1;
  }
  header.n_fixups = self->fixups.length;
  header.n_excluded_calls = self->excluded_calls.length;
  header.n_links = self->links.length;
  header.cache_data_size = self->cache_data.length;
  header.call_target_unit = call_target_unit;
  header.n_data_ranges = self->data_ranges.length;
  header.call_target_offset = call_target_offset;

  size = _resin_cached_block_measure (&header);
  if (size > G_MAXUINT32)
    return;

  resin_metal_array_ensure_capacity (&self->record, size);
  cursor = self->record.data;
  memset (cursor, 0, size);

  memcpy (cursor, &header, sizeof (header));
  cursor += sizeof (header);

  for (i = 0; i != self->units.length; i++)
  {
    const ResinStalkerCacheUnit * unit = *((const ResinStalkerCacheUnit **)
        resin_metal_array_element_at (&self->units, i));

    memcpy (cursor, unit->id, RESIN_STALKER_CACHE_UNIT_ID_SIZE);
    cursor += RESIN_STALKER_CACHE_UNIT_ID_SIZE;
  }

  for (i = 0; i != self->regions.length; i++)
  {
    guint region_index =
        *((guint *) resin_metal_array_element_at (&self->regions, i));
    const gchar * name = store->key.cache_regions[region_index].name;
    gsize length = strlen (name) + 1;

    memcpy (cursor, name, length);
    cursor += length;
  }
  cursor = RESIN_ALIGN_POINTER (guint8 *, cursor, 8);

  memcpy (cursor, self->fixups.data,
      self->fixups.length * sizeof (ResinCachedFixup));
  cursor += self->fixups.length * sizeof (ResinCachedFixup);

  memcpy (cursor, self->excluded_calls.data,
      self->excluded_calls.length * sizeof (ResinCachedExcludedCall));
  cursor += self->excluded_calls.length * sizeof (ResinCachedExcludedCall);

  memcpy (cursor, self->links.data,
      self->links.length * sizeof (ResinCachedLink));
  cursor += self->links.length * sizeof (ResinCachedLink);

  memcpy (cursor, self->data_ranges.data,
      self->data_ranges.length * sizeof (ResinCachedDataRange));
  cursor += self->data_ranges.length * sizeof (ResinCachedDataRange);

  memcpy (cursor, self->cache_data.data, self->cache_data.length);
  cursor += RESIN_ALIGN_SIZE (self->cache_data.length, 8);

  memcpy (cursor, block->real_start, block->real_size);
  cursor += RESIN_ALIGN_SIZE (block->real_size, 8);

  parts[RESIN_CODE_PART_FAST] = cursor;
  part_starts[RESIN_CODE_PART_FAST] = RESIN_ADDRESS (block->code_start);
  memcpy (cursor, block->code_start, block->code_size);
  cursor += RESIN_ALIGN_SIZE (block->code_size, 8);

  parts[RESIN_CODE_PART_SLOW] = cursor;
  part_starts[RESIN_CODE_PART_SLOW] = RESIN_ADDRESS (block->slow_start);
  memcpy (cursor, block->slow_start, block->slow_size);
  cursor += RESIN_ALIGN_SIZE (block->slow_size, 8);

  parts[RESIN_CODE_PART_POOL] = cursor;
  part_starts[RESIN_CODE_PART_POOL] = RESIN_ADDRESS (self->pool_start);
  memcpy (cursor, self->pool_start, self->pool_size);

  for (i = 0; i != self->fixups.length; i++)
  {
    const ResinCachedFixup * fixup =
        resin_metal_array_element_at (&self->fixups, i);
    guint8 * field = parts[fixup->part] + fixup->offset;

    if (_resin_cached_fixup_is_slot (fixup))
    {
      memset (field, 0, RESIN_CACHE_SLOT_SIZE);
    }
    else
    {
      ResinAddress field_address = part_starts[fixup->part] + fixup->offset;

      if (!_resin_stalker_apply_fixup_form (fixup->form, field, field_address,
          field_address))
      {
        return;
      }
    }
  }

  self->record.length = size;
}

static void
resin_block_recorder_resolve_links (ResinBlockRecorder * self)
{
  ResinMetalArray * links = &self->links;
  guint n, i;

  n = 0;
  for (i = 0; i != links->length; i++)
  {
    ResinCachedLink link = *((ResinCachedLink *)
        resin_metal_array_element_at (links, i));
    const ResinStalkerCacheUnit * unit;

    unit = _resin_stalker_cache_find_unit (self->store->cache,
        link.target_offset);
    if (unit != self->unit ||
        !resin_block_recorder_index_cache_unit (self, unit, &link.target_unit))
    {
      continue;
    }
    link.target_offset -= unit->base;

    *((ResinCachedLink *) resin_metal_array_element_at (links, n++)) = link;
  }
  links->length = n;
}

void
_resin_block_recorder_maybe_store (ResinBlockRecorder * self,
                                 ResinExecBlock * block)
{
  ResinCodeStore * store = self->store;

  if (store->cache == NULL || self->record.length == 0)
    return;

  _resin_stalker_cache_store (store->cache, store->cache_recipe, self->unit,
      RESIN_ADDRESS (block->real_start) - self->unit->base,
      self->record.data, self->record.length);

  self->record.length = 0;
}
