/*
 * Copyright (C) 2014-2026 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#include "resincodestore-priv.h"

#include "resinmemory-priv.h"

#include <stdlib.h>
#include <string.h>

#define RESIN_CACHE_IMAGE_ENTRY_LEAD \
    ((RESIN_STALKER_FIELD_ALIGNMENT - ((RESIN_STALKER_TRAMPOLINE_SIZE + \
        RESIN_STALKER_ENTRY_FIELD_OFFSET) % RESIN_STALKER_FIELD_ALIGNMENT)) % \
      RESIN_STALKER_FIELD_ALIGNMENT)

typedef struct _ResinCacheImageBuilder ResinCacheImageBuilder;
typedef struct _ResinCacheImagePlan ResinCacheImagePlan;
typedef struct _ResinCacheImageTarget ResinCacheImageTarget;
typedef struct _ResinCacheImageFarTarget ResinCacheImageFarTarget;
typedef guint ResinCacheImageFarTargetFlags;
typedef struct _ResinCacheImageLinkRequest ResinCacheImageLinkRequest;
typedef struct _ResinCacheImageLateLinkStub ResinCacheImageLateLinkStub;

struct _ResinCacheImageBuilder
{
  const ResinCacheRecipe * recipe;
  gsize ic_size;
  ResinStalkerCacheImage * image;

  const ResinCacheImageHeader * base;
  const ResinCacheImageBlock * base_blocks;
  guint32 n_base_blocks;
  guint8 * base_dead;
  guint n_base_spans;
  guint n_base_chunks;
  guint first_open_span;
  guint n_base_link_stubs;

  ResinMetalArray plans;
  ResinMetalArray spans;
  ResinMetalArray chunks;
  ResinMetalArray lookup;
  ResinMetalArray data_groups;
  ResinMetalArray far_targets;
  ResinMetalArray link_requests;
  ResinMetalArray links;
  ResinMetalArray late_flags;
  ResinMetalArray late_links;
  ResinMetalArray late_link_stubs;
  ResinMetalArray data_runs;
  ResinMetalArray unit_ids;
  ResinMetalArray region_names;
  guint64 region_extents[RESIN_CACHE_IMAGE_MAX_REGIONS];

  ResinCacheImageTemplates templates;
  guint32 libresin_unit;
  guint invalidator_literal_kind;
  guint32 invalidator_literal;
  ResinCacheSlot invalidator_literal_value;
  gboolean links_enabled;
  guint own_unit;
  guint32 code_size;
  guint32 span_stub_reserve;

  guint8 * payload;
  ResinCacheImageHeader * header;
  guint32 ic_table_cursor;
  guint32 excluded_call_cursor;
  guint32 cache_data_cursor;

  guint32 n_blocks;
  guint32 n_ic_tables;
  guint32 n_excluded_calls;
  guint32 cache_data_size;
  guint32 n_link_stubs;
  guint n_slot_args;
  guint32 n_slot_groups;
  guint32 n_slots;
  guint32 * slot_counts;
  guint32 * slot_cursors;
};

struct _ResinCacheImagePlan
{
  guint64 real_offset;
  guint64 checksum;
  ResinCachedBlock cached;
  guint8 units[RESIN_CACHED_BLOCK_MAX_UNITS];
  guint8 regions[RESIN_CACHED_BLOCK_MAX_REGIONS];
  guint64 unit_mask;
  guint64 region_mask;
  gboolean included;
  guint32 index;
  guint data_group;
  guint32 first_late_flag;
  guint n_late_sites;

  guint span;
  guint chunk;
  guint32 offsets[RESIN_N_CODE_PARTS];
};

struct _ResinCacheImageTarget
{
  guint32 index;
  guint span;
  guint32 position;
  ResinExecBlockFlags mode;
};

struct _ResinCacheImageFarTarget
{
  guint64 key;
  guint32 offset;
  guint32 literal;
  ResinCacheImageFarTargetFlags flags;
  ResinExecBlockFlags mode;
};

enum _ResinCacheImageFarTargetFlags
{
  RESIN_FAR_TARGET_REQUIRED = 1 << 0,
  RESIN_FAR_TARGET_EXISTING = 1 << 1,
};

struct _ResinCacheImageLinkRequest
{
  guint32 source;
  guint32 field;
  guint64 target_offset;
  guint plan;
  guint span;
  guint32 late_index;
};

struct _ResinCacheImageLateLinkStub
{
  guint32 field;
  guint32 stub;
  guint32 cell;
};

static void resin_cache_image_builder_init (ResinCacheImageBuilder * self,
    gconstpointer recipe, ResinStalkerCacheImage * image, guint n_entries);
static gboolean resin_cache_image_builder_adopt_base (ResinCacheImageBuilder * self,
    const ResinStalkerCacheImageBase * base);
static void resin_cache_image_builder_adopt_table (ResinCacheImageBuilder * self,
    ResinMetalArray * array, ResinCacheImageSectionId id);
static guint resin_cache_image_builder_find_span (ResinCacheImageBuilder * self,
    guint32 code_offset);
static gboolean resin_cache_image_builder_find_base_block (
    ResinCacheImageBuilder * self, guint64 real_offset, guint32 * index);
static void resin_cache_image_builder_clear (ResinCacheImageBuilder * self);
static gboolean resin_cache_image_builder_note_invalidator_literal (
    ResinCacheImageBuilder * self);
static gboolean resin_cache_image_builder_map_unit (ResinCacheImageBuilder * self,
    const guint8 * id, guint * index);
static gboolean resin_cache_image_builder_find_unit (ResinCacheImageBuilder * self,
    const guint8 * id, guint * index);
static gboolean resin_cache_image_builder_matches_base (
    ResinCacheImageBuilder * self);
static gint resin_compare_entries_by_key (gconstpointer a, gconstpointer b);
static void resin_cache_image_builder_plan_block (ResinCacheImageBuilder * self,
    const ResinStalkerCacheEntry * entry);
static gboolean resin_cache_image_builder_accepts_fixups (
    ResinCacheImageBuilder * self, const ResinCachedBlock * cached);
static gboolean resin_cache_image_part_holds_slots (ResinCodePart part);
static gboolean resin_cache_image_builder_map_units (ResinCacheImageBuilder * self,
    ResinCacheImagePlan * plan);
static gboolean resin_cache_image_builder_map_regions (
    ResinCacheImageBuilder * self, ResinCacheImagePlan * plan);
static void resin_cache_image_builder_note_region_extents (
    ResinCacheImageBuilder * self, const ResinCacheImagePlan * plan);
static void resin_cache_image_builder_revise_base (ResinCacheImageBuilder * self);
static void resin_cache_image_builder_sort_plans (ResinCacheImageBuilder * self);
static gint resin_compare_lookup_entries (gconstpointer a, gconstpointer b);
static void resin_cache_image_builder_flag_late_sites (
    ResinCacheImageBuilder * self);
static const ResinCacheImagePlan * resin_cache_image_builder_find_plan (
    ResinCacheImageBuilder * self, guint64 real_offset);
static void resin_cache_image_builder_lay_out (ResinCacheImageBuilder * self);
static guint32 resin_cache_image_measure_block_body (
    const ResinCachedBlockHeader * header);
static gboolean resin_cache_image_builder_chunk_can_take (
    ResinCacheImageBuilder * self, const ResinCacheImageChunk * chunk,
    const ResinCacheImagePlan * plan, const guint32 * sizes);
static guint32 resin_cache_image_builder_measure_chunk (const guint32 * sizes);
static guint64 resin_cache_image_builder_measure_stub_area (
    ResinCacheImageBuilder * self, guint64 stubs_size);
static guint32 resin_cache_image_builder_measure_far_link_stubs (
    ResinCacheImageBuilder * self, const ResinCacheImagePlan * plan, guint span);
static void resin_cache_image_builder_close_chunk (ResinCacheImageBuilder * self,
    ResinCacheImageChunk * chunk);
static ResinCacheImageChunk * resin_cache_image_builder_open_chunk (
    ResinCacheImageBuilder * self, const ResinCacheImagePlan * plan,
    const guint32 * sizes);
static guint32 resin_cache_image_builder_measure_helpers (
    ResinCacheImageBuilder * self);
static void resin_cache_image_builder_open_span (ResinCacheImageBuilder * self);
static gboolean resin_cache_image_builder_can_relocate (
    ResinCacheImageBuilder * self, const ResinCacheImagePlan * plan);
static void resin_cache_image_builder_locate_parts (ResinCacheImageBuilder * self,
    const ResinCacheImagePlan * plan, guint32 * positions);
static guint32 resin_cache_image_builder_locate_helpers (
    ResinCacheImageBuilder * self, guint span);
static gboolean resin_cache_image_builder_relocate (ResinCacheImageBuilder * self,
    const ResinCacheImagePlan * plan, const guint32 * positions,
    const ResinCachedFixup * fixup, guint8 * field);
static guint32 resin_cache_image_builder_locate_helper (
    ResinCacheImageBuilder * self, guint span, guint helper);
static void resin_cache_image_builder_index_blocks (ResinCacheImageBuilder * self);
static void resin_cache_image_builder_group_data (ResinCacheImageBuilder * self);
static void resin_cache_image_builder_request_links (ResinCacheImageBuilder * self);
static ResinCacheImageLinkRequest * resin_cache_image_builder_request_link (
    ResinCacheImageBuilder * self, guint32 source, guint32 field,
    guint64 target_offset, guint plan, guint span);
static void resin_cache_image_builder_plan_far_links (
    ResinCacheImageBuilder * self);
static gboolean resin_cache_image_builder_find_target (
    ResinCacheImageBuilder * self, guint64 real_offset,
    ResinCacheImageTarget * target);
static gint resin_compare_far_targets (gconstpointer a, gconstpointer b);
static void resin_cache_image_builder_place_far_link_stubs (
    ResinCacheImageBuilder * self);
static guint resin_cache_image_builder_append_stubs (ResinCacheImageBuilder * self,
    const ResinCacheImageSpan * span, ResinCacheImageFarTarget * targets,
    guint n_targets, ResinCacheImageFarTargetFlags flags, guint n_stubs);
static void resin_cache_image_builder_assign_stub_literals (
    ResinCacheImageBuilder * self, ResinCacheImageFarTarget * targets,
    guint n_targets, guint32 stubs_offset, guint32 literals_offset);
static void resin_cache_image_builder_add_data_run (ResinCacheImageBuilder * self,
    guint32 offset, guint32 size);
static void resin_cache_image_builder_resolve_links (ResinCacheImageBuilder * self);
static void resin_cache_image_builder_add_late_link (ResinCacheImageBuilder * self,
    const ResinCacheImageLinkRequest * request, const ResinCacheImagePlan * plan,
    const guint32 * positions, guint32 field);
static const ResinCacheImageFarTarget * resin_cache_image_builder_find_far_target (
    ResinCacheImageBuilder * self, guint64 key);
static gint resin_compare_links (gconstpointer a, gconstpointer b);
static void resin_cache_image_builder_count (ResinCacheImageBuilder * self);
static guint resin_cache_image_builder_index_slot_group (
    ResinCacheImageBuilder * self, guint span, guint kind, guint arg);
static guint resin_cache_image_builder_find_data_group (
    ResinCacheImageBuilder * self, guint32 block);
static void resin_cache_image_builder_emit (ResinCacheImageBuilder * self);
static void resin_cache_image_builder_collect_data_runs (
    ResinCacheImageBuilder * self);
#ifdef RESIN_HAVE_SLOTS_IN_CODE
static void resin_cache_image_builder_collect_inline_data (
    ResinCacheImageBuilder * self);
static void resin_cache_image_builder_add_data_words (
    ResinCacheImageBuilder * self, guint32 base, const guint32 * offsets,
    guint n);
#endif
static gint resin_compare_data_runs (gconstpointer a, gconstpointer b);
#ifdef RESIN_HAVE_SLOTS_IN_CODE
static void resin_cache_image_builder_merge_data_runs (
    ResinCacheImageBuilder * self);
#endif
static guint resin_cache_image_builder_count_base_lookup (
    ResinCacheImageBuilder * self);
static void resin_cache_image_builder_emit_base (ResinCacheImageBuilder * self);
static void resin_cache_image_builder_emit_lookup (ResinCacheImageBuilder * self);
static void resin_cache_image_builder_emit_link_stub_table (
    ResinCacheImageBuilder * self);
static gint resin_compare_link_stubs (gconstpointer a, gconstpointer b);
static void resin_cache_image_builder_emit_base_slots (
    ResinCacheImageBuilder * self);
static void resin_cache_image_builder_add_slot (ResinCacheImageBuilder * self,
    guint span, guint kind, guint arg, guint32 location);
static void resin_cache_image_builder_emit_span (ResinCacheImageBuilder * self,
    guint index);
static void resin_cache_image_builder_emit_far_link_stubs (
    ResinCacheImageBuilder * self);
static void resin_cache_image_builder_emit_block (ResinCacheImageBuilder * self,
    const ResinCacheImagePlan * plan);
static void resin_cache_image_builder_write_trampoline (
    ResinCacheImageBuilder * self, const ResinCacheImagePlan * plan,
    const guint32 * positions);
static void resin_cache_image_builder_fill_slot (ResinCacheImageBuilder * self,
    const ResinCacheImagePlan * plan, const guint32 * positions,
    const ResinCachedFixup * fixup);
static void resin_cache_image_builder_bake_links (ResinCacheImageBuilder * self);
static void resin_cache_image_builder_emit_late_link_stubs (
    ResinCacheImageBuilder * self);
static void resin_cache_image_builder_describe (ResinCacheImageBuilder * self);
static guint64 resin_cache_image_far_target_make (guint span, guint32 block);
static guint resin_cache_image_far_target_get_span (guint64 target);
static gboolean resin_cache_image_far_target_is_new (
    const ResinCacheImageFarTarget * self);
static guint32 resin_cache_image_far_target_get_block (guint64 target);
static const guint8 * resin_cache_image_plan_get_source (
    const ResinCacheImagePlan * self, ResinCodePart part);
static guint resin_cache_image_plan_map_arg (const ResinCacheImagePlan * self,
    const ResinCachedFixup * fixup);

gboolean
_resin_cache_image_builder_build_image (gconstpointer recipe,
                                      gsize recipe_size,
                                      const guint8 * unit_id,
                                      const ResinStalkerCacheImageBase * base,
                                      ResinStalkerCacheEntry * entries,
                                      guint n_entries,
                                      ResinStalkerCacheImage * image)
{
  ResinCacheImageBuilder builder;
  guint i;

  resin_cache_image_builder_init (&builder, recipe, image, n_entries);

  if (base != NULL && !resin_cache_image_builder_adopt_base (&builder, base))
  {
    resin_cache_image_builder_clear (&builder);
    return FALSE;
  }

  _resin_cache_image_write_templates (builder.recipe, &builder.templates);
  if (!resin_cache_image_builder_note_invalidator_literal (&builder))
  {
    resin_cache_image_builder_clear (&builder);
    return TRUE;
  }

  if (base != NULL && !resin_cache_image_builder_matches_base (&builder))
  {
    resin_cache_image_builder_clear (&builder);
    return FALSE;
  }

  qsort (entries, n_entries, sizeof (ResinStalkerCacheEntry),
      resin_compare_entries_by_key);
  for (i = 0; i != n_entries; i++)
    resin_cache_image_builder_plan_block (&builder, &entries[i]);

  builder.links_enabled = builder.recipe->trust_class >= 0 &&
      resin_cache_image_builder_find_unit (&builder, unit_id, &builder.own_unit);

  if (base != NULL)
    resin_cache_image_builder_revise_base (&builder);

  resin_cache_image_builder_sort_plans (&builder);
  resin_cache_image_builder_flag_late_sites (&builder);
  resin_cache_image_builder_lay_out (&builder);
  resin_cache_image_builder_index_blocks (&builder);
  resin_cache_image_builder_group_data (&builder);
  resin_cache_image_builder_request_links (&builder);
  resin_cache_image_builder_plan_far_links (&builder);
  resin_cache_image_builder_place_far_link_stubs (&builder);
  resin_cache_image_builder_resolve_links (&builder);
  resin_cache_image_builder_count (&builder);

  if (builder.n_blocks != 0)
  {
    resin_cache_image_builder_emit (&builder);
    resin_cache_image_builder_describe (&builder);
  }

  resin_cache_image_builder_clear (&builder);

  return TRUE;
}

static void
resin_cache_image_builder_init (ResinCacheImageBuilder * self,
                              gconstpointer recipe,
                              ResinStalkerCacheImage * image,
                              guint n_entries)
{
  memset (self, 0, sizeof (ResinCacheImageBuilder));

  self->recipe = recipe;
  self->ic_size = self->recipe->ic_entries * sizeof (ResinIcEntry *);
  self->image = image;

  resin_metal_array_init (&self->plans, sizeof (ResinCacheImagePlan));
  resin_metal_array_ensure_capacity (&self->plans, n_entries);
  resin_metal_array_init (&self->spans, sizeof (ResinCacheImageSpan));
  resin_metal_array_init (&self->chunks, sizeof (ResinCacheImageChunk));
  resin_metal_array_init (&self->lookup, sizeof (ResinCacheImageLookupEntry));
  resin_metal_array_init (&self->data_groups, sizeof (ResinCacheImageDataGroup));
  resin_metal_array_init (&self->far_targets, sizeof (ResinCacheImageFarTarget));
  resin_metal_array_init (&self->link_requests,
      sizeof (ResinCacheImageLinkRequest));
  resin_metal_array_init (&self->links, sizeof (ResinCacheImageLink));
  resin_metal_array_init (&self->late_flags, sizeof (guint8));
  resin_metal_array_init (&self->late_links, sizeof (ResinCacheImageLateLink));
  resin_metal_array_init (&self->late_link_stubs,
      sizeof (ResinCacheImageLateLinkStub));
  resin_metal_array_init (&self->data_runs, sizeof (ResinCacheImageDataRun));
  resin_metal_array_init (&self->unit_ids, RESIN_STALKER_CACHE_UNIT_ID_SIZE);
  resin_metal_array_init (&self->region_names, sizeof (const gchar *));
  resin_metal_array_init (&self->templates.helpers_code, sizeof (guint8));
  resin_metal_array_init (&self->templates.helper_references,
      sizeof (ResinCodeReference));
}

static gboolean
resin_cache_image_builder_adopt_base (ResinCacheImageBuilder * self,
                                    const ResinStalkerCacheImageBase * base)
{
  const ResinCacheImageHeader * header = base->payload;
  const gchar * name, * names_end;
  const ResinCacheImageLinkStub * stubs;
  guint n_stubs, i;

  if (base->payload_size % 8 != 0 ||
      !_resin_cache_image_header_is_valid (header, base->payload_size))
  {
    return FALSE;
  }

  self->base = header;
  self->base_blocks =
      _resin_cache_image_section_data (header, RESIN_CACHE_IMAGE_SECTION_BLOCKS);
  self->n_base_blocks = _resin_cache_image_section_length (header,
      RESIN_CACHE_IMAGE_SECTION_BLOCKS, sizeof (ResinCacheImageBlock));
  self->base_dead = resin_internal_calloc (self->n_base_blocks, sizeof (guint8));
  for (i = 0; i != self->n_base_blocks; i++)
  {
    self->base_dead[i] =
        (self->base_blocks[i].flags & RESIN_CACHED_BLOCK_DEAD) != 0;
  }

  resin_cache_image_builder_adopt_table (self, &self->spans,
      RESIN_CACHE_IMAGE_SECTION_SPANS);
  resin_cache_image_builder_adopt_table (self, &self->chunks,
      RESIN_CACHE_IMAGE_SECTION_CHUNKS);
  resin_cache_image_builder_adopt_table (self, &self->data_groups,
      RESIN_CACHE_IMAGE_SECTION_DATA_GROUPS);
  resin_cache_image_builder_adopt_table (self, &self->unit_ids,
      RESIN_CACHE_IMAGE_SECTION_UNITS);
  resin_cache_image_builder_adopt_table (self, &self->data_runs,
      RESIN_CACHE_IMAGE_SECTION_DATA_RUNS);
  self->n_base_spans = self->spans.length;
  self->n_base_chunks = self->chunks.length;
  self->first_open_span = self->n_base_spans - 1;

  name = _resin_cache_image_section_data (header,
      RESIN_CACHE_IMAGE_SECTION_REGION_NAMES);
  names_end = name +
      header->sections[RESIN_CACHE_IMAGE_SECTION_REGION_NAMES].size;
  for (; name != names_end; name += strlen (name) + 1)
    *((const gchar **) resin_metal_array_append (&self->region_names)) = name;
  memcpy (self->region_extents, _resin_cache_image_section_data (header,
        RESIN_CACHE_IMAGE_SECTION_REGION_EXTENTS),
      header->sections[RESIN_CACHE_IMAGE_SECTION_REGION_EXTENTS].size);

  stubs = _resin_cache_image_section_data (header,
      RESIN_CACHE_IMAGE_SECTION_LINK_STUBS);
  n_stubs = _resin_cache_image_section_length (header,
      RESIN_CACHE_IMAGE_SECTION_LINK_STUBS, sizeof (ResinCacheImageLinkStub));
  self->n_base_link_stubs = n_stubs;
  resin_metal_array_ensure_capacity (&self->far_targets, n_stubs);
  for (i = 0; i != n_stubs; i++)
  {
    ResinCacheImageFarTarget * target =
        resin_metal_array_append (&self->far_targets);

    target->key = resin_cache_image_far_target_make (
        resin_cache_image_builder_find_span (self, stubs[i].offset),
        stubs[i].target);
    target->offset = stubs[i].offset;
    target->literal = G_MAXUINT32;
    target->flags = RESIN_FAR_TARGET_EXISTING;
    target->mode = 0;
  }

  self->code_size = header->sections[RESIN_CACHE_IMAGE_SECTION_CODE].size;
  self->n_blocks = self->n_base_blocks;
  self->n_ic_tables = header->n_ic_tables;
  self->n_excluded_calls = _resin_cache_image_section_length (header,
      RESIN_CACHE_IMAGE_SECTION_EXCLUDED_CALLS, sizeof (ResinCachedExcludedCall));
  self->cache_data_size =
      header->sections[RESIN_CACHE_IMAGE_SECTION_CACHE_DATA].size;
  self->ic_table_cursor = self->n_ic_tables;
  self->excluded_call_cursor = self->n_excluded_calls;
  self->cache_data_cursor = self->cache_data_size;

  for (i = 0; i != base->n_killed_keys; i++)
  {
    guint32 index;

    if (resin_cache_image_builder_find_base_block (self, base->killed_keys[i],
        &index))
    {
      self->base_dead[index] = TRUE;
    }
  }

  return TRUE;
}

static void
resin_cache_image_builder_adopt_table (ResinCacheImageBuilder * self,
                                     ResinMetalArray * array,
                                     ResinCacheImageSectionId id)
{
  const ResinCacheImageSection * section = &self->base->sections[id];

  resin_metal_array_ensure_capacity (array,
      section->size / array->element_size);
  memcpy (array->data, _resin_cache_image_section_data (self->base, id),
      section->size);
  array->length = section->size / array->element_size;
}

static guint
resin_cache_image_builder_find_span (ResinCacheImageBuilder * self,
                                   guint32 code_offset)
{
  const ResinCacheImageSpan * spans = self->spans.data;
  guint i = self->spans.length - 1;

  while (code_offset < spans[i].code_offset)
    i--;

  return i;
}

static gboolean
resin_cache_image_builder_find_base_block (ResinCacheImageBuilder * self,
                                         guint64 real_offset,
                                         guint32 * index)
{
  const ResinCacheImageLookupEntry * entries;
  guint low, high;

  if (self->base == NULL)
    return FALSE;

  entries = _resin_cache_image_section_data (self->base,
      RESIN_CACHE_IMAGE_SECTION_LOOKUP);
  low = 0;
  high = _resin_cache_image_section_length (self->base,
      RESIN_CACHE_IMAGE_SECTION_LOOKUP, sizeof (ResinCacheImageLookupEntry));

  while (low != high)
  {
    guint mid = low + ((high - low) / 2);
    const ResinCacheImageLookupEntry * entry = &entries[mid];

    if (entry->real_offset == real_offset)
    {
      *index = entry->block;
      return !self->base_dead[entry->block];
    }

    if (entry->real_offset < real_offset)
      low = mid + 1;
    else
      high = mid;
  }

  return FALSE;
}

static void
resin_cache_image_builder_clear (ResinCacheImageBuilder * self)
{
  resin_internal_free (self->slot_cursors);
  resin_internal_free (self->slot_counts);
  resin_metal_array_free (&self->templates.helper_references);
  resin_metal_array_free (&self->templates.helpers_code);
  resin_metal_array_free (&self->region_names);
  resin_metal_array_free (&self->unit_ids);
  resin_metal_array_free (&self->data_runs);
  resin_metal_array_free (&self->late_link_stubs);
  resin_metal_array_free (&self->late_links);
  resin_metal_array_free (&self->late_flags);
  resin_metal_array_free (&self->links);
  resin_metal_array_free (&self->link_requests);
  resin_metal_array_free (&self->far_targets);
  resin_metal_array_free (&self->data_groups);
  resin_metal_array_free (&self->lookup);
  resin_metal_array_free (&self->chunks);
  resin_metal_array_free (&self->spans);
  resin_metal_array_free (&self->plans);
  resin_internal_free (self->base_dead);
}

static gboolean
resin_cache_image_builder_note_invalidator_literal (ResinCacheImageBuilder * self)
{
  const ResinMetalArray * references = &self->templates.helper_references;
  const ResinAddress value = _resin_stalker_get_recompile_impl ();
  gboolean found;
  guint i;

  if (!resin_cache_image_builder_map_unit (self, self->recipe->libresin_id,
      &self->libresin_unit))
  {
    return FALSE;
  }

  found = FALSE;
  for (i = 0; i != references->length; i++)
  {
    const ResinCodeReference * reference =
        resin_metal_array_element_at ((ResinMetalArray *) references, i);

    if (reference->kind != RESIN_CODE_REFERENCE_ADDRESS)
      continue;

    if (found || reference->target != value)
      return FALSE;

    self->invalidator_literal = reference->field;
    self->invalidator_literal_kind = RESIN_CACHE_SLOT_KIND (
        RESIN_CACHED_FIXUP_TARGET_IMAGE,
        (resin_strip_code_address (value) != value)
          ? RESIN_CACHED_FIXUP_FORM_SIGNED_SLOT
          : RESIN_CACHED_FIXUP_FORM_SLOT);
    self->invalidator_literal_value = self->recipe->recompile_impl_offset;
    found = TRUE;
  }

  return found;
}

static gboolean
resin_cache_image_builder_map_unit (ResinCacheImageBuilder * self,
                                  const guint8 * id,
                                  guint * index)
{
  if (resin_cache_image_builder_find_unit (self, id, index))
    return TRUE;

  if (self->unit_ids.length == RESIN_CACHE_IMAGE_MAX_UNITS)
    return FALSE;

  *index = self->unit_ids.length;
  memcpy (resin_metal_array_append (&self->unit_ids), id,
      RESIN_STALKER_CACHE_UNIT_ID_SIZE);

  return TRUE;
}

static gboolean
resin_cache_image_builder_find_unit (ResinCacheImageBuilder * self,
                                   const guint8 * id,
                                   guint * index)
{
  guint i;

  for (i = 0; i != self->unit_ids.length; i++)
  {
    if (memcmp (resin_metal_array_element_at (&self->unit_ids, i), id,
        RESIN_STALKER_CACHE_UNIT_ID_SIZE) == 0)
    {
      *index = i;
      return TRUE;
    }
  }

  return FALSE;
}

static gboolean
resin_cache_image_builder_matches_base (ResinCacheImageBuilder * self)
{
  const ResinCacheImageHeader * base = self->base;

  const ResinCacheImageTemplates * templates = &self->templates;

  return memcmp (base->helpers, templates->helpers,
        sizeof (templates->helpers)) == 0 &&
      base->helpers_size == templates->helpers_code.length &&
      base->helpers_literals == templates->helpers_literals &&
      base->invalidator_literal == self->invalidator_literal &&
      base->far_link_stub_size == templates->far_link_stub_size &&
      memcmp (
        _resin_cache_image_section_data (base, RESIN_CACHE_IMAGE_SECTION_CODE),
        templates->helpers_code.data, self->invalidator_literal) == 0;
}

static gint
resin_compare_entries_by_key (gconstpointer a,
                            gconstpointer b)
{
  const ResinStalkerCacheEntry * entry_a = a;
  const ResinStalkerCacheEntry * entry_b = b;

  if (entry_a->key < entry_b->key)
    return -1;
  if (entry_a->key > entry_b->key)
    return 1;
  return 0;
}

static void
resin_cache_image_builder_plan_block (ResinCacheImageBuilder * self,
                                    const ResinStalkerCacheEntry * entry)
{
  ResinCacheImagePlan plan;

  memset (&plan, 0, sizeof (plan));
  plan.real_offset = entry->key;
  plan.checksum = entry->checksum;
  plan.unit_mask = G_GUINT64_CONSTANT (1) << self->libresin_unit;

  if (entry->key > G_MAXUINT32 ||
      !_resin_cached_block_parse (&plan.cached, entry->data, entry->size) ||
      !_resin_cached_block_is_well_formed (&plan.cached) ||
      !resin_cache_image_builder_accepts_fixups (self, &plan.cached) ||
      !resin_cache_image_builder_map_units (self, &plan) ||
      !resin_cache_image_builder_map_regions (self, &plan))
  {
    _resin_stalker_cache_image_add_manifest_entry (self->image, entry->key,
        entry->checksum, TRUE);
    return;
  }

  resin_cache_image_builder_note_region_extents (self, &plan);

  plan.included = TRUE;

  *((ResinCacheImagePlan *) resin_metal_array_append (&self->plans)) = plan;
}

static gboolean
resin_cache_image_builder_accepts_fixups (ResinCacheImageBuilder * self,
                                        const ResinCachedBlock * cached)
{
  const ResinCachedBlockHeader * header = cached->header;
  guint32 part_sizes[RESIN_N_CODE_PARTS];
  guint i;

  part_sizes[RESIN_CODE_PART_FAST] = header->code_size;
  part_sizes[RESIN_CODE_PART_SLOW] = header->slow_size;
  part_sizes[RESIN_CODE_PART_POOL] = header->pool_size;

  for (i = 0; i != header->n_fixups; i++)
  {
    const ResinCachedFixup * fixup = &cached->fixups[i];
    const gboolean is_slot = _resin_cached_fixup_is_slot (fixup);
    gboolean valid;
    guint32 part_size, field_size, field_alignment;

    switch (fixup->target)
    {
      case RESIN_CACHED_FIXUP_TARGET_BLOCK:
        valid = fixup->value <= sizeof (ResinExecBlock);
        break;
      case RESIN_CACHED_FIXUP_TARGET_IC:
        valid = fixup->arg < header->n_ic_tables &&
            fixup->value <= self->ic_size;
        break;
      case RESIN_CACHED_FIXUP_TARGET_CODE:
        valid = fixup->arg < RESIN_N_CODE_PARTS &&
            fixup->value <= part_sizes[fixup->arg];
        break;
      case RESIN_CACHED_FIXUP_TARGET_IMAGE:
        valid = is_slot && fixup->arg < header->n_units;
        break;
      case RESIN_CACHED_FIXUP_TARGET_REGION:
        valid = is_slot && fixup->arg < header->n_regions;
        break;
      case RESIN_CACHED_FIXUP_TARGET_USER_DATA:
        valid = TRUE;
        break;
      case RESIN_CACHED_FIXUP_TARGET_HELPER:
        valid = fixup->arg < RESIN_STALKER_N_HELPERS;
        break;
      default:
        valid = FALSE;
        break;
    }
    if (!valid || !_resin_cached_fixup_form_suits_target (fixup) ||
        fixup->part >= RESIN_N_CODE_PARTS ||
        (is_slot && !resin_cache_image_part_holds_slots (fixup->part)))
    {
      return FALSE;
    }

    part_size = part_sizes[fixup->part];
    field_size = _resin_cached_fixup_measure (fixup);
    field_alignment = is_slot
        ? RESIN_STALKER_SLOT_ALIGNMENT
        : RESIN_STALKER_CODE_ALIGNMENT;
    if (field_size == 0 ||
        fixup->offset % field_alignment != 0 ||
        fixup->offset > part_size ||
        part_size - fixup->offset < field_size)
    {
      return FALSE;
    }
  }

  return TRUE;
}

static gboolean
resin_cache_image_part_holds_slots (ResinCodePart part)
{
#ifdef RESIN_HAVE_SLOTS_IN_CODE
  return TRUE;
#else
  return part == RESIN_CODE_PART_POOL;
#endif
}

static gboolean
resin_cache_image_builder_map_units (ResinCacheImageBuilder * self,
                                   ResinCacheImagePlan * plan)
{
  const ResinCachedBlock * cached = &plan->cached;
  guint i;

  for (i = 0; i != cached->header->n_units; i++)
  {
    guint index;

    if (!resin_cache_image_builder_map_unit (self,
        cached->unit_ids + (i * RESIN_STALKER_CACHE_UNIT_ID_SIZE), &index))
    {
      return FALSE;
    }

    plan->units[i] = index;
    plan->unit_mask |= G_GUINT64_CONSTANT (1) << index;
  }

  return TRUE;
}

static gboolean
resin_cache_image_builder_map_regions (ResinCacheImageBuilder * self,
                                     ResinCacheImagePlan * plan)
{
  const ResinCachedBlock * cached = &plan->cached;
  const gchar * name = cached->region_names;
  const gchar * end = name + cached->header->region_names_size;
  guint i;

  for (i = 0; i != cached->header->n_regions; i++)
  {
    const gchar * terminator;
    guint j;

    terminator = memchr (name, '\0', end - name);
    if (terminator == NULL)
      return FALSE;

    for (j = 0; j != self->region_names.length; j++)
    {
      if (strcmp (*((const gchar **) resin_metal_array_element_at (
          &self->region_names, j)), name) == 0)
      {
        break;
      }
    }

    if (j == self->region_names.length)
    {
      if (j == RESIN_CACHE_IMAGE_MAX_REGIONS)
        return FALSE;
      *((const gchar **) resin_metal_array_append (&self->region_names)) = name;
    }

    plan->regions[i] = j;
    plan->region_mask |= G_GUINT64_CONSTANT (1) << j;

    name = terminator + 1;
  }

  return TRUE;
}

static void
resin_cache_image_builder_note_region_extents (ResinCacheImageBuilder * self,
                                             const ResinCacheImagePlan * plan)
{
  const ResinCachedBlock * cached = &plan->cached;
  guint i;

  for (i = 0; i != cached->header->n_fixups; i++)
  {
    const ResinCachedFixup * fixup = &cached->fixups[i];
    guint64 * extent;

    if (fixup->target != RESIN_CACHED_FIXUP_TARGET_REGION ||
        !_resin_cached_fixup_is_slot (fixup))
    {
      continue;
    }

    extent = &self->region_extents[plan->regions[fixup->arg]];
    *extent = MAX (*extent, fixup->value);
  }
}

static void
resin_cache_image_builder_revise_base (ResinCacheImageBuilder * self)
{
  const ResinCacheImageHeader * header = self->base;
  const ResinCacheImageLink * links;
  const ResinCacheImageLateLink * late_links;
  guint n, i;

  links = _resin_cache_image_section_data (header, RESIN_CACHE_IMAGE_SECTION_LINKS);
  n = _resin_cache_image_section_length (header, RESIN_CACHE_IMAGE_SECTION_LINKS,
      sizeof (ResinCacheImageLink));
  resin_metal_array_ensure_capacity (&self->links, n);
  for (i = 0; i != n; i++)
  {
    if (self->base_dead[links[i].source])
      continue;

    *((ResinCacheImageLink *) resin_metal_array_append (&self->links)) = links[i];
  }

  late_links = _resin_cache_image_section_data (header,
      RESIN_CACHE_IMAGE_SECTION_LATE_LINKS);
  n = _resin_cache_image_section_length (header,
      RESIN_CACHE_IMAGE_SECTION_LATE_LINKS, sizeof (ResinCacheImageLateLink));
  resin_metal_array_ensure_capacity (&self->late_links, n);
  for (i = 0; i != n; i++)
  {
    if (self->base_dead[late_links[i].source])
      continue;

    *((ResinCacheImageLateLink *) resin_metal_array_append (&self->late_links)) =
        late_links[i];
  }
}

static void
resin_cache_image_builder_sort_plans (ResinCacheImageBuilder * self)
{
  guint i;

  resin_metal_array_ensure_capacity (&self->lookup, self->plans.length);

  for (i = 0; i != self->plans.length; i++)
  {
    const ResinCacheImagePlan * plan =
        resin_metal_array_element_at (&self->plans, i);
    ResinCacheImageLookupEntry * entry;

    if (!plan->included)
      continue;

    entry = resin_metal_array_append (&self->lookup);
    entry->real_offset = plan->real_offset;
    entry->block = i;
  }

  qsort (self->lookup.data, self->lookup.length,
      sizeof (ResinCacheImageLookupEntry), resin_compare_lookup_entries);
}

static gint
resin_compare_lookup_entries (gconstpointer a,
                            gconstpointer b)
{
  const ResinCacheImageLookupEntry * entry_a = a;
  const ResinCacheImageLookupEntry * entry_b = b;

  if (entry_a->real_offset < entry_b->real_offset)
    return -1;
  if (entry_a->real_offset > entry_b->real_offset)
    return 1;
  return 0;
}

static void
resin_cache_image_builder_flag_late_sites (ResinCacheImageBuilder * self)
{
  guint i, j;

  if (!self->links_enabled)
    return;

  for (i = 0; i != self->plans.length; i++)
  {
    ResinCacheImagePlan * plan = resin_metal_array_element_at (&self->plans, i);
    const ResinCachedBlock * cached = &plan->cached;

    plan->first_late_flag = self->late_flags.length;

    for (j = 0; j != cached->header->n_links; j++)
    {
      const ResinCachedLink * link = &cached->links[j];
      guint8 * flag = resin_metal_array_append (&self->late_flags);
      ResinExecBlockFlags mode;
      guint64 real_start;
      guint32 index;

      real_start = _resin_stalker_decode_code_address (link->target_offset,
          &mode);

      *flag = plan->units[link->target_unit] != self->own_unit ||
          (resin_cache_image_builder_find_plan (self, real_start) == NULL &&
          !resin_cache_image_builder_find_base_block (self, real_start,
            &index));
      plan->n_late_sites += *flag;
    }
  }
}

static const ResinCacheImagePlan *
resin_cache_image_builder_find_plan (ResinCacheImageBuilder * self,
                                   guint64 real_offset)
{
  const ResinCacheImageLookupEntry * entries = self->lookup.data;
  guint low, high;

  low = 0;
  high = self->lookup.length;

  while (low != high)
  {
    guint mid = low + ((high - low) / 2);
    const ResinCacheImageLookupEntry * entry = &entries[mid];

    if (entry->real_offset == real_offset)
      return resin_metal_array_element_at (&self->plans, entry->block);

    if (entry->real_offset < real_offset)
      low = mid + 1;
    else
      high = mid;
  }

  return NULL;
}

static void
resin_cache_image_builder_lay_out (ResinCacheImageBuilder * self)
{
  ResinCacheImageChunk * chunk;
  guint i, part;

  chunk = NULL;
  for (i = 0; i != self->lookup.length; i++)
  {
    const ResinCacheImageLookupEntry * entry =
        resin_metal_array_element_at (&self->lookup, i);
    ResinCacheImagePlan * plan =
        resin_metal_array_element_at (&self->plans, entry->block);
    const ResinCachedBlockHeader * header = plan->cached.header;
    guint32 sizes[RESIN_N_CODE_PARTS];

    sizes[RESIN_CODE_PART_FAST] = RESIN_ALIGN_SIZE (RESIN_CACHE_IMAGE_ENTRY_LEAD +
        RESIN_STALKER_TRAMPOLINE_SIZE +
        resin_cache_image_measure_block_body (header) +
        (plan->n_late_sites * self->templates.late_link_stub_size),
        RESIN_STALKER_FIELD_ALIGNMENT);
    sizes[RESIN_CODE_PART_SLOW] = header->slow_size;
    sizes[RESIN_CODE_PART_POOL] = RESIN_CACHE_SLOT_SIZE +
        RESIN_ALIGN_SIZE (header->pool_size, RESIN_STALKER_SLOT_ALIGNMENT) +
        (plan->n_late_sites * RESIN_CACHE_SLOT_SIZE);

    if (chunk != NULL &&
        !resin_cache_image_builder_chunk_can_take (self, chunk, plan, sizes))
    {
      resin_cache_image_builder_close_chunk (self, chunk);
      chunk = NULL;
    }

    if (chunk == NULL)
    {
      chunk = resin_cache_image_builder_open_chunk (self, plan, sizes);
      if (chunk == NULL)
      {
        plan->included = FALSE;
        continue;
      }
    }

    plan->span = self->spans.length - 1;
    self->span_stub_reserve +=
        resin_cache_image_builder_measure_far_link_stubs (self, plan, plan->span);
    plan->chunk = self->chunks.length - 1;
    for (part = 0; part != RESIN_N_CODE_PARTS; part++)
    {
      plan->offsets[part] = chunk->sizes[part];
      chunk->sizes[part] += sizes[part];
    }
    plan->offsets[RESIN_CODE_PART_FAST] += RESIN_CACHE_IMAGE_ENTRY_LEAD;
  }

  if (chunk != NULL)
    resin_cache_image_builder_close_chunk (self, chunk);

  for (i = 0; i != self->plans.length; i++)
  {
    ResinCacheImagePlan * plan = resin_metal_array_element_at (&self->plans, i);

    if (plan->included)
      plan->included = resin_cache_image_builder_can_relocate (self, plan);
  }
}

static guint32
resin_cache_image_measure_block_body (const ResinCachedBlockHeader * header)
{
  return RESIN_ALIGN_SIZE (header->code_size +
      RESIN_ALIGN_SIZE (header->real_size, RESIN_STALKER_CODE_ALIGNMENT),
      RESIN_STALKER_STUB_ALIGNMENT);
}

static gboolean
resin_cache_image_builder_chunk_can_take (ResinCacheImageBuilder * self,
                                        const ResinCacheImageChunk * chunk,
                                        const ResinCacheImagePlan * plan,
                                        const guint32 * sizes)
{
  const guint32 part_limits[RESIN_N_CODE_PARTS] = {
    RESIN_STALKER_CODE_SLAB_SIZE_DYNAMIC,
    RESIN_STALKER_SLOW_SLAB_SIZE_DYNAMIC,
    RESIN_STALKER_POOL_SLAB_SIZE_DYNAMIC,
  };
  const ResinCacheImageSpan * span;
  guint32 grown[RESIN_N_CODE_PARTS];
  guint part;

  for (part = 0; part != RESIN_N_CODE_PARTS; part++)
  {
    grown[part] = chunk->sizes[part] + sizes[part];
    if (grown[part] > part_limits[part])
      return FALSE;
  }

  span = resin_metal_array_element_at (&self->spans, self->spans.length - 1);

  return (guint64) self->code_size +
      resin_cache_image_builder_measure_chunk (grown) +
      resin_cache_image_builder_measure_stub_area (self,
        (guint64) self->span_stub_reserve +
        resin_cache_image_builder_measure_far_link_stubs (self, plan,
          self->spans.length - 1)) <=
      (guint64) span->code_offset + self->recipe->image_span_size;
}

static guint32
resin_cache_image_builder_measure_chunk (const guint32 * sizes)
{
  guint32 size;
  guint part;

  size = 0;
  for (part = 0; part != RESIN_N_CODE_PARTS; part++)
    size += RESIN_ALIGN_SIZE (sizes[part], RESIN_CACHE_IMAGE_PAGE_SIZE);

  return size;
}

static guint64
resin_cache_image_builder_measure_stub_area (ResinCacheImageBuilder * self,
                                           guint64 stubs_size)
{
  return RESIN_ALIGN_SIZE (stubs_size, RESIN_CACHE_IMAGE_PAGE_SIZE) +
      RESIN_ALIGN_SIZE (stubs_size / self->templates.far_link_stub_size *
        RESIN_CACHE_SLOT_SIZE, RESIN_CACHE_IMAGE_PAGE_SIZE);
}

static guint32
resin_cache_image_builder_measure_far_link_stubs (ResinCacheImageBuilder * self,
                                                const ResinCacheImagePlan * plan,
                                                guint span)
{
  const ResinCachedBlock * cached = &plan->cached;
  guint n_stubs, i;

  if (!self->links_enabled)
    return 0;

  n_stubs = 0;
  for (i = 0; i != cached->header->n_links; i++)
  {
    const ResinCachedLink * link = &cached->links[i];
    ResinExecBlockFlags mode;
    guint64 real_start;
    const ResinCacheImagePlan * target;
    guint32 index;

    if (plan->units[link->target_unit] != self->own_unit)
      continue;

    real_start = _resin_stalker_decode_code_address (link->target_offset,
        &mode);

    target = resin_cache_image_builder_find_plan (self, real_start);
    if (target == NULL)
    {
      if (resin_cache_image_builder_find_base_block (self, real_start,
            &index) &&
          resin_cache_image_builder_find_span (self,
            self->base_blocks[index].code_offset) != span)
      {
        n_stubs++;
      }
      continue;
    }

    if (target == plan)
      continue;

    if (target->real_offset < plan->real_offset &&
        (!target->included || target->span == span))
    {
      continue;
    }

    n_stubs++;
  }

  return n_stubs * self->templates.far_link_stub_size;
}

static void
resin_cache_image_builder_close_chunk (ResinCacheImageBuilder * self,
                                     ResinCacheImageChunk * chunk)
{
  const ResinCodePart part_order[RESIN_N_CODE_PARTS] = {
    RESIN_CODE_PART_FAST,
    RESIN_CODE_PART_POOL,
    RESIN_CODE_PART_SLOW,
  };
  ResinCacheImageSpan * span;
  guint part;

  for (part = 0; part != RESIN_N_CODE_PARTS; part++)
  {
    ResinCodePart id = part_order[part];

    chunk->bases[id] = self->code_size;
    self->code_size +=
        RESIN_ALIGN_SIZE (chunk->sizes[id], RESIN_CACHE_IMAGE_PAGE_SIZE);
  }

  span = resin_metal_array_element_at (&self->spans, self->spans.length - 1);
  span->code_size = self->code_size - span->code_offset;
}

static ResinCacheImageChunk *
resin_cache_image_builder_open_chunk (ResinCacheImageBuilder * self,
                                    const ResinCacheImagePlan * plan,
                                    const guint32 * sizes)
{
  guint64 chunk_size, span_end, stubs_size;
  ResinCacheImageChunk * chunk;

  chunk_size = resin_cache_image_builder_measure_chunk (sizes);

  span_end = 0;
  stubs_size = 0;
  if (self->spans.length != 0)
  {
    const ResinCacheImageSpan * span = resin_metal_array_element_at (&self->spans,
        self->spans.length - 1);

    span_end = (guint64) span->code_offset + self->recipe->image_span_size;
    stubs_size = (guint64) self->span_stub_reserve +
        resin_cache_image_builder_measure_far_link_stubs (self, plan,
          self->spans.length - 1);
  }

  if (self->code_size + chunk_size +
      resin_cache_image_builder_measure_stub_area (self, stubs_size) > span_end)
  {
    stubs_size = resin_cache_image_builder_measure_far_link_stubs (self, plan,
        self->spans.length);

    if (resin_cache_image_builder_measure_helpers (self) + chunk_size +
        resin_cache_image_builder_measure_stub_area (self, stubs_size) >
        self->recipe->image_span_size)
    {
      return NULL;
    }

    resin_cache_image_builder_open_span (self);
  }

  chunk = resin_metal_array_append (&self->chunks);
  memset (chunk, 0, sizeof (ResinCacheImageChunk));

  return chunk;
}

static guint32
resin_cache_image_builder_measure_helpers (ResinCacheImageBuilder * self)
{
  return RESIN_ALIGN_SIZE (self->templates.helpers_code.length,
      RESIN_CACHE_IMAGE_PAGE_SIZE);
}

static void
resin_cache_image_builder_open_span (ResinCacheImageBuilder * self)
{
  ResinCacheImageSpan * span;

  span = resin_metal_array_append (&self->spans);
  span->code_offset = self->code_size;
  span->code_size = resin_cache_image_builder_measure_helpers (self);

  self->code_size += span->code_size;
  self->span_stub_reserve = 0;
}

static gboolean
resin_cache_image_builder_can_relocate (ResinCacheImageBuilder * self,
                                      const ResinCacheImagePlan * plan)
{
  const ResinCachedBlock * cached = &plan->cached;
  guint32 positions[RESIN_N_CODE_PARTS];
  guint8 trampoline[RESIN_STALKER_TRAMPOLINE_SIZE];
  guint32 field;
  guint i;

  resin_cache_image_builder_locate_parts (self, plan, positions);

  if (!_resin_cache_image_put_trampoline (&self->templates, trampoline,
      positions[RESIN_CODE_PART_FAST] - RESIN_STALKER_TRAMPOLINE_SIZE,
      positions[RESIN_CODE_PART_POOL] - RESIN_CACHE_SLOT_SIZE,
      resin_cache_image_builder_locate_helpers (self, plan->span),
      _resin_cached_block_flags_to_mode (cached->header->flags)))
  {
    return FALSE;
  }

  for (i = 0; i != cached->header->n_fixups; i++)
  {
    const ResinCachedFixup * fixup = &cached->fixups[i];

    if (_resin_cached_fixup_is_slot (fixup))
      continue;

    memcpy (&field, resin_cache_image_plan_get_source (plan, fixup->part) +
        fixup->offset, sizeof (field));
    if (!resin_cache_image_builder_relocate (self, plan, positions, fixup,
        (guint8 *) &field))
    {
      return FALSE;
    }
  }

  return TRUE;
}

static void
resin_cache_image_builder_locate_parts (ResinCacheImageBuilder * self,
                                      const ResinCacheImagePlan * plan,
                                      guint32 * positions)
{
  const ResinCacheImageChunk * chunk =
      resin_metal_array_element_at (&self->chunks, plan->chunk);

  positions[RESIN_CODE_PART_FAST] = chunk->bases[RESIN_CODE_PART_FAST] +
      plan->offsets[RESIN_CODE_PART_FAST] + RESIN_STALKER_TRAMPOLINE_SIZE;
  positions[RESIN_CODE_PART_SLOW] = chunk->bases[RESIN_CODE_PART_SLOW] +
      plan->offsets[RESIN_CODE_PART_SLOW];
  positions[RESIN_CODE_PART_POOL] = chunk->bases[RESIN_CODE_PART_POOL] +
      plan->offsets[RESIN_CODE_PART_POOL] + RESIN_CACHE_SLOT_SIZE;
}

static guint32
resin_cache_image_builder_locate_helpers (ResinCacheImageBuilder * self,
                                        guint span)
{
  const ResinCacheImageSpan * entry =
      resin_metal_array_element_at (&self->spans, span);

  return entry->code_offset;
}

static gboolean
resin_cache_image_builder_relocate (ResinCacheImageBuilder * self,
                                  const ResinCacheImagePlan * plan,
                                  const guint32 * positions,
                                  const ResinCachedFixup * fixup,
                                  guint8 * field)
{
  ResinAddress target = (fixup->target == RESIN_CACHED_FIXUP_TARGET_CODE)
      ? positions[fixup->arg] + fixup->value
      : resin_cache_image_builder_locate_helper (self, plan->span, fixup->arg);

  return _resin_stalker_apply_fixup_form (fixup->form, field,
      positions[fixup->part] + fixup->offset, target);
}

static guint32
resin_cache_image_builder_locate_helper (ResinCacheImageBuilder * self,
                                       guint span,
                                       guint helper)
{
  return resin_cache_image_builder_locate_helpers (self, span) +
      self->templates.helpers[helper];
}

static void
resin_cache_image_builder_index_blocks (ResinCacheImageBuilder * self)
{
  ResinCacheImagePlan * plans = self->plans.data;
  ResinCacheImageLookupEntry * lookup = self->lookup.data;
  guint i, n;

  for (i = 0; i != self->plans.length; i++)
  {
    if (plans[i].included)
      plans[i].index = self->n_blocks++;
  }

  n = 0;
  for (i = 0; i != self->lookup.length; i++)
  {
    if (plans[lookup[i].block].included)
      lookup[n++] = lookup[i];
  }
  self->lookup.length = n;
}

static void
resin_cache_image_builder_group_data (ResinCacheImageBuilder * self)
{
  ResinCacheImageDataGroup * group;
  guint64 group_size;
  guint32 n_ic_tables;
  guint i;

  group = NULL;
  group_size = 0;
  if (self->data_groups.length != 0)
  {
    group = resin_metal_array_element_at (&self->data_groups,
        self->data_groups.length - 1);
    group_size = ((guint64) group->n_blocks * sizeof (ResinExecBlock)) +
        ((guint64) group->n_ic_tables * self->ic_size);
  }
  n_ic_tables = self->n_ic_tables;

  for (i = 0; i != self->plans.length; i++)
  {
    ResinCacheImagePlan * plan = resin_metal_array_element_at (&self->plans, i);
    const ResinCachedBlockHeader * header = plan->cached.header;
    guint64 size;

    if (!plan->included)
      continue;

    size = sizeof (ResinExecBlock) +
        ((guint64) header->n_ic_tables * self->ic_size);

    if (group == NULL ||
        group_size + size > self->recipe->image_data_group_size)
    {
      group = resin_metal_array_append (&self->data_groups);
      group->first_block = plan->index;
      group->n_blocks = 0;
      group->first_ic_table = n_ic_tables;
      group->n_ic_tables = 0;
      group_size = 0;
    }

    plan->data_group = self->data_groups.length - 1;
    group->n_blocks++;
    group->n_ic_tables += header->n_ic_tables;
    group_size += size;
    n_ic_tables += header->n_ic_tables;
  }
}

static void
resin_cache_image_builder_request_links (ResinCacheImageBuilder * self)
{
  const guint8 * late_flags = self->late_flags.data;
  guint i, j;

  if (!self->links_enabled)
    return;

  for (i = 0; i != self->plans.length; i++)
  {
    const ResinCacheImagePlan * plan =
        resin_metal_array_element_at (&self->plans, i);
    const ResinCachedBlock * cached = &plan->cached;
    const ResinCachedBlockHeader * header = cached->header;
    guint32 n_late;

    if (!plan->included)
      continue;

    n_late = 0;
    for (j = 0; j != header->n_links; j++)
    {
      const ResinCachedLink * link = &cached->links[j];
      ResinCacheImageLinkRequest * request;

      request = resin_cache_image_builder_request_link (self, plan->index,
          link->code_offset,
          (plan->units[link->target_unit] == self->own_unit)
            ? link->target_offset
            : G_MAXUINT32,
          i, plan->span);

      if (late_flags[plan->first_late_flag + j])
        request->late_index = n_late++;
    }
  }
}

static ResinCacheImageLinkRequest *
resin_cache_image_builder_request_link (ResinCacheImageBuilder * self,
                                      guint32 source,
                                      guint32 field,
                                      guint64 target_offset,
                                      guint plan,
                                      guint span)
{
  ResinCacheImageLinkRequest * request;

  request = resin_metal_array_append (&self->link_requests);
  request->source = source;
  request->field = field;
  request->target_offset = target_offset;
  request->plan = plan;
  request->span = span;
  request->late_index = G_MAXUINT32;

  return request;
}

static void
resin_cache_image_builder_plan_far_links (ResinCacheImageBuilder * self)
{
  const ResinCacheImageLinkRequest * requests = self->link_requests.data;
  ResinCacheImageFarTarget * targets;
  guint n, i;

  for (i = 0; i != self->link_requests.length; i++)
  {
    const ResinCacheImageLinkRequest * request = &requests[i];
    ResinCacheImageTarget target;
    ResinCacheImageFarTarget * far_target;

    if (request->late_index != G_MAXUINT32 ||
        !resin_cache_image_builder_find_target (self, request->target_offset,
          &target) ||
        target.span == request->span)
    {
      continue;
    }

    far_target = resin_metal_array_append (&self->far_targets);
    far_target->key =
        resin_cache_image_far_target_make (request->span, target.index);
    far_target->offset = G_MAXUINT32;
    far_target->literal = G_MAXUINT32;
    far_target->flags = (request->plan != G_MAXUINT)
        ? RESIN_FAR_TARGET_REQUIRED
        : 0;
    far_target->mode = target.mode;
  }

  targets = self->far_targets.data;
  qsort (targets, self->far_targets.length, sizeof (ResinCacheImageFarTarget),
      resin_compare_far_targets);

  n = 0;
  for (i = 0; i != self->far_targets.length; i++)
  {
    ResinCacheImageFarTarget * target = &targets[i];

    if (n != 0 && target->key == targets[n - 1].key)
    {
      targets[n - 1].flags |= target->flags;
      continue;
    }

    targets[n++] = *target;
  }
  self->far_targets.length = n;
}

static gboolean
resin_cache_image_builder_find_target (ResinCacheImageBuilder * self,
                                     guint64 real_offset,
                                     ResinCacheImageTarget * target)
{
  ResinExecBlockFlags mode;
  guint64 real_start;
  const ResinCacheImagePlan * plan;
  guint32 positions[RESIN_N_CODE_PARTS];

  real_start = _resin_stalker_decode_code_address (real_offset, &mode);
  target->mode = mode;

  plan = resin_cache_image_builder_find_plan (self, real_start);
  if (plan != NULL)
  {
    if (_resin_cached_block_flags_to_mode (plan->cached.header->flags) != mode)
      return FALSE;

    resin_cache_image_builder_locate_parts (self, plan, positions);

    target->index = plan->index;
    target->span = plan->span;
    target->position = positions[RESIN_CODE_PART_FAST];

    return TRUE;
  }

  if (!resin_cache_image_builder_find_base_block (self, real_start,
      &target->index) ||
      _resin_cached_block_flags_to_mode (
        self->base_blocks[target->index].flags) != mode)
  {
    return FALSE;
  }

  target->position = self->base_blocks[target->index].code_offset;
  target->span = resin_cache_image_builder_find_span (self, target->position);

  return TRUE;
}

static gint
resin_compare_far_targets (gconstpointer a,
                         gconstpointer b)
{
  const ResinCacheImageFarTarget * target_a = a;
  const ResinCacheImageFarTarget * target_b = b;

  if (target_a->key < target_b->key)
    return -1;
  if (target_a->key > target_b->key)
    return 1;
  return target_b->flags - target_a->flags;
}

static void
resin_cache_image_builder_place_far_link_stubs (ResinCacheImageBuilder * self)
{
  ResinCacheImageSpan * spans = self->spans.data;
  ResinCacheImageChunk * chunks = self->chunks.data;
  ResinCacheImageFarTarget * targets = self->far_targets.data;
  guint32 delta;
  guint chunk_index, target_index, i, part;

  delta = 0;
  chunk_index = self->n_base_chunks;
  target_index = 0;

  for (i = 0; i != self->spans.length; i++)
  {
    ResinCacheImageSpan * span = &spans[i];
    const guint32 span_end = span->code_offset + span->code_size;
    guint first_target, n_stubs;
    guint32 stubs_offset, stubs_size, literals_offset, literals_size;

    first_target = target_index;
    while (target_index != self->far_targets.length &&
        resin_cache_image_far_target_get_span (targets[target_index].key) == i)
    {
      target_index++;
    }

    if (i < self->first_open_span)
      continue;

    for (; chunk_index != self->chunks.length &&
        chunks[chunk_index].bases[RESIN_CODE_PART_FAST] < span_end;
        chunk_index++)
    {
      for (part = 0; part != RESIN_N_CODE_PARTS; part++)
        chunks[chunk_index].bases[part] += delta;
    }

    span->code_offset += delta;

    n_stubs = resin_cache_image_builder_append_stubs (self, span,
        targets + first_target, target_index - first_target,
        RESIN_FAR_TARGET_REQUIRED, 0);
    n_stubs = resin_cache_image_builder_append_stubs (self, span,
        targets + first_target, target_index - first_target, 0, n_stubs);
    if (n_stubs == 0)
      continue;

    stubs_offset = span->code_offset + span->code_size;
    stubs_size = RESIN_ALIGN_SIZE (
        n_stubs * self->templates.far_link_stub_size,
        RESIN_CACHE_IMAGE_PAGE_SIZE);
    literals_offset = stubs_offset + stubs_size;
    literals_size = RESIN_ALIGN_SIZE (n_stubs * RESIN_CACHE_SLOT_SIZE,
        RESIN_CACHE_IMAGE_PAGE_SIZE);

    resin_cache_image_builder_assign_stub_literals (self,
        targets + first_target, target_index - first_target, stubs_offset,
        literals_offset);
    resin_cache_image_builder_add_data_run (self, literals_offset,
        literals_size);

    span->code_size += stubs_size + literals_size;
    delta += stubs_size + literals_size;
  }

  self->code_size += delta;
}

static guint
resin_cache_image_builder_append_stubs (ResinCacheImageBuilder * self,
                                      const ResinCacheImageSpan * span,
                                      ResinCacheImageFarTarget * targets,
                                      guint n_targets,
                                      ResinCacheImageFarTargetFlags flags,
                                      guint n_stubs)
{
  const guint32 stubs_offset = span->code_offset + span->code_size;
  guint i;

  for (i = 0; i != n_targets; i++)
  {
    ResinCacheImageFarTarget * target = &targets[i];

    if (target->offset != G_MAXUINT32 ||
        (target->flags & RESIN_FAR_TARGET_REQUIRED) != flags)
    {
      continue;
    }

    if (flags == 0 &&
        (guint64) span->code_size + resin_cache_image_builder_measure_stub_area (
          self,
          (guint64) (n_stubs + 1) * self->templates.far_link_stub_size) >
        self->recipe->image_span_size)
    {
      continue;
    }

    target->offset = stubs_offset +
        (n_stubs * self->templates.far_link_stub_size);
    n_stubs++;
  }

  return n_stubs;
}

static void
resin_cache_image_builder_assign_stub_literals (ResinCacheImageBuilder * self,
                                              ResinCacheImageFarTarget * targets,
                                              guint n_targets,
                                              guint32 stubs_offset,
                                              guint32 literals_offset)
{
  guint i;

  for (i = 0; i != n_targets; i++)
  {
    ResinCacheImageFarTarget * target = &targets[i];

    if (!resin_cache_image_far_target_is_new (target))
      continue;

    target->literal = literals_offset + ((target->offset - stubs_offset) /
        self->templates.far_link_stub_size * RESIN_CACHE_SLOT_SIZE);
  }
}

static void
resin_cache_image_builder_add_data_run (ResinCacheImageBuilder * self,
                                      guint32 offset,
                                      guint32 size)
{
  ResinCacheImageDataRun * run;

  if (size == 0)
    return;

  run = resin_metal_array_append (&self->data_runs);
  run->offset = offset;
  run->size = size;
}

static void
resin_cache_image_builder_resolve_links (ResinCacheImageBuilder * self)
{
  const ResinCacheImageLinkRequest * requests = self->link_requests.data;
  ResinCacheImageLateLink * late_links;
  guint i;

  resin_metal_array_ensure_capacity (&self->links,
      self->links.length + self->link_requests.length);

  late_links = self->late_links.data;
  for (i = 0; i != self->late_links.length; i++)
  {
    ResinCacheImageLateLink * late = &late_links[i];
    ResinCacheImageTarget target;

    late->target = resin_cache_image_builder_find_target (self,
          late->target_offset, &target)
        ? target.index
        : G_MAXUINT32;
  }

  for (i = 0; i != self->link_requests.length; i++)
  {
    const ResinCacheImageLinkRequest * request = &requests[i];
    guint32 field, destination;
    ResinCacheImageTarget target;
    ResinCacheImageLink * resolved;

    field = request->field;
    if (request->plan != G_MAXUINT)
    {
      const ResinCacheImagePlan * plan =
          resin_metal_array_element_at (&self->plans, request->plan);
      guint32 positions[RESIN_N_CODE_PARTS];

      resin_cache_image_builder_locate_parts (self, plan, positions);
      field += positions[RESIN_CODE_PART_FAST];

      if (request->late_index != G_MAXUINT32)
      {
        resin_cache_image_builder_add_late_link (self, request, plan,
            positions, field);
        continue;
      }
    }

    if (!resin_cache_image_builder_find_target (self, request->target_offset,
        &target))
    {
      continue;
    }

    if (target.span == request->span)
    {
      destination = _resin_stalker_encode_code_address (
          target.position + RESIN_STALKER_BODY_OFFSET, target.mode);
    }
    else
    {
      const ResinCacheImageFarTarget * stub =
          resin_cache_image_builder_find_far_target (self,
            resin_cache_image_far_target_make (request->span, target.index));

      if (stub->offset == G_MAXUINT32)
        continue;

      destination = stub->offset;
    }

    if (!_resin_stalker_can_jump (field, destination))
      continue;

    resolved = resin_metal_array_append (&self->links);
    resolved->field = field;
    resolved->original = _resin_stalker_encode_jump (field, destination);
    resolved->source = request->source;
    resolved->target = target.index;
  }

  qsort (self->links.data, self->links.length, sizeof (ResinCacheImageLink),
      resin_compare_links);
  qsort (self->late_links.data, self->late_links.length,
      sizeof (ResinCacheImageLateLink), _resin_cache_image_compare_late_links);
}

static void
resin_cache_image_builder_add_late_link (ResinCacheImageBuilder * self,
                                       const ResinCacheImageLinkRequest * request,
                                       const ResinCacheImagePlan * plan,
                                       const guint32 * positions,
                                       guint32 field)
{
  const ResinCachedBlockHeader * header = plan->cached.header;
  ResinCacheImageLateLink * late;
  ResinCacheImageLateLinkStub * stub;

  late = resin_metal_array_append (&self->late_links);
  late->source = request->source;
  late->field = field;
  late->cell = positions[RESIN_CODE_PART_POOL] +
      RESIN_ALIGN_SIZE (header->pool_size, RESIN_STALKER_SLOT_ALIGNMENT) +
      (request->late_index * RESIN_CACHE_SLOT_SIZE);
  late->target_offset = request->target_offset;
  late->target = G_MAXUINT32;

  stub = resin_metal_array_append (&self->late_link_stubs);
  stub->field = field;
  stub->stub = positions[RESIN_CODE_PART_FAST] +
      resin_cache_image_measure_block_body (header) +
      (request->late_index * self->templates.late_link_stub_size);
  stub->cell = late->cell;
}

static const ResinCacheImageFarTarget *
resin_cache_image_builder_find_far_target (ResinCacheImageBuilder * self,
                                         guint64 key)
{
  const ResinCacheImageFarTarget * targets = self->far_targets.data;
  guint low, high;

  low = 0;
  high = self->far_targets.length;

  while (low != high)
  {
    guint mid = low + ((high - low) / 2);

    if (targets[mid].key < key)
      low = mid + 1;
    else
      high = mid;
  }

  return &targets[low];
}

static gint
resin_compare_links (gconstpointer a,
                   gconstpointer b)
{
  const ResinCacheImageLink * link_a = a;
  const ResinCacheImageLink * link_b = b;

  if (link_a->source != link_b->source)
    return (link_a->source < link_b->source) ? -1 : 1;
  if (link_a->field != link_b->field)
    return (link_a->field < link_b->field) ? -1 : 1;
  return 0;
}

static void
resin_cache_image_builder_count (ResinCacheImageBuilder * self)
{
  const ResinCacheImageFarTarget * targets = self->far_targets.data;
  guint n_groups, i, j;

  self->n_slot_args =
      MAX (RESIN_CACHE_IMAGE_MAX_UNITS, self->data_groups.length);
  n_groups = self->spans.length * RESIN_CACHE_N_SLOT_KINDS * self->n_slot_args;
  self->slot_counts = resin_internal_calloc (n_groups, sizeof (guint32));
  self->slot_cursors = resin_internal_calloc (n_groups, sizeof (guint32));

  if (self->base != NULL)
  {
    const ResinCacheImageSlotGroup * groups;
    guint n_base_groups;

    groups = _resin_cache_image_section_data (self->base,
        RESIN_CACHE_IMAGE_SECTION_SLOT_GROUPS);
    n_base_groups = _resin_cache_image_section_length (self->base,
        RESIN_CACHE_IMAGE_SECTION_SLOT_GROUPS, sizeof (ResinCacheImageSlotGroup));
    for (i = 0; i != n_base_groups; i++)
    {
      self->slot_counts[resin_cache_image_builder_index_slot_group (self,
          groups[i].span, groups[i].kind, groups[i].arg)] +=
          groups[i].n_slots;
    }
  }

  for (i = 0; i != self->plans.length; i++)
  {
    const ResinCacheImagePlan * plan =
        resin_metal_array_element_at (&self->plans, i);
    const ResinCachedBlock * cached = &plan->cached;
    const ResinCachedBlockHeader * header = cached->header;

    if (!plan->included)
      continue;

    self->n_ic_tables += header->n_ic_tables;
    self->n_excluded_calls += header->n_excluded_calls;
    self->cache_data_size += RESIN_ALIGN_SIZE (header->cache_data_size, 8);

    self->slot_counts[resin_cache_image_builder_index_slot_group (self,
        plan->span, RESIN_CACHE_SLOT_KIND (RESIN_CACHED_FIXUP_TARGET_BLOCK,
          RESIN_CACHED_FIXUP_FORM_SLOT), plan->data_group)]++;

    for (j = 0; j != header->n_fixups; j++)
    {
      const ResinCachedFixup * fixup = &cached->fixups[j];

      if (_resin_cached_block_owns_slot (cached, j))
      {
        self->slot_counts[resin_cache_image_builder_index_slot_group (self,
            plan->span, _resin_cached_fixup_get_slot_kind (fixup),
            resin_cache_image_plan_map_arg (plan, fixup))]++;
      }
    }
  }

  for (i = self->n_base_spans; i != self->spans.length; i++)
  {
    self->slot_counts[resin_cache_image_builder_index_slot_group (self, i,
        self->invalidator_literal_kind, self->libresin_unit)]++;
  }

  for (i = 0; i != self->far_targets.length; i++)
  {
    const ResinCacheImageFarTarget * target = &targets[i];

    if (!resin_cache_image_far_target_is_new (target))
      continue;

    self->slot_counts[resin_cache_image_builder_index_slot_group (self,
        resin_cache_image_far_target_get_span (target->key),
        RESIN_CACHE_SLOT_KIND (RESIN_CACHED_FIXUP_TARGET_BLOCK,
          RESIN_CACHED_FIXUP_FORM_SLOT),
        resin_cache_image_builder_find_data_group (self,
          resin_cache_image_far_target_get_block (target->key)))]++;
    self->n_link_stubs++;
  }

  self->n_link_stubs += self->n_base_link_stubs;

  for (i = 0; i != n_groups; i++)
  {
    guint32 count = self->slot_counts[i];

    if (count == 0)
      continue;

    self->slot_cursors[i] = self->n_slots;
    self->n_slot_groups++;
    self->n_slots += count;
  }
}

static guint
resin_cache_image_builder_index_slot_group (ResinCacheImageBuilder * self,
                                          guint span,
                                          guint kind,
                                          guint arg)
{
  return (((span * RESIN_CACHE_N_SLOT_KINDS) + kind) * self->n_slot_args) + arg;
}

static guint
resin_cache_image_builder_find_data_group (ResinCacheImageBuilder * self,
                                         guint32 block)
{
  const ResinCacheImageDataGroup * groups = self->data_groups.data;
  guint i = self->data_groups.length - 1;

  while (block < groups[i].first_block)
    i--;

  return i;
}

static void
resin_cache_image_builder_emit (ResinCacheImageBuilder * self)
{
  ResinStalkerCacheImage * image = self->image;
  guint32 region_names_size;
  guint i;
  ResinCacheImageSection sections[RESIN_CACHE_IMAGE_N_SECTIONS];
  guint32 offset;
  ResinCacheImageHeader * header;
  const ResinCacheImageTemplates * templates = &self->templates;
  guint8 * cursor;
  ResinCacheImageSlotGroup * group;
  guint n_groups;
  const ResinCacheImagePlan * plans;

  resin_cache_image_builder_collect_data_runs (self);

  region_names_size = 0;
  for (i = 0; i != self->region_names.length; i++)
  {
    region_names_size += strlen (*((const gchar **)
        resin_metal_array_element_at (&self->region_names, i))) + 1;
  }

  memset (sections, 0, sizeof (sections));

  sections[RESIN_CACHE_IMAGE_SECTION_BLOCKS].size =
      self->n_blocks * sizeof (ResinCacheImageBlock);
  sections[RESIN_CACHE_IMAGE_SECTION_LOOKUP].size =
      (self->lookup.length + resin_cache_image_builder_count_base_lookup (self)) *
      sizeof (ResinCacheImageLookupEntry);
  sections[RESIN_CACHE_IMAGE_SECTION_SPANS].size =
      self->spans.length * sizeof (ResinCacheImageSpan);
  sections[RESIN_CACHE_IMAGE_SECTION_DATA_GROUPS].size =
      self->data_groups.length * sizeof (ResinCacheImageDataGroup);
  sections[RESIN_CACHE_IMAGE_SECTION_CHUNKS].size =
      self->chunks.length * sizeof (ResinCacheImageChunk);
  sections[RESIN_CACHE_IMAGE_SECTION_UNITS].size =
      self->unit_ids.length * RESIN_STALKER_CACHE_UNIT_ID_SIZE;
  sections[RESIN_CACHE_IMAGE_SECTION_REGION_NAMES].size = region_names_size;
  sections[RESIN_CACHE_IMAGE_SECTION_REGION_EXTENTS].size =
      self->region_names.length * sizeof (guint64);
  sections[RESIN_CACHE_IMAGE_SECTION_EXCLUDED_CALLS].size =
      self->n_excluded_calls * sizeof (ResinCachedExcludedCall);
  sections[RESIN_CACHE_IMAGE_SECTION_LINKS].size =
      self->links.length * sizeof (ResinCacheImageLink);
  sections[RESIN_CACHE_IMAGE_SECTION_LATE_LINKS].size =
      self->late_links.length * sizeof (ResinCacheImageLateLink);
  sections[RESIN_CACHE_IMAGE_SECTION_LINK_STUBS].size =
      self->n_link_stubs * sizeof (ResinCacheImageLinkStub);
  sections[RESIN_CACHE_IMAGE_SECTION_DATA_RUNS].size =
      self->data_runs.length * sizeof (ResinCacheImageDataRun);
  sections[RESIN_CACHE_IMAGE_SECTION_CACHE_DATA].size = self->cache_data_size;
  sections[RESIN_CACHE_IMAGE_SECTION_SLOT_GROUPS].size =
      self->n_slot_groups * sizeof (ResinCacheImageSlotGroup);
  sections[RESIN_CACHE_IMAGE_SECTION_SLOTS].size =
      self->n_slots * sizeof (guint32);
  sections[RESIN_CACHE_IMAGE_SECTION_CODE].size = self->code_size;

  offset = RESIN_ALIGN_SIZE (sizeof (ResinCacheImageHeader),
      RESIN_CACHE_IMAGE_PAGE_SIZE);
  sections[RESIN_CACHE_IMAGE_SECTION_CODE].offset = offset;
  offset += self->code_size;
  for (i = 0; i != RESIN_CACHE_IMAGE_SECTION_CODE; i++)
  {
    sections[i].offset = offset;
    offset += RESIN_ALIGN_SIZE (sections[i].size, 8);
  }

  resin_metal_array_ensure_capacity (&image->payload, offset);
  image->payload.length = offset;
  memset (image->payload.data, 0, offset);

  header = image->payload.data;
  header->magic = RESIN_CACHE_IMAGE_MAGIC;
  header->format_version = RESIN_CACHE_IMAGE_FORMAT_VERSION;
  header->code_version = RESIN_STALKER_CODE_VERSION;
  header->page_size = RESIN_CACHE_IMAGE_PAGE_SIZE;
  memcpy (header->helpers, templates->helpers, sizeof (header->helpers));
  header->helpers_size = templates->helpers_code.length;
  header->helpers_literals = templates->helpers_literals;
  header->invalidator_literal = self->invalidator_literal;
  header->far_link_stub_size = templates->far_link_stub_size;
  header->n_ic_tables = self->n_ic_tables;
  memcpy (header->sections, sections, sizeof (header->sections));

  self->payload = image->payload.data;
  self->header = header;

  if (self->base != NULL)
    resin_cache_image_builder_emit_base (self);

  memcpy (self->payload + sections[RESIN_CACHE_IMAGE_SECTION_SPANS].offset,
      self->spans.data, sections[RESIN_CACHE_IMAGE_SECTION_SPANS].size);

  memcpy (self->payload + sections[RESIN_CACHE_IMAGE_SECTION_DATA_GROUPS].offset,
      self->data_groups.data,
      sections[RESIN_CACHE_IMAGE_SECTION_DATA_GROUPS].size);

  memcpy (self->payload + sections[RESIN_CACHE_IMAGE_SECTION_CHUNKS].offset,
      self->chunks.data, sections[RESIN_CACHE_IMAGE_SECTION_CHUNKS].size);

  resin_cache_image_builder_emit_lookup (self);

  memcpy (self->payload + sections[RESIN_CACHE_IMAGE_SECTION_UNITS].offset,
      self->unit_ids.data, sections[RESIN_CACHE_IMAGE_SECTION_UNITS].size);

  cursor = self->payload +
      sections[RESIN_CACHE_IMAGE_SECTION_REGION_NAMES].offset;
  for (i = 0; i != self->region_names.length; i++)
  {
    const gchar * name = *((const gchar **)
        resin_metal_array_element_at (&self->region_names, i));
    gsize size = strlen (name) + 1;

    memcpy (cursor, name, size);
    cursor += size;
  }

  memcpy (self->payload +
      sections[RESIN_CACHE_IMAGE_SECTION_REGION_EXTENTS].offset,
      self->region_extents, self->region_names.length * sizeof (guint64));

  memcpy (self->payload + sections[RESIN_CACHE_IMAGE_SECTION_LINKS].offset,
      self->links.data, sections[RESIN_CACHE_IMAGE_SECTION_LINKS].size);

  memcpy (self->payload + sections[RESIN_CACHE_IMAGE_SECTION_LATE_LINKS].offset,
      self->late_links.data, sections[RESIN_CACHE_IMAGE_SECTION_LATE_LINKS].size);

  memcpy (self->payload + sections[RESIN_CACHE_IMAGE_SECTION_DATA_RUNS].offset,
      self->data_runs.data, sections[RESIN_CACHE_IMAGE_SECTION_DATA_RUNS].size);

  resin_cache_image_builder_emit_link_stub_table (self);

  group = (ResinCacheImageSlotGroup *)
      (self->payload + sections[RESIN_CACHE_IMAGE_SECTION_SLOT_GROUPS].offset);
  n_groups = self->spans.length * RESIN_CACHE_N_SLOT_KINDS * self->n_slot_args;
  for (i = 0; i != n_groups; i++)
  {
    if (self->slot_counts[i] == 0)
      continue;

    group->kind = (i / self->n_slot_args) % RESIN_CACHE_N_SLOT_KINDS;
    group->span = i / (RESIN_CACHE_N_SLOT_KINDS * self->n_slot_args);
    group->arg = i % self->n_slot_args;
    group->n_slots = self->slot_counts[i];
    group++;
  }

  if (self->base != NULL)
    resin_cache_image_builder_emit_base_slots (self);

  for (i = self->n_base_spans; i != self->spans.length; i++)
    resin_cache_image_builder_emit_span (self, i);

  resin_cache_image_builder_emit_far_link_stubs (self);

  plans = self->plans.data;
  for (i = 0; i != self->plans.length; i++)
  {
    const ResinCacheImagePlan * plan = &plans[i];

    if (plan->included)
    {
      resin_cache_image_builder_emit_block (self, plan);
    }
    else
    {
      _resin_stalker_cache_image_add_manifest_entry (image, plan->real_offset,
          plan->checksum, TRUE);
    }
  }

  resin_cache_image_builder_bake_links (self);
  resin_cache_image_builder_emit_late_link_stubs (self);
}

static void
resin_cache_image_builder_collect_data_runs (ResinCacheImageBuilder * self)
{
  const ResinCacheImageChunk * chunks = self->chunks.data;
  ResinCacheImageSpan * spans = self->spans.data;
  const ResinCacheImageDataRun * runs;
  guint i, run;

  for (i = self->n_base_spans; i != self->spans.length; i++)
  {
    resin_cache_image_builder_add_data_run (self,
        spans[i].code_offset + self->templates.helpers_literals,
        resin_cache_image_builder_measure_helpers (self) -
          self->templates.helpers_literals);
  }

  for (i = self->n_base_chunks; i != self->chunks.length; i++)
  {
    resin_cache_image_builder_add_data_run (self,
        chunks[i].bases[RESIN_CODE_PART_POOL],
        RESIN_ALIGN_SIZE (chunks[i].sizes[RESIN_CODE_PART_POOL],
          RESIN_CACHE_IMAGE_PAGE_SIZE));
  }

#ifdef RESIN_HAVE_SLOTS_IN_CODE
  resin_cache_image_builder_collect_inline_data (self);
#endif

  qsort (self->data_runs.data, self->data_runs.length,
      sizeof (ResinCacheImageDataRun), resin_compare_data_runs);
#ifdef RESIN_HAVE_SLOTS_IN_CODE
  resin_cache_image_builder_merge_data_runs (self);
#endif

  runs = self->data_runs.data;
  run = 0;
  for (i = 0; i != self->spans.length; i++)
  {
    ResinCacheImageSpan * span = &spans[i];
    const guint32 span_end = span->code_offset + span->code_size;

    span->first_data_run = run;
    while (run != self->data_runs.length && runs[run].offset < span_end)
      run++;
    span->n_data_runs = run - span->first_data_run;
  }
}

#ifdef RESIN_HAVE_SLOTS_IN_CODE

static void
resin_cache_image_builder_collect_inline_data (ResinCacheImageBuilder * self)
{
  static const guint32 trampoline_words[] = RESIN_STALKER_TRAMPOLINE_DATA_WORDS;
  static const guint32 far_link_stub_words[] =
      RESIN_STALKER_FAR_LINK_STUB_DATA_WORDS;
  static const guint32 late_link_stub_words[] =
      RESIN_STALKER_LATE_LINK_STUB_DATA_WORDS;
  const ResinCacheImagePlan * plans = self->plans.data;
  const ResinCacheImageFarTarget * targets = self->far_targets.data;
  const ResinCacheImageLateLinkStub * stubs = self->late_link_stubs.data;
  guint i;

  for (i = 0; i != self->plans.length; i++)
  {
    const ResinCacheImagePlan * plan = &plans[i];
    const ResinCachedBlock * cached = &plan->cached;
    guint32 positions[RESIN_N_CODE_PARTS];
    guint j;

    if (!plan->included)
      continue;

    resin_cache_image_builder_locate_parts (self, plan, positions);

    resin_cache_image_builder_add_data_words (self,
        positions[RESIN_CODE_PART_FAST] - RESIN_STALKER_TRAMPOLINE_SIZE,
        trampoline_words, G_N_ELEMENTS (trampoline_words));

    for (j = 0; j != cached->header->n_data_ranges; j++)
    {
      const ResinCachedDataRange * range = &cached->data_ranges[j];

      resin_cache_image_builder_add_data_run (self,
          positions[range->part] + range->offset, range->size);
    }

    for (j = 0; j != cached->header->n_links; j++)
    {
      resin_cache_image_builder_add_data_run (self,
          positions[RESIN_CODE_PART_FAST] + cached->links[j].code_offset,
          sizeof (guint32));
    }
  }

  for (i = 0; i != self->far_targets.length; i++)
  {
    if (!resin_cache_image_far_target_is_new (&targets[i]))
      continue;

    resin_cache_image_builder_add_data_words (self, targets[i].offset,
        far_link_stub_words, G_N_ELEMENTS (far_link_stub_words));
  }

  for (i = 0; i != self->late_link_stubs.length; i++)
  {
    resin_cache_image_builder_add_data_words (self, stubs[i].stub,
        late_link_stub_words, G_N_ELEMENTS (late_link_stub_words));
  }
}

static void
resin_cache_image_builder_add_data_words (ResinCacheImageBuilder * self,
                                        guint32 base,
                                        const guint32 * offsets,
                                        guint n)
{
  guint i;

  for (i = 0; i != n; i++)
  {
    resin_cache_image_builder_add_data_run (self, base + offsets[i],
        sizeof (guint32));
  }
}

#endif

static gint
resin_compare_data_runs (gconstpointer a,
                       gconstpointer b)
{
  const ResinCacheImageDataRun * run_a = a;
  const ResinCacheImageDataRun * run_b = b;

  if (run_a->offset < run_b->offset)
    return -1;
  if (run_a->offset > run_b->offset)
    return 1;
  return 0;
}

#ifdef RESIN_HAVE_SLOTS_IN_CODE

static void
resin_cache_image_builder_merge_data_runs (ResinCacheImageBuilder * self)
{
  ResinCacheImageDataRun * runs = self->data_runs.data;
  guint n, i;

  n = 0;
  for (i = 0; i != self->data_runs.length; i++)
  {
    const ResinCacheImageDataRun * run = &runs[i];
    ResinCacheImageDataRun * last = (n != 0) ? &runs[n - 1] : NULL;

    if (last != NULL && run->offset <= last->offset + last->size)
    {
      last->size = MAX (last->size, run->offset + run->size - last->offset);
      continue;
    }

    runs[n++] = *run;
  }

  self->data_runs.length = n;
}

#endif

static guint
resin_cache_image_builder_count_base_lookup (ResinCacheImageBuilder * self)
{
  const ResinCacheImageLookupEntry * entries;
  guint n_entries, n, i;

  if (self->base == NULL)
    return 0;

  entries = _resin_cache_image_section_data (self->base,
      RESIN_CACHE_IMAGE_SECTION_LOOKUP);
  n_entries = _resin_cache_image_section_length (self->base,
      RESIN_CACHE_IMAGE_SECTION_LOOKUP, sizeof (ResinCacheImageLookupEntry));

  n = 0;
  for (i = 0; i != n_entries; i++)
  {
    if (!self->base_dead[entries[i].block])
      n++;
  }

  return n;
}

static void
resin_cache_image_builder_emit_base (ResinCacheImageBuilder * self)
{
  const ResinCacheImageHeader * base = self->base;
  guint8 * payload = self->payload;
  const ResinCacheImageSection * sections = self->header->sections;
  ResinCacheImageBlock * blocks;
  guint i;

  memcpy (payload + sections[RESIN_CACHE_IMAGE_SECTION_CODE].offset,
      _resin_cache_image_section_data (base, RESIN_CACHE_IMAGE_SECTION_CODE),
      base->sections[RESIN_CACHE_IMAGE_SECTION_CODE].size);

  blocks = (ResinCacheImageBlock *)
      (payload + sections[RESIN_CACHE_IMAGE_SECTION_BLOCKS].offset);
  memcpy (blocks, self->base_blocks,
      self->n_base_blocks * sizeof (ResinCacheImageBlock));
  for (i = 0; i != self->n_base_blocks; i++)
  {
    if (self->base_dead[i])
      blocks[i].flags |= RESIN_CACHED_BLOCK_DEAD;
  }

  memcpy (payload + sections[RESIN_CACHE_IMAGE_SECTION_EXCLUDED_CALLS].offset,
      _resin_cache_image_section_data (base,
        RESIN_CACHE_IMAGE_SECTION_EXCLUDED_CALLS),
      base->sections[RESIN_CACHE_IMAGE_SECTION_EXCLUDED_CALLS].size);
  memcpy (payload + sections[RESIN_CACHE_IMAGE_SECTION_CACHE_DATA].offset,
      _resin_cache_image_section_data (base, RESIN_CACHE_IMAGE_SECTION_CACHE_DATA),
      base->sections[RESIN_CACHE_IMAGE_SECTION_CACHE_DATA].size);
}

static void
resin_cache_image_builder_emit_lookup (ResinCacheImageBuilder * self)
{
  const ResinCacheImagePlan * plans = self->plans.data;
  const ResinCacheImageLookupEntry * fresh = self->lookup.data;
  const ResinCacheImageLookupEntry * base;
  guint n_base, i, j;
  ResinCacheImageLookupEntry * entry;

  base = NULL;
  n_base = 0;
  if (self->base != NULL)
  {
    base = _resin_cache_image_section_data (self->base,
        RESIN_CACHE_IMAGE_SECTION_LOOKUP);
    n_base = _resin_cache_image_section_length (self->base,
        RESIN_CACHE_IMAGE_SECTION_LOOKUP, sizeof (ResinCacheImageLookupEntry));
  }

  entry = (ResinCacheImageLookupEntry *) (self->payload +
      self->header->sections[RESIN_CACHE_IMAGE_SECTION_LOOKUP].offset);

  i = 0;
  j = 0;
  while (i != n_base || j != self->lookup.length)
  {
    if (i != n_base && self->base_dead[base[i].block])
    {
      i++;
      continue;
    }

    if (j == self->lookup.length ||
        (i != n_base && base[i].real_offset < fresh[j].real_offset))
    {
      *entry++ = base[i++];
    }
    else
    {
      entry->real_offset = fresh[j].real_offset;
      entry->block = plans[fresh[j].block].index;
      entry++;
      j++;
    }
  }
}

static void
resin_cache_image_builder_emit_link_stub_table (ResinCacheImageBuilder * self)
{
  const ResinCacheImageFarTarget * targets = self->far_targets.data;
  ResinCacheImageLinkStub * stubs, * stub;
  guint i;

  stubs = (ResinCacheImageLinkStub *) (self->payload +
      self->header->sections[RESIN_CACHE_IMAGE_SECTION_LINK_STUBS].offset);

  stub = stubs;
  for (i = 0; i != self->far_targets.length; i++)
  {
    if (targets[i].offset == G_MAXUINT32)
      continue;

    stub->offset = targets[i].offset;
    stub->target = resin_cache_image_far_target_get_block (targets[i].key);
    stub++;
  }

  qsort (stubs, self->n_link_stubs, sizeof (ResinCacheImageLinkStub),
      resin_compare_link_stubs);
}

static gint
resin_compare_link_stubs (gconstpointer a,
                        gconstpointer b)
{
  const ResinCacheImageLinkStub * stub_a = a;
  const ResinCacheImageLinkStub * stub_b = b;

  if (stub_a->offset < stub_b->offset)
    return -1;
  if (stub_a->offset > stub_b->offset)
    return 1;
  return 0;
}

static void
resin_cache_image_builder_emit_base_slots (ResinCacheImageBuilder * self)
{
  const ResinCacheImageSlotGroup * groups;
  const guint32 * slots;
  guint n_groups, i, j;

  groups = _resin_cache_image_section_data (self->base,
      RESIN_CACHE_IMAGE_SECTION_SLOT_GROUPS);
  n_groups = _resin_cache_image_section_length (self->base,
      RESIN_CACHE_IMAGE_SECTION_SLOT_GROUPS, sizeof (ResinCacheImageSlotGroup));
  slots = _resin_cache_image_section_data (self->base,
      RESIN_CACHE_IMAGE_SECTION_SLOTS);

  for (i = 0; i != n_groups; i++)
  {
    const ResinCacheImageSlotGroup * group = &groups[i];

    for (j = 0; j != group->n_slots; j++)
    {
      resin_cache_image_builder_add_slot (self, group->span, group->kind,
          group->arg, *slots++);
    }
  }
}

static void
resin_cache_image_builder_add_slot (ResinCacheImageBuilder * self,
                                  guint span,
                                  guint kind,
                                  guint arg,
                                  guint32 location)
{
  guint32 * slots = (guint32 *) (self->payload +
      self->header->sections[RESIN_CACHE_IMAGE_SECTION_SLOTS].offset);

  slots[self->slot_cursors[resin_cache_image_builder_index_slot_group (self,
      span, kind, arg)]++] = location;
}

static void
resin_cache_image_builder_emit_span (ResinCacheImageBuilder * self,
                                   guint index)
{
  const ResinCacheImageSpan * span =
      resin_metal_array_element_at (&self->spans, index);
  guint8 * code;

  code = self->payload +
      self->header->sections[RESIN_CACHE_IMAGE_SECTION_CODE].offset +
      span->code_offset;

  memcpy (code, self->templates.helpers_code.data,
      self->templates.helpers_code.length);
  memcpy (code + self->invalidator_literal, &self->invalidator_literal_value,
      sizeof (self->invalidator_literal_value));
  resin_cache_image_builder_add_slot (self, index,
      self->invalidator_literal_kind, self->libresin_unit,
      span->code_offset + self->invalidator_literal);
}

static void
resin_cache_image_builder_emit_far_link_stubs (ResinCacheImageBuilder * self)
{
  const ResinCacheImageFarTarget * targets = self->far_targets.data;
  guint8 * code;
  guint i;

  code = self->payload +
      self->header->sections[RESIN_CACHE_IMAGE_SECTION_CODE].offset;

  for (i = 0; i != self->far_targets.length; i++)
  {
    const ResinCacheImageFarTarget * target = &targets[i];
    const guint32 block = resin_cache_image_far_target_get_block (target->key);
    ResinCacheSlot value;

    if (!resin_cache_image_far_target_is_new (target))
      continue;

    _resin_cache_image_put_far_link_stub (&self->templates,
        code + target->offset, target->offset, target->literal,
        target->mode);

    value = ((ResinCacheSlot) block * sizeof (ResinExecBlock)) +
        G_STRUCT_OFFSET (ResinExecBlock, code_start);
    memcpy (code + target->literal, &value, sizeof (value));
    resin_cache_image_builder_add_slot (self,
        resin_cache_image_far_target_get_span (target->key),
        RESIN_CACHE_SLOT_KIND (RESIN_CACHED_FIXUP_TARGET_BLOCK,
          RESIN_CACHED_FIXUP_FORM_SLOT),
        resin_cache_image_builder_find_data_group (self, block),
        target->literal);
  }
}

static void
resin_cache_image_builder_emit_block (ResinCacheImageBuilder * self,
                                    const ResinCacheImagePlan * plan)
{
  const ResinCachedBlock * cached = &plan->cached;
  const ResinCachedBlockHeader * header = cached->header;
  const ResinCacheImageSection * sections = self->header->sections;
  guint8 * code;
  guint32 positions[RESIN_N_CODE_PARTS];
  ResinCacheImageBlock * entry;
  guint i;

  code = self->payload + sections[RESIN_CACHE_IMAGE_SECTION_CODE].offset;
  resin_cache_image_builder_locate_parts (self, plan, positions);

  memcpy (code + positions[RESIN_CODE_PART_FAST], cached->code,
      header->code_size);
  memcpy (code + positions[RESIN_CODE_PART_FAST] + header->code_size,
      cached->real_code, header->real_size);
  memcpy (code + positions[RESIN_CODE_PART_SLOW], cached->slow_code,
      header->slow_size);
  memcpy (code + positions[RESIN_CODE_PART_POOL], cached->pool,
      header->pool_size);

  resin_cache_image_builder_write_trampoline (self, plan, positions);

  for (i = 0; i != header->n_fixups; i++)
  {
    const ResinCachedFixup * fixup = &cached->fixups[i];

    if (!_resin_cached_fixup_is_slot (fixup))
    {
      resin_cache_image_builder_relocate (self, plan, positions, fixup,
          code + positions[fixup->part] + fixup->offset);
    }
    else if (_resin_cached_block_owns_slot (cached, i))
    {
      resin_cache_image_builder_fill_slot (self, plan, positions, fixup);
    }
  }

  entry = (ResinCacheImageBlock *)
      (self->payload + sections[RESIN_CACHE_IMAGE_SECTION_BLOCKS].offset) +
      plan->index;
  entry->real_offset = plan->real_offset;
  entry->call_target_offset = header->call_target_offset;
  entry->unit_mask = plan->unit_mask;
  entry->region_mask = plan->region_mask;
  entry->real_size = header->real_size;
  entry->code_offset = positions[RESIN_CODE_PART_FAST];
  entry->code_size = header->code_size;
  entry->slow_offset = positions[RESIN_CODE_PART_SLOW];
  entry->slow_size = header->slow_size;
  entry->last_callout_offset =
      (header->last_callout_offset != RESIN_CACHED_BLOCK_NO_CALLOUT)
      ? positions[RESIN_CODE_PART_POOL] + header->last_callout_offset
      : RESIN_CACHED_BLOCK_NO_CALLOUT;
  entry->first_ic_table = self->ic_table_cursor;
  entry->n_ic_tables = header->n_ic_tables;
  entry->flags = header->flags;
  entry->call_target_unit =
      ((header->flags & RESIN_CACHED_BLOCK_CALL_CHECKED) != 0)
      ? plan->units[header->call_target_unit]
      : 0;
  entry->first_excluded_call = self->excluded_call_cursor;
  entry->n_excluded_calls = header->n_excluded_calls;
  entry->cache_data_offset = self->cache_data_cursor;
  entry->cache_data_size = header->cache_data_size;

  memcpy ((ResinCachedExcludedCall *) (self->payload +
        sections[RESIN_CACHE_IMAGE_SECTION_EXCLUDED_CALLS].offset) +
      self->excluded_call_cursor,
      cached->excluded_calls,
      header->n_excluded_calls * sizeof (ResinCachedExcludedCall));
  memcpy (self->payload + sections[RESIN_CACHE_IMAGE_SECTION_CACHE_DATA].offset +
      self->cache_data_cursor, cached->cache_data, header->cache_data_size);

  self->ic_table_cursor += header->n_ic_tables;
  self->excluded_call_cursor += header->n_excluded_calls;
  self->cache_data_cursor += RESIN_ALIGN_SIZE (header->cache_data_size, 8);

  _resin_stalker_cache_image_add_manifest_entry (self->image, plan->real_offset,
      plan->checksum, FALSE);
}

static void
resin_cache_image_builder_write_trampoline (ResinCacheImageBuilder * self,
                                          const ResinCacheImagePlan * plan,
                                          const guint32 * positions)
{
  guint8 * code;
  guint32 trampoline, literal;
  ResinCacheSlot value;

  code = self->payload +
      self->header->sections[RESIN_CACHE_IMAGE_SECTION_CODE].offset;
  trampoline = positions[RESIN_CODE_PART_FAST] - RESIN_STALKER_TRAMPOLINE_SIZE;
  literal = positions[RESIN_CODE_PART_POOL] - RESIN_CACHE_SLOT_SIZE;

  _resin_cache_image_put_trampoline (&self->templates, code + trampoline,
      trampoline, literal,
      resin_cache_image_builder_locate_helpers (self, plan->span),
      _resin_cached_block_flags_to_mode (plan->cached.header->flags));

  value = (ResinCacheSlot) plan->index * sizeof (ResinExecBlock);
  memcpy (code + literal, &value, sizeof (value));
  resin_cache_image_builder_add_slot (self, plan->span,
      RESIN_CACHE_SLOT_KIND (RESIN_CACHED_FIXUP_TARGET_BLOCK,
        RESIN_CACHED_FIXUP_FORM_SLOT),
      plan->data_group, literal);
}

static void
resin_cache_image_builder_fill_slot (ResinCacheImageBuilder * self,
                                   const ResinCacheImagePlan * plan,
                                   const guint32 * positions,
                                   const ResinCachedFixup * fixup)
{
  guint8 * code;
  guint32 location;
  ResinCacheSlot value;

  code = self->payload +
      self->header->sections[RESIN_CACHE_IMAGE_SECTION_CODE].offset;
  location = positions[fixup->part] + fixup->offset;

  switch (fixup->target)
  {
    case RESIN_CACHED_FIXUP_TARGET_BLOCK:
      value = ((ResinCacheSlot) plan->index * sizeof (ResinExecBlock)) +
          fixup->value;
      break;
    case RESIN_CACHED_FIXUP_TARGET_IC:
      value = ((ResinCacheSlot) (self->ic_table_cursor + fixup->arg) *
          self->ic_size) + fixup->value;
      break;
    case RESIN_CACHED_FIXUP_TARGET_CODE:
      value = positions[fixup->arg] + fixup->value;
      break;
    case RESIN_CACHED_FIXUP_TARGET_HELPER:
      value = resin_cache_image_builder_locate_helper (self, plan->span,
          fixup->arg);
      break;
    case RESIN_CACHED_FIXUP_TARGET_IMAGE:
    case RESIN_CACHED_FIXUP_TARGET_REGION:
      value = fixup->value;
      break;
    default:
      value = 0;
      break;
  }

  memcpy (code + location, &value, sizeof (value));
  resin_cache_image_builder_add_slot (self, plan->span,
      _resin_cached_fixup_get_slot_kind (fixup),
      resin_cache_image_plan_map_arg (plan, fixup), location);
}

static void
resin_cache_image_builder_bake_links (ResinCacheImageBuilder * self)
{
  guint8 * code;
  ResinCacheImageLink * links;
  guint n, i;

  code = self->payload +
      self->header->sections[RESIN_CACHE_IMAGE_SECTION_CODE].offset;
  links = (ResinCacheImageLink *) (self->payload +
      self->header->sections[RESIN_CACHE_IMAGE_SECTION_LINKS].offset);
  n = self->links.length;

  for (i = 0; i != n; i++)
  {
    ResinCacheImageLink * link = &links[i];
    guint32 * field;
    guint32 linked;

    if (link->source < self->n_base_blocks)
      continue;

    field = (guint32 *) (code + link->field);
    linked = link->original;
    link->original = *field;
    *field = linked;
  }
}

static void
resin_cache_image_builder_emit_late_link_stubs (ResinCacheImageBuilder * self)
{
  const ResinCacheImageLateLinkStub * stubs = self->late_link_stubs.data;
  guint8 * code;
  guint i;

  code = self->payload +
      self->header->sections[RESIN_CACHE_IMAGE_SECTION_CODE].offset;

  for (i = 0; i != self->late_link_stubs.length; i++)
  {
    const ResinCacheImageLateLinkStub * stub = &stubs[i];
    guint32 * field = (guint32 *) (code + stub->field);

    _resin_cache_image_put_late_link_stub (&self->templates, code + stub->stub,
        stub->stub, stub->cell, _resin_stalker_decode_jump (*field, stub->field));

    *field = _resin_stalker_encode_jump (stub->field, stub->stub);
  }
}

static void
resin_cache_image_builder_describe (ResinCacheImageBuilder * self)
{
  static const gchar * section_names[RESIN_CACHE_IMAGE_SECTION_CODE] = {
    "blocks",
    "lookup",
    "spans",
    "data_groups",
    "chunks",
    "units",
    "region_names",
    "region_extents",
    "excluded_calls",
    "links",
    "late_links",
    "link_stubs",
    "data_runs",
    "cache_data",
    "slot_groups",
    "slots",
  };
  const ResinCacheImageHeader * header = self->header;
  const ResinCacheImageSection * sections = header->sections;
  const ResinCacheImageSection * code = &sections[RESIN_CACHE_IMAGE_SECTION_CODE];
  const ResinCacheImageSpan * spans = self->spans.data;
  const ResinCacheImageFarTarget * targets = self->far_targets.data;
  const ResinCacheImageDataRun * runs = self->data_runs.data;
  const ResinCacheImageBlock * blocks;
  ResinStalkerCacheImage * image = self->image;
  guint i, j;

  image->cpu_type = RESIN_STALKER_CPU_TYPE;
  image->code.offset = code->offset;
  image->code.size = code->size;

  resin_metal_array_ensure_capacity (&image->function_starts,
      (self->spans.length * RESIN_STALKER_N_HELPERS) + (2 * self->n_blocks) +
      self->n_link_stubs);
  resin_metal_array_ensure_capacity (&image->data_in_code,
      self->data_runs.length + self->n_blocks);
  resin_metal_array_ensure_capacity (&image->thumb_code, 2 * self->n_blocks);

  _resin_stalker_cache_image_add_table (image, "header", 0,
      sizeof (ResinCacheImageHeader));
  for (i = 0; i != RESIN_CACHE_IMAGE_SECTION_CODE; i++)
  {
    _resin_stalker_cache_image_add_table (image, section_names[i],
        sections[i].offset, sections[i].size);
  }

  for (i = 0; i != self->spans.length; i++)
  {
    const guint32 span_start = code->offset + spans[i].code_offset;

    for (j = 0; j != RESIN_STALKER_N_HELPERS; j++)
    {
      _resin_stalker_cache_image_add_function_start (image,
          span_start + header->helpers[j]);
    }
  }

  for (i = 0; i != self->far_targets.length; i++)
  {
    if (targets[i].offset == G_MAXUINT32)
      continue;

    _resin_stalker_cache_image_add_function_start (image,
        code->offset + targets[i].offset);
  }

  for (i = 0; i != self->data_runs.length; i++)
  {
    _resin_stalker_cache_image_add_data_in_code (image,
        RESIN_STALKER_CACHE_IMAGE_DATA_LITERAL_POOL,
        code->offset + runs[i].offset, runs[i].size);
  }

  blocks = _resin_cache_image_section_data (header,
      RESIN_CACHE_IMAGE_SECTION_BLOCKS);
  for (i = 0; i != self->n_blocks; i++)
  {
    const ResinCacheImageBlock * block = &blocks[i];

    _resin_stalker_cache_image_add_function_start (image,
        code->offset + block->code_offset);
    _resin_stalker_cache_image_add_data_in_code (image,
        RESIN_STALKER_CACHE_IMAGE_DATA_CODE_SNAPSHOT,
        code->offset + block->code_offset + block->code_size,
        RESIN_ALIGN_SIZE (block->real_size, RESIN_STALKER_CODE_ALIGNMENT));
    if (block->slow_size != 0)
    {
      _resin_stalker_cache_image_add_function_start (image,
          code->offset + block->slow_offset);
    }

    if ((block->flags & RESIN_CACHED_BLOCK_THUMB) != 0)
    {
      _resin_stalker_cache_image_add_thumb_code (image,
          code->offset + block->code_offset - RESIN_STALKER_TRAMPOLINE_SIZE,
          RESIN_STALKER_TRAMPOLINE_SIZE + block->code_size);
      _resin_stalker_cache_image_add_thumb_code (image,
          code->offset + block->slow_offset, block->slow_size);
    }
  }
}

static guint64
resin_cache_image_far_target_make (guint span,
                                 guint32 block)
{
  return ((guint64) span << 32) | block;
}

static guint
resin_cache_image_far_target_get_span (guint64 target)
{
  return target >> 32;
}

static gboolean
resin_cache_image_far_target_is_new (const ResinCacheImageFarTarget * self)
{
  return self->offset != G_MAXUINT32 &&
      (self->flags & RESIN_FAR_TARGET_EXISTING) == 0;
}

static guint32
resin_cache_image_far_target_get_block (guint64 target)
{
  return target & G_MAXUINT32;
}

static const guint8 *
resin_cache_image_plan_get_source (const ResinCacheImagePlan * self,
                                 ResinCodePart part)
{
  switch (part)
  {
    case RESIN_CODE_PART_FAST:
      return self->cached.code;
    case RESIN_CODE_PART_SLOW:
      return self->cached.slow_code;
    default:
      return self->cached.pool;
  }
}

static guint
resin_cache_image_plan_map_arg (const ResinCacheImagePlan * self,
                              const ResinCachedFixup * fixup)
{
  switch (fixup->target)
  {
    case RESIN_CACHED_FIXUP_TARGET_BLOCK:
    case RESIN_CACHED_FIXUP_TARGET_IC:
      return self->data_group;
    case RESIN_CACHED_FIXUP_TARGET_IMAGE:
      return self->units[fixup->arg];
    case RESIN_CACHED_FIXUP_TARGET_REGION:
      return self->regions[fixup->arg];
    default:
      return 0;
  }
}
