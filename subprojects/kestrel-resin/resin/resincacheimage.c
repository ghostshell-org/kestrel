/*
 * Copyright (C) 2014-2026 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#include "resincodestore-priv.h"

#ifdef RESIN_HAVE_SLOTS_IN_CODE
# define RESIN_DATA_RUN_ALIGNMENT RESIN_STALKER_SLOT_ALIGNMENT
#else
# define RESIN_DATA_RUN_ALIGNMENT RESIN_CACHE_IMAGE_PAGE_SIZE
#endif

static gboolean resin_cache_image_invalidators_are_valid (
    const ResinCacheImageHeader * header);
static gboolean resin_cache_image_data_runs_are_valid (
    const ResinCacheImageHeader * header);
static gboolean resin_cache_image_spans_are_valid (
    const ResinCacheImageHeader * header);
static gboolean resin_cache_image_data_groups_are_valid (
    const ResinCacheImageHeader * header);
static gboolean resin_cache_image_lookup_is_valid (
    const ResinCacheImageHeader * header);
static gboolean resin_cache_image_regions_are_valid (
    const ResinCacheImageHeader * header);
static gboolean resin_cache_image_slot_groups_are_valid (
    const ResinCacheImageHeader * header);
static gboolean resin_cache_image_links_are_valid (
    const ResinCacheImageHeader * header);
static gboolean resin_cache_image_late_links_are_valid (
    const ResinCacheImageHeader * header);
static gboolean resin_cache_image_link_stubs_are_valid (
    const ResinCacheImageHeader * header);

gboolean
_resin_cache_image_header_is_valid (const ResinCacheImageHeader * header,
                                  gsize size)
{
  const ResinCacheImageSection * sections = header->sections;
  guint i;

  if (size < sizeof (ResinCacheImageHeader) ||
      header->magic != RESIN_CACHE_IMAGE_MAGIC ||
      header->format_version != RESIN_CACHE_IMAGE_FORMAT_VERSION ||
      header->code_version != RESIN_STALKER_CODE_VERSION ||
      header->page_size != RESIN_CACHE_IMAGE_PAGE_SIZE)
  {
    return FALSE;
  }

  for (i = 0; i != RESIN_CACHE_IMAGE_N_SECTIONS; i++)
  {
    const ResinCacheImageSection * section = &sections[i];

    if (section->offset % 8 != 0 ||
        section->offset > size ||
        size - section->offset < section->size)
    {
      return FALSE;
    }
  }

  return sections[RESIN_CACHE_IMAGE_SECTION_BLOCKS].size %
          sizeof (ResinCacheImageBlock) == 0 &&
      sections[RESIN_CACHE_IMAGE_SECTION_LOOKUP].size %
          sizeof (ResinCacheImageLookupEntry) == 0 &&
      sections[RESIN_CACHE_IMAGE_SECTION_SPANS].size %
          sizeof (ResinCacheImageSpan) == 0 &&
      sections[RESIN_CACHE_IMAGE_SECTION_DATA_GROUPS].size %
          sizeof (ResinCacheImageDataGroup) == 0 &&
      sections[RESIN_CACHE_IMAGE_SECTION_UNITS].size %
          RESIN_STALKER_CACHE_UNIT_ID_SIZE == 0 &&
      sections[RESIN_CACHE_IMAGE_SECTION_UNITS].size <=
          RESIN_CACHE_IMAGE_MAX_UNITS * RESIN_STALKER_CACHE_UNIT_ID_SIZE &&
      sections[RESIN_CACHE_IMAGE_SECTION_EXCLUDED_CALLS].size %
          sizeof (ResinCachedExcludedCall) == 0 &&
      sections[RESIN_CACHE_IMAGE_SECTION_LINKS].size %
          sizeof (ResinCacheImageLink) == 0 &&
      sections[RESIN_CACHE_IMAGE_SECTION_LATE_LINKS].size %
          sizeof (ResinCacheImageLateLink) == 0 &&
      sections[RESIN_CACHE_IMAGE_SECTION_LINK_STUBS].size %
          sizeof (ResinCacheImageLinkStub) == 0 &&
      sections[RESIN_CACHE_IMAGE_SECTION_DATA_RUNS].size %
          sizeof (ResinCacheImageDataRun) == 0 &&
      sections[RESIN_CACHE_IMAGE_SECTION_SLOT_GROUPS].size %
          sizeof (ResinCacheImageSlotGroup) == 0 &&
      sections[RESIN_CACHE_IMAGE_SECTION_SLOTS].size % sizeof (guint32) == 0 &&
      header->far_link_stub_size % RESIN_CACHE_SLOT_SIZE == 0 &&
      resin_cache_image_invalidators_are_valid (header) &&
      resin_cache_image_data_runs_are_valid (header) &&
      resin_cache_image_spans_are_valid (header) &&
      resin_cache_image_data_groups_are_valid (header) &&
      resin_cache_image_lookup_is_valid (header) &&
      resin_cache_image_regions_are_valid (header) &&
      resin_cache_image_slot_groups_are_valid (header) &&
      resin_cache_image_links_are_valid (header) &&
      resin_cache_image_late_links_are_valid (header) &&
      resin_cache_image_link_stubs_are_valid (header);
}

static gboolean
resin_cache_image_invalidators_are_valid (const ResinCacheImageHeader * header)
{
  guint i;

  for (i = 0; i != RESIN_STALKER_N_INVALIDATORS; i++)
  {
    if (header->helpers[RESIN_STALKER_FIRST_INVALIDATOR + i] >
        RESIN_CACHE_IMAGE_PAGE_SIZE - sizeof (guint32))
    {
      return FALSE;
    }
  }

  return TRUE;
}

static gboolean
resin_cache_image_data_runs_are_valid (const ResinCacheImageHeader * header)
{
  const ResinCacheImageDataRun * runs;
  guint n_runs, i;
  guint64 end;

  runs = _resin_cache_image_section_data (header,
      RESIN_CACHE_IMAGE_SECTION_DATA_RUNS);
  n_runs = _resin_cache_image_section_length (header,
      RESIN_CACHE_IMAGE_SECTION_DATA_RUNS, sizeof (ResinCacheImageDataRun));

  end = 0;
  for (i = 0; i != n_runs; i++)
  {
    const ResinCacheImageDataRun * run = &runs[i];

    if (run->offset < end ||
        run->offset % RESIN_DATA_RUN_ALIGNMENT != 0 ||
        run->size == 0 ||
        run->size % RESIN_DATA_RUN_ALIGNMENT != 0)
    {
      return FALSE;
    }

    end = (guint64) run->offset + run->size;
  }

  return end <= header->sections[RESIN_CACHE_IMAGE_SECTION_CODE].size;
}

gconstpointer
_resin_cache_image_section_data (const ResinCacheImageHeader * header,
                               ResinCacheImageSectionId id)
{
  return (const guint8 *) header + header->sections[id].offset;
}

guint
_resin_cache_image_section_length (const ResinCacheImageHeader * header,
                                 ResinCacheImageSectionId id,
                                 gsize element_size)
{
  return header->sections[id].size / element_size;
}

static gboolean
resin_cache_image_spans_are_valid (const ResinCacheImageHeader * header)
{
  const ResinCacheImageSpan * spans;
  const ResinCacheImageDataRun * runs;
  guint n_spans, n_runs, i;
  guint64 code_end;

  spans = _resin_cache_image_section_data (header, RESIN_CACHE_IMAGE_SECTION_SPANS);
  n_spans = _resin_cache_image_section_length (header,
      RESIN_CACHE_IMAGE_SECTION_SPANS, sizeof (ResinCacheImageSpan));
  runs = _resin_cache_image_section_data (header,
      RESIN_CACHE_IMAGE_SECTION_DATA_RUNS);
  n_runs = _resin_cache_image_section_length (header,
      RESIN_CACHE_IMAGE_SECTION_DATA_RUNS, sizeof (ResinCacheImageDataRun));

  code_end = 0;
  for (i = 0; i != n_spans; i++)
  {
    const ResinCacheImageSpan * span = &spans[i];
    const guint64 span_end = (guint64) span->code_offset + span->code_size;

    if (span->code_offset != code_end ||
        span->code_size < RESIN_CACHE_IMAGE_PAGE_SIZE ||
        span->code_size % RESIN_CACHE_IMAGE_PAGE_SIZE != 0 ||
        span->first_data_run > n_runs ||
        span->n_data_runs > n_runs - span->first_data_run ||
        (span->n_data_runs != 0 &&
          (runs[span->first_data_run].offset < span->code_offset ||
           (guint64) runs[span->first_data_run + span->n_data_runs - 1].offset +
             runs[span->first_data_run + span->n_data_runs - 1].size >
             span_end)))
    {
      return FALSE;
    }

    code_end += span->code_size;
  }

  return n_spans != 0 &&
      code_end == header->sections[RESIN_CACHE_IMAGE_SECTION_CODE].size;
}

static gboolean
resin_cache_image_data_groups_are_valid (const ResinCacheImageHeader * header)
{
  const ResinCacheImageDataGroup * groups;
  guint n_groups, i;
  guint64 n_blocks, n_ic_tables;

  groups = _resin_cache_image_section_data (header,
      RESIN_CACHE_IMAGE_SECTION_DATA_GROUPS);
  n_groups = _resin_cache_image_section_length (header,
      RESIN_CACHE_IMAGE_SECTION_DATA_GROUPS, sizeof (ResinCacheImageDataGroup));

  n_blocks = 0;
  n_ic_tables = 0;
  for (i = 0; i != n_groups; i++)
  {
    const ResinCacheImageDataGroup * group = &groups[i];

    if (group->first_block != n_blocks ||
        group->first_ic_table != n_ic_tables ||
        group->n_blocks == 0)
    {
      return FALSE;
    }

    n_blocks += group->n_blocks;
    n_ic_tables += group->n_ic_tables;
  }

  return n_groups != 0 &&
      n_blocks == _resin_cache_image_section_length (header,
        RESIN_CACHE_IMAGE_SECTION_BLOCKS, sizeof (ResinCacheImageBlock)) &&
      n_ic_tables == header->n_ic_tables;
}

static gboolean
resin_cache_image_lookup_is_valid (const ResinCacheImageHeader * header)
{
  const ResinCacheImageLookupEntry * entries;
  guint n_entries, n_blocks, i;

  entries =
      _resin_cache_image_section_data (header, RESIN_CACHE_IMAGE_SECTION_LOOKUP);
  n_entries = _resin_cache_image_section_length (header,
      RESIN_CACHE_IMAGE_SECTION_LOOKUP, sizeof (ResinCacheImageLookupEntry));
  n_blocks = _resin_cache_image_section_length (header,
      RESIN_CACHE_IMAGE_SECTION_BLOCKS, sizeof (ResinCacheImageBlock));

  for (i = 0; i != n_entries; i++)
  {
    if (entries[i].block >= n_blocks)
      return FALSE;
  }

  return TRUE;
}

static gboolean
resin_cache_image_regions_are_valid (const ResinCacheImageHeader * header)
{
  const gchar * names;
  gsize size, i;
  guint n_names;

  names = _resin_cache_image_section_data (header,
      RESIN_CACHE_IMAGE_SECTION_REGION_NAMES);
  size = header->sections[RESIN_CACHE_IMAGE_SECTION_REGION_NAMES].size;

  if (size != 0 && names[size - 1] != '\0')
    return FALSE;

  n_names = 0;
  for (i = 0; i != size; i++)
  {
    if (names[i] == '\0')
      n_names++;
  }

  return n_names <= RESIN_CACHE_IMAGE_MAX_REGIONS &&
      _resin_cache_image_section_length (header,
        RESIN_CACHE_IMAGE_SECTION_REGION_EXTENTS, sizeof (guint64)) == n_names &&
      header->sections[RESIN_CACHE_IMAGE_SECTION_REGION_EXTENTS].size %
        sizeof (guint64) == 0;
}

static gboolean
resin_cache_image_slot_groups_are_valid (const ResinCacheImageHeader * header)
{
  const ResinCacheImageSlotGroup * groups;
  guint n_groups, n_spans, n_data_groups, i;
  guint64 n_slots;

  groups = _resin_cache_image_section_data (header,
      RESIN_CACHE_IMAGE_SECTION_SLOT_GROUPS);
  n_groups = _resin_cache_image_section_length (header,
      RESIN_CACHE_IMAGE_SECTION_SLOT_GROUPS, sizeof (ResinCacheImageSlotGroup));
  n_spans = _resin_cache_image_section_length (header,
      RESIN_CACHE_IMAGE_SECTION_SPANS, sizeof (ResinCacheImageSpan));
  n_data_groups = _resin_cache_image_section_length (header,
      RESIN_CACHE_IMAGE_SECTION_DATA_GROUPS, sizeof (ResinCacheImageDataGroup));

  n_slots = 0;
  for (i = 0; i != n_groups; i++)
  {
    const ResinCacheImageSlotGroup * group = &groups[i];
    const ResinCachedFixupTarget target =
        RESIN_CACHE_SLOT_KIND_TARGET (group->kind);
    const gboolean refers_to_data =
        target == RESIN_CACHED_FIXUP_TARGET_BLOCK ||
        target == RESIN_CACHED_FIXUP_TARGET_IC;

    if (target < RESIN_CACHED_FIXUP_TARGET_BLOCK ||
        target > RESIN_CACHED_FIXUP_TARGET_USER_DATA ||
        (RESIN_CACHE_SLOT_KIND_IS_SIGNED (group->kind) &&
         target != RESIN_CACHED_FIXUP_TARGET_IMAGE &&
         target != RESIN_CACHED_FIXUP_TARGET_REGION) ||
        group->arg >= (refers_to_data
          ? n_data_groups
          : RESIN_CACHE_IMAGE_MAX_UNITS) ||
        group->span >= n_spans)
    {
      return FALSE;
    }

    n_slots += group->n_slots;
  }

  return n_slots <= _resin_cache_image_section_length (header,
      RESIN_CACHE_IMAGE_SECTION_SLOTS, sizeof (guint32));
}

static gboolean
resin_cache_image_links_are_valid (const ResinCacheImageHeader * header)
{
  const ResinCacheImageLink * links;
  guint n_links, n_blocks, i;
  guint32 code_size;

  links = _resin_cache_image_section_data (header, RESIN_CACHE_IMAGE_SECTION_LINKS);
  n_links = _resin_cache_image_section_length (header,
      RESIN_CACHE_IMAGE_SECTION_LINKS, sizeof (ResinCacheImageLink));
  n_blocks = _resin_cache_image_section_length (header,
      RESIN_CACHE_IMAGE_SECTION_BLOCKS, sizeof (ResinCacheImageBlock));
  code_size = header->sections[RESIN_CACHE_IMAGE_SECTION_CODE].size;

  for (i = 0; i != n_links; i++)
  {
    const ResinCacheImageLink * link = &links[i];

    if (link->field % RESIN_STALKER_FIELD_ALIGNMENT != 0 ||
        link->field >= code_size ||
        link->source >= n_blocks || link->target >= n_blocks ||
        (i != 0 && link->source < links[i - 1].source))
    {
      return FALSE;
    }
  }

  return TRUE;
}

static gboolean
resin_cache_image_late_links_are_valid (const ResinCacheImageHeader * header)
{
  const ResinCacheImageLateLink * links;
  guint n_links, n_blocks, i;
  guint32 code_size;

  links = _resin_cache_image_section_data (header,
      RESIN_CACHE_IMAGE_SECTION_LATE_LINKS);
  n_links = _resin_cache_image_section_length (header,
      RESIN_CACHE_IMAGE_SECTION_LATE_LINKS, sizeof (ResinCacheImageLateLink));
  n_blocks = _resin_cache_image_section_length (header,
      RESIN_CACHE_IMAGE_SECTION_BLOCKS, sizeof (ResinCacheImageBlock));
  code_size = header->sections[RESIN_CACHE_IMAGE_SECTION_CODE].size;

  for (i = 0; i != n_links; i++)
  {
    const ResinCacheImageLateLink * link = &links[i];

    if (link->field % RESIN_STALKER_FIELD_ALIGNMENT != 0 ||
        link->field >= code_size ||
        link->cell % RESIN_STALKER_SLOT_ALIGNMENT != 0 ||
        link->cell >= code_size ||
        link->source >= n_blocks ||
        (link->target != G_MAXUINT32 && link->target >= n_blocks) ||
        (i != 0 &&
         _resin_cache_image_compare_late_links (&links[i - 1], link) > 0))
    {
      return FALSE;
    }
  }

  return TRUE;
}

gint
_resin_cache_image_compare_late_links (gconstpointer a,
                                     gconstpointer b)
{
  const ResinCacheImageLateLink * link_a = a;
  const ResinCacheImageLateLink * link_b = b;

  if (link_a->source != link_b->source)
    return (link_a->source < link_b->source) ? -1 : 1;
  if (link_a->field != link_b->field)
    return (link_a->field < link_b->field) ? -1 : 1;
  return 0;
}

static gboolean
resin_cache_image_link_stubs_are_valid (const ResinCacheImageHeader * header)
{
  const ResinCacheImageLinkStub * stubs;
  guint n_stubs, n_blocks, i;
  guint64 code_end;

  stubs = _resin_cache_image_section_data (header,
      RESIN_CACHE_IMAGE_SECTION_LINK_STUBS);
  n_stubs = _resin_cache_image_section_length (header,
      RESIN_CACHE_IMAGE_SECTION_LINK_STUBS, sizeof (ResinCacheImageLinkStub));
  n_blocks = _resin_cache_image_section_length (header,
      RESIN_CACHE_IMAGE_SECTION_BLOCKS, sizeof (ResinCacheImageBlock));

  code_end = 0;
  for (i = 0; i != n_stubs; i++)
  {
    const ResinCacheImageLinkStub * stub = &stubs[i];

    if (stub->offset % 8 != 0 || stub->offset < code_end ||
        stub->target >= n_blocks)
    {
      return FALSE;
    }

    code_end = (guint64) stub->offset + header->far_link_stub_size;
  }

  return code_end <= header->sections[RESIN_CACHE_IMAGE_SECTION_CODE].size;
}
