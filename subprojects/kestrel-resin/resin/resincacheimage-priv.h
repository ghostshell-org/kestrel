/*
 * Copyright (C) 2026 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#ifndef __RESIN_CACHE_IMAGE_PRIV_H__
#define __RESIN_CACHE_IMAGE_PRIV_H__

#include "resinstalkerbackend-priv.h"

#define RESIN_CACHED_BLOCK_FORMAT_VERSION 1
#define RESIN_CACHED_BLOCK_MAX_UNITS      32
#define RESIN_CACHED_BLOCK_MAX_REGIONS    32
#define RESIN_CACHED_BLOCK_NO_CALLOUT     G_MAXUINT32
#define RESIN_N_CODE_PARTS                3
#define RESIN_CACHE_IMAGE_MAGIC           0x6d696773
#define RESIN_CACHE_IMAGE_FORMAT_VERSION  1
#define RESIN_CACHE_IMAGE_PAGE_SIZE       (16 * 1024)
#define RESIN_CACHE_IMAGE_MAX_UNITS       64
#define RESIN_CACHE_IMAGE_MAX_REGIONS     64
#define RESIN_CACHE_SLOT_SIZE             GLIB_SIZEOF_VOID_P
#define RESIN_CACHE_N_SLOT_KINDS          (RESIN_CACHED_FIXUP_N_TARGETS * 2)
#define RESIN_CACHE_SLOT_KIND(target, form) \
    (((target) << 1) | ((form) == RESIN_CACHED_FIXUP_FORM_SIGNED_SLOT))
#define RESIN_CACHE_SLOT_KIND_TARGET(kind) ((kind) >> 1)
#define RESIN_CACHE_SLOT_KIND_IS_SIGNED(kind) (((kind) & 1) != 0)

G_BEGIN_DECLS

typedef guint ResinCodePart;
typedef struct _ResinCachedBlockHeader ResinCachedBlockHeader;
typedef guint ResinCachedBlockFlags;
typedef struct _ResinCachedFixup ResinCachedFixup;
typedef guint ResinCachedFixupTarget;
typedef gsize ResinCacheSlot;
typedef struct _ResinCachedExcludedCall ResinCachedExcludedCall;
typedef struct _ResinCachedLink ResinCachedLink;
typedef struct _ResinCachedDataRange ResinCachedDataRange;
typedef struct _ResinCacheImageHeader ResinCacheImageHeader;
typedef struct _ResinCacheImageSection ResinCacheImageSection;
typedef guint ResinCacheImageSectionId;
typedef struct _ResinCacheImageBlock ResinCacheImageBlock;
typedef struct _ResinCacheImageLookupEntry ResinCacheImageLookupEntry;
typedef struct _ResinCacheImageSpan ResinCacheImageSpan;
typedef struct _ResinCacheImageDataRun ResinCacheImageDataRun;
typedef struct _ResinCacheImageDataGroup ResinCacheImageDataGroup;
typedef struct _ResinCacheImageChunk ResinCacheImageChunk;
typedef struct _ResinCacheImageSlotGroup ResinCacheImageSlotGroup;
typedef struct _ResinCacheImageLink ResinCacheImageLink;
typedef struct _ResinCacheImageLinkStub ResinCacheImageLinkStub;
typedef struct _ResinCacheImageLateLink ResinCacheImageLateLink;

enum _ResinCodePart
{
  RESIN_CODE_PART_FAST,
  RESIN_CODE_PART_SLOW,
  RESIN_CODE_PART_POOL,
};

struct _ResinCacheRecipe
{
  guint32 format_version;
  guint32 cpu_type;
  guint32 code_version;
  guint8 libresin_id[RESIN_STALKER_CACHE_UNIT_ID_SIZE];
  guint32 sink_mask;
  guint32 user_data_use;
  guint32 ic_entries;
  guint32 branch_target_index_bits;
  gint32 trust_class;
  guint32 code_features;
  guint32 n_exec_ctx_cells;
  ResinThreadCellLayout exec_ctx_cells[RESIN_EXEC_CTX_SLOT_MAX_CELLS];
  guint64 recompile_impl_offset;
  guint32 image_span_size;
  guint32 image_data_group_size;
};

struct _ResinCachedBlockHeader
{
  guint32 real_size;
  guint32 code_size;
  guint32 slow_size;
  guint32 pool_size;
  guint32 last_callout_offset;
  guint32 flags;
  guint32 n_ic_tables;
  guint32 n_units;
  guint32 n_regions;
  guint32 region_names_size;
  guint32 n_fixups;
  guint32 n_excluded_calls;
  guint32 n_links;
  guint32 cache_data_size;
  guint32 call_target_unit;
  guint32 n_data_ranges;
  guint64 call_target_offset;
};

enum _ResinCachedBlockFlags
{
  RESIN_CACHED_BLOCK_CALL_CHECKED  = 1 << 0,
  RESIN_CACHED_BLOCK_CALL_EXCLUDED = 1 << 1,
  RESIN_CACHED_BLOCK_WITHHELD      = 1 << 2,
  RESIN_CACHED_BLOCK_DEAD          = 1 << 3,
  RESIN_CACHED_BLOCK_THUMB         = 1 << 4,
};

struct _ResinCachedFixup
{
  guint8 target;
  guint8 form;
  guint8 part;
  guint8 arg;
  guint32 offset;
  guint64 value;
};

enum _ResinCachedFixupTarget
{
  RESIN_CACHED_FIXUP_TARGET_NONE,
  RESIN_CACHED_FIXUP_TARGET_BLOCK,
  RESIN_CACHED_FIXUP_TARGET_IC,
  RESIN_CACHED_FIXUP_TARGET_CODE,
  RESIN_CACHED_FIXUP_TARGET_IMAGE,
  RESIN_CACHED_FIXUP_TARGET_REGION,
  RESIN_CACHED_FIXUP_TARGET_USER_DATA,
  RESIN_CACHED_FIXUP_TARGET_HELPER,

  RESIN_CACHED_FIXUP_N_TARGETS
};

enum _ResinCachedFixupForm
{
  RESIN_CACHED_FIXUP_FORM_SLOT,
  RESIN_CACHED_FIXUP_FORM_SIGNED_SLOT,
  RESIN_CACHED_FIXUP_FORM_BACKEND_FIRST = 16,
};

struct _ResinCachedExcludedCall
{
  guint32 code_offset;
  guint32 real_offset;
};

struct _ResinCachedLink
{
  guint32 code_offset;
  guint32 target_unit;
  guint64 target_offset;
};

struct _ResinCachedDataRange
{
  guint32 offset;
  guint16 size;
  guint8 part;
  guint8 padding;
};

struct _ResinCacheImageSection
{
  guint32 offset;
  guint32 size;
};

enum _ResinCacheImageSectionId
{
  RESIN_CACHE_IMAGE_SECTION_BLOCKS,
  RESIN_CACHE_IMAGE_SECTION_LOOKUP,
  RESIN_CACHE_IMAGE_SECTION_SPANS,
  RESIN_CACHE_IMAGE_SECTION_DATA_GROUPS,
  RESIN_CACHE_IMAGE_SECTION_CHUNKS,
  RESIN_CACHE_IMAGE_SECTION_UNITS,
  RESIN_CACHE_IMAGE_SECTION_REGION_NAMES,
  RESIN_CACHE_IMAGE_SECTION_REGION_EXTENTS,
  RESIN_CACHE_IMAGE_SECTION_EXCLUDED_CALLS,
  RESIN_CACHE_IMAGE_SECTION_LINKS,
  RESIN_CACHE_IMAGE_SECTION_LATE_LINKS,
  RESIN_CACHE_IMAGE_SECTION_LINK_STUBS,
  RESIN_CACHE_IMAGE_SECTION_DATA_RUNS,
  RESIN_CACHE_IMAGE_SECTION_CACHE_DATA,
  RESIN_CACHE_IMAGE_SECTION_SLOT_GROUPS,
  RESIN_CACHE_IMAGE_SECTION_SLOTS,
  RESIN_CACHE_IMAGE_SECTION_CODE,

  RESIN_CACHE_IMAGE_N_SECTIONS
};

struct _ResinCacheImageHeader
{
  guint32 magic;
  guint32 format_version;
  guint32 code_version;
  guint32 page_size;
  guint32 helpers[RESIN_STALKER_N_HELPERS];
  guint32 helpers_size;
  guint32 helpers_literals;
  guint32 invalidator_literal;
  guint32 far_link_stub_size;
  guint32 n_ic_tables;
  ResinCacheImageSection sections[RESIN_CACHE_IMAGE_N_SECTIONS];
};

struct _ResinCacheImageBlock
{
  guint64 real_offset;
  guint64 call_target_offset;
  guint64 unit_mask;
  guint64 region_mask;
  guint32 real_size;
  guint32 code_offset;
  guint32 code_size;
  guint32 slow_offset;
  guint32 slow_size;
  guint32 last_callout_offset;
  guint32 first_ic_table;
  guint32 n_ic_tables;
  guint32 flags;
  guint32 call_target_unit;
  guint32 first_excluded_call;
  guint32 n_excluded_calls;
  guint32 cache_data_offset;
  guint32 cache_data_size;
};

struct _ResinCacheImageLookupEntry
{
  guint32 real_offset;
  guint32 block;
};

struct _ResinCacheImageSpan
{
  guint32 code_offset;
  guint32 code_size;
  guint32 first_data_run;
  guint32 n_data_runs;
};

struct _ResinCacheImageDataRun
{
  guint32 offset;
  guint32 size;
};

struct _ResinCacheImageDataGroup
{
  guint32 first_block;
  guint32 n_blocks;
  guint32 first_ic_table;
  guint32 n_ic_tables;
};

struct _ResinCacheImageChunk
{
  guint32 sizes[RESIN_N_CODE_PARTS];
  guint32 bases[RESIN_N_CODE_PARTS];
};

struct _ResinCacheImageSlotGroup
{
  guint16 kind;
  guint16 span;
  guint32 arg;
  guint32 n_slots;
};

struct _ResinCacheImageLink
{
  guint32 field;
  guint32 original;
  guint32 source;
  guint32 target;
};

struct _ResinCacheImageLateLink
{
  guint32 source;
  guint32 field;
  guint32 cell;
  guint32 target_offset;
  guint32 target;
};

struct _ResinCacheImageLinkStub
{
  guint32 offset;
  guint32 target;
};

struct _ResinCacheImageTemplates
{
  ResinMetalArray helpers_code;
  guint32 helpers[RESIN_STALKER_N_HELPERS];
  guint32 helpers_literals;
  ResinMetalArray helper_references;
  guint32 far_link_stub_size;
  guint32 late_link_stub_size;
  ResinCacheImageStubTemplates stubs;
};

G_GNUC_INTERNAL gboolean _resin_cache_image_header_is_valid (
    const ResinCacheImageHeader * header, gsize size);
G_GNUC_INTERNAL gconstpointer _resin_cache_image_section_data (
    const ResinCacheImageHeader * header, ResinCacheImageSectionId id);
G_GNUC_INTERNAL guint _resin_cache_image_section_length (
    const ResinCacheImageHeader * header, ResinCacheImageSectionId id,
    gsize element_size);
G_GNUC_INTERNAL gint _resin_cache_image_compare_late_links (gconstpointer a,
    gconstpointer b);

G_GNUC_INTERNAL gboolean _resin_cache_image_builder_build_image (
    gconstpointer recipe, gsize recipe_size, const guint8 * unit_id,
    const ResinStalkerCacheImageBase * base, ResinStalkerCacheEntry * entries,
    guint n_entries, ResinStalkerCacheImage * image);

G_END_DECLS

#endif
