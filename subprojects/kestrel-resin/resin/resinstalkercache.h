/*
 * Copyright (C) 2026 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#ifndef __RESIN_STALKER_CACHE_H__
#define __RESIN_STALKER_CACHE_H__

#include "resinmemory.h"
#include "resinmetalarray.h"

G_BEGIN_DECLS

#define RESIN_STALKER_CACHE_UNIT_ID_SIZE 16

typedef struct _ResinStalkerCache ResinStalkerCache;
typedef struct _ResinStalkerCacheRecipe ResinStalkerCacheRecipe;
typedef struct _ResinStalkerCacheUnit ResinStalkerCacheUnit;
typedef struct _ResinStalkerCacheSegment ResinStalkerCacheSegment;
typedef struct _ResinStalkerCacheRecord ResinStalkerCacheRecord;
typedef struct _ResinStalkerCacheBlob ResinStalkerCacheBlob;
typedef struct _ResinStalkerCacheView ResinStalkerCacheView;
typedef struct _ResinStalkerCacheEntry ResinStalkerCacheEntry;
typedef struct _ResinStalkerCacheImage ResinStalkerCacheImage;
typedef struct _ResinStalkerCacheImageBase ResinStalkerCacheImageBase;
typedef struct _ResinStalkerCacheImageRange ResinStalkerCacheImageRange;
typedef struct _ResinStalkerCacheImageTable ResinStalkerCacheImageTable;
typedef struct _ResinStalkerCacheImageData ResinStalkerCacheImageData;
typedef struct _ResinStalkerCacheManifestEntry ResinStalkerCacheManifestEntry;
typedef gboolean (* ResinStalkerCacheBuildImageFunc) (gconstpointer recipe,
    gsize recipe_size, const guint8 * unit_id,
    const ResinStalkerCacheImageBase * base, ResinStalkerCacheEntry * entries,
    guint n_entries, ResinStalkerCacheImage * image);

struct _ResinStalkerCacheUnit
{
  guint8 id[RESIN_STALKER_CACHE_UNIT_ID_SIZE];
  ResinAddress base;
  gsize size;
  ResinStalkerCacheSegment * segments;
  guint n_segments;
  gboolean duplicated;

  ResinStalkerCacheUnit * next_copy;
  guint claim;
};

struct _ResinStalkerCacheSegment
{
  gsize offset;
  gsize size;
};

struct _ResinStalkerCacheRecord
{
  gconstpointer data;
  gsize size;
  ResinStalkerCacheBlob * blob;
};

struct _ResinStalkerCacheView
{
  gpointer base;
  gsize size;
};

struct _ResinStalkerCacheEntry
{
  guint64 key;
  gconstpointer data;
  gsize size;
  guint64 checksum;
};

struct _ResinStalkerCacheImageBase
{
  gconstpointer payload;
  gsize payload_size;
  const guint64 * killed_keys;
  guint n_killed_keys;
};

struct _ResinStalkerCacheImageRange
{
  guint32 offset;
  guint32 size;
};

struct _ResinStalkerCacheImageTable
{
  const gchar * name;
  ResinStalkerCacheImageRange range;
};

typedef enum {
  RESIN_STALKER_CACHE_IMAGE_DATA_LITERAL_POOL,
  RESIN_STALKER_CACHE_IMAGE_DATA_CODE_SNAPSHOT,
} ResinStalkerCacheImageDataKind;

struct _ResinStalkerCacheImageData
{
  ResinStalkerCacheImageDataKind kind;
  ResinStalkerCacheImageRange range;
};

struct _ResinStalkerCacheManifestEntry
{
  guint64 key;
  guint64 checksum;
};

struct _ResinStalkerCacheImage
{
  ResinCpuType cpu_type;
  ResinMetalArray payload;
  ResinStalkerCacheImageRange code;
  ResinMetalArray tables;
  ResinMetalArray function_starts;
  ResinMetalArray data_in_code;
  ResinMetalArray thumb_code;
  ResinMetalArray live_manifest;
  ResinMetalArray dead_manifest;
};

G_GNUC_INTERNAL void _resin_stalker_cache_image_add_table (
    ResinStalkerCacheImage * self, const gchar * name, guint32 offset,
    guint32 size);
G_GNUC_INTERNAL void _resin_stalker_cache_image_add_function_start (
    ResinStalkerCacheImage * self, guint32 offset);
G_GNUC_INTERNAL void _resin_stalker_cache_image_add_data_in_code (
    ResinStalkerCacheImage * self, ResinStalkerCacheImageDataKind kind,
    guint32 offset, guint32 size);
G_GNUC_INTERNAL void _resin_stalker_cache_image_add_thumb_code (
    ResinStalkerCacheImage * self, guint32 offset, guint32 size);
G_GNUC_INTERNAL void _resin_stalker_cache_image_add_manifest_entry (
    ResinStalkerCacheImage * self, guint64 key, guint64 checksum,
    gboolean dead);

G_GNUC_INTERNAL gboolean _resin_stalker_cache_can_identify_own_unit (void);

G_GNUC_INTERNAL ResinStalkerCache * _resin_stalker_cache_new (
    const gchar * directory, GError ** error);
G_GNUC_INTERNAL ResinStalkerCache * _resin_stalker_cache_ref (
    ResinStalkerCache * self);
G_GNUC_INTERNAL void _resin_stalker_cache_unref (ResinStalkerCache * self);
G_GNUC_INTERNAL void _resin_stalker_cache_set_journal_threshold (
    ResinStalkerCache * self, gsize size);
G_GNUC_INTERNAL void _resin_stalker_cache_set_image_growth_limit (
    ResinStalkerCache * self, gsize size);

G_GNUC_INTERNAL const ResinStalkerCacheUnit * _resin_stalker_cache_get_own_unit (
    ResinStalkerCache * self);
G_GNUC_INTERNAL const ResinStalkerCacheUnit * _resin_stalker_cache_find_unit (
    ResinStalkerCache * self, ResinAddress address);
G_GNUC_INTERNAL gboolean _resin_stalker_cache_unit_covers (
    const ResinStalkerCacheUnit * unit, guint64 offset, guint64 size);
G_GNUC_INTERNAL const ResinStalkerCacheUnit * _resin_stalker_cache_resolve_unit (
    ResinStalkerCache * self, const ResinStalkerCacheUnit * home,
    const guint8 * id);
G_GNUC_INTERNAL guint _resin_stalker_cache_get_unit_generation (
    ResinStalkerCache * self);

G_GNUC_INTERNAL ResinStalkerCacheRecipe * _resin_stalker_cache_obtain_recipe (
    ResinStalkerCache * self, gconstpointer recipe, gsize size,
    ResinStalkerCacheBuildImageFunc build_image);

G_GNUC_INTERNAL gboolean _resin_stalker_cache_lookup (ResinStalkerCache * self,
    ResinStalkerCacheRecipe * recipe, const ResinStalkerCacheUnit * unit,
    guint64 key, ResinStalkerCacheRecord * record);
G_GNUC_INTERNAL void _resin_stalker_cache_record_release (
    ResinStalkerCacheRecord * record);
G_GNUC_INTERNAL gpointer _resin_stalker_cache_record_map_private (
    const ResinStalkerCacheRecord * record, gconstpointer data, gsize size,
    gpointer address, ResinStalkerCacheView * view);
G_GNUC_INTERNAL void _resin_stalker_cache_store (ResinStalkerCache * self,
    ResinStalkerCacheRecipe * recipe, const ResinStalkerCacheUnit * unit,
    guint64 key, gconstpointer data, gsize size);
G_GNUC_INTERNAL void _resin_stalker_cache_outdate_image (ResinStalkerCache * self,
    ResinStalkerCacheRecipe * recipe, const ResinStalkerCacheUnit * unit);
G_GNUC_INTERNAL void _resin_stalker_cache_flush (ResinStalkerCache * self);

G_GNUC_INTERNAL gboolean _resin_stalker_cache_map_image (ResinStalkerCache * self,
    ResinStalkerCacheRecipe * recipe, const ResinStalkerCacheUnit * unit,
    ResinStalkerCacheRecord * image);
G_GNUC_INTERNAL void _resin_stalker_cache_reject_image (ResinStalkerCache * self,
    ResinStalkerCacheRecipe * recipe, const ResinStalkerCacheUnit * unit);

G_END_DECLS

#endif
