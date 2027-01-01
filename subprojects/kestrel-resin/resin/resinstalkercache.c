/*
 * Copyright (C) 2026 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#include "resinstalkercache-priv.h"

#include "resinmemory-priv.h"
#include "resinmetalarray.h"
#include "resinmetalhash.h"

#include <errno.h>
#include <stdlib.h>
#include <string.h>

#define RESIN_STALKER_CACHE_HEAD_MAGIC   0x64616568
#define RESIN_STALKER_CACHE_HEAD_VERSION 1
#define RESIN_STALKER_CACHE_HEAD_SIZE 4096
#define RESIN_STALKER_CACHE_HEAD_N_SLOTS 2
#define RESIN_STALKER_CACHE_HEAD_SLOT_STRIDE 512
#define RESIN_STALKER_CACHE_JOURNAL_MAGIC 0x6b6c7473
#define RESIN_STALKER_CACHE_JOURNAL_VERSION 1
#define RESIN_STALKER_CACHE_RECORD_MAGIC 0x64726372
#define RESIN_STALKER_CACHE_INDEX_MAGIC  0x78646e69
#define RESIN_STALKER_CACHE_INDEX_MAX_DEPTH 16
#define RESIN_STALKER_CACHE_FLUSH_THRESHOLD (512 * 1024)
#define RESIN_STALKER_CACHE_RECIPE_NAME_LENGTH 32
#define RESIN_STALKER_CACHE_IMAGE_MAGIC  0x67616d69
#define RESIN_STALKER_CACHE_IMAGE_VERSION 1
#define RESIN_STALKER_CACHE_IMAGE_PAYLOAD_OFFSET (16 * 1024)
#define RESIN_STALKER_CACHE_HEAD_SUFFIX ".head"
#define RESIN_STALKER_CACHE_JOURNAL_SUFFIX ".journal"
#define RESIN_STALKER_CACHE_IMAGE_SUFFIX ".image"
#define RESIN_STALKER_CACHE_GENERATION_DIGITS 20
#define RESIN_STALKER_CACHE_IMAGE_ID_LANES 2
#define RESIN_STALKER_CACHE_IDENTITY_C1 G_GUINT64_CONSTANT (0x87c37b91114253d5)
#define RESIN_STALKER_CACHE_IDENTITY_C2 G_GUINT64_CONSTANT (0x4cf5ad432745937f)

#ifdef HAVE_DARWIN
# define RESIN_STALKER_CACHE_CONTAINER _resin_stalker_cache_macho_container
#else
# define RESIN_STALKER_CACHE_CONTAINER _resin_stalker_cache_elf_container
#endif

typedef struct _ResinStalkerCacheLoadedSegment ResinStalkerCacheLoadedSegment;
typedef struct _ResinStalkerCacheDiscoveredUnit ResinStalkerCacheDiscoveredUnit;
typedef struct _ResinStalkerCacheUnidentifiedModule
    ResinStalkerCacheUnidentifiedModule;
typedef struct _ResinStalkerCacheFile ResinStalkerCacheFile;
typedef struct _ResinStalkerCacheHeadSlot ResinStalkerCacheHeadSlot;
typedef struct _ResinStalkerCacheJournalHeader ResinStalkerCacheJournalHeader;
typedef struct _ResinStalkerCacheRecordHeader ResinStalkerCacheRecordHeader;
typedef struct _ResinStalkerCacheIndexHeader ResinStalkerCacheIndexHeader;
typedef struct _ResinStalkerCacheIndexEntry ResinStalkerCacheIndexEntry;
typedef struct _ResinStalkerCacheImageIdentity ResinStalkerCacheImageIdentity;

struct _ResinStalkerCache
{
  gint ref_count;

  GMutex mutex;
  gchar * directory;
  ResinStalkerCacheTarget target;
  gsize journal_threshold;
  gsize image_growth_limit;

  ResinMetalHashTable * units;
  guint claim;
  ResinStalkerCacheUnit * own_unit;
  ResinMetalArray loaded_units;
  ResinMetalArray loaded_segments;
  ResinMetalArray unidentified_modules;
  ResinMetalArray unidentified_segments;
  ResinStalkerCacheModuleTracker * tracker;
  ResinMetalArray discovered_units;
  ResinMetalArray discovered_unidentified_modules;
  ResinMetalArray discovered_segments;
  gint unit_generation;

  ResinMetalArray recipes;
};

struct _ResinStalkerCacheLoadedSegment
{
  ResinAddress start;
  ResinAddress end;
  ResinStalkerCacheUnit * unit;
};

struct _ResinStalkerCacheDiscoveredUnit
{
  guint8 id[RESIN_STALKER_CACHE_UNIT_ID_SIZE];
  ResinAddress base;
  gsize size;
  guint first_segment;
  guint n_segments;
};

struct _ResinStalkerCacheUnidentifiedModule
{
  ResinAddress base;
  gsize size;
  guint first_segment;
  guint n_segments;
  gboolean unidentifiable;
};

struct _ResinStalkerCacheRecipe
{
  gchar name[RESIN_STALKER_CACHE_RECIPE_NAME_LENGTH + 1];
  guint8 * data;
  gsize size;
  ResinStalkerCacheBuildImageFunc build_image;
  ResinMetalHashTable * files;
};

struct _ResinStalkerCacheFile
{
  ResinStalkerCache * cache;
  ResinStalkerCacheRecipe * recipe;
  const ResinStalkerCacheUnit * unit;
  gchar prefix[RESIN_STALKER_CACHE_FS_PATH_MAX];
  gchar path[RESIN_STALKER_CACHE_FS_PATH_MAX];

  ResinStalkerCacheFsHandle head;
  guint current_slot;
  guint64 seq;
  guint64 generation;
  guint64 oldest_generation;

  ResinStalkerCacheBlob * image;
  ResinStalkerCacheImageHeader image_header;

  ResinStalkerCacheFsHandle journal;
  guint64 residue_size;
  guint64 attempted_size;
  guint64 committed_size;
  ResinStalkerCacheBlob * mapping;
  ResinMetalHashTable * index;
  guint64 last_index;
  guint32 index_depth;

  ResinMetalHashTable * pending;
  gsize pending_size;

  gboolean image_outdated;
};

struct _ResinStalkerCacheHeadSlot
{
  guint32 magic;
  guint32 version;
  guint64 seq;
  guint64 generation;
  guint64 oldest_generation;
  guint8 image_id[RESIN_STALKER_CACHE_IMAGE_ID_SIZE];
  guint64 checksum;
};

struct _ResinStalkerCacheJournalHeader
{
  guint32 magic;
  guint32 version;
  guint64 generation;
  guint64 residue_size;
  guint64 committed_size;
  guint64 last_index;
};

struct _ResinStalkerCacheBlob
{
  gint ref_count;
  gboolean is_mapped;
  gpointer data;
  gsize size;
  ResinStalkerCacheFsHandle handle;
  gboolean code_mappable;
};

struct _ResinStalkerCacheRecordHeader
{
  guint32 magic;
  guint32 size;
  guint64 key;
  guint64 checksum;
};

struct _ResinStalkerCacheIndexHeader
{
  guint32 magic;
  guint32 n_entries;
  guint64 previous;
  guint32 depth;
  guint32 padding;
  guint64 checksum;
};

struct _ResinStalkerCacheIndexEntry
{
  guint64 key;
  guint64 position;
};

struct _ResinStalkerCacheImageIdentity
{
  guint64 lane;
  guint32 version;
  guint8 unit_id[RESIN_STALKER_CACHE_UNIT_ID_SIZE];
  gchar recipe[RESIN_STALKER_CACHE_RECIPE_NAME_LENGTH];
  ResinStalkerCacheTarget target;
  guint64 manifest[RESIN_STALKER_CACHE_IMAGE_ID_LANES];
};

static void resin_ignore_module (const ResinStalkerCacheModule * module,
    gpointer user_data);
static gboolean resin_directories_are_implicit (gint mkdir_error);
static void resin_stalker_cache_unit_free_copies (ResinStalkerCacheUnit * unit);
static guint resin_hash_unit_id (gconstpointer id);
static gboolean resin_unit_ids_equal (gconstpointer a, gconstpointer b);
static void resin_stalker_cache_claim_own_unit (
    const ResinStalkerCacheModule * module, gpointer user_data);
static void resin_stalker_cache_index_loaded_unit (ResinStalkerCache * self,
    ResinStalkerCacheUnit * unit);
static void resin_stalker_cache_discover_units (ResinStalkerCache * self);
static void resin_stalker_cache_collect_module (
    const ResinStalkerCacheModule * module, gpointer user_data);
static guint resin_stalker_cache_collect_segments (ResinStalkerCache * self,
    const ResinStalkerCacheModule * module);
static void resin_stalker_cache_flush_files (ResinStalkerCache * self);
static ResinStalkerCacheUnit * resin_stalker_cache_lookup_loaded_unit (
    ResinStalkerCache * self, ResinAddress address);
static ResinStalkerCacheUnit * resin_stalker_cache_discover_unit_at (
    ResinStalkerCache * self, ResinAddress address);
static ResinStalkerCacheUnidentifiedModule *
    resin_stalker_cache_lookup_unidentified_module (ResinStalkerCache * self,
    ResinAddress address);
static ResinStalkerCacheUnit * resin_stalker_cache_identify_module (
    ResinStalkerCache * self, ResinStalkerCacheUnidentifiedModule * module);
static ResinStalkerCacheUnit * resin_stalker_cache_lookup_unit_by_id (
    ResinStalkerCache * self, const guint8 * id);
static void resin_stalker_cache_identify_remaining_modules (
    ResinStalkerCache * self);
static ResinStalkerCacheFile * resin_stalker_cache_obtain_file (
    ResinStalkerCache * self, ResinStalkerCacheRecipe * recipe,
    const ResinStalkerCacheUnit * unit);
static gboolean resin_stalker_cache_format_prefix (ResinStalkerCache * self,
    ResinStalkerCacheRecipe * recipe, const ResinStalkerCacheUnit * unit,
    gchar * prefix);
static ResinStalkerCacheBlob * resin_stalker_cache_map_image_file (
    const gchar * path, const guint8 * id, ResinStalkerCacheImageHeader * header);
static gint resin_compare_loaded_segments (gconstpointer a, gconstpointer b);
static gint resin_compare_unidentified_modules (gconstpointer a, gconstpointer b);
static ResinStalkerCacheUnit * resin_stalker_cache_claim_unit (
    ResinStalkerCache * self, const guint8 * id, ResinAddress base, gsize size,
    const ResinStalkerCacheSegment * segments, guint n_segments);
static void resin_stalker_cache_mark_duplicates (ResinStalkerCache * self,
    const guint8 * id);

static void resin_stalker_cache_recipe_free (ResinStalkerCacheRecipe * recipe);

static ResinStalkerCacheFile * resin_stalker_cache_file_open (
    ResinStalkerCache * cache, ResinStalkerCacheRecipe * recipe,
    const ResinStalkerCacheUnit * unit);
static void resin_stalker_cache_file_close (ResinStalkerCacheFile * self);
static gboolean resin_stalker_cache_file_read_head (ResinStalkerCacheFile * self,
    ResinStalkerCacheHeadSlot * slot);
static void resin_stalker_cache_file_create_head (ResinStalkerCacheFile * self,
    ResinStalkerCacheHeadSlot * slot);
static void resin_stalker_cache_file_adopt_generation (ResinStalkerCacheFile * self,
    const ResinStalkerCacheHeadSlot * slot);
static void resin_stalker_cache_file_drop_image (ResinStalkerCacheFile * self);
static gboolean resin_stalker_cache_file_read_journal (ResinStalkerCacheFile * self,
    ResinStalkerCacheJournalHeader * header);
static void resin_stalker_cache_file_write_initial_journal_header (
    ResinStalkerCacheFile * self);
static gboolean resin_stalker_cache_file_refresh (ResinStalkerCacheFile * self);
static void resin_stalker_cache_file_store (ResinStalkerCacheFile * self,
    guint64 key, gconstpointer data, gsize size);
static gboolean resin_stalker_cache_file_lookup (ResinStalkerCacheFile * self,
    guint64 key, ResinStalkerCacheRecord * record);
static gboolean resin_stalker_cache_file_read_record (ResinStalkerCacheFile * self,
    guint64 key, guint64 position, ResinStalkerCacheEntry * entry);
static void resin_stalker_cache_file_flush (ResinStalkerCacheFile * self,
    gboolean build);
static gboolean resin_stalker_cache_file_needs_image (
    ResinStalkerCacheFile * self);
static gboolean resin_stalker_cache_file_warrants_image (
    ResinStalkerCacheFile * self);
static void resin_stalker_cache_file_drop_pending_served_by_image (
    ResinStalkerCacheFile * self);
static const ResinStalkerCacheManifestEntry *
    resin_stalker_cache_file_get_live_manifest (ResinStalkerCacheFile * self);
static gboolean resin_stalker_cache_file_append_pending (
    ResinStalkerCacheFile * self);
static void resin_stalker_cache_file_maybe_build_image (
    ResinStalkerCacheFile * self);
static gboolean resin_stalker_cache_file_extend_image (ResinStalkerCacheFile * self,
    const ResinMetalArray * entries, ResinStalkerCacheImage * image);
static void resin_stalker_cache_file_collect_entries (ResinStalkerCacheFile * self,
    ResinMetalArray * entries);
static gint resin_compare_entries_by_position (gconstpointer a, gconstpointer b);
static void resin_stalker_cache_file_publish_image (ResinStalkerCacheFile * self,
    ResinStalkerCacheImage * image, const ResinMetalArray * entries);
static gboolean resin_stalker_cache_file_write_image (ResinStalkerCacheFile * self,
    guint64 generation, ResinStalkerCacheImage * image, guint8 * id);
static void resin_stalker_cache_file_derive_image_id (ResinStalkerCacheFile * self,
    const ResinStalkerCacheImage * image, const ResinStalkerCacheTarget * target,
    guint8 * id);
static gboolean resin_stalker_cache_file_write_residue (
    ResinStalkerCacheFile * self, guint64 generation,
    const ResinMetalArray * entries, const ResinStalkerCacheImage * image);
static guint64 resin_stalker_cache_file_remove_generations (
    ResinStalkerCacheFile * self, guint64 first, guint64 end);
static gboolean resin_stalker_cache_file_remove_generation (
    ResinStalkerCacheFile * self, guint64 generation);
static void resin_stalker_cache_file_format_path (ResinStalkerCacheFile * self,
    const gchar * suffix, gchar * path);
static void resin_stalker_cache_file_format_generation_path (
    ResinStalkerCacheFile * self, guint64 generation, const gchar * suffix,
    gchar * path);
static void resin_stalker_cache_file_map (ResinStalkerCacheFile * self,
    guint64 committed_size);
static void resin_stalker_cache_file_read_index (ResinStalkerCacheFile * self,
    guint64 newest, guint64 known, ResinMetalHashTable * entries,
    guint32 * depth);
static void resin_stalker_cache_file_drop_committed_pending (
    ResinStalkerCacheFile * self, ResinMetalHashTable * committed);
static gsize resin_stalker_cache_file_measure_pending (ResinStalkerCacheFile * self,
    gboolean write_full_index, guint * n_entries);
static guint8 * resin_stalker_cache_file_put_pending (ResinStalkerCacheFile * self,
    guint8 * cursor, guint64 base_position, ResinMetalHashTable * positions);
static void resin_stalker_cache_file_put_index (ResinStalkerCacheFile * self,
    guint8 * cursor, guint n_entries, guint32 depth,
    ResinMetalHashTable * positions, gboolean write_full_index);
static void resin_stalker_cache_file_clear_pending (ResinStalkerCacheFile * self);

static void resin_stalker_cache_head_slot_seal (ResinStalkerCacheHeadSlot * self);
static gboolean resin_stalker_cache_head_slot_is_valid (
    const ResinStalkerCacheHeadSlot * self);
static void resin_stalker_cache_journal_header_init (
    ResinStalkerCacheJournalHeader * self, guint64 generation,
    guint64 committed_size, guint64 last_index);
static ResinMetalHashTable * resin_cache_key_table_new (
    GDestroyNotify value_destroy);
static gpointer resin_cache_key_new (guint64 key);
static gpointer resin_cache_key_copy (gconstpointer key);
static gconstpointer resin_cache_key_ref (const guint64 * key);
static guint64 resin_cache_key_get (gconstpointer key);
#if GLIB_SIZEOF_VOID_P == 4
static guint resin_cache_key_hash (gconstpointer key);
static gboolean resin_cache_key_equal (gconstpointer a, gconstpointer b);
#endif
static guint8 * resin_put_record (guint8 * cursor, guint64 key,
    gconstpointer data, gsize size, guint64 checksum);
static void resin_put_index_header (guint8 * cursor, guint n_entries,
    guint64 previous, guint32 depth);

static void resin_stalker_cache_image_init (ResinStalkerCacheImage * image);
static void resin_stalker_cache_image_put_manifest (ResinStalkerCacheImage * self,
    ResinStalkerCacheImageHeader * header);
static gint resin_compare_manifest_entries (gconstpointer a, gconstpointer b);
static const ResinStalkerCacheManifestEntry * resin_find_manifest_entry (
    const ResinStalkerCacheManifestEntry * entries, guint n_entries, guint64 key);
static gboolean resin_manifest_contains (
    const ResinStalkerCacheManifestEntry * entries, guint n_entries,
    const ResinStalkerCacheEntry * entry);
static guint resin_find_first_manifest_entry (
    const ResinStalkerCacheManifestEntry * entries, guint n_entries, guint64 key);
static void resin_stalker_cache_image_inherit_manifest (
    ResinStalkerCacheImage * self, const ResinStalkerCacheManifestEntry * live,
    guint n_live, const ResinStalkerCacheManifestEntry * dead, guint n_dead,
    const ResinMetalArray * killed);
static gint resin_compare_keys (gconstpointer a, gconstpointer b);
static void resin_stalker_cache_image_sort_code_markers (
    ResinStalkerCacheImage * self);
static gint resin_compare_function_starts (gconstpointer a, gconstpointer b);
static gint resin_compare_image_data (gconstpointer a, gconstpointer b);
static gint resin_compare_image_ranges (gconstpointer a, gconstpointer b);
static void resin_stalker_cache_image_clear (ResinStalkerCacheImage * image);

static gboolean resin_stalker_cache_image_header_is_valid (
    const ResinStalkerCacheImageHeader * header, guint64 file_size);

static ResinStalkerCacheBlob * resin_stalker_cache_blob_new_copy (
    gconstpointer data, gsize size);
static ResinStalkerCacheBlob * resin_stalker_cache_blob_new_mapping (
    ResinStalkerCacheFsHandle handle, gpointer data,
    gsize size);
static ResinStalkerCacheBlob * resin_stalker_cache_blob_ref (
    ResinStalkerCacheBlob * blob);
static void resin_stalker_cache_blob_unref (ResinStalkerCacheBlob * blob);

static guint64 resin_rotate_left (guint64 value, guint n);
static guint64 resin_compute_checksum (gconstpointer data, gsize size);
static guint64 resin_mix (guint64 value);
static gsize resin_pad_size (gsize size);

gboolean
_resin_stalker_cache_can_identify_own_unit (void)
{
  return _resin_stalker_cache_describe_own_module (resin_ignore_module, NULL);
}

ResinStalkerCache *
_resin_stalker_cache_new (const gchar * directory,
                        GError ** error)
{
  ResinStalkerCache * self;

  if (g_mkdir_with_parents (directory, 0700) != 0 &&
      !resin_directories_are_implicit (errno))
  {
    g_set_error (error, RESIN_ERROR, RESIN_ERROR_FAILED,
        "Unable to create cache directory: %s", g_strerror (errno));
    return NULL;
  }

  self = g_new0 (ResinStalkerCache, 1);
  self->ref_count = 1;

  g_mutex_init (&self->mutex);
  self->directory = g_strdup (directory);
  _resin_stalker_cache_query_target (&self->target);
  self->image_growth_limit = G_MAXSIZE;

  self->units = resin_metal_hash_table_new_full (resin_hash_unit_id,
      resin_unit_ids_equal, NULL,
      (GDestroyNotify) resin_stalker_cache_unit_free_copies);
  self->claim = 1;
  _resin_stalker_cache_describe_own_module (resin_stalker_cache_claim_own_unit,
      self);
  resin_metal_array_init (&self->loaded_units, sizeof (ResinStalkerCacheUnit *));
  resin_metal_array_init (&self->loaded_segments,
      sizeof (ResinStalkerCacheLoadedSegment));
  resin_stalker_cache_index_loaded_unit (self, self->own_unit);
  resin_metal_array_init (&self->unidentified_modules,
      sizeof (ResinStalkerCacheUnidentifiedModule));
  resin_metal_array_init (&self->unidentified_segments,
      sizeof (ResinStalkerCacheSegment));
  self->tracker = _resin_stalker_cache_module_tracker_new ();
  resin_metal_array_init (&self->discovered_units,
      sizeof (ResinStalkerCacheDiscoveredUnit));
  resin_metal_array_init (&self->discovered_unidentified_modules,
      sizeof (ResinStalkerCacheUnidentifiedModule));
  resin_metal_array_init (&self->discovered_segments,
      sizeof (ResinStalkerCacheSegment));

  resin_stalker_cache_discover_units (self);

  resin_metal_array_init (&self->recipes, sizeof (ResinStalkerCacheRecipe *));

  return self;
}

static gboolean
resin_directories_are_implicit (gint mkdir_error)
{
#if defined (HAVE_QNX)
  return mkdir_error == ENOSYS;
#elif defined (G_OS_NONE)
  return TRUE;
#else
  return FALSE;
#endif
}

ResinStalkerCache *
_resin_stalker_cache_ref (ResinStalkerCache * self)
{
  g_atomic_int_inc (&self->ref_count);

  return self;
}

void
_resin_stalker_cache_unref (ResinStalkerCache * self)
{
  guint i;

  if (!g_atomic_int_dec_and_test (&self->ref_count))
    return;

  resin_stalker_cache_flush_files (self);

  for (i = 0; i != self->recipes.length; i++)
  {
    resin_stalker_cache_recipe_free (*((ResinStalkerCacheRecipe **)
        resin_metal_array_element_at (&self->recipes, i)));
  }
  resin_metal_array_free (&self->recipes);

  resin_metal_array_free (&self->discovered_segments);
  resin_metal_array_free (&self->discovered_unidentified_modules);
  resin_metal_array_free (&self->discovered_units);
  _resin_stalker_cache_module_tracker_free (self->tracker);
  resin_metal_array_free (&self->unidentified_segments);
  resin_metal_array_free (&self->unidentified_modules);
  resin_metal_array_free (&self->loaded_segments);
  resin_metal_array_free (&self->loaded_units);
  resin_metal_hash_table_unref (self->units);

  g_free (self->directory);
  g_mutex_clear (&self->mutex);

  g_free (self);
}

void
_resin_stalker_cache_set_journal_threshold (ResinStalkerCache * self,
                                          gsize size)
{
  g_mutex_lock (&self->mutex);
  self->journal_threshold = size;
  g_mutex_unlock (&self->mutex);
}

void
_resin_stalker_cache_set_image_growth_limit (ResinStalkerCache * self,
                                           gsize size)
{
  g_mutex_lock (&self->mutex);
  self->image_growth_limit = size;
  g_mutex_unlock (&self->mutex);
}

const ResinStalkerCacheUnit *
_resin_stalker_cache_get_own_unit (ResinStalkerCache * self)
{
  return self->own_unit;
}

const ResinStalkerCacheUnit *
_resin_stalker_cache_find_unit (ResinStalkerCache * self,
                              ResinAddress address)
{
  ResinStalkerCacheUnit * unit;

  g_mutex_lock (&self->mutex);

  unit = resin_stalker_cache_lookup_loaded_unit (self, address);
  if (unit == NULL)
    unit = resin_stalker_cache_discover_unit_at (self, address);

  g_mutex_unlock (&self->mutex);

  return unit;
}

gboolean
_resin_stalker_cache_unit_covers (const ResinStalkerCacheUnit * unit,
                                guint64 offset,
                                guint64 size)
{
  guint low, high;

  low = 0;
  high = unit->n_segments;
  while (low != high)
  {
    guint middle = low + ((high - low) / 2);
    const ResinStalkerCacheSegment * segment = &unit->segments[middle];

    if (offset < segment->offset)
      high = middle;
    else if (offset - segment->offset >= segment->size)
      low = middle + 1;
    else
      return size <= segment->size - (offset - segment->offset);
  }

  return FALSE;
}

const ResinStalkerCacheUnit *
_resin_stalker_cache_resolve_unit (ResinStalkerCache * self,
                                 const ResinStalkerCacheUnit * home,
                                 const guint8 * id)
{
  ResinStalkerCacheUnit * unit;

  if (resin_unit_ids_equal (id, self->own_unit->id))
    return self->own_unit;

  g_mutex_lock (&self->mutex);

  if (resin_unit_ids_equal (id, home->id))
  {
    unit = (home->claim == self->claim) ? (ResinStalkerCacheUnit *) home : NULL;
    g_mutex_unlock (&self->mutex);
    return unit;
  }

  unit = resin_stalker_cache_lookup_unit_by_id (self, id);
  if (unit == NULL &&
      _resin_stalker_cache_module_tracker_has_changed (self->tracker))
  {
    resin_stalker_cache_discover_units (self);
    unit = resin_stalker_cache_lookup_unit_by_id (self, id);
  }

  if (unit == NULL)
  {
    resin_stalker_cache_identify_remaining_modules (self);
    unit = resin_stalker_cache_lookup_unit_by_id (self, id);
  }

  g_mutex_unlock (&self->mutex);

  return unit;
}

guint
_resin_stalker_cache_get_unit_generation (ResinStalkerCache * self)
{
  return g_atomic_int_get (&self->unit_generation);
}

ResinStalkerCacheRecipe *
_resin_stalker_cache_obtain_recipe (ResinStalkerCache * self,
                                  gconstpointer recipe,
                                  gsize size,
                                  ResinStalkerCacheBuildImageFunc build_image)
{
  ResinStalkerCacheRecipe * result = NULL;
  GChecksum * checksum;
  gchar digest[RESIN_STALKER_CACHE_RECIPE_NAME_LENGTH + 1];
  guint i;

  checksum = g_checksum_new (G_CHECKSUM_SHA256);
  g_checksum_update (checksum, recipe, size);
  g_checksum_update (checksum, (const guchar *) &self->target.page_size,
      sizeof (self->target.page_size));
  g_strlcpy (digest, g_checksum_get_string (checksum), sizeof (digest));
  g_checksum_free (checksum);

  g_mutex_lock (&self->mutex);

  for (i = 0; i != self->recipes.length; i++)
  {
    ResinStalkerCacheRecipe * candidate = *((ResinStalkerCacheRecipe **)
        resin_metal_array_element_at (&self->recipes, i));

    if (strcmp (candidate->name, digest) == 0)
    {
      result = candidate;
      break;
    }
  }

  if (result == NULL)
  {
    result = resin_internal_calloc (1, sizeof (ResinStalkerCacheRecipe));
    strcpy (result->name, digest);
    result->data = resin_internal_malloc (size);
    memcpy (result->data, recipe, size);
    result->size = size;
    result->build_image = build_image;
    result->files = resin_metal_hash_table_new_full (resin_hash_unit_id,
        resin_unit_ids_equal, NULL,
        (GDestroyNotify) resin_stalker_cache_file_close);

    *((ResinStalkerCacheRecipe **) resin_metal_array_append (&self->recipes)) =
        result;
  }

  g_mutex_unlock (&self->mutex);

  return result;
}

gboolean
_resin_stalker_cache_lookup (ResinStalkerCache * self,
                           ResinStalkerCacheRecipe * recipe,
                           const ResinStalkerCacheUnit * unit,
                           guint64 key,
                           ResinStalkerCacheRecord * record)
{
  gboolean found;

  g_mutex_lock (&self->mutex);

  found = resin_stalker_cache_file_lookup (
      resin_stalker_cache_obtain_file (self, recipe, unit), key, record);

  g_mutex_unlock (&self->mutex);

  return found;
}

void
_resin_stalker_cache_record_release (ResinStalkerCacheRecord * record)
{
  resin_stalker_cache_blob_unref (record->blob);
}

gpointer
_resin_stalker_cache_record_map_private (const ResinStalkerCacheRecord * record,
                                       gconstpointer data,
                                       gsize size,
                                       gpointer address,
                                       ResinStalkerCacheView * view)
{
  const ResinStalkerCacheBlob * blob = record->blob;

  if (!blob->code_mappable)
    return NULL;

  return _resin_stalker_cache_fs_map_private (blob->handle,
      (const guint8 *) data - (const guint8 *) blob->data, size, address,
      view);
}

void
_resin_stalker_cache_store (ResinStalkerCache * self,
                          ResinStalkerCacheRecipe * recipe,
                          const ResinStalkerCacheUnit * unit,
                          guint64 key,
                          gconstpointer data,
                          gsize size)
{
  g_mutex_lock (&self->mutex);

  resin_stalker_cache_file_store (
      resin_stalker_cache_obtain_file (self, recipe, unit), key, data, size);

  g_mutex_unlock (&self->mutex);
}

void
_resin_stalker_cache_outdate_image (ResinStalkerCache * self,
                                  ResinStalkerCacheRecipe * recipe,
                                  const ResinStalkerCacheUnit * unit)
{
  g_mutex_lock (&self->mutex);

  resin_stalker_cache_obtain_file (self, recipe, unit)->image_outdated = TRUE;

  g_mutex_unlock (&self->mutex);
}

void
_resin_stalker_cache_flush (ResinStalkerCache * self)
{
  g_mutex_lock (&self->mutex);
  resin_stalker_cache_flush_files (self);
  g_mutex_unlock (&self->mutex);
}

gboolean
_resin_stalker_cache_map_image (ResinStalkerCache * self,
                              ResinStalkerCacheRecipe * recipe,
                              const ResinStalkerCacheUnit * unit,
                              ResinStalkerCacheRecord * image)
{
  ResinStalkerCacheFile * file;
  gboolean available;

  g_mutex_lock (&self->mutex);

  file = resin_stalker_cache_obtain_file (self, recipe, unit);

  available = file->image != NULL;
  if (available)
  {
    image->data = (guint8 *) file->image->data +
        file->image_header.payload_offset;
    image->size = file->image_header.payload_size;
    image->blob = resin_stalker_cache_blob_ref (file->image);
  }

  g_mutex_unlock (&self->mutex);

  return available;
}

void
_resin_stalker_cache_reject_image (ResinStalkerCache * self,
                                 ResinStalkerCacheRecipe * recipe,
                                 const ResinStalkerCacheUnit * unit)
{
  g_mutex_lock (&self->mutex);

  resin_stalker_cache_file_drop_image (
      resin_stalker_cache_obtain_file (self, recipe, unit));

  g_mutex_unlock (&self->mutex);
}

static void
resin_ignore_module (const ResinStalkerCacheModule * module,
                   gpointer user_data)
{
}

static void
resin_stalker_cache_unit_free_copies (ResinStalkerCacheUnit * unit)
{
  while (unit != NULL)
  {
    ResinStalkerCacheUnit * next = unit->next_copy;

    resin_internal_free (unit->segments);
    resin_internal_free (unit);
    unit = next;
  }
}

static guint
resin_hash_unit_id (gconstpointer id)
{
  guint hash;

  memcpy (&hash, id, sizeof (hash));

  return hash;
}

static gboolean
resin_unit_ids_equal (gconstpointer a,
                    gconstpointer b)
{
  return memcmp (a, b, RESIN_STALKER_CACHE_UNIT_ID_SIZE) == 0;
}

static void
resin_stalker_cache_claim_own_unit (const ResinStalkerCacheModule * module,
                                  gpointer user_data)
{
  ResinStalkerCache * self = user_data;

  self->own_unit = resin_stalker_cache_claim_unit (self, module->id,
      module->base, module->size, module->segments, module->n_segments);
}

static void
resin_stalker_cache_index_loaded_unit (ResinStalkerCache * self,
                                     ResinStalkerCacheUnit * unit)
{
  guint i;

  *((ResinStalkerCacheUnit **) resin_metal_array_append (&self->loaded_units)) =
      unit;

  for (i = 0; i != unit->n_segments; i++)
  {
    const ResinStalkerCacheSegment * segment = &unit->segments[i];
    ResinStalkerCacheLoadedSegment * loaded =
        resin_metal_array_append (&self->loaded_segments);

    loaded->start = unit->base + segment->offset;
    loaded->end = loaded->start + segment->size;
    loaded->unit = unit;
  }
}

static void
resin_stalker_cache_discover_units (ResinStalkerCache * self)
{
  ResinMetalArray swapped;
  guint i;

  resin_metal_array_remove_all (&self->discovered_units);
  resin_metal_array_remove_all (&self->discovered_unidentified_modules);
  resin_metal_array_remove_all (&self->discovered_segments);

  if (!_resin_stalker_cache_module_tracker_enumerate_modules (self->tracker,
      resin_stalker_cache_collect_module, self))
  {
    return;
  }

  resin_metal_array_remove_all (&self->loaded_units);
  resin_metal_array_remove_all (&self->loaded_segments);
  self->claim++;
  self->own_unit->claim = self->claim;
  resin_stalker_cache_index_loaded_unit (self, self->own_unit);

  for (i = 0; i != self->discovered_units.length; i++)
  {
    const ResinStalkerCacheDiscoveredUnit * discovered =
        resin_metal_array_element_at (&self->discovered_units, i);

    resin_stalker_cache_index_loaded_unit (self,
        resin_stalker_cache_claim_unit (self, discovered->id, discovered->base,
            discovered->size,
            resin_metal_array_element_at (&self->discovered_segments,
                discovered->first_segment),
            discovered->n_segments));
  }

  for (i = 0; i != self->loaded_units.length; i++)
  {
    resin_stalker_cache_mark_duplicates (self, (*((ResinStalkerCacheUnit **)
        resin_metal_array_element_at (&self->loaded_units, i)))->id);
  }

  qsort (self->loaded_segments.data, self->loaded_segments.length,
      sizeof (ResinStalkerCacheLoadedSegment), resin_compare_loaded_segments);

  swapped = self->unidentified_modules;
  self->unidentified_modules = self->discovered_unidentified_modules;
  self->discovered_unidentified_modules = swapped;

  swapped = self->unidentified_segments;
  self->unidentified_segments = self->discovered_segments;
  self->discovered_segments = swapped;

  qsort (self->unidentified_modules.data, self->unidentified_modules.length,
      sizeof (ResinStalkerCacheUnidentifiedModule),
      resin_compare_unidentified_modules);

  g_atomic_int_inc (&self->unit_generation);
}

static void
resin_stalker_cache_collect_module (const ResinStalkerCacheModule * module,
                                  gpointer user_data)
{
  ResinStalkerCache * self = user_data;

  if (module->base == self->own_unit->base)
    return;

  if (module->id != NULL)
  {
    ResinStalkerCacheDiscoveredUnit * unit =
        resin_metal_array_append (&self->discovered_units);

    memcpy (unit->id, module->id, sizeof (unit->id));
    unit->base = module->base;
    unit->size = module->size;
    unit->first_segment = resin_stalker_cache_collect_segments (self, module);
    unit->n_segments = module->n_segments;
  }
  else
  {
    ResinStalkerCacheUnidentifiedModule * unidentified =
        resin_metal_array_append (&self->discovered_unidentified_modules);

    unidentified->base = module->base;
    unidentified->size = module->size;
    unidentified->first_segment =
        resin_stalker_cache_collect_segments (self, module);
    unidentified->n_segments = module->n_segments;
    unidentified->unidentifiable = FALSE;
  }
}

static guint
resin_stalker_cache_collect_segments (ResinStalkerCache * self,
                                    const ResinStalkerCacheModule * module)
{
  guint first, i;

  first = self->discovered_segments.length;

  for (i = 0; i != module->n_segments; i++)
  {
    *((ResinStalkerCacheSegment *)
        resin_metal_array_append (&self->discovered_segments)) =
        module->segments[i];
  }

  return first;
}

static void
resin_stalker_cache_flush_files (ResinStalkerCache * self)
{
  guint i;

  for (i = 0; i != self->recipes.length; i++)
  {
    ResinStalkerCacheRecipe * recipe = *((ResinStalkerCacheRecipe **)
        resin_metal_array_element_at (&self->recipes, i));
    ResinMetalHashTableIter iter;
    ResinStalkerCacheFile * file;

    resin_metal_hash_table_iter_init (&iter, recipe->files);
    while (resin_metal_hash_table_iter_next (&iter, NULL, (gpointer *) &file))
      resin_stalker_cache_file_flush (file, TRUE);
  }
}

static ResinStalkerCacheUnit *
resin_stalker_cache_lookup_loaded_unit (ResinStalkerCache * self,
                                      ResinAddress address)
{
  ResinStalkerCacheLoadedSegment * segments = self->loaded_segments.data;
  guint low, high;

  low = 0;
  high = self->loaded_segments.length;
  while (low != high)
  {
    guint middle = low + ((high - low) / 2);
    ResinStalkerCacheLoadedSegment * segment = &segments[middle];

    if (address < segment->start)
      high = middle;
    else if (address >= segment->end)
      low = middle + 1;
    else
      return segment->unit;
  }

  return NULL;
}

static ResinStalkerCacheUnit *
resin_stalker_cache_discover_unit_at (ResinStalkerCache * self,
                                    ResinAddress address)
{
  ResinStalkerCacheUnidentifiedModule * module;

  module = resin_stalker_cache_lookup_unidentified_module (self, address);
  if (module != NULL && module->unidentifiable)
    return NULL;

  if (_resin_stalker_cache_module_tracker_has_changed (self->tracker))
  {
    ResinStalkerCacheUnit * unit;

    resin_stalker_cache_discover_units (self);

    unit = resin_stalker_cache_lookup_loaded_unit (self, address);
    if (unit != NULL)
      return unit;

    module = resin_stalker_cache_lookup_unidentified_module (self, address);
  }

  if (module == NULL ||
      resin_stalker_cache_identify_module (self, module) == NULL)
  {
    return NULL;
  }

  return resin_stalker_cache_lookup_loaded_unit (self, address);
}

static ResinStalkerCacheUnidentifiedModule *
resin_stalker_cache_lookup_unidentified_module (ResinStalkerCache * self,
                                              ResinAddress address)
{
  ResinStalkerCacheUnidentifiedModule * modules =
      self->unidentified_modules.data;
  guint low, high;

  low = 0;
  high = self->unidentified_modules.length;
  while (low != high)
  {
    guint middle = low + ((high - low) / 2);
    ResinStalkerCacheUnidentifiedModule * module = &modules[middle];

    if (address < module->base)
      high = middle;
    else if (address >= module->base + module->size)
      low = middle + 1;
    else
      return module;
  }

  return NULL;
}

static ResinStalkerCacheUnit *
resin_stalker_cache_identify_module (ResinStalkerCache * self,
                                   ResinStalkerCacheUnidentifiedModule * module)
{
  guint8 id[RESIN_STALKER_CACHE_UNIT_ID_SIZE];
  ResinStalkerCacheUnit * unit;

  if (!_resin_stalker_cache_module_tracker_identify_module (self->tracker,
      module->base, id))
  {
    module->unidentifiable = TRUE;
    return NULL;
  }

  unit = resin_stalker_cache_claim_unit (self, id, module->base, module->size,
      resin_metal_array_element_at (&self->unidentified_segments,
          module->first_segment),
      module->n_segments);
  resin_stalker_cache_index_loaded_unit (self, unit);
  qsort (self->loaded_segments.data, self->loaded_segments.length,
      sizeof (ResinStalkerCacheLoadedSegment), resin_compare_loaded_segments);
  resin_stalker_cache_mark_duplicates (self, id);

  resin_metal_array_remove_at (&self->unidentified_modules,
      module - (ResinStalkerCacheUnidentifiedModule *)
          self->unidentified_modules.data);

  return unit;
}

static ResinStalkerCacheUnit *
resin_stalker_cache_lookup_unit_by_id (ResinStalkerCache * self,
                                     const guint8 * id)
{
  ResinStalkerCacheUnit * unit;

  for (unit = resin_metal_hash_table_lookup (self->units, id);
      unit != NULL;
      unit = unit->next_copy)
  {
    if (unit->claim == self->claim)
      return unit->duplicated ? NULL : unit;
  }

  return NULL;
}

static void
resin_stalker_cache_identify_remaining_modules (ResinStalkerCache * self)
{
  guint i;

  i = 0;
  while (i != self->unidentified_modules.length)
  {
    ResinStalkerCacheUnidentifiedModule * module =
        resin_metal_array_element_at (&self->unidentified_modules, i);

    if (module->unidentifiable ||
        resin_stalker_cache_identify_module (self, module) == NULL)
    {
      i++;
    }
  }
}

static ResinStalkerCacheFile *
resin_stalker_cache_obtain_file (ResinStalkerCache * self,
                               ResinStalkerCacheRecipe * recipe,
                               const ResinStalkerCacheUnit * unit)
{
  ResinStalkerCacheFile * file;

  file = resin_metal_hash_table_lookup (recipe->files, unit->id);
  if (file != NULL)
    return file;

  file = resin_stalker_cache_file_open (self, recipe, unit);
  resin_metal_hash_table_insert (recipe->files, (gpointer) unit->id, file);

  return file;
}

static gboolean
resin_stalker_cache_format_prefix (ResinStalkerCache * self,
                                 ResinStalkerCacheRecipe * recipe,
                                 const ResinStalkerCacheUnit * unit,
                                 gchar * prefix)
{
  gsize directory_length;
  gchar * cursor;
  guint i;

  directory_length = strlen (self->directory);
  if (directory_length + 1 + (2 * RESIN_STALKER_CACHE_UNIT_ID_SIZE) + 1 +
      RESIN_STALKER_CACHE_RECIPE_NAME_LENGTH + 1 +
      RESIN_STALKER_CACHE_GENERATION_DIGITS +
      sizeof (RESIN_STALKER_CACHE_JOURNAL_SUFFIX) > RESIN_STALKER_CACHE_FS_PATH_MAX)
  {
    return FALSE;
  }

  cursor = prefix;
  memcpy (cursor, self->directory, directory_length);
  cursor += directory_length;
  *cursor++ = G_DIR_SEPARATOR;
  for (i = 0; i != RESIN_STALKER_CACHE_UNIT_ID_SIZE; i++)
  {
    *cursor++ = "0123456789abcdef"[unit->id[i] >> 4];
    *cursor++ = "0123456789abcdef"[unit->id[i] & 0xf];
  }
  *cursor++ = '-';
  memcpy (cursor, recipe->name, RESIN_STALKER_CACHE_RECIPE_NAME_LENGTH);
  cursor += RESIN_STALKER_CACHE_RECIPE_NAME_LENGTH;
  *cursor = '\0';

  return TRUE;
}

static ResinStalkerCacheBlob *
resin_stalker_cache_map_image_file (const gchar * path,
                                  const guint8 * id,
                                  ResinStalkerCacheImageHeader * header)
{
  ResinStalkerCacheFsHandle handle;
  guint64 size;
  gpointer data;
  ResinStalkerCacheBlob * blob;

  handle = _resin_stalker_cache_fs_open (path, RESIN_STALKER_CACHE_FS_EXECUTE);
  if (handle == RESIN_STALKER_CACHE_FS_INVALID_HANDLE)
    return NULL;

  data = NULL;
  if (_resin_stalker_cache_fs_query_size (handle, &size) &&
      size != 0 && size <= G_MAXSIZE)
  {
    data = _resin_stalker_cache_fs_map (handle, size);
  }

  if (data == NULL)
  {
    _resin_stalker_cache_fs_close (handle);
    return NULL;
  }

  if (!RESIN_STALKER_CACHE_CONTAINER.find_header (data, size, header) ||
      !resin_stalker_cache_image_header_is_valid (header, size) ||
      memcmp (header->id, id, sizeof (header->id)) != 0)
  {
    _resin_stalker_cache_fs_unmap (data, size);
    _resin_stalker_cache_fs_close (handle);
    return NULL;
  }

  blob = resin_stalker_cache_blob_new_mapping (handle, data, size);
  blob->code_mappable =
      RESIN_STALKER_CACHE_CONTAINER.prepare_mapping (handle, data, size);

  return blob;
}

static gint
resin_compare_loaded_segments (gconstpointer a,
                             gconstpointer b)
{
  const ResinStalkerCacheLoadedSegment * segment_a = a;
  const ResinStalkerCacheLoadedSegment * segment_b = b;

  if (segment_a->start < segment_b->start)
    return -1;
  if (segment_a->start > segment_b->start)
    return 1;
  return 0;
}

static gint
resin_compare_unidentified_modules (gconstpointer a,
                                  gconstpointer b)
{
  const ResinStalkerCacheUnidentifiedModule * module_a = a;
  const ResinStalkerCacheUnidentifiedModule * module_b = b;

  if (module_a->base < module_b->base)
    return -1;
  if (module_a->base > module_b->base)
    return 1;
  return 0;
}

static ResinStalkerCacheUnit *
resin_stalker_cache_claim_unit (ResinStalkerCache * self,
                              const guint8 * id,
                              ResinAddress base,
                              gsize size,
                              const ResinStalkerCacheSegment * segments,
                              guint n_segments)
{
  ResinStalkerCacheUnit * head, * unit, * unclaimed, * last;

  head = resin_metal_hash_table_lookup (self->units, id);

  unclaimed = NULL;
  last = NULL;
  for (unit = head; unit != NULL; unit = unit->next_copy)
  {
    if (unit->claim != self->claim &&
        (unclaimed == NULL || unit->base == base))
    {
      unclaimed = unit;
    }
    last = unit;
  }

  if (unclaimed == NULL)
  {
    unclaimed = resin_internal_calloc (1, sizeof (ResinStalkerCacheUnit));
    memcpy (unclaimed->id, id, sizeof (unclaimed->id));
    if (last != NULL)
      last->next_copy = unclaimed;
    else
      resin_metal_hash_table_insert (self->units, unclaimed->id, unclaimed);
  }

  unclaimed->base = base;
  unclaimed->size = size;
  if (unclaimed->n_segments != n_segments)
  {
    unclaimed->segments = resin_internal_realloc (unclaimed->segments,
        n_segments * sizeof (ResinStalkerCacheSegment));
    unclaimed->n_segments = n_segments;
  }
  memcpy (unclaimed->segments, segments,
      n_segments * sizeof (ResinStalkerCacheSegment));
  unclaimed->claim = self->claim;

  return unclaimed;
}

static void
resin_stalker_cache_mark_duplicates (ResinStalkerCache * self,
                                   const guint8 * id)
{
  ResinStalkerCacheUnit * head, * unit;
  guint n_copies;

  head = resin_metal_hash_table_lookup (self->units, id);

  n_copies = 0;
  for (unit = head; unit != NULL; unit = unit->next_copy)
  {
    if (unit->claim == self->claim)
      n_copies++;
  }

  for (unit = head; unit != NULL; unit = unit->next_copy)
    unit->duplicated = n_copies > 1;
}

static void
resin_stalker_cache_recipe_free (ResinStalkerCacheRecipe * recipe)
{
  resin_metal_hash_table_unref (recipe->files);
  resin_internal_free (recipe->data);
  resin_internal_free (recipe);
}

static ResinStalkerCacheFile *
resin_stalker_cache_file_open (ResinStalkerCache * cache,
                             ResinStalkerCacheRecipe * recipe,
                             const ResinStalkerCacheUnit * unit)
{
  ResinStalkerCacheFile * self;
  ResinStalkerCacheHeadSlot slot;

  self = resin_internal_calloc (1, sizeof (ResinStalkerCacheFile));
  self->cache = cache;
  self->recipe = recipe;
  self->unit = unit;
  self->head = RESIN_STALKER_CACHE_FS_INVALID_HANDLE;
  self->journal = RESIN_STALKER_CACHE_FS_INVALID_HANDLE;
  self->index = resin_cache_key_table_new (NULL);
  self->pending = resin_cache_key_table_new (
      (GDestroyNotify) resin_stalker_cache_blob_unref);

  if (!resin_stalker_cache_format_prefix (cache, recipe, unit, self->prefix))
    return self;

  resin_stalker_cache_file_format_path (self, RESIN_STALKER_CACHE_HEAD_SUFFIX,
      self->path);
  self->head =
      _resin_stalker_cache_fs_open (self->path, RESIN_STALKER_CACHE_FS_UPDATE);
  if (self->head == RESIN_STALKER_CACHE_FS_INVALID_HANDLE)
    return self;

  _resin_stalker_cache_fs_lock (self->head);

  if (!resin_stalker_cache_file_read_head (self, &slot))
    resin_stalker_cache_file_create_head (self, &slot);
  resin_stalker_cache_file_adopt_generation (self, &slot);

  _resin_stalker_cache_fs_unlock (self->head);

  return self;
}

static void
resin_stalker_cache_file_close (ResinStalkerCacheFile * self)
{
  resin_metal_hash_table_unref (self->pending);
  resin_metal_hash_table_unref (self->index);

  if (self->mapping != NULL)
    resin_stalker_cache_blob_unref (self->mapping);

  if (self->journal != RESIN_STALKER_CACHE_FS_INVALID_HANDLE)
    _resin_stalker_cache_fs_close (self->journal);

  if (self->image != NULL)
    resin_stalker_cache_blob_unref (self->image);

  if (self->head != RESIN_STALKER_CACHE_FS_INVALID_HANDLE)
    _resin_stalker_cache_fs_close (self->head);

  resin_internal_free (self);
}

static gboolean
resin_stalker_cache_file_read_head (ResinStalkerCacheFile * self,
                                  ResinStalkerCacheHeadSlot * slot)
{
  gboolean found = FALSE;
  guint i;

  for (i = 0; i != RESIN_STALKER_CACHE_HEAD_N_SLOTS; i++)
  {
    ResinStalkerCacheHeadSlot candidate;

    if (!_resin_stalker_cache_fs_read (self->head, &candidate, sizeof (candidate),
          i * RESIN_STALKER_CACHE_HEAD_SLOT_STRIDE) ||
        !resin_stalker_cache_head_slot_is_valid (&candidate) ||
        (found && candidate.seq <= slot->seq))
    {
      continue;
    }

    *slot = candidate;
    self->current_slot = i;
    found = TRUE;
  }

  return found;
}

static void
resin_stalker_cache_file_create_head (ResinStalkerCacheFile * self,
                                    ResinStalkerCacheHeadSlot * slot)
{
  guint8 * page;

  memset (slot, 0, sizeof (*slot));
  slot->magic = RESIN_STALKER_CACHE_HEAD_MAGIC;
  slot->version = RESIN_STALKER_CACHE_HEAD_VERSION;
  slot->seq = 1;
  resin_stalker_cache_head_slot_seal (slot);

  page = resin_internal_calloc (1, RESIN_STALKER_CACHE_HEAD_SIZE);
  memcpy (page, slot, sizeof (*slot));
  _resin_stalker_cache_fs_write (self->head, page, RESIN_STALKER_CACHE_HEAD_SIZE,
      0);
  resin_internal_free (page);

  self->current_slot = 0;
}

static void
resin_stalker_cache_file_adopt_generation (ResinStalkerCacheFile * self,
                                         const ResinStalkerCacheHeadSlot * slot)
{
  ResinStalkerCacheJournalHeader header;

  self->seq = slot->seq;
  self->generation = slot->generation;
  self->oldest_generation = slot->oldest_generation;

  resin_stalker_cache_file_drop_image (self);
  if (self->generation != 0)
  {
    resin_stalker_cache_file_format_generation_path (self, self->generation,
        RESIN_STALKER_CACHE_IMAGE_SUFFIX, self->path);
    self->image = resin_stalker_cache_map_image_file (self->path, slot->image_id,
        &self->image_header);
  }

  if (self->journal != RESIN_STALKER_CACHE_FS_INVALID_HANDLE)
    _resin_stalker_cache_fs_close (self->journal);
  if (self->mapping != NULL)
  {
    resin_stalker_cache_blob_unref (self->mapping);
    self->mapping = NULL;
  }
  resin_metal_hash_table_remove_all (self->index);
  self->residue_size = 0;
  self->attempted_size = 0;
  self->committed_size = 0;
  self->last_index = 0;
  self->index_depth = 0;

  resin_stalker_cache_file_format_generation_path (self, self->generation,
      RESIN_STALKER_CACHE_JOURNAL_SUFFIX, self->path);
  self->journal =
      _resin_stalker_cache_fs_open (self->path, RESIN_STALKER_CACHE_FS_UPDATE);
  if (self->journal == RESIN_STALKER_CACHE_FS_INVALID_HANDLE)
    return;

  if (!resin_stalker_cache_file_read_journal (self, &header))
    resin_stalker_cache_file_write_initial_journal_header (self);

  if (self->journal != RESIN_STALKER_CACHE_FS_INVALID_HANDLE)
    resin_stalker_cache_file_refresh (self);
}

static void
resin_stalker_cache_file_drop_image (ResinStalkerCacheFile * self)
{
  if (self->image == NULL)
    return;

  resin_stalker_cache_blob_unref (self->image);
  self->image = NULL;
}

static gboolean
resin_stalker_cache_file_read_journal (ResinStalkerCacheFile * self,
                                     ResinStalkerCacheJournalHeader * header)
{
  guint64 size;

  if (!_resin_stalker_cache_fs_query_size (self->journal, &size) ||
      !_resin_stalker_cache_fs_read (self->journal, header, sizeof (*header), 0))
  {
    return FALSE;
  }

  return header->magic == RESIN_STALKER_CACHE_JOURNAL_MAGIC &&
      header->version == RESIN_STALKER_CACHE_JOURNAL_VERSION &&
      header->generation == self->generation &&
      header->residue_size >= sizeof (*header) &&
      header->committed_size >= header->residue_size &&
      header->committed_size <= size &&
      header->committed_size <= G_MAXSIZE &&
      header->last_index < header->committed_size;
}

static void
resin_stalker_cache_file_write_initial_journal_header (ResinStalkerCacheFile * self)
{
  ResinStalkerCacheJournalHeader header;

  resin_stalker_cache_journal_header_init (&header, self->generation,
      sizeof (header), 0);

  if (!_resin_stalker_cache_fs_write (self->journal, &header, sizeof (header), 0))
  {
    _resin_stalker_cache_fs_close (self->journal);
    self->journal = RESIN_STALKER_CACHE_FS_INVALID_HANDLE;
  }
}

static gboolean
resin_stalker_cache_file_refresh (ResinStalkerCacheFile * self)
{
  ResinStalkerCacheJournalHeader header;
  ResinMetalHashTable * fresh_entries;
  ResinMetalHashTableIter iter;
  gpointer key, position;

  if (!resin_stalker_cache_file_read_journal (self, &header))
    return FALSE;

  self->residue_size = header.residue_size;

  if (header.last_index == self->last_index &&
      header.committed_size == self->committed_size)
  {
    return TRUE;
  }

  resin_stalker_cache_file_map (self, header.committed_size);

  fresh_entries = resin_cache_key_table_new (NULL);
  resin_stalker_cache_file_read_index (self, header.last_index, self->last_index,
      fresh_entries, &self->index_depth);

  resin_metal_hash_table_iter_init (&iter, fresh_entries);
  while (resin_metal_hash_table_iter_next (&iter, &key, &position))
  {
    resin_metal_hash_table_insert (self->index, resin_cache_key_copy (key),
        position);
  }

  resin_stalker_cache_file_drop_committed_pending (self, fresh_entries);

  resin_metal_hash_table_unref (fresh_entries);

  self->last_index = header.last_index;

  return TRUE;
}

static void
resin_stalker_cache_file_store (ResinStalkerCacheFile * self,
                              guint64 key,
                              gconstpointer data,
                              gsize size)
{
  ResinStalkerCacheRecord existing;
  gboolean already_stored;

  if (self->journal == RESIN_STALKER_CACHE_FS_INVALID_HANDLE ||
      size > G_MAXUINT32)
  {
    return;
  }

  if (resin_stalker_cache_file_lookup (self, key, &existing))
  {
    already_stored = existing.size == size &&
        memcmp (existing.data, data, size) == 0;
    _resin_stalker_cache_record_release (&existing);

    if (already_stored)
      return;
  }

  resin_metal_hash_table_insert (self->pending, resin_cache_key_new (key),
      resin_stalker_cache_blob_new_copy (data, size));
  self->pending_size += size;

  if (self->pending_size >= RESIN_STALKER_CACHE_FLUSH_THRESHOLD)
    resin_stalker_cache_file_flush (self, FALSE);
}

static gboolean
resin_stalker_cache_file_lookup (ResinStalkerCacheFile * self,
                               guint64 key,
                               ResinStalkerCacheRecord * record)
{
  ResinStalkerCacheBlob * pending;
  guint64 position;
  ResinStalkerCacheEntry entry;

  pending = resin_metal_hash_table_lookup (self->pending,
      resin_cache_key_ref (&key));
  if (pending != NULL)
  {
    record->data = pending->data;
    record->size = pending->size;
    record->blob = resin_stalker_cache_blob_ref (pending);
    return TRUE;
  }

  position = GPOINTER_TO_SIZE (resin_metal_hash_table_lookup (self->index,
      resin_cache_key_ref (&key)));
  if (!resin_stalker_cache_file_read_record (self, key, position, &entry))
    return FALSE;

  record->data = entry.data;
  record->size = entry.size;
  record->blob = resin_stalker_cache_blob_ref (self->mapping);

  return TRUE;
}

static gboolean
resin_stalker_cache_file_read_record (ResinStalkerCacheFile * self,
                                    guint64 key,
                                    guint64 position,
                                    ResinStalkerCacheEntry * entry)
{
  const guint8 * data;
  gsize size;
  const ResinStalkerCacheRecordHeader * header;
  const guint8 * body;

  if (position == 0 || self->mapping == NULL)
    return FALSE;

  data = self->mapping->data;
  size = self->mapping->size;

  if (position % 8 != 0 || position > size ||
      size - position < sizeof (*header))
  {
    return FALSE;
  }

  header = (const ResinStalkerCacheRecordHeader *) (data + position);
  if (header->magic != RESIN_STALKER_CACHE_RECORD_MAGIC || header->key != key ||
      size - position - sizeof (*header) < header->size)
  {
    return FALSE;
  }

  body = (const guint8 *) (header + 1);
  if (resin_compute_checksum (body, header->size) != header->checksum)
    return FALSE;

  entry->key = key;
  entry->data = body;
  entry->size = header->size;
  entry->checksum = header->checksum;

  return TRUE;
}

static void
resin_stalker_cache_file_flush (ResinStalkerCacheFile * self,
                              gboolean build)
{
  ResinStalkerCacheHeadSlot slot;
  gboolean appended;

  if (resin_metal_hash_table_size (self->pending) == 0 &&
      !(build && resin_stalker_cache_file_needs_image (self)))
  {
    return;
  }

  _resin_stalker_cache_fs_lock (self->head);

  if (!resin_stalker_cache_file_read_head (self, &slot))
    goto beach;

  if (slot.generation != self->generation)
    resin_stalker_cache_file_adopt_generation (self, &slot);

  if (self->journal == RESIN_STALKER_CACHE_FS_INVALID_HANDLE ||
      !resin_stalker_cache_file_refresh (self))
  {
    goto beach;
  }

  resin_stalker_cache_file_drop_pending_served_by_image (self);

  appended = resin_metal_hash_table_size (self->pending) != 0 &&
      resin_stalker_cache_file_append_pending (self);

  if (build && (appended || resin_stalker_cache_file_needs_image (self)))
    resin_stalker_cache_file_maybe_build_image (self);

beach:
  _resin_stalker_cache_fs_unlock (self->head);

  resin_stalker_cache_file_clear_pending (self);
}

static gboolean
resin_stalker_cache_file_needs_image (ResinStalkerCacheFile * self)
{
  if (self->journal == RESIN_STALKER_CACHE_FS_INVALID_HANDLE)
    return FALSE;

  if (self->image != NULL)
    return self->image_outdated;

  return resin_stalker_cache_file_warrants_image (self) &&
      self->committed_size != self->attempted_size;
}

static gboolean
resin_stalker_cache_file_warrants_image (ResinStalkerCacheFile * self)
{
  guint64 threshold;

  if (self->image != NULL && self->image_outdated)
    return TRUE;

  threshold = (self->image != NULL)
      ? MIN (self->image_header.payload_size / 8,
          self->cache->image_growth_limit)
      : 0;

  return self->committed_size - self->residue_size >
      MAX (threshold, self->cache->journal_threshold);
}

static void
resin_stalker_cache_file_drop_pending_served_by_image (ResinStalkerCacheFile * self)
{
  const ResinStalkerCacheManifestEntry * live;
  ResinMetalHashTableIter iter;
  gpointer key;
  ResinStalkerCacheBlob * blob;

  if (self->image == NULL)
    return;

  live = resin_stalker_cache_file_get_live_manifest (self);

  resin_metal_hash_table_iter_init (&iter, self->pending);
  while (resin_metal_hash_table_iter_next (&iter, &key, (gpointer *) &blob))
  {
    ResinStalkerCacheEntry entry;

    entry.key = resin_cache_key_get (key);
    entry.checksum = resin_compute_checksum (blob->data, blob->size);

    if (resin_manifest_contains (live, self->image_header.n_live_entries,
        &entry))
    {
      resin_metal_hash_table_iter_remove (&iter);
    }
  }
}

static const ResinStalkerCacheManifestEntry *
resin_stalker_cache_file_get_live_manifest (ResinStalkerCacheFile * self)
{
  return (const ResinStalkerCacheManifestEntry *) ((const guint8 *)
      self->image->data + self->image_header.payload_offset +
      self->image_header.manifest_offset);
}

static gboolean
resin_stalker_cache_file_append_pending (ResinStalkerCacheFile * self)
{
  gboolean appended;
  guint32 depth;
  gboolean write_full_index;
  guint n_entries;
  gsize buffer_size;
  guint8 * buffer, * cursor;
  ResinMetalHashTable * positions;
  guint64 records_position, index_position;
  guint64 commit[2];

  depth = (self->last_index != 0) ? self->index_depth + 1 : 0;
  write_full_index = depth >= RESIN_STALKER_CACHE_INDEX_MAX_DEPTH;
  if (write_full_index)
    depth = 0;

  buffer_size = resin_stalker_cache_file_measure_pending (self, write_full_index,
      &n_entries);
  buffer = resin_internal_malloc (buffer_size);
  positions = resin_cache_key_table_new (NULL);

  records_position = self->committed_size;
  cursor = resin_stalker_cache_file_put_pending (self, buffer, records_position,
      positions);
  index_position = records_position + (cursor - buffer);
  resin_stalker_cache_file_put_index (self, cursor, n_entries, depth, positions,
      write_full_index);

  commit[0] = records_position + buffer_size;
  commit[1] = index_position;

  appended = _resin_stalker_cache_fs_write (self->journal, buffer, buffer_size,
        records_position) &&
      _resin_stalker_cache_fs_write (self->journal, commit, sizeof (commit),
        G_STRUCT_OFFSET (ResinStalkerCacheJournalHeader, committed_size));
  if (appended)
  {
    ResinMetalHashTableIter iter;
    gpointer key, position;

    resin_metal_hash_table_iter_init (&iter, positions);
    while (resin_metal_hash_table_iter_next (&iter, &key, &position))
    {
      resin_metal_hash_table_insert (self->index, resin_cache_key_copy (key),
          position);
    }

    self->last_index = index_position;
    self->index_depth = depth;

    resin_stalker_cache_file_map (self, commit[0]);
  }

  resin_metal_hash_table_unref (positions);
  resin_internal_free (buffer);

  return appended;
}

static void
resin_stalker_cache_file_maybe_build_image (ResinStalkerCacheFile * self)
{
  ResinMetalArray entries;
  ResinStalkerCacheImage image;

  if (!resin_stalker_cache_file_warrants_image (self))
    return;

  resin_metal_array_init (&entries, sizeof (ResinStalkerCacheEntry));
  resin_stalker_cache_file_collect_entries (self, &entries);

  resin_stalker_cache_image_init (&image);
  if (self->image == NULL ||
      !resin_stalker_cache_file_extend_image (self, &entries, &image))
  {
    resin_stalker_cache_image_clear (&image);
    resin_stalker_cache_image_init (&image);

    if (entries.length != 0)
    {
      self->recipe->build_image (self->recipe->data, self->recipe->size,
          self->unit->id, NULL, entries.data, entries.length, &image);
    }
  }
  self->image_outdated = FALSE;
  self->attempted_size = self->committed_size;

  if (image.payload.length != 0)
    resin_stalker_cache_file_publish_image (self, &image, &entries);

  resin_stalker_cache_image_clear (&image);
  resin_metal_array_free (&entries);
}

static gboolean
resin_stalker_cache_file_extend_image (ResinStalkerCacheFile * self,
                                     const ResinMetalArray * entries,
                                     ResinStalkerCacheImage * image)
{
  const ResinStalkerCacheImageHeader * header = &self->image_header;
  const ResinStalkerCacheManifestEntry * live, * dead;
  ResinMetalArray fresh, killed;
  const ResinStalkerCacheEntry * entry;
  ResinStalkerCacheImageBase description;
  gboolean extended;
  guint i;

  live = resin_stalker_cache_file_get_live_manifest (self);
  dead = live + header->n_live_entries;

  resin_metal_array_init (&fresh, sizeof (ResinStalkerCacheEntry));
  resin_metal_array_init (&killed, sizeof (guint64));

  entry = entries->data;
  for (i = 0; i != entries->length; i++, entry++)
  {
    const ResinStalkerCacheManifestEntry * known;

    known = resin_find_manifest_entry (live, header->n_live_entries,
        entry->key);
    if (known != NULL && known->checksum == entry->checksum)
      continue;

    if (known != NULL)
      *((guint64 *) resin_metal_array_append (&killed)) = entry->key;
    else if (resin_manifest_contains (dead, header->n_dead_entries, entry))
      continue;

    *((ResinStalkerCacheEntry *) resin_metal_array_append (&fresh)) = *entry;
  }

  extended = TRUE;

  if (fresh.length != 0 || killed.length != 0)
  {
    qsort (killed.data, killed.length, sizeof (guint64), resin_compare_keys);

    description.payload =
        (const guint8 *) self->image->data + header->payload_offset;
    description.payload_size = header->manifest_offset;
    description.killed_keys = killed.data;
    description.n_killed_keys = killed.length;

    extended = self->recipe->build_image (self->recipe->data,
        self->recipe->size, self->unit->id, &description, fresh.data,
        fresh.length, image);
    if (extended)
    {
      resin_stalker_cache_image_inherit_manifest (image, live,
          header->n_live_entries, dead, header->n_dead_entries, &killed);
    }
  }

  resin_metal_array_free (&killed);
  resin_metal_array_free (&fresh);

  return extended;
}

static void
resin_stalker_cache_file_collect_entries (ResinStalkerCacheFile * self,
                                        ResinMetalArray * entries)
{
  ResinMetalHashTableIter iter;
  gpointer key, position;
  ResinStalkerCacheEntry entry;

  resin_metal_array_ensure_capacity (entries,
      resin_metal_hash_table_size (self->index));

  resin_metal_hash_table_iter_init (&iter, self->index);
  while (resin_metal_hash_table_iter_next (&iter, &key, &position))
  {
    if (!resin_stalker_cache_file_read_record (self, resin_cache_key_get (key),
        GPOINTER_TO_SIZE (position), &entry))
    {
      continue;
    }

    *((ResinStalkerCacheEntry *) resin_metal_array_append (entries)) = entry;
  }

  qsort (entries->data, entries->length, sizeof (ResinStalkerCacheEntry),
      resin_compare_entries_by_position);
}

static gint
resin_compare_entries_by_position (gconstpointer a,
                                 gconstpointer b)
{
  const ResinStalkerCacheEntry * entry_a = a;
  const ResinStalkerCacheEntry * entry_b = b;

  if (entry_a->data < entry_b->data)
    return -1;
  if (entry_a->data > entry_b->data)
    return 1;
  return 0;
}

static void
resin_stalker_cache_file_publish_image (ResinStalkerCacheFile * self,
                                      ResinStalkerCacheImage * image,
                                      const ResinMetalArray * entries)
{
  ResinStalkerCacheHeadSlot slot;

  memset (&slot, 0, sizeof (slot));
  slot.magic = RESIN_STALKER_CACHE_HEAD_MAGIC;
  slot.version = RESIN_STALKER_CACHE_HEAD_VERSION;
  slot.seq = self->seq + 1;
  slot.generation = self->generation + 1;

  if (!resin_stalker_cache_file_write_image (self, slot.generation, image,
        slot.image_id) ||
      !resin_stalker_cache_file_write_residue (self, slot.generation, entries,
        image))
  {
    return;
  }

  slot.oldest_generation = resin_stalker_cache_file_remove_generations (self,
      self->oldest_generation, self->generation);
  resin_stalker_cache_head_slot_seal (&slot);

  if (!_resin_stalker_cache_fs_write (self->head, &slot, sizeof (slot),
      (self->current_slot ^ 1) * RESIN_STALKER_CACHE_HEAD_SLOT_STRIDE))
  {
    return;
  }
  self->current_slot ^= 1;

  _resin_stalker_cache_fs_sync (self->head);

  resin_stalker_cache_file_adopt_generation (self, &slot);

  resin_stalker_cache_file_remove_generations (self, slot.oldest_generation,
      slot.generation);
}

static gboolean
resin_stalker_cache_file_write_image (ResinStalkerCacheFile * self,
                                    guint64 generation,
                                    ResinStalkerCacheImage * image,
                                    guint8 * id)
{
  ResinStalkerCacheImageHeader header;
  const ResinStalkerCacheTarget * target = &self->cache->target;
  ResinMetalArray prefix, suffix;
  guint64 suffix_offset;
  ResinStalkerCacheFsHandle handle;
  gboolean written;

  memset (&header, 0, sizeof (header));
  header.magic = RESIN_STALKER_CACHE_IMAGE_MAGIC;
  header.version = RESIN_STALKER_CACHE_IMAGE_VERSION;
  header.payload_offset = RESIN_STALKER_CACHE_IMAGE_PAYLOAD_OFFSET;
  resin_stalker_cache_image_put_manifest (image, &header);
  header.payload_size = image->payload.length;
  resin_stalker_cache_image_sort_code_markers (image);

  resin_stalker_cache_file_derive_image_id (self, image, target, header.id);
  memcpy (id, header.id, sizeof (header.id));

  resin_metal_array_init (&prefix, sizeof (guint8));
  resin_metal_array_init (&suffix, sizeof (guint8));
  RESIN_STALKER_CACHE_CONTAINER.wrap (image, &header, target, header.id,
      &prefix, &suffix, &suffix_offset);

  resin_stalker_cache_file_format_generation_path (self, generation,
      RESIN_STALKER_CACHE_IMAGE_SUFFIX, self->path);
  handle =
      _resin_stalker_cache_fs_open (self->path, RESIN_STALKER_CACHE_FS_REPLACE);

  written = FALSE;
  if (handle != RESIN_STALKER_CACHE_FS_INVALID_HANDLE)
  {
    written = _resin_stalker_cache_fs_write (handle, prefix.data, prefix.length,
          0) &&
        _resin_stalker_cache_fs_write (handle, image->payload.data,
          image->payload.length, header.payload_offset) &&
        _resin_stalker_cache_fs_write (handle, suffix.data, suffix.length,
          suffix_offset) &&
        _resin_stalker_cache_fs_sync (handle);

    _resin_stalker_cache_fs_close (handle);
  }

  resin_metal_array_free (&suffix);
  resin_metal_array_free (&prefix);

  return written;
}

static void
resin_stalker_cache_file_derive_image_id (ResinStalkerCacheFile * self,
                                        const ResinStalkerCacheImage * image,
                                        const ResinStalkerCacheTarget * target,
                                        guint8 * id)
{
  ResinStalkerCacheImageIdentity identity;
  const ResinStalkerCacheManifestEntry * entries;
  guint64 lanes[RESIN_STALKER_CACHE_IMAGE_ID_LANES];
  guint i;

  memset (&identity, 0, sizeof (identity));
  identity.version = RESIN_STALKER_CACHE_IMAGE_VERSION;
  memcpy (identity.unit_id, self->unit->id, sizeof (identity.unit_id));
  memcpy (identity.recipe, self->recipe->name, sizeof (identity.recipe));
  identity.target = *target;

  entries = image->live_manifest.data;
  for (i = 0; i != image->live_manifest.length; i++)
  {
    guint64 mixed = resin_mix (entries[i].key ^ resin_mix (entries[i].checksum));

    identity.manifest[0] += mixed;
    identity.manifest[1] += resin_mix (mixed ^ entries[i].checksum);
  }

  for (i = 0; i != RESIN_STALKER_CACHE_IMAGE_ID_LANES; i++)
  {
    identity.lane = i;
    lanes[i] = resin_mix (resin_compute_checksum (&identity, sizeof (identity)));
  }

  memcpy (id, lanes, RESIN_STALKER_CACHE_IMAGE_ID_SIZE);
}

static gboolean
resin_stalker_cache_file_write_residue (ResinStalkerCacheFile * self,
                                      guint64 generation,
                                      const ResinMetalArray * entries,
                                      const ResinStalkerCacheImage * image)
{
  const ResinStalkerCacheEntry * entry = entries->data;
  ResinMetalArray residue;
  gsize records_size, size;
  guint8 * buffer, * cursor;
  ResinStalkerCacheIndexEntry * index_entry;
  guint64 index_position;
  guint i;
  ResinStalkerCacheFsHandle handle;
  gboolean written;

  resin_metal_array_init (&residue, sizeof (ResinStalkerCacheEntry));
  records_size = 0;
  for (i = 0; i != entries->length; i++, entry++)
  {
    if (resin_manifest_contains (image->live_manifest.data,
        image->live_manifest.length, entry))
    {
      continue;
    }

    *((ResinStalkerCacheEntry *) resin_metal_array_append (&residue)) = *entry;
    records_size += sizeof (ResinStalkerCacheRecordHeader) +
        resin_pad_size (entry->size);
  }

  index_position = sizeof (ResinStalkerCacheJournalHeader) + records_size;
  size = index_position + sizeof (ResinStalkerCacheIndexHeader) +
      (residue.length * sizeof (ResinStalkerCacheIndexEntry));
  buffer = resin_internal_malloc (size);

  resin_stalker_cache_journal_header_init (
      (ResinStalkerCacheJournalHeader *) buffer, generation, size,
      index_position);

  cursor = buffer + sizeof (ResinStalkerCacheJournalHeader);
  index_entry = (ResinStalkerCacheIndexEntry *) (buffer + index_position +
      sizeof (ResinStalkerCacheIndexHeader));
  entry = residue.data;
  for (i = 0; i != residue.length; i++, entry++)
  {
    index_entry[i].key = entry->key;
    index_entry[i].position = cursor - buffer;
    cursor = resin_put_record (cursor, entry->key, entry->data, entry->size,
        entry->checksum);
  }
  resin_put_index_header (cursor, residue.length, 0, 0);

  resin_stalker_cache_file_format_generation_path (self, generation,
      RESIN_STALKER_CACHE_JOURNAL_SUFFIX, self->path);
  handle =
      _resin_stalker_cache_fs_open (self->path, RESIN_STALKER_CACHE_FS_REPLACE);

  written = FALSE;
  if (handle != RESIN_STALKER_CACHE_FS_INVALID_HANDLE)
  {
    written = _resin_stalker_cache_fs_write (handle, buffer, size, 0) &&
        _resin_stalker_cache_fs_sync (handle);

    _resin_stalker_cache_fs_close (handle);
  }

  resin_internal_free (buffer);
  resin_metal_array_free (&residue);

  return written;
}

static guint64
resin_stalker_cache_file_remove_generations (ResinStalkerCacheFile * self,
                                           guint64 first,
                                           guint64 end)
{
  guint64 oldest, generation;

  oldest = end;
  for (generation = first; generation != end; generation++)
  {
    if (!resin_stalker_cache_file_remove_generation (self, generation) &&
        oldest == end)
    {
      oldest = generation;
    }
  }

  return oldest;
}

static gboolean
resin_stalker_cache_file_remove_generation (ResinStalkerCacheFile * self,
                                          guint64 generation)
{
  gboolean image_removed, journal_removed;

  resin_stalker_cache_file_format_generation_path (self, generation,
      RESIN_STALKER_CACHE_IMAGE_SUFFIX, self->path);
  image_removed = _resin_stalker_cache_fs_remove (self->path);

  resin_stalker_cache_file_format_generation_path (self, generation,
      RESIN_STALKER_CACHE_JOURNAL_SUFFIX, self->path);
  journal_removed = _resin_stalker_cache_fs_remove (self->path);

  return image_removed && journal_removed;
}

static void
resin_stalker_cache_file_format_path (ResinStalkerCacheFile * self,
                                    const gchar * suffix,
                                    gchar * path)
{
  gsize prefix_length = strlen (self->prefix);

  memcpy (path, self->prefix, prefix_length);
  strcpy (path + prefix_length, suffix);
}

static void
resin_stalker_cache_file_format_generation_path (ResinStalkerCacheFile * self,
                                               guint64 generation,
                                               const gchar * suffix,
                                               gchar * path)
{
  gchar digits[RESIN_STALKER_CACHE_GENERATION_DIGITS];
  guint n_digits;
  gchar * cursor;

  n_digits = 0;
  do
  {
    digits[n_digits++] = '0' + (generation % 10);
    generation /= 10;
  }
  while (generation != 0);

  cursor = path + strlen (self->prefix);
  memcpy (path, self->prefix, cursor - path);
  *cursor++ = '.';
  while (n_digits != 0)
    *cursor++ = digits[--n_digits];
  strcpy (cursor, suffix);
}

static void
resin_stalker_cache_file_map (ResinStalkerCacheFile * self,
                            guint64 committed_size)
{
  gpointer data;

  self->committed_size = committed_size;

  if (self->mapping != NULL)
  {
    resin_stalker_cache_blob_unref (self->mapping);
    self->mapping = NULL;
  }

  data = _resin_stalker_cache_fs_map (self->journal, committed_size);
  if (data == NULL)
    return;

  self->mapping = resin_stalker_cache_blob_new_mapping (
      RESIN_STALKER_CACHE_FS_INVALID_HANDLE, data, committed_size);
}

static void
resin_stalker_cache_file_read_index (ResinStalkerCacheFile * self,
                                   guint64 newest,
                                   guint64 known,
                                   ResinMetalHashTable * entries,
                                   guint32 * depth)
{
  gboolean is_newest;
  guint64 position;

  if (self->mapping == NULL)
    return;

  is_newest = TRUE;

  for (position = newest; position > known; )
  {
    const guint8 * data = self->mapping->data;
    const gsize size = self->mapping->size;
    const ResinStalkerCacheIndexHeader * header;
    const ResinStalkerCacheIndexEntry * chunk_entries;
    guint64 entries_size;
    guint i;

    if (position % 8 != 0 || size - position < sizeof (*header))
      break;

    header = (const ResinStalkerCacheIndexHeader *) (data + position);
    if (header->magic != RESIN_STALKER_CACHE_INDEX_MAGIC ||
        header->previous >= position)
    {
      break;
    }

    entries_size = (guint64) header->n_entries * sizeof (*chunk_entries);
    if (size - position - sizeof (*header) < entries_size)
      break;

    chunk_entries = (const ResinStalkerCacheIndexEntry *) (header + 1);
    if (resin_compute_checksum (chunk_entries, entries_size) !=
        header->checksum)
    {
      break;
    }

    if (is_newest)
    {
      *depth = header->depth;
      is_newest = FALSE;
    }

    for (i = 0; i != header->n_entries; i++)
    {
      const guint64 key = chunk_entries[i].key;

      if (!resin_metal_hash_table_contains (entries, resin_cache_key_ref (&key)))
      {
        resin_metal_hash_table_insert (entries, resin_cache_key_new (key),
            GSIZE_TO_POINTER (chunk_entries[i].position));
      }
    }

    if (header->depth == 0)
      break;

    position = header->previous;
  }
}

static void
resin_stalker_cache_file_drop_committed_pending (ResinStalkerCacheFile * self,
                                               ResinMetalHashTable * committed)
{
  ResinMetalHashTableIter iter;
  gpointer key;
  ResinStalkerCacheBlob * blob;
  ResinStalkerCacheEntry entry;

  resin_metal_hash_table_iter_init (&iter, self->pending);
  while (resin_metal_hash_table_iter_next (&iter, &key, (gpointer *) &blob))
  {
    guint64 position = GPOINTER_TO_SIZE (
        resin_metal_hash_table_lookup (committed, key));

    if (resin_stalker_cache_file_read_record (self, resin_cache_key_get (key),
          position, &entry) &&
        entry.size == blob->size &&
        memcmp (entry.data, blob->data, blob->size) == 0)
    {
      resin_metal_hash_table_iter_remove (&iter);
    }
  }
}

static gsize
resin_stalker_cache_file_measure_pending (ResinStalkerCacheFile * self,
                                        gboolean write_full_index,
                                        guint * n_entries)
{
  gsize size = 0;
  ResinMetalHashTableIter iter;
  gpointer key;
  ResinStalkerCacheBlob * blob;

  *n_entries = resin_metal_hash_table_size (self->pending);

  resin_metal_hash_table_iter_init (&iter, self->pending);
  while (resin_metal_hash_table_iter_next (&iter, &key, (gpointer *) &blob))
  {
    size += sizeof (ResinStalkerCacheRecordHeader) +
        resin_pad_size (blob->size);

    if (write_full_index && resin_metal_hash_table_contains (self->index, key))
      (*n_entries)--;
  }

  if (write_full_index)
    *n_entries += resin_metal_hash_table_size (self->index);

  return size + sizeof (ResinStalkerCacheIndexHeader) +
      (*n_entries * sizeof (ResinStalkerCacheIndexEntry));
}

static guint8 *
resin_stalker_cache_file_put_pending (ResinStalkerCacheFile * self,
                                    guint8 * cursor,
                                    guint64 base_position,
                                    ResinMetalHashTable * positions)
{
  guint8 * start = cursor;
  ResinMetalHashTableIter iter;
  gpointer key;
  ResinStalkerCacheBlob * blob;

  resin_metal_hash_table_iter_init (&iter, self->pending);
  while (resin_metal_hash_table_iter_next (&iter, &key, (gpointer *) &blob))
  {
    resin_metal_hash_table_insert (positions, resin_cache_key_copy (key),
        GSIZE_TO_POINTER (base_position + (cursor - start)));

    cursor = resin_put_record (cursor, resin_cache_key_get (key), blob->data,
        blob->size, resin_compute_checksum (blob->data, blob->size));
  }

  return cursor;
}

static void
resin_stalker_cache_file_put_index (ResinStalkerCacheFile * self,
                                  guint8 * cursor,
                                  guint n_entries,
                                  guint32 depth,
                                  ResinMetalHashTable * positions,
                                  gboolean write_full_index)
{
  ResinStalkerCacheIndexEntry * entry = (ResinStalkerCacheIndexEntry *)
      (cursor + sizeof (ResinStalkerCacheIndexHeader));
  ResinMetalHashTableIter iter;
  gpointer key, position;

  resin_metal_hash_table_iter_init (&iter, positions);
  while (resin_metal_hash_table_iter_next (&iter, &key, &position))
  {
    entry->key = resin_cache_key_get (key);
    entry->position = GPOINTER_TO_SIZE (position);
    entry++;
  }

  if (write_full_index)
  {
    resin_metal_hash_table_iter_init (&iter, self->index);
    while (resin_metal_hash_table_iter_next (&iter, &key, &position))
    {
      if (resin_metal_hash_table_contains (positions, key))
        continue;

      entry->key = resin_cache_key_get (key);
      entry->position = GPOINTER_TO_SIZE (position);
      entry++;
    }
  }

  resin_put_index_header (cursor, n_entries,
      write_full_index ? 0 : self->last_index, depth);
}

static void
resin_stalker_cache_file_clear_pending (ResinStalkerCacheFile * self)
{
  resin_metal_hash_table_remove_all (self->pending);
  self->pending_size = 0;
}

static void
resin_stalker_cache_head_slot_seal (ResinStalkerCacheHeadSlot * self)
{
  self->checksum = resin_compute_checksum (self,
      G_STRUCT_OFFSET (ResinStalkerCacheHeadSlot, checksum));
}

static gboolean
resin_stalker_cache_head_slot_is_valid (const ResinStalkerCacheHeadSlot * self)
{
  return self->magic == RESIN_STALKER_CACHE_HEAD_MAGIC &&
      self->version == RESIN_STALKER_CACHE_HEAD_VERSION &&
      self->checksum == resin_compute_checksum (self,
        G_STRUCT_OFFSET (ResinStalkerCacheHeadSlot, checksum));
}

static void
resin_stalker_cache_journal_header_init (ResinStalkerCacheJournalHeader * self,
                                       guint64 generation,
                                       guint64 committed_size,
                                       guint64 last_index)
{
  self->magic = RESIN_STALKER_CACHE_JOURNAL_MAGIC;
  self->version = RESIN_STALKER_CACHE_JOURNAL_VERSION;
  self->generation = generation;
  self->residue_size = committed_size;
  self->committed_size = committed_size;
  self->last_index = last_index;
}

static ResinMetalHashTable *
resin_cache_key_table_new (GDestroyNotify value_destroy)
{
#if GLIB_SIZEOF_VOID_P == 8
  return resin_metal_hash_table_new_full (NULL, NULL, NULL, value_destroy);
#else
  return resin_metal_hash_table_new_full (resin_cache_key_hash,
      resin_cache_key_equal, resin_internal_free, value_destroy);
#endif
}

static gpointer
resin_cache_key_new (guint64 key)
{
#if GLIB_SIZEOF_VOID_P == 8
  return GSIZE_TO_POINTER (key);
#else
  guint64 * boxed;

  boxed = resin_internal_malloc (sizeof (guint64));
  *boxed = key;

  return boxed;
#endif
}

static gpointer
resin_cache_key_copy (gconstpointer key)
{
  return resin_cache_key_new (resin_cache_key_get (key));
}

static gconstpointer
resin_cache_key_ref (const guint64 * key)
{
#if GLIB_SIZEOF_VOID_P == 8
  return GSIZE_TO_POINTER (*key);
#else
  return key;
#endif
}

static guint64
resin_cache_key_get (gconstpointer key)
{
#if GLIB_SIZEOF_VOID_P == 8
  return GPOINTER_TO_SIZE (key);
#else
  return *((const guint64 *) key);
#endif
}

#if GLIB_SIZEOF_VOID_P == 4

static guint
resin_cache_key_hash (gconstpointer key)
{
  const guint64 value = resin_cache_key_get (key);

  return (guint) (value ^ (value >> 32));
}

static gboolean
resin_cache_key_equal (gconstpointer a,
                     gconstpointer b)
{
  return resin_cache_key_get (a) == resin_cache_key_get (b);
}

#endif

static guint8 *
resin_put_record (guint8 * cursor,
                guint64 key,
                gconstpointer data,
                gsize size,
                guint64 checksum)
{
  ResinStalkerCacheRecordHeader * header = (ResinStalkerCacheRecordHeader *) cursor;
  gsize padded_size = resin_pad_size (size);

  header->magic = RESIN_STALKER_CACHE_RECORD_MAGIC;
  header->size = size;
  header->key = key;
  header->checksum = checksum;
  cursor += sizeof (*header);

  memcpy (cursor, data, size);
  memset (cursor + size, 0, padded_size - size);

  return cursor + padded_size;
}

static void
resin_put_index_header (guint8 * cursor,
                      guint n_entries,
                      guint64 previous,
                      guint32 depth)
{
  ResinStalkerCacheIndexHeader * header = (ResinStalkerCacheIndexHeader *) cursor;

  header->magic = RESIN_STALKER_CACHE_INDEX_MAGIC;
  header->n_entries = n_entries;
  header->previous = previous;
  header->depth = depth;
  header->padding = 0;
  header->checksum = resin_compute_checksum (header + 1,
      n_entries * sizeof (ResinStalkerCacheIndexEntry));
}

static void
resin_stalker_cache_image_init (ResinStalkerCacheImage * image)
{
  image->cpu_type = RESIN_CPU_INVALID;
  resin_metal_array_init (&image->payload, sizeof (guint8));
  image->code.offset = 0;
  image->code.size = 0;
  resin_metal_array_init (&image->tables, sizeof (ResinStalkerCacheImageTable));
  resin_metal_array_init (&image->function_starts, sizeof (guint32));
  resin_metal_array_init (&image->data_in_code,
      sizeof (ResinStalkerCacheImageData));
  resin_metal_array_init (&image->thumb_code,
      sizeof (ResinStalkerCacheImageRange));
  resin_metal_array_init (&image->live_manifest,
      sizeof (ResinStalkerCacheManifestEntry));
  resin_metal_array_init (&image->dead_manifest,
      sizeof (ResinStalkerCacheManifestEntry));
}

void
_resin_stalker_cache_image_add_table (ResinStalkerCacheImage * self,
                                    const gchar * name,
                                    guint32 offset,
                                    guint32 size)
{
  ResinStalkerCacheImageTable * table;

  table = resin_metal_array_append (&self->tables);
  table->name = name;
  table->range.offset = offset;
  table->range.size = size;
}

void
_resin_stalker_cache_image_add_function_start (ResinStalkerCacheImage * self,
                                             guint32 offset)
{
  *((guint32 *) resin_metal_array_append (&self->function_starts)) = offset;
}

void
_resin_stalker_cache_image_add_data_in_code (ResinStalkerCacheImage * self,
                                           ResinStalkerCacheImageDataKind kind,
                                           guint32 offset,
                                           guint32 size)
{
  ResinStalkerCacheImageData * data;

  if (size == 0)
    return;

  data = resin_metal_array_append (&self->data_in_code);
  data->kind = kind;
  data->range.offset = offset;
  data->range.size = size;
}

void
_resin_stalker_cache_image_add_thumb_code (ResinStalkerCacheImage * self,
                                         guint32 offset,
                                         guint32 size)
{
  ResinStalkerCacheImageRange * range;

  if (size == 0)
    return;

  range = resin_metal_array_append (&self->thumb_code);
  range->offset = offset;
  range->size = size;
}

void
_resin_stalker_cache_image_add_manifest_entry (ResinStalkerCacheImage * self,
                                             guint64 key,
                                             guint64 checksum,
                                             gboolean dead)
{
  ResinStalkerCacheManifestEntry * entry;

  entry = resin_metal_array_append (
      dead ? &self->dead_manifest : &self->live_manifest);
  entry->key = key;
  entry->checksum = checksum;
}

static void
resin_stalker_cache_image_put_manifest (ResinStalkerCacheImage * self,
                                      ResinStalkerCacheImageHeader * header)
{
  gsize live_size, dead_size;
  guint8 * manifest;

  qsort (self->live_manifest.data, self->live_manifest.length,
      sizeof (ResinStalkerCacheManifestEntry), resin_compare_manifest_entries);
  qsort (self->dead_manifest.data, self->dead_manifest.length,
      sizeof (ResinStalkerCacheManifestEntry), resin_compare_manifest_entries);

  live_size = self->live_manifest.length *
      sizeof (ResinStalkerCacheManifestEntry);
  dead_size = self->dead_manifest.length *
      sizeof (ResinStalkerCacheManifestEntry);

  header->manifest_offset = RESIN_ALIGN_SIZE (self->payload.length, 8);
  header->n_live_entries = self->live_manifest.length;
  header->n_dead_entries = self->dead_manifest.length;

  resin_metal_array_ensure_capacity (&self->payload,
      header->manifest_offset + live_size + dead_size);
  memset ((guint8 *) self->payload.data + self->payload.length, 0,
      header->manifest_offset - self->payload.length);
  self->payload.length = header->manifest_offset + live_size + dead_size;

  manifest = (guint8 *) self->payload.data + header->manifest_offset;
  memcpy (manifest, self->live_manifest.data, live_size);
  memcpy (manifest + live_size, self->dead_manifest.data, dead_size);

  _resin_stalker_cache_image_add_table (self, "manifest",
      header->manifest_offset, live_size + dead_size);
}

static gint
resin_compare_manifest_entries (gconstpointer a,
                              gconstpointer b)
{
  const ResinStalkerCacheManifestEntry * entry_a = a;
  const ResinStalkerCacheManifestEntry * entry_b = b;

  if (entry_a->key < entry_b->key)
    return -1;
  if (entry_a->key > entry_b->key)
    return 1;
  return 0;
}

static const ResinStalkerCacheManifestEntry *
resin_find_manifest_entry (const ResinStalkerCacheManifestEntry * entries,
                         guint n_entries,
                         guint64 key)
{
  guint index;

  index = resin_find_first_manifest_entry (entries, n_entries, key);
  if (index == n_entries || entries[index].key != key)
    return NULL;

  return &entries[index];
}

static gboolean
resin_manifest_contains (const ResinStalkerCacheManifestEntry * entries,
                       guint n_entries,
                       const ResinStalkerCacheEntry * entry)
{
  guint i;

  for (i = resin_find_first_manifest_entry (entries, n_entries, entry->key);
      i != n_entries && entries[i].key == entry->key;
      i++)
  {
    if (entries[i].checksum == entry->checksum)
      return TRUE;
  }

  return FALSE;
}

static guint
resin_find_first_manifest_entry (const ResinStalkerCacheManifestEntry * entries,
                               guint n_entries,
                               guint64 key)
{
  guint low, high;

  low = 0;
  high = n_entries;
  while (low != high)
  {
    guint middle = low + ((high - low) / 2);

    if (entries[middle].key < key)
      low = middle + 1;
    else
      high = middle;
  }

  return low;
}

static void
resin_stalker_cache_image_inherit_manifest (
    ResinStalkerCacheImage * self,
    const ResinStalkerCacheManifestEntry * live,
    guint n_live,
    const ResinStalkerCacheManifestEntry * dead,
    guint n_dead,
    const ResinMetalArray * killed)
{
  const guint64 * killed_keys = killed->data;
  guint i, j;

  j = 0;
  for (i = 0; i != n_live; i++)
  {
    const ResinStalkerCacheManifestEntry * entry = &live[i];
    gboolean was_killed;

    while (j != killed->length && killed_keys[j] < entry->key)
      j++;
    was_killed = j != killed->length && killed_keys[j] == entry->key;

    _resin_stalker_cache_image_add_manifest_entry (self, entry->key,
        entry->checksum, was_killed);
  }

  for (i = 0; i != n_dead; i++)
  {
    _resin_stalker_cache_image_add_manifest_entry (self, dead[i].key,
        dead[i].checksum, TRUE);
  }
}

static gint
resin_compare_keys (gconstpointer a,
                  gconstpointer b)
{
  guint64 key_a = *((const guint64 *) a);
  guint64 key_b = *((const guint64 *) b);

  if (key_a < key_b)
    return -1;
  if (key_a > key_b)
    return 1;
  return 0;
}

static void
resin_stalker_cache_image_sort_code_markers (ResinStalkerCacheImage * self)
{
  qsort (self->function_starts.data, self->function_starts.length,
      sizeof (guint32), resin_compare_function_starts);
  qsort (self->data_in_code.data, self->data_in_code.length,
      sizeof (ResinStalkerCacheImageData), resin_compare_image_data);
  qsort (self->thumb_code.data, self->thumb_code.length,
      sizeof (ResinStalkerCacheImageRange), resin_compare_image_ranges);
}

static gint
resin_compare_function_starts (gconstpointer a,
                             gconstpointer b)
{
  guint32 start_a = *((const guint32 *) a);
  guint32 start_b = *((const guint32 *) b);

  if (start_a < start_b)
    return -1;
  if (start_a > start_b)
    return 1;
  return 0;
}

static gint
resin_compare_image_data (gconstpointer a,
                        gconstpointer b)
{
  const ResinStalkerCacheImageData * data_a = a;
  const ResinStalkerCacheImageData * data_b = b;

  if (data_a->range.offset < data_b->range.offset)
    return -1;
  if (data_a->range.offset > data_b->range.offset)
    return 1;
  return 0;
}

static gint
resin_compare_image_ranges (gconstpointer a,
                          gconstpointer b)
{
  const ResinStalkerCacheImageRange * range_a = a;
  const ResinStalkerCacheImageRange * range_b = b;

  if (range_a->offset < range_b->offset)
    return -1;
  if (range_a->offset > range_b->offset)
    return 1;
  return 0;
}

static void
resin_stalker_cache_image_clear (ResinStalkerCacheImage * image)
{
  resin_metal_array_free (&image->dead_manifest);
  resin_metal_array_free (&image->live_manifest);
  resin_metal_array_free (&image->thumb_code);
  resin_metal_array_free (&image->data_in_code);
  resin_metal_array_free (&image->function_starts);
  resin_metal_array_free (&image->tables);
  resin_metal_array_free (&image->payload);
}

static gboolean
resin_stalker_cache_image_header_is_valid (
    const ResinStalkerCacheImageHeader * header,
    guint64 file_size)
{
  return header->magic == RESIN_STALKER_CACHE_IMAGE_MAGIC &&
      header->version == RESIN_STALKER_CACHE_IMAGE_VERSION &&
      header->payload_offset <= file_size &&
      header->payload_size <= file_size - header->payload_offset &&
      header->manifest_offset % 8 == 0 &&
      header->manifest_offset <= header->payload_size &&
      ((guint64) header->n_live_entries + header->n_dead_entries) *
        sizeof (ResinStalkerCacheManifestEntry) <=
        header->payload_size - header->manifest_offset;
}

static ResinStalkerCacheBlob *
resin_stalker_cache_blob_new_copy (gconstpointer data,
                                 gsize size)
{
  ResinStalkerCacheBlob * blob;

  blob = resin_internal_malloc (sizeof (ResinStalkerCacheBlob) + size);
  blob->ref_count = 1;
  blob->is_mapped = FALSE;
  blob->data = blob + 1;
  blob->size = size;
  blob->handle = RESIN_STALKER_CACHE_FS_INVALID_HANDLE;
  blob->code_mappable = FALSE;
  memcpy (blob->data, data, size);

  return blob;
}

static ResinStalkerCacheBlob *
resin_stalker_cache_blob_new_mapping (ResinStalkerCacheFsHandle handle,
                                    gpointer data,
                                    gsize size)
{
  ResinStalkerCacheBlob * blob;

  blob = resin_internal_malloc (sizeof (ResinStalkerCacheBlob));
  blob->ref_count = 1;
  blob->is_mapped = TRUE;
  blob->data = data;
  blob->size = size;
  blob->handle = handle;
  blob->code_mappable = FALSE;

  return blob;
}

static ResinStalkerCacheBlob *
resin_stalker_cache_blob_ref (ResinStalkerCacheBlob * blob)
{
  g_atomic_int_inc (&blob->ref_count);

  return blob;
}

static void
resin_stalker_cache_blob_unref (ResinStalkerCacheBlob * blob)
{
  if (!g_atomic_int_dec_and_test (&blob->ref_count))
    return;

  if (blob->is_mapped)
    _resin_stalker_cache_fs_unmap (blob->data, blob->size);
  if (blob->handle != RESIN_STALKER_CACHE_FS_INVALID_HANDLE)
    _resin_stalker_cache_fs_close (blob->handle);

  resin_internal_free (blob);
}

void
_resin_stalker_cache_hash_identity (gconstpointer identity,
                                  gsize size,
                                  guint8 * id)
{
  const guint8 * bytes = identity;
  guint64 h1 = 0;
  guint64 h2 = 0;
  gsize offset;

  for (offset = 0; offset < size; offset += sizeof (guint64[2]))
  {
    guint64 words[2] = { 0, 0 };

    memcpy (words, bytes + offset, MIN (size - offset, sizeof (words)));

    h1 ^= resin_rotate_left (words[0] * RESIN_STALKER_CACHE_IDENTITY_C1, 31) *
        RESIN_STALKER_CACHE_IDENTITY_C2;
    h1 = (resin_rotate_left (h1, 27) + h2) * 5 + 0x52dce729;

    h2 ^= resin_rotate_left (words[1] * RESIN_STALKER_CACHE_IDENTITY_C2, 33) *
        RESIN_STALKER_CACHE_IDENTITY_C1;
    h2 = (resin_rotate_left (h2, 31) + h1) * 5 + 0x38495ab5;
  }

  h1 ^= size;
  h2 ^= size;

  h1 += h2;
  h2 += h1;

  h1 = resin_mix (h1);
  h2 = resin_mix (h2);

  h1 += h2;
  h2 += h1;

  memcpy (id, &h1, sizeof (h1));
  memcpy (id + sizeof (h1), &h2, sizeof (h2));
}

static guint64
resin_rotate_left (guint64 value,
                 guint n)
{
  return (value << n) | (value >> (64 - n));
}

static guint64
resin_compute_checksum (gconstpointer data,
                      gsize size)
{
  const guint8 * cursor = data;
  const guint8 * end = cursor + size;
  guint64 hash = G_GUINT64_CONSTANT (0xcbf29ce484222325);
  const guint64 prime = G_GUINT64_CONSTANT (0x100000001b3);

  for (; end - cursor >= 8; cursor += 8)
  {
    guint64 word;

    memcpy (&word, cursor, sizeof (word));
    hash = (hash ^ word) * prime;
    hash ^= hash >> 29;
  }

  for (; cursor != end; cursor++)
    hash = (hash ^ *cursor) * prime;

  return hash ^ size;
}

static guint64
resin_mix (guint64 value)
{
  value ^= value >> 33;
  value *= G_GUINT64_CONSTANT (0xff51afd7ed558ccd);
  value ^= value >> 33;
  value *= G_GUINT64_CONSTANT (0xc4ceb9fe1a85ec53);
  value ^= value >> 33;

  return value;
}

static gsize
resin_pad_size (gsize size)
{
  return (size + 7) & ~((gsize) 7);
}
