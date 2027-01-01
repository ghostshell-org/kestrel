/*
 * Copyright (C) 2026 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#include "resinstalkercache-priv.h"

#include "resin/resinbarebone.h"

#define RESIN_MODULE_DIGEST_INITIAL G_GUINT64_CONSTANT (0xcbf29ce484222325)
#define RESIN_MODULE_DIGEST_PRIME   G_GUINT64_CONSTANT (0x100000001b3)

typedef struct _ResinModuleMeasurement ResinModuleMeasurement;
typedef struct _ResinEmitCacheModulesContext ResinEmitCacheModulesContext;

struct _ResinModuleMeasurement
{
  guint count;
  guint64 digest;
};

struct _ResinStalkerCacheModuleTracker
{
  ResinModuleMeasurement measurement;
};

struct _ResinEmitCacheModulesContext
{
  ResinFoundStalkerCacheModuleFunc func;
  gpointer user_data;
  ResinModuleMeasurement measurement;
};

static void resin_measure_modules (ResinModuleMeasurement * measurement);
static gboolean resin_measure_module (ResinModule * module, gpointer user_data);
static void resin_module_measurement_init (ResinModuleMeasurement * self);
static void resin_module_measurement_add (ResinModuleMeasurement * self,
    ResinModule * module);
static gboolean resin_emit_cache_module (ResinModule * module, gpointer user_data);
static void resin_describe_module (ResinModule * module, guint8 * id,
    ResinStalkerCacheSegment * segment, ResinStalkerCacheModule * cache_module);
static gboolean resin_identify_module (ResinModule * module, guint8 * id);

ResinStalkerCacheModuleTracker *
_resin_stalker_cache_module_tracker_new (void)
{
  return g_new0 (ResinStalkerCacheModuleTracker, 1);
}

void
_resin_stalker_cache_module_tracker_free (ResinStalkerCacheModuleTracker * self)
{
  g_free (self);
}

gboolean
_resin_stalker_cache_module_tracker_has_changed (
    ResinStalkerCacheModuleTracker * self)
{
  ResinModuleMeasurement measurement;

  resin_measure_modules (&measurement);

  return measurement.count != self->measurement.count ||
      measurement.digest != self->measurement.digest;
}

static void
resin_measure_modules (ResinModuleMeasurement * measurement)
{
  resin_module_measurement_init (measurement);
  resin_process_enumerate_modules (resin_measure_module, measurement);
}

static gboolean
resin_measure_module (ResinModule * module,
                    gpointer user_data)
{
  ResinModuleMeasurement * measurement = user_data;

  resin_module_measurement_add (measurement, module);

  return TRUE;
}

static void
resin_module_measurement_init (ResinModuleMeasurement * self)
{
  self->count = 0;
  self->digest = RESIN_MODULE_DIGEST_INITIAL;
}

static void
resin_module_measurement_add (ResinModuleMeasurement * self,
                            ResinModule * module)
{
  const ResinMemoryRange * range = resin_module_get_range (module);

  self->count++;
  self->digest = (self->digest ^ RESIN_ADDRESS (module)) *
      RESIN_MODULE_DIGEST_PRIME;
  self->digest = (self->digest ^ range->base_address) *
      RESIN_MODULE_DIGEST_PRIME;
  self->digest = (self->digest ^ range->size) * RESIN_MODULE_DIGEST_PRIME;
}

gboolean
_resin_stalker_cache_module_tracker_enumerate_modules (
    ResinStalkerCacheModuleTracker * self,
    ResinFoundStalkerCacheModuleFunc func,
    gpointer user_data)
{
  ResinEmitCacheModulesContext ctx;

  ctx.func = func;
  ctx.user_data = user_data;
  resin_module_measurement_init (&ctx.measurement);

  resin_process_enumerate_modules (resin_emit_cache_module, &ctx);

  self->measurement = ctx.measurement;

  return TRUE;
}

static gboolean
resin_emit_cache_module (ResinModule * module,
                       gpointer user_data)
{
  ResinEmitCacheModulesContext * ctx = user_data;
  guint8 id[RESIN_STALKER_CACHE_UNIT_ID_SIZE];
  ResinStalkerCacheSegment segment;
  ResinStalkerCacheModule cache_module;

  resin_describe_module (module, id, &segment, &cache_module);
  ctx->func (&cache_module, ctx->user_data);

  resin_module_measurement_add (&ctx->measurement, module);

  return TRUE;
}

static void
resin_describe_module (ResinModule * module,
                     guint8 * id,
                     ResinStalkerCacheSegment * segment,
                     ResinStalkerCacheModule * cache_module)
{
  const ResinMemoryRange * range = resin_module_get_range (module);

  segment->offset = 0;
  segment->size = range->size;

  cache_module->id = resin_identify_module (module, id) ? id : NULL;
  cache_module->base = range->base_address;
  cache_module->size = range->size;
  cache_module->segments = segment;
  cache_module->n_segments = 1;
}

static gboolean
resin_identify_module (ResinModule * module,
                     guint8 * id)
{
  GBytes * identity;
  gconstpointer data;
  gsize size;

  identity = resin_barebone_query_module_identity (module);
  if (identity == NULL)
    return FALSE;

  data = g_bytes_get_data (identity, &size);
  _resin_stalker_cache_hash_identity (data, size, id);

  g_bytes_unref (identity);

  return TRUE;
}

gboolean
_resin_stalker_cache_module_tracker_identify_module (
    ResinStalkerCacheModuleTracker * self,
    ResinAddress base,
    guint8 * id)
{
  ResinModule * module;
  gboolean identified;

  module = resin_process_find_module_by_address (base);
  if (module == NULL)
    return FALSE;

  identified = resin_identify_module (module, id);

  g_object_unref (module);

  return identified;
}

gboolean
_resin_stalker_cache_describe_own_module (ResinFoundStalkerCacheModuleFunc func,
                                        gpointer user_data)
{
  ResinModule * module;
  guint8 id[RESIN_STALKER_CACHE_UNIT_ID_SIZE];
  ResinStalkerCacheSegment segment;
  ResinStalkerCacheModule cache_module;

  module = resin_process_find_module_by_address (RESIN_ADDRESS (
      RESIN_FUNCPTR_TO_POINTER (_resin_stalker_cache_describe_own_module)));
  if (module == NULL)
    return FALSE;

  resin_describe_module (module, id, &segment, &cache_module);

  g_object_unref (module);

  if (cache_module.id == NULL)
    return FALSE;

  func (&cache_module, user_data);

  return TRUE;
}

void
_resin_stalker_cache_query_target (ResinStalkerCacheTarget * target)
{
  target->os = resin_process_get_native_os ();
  target->os_version = 0;
  target->page_size = resin_query_page_size ();
}

gboolean
_resin_stalker_cache_fs_check_support (GError ** error)
{
  if (resin_barebone_query_file_ops () != NULL)
    return TRUE;

  g_set_error (error, RESIN_ERROR, RESIN_ERROR_NOT_SUPPORTED,
      "Stalker's code cache is unavailable in this process: no file "
      "operations were provided through resin_barebone_query_file_ops()");
  return FALSE;
}

ResinStalkerCacheFsHandle
_resin_stalker_cache_fs_open (const gchar * path,
                            ResinStalkerCacheFsMode mode)
{
  ResinBareboneFileMode file_mode;

  switch (mode)
  {
    case RESIN_STALKER_CACHE_FS_READ:
    case RESIN_STALKER_CACHE_FS_EXECUTE:
      file_mode = RESIN_BAREBONE_FILE_READ;
      break;
    case RESIN_STALKER_CACHE_FS_UPDATE:
      file_mode = RESIN_BAREBONE_FILE_UPDATE;
      break;
    case RESIN_STALKER_CACHE_FS_REPLACE:
    default:
      file_mode = RESIN_BAREBONE_FILE_REPLACE;
      break;
  }

  return resin_barebone_query_file_ops ()->open (path, file_mode);
}

void
_resin_stalker_cache_fs_close (ResinStalkerCacheFsHandle handle)
{
  resin_barebone_query_file_ops ()->close (handle);
}

void
_resin_stalker_cache_fs_lock (ResinStalkerCacheFsHandle handle)
{
  resin_barebone_query_file_ops ()->lock (handle);
}

void
_resin_stalker_cache_fs_unlock (ResinStalkerCacheFsHandle handle)
{
  resin_barebone_query_file_ops ()->unlock (handle);
}

gboolean
_resin_stalker_cache_fs_read (ResinStalkerCacheFsHandle handle,
                            gpointer buffer,
                            gsize size,
                            guint64 offset)
{
  return resin_barebone_query_file_ops ()->read (handle, buffer, size, offset);
}

gboolean
_resin_stalker_cache_fs_write (ResinStalkerCacheFsHandle handle,
                             gconstpointer buffer,
                             gsize size,
                             guint64 offset)
{
  return resin_barebone_query_file_ops ()->write (handle, buffer, size, offset);
}

gboolean
_resin_stalker_cache_fs_query_size (ResinStalkerCacheFsHandle handle,
                                  guint64 * size)
{
  return resin_barebone_query_file_ops ()->query_size (handle, size);
}

gpointer
_resin_stalker_cache_fs_map (ResinStalkerCacheFsHandle handle,
                           gsize size)
{
  gpointer data;

  data = resin_memory_allocate (NULL, size, resin_query_page_size (),
      RESIN_PAGE_RW);
  if (data == NULL)
    return NULL;

  if (!_resin_stalker_cache_fs_read (handle, data, size, 0))
  {
    resin_memory_free (data, size);
    return NULL;
  }

  return data;
}

void
_resin_stalker_cache_fs_unmap (gpointer data,
                             gsize size)
{
  resin_memory_free (data, size);
}

gpointer
_resin_stalker_cache_fs_map_private (ResinStalkerCacheFsHandle handle,
                                   guint64 offset,
                                   gsize size,
                                   gpointer address,
                                   ResinStalkerCacheView * view)
{
  view->base = NULL;
  view->size = 0;

  return NULL;
}

gboolean
_resin_stalker_cache_fs_protect (gpointer address,
                               gsize size,
                               ResinStalkerCacheFsAccess access)
{
  return resin_try_mprotect (address, size,
      (access == RESIN_STALKER_CACHE_FS_CODE) ? RESIN_PAGE_RX : RESIN_PAGE_RW);
}

void
_resin_stalker_cache_fs_patch_code (gpointer page,
                                  gsize page_size,
                                  const ResinStalkerCacheCodePatch * patches,
                                  guint n_patches)
{
  guint i;

  resin_mprotect (page, page_size, RESIN_PAGE_RWX);
  for (i = 0; i != n_patches; i++)
    g_atomic_int_set ((gint *) patches[i].location, patches[i].value);
  resin_mprotect (page, page_size, RESIN_PAGE_RX);
  resin_clear_cache (page, page_size);
}

gboolean
_resin_stalker_cache_fs_sync (ResinStalkerCacheFsHandle handle)
{
  return resin_barebone_query_file_ops ()->sync (handle);
}

gboolean
_resin_stalker_cache_fs_remove (const gchar * path)
{
  return resin_barebone_query_file_ops ()->remove (path);
}

G_GNUC_WEAK GBytes *
resin_barebone_query_module_identity (ResinModule * module)
{
  return NULL;
}

G_GNUC_WEAK const ResinBareboneFileOps *
resin_barebone_query_file_ops (void)
{
  return NULL;
}
