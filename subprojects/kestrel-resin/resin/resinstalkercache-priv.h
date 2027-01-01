/*
 * Copyright (C) 2026 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#ifndef __RESIN_STALKER_CACHE_PRIV_H__
#define __RESIN_STALKER_CACHE_PRIV_H__

#include "resinprocess.h"
#include "resinstalkercache.h"

#ifndef HAVE_WINDOWS
# include <limits.h>
#endif

#define RESIN_STALKER_CACHE_IMAGE_ID_SIZE 16
#if defined (HAVE_WINDOWS)
# define RESIN_STALKER_CACHE_FS_INVALID_HANDLE GSIZE_TO_POINTER (G_MAXSIZE)
# define RESIN_STALKER_CACHE_FS_UTF16_PATH_MAX 260
# define RESIN_STALKER_CACHE_FS_PATH_MAX (3 * RESIN_STALKER_CACHE_FS_UTF16_PATH_MAX)
#elif defined (G_OS_NONE)
# define RESIN_STALKER_CACHE_FS_INVALID_HANDLE NULL
# define RESIN_STALKER_CACHE_FS_PATH_MAX PATH_MAX
#else
# define RESIN_STALKER_CACHE_FS_INVALID_HANDLE -1
# define RESIN_STALKER_CACHE_FS_PATH_MAX PATH_MAX
#endif

G_BEGIN_DECLS

typedef struct _ResinStalkerCacheModuleTracker ResinStalkerCacheModuleTracker;
typedef struct _ResinStalkerCacheModule ResinStalkerCacheModule;
typedef void (* ResinFoundStalkerCacheModuleFunc) (
    const ResinStalkerCacheModule * module, gpointer user_data);
typedef struct _ResinStalkerCacheTarget ResinStalkerCacheTarget;
typedef struct _ResinStalkerCacheImageHeader ResinStalkerCacheImageHeader;
typedef struct _ResinStalkerCacheContainer ResinStalkerCacheContainer;
typedef struct _ResinStalkerCacheCodePatch ResinStalkerCacheCodePatch;
#if defined (HAVE_WINDOWS) || defined (G_OS_NONE)
typedef gpointer ResinStalkerCacheFsHandle;
#else
typedef gint ResinStalkerCacheFsHandle;
#endif
typedef enum _ResinStalkerCacheFsMode ResinStalkerCacheFsMode;
typedef enum _ResinStalkerCacheFsAccess ResinStalkerCacheFsAccess;

struct _ResinStalkerCacheModule
{
  const guint8 * id;
  ResinAddress base;
  gsize size;
  const ResinStalkerCacheSegment * segments;
  guint n_segments;
};

struct _ResinStalkerCacheTarget
{
  ResinOS os;
  guint32 os_version;
  guint32 page_size;
};

struct _ResinStalkerCacheImageHeader
{
  guint32 magic;
  guint32 version;
  guint64 payload_offset;
  guint64 payload_size;
  guint64 manifest_offset;
  guint32 n_live_entries;
  guint32 n_dead_entries;
  guint8 id[RESIN_STALKER_CACHE_IMAGE_ID_SIZE];
};

enum _ResinStalkerCacheFsMode
{
  RESIN_STALKER_CACHE_FS_READ,
  RESIN_STALKER_CACHE_FS_EXECUTE,
  RESIN_STALKER_CACHE_FS_UPDATE,
  RESIN_STALKER_CACHE_FS_REPLACE,
};

enum _ResinStalkerCacheFsAccess
{
  RESIN_STALKER_CACHE_FS_CODE,
  RESIN_STALKER_CACHE_FS_DATA,
};

struct _ResinStalkerCacheContainer
{
  void (* wrap) (const ResinStalkerCacheImage * image,
      const ResinStalkerCacheImageHeader * header,
      const ResinStalkerCacheTarget * target, const guint8 * id,
      ResinMetalArray * prefix, ResinMetalArray * suffix, guint64 * suffix_offset);
  gboolean (* find_header) (gconstpointer file, gsize size,
      ResinStalkerCacheImageHeader * header);
  gboolean (* prepare_mapping) (ResinStalkerCacheFsHandle handle,
      gconstpointer file, gsize size);
};

struct _ResinStalkerCacheCodePatch
{
  guint32 * location;
  guint32 value;
};

G_GNUC_INTERNAL ResinStalkerCacheModuleTracker *
    _resin_stalker_cache_module_tracker_new (void);
G_GNUC_INTERNAL void _resin_stalker_cache_module_tracker_free (
    ResinStalkerCacheModuleTracker * self);
G_GNUC_INTERNAL gboolean _resin_stalker_cache_module_tracker_has_changed (
    ResinStalkerCacheModuleTracker * self);
G_GNUC_INTERNAL gboolean _resin_stalker_cache_module_tracker_enumerate_modules (
    ResinStalkerCacheModuleTracker * self, ResinFoundStalkerCacheModuleFunc func,
    gpointer user_data);
G_GNUC_INTERNAL gboolean _resin_stalker_cache_module_tracker_identify_module (
    ResinStalkerCacheModuleTracker * self, ResinAddress base, guint8 * id);
#ifdef HAVE_LINUX
G_GNUC_INTERNAL gboolean _resin_stalker_cache_identify_mapping (
    const gchar * line, guint8 * id);
#endif

G_GNUC_INTERNAL gboolean _resin_stalker_cache_describe_own_module (
    ResinFoundStalkerCacheModuleFunc func, gpointer user_data);

G_GNUC_INTERNAL void _resin_stalker_cache_query_target (
    ResinStalkerCacheTarget * target);
#ifdef HAVE_DARWIN
G_GNUC_INTERNAL gboolean _resin_stalker_cache_runs_translated (void);
#endif
G_GNUC_INTERNAL void _resin_stalker_cache_hash_identity (gconstpointer identity,
    gsize size, guint8 * id);

G_GNUC_INTERNAL gboolean _resin_stalker_cache_fs_check_support (
    GError ** error);
G_GNUC_INTERNAL ResinStalkerCacheFsHandle _resin_stalker_cache_fs_open (
    const gchar * path, ResinStalkerCacheFsMode mode);
G_GNUC_INTERNAL void _resin_stalker_cache_fs_close (
    ResinStalkerCacheFsHandle handle);
G_GNUC_INTERNAL void _resin_stalker_cache_fs_lock (
    ResinStalkerCacheFsHandle handle);
G_GNUC_INTERNAL void _resin_stalker_cache_fs_unlock (
    ResinStalkerCacheFsHandle handle);
G_GNUC_INTERNAL gboolean _resin_stalker_cache_fs_read (
    ResinStalkerCacheFsHandle handle, gpointer buffer, gsize size,
    guint64 offset);
G_GNUC_INTERNAL gboolean _resin_stalker_cache_fs_write (
    ResinStalkerCacheFsHandle handle, gconstpointer buffer, gsize size,
    guint64 offset);
G_GNUC_INTERNAL gboolean _resin_stalker_cache_fs_query_size (
    ResinStalkerCacheFsHandle handle, guint64 * size);
G_GNUC_INTERNAL gpointer _resin_stalker_cache_fs_map (
    ResinStalkerCacheFsHandle handle, gsize size);
G_GNUC_INTERNAL void _resin_stalker_cache_fs_unmap (gpointer data, gsize size);
#ifdef HAVE_DARWIN
G_GNUC_INTERNAL gboolean _resin_stalker_cache_fs_attach_signature (
    ResinStalkerCacheFsHandle handle, guint64 offset, gsize size);
#endif
G_GNUC_INTERNAL gpointer _resin_stalker_cache_fs_map_private (
    ResinStalkerCacheFsHandle handle, guint64 offset, gsize size,
    gpointer address, ResinStalkerCacheView * view);
G_GNUC_INTERNAL gboolean _resin_stalker_cache_fs_protect (gpointer address,
    gsize size, ResinStalkerCacheFsAccess access);
G_GNUC_INTERNAL void _resin_stalker_cache_fs_patch_code (gpointer page,
    gsize page_size, const ResinStalkerCacheCodePatch * patches,
    guint n_patches);
G_GNUC_INTERNAL gboolean _resin_stalker_cache_fs_sync (
    ResinStalkerCacheFsHandle handle);
G_GNUC_INTERNAL gboolean _resin_stalker_cache_fs_remove (const gchar * path);

G_GNUC_INTERNAL extern const ResinStalkerCacheContainer
    _resin_stalker_cache_macho_container;
G_GNUC_INTERNAL extern const ResinStalkerCacheContainer
    _resin_stalker_cache_elf_container;

G_END_DECLS

#endif
