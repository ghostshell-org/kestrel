/*
 * Copyright (C) 2017 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#include "resinmemoryvfs.h"

#include <gio/gio.h>
#include <string.h>

#define RESIN_MEMORY_VFS(vfs) ((ResinMemoryVfs *) (vfs))
#define RESIN_MEMORY_FILE(f) ((ResinMemoryFile *) (f))

typedef struct _ResinMemoryFile ResinMemoryFile;
typedef struct _ResinMemoryFileEntry ResinMemoryFileEntry;

typedef void (* ResinDlFunc) (void);

struct _ResinMemoryFile
{
  sqlite3_file file;
  ResinMemoryFileEntry * entry;
};

struct _ResinMemoryFileEntry
{
  guint ref_count;
  guint8 * data;
  gsize size;
  gint lock_level;
};

static ResinMemoryFileEntry * resin_memory_vfs_add_entry (ResinMemoryVfs * self,
    gchar * path, guint8 * data, gsize size);
static int resin_memory_vfs_open (sqlite3_vfs * vfs, const char * name,
    sqlite3_file * file, int flags, int * out_flags);
static int resin_memory_vfs_delete (sqlite3_vfs * vfs, const char * name,
    int sync_dir);
static int resin_memory_vfs_access (sqlite3_vfs * vfs, const char * name,
    int flags, int * res_out);
static int resin_memory_vfs_full_pathname (sqlite3_vfs * vfs, const char * name,
    int n_out, char * z_out);
static void * resin_memory_vfs_dlopen (sqlite3_vfs * vfs, const char * filename);
static void resin_memory_vfs_dlerror (sqlite3_vfs * vfs, int n_bytes,
    char * error_message);
static ResinDlFunc resin_memory_vfs_dlsym (sqlite3_vfs * vfs, void * module,
    const char * symbol);
static void resin_memory_vfs_dlclose (sqlite3_vfs * vfs, void * module);
static int resin_memory_vfs_randomness (sqlite3_vfs * vfs, int n_bytes,
    char * z_out);
static int resin_memory_vfs_sleep (sqlite3_vfs * vfs, int microseconds);
static int resin_memory_vfs_current_time (sqlite3_vfs * vfs, double * t);
static int resin_memory_vfs_current_time_int64 (sqlite3_vfs * vfs,
    sqlite3_int64 * t);

static ResinMemoryFileEntry * resin_memory_file_entry_ref (
    ResinMemoryFileEntry * self);
static void resin_memory_file_entry_unref (ResinMemoryFileEntry * self);
static int resin_memory_file_close (sqlite3_file * file);
static int resin_memory_file_read (sqlite3_file * file, void * buffer, int amount,
    sqlite3_int64 offset);
static int resin_memory_file_write (sqlite3_file * file, const void * buffer,
    int amount, sqlite3_int64 offset);
static int resin_memory_file_truncate (sqlite3_file * file, sqlite3_int64 size);
static int resin_memory_file_sync (sqlite3_file * file, int flags);
static int resin_memory_file_size (sqlite3_file * file, sqlite3_int64 * size);
static int resin_memory_file_lock (sqlite3_file * file, int level);
static int resin_memory_file_unlock (sqlite3_file * file, int level);
static int resin_memory_file_check_reserved_lock (sqlite3_file * file,
    int * result);
static int resin_memory_file_control (sqlite3_file * file, int op, void * arg);
static int resin_memory_file_sector_size (sqlite3_file * file);
static int resin_memory_file_device_characteristics (sqlite3_file * file);
static int resin_memory_file_shm_map (sqlite3_file * file, int region,
    int region_size, int extend, void volatile ** memory);
static int resin_memory_file_shm_lock (sqlite3_file * file, int offset, int n,
    int flags);
static void resin_memory_file_shm_barrier (sqlite3_file * file);
static int resin_memory_file_shm_unmap (sqlite3_file * file, int delete_flag);
static int resin_memory_file_fetch (sqlite3_file * file, sqlite3_int64 offset,
    int amount, void ** memory);
static int resin_memory_file_unfetch (sqlite3_file * file, sqlite3_int64 offset,
    void * memory);

static gint resin_vfs_next_id = 1;

static const sqlite3_io_methods resin_memory_file_methods = {
  3,

  resin_memory_file_close,
  resin_memory_file_read,
  resin_memory_file_write,
  resin_memory_file_truncate,
  resin_memory_file_sync,
  resin_memory_file_size,
  resin_memory_file_lock,
  resin_memory_file_unlock,
  resin_memory_file_check_reserved_lock,
  resin_memory_file_control,
  resin_memory_file_sector_size,
  resin_memory_file_device_characteristics,

  resin_memory_file_shm_map,
  resin_memory_file_shm_lock,
  resin_memory_file_shm_barrier,
  resin_memory_file_shm_unmap,

  resin_memory_file_fetch,
  resin_memory_file_unfetch
};

ResinMemoryVfs *
resin_memory_vfs_new (void)
{
  ResinMemoryVfs * self;
  sqlite3_vfs * vfs;

  self = g_slice_new0 (ResinMemoryVfs);

  self->name = g_strdup_printf ("resin-%d",
      g_atomic_int_add (&resin_vfs_next_id, 1));
  self->default_vfs = sqlite3_vfs_find (NULL);
  self->entries = g_hash_table_new_full (g_str_hash, g_str_equal, g_free,
      (GDestroyNotify) resin_memory_file_entry_unref);
  self->next_entry_id = 1;

  vfs = &self->vfs;

  vfs->iVersion = 3;
  vfs->szOsFile = sizeof (ResinMemoryFile);
  vfs->mxPathname = self->default_vfs->mxPathname;
  vfs->zName = self->name;

  vfs->xOpen = resin_memory_vfs_open;
  vfs->xDelete = resin_memory_vfs_delete;
  vfs->xAccess = resin_memory_vfs_access;
  vfs->xFullPathname = resin_memory_vfs_full_pathname;
  vfs->xDlOpen = resin_memory_vfs_dlopen;
  vfs->xDlError = resin_memory_vfs_dlerror;
  vfs->xDlSym = resin_memory_vfs_dlsym;
  vfs->xDlClose = resin_memory_vfs_dlclose;
  vfs->xRandomness = resin_memory_vfs_randomness;
  vfs->xSleep = resin_memory_vfs_sleep;
  vfs->xCurrentTime = resin_memory_vfs_current_time;

  vfs->xCurrentTimeInt64 = resin_memory_vfs_current_time_int64;

  return self;
}

void
resin_memory_vfs_free (ResinMemoryVfs * self)
{
  g_hash_table_unref (self->entries);
  g_free (self->name);

  g_slice_free (ResinMemoryVfs, self);
}

const gchar *
resin_memory_vfs_add_file (ResinMemoryVfs * self,
                         gpointer contents,
                         gsize size)
{
  gchar * path;

  path = g_strdup_printf ("/f%d.db", self->next_entry_id++);

  resin_memory_vfs_add_entry (self, path, contents, size);

  return path;
}

void
resin_memory_vfs_remove_file (ResinMemoryVfs * self,
                            const gchar * path)
{
  self->vfs.xDelete (&self->vfs, path, FALSE);
}

gboolean
resin_memory_vfs_get_file_contents (ResinMemoryVfs * self,
                                  const gchar * path,
                                  gpointer * contents,
                                  gsize * size)
{
  ResinMemoryFileEntry * entry;

  entry = g_hash_table_lookup (self->entries, path);
  if (entry == NULL)
    return FALSE;

  *contents = entry->data;
  *size = entry->size;

  return TRUE;
}

static ResinMemoryFileEntry *
resin_memory_vfs_add_entry (ResinMemoryVfs * self,
                          gchar * path,
                          guint8 * data,
                          gsize size)
{
  ResinMemoryFileEntry * entry;

  entry = g_slice_new (ResinMemoryFileEntry);
  entry->ref_count = 1;
  entry->data = data;
  entry->size = size;
  entry->lock_level = SQLITE_LOCK_NONE;
  g_hash_table_replace (self->entries, path, entry);

  return entry;
}

static int
resin_memory_vfs_open (sqlite3_vfs * vfs,
                     const char * name,
                     sqlite3_file * file,
                     int flags,
                     int * out_flags)
{
  ResinMemoryVfs * self = RESIN_MEMORY_VFS (vfs);
  ResinMemoryFile * f = RESIN_MEMORY_FILE (file);
  ResinMemoryFileEntry * entry;

  memset (f, 0, sizeof (ResinMemoryFile));

  if ((flags & SQLITE_OPEN_CREATE) != 0)
  {
    entry = resin_memory_vfs_add_entry (self, g_strdup (name), NULL, 0);
  }
  else
  {
    entry = g_hash_table_lookup (self->entries, name);
    if (entry == NULL)
      return SQLITE_CANTOPEN;
  }

  file->pMethods = &resin_memory_file_methods;

  f->entry = resin_memory_file_entry_ref (entry);

  if (out_flags != NULL)
    *out_flags = flags;

  return SQLITE_OK;
}

static int
resin_memory_vfs_delete (sqlite3_vfs * vfs,
                       const char * name,
                       int sync_dir)
{
  ResinMemoryVfs * self = RESIN_MEMORY_VFS (vfs);
  gboolean removed;

  removed = g_hash_table_remove (self->entries, name);

  return removed ? SQLITE_OK : SQLITE_IOERR_DELETE_NOENT;
}

static int
resin_memory_vfs_access (sqlite3_vfs * vfs,
                       const char * name,
                       int flags,
                       int * res_out)
{
  ResinMemoryVfs * self = RESIN_MEMORY_VFS (vfs);

  *res_out = g_hash_table_contains (self->entries, name);
  return SQLITE_OK;
}

static int
resin_memory_vfs_full_pathname (sqlite3_vfs * vfs,
                              const char * name,
                              int n_out,
                              char * z_out)
{
  gchar * full_path;
  gboolean buffer_too_small;

  full_path = (name[0] == '/')
      ? g_strdup (name)
      : g_strconcat ("/", name, NULL);

  g_strlcpy (z_out, full_path, n_out);
  buffer_too_small = strlen (full_path) >= (gsize) n_out;

  g_free (full_path);

  return buffer_too_small ? SQLITE_CANTOPEN : SQLITE_OK;
}

static void *
resin_memory_vfs_dlopen (sqlite3_vfs * vfs,
                       const char * filename)
{
  sqlite3_vfs * dvfs = RESIN_MEMORY_VFS (vfs)->default_vfs;

  return dvfs->xDlOpen (dvfs, filename);
}

static void
resin_memory_vfs_dlerror (sqlite3_vfs * vfs,
                        int n_bytes,
                        char * error_message)
{
  sqlite3_vfs * dvfs = RESIN_MEMORY_VFS (vfs)->default_vfs;

  dvfs->xDlError (dvfs, n_bytes, error_message);
}

static ResinDlFunc
resin_memory_vfs_dlsym (sqlite3_vfs * vfs,
                      void * module,
                      const char * symbol)
{
  sqlite3_vfs * dvfs = RESIN_MEMORY_VFS (vfs)->default_vfs;

  return dvfs->xDlSym (dvfs, module, symbol);
}

static void
resin_memory_vfs_dlclose (sqlite3_vfs * vfs,
                        void * module)
{
  sqlite3_vfs * dvfs = RESIN_MEMORY_VFS (vfs)->default_vfs;

  dvfs->xDlClose (dvfs, module);
}

static int
resin_memory_vfs_randomness (sqlite3_vfs * vfs,
                           int n_bytes,
                           char * z_out)
{
  sqlite3_vfs * dvfs = RESIN_MEMORY_VFS (vfs)->default_vfs;

  return dvfs->xRandomness (dvfs, n_bytes, z_out);
}

static int
resin_memory_vfs_sleep (sqlite3_vfs * vfs,
                      int microseconds)
{
  sqlite3_vfs * dvfs = RESIN_MEMORY_VFS (vfs)->default_vfs;

  return dvfs->xSleep (dvfs, microseconds);
}

static int
resin_memory_vfs_current_time (sqlite3_vfs * vfs,
                             double * t)
{
  sqlite3_vfs * dvfs = RESIN_MEMORY_VFS (vfs)->default_vfs;

  return dvfs->xCurrentTime (dvfs, t);
}

static int
resin_memory_vfs_current_time_int64 (sqlite3_vfs * vfs,
                                   sqlite3_int64 * t)
{
  sqlite3_vfs * dvfs = RESIN_MEMORY_VFS (vfs)->default_vfs;

  return dvfs->xCurrentTimeInt64 (dvfs, t);
}

static ResinMemoryFileEntry *
resin_memory_file_entry_ref (ResinMemoryFileEntry * self)
{
  self->ref_count++;
  return self;
}

static void
resin_memory_file_entry_unref (ResinMemoryFileEntry * self)
{
  if (--self->ref_count == 0)
  {
    g_free (self->data);

    g_slice_free (ResinMemoryFileEntry, self);
  }
}

static int
resin_memory_file_close (sqlite3_file * file)
{
  ResinMemoryFile * self = RESIN_MEMORY_FILE (file);

  resin_memory_file_entry_unref (self->entry);
  self->entry = NULL;

  return SQLITE_OK;
}

static int
resin_memory_file_read (sqlite3_file * file,
                      void * buffer,
                      int amount,
                      sqlite3_int64 offset)
{
  ResinMemoryFile * self = RESIN_MEMORY_FILE (file);
  ResinMemoryFileEntry * entry = self->entry;
  gint available, n;

  if (offset < 0 || (gsize) offset >= entry->size)
    return SQLITE_IOERR_READ;

  available = entry->size - offset;
  n = MIN (amount, available);

  memcpy (buffer, entry->data + offset, n);

  if (n < amount)
  {
    memset ((guint8 *) buffer + n, 0, amount - n);
    return SQLITE_IOERR_SHORT_READ;
  }

  return SQLITE_OK;
}

static int
resin_memory_file_write (sqlite3_file * file,
                       const void * buffer,
                       int amount,
                       sqlite3_int64 offset)
{
  ResinMemoryFile * self = RESIN_MEMORY_FILE (file);
  ResinMemoryFileEntry * entry = self->entry;
  gsize required_size;

  if (offset < 0)
    return SQLITE_IOERR_WRITE;

  required_size = offset + amount;
  if (required_size > entry->size)
  {
    entry->data = g_realloc (entry->data, required_size);
    entry->size = required_size;
  }

  memcpy (entry->data + offset, buffer, amount);

  return SQLITE_OK;
}

static int
resin_memory_file_truncate (sqlite3_file * file,
                          sqlite3_int64 size)
{
  ResinMemoryFile * self = RESIN_MEMORY_FILE (file);
  ResinMemoryFileEntry * entry = self->entry;

  g_free (g_steal_pointer (&entry->data));
  entry->size = 0;

  return SQLITE_OK;
}

static int
resin_memory_file_sync (sqlite3_file * file,
                      int flags)
{
  return SQLITE_OK;
}

static int
resin_memory_file_size (sqlite3_file * file,
                      sqlite3_int64 * size)
{
  ResinMemoryFile * self = RESIN_MEMORY_FILE (file);

  *size = self->entry->size;
  return SQLITE_OK;
}

static int
resin_memory_file_lock (sqlite3_file * file,
                      int level)
{
  ResinMemoryFile * self = RESIN_MEMORY_FILE (file);

  self->entry->lock_level = level;

  return SQLITE_OK;
}

static int
resin_memory_file_unlock (sqlite3_file * file,
                        int level)
{
  ResinMemoryFile * self = RESIN_MEMORY_FILE (file);
  ResinMemoryFileEntry * entry = self->entry;

  if (entry->lock_level < level)
    return SQLITE_OK;

  entry->lock_level = level;

  return SQLITE_OK;
}

static int
resin_memory_file_check_reserved_lock (sqlite3_file * file,
                                     int * result)
{
  ResinMemoryFile * self = RESIN_MEMORY_FILE (file);

  *result = self->entry->lock_level > SQLITE_LOCK_SHARED;
  return SQLITE_OK;
}

static int
resin_memory_file_control (sqlite3_file * file,
                         int op,
                         void * arg)
{
  return SQLITE_NOTFOUND;
}

static int
resin_memory_file_sector_size (sqlite3_file * file)
{
  return 4096;
}

static int
resin_memory_file_device_characteristics (sqlite3_file * file)
{
  return SQLITE_IOCAP_ATOMIC |
      SQLITE_IOCAP_SAFE_APPEND |
      SQLITE_IOCAP_SEQUENTIAL |
      SQLITE_IOCAP_POWERSAFE_OVERWRITE;
}

static int
resin_memory_file_shm_map (sqlite3_file * file,
                         int region,
                         int region_size,
                         int extend,
                         void volatile ** memory)
{
  return SQLITE_IOERR_NOMEM;
}

static int
resin_memory_file_shm_lock (sqlite3_file * file,
                          int offset,
                          int n,
                          int flags)
{
  return SQLITE_OK;
}

static void
resin_memory_file_shm_barrier (sqlite3_file * file)
{
}

static int
resin_memory_file_shm_unmap (sqlite3_file * file,
                           int delete_flag)
{
  return SQLITE_OK;
}

static int
resin_memory_file_fetch (sqlite3_file * file,
                       sqlite3_int64 offset,
                       int amount,
                       void ** memory)
{
  *memory = NULL;
  return SQLITE_OK;
}

static int
resin_memory_file_unfetch (sqlite3_file * file,
                         sqlite3_int64 offset,
                         void * memory)
{
  return SQLITE_OK;
}

gchar *
resin_memory_vfs_contents_to_string (gconstpointer contents,
                                   gsize size)
{
  GInputStream * uncompressed_input;
  GOutputStream * compressed_output;
  GMemoryOutputStream * compressed_output_memory;
  GConverter * converter;
  GOutputStream * uncompressed_output;
  gchar * encoded_contents;

  uncompressed_input =
      g_memory_input_stream_new_from_data (contents, size, NULL);

  compressed_output = g_memory_output_stream_new_resizable ();
  compressed_output_memory = G_MEMORY_OUTPUT_STREAM (compressed_output);

  converter = G_CONVERTER (
      g_zlib_compressor_new (G_ZLIB_COMPRESSOR_FORMAT_GZIP, -1));
  uncompressed_output =
      g_converter_output_stream_new (compressed_output, converter);
  g_object_unref (converter);

  g_output_stream_splice (uncompressed_output,
      uncompressed_input, G_OUTPUT_STREAM_SPLICE_CLOSE_SOURCE |
      G_OUTPUT_STREAM_SPLICE_CLOSE_TARGET, NULL, NULL);

  g_object_unref (uncompressed_output);
  g_object_unref (uncompressed_input);

  encoded_contents = g_base64_encode (
      g_memory_output_stream_get_data (compressed_output_memory),
      g_memory_output_stream_get_data_size (compressed_output_memory));

  g_object_unref (compressed_output);

  return encoded_contents;
}

gboolean
resin_memory_vfs_contents_from_string (const gchar * str,
                                     gpointer * contents,
                                     gsize * size)
{
  guchar * data;
  gsize data_size;
  gboolean is_compressed;
  GOutputStream * uncompressed_output;

  data = g_base64_decode (str, &data_size);
  if (data == NULL)
    goto invalid_base64;

  is_compressed = data_size >= 2 && data[0] == 0x1f && data[1] == 0x8b;
  if (is_compressed)
  {
    GInputStream * compressed_input, * uncompressed_input;
    GConverter * converter;
    gssize uncompressed_size;

    compressed_input =
        g_memory_input_stream_new_from_data (data, data_size, g_free);
    converter = G_CONVERTER (
        g_zlib_decompressor_new (G_ZLIB_COMPRESSOR_FORMAT_GZIP));
    uncompressed_input =
        g_converter_input_stream_new (compressed_input, converter);
    g_object_unref (converter);
    g_object_unref (compressed_input);

    uncompressed_output = g_memory_output_stream_new_resizable ();

    uncompressed_size = g_output_stream_splice (uncompressed_output,
        uncompressed_input, G_OUTPUT_STREAM_SPLICE_CLOSE_SOURCE |
        G_OUTPUT_STREAM_SPLICE_CLOSE_TARGET, NULL, NULL);
    g_object_unref (uncompressed_input);
    if (uncompressed_size == -1)
      goto invalid_data;

    *contents = g_memory_output_stream_steal_data (G_MEMORY_OUTPUT_STREAM (
        uncompressed_output));
    *size = uncompressed_size;

    g_object_unref (uncompressed_output);
  }
  else
  {
    *contents = data;
    *size = data_size;
  }

  return TRUE;

invalid_base64:
  {
    return FALSE;
  }
invalid_data:
  {
    g_object_unref (uncompressed_output);
    return FALSE;
  }
}
