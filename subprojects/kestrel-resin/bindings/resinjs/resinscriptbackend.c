/*
 * Copyright (C) 2015-2022 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#include "resinscriptbackend.h"

#include "resinquickscriptbackend.h"
#include "resinv8scriptbackend.h"

#include <resin/resin-init.h>
#ifdef HAVE_SQLITE
# include <sqlite3.h>
#endif

#define RESIN_SQLITE_BLOCK_ALLOC_SIZE(s) (sizeof (ResinSqliteBlock) + (s))
#define RESIN_SQLITE_BLOCK_TO_CLIENT(b) (((ResinSqliteBlock *) (b)) + 1)
#define RESIN_SQLITE_BLOCK_FROM_CLIENT(b) (((ResinSqliteBlock *) (b)) - 1)

typedef struct _ResinSqliteBlock ResinSqliteBlock;

struct _ResinSqliteBlock
{
  int size;
  int padding;
};

static void resin_script_backend_deinit_scheduler (void);

static void resin_script_backend_init_internals (void);
static void resin_script_backend_deinit_internals (void);

#ifdef HAVE_SQLITE
static int resin_sqlite_allocator_init (void * data);
static void resin_sqlite_allocator_shutdown (void * data);
static void * resin_sqlite_allocator_malloc (int size);
static void resin_sqlite_allocator_free (void * mem);
static void * resin_sqlite_allocator_realloc (void * mem, int n_bytes);
static int resin_sqlite_allocator_size (void * mem);
static int resin_sqlite_allocator_roundup (int size);
#endif

G_DEFINE_INTERFACE_WITH_CODE (ResinScriptBackend, resin_script_backend,
    G_TYPE_OBJECT, resin_script_backend_init_internals ())

static void
resin_script_backend_default_init (ResinScriptBackendInterface * iface)
{
}

ResinScriptBackend *
resin_script_backend_obtain (void)
{
  ResinScriptBackend * backend = NULL;

  backend = resin_script_backend_obtain_qjs ();
  if (backend == NULL)
    backend = resin_script_backend_obtain_v8 ();

  return backend;
}

#ifdef HAVE_QUICKJS

static void resin_script_backend_deinit_qjs (void);

ResinScriptBackend *
resin_script_backend_obtain_qjs (void)
{
  static gsize gonce_value;

  if (g_once_init_enter (&gonce_value))
  {
    ResinScriptBackend * backend;

    backend = g_object_new (RESIN_QUICK_TYPE_SCRIPT_BACKEND, NULL);

    _resin_register_early_destructor (resin_script_backend_deinit_qjs);

    g_once_init_leave (&gonce_value, GPOINTER_TO_SIZE (backend) + 1);
  }

  return GSIZE_TO_POINTER (gonce_value - 1);
}

static void
resin_script_backend_deinit_qjs (void)
{
  g_object_unref (resin_script_backend_obtain_qjs ());
}

#else

ResinScriptBackend *
resin_script_backend_obtain_qjs (void)
{
  return NULL;
}

#endif

#ifdef HAVE_V8

static void resin_script_backend_deinit_v8 (void);

ResinScriptBackend *
resin_script_backend_obtain_v8 (void)
{
  static gsize gonce_value;

  if (g_once_init_enter (&gonce_value))
  {
    ResinScriptBackend * backend;

    backend = g_object_new (RESIN_V8_TYPE_SCRIPT_BACKEND, NULL);

    _resin_register_early_destructor (resin_script_backend_deinit_v8);

    g_once_init_leave (&gonce_value, GPOINTER_TO_SIZE (backend) + 1);
  }

  return GSIZE_TO_POINTER (gonce_value - 1);
}

static void
resin_script_backend_deinit_v8 (void)
{
  g_object_unref (resin_script_backend_obtain_v8 ());
}

#else

ResinScriptBackend *
resin_script_backend_obtain_v8 (void)
{
  return NULL;
}

#endif

void
resin_script_backend_create (ResinScriptBackend * self,
                           const gchar * name,
                           const gchar * source,
                           GBytes * snapshot,
                           GCancellable * cancellable,
                           GAsyncReadyCallback callback,
                           gpointer user_data)
{
  RESIN_SCRIPT_BACKEND_GET_IFACE (self)->create (self, name, source, snapshot,
      cancellable, callback, user_data);
}

ResinScript *
resin_script_backend_create_finish (ResinScriptBackend * self,
                                  GAsyncResult * result,
                                  GError ** error)
{
  return RESIN_SCRIPT_BACKEND_GET_IFACE (self)->create_finish (self, result,
      error);
}

ResinScript *
resin_script_backend_create_sync (ResinScriptBackend * self,
                                const gchar * name,
                                const gchar * source,
                                GBytes * snapshot,
                                GCancellable * cancellable,
                                GError ** error)
{
  return RESIN_SCRIPT_BACKEND_GET_IFACE (self)->create_sync (self, name, source,
      snapshot, cancellable, error);
}

void
resin_script_backend_create_from_bytes (ResinScriptBackend * self,
                                      GBytes * bytes,
                                      GBytes * snapshot,
                                      GCancellable * cancellable,
                                      GAsyncReadyCallback callback,
                                      gpointer user_data)
{
  RESIN_SCRIPT_BACKEND_GET_IFACE (self)->create_from_bytes (self, bytes, snapshot,
      cancellable, callback, user_data);
}

ResinScript *
resin_script_backend_create_from_bytes_finish (ResinScriptBackend * self,
                                             GAsyncResult * result,
                                             GError ** error)
{
  return RESIN_SCRIPT_BACKEND_GET_IFACE (self)->create_from_bytes_finish (self,
      result, error);
}

ResinScript *
resin_script_backend_create_from_bytes_sync (ResinScriptBackend * self,
                                           GBytes * bytes,
                                           GBytes * snapshot,
                                           GCancellable * cancellable,
                                           GError ** error)
{
  return RESIN_SCRIPT_BACKEND_GET_IFACE (self)->create_from_bytes_sync (self,
      bytes, snapshot, cancellable, error);
}

void
resin_script_backend_compile (ResinScriptBackend * self,
                            const gchar * name,
                            const gchar * source,
                            GCancellable * cancellable,
                            GAsyncReadyCallback callback,
                            gpointer user_data)
{
  RESIN_SCRIPT_BACKEND_GET_IFACE (self)->compile (self, name, source, cancellable,
      callback, user_data);
}

GBytes *
resin_script_backend_compile_finish (ResinScriptBackend * self,
                                   GAsyncResult * result,
                                   GError ** error)
{
  return RESIN_SCRIPT_BACKEND_GET_IFACE (self)->compile_finish (self, result,
      error);
}

GBytes *
resin_script_backend_compile_sync (ResinScriptBackend * self,
                                 const gchar * name,
                                 const gchar * source,
                                 GCancellable * cancellable,
                                 GError ** error)
{
  return RESIN_SCRIPT_BACKEND_GET_IFACE (self)->compile_sync (self, name, source,
      cancellable, error);
}

void
resin_script_backend_snapshot (ResinScriptBackend * self,
                             const gchar * embed_script,
                             const gchar * warmup_script,
                             GCancellable * cancellable,
                             GAsyncReadyCallback callback,
                             gpointer user_data)
{
  RESIN_SCRIPT_BACKEND_GET_IFACE (self)->snapshot (self, embed_script,
      warmup_script, cancellable, callback, user_data);
}

GBytes *
resin_script_backend_snapshot_finish (ResinScriptBackend * self,
                                    GAsyncResult * result,
                                    GError ** error)
{
  return RESIN_SCRIPT_BACKEND_GET_IFACE (self)->snapshot_finish (self, result,
      error);
}

GBytes *
resin_script_backend_snapshot_sync (ResinScriptBackend * self,
                                  const gchar * embed_script,
                                  const gchar * warmup_script,
                                  GCancellable * cancellable,
                                  GError ** error)
{
  return RESIN_SCRIPT_BACKEND_GET_IFACE (self)->snapshot_sync (self, embed_script,
      warmup_script, cancellable, error);
}

void
resin_script_backend_with_lock_held (ResinScriptBackend * self,
                                   ResinScriptBackendLockedFunc func,
                                   gpointer user_data)
{
  RESIN_SCRIPT_BACKEND_GET_IFACE (self)->with_lock_held (self, func, user_data);
}

gboolean
resin_script_backend_is_locked (ResinScriptBackend * self)
{
  return RESIN_SCRIPT_BACKEND_GET_IFACE (self)->is_locked (self);
}

ResinScriptScheduler *
resin_script_backend_get_scheduler (void)
{
  static gsize gonce_value;

  if (g_once_init_enter (&gonce_value))
  {
    ResinScriptScheduler * scheduler;

    scheduler = resin_script_scheduler_new ();

    _resin_register_early_destructor (resin_script_backend_deinit_scheduler);

    g_once_init_leave (&gonce_value, GPOINTER_TO_SIZE (scheduler) + 1);
  }

  return GSIZE_TO_POINTER (gonce_value - 1);
}

static void
resin_script_backend_deinit_scheduler (void)
{
  g_object_unref (resin_script_backend_get_scheduler ());
}

static void
resin_script_backend_init_internals (void)
{
#ifdef HAVE_SQLITE
  sqlite3_mem_methods resin_mem_methods = {
    resin_sqlite_allocator_malloc,
    resin_sqlite_allocator_free,
    resin_sqlite_allocator_realloc,
    resin_sqlite_allocator_size,
    resin_sqlite_allocator_roundup,
    resin_sqlite_allocator_init,
    resin_sqlite_allocator_shutdown,
    NULL,
  };

  sqlite3_config (SQLITE_CONFIG_MALLOC, &resin_mem_methods);
  sqlite3_config (SQLITE_CONFIG_MULTITHREAD);

  sqlite3_initialize ();
#endif

  _resin_register_early_destructor (resin_script_backend_deinit_internals);
}

static void
resin_script_backend_deinit_internals (void)
{
#ifdef HAVE_SQLITE
  sqlite3_shutdown ();
#endif
}

#ifdef HAVE_SQLITE

static int
resin_sqlite_allocator_init (void * data)
{
  return SQLITE_OK;
}

static void
resin_sqlite_allocator_shutdown (void * data)
{
}

static void *
resin_sqlite_allocator_malloc (int size)
{
  ResinSqliteBlock * block;

  block = g_malloc (RESIN_SQLITE_BLOCK_ALLOC_SIZE (size));
  block->size = size;

  return RESIN_SQLITE_BLOCK_TO_CLIENT (block);
}

static void
resin_sqlite_allocator_free (void * mem)
{
  ResinSqliteBlock * block = RESIN_SQLITE_BLOCK_FROM_CLIENT (mem);

  g_free (block);
}

static void *
resin_sqlite_allocator_realloc (void * mem,
                              int n_bytes)
{
  ResinSqliteBlock * block = RESIN_SQLITE_BLOCK_FROM_CLIENT (mem);

  block = g_realloc (block, RESIN_SQLITE_BLOCK_ALLOC_SIZE (n_bytes));
  block->size = n_bytes;

  return RESIN_SQLITE_BLOCK_TO_CLIENT (block);
}

static int
resin_sqlite_allocator_size (void * mem)
{
  ResinSqliteBlock * block = RESIN_SQLITE_BLOCK_FROM_CLIENT (mem);

  return block->size;
}

static int
resin_sqlite_allocator_roundup (int size)
{
  return size;
}

#endif
