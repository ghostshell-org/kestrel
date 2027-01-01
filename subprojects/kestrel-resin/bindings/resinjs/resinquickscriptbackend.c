/*
 * Copyright (C) 2020-2026 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 * Copyright (C) 2020 Francesco Tamagni <mrmacete@protonmail.ch>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#include "resinquickscriptbackend.h"

#include "resinquickscript.h"
#include "resinquickscript-runtime.h"
#include "resinquickscriptbackend-priv.h"
#include "resinscripttask.h"
#include "resinsourcemap.h"

#include <stdlib.h>
#include <string.h>

#define RESIN_QUICKJS_BYTECODE_MAGIC 0x05

typedef struct _ResinCompileProgramOperation ResinCompileProgramOperation;
typedef struct _ResinCreateScriptData ResinCreateScriptData;
typedef struct _ResinCreateScriptFromBytesData ResinCreateScriptFromBytesData;
typedef struct _ResinCompileScriptData ResinCompileScriptData;
typedef struct _ResinSnapshotScriptData ResinSnapshotScriptData;
typedef struct _ResinLoadRuntimeData ResinLoadRuntimeData;

struct _ResinQuickScriptBackend
{
  GObject parent;

  GMutex mutex;
  GRecMutex scope_mutex;
  volatile gint scope_mutex_trap_depth;

  ResinScriptScheduler * scheduler;
};

struct _ResinCompileProgramOperation
{
  ResinESProgram * program;
  GError * error;
};

struct _ResinCreateScriptData
{
  gchar * name;
  gchar * source;
  GBytes * snapshot;
};

struct _ResinCreateScriptFromBytesData
{
  GBytes * bytes;
  GBytes * snapshot;
};

struct _ResinCompileScriptData
{
  gchar * name;
  gchar * source;
};

struct _ResinSnapshotScriptData
{
  gchar * embed_script;
  gchar * warmup_script;
};

struct _ResinLoadRuntimeData
{
  ResinRuntimeLoadedFunc func;
  gpointer data;
  GDestroyNotify data_destroy;
};

enum _ResinLoadRuntimeMagic
{
  RESIN_LOAD_RUNTIME_MAGIC_ON_SUCCESS,
  RESIN_LOAD_RUNTIME_MAGIC_ON_FAILURE,
};

static void resin_quick_script_backend_iface_init (gpointer g_iface,
    gpointer iface_data);
static void resin_quick_script_backend_dispose (GObject * object);
static void resin_quick_script_backend_finalize (GObject * object);

static char * resin_normalize_module_name_during_compilation (JSContext * ctx,
    const char * base_name, const char * name, void * opaque);
static char * resin_normalize_module_name_during_runtime (JSContext * ctx,
    const char * base_name, const char * name, void * opaque);
static JSModuleDef * resin_load_module_during_compilation (JSContext * ctx,
    const char * module_name, void * opaque);
static JSModuleDef * resin_load_module_during_runtime (JSContext * ctx,
    const char * module_name, void * opaque);
static JSValue resin_compile_module (JSContext * ctx, const ResinESAsset * asset);

static void resin_quick_script_backend_create (ResinScriptBackend * backend,
    const gchar * name, const gchar * source, GBytes * snapshot,
    GCancellable * cancellable, GAsyncReadyCallback callback,
    gpointer user_data);
static ResinScript * resin_quick_script_backend_create_finish (
    ResinScriptBackend * backend, GAsyncResult * result, GError ** error);
static ResinScript * resin_quick_script_backend_create_sync (
    ResinScriptBackend * backend, const gchar * name, const gchar * source,
    GBytes * snapshot, GCancellable * cancellable, GError ** error);
static ResinScriptTask * resin_create_script_task_new (
    ResinQuickScriptBackend * backend, const gchar * name, const gchar * source,
    GBytes * snapshot, GCancellable * cancellable, GAsyncReadyCallback callback,
    gpointer user_data);
static void resin_create_script_task_run (ResinScriptTask * task,
    ResinQuickScriptBackend * self, ResinCreateScriptData * d,
    GCancellable * cancellable);
static void resin_create_script_data_free (ResinCreateScriptData * d);
static void resin_quick_script_backend_create_from_bytes (
    ResinScriptBackend * backend, GBytes * bytes, GBytes * snapshot,
    GCancellable * cancellable, GAsyncReadyCallback callback,
    gpointer user_data);
static ResinScript * resin_quick_script_backend_create_from_bytes_finish (
    ResinScriptBackend * backend, GAsyncResult * result, GError ** error);
static ResinScript * resin_quick_script_backend_create_from_bytes_sync (
    ResinScriptBackend * backend, GBytes * bytes, GBytes * snapshot,
    GCancellable * cancellable, GError ** error);
static ResinScriptTask * resin_create_script_from_bytes_task_new (
    ResinQuickScriptBackend * backend, GBytes * bytes, GBytes * snapshot,
    GCancellable * cancellable, GAsyncReadyCallback callback,
    gpointer user_data);
static void resin_create_script_from_bytes_task_run (ResinScriptTask * task,
    ResinQuickScriptBackend * self, ResinCreateScriptFromBytesData * d,
    GCancellable * cancellable);
static void resin_create_script_from_bytes_data_free (
    ResinCreateScriptFromBytesData * d);

static void resin_quick_script_backend_compile (ResinScriptBackend * backend,
    const gchar * name, const gchar * source, GCancellable * cancellable,
    GAsyncReadyCallback callback, gpointer user_data);
static GBytes * resin_quick_script_backend_compile_finish (
    ResinScriptBackend * backend, GAsyncResult * result, GError ** error);
static GBytes * resin_quick_script_backend_compile_sync (
    ResinScriptBackend * backend, const gchar * name, const gchar * source,
    GCancellable * cancellable, GError ** error);
static ResinScriptTask * resin_compile_script_task_new (
    ResinQuickScriptBackend * backend, const gchar * name, const gchar * source,
    GCancellable * cancellable, GAsyncReadyCallback callback,
    gpointer user_data);
static void resin_compile_script_task_run (ResinScriptTask * task,
    ResinQuickScriptBackend * self, ResinCompileScriptData * d,
    GCancellable * cancellable);
static void resin_compile_script_data_free (ResinCompileScriptData * d);
static void resin_quick_script_backend_snapshot (ResinScriptBackend * backend,
    const gchar * embed_script, const gchar * warmup_script,
    GCancellable * cancellable, GAsyncReadyCallback callback,
    gpointer user_data);
static GBytes * resin_quick_script_backend_snapshot_finish (
    ResinScriptBackend * backend, GAsyncResult * result, GError ** error);
static GBytes * resin_quick_script_backend_snapshot_sync (
    ResinScriptBackend * backend, const gchar * embed_script,
    const gchar * warmup_script, GCancellable * cancellable, GError ** error);
static ResinScriptTask * resin_snapshot_script_task_new (
    ResinQuickScriptBackend * backend, const gchar * embed_script,
    const gchar * warmup_script, GCancellable * cancellable,
    GAsyncReadyCallback callback, gpointer user_data);
static void resin_snapshot_script_task_run (ResinScriptTask * task,
    ResinQuickScriptBackend * self, ResinSnapshotScriptData * d,
    GCancellable * cancellable);
static void resin_snapshot_script_data_free (ResinSnapshotScriptData * d);

static void resin_quick_script_backend_with_lock_held (ResinScriptBackend * backend,
    ResinScriptBackendLockedFunc func, gpointer user_data);
static gboolean resin_quick_script_backend_is_locked (ResinScriptBackend * backend);

static ResinESProgram * resin_es_program_new (void);
static JSValue resin_es_program_on_runtime_loaded (JSContext * ctx,
    JSValueConst this_val, int argc, JSValueConst * argv, int magic,
    JSValue * func_data);
static char * resin_es_program_normalize_module_name (ResinESProgram * self,
    JSContext * ctx, const char * base_name, const char * name);

static GError * resin_capture_parse_error (JSContext * ctx,
    const gchar * filename);

#ifndef HAVE_ASAN
static void * resin_quick_malloc (JSMallocState * state, size_t size);
static void resin_quick_free (JSMallocState * state, void * ptr);
static void * resin_quick_realloc (JSMallocState * state, void * ptr,
    size_t size);
static size_t resin_quick_malloc_usable_size (const void * ptr);
#endif

G_DEFINE_TYPE_EXTENDED (ResinQuickScriptBackend,
                        resin_quick_script_backend,
                        G_TYPE_OBJECT,
                        0,
                        G_IMPLEMENT_INTERFACE (RESIN_TYPE_SCRIPT_BACKEND,
                            resin_quick_script_backend_iface_init))

static void
resin_quick_script_backend_class_init (ResinQuickScriptBackendClass * klass)
{
  GObjectClass * object_class = G_OBJECT_CLASS (klass);

  object_class->dispose = resin_quick_script_backend_dispose;
  object_class->finalize = resin_quick_script_backend_finalize;
}

static void
resin_quick_script_backend_iface_init (gpointer g_iface,
                                     gpointer iface_data)
{
  ResinScriptBackendInterface * iface = g_iface;

  iface->create = resin_quick_script_backend_create;
  iface->create_finish = resin_quick_script_backend_create_finish;
  iface->create_sync = resin_quick_script_backend_create_sync;
  iface->create_from_bytes = resin_quick_script_backend_create_from_bytes;
  iface->create_from_bytes_finish =
      resin_quick_script_backend_create_from_bytes_finish;
  iface->create_from_bytes_sync =
      resin_quick_script_backend_create_from_bytes_sync;

  iface->compile = resin_quick_script_backend_compile;
  iface->compile_finish = resin_quick_script_backend_compile_finish;
  iface->compile_sync = resin_quick_script_backend_compile_sync;
  iface->snapshot = resin_quick_script_backend_snapshot;
  iface->snapshot_finish = resin_quick_script_backend_snapshot_finish;
  iface->snapshot_sync = resin_quick_script_backend_snapshot_sync;

  iface->with_lock_held = resin_quick_script_backend_with_lock_held;
  iface->is_locked = resin_quick_script_backend_is_locked;
}

static void
resin_quick_script_backend_init (ResinQuickScriptBackend * self)
{
  g_mutex_init (&self->mutex);
  g_rec_mutex_init (&self->scope_mutex);
  self->scope_mutex_trap_depth = 0;

  self->scheduler = g_object_ref (resin_script_backend_get_scheduler ());
}

static void
resin_quick_script_backend_dispose (GObject * object)
{
  ResinQuickScriptBackend * self = RESIN_QUICK_SCRIPT_BACKEND (object);

  g_clear_object (&self->scheduler);

  G_OBJECT_CLASS (resin_quick_script_backend_parent_class)->dispose (object);
}

static void
resin_quick_script_backend_finalize (GObject * object)
{
  ResinQuickScriptBackend * self = RESIN_QUICK_SCRIPT_BACKEND (object);

  g_mutex_clear (&self->mutex);
  g_rec_mutex_clear (&self->scope_mutex);

  G_OBJECT_CLASS (resin_quick_script_backend_parent_class)->finalize (object);
}

JSRuntime *
resin_quick_script_backend_make_runtime (ResinQuickScriptBackend * self)
{
  JSRuntime * rt;

#ifndef HAVE_ASAN
  const JSMallocFunctions mf = {
    resin_quick_malloc,
    resin_quick_free,
    resin_quick_realloc,
    resin_quick_malloc_usable_size
  };

  rt = JS_NewRuntime2 (&mf, self);
#else
  rt = JS_NewRuntime ();
#endif

#ifdef HAVE_TINY_STACK
  JS_SetMaxStackSize (rt, RESIN_QUICK_TINY_STACK_SIZE);
#endif

  return rt;
}

ResinESProgram *
resin_quick_script_backend_compile_program (ResinQuickScriptBackend * self,
                                          JSContext * ctx,
                                          const gchar * name,
                                          const gchar * source,
                                          GError ** error)
{
  ResinESProgram * program;
  ResinCompileProgramOperation op;
  JSRuntime * rt;
  const gchar * package_marker = "📦\n";
  const gchar * delimiter_marker = "\n✄\n";
  const gchar * alias_marker = "\n↻ ";
  ResinESAsset * entrypoint = NULL;

  program = resin_es_program_new ();

  op.program = program;
  op.error = NULL;

  rt = JS_GetRuntime (ctx);

  if (g_str_has_prefix (source, package_marker))
  {
    const gchar * source_end, * header_cursor;

    JS_SetModuleLoaderFunc (rt,
        resin_normalize_module_name_during_compilation,
        resin_load_module_during_compilation,
        &op);

    source_end = source + strlen (source);
    header_cursor = source + strlen (package_marker);

    do
    {
      const gchar * asset_cursor, * header_end;
      guint i;
      JSValue val;

      entrypoint = NULL;

      asset_cursor = strstr (header_cursor, delimiter_marker);
      if (asset_cursor == NULL)
        goto malformed_package;

      header_end = asset_cursor;

      for (i = 0; header_cursor != header_end; i++)
      {
        guint64 asset_size;
        const gchar * size_end, * rest_start, * rest_end;
        gchar * asset_name, * asset_data;
        ResinESAsset * asset;

        if (i != 0 && !g_str_has_prefix (asset_cursor, delimiter_marker))
          goto malformed_package;
        asset_cursor += strlen (delimiter_marker);

        asset_size = g_ascii_strtoull (header_cursor, (gchar **) &size_end, 10);
        if (asset_size == 0 || asset_size > RESIN_MAX_ASSET_SIZE)
          goto malformed_package;
        if (asset_cursor + asset_size > source_end)
          goto malformed_package;

        rest_start = size_end + 1;
        rest_end = strchr (rest_start, '\n');

        asset_name = g_strndup (rest_start, rest_end - rest_start);
        if (g_hash_table_contains (program->es_assets, asset_name))
        {
          g_free (asset_name);
          goto malformed_package;
        }

        asset_data = g_strndup (asset_cursor, asset_size);

        asset = resin_es_asset_new (asset_name, asset_data, asset_size, g_free);
        g_hash_table_insert (program->es_assets, asset_name, asset);

        while (g_str_has_prefix (rest_end, alias_marker))
        {
          const gchar * alias_start, * alias_end;
          gchar * asset_alias;

          alias_start = rest_end + strlen (alias_marker);
          alias_end = strchr (alias_start, '\n');

          asset_alias = g_strndup (alias_start, alias_end - alias_start);
          if (g_hash_table_contains (program->es_assets, asset_alias))
          {
            g_free (asset_alias);
            goto malformed_package;
          }
          g_hash_table_insert (program->es_assets, asset_alias,
              resin_es_asset_ref (asset));

          rest_end = alias_end;
        }

        if (entrypoint == NULL && g_str_has_suffix (asset_name, ".js"))
          entrypoint = asset;

        header_cursor = rest_end;
        asset_cursor += asset_size;
      }

      if (entrypoint == NULL)
        goto malformed_package;

      val = resin_compile_module (ctx, entrypoint);
      if (JS_IsException (val))
        goto malformed_entrypoint;

      g_array_append_val (program->entrypoints, val);

      if (g_str_has_prefix (asset_cursor, delimiter_marker))
        header_cursor = asset_cursor + strlen (delimiter_marker);
      else
        header_cursor = NULL;
    }
    while (header_cursor != NULL);
  }
  else
  {
    JSValue val;

    program->global_filename = g_strconcat ("/", name, ".js", NULL);

    val = JS_Eval (ctx, source, strlen (source), program->global_filename,
        JS_EVAL_TYPE_GLOBAL | JS_EVAL_FLAG_STRICT | JS_EVAL_FLAG_COMPILE_ONLY);

    if (JS_IsException (val))
      goto malformed_code;

    g_array_append_val (program->entrypoints, val);

    program->global_source_map = resin_source_map_try_extract_inline (source);
  }

  goto beach;

malformed_package:
  {
    op.error = g_error_new (
        RESIN_ERROR,
        RESIN_ERROR_INVALID_DATA,
        "Malformed package");

    goto propagate_error;
  }
malformed_entrypoint:
  {
    if (op.error == NULL)
      op.error = resin_capture_parse_error (ctx, entrypoint->name);

    goto propagate_error;
  }
malformed_code:
  {
    JSValue exception_val, line_val;
    const char * message;
    uint32_t line;

    exception_val = JS_GetException (ctx);

    message = JS_ToCString (ctx, exception_val);

    line_val = JS_GetPropertyStr (ctx, exception_val, "lineNumber");
    JS_ToUint32 (ctx, &line, line_val);

    op.error = g_error_new (
        RESIN_ERROR,
        RESIN_ERROR_FAILED,
        "Script(line %u): %s",
        line,
        message);

    JS_FreeValue (ctx, line_val);
    JS_FreeCString (ctx, message);
    JS_FreeValue (ctx, exception_val);

    goto propagate_error;
  }
propagate_error:
  {
    g_propagate_error (error, op.error);

    resin_es_program_free (program, ctx);
    program = NULL;

    goto beach;
  }
beach:
  {
    if (program != NULL)
    {
      JS_SetModuleLoaderFunc (rt,
          resin_normalize_module_name_during_runtime,
          resin_load_module_during_runtime,
          program);
    }
    else
    {
      JS_SetModuleLoaderFunc (rt, NULL, NULL, NULL);
    }

    return program;
  }
}

static char *
resin_normalize_module_name_during_compilation (JSContext * ctx,
                                              const char * base_name,
                                              const char * name,
                                              void * opaque)
{
  ResinCompileProgramOperation * op = opaque;

  return resin_es_program_normalize_module_name (op->program, ctx, base_name,
      name);
}

static char *
resin_normalize_module_name_during_runtime (JSContext * ctx,
                                          const char * base_name,
                                          const char * name,
                                          void * opaque)
{
  ResinESProgram * program = opaque;

  return resin_es_program_normalize_module_name (program, ctx, base_name, name);
}

static JSModuleDef *
resin_load_module_during_compilation (JSContext * ctx,
                                    const char * module_name,
                                    void * opaque)
{
  ResinCompileProgramOperation * op = opaque;
  ResinESAsset * asset;
  JSValue val;

  asset = g_hash_table_lookup (op->program->es_assets, module_name);
  if (asset == NULL)
    goto not_found;

  val = resin_compile_module (ctx, asset);
  if (JS_IsException (val))
    goto malformed_module;

  JS_FreeValue (ctx, val);

  return JS_VALUE_GET_PTR (val);

not_found:
  {
    if (op->error == NULL)
    {
      op->error = g_error_new (
          RESIN_ERROR,
          RESIN_ERROR_FAILED,
          "Could not load module '%s'",
          module_name);
    }

    return NULL;
  }
malformed_module:
  {
    if (op->error == NULL)
      op->error = resin_capture_parse_error (ctx, asset->name);

    return NULL;
  }
}

static JSModuleDef *
resin_load_module_during_runtime (JSContext * ctx,
                                const char * module_name,
                                void * opaque)
{
  ResinESProgram * program = opaque;
  ResinESAsset * asset;
  JSValue val;

  asset = g_hash_table_lookup (program->es_assets, module_name);
  if (asset == NULL)
    goto not_found;

  val = resin_compile_module (ctx, asset);
  if (JS_IsException (val))
    return NULL;

  JS_FreeValue (ctx, val);

  return JS_VALUE_GET_PTR (val);

not_found:
  {
    gchar * message;
    JSValue error;

    message = g_strdup_printf ("could not load module '%s'", module_name);

    error = JS_NewError (ctx);
    JS_SetPropertyStr (ctx, error, "message", JS_NewString (ctx, message));

    g_free (message);

    JS_Throw (ctx, error);

    return NULL;
  }
}

static JSValue
resin_compile_module (JSContext * ctx,
                    const ResinESAsset * asset)
{
  JSValue val;
  JSModuleDef * mod;
  JSValue meta;
  gchar * url;

  if (((guint8 *) asset->data)[0] == RESIN_QUICKJS_BYTECODE_MAGIC)
  {
    val = JS_ReadObject (ctx, asset->data, asset->data_size,
        JS_READ_OBJ_BYTECODE);
  }
  else
  {
    val = JS_Eval (ctx, asset->data, asset->data_size, asset->name,
        JS_EVAL_TYPE_MODULE | JS_EVAL_FLAG_STRICT | JS_EVAL_FLAG_COMPILE_ONLY);
  }
  if (JS_IsException (val))
    return JS_EXCEPTION;

  mod = JS_VALUE_GET_PTR (val);

  meta = JS_GetImportMeta (ctx, mod);

  url = g_strconcat ("file://", asset->name, NULL);
  JS_DefinePropertyValueStr (ctx, meta, "url", JS_NewString (ctx, url),
      JS_PROP_C_W_E);
  g_free (url);

  JS_FreeValue (ctx, meta);

  return val;
}

ResinESProgram *
resin_quick_script_backend_read_program (ResinQuickScriptBackend * self,
                                       JSContext * ctx,
                                       GBytes * bytecode,
                                       GError ** error)
{
  ResinESProgram * program;
  JSValue val;
  gconstpointer code;
  gsize size;

  program = resin_es_program_new ();

  code = g_bytes_get_data (bytecode, &size);

  val = JS_ReadObject (ctx, code, size, JS_READ_OBJ_BYTECODE);

  if (JS_IsException (val))
    goto malformed_code;

  g_array_append_val (program->entrypoints, val);

  JS_SetModuleLoaderFunc (JS_GetRuntime (ctx),
      resin_normalize_module_name_during_runtime,
      resin_load_module_during_runtime,
      program);

  return program;

malformed_code:
  {
    JSValue exception_val;
    const char * message_str;

    resin_es_program_free (program, ctx);

    exception_val = JS_GetException (ctx);
    message_str = JS_ToCString (ctx, exception_val);

    g_set_error_literal (error, RESIN_ERROR, RESIN_ERROR_FAILED, message_str);

    JS_FreeCString (ctx, message_str);
    JS_FreeValue (ctx, exception_val);

    return NULL;
  }
}

GRecMutex *
resin_quick_script_backend_get_scope_mutex (ResinQuickScriptBackend * self)
{
  return &self->scope_mutex;
}

ResinScriptScheduler *
resin_quick_script_backend_get_scheduler (ResinQuickScriptBackend * self)
{
  return self->scheduler;
}

static void
resin_quick_script_backend_create (ResinScriptBackend * backend,
                                 const gchar * name,
                                 const gchar * source,
                                 GBytes * snapshot,
                                 GCancellable * cancellable,
                                 GAsyncReadyCallback callback,
                                 gpointer user_data)
{
  ResinQuickScriptBackend * self;
  ResinScriptTask * task;

  self = RESIN_QUICK_SCRIPT_BACKEND (backend);

  task = resin_create_script_task_new (self, name, source, snapshot, cancellable,
      callback, user_data);
  resin_script_task_run_in_js_thread (task, self->scheduler);
  g_object_unref (task);
}

static ResinScript *
resin_quick_script_backend_create_finish (ResinScriptBackend * backend,
                                        GAsyncResult * result,
                                        GError ** error)
{
  return resin_script_task_propagate_pointer (RESIN_SCRIPT_TASK (result), error);
}

static ResinScript *
resin_quick_script_backend_create_sync (ResinScriptBackend * backend,
                                      const gchar * name,
                                      const gchar * source,
                                      GBytes * snapshot,
                                      GCancellable * cancellable,
                                      GError ** error)
{
  ResinScript * script;
  ResinQuickScriptBackend * self;
  ResinScriptTask * task;

  self = RESIN_QUICK_SCRIPT_BACKEND (backend);

  task = resin_create_script_task_new (self, name, source, snapshot, cancellable,
      NULL, NULL);
  resin_script_task_run_in_js_thread_sync (task, self->scheduler);
  script = resin_script_task_propagate_pointer (task, error);
  g_object_unref (task);

  return script;
}

static ResinScriptTask *
resin_create_script_task_new (ResinQuickScriptBackend * backend,
                            const gchar * name,
                            const gchar * source,
                            GBytes * snapshot,
                            GCancellable * cancellable,
                            GAsyncReadyCallback callback,
                            gpointer user_data)
{
  ResinScriptTask * task;
  ResinCreateScriptData * d;

  d = g_slice_new (ResinCreateScriptData);
  d->name = g_strdup (name);
  d->source = g_strdup (source);
  d->snapshot = (snapshot != NULL) ? g_bytes_ref (snapshot) : NULL;

  task = resin_script_task_new ((ResinScriptTaskFunc) resin_create_script_task_run,
      backend, cancellable, callback, user_data);
  resin_script_task_set_task_data (task, d,
      (GDestroyNotify) resin_create_script_data_free);

  return task;
}

static void
resin_create_script_task_run (ResinScriptTask * task,
                            ResinQuickScriptBackend * self,
                            ResinCreateScriptData * d,
                            GCancellable * cancellable)
{
  ResinQuickScript * script;
  GError * error = NULL;

  if (d->snapshot != NULL)
  {
    resin_script_task_return_error (task,
        g_error_new (RESIN_ERROR, RESIN_ERROR_NOT_SUPPORTED,
          "snapshots are not supported by the QuickJS runtime"));
    return;
  }

  script = g_object_new (RESIN_QUICK_TYPE_SCRIPT,
      "name", d->name,
      "source", d->source,
      "main-context", resin_script_task_get_context (task),
      "backend", self,
      NULL);

  resin_quick_script_create_context (script, &error);

  if (error == NULL)
  {
    resin_script_task_return_pointer (task, script, g_object_unref);
  }
  else
  {
    resin_script_task_return_error (task, error);
    g_object_unref (script);
  }
}

static void
resin_create_script_data_free (ResinCreateScriptData * d)
{
  g_free (d->name);
  g_free (d->source);
  g_bytes_unref (d->snapshot);

  g_slice_free (ResinCreateScriptData, d);
}

static void
resin_quick_script_backend_create_from_bytes (ResinScriptBackend * backend,
                                            GBytes * bytes,
                                            GBytes * snapshot,
                                            GCancellable * cancellable,
                                            GAsyncReadyCallback callback,
                                            gpointer user_data)
{
  ResinQuickScriptBackend * self = RESIN_QUICK_SCRIPT_BACKEND (backend);
  ResinScriptTask * task;

  task = resin_create_script_from_bytes_task_new (self, bytes, snapshot,
      cancellable, callback, user_data);
  resin_script_task_run_in_js_thread (task, self->scheduler);
  g_object_unref (task);
}

static ResinScript *
resin_quick_script_backend_create_from_bytes_finish (ResinScriptBackend * backend,
                                                   GAsyncResult * result,
                                                   GError ** error)
{
  return resin_script_task_propagate_pointer (RESIN_SCRIPT_TASK (result), error);
}

static ResinScript *
resin_quick_script_backend_create_from_bytes_sync (ResinScriptBackend * backend,
                                                 GBytes * bytes,
                                                 GBytes * snapshot,
                                                 GCancellable * cancellable,
                                                 GError ** error)
{
  ResinQuickScriptBackend * self = RESIN_QUICK_SCRIPT_BACKEND (backend);
  ResinScript * script;
  ResinScriptTask * task;

  task = resin_create_script_from_bytes_task_new (self, bytes, snapshot,
      cancellable, NULL, NULL);
  resin_script_task_run_in_js_thread_sync (task, self->scheduler);
  script = RESIN_SCRIPT (resin_script_task_propagate_pointer (task, error));
  g_object_unref (task);

  return script;
}

static ResinScriptTask *
resin_create_script_from_bytes_task_new (ResinQuickScriptBackend * backend,
                                       GBytes * bytes,
                                       GBytes * snapshot,
                                       GCancellable * cancellable,
                                       GAsyncReadyCallback callback,
                                       gpointer user_data)
{
  ResinScriptTask * task;
  ResinCreateScriptFromBytesData * d;

  d = g_slice_new (ResinCreateScriptFromBytesData);
  d->bytes = g_bytes_ref (bytes);
  d->snapshot = (snapshot != NULL) ? g_bytes_ref (snapshot) : NULL;

  task = resin_script_task_new (
      (ResinScriptTaskFunc) resin_create_script_from_bytes_task_run, backend,
      cancellable, callback, user_data);
  resin_script_task_set_task_data (task, d,
      (GDestroyNotify) resin_create_script_from_bytes_data_free);

  return task;
}

static void
resin_create_script_from_bytes_task_run (ResinScriptTask * task,
                                       ResinQuickScriptBackend * self,
                                       ResinCreateScriptFromBytesData * d,
                                       GCancellable * cancellable)
{
  ResinQuickScript * script;
  GError * error = NULL;

  if (d->snapshot != NULL)
  {
    resin_script_task_return_error (task,
        g_error_new (RESIN_ERROR, RESIN_ERROR_NOT_SUPPORTED,
          "snapshots are not supported by the QuickJS runtime"));
    return;
  }

  script = g_object_new (RESIN_QUICK_TYPE_SCRIPT,
      "bytecode", d->bytes,
      "main-context", resin_script_task_get_context (task),
      "backend", self,
      NULL);

  resin_quick_script_create_context (script, &error);

  if (error == NULL)
  {
    resin_script_task_return_pointer (task, script, g_object_unref);
  }
  else
  {
    resin_script_task_return_error (task, error);
    g_object_unref (script);
  }
}

static void
resin_create_script_from_bytes_data_free (ResinCreateScriptFromBytesData * d)
{
  g_bytes_unref (d->bytes);
  g_bytes_unref (d->snapshot);

  g_slice_free (ResinCreateScriptFromBytesData, d);
}

static void
resin_quick_script_backend_compile (ResinScriptBackend * backend,
                                  const gchar * name,
                                  const gchar * source,
                                  GCancellable * cancellable,
                                  GAsyncReadyCallback callback,
                                  gpointer user_data)
{
  ResinQuickScriptBackend * self;
  ResinScriptTask * task;

  self = RESIN_QUICK_SCRIPT_BACKEND (backend);

  task = resin_compile_script_task_new (self, name, source, cancellable, callback,
      user_data);
  resin_script_task_run_in_js_thread (task, self->scheduler);
  g_object_unref (task);
}

static GBytes *
resin_quick_script_backend_compile_finish (ResinScriptBackend * backend,
                                         GAsyncResult * result,
                                         GError ** error)
{
  return resin_script_task_propagate_pointer (RESIN_SCRIPT_TASK (result), error);
}

static GBytes *
resin_quick_script_backend_compile_sync (ResinScriptBackend * backend,
                                       const gchar * name,
                                       const gchar * source,
                                       GCancellable * cancellable,
                                       GError ** error)
{
  GBytes * bytes;
  ResinQuickScriptBackend * self;
  ResinScriptTask * task;

  self = RESIN_QUICK_SCRIPT_BACKEND (backend);

  task = resin_compile_script_task_new (self, name, source, cancellable, NULL,
      NULL);
  resin_script_task_run_in_js_thread_sync (task, self->scheduler);
  bytes = resin_script_task_propagate_pointer (task, error);
  g_object_unref (task);

  return bytes;
}

static ResinScriptTask *
resin_compile_script_task_new (ResinQuickScriptBackend * backend,
                             const gchar * name,
                             const gchar * source,
                             GCancellable * cancellable,
                             GAsyncReadyCallback callback,
                             gpointer user_data)
{
  ResinScriptTask * task;
  ResinCompileScriptData * d;

  d = g_slice_new (ResinCompileScriptData);
  d->name = g_strdup (name);
  d->source = g_strdup (source);

  task = resin_script_task_new ((ResinScriptTaskFunc) resin_compile_script_task_run,
      backend, cancellable, callback, user_data);
  resin_script_task_set_task_data (task, d,
      (GDestroyNotify) resin_compile_script_data_free);

  return task;
}

static void
resin_compile_script_task_run (ResinScriptTask * task,
                             ResinQuickScriptBackend * self,
                             ResinCompileScriptData * d,
                             GCancellable * cancellable)
{
  JSRuntime * rt;
  JSContext * ctx;
  ResinESProgram * program;
  GError * error = NULL;

  rt = resin_quick_script_backend_make_runtime (self);
  JS_SetStripInfo (rt, JS_STRIP_SOURCE);
  ctx = JS_NewContext (rt);

  program = resin_quick_script_backend_compile_program (self, ctx, d->name,
      d->source, &error);

  if (error == NULL)
  {
    JSValue val;
    uint8_t * code;
    size_t size;
    GBytes * bytes;

    /* TODO: Add support for compiling ESM-flavored scripts to bytecode. */
    val = g_array_index (program->entrypoints, JSValue, 0);

    code = JS_WriteObject (ctx, &size, val, JS_WRITE_OBJ_BYTECODE);
    bytes = g_bytes_new (code, size);
    js_free (ctx, code);

    resin_script_task_return_pointer (task, bytes,
        (GDestroyNotify) g_bytes_unref);

    resin_es_program_free (program, ctx);
  }
  else
  {
    resin_script_task_return_error (task, error);
  }

  JS_FreeContext (ctx);
  JS_FreeRuntime (rt);
}

static void
resin_compile_script_data_free (ResinCompileScriptData * d)
{
  g_free (d->name);
  g_free (d->source);

  g_slice_free (ResinCompileScriptData, d);
}

static void
resin_quick_script_backend_snapshot (ResinScriptBackend * backend,
                                   const gchar * embed_script,
                                   const gchar * warmup_script,
                                   GCancellable * cancellable,
                                   GAsyncReadyCallback callback,
                                   gpointer user_data)
{
  ResinQuickScriptBackend * self;
  ResinScriptTask * task;

  self = RESIN_QUICK_SCRIPT_BACKEND (backend);

  task = resin_snapshot_script_task_new (self, embed_script, warmup_script,
      cancellable, callback, user_data);
  resin_script_task_run_in_js_thread (task, self->scheduler);
  g_object_unref (task);
}

static GBytes *
resin_quick_script_backend_snapshot_finish (ResinScriptBackend * backend,
                                          GAsyncResult * result,
                                          GError ** error)
{
  return resin_script_task_propagate_pointer (RESIN_SCRIPT_TASK (result), error);
}

static GBytes *
resin_quick_script_backend_snapshot_sync (ResinScriptBackend * backend,
                                        const gchar * embed_script,
                                        const gchar * warmup_script,
                                        GCancellable * cancellable,
                                        GError ** error)
{
  GBytes * bytes;
  ResinQuickScriptBackend * self;
  ResinScriptTask * task;

  self = RESIN_QUICK_SCRIPT_BACKEND (backend);

  task = resin_snapshot_script_task_new (self, embed_script, warmup_script,
      cancellable, NULL, NULL);
  resin_script_task_run_in_js_thread_sync (task, self->scheduler);
  bytes = resin_script_task_propagate_pointer (task, error);
  g_object_unref (task);

  return bytes;
}

static ResinScriptTask *
resin_snapshot_script_task_new (ResinQuickScriptBackend * backend,
                              const gchar * embed_script,
                              const gchar * warmup_script,
                              GCancellable * cancellable,
                              GAsyncReadyCallback callback,
                              gpointer user_data)
{
  ResinScriptTask * task;
  ResinSnapshotScriptData * d;

  d = g_slice_new (ResinSnapshotScriptData);
  d->embed_script = g_strdup (embed_script);
  d->warmup_script = g_strdup (warmup_script);

  task = resin_script_task_new ((ResinScriptTaskFunc) resin_snapshot_script_task_run,
      backend, cancellable, callback, user_data);
  resin_script_task_set_task_data (task, d,
      (GDestroyNotify) resin_snapshot_script_data_free);

  return task;
}

static void
resin_snapshot_script_task_run (ResinScriptTask * task,
                              ResinQuickScriptBackend * self,
                              ResinSnapshotScriptData * d,
                              GCancellable * cancellable)
{
  resin_script_task_return_error (task,
      g_error_new (RESIN_ERROR, RESIN_ERROR_NOT_SUPPORTED,
        "not supported by the QuickJS runtime"));
}

static void
resin_snapshot_script_data_free (ResinSnapshotScriptData * d)
{
  g_free (d->embed_script);
  g_free (d->warmup_script);

  g_slice_free (ResinSnapshotScriptData, d);
}

static void
resin_quick_script_backend_with_lock_held (ResinScriptBackend * backend,
                                         ResinScriptBackendLockedFunc func,
                                         gpointer user_data)
{
  ResinQuickScriptBackend * self = RESIN_QUICK_SCRIPT_BACKEND (backend);

  if (g_atomic_int_get (&self->scope_mutex_trap_depth) != 0)
  {
    func (user_data);
    return;
  }

  g_rec_mutex_lock (&self->scope_mutex);
  func (user_data);
  g_rec_mutex_unlock (&self->scope_mutex);
}

static gboolean
resin_quick_script_backend_is_locked (ResinScriptBackend * backend)
{
  ResinQuickScriptBackend * self = RESIN_QUICK_SCRIPT_BACKEND (backend);

  if (g_atomic_int_get (&self->scope_mutex_trap_depth) != 0)
    return FALSE;

  if (!g_rec_mutex_trylock (&self->scope_mutex))
    return TRUE;

  g_rec_mutex_unlock (&self->scope_mutex);

  return FALSE;
}

gboolean
resin_quick_script_backend_is_scope_mutex_trapped (ResinQuickScriptBackend * self)
{
  return g_atomic_int_get (&self->scope_mutex_trap_depth) != 0;
}

void
resin_quick_script_backend_mark_scope_mutex_trapped (ResinQuickScriptBackend * self)
{
  g_atomic_int_inc (&self->scope_mutex_trap_depth);
}

void
resin_quick_script_backend_unmark_scope_mutex_trapped (
    ResinQuickScriptBackend * self)
{
  g_atomic_int_add (&self->scope_mutex_trap_depth, -1);
}

static ResinESProgram *
resin_es_program_new (void)
{
  ResinESProgram * program;
  const ResinQuickRuntimeModule * cur;

  program = g_slice_new0 (ResinESProgram);
  program->entrypoints = g_array_new (FALSE, FALSE, sizeof (JSValue));
  program->es_assets = g_hash_table_new_full (g_str_hash, g_str_equal, g_free,
      (GDestroyNotify) resin_es_asset_unref);

  for (cur = resinjs_runtime_modules; cur->name != NULL; cur++)
  {
    gchar * name;
    ResinESAsset * asset;

    name = g_strconcat ("/kestrel/runtime/", cur->name, NULL);
    asset = resin_es_asset_new (name, cur->bytecode, cur->bytecode_size, NULL);

    if (program->runtime == NULL)
      program->runtime = asset;

    g_hash_table_insert (program->es_assets, name, asset);
  }

  return program;
}

void
resin_es_program_free (ResinESProgram * program,
                     JSContext * ctx)
{
  GArray * entrypoints;
  guint i;

  if (program == NULL)
    return;

  g_free (program->global_source_map);
  g_free (program->global_filename);

  g_clear_pointer (&program->es_assets, g_hash_table_unref);

  entrypoints = program->entrypoints;
  for (i = 0; i != entrypoints->len; i++)
    JS_FreeValue (ctx, g_array_index (entrypoints, JSValue, i));
  g_array_free (entrypoints, TRUE);

  g_slice_free (ResinESProgram, program);
}

gboolean
resin_es_program_is_esm (ResinESProgram * self)
{
  return self->global_filename == NULL;
}

void
resin_es_program_load_runtime (ResinESProgram * self,
                             JSContext * ctx,
                             ResinRuntimeLoadedFunc func,
                             gpointer data,
                             GDestroyNotify data_destroy)
{
  JSValue entrypoint, promise, data_obj, on_success, on_failure, then, catch, v;
  G_GNUC_UNUSED int res;
  ResinLoadRuntimeData * d;

  entrypoint = resin_compile_module (ctx, self->runtime);
  g_assert (!JS_IsException (entrypoint));

  res = JS_ResolveModule (ctx, entrypoint);
  g_assert (res == 0);

  promise = JS_EvalFunction (ctx, entrypoint);
  g_assert (!JS_IsException (promise));

  d = g_slice_new (ResinLoadRuntimeData);
  d->func = func;
  d->data = data;
  d->data_destroy = data_destroy;

  data_obj = JS_NewObject (ctx);
  JS_SetOpaque (data_obj, d);

  on_success = JS_NewCFunctionData (ctx, resin_es_program_on_runtime_loaded, 1,
      RESIN_LOAD_RUNTIME_MAGIC_ON_SUCCESS, 1, &data_obj);
  on_failure = JS_NewCFunctionData (ctx, resin_es_program_on_runtime_loaded, 1,
      RESIN_LOAD_RUNTIME_MAGIC_ON_FAILURE, 1, &data_obj);

  then = JS_GetPropertyStr (ctx, promise, "then");
  catch = JS_GetPropertyStr (ctx, promise, "catch");

  v = JS_Call (ctx, then, promise, 1, &on_success);
  JS_FreeValue (ctx, v);

  v = JS_Call (ctx, catch, promise, 1, &on_failure);
  JS_FreeValue (ctx, v);

  JS_FreeValue (ctx, catch);
  JS_FreeValue (ctx, then);
  JS_FreeValue (ctx, on_failure);
  JS_FreeValue (ctx, on_success);
  JS_FreeValue (ctx, data_obj);
  JS_FreeValue (ctx, promise);
}

static JSValue
resin_es_program_on_runtime_loaded (JSContext * ctx,
                                  JSValueConst this_val,
                                  int argc,
                                  JSValueConst * argv,
                                  int magic,
                                  JSValue * func_data)
{
  ResinLoadRuntimeData * d;
  JSClassID class_id;
  JSValueConst error;

  d = JS_GetAnyOpaque (func_data[0], &class_id);

  error = (magic == RESIN_LOAD_RUNTIME_MAGIC_ON_SUCCESS)
      ? JS_NULL
      : argv[0];
  d->func (error, d->data);

  if (d->data_destroy != NULL)
    d->data_destroy (d->data);
  g_slice_free (ResinLoadRuntimeData, d);

  return JS_UNDEFINED;
}

JSValue
resin_es_program_compile_worker (ResinESProgram * self,
                               JSContext * ctx,
                               const ResinESAsset * asset)
{
  JS_SetModuleLoaderFunc (JS_GetRuntime (ctx),
      resin_normalize_module_name_during_runtime,
      resin_load_module_during_runtime,
      self);

  return resin_compile_module (ctx, asset);
}

static char *
resin_es_program_normalize_module_name (ResinESProgram * self,
                                      JSContext * ctx,
                                      const char * base_name,
                                      const char * name)
{
  char * result;
  const char * base_dir_end;
  guint base_dir_length;
  const char * cursor;

  if (name[0] != '.')
  {
    ResinESAsset * asset;

    asset = g_hash_table_lookup (self->es_assets, name);
    if (asset != NULL)
      return js_strdup (ctx, asset->name);

    return js_strdup (ctx, name);
  }

  /* The following mimics QuickJS' default implementation: */

  base_dir_end = strrchr (base_name, '/');
  if (base_dir_end != NULL)
    base_dir_length = base_dir_end - base_name;
  else
    base_dir_length = 0;

  result = js_malloc (ctx, base_dir_length + 1 + strlen (name) + 1);
  memcpy (result, base_name, base_dir_length);
  result[base_dir_length] = '\0';

  cursor = name;
  while (TRUE)
  {
    if (g_str_has_prefix (cursor, "./"))
    {
      cursor += 2;
    }
    else if (g_str_has_prefix (cursor, "../"))
    {
      char * new_end;

      if (result[0] == '\0')
        break;

      new_end = strrchr (result, '/');
      if (new_end != NULL)
        new_end++;
      else
        new_end = result;

      if (strcmp (new_end, ".") == 0 || strcmp (new_end, "..") == 0)
        break;

      if (new_end > result)
        new_end--;

      *new_end = '\0';

      cursor += 3;
    }
    else
    {
      break;
    }
  }

  strcat (result, "/");
  strcat (result, cursor);

  return result;
}

ResinESAsset *
resin_es_asset_new (const gchar * name,
                  gconstpointer data,
                  gsize data_size,
                  GDestroyNotify data_destroy)
{
  ResinESAsset * asset;

  asset = g_slice_new (ResinESAsset);

  asset->ref_count = 1;

  asset->name = name;

  asset->data = data;
  asset->data_size = data_size;
  asset->data_destroy = data_destroy;

  return asset;
}

ResinESAsset *
resin_es_asset_ref (ResinESAsset * asset)
{
  g_atomic_int_inc (&asset->ref_count);

  return asset;
}

void
resin_es_asset_unref (ResinESAsset * asset)
{
  if (asset == NULL)
    return;

  if (!g_atomic_int_dec_and_test (&asset->ref_count))
    return;

  if (asset->data_destroy != NULL)
    asset->data_destroy ((gpointer) asset->data);

  g_slice_free (ResinESAsset, asset);
}

static GError *
resin_capture_parse_error (JSContext * ctx,
                         const gchar * filename)
{
  GError * error;
  JSValue exception_val, message_val, line_val;
  const char * message;
  uint32_t line;

  exception_val = JS_GetException (ctx);
  message_val = JS_GetPropertyStr (ctx, exception_val, "message");
  line_val = JS_GetPropertyStr (ctx, exception_val, "lineNumber");

  message = JS_ToCString (ctx, message_val);
  JS_ToUint32 (ctx, &line, line_val);

  error = g_error_new (
      RESIN_ERROR,
      RESIN_ERROR_FAILED,
      "Could not parse '%s' line %u: %s",
      filename,
      line,
      message);

  JS_FreeCString (ctx, message);
  JS_FreeValue (ctx, line_val);
  JS_FreeValue (ctx, message_val);

  JS_Throw (ctx, exception_val);

  return error;
}

#ifndef HAVE_ASAN

static void *
resin_quick_malloc (JSMallocState * state,
                  size_t size)
{
  void * ptr;

  ptr = resin_malloc (size);

  state->malloc_count++;
  state->malloc_size += resin_malloc_usable_size (ptr);

  return ptr;
}

static void
resin_quick_free (JSMallocState * state,
                void * ptr)
{
  state->malloc_count--;
  state->malloc_size -= resin_malloc_usable_size (ptr);

  resin_free (ptr);
}

static void *
resin_quick_realloc (JSMallocState * state,
                   void * ptr,
                   size_t size)
{
  void * new_ptr;
  size_t old_size;

  old_size = resin_malloc_usable_size (ptr);

  new_ptr = resin_realloc (ptr, size);

  state->malloc_size += resin_malloc_usable_size (new_ptr) - old_size;

  return new_ptr;
}

static size_t
resin_quick_malloc_usable_size (const void * ptr)
{
  return resin_malloc_usable_size (ptr);
}

#endif
