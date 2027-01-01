/*
 * Copyright (C) 2010-2026 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 * Copyright (C) 2013 Karl Trygve Kalleberg <karltk@boblycat.org>
 * Copyright (C) 2020 Francesco Tamagni <mrmacete@protonmail.ch>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#include "resinv8scriptbackend.h"

#include "resinscripttask.h"
#include "resinv8platform.h"
#include "resinv8script-priv.h"

#include <resin/resininterceptor.h>
#include <string.h>

#define RESIN_V8_FLAGS \
    "--no-freeze-flags-after-init " \
    "--turbo-instruction-scheduling " \
    "--use-strict " \
    "--expose-gc " \
    "--wasm-staging"

#define RESIN_V8_SCRIPT_BACKEND_LOCK(o) g_mutex_lock (&(o)->mutex)
#define RESIN_V8_SCRIPT_BACKEND_UNLOCK(o) g_mutex_unlock (&(o)->mutex)

using namespace v8;
using namespace v8_inspector;

struct _ResinV8ScriptBackend
{
  GObject parent;

  volatile gint scope_mutex_trap_depth;

  GMutex mutex;
  GHashTable * live_scripts;
  ResinV8Platform * platform;
};

struct ResinCreateScriptData
{
  gchar * name;
  gchar * source;
  GBytes * snapshot;
};

struct ResinCreateScriptFromBytesData
{
  GBytes * bytes;
  GBytes * snapshot;
};

struct ResinCompileScriptData
{
  gchar * name;
  gchar * source;
};

struct ResinSnapshotScriptData
{
  gchar * embed_script;
  gchar * warmup_script;
};

static void resin_v8_script_backend_iface_init (gpointer g_iface,
    gpointer iface_data);
static void resin_v8_script_backend_finalize (GObject * object);

static void resin_v8_script_backend_create (ResinScriptBackend * backend,
    const gchar * name, const gchar * source, GBytes * snapshot,
    GCancellable * cancellable, GAsyncReadyCallback callback,
    gpointer user_data);
static ResinScript * resin_v8_script_backend_create_finish (
    ResinScriptBackend * backend, GAsyncResult * result, GError ** error);
static ResinScript * resin_v8_script_backend_create_sync (
    ResinScriptBackend * backend, const gchar * name, const gchar * source,
    GBytes * snapshot, GCancellable * cancellable, GError ** error);
static ResinScriptTask * resin_create_script_task_new (ResinV8ScriptBackend * backend,
    const gchar * name, const gchar * source, GBytes * snapshot,
    GCancellable * cancellable, GAsyncReadyCallback callback,
    gpointer user_data);
static void resin_create_script_task_run (ResinScriptTask * task,
    ResinV8ScriptBackend * self, ResinCreateScriptData * d,
    GCancellable * cancellable);
static void resin_create_script_data_free (ResinCreateScriptData * d);
static void resin_v8_script_backend_create_from_bytes (ResinScriptBackend * backend,
    GBytes * bytes, GBytes * snapshot, GCancellable * cancellable,
    GAsyncReadyCallback callback, gpointer user_data);
static ResinScript * resin_v8_script_backend_create_from_bytes_finish (
    ResinScriptBackend * backend, GAsyncResult * result, GError ** error);
static ResinScript * resin_v8_script_backend_create_from_bytes_sync (
    ResinScriptBackend * backend, GBytes * bytes, GBytes * snapshot,
    GCancellable * cancellable, GError ** error);
static ResinScriptTask * resin_create_script_from_bytes_task_new (
    ResinV8ScriptBackend * backend, GBytes * bytes, GBytes * snapshot,
    GCancellable * cancellable, GAsyncReadyCallback callback,
    gpointer user_data);
static void resin_create_script_from_bytes_task_run (ResinScriptTask * task,
    ResinV8ScriptBackend * self, ResinCreateScriptFromBytesData * d,
    GCancellable * cancellable);
static void resin_create_script_from_bytes_data_free (
    ResinCreateScriptFromBytesData * d);

static void resin_v8_script_backend_compile (ResinScriptBackend * backend,
    const gchar * name, const gchar * source, GCancellable * cancellable,
    GAsyncReadyCallback callback, gpointer user_data);
static GBytes * resin_v8_script_backend_compile_finish (
    ResinScriptBackend * backend, GAsyncResult * result, GError ** error);
static GBytes * resin_v8_script_backend_compile_sync (ResinScriptBackend * backend,
    const gchar * name, const gchar * source, GCancellable * cancellable,
    GError ** error);
static ResinScriptTask * resin_compile_script_task_new (
    ResinV8ScriptBackend * backend, const gchar * name, const gchar * source,
    GCancellable * cancellable, GAsyncReadyCallback callback,
    gpointer user_data);
static void resin_compile_script_task_run (ResinScriptTask * task,
    ResinV8ScriptBackend * self, ResinCompileScriptData * d,
    GCancellable * cancellable);
static void resin_compile_script_data_free (ResinCompileScriptData * d);
static void resin_v8_script_backend_snapshot (ResinScriptBackend * backend,
    const gchar * embed_script, const gchar * warmup_script,
    GCancellable * cancellable, GAsyncReadyCallback callback,
    gpointer user_data);
static GBytes * resin_v8_script_backend_snapshot_finish (
    ResinScriptBackend * backend, GAsyncResult * result, GError ** error);
static GBytes * resin_v8_script_backend_snapshot_sync (ResinScriptBackend * backend,
    const gchar * embed_script, const gchar * warmup_script,
    GCancellable * cancellable, GError ** error);
static ResinScriptTask * resin_snapshot_script_task_new (
    ResinV8ScriptBackend * backend, const gchar * embed_script,
    const gchar * warmup_script, GCancellable * cancellable,
    GAsyncReadyCallback callback, gpointer user_data);
static void resin_snapshot_script_task_run (ResinScriptTask * task,
    ResinV8ScriptBackend * self, ResinSnapshotScriptData * d,
    GCancellable * cancellable);
static StartupData resin_create_snapshot (const gchar * embed_script,
    ResinV8Platform * platform, GError ** error);
static StartupData resin_warm_up_snapshot (StartupData cold,
    const gchar * warmup_script, ResinV8Platform * platform, GError ** error);
static bool resin_run_code (Isolate * isolate, Local<Context> context,
    const gchar * source, const gchar * name, GError ** error);
static void resin_snapshot_script_data_free (ResinSnapshotScriptData * d);
static void resin_snapshot_script_blob_free (char * blob);

static void resin_v8_script_backend_with_lock_held (ResinScriptBackend * backend,
    ResinScriptBackendLockedFunc func, gpointer user_data);
static gboolean resin_v8_script_backend_is_locked (ResinScriptBackend * backend);

static void resin_v8_script_backend_on_context_created (ResinV8ScriptBackend * self,
    Local<Context> * context, ResinV8Script * script);
static void resin_v8_script_backend_on_context_destroyed (
    ResinV8ScriptBackend * self, Local<Context> * context, ResinV8Script * script);

G_DEFINE_TYPE_EXTENDED (ResinV8ScriptBackend,
                        resin_v8_script_backend,
                        G_TYPE_OBJECT,
                        0,
                        G_IMPLEMENT_INTERFACE (RESIN_TYPE_SCRIPT_BACKEND,
                            resin_v8_script_backend_iface_init))

static void
resin_v8_script_backend_class_init (ResinV8ScriptBackendClass * klass)
{
  auto object_class = G_OBJECT_CLASS (klass);

  object_class->finalize = resin_v8_script_backend_finalize;
}

static void
resin_v8_script_backend_iface_init (gpointer g_iface,
                                  gpointer iface_data)
{
  auto iface = (ResinScriptBackendInterface *) g_iface;

  iface->create = resin_v8_script_backend_create;
  iface->create_finish = resin_v8_script_backend_create_finish;
  iface->create_sync = resin_v8_script_backend_create_sync;
  iface->create_from_bytes = resin_v8_script_backend_create_from_bytes;
  iface->create_from_bytes_finish =
      resin_v8_script_backend_create_from_bytes_finish;
  iface->create_from_bytes_sync = resin_v8_script_backend_create_from_bytes_sync;

  iface->compile = resin_v8_script_backend_compile;
  iface->compile_finish = resin_v8_script_backend_compile_finish;
  iface->compile_sync = resin_v8_script_backend_compile_sync;
  iface->snapshot = resin_v8_script_backend_snapshot;
  iface->snapshot_finish = resin_v8_script_backend_snapshot_finish;
  iface->snapshot_sync = resin_v8_script_backend_snapshot_sync;

  iface->with_lock_held = resin_v8_script_backend_with_lock_held;
  iface->is_locked = resin_v8_script_backend_is_locked;
}

static void
resin_v8_script_backend_init (ResinV8ScriptBackend * self)
{
  self->scope_mutex_trap_depth = 0;

  g_mutex_init (&self->mutex);
  self->live_scripts = g_hash_table_new (NULL, NULL);
  self->platform = NULL;
}

static void
resin_v8_script_backend_finalize (GObject * object)
{
  auto self = RESIN_V8_SCRIPT_BACKEND (object);

  delete self->platform;
  g_hash_table_unref (self->live_scripts);
  g_mutex_clear (&self->mutex);

  G_OBJECT_CLASS (resin_v8_script_backend_parent_class)->finalize (object);
}

gpointer
resin_v8_script_backend_get_platform (ResinV8ScriptBackend * self)
{
  if (self->platform == NULL)
  {
    GString * flags;

    flags = g_string_new (RESIN_V8_FLAGS);

    if (resin_process_get_code_signing_policy () == RESIN_CODE_SIGNING_REQUIRED)
    {
      g_string_append (flags, " --jitless");
    }

    const gchar * extra_flags = g_getenv ("KESTREL_V8_EXTRA_FLAGS");
    if (extra_flags != NULL)
    {
      g_string_append_c (flags, ' ');
      g_string_append (flags, extra_flags);
    }

    V8::SetFlagsFromString (flags->str, (size_t) flags->len);

    g_string_free (flags, TRUE);

    self->platform = new ResinV8Platform ();
  }

  return self->platform;
}

ResinScriptScheduler *
resin_v8_script_backend_get_scheduler (ResinV8ScriptBackend * self)
{
  auto platform = (ResinV8Platform *) resin_v8_script_backend_get_platform (self);

  return platform->GetScheduler ();
}

static void
resin_v8_script_backend_create (ResinScriptBackend * backend,
                              const gchar * name,
                              const gchar * source,
                              GBytes * snapshot,
                              GCancellable * cancellable,
                              GAsyncReadyCallback callback,
                              gpointer user_data)
{
  auto self = RESIN_V8_SCRIPT_BACKEND (backend);

  auto task = resin_create_script_task_new (self, name, source, snapshot,
      cancellable, callback, user_data);
  resin_script_task_run_in_js_thread (task,
      resin_v8_script_backend_get_scheduler (self));
  g_object_unref (task);
}

static ResinScript *
resin_v8_script_backend_create_finish (ResinScriptBackend * backend,
                                     GAsyncResult * result,
                                     GError ** error)
{
  return RESIN_SCRIPT (resin_script_task_propagate_pointer (
      RESIN_SCRIPT_TASK (result), error));
}

static ResinScript *
resin_v8_script_backend_create_sync (ResinScriptBackend * backend,
                                   const gchar * name,
                                   const gchar * source,
                                   GBytes * snapshot,
                                   GCancellable * cancellable,
                                   GError ** error)
{
  auto self = RESIN_V8_SCRIPT_BACKEND (backend);

  auto task = resin_create_script_task_new (self, name, source, snapshot,
      cancellable, NULL, NULL);
  resin_script_task_run_in_js_thread_sync (task,
      resin_v8_script_backend_get_scheduler (self));
  auto script = RESIN_SCRIPT (resin_script_task_propagate_pointer (task, error));
  g_object_unref (task);

  return script;
}

static ResinScriptTask *
resin_create_script_task_new (ResinV8ScriptBackend * backend,
                            const gchar * name,
                            const gchar * source,
                            GBytes * snapshot,
                            GCancellable * cancellable,
                            GAsyncReadyCallback callback,
                            gpointer user_data)
{
  auto d = g_slice_new (ResinCreateScriptData);
  d->name = g_strdup (name);
  d->source = g_strdup (source);
  d->snapshot = (snapshot != NULL) ? g_bytes_ref (snapshot) : NULL;

  auto task = resin_script_task_new (
      (ResinScriptTaskFunc) resin_create_script_task_run, backend, cancellable,
      callback, user_data);
  resin_script_task_set_task_data (task, d,
      (GDestroyNotify) resin_create_script_data_free);
  return task;
}

static void
resin_create_script_task_run (ResinScriptTask * task,
                            ResinV8ScriptBackend * self,
                            ResinCreateScriptData * d,
                            GCancellable * cancellable)
{
  auto script = RESIN_V8_SCRIPT (g_object_new (RESIN_V8_TYPE_SCRIPT,
      "name", d->name,
      "source", d->source,
      "snapshot", d->snapshot,
      "main-context", resin_script_task_get_context (task),
      "backend", self,
      NULL));
  g_signal_connect_swapped (script, "context-created",
      G_CALLBACK (resin_v8_script_backend_on_context_created), self);
  g_signal_connect_swapped (script, "context-destroyed",
      G_CALLBACK (resin_v8_script_backend_on_context_destroyed), self);

  GError * error = NULL;
  resin_v8_script_create_context (script, &error);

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
resin_v8_script_backend_create_from_bytes (ResinScriptBackend * backend,
                                         GBytes * bytes,
                                         GBytes * snapshot,
                                         GCancellable * cancellable,
                                         GAsyncReadyCallback callback,
                                         gpointer user_data)
{
  auto self = RESIN_V8_SCRIPT_BACKEND (backend);

  auto task = resin_create_script_from_bytes_task_new (self, bytes, snapshot,
      cancellable, callback, user_data);
  resin_script_task_run_in_js_thread (task,
      resin_v8_script_backend_get_scheduler (self));
  g_object_unref (task);
}

static ResinScript *
resin_v8_script_backend_create_from_bytes_finish (ResinScriptBackend * backend,
                                                GAsyncResult * result,
                                                GError ** error)
{
  return RESIN_SCRIPT (resin_script_task_propagate_pointer (
      RESIN_SCRIPT_TASK (result), error));
}

static ResinScript *
resin_v8_script_backend_create_from_bytes_sync (ResinScriptBackend * backend,
                                              GBytes * bytes,
                                              GBytes * snapshot,
                                              GCancellable * cancellable,
                                              GError ** error)
{
  auto self = RESIN_V8_SCRIPT_BACKEND (backend);

  auto task = resin_create_script_from_bytes_task_new (self, bytes, snapshot,
      cancellable, NULL, NULL);
  resin_script_task_run_in_js_thread_sync (task,
      resin_v8_script_backend_get_scheduler (self));
  auto script = RESIN_SCRIPT (resin_script_task_propagate_pointer (task, error));
  g_object_unref (task);

  return script;
}

static ResinScriptTask *
resin_create_script_from_bytes_task_new (ResinV8ScriptBackend * backend,
                                       GBytes * bytes,
                                       GBytes * snapshot,
                                       GCancellable * cancellable,
                                       GAsyncReadyCallback callback,
                                       gpointer user_data)
{
  auto d = g_slice_new (ResinCreateScriptFromBytesData);
  d->bytes = g_bytes_ref (bytes);
  d->snapshot = (snapshot != NULL) ? g_bytes_ref (snapshot) : NULL;

  auto task = resin_script_task_new (
      (ResinScriptTaskFunc) resin_create_script_from_bytes_task_run, backend,
      cancellable, callback, user_data);
  resin_script_task_set_task_data (task, d,
      (GDestroyNotify) resin_create_script_from_bytes_data_free);
  return task;
}

static void
resin_create_script_from_bytes_task_run (ResinScriptTask * task,
                                       ResinV8ScriptBackend * self,
                                       ResinCreateScriptFromBytesData * d,
                                       GCancellable * cancellable)
{
  auto error = g_error_new (RESIN_ERROR, RESIN_ERROR_NOT_SUPPORTED,
      "script creation from bytecode is not supported by the V8 runtime");
  resin_script_task_return_error (task, error);
}

static void
resin_create_script_from_bytes_data_free (ResinCreateScriptFromBytesData * d)
{
  g_bytes_unref (d->bytes);
  g_bytes_unref (d->snapshot);

  g_slice_free (ResinCreateScriptFromBytesData, d);
}

static void
resin_v8_script_backend_compile (ResinScriptBackend * backend,
                               const gchar * name,
                               const gchar * source,
                               GCancellable * cancellable,
                               GAsyncReadyCallback callback,
                               gpointer user_data)
{
  auto self = RESIN_V8_SCRIPT_BACKEND (backend);

  auto task = resin_compile_script_task_new (self, name, source, cancellable,
      callback, user_data);
  resin_script_task_run_in_js_thread (task,
      resin_v8_script_backend_get_scheduler (self));
  g_object_unref (task);
}

static GBytes *
resin_v8_script_backend_compile_finish (ResinScriptBackend * backend,
                                      GAsyncResult * result,
                                      GError ** error)
{
  return (GBytes *) resin_script_task_propagate_pointer (RESIN_SCRIPT_TASK (result),
      error);
}

static GBytes *
resin_v8_script_backend_compile_sync (ResinScriptBackend * backend,
                                    const gchar * name,
                                    const gchar * source,
                                    GCancellable * cancellable,
                                    GError ** error)
{
  auto self = RESIN_V8_SCRIPT_BACKEND (backend);

  auto task =
      resin_compile_script_task_new (self, name, source, cancellable, NULL, NULL);
  resin_script_task_run_in_js_thread_sync (task,
      resin_v8_script_backend_get_scheduler (self));
  auto bytes = (GBytes *) resin_script_task_propagate_pointer (task, error);
  g_object_unref (task);

  return bytes;
}

static ResinScriptTask *
resin_compile_script_task_new (ResinV8ScriptBackend * backend,
                             const gchar * name,
                             const gchar * source,
                             GCancellable * cancellable,
                             GAsyncReadyCallback callback,
                             gpointer user_data)
{
  auto d = g_slice_new (ResinCompileScriptData);
  d->name = g_strdup (name);
  d->source = g_strdup (source);

  auto task = resin_script_task_new (
      (ResinScriptTaskFunc) resin_compile_script_task_run, backend, cancellable,
      callback, user_data);
  resin_script_task_set_task_data (task, d,
      (GDestroyNotify) resin_compile_script_data_free);
  return task;
}

static void
resin_compile_script_task_run (ResinScriptTask * task,
                             ResinV8ScriptBackend * self,
                             ResinCompileScriptData * d,
                             GCancellable * cancellable)
{
  auto error = g_error_new (RESIN_ERROR, RESIN_ERROR_NOT_SUPPORTED,
      "compilation to bytecode is not supported by the V8 runtime");
  resin_script_task_return_error (task, error);
}

static void
resin_compile_script_data_free (ResinCompileScriptData * d)
{
  g_free (d->name);
  g_free (d->source);

  g_slice_free (ResinCompileScriptData, d);
}

static void
resin_v8_script_backend_snapshot (ResinScriptBackend * backend,
                                const gchar * embed_script,
                                const gchar * warmup_script,
                                GCancellable * cancellable,
                                GAsyncReadyCallback callback,
                                gpointer user_data)
{
  auto self = RESIN_V8_SCRIPT_BACKEND (backend);

  auto task = resin_snapshot_script_task_new (self, embed_script, warmup_script,
      cancellable, callback, user_data);
  resin_script_task_run_in_js_thread (task,
      resin_v8_script_backend_get_scheduler (self));
  g_object_unref (task);
}

static GBytes *
resin_v8_script_backend_snapshot_finish (ResinScriptBackend * backend,
                                       GAsyncResult * result,
                                       GError ** error)
{
  return (GBytes *) resin_script_task_propagate_pointer (RESIN_SCRIPT_TASK (result),
      error);
}

static GBytes *
resin_v8_script_backend_snapshot_sync (ResinScriptBackend * backend,
                                     const gchar * embed_script,
                                     const gchar * warmup_script,
                                     GCancellable * cancellable,
                                     GError ** error)
{
  auto self = RESIN_V8_SCRIPT_BACKEND (backend);

  auto task = resin_snapshot_script_task_new (self, embed_script, warmup_script,
      cancellable, NULL, NULL);
  resin_script_task_run_in_js_thread_sync (task,
      resin_v8_script_backend_get_scheduler (self));
  auto bytes = (GBytes *) resin_script_task_propagate_pointer (task, error);
  g_object_unref (task);

  return bytes;
}

static ResinScriptTask *
resin_snapshot_script_task_new (ResinV8ScriptBackend * backend,
                              const gchar * embed_script,
                              const gchar * warmup_script,
                              GCancellable * cancellable,
                              GAsyncReadyCallback callback,
                              gpointer user_data)
{
  auto d = g_slice_new (ResinSnapshotScriptData);
  d->embed_script = g_strdup (embed_script);
  d->warmup_script = g_strdup (warmup_script);

  auto task = resin_script_task_new (
      (ResinScriptTaskFunc) resin_snapshot_script_task_run, backend, cancellable,
      callback, user_data);
  resin_script_task_set_task_data (task, d,
      (GDestroyNotify) resin_snapshot_script_data_free);
  return task;
}

static void
resin_snapshot_script_task_run (ResinScriptTask * task,
                              ResinV8ScriptBackend * self,
                              ResinSnapshotScriptData * d,
                              GCancellable * cancellable)
{
  auto platform = (ResinV8Platform *) resin_v8_script_backend_get_platform (self);

  GError * error = NULL;
  StartupData blob = resin_create_snapshot (d->embed_script, platform, &error);

  if (error == NULL && d->warmup_script != NULL)
  {
    StartupData cold = blob;
    blob = resin_warm_up_snapshot (cold, d->warmup_script, platform, &error);
    delete[] cold.data;
  }

  if (error == NULL)
  {
    resin_script_task_return_pointer (task,
        g_bytes_new_with_free_func (blob.data, blob.raw_size,
          (GDestroyNotify) resin_snapshot_script_blob_free,
          (gpointer) blob.data),
        (GDestroyNotify) g_bytes_unref);
  }
  else
  {
    resin_script_task_return_error (task, error);
  }
}

static StartupData
resin_create_snapshot (const gchar * embed_script,
                     ResinV8Platform * platform,
                     GError ** error)
{
  Isolate::CreateParams params;
  params.array_buffer_allocator = platform->GetArrayBufferAllocator ();
  SnapshotCreator creator (params);

  StartupData blob = {};
  auto isolate = creator.GetIsolate ();
  {
    Isolate::Scope isolate_scope (isolate);
    Locker locker (isolate);

    bool success = false;
    {
      HandleScope handle_scope (isolate);
      auto context = Context::New (isolate);

      if (resin_run_code (isolate, context, embed_script, "embedded", error))
      {
        creator.SetDefaultContext (context);
        success = true;
      }
    }

    if (success)
      blob = creator.CreateBlob (SnapshotCreator::FunctionCodeHandling::kKeep);
  }

  platform->ForgetIsolate (isolate);

  return blob;
}

static StartupData
resin_warm_up_snapshot (StartupData cold,
                      const gchar * warmup_script,
                      ResinV8Platform * platform,
                      GError ** error)
{
  Isolate::CreateParams params;
  params.snapshot_blob = &cold;
  params.array_buffer_allocator = platform->GetArrayBufferAllocator ();
  SnapshotCreator creator (params);

  StartupData blob = {};
  auto isolate = creator.GetIsolate ();
  {
    Isolate::Scope isolate_scope (isolate);
    Locker locker (isolate);

    bool success = false;
    {
      HandleScope handle_scope (isolate);
      auto context = Context::New (isolate);

      success = resin_run_code (isolate, context, warmup_script, "warmup", error);
    }

    if (success)
    {
      {
        HandleScope handle_scope (isolate);
        isolate->ContextDisposedNotification (
            ContextDependants::kNoDependants);
        auto context = Context::New (isolate);
        creator.SetDefaultContext (context);
      }

      blob = creator.CreateBlob (SnapshotCreator::FunctionCodeHandling::kKeep);
    }
  }

  platform->ForgetIsolate (isolate);

  return blob;
}

static bool
resin_run_code (Isolate * isolate,
              Local<Context> context,
              const gchar * source,
              const gchar * name,
              GError ** error)
{
  Context::Scope context_scope (context);

  bool success = false;
  Local<Script> code;
  TryCatch trycatch (isolate);
  if (Script::Compile (context, String::NewFromUtf8 (isolate, source)
        .ToLocalChecked ()).ToLocal (&code))
  {
    success = !code->Run (context).IsEmpty ();
  }

  if (!success)
  {
    Local<Message> message = trycatch.Message ();
    Local<Value> exception = trycatch.Exception ();
    String::Utf8Value exception_str (isolate, exception);
    *error = g_error_new (
        RESIN_ERROR,
        RESIN_ERROR_FAILED,
        "%s script line %d: %s",
        name,
        message->GetLineNumber (context).FromMaybe (-1),
        *exception_str);
  }

  return success;
}

static void
resin_snapshot_script_data_free (ResinSnapshotScriptData * d)
{
  g_free (d->embed_script);
  g_free (d->warmup_script);

  g_slice_free (ResinSnapshotScriptData, d);
}

static void
resin_snapshot_script_blob_free (char * blob)
{
  delete[] blob;
}

static void
resin_v8_script_backend_with_lock_held (ResinScriptBackend * backend,
                                      ResinScriptBackendLockedFunc func,
                                      gpointer user_data)
{
  auto self = RESIN_V8_SCRIPT_BACKEND (backend);

  if (g_atomic_int_get (&self->scope_mutex_trap_depth) != 0)
  {
    func (user_data);
    return;
  }

  RESIN_V8_SCRIPT_BACKEND_LOCK (self);

  gint n = g_hash_table_size (self->live_scripts);
  auto lockers = g_newa (Locker, n);

  GHashTableIter iter;
  g_hash_table_iter_init (&iter, self->live_scripts);

  ResinV8Script * script;
  for (gint i = 0;
      g_hash_table_iter_next (&iter, (gpointer *) &script, NULL);
      i++)
  {
    new (&lockers[i]) Locker (script->isolate);
  }

  RESIN_V8_SCRIPT_BACKEND_UNLOCK (self);

  func (user_data);

  for (gint i = n - 1; i != -1; i--)
    lockers[i].~Locker ();
}

static gboolean
resin_v8_script_backend_is_locked (ResinScriptBackend * backend)
{
  auto self = RESIN_V8_SCRIPT_BACKEND (backend);

  if (g_atomic_int_get (&self->scope_mutex_trap_depth) != 0)
    return FALSE;

  RESIN_V8_SCRIPT_BACKEND_LOCK (self);

  GHashTableIter iter;
  g_hash_table_iter_init (&iter, self->live_scripts);

  gboolean is_locked = FALSE;
  ResinV8Script * script;
  while (g_hash_table_iter_next (&iter, (gpointer *) &script, NULL))
  {
    auto isolate = script->isolate;

    if (Locker::IsLocked (isolate))
      continue;

    if (Locker::IsLockedByAnyThread (isolate))
    {
      is_locked = TRUE;
      break;
    }
  }

  RESIN_V8_SCRIPT_BACKEND_UNLOCK (self);

  return is_locked;
}

gboolean
resin_v8_script_backend_is_scope_mutex_trapped (ResinV8ScriptBackend * self)
{
  return g_atomic_int_get (&self->scope_mutex_trap_depth) != 0;
}

void
resin_v8_script_backend_mark_scope_mutex_trapped (ResinV8ScriptBackend * self)
{
  g_atomic_int_inc (&self->scope_mutex_trap_depth);
}

void
resin_v8_script_backend_unmark_scope_mutex_trapped (ResinV8ScriptBackend * self)
{
  g_atomic_int_add (&self->scope_mutex_trap_depth, -1);
}

static void
resin_v8_script_backend_on_context_created (ResinV8ScriptBackend * self,
                                          Local<Context> * context,
                                          ResinV8Script * script)
{
  RESIN_V8_SCRIPT_BACKEND_LOCK (self);
  g_hash_table_add (self->live_scripts, script);
  RESIN_V8_SCRIPT_BACKEND_UNLOCK (self);
}

static void
resin_v8_script_backend_on_context_destroyed (ResinV8ScriptBackend * self,
                                            Local<Context> * context,
                                            ResinV8Script * script)
{
  RESIN_V8_SCRIPT_BACKEND_LOCK (self);
  g_hash_table_remove (self->live_scripts, script);
  RESIN_V8_SCRIPT_BACKEND_UNLOCK (self);
}
