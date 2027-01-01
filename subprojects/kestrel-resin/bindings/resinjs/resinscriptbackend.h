/*
 * Copyright (C) 2010-2026 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#ifndef __RESIN_SCRIPT_BACKEND_H__
#define __RESIN_SCRIPT_BACKEND_H__

#include <resinjs/resinscript.h>
#include <resinjs/resinscriptapi.h>
#include <resinjs/resinscriptscheduler.h>

G_BEGIN_DECLS

#define RESIN_MAX_ASSET_SIZE (100 * 1024 * 1024)

#define RESIN_TYPE_SCRIPT_BACKEND (resin_script_backend_get_type ())
G_DECLARE_INTERFACE (ResinScriptBackend, resin_script_backend, RESIN, SCRIPT_BACKEND,
    GObject)

typedef void (* ResinScriptBackendLockedFunc) (gpointer user_data);

struct _ResinScriptBackendInterface
{
  GTypeInterface parent;

  void (* create) (ResinScriptBackend * self, const gchar * name,
      const gchar * source, GBytes * snapshot, GCancellable * cancellable,
      GAsyncReadyCallback callback, gpointer user_data);
  ResinScript * (* create_finish) (ResinScriptBackend * self, GAsyncResult * result,
      GError ** error);
  ResinScript * (* create_sync) (ResinScriptBackend * self, const gchar * name,
      const gchar * source, GBytes * snapshot, GCancellable * cancellable,
      GError ** error);
  void (* create_from_bytes) (ResinScriptBackend * self, GBytes * bytes,
      GBytes * snapshot, GCancellable * cancellable,
      GAsyncReadyCallback callback, gpointer user_data);
  ResinScript * (* create_from_bytes_finish) (ResinScriptBackend * self,
      GAsyncResult * result, GError ** error);
  ResinScript * (* create_from_bytes_sync) (ResinScriptBackend * self,
      GBytes * bytes, GBytes * snapshot, GCancellable * cancellable,
      GError ** error);

  void (* compile) (ResinScriptBackend * self, const gchar * name,
      const gchar * source, GCancellable * cancellable,
      GAsyncReadyCallback callback, gpointer user_data);
  GBytes * (* compile_finish) (ResinScriptBackend * self, GAsyncResult * result,
      GError ** error);
  GBytes * (* compile_sync) (ResinScriptBackend * self, const gchar * name,
      const gchar * source, GCancellable * cancellable, GError ** error);
  void (* snapshot) (ResinScriptBackend * self, const gchar * embed_script,
      const gchar * warmup_script, GCancellable * cancellable,
      GAsyncReadyCallback callback, gpointer user_data);
  GBytes * (* snapshot_finish) (ResinScriptBackend * self, GAsyncResult * result,
      GError ** error);
  GBytes * (* snapshot_sync) (ResinScriptBackend * self,
      const gchar * embed_script, const gchar * warmup_script,
      GCancellable * cancellable, GError ** error);

  void (* with_lock_held) (ResinScriptBackend * self,
      ResinScriptBackendLockedFunc func, gpointer user_data);
  gboolean (* is_locked) (ResinScriptBackend * self);
};

RESIN_API ResinScriptBackend * resin_script_backend_obtain (void);
RESIN_API ResinScriptBackend * resin_script_backend_obtain_qjs (void);
RESIN_API ResinScriptBackend * resin_script_backend_obtain_v8 (void);

RESIN_API void resin_script_backend_create (ResinScriptBackend * self,
    const gchar * name, const gchar * source, GBytes * snapshot,
    GCancellable * cancellable, GAsyncReadyCallback callback,
    gpointer user_data);
RESIN_API ResinScript * resin_script_backend_create_finish (ResinScriptBackend * self,
    GAsyncResult * result, GError ** error);
RESIN_API ResinScript * resin_script_backend_create_sync (ResinScriptBackend * self,
    const gchar * name, const gchar * source, GBytes * snapshot,
    GCancellable * cancellable, GError ** error);
RESIN_API void resin_script_backend_create_from_bytes (ResinScriptBackend * self,
    GBytes * bytes, GBytes * snapshot, GCancellable * cancellable,
    GAsyncReadyCallback callback, gpointer user_data);
RESIN_API ResinScript * resin_script_backend_create_from_bytes_finish (
    ResinScriptBackend * self, GAsyncResult * result, GError ** error);
RESIN_API ResinScript * resin_script_backend_create_from_bytes_sync (
    ResinScriptBackend * self, GBytes * bytes, GBytes * snapshot,
    GCancellable * cancellable, GError ** error);

RESIN_API void resin_script_backend_compile (ResinScriptBackend * self,
    const gchar * name, const gchar * source, GCancellable * cancellable,
    GAsyncReadyCallback callback, gpointer user_data);
RESIN_API GBytes * resin_script_backend_compile_finish (ResinScriptBackend * self,
    GAsyncResult * result, GError ** error);
RESIN_API GBytes * resin_script_backend_compile_sync (ResinScriptBackend * self,
    const gchar * name, const gchar * source, GCancellable * cancellable,
    GError ** error);
RESIN_API void resin_script_backend_snapshot (ResinScriptBackend * self,
    const gchar * embed_script, const gchar * warmup_script,
    GCancellable * cancellable, GAsyncReadyCallback callback,
    gpointer user_data);
RESIN_API GBytes * resin_script_backend_snapshot_finish (ResinScriptBackend * self,
    GAsyncResult * result, GError ** error);
RESIN_API GBytes * resin_script_backend_snapshot_sync (ResinScriptBackend * self,
    const gchar * embed_script, const gchar * warmup_script,
    GCancellable * cancellable, GError ** error);

RESIN_API void resin_script_backend_with_lock_held (ResinScriptBackend * self,
    ResinScriptBackendLockedFunc func, gpointer user_data);
RESIN_API gboolean resin_script_backend_is_locked (ResinScriptBackend * self);

RESIN_API ResinScriptScheduler * resin_script_backend_get_scheduler (void);

G_END_DECLS

#endif
