/*
 * Copyright (C) 2020-2026 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 * Copyright (C) 2020 Francesco Tamagni <mrmacete@protonmail.ch>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#ifndef __RESIN_QUICK_SCRIPT_BACKEND_PRIV_H__
#define __RESIN_QUICK_SCRIPT_BACKEND_PRIV_H__

#include "resinquickscriptbackend.h"

#include <quickjs.h>

G_BEGIN_DECLS

typedef struct _ResinESProgram ResinESProgram;
typedef struct _ResinESAsset ResinESAsset;

typedef void (* ResinRuntimeLoadedFunc) (JSValue error, gpointer user_data);

struct _ResinESProgram
{
  GArray * entrypoints;

  ResinESAsset * runtime;
  GHashTable * es_assets;

  gchar * global_filename;
  gchar * global_source_map;
};

struct _ResinESAsset
{
  gint ref_count;

  const gchar * name;

  gconstpointer data;
  gsize data_size;
  GDestroyNotify data_destroy;
};

G_GNUC_INTERNAL JSRuntime * resin_quick_script_backend_make_runtime (
    ResinQuickScriptBackend * self);
G_GNUC_INTERNAL ResinESProgram * resin_quick_script_backend_compile_program (
    ResinQuickScriptBackend * self, JSContext * ctx, const gchar * name,
    const gchar * source, GError ** error);
G_GNUC_INTERNAL ResinESProgram * resin_quick_script_backend_read_program (
    ResinQuickScriptBackend * self, JSContext * ctx, GBytes * bytecode,
    GError ** error);
G_GNUC_INTERNAL GRecMutex * resin_quick_script_backend_get_scope_mutex (
    ResinQuickScriptBackend * self);
G_GNUC_INTERNAL ResinScriptScheduler * resin_quick_script_backend_get_scheduler (
    ResinQuickScriptBackend * self);
G_GNUC_INTERNAL gboolean resin_quick_script_backend_is_scope_mutex_trapped (
    ResinQuickScriptBackend * self);
G_GNUC_INTERNAL void resin_quick_script_backend_mark_scope_mutex_trapped (
    ResinQuickScriptBackend * self);
G_GNUC_INTERNAL void resin_quick_script_backend_unmark_scope_mutex_trapped (
    ResinQuickScriptBackend * self);

G_GNUC_INTERNAL void resin_es_program_free (ResinESProgram * program,
    JSContext * ctx);
G_GNUC_INTERNAL gboolean resin_es_program_is_esm (ResinESProgram * self);
G_GNUC_INTERNAL void resin_es_program_load_runtime (ResinESProgram * self,
    JSContext * ctx, ResinRuntimeLoadedFunc func, gpointer data,
    GDestroyNotify data_destroy);
G_GNUC_INTERNAL JSValue resin_es_program_compile_worker (ResinESProgram * self,
    JSContext * ctx, const ResinESAsset * asset);
G_GNUC_INTERNAL ResinESAsset * resin_es_asset_new (const gchar * name,
    gconstpointer data, gsize data_size, GDestroyNotify data_destroy);
G_GNUC_INTERNAL ResinESAsset * resin_es_asset_ref (ResinESAsset * asset);
G_GNUC_INTERNAL void resin_es_asset_unref (ResinESAsset * asset);

G_END_DECLS

#endif
