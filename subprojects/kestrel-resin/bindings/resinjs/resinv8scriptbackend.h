/*
 * Copyright (C) 2015-2026 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 * Copyright (C) 2020 Francesco Tamagni <mrmacete@protonmail.ch>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#ifndef __RESIN_V8_SCRIPT_BACKEND_H__
#define __RESIN_V8_SCRIPT_BACKEND_H__

#include "resinscriptbackend.h"
#include "resinscriptscheduler.h"

G_BEGIN_DECLS

#define RESIN_V8_TYPE_SCRIPT_BACKEND (resin_v8_script_backend_get_type ())
G_DECLARE_FINAL_TYPE (ResinV8ScriptBackend, resin_v8_script_backend, RESIN_V8,
    SCRIPT_BACKEND, GObject)

G_GNUC_INTERNAL gpointer resin_v8_script_backend_get_platform (
    ResinV8ScriptBackend * self);
G_GNUC_INTERNAL ResinScriptScheduler * resin_v8_script_backend_get_scheduler (
    ResinV8ScriptBackend * self);
G_GNUC_INTERNAL gboolean resin_v8_script_backend_is_scope_mutex_trapped (
    ResinV8ScriptBackend * self);
G_GNUC_INTERNAL void resin_v8_script_backend_mark_scope_mutex_trapped (
    ResinV8ScriptBackend * self);
G_GNUC_INTERNAL void resin_v8_script_backend_unmark_scope_mutex_trapped (
    ResinV8ScriptBackend * self);

G_END_DECLS

#endif
