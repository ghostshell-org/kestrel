/*
 * Copyright (C) 2020-2026 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 * Copyright (C) 2026 Thanos Petsas <thanpetsas@gmail.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#ifndef __RESIN_QUICK_SCRIPT_PRIV_H__
#define __RESIN_QUICK_SCRIPT_PRIV_H__

#include "resinquickscript.h"

#include <quickjs.h>

G_BEGIN_DECLS

typedef struct _ResinQuickWorker ResinQuickWorker;

G_GNUC_INTERNAL ResinQuickWorker * _resin_quick_script_make_worker (
    ResinQuickScript * self, const gchar * url, JSValue on_message);
G_GNUC_INTERNAL ResinQuickWorker * _resin_quick_worker_ref (
    ResinQuickWorker * worker);
G_GNUC_INTERNAL void _resin_quick_worker_unref (ResinQuickWorker * worker);
G_GNUC_INTERNAL void _resin_quick_worker_terminate (ResinQuickWorker * self);
G_GNUC_INTERNAL void _resin_quick_worker_post (ResinQuickWorker * self,
    const gchar * message, GBytes * data);

G_GNUC_INTERNAL void _resin_quick_script_on_scope_entered (ResinQuickCore * core);
G_GNUC_INTERNAL void _resin_quick_script_on_scope_left (ResinQuickCore * core);

G_GNUC_INTERNAL JSValue _resin_quick_script_rethrow_parse_error_with_decorations (
    ResinQuickScript * self, JSContext * ctx, const gchar * name);

G_GNUC_INTERNAL void _resin_quick_panic (JSContext * ctx, const gchar * prefix);

G_END_DECLS

#endif
