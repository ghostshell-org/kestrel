/*
 * Copyright (C) 2010-2026 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 * Copyright (C) 2026 Thanos Petsas <thanpetsas@gmail.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#ifndef __RESIN_SCRIPT_H__
#define __RESIN_SCRIPT_H__

#include <gio/gio.h>
#include <resin/resin.h>
#include <json-glib/json-glib.h>

G_BEGIN_DECLS

#define RESIN_TYPE_SCRIPT (resin_script_get_type ())
G_DECLARE_INTERFACE (ResinScript, resin_script, RESIN, SCRIPT, GObject)

typedef void (* ResinScriptMessageHandler) (const gchar * message, GBytes * data,
    gpointer user_data);
typedef void (* ResinScriptDebugMessageHandler) (const gchar * message,
    gpointer user_data);

struct _ResinScriptInterface
{
  GTypeInterface parent;

  void (* load) (ResinScript * self, GCancellable * cancellable,
      GAsyncReadyCallback callback, gpointer user_data);
  void (* load_finish) (ResinScript * self, GAsyncResult * result);
  void (* load_sync) (ResinScript * self, GCancellable * cancellable);
  void (* unload) (ResinScript * self, GCancellable * cancellable,
      GAsyncReadyCallback callback, gpointer user_data);
  void (* unload_finish) (ResinScript * self, GAsyncResult * result);
  void (* unload_sync) (ResinScript * self, GCancellable * cancellable);
  void (* interrupt) (ResinScript * self);
  void (* terminate) (ResinScript * self);

  void (* set_message_handler) (ResinScript * self,
      ResinScriptMessageHandler handler, gpointer data,
      GDestroyNotify data_destroy);
  void (* post) (ResinScript * self, const gchar * message, GBytes * data);

  void (* set_debug_message_handler) (ResinScript * self,
      ResinScriptDebugMessageHandler handler, gpointer data,
      GDestroyNotify data_destroy);
  void (* post_debug_message) (ResinScript * self, const gchar * message);

  ResinStalker * (* get_stalker) (ResinScript * self);
};

RESIN_API void resin_script_load (ResinScript * self, GCancellable * cancellable,
    GAsyncReadyCallback callback, gpointer user_data);
RESIN_API void resin_script_load_finish (ResinScript * self, GAsyncResult * result);
RESIN_API void resin_script_load_sync (ResinScript * self,
    GCancellable * cancellable);
RESIN_API void resin_script_unload (ResinScript * self, GCancellable * cancellable,
    GAsyncReadyCallback callback, gpointer user_data);
RESIN_API void resin_script_unload_finish (ResinScript * self, GAsyncResult * result);
RESIN_API void resin_script_unload_sync (ResinScript * self,
    GCancellable * cancellable);
RESIN_API void resin_script_interrupt (ResinScript * self);
RESIN_API void resin_script_terminate (ResinScript * self);

RESIN_API void resin_script_set_message_handler (ResinScript * self,
    ResinScriptMessageHandler handler, gpointer data,
    GDestroyNotify data_destroy);
RESIN_API void resin_script_post (ResinScript * self, const gchar * message,
    GBytes * data);

RESIN_API void resin_script_set_debug_message_handler (ResinScript * self,
    ResinScriptDebugMessageHandler handler, gpointer data,
    GDestroyNotify data_destroy);
RESIN_API void resin_script_post_debug_message (ResinScript * self,
    const gchar * message);

RESIN_API ResinStalker * resin_script_get_stalker (ResinScript * self);

G_END_DECLS

#endif
