/*
 * Copyright (C) 2015-2026 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 * Copyright (C) 2026 Thanos Petsas <thanpetsas@gmail.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#include "resinscript.h"

G_DEFINE_INTERFACE (ResinScript, resin_script, G_TYPE_OBJECT)

static void
resin_script_default_init (ResinScriptInterface * iface)
{
}

void
resin_script_load (ResinScript * self,
                 GCancellable * cancellable,
                 GAsyncReadyCallback callback,
                 gpointer user_data)
{
  RESIN_SCRIPT_GET_IFACE (self)->load (self, cancellable, callback, user_data);
}

void
resin_script_load_finish (ResinScript * self,
                        GAsyncResult * result)
{
  RESIN_SCRIPT_GET_IFACE (self)->load_finish (self, result);
}

void
resin_script_load_sync (ResinScript * self,
                      GCancellable * cancellable)
{
  RESIN_SCRIPT_GET_IFACE (self)->load_sync (self, cancellable);
}

void
resin_script_unload (ResinScript * self,
                   GCancellable * cancellable,
                   GAsyncReadyCallback callback,
                   gpointer user_data)
{
  RESIN_SCRIPT_GET_IFACE (self)->unload (self, cancellable, callback, user_data);
}

void
resin_script_unload_finish (ResinScript * self,
                          GAsyncResult * result)
{
  RESIN_SCRIPT_GET_IFACE (self)->unload_finish (self, result);
}

void
resin_script_unload_sync (ResinScript * self,
                        GCancellable * cancellable)
{
  RESIN_SCRIPT_GET_IFACE (self)->unload_sync (self, cancellable);
}

void
resin_script_interrupt (ResinScript * self)
{
  RESIN_SCRIPT_GET_IFACE (self)->interrupt (self);
}

void
resin_script_terminate (ResinScript * self)
{
  RESIN_SCRIPT_GET_IFACE (self)->terminate (self);
}

void
resin_script_set_message_handler (ResinScript * self,
                                ResinScriptMessageHandler handler,
                                gpointer data,
                                GDestroyNotify data_destroy)
{
  RESIN_SCRIPT_GET_IFACE (self)->set_message_handler (self, handler, data,
      data_destroy);
}

void
resin_script_post (ResinScript * self,
                 const gchar * message,
                 GBytes * data)
{
  RESIN_SCRIPT_GET_IFACE (self)->post (self, message, data);
}

void
resin_script_set_debug_message_handler (ResinScript * self,
                                      ResinScriptDebugMessageHandler handler,
                                      gpointer data,
                                      GDestroyNotify data_destroy)
{
  RESIN_SCRIPT_GET_IFACE (self)->set_debug_message_handler (self, handler, data,
      data_destroy);
}

void
resin_script_post_debug_message (ResinScript * self,
                               const gchar * message)
{
  RESIN_SCRIPT_GET_IFACE (self)->post_debug_message (self, message);
}

ResinStalker *
resin_script_get_stalker (ResinScript * self)
{
  return RESIN_SCRIPT_GET_IFACE (self)->get_stalker (self);
}
