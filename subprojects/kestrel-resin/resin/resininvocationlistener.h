/*
 * Copyright (C) 2008-2022 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#ifndef __RESIN_INVOCATION_LISTENER_H__
#define __RESIN_INVOCATION_LISTENER_H__

#include <resin/resindefs.h>
#include <resin/resininvocationcontext.h>

G_BEGIN_DECLS

#define RESIN_TYPE_INVOCATION_LISTENER (resin_invocation_listener_get_type ())
G_DECLARE_INTERFACE (ResinInvocationListener, resin_invocation_listener, RESIN,
                     INVOCATION_LISTENER, GObject)

typedef void (* ResinInvocationCallback) (ResinInvocationContext * context,
    gpointer user_data);

struct _ResinInvocationListenerInterface
{
  GTypeInterface parent;

  void (* on_enter) (ResinInvocationListener * self,
      ResinInvocationContext * context);
  void (* on_leave) (ResinInvocationListener * self,
      ResinInvocationContext * context);
};

RESIN_API ResinInvocationListener * resin_make_call_listener (
    ResinInvocationCallback on_enter, ResinInvocationCallback on_leave,
    gpointer data, GDestroyNotify data_destroy);
RESIN_API ResinInvocationListener * resin_make_probe_listener (
    ResinInvocationCallback on_hit, gpointer data, GDestroyNotify data_destroy);

RESIN_API void resin_invocation_listener_on_enter (ResinInvocationListener * self,
    ResinInvocationContext * context);
RESIN_API void resin_invocation_listener_on_leave (ResinInvocationListener * self,
    ResinInvocationContext * context);

G_END_DECLS

#endif
