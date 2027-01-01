/*
 * Copyright (C) 2020 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#ifndef __RESIN_QUICK_SOCKET_H__
#define __RESIN_QUICK_SOCKET_H__

#include "resinquickstream.h"

G_BEGIN_DECLS

typedef struct _ResinQuickSocket ResinQuickSocket;

struct _ResinQuickSocket
{
  ResinQuickStream * stream;
  ResinQuickCore * core;

  ResinQuickObjectManager objects;

  JSClassID socket_listener_class;
  JSClassID socket_connection_class;
};

G_GNUC_INTERNAL void _resin_quick_socket_init (ResinQuickSocket * self,
    JSValue ns, ResinQuickStream * stream, ResinQuickCore * core);
G_GNUC_INTERNAL void _resin_quick_socket_flush (ResinQuickSocket * self);
G_GNUC_INTERNAL void _resin_quick_socket_dispose (ResinQuickSocket * self);
G_GNUC_INTERNAL void _resin_quick_socket_finalize (ResinQuickSocket * self);

G_END_DECLS

#endif
