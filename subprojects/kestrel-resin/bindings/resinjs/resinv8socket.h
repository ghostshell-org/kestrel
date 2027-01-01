/*
 * Copyright (C) 2010-2022 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#ifndef __RESIN_V8_SOCKET_H__
#define __RESIN_V8_SOCKET_H__

#include "resinv8object.h"

struct ResinV8Socket
{
  ResinV8Core * core;

  ResinV8ObjectManager objects;

  v8::Global<v8::FunctionTemplate> * listener;
  v8::Global<v8::FunctionTemplate> * connection;
};

typedef ResinV8Object<GSocketListener, ResinV8Socket> ResinV8SocketListener;

G_GNUC_INTERNAL void _resin_v8_socket_init (ResinV8Socket * self,
    ResinV8Core * core, v8::Local<v8::ObjectTemplate> scope);
G_GNUC_INTERNAL void _resin_v8_socket_realize (ResinV8Socket * self);
G_GNUC_INTERNAL void _resin_v8_socket_flush (ResinV8Socket * self);
G_GNUC_INTERNAL void _resin_v8_socket_dispose (ResinV8Socket * self);
G_GNUC_INTERNAL void _resin_v8_socket_finalize (ResinV8Socket * self);

#endif
