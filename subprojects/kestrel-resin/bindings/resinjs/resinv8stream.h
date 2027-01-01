/*
 * Copyright (C) 2016-2022 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#ifndef __RESIN_V8_STREAM_H__
#define __RESIN_V8_STREAM_H__

#include "resinv8object.h"

struct ResinV8Stream
{
  ResinV8Core * core;

  ResinV8ObjectManager objects;

  v8::Global<v8::FunctionTemplate> * io_stream;
  v8::Global<v8::FunctionTemplate> * input_stream;
  v8::Global<v8::FunctionTemplate> * output_stream;
};

typedef ResinV8Object<GIOStream, ResinV8Stream> ResinV8IOStream;
typedef ResinV8Object<GInputStream, ResinV8Stream> ResinV8InputStream;
typedef ResinV8Object<GOutputStream, ResinV8Stream> ResinV8OutputStream;

G_GNUC_INTERNAL void _resin_v8_stream_init (ResinV8Stream * self, ResinV8Core * core,
    v8::Local<v8::ObjectTemplate> scope);
G_GNUC_INTERNAL void _resin_v8_stream_realize (ResinV8Stream * self);
G_GNUC_INTERNAL void _resin_v8_stream_flush (ResinV8Stream * self);
G_GNUC_INTERNAL void _resin_v8_stream_dispose (ResinV8Stream * self);
G_GNUC_INTERNAL void _resin_v8_stream_finalize (ResinV8Stream * self);

#endif
