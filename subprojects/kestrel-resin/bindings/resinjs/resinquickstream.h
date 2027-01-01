/*
 * Copyright (C) 2020 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#ifndef __RESIN_QUICK_STREAM_H__
#define __RESIN_QUICK_STREAM_H__

#include "resinquickobject.h"

G_BEGIN_DECLS

typedef struct _ResinQuickStream ResinQuickStream;

struct _ResinQuickStream
{
  ResinQuickCore * core;

  ResinQuickObjectManager objects;

  JSClassID io_stream_class;
  JSValue io_stream_proto;
  JSClassID input_stream_class;
  JSClassID output_stream_class;
  JSClassID native_input_stream_class;
  JSClassID native_output_stream_class;
};

G_GNUC_INTERNAL void _resin_quick_stream_init (ResinQuickStream * self,
    JSValue ns, ResinQuickCore * core);
G_GNUC_INTERNAL void _resin_quick_stream_flush (ResinQuickStream * self);
G_GNUC_INTERNAL void _resin_quick_stream_dispose (ResinQuickStream * self);
G_GNUC_INTERNAL void _resin_quick_stream_finalize (ResinQuickStream * self);

G_END_DECLS

#endif
