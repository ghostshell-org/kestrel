/*
 * Copyright (C) 2020 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#ifndef __RESIN_QUICK_CODE_WRITER_H__
#define __RESIN_QUICK_CODE_WRITER_H__

#include "resinquickcore.h"

G_BEGIN_DECLS

typedef struct _ResinQuickCodeWriter ResinQuickCodeWriter;

struct _ResinQuickCodeWriter
{
  ResinQuickCore * core;

#include "resinquickcodewriter-fields.inc"
};

G_GNUC_INTERNAL void _resin_quick_code_writer_init (ResinQuickCodeWriter * self,
    JSValue ns, ResinQuickCore * core);
G_GNUC_INTERNAL void _resin_quick_code_writer_dispose (ResinQuickCodeWriter * self);
G_GNUC_INTERNAL void _resin_quick_code_writer_finalize (
    ResinQuickCodeWriter * self);

#include "resinquickcodewriter-methods.inc"

G_END_DECLS

#endif
