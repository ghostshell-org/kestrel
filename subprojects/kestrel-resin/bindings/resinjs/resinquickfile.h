/*
 * Copyright (C) 2020 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#ifndef __RESIN_QUICK_FILE_H__
#define __RESIN_QUICK_FILE_H__

#include "resinquickcore.h"

G_BEGIN_DECLS

typedef struct _ResinQuickFile ResinQuickFile;

struct _ResinQuickFile
{
  ResinQuickCore * core;

  JSClassID file_class;
};

G_GNUC_INTERNAL void _resin_quick_file_init (ResinQuickFile * self,
    JSValue ns, ResinQuickCore * core);
G_GNUC_INTERNAL void _resin_quick_file_dispose (ResinQuickFile * self);
G_GNUC_INTERNAL void _resin_quick_file_finalize (ResinQuickFile * self);

G_END_DECLS

#endif
