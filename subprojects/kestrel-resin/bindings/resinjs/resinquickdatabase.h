/*
 * Copyright (C) 2020 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#ifndef __RESIN_QUICK_DATABASE_H__
#define __RESIN_QUICK_DATABASE_H__

#include "resinquickcore.h"
#include "resinmemoryvfs.h"

G_BEGIN_DECLS

typedef struct _ResinQuickDatabase ResinQuickDatabase;

struct _ResinQuickDatabase
{
  ResinQuickCore * core;

  JSClassID database_class;
  JSClassID statement_class;

  ResinMemoryVfs * memory_vfs;
};

G_GNUC_INTERNAL void _resin_quick_database_init (ResinQuickDatabase * self,
    JSValue ns, ResinQuickCore * core);
G_GNUC_INTERNAL void _resin_quick_database_dispose (ResinQuickDatabase * self);
G_GNUC_INTERNAL void _resin_quick_database_finalize (ResinQuickDatabase * self);

G_END_DECLS

#endif
