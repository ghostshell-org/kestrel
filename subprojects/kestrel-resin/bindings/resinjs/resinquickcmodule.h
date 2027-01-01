/*
 * Copyright (C) 2020-2026 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#ifndef __RESIN_QUICK_CMODULE_H__
#define __RESIN_QUICK_CMODULE_H__

#include "resinquickcore.h"

G_BEGIN_DECLS

typedef struct _ResinQuickCModule ResinQuickCModule;
typedef struct _ResinQuickCModuleEntry ResinQuickCModuleEntry;

struct _ResinQuickCModule
{
  ResinQuickCore * core;

  GHashTable * cmodules;

  JSClassID cmodule_class;
};

G_GNUC_INTERNAL void _resin_quick_cmodule_init (ResinQuickCModule * self,
    JSValue ns, ResinQuickCore * core);
G_GNUC_INTERNAL void _resin_quick_cmodule_dispose (ResinQuickCModule * self);
G_GNUC_INTERNAL void _resin_quick_cmodule_finalize (ResinQuickCModule * self);

G_GNUC_INTERNAL ResinQuickCModuleEntry * _resin_quick_cmodule_find_entry (
    ResinQuickCModule * self, gconstpointer address);
G_GNUC_INTERNAL ResinQuickCModuleEntry * _resin_quick_cmodule_entry_ref (
    ResinQuickCModuleEntry * self);
G_GNUC_INTERNAL void _resin_quick_cmodule_entry_unref (
    ResinQuickCModuleEntry * self);

G_END_DECLS

#endif
