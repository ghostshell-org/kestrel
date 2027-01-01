/*
 * Copyright (C) 2015 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#ifndef __RESIN_QUICK_SYMBOL_H__
#define __RESIN_QUICK_SYMBOL_H__

#include "resinquickcore.h"

G_BEGIN_DECLS

typedef struct _ResinQuickSymbol ResinQuickSymbol;

struct _ResinQuickSymbol
{
  ResinQuickCore * core;

  JSClassID symbol_class;
};

G_GNUC_INTERNAL void _resin_quick_symbol_init (ResinQuickSymbol * self,
    JSValue ns, ResinQuickCore * core);
G_GNUC_INTERNAL void _resin_quick_symbol_dispose (ResinQuickSymbol * self);
G_GNUC_INTERNAL void _resin_quick_symbol_finalize (ResinQuickSymbol * self);

G_END_DECLS

#endif
