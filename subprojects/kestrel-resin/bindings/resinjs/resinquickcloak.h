/*
 * Copyright (C) 2024 Francesco Tamagni <mrmacete@protonmail.ch>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#ifndef __RESIN_QUICK_CLOAK_H__
#define __RESIN_QUICK_CLOAK_H__

#include "resinquickcore.h"

G_BEGIN_DECLS

typedef struct _ResinQuickCloak ResinQuickCloak;

struct _ResinQuickCloak
{
  ResinQuickCore * core;
};

G_GNUC_INTERNAL void _resin_quick_cloak_init (ResinQuickCloak * self,
    JSValue ns, ResinQuickCore * core);
G_GNUC_INTERNAL void _resin_quick_cloak_dispose (ResinQuickCloak * self);
G_GNUC_INTERNAL void _resin_quick_cloak_finalize (ResinQuickCloak * self);

G_END_DECLS

#endif
