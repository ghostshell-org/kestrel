/*
 * Copyright (C) 2024 Francesco Tamagni <mrmacete@protonmail.ch>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#ifndef __RESIN_V8_CLOAK_H__
#define __RESIN_V8_CLOAK_H__

#include "resinv8core.h"

struct ResinV8Cloak
{
  ResinV8Core * core;
};

G_GNUC_INTERNAL void _resin_v8_cloak_init (ResinV8Cloak * self,
    ResinV8Core * core, v8::Local<v8::ObjectTemplate> scope);
G_GNUC_INTERNAL void _resin_v8_cloak_realize (ResinV8Cloak * self);
G_GNUC_INTERNAL void _resin_v8_cloak_dispose (ResinV8Cloak * self);
G_GNUC_INTERNAL void _resin_v8_cloak_finalize (ResinV8Cloak * self);

#endif
