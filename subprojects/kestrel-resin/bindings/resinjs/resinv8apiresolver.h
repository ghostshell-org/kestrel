/*
 * Copyright (C) 2016-2020 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#ifndef __RESIN_V8_API_RESOLVER_H__
#define __RESIN_V8_API_RESOLVER_H__

#include "resinv8object.h"

#include <resin/resinapiresolver.h>

struct ResinV8ApiResolver
{
  ResinV8Core * core;

  ResinV8ObjectManager objects;
};

typedef ResinV8Object<ResinApiResolver, ResinV8ApiResolver> ResinV8ApiResolverObject;

G_GNUC_INTERNAL void _resin_v8_api_resolver_init (ResinV8ApiResolver * self,
    ResinV8Core * core, v8::Local<v8::ObjectTemplate> scope);
G_GNUC_INTERNAL void _resin_v8_api_resolver_realize (ResinV8ApiResolver * self);
G_GNUC_INTERNAL void _resin_v8_api_resolver_dispose (ResinV8ApiResolver * self);
G_GNUC_INTERNAL void _resin_v8_api_resolver_finalize (ResinV8ApiResolver * self);

#endif
