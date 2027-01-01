/*
 * Copyright (C) 2016-2022 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#ifndef __RESIN_OBJC_API_RESOLVER_H__
#define __RESIN_OBJC_API_RESOLVER_H__

#include <resin/resinapiresolver.h>

G_BEGIN_DECLS

#define RESIN_TYPE_OBJC_API_RESOLVER (resin_objc_api_resolver_get_type ())
G_DECLARE_FINAL_TYPE (ResinObjcApiResolver, resin_objc_api_resolver, RESIN,
                      OBJC_API_RESOLVER, GObject)

RESIN_API ResinApiResolver * resin_objc_api_resolver_new (void);

G_END_DECLS

#endif
