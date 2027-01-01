/*
 * Copyright (C) 2016-2022 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#ifndef __RESIN_MODULE_API_RESOLVER_H__
#define __RESIN_MODULE_API_RESOLVER_H__

#include <resin/resinapiresolver.h>

G_BEGIN_DECLS

#define RESIN_TYPE_MODULE_API_RESOLVER (resin_module_api_resolver_get_type ())
G_DECLARE_FINAL_TYPE (ResinModuleApiResolver, resin_module_api_resolver, RESIN,
                      MODULE_API_RESOLVER, GObject)

RESIN_API ResinApiResolver * resin_module_api_resolver_new (void);

G_END_DECLS

#endif
