/*
 * Copyright (C) 2023 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 * Copyright (C) 2023 Håvard Sørbø <havard@hsorbo.no>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#ifndef __RESIN_SWIFT_API_RESOLVER_H__
#define __RESIN_SWIFT_API_RESOLVER_H__

#include <resin/resinapiresolver.h>

G_BEGIN_DECLS

#define RESIN_TYPE_SWIFT_API_RESOLVER (resin_swift_api_resolver_get_type ())
G_DECLARE_FINAL_TYPE (ResinSwiftApiResolver, resin_swift_api_resolver, RESIN,
                      SWIFT_API_RESOLVER, GObject)

RESIN_API ResinApiResolver * resin_swift_api_resolver_new (void);

G_END_DECLS

#endif
