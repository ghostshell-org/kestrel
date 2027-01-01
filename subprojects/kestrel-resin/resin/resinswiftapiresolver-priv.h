/*
 * Copyright (C) 2026 Håvard Sørbø <havard@hsorbo.no>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#ifndef __RESIN_SWIFT_API_RESOLVER_PRIV_H__
#define __RESIN_SWIFT_API_RESOLVER_PRIV_H__

#include <resin/resindefs.h>

G_BEGIN_DECLS

RESIN_API gint _resin_swift_api_resolver_find_vtable_index_in_thunk (
    gconstpointer thunk);

G_END_DECLS

#endif
