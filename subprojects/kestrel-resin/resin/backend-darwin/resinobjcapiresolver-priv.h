/*
 * Copyright (C) 2021 Abdelrahman Eid <hot3eed@gmail.com>
 * Copyright (C) 2025 Francesco Tamagni <mrmacete@protonmail.ch>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#ifndef __RESIN_OBJC_API_RESOLVER_PRIV_H__
#define __RESIN_OBJC_API_RESOLVER_PRIV_H__

#include <resin/resinapiresolver.h>

G_BEGIN_DECLS

RESIN_API gchar * _resin_objc_api_resolver_find_method_by_address (
    ResinApiResolver * resolver, ResinAddress address, ResinModule * address_module);

G_END_DECLS

#endif
