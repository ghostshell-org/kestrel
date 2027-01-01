/*
 * Copyright (C) 2010-2017 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#ifndef __RESIN_TLS_H__
#define __RESIN_TLS_H__

#include <resin/resindefs.h>

G_BEGIN_DECLS

typedef gsize ResinTlsKey;

RESIN_API ResinTlsKey resin_tls_key_new (void);
RESIN_API void resin_tls_key_free (ResinTlsKey key);

RESIN_API gpointer resin_tls_key_get_value (ResinTlsKey key);
RESIN_API void resin_tls_key_set_value (ResinTlsKey key, gpointer value);

G_END_DECLS

#endif
