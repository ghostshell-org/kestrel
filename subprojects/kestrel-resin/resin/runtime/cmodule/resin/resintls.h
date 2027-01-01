#ifndef __RESIN_TLS_H__
#define __RESIN_TLS_H__

#include <glib.h>

typedef gsize ResinTlsKey;

ResinTlsKey resin_tls_key_new (void);
void resin_tls_key_free (ResinTlsKey key);

gpointer resin_tls_key_get_value (ResinTlsKey key);
void resin_tls_key_set_value (ResinTlsKey key, gpointer value);

#endif
