/*
 * Copyright (C) 2015-2019 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#include "resintls.h"

#include <pthread.h>

void
_resin_tls_init (void)
{
}

void
_resin_tls_realize (void)
{
}

void
_resin_tls_deinit (void)
{
}

ResinTlsKey
resin_tls_key_new (void)
{
  pthread_key_t key;

  pthread_key_create (&key, NULL);

  return key;
}

void
resin_tls_key_free (ResinTlsKey key)
{
  pthread_key_delete (key);
}

gpointer
resin_tls_key_get_value (ResinTlsKey key)
{
  return pthread_getspecific (key);
}

void
resin_tls_key_set_value (ResinTlsKey key,
                       gpointer value)
{
  pthread_setspecific (key, value);
}
