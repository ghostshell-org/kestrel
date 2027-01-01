/*
* Copyright (C) 2015-2023 Ole André Vadla Ravnås <oleavr@nowsecure.com>
* Copyright (C) 2015 Eloi Vanderbeken <eloi.vanderbeken@synacktiv.com>
*
* Licence: wxWindows Library Licence, Version 3.1
*/

#include "resintls.h"

#include "resinprocess.h"
#include "resinspinlock.h"

#ifndef WIN32_LEAN_AND_MEAN
# define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>

#if defined (HAVE_I386)

# define MAX_TMP_TLS_KEY 200

typedef struct _ResinTmpTlsKey ResinTmpTlsKey;

struct _ResinTmpTlsKey
{
  ResinThreadId tid;
  ResinTlsKey key;
  gpointer value;
};

static gpointer resin_tls_key_get_tmp_value (ResinTlsKey key);
static void resin_tls_key_set_tmp_value (ResinTlsKey key, gpointer value);
static void resin_tls_key_del_tmp_value (ResinTlsKey key);

static ResinTmpTlsKey resin_tls_tmp_keys[MAX_TMP_TLS_KEY];
static ResinSpinlock resin_tls_tmp_keys_lock = RESIN_SPINLOCK_INIT;

#endif

ResinTlsKey
resin_tls_key_new (void)
{
  DWORD res;

  res = TlsAlloc ();
  g_assert (res != TLS_OUT_OF_INDEXES);

  return res;
}

void
resin_tls_key_free (ResinTlsKey key)
{
  TlsFree (key);
}

void
_resin_tls_init (void)
{
#if defined (HAVE_I386)
  memset (resin_tls_tmp_keys, 0, sizeof (resin_tls_tmp_keys));
#endif
}

void
_resin_tls_realize (void)
{
}

void
_resin_tls_deinit (void)
{
}

#if defined (HAVE_I386)

static gpointer
resin_tls_key_get_tmp_value (ResinTlsKey key)
{
  ResinThreadId tid;
  gpointer value;
  guint i;

  tid = resin_process_get_current_thread_id ();
  value = NULL;

  resin_spinlock_acquire (&resin_tls_tmp_keys_lock);

  for (i = 0; i != MAX_TMP_TLS_KEY; i++)
  {
    if (resin_tls_tmp_keys[i].tid == tid && resin_tls_tmp_keys[i].key == key)
    {
      value = resin_tls_tmp_keys[i].value;
      break;
    }
  }

  resin_spinlock_release (&resin_tls_tmp_keys_lock);

  return value;
}

static void
resin_tls_key_set_tmp_value (ResinTlsKey key,
                           gpointer value)
{
  ResinThreadId tid;
  guint i;

  tid = resin_process_get_current_thread_id ();

  resin_spinlock_acquire (&resin_tls_tmp_keys_lock);

  for (i = 0; i != MAX_TMP_TLS_KEY; i++)
  {
    if (resin_tls_tmp_keys[i].tid == 0)
    {
      resin_tls_tmp_keys[i].tid = tid;
      resin_tls_tmp_keys[i].key = key;
      resin_tls_tmp_keys[i].value = value;
      break;
    }
  }
  g_assert (i < MAX_TMP_TLS_KEY);

  resin_spinlock_release (&resin_tls_tmp_keys_lock);
}

static void
resin_tls_key_del_tmp_value (ResinTlsKey key)
{
  ResinThreadId tid;
  guint i;

  tid = resin_process_get_current_thread_id ();

  resin_spinlock_acquire (&resin_tls_tmp_keys_lock);

  for (i = 0; i != MAX_TMP_TLS_KEY; i++)
  {
    if (resin_tls_tmp_keys[i].tid == tid && resin_tls_tmp_keys[i].key == key)
    {
      memset (&resin_tls_tmp_keys[i], 0, sizeof (resin_tls_tmp_keys[i]));
      break;
    }
  }
  g_assert (i < MAX_TMP_TLS_KEY);

  resin_spinlock_release (&resin_tls_tmp_keys_lock);
}

# ifndef _MSC_VER
#  pragma GCC diagnostic push
#  pragma GCC diagnostic ignored "-Warray-bounds"
# endif

# if GLIB_SIZEOF_VOID_P == 4

gpointer
resin_tls_key_get_value (ResinTlsKey key)
{
  if (key < 64)
  {
    return (gpointer) __readfsdword (3600 + key * sizeof (gpointer));
  }
  else if (key < 1088)
  {
    gpointer * tls_expansion_slots;

    tls_expansion_slots = (gpointer *) __readfsdword (3988);
    if (tls_expansion_slots != NULL)
      return tls_expansion_slots[key - 64];

    return resin_tls_key_get_tmp_value (key);
  }

  return NULL;
}

void
resin_tls_key_set_value (ResinTlsKey key,
                       gpointer value)
{
  if (key < 64)
  {
    __writefsdword (3600 + key * sizeof (gpointer), (DWORD) value);
  }
  else if (key < 1088)
  {
    gpointer * tls_expansion_slots;

    tls_expansion_slots = (gpointer *) __readfsdword (3988);
    if (tls_expansion_slots != NULL)
    {
      tls_expansion_slots[key - 64] = value;
    }
    else
    {
      resin_tls_key_set_tmp_value (key, value);
      TlsSetValue (key, value);
      resin_tls_key_del_tmp_value (key);
    }
  }
}

# elif GLIB_SIZEOF_VOID_P == 8

gpointer
resin_tls_key_get_value (ResinTlsKey key)
{
  if (key < 64)
  {
    return (gpointer) __readgsqword (0x1480 + key * sizeof (gpointer));
  }
  else if (key < 1088)
  {
    gpointer * tls_expansion_slots;

    tls_expansion_slots = (gpointer) __readgsqword (0x1780);
    if (tls_expansion_slots != NULL)
      return tls_expansion_slots[key - 64];

    return resin_tls_key_get_tmp_value (key);
  }
  return NULL;
}

void
resin_tls_key_set_value (ResinTlsKey key,
                       gpointer value)
{
  if (key < 64)
  {
    __writegsqword (0x1480 + key * sizeof (gpointer), (guint64) value);
  }
  else if (key < 1088)
  {
    gpointer * tls_expansion_slots;

    tls_expansion_slots = (gpointer) __readgsqword (0x1780);
    if (tls_expansion_slots != NULL)
    {
      tls_expansion_slots[key - 64] = value;
    }
    else
    {
      resin_tls_key_set_tmp_value (key, value);
      TlsSetValue (key, value);
      resin_tls_key_del_tmp_value (key);
    }
  }
}

# else
#  error Unknown architecture
# endif

# ifndef _MSC_VER
#  pragma GCC diagnostic pop
# endif

#else

gpointer
resin_tls_key_get_value (ResinTlsKey key)
{
  return TlsGetValue (key);
}

void
resin_tls_key_set_value (ResinTlsKey key,
                       gpointer value)
{
  TlsSetValue (key, value);
}

#endif
