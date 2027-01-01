/*
 * Copyright (C) 2026 Thanos Petsas <thanpetsas@gmail.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#include <glib.h>

#define RESIN_TEST_THROW_DEPTH 16

extern "C"
{
  gboolean resin_test_unwind_broker_throw_and_catch (gint value);
}

class ResinTestUnwindCleanup
{
public:
  ~ResinTestUnwindCleanup ()
  {
    g_atomic_int_inc (&count);
  }

  static gint count;
};

gint ResinTestUnwindCleanup::count = 0;

static gint resin_test_unwind_broker_throw (guint depth, gint value)
    __attribute__ ((noinline));

extern "C"
{
  gboolean
  resin_test_unwind_broker_throw_and_catch (gint value)
  {
    try
    {
      resin_test_unwind_broker_throw (RESIN_TEST_THROW_DEPTH, value);
    }
    catch (gint caught)
    {
      return caught == value;
    }

    return FALSE;
  }
}

static gint
resin_test_unwind_broker_throw (guint depth,
                              gint value)
{
  ResinTestUnwindCleanup cleanup;

  if (depth == 0)
    throw value;

  return resin_test_unwind_broker_throw (depth - 1, value) + 1;
}
