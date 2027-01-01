/*
 * Copyright (C) 2026 Thanos Petsas <thanpetsas@gmail.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#include "resin/resininterceptor-priv.h"
#include "resin/resinunwindbroker-priv.h"
#include "testutil.h"

#define RESIN_TEST_ACTIVATION_ROUNDS 1000
#define RESIN_TEST_THROWER_COUNT 8

#define TESTCASE(NAME) \
    void test_unwind_broker_ ## NAME (void)
#define TESTENTRY(NAME) \
    TESTENTRY_SIMPLE ("Core/UnwindBroker", test_unwind_broker, NAME)

TESTLIST_BEGIN (unwind_broker)
  TESTENTRY (exceptions_are_safe_during_activation)
TESTLIST_END ()

typedef struct _ResinTestThrowerState ResinTestThrowerState;

struct _ResinTestThrowerState
{
  gint running;
  gint paused;
  gint idle_count;
  gint failure_count;
  gint throw_count;
};

gboolean resin_test_unwind_broker_throw_and_catch (gint value);

static gpointer resin_test_thrower (gpointer data);
static void resin_test_pause_throwers (ResinTestThrowerState * state);
static void resin_test_resume_throwers (ResinTestThrowerState * state);

TESTCASE (exceptions_are_safe_during_activation)
{
  ResinInterceptor * interceptor;
  ResinTestThrowerState state = { 0, };
  GThread * threads[RESIN_TEST_THROWER_COUNT];
  guint i;

  state.running = TRUE;
  for (i = 0; i != G_N_ELEMENTS (threads); i++)
  {
    threads[i] = g_thread_new ("unwind-broker-thrower", resin_test_thrower,
        &state);
  }
  while (g_atomic_int_get (&state.throw_count) == 0)
    g_thread_yield ();

  interceptor = resin_interceptor_obtain ();
  _resin_interceptor_retain_unwind_broker (interceptor);

  for (i = 0; i != RESIN_TEST_ACTIVATION_ROUNDS; i++)
  {
    resin_test_pause_throwers (&state);
    _resin_unwind_broker_backend_deactivate ();
    resin_test_resume_throwers (&state);

    _resin_unwind_broker_backend_activate (interceptor);
  }

  g_atomic_int_set (&state.running, FALSE);
  for (i = 0; i != G_N_ELEMENTS (threads); i++)
    g_thread_join (threads[i]);

  _resin_interceptor_release_unwind_broker (interceptor);
  g_object_unref (interceptor);

  g_assert_cmpint (state.failure_count, ==, 0);
}

static gpointer
resin_test_thrower (gpointer data)
{
  ResinTestThrowerState * state = data;
  gint value = 0;

  while (g_atomic_int_get (&state->running))
  {
    if (g_atomic_int_get (&state->paused))
    {
      g_atomic_int_inc (&state->idle_count);
      while (g_atomic_int_get (&state->paused) &&
          g_atomic_int_get (&state->running))
      {
        g_thread_yield ();
      }
      g_atomic_int_add (&state->idle_count, -1);
      continue;
    }

    if (!resin_test_unwind_broker_throw_and_catch (++value))
      g_atomic_int_inc (&state->failure_count);
    g_atomic_int_inc (&state->throw_count);
  }

  return NULL;
}

static void
resin_test_pause_throwers (ResinTestThrowerState * state)
{
  g_atomic_int_set (&state->paused, TRUE);
  while (g_atomic_int_get (&state->idle_count) != RESIN_TEST_THROWER_COUNT)
    g_thread_yield ();
}

static void
resin_test_resume_throwers (ResinTestThrowerState * state)
{
  g_atomic_int_set (&state->paused, FALSE);
  while (g_atomic_int_get (&state->idle_count) != 0)
    g_thread_yield ();
}
