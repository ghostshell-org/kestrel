/*
 * Copyright (C) 2026 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#include "resinpp.hpp"

#include "testutil.h"

G_BEGIN_DECLS

#define TESTCASE(NAME) \
    void test_resinpp_interceptor_ ## NAME (void)
#define TESTENTRY(NAME) \
    TESTENTRY_SIMPLE ("Resin++/Interceptor", test_resinpp_interceptor, NAME)

TESTLIST_BEGIN (resinpp_interceptor)
  TESTENTRY (probe_listener_is_hit_until_detached)
TESTLIST_END ()

static gpointer resinpp_test_probe_target (GString * str);

class ProbeTestListener : public Resin::ProbeListener
{
public:
  virtual void on_hit (Resin::InvocationContext * context)
  {
    g_string_append_c (static_cast<GString *> (
        context->get_listener_function_data_ptr ()), '>');
  }
};

TESTCASE (probe_listener_is_hit_until_detached)
{
  Resin::RefPtr<Resin::Interceptor> interceptor (Resin::Interceptor_obtain ());

  ProbeTestListener listener;

  GString * output = g_string_new ("");
  interceptor->attach (reinterpret_cast<void *> (resinpp_test_probe_target),
      &listener, output);

  resinpp_test_probe_target (output);
  g_assert_cmpstr (output->str, ==, ">|");

  interceptor->detach (&listener);

  resinpp_test_probe_target (output);
  g_assert_cmpstr (output->str, ==, ">||");

  g_string_free (output, TRUE);
}

RESIN_HOOK_TARGET static gpointer
resinpp_test_probe_target (GString * str)
{
  g_string_append_c (str, '|');

  return NULL;
}

G_END_DECLS
