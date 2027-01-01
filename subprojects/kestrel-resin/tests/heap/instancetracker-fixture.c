/*
 * Copyright (C) 2008-2010 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#include "resininstancetracker.h"

#ifdef HAVE_WINDOWS

#include "dummyclasses.h"
#include "testutil.h"

#define TESTCASE(NAME) \
    void test_instance_tracker_ ## NAME ( \
        TestInstanceTrackerFixture * fixture, gconstpointer data)
#define TESTENTRY(NAME) \
    TESTENTRY_WITH_FIXTURE ("Heap/InstanceTracker", test_instance_tracker, \
        NAME, TestInstanceTrackerFixture)

typedef struct _TestInstanceTrackerFixture
{
  ResinInstanceTracker * tracker;
} TestInstanceTrackerFixture;

static void
test_instance_tracker_fixture_setup (TestInstanceTrackerFixture * fixture,
                                     gconstpointer data)
{
  fixture->tracker = resin_instance_tracker_new ();
  resin_instance_tracker_begin (fixture->tracker, NULL);
}

static void
test_instance_tracker_fixture_teardown (TestInstanceTrackerFixture * fixture,
                                        gconstpointer data)
{
  resin_instance_tracker_end (fixture->tracker);
  g_object_unref (fixture->tracker);
}

#endif /* HAVE_WINDOWS */
