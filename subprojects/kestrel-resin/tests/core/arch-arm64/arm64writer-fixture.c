/*
 * Copyright (C) 2014-2020 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#include "resinarm64writer.h"

#include "testutil.h"

#include <string.h>

#define TESTCASE(NAME) \
    void test_arm64_writer_ ## NAME (TestArm64WriterFixture * fixture, \
        gconstpointer data)
#define TESTENTRY(NAME) \
    TESTENTRY_WITH_FIXTURE ("Core/Arm64Writer", test_arm64_writer, NAME, \
        TestArm64WriterFixture)

typedef struct _TestArm64WriterFixture
{
  gpointer output;
  ResinArm64Writer aw;
} TestArm64WriterFixture;

static void
test_arm64_writer_fixture_setup (TestArm64WriterFixture * fixture,
                                 gconstpointer data)
{
  ResinArm64Writer * aw = &fixture->aw;

  fixture->output = g_malloc (16 * sizeof (guint32));

  resin_arm64_writer_init (aw, fixture->output);
  aw->target_os = RESIN_OS_LINUX;
  aw->ptrauth_support = RESIN_PTRAUTH_UNSUPPORTED;
}

static void
test_arm64_writer_fixture_teardown (TestArm64WriterFixture * fixture,
                                    gconstpointer data)
{
  resin_arm64_writer_clear (&fixture->aw);
  g_free (fixture->output);
}

#define assert_output_n_equals(n, v) \
    g_assert_cmphex (GUINT32_FROM_LE (((guint32 *) fixture->output)[n]), ==, v)
#define assert_output_equals(v) \
    assert_output_n_equals (0, v)
