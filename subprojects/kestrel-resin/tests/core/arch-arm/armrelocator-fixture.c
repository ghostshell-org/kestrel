/*
 * Copyright (C) 2010-2026 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#include "resinarmrelocator.h"

#include "resinmemory.h"
#include "testutil.h"

#include <string.h>

#define TESTCASE(NAME) \
    void test_arm_relocator_ ## NAME ( \
        TestArmRelocatorFixture * fixture, gconstpointer data)
#define TESTENTRY(NAME) \
    TESTENTRY_WITH_FIXTURE ("Core/ArmRelocator", test_arm_relocator, \
        NAME, TestArmRelocatorFixture)

#define TEST_OUTBUF_SIZE 32

typedef struct _TestArmRelocatorFixture
{
  guint8 * output;
  gsize output_size;
  ResinArmWriter aw;
  ResinArmRelocator rl;
} TestArmRelocatorFixture;

static void
test_arm_relocator_fixture_setup (TestArmRelocatorFixture * fixture,
                                  gconstpointer data)
{
  gsize page_size;

  page_size = resin_query_page_size ();
  fixture->output_size = page_size;
  fixture->output = (guint8 *) resin_memory_allocate (NULL, fixture->output_size,
      page_size, RESIN_PAGE_RW);

  resin_arm_writer_init (&fixture->aw, fixture->output);
  fixture->aw.pc = 1024;
}

static void
test_arm_relocator_fixture_teardown (TestArmRelocatorFixture * fixture,
                                     gconstpointer data)
{
  resin_arm_relocator_clear (&fixture->rl);
  resin_arm_writer_clear (&fixture->aw);
  resin_memory_free (fixture->output, fixture->output_size);
}

static const guint8 cleared_outbuf[TEST_OUTBUF_SIZE] = { 0, };

#define SETUP_RELOCATOR_WITH(CODE) \
    resin_arm_relocator_init (&fixture->rl, CODE, &fixture->aw); \
    fixture->rl.input_pc = 2048

#define assert_outbuf_still_zeroed_from_offset(OFF) \
    g_assert_cmpint (memcmp (fixture->output + OFF, cleared_outbuf + OFF, \
        sizeof (cleared_outbuf) - OFF), ==, 0)
