/*
 * Copyright (C) 2010-2026 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#include "resinthumbwriter.h"
#include "resinthumbwriter-priv.h"

#include "testutil.h"

#include <string.h>

#define TESTCASE(NAME) \
    void test_thumb_writer_ ## NAME ( \
        TestThumbWriterFixture * fixture, gconstpointer data)
#define TESTENTRY(NAME) \
    TESTENTRY_WITH_FIXTURE ("Core/ThumbWriter", test_thumb_writer, NAME, \
        TestThumbWriterFixture)

typedef struct _TestThumbWriterFixture
{
  gpointer output;
  gsize output_size;
  ResinThumbWriter tw;
} TestThumbWriterFixture;

static guint32 read_output_word (TestThumbWriterFixture * fixture, guint n);
static guint32 read_output_literal (TestThumbWriterFixture * fixture,
    guint n);

static void
test_thumb_writer_fixture_setup (TestThumbWriterFixture * fixture,
                                 gconstpointer data)
{
  gsize page_size;

  page_size = resin_query_page_size ();
  fixture->output_size = page_size;
  fixture->output = resin_memory_allocate (NULL, fixture->output_size,
      page_size, RESIN_PAGE_RW);
  resin_thumb_writer_init (&fixture->tw, fixture->output);
  fixture->tw.cpu_features = RESIN_CPU_THUMB2;
}

static void
test_thumb_writer_fixture_teardown (TestThumbWriterFixture * fixture,
                                    gconstpointer data)
{
  resin_thumb_writer_clear (&fixture->tw);
  resin_memory_free (fixture->output, fixture->output_size);
}

#define assert_output_n_equals(n, v) \
    g_assert_cmphex (GUINT16_FROM_LE (((guint16 *) fixture->output)[n]), ==, v)
#define assert_output_equals(v) \
    assert_output_n_equals (0, v)
#define assert_output_word_n_equals(n, v) \
    g_assert_cmphex (read_output_word (fixture, n), ==, (guint32) (v))
#define assert_output_literal_n_equals(n, v) \
    g_assert_cmphex (read_output_literal (fixture, n), ==, (guint32) (v))

static guint32
read_output_word (TestThumbWriterFixture * fixture,
                  guint n)
{
  guint32 word;

  memcpy (&word, (guint16 *) fixture->output + n, sizeof (word));

  return GUINT32_FROM_LE (word);
}

static guint32
read_output_literal (TestThumbWriterFixture * fixture,
                     guint n)
{
  guint32 literal;

  memcpy (&literal, (guint16 *) fixture->output + n, sizeof (literal));

  return literal;
}
