/*
 * Copyright (C) 2008-2010 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#include "allocationtracker-fixture.c"

TESTLIST_BEGIN (allocation_tracker)
  TESTENTRY (begin)
  TESTENTRY (end)

  TESTENTRY (block_count)
  TESTENTRY (block_total_size)
  TESTENTRY (block_list_pointers)
  TESTENTRY (block_list_sizes)
  TESTENTRY (block_list_backtraces)
  TESTENTRY (block_groups)

  TESTENTRY (filter_function)

  TESTENTRY (realloc_new_block)
  TESTENTRY (realloc_unknown_block)
  TESTENTRY (realloc_zero_size)
  TESTENTRY (realloc_backtrace)

  TESTENTRY (memory_usage_without_backtracer_should_be_sensible)
  TESTENTRY (memory_usage_with_backtracer_should_be_sensible)

#ifdef HAVE_WINDOWS
  TESTENTRY (backtracer_gtype_interop)

  TESTENTRY (avoid_heap_priv)
  TESTENTRY (avoid_heap_public)
  TESTENTRY (hashtable_resize)
  TESTENTRY (hashtable_life)
#endif
TESTLIST_END ()

TESTCASE (begin)
{
  ResinAllocationTracker * t = fixture->tracker;
  GList * blocks, * groups;

  g_assert_cmpuint (resin_allocation_tracker_peek_block_count (t), ==, 0);
  g_assert_cmpuint (resin_allocation_tracker_peek_block_total_size (t), ==, 0);
  g_assert_null (resin_allocation_tracker_peek_block_list (t));
  g_assert_null (resin_allocation_tracker_peek_block_groups (t));
  resin_allocation_tracker_on_malloc (t, DUMMY_BLOCK_A, 123);
  g_assert_cmpuint (resin_allocation_tracker_peek_block_count (t), ==, 0);
  g_assert_cmpuint (resin_allocation_tracker_peek_block_total_size (t), ==, 0);
  g_assert_null (resin_allocation_tracker_peek_block_list (t));
  g_assert_null (resin_allocation_tracker_peek_block_groups (t));

  resin_allocation_tracker_begin (t);

  resin_allocation_tracker_on_malloc (t, DUMMY_BLOCK_B, 321);
  g_assert_cmpuint (resin_allocation_tracker_peek_block_count (t), ==, 1);
  g_assert_cmpuint (resin_allocation_tracker_peek_block_total_size (t), ==, 321);

  blocks = resin_allocation_tracker_peek_block_list (t);
  g_assert_cmpuint (g_list_length (blocks), ==, 1);
  resin_allocation_block_list_free (blocks);

  groups = resin_allocation_tracker_peek_block_groups (t);
  g_assert_cmpuint (g_list_length (groups), ==, 1);
  resin_allocation_group_list_free (groups);
}

TESTCASE (end)
{
  ResinAllocationTracker * t = fixture->tracker;

  resin_allocation_tracker_begin (t);
  resin_allocation_tracker_on_malloc (t, DUMMY_BLOCK_B, 321);
  resin_allocation_tracker_end (t);

  resin_allocation_tracker_on_malloc (t, DUMMY_BLOCK_A, 313);

  g_assert_null (resin_allocation_tracker_peek_block_list (t));
  g_assert_null (resin_allocation_tracker_peek_block_groups (t));

  g_assert_cmpuint (resin_allocation_tracker_peek_block_count (t), ==, 0);
  g_assert_cmpuint (resin_allocation_tracker_peek_block_total_size (t), ==, 0);
}

TESTCASE (block_count)
{
  ResinAllocationTracker * t = fixture->tracker;

  resin_allocation_tracker_begin (t);

  resin_allocation_tracker_on_malloc (t, DUMMY_BLOCK_A, 42);
  g_assert_cmpuint (resin_allocation_tracker_peek_block_count (t), ==, 1);

  resin_allocation_tracker_on_malloc (t, DUMMY_BLOCK_B, 1337);
  g_assert_cmpuint (resin_allocation_tracker_peek_block_count (t), ==, 2);

  resin_allocation_tracker_on_realloc (t, DUMMY_BLOCK_A, DUMMY_BLOCK_A, 84);
  g_assert_cmpuint (resin_allocation_tracker_peek_block_count (t), ==, 2);

  resin_allocation_tracker_on_free (t, DUMMY_BLOCK_A);
  g_assert_cmpuint (resin_allocation_tracker_peek_block_count (t), ==, 1);

  resin_allocation_tracker_on_free (t, DUMMY_BLOCK_B);
  g_assert_cmpuint (resin_allocation_tracker_peek_block_count (t), ==, 0);
}

TESTCASE (block_total_size)
{
  ResinAllocationTracker * t = fixture->tracker;

  resin_allocation_tracker_begin (t);

  g_assert_cmpuint (resin_allocation_tracker_peek_block_total_size (t), ==, 0);

  resin_allocation_tracker_on_malloc (t, DUMMY_BLOCK_A, 31);
  g_assert_cmpuint (resin_allocation_tracker_peek_block_total_size (t), ==, 31);

  resin_allocation_tracker_on_malloc (t, DUMMY_BLOCK_B, 19);
  g_assert_cmpuint (resin_allocation_tracker_peek_block_total_size (t), ==, 50);

  resin_allocation_tracker_on_realloc (t, DUMMY_BLOCK_A, DUMMY_BLOCK_A, 81);
  g_assert_cmpuint (resin_allocation_tracker_peek_block_total_size (t), ==, 100);

  resin_allocation_tracker_on_free (t, DUMMY_BLOCK_A);
  g_assert_cmpuint (resin_allocation_tracker_peek_block_total_size (t), ==, 19);

  resin_allocation_tracker_on_free (t, DUMMY_BLOCK_B);
  g_assert_cmpuint (resin_allocation_tracker_peek_block_total_size (t), ==, 0);
}

TESTCASE (block_list_pointers)
{
  ResinAllocationTracker * t = fixture->tracker;

  resin_allocation_tracker_begin (t);

  resin_allocation_tracker_on_malloc (t, DUMMY_BLOCK_A, 42);
  resin_allocation_tracker_on_malloc (t, DUMMY_BLOCK_B, 24);

  {
    GList * blocks, * cur;

    blocks = resin_allocation_tracker_peek_block_list (t);
    g_assert_cmpuint (g_list_length (blocks), ==, 2);

    for (cur = blocks; cur != NULL; cur = cur->next)
    {
      ResinAllocationBlock * block = cur->data;
      g_assert_true (block->address == DUMMY_BLOCK_A ||
          block->address == DUMMY_BLOCK_B);
    }

    resin_allocation_block_list_free (blocks);
  }

  resin_allocation_tracker_on_free (t, DUMMY_BLOCK_A);

  {
    GList * blocks;
    ResinAllocationBlock * block;

    blocks = resin_allocation_tracker_peek_block_list (t);
    g_assert_cmpuint (g_list_length (blocks), ==, 1);

    block = blocks->data;
    g_assert_true (block->address == DUMMY_BLOCK_B);

    resin_allocation_block_list_free (blocks);
  }

  resin_allocation_tracker_on_free (t, DUMMY_BLOCK_B);
}

TESTCASE (block_list_sizes)
{
  ResinAllocationTracker * t = fixture->tracker;
  GList * blocks, * cur;

  resin_allocation_tracker_begin (t);

  resin_allocation_tracker_on_malloc (t, DUMMY_BLOCK_A, 42);
  resin_allocation_tracker_on_malloc (t, DUMMY_BLOCK_B, 24);

  blocks = resin_allocation_tracker_peek_block_list (t);
  g_assert_cmpuint (g_list_length (blocks), ==, 2);

  for (cur = blocks; cur != NULL; cur = cur->next)
  {
    ResinAllocationBlock * block = cur->data;

    if (block->address == DUMMY_BLOCK_A)
      g_assert_cmpuint (block->size, ==, 42);
    else if (block->address == DUMMY_BLOCK_B)
      g_assert_cmpuint (block->size, ==, 24);
    else
      g_assert_not_reached ();
  }

  resin_allocation_block_list_free (blocks);
}

TESTCASE (block_list_backtraces)
{
  ResinBacktracer * backtracer;
  ResinAllocationTracker * t;
  GList * blocks;
  ResinAllocationBlock * block;

  backtracer = resin_fake_backtracer_new (dummy_return_addresses_a,
      G_N_ELEMENTS (dummy_return_addresses_a));
  t = resin_allocation_tracker_new_with_backtracer (backtracer);

  resin_allocation_tracker_begin (t);

  resin_allocation_tracker_on_malloc (t, DUMMY_BLOCK_A, 42);

  blocks = resin_allocation_tracker_peek_block_list (t);
  g_assert_cmpuint (g_list_length (blocks), ==, 1);

  block = (ResinAllocationBlock *) blocks->data;
  g_assert_true (block->address == DUMMY_BLOCK_A);

  g_assert_cmpuint (block->return_addresses.len, ==, 2);
  g_assert_true (block->return_addresses.items[0] ==
      dummy_return_addresses_a[0]);
  g_assert_true (block->return_addresses.items[1] ==
      dummy_return_addresses_a[1]);

  resin_allocation_block_list_free (blocks);

  g_object_unref (t);
  g_object_unref (backtracer);
}

TESTCASE (block_groups)
{
  ResinAllocationTracker * t = fixture->tracker;
  GList * groups, * cur;

  resin_allocation_tracker_begin (t);

  groups = resin_allocation_tracker_peek_block_groups (t);
  g_assert_cmpuint (g_list_length (groups), ==, 0);

  resin_allocation_tracker_on_malloc (t, DUMMY_BLOCK_A, 42);
  resin_allocation_tracker_on_malloc (t, DUMMY_BLOCK_B, 42);
  resin_allocation_tracker_on_malloc (t, DUMMY_BLOCK_C, 42);
  resin_allocation_tracker_on_free (t, DUMMY_BLOCK_C);
  resin_allocation_tracker_on_malloc (t, DUMMY_BLOCK_C, 42);
  resin_allocation_tracker_on_free (t, DUMMY_BLOCK_C);

  resin_allocation_tracker_on_malloc (t, DUMMY_BLOCK_D, 1337);

  resin_allocation_tracker_on_realloc (t, DUMMY_BLOCK_A, DUMMY_BLOCK_E, 1000);
  resin_allocation_tracker_on_free (t, DUMMY_BLOCK_E);

  groups = resin_allocation_tracker_peek_block_groups (t);
  g_assert_cmpuint (g_list_length (groups), ==, 3);

  for (cur = groups; cur != NULL; cur = cur->next)
  {
    ResinAllocationGroup * group = (ResinAllocationGroup *) cur->data;

    if (group->size == 42)
    {
      g_assert_cmpuint (group->alive_now, ==, 1);
      g_assert_cmpuint (group->alive_peak, ==, 3);
      g_assert_cmpuint (group->total_peak, ==, 4);
    }
    else if (group->size == 1000)
    {
      g_assert_cmpuint (group->alive_now, ==, 0);
      g_assert_cmpuint (group->alive_peak, ==, 1);
      g_assert_cmpuint (group->total_peak, ==, 1);
    }
    else if (group->size == 1337)
    {
      g_assert_cmpuint (group->alive_now, ==, 1);
      g_assert_cmpuint (group->alive_peak, ==, 1);
      g_assert_cmpuint (group->total_peak, ==, 1);
    }
    else
      g_assert_not_reached ();
  }

  resin_allocation_group_list_free (groups);
}

TESTCASE (filter_function)
{
  ResinBacktracer * backtracer;
  ResinAllocationTracker * t;
  guint counter = 0;

  backtracer = resin_fake_backtracer_new (dummy_return_addresses_a,
      G_N_ELEMENTS (dummy_return_addresses_a));
  t = resin_allocation_tracker_new_with_backtracer (backtracer);

  resin_allocation_tracker_set_filter_function (t, filter_cb, &counter);

  resin_allocation_tracker_begin (t);

  resin_allocation_tracker_on_malloc (t, DUMMY_BLOCK_A, 1337);
  g_assert_cmpuint (counter, ==, 1);
  g_assert_cmpuint (resin_allocation_tracker_peek_block_count (t), ==, 1);

  resin_allocation_tracker_on_malloc (t, DUMMY_BLOCK_B, 42);
  g_assert_cmpuint (counter, ==, 2);
  g_assert_cmpuint (resin_allocation_tracker_peek_block_count (t), ==, 2);

  resin_allocation_tracker_on_realloc (t, DUMMY_BLOCK_B, DUMMY_BLOCK_C, 84);
  g_assert_cmpuint (counter, ==, 2);
  g_assert_cmpuint (resin_allocation_tracker_peek_block_count (t), ==, 2);

  g_object_unref (t);
  g_object_unref (backtracer);
}

static gboolean
filter_cb (ResinAllocationTracker * tracker,
           gpointer address,
           guint size,
           gpointer user_data)
{
  guint * counter = (guint *) user_data;

  (*counter)++;

  return (size == 1337);
}

TESTCASE (realloc_new_block)
{
  ResinAllocationTracker * t = fixture->tracker;

  resin_allocation_tracker_begin (t);

  resin_allocation_tracker_on_realloc (t, NULL, DUMMY_BLOCK_A, 1337);
  g_assert_cmpuint (resin_allocation_tracker_peek_block_count (t), ==, 1);
}

TESTCASE (realloc_unknown_block)
{
  ResinAllocationTracker * t = fixture->tracker;

  resin_allocation_tracker_begin (t);

  resin_allocation_tracker_on_realloc (t, DUMMY_BLOCK_A, DUMMY_BLOCK_A, 1337);
  g_assert_cmpuint (resin_allocation_tracker_peek_block_count (t), ==, 0);
}

TESTCASE (realloc_zero_size)
{
  ResinAllocationTracker * t = fixture->tracker;

  resin_allocation_tracker_begin (t);

  resin_allocation_tracker_on_realloc (t, NULL, DUMMY_BLOCK_A, 1337);
  g_assert_cmpuint (resin_allocation_tracker_peek_block_count (t), ==, 1);

  resin_allocation_tracker_on_realloc (t, DUMMY_BLOCK_A, NULL, 0);
  g_assert_cmpuint (resin_allocation_tracker_peek_block_count (t), ==, 0);
}

TESTCASE (realloc_backtrace)
{
  ResinBacktracer * backtracer;
  ResinAllocationTracker * t;
  GList * blocks_before, * blocks_after;
  ResinReturnAddressArray * addrs_before, * addrs_after;

  backtracer = resin_fake_backtracer_new (dummy_return_addresses_a,
      G_N_ELEMENTS (dummy_return_addresses_a));
  t = resin_allocation_tracker_new_with_backtracer (backtracer);

  resin_allocation_tracker_begin (t);

  resin_allocation_tracker_on_malloc (t, DUMMY_BLOCK_A, 42);

  blocks_before = resin_allocation_tracker_peek_block_list (t);
  addrs_before = &RESIN_ALLOCATION_BLOCK (blocks_before->data)->return_addresses;

  RESIN_FAKE_BACKTRACER (backtracer)->ret_addrs = dummy_return_addresses_b;
  RESIN_FAKE_BACKTRACER (backtracer)->num_ret_addrs =
      G_N_ELEMENTS (dummy_return_addresses_b);

  resin_allocation_tracker_on_realloc (t, DUMMY_BLOCK_A, DUMMY_BLOCK_A, 84);

  blocks_after = resin_allocation_tracker_peek_block_list (t);
  addrs_after = &RESIN_ALLOCATION_BLOCK (blocks_after->data)->return_addresses;

  g_assert_true (resin_return_address_array_is_equal (addrs_before, addrs_after));

  resin_allocation_block_list_free (blocks_before);
  resin_allocation_block_list_free (blocks_after);

  g_object_unref (t);
  g_object_unref (backtracer);
}

TESTCASE (memory_usage_without_backtracer_should_be_sensible)
{
  ResinAllocationTracker * t = fixture->tracker;
  const guint num_allocations = 10000;
  guint bytes_before, bytes_after, i, bytes_per_allocation;

  t = resin_allocation_tracker_new ();
  resin_allocation_tracker_begin (t);

  bytes_before = resin_peek_private_memory_usage ();
  for (i = 0; i != num_allocations; i++)
    resin_allocation_tracker_on_malloc (t, GUINT_TO_POINTER (0x50000 + (i * 64)),
        64);
  bytes_after = resin_peek_private_memory_usage ();

  bytes_per_allocation = (bytes_after - bytes_before) / num_allocations;
  g_assert_cmpuint (bytes_per_allocation, <=, 50);

  g_object_unref (t);
}

TESTCASE (memory_usage_with_backtracer_should_be_sensible)
{
  ResinBacktracer * backtracer;
  ResinAllocationTracker * t;
  const guint num_allocations = 10;
  guint bytes_before, bytes_after, i, bytes_per_allocation;

  backtracer = resin_fake_backtracer_new (dummy_return_addresses_a,
      G_N_ELEMENTS (dummy_return_addresses_a));
  t = resin_allocation_tracker_new_with_backtracer (backtracer);
  resin_allocation_tracker_begin (t);

  bytes_before = resin_peek_private_memory_usage ();
  for (i = 0; i != num_allocations; i++)
    resin_allocation_tracker_on_malloc (t, GUINT_TO_POINTER (0x50000 + (i * 64)),
        64);
  bytes_after = resin_peek_private_memory_usage ();

  bytes_per_allocation = (bytes_after - bytes_before) / num_allocations;
  g_assert_cmpuint (bytes_per_allocation, <=, 128);

  g_object_unref (backtracer);
  g_object_unref (t);
}

#ifdef HAVE_WINDOWS

TESTCASE (backtracer_gtype_interop)
{
  ResinBacktracer * backtracer;
  ResinAllocationTracker * tracker;
  ResinAllocatorProbe * probe;
  ZooZebra * zebra;

  backtracer = resin_backtracer_make_accurate ();
  tracker = resin_allocation_tracker_new_with_backtracer (backtracer);
  resin_allocation_tracker_begin (tracker);

  probe = resin_allocator_probe_new ();
  g_object_set (probe, "allocation-tracker", tracker, NULL);
  resin_allocator_probe_attach (probe);

  zebra = g_object_new (ZOO_TYPE_ZEBRA, NULL);
  g_object_unref (zebra);

  g_object_unref (probe);
  g_object_unref (tracker);
  g_object_unref (backtracer);
}

TESTCASE (avoid_heap_priv)
{
  ResinAllocationTracker * t = fixture->tracker;
  ResinSampler * heap_access_counter;

  resin_allocation_tracker_begin (t);

  heap_access_counter = heap_access_counter_new ();
  resin_allocation_tracker_on_malloc (t, DUMMY_BLOCK_A, 321);
  resin_allocation_tracker_on_free (t, DUMMY_BLOCK_A);
  resin_allocation_tracker_on_realloc (t, NULL, DUMMY_BLOCK_B, 10);
  resin_allocation_tracker_on_realloc (t, DUMMY_BLOCK_B, DUMMY_BLOCK_C, 20);
  g_assert_cmpint (resin_sampler_sample (heap_access_counter), ==, 0);
  g_object_unref (heap_access_counter);

  resin_allocation_tracker_end (t);
}

TESTCASE (avoid_heap_public)
{
  ResinAllocationTracker * t = fixture->tracker;
  ResinSampler * heap_access_counter;
  GList * blocks, * groups;

  resin_allocation_tracker_begin (t);

  heap_access_counter = heap_access_counter_new ();
  resin_allocation_tracker_on_malloc (t, DUMMY_BLOCK_A, 321);
  resin_allocation_tracker_on_realloc (t, NULL, DUMMY_BLOCK_B, 10);
  blocks = resin_allocation_tracker_peek_block_list (t);
  resin_allocation_block_list_free (blocks);
  groups = resin_allocation_tracker_peek_block_groups (t);
  resin_allocation_group_list_free (groups);
  g_assert_cmpint (resin_sampler_sample (heap_access_counter), ==, 0);
  g_object_unref (heap_access_counter);

  resin_allocation_tracker_end (t);
}

TESTCASE (hashtable_resize)
{
  ResinAllocationTracker * t = fixture->tracker;
  ResinSampler * heap_access_counter;
  guint i;

  resin_allocation_tracker_begin (t);

  heap_access_counter = heap_access_counter_new ();
  for (i = 0; i < 100; i++)
  {
    resin_allocation_tracker_on_malloc (t, GUINT_TO_POINTER (0xf00d + i), i + 1);
    g_assert_cmpint (resin_sampler_sample (heap_access_counter), ==, 0);
  }
  g_object_unref (heap_access_counter);

  resin_allocation_tracker_end (t);
}

TESTCASE (hashtable_life)
{
  ResinSampler * heap_access_counter;
  GHashTable * hashtable;
  guint i;

  heap_access_counter = heap_access_counter_new ();
  hashtable = g_hash_table_new (NULL, NULL);
  for (i = 0; i < 10000; i++)
  {
    g_hash_table_insert (hashtable, GUINT_TO_POINTER (i + 1),
        GUINT_TO_POINTER (2 * i));
  }
  g_hash_table_unref (hashtable);
  g_assert_cmpint (resin_sampler_sample (heap_access_counter), ==, 0);

  g_object_unref (heap_access_counter);
}

#endif /* HAVE_WINDOWS */
