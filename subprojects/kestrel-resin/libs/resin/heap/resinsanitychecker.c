/*
 * Copyright (C) 2010 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#include "resinsanitychecker.h"

#include "resinallocatorprobe.h"
#include "resinallocationtracker.h"
#include "resinallocationblock.h"
#include "resinallocationgroup.h"
#include "resinboundschecker.h"
#include "resininstancetracker.h"
#include "resinmemory.h"

#include <string.h>

struct _ResinSanityCheckerPrivate
{
  ResinHeapApiList * heap_apis;
  ResinSanityOutputFunc output;
  gpointer output_user_data;
  gint backtrace_block_size;
  guint front_alignment_granularity;

  ResinInstanceTracker * instance_tracker;

  ResinAllocatorProbe * alloc_probe;
  ResinAllocationTracker * alloc_tracker;

  ResinBoundsChecker * bounds_checker;
};

static gboolean resin_sanity_checker_filter_out_gparam (
    ResinInstanceTracker * tracker, GType gtype, gpointer user_data);
static gboolean resin_sanity_checker_filter_backtrace_block_size (
    ResinAllocationTracker * tracker, gpointer address, guint size,
    gpointer user_data);

static void resin_sanity_checker_print_instance_leaks_summary (
    ResinSanityChecker * self, GList * stale);
static void resin_sanity_checker_print_instance_leaks_details (
    ResinSanityChecker * self, GList * stale);
static void resin_sanity_checker_print_block_leaks_summary (
    ResinSanityChecker * self, GList * block_groups);
static void resin_sanity_checker_print_block_leaks_details (
    ResinSanityChecker * self, GList * stale);

static GHashTable * resin_sanity_checker_count_leaks_by_type_name (
    ResinSanityChecker * self, GList * instances);

static void resin_sanity_checker_details_from_instance (ResinSanityChecker * self,
    ResinInstanceDetails * details, gconstpointer instance);

static gint resin_sanity_checker_compare_type_names (gconstpointer a,
    gconstpointer b, gpointer user_data);
static gint resin_sanity_checker_compare_instances (gconstpointer a,
    gconstpointer b, gpointer user_data);
static gint resin_sanity_checker_compare_groups (gconstpointer a,
    gconstpointer b, gpointer user_data);
static gint resin_sanity_checker_compare_blocks (gconstpointer a,
    gconstpointer b, gpointer user_data);

static void resin_sanity_checker_printf (ResinSanityChecker * self,
    const gchar * format, ...);
static void resin_sanity_checker_print (ResinSanityChecker * self,
    const gchar * text);

ResinSanityChecker *
resin_sanity_checker_new (ResinSanityOutputFunc func,
                        gpointer user_data)
{
  ResinHeapApiList * apis;
  ResinSanityChecker * checker;

  apis = resin_process_find_heap_apis ();
  checker = resin_sanity_checker_new_with_heap_apis (apis, func, user_data);
  resin_heap_api_list_free (apis);

  return checker;
}

ResinSanityChecker *
resin_sanity_checker_new_with_heap_apis (const ResinHeapApiList * heap_apis,
                                       ResinSanityOutputFunc func,
                                       gpointer user_data)
{
  ResinSanityChecker * checker;
  ResinSanityCheckerPrivate * priv;

  checker = (ResinSanityChecker *) g_malloc0 (sizeof (ResinSanityChecker) +
      sizeof (ResinSanityCheckerPrivate));
  checker->priv = (ResinSanityCheckerPrivate *) (checker + 1);

  priv = checker->priv;
  priv->heap_apis = resin_heap_api_list_copy (heap_apis);
  priv->output = func;
  priv->output_user_data = user_data;
  priv->backtrace_block_size = 0;
  priv->front_alignment_granularity = 1;

  return checker;
}

void
resin_sanity_checker_destroy (ResinSanityChecker * checker)
{
  ResinSanityCheckerPrivate * priv = checker->priv;

  g_clear_object (&priv->bounds_checker);

  g_clear_object (&priv->instance_tracker);

  g_clear_object (&priv->alloc_probe);
  g_clear_object (&priv->alloc_tracker);

  resin_heap_api_list_free (checker->priv->heap_apis);

  g_free (checker);
}

void
resin_sanity_checker_enable_backtraces_for_blocks_of_all_sizes (
    ResinSanityChecker * self)
{
  self->priv->backtrace_block_size = -1;
}

void
resin_sanity_checker_enable_backtraces_for_blocks_of_size (
    ResinSanityChecker * self,
    guint size)
{
  g_assert (size != 0);

  self->priv->backtrace_block_size = size;
}

void
resin_sanity_checker_set_front_alignment_granularity (ResinSanityChecker * self,
                                                    guint granularity)
{
  self->priv->front_alignment_granularity = granularity;
}

gboolean
resin_sanity_checker_run (ResinSanityChecker * self,
                        ResinSanitySequenceFunc func,
                        gpointer user_data)
{
  gboolean no_leaks_of_any_kind;

  /*
   * First run without any instrumentation
   *
   * This also warms up any static allocations.
   */
  func (user_data);

  resin_sanity_checker_begin (self, RESIN_CHECK_INSTANCE_LEAKS);
  func (user_data);
  no_leaks_of_any_kind = resin_sanity_checker_end (self);

  if (no_leaks_of_any_kind)
  {
    resin_sanity_checker_begin (self, RESIN_CHECK_BLOCK_LEAKS);
    func (user_data);
    no_leaks_of_any_kind = resin_sanity_checker_end (self);
  }

  if (no_leaks_of_any_kind)
  {
    resin_sanity_checker_begin (self, RESIN_CHECK_BOUNDS);
    func (user_data);
    no_leaks_of_any_kind = resin_sanity_checker_end (self);
  }

  return no_leaks_of_any_kind;
}

void
resin_sanity_checker_begin (ResinSanityChecker * self,
                          guint flags)
{
  ResinSanityCheckerPrivate * priv = self->priv;
  ResinBacktracer * backtracer = NULL;

  if (priv->backtrace_block_size != 0)
    backtracer = resin_backtracer_make_accurate ();

  if ((flags & RESIN_CHECK_BLOCK_LEAKS) != 0)
  {
    priv->alloc_tracker =
        resin_allocation_tracker_new_with_backtracer (backtracer);

    if (priv->backtrace_block_size > 0)
    {
      resin_allocation_tracker_set_filter_function (priv->alloc_tracker,
          resin_sanity_checker_filter_backtrace_block_size, self);
    }

    priv->alloc_probe = resin_allocator_probe_new ();
    g_object_set (priv->alloc_probe, "allocation-tracker", priv->alloc_tracker,
        NULL);
  }

  if ((flags & RESIN_CHECK_INSTANCE_LEAKS) != 0)
  {
    priv->instance_tracker = resin_instance_tracker_new ();
    resin_instance_tracker_set_type_filter_function (priv->instance_tracker,
        resin_sanity_checker_filter_out_gparam, self);
    resin_instance_tracker_begin (priv->instance_tracker, NULL);
  }

  if ((flags & RESIN_CHECK_BLOCK_LEAKS) != 0)
  {
    resin_allocation_tracker_begin (priv->alloc_tracker);
    resin_allocator_probe_attach_to_apis (priv->alloc_probe, priv->heap_apis);
  }

  if ((flags & RESIN_CHECK_BOUNDS) != 0)
  {
    priv->bounds_checker = resin_bounds_checker_new (backtracer,
        priv->output, priv->output_user_data);
    g_object_set (priv->bounds_checker,
        "front-alignment", priv->front_alignment_granularity, NULL);
    resin_bounds_checker_attach_to_apis (priv->bounds_checker, priv->heap_apis);
  }

  if (backtracer != NULL)
    g_object_unref (backtracer);
}

gboolean
resin_sanity_checker_end (ResinSanityChecker * self)
{
  ResinSanityCheckerPrivate * priv = self->priv;
  gboolean all_checks_passed = TRUE;

  if (priv->bounds_checker != NULL)
  {
    resin_bounds_checker_detach (priv->bounds_checker);

    g_object_unref (priv->bounds_checker);
    priv->bounds_checker = NULL;
  }

  if (priv->instance_tracker != NULL)
  {
    GList * stale_instances;

    resin_instance_tracker_end (priv->instance_tracker);

    stale_instances =
        resin_instance_tracker_peek_instances (priv->instance_tracker);

    if (stale_instances != NULL)
    {
      all_checks_passed = FALSE;

      resin_sanity_checker_printf (self, "Instance leaks detected:\n\n");
      resin_sanity_checker_print_instance_leaks_summary (self, stale_instances);
      resin_sanity_checker_print (self, "\n");
      resin_sanity_checker_print_instance_leaks_details (self, stale_instances);

      g_list_free (stale_instances);
    }

    g_object_unref (priv->instance_tracker);
    priv->instance_tracker = NULL;
  }

  if (priv->alloc_probe != NULL)
  {
    GList * stale_blocks;

    resin_allocator_probe_detach (priv->alloc_probe);

    stale_blocks =
        resin_allocation_tracker_peek_block_list (priv->alloc_tracker);

    if (stale_blocks != NULL)
    {
      if (all_checks_passed)
      {
        GList * block_groups;

        block_groups =
            resin_allocation_tracker_peek_block_groups (priv->alloc_tracker);

        resin_sanity_checker_printf (self, "Block leaks detected:\n\n");
        resin_sanity_checker_print_block_leaks_summary (self, block_groups);
        resin_sanity_checker_print (self, "\n");
        resin_sanity_checker_print_block_leaks_details (self, stale_blocks);

        resin_allocation_group_list_free (block_groups);
      }

      all_checks_passed = FALSE;

      resin_allocation_block_list_free (stale_blocks);
    }

    g_object_unref (priv->alloc_probe);
    priv->alloc_probe = NULL;

    g_object_unref (priv->alloc_tracker);
    priv->alloc_tracker = NULL;
  }

  return all_checks_passed;
}

static gboolean
resin_sanity_checker_filter_out_gparam (ResinInstanceTracker * tracker,
                                      GType gtype,
                                      gpointer user_data)
{
  ResinSanityChecker * self = (ResinSanityChecker *) user_data;
  const ResinInstanceVTable * vtable;

  vtable =
      resin_instance_tracker_get_current_vtable (self->priv->instance_tracker);
  return !g_str_has_prefix (vtable->type_id_to_name (gtype), "GParam");
}

static gboolean
resin_sanity_checker_filter_backtrace_block_size (ResinAllocationTracker * tracker,
                                                gpointer address,
                                                guint size,
                                                gpointer user_data)
{
  ResinSanityChecker * self = (ResinSanityChecker *) user_data;

  return ((gint) size == self->priv->backtrace_block_size);
}

static void
resin_sanity_checker_print_instance_leaks_summary (ResinSanityChecker * self,
                                                 GList * stale)
{
  GHashTable * count_by_type;
  GList * cur, * keys;

  count_by_type = resin_sanity_checker_count_leaks_by_type_name (self, stale);

  keys = g_hash_table_get_keys (count_by_type);
  keys = g_list_sort_with_data (keys,
      resin_sanity_checker_compare_type_names, count_by_type);

  resin_sanity_checker_print (self, "\tCount\tGType\n");
  resin_sanity_checker_print (self, "\t-----\t-----\n");

  for (cur = keys; cur != NULL; cur = cur->next)
  {
    const gchar * type_name = (const gchar *) cur->data;
    guint count;

    count = GPOINTER_TO_UINT (g_hash_table_lookup (count_by_type,
        type_name));
    resin_sanity_checker_printf (self, "\t%u\t%s\n", count, type_name);
  }

  g_list_free (keys);

  g_hash_table_unref (count_by_type);
}

static void
resin_sanity_checker_print_instance_leaks_details (ResinSanityChecker * self,
                                                 GList * stale)
{
  GList * instances, * cur;

  instances = g_list_copy (stale);
  instances = g_list_sort_with_data (instances,
      resin_sanity_checker_compare_instances, self);

  resin_sanity_checker_print (self, "\tAddress\t\tRefCount\tGType\n");
  resin_sanity_checker_print (self, "\t--------\t--------\t-----\n");

  for (cur = instances; cur != NULL; cur = cur->next)
  {
    ResinInstanceDetails details;

    resin_sanity_checker_details_from_instance (self, &details, cur->data);

    resin_sanity_checker_printf (self, "\t%p\t%d%s\t%s\n",
        details.address,
        details.ref_count,
        details.ref_count <= 9 ? "\t" : "",
        details.type_name);
  }

  g_list_free (instances);
}

static void
resin_sanity_checker_print_block_leaks_summary (ResinSanityChecker * self,
                                              GList * block_groups)
{
  GList * groups, * cur;

  groups = g_list_copy (block_groups);
  groups = g_list_sort_with_data (groups,
      resin_sanity_checker_compare_groups, self);

  resin_sanity_checker_print (self, "\tCount\tSize\n");
  resin_sanity_checker_print (self, "\t-----\t----\n");

  for (cur = groups; cur != NULL; cur = cur->next)
  {
    ResinAllocationGroup * group = (ResinAllocationGroup *) cur->data;

    if (group->alive_now == 0)
      continue;

    resin_sanity_checker_printf (self, "\t%u\t%u\n",
        group->alive_now, group->size);
  }

  g_list_free (groups);
}

static void
resin_sanity_checker_print_block_leaks_details (ResinSanityChecker * self,
                                              GList * stale)
{
  GList * blocks, * cur;

  blocks = g_list_copy (stale);
  blocks = g_list_sort_with_data (blocks,
      resin_sanity_checker_compare_blocks, self);

  resin_sanity_checker_print (self, "\tAddress\t\tSize\n");
  resin_sanity_checker_print (self, "\t--------\t----\n");

  for (cur = blocks; cur != NULL; cur = cur->next)
  {
    ResinAllocationBlock * block = (ResinAllocationBlock *) cur->data;
    guint i;

    resin_sanity_checker_printf (self, "\t%p\t%u\n",
        block->address, block->size);

    for (i = 0; i != block->return_addresses.len; i++)
    {
      ResinReturnAddress addr = block->return_addresses.items[i];
      ResinReturnAddressDetails rad;

      if (resin_return_address_details_from_address (addr, &rad))
      {
        gchar * file_basename;

        file_basename = g_path_get_basename (rad.file_name);
        resin_sanity_checker_printf (self, "\t    %p %s!%s %s:%u\n",
            rad.address,
            rad.module_name, rad.function_name,
            file_basename, rad.line_number);
        g_free (file_basename);
      }
      else
      {
        resin_sanity_checker_printf (self, "\t    %p\n", addr);
      }
    }
  }

  g_list_free (blocks);
}

static GHashTable *
resin_sanity_checker_count_leaks_by_type_name (ResinSanityChecker * self,
                                             GList * instances)
{
  GHashTable * count_by_type;
  const ResinInstanceVTable * vtable;
  GList * cur;

  count_by_type = g_hash_table_new_full (g_str_hash, g_str_equal, NULL, NULL);

  vtable =
      resin_instance_tracker_get_current_vtable (self->priv->instance_tracker);

  for (cur = instances; cur != NULL; cur = cur->next)
  {
    const gchar * type_name;
    guint count;

    type_name = vtable->type_id_to_name (G_TYPE_FROM_INSTANCE (cur->data));
    count = GPOINTER_TO_UINT (g_hash_table_lookup (count_by_type,
        type_name));
    count++;
    g_hash_table_insert (count_by_type, (gpointer) type_name,
        GUINT_TO_POINTER (count));
  }

  return count_by_type;
}

static void
resin_sanity_checker_details_from_instance (ResinSanityChecker * self,
                                          ResinInstanceDetails * details,
                                          gconstpointer instance)
{
  const ResinInstanceVTable * vtable;
  GType type;

  vtable =
      resin_instance_tracker_get_current_vtable (self->priv->instance_tracker);

  details->address = instance;
  type = G_TYPE_FROM_INSTANCE (instance);
  details->type_name = vtable->type_id_to_name (type);
  if (g_type_is_a (type, G_TYPE_OBJECT))
    details->ref_count = ((GObject *) instance)->ref_count;
  else
    details->ref_count = 1;
}

static gint
resin_sanity_checker_compare_type_names (gconstpointer a,
                                       gconstpointer b,
                                       gpointer user_data)
{
  const gchar * name_a = (const gchar *) a;
  const gchar * name_b = (const gchar *) b;
  GHashTable * count_by_type = (GHashTable *) user_data;
  guint count_a, count_b;

  count_a = GPOINTER_TO_UINT (g_hash_table_lookup (count_by_type, name_a));
  count_b = GPOINTER_TO_UINT (g_hash_table_lookup (count_by_type, name_b));
  if (count_a > count_b)
    return -1;
  else if (count_a < count_b)
    return 1;
  else
    return strcmp (name_a, name_b);
}

static gint
resin_sanity_checker_compare_instances (gconstpointer a,
                                      gconstpointer b,
                                      gpointer user_data)
{
  ResinSanityChecker * self = (ResinSanityChecker *) user_data;
  ResinInstanceDetails da, db;
  gint name_equality;

  resin_sanity_checker_details_from_instance (self, &da, a);
  resin_sanity_checker_details_from_instance (self, &db, b);

  name_equality = strcmp (da.type_name, db.type_name);
  if (name_equality != 0)
    return name_equality;

  if (da.ref_count > db.ref_count)
    return -1;
  else if (da.ref_count < db.ref_count)
    return 1;

  if (da.address > db.address)
    return -1;
  else if (da.address < db.address)
    return 1;
  else
    return 0;
}

static gint
resin_sanity_checker_compare_groups (gconstpointer a,
                                   gconstpointer b,
                                   gpointer user_data)
{
  ResinAllocationGroup * group_a = (ResinAllocationGroup *) a;
  ResinAllocationGroup * group_b = (ResinAllocationGroup *) b;

  if (group_a->alive_now > group_b->alive_now)
    return -1;
  else if (group_a->alive_now < group_b->alive_now)
    return 1;

  if (group_a->size > group_b->size)
    return -1;
  else if (group_a->size < group_b->size)
    return 1;
  else
    return 0;
}

static gint
resin_sanity_checker_compare_blocks (gconstpointer a,
                                   gconstpointer b,
                                   gpointer user_data)
{
  ResinAllocationBlock * block_a = (ResinAllocationBlock *) a;
  ResinAllocationBlock * block_b = (ResinAllocationBlock *) b;
  gsize addr_a, addr_b;

  if (block_a->size > block_b->size)
    return -1;
  else if (block_a->size < block_b->size)
    return 1;

  addr_a = GPOINTER_TO_SIZE (block_a->address);
  addr_b = GPOINTER_TO_SIZE (block_b->address);
  if (addr_a > addr_b)
    return -1;
  else if (addr_a < addr_b)
    return 1;
  else
    return 0;
}

static void
resin_sanity_checker_printf (ResinSanityChecker * self,
                           const gchar * format,
                           ...)
{
  va_list args;
  gchar * text;

  va_start (args, format);

  text = g_strdup_vprintf (format, args);
  resin_sanity_checker_print (self, text);
  g_free (text);

  va_end (args);
}

static void
resin_sanity_checker_print (ResinSanityChecker * self,
                          const gchar * text)
{
  self->priv->output (text, self->priv->output_user_data);
}
