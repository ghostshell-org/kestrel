/*
 * Copyright (C) 2008-2018 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#include "resinallocationtracker.h"

#include <string.h>

#include "resinallocationblock.h"
#include "resinallocationgroup.h"
#include "resinmemory.h"
#include "resinreturnaddress.h"
#include "resinbacktracer.h"

typedef struct _ResinAllocationTrackerBlock ResinAllocationTrackerBlock;

struct _ResinAllocationTracker
{
  GObject parent;

  gboolean disposed;

  GMutex mutex;

  volatile gint enabled;

  ResinAllocationTrackerFilterFunction filter_func;
  gpointer filter_func_user_data;

  guint block_count;
  guint block_total_size;
  GHashTable * known_blocks_ht;
  GHashTable * block_groups_ht;

  ResinBacktracerInterface * backtracer_iface;
  ResinBacktracer * backtracer_instance;
};

enum
{
  PROP_0,
  PROP_BACKTRACER,
};

struct _ResinAllocationTrackerBlock
{
  guint size;
  ResinReturnAddress return_addresses[1];
};

#define RESIN_ALLOCATION_TRACKER_LOCK(o) g_mutex_lock (&(o)->mutex)
#define RESIN_ALLOCATION_TRACKER_UNLOCK(o) g_mutex_unlock (&(o)->mutex)

static void resin_allocation_tracker_constructed (GObject * object);
static void resin_allocation_tracker_set_property (GObject * object,
    guint property_id, const GValue * value, GParamSpec * pspec);
static void resin_allocation_tracker_get_property (GObject * object,
    guint property_id, GValue * value, GParamSpec * pspec);
static void resin_allocation_tracker_dispose (GObject * object);
static void resin_allocation_tracker_finalize (GObject * object);

static void resin_allocation_tracker_size_stats_add_block (
    ResinAllocationTracker * self, guint size);
static void resin_allocation_tracker_size_stats_remove_block (
    ResinAllocationTracker * self, guint size);

G_DEFINE_TYPE (ResinAllocationTracker, resin_allocation_tracker, G_TYPE_OBJECT)

static void
resin_allocation_tracker_class_init (ResinAllocationTrackerClass * klass)
{
  GObjectClass * object_class = G_OBJECT_CLASS (klass);
  GParamSpec * pspec;

  object_class->set_property = resin_allocation_tracker_set_property;
  object_class->get_property = resin_allocation_tracker_get_property;
  object_class->dispose = resin_allocation_tracker_dispose;
  object_class->finalize = resin_allocation_tracker_finalize;
  object_class->constructed = resin_allocation_tracker_constructed;

  pspec = g_param_spec_object ("backtracer", "Backtracer",
      "Backtracer Implementation", RESIN_TYPE_BACKTRACER,
      G_PARAM_READWRITE | G_PARAM_STATIC_STRINGS | G_PARAM_CONSTRUCT_ONLY);
  g_object_class_install_property (object_class, PROP_BACKTRACER, pspec);
}

static void
resin_allocation_tracker_init (ResinAllocationTracker * self)
{
  g_mutex_init (&self->mutex);
}

static void
resin_allocation_tracker_constructed (GObject * object)
{
  ResinAllocationTracker * self = RESIN_ALLOCATION_TRACKER (object);

  if (self->backtracer_instance != NULL)
  {
    self->known_blocks_ht = g_hash_table_new_full (NULL, NULL, NULL, g_free);
  }
  else
  {
    self->known_blocks_ht = g_hash_table_new (NULL, NULL);
  }

  self->block_groups_ht = g_hash_table_new_full (NULL, NULL, NULL,
      (GDestroyNotify) resin_allocation_group_free);
}

static void
resin_allocation_tracker_set_property (GObject * object,
                                     guint property_id,
                                     const GValue * value,
                                     GParamSpec * pspec)
{
  ResinAllocationTracker * self = RESIN_ALLOCATION_TRACKER (object);

  switch (property_id)
  {
    case PROP_BACKTRACER:
      if (self->backtracer_instance != NULL)
        g_object_unref (self->backtracer_instance);
      self->backtracer_instance = g_value_dup_object (value);

      if (self->backtracer_instance != NULL)
      {
        self->backtracer_iface =
            RESIN_BACKTRACER_GET_IFACE (self->backtracer_instance);
      }
      else
      {
        self->backtracer_iface = NULL;
      }

      break;
    default:
      G_OBJECT_WARN_INVALID_PROPERTY_ID (object, property_id, pspec);
  }
}

static void
resin_allocation_tracker_get_property (GObject * object,
                                     guint property_id,
                                     GValue * value,
                                     GParamSpec * pspec)
{
  ResinAllocationTracker * self = RESIN_ALLOCATION_TRACKER (object);

  switch (property_id)
  {
    case PROP_BACKTRACER:
      g_value_set_object (value, self->backtracer_instance);
      break;
    default:
      G_OBJECT_WARN_INVALID_PROPERTY_ID (object, property_id, pspec);
  }
}

static void
resin_allocation_tracker_dispose (GObject * object)
{
  ResinAllocationTracker * self = RESIN_ALLOCATION_TRACKER (object);

  if (!self->disposed)
  {
    self->disposed = TRUE;

    g_clear_object (&self->backtracer_instance);
    self->backtracer_iface = NULL;

    g_hash_table_unref (self->known_blocks_ht);
    self->known_blocks_ht = NULL;

    g_hash_table_unref (self->block_groups_ht);
    self->block_groups_ht = NULL;
  }

  G_OBJECT_CLASS (resin_allocation_tracker_parent_class)->dispose (object);
}

static void
resin_allocation_tracker_finalize (GObject * object)
{
  ResinAllocationTracker * self = RESIN_ALLOCATION_TRACKER (object);

  g_mutex_clear (&self->mutex);

  G_OBJECT_CLASS (resin_allocation_tracker_parent_class)->finalize (object);
}

ResinAllocationTracker *
resin_allocation_tracker_new (void)
{
  return resin_allocation_tracker_new_with_backtracer (NULL);
}

ResinAllocationTracker *
resin_allocation_tracker_new_with_backtracer (ResinBacktracer * backtracer)
{
  return g_object_new (RESIN_TYPE_ALLOCATION_TRACKER,
      "backtracer", backtracer,
      NULL);
}

void
resin_allocation_tracker_set_filter_function (
    ResinAllocationTracker * self,
    ResinAllocationTrackerFilterFunction filter,
    gpointer user_data)
{
  g_assert (g_atomic_int_get (&self->enabled) == FALSE);

  self->filter_func = filter;
  self->filter_func_user_data = user_data;
}

void
resin_allocation_tracker_begin (ResinAllocationTracker * self)
{
  RESIN_ALLOCATION_TRACKER_LOCK (self);
  self->block_count = 0;
  self->block_total_size = 0;
  g_hash_table_remove_all (self->known_blocks_ht);
  RESIN_ALLOCATION_TRACKER_UNLOCK (self);

  g_atomic_int_set (&self->enabled, TRUE);
}

void
resin_allocation_tracker_end (ResinAllocationTracker * self)
{
  g_atomic_int_set (&self->enabled, FALSE);

  RESIN_ALLOCATION_TRACKER_LOCK (self);
  self->block_count = 0;
  self->block_total_size = 0;
  g_hash_table_remove_all (self->known_blocks_ht);
  g_hash_table_remove_all (self->block_groups_ht);
  RESIN_ALLOCATION_TRACKER_UNLOCK (self);
}

guint
resin_allocation_tracker_peek_block_count (ResinAllocationTracker * self)
{
  return self->block_count;
}

guint
resin_allocation_tracker_peek_block_total_size (ResinAllocationTracker * self)
{
  return self->block_total_size;
}

GList *
resin_allocation_tracker_peek_block_list (ResinAllocationTracker * self)
{
  GList * blocks = NULL;
  GHashTableIter iter;
  gpointer key, value;

  RESIN_ALLOCATION_TRACKER_LOCK (self);
  g_hash_table_iter_init (&iter, self->known_blocks_ht);
  while (g_hash_table_iter_next (&iter, &key, &value))
  {
    if (self->backtracer_instance != NULL)
    {
      ResinAllocationTrackerBlock * tb = (ResinAllocationTrackerBlock *) value;
      ResinAllocationBlock * block;
      guint i;

      block = resin_allocation_block_new (key, tb->size);

      for (i = 0; tb->return_addresses[i] != NULL; i++)
        block->return_addresses.items[i] = tb->return_addresses[i];
      block->return_addresses.len = i;

      blocks = g_list_prepend (blocks, block);
    }
    else
    {
      blocks = g_list_prepend (blocks,
          resin_allocation_block_new (key, GPOINTER_TO_UINT (value)));
    }
  }
  RESIN_ALLOCATION_TRACKER_UNLOCK (self);

  return blocks;
}

GList *
resin_allocation_tracker_peek_block_groups (ResinAllocationTracker * self)
{
  GList * groups, * cur;

  RESIN_ALLOCATION_TRACKER_LOCK (self);
  groups = g_hash_table_get_values (self->block_groups_ht);
  for (cur = groups; cur != NULL; cur = cur->next)
    cur->data = resin_allocation_group_copy ((ResinAllocationGroup *) cur->data);
  RESIN_ALLOCATION_TRACKER_UNLOCK (self);

  return groups;
}

void
resin_allocation_tracker_on_malloc (ResinAllocationTracker * self,
                                  gpointer address,
                                  guint size)
{
  resin_allocation_tracker_on_malloc_full (self, address, size, NULL);
}

void
resin_allocation_tracker_on_free (ResinAllocationTracker * self,
                                gpointer address)
{
  resin_allocation_tracker_on_free_full (self, address, NULL);
}

void
resin_allocation_tracker_on_realloc (ResinAllocationTracker * self,
                                   gpointer old_address,
                                   gpointer new_address,
                                   guint new_size)
{
  resin_allocation_tracker_on_realloc_full (self, old_address, new_address,
      new_size, NULL);
}

void
resin_allocation_tracker_on_malloc_full (ResinAllocationTracker * self,
                                       gpointer address,
                                       guint size,
                                       const ResinCpuContext * cpu_context)
{
  gpointer value;

  if (!g_atomic_int_get (&self->enabled))
    return;

  if (self->backtracer_instance != NULL)
  {
    gboolean do_backtrace = TRUE;
    ResinReturnAddressArray return_addresses;
    ResinAllocationTrackerBlock * block;

    if (self->filter_func != NULL)
    {
      do_backtrace = self->filter_func (self, address, size,
          self->filter_func_user_data);
    }

    if (do_backtrace)
    {
      self->backtracer_iface->generate (self->backtracer_instance, cpu_context,
          &return_addresses, RESIN_MAX_BACKTRACE_DEPTH);
    }
    else
    {
      return_addresses.len = 0;
    }

    block = (ResinAllocationTrackerBlock *)
        g_malloc (sizeof (ResinAllocationTrackerBlock) +
            (return_addresses.len * sizeof (ResinReturnAddress)));
    block->size = size;
    block->return_addresses[return_addresses.len] = NULL;

    if (return_addresses.len > 0)
    {
      memcpy (block->return_addresses, &return_addresses.items,
          return_addresses.len * sizeof (ResinReturnAddress));
    }

    value = block;
  }
  else
  {
    value = GUINT_TO_POINTER (size);
  }

  RESIN_ALLOCATION_TRACKER_LOCK (self);

  g_hash_table_insert (self->known_blocks_ht, address, value);

  resin_allocation_tracker_size_stats_add_block (self, size);

  RESIN_ALLOCATION_TRACKER_UNLOCK (self);
}

void
resin_allocation_tracker_on_free_full (ResinAllocationTracker * self,
                                     gpointer address,
                                     const ResinCpuContext * cpu_context)
{
  gpointer value;

  if (!g_atomic_int_get (&self->enabled))
    return;

  RESIN_ALLOCATION_TRACKER_LOCK (self);

  value = g_hash_table_lookup (self->known_blocks_ht, address);
  if (value != NULL)
  {
    guint size;

    if (self->backtracer_instance != NULL)
      size = ((ResinAllocationTrackerBlock *) value)->size;
    else
      size = GPOINTER_TO_UINT (value);

    resin_allocation_tracker_size_stats_remove_block (self, size);

    g_hash_table_remove (self->known_blocks_ht, address);
  }

  RESIN_ALLOCATION_TRACKER_UNLOCK (self);
}

void
resin_allocation_tracker_on_realloc_full (ResinAllocationTracker * self,
                                        gpointer old_address,
                                        gpointer new_address,
                                        guint new_size,
                                        const ResinCpuContext * cpu_context)
{
  if (!g_atomic_int_get (&self->enabled))
    return;

  if (old_address != NULL)
  {
    if (new_size != 0)
    {
      gpointer value;

      RESIN_ALLOCATION_TRACKER_LOCK (self);

      value = g_hash_table_lookup (self->known_blocks_ht, old_address);
      if (value != NULL)
      {
        guint old_size;

        g_hash_table_steal (self->known_blocks_ht, old_address);

        if (self->backtracer_instance != NULL)
        {
          ResinAllocationTrackerBlock * block;

          block = (ResinAllocationTrackerBlock *) value;

          g_hash_table_insert (self->known_blocks_ht, new_address, block);

          old_size = block->size;
          block->size = new_size;
        }
        else
        {
          g_hash_table_insert (self->known_blocks_ht, new_address,
              GUINT_TO_POINTER (new_size));

          old_size = GPOINTER_TO_UINT (value);
        }

        resin_allocation_tracker_size_stats_remove_block (self, old_size);
        resin_allocation_tracker_size_stats_add_block (self, new_size);
      }

      RESIN_ALLOCATION_TRACKER_UNLOCK (self);
    }
    else
    {
      resin_allocation_tracker_on_free_full (self, old_address, cpu_context);
    }
  }
  else
  {
    resin_allocation_tracker_on_malloc_full (self, new_address, new_size,
        cpu_context);
  }
}

static void
resin_allocation_tracker_size_stats_add_block (ResinAllocationTracker * self,
                                             guint size)
{
  ResinAllocationGroup * group;

  self->block_count++;
  self->block_total_size += size;

  group = g_hash_table_lookup (self->block_groups_ht, GUINT_TO_POINTER (size));

  if (group == NULL)
  {
    group = resin_allocation_group_new (size);
    g_hash_table_insert (self->block_groups_ht, GUINT_TO_POINTER (size),
        group);
  }

  group->alive_now++;
  if (group->alive_now > group->alive_peak)
    group->alive_peak = group->alive_now;
  group->total_peak++;
}

static void
resin_allocation_tracker_size_stats_remove_block (ResinAllocationTracker * self,
                                                guint size)
{
  ResinAllocationGroup * group;

  self->block_count--;
  self->block_total_size -= size;

  group = g_hash_table_lookup (self->block_groups_ht, GUINT_TO_POINTER (size));
  group->alive_now--;
}
