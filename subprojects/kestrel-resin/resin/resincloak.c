/*
 * Copyright (C) 2017-2026 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 * Copyright (C) 2024 Francesco Tamagni <mrmacete@protonmail.ch>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

/**
 * ResinCloak:
 *
 * Keeps you from seeing yourself during process introspection.
 *
 * Introspection APIs such as [func@Resin.process_enumerate_threads] ensure that
 * cloaked resources are skipped, and things appear as if you were not inside
 * the process being instrumented.
 *
 * If you use [func@Resin.init_embedded] to initialize Resin, any resources created
 * by libffi and GLib will be cloaked automatically. (Assuming that Resin was
 * built with Kestrel's versions of these two libraries.)
 *
 * This means you typically only need to manage cloaked resources if you use a
 * non-GLib API to create a given resource.
 *
 * Resin's memory allocation APIs, such as [func@Resin.malloc], are automatically
 * cloaked regardless of how Resin was initialized. These use an internal heap
 * implementation that is cloak-aware. The same implementation is also used by
 * GLib when Resin is initialized as described above.
 *
 * ## Using `ResinCloak`
 *
 * ```c
 * // If the current thread wasn't created by GLib, do the following two steps:
 *
 * // (1): Ignore the thread ID
 * resin_cloak_add_thread (resin_process_get_current_thread_id ());
 *
 * // (2): Ignore the thread's memory ranges (stack space)
 * ResinMemoryRange ranges[2];
 * guint n = resin_thread_try_get_ranges (&ranges, G_N_ELEMENTS (ranges));
 * for (guint i = 0; i != n; i++)
 *   resin_cloak_add_range (&ranges[i]);
 *
 * // If you create a file-descriptor with a non-GLib API, also do:
 * resin_cloak_add_file_descriptor (logfile_fd);
 * ```
 */

#include "resincloak.h"

#include "resinlibc.h"
#include "resinmetalarray.h"
#include "resinspinlock.h"

#include <stdlib.h>
#include <string.h>

typedef struct _ResinCloakedRange ResinCloakedRange;

typedef void (* ResinCloakObserverThreadFunc) (ResinCloakObserver * observer,
    ResinThreadId id);

typedef enum
{
  RESIN_KERNEL_CLOAK_ADD_THREAD = 1,
  RESIN_KERNEL_CLOAK_REMOVE_THREAD,
  RESIN_KERNEL_CLOAK_ADD_RANGE,
  RESIN_KERNEL_CLOAK_REMOVE_RANGE,
  RESIN_KERNEL_CLOAK_ADD_FD,
  RESIN_KERNEL_CLOAK_REMOVE_FD,
  RESIN_KERNEL_CLOAK_PING = 32,
} ResinKernelCloakOp;

struct _ResinCloak
{
  guint8 dummy;
};

struct _ResinCloakedRange
{
  const guint8 * start;
  const guint8 * end;
};

static void resin_cloak_notify_observers (ResinCloakObserverThreadFunc func,
    ResinThreadId id);
static gint resin_cloak_index_of_thread (ResinThreadId id);
static gint resin_thread_id_compare (gconstpointer element_a,
    gconstpointer element_b);
static gint resin_cloak_index_of_fd (gint fd);
static gint resin_fd_compare (gconstpointer element_a, gconstpointer element_b);

static void resin_cloak_add_range_unlocked (const ResinMemoryRange * range);
static void resin_cloak_remove_range_unlocked (const ResinMemoryRange * range);

static void resin_kernel_cloak_init (void);
static void resin_kernel_cloak (ResinKernelCloakOp op, gsize arg1, gsize arg2);

static ResinSpinlock cloak_lock = RESIN_SPINLOCK_INIT;
static ResinMetalArray cloaked_threads;
static ResinMetalArray cloaked_ranges;
static ResinMetalArray cloaked_fds;
static ResinMetalArray cloak_observers;

G_DEFINE_INTERFACE (ResinCloakObserver, resin_cloak_observer, G_TYPE_OBJECT)

void
_resin_cloak_init (void)
{
  resin_metal_array_init (&cloaked_threads, sizeof (ResinThreadId));
  resin_metal_array_init (&cloaked_ranges, sizeof (ResinCloakedRange));
  resin_metal_array_init (&cloaked_fds, sizeof (gint));
  resin_metal_array_init (&cloak_observers, sizeof (ResinCloakObserver *));

  resin_kernel_cloak_init ();
}

void
_resin_cloak_deinit (void)
{
  resin_metal_array_free (&cloak_observers);
  resin_metal_array_free (&cloaked_fds);
  resin_metal_array_free (&cloaked_ranges);
  resin_metal_array_free (&cloaked_threads);
}

/**
 * resin_cloak_add_thread:
 * @id: the thread ID to cloak
 *
 * Updates the registry of cloaked resources so the given thread `id` becomes
 * invisible to cloak-aware APIs, such as [func@Resin.process_enumerate_threads].
 */
void
resin_cloak_add_thread (ResinThreadId id)
{
  ResinThreadId * element, * elements;
  gint i;

  resin_spinlock_acquire (&cloak_lock);

  element = NULL;

  elements = cloaked_threads.data;
  for (i = (gint) cloaked_threads.length - 1; i >= 0; i--)
  {
    if (id >= elements[i])
    {
      element = resin_metal_array_insert_at (&cloaked_threads, i + 1);
      break;
    }
  }

  if (element == NULL)
    element = resin_metal_array_insert_at (&cloaked_threads, 0);

  *element = id;

  resin_spinlock_release (&cloak_lock);

  resin_kernel_cloak (RESIN_KERNEL_CLOAK_ADD_THREAD, id, 0);

  resin_cloak_notify_observers (resin_cloak_observer_thread_added, id);
}

/**
 * resin_cloak_remove_thread:
 * @id: the thread ID to uncloak
 *
 * Updates the registry of cloaked resources so the given thread `id` becomes
 * visible to cloak-aware APIs, such as [func@Resin.process_enumerate_threads].
 */
void
resin_cloak_remove_thread (ResinThreadId id)
{
  gint index_;

  resin_spinlock_acquire (&cloak_lock);

  index_ = resin_cloak_index_of_thread (id);
  if (index_ != -1)
    resin_metal_array_remove_at (&cloaked_threads, index_);

  resin_spinlock_release (&cloak_lock);

  resin_kernel_cloak (RESIN_KERNEL_CLOAK_REMOVE_THREAD, id, 0);

  resin_cloak_notify_observers (resin_cloak_observer_thread_removed, id);
}

static void
resin_cloak_notify_observers (ResinCloakObserverThreadFunc func,
                            ResinThreadId id)
{
  guint length, i;
  ResinCloakObserver ** observers;

  resin_spinlock_acquire (&cloak_lock);

  length = cloak_observers.length;
  observers = g_alloca (length * sizeof (ResinCloakObserver *));
  for (i = 0; i != length; i++)
  {
    observers[i] = g_object_ref (*((ResinCloakObserver **)
        resin_metal_array_element_at (&cloak_observers, i)));
  }

  resin_spinlock_release (&cloak_lock);

  for (i = 0; i != length; i++)
  {
    func (observers[i], id);
    g_object_unref (observers[i]);
  }
}

/**
 * resin_cloak_has_thread:
 * @id: the thread ID to check
 *
 * Checks whether the given thread `id` is currently being cloaked.
 *
 * Used internally by e.g. [func@Resin.process_enumerate_threads] to determine
 * whether a thread should be visible.
 *
 * May also be used by you to check if a thread is among your own, e.g.:
 *
 * ```c
 * if (resin_cloak_has_thread (resin_process_get_current_thread_id ()))
 *   return;
 * ```
 *
 * Returns: true if cloaked; false otherwise
 */
gboolean
resin_cloak_has_thread (ResinThreadId id)
{
  gboolean result;

  resin_spinlock_acquire (&cloak_lock);

  result = resin_cloak_index_of_thread (id) != -1;

  resin_spinlock_release (&cloak_lock);

  return result;
}

/**
 * resin_cloak_enumerate_threads:
 * @func: (not nullable) (scope call): function called with each thread ID
 * @user_data: (nullable): data to pass to `func`
 *
 * Enumerates all currently cloaked thread IDs, calling `func` with each.
 *
 * The passed in function must take special care to avoid using APIs that result
 * in cloak APIs getting called. Exactly what this means is described in further
 * detail in the toplevel [struct@Resin.Cloak] documentation.
 */
void
resin_cloak_enumerate_threads (ResinCloakFoundThreadFunc func,
                             gpointer user_data)
{
  guint length, size, i;
  ResinThreadId * threads;

  resin_spinlock_acquire (&cloak_lock);

  length = cloaked_threads.length;
  size = length * cloaked_threads.element_size;
  threads = g_alloca (size);
  resin_memcpy (threads, cloaked_threads.data, size);

  resin_spinlock_release (&cloak_lock);

  for (i = 0; i != length; i++)
  {
    if (!func (threads[i], user_data))
      return;
  }
}

static gint
resin_cloak_index_of_thread (ResinThreadId id)
{
  ResinThreadId * elements, * element;

  elements = cloaked_threads.data;

  element = bsearch (&id, elements, cloaked_threads.length,
      cloaked_threads.element_size, resin_thread_id_compare);
  if (element == NULL)
    return -1;

  return element - elements;
}

static gint
resin_thread_id_compare (gconstpointer element_a,
                       gconstpointer element_b)
{
  ResinThreadId a = *((ResinThreadId *) element_a);
  ResinThreadId b = *((ResinThreadId *) element_b);

  if (a == b)
    return 0;
  if (a < b)
    return -1;
  return 1;
}

/**
 * resin_cloak_add_range:
 * @range: the range to cloak
 *
 * Updates the registry of cloaked resources so the given memory `range` becomes
 * invisible to cloak-aware APIs, such as [func@Resin.process_enumerate_ranges].
 */
void
resin_cloak_add_range (const ResinMemoryRange * range)
{
  resin_spinlock_acquire (&cloak_lock);

  resin_cloak_add_range_unlocked (range);

  resin_spinlock_release (&cloak_lock);

  resin_kernel_cloak (RESIN_KERNEL_CLOAK_ADD_RANGE, range->base_address,
      range->size);
}

/**
 * resin_cloak_remove_range:
 * @range: the range to uncloak
 *
 * Updates the registry of cloaked resources so the given memory `range` becomes
 * visible to cloak-aware APIs, such as [func@Resin.process_enumerate_ranges].
 */
void
resin_cloak_remove_range (const ResinMemoryRange * range)
{
  resin_spinlock_acquire (&cloak_lock);

  resin_cloak_remove_range_unlocked (range);

  resin_spinlock_release (&cloak_lock);

  resin_kernel_cloak (RESIN_KERNEL_CLOAK_REMOVE_RANGE, range->base_address,
      range->size);
}

static void
resin_cloak_add_range_unlocked (const ResinMemoryRange * range)
{
  const guint8 * start, * end;
  gboolean added_to_existing;
  guint i;

  start = GSIZE_TO_POINTER (range->base_address);
  end = start + range->size;

  added_to_existing = FALSE;

  for (i = 0; i != cloaked_ranges.length && !added_to_existing; i++)
  {
    ResinCloakedRange * cloaked;

    cloaked = resin_metal_array_element_at (&cloaked_ranges, i);

    if (cloaked->start == end)
    {
      cloaked->start = start;
      added_to_existing = TRUE;
    }
    else if (cloaked->end == start)
    {
      cloaked->end = end;
      added_to_existing = TRUE;
    }
  }

  if (!added_to_existing)
  {
    ResinCloakedRange * r;

    r = resin_metal_array_append (&cloaked_ranges);
    r->start = start;
    r->end = end;
  }
}

static void
resin_cloak_remove_range_unlocked (const ResinMemoryRange * range)
{
  const guint8 * start, * end;
  gboolean found_match;

  start = GSIZE_TO_POINTER (range->base_address);
  end = start + range->size;

  do
  {
    guint i;

    found_match = FALSE;

    for (i = 0; i != cloaked_ranges.length && !found_match; i++)
    {
      ResinCloakedRange * cloaked;
      gsize bottom_remainder, top_remainder;
      gboolean slot_available;

      cloaked = resin_metal_array_element_at (&cloaked_ranges, i);

      if (cloaked->start >= end || start >= cloaked->end)
        continue;

      bottom_remainder = MAX (cloaked->start, start) - cloaked->start;
      top_remainder = cloaked->end - MIN (cloaked->end, end);

      found_match = TRUE;
      slot_available = TRUE;

      if (bottom_remainder + top_remainder == 0)
      {
        resin_metal_array_remove_at (&cloaked_ranges, i);
      }
      else
      {
        const guint8 * previous_top_end = cloaked->end;

        if (bottom_remainder != 0)
        {
          cloaked->end = cloaked->start + bottom_remainder;
          slot_available = FALSE;
        }

        if (top_remainder != 0)
        {
          ResinMemoryRange top;

          top.base_address = RESIN_ADDRESS (previous_top_end - top_remainder);
          top.size = top_remainder;

          if (slot_available)
          {
            cloaked->start = GSIZE_TO_POINTER (top.base_address);
            cloaked->end = cloaked->start + top.size;
          }
          else
          {
            resin_cloak_add_range_unlocked (&top);
          }
        }
      }
    }
  }
  while (found_match);
}

/**
 * resin_cloak_has_range_containing:
 * @address: the address to look for
 *
 * Determines whether a memory range containing `address` is currently cloaked.
 *
 * Returns: true if cloaked; false otherwise
 */
gboolean
resin_cloak_has_range_containing (ResinAddress address)
{
  gboolean is_cloaked = FALSE;
  guint i;

  resin_spinlock_acquire (&cloak_lock);

  for (i = 0; i != cloaked_ranges.length; i++)
  {
    ResinCloakedRange * cr = resin_metal_array_element_at (&cloaked_ranges, i);

    if (address >= RESIN_ADDRESS (cr->start) && address < RESIN_ADDRESS (cr->end))
    {
      is_cloaked = TRUE;
      break;
    }
  }

  resin_spinlock_release (&cloak_lock);

  return is_cloaked;
}

/**
 * resin_cloak_clip_range:
 * @range: the range to determine the visible parts of
 *
 * Determines how much of the given memory `range` is currently visible.
 * May return an empty array if the entire range is cloaked, or NULL if it is
 * entirely visible.
 *
 * Returns: (transfer full) (element-type Resin.MemoryRange): NULL if all
 * visible, or visible parts.
 */
GArray *
resin_cloak_clip_range (const ResinMemoryRange * range)
{
  GArray * chunks;
  gboolean found_match, dirty;

  chunks = g_array_sized_new (FALSE, FALSE, sizeof (ResinMemoryRange), 2);
  g_array_append_val (chunks, *range);

  dirty = FALSE;

  do
  {
    guint chunk_index;

    found_match = FALSE;

    resin_spinlock_acquire (&cloak_lock);

    for (chunk_index = 0;
        chunk_index != chunks->len && !found_match;
        chunk_index++)
    {
      ResinMemoryRange * chunk;
      const guint8 * chunk_start, * chunk_end;
      guint cloaked_index;
      ResinCloakedRange threads;
      ResinCloakedRange ranges;

      chunk = &g_array_index (chunks, ResinMemoryRange, chunk_index);
      chunk_start = GSIZE_TO_POINTER (chunk->base_address);
      chunk_end = chunk_start + chunk->size;

      resin_metal_array_get_extents (&cloaked_threads,
          (gpointer *) &threads.start, (gpointer *) &threads.end);
      resin_metal_array_get_extents (&cloaked_ranges,
          (gpointer *) &ranges.start, (gpointer *) &ranges.end);

      for (cloaked_index = 0;
          cloaked_index != 2 + cloaked_ranges.length && !found_match;
          cloaked_index++)
      {
        const ResinCloakedRange * cloaked;
        const guint8 * lower_bound, * upper_bound;
        gsize bottom_remainder, top_remainder;
        gboolean chunk_available;

        if (cloaked_index == 0)
        {
          cloaked = &threads;
        }
        else if (cloaked_index == 1)
        {
          cloaked = &ranges;
        }
        else
        {
          cloaked = resin_metal_array_element_at (&cloaked_ranges,
              cloaked_index - 2);
        }

        lower_bound = MAX (cloaked->start, chunk_start);
        upper_bound = MIN (cloaked->end, chunk_end);
        if (lower_bound >= upper_bound)
          continue;

        bottom_remainder = lower_bound - chunk_start;
        top_remainder = chunk_end - upper_bound;

        found_match = TRUE;
        dirty = TRUE;
        chunk_available = TRUE;

        if (bottom_remainder + top_remainder == 0)
        {
          g_array_remove_index (chunks, chunk_index);
        }
        else
        {
          if (bottom_remainder != 0)
          {
            chunk->base_address = RESIN_ADDRESS (chunk_start);
            chunk->size = bottom_remainder;
            chunk_available = FALSE;
          }

          if (top_remainder != 0)
          {
            ResinMemoryRange top;

            top.base_address = RESIN_ADDRESS (chunk_end - top_remainder);
            top.size = top_remainder;

            if (chunk_available)
            {
              chunk->base_address = top.base_address;
              chunk->size = top.size;
            }
            else
            {
              resin_spinlock_release (&cloak_lock);
              g_array_insert_val (chunks, chunk_index + 1, top);
              resin_spinlock_acquire (&cloak_lock);
            }
          }
        }
      }
    }

    resin_spinlock_release (&cloak_lock);
  }
  while (found_match);

  if (!dirty)
  {
    g_array_free (chunks, TRUE);
    return NULL;
  }

  return chunks;
}

/**
 * resin_cloak_enumerate_ranges:
 * @func: (not nullable) (scope call): function called with each memory range
 * @user_data: (nullable): data to pass to `func`
 *
 * Enumerates all currently cloaked memory ranges, calling `func` with each.
 *
 * The passed in function must take special care to avoid using APIs that result
 * in cloak APIs getting called. Exactly what this means is described in further
 * detail in the toplevel [struct@Resin.Cloak] documentation.
 */
void
resin_cloak_enumerate_ranges (ResinCloakFoundRangeFunc func,
                            gpointer user_data)
{
  guint length, size, i;
  ResinCloakedRange * ranges;

  resin_spinlock_acquire (&cloak_lock);

  length = cloaked_ranges.length;
  size = length * cloaked_ranges.element_size;
  ranges = g_alloca (size);
  resin_memcpy (ranges, cloaked_ranges.data, size);

  resin_spinlock_release (&cloak_lock);

  for (i = 0; i != length; i++)
  {
    ResinCloakedRange * cr = &ranges[i];
    ResinMemoryRange mr;

    mr.base_address = GPOINTER_TO_SIZE (cr->start);
    mr.size = cr->end - cr->start;

    if (!func (&mr, user_data))
      return;
  }
}

/**
 * resin_cloak_add_file_descriptor:
 * @fd: the file descriptor to cloak
 *
 * Updates the registry of cloaked resources so the given `fd` becomes invisible
 * to cloak-aware APIs.
 */
void
resin_cloak_add_file_descriptor (gint fd)
{
  gint * element, * elements;
  gint i;

  resin_spinlock_acquire (&cloak_lock);

  element = NULL;

  elements = cloaked_fds.data;
  for (i = (gint) cloaked_fds.length - 1; i >= 0; i--)
  {
    if (fd >= elements[i])
    {
      element = resin_metal_array_insert_at (&cloaked_fds, i + 1);
      break;
    }
  }

  if (element == NULL)
    element = resin_metal_array_insert_at (&cloaked_fds, 0);

  *element = fd;

  resin_spinlock_release (&cloak_lock);

  resin_kernel_cloak (RESIN_KERNEL_CLOAK_ADD_FD, fd, 0);
}

/**
 * resin_cloak_remove_file_descriptor:
 * @fd: the file descriptor to uncloak
 *
 * Updates the registry of cloaked resources so the given `fd` becomes visible
 * to cloak-aware APIs.
 */
void
resin_cloak_remove_file_descriptor (gint fd)
{
  gint index_;

  resin_spinlock_acquire (&cloak_lock);

  index_ = resin_cloak_index_of_fd (fd);
  if (index_ != -1)
    resin_metal_array_remove_at (&cloaked_fds, index_);

  resin_spinlock_release (&cloak_lock);

  resin_kernel_cloak (RESIN_KERNEL_CLOAK_REMOVE_FD, fd, 0);
}

/**
 * resin_cloak_has_file_descriptor:
 * @fd: the file descriptor to check
 *
 * Checks whether the given `fd` is currently being cloaked.
 *
 * Returns: true if cloaked; false otherwise
 */
gboolean
resin_cloak_has_file_descriptor (gint fd)
{
  gboolean result;

  resin_spinlock_acquire (&cloak_lock);

  result = resin_cloak_index_of_fd (fd) != -1;

  resin_spinlock_release (&cloak_lock);

  return result;
}

/**
 * resin_cloak_enumerate_file_descriptors:
 * @func: (not nullable) (scope call): function called with each file descriptor
 * @user_data: (nullable): data to pass to `func`
 *
 * Enumerates all currently cloaked file descriptors, calling `func` with each.
 *
 * The passed in function must take special care to avoid using APIs that result
 * in cloak APIs getting called. Exactly what this means is described in further
 * detail in the toplevel [struct@Resin.Cloak] documentation.
 */
void
resin_cloak_enumerate_file_descriptors (ResinCloakFoundFDFunc func,
                                      gpointer user_data)
{
  guint length, size, i;
  gint * fds;

  resin_spinlock_acquire (&cloak_lock);

  length = cloaked_fds.length;
  size = length * cloaked_fds.element_size;
  fds = g_alloca (size);
  resin_memcpy (fds, cloaked_fds.data, size);

  resin_spinlock_release (&cloak_lock);

  for (i = 0; i != length; i++)
  {
    if (!func (fds[i], user_data))
      return;
  }
}

static gint
resin_cloak_index_of_fd (gint fd)
{
  gint * elements, * element;

  elements = cloaked_fds.data;

  element = bsearch (&fd, elements, cloaked_fds.length,
      cloaked_fds.element_size, resin_fd_compare);
  if (element == NULL)
    return -1;

  return element - elements;
}

static gint
resin_fd_compare (gconstpointer element_a,
                gconstpointer element_b)
{
  gint a = *((gint *) element_a);
  gint b = *((gint *) element_b);

  if (a == b)
    return 0;
  if (a < b)
    return -1;
  return 1;
}

/**
 * resin_cloak_with_lock_held:
 * @func: (scope call): function to call while holding the lock
 * @user_data: data to pass to @func
 *
 * Calls @func while holding the cloak lock.
 */
void
resin_cloak_with_lock_held (ResinCloakLockedFunc func,
                          gpointer user_data)
{
  resin_spinlock_acquire (&cloak_lock);
  func (user_data);
  resin_spinlock_release (&cloak_lock);
}

gboolean
resin_cloak_is_locked (void)
{
  if (!resin_spinlock_try_acquire (&cloak_lock))
    return TRUE;

  resin_spinlock_release (&cloak_lock);
  return FALSE;
}

/**
 * resin_cloak_add_observer:
 * @observer: the observer to add
 *
 * Starts notifying `observer` whenever a thread gets cloaked or uncloaked.
 */
void
resin_cloak_add_observer (ResinCloakObserver * observer)
{
  resin_spinlock_acquire (&cloak_lock);

  *((ResinCloakObserver **) resin_metal_array_append (&cloak_observers)) =
      g_object_ref (observer);

  resin_spinlock_release (&cloak_lock);
}

/**
 * resin_cloak_remove_observer:
 * @observer: the observer to remove
 *
 * Stops notifying `observer` about cloak changes.
 */
void
resin_cloak_remove_observer (ResinCloakObserver * observer)
{
  ResinCloakObserver ** elements;
  guint i;

  resin_spinlock_acquire (&cloak_lock);

  elements = cloak_observers.data;
  for (i = 0; i != cloak_observers.length; i++)
  {
    if (elements[i] == observer)
    {
      resin_metal_array_remove_at (&cloak_observers, i);
      break;
    }
  }

  resin_spinlock_release (&cloak_lock);

  g_object_unref (observer);
}

static void
resin_cloak_observer_default_init (ResinCloakObserverInterface * iface)
{
}

void
resin_cloak_observer_thread_added (ResinCloakObserver * self,
                                 ResinThreadId id)
{
  RESIN_CLOAK_OBSERVER_GET_IFACE (self)->thread_added (self, id);
}

void
resin_cloak_observer_thread_removed (ResinCloakObserver * self,
                                   ResinThreadId id)
{
  RESIN_CLOAK_OBSERVER_GET_IFACE (self)->thread_removed (self, id);
}

#ifdef HAVE_LINUX

# include <unistd.h>
# include <sys/syscall.h>

/* Must match KESTREL_CONTROL_{MAGIC,TOKEN} in the Kestrel kernel module. */
# define RESIN_KERNEL_CLOAK_MAGIC 0x46524944
# define RESIN_KERNEL_CLOAK_TOKEN 0x1d5f9e6b2c7a4038ULL

static gboolean resin_kernel_cloak_available = FALSE;

static void
resin_kernel_cloak_init (void)
{
  long reply;

  reply = syscall (SYS_prctl, RESIN_KERNEL_CLOAK_MAGIC,
      RESIN_KERNEL_CLOAK_PING, 0, 0, RESIN_KERNEL_CLOAK_TOKEN);
  resin_kernel_cloak_available = reply == RESIN_KERNEL_CLOAK_MAGIC;
}

static void
resin_kernel_cloak (ResinKernelCloakOp op,
                  gsize arg1,
                  gsize arg2)
{
  if (!resin_kernel_cloak_available)
    return;

  syscall (SYS_prctl, RESIN_KERNEL_CLOAK_MAGIC, op, arg1, arg2,
      RESIN_KERNEL_CLOAK_TOKEN);
}

#else

static void
resin_kernel_cloak_init (void)
{
}

static void
resin_kernel_cloak (ResinKernelCloakOp op,
                  gsize arg1,
                  gsize arg2)
{
}

#endif
