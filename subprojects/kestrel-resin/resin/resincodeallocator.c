/*
 * Copyright (C) 2010-2026 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 * Copyright (C) 2025 Francesco Tamagni <mrmacete@protonmail.ch>
 * Copyright (C) 2026 inforcqb <fanjiawei080615@qq.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#include "resincodeallocator.h"

#include "resincloak.h"
#include "resincodesegment.h"
#include "resinmemory.h"
#include "resinprocess-priv.h"
#ifdef HAVE_ARM
# include "resinarmwriter.h"
# include "resinthumbwriter.h"
#endif
#ifdef HAVE_ARM64
# include "resinarm64writer.h"
#endif
#ifdef HAVE_DARWIN
# include "backend-darwin/resindarwin-priv.h"
#endif

#include <string.h>

#define RESIN_CODE_SLICE_ELEMENT_FROM_SLICE(s) \
    ((ResinCodeSliceElement *) (((guint8 *) (s)) - \
        G_STRUCT_OFFSET (ResinCodeSliceElement, slice)))

#if GLIB_SIZEOF_VOID_P == 8
# define RESIN_CODE_DEFLECTOR_CAVE_SIZE 24
# define RESIN_MAX_CODE_DEFLECTOR_THUNK_SIZE 128
#else
# define RESIN_CODE_DEFLECTOR_CAVE_SIZE 8
# define RESIN_MAX_CODE_DEFLECTOR_THUNK_SIZE 64
#endif

typedef struct _ResinCodePages ResinCodePages;
typedef struct _ResinCodeSliceElement ResinCodeSliceElement;
typedef struct _ResinCodeDeflectorDispatcher ResinCodeDeflectorDispatcher;
typedef struct _ResinCodeDeflectorImpl ResinCodeDeflectorImpl;
typedef struct _ResinProbeRangeForCodeCaveContext ResinProbeRangeForCodeCaveContext;
typedef struct _ResinInsertDeflectorContext ResinInsertDeflectorContext;

struct _ResinCodeSliceElement
{
  GList parent;
  ResinCodeSlice slice;
};

struct _ResinCodePages
{
  gint ref_count;

  ResinCodeSegment * segment;
  gpointer data;
  gpointer pc;
  gsize size;

  ResinCodeAllocator * allocator;

  ResinCodeSliceElement elements[1];
};

struct _ResinCodeDeflectorDispatcher
{
  GSList * callers;

  gpointer address;

  gpointer original_data;
  gsize original_size;

  gpointer trampoline;
  gpointer thunk;
  gsize thunk_size;
};

struct _ResinCodeDeflectorImpl
{
  ResinCodeDeflector parent;

  ResinCodeAllocator * allocator;
};

struct _ResinProbeRangeForCodeCaveContext
{
  const ResinAddressSpec * caller;

  ResinMemoryRange cave;
};

struct _ResinInsertDeflectorContext
{
  ResinAddress pc;
  gsize max_size;
  gpointer return_address;
  gpointer dedicated_target;

  ResinCodeDeflectorDispatcher * dispatcher;
};

static ResinCodeSlice * resin_code_allocator_try_alloc_batch_near (
    ResinCodeAllocator * self, const ResinAddressSpec * spec,
    gsize size_in_pages);

static void resin_code_pages_unref (ResinCodePages * self);
static gsize resin_code_pages_compute_metadata_size (gsize slice_count);

static gboolean resin_code_slice_is_near (const ResinCodeSlice * self,
    const ResinAddressSpec * spec);
static gboolean resin_code_slice_is_aligned (const ResinCodeSlice * slice,
    gsize alignment);

static ResinCodeDeflectorDispatcher * resin_code_deflector_dispatcher_new (
    const ResinAddressSpec * caller, gpointer return_address,
    gpointer dedicated_target);
static void resin_code_deflector_dispatcher_free (
    ResinCodeDeflectorDispatcher * dispatcher);
static void resin_insert_deflector (gpointer cave,
    ResinInsertDeflectorContext * ctx);
static void resin_write_thunk (gpointer thunk,
    ResinCodeDeflectorDispatcher * dispatcher);
static void resin_remove_deflector (gpointer cave,
    ResinCodeDeflectorDispatcher * dispatcher);
static gpointer resin_code_deflector_dispatcher_lookup (
    ResinCodeDeflectorDispatcher * self, gpointer return_address);

static gboolean resin_probe_module_for_code_cave (ResinModule * module,
    gpointer user_data);

G_DEFINE_BOXED_TYPE (ResinCodeSlice, resin_code_slice, resin_code_slice_ref,
                     resin_code_slice_unref)
G_DEFINE_BOXED_TYPE (ResinCodeDeflector, resin_code_deflector,
                     resin_code_deflector_ref, resin_code_deflector_unref)

void
resin_code_allocator_init (ResinCodeAllocator * allocator,
                         gsize slice_size)
{
  allocator->slice_size = slice_size;
  allocator->pages_per_batch = 7;
  allocator->slices_per_batch =
      (allocator->pages_per_batch * resin_query_page_size ()) / slice_size;
  allocator->pages_metadata_size =
      resin_code_pages_compute_metadata_size (allocator->slices_per_batch);

  allocator->uncommitted_pages = NULL;
  allocator->dirty_pages = g_hash_table_new (NULL, NULL);
  allocator->free_slices = NULL;

  allocator->dispatchers = NULL;
}

void
resin_code_allocator_free (ResinCodeAllocator * allocator)
{
  g_slist_foreach (allocator->dispatchers,
      (GFunc) resin_code_deflector_dispatcher_free, NULL);
  g_slist_free (allocator->dispatchers);
  allocator->dispatchers = NULL;

  g_list_foreach (allocator->free_slices, (GFunc) resin_code_pages_unref, NULL);
  g_hash_table_unref (allocator->dirty_pages);
  g_slist_free (allocator->uncommitted_pages);
  allocator->uncommitted_pages = NULL;
  allocator->dirty_pages = NULL;
  allocator->free_slices = NULL;
}

ResinCodeSlice *
resin_code_allocator_alloc_slice (ResinCodeAllocator * self)
{
  return resin_code_allocator_try_alloc_slice_near (self, NULL, 0);
}

ResinCodeSlice *
resin_code_allocator_try_alloc_slice_near (ResinCodeAllocator * self,
                                         const ResinAddressSpec * spec,
                                         gsize alignment)
{
  GList * cur;
  ResinCodeSlice * result;

  for (cur = self->free_slices; cur != NULL; cur = cur->next)
  {
    ResinCodeSliceElement * element = (ResinCodeSliceElement *) cur;
    ResinCodeSlice * slice = &element->slice;

    if (resin_code_slice_is_near (slice, spec) &&
        resin_code_slice_is_aligned (slice, alignment))
    {
      ResinCodePages * pages = element->parent.data;

      self->free_slices = g_list_remove_link (self->free_slices, cur);

      g_hash_table_add (self->dirty_pages, pages);

      slice->ref_count = 1;

      return slice;
    }
  }

  result = resin_code_allocator_try_alloc_batch_near (self, spec,
      self->pages_per_batch);
#ifdef HAVE_LINUX
  if (result == NULL && spec != NULL)
    result = resin_code_allocator_try_alloc_batch_near (self, spec, 1);
#endif

  return result;
}

void
resin_code_allocator_commit (ResinCodeAllocator * self)
{
  gboolean rwx_supported, remap_supported;
  GSList * cur;
  GHashTableIter iter;
  gpointer key;

  rwx_supported = resin_query_is_rwx_supported ();
  remap_supported = resin_memory_can_remap_writable ();

  for (cur = self->uncommitted_pages; cur != NULL; cur = cur->next)
  {
    ResinCodePages * pages = cur->data;
    ResinCodeSegment * segment = pages->segment;

    if (segment != NULL)
    {
      resin_code_segment_realize (segment);
      resin_code_segment_map (segment, 0,
          resin_code_segment_get_virtual_size (segment),
          resin_code_segment_get_address (segment));
    }
    else if (!remap_supported)
    {
      resin_mprotect (pages->data, pages->size, RESIN_PAGE_RX);
    }
  }
  g_slist_free (self->uncommitted_pages);
  self->uncommitted_pages = NULL;

  g_hash_table_iter_init (&iter, self->dirty_pages);
  while (g_hash_table_iter_next (&iter, &key, NULL))
  {
    ResinCodePages * pages = key;

    resin_clear_cache (pages->data, pages->size);
  }
  g_hash_table_remove_all (self->dirty_pages);

  if (!rwx_supported)
  {
    g_list_foreach (self->free_slices, (GFunc) resin_code_pages_unref, NULL);
    self->free_slices = NULL;
  }
}

static ResinCodeSlice *
resin_code_allocator_try_alloc_batch_near (ResinCodeAllocator * self,
                                         const ResinAddressSpec * spec,
                                         gsize size_in_pages)
{
  ResinCodeSlice * result = NULL;
  gboolean rwx_supported, code_segment_supported, remap_supported;
  gsize page_size, size_in_bytes, slice_count;
  ResinCodeSegment * segment;
  gpointer data, pc;
  ResinCodePages * pages;
  guint i;

  rwx_supported = resin_query_is_rwx_supported ();
  code_segment_supported = resin_code_segment_is_supported ();
  remap_supported = resin_memory_can_remap_writable ();

  page_size = resin_query_page_size ();
  size_in_bytes = size_in_pages * page_size;
  slice_count = size_in_bytes / self->slice_size;

  if (rwx_supported || !code_segment_supported)
  {
    ResinPageProtection protection;
    ResinMemoryRange range;

    if (rwx_supported)
      protection = RESIN_PAGE_RWX;
    else
      protection = remap_supported ? RESIN_PAGE_RX : RESIN_PAGE_RW;

    segment = NULL;
    if (spec != NULL)
      data = resin_memory_allocate_near (spec, size_in_bytes, page_size,
          protection);
    else
      data = resin_memory_allocate (NULL, size_in_bytes, page_size, protection);
    if (data == NULL)
      return NULL;

    range.base_address = RESIN_ADDRESS (data);
    range.size = size_in_bytes;
    resin_cloak_add_range (&range);

    pc = data;
    if (remap_supported)
      data = resin_memory_try_remap_writable_pages (data, size_in_pages);
  }
  else
  {
    segment = resin_code_segment_new (size_in_bytes, spec);
    if (segment == NULL)
      return NULL;
    data = resin_code_segment_get_address (segment);
    pc = data;
  }

  pages = g_slice_alloc (resin_code_pages_compute_metadata_size (slice_count));
  pages->ref_count = slice_count;

  pages->segment = segment;
  pages->data = data;
  pages->pc = pc;
  pages->size = size_in_bytes;

  pages->allocator = self;

  for (i = slice_count; i != 0; i--)
  {
    guint slice_index = i - 1;
    ResinCodeSliceElement * element = &pages->elements[slice_index];
    GList * link;
    ResinCodeSlice * slice;

    slice = &element->slice;
    slice->data = (guint8 *) data + (slice_index * self->slice_size);
    slice->pc = (guint8 *) pc + (slice_index * self->slice_size);
    slice->size = self->slice_size;
    slice->ref_count = 1;

    link = &element->parent;
    link->data = pages;
    link->prev = NULL;
    if (slice_index == 0)
    {
      link->next = NULL;
      result = slice;
    }
    else
    {
      if (self->free_slices != NULL)
        self->free_slices->prev = link;
      link->next = self->free_slices;
      self->free_slices = link;
    }
  }

  if (!rwx_supported)
    self->uncommitted_pages = g_slist_prepend (self->uncommitted_pages, pages);

  g_hash_table_add (self->dirty_pages, pages);

  return result;
}

static void
resin_code_pages_unref (ResinCodePages * self)
{
  self->ref_count--;
  if (self->ref_count == 0)
  {
    gsize slice_count;

    if (self->segment != NULL)
    {
      resin_code_segment_free (self->segment);
    }
    else
    {
      ResinMemoryRange range;

      if (self->pc != self->data)
      {
        guint size_in_pages;

        size_in_pages = self->size / resin_query_page_size ();
        resin_memory_dispose_writable_pages (self->data, size_in_pages);
      }

      resin_memory_free (self->pc, self->size);

      range.base_address = RESIN_ADDRESS (self->pc);
      range.size = self->size;
      resin_cloak_remove_range (&range);
    }

    slice_count = self->size / self->allocator->slice_size;
    g_slice_free1 (resin_code_pages_compute_metadata_size (slice_count), self);
  }
}

static gsize
resin_code_pages_compute_metadata_size (gsize slice_count)
{
  return sizeof (ResinCodePages) +
      ((slice_count - 1) * sizeof (ResinCodeSliceElement));
}

ResinCodeSlice *
resin_code_slice_ref (ResinCodeSlice * slice)
{
  g_atomic_int_inc (&slice->ref_count);

  return slice;
}

void
resin_code_slice_unref (ResinCodeSlice * slice)
{
  ResinCodeSliceElement * element;
  ResinCodePages * pages;

  if (slice == NULL)
    return;

  if (!g_atomic_int_dec_and_test (&slice->ref_count))
    return;

  element = RESIN_CODE_SLICE_ELEMENT_FROM_SLICE (slice);
  pages = element->parent.data;

  if (resin_query_is_rwx_supported ())
  {
    ResinCodeAllocator * allocator = pages->allocator;
    GList * link = &element->parent;

    if (allocator->free_slices != NULL)
      allocator->free_slices->prev = link;
    link->next = allocator->free_slices;
    allocator->free_slices = link;
  }
  else
  {
    resin_code_pages_unref (pages);
  }
}

static gboolean
resin_code_slice_is_near (const ResinCodeSlice * self,
                        const ResinAddressSpec * spec)
{
  gssize near_address;
  gssize slice_start, slice_end;
  gsize distance_start, distance_end;

  if (spec == NULL)
    return TRUE;

  near_address = (gssize) spec->near_address;

  slice_start = (gssize) self->pc;
  slice_end = slice_start + self->size - 1;

  distance_start = ABS (near_address - slice_start);
  distance_end = ABS (near_address - slice_end);

  return distance_start <= spec->max_distance &&
      distance_end <= spec->max_distance;
}

static gboolean
resin_code_slice_is_aligned (const ResinCodeSlice * slice,
                           gsize alignment)
{
  if (alignment == 0)
    return TRUE;

  return GPOINTER_TO_SIZE (slice->pc) % alignment == 0;
}

ResinCodeDeflector *
resin_code_allocator_alloc_deflector (ResinCodeAllocator * self,
                                    const ResinAddressSpec * caller,
                                    gpointer return_address,
                                    gpointer target,
                                    gboolean dedicated)
{
  ResinCodeDeflectorDispatcher * dispatcher = NULL;
  GSList * cur;
  ResinCodeDeflectorImpl * impl;
  ResinCodeDeflector * deflector;

  if (!dedicated)
  {
    for (cur = self->dispatchers; cur != NULL; cur = cur->next)
    {
      ResinCodeDeflectorDispatcher * d = cur->data;
      gsize distance;

      distance = ABS ((gssize) GPOINTER_TO_SIZE (d->address) -
          (gssize) caller->near_address);
      if (distance <= caller->max_distance)
      {
        dispatcher = d;
        break;
      }
    }
  }

  if (dispatcher == NULL)
  {
    dispatcher = resin_code_deflector_dispatcher_new (caller, return_address,
        dedicated ? target : NULL);
    if (dispatcher == NULL)
      return NULL;
    self->dispatchers = g_slist_prepend (self->dispatchers, dispatcher);
  }

  impl = g_slice_new (ResinCodeDeflectorImpl);

  deflector = &impl->parent;
  deflector->return_address = return_address;
  deflector->target = target;
  deflector->trampoline = dispatcher->trampoline;
  deflector->ref_count = 1;

  impl->allocator = self;

  dispatcher->callers = g_slist_prepend (dispatcher->callers, deflector);

  return deflector;
}

ResinCodeDeflector *
resin_code_deflector_ref (ResinCodeDeflector * deflector)
{
  g_atomic_int_inc (&deflector->ref_count);

  return deflector;
}

void
resin_code_deflector_unref (ResinCodeDeflector * deflector)
{
  ResinCodeDeflectorImpl * impl = (ResinCodeDeflectorImpl *) deflector;
  ResinCodeAllocator * allocator;
  GSList * cur;

  if (deflector == NULL)
    return;

  if (!g_atomic_int_dec_and_test (&deflector->ref_count))
    return;

  allocator = impl->allocator;

  for (cur = allocator->dispatchers; cur != NULL; cur = cur->next)
  {
    ResinCodeDeflectorDispatcher * dispatcher = cur->data;
    GSList * entry;

    entry = g_slist_find (dispatcher->callers, deflector);
    if (entry != NULL)
    {
      g_slice_free (ResinCodeDeflectorImpl, impl);

      dispatcher->callers = g_slist_delete_link (dispatcher->callers, entry);
      if (dispatcher->callers == NULL)
      {
        resin_code_deflector_dispatcher_free (dispatcher);
        allocator->dispatchers = g_slist_remove (allocator->dispatchers,
            dispatcher);
      }

      return;
    }
  }

  g_assert_not_reached ();
}

static ResinCodeDeflectorDispatcher *
resin_code_deflector_dispatcher_new (const ResinAddressSpec * caller,
                                   gpointer return_address,
                                   gpointer dedicated_target)
{
#if defined (HAVE_DARWIN) || (defined (HAVE_ELF) && GLIB_SIZEOF_VOID_P == 4)
  ResinCodeDeflectorDispatcher * dispatcher;
  ResinProbeRangeForCodeCaveContext probe_ctx;
  ResinInsertDeflectorContext insert_ctx;
  gboolean remap_supported;

  remap_supported = resin_memory_can_remap_writable ();

  probe_ctx.caller = caller;

  probe_ctx.cave.base_address = 0;
  probe_ctx.cave.size = 0;

  resin_process_enumerate_modules (resin_probe_module_for_code_cave, &probe_ctx);

  if (probe_ctx.cave.base_address == 0)
    return NULL;

  dispatcher = g_slice_new0 (ResinCodeDeflectorDispatcher);

  dispatcher->address = GSIZE_TO_POINTER (probe_ctx.cave.base_address);

  dispatcher->original_data = g_memdup (dispatcher->address,
      probe_ctx.cave.size);
  dispatcher->original_size = probe_ctx.cave.size;

  if (dedicated_target == NULL)
  {
    gsize thunk_size;
    ResinMemoryRange range;
    ResinPageProtection protection;

    thunk_size = resin_query_page_size ();
    protection = remap_supported ? RESIN_PAGE_RX : RESIN_PAGE_RW;

    dispatcher->thunk =
        resin_memory_allocate (NULL, thunk_size, thunk_size, protection);
    dispatcher->thunk_size = thunk_size;

    resin_memory_patch_code (dispatcher->thunk, RESIN_MAX_CODE_DEFLECTOR_THUNK_SIZE,
        (ResinMemoryPatchApplyFunc) resin_write_thunk, dispatcher);

    range.base_address = RESIN_ADDRESS (dispatcher->thunk);
    range.size = thunk_size;
    resin_cloak_add_range (&range);
  }

  insert_ctx.pc = RESIN_ADDRESS (dispatcher->address);
  insert_ctx.max_size = dispatcher->original_size;
  insert_ctx.return_address = return_address;
  insert_ctx.dedicated_target = dedicated_target;

  insert_ctx.dispatcher = dispatcher;

  resin_memory_patch_code (dispatcher->address, dispatcher->original_size,
      (ResinMemoryPatchApplyFunc) resin_insert_deflector, &insert_ctx);

  return dispatcher;
#else
  (void) resin_insert_deflector;
  (void) resin_write_thunk;
  (void) resin_probe_module_for_code_cave;

  return NULL;
#endif
}

static void
resin_code_deflector_dispatcher_free (ResinCodeDeflectorDispatcher * dispatcher)
{
  resin_memory_patch_code (dispatcher->address, dispatcher->original_size,
      (ResinMemoryPatchApplyFunc) resin_remove_deflector, dispatcher);

  if (dispatcher->thunk != NULL)
  {
    ResinMemoryRange range;

    resin_memory_release (dispatcher->thunk, dispatcher->thunk_size);

    range.base_address = RESIN_ADDRESS (dispatcher->thunk);
    range.size = dispatcher->thunk_size;
    resin_cloak_remove_range (&range);
  }

  g_free (dispatcher->original_data);

  g_slist_foreach (dispatcher->callers, (GFunc) resin_code_deflector_unref, NULL);
  g_slist_free (dispatcher->callers);

  g_slice_free (ResinCodeDeflectorDispatcher, dispatcher);
}

static void
resin_insert_deflector (gpointer cave,
                      ResinInsertDeflectorContext * ctx)
{
# if defined (HAVE_ARM)
  ResinCodeDeflectorDispatcher * dispatcher = ctx->dispatcher;
  ResinThumbWriter tw;

  if (ctx->dedicated_target != NULL)
  {
    gboolean owner_is_arm;

    owner_is_arm = (GPOINTER_TO_SIZE (ctx->return_address) & 1) == 0;
    if (owner_is_arm)
    {
      ResinArmWriter aw;

      resin_arm_writer_init (&aw, cave);
      aw.cpu_features = resin_query_cpu_features ();
      aw.pc = ctx->pc;
      resin_arm_writer_put_ldr_reg_address (&aw, ARM_REG_PC,
          RESIN_ADDRESS (ctx->dedicated_target));
      resin_arm_writer_flush (&aw);
      g_assert (resin_arm_writer_offset (&aw) <= ctx->max_size);
      resin_arm_writer_clear (&aw);

      dispatcher->trampoline = GSIZE_TO_POINTER (ctx->pc);

      return;
    }

    resin_thumb_writer_init (&tw, cave);
    tw.pc = ctx->pc;
    resin_thumb_writer_put_ldr_reg_address (&tw, ARM_REG_PC,
        RESIN_ADDRESS (ctx->dedicated_target));
  }
  else if ((resin_query_cpu_features () & RESIN_CPU_THUMB2) == 0)
  {
    ResinArmWriter aw;

    resin_arm_writer_init (&aw, cave);
    aw.pc = ctx->pc;
    resin_arm_writer_put_ldr_reg_address (&aw, ARM_REG_PC,
        RESIN_ADDRESS (dispatcher->thunk));
    resin_arm_writer_flush (&aw);
    g_assert (resin_arm_writer_offset (&aw) <= ctx->max_size);
    resin_arm_writer_clear (&aw);

    dispatcher->trampoline = GSIZE_TO_POINTER (ctx->pc);

    return;
  }
  else
  {
    resin_thumb_writer_init (&tw, cave);
    tw.pc = ctx->pc;
    resin_thumb_writer_put_ldr_reg_address (&tw, ARM_REG_PC,
        RESIN_ADDRESS (dispatcher->thunk) + 1);
  }

  resin_thumb_writer_flush (&tw);
  g_assert (resin_thumb_writer_offset (&tw) <= ctx->max_size);
  resin_thumb_writer_clear (&tw);

  dispatcher->trampoline = GSIZE_TO_POINTER (ctx->pc + 1);
# elif defined (HAVE_ARM64)
  ResinCodeDeflectorDispatcher * dispatcher = ctx->dispatcher;
  ResinArm64Writer aw;

  resin_arm64_writer_init (&aw, cave);
  aw.pc = ctx->pc;

  if (ctx->dedicated_target != NULL)
  {
    resin_arm64_writer_put_push_reg_reg (&aw, ARM64_REG_X0, ARM64_REG_LR);
    resin_arm64_writer_put_ldr_reg_address (&aw, ARM64_REG_X0,
        RESIN_ADDRESS (ctx->dedicated_target));
    resin_arm64_writer_put_jmp_reg (&aw, ARM64_REG_X0);
  }
  else
  {
    resin_arm64_writer_put_ldr_reg_address (&aw, ARM64_REG_X0,
        RESIN_ADDRESS (resin_sign_code_pointer (dispatcher->thunk)));
    resin_arm64_writer_put_jmp_reg (&aw, ARM64_REG_X0);
  }

  resin_arm64_writer_flush (&aw);
  g_assert (resin_arm64_writer_offset (&aw) <= ctx->max_size);
  resin_arm64_writer_clear (&aw);

  dispatcher->trampoline = GSIZE_TO_POINTER (ctx->pc);
# else
  (void) resin_code_deflector_dispatcher_lookup;
# endif
}

static void
resin_write_thunk (gpointer thunk,
                 ResinCodeDeflectorDispatcher * dispatcher)
{
# if defined (HAVE_ARM)
  ResinThumbWriter tw;

  if ((resin_query_cpu_features () & RESIN_CPU_THUMB2) == 0)
  {
    ResinArmWriter aw;

    resin_arm_writer_init (&aw, thunk);
    aw.cpu_features = resin_query_cpu_features ();
    aw.pc = RESIN_ADDRESS (dispatcher->thunk);

    resin_arm_writer_put_push_regs (&aw, 4, ARM_REG_R4, ARM_REG_R5,
        ARM_REG_R9, ARM_REG_R12);
    resin_arm_writer_put_mov_reg_cpsr (&aw, ARM_REG_R4);

    resin_arm_writer_put_call_address_with_arguments (&aw,
        RESIN_ADDRESS (resin_code_deflector_dispatcher_lookup), 2,
        RESIN_ARG_ADDRESS, RESIN_ADDRESS (dispatcher),
        RESIN_ARG_REGISTER, ARM_REG_LR);

    resin_arm_writer_put_mov_cpsr_reg (&aw, ARM_REG_R4);
    resin_arm_writer_put_pop_regs (&aw, 4, ARM_REG_R4, ARM_REG_R5,
        ARM_REG_R9, ARM_REG_R12);

    resin_arm_writer_put_bx_reg (&aw, ARM_REG_R0);
    resin_arm_writer_clear (&aw);

    return;
  }

  resin_thumb_writer_init (&tw, thunk);
  tw.pc = RESIN_ADDRESS (dispatcher->thunk);

  resin_thumb_writer_put_push_regs (&tw, 4, ARM_REG_R4, ARM_REG_R5,
      ARM_REG_R9, ARM_REG_R12);
  resin_thumb_writer_put_mov_reg_cpsr (&tw, ARM_REG_R4);

  resin_thumb_writer_put_call_address_with_arguments (&tw,
      RESIN_ADDRESS (resin_code_deflector_dispatcher_lookup), 2,
      RESIN_ARG_ADDRESS, RESIN_ADDRESS (dispatcher),
      RESIN_ARG_REGISTER, ARM_REG_LR);

  resin_thumb_writer_put_mov_cpsr_reg (&tw, ARM_REG_R4);
  resin_thumb_writer_put_pop_regs (&tw, 4, ARM_REG_R4, ARM_REG_R5,
      ARM_REG_R9, ARM_REG_R12);

  resin_thumb_writer_put_bx_reg (&tw, ARM_REG_R0);
  resin_thumb_writer_clear (&tw);
# elif defined (HAVE_ARM64)
  ResinArm64Writer aw;

  resin_arm64_writer_init (&aw, thunk);
  aw.pc = RESIN_ADDRESS (dispatcher->thunk);

  /* push {q0-q7} */
  resin_arm64_writer_put_instruction (&aw, 0xadbf1fe6);
  resin_arm64_writer_put_instruction (&aw, 0xadbf17e4);
  resin_arm64_writer_put_instruction (&aw, 0xadbf0fe2);
  resin_arm64_writer_put_instruction (&aw, 0xadbf07e0);

  resin_arm64_writer_put_push_reg_reg (&aw, ARM64_REG_X17, ARM64_REG_X18);
  resin_arm64_writer_put_push_reg_reg (&aw, ARM64_REG_X15, ARM64_REG_X16);
  resin_arm64_writer_put_push_reg_reg (&aw, ARM64_REG_X13, ARM64_REG_X14);
  resin_arm64_writer_put_push_reg_reg (&aw, ARM64_REG_X11, ARM64_REG_X12);
  resin_arm64_writer_put_push_reg_reg (&aw, ARM64_REG_X9, ARM64_REG_X10);
  resin_arm64_writer_put_push_reg_reg (&aw, ARM64_REG_X7, ARM64_REG_X8);
  resin_arm64_writer_put_push_reg_reg (&aw, ARM64_REG_X5, ARM64_REG_X6);
  resin_arm64_writer_put_push_reg_reg (&aw, ARM64_REG_X3, ARM64_REG_X4);
  resin_arm64_writer_put_push_reg_reg (&aw, ARM64_REG_X1, ARM64_REG_X2);

  resin_arm64_writer_put_call_address_with_arguments (&aw,
      RESIN_ADDRESS (resin_code_deflector_dispatcher_lookup), 2,
      RESIN_ARG_ADDRESS, RESIN_ADDRESS (dispatcher),
      RESIN_ARG_REGISTER, ARM64_REG_LR);

  resin_arm64_writer_put_pop_reg_reg (&aw, ARM64_REG_X1, ARM64_REG_X2);
  resin_arm64_writer_put_pop_reg_reg (&aw, ARM64_REG_X3, ARM64_REG_X4);
  resin_arm64_writer_put_pop_reg_reg (&aw, ARM64_REG_X5, ARM64_REG_X6);
  resin_arm64_writer_put_pop_reg_reg (&aw, ARM64_REG_X7, ARM64_REG_X8);
  resin_arm64_writer_put_pop_reg_reg (&aw, ARM64_REG_X9, ARM64_REG_X10);
  resin_arm64_writer_put_pop_reg_reg (&aw, ARM64_REG_X11, ARM64_REG_X12);
  resin_arm64_writer_put_pop_reg_reg (&aw, ARM64_REG_X13, ARM64_REG_X14);
  resin_arm64_writer_put_pop_reg_reg (&aw, ARM64_REG_X15, ARM64_REG_X16);
  resin_arm64_writer_put_pop_reg_reg (&aw, ARM64_REG_X17, ARM64_REG_X18);

  /* pop {q0-q7} */
  resin_arm64_writer_put_instruction (&aw, 0xacc107e0);
  resin_arm64_writer_put_instruction (&aw, 0xacc10fe2);
  resin_arm64_writer_put_instruction (&aw, 0xacc117e4);
  resin_arm64_writer_put_instruction (&aw, 0xacc11fe6);

  resin_arm64_writer_put_jmp_reg (&aw, ARM64_REG_X0);
  resin_arm64_writer_clear (&aw);
# else
  (void) resin_code_deflector_dispatcher_lookup;
# endif
}

static void
resin_remove_deflector (gpointer cave,
                      ResinCodeDeflectorDispatcher * dispatcher)
{
  memcpy (cave, dispatcher->original_data, dispatcher->original_size);
}

static gpointer
resin_code_deflector_dispatcher_lookup (ResinCodeDeflectorDispatcher * self,
                                      gpointer return_address)
{
  GSList * cur;

  for (cur = self->callers; cur != NULL; cur = cur->next)
  {
    ResinCodeDeflector * caller = cur->data;

    if (caller->return_address == return_address)
      return caller->target;
  }

  return NULL;
}

static gboolean
resin_probe_module_for_code_cave (ResinModule * module,
                                gpointer user_data)
{
  ResinProbeRangeForCodeCaveContext * ctx = user_data;
  const ResinAddressSpec * caller = ctx->caller;
  const ResinMemoryRange * range;
  ResinAddress header_address, cave_address;
  gsize distance;
  const guint8 empty_cave[RESIN_CODE_DEFLECTOR_CAVE_SIZE] = { 0, };

  range = resin_module_get_range (module);
  header_address = range->base_address;

#ifdef HAVE_DARWIN
  cave_address = header_address + 4096 - sizeof (empty_cave);
#else
  cave_address = header_address + 8;
#endif

  distance = ABS ((gssize) cave_address - (gssize) caller->near_address);
  if (distance > caller->max_distance)
    return TRUE;

  if (memcmp (GSIZE_TO_POINTER (cave_address), empty_cave,
      sizeof (empty_cave)) != 0)
  {
#ifdef HAVE_DARWIN
    gboolean found_empty_cave, nothing_in_front_of_cave;

    found_empty_cave = FALSE;
    nothing_in_front_of_cave = TRUE;

    do
    {
      cave_address -= sizeof (empty_cave);

      found_empty_cave = memcmp (GSIZE_TO_POINTER (cave_address), empty_cave,
          sizeof (empty_cave)) == 0;
    }
    while (!found_empty_cave && cave_address > header_address + 0x500);

    if (found_empty_cave)
    {
      gsize offset;

      for (offset = sizeof (empty_cave);
          offset <= 2 * sizeof (empty_cave);
          offset += sizeof (empty_cave))
      {
        nothing_in_front_of_cave = memcmp (
            GSIZE_TO_POINTER (cave_address - offset), empty_cave,
            sizeof (empty_cave)) == 0;
      }
    }

    if (!(found_empty_cave && nothing_in_front_of_cave))
      return TRUE;
#else
    return TRUE;
#endif
  }

  ctx->cave.base_address = cave_address;
  ctx->cave.size = sizeof (empty_cave);
  return FALSE;
}
