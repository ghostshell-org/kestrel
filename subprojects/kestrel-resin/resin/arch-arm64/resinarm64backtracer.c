/*
 * Copyright (C) 2015-2024 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 * Copyright (C) 2021 Francesco Tamagni <mrmacete@protonmail.ch>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#include "resinarm64backtracer.h"

#include "resininterceptor.h"
#include "resinmemorymap.h"

#ifdef _MSC_VER
# include <intrin.h>
#endif

struct _ResinArm64Backtracer
{
  GObject parent;

  ResinMemoryMap * code;
  ResinMemoryMap * writable;
};

static void resin_arm64_backtracer_iface_init (gpointer g_iface,
    gpointer iface_data);
static void resin_arm64_backtracer_dispose (GObject * object);
static void resin_arm64_backtracer_generate (ResinBacktracer * backtracer,
    const ResinCpuContext * cpu_context, ResinReturnAddressArray * return_addresses,
    guint limit);

static gsize resin_strip_item (gsize address);

G_DEFINE_TYPE_EXTENDED (ResinArm64Backtracer,
                        resin_arm64_backtracer,
                        G_TYPE_OBJECT,
                        0,
                        G_IMPLEMENT_INTERFACE (RESIN_TYPE_BACKTRACER,
                                               resin_arm64_backtracer_iface_init))

static void
resin_arm64_backtracer_class_init (ResinArm64BacktracerClass * klass)
{
  GObjectClass * object_class = G_OBJECT_CLASS (klass);

  object_class->dispose = resin_arm64_backtracer_dispose;
}

static void
resin_arm64_backtracer_iface_init (gpointer g_iface,
                                 gpointer iface_data)
{
  ResinBacktracerInterface * iface = g_iface;

  iface->generate = resin_arm64_backtracer_generate;
}

static void
resin_arm64_backtracer_init (ResinArm64Backtracer * self)
{
  self->code = resin_memory_map_new (RESIN_PAGE_EXECUTE);
  self->writable = resin_memory_map_new (RESIN_PAGE_WRITE);
}

static void
resin_arm64_backtracer_dispose (GObject * object)
{
  ResinArm64Backtracer * self = RESIN_ARM64_BACKTRACER (object);

  g_clear_object (&self->code);
  g_clear_object (&self->writable);

  G_OBJECT_CLASS (resin_arm64_backtracer_parent_class)->dispose (object);
}

ResinBacktracer *
resin_arm64_backtracer_new (void)
{
  return g_object_new (RESIN_TYPE_ARM64_BACKTRACER, NULL);
}

static void
resin_arm64_backtracer_generate (ResinBacktracer * backtracer,
                               const ResinCpuContext * cpu_context,
                               ResinReturnAddressArray * return_addresses,
                               guint limit)
{
  ResinArm64Backtracer * self;
  ResinInvocationStack * invocation_stack;
  const gsize * start_address, * end_address;
  guint start_index, skips_pending, depth, n, i;
  ResinMemoryRange stack_ranges[2];
  gsize page_size;
  const gsize * p;

  self = RESIN_ARM64_BACKTRACER (backtracer);
  invocation_stack = resin_interceptor_get_current_stack ();

  if (cpu_context != NULL)
  {
    start_address = GSIZE_TO_POINTER (cpu_context->sp);
    return_addresses->items[0] = resin_invocation_stack_translate (
        invocation_stack, GSIZE_TO_POINTER (cpu_context->lr));
    start_index = 1;
    skips_pending = 0;
  }
  else
  {
#ifdef _MSC_VER
    start_address = _AddressOfReturnAddress ();
#else
    asm ("\tmov %0, sp" : "=r" (start_address));
#endif
    start_index = 0;
    skips_pending = 1;
  }

  end_address = start_address + 2048;

  n = resin_thread_try_get_ranges (stack_ranges, G_N_ELEMENTS (stack_ranges));
  for (i = 0; i != n; i++)
  {
    const ResinMemoryRange * r = &stack_ranges[i];

    if (RESIN_MEMORY_RANGE_INCLUDES (r, RESIN_ADDRESS (start_address)))
    {
      end_address = GSIZE_TO_POINTER (r->base_address + r->size);
      break;
    }
  }

  page_size = resin_query_page_size ();

  depth = MIN (limit, G_N_ELEMENTS (return_addresses->items));

  for (i = start_index, p = start_address; p < end_address; p++)
  {
    gboolean valid = FALSE;
    gsize value;
    ResinMemoryRange vr;

    if ((GPOINTER_TO_SIZE (p) & (page_size - 1)) == 0)
    {
      ResinMemoryRange next_range;
      next_range.base_address = RESIN_ADDRESS (p);
      next_range.size = page_size;
      if (!resin_memory_map_contains (self->writable, &next_range))
        break;
    }

    value = resin_strip_item (*p);

    vr.base_address = value - 4;
    vr.size = 4;

    if (value > page_size + 4 &&
        (value & 0x3) == 0 &&
        resin_memory_map_contains (self->code, &vr))
    {
      gsize translated_value;

      translated_value = GPOINTER_TO_SIZE (resin_invocation_stack_translate (
          invocation_stack, GSIZE_TO_POINTER (value)));
      if (translated_value != value)
      {
        value = translated_value;
        valid = TRUE;
      }
      else
      {
        const guint32 insn = *((guint32 *) GSIZE_TO_POINTER (value - 4));
        if ((insn & 0xfc000000) == 0x94000000)
        {
          /* BL <imm26> */
          valid = TRUE;
        }
        else if ((insn & 0xfffffc1f) == 0xd63f0000)
        {
          /* BLR <reg> */
          valid = TRUE;
        }
        else if ((insn & 0xfffffc1f) == 0xd63f081f)
        {
          /* BLRAAZ <reg> */
          valid = TRUE;
        }
      }
    }

    if (valid)
    {
      if (skips_pending == 0)
      {
        return_addresses->items[i++] = GSIZE_TO_POINTER (value);
        if (i == depth)
          break;
      }
      else
      {
        skips_pending--;
      }
    }
  }

  return_addresses->len = i;
}

static gsize
resin_strip_item (gsize address)
{
#ifdef HAVE_DARWIN
  /*
   * Even if the current program isn't using pointer authentication, it may be
   * running on a system where the shared cache is arm64e, which will result in
   * some stack frames using pointer authentication.
   */
  return address & G_GUINT64_CONSTANT (0x7fffffffff);
#else
  return address;
#endif
}
