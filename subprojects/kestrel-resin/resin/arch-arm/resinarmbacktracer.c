/*
 * Copyright (C) 2013-2022 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 * Copyright (C) 2021 Francesco Tamagni <mrmacete@protonmail.ch>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#include "resinarmbacktracer.h"

#include "resininterceptor.h"
#include "resinmemorymap.h"

struct _ResinArmBacktracer
{
  GObject parent;

  ResinMemoryMap * code;
  ResinMemoryMap * writable;
};

static void resin_arm_backtracer_iface_init (gpointer g_iface,
    gpointer iface_data);
static void resin_arm_backtracer_dispose (GObject * object);
static void resin_arm_backtracer_generate (ResinBacktracer * backtracer,
    const ResinCpuContext * cpu_context, ResinReturnAddressArray * return_addresses,
    guint limit);

G_DEFINE_TYPE_EXTENDED (ResinArmBacktracer,
                        resin_arm_backtracer,
                        G_TYPE_OBJECT,
                        0,
                        G_IMPLEMENT_INTERFACE (RESIN_TYPE_BACKTRACER,
                                               resin_arm_backtracer_iface_init))

static void
resin_arm_backtracer_class_init (ResinArmBacktracerClass * klass)
{
  GObjectClass * object_class = G_OBJECT_CLASS (klass);

  object_class->dispose = resin_arm_backtracer_dispose;
}

static void
resin_arm_backtracer_iface_init (gpointer g_iface,
                               gpointer iface_data)
{
  ResinBacktracerInterface * iface = g_iface;

  iface->generate = resin_arm_backtracer_generate;
}

static void
resin_arm_backtracer_init (ResinArmBacktracer * self)
{
  self->code = resin_memory_map_new (RESIN_PAGE_EXECUTE);
  self->writable = resin_memory_map_new (RESIN_PAGE_WRITE);
}

static void
resin_arm_backtracer_dispose (GObject * object)
{
  ResinArmBacktracer * self = RESIN_ARM_BACKTRACER (object);

  g_clear_object (&self->code);
  g_clear_object (&self->writable);

  G_OBJECT_CLASS (resin_arm_backtracer_parent_class)->dispose (object);
}

ResinBacktracer *
resin_arm_backtracer_new (void)
{
  return g_object_new (RESIN_TYPE_ARM_BACKTRACER, NULL);
}

static void
resin_arm_backtracer_generate (ResinBacktracer * backtracer,
                             const ResinCpuContext * cpu_context,
                             ResinReturnAddressArray * return_addresses,
                             guint limit)
{
  ResinArmBacktracer * self;
  ResinInvocationStack * invocation_stack;
  const gsize * start_address, * end_address;
  guint start_index, skips_pending, depth, n, i;
  ResinMemoryRange stack_ranges[2];
  const gsize * p;

  self = RESIN_ARM_BACKTRACER (backtracer);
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
    asm ("\tmov %0, sp" : "=r" (start_address));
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

  depth = MIN (limit, G_N_ELEMENTS (return_addresses->items));

  for (i = start_index, p = start_address; p < end_address; p++)
  {
    gboolean valid = FALSE;
    gsize value;
    ResinMemoryRange vr;

    if ((GPOINTER_TO_SIZE (p) & (4096 - 1)) == 0)
    {
      ResinMemoryRange next_range;
      next_range.base_address = RESIN_ADDRESS (p);
      next_range.size = 4096;
      if (!resin_memory_map_contains (self->writable, &next_range))
        break;
    }

    value = *p;
    vr.base_address = value - 4;
    vr.size = 4;

    if (value > 4096 + 4 && resin_memory_map_contains (self->code, &vr))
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
        if (value % 4 == 0)
        {
          const guint32 insn = GUINT32_FROM_LE (
              *((guint32 *) GSIZE_TO_POINTER (value - 4)));
          if ((insn & 0xf000000) == 0xb000000)
          {
            /* BL <imm24> */
            valid = TRUE;
          }
          else if ((insn & 0xfe000000) == 0xfa000000)
          {
            /* BLX <imm24> */
            valid = TRUE;
          }
          else if ((insn & 0xff000f0) == 0x1200030)
          {
            /* BLX Rx */
            valid = TRUE;
          }
        }
        else if ((value & 1) != 0)
        {
          const guint16 * insns_before = GSIZE_TO_POINTER (value - 1 - 2 - 2);
          if ((GUINT16_FROM_LE (insns_before[0]) & 0xf800) == 0xf000 &&
              (GUINT16_FROM_LE (insns_before[1]) & 0xe800) == 0xe800)
          {
            /* BL/BLX <imm11> */
            value--;
            valid = TRUE;
          }
          else if ((GUINT16_FROM_LE (insns_before[1]) & 0xff80) == 0x4780)
          {
            /* BLX Rx */
            value--;
            valid = TRUE;
          }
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
