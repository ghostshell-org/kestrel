/*
 * Copyright (C) 2008-2026 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 * Copyright (C) 2008 Christian Berentsen <jc.berentsen@gmail.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#include "resincyclesampler.h"

#include "resinx86writer.h"
#include "resinmemory.h"

typedef void (RESIN_X86_THUNK * ReadTimestampCounterFunc) (ResinSample * sample);

struct _ResinCycleSampler
{
  GObject parent;

  ReadTimestampCounterFunc read_timestamp_counter;

  gpointer code;
};

static void resin_cycle_sampler_iface_init (gpointer g_iface,
    gpointer iface_data);
static void resin_cycle_sampler_finalize (GObject * object);
static ResinSample resin_cycle_sampler_sample (ResinSampler * sampler);

G_DEFINE_TYPE_EXTENDED (ResinCycleSampler,
                        resin_cycle_sampler,
                        G_TYPE_OBJECT,
                        0,
                        G_IMPLEMENT_INTERFACE (RESIN_TYPE_SAMPLER,
                                               resin_cycle_sampler_iface_init))

static void
resin_cycle_sampler_class_init (ResinCycleSamplerClass * klass)
{
  GObjectClass * object_class = G_OBJECT_CLASS (klass);

  object_class->finalize = resin_cycle_sampler_finalize;
}

static void
resin_cycle_sampler_iface_init (gpointer g_iface,
                              gpointer iface_data)
{
  ResinSamplerInterface * iface = g_iface;

  iface->sample = resin_cycle_sampler_sample;
}

static void
resin_cycle_sampler_init (ResinCycleSampler * self)
{
  gsize page_size;
  ResinX86Writer cw;
  ResinX86Reg first_arg_reg;

  page_size = resin_query_page_size ();
  self->code = resin_memory_allocate (NULL, page_size, page_size, RESIN_PAGE_RWX);
  resin_x86_writer_init (&cw, self->code);
  resin_x86_writer_put_lfence (&cw);
  resin_x86_writer_put_rdtsc (&cw);
  first_arg_reg = resin_x86_writer_get_cpu_register_for_nth_argument (&cw, 0);
  resin_x86_writer_put_mov_reg_ptr_reg (&cw, first_arg_reg, RESIN_X86_EAX);
  resin_x86_writer_put_mov_reg_offset_ptr_reg (&cw, first_arg_reg, 4,
      RESIN_X86_EDX);
  resin_x86_writer_put_ret (&cw);
  resin_x86_writer_clear (&cw);

  self->read_timestamp_counter =
      RESIN_POINTER_TO_FUNCPTR (ReadTimestampCounterFunc, self->code);
}

static void
resin_cycle_sampler_finalize (GObject * object)
{
  ResinCycleSampler * self = RESIN_CYCLE_SAMPLER (object);

  resin_memory_free (self->code, resin_query_page_size ());

  G_OBJECT_CLASS (resin_cycle_sampler_parent_class)->finalize (object);
}

ResinSampler *
resin_cycle_sampler_new (void)
{
  return g_object_new (RESIN_TYPE_CYCLE_SAMPLER, NULL);
}

gboolean
resin_cycle_sampler_is_available (ResinCycleSampler * self)
{
  return TRUE;
}

static ResinSample
resin_cycle_sampler_sample (ResinSampler * sampler)
{
  ResinSample result;

  RESIN_CYCLE_SAMPLER (sampler)->read_timestamp_counter (&result);

  return result;
}
