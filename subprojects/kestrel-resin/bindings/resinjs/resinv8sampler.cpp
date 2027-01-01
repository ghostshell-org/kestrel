/*
 * Copyright (C) 2025 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#include "resinv8sampler.h"

#include "resinv8macros.h"

#define RESINJS_MODULE_NAME Sampler

using namespace v8;

RESINJS_DECLARE_CONSTRUCTOR (resinjs_sampler_construct)
RESINJS_DECLARE_FUNCTION (resinjs_sampler_sample)

RESINJS_DECLARE_CONSTRUCTOR (resinjs_cycle_sampler_construct)
RESINJS_DECLARE_CONSTRUCTOR (resinjs_busy_cycle_sampler_construct)
RESINJS_DECLARE_CONSTRUCTOR (resinjs_wall_clock_sampler_construct)
RESINJS_DECLARE_CONSTRUCTOR (resinjs_user_time_sampler_construct)
RESINJS_DECLARE_CONSTRUCTOR (resinjs_malloc_count_sampler_construct)
RESINJS_DECLARE_CONSTRUCTOR (resinjs_call_count_sampler_construct)

static const ResinV8Function resinjs_sampler_functions[] =
{
  { "sample", resinjs_sampler_sample },

  { NULL, NULL }
};

void
_resin_v8_sampler_init (ResinV8Sampler * self,
                      ResinV8Core * core,
                      Local<ObjectTemplate> scope)
{
  auto isolate = core->isolate;

  self->core = core;

  auto module = External::New (isolate, self, kExternalPointerTypeTagDefault);

  auto sampler = _resin_v8_create_class ("Sampler", resinjs_sampler_construct,
      scope, module, isolate);
  _resin_v8_class_add (sampler, resinjs_sampler_functions, module, isolate);
  self->klass = new Global<FunctionTemplate> (isolate, sampler);

#define RESIN_REGISTER_SAMPLER(id, name) \
  auto G_PASTE (id, _sampler) = _resin_v8_create_class (name "Sampler", \
      G_PASTE (G_PASTE (resinjs_, id), _sampler_construct), scope, module, \
      isolate); \
  G_PASTE (id, _sampler)->Inherit (sampler)

  RESIN_REGISTER_SAMPLER (cycle, "Cycle");
  RESIN_REGISTER_SAMPLER (busy_cycle, "BusyCycle");
  RESIN_REGISTER_SAMPLER (wall_clock, "WallClock");
  RESIN_REGISTER_SAMPLER (user_time, "UserTime");
  RESIN_REGISTER_SAMPLER (malloc_count, "MallocCount");
  RESIN_REGISTER_SAMPLER (call_count, "CallCount");

#undef RESIN_REGISTER_SAMPLER
}

void
_resin_v8_sampler_realize (ResinV8Sampler * self)
{
  resin_v8_object_manager_init (&self->objects);
}

void
_resin_v8_sampler_flush (ResinV8Sampler * self)
{
  resin_v8_object_manager_flush (&self->objects);
}

void
_resin_v8_sampler_dispose (ResinV8Sampler * self)
{
  resin_v8_object_manager_free (&self->objects);

  delete self->klass;
  self->klass = nullptr;
}

void
_resin_v8_sampler_finalize (ResinV8Sampler * self)
{
}

gboolean
_resin_v8_sampler_get (Local<Value> value,
                     ResinSampler ** sampler,
                     ResinV8Sampler * module)
{
  auto isolate = module->core->isolate;

  Local<FunctionTemplate> klass (Local<FunctionTemplate>::New (isolate,
        *module->klass));
  if (!klass->HasInstance (value))
  {
    _resin_v8_throw_ascii_literal (isolate, "expected a Sampler object");
    return FALSE;
  }

  *sampler = (ResinSampler *)
      value.As<Object> ()->GetAlignedPointerFromInternalField (0,
          kEmbedderDataTypeTagDefault);
  return TRUE;
}

RESINJS_DEFINE_CONSTRUCTOR (resinjs_sampler_construct)
{
  _resin_v8_throw_ascii_literal (isolate, "not user-instantiable");
}

RESINJS_DEFINE_CLASS_METHOD (resinjs_sampler_sample, ResinSampler)
{
  auto sample = resin_sampler_sample (self);

  info.GetReturnValue ().Set (BigInt::NewFromUnsigned (isolate, sample));
}

RESINJS_DEFINE_CONSTRUCTOR (resinjs_cycle_sampler_construct)
{
  if (!info.IsConstructCall ())
  {
    _resin_v8_throw_ascii_literal (isolate,
        "use `new CycleSampler()` to create a new instance");
    return;
  }

  auto sampler = resin_cycle_sampler_new ();
  if (!resin_cycle_sampler_is_available (RESIN_CYCLE_SAMPLER (sampler)))
  {
    g_object_unref (sampler);

    _resin_v8_throw_ascii_literal (isolate, "not available on the current OS");
    return;
  }

  resin_v8_object_manager_add (&module->objects, wrapper, sampler, module);
  wrapper->SetAlignedPointerInInternalField (0, sampler,
      kEmbedderDataTypeTagDefault);
}

RESINJS_DEFINE_CONSTRUCTOR (resinjs_busy_cycle_sampler_construct)
{
  if (!info.IsConstructCall ())
  {
    _resin_v8_throw_ascii_literal (isolate,
        "use `new BusyCycleSampler()` to create a new instance");
    return;
  }

  auto sampler = resin_busy_cycle_sampler_new ();
  if (!resin_busy_cycle_sampler_is_available (RESIN_BUSY_CYCLE_SAMPLER (sampler)))
  {
    g_object_unref (sampler);

    _resin_v8_throw_ascii_literal (isolate, "not available on the current OS");
    return;
  }

  resin_v8_object_manager_add (&module->objects, wrapper, sampler, module);
  wrapper->SetAlignedPointerInInternalField (0, sampler,
      kEmbedderDataTypeTagDefault);
}

RESINJS_DEFINE_CONSTRUCTOR (resinjs_wall_clock_sampler_construct)
{
  if (!info.IsConstructCall ())
  {
    _resin_v8_throw_ascii_literal (isolate,
        "use `new WallClockSampler()` to create a new instance");
    return;
  }

  auto sampler = resin_wall_clock_sampler_new ();
  resin_v8_object_manager_add (&module->objects, wrapper, sampler, module);
  wrapper->SetAlignedPointerInInternalField (0, sampler,
      kEmbedderDataTypeTagDefault);
}

RESINJS_DEFINE_CONSTRUCTOR (resinjs_user_time_sampler_construct)
{
  if (!info.IsConstructCall ())
  {
    _resin_v8_throw_ascii_literal (isolate,
        "use `new UserTimeSampler()` to create a new instance");
    return;
  }

  auto thread_id = resin_process_get_current_thread_id ();
  if (!_resin_v8_args_parse (args, "|Z", &thread_id))
    return;

  auto sampler = resin_user_time_sampler_new_with_thread_id (thread_id);
  if (!resin_user_time_sampler_is_available (RESIN_USER_TIME_SAMPLER (sampler)))
  {
    g_object_unref (sampler);

    _resin_v8_throw_ascii_literal (isolate, "not available on the current OS");
    return;
  }

  resin_v8_object_manager_add (&module->objects, wrapper, sampler, module);
  wrapper->SetAlignedPointerInInternalField (0, sampler,
      kEmbedderDataTypeTagDefault);
}

RESINJS_DEFINE_CONSTRUCTOR (resinjs_malloc_count_sampler_construct)
{
  if (!info.IsConstructCall ())
  {
    _resin_v8_throw_ascii_literal (isolate,
        "use `new MallocCountSampler()` to create a new instance");
    return;
  }

  auto sampler = resin_malloc_count_sampler_new ();
  resin_v8_object_manager_add (&module->objects, wrapper, sampler, module);
  wrapper->SetAlignedPointerInInternalField (0, sampler,
      kEmbedderDataTypeTagDefault);
}

RESINJS_DEFINE_CONSTRUCTOR (resinjs_call_count_sampler_construct)
{
  auto context = isolate->GetCurrentContext ();

  if (!info.IsConstructCall ())
  {
    _resin_v8_throw_ascii_literal (isolate,
        "use `new CallCountSampler()` to create a new instance");
    return;
  }

  Local<Array> functions_val;
  if (!_resin_v8_args_parse (args, "A", &functions_val))
    return;

  uint32_t n = functions_val->Length ();
  gpointer * functions = g_new (gpointer, n);

  for (uint32_t i = 0; i != n; i++)
  {
    Local<Value> element;
    if (!functions_val->Get (context, i).ToLocal (&element) ||
        !_resin_v8_native_pointer_get (element, &functions[i], core))
    {
      g_free (functions);
      return;
    }
  }

  auto sampler = resin_call_count_sampler_newv (functions, n);

  resin_v8_object_manager_add (&module->objects, wrapper, sampler, module);
  wrapper->SetAlignedPointerInInternalField (0, sampler,
      kEmbedderDataTypeTagDefault);

  g_free (functions);
}
