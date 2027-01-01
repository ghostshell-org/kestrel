/*
 * Copyright (C) 2025 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#include "resinv8profiler.h"

#include "resinv8macros.h"

#include <resin/resin-prof.h>

#define RESINJS_MODULE_NAME Profiler

using namespace v8;

struct ResinV8WorstCaseInspector
{
  Global<Function> * callback;

  ResinV8Profiler * module;
};

RESINJS_DECLARE_CONSTRUCTOR (resinjs_profiler_construct)
RESINJS_DECLARE_FUNCTION (resinjs_profiler_instrument)
RESINJS_DECLARE_FUNCTION (resinjs_profiler_generate_report)

static void resin_v8_worst_case_inspector_free (
    ResinV8WorstCaseInspector * inspector);
static void resin_v8_worst_case_inspector_inspect (ResinInvocationContext * ic,
    gchar * output_buf, guint output_buf_len, gpointer user_data);

static const ResinV8Function resinjs_profiler_functions[] =
{
  { "instrument", resinjs_profiler_instrument },
  { "generateReport", resinjs_profiler_generate_report },

  { NULL, NULL }
};

void
_resin_v8_profiler_init (ResinV8Profiler * self,
                       ResinV8Sampler * sampler,
                       ResinV8Interceptor * interceptor,
                       ResinV8Core * core,
                       Local<ObjectTemplate> scope)
{
  auto isolate = core->isolate;

  self->sampler = sampler;
  self->interceptor = interceptor;
  self->core = core;

  auto module = External::New (isolate, self, kExternalPointerTypeTagDefault);

  auto profiler = _resin_v8_create_class ("Profiler", resinjs_profiler_construct,
      scope, module, isolate);
  _resin_v8_class_add (profiler, resinjs_profiler_functions, module, isolate);
}

void
_resin_v8_profiler_realize (ResinV8Profiler * self)
{
  resin_v8_object_manager_init (&self->objects);
}

void
_resin_v8_profiler_flush (ResinV8Profiler * self)
{
  resin_v8_object_manager_flush (&self->objects);
}

void
_resin_v8_profiler_dispose (ResinV8Profiler * self)
{
  resin_v8_object_manager_free (&self->objects);
}

void
_resin_v8_profiler_finalize (ResinV8Profiler * self)
{
}

RESINJS_DEFINE_CONSTRUCTOR (resinjs_profiler_construct)
{
  if (!info.IsConstructCall ())
  {
    _resin_v8_throw_ascii_literal (isolate,
        "use `new Profiler()` to create a new instance");
    return;
  }

  auto profiler = resin_profiler_new ();
  resin_v8_object_manager_add (&module->objects, wrapper, profiler, module);
  wrapper->SetAlignedPointerInInternalField (0, profiler,
      kEmbedderDataTypeTagDefault);
}

RESINJS_DEFINE_CLASS_METHOD (resinjs_profiler_instrument, ResinProfiler)
{
  gpointer function_address;
  Local<Object> sampler_val;
  Local<Function> describe;
  if (!_resin_v8_args_parse (args, "pO|F{describe?}", &function_address,
        &sampler_val, &describe))
    return;

  ResinSampler * sampler;
  if (!_resin_v8_sampler_get (sampler_val, &sampler, module->sampler))
    return;

  if (!describe.IsEmpty ())
  {
    auto inspector = g_slice_new (ResinV8WorstCaseInspector);
    inspector->callback = new Global<Function> (isolate, describe);
    inspector->module = module;

    resin_profiler_instrument_function_with_inspector (self, function_address,
        sampler, resin_v8_worst_case_inspector_inspect, inspector,
        (GDestroyNotify) resin_v8_worst_case_inspector_free);
  }
  else
  {
    resin_profiler_instrument_function (self, function_address, sampler);
  }
}

RESINJS_DEFINE_CLASS_METHOD (resinjs_profiler_generate_report, ResinProfiler)
{
  auto report = resin_profiler_generate_report (self);

  auto xml = resin_profile_report_emit_xml (report);
  info.GetReturnValue ().Set (
      String::NewFromUtf8 (isolate, xml).ToLocalChecked ());
  g_free (xml);

  g_object_unref (report);
}

static void
resin_v8_worst_case_inspector_free (ResinV8WorstCaseInspector * inspector)
{
  delete inspector->callback;

  g_slice_free (ResinV8WorstCaseInspector, inspector);
}

static void
resin_v8_worst_case_inspector_inspect (ResinInvocationContext * ic,
                                     gchar * output_buf,
                                     guint output_buf_len,
                                     gpointer user_data)
{
  auto self = (ResinV8WorstCaseInspector *) user_data;
  auto module = self->module;
  auto interceptor = module->interceptor;

  auto core = module->core;
  ScriptScope scope (core->script);
  auto isolate = core->isolate;
  auto context = isolate->GetCurrentContext ();

  auto callback = Local<Function>::New (isolate, *self->callback);

  auto jic = _resin_v8_interceptor_obtain_invocation_context (interceptor);
  _resin_v8_invocation_context_reset (jic, ic);
  auto recv = Local<Object>::New (isolate, *jic->object);

  auto args = _resin_v8_interceptor_obtain_invocation_args (interceptor);
  _resin_v8_invocation_args_reset (args, ic);
  auto args_object = Local<Object>::New (isolate, *args->object);

  Local<Value> argv[] = { args_object };
  Local<Value> result;
  if (callback->Call (context, recv, G_N_ELEMENTS (argv), argv)
      .ToLocal (&result))
  {
    if (result->IsString ())
    {
      String::Utf8Value str (isolate, result);
      g_strlcpy (output_buf, *str, output_buf_len);
    }
    else
    {
      _resin_v8_throw_ascii_literal (isolate, "describe() must return a string");
    }
  }

  _resin_v8_invocation_args_reset (args, NULL);
  _resin_v8_interceptor_release_invocation_args (interceptor, args);

  _resin_v8_invocation_context_reset (jic, NULL);
  _resin_v8_interceptor_release_invocation_context (interceptor, jic);
}
