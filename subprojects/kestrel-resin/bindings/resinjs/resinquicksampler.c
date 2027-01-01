/*
 * Copyright (C) 2025 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#include "resinquicksampler.h"

#include "resinquickmacros.h"

static void resin_quick_sampler_register (ResinQuickSampler * self, JSValue ns,
    JSValue parent_proto, const JSClassDef * def, JSCFunction * construct,
    JSClassID * id);

RESINJS_DECLARE_CONSTRUCTOR (resinjs_sampler_construct)
RESINJS_DECLARE_FINALIZER (resinjs_sampler_finalize)
RESINJS_DECLARE_FUNCTION (resinjs_sampler_sample)

RESINJS_DECLARE_CONSTRUCTOR (resinjs_cycle_sampler_construct)
RESINJS_DECLARE_CONSTRUCTOR (resinjs_busy_cycle_sampler_construct)
RESINJS_DECLARE_CONSTRUCTOR (resinjs_wall_clock_sampler_construct)
RESINJS_DECLARE_CONSTRUCTOR (resinjs_user_time_sampler_construct)
RESINJS_DECLARE_CONSTRUCTOR (resinjs_malloc_count_sampler_construct)
RESINJS_DECLARE_CONSTRUCTOR (resinjs_call_count_sampler_construct)

static const JSClassDef resinjs_sampler_def =
{
  .class_name = "Sampler",
  .finalizer = resinjs_sampler_finalize,
};

static const JSCFunctionListEntry resinjs_sampler_functions[] =
{
  JS_CFUNC_DEF ("sample", 0, resinjs_sampler_sample),
};

static const JSClassDef resinjs_cycle_sampler_def =
{
  .class_name = "CycleSampler",
  .finalizer = resinjs_sampler_finalize,
};

static const JSClassDef resinjs_busy_cycle_sampler_def =
{
  .class_name = "BusyCycleSampler",
  .finalizer = resinjs_sampler_finalize,
};

static const JSClassDef resinjs_wall_clock_sampler_def =
{
  .class_name = "WallClockSampler",
  .finalizer = resinjs_sampler_finalize,
};

static const JSClassDef resinjs_user_time_sampler_def =
{
  .class_name = "UserTimeSampler",
  .finalizer = resinjs_sampler_finalize,
};

static const JSClassDef resinjs_malloc_count_sampler_def =
{
  .class_name = "MallocCountSampler",
  .finalizer = resinjs_sampler_finalize,
};

static const JSClassDef resinjs_call_count_sampler_def =
{
  .class_name = "CallCountSampler",
  .finalizer = resinjs_sampler_finalize,
};

void
_resin_quick_sampler_init (ResinQuickSampler * self,
                         JSValue ns,
                         ResinQuickCore * core)
{
  JSContext * ctx = core->ctx;
  JSValue proto, ctor;

  self->core = core;

  _resin_quick_core_store_module_data (core, "sampler", self);

  _resin_quick_create_class (ctx, &resinjs_sampler_def, core, &self->sampler_class,
      &proto);
  ctor = JS_NewCFunction2 (ctx, resinjs_sampler_construct,
      resinjs_sampler_def.class_name, 0, JS_CFUNC_constructor, 0);
  JS_SetConstructor (ctx, ctor, proto);
  JS_SetPropertyFunctionList (ctx, proto, resinjs_sampler_functions,
      G_N_ELEMENTS (resinjs_sampler_functions));
  JS_DefinePropertyValueStr (ctx, ns, resinjs_sampler_def.class_name, ctor,
      JS_PROP_C_W_E);

#define RESIN_REGISTER_SAMPLER(id) \
    resin_quick_sampler_register (self, ns, proto, \
        &G_PASTE (G_PASTE (resinjs_, id), _sampler_def), \
        G_PASTE (G_PASTE (resinjs_, id), _sampler_construct), \
        &self->G_PASTE (id, _sampler_class))

  RESIN_REGISTER_SAMPLER (cycle);
  RESIN_REGISTER_SAMPLER (busy_cycle);
  RESIN_REGISTER_SAMPLER (wall_clock);
  RESIN_REGISTER_SAMPLER (user_time);
  RESIN_REGISTER_SAMPLER (malloc_count);
  RESIN_REGISTER_SAMPLER (call_count);

#undef RESIN_REGISTER_SAMPLER
}

static void
resin_quick_sampler_register (ResinQuickSampler * self,
                            JSValue ns,
                            JSValue parent_proto,
                            const JSClassDef * def,
                            JSCFunction * construct,
                            JSClassID * id)
{
  ResinQuickCore * core = self->core;
  JSContext * ctx = core->ctx;
  JSValue proto, ctor;

  _resin_quick_create_subclass (ctx, def, self->sampler_class, parent_proto, core,
      id, &proto);
  ctor = JS_NewCFunction2 (ctx, construct, def->class_name, 0,
      JS_CFUNC_constructor, 0);
  JS_SetConstructor (ctx, ctor, proto);
  JS_DefinePropertyValueStr (ctx, ns, def->class_name, ctor, JS_PROP_C_W_E);
}

void
_resin_quick_sampler_dispose (ResinQuickSampler * self)
{
}

void
_resin_quick_sampler_finalize (ResinQuickSampler * self)
{
}

static ResinQuickSampler *
resinjs_get_parent_module (ResinQuickCore * core)
{
  return _resin_quick_core_load_module_data (core, "sampler");
}

gboolean
_resin_quick_sampler_get (JSContext * ctx,
                        JSValue val,
                        ResinQuickSampler * parent,
                        ResinSampler ** sampler)
{
  return _resin_quick_unwrap (ctx, val, parent->sampler_class, parent->core,
      (gpointer *) sampler);
}

RESINJS_DEFINE_CONSTRUCTOR (resinjs_sampler_construct)
{
  return _resin_quick_throw_literal (ctx, "not user-instantiable");
}

RESINJS_DEFINE_FINALIZER (resinjs_sampler_finalize)
{
  ResinSampler * sampler;

  _resin_quick_try_unwrap (val, resinjs_get_parent_module (core)->sampler_class,
      core, (gpointer *) &sampler);

  g_object_unref (sampler);
}

RESINJS_DEFINE_FUNCTION (resinjs_sampler_sample)
{
  ResinSampler * self;
  ResinSample sample;

  if (!_resin_quick_unwrap (ctx, this_val,
        resinjs_get_parent_module (core)->sampler_class, core,
        (gpointer *) &self))
  {
    return JS_EXCEPTION;
  }

  sample = resin_sampler_sample (self);

  return JS_NewBigUint64 (ctx, sample);
}

RESINJS_DEFINE_CONSTRUCTOR (resinjs_cycle_sampler_construct)
{
  ResinSampler * sampler;
  JSValue wrapper;

  sampler = resin_cycle_sampler_new ();
  if (!resin_cycle_sampler_is_available (RESIN_CYCLE_SAMPLER (sampler)))
    goto not_available;

  wrapper = JS_NewObjectClass (ctx,
      resinjs_get_parent_module (core)->cycle_sampler_class);
  JS_SetOpaque (wrapper, sampler);

  return wrapper;

not_available:
  {
    g_object_unref (sampler);

    return _resin_quick_throw_literal (ctx, "not available on the current OS");
  }
}

RESINJS_DEFINE_CONSTRUCTOR (resinjs_busy_cycle_sampler_construct)
{
  ResinSampler * sampler;
  JSValue wrapper;

  sampler = resin_busy_cycle_sampler_new ();
  if (!resin_busy_cycle_sampler_is_available (RESIN_BUSY_CYCLE_SAMPLER (sampler)))
    goto not_available;

  wrapper = JS_NewObjectClass (ctx,
      resinjs_get_parent_module (core)->busy_cycle_sampler_class);
  JS_SetOpaque (wrapper, sampler);

  return wrapper;

not_available:
  {
    g_object_unref (sampler);

    return _resin_quick_throw_literal (ctx, "not available on the current OS");
  }
}

RESINJS_DEFINE_CONSTRUCTOR (resinjs_wall_clock_sampler_construct)
{
  JSValue wrapper;
  ResinSampler * sampler;

  wrapper = JS_NewObjectClass (ctx,
      resinjs_get_parent_module (core)->wall_clock_sampler_class);
  sampler = resin_wall_clock_sampler_new ();
  JS_SetOpaque (wrapper, sampler);

  return wrapper;
}

RESINJS_DEFINE_CONSTRUCTOR (resinjs_user_time_sampler_construct)
{
  ResinThreadId thread_id;
  ResinSampler * sampler;
  JSValue wrapper;

  thread_id = resin_process_get_current_thread_id ();
  if (!_resin_quick_args_parse (args, "|Z", &thread_id))
    return JS_EXCEPTION;

  sampler = resin_user_time_sampler_new_with_thread_id (thread_id);
  if (!resin_user_time_sampler_is_available (RESIN_USER_TIME_SAMPLER (sampler)))
    goto not_available;

  wrapper = JS_NewObjectClass (ctx,
      resinjs_get_parent_module (core)->user_time_sampler_class);
  JS_SetOpaque (wrapper, sampler);

  return wrapper;

not_available:
  {
    g_object_unref (sampler);

    return _resin_quick_throw_literal (ctx, "not available on the current OS");
  }
}

RESINJS_DEFINE_CONSTRUCTOR (resinjs_malloc_count_sampler_construct)
{
  JSValue wrapper;
  ResinHeapApiList * apis;
  ResinSampler * sampler;

  apis = resin_process_find_heap_apis ();
  sampler = resin_malloc_count_sampler_new_with_heap_apis (apis);
  resin_heap_api_list_free (apis);

  wrapper = JS_NewObjectClass (ctx,
      resinjs_get_parent_module (core)->malloc_count_sampler_class);
  JS_SetOpaque (wrapper, sampler);

  return wrapper;
}

RESINJS_DEFINE_CONSTRUCTOR (resinjs_call_count_sampler_construct)
{
  JSValue result = JS_EXCEPTION;
  JSValue functions_val;
  guint n, i;
  gpointer * functions = NULL;
  JSValue element = JS_NULL;
  JSValue wrapper;
  ResinSampler * sampler;

  if (!_resin_quick_args_parse (args, "A", &functions_val))
    return JS_EXCEPTION;

  if (!_resin_quick_array_get_length (ctx, functions_val, core, &n))
    return JS_EXCEPTION;

  functions = g_new (gpointer, n);

  for (i = 0; i != n; i++)
  {
    element = JS_GetPropertyUint32 (ctx, functions_val, i);
    if (JS_IsException (element))
      goto beach;

    if (!_resin_quick_native_pointer_get (ctx, element, core, &functions[i]))
      goto expected_array_of_pointers;

    JS_FreeValue (ctx, element);
    element = JS_NULL;
  }

  wrapper = JS_NewObjectClass (ctx,
      resinjs_get_parent_module (core)->call_count_sampler_class);
  sampler = resin_call_count_sampler_newv (functions, n);
  JS_SetOpaque (wrapper, sampler);

  result = wrapper;
  goto beach;

expected_array_of_pointers:
  {
    _resin_quick_throw_literal (ctx, "expected an array of NativePointer values");
    goto beach;
  }
beach:
  {
    JS_FreeValue (ctx, element);
    g_free (functions);

    return result;
  }
}
