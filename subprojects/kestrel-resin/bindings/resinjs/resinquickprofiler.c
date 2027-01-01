/*
 * Copyright (C) 2025 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#include "resinquickprofiler.h"

#include "resinquickmacros.h"

typedef struct _ResinQuickProfilerValue ResinQuickProfilerValue;
typedef struct _ResinQuickWorstCaseInspector ResinQuickWorstCaseInspector;

struct _ResinQuickProfilerValue
{
  ResinProfiler * handle;
  GHashTable * inspectors;

  ResinQuickProfiler * parent;
};

struct _ResinQuickWorstCaseInspector
{
  JSValue callback;

  ResinQuickProfilerValue * profiler;
};

RESINJS_DECLARE_CONSTRUCTOR (resinjs_profiler_construct)
RESINJS_DECLARE_FINALIZER (resinjs_profiler_finalize)
RESINJS_DECLARE_GC_MARKER (resinjs_profiler_gc_mark)
RESINJS_DECLARE_FUNCTION (resinjs_profiler_instrument)
RESINJS_DECLARE_FUNCTION (resinjs_profiler_generate_report)

static void resin_quick_worst_case_inspector_free (
    ResinQuickWorstCaseInspector * inspector);
static void resin_quick_worst_case_inspector_inspect (ResinInvocationContext * ic,
    gchar * output_buf, guint output_buf_len, gpointer user_data);

static const JSClassDef resinjs_profiler_def =
{
  .class_name = "Profiler",
  .finalizer = resinjs_profiler_finalize,
  .gc_mark = resinjs_profiler_gc_mark,
};

static const JSCFunctionListEntry resinjs_profiler_functions[] =
{
  JS_CFUNC_DEF ("instrument", 0, resinjs_profiler_instrument),
  JS_CFUNC_DEF ("generateReport", 0, resinjs_profiler_generate_report),
};

void
_resin_quick_profiler_init (ResinQuickProfiler * self,
                          JSValue ns,
                          ResinQuickSampler * sampler,
                          ResinQuickInterceptor * interceptor,
                          ResinQuickCore * core)
{
  JSContext * ctx = core->ctx;
  JSValue proto, ctor;

  self->sampler = sampler;
  self->interceptor = interceptor;
  self->core = core;

  _resin_quick_core_store_module_data (core, "profiler", self);

  _resin_quick_create_class (ctx, &resinjs_profiler_def, core,
      &self->profiler_class, &proto);
  ctor = JS_NewCFunction2 (ctx, resinjs_profiler_construct,
      resinjs_profiler_def.class_name, 0, JS_CFUNC_constructor, 0);
  JS_SetConstructor (ctx, ctor, proto);
  JS_SetPropertyFunctionList (ctx, proto, resinjs_profiler_functions,
      G_N_ELEMENTS (resinjs_profiler_functions));
  JS_DefinePropertyValueStr (ctx, ns, resinjs_profiler_def.class_name, ctor,
      JS_PROP_C_W_E);
}

void
_resin_quick_profiler_dispose (ResinQuickProfiler * self)
{
}

void
_resin_quick_profiler_finalize (ResinQuickProfiler * self)
{
}

static ResinQuickProfiler *
resinjs_get_parent_module (ResinQuickCore * core)
{
  return _resin_quick_core_load_module_data (core, "profiler");
}

gboolean
_resin_quick_profiler_get (JSContext * ctx,
                         JSValue val,
                         ResinQuickProfiler * parent,
                         ResinQuickProfilerValue ** profiler)
{
  return _resin_quick_unwrap (ctx, val, parent->profiler_class, parent->core,
      (gpointer *) profiler);
}

RESINJS_DEFINE_CONSTRUCTOR (resinjs_profiler_construct)
{
  JSValue wrapper = JS_NULL;
  ResinQuickProfiler * parent;
  JSValue proto;
  ResinQuickProfilerValue * profiler;

  parent = resinjs_get_parent_module (core);

  proto = JS_GetProperty (ctx, new_target,
      RESIN_QUICK_CORE_ATOM (core, prototype));
  wrapper = JS_NewObjectProtoClass (ctx, proto, parent->profiler_class);
  JS_FreeValue (ctx, proto);
  if (JS_IsException (wrapper))
    goto propagate_exception;

  profiler = g_slice_new (ResinQuickProfilerValue);
  profiler->handle = resin_profiler_new ();
  profiler->inspectors = g_hash_table_new (NULL, NULL);
  profiler->parent = parent;

  JS_SetOpaque (wrapper, profiler);

  return wrapper;

propagate_exception:
  {
    JS_FreeValue (ctx, wrapper);

    return JS_EXCEPTION;
  }
}

RESINJS_DEFINE_FINALIZER (resinjs_profiler_finalize)
{
  ResinQuickProfilerValue * profiler;

  profiler = JS_GetOpaque (val, resinjs_get_parent_module (core)->profiler_class);

  g_object_unref (profiler->handle);
  g_hash_table_unref (profiler->inspectors);

  g_slice_free (ResinQuickProfilerValue, profiler);
}

RESINJS_DEFINE_GC_MARKER (resinjs_profiler_gc_mark)
{
  ResinQuickProfilerValue * self;
  GHashTableIter iter;
  ResinQuickWorstCaseInspector * inspector;

  self = JS_GetOpaque (val, resinjs_get_parent_module (core)->profiler_class);

  g_hash_table_iter_init (&iter, self->inspectors);
  while (g_hash_table_iter_next (&iter, (gpointer *) &inspector, NULL))
    JS_MarkValue (rt, inspector->callback, mark_func);
}

RESINJS_DEFINE_FUNCTION (resinjs_profiler_instrument)
{
  ResinQuickProfiler * parent;
  ResinQuickProfilerValue * self;
  gpointer function_address;
  JSValue sampler_val, describe;
  ResinSampler * sampler;

  parent = resinjs_get_parent_module (core);

  if (!_resin_quick_profiler_get (ctx, this_val, parent, &self))
    return JS_EXCEPTION;

  describe = JS_NULL;
  if (!_resin_quick_args_parse (args, "pO|F{describe?}", &function_address,
        &sampler_val, &describe))
    return JS_EXCEPTION;

  if (!_resin_quick_sampler_get (ctx, sampler_val, parent->sampler, &sampler))
    return JS_EXCEPTION;

  if (!JS_IsNull (describe))
  {
    ResinQuickWorstCaseInspector * inspector;

    inspector = g_slice_new (ResinQuickWorstCaseInspector);
    inspector->callback = JS_DupValue (ctx, describe);
    inspector->profiler = self;

    g_hash_table_add (self->inspectors, inspector);

    resin_profiler_instrument_function_with_inspector (self->handle,
        function_address, sampler, resin_quick_worst_case_inspector_inspect,
        inspector, (GDestroyNotify) resin_quick_worst_case_inspector_free);
  }
  else
  {
    resin_profiler_instrument_function (self->handle, function_address, sampler);
  }

  return JS_UNDEFINED;
}

RESINJS_DEFINE_FUNCTION (resinjs_profiler_generate_report)
{
  JSValue result;
  ResinQuickProfilerValue * self;
  ResinProfileReport * report;
  gchar * xml;

  if (!_resin_quick_profiler_get (ctx, this_val, resinjs_get_parent_module (core),
        &self))
    return JS_EXCEPTION;

  report = resin_profiler_generate_report (self->handle);

  xml = resin_profile_report_emit_xml (report);
  result = JS_NewString (ctx, xml);
  g_free (xml);

  g_object_unref (report);

  return result;
}

static void
resin_quick_worst_case_inspector_free (ResinQuickWorstCaseInspector * inspector)
{
  ResinQuickProfilerValue * profiler = inspector->profiler;

  g_hash_table_remove (profiler->inspectors, inspector);

  JS_FreeValue (profiler->parent->core->ctx, inspector->callback);

  g_slice_free (ResinQuickWorstCaseInspector, inspector);
}

static void
resin_quick_worst_case_inspector_inspect (ResinInvocationContext * ic,
                                        gchar * output_buf,
                                        guint output_buf_len,
                                        gpointer user_data)
{
  ResinQuickWorstCaseInspector * self = user_data;
  ResinQuickProfiler * parent = self->profiler->parent;
  ResinQuickInterceptor * interceptor = parent->interceptor;
  ResinQuickCore * core = parent->core;
  JSContext * ctx = core->ctx;
  ResinQuickScope scope;
  ResinQuickInvocationContext * jic;
  ResinQuickInvocationArgs * args;
  JSValue result;

  _resin_quick_scope_enter (&scope, core);

  jic = _resin_quick_interceptor_obtain_invocation_context (interceptor);
  _resin_quick_invocation_context_reset (jic, ic);

  args = _resin_quick_interceptor_obtain_invocation_args (interceptor);
  _resin_quick_invocation_args_reset (args, ic);

  result = _resin_quick_scope_call (&scope, self->callback, jic->wrapper, 1,
      &args->wrapper);
  if (!JS_IsException (result))
  {
    if (JS_IsString (result))
    {
      const char * str = JS_ToCString (ctx, result);
      g_strlcpy (output_buf, str, output_buf_len);
      JS_FreeCString (ctx, str);
    }
    else
    {
      _resin_quick_throw_literal (ctx, "describe() must return a string");
      _resin_quick_scope_catch_and_emit (&scope);
    }

    JS_FreeValue (ctx, result);
  }

  _resin_quick_invocation_args_reset (args, NULL);
  _resin_quick_interceptor_release_invocation_args (interceptor, args);

  _resin_quick_invocation_context_reset (jic, NULL);
  _resin_quick_interceptor_release_invocation_context (interceptor, jic);

  _resin_quick_scope_leave (&scope);
}
