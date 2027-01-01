/*
 * Copyright (C) 2020-2025 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 * Copyright (C) 2024 DaVinci <nstefanclaudel13@gmail.com>
 * Copyright (C) 2024 Håvard Sørbø <havard@hsorbo.no>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#include "resinquickthread.h"

#include "resinquickmacros.h"

enum _ResinBacktracerType
{
  RESIN_BACKTRACER_ACCURATE = 1,
  RESIN_BACKTRACER_FUZZY = 2
};

RESINJS_DECLARE_FUNCTION (resinjs_thread_backtrace)
RESINJS_DECLARE_FUNCTION (resinjs_thread_sleep)

RESINJS_DECLARE_CONSTRUCTOR (resinjs_thread_construct)
RESINJS_DECLARE_FUNCTION (resinjs_thread_set_hardware_breakpoint)
RESINJS_DECLARE_FUNCTION (resinjs_thread_unset_hardware_breakpoint)
RESINJS_DECLARE_FUNCTION (resinjs_thread_set_hardware_watchpoint)
RESINJS_DECLARE_FUNCTION (resinjs_thread_unset_hardware_watchpoint)

static const JSClassDef resinjs_thread_def =
{
  .class_name = "Thread",
};

static const JSCFunctionListEntry resinjs_thread_module_entries[] =
{
  JS_CFUNC_DEF ("_backtrace", 0, resinjs_thread_backtrace),
  JS_CFUNC_DEF ("sleep", 0, resinjs_thread_sleep),
};

static const JSCFunctionListEntry resinjs_thread_entries[] =
{
  JS_CFUNC_DEF ("setHardwareBreakpoint", 0,
      resinjs_thread_set_hardware_breakpoint),
  JS_CFUNC_DEF ("unsetHardwareBreakpoint", 0,
      resinjs_thread_unset_hardware_breakpoint),
  JS_CFUNC_DEF ("setHardwareWatchpoint", 0,
      resinjs_thread_set_hardware_watchpoint),
  JS_CFUNC_DEF ("unsetHardwareWatchpoint", 0,
      resinjs_thread_unset_hardware_watchpoint),
};

static const JSCFunctionListEntry resinjs_backtracer_entries[] =
{
  JS_PROP_INT32_DEF ("ACCURATE", RESIN_BACKTRACER_ACCURATE, JS_PROP_C_W_E),
  JS_PROP_INT32_DEF ("FUZZY", RESIN_BACKTRACER_FUZZY, JS_PROP_C_W_E),
};

void
_resin_quick_thread_init (ResinQuickThread * self,
                        JSValue ns,
                        ResinQuickCore * core)
{
  JSContext * ctx = core->ctx;
  JSValue obj, proto, ctor;

  self->core = core;

  _resin_quick_core_store_module_data (core, "thread", self);

  _resin_quick_create_class (ctx, &resinjs_thread_def, core, &self->thread_class,
      &proto);
  ctor = JS_NewCFunction2 (ctx, resinjs_thread_construct,
      resinjs_thread_def.class_name, 0, JS_CFUNC_constructor, 0);
  JS_SetConstructor (ctx, ctor, proto);
  JS_SetPropertyFunctionList (ctx, ctor, resinjs_thread_module_entries,
      G_N_ELEMENTS (resinjs_thread_module_entries));
  JS_SetPropertyFunctionList (ctx, proto, resinjs_thread_entries,
      G_N_ELEMENTS (resinjs_thread_entries));
  JS_DefinePropertyValueStr (ctx, ns, resinjs_thread_def.class_name, ctor,
      JS_PROP_C_W_E);

  obj = JS_NewObject (ctx);
  JS_SetPropertyFunctionList (ctx, obj, resinjs_backtracer_entries,
      G_N_ELEMENTS (resinjs_backtracer_entries));
  JS_DefinePropertyValueStr (ctx, ns, "Backtracer", obj, JS_PROP_C_W_E);
}

void
_resin_quick_thread_dispose (ResinQuickThread * self)
{
}

void
_resin_quick_thread_finalize (ResinQuickThread * self)
{
  g_clear_pointer (&self->accurate_backtracer, g_object_unref);
  g_clear_pointer (&self->fuzzy_backtracer, g_object_unref);
}

static ResinQuickThread *
resinjs_get_parent_module (ResinQuickCore * core)
{
  return _resin_quick_core_load_module_data (core, "thread");
}

RESINJS_DEFINE_FUNCTION (resinjs_thread_backtrace)
{
  JSValue result;
  ResinQuickThread * self;
  ResinCpuContext * cpu_context;
  gint type;
  guint limit;
  ResinBacktracer * backtracer;
  ResinReturnAddressArray ret_addrs;
  guint i;

  self = resinjs_get_parent_module (core);

  if (!_resin_quick_args_parse (args, "C?iu", &cpu_context, &type, &limit))
    return JS_EXCEPTION;

  if (type != RESIN_BACKTRACER_ACCURATE && type != RESIN_BACKTRACER_FUZZY)
    goto invalid_type;

  if (type == RESIN_BACKTRACER_ACCURATE)
  {
    if (self->accurate_backtracer == NULL)
      self->accurate_backtracer = resin_backtracer_make_accurate ();
    backtracer = self->accurate_backtracer;
  }
  else
  {
    if (self->fuzzy_backtracer == NULL)
      self->fuzzy_backtracer = resin_backtracer_make_fuzzy ();
    backtracer = self->fuzzy_backtracer;
  }
  if (backtracer == NULL)
    goto not_available;

  if (limit != 0)
  {
    resin_backtracer_generate_with_limit (backtracer, cpu_context, &ret_addrs,
        limit);
  }
  else
  {
    resin_backtracer_generate (backtracer, cpu_context, &ret_addrs);
  }

  result = JS_NewArray (ctx);

  for (i = 0; i != ret_addrs.len; i++)
  {
    JS_DefinePropertyValueUint32 (ctx, result, i,
        _resin_quick_native_pointer_new (ctx, ret_addrs.items[i], core),
        JS_PROP_C_W_E);
  }

  return result;

invalid_type:
  {
    return _resin_quick_throw_literal (ctx, "invalid backtracer enum value");
  }
not_available:
  {
    return _resin_quick_throw_literal (ctx, (type == RESIN_BACKTRACER_ACCURATE)
        ? "backtracer not yet available for this platform; "
        "please try Thread.backtrace(context, Backtracer.FUZZY)"
        : "backtracer not yet available for this platform; "
        "please try Thread.backtrace(context, Backtracer.ACCURATE)");
  }
}

RESINJS_DEFINE_FUNCTION (resinjs_thread_sleep)
{
  ResinQuickScope scope = RESIN_QUICK_SCOPE_INIT (core);
  gdouble delay;

  if (!_resin_quick_args_parse (args, "n", &delay))
    return JS_EXCEPTION;

  if (delay < 0)
    return JS_UNDEFINED;

  _resin_quick_scope_suspend (&scope);

  g_usleep ((gulong) (delay * G_USEC_PER_SEC));

  _resin_quick_scope_resume (&scope);

  return JS_UNDEFINED;
}

JSValue
_resin_quick_thread_new (JSContext * ctx,
                       const ResinThreadDetails * details,
                       ResinQuickThread * parent)
{
  ResinQuickCore * core = parent->core;
  JSValue thread;

  thread = JS_NewObjectClass (ctx, parent->thread_class);

  JS_SetOpaque (thread, GSIZE_TO_POINTER (details->id));

  JS_DefinePropertyValue (ctx, thread,
      RESIN_QUICK_CORE_ATOM (core, id),
      JS_NewInt64 (ctx, details->id),
      JS_PROP_C_W_E);

  if ((details->flags & RESIN_THREAD_FLAGS_NAME) != 0)
  {
    JS_DefinePropertyValue (ctx, thread,
        RESIN_QUICK_CORE_ATOM (core, name),
        JS_NewString (ctx, details->name),
        JS_PROP_C_W_E);
  }

  if ((details->flags & RESIN_THREAD_FLAGS_STATE) != 0)
  {
    JS_DefinePropertyValue (ctx, thread,
        RESIN_QUICK_CORE_ATOM (core, state),
        _resin_quick_thread_state_new (ctx, details->state),
        JS_PROP_C_W_E);
  }

  if ((details->flags & RESIN_THREAD_FLAGS_CPU_CONTEXT) != 0)
  {
    JS_DefinePropertyValue (ctx, thread,
        RESIN_QUICK_CORE_ATOM (core, context),
        _resin_quick_cpu_context_new (ctx,
          (ResinCpuContext *) &details->cpu_context, RESIN_CPU_CONTEXT_READONLY,
          core, NULL),
        JS_PROP_C_W_E);
  }

  if ((details->flags & (RESIN_THREAD_FLAGS_ENTRYPOINT_ROUTINE |
          RESIN_THREAD_FLAGS_ENTRYPOINT_PARAMETER)) != 0)
  {
    const ResinThreadEntrypoint * ep = &details->entrypoint;
    JSValue obj;

    obj = JS_NewObject (ctx);
    if ((details->flags & RESIN_THREAD_FLAGS_ENTRYPOINT_ROUTINE) != 0)
    {
      JS_DefinePropertyValue (ctx, obj,
          RESIN_QUICK_CORE_ATOM (core, routine),
          _resin_quick_native_pointer_new (ctx, GSIZE_TO_POINTER (ep->routine),
            core),
          JS_PROP_C_W_E);
    }
    if ((details->flags & RESIN_THREAD_FLAGS_ENTRYPOINT_PARAMETER) != 0)
    {
      JS_DefinePropertyValue (ctx, obj,
          RESIN_QUICK_CORE_ATOM (core, parameter),
          _resin_quick_native_pointer_new (ctx, GSIZE_TO_POINTER (ep->parameter),
            core),
          JS_PROP_C_W_E);
    }

    JS_DefinePropertyValue (ctx, thread, RESIN_QUICK_CORE_ATOM (core, entrypoint),
        obj, JS_PROP_C_W_E);
  }

  return thread;
}

static gboolean
resin_thread_get (JSContext * ctx,
                JSValueConst val,
                ResinQuickCore * core,
                ResinThreadId * thread_id)
{
  return _resin_quick_unwrap (ctx, val,
      resinjs_get_parent_module (core)->thread_class, core,
      (gpointer *) thread_id);
}

RESINJS_DEFINE_CONSTRUCTOR (resinjs_thread_construct)
{
  JSValue wrapper = JS_NULL;
  ResinThreadId thread_id;
  JSValue proto;

  if (!_resin_quick_args_parse (args, "Z", &thread_id))
    return JS_EXCEPTION;

  proto = JS_GetProperty (ctx, new_target,
      RESIN_QUICK_CORE_ATOM (core, prototype));
  wrapper = JS_NewObjectProtoClass (ctx, proto,
      resinjs_get_parent_module (core)->thread_class);
  JS_FreeValue (ctx, proto);
  if (JS_IsException (wrapper))
    return JS_EXCEPTION;

  JS_SetOpaque (wrapper, GSIZE_TO_POINTER (thread_id));

  return wrapper;
}

RESINJS_DEFINE_FUNCTION (resinjs_thread_set_hardware_breakpoint)
{
  ResinThreadId thread_id;
  guint breakpoint_id;
  gpointer address;
  GError * error;

  if (!resin_thread_get (ctx, this_val, core, &thread_id))
    return JS_EXCEPTION;

  if (!_resin_quick_args_parse (args, "up", &breakpoint_id, &address))
    return JS_EXCEPTION;

  error = NULL;
  resin_thread_set_hardware_breakpoint (thread_id, breakpoint_id,
      RESIN_ADDRESS (address), &error);
  if (error != NULL)
    return _resin_quick_throw_error (ctx, &error);

  return JS_UNDEFINED;
}

RESINJS_DEFINE_FUNCTION (resinjs_thread_unset_hardware_breakpoint)
{
  ResinThreadId thread_id;
  guint breakpoint_id;
  GError * error;

  if (!resin_thread_get (ctx, this_val, core, &thread_id))
    return JS_EXCEPTION;

  if (!_resin_quick_args_parse (args, "u", &breakpoint_id))
    return JS_EXCEPTION;

  error = NULL;
  resin_thread_unset_hardware_breakpoint (thread_id, breakpoint_id, &error);
  if (error != NULL)
    return _resin_quick_throw_error (ctx, &error);

  return JS_UNDEFINED;
}

RESINJS_DEFINE_FUNCTION (resinjs_thread_set_hardware_watchpoint)
{
  ResinThreadId thread_id;
  guint watchpoint_id;
  gpointer address;
  gsize size;
  const gchar * conditions_str;
  ResinWatchConditions conditions;
  const gchar * ch;
  GError * error;

  if (!resin_thread_get (ctx, this_val, core, &thread_id))
    return JS_EXCEPTION;

  if (!_resin_quick_args_parse (args, "upZs", &watchpoint_id, &address, &size,
        &conditions_str))
    return JS_EXCEPTION;

  conditions = 0;
  for (ch = conditions_str; *ch != '\0'; ch++)
  {
    switch (*ch)
    {
      case 'r':
        conditions |= RESIN_WATCH_READ;
        break;
      case 'w':
        conditions |= RESIN_WATCH_WRITE;
        break;
      default:
        goto invalid_conditions;
    }
  }
  if (conditions == 0)
    goto invalid_conditions;

  error = NULL;
  resin_thread_set_hardware_watchpoint (thread_id, watchpoint_id,
      RESIN_ADDRESS (address), size, conditions, &error);
  if (error != NULL)
    return _resin_quick_throw_error (ctx, &error);

  return JS_UNDEFINED;

invalid_conditions:
  {
    _resin_quick_throw_literal (ctx,
        "expected a string specifying watch conditions, e.g. 'rw'");
    return JS_EXCEPTION;
  }
}

RESINJS_DEFINE_FUNCTION (resinjs_thread_unset_hardware_watchpoint)
{
  ResinThreadId thread_id;
  guint watchpoint_id;
  GError * error;

  if (!resin_thread_get (ctx, this_val, core, &thread_id))
    return JS_EXCEPTION;

  if (!_resin_quick_args_parse (args, "u", &watchpoint_id))
    return JS_EXCEPTION;

  error = NULL;
  resin_thread_unset_hardware_watchpoint (thread_id, watchpoint_id, &error);
  if (error != NULL)
    return _resin_quick_throw_error (ctx, &error);

  return JS_UNDEFINED;
}
