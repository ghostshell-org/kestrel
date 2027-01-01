/*
 * Copyright (C) 2020-2026 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#include "resinquickinterceptor.h"

#include "resinquickcodewriter.h"
#include "resinquickmacros.h"

#define RESIN_QUICK_TYPE_INVOCATION_LISTENER \
    (resin_quick_invocation_listener_get_type ())
#define RESIN_QUICK_TYPE_JS_CALL_LISTENER \
    (resin_quick_js_call_listener_get_type ())
#define RESIN_QUICK_TYPE_JS_PROBE_LISTENER \
    (resin_quick_js_probe_listener_get_type ())
#define RESIN_QUICK_TYPE_C_CALL_LISTENER \
    (resin_quick_c_call_listener_get_type ())
#define RESIN_QUICK_TYPE_C_PROBE_LISTENER \
    (resin_quick_c_probe_listener_get_type ())

#define RESIN_QUICK_INVOCATION_LISTENER(obj) \
    G_TYPE_CHECK_INSTANCE_CAST (obj, RESIN_QUICK_TYPE_INVOCATION_LISTENER, \
        ResinQuickInvocationListener)
#define RESIN_QUICK_JS_CALL_LISTENER(obj) \
    G_TYPE_CHECK_INSTANCE_CAST (obj, RESIN_QUICK_TYPE_JS_CALL_LISTENER, \
        ResinQuickJSCallListener)
#define RESIN_QUICK_JS_PROBE_LISTENER(obj) \
    G_TYPE_CHECK_INSTANCE_CAST (obj, RESIN_QUICK_TYPE_JS_PROBE_LISTENER, \
        ResinQuickJSProbeListener)
#define RESIN_QUICK_C_CALL_LISTENER(obj) \
    G_TYPE_CHECK_INSTANCE_CAST (obj, RESIN_QUICK_TYPE_C_CALL_LISTENER, \
        ResinQuickCCallListener)
#define RESIN_QUICK_C_PROBE_LISTENER(obj) \
    G_TYPE_CHECK_INSTANCE_CAST (obj, RESIN_QUICK_TYPE_C_PROBE_LISTENER, \
        ResinQuickCProbeListener)

#define RESIN_QUICK_INVOCATION_LISTENER_CAST(obj) \
    ((ResinQuickInvocationListener *) (obj))
#define RESIN_QUICK_JS_CALL_LISTENER_CAST(obj) \
    ((ResinQuickJSCallListener *) (obj))
#define RESIN_QUICK_JS_PROBE_LISTENER_CAST(obj) \
    ((ResinQuickJSProbeListener *) (obj))
#define RESIN_QUICK_C_CALL_LISTENER_CAST(obj) \
    ((ResinQuickCCallListener *) (obj))
#define RESIN_QUICK_C_PROBE_LISTENER_CAST(obj) \
    ((ResinQuickCProbeListener *) (obj))

typedef struct _ResinQuickInvocationListener ResinQuickInvocationListener;
typedef struct _ResinQuickInvocationListenerClass ResinQuickInvocationListenerClass;
typedef struct _ResinQuickJSCallListener ResinQuickJSCallListener;
typedef struct _ResinQuickJSCallListenerClass ResinQuickJSCallListenerClass;
typedef struct _ResinQuickJSProbeListener ResinQuickJSProbeListener;
typedef struct _ResinQuickJSProbeListenerClass ResinQuickJSProbeListenerClass;
typedef struct _ResinQuickCCallListener ResinQuickCCallListener;
typedef struct _ResinQuickCCallListenerClass ResinQuickCCallListenerClass;
typedef struct _ResinQuickCProbeListener ResinQuickCProbeListener;
typedef struct _ResinQuickCProbeListenerClass ResinQuickCProbeListenerClass;
typedef struct _ResinQuickInvocationState ResinQuickInvocationState;
typedef struct _ResinQuickReplaceEntry ResinQuickReplaceEntry;
typedef struct _ResinQuickRedirectClosure ResinQuickRedirectClosure;

typedef void (* ResinQuickCHook) (ResinInvocationContext * ic);

struct _ResinQuickRedirectClosure
{
  ResinQuickInterceptor * parent;
  JSValue callback;
};

struct _ResinQuickInvocationListener
{
  GObject object;

  JSValue wrapper;

  ResinQuickInterceptor * parent;
};

struct _ResinQuickInvocationListenerClass
{
  GObjectClass object_class;
};

struct _ResinQuickJSCallListener
{
  ResinQuickInvocationListener listener;

  JSValue on_enter;
  JSValue on_leave;
};

struct _ResinQuickJSCallListenerClass
{
  ResinQuickInvocationListenerClass listener_class;
};

struct _ResinQuickJSProbeListener
{
  ResinQuickInvocationListener listener;

  JSValue on_hit;
};

struct _ResinQuickJSProbeListenerClass
{
  ResinQuickInvocationListenerClass listener_class;
};

struct _ResinQuickCCallListener
{
  ResinQuickInvocationListener listener;

  ResinQuickCHook on_enter;
  ResinQuickCHook on_leave;
};

struct _ResinQuickCCallListenerClass
{
  ResinQuickInvocationListenerClass listener_class;
};

struct _ResinQuickCProbeListener
{
  ResinQuickInvocationListener listener;

  ResinQuickCHook on_hit;
};

struct _ResinQuickCProbeListenerClass
{
  ResinQuickInvocationListenerClass listener_class;
};

struct _ResinQuickInvocationState
{
  ResinQuickInvocationContext * jic;
};

struct _ResinQuickInvocationRetval
{
  ResinQuickNativePointer native_pointer;

  JSValue wrapper;
  ResinInvocationContext * ic;
  JSContext * ctx;
};

struct _ResinQuickReplaceEntry
{
  ResinInterceptor * interceptor;
  gpointer target;
  JSValue replacement;
  JSContext * ctx;
};

static gboolean resin_quick_interceptor_on_flush_timer_tick (
    ResinQuickInterceptor * self);

RESINJS_DECLARE_GETTER (resinjs_interceptor_get_defaults)
RESINJS_DECLARE_SETTER (resinjs_interceptor_set_defaults)
RESINJS_DECLARE_FUNCTION (resinjs_interceptor_attach)
static void resin_quick_invocation_listener_destroy (
    ResinQuickInvocationListener * listener);
static void resin_quick_interceptor_detach (ResinQuickInterceptor * self,
    ResinQuickInvocationListener * listener);
RESINJS_DECLARE_FUNCTION (resinjs_interceptor_detach_all)
RESINJS_DECLARE_FUNCTION (resinjs_interceptor_replace)
RESINJS_DECLARE_FUNCTION (resinjs_interceptor_replace_fast)
static gboolean resin_quick_interceptor_parse_target (JSContext * ctx,
    JSValueConst value, ResinQuickCore * core, gpointer * target,
    ResinInterceptorOptions * instrumentation);
static gboolean resin_quick_interceptor_parse_options (JSContext * ctx,
    JSValueConst value, ResinQuickInterceptor * self,
    ResinInterceptorOptions * instrumentation);
static void resin_quick_interceptor_clear_redirect (
    ResinInterceptorOptions * instrumentation);
static ResinRedirectWriteResult resin_quick_interceptor_emit_redirect (
    const ResinRedirectWriteDetails * details, gpointer user_data);
static void resin_quick_redirect_closure_free (gpointer data);
static gboolean resin_quick_listener_callback_get (JSContext * ctx,
    JSValueConst obj, const gchar * name, ResinQuickCore * core,
    JSValue * js_func, ResinQuickCHook * c_func);
static void resin_quick_add_replace_entry (ResinQuickInterceptor * self,
    gpointer target, JSValue replacement_value);
static JSValue resin_quick_handle_replace_ret (JSContext * ctx, gpointer target,
    ResinReplaceReturn replace_ret);
static void resin_quick_replace_entry_revert_and_free (
    ResinQuickReplaceEntry * entry);
RESINJS_DECLARE_FUNCTION (resinjs_interceptor_revert)
RESINJS_DECLARE_FUNCTION (resinjs_interceptor_flush)

RESINJS_DECLARE_FUNCTION (resinjs_invocation_listener_detach)
static void resin_quick_invocation_listener_dispose (GObject * object);
static void resin_quick_invocation_listener_release_wrapper (
    ResinQuickInvocationListener * self, JSContext * ctx);
G_DEFINE_TYPE_EXTENDED (ResinQuickInvocationListener,
                        resin_quick_invocation_listener,
                        G_TYPE_OBJECT,
                        G_TYPE_FLAG_ABSTRACT,
                        {})

static void resin_quick_js_call_listener_iface_init (gpointer g_iface,
    gpointer iface_data);
static void resin_quick_js_call_listener_dispose (GObject * object);
static void resin_quick_js_call_listener_on_enter (
    ResinInvocationListener * listener, ResinInvocationContext * ic);
static void resin_quick_js_call_listener_on_leave (
    ResinInvocationListener * listener, ResinInvocationContext * ic);
G_DEFINE_TYPE_EXTENDED (ResinQuickJSCallListener,
                        resin_quick_js_call_listener,
                        RESIN_QUICK_TYPE_INVOCATION_LISTENER,
                        0,
                        G_IMPLEMENT_INTERFACE (RESIN_TYPE_INVOCATION_LISTENER,
                            resin_quick_js_call_listener_iface_init))

static void resin_quick_js_probe_listener_iface_init (gpointer g_iface,
    gpointer iface_data);
static void resin_quick_js_probe_listener_dispose (GObject * object);
static void resin_quick_js_probe_listener_on_enter (
    ResinInvocationListener * listener, ResinInvocationContext * ic);
G_DEFINE_TYPE_EXTENDED (ResinQuickJSProbeListener,
                        resin_quick_js_probe_listener,
                        RESIN_QUICK_TYPE_INVOCATION_LISTENER,
                        0,
                        G_IMPLEMENT_INTERFACE (RESIN_TYPE_INVOCATION_LISTENER,
                            resin_quick_js_probe_listener_iface_init))

static void resin_quick_c_call_listener_iface_init (gpointer g_iface,
    gpointer iface_data);
static void resin_quick_c_call_listener_dispose (GObject * object);
static void resin_quick_c_call_listener_on_enter (
    ResinInvocationListener * listener, ResinInvocationContext * ic);
static void resin_quick_c_call_listener_on_leave (
    ResinInvocationListener * listener, ResinInvocationContext * ic);
G_DEFINE_TYPE_EXTENDED (ResinQuickCCallListener,
                        resin_quick_c_call_listener,
                        RESIN_QUICK_TYPE_INVOCATION_LISTENER,
                        0,
                        G_IMPLEMENT_INTERFACE (RESIN_TYPE_INVOCATION_LISTENER,
                            resin_quick_c_call_listener_iface_init))

static void resin_quick_c_probe_listener_iface_init (gpointer g_iface,
    gpointer iface_data);
static void resin_quick_c_probe_listener_dispose (GObject * object);
static void resin_quick_c_probe_listener_on_enter (
    ResinInvocationListener * listener, ResinInvocationContext * ic);
G_DEFINE_TYPE_EXTENDED (ResinQuickCProbeListener,
                        resin_quick_c_probe_listener,
                        RESIN_QUICK_TYPE_INVOCATION_LISTENER,
                        0,
                        G_IMPLEMENT_INTERFACE (RESIN_TYPE_INVOCATION_LISTENER,
                            resin_quick_c_probe_listener_iface_init))

static JSValue resin_quick_invocation_context_new (ResinQuickInterceptor * parent,
    ResinQuickInvocationContext ** context);
static void resin_quick_invocation_context_release (
    ResinQuickInvocationContext * self);
static gboolean resin_quick_invocation_context_is_dirty (
    ResinQuickInvocationContext * self);
RESINJS_DECLARE_FINALIZER (resinjs_invocation_context_finalize)
RESINJS_DECLARE_GETTER (resinjs_invocation_context_get_return_address)
RESINJS_DECLARE_GETTER (resinjs_invocation_context_get_cpu_context)
RESINJS_DECLARE_GETTER (resinjs_invocation_context_get_system_error)
RESINJS_DECLARE_SETTER (resinjs_invocation_context_set_system_error)
RESINJS_DECLARE_GETTER (resinjs_invocation_context_get_thread_id)
RESINJS_DECLARE_GETTER (resinjs_invocation_context_get_depth)

static JSValue resin_quick_invocation_args_new (ResinQuickInterceptor * parent,
    ResinQuickInvocationArgs ** args);
static void resin_quick_invocation_args_release (ResinQuickInvocationArgs * self);
RESINJS_DECLARE_FINALIZER (resinjs_invocation_args_finalize)
static JSValue resinjs_invocation_args_get_property (JSContext * ctx,
    JSValueConst obj, JSAtom atom, JSValueConst receiver);
static int resinjs_invocation_args_set_property (JSContext * ctx,
    JSValueConst obj, JSAtom atom, JSValueConst value, JSValueConst receiver,
    int flags);

static JSValue resin_quick_invocation_retval_new (ResinQuickInterceptor * parent,
    ResinQuickInvocationRetval ** retval);
static void resin_quick_invocation_retval_release (
    ResinQuickInvocationRetval * self);
static void resin_quick_invocation_retval_reset (
    ResinQuickInvocationRetval * self, ResinInvocationContext * ic);
RESINJS_DECLARE_FINALIZER (resinjs_invocation_retval_finalize)
RESINJS_DECLARE_FUNCTION (resinjs_invocation_retval_replace)

static void resin_quick_interceptor_check_invocation_context (
    ResinQuickInterceptor * self, ResinQuickInvocationContext * jic,
    gboolean * jic_is_dirty);
static ResinQuickInvocationRetval *
    resin_quick_interceptor_obtain_invocation_retval (ResinQuickInterceptor * self);
static void resin_quick_interceptor_release_invocation_retval (
    ResinQuickInterceptor * self, ResinQuickInvocationRetval * retval);

static const JSCFunctionListEntry resinjs_interceptor_entries[] =
{
  JS_CGETSET_DEF ("defaults", resinjs_interceptor_get_defaults,
      resinjs_interceptor_set_defaults),
  JS_CFUNC_DEF ("_attach", 3, resinjs_interceptor_attach),
  JS_CFUNC_DEF ("detachAll", 0, resinjs_interceptor_detach_all),
  JS_CFUNC_DEF ("_replace", 0, resinjs_interceptor_replace),
  JS_CFUNC_DEF ("_replaceFast", 0, resinjs_interceptor_replace_fast),
  JS_CFUNC_DEF ("revert", 0, resinjs_interceptor_revert),
  JS_CFUNC_DEF ("flush", 0, resinjs_interceptor_flush),
};

static const JSClassDef resinjs_invocation_listener_def =
{
  .class_name = "InvocationListener",
};

static const JSCFunctionListEntry resinjs_invocation_listener_entries[] =
{
  JS_CFUNC_DEF ("detach", 0, resinjs_invocation_listener_detach),
};

static const JSClassDef resinjs_invocation_context_def =
{
  .class_name = "InvocationContext",
  .finalizer = resinjs_invocation_context_finalize,
};

static const JSCFunctionListEntry resinjs_invocation_context_entries[] =
{
  JS_CGETSET_DEF ("returnAddress", resinjs_invocation_context_get_return_address,
      NULL),
  JS_CGETSET_DEF ("context", resinjs_invocation_context_get_cpu_context, NULL),
  JS_CGETSET_DEF ("threadId", resinjs_invocation_context_get_thread_id, NULL),
  JS_CGETSET_DEF ("depth", resinjs_invocation_context_get_depth, NULL),
};

static const JSClassExoticMethods resinjs_invocation_args_exotic_methods =
{
  .get_property = resinjs_invocation_args_get_property,
  .set_property = resinjs_invocation_args_set_property,
};

static const JSClassDef resinjs_invocation_args_def =
{
  .class_name = "InvocationArguments",
  .finalizer = resinjs_invocation_args_finalize,
  .exotic = (JSClassExoticMethods *) &resinjs_invocation_args_exotic_methods,
};

static const JSClassDef resinjs_invocation_retval_def =
{
  .class_name = "InvocationReturnValue",
  .finalizer = resinjs_invocation_retval_finalize,
};

static const JSCFunctionListEntry resinjs_invocation_retval_entries[] =
{
  JS_CFUNC_DEF ("replace", 0, resinjs_invocation_retval_replace),
};

void
_resin_quick_interceptor_init (ResinQuickInterceptor * self,
                             JSValue ns,
                             ResinQuickCodeWriter * writer,
                             ResinQuickCore * core)
{
  JSContext * ctx = core->ctx;
  JSValue obj, proto;

  self->core = core;

  self->interceptor = resin_interceptor_obtain ();

  cs_open (RESIN_DEFAULT_CS_ARCH, RESIN_DEFAULT_CS_MODE, &self->capstone);

  self->writer = writer;
  self->defaults_value = JS_NULL;
  self->default_redirect_closure = NULL;

  self->invocation_listeners = g_hash_table_new_full (NULL, NULL, NULL,
      (GDestroyNotify) resin_quick_invocation_listener_destroy);
  self->replacement_by_address = g_hash_table_new_full (NULL, NULL, NULL,
      (GDestroyNotify) resin_quick_replace_entry_revert_and_free);
  self->flush_timer = NULL;

  _resin_quick_core_store_module_data (core, "interceptor", self);

  obj = JS_NewObject (ctx);
  JS_SetPropertyFunctionList (ctx, obj, resinjs_interceptor_entries,
      G_N_ELEMENTS (resinjs_interceptor_entries));
  JS_DefinePropertyValueStr (ctx, ns, "Interceptor", obj, JS_PROP_C_W_E);

  _resin_quick_create_class (ctx, &resinjs_invocation_listener_def, core,
      &self->invocation_listener_class, &proto);
  JS_SetPropertyFunctionList (ctx, proto, resinjs_invocation_listener_entries,
      G_N_ELEMENTS (resinjs_invocation_listener_entries));

  _resin_quick_create_class (ctx, &resinjs_invocation_context_def, core,
      &self->invocation_context_class, &proto);
  JS_SetPropertyFunctionList (ctx, proto, resinjs_invocation_context_entries,
      G_N_ELEMENTS (resinjs_invocation_context_entries));
  _resin_quick_core_define_system_error_accessors (core, proto,
      (JSCFunction *) resinjs_invocation_context_get_system_error,
      (JSCFunction *) resinjs_invocation_context_set_system_error);

  _resin_quick_create_class (ctx, &resinjs_invocation_args_def, core,
      &self->invocation_args_class, &proto);

  _resin_quick_create_subclass (ctx, &resinjs_invocation_retval_def,
      core->native_pointer_class, core->native_pointer_proto, core,
      &self->invocation_retval_class, &proto);
  JS_SetPropertyFunctionList (ctx, proto, resinjs_invocation_retval_entries,
      G_N_ELEMENTS (resinjs_invocation_retval_entries));

  resin_quick_invocation_context_new (self, &self->cached_invocation_context);
  self->cached_invocation_context_in_use = FALSE;

  resin_quick_invocation_args_new (self, &self->cached_invocation_args);
  self->cached_invocation_args_in_use = FALSE;

  resin_quick_invocation_retval_new (self, &self->cached_invocation_retval);
  self->cached_invocation_retval_in_use = FALSE;
}

void
_resin_quick_interceptor_flush (ResinQuickInterceptor * self)
{
  ResinQuickCore * core = self->core;
  ResinQuickScope scope = RESIN_QUICK_SCOPE_INIT (core);
  gboolean flushed;

  g_hash_table_remove_all (self->invocation_listeners);
  g_hash_table_remove_all (self->replacement_by_address);

  _resin_quick_scope_suspend (&scope);

  flushed = resin_interceptor_flush (self->interceptor);

  _resin_quick_scope_resume (&scope);

  if (!flushed && self->flush_timer == NULL)
  {
    GSource * source;

    source = g_timeout_source_new (10);
    g_source_set_callback (source,
        (GSourceFunc) resin_quick_interceptor_on_flush_timer_tick, self, NULL);
    self->flush_timer = source;

    _resin_quick_core_pin (core);
    _resin_quick_scope_suspend (&scope);

    g_source_attach (source,
        resin_script_scheduler_get_js_context (core->scheduler));
    g_source_unref (source);

    _resin_quick_scope_resume (&scope);
  }
}

static gboolean
resin_quick_interceptor_on_flush_timer_tick (ResinQuickInterceptor * self)
{
  gboolean flushed;

  flushed = resin_interceptor_flush (self->interceptor);
  if (flushed)
  {
    ResinQuickCore * core = self->core;
    ResinQuickScope scope;

    _resin_quick_scope_enter (&scope, core);
    _resin_quick_core_unpin (core);
    self->flush_timer = NULL;
    _resin_quick_scope_leave (&scope);
  }

  return !flushed;
}

void
_resin_quick_interceptor_dispose (ResinQuickInterceptor * self)
{
  g_assert (self->flush_timer == NULL);

  if (!JS_IsNull (self->defaults_value))
  {
    ResinInterceptorOptions empty = { 0, };

    resin_interceptor_set_default_options (self->interceptor, &empty);

    JS_FreeValue (self->core->ctx, self->defaults_value);
    self->defaults_value = JS_NULL;
  }

  if (self->default_redirect_closure != NULL)
  {
    resin_quick_redirect_closure_free (self->default_redirect_closure);
    self->default_redirect_closure = NULL;
  }

  resin_quick_invocation_context_release (self->cached_invocation_context);
  resin_quick_invocation_args_release (self->cached_invocation_args);
  resin_quick_invocation_retval_release (self->cached_invocation_retval);
}

void
_resin_quick_interceptor_finalize (ResinQuickInterceptor * self)
{
  g_clear_pointer (&self->invocation_listeners, g_hash_table_unref);
  g_clear_pointer (&self->replacement_by_address, g_hash_table_unref);

  g_clear_pointer (&self->interceptor, g_object_unref);

  cs_close (&self->capstone);
}

static ResinQuickInterceptor *
resinjs_get_parent_module (ResinQuickCore * core)
{
  return _resin_quick_core_load_module_data (core, "interceptor");
}

RESINJS_DEFINE_GETTER (resinjs_interceptor_get_defaults)
{
  ResinQuickInterceptor * self = resinjs_get_parent_module (core);

  if (JS_IsNull (self->defaults_value))
    return JS_NewObject (ctx);

  return JS_DupValue (ctx, self->defaults_value);
}

RESINJS_DEFINE_SETTER (resinjs_interceptor_set_defaults)
{
  ResinQuickInterceptor * self = resinjs_get_parent_module (core);
  ResinInterceptorOptions options = { 0, };

  if (!JS_IsObject (val))
    return _resin_quick_throw_literal (ctx, "expected an object");

  if (!resin_quick_interceptor_parse_options (ctx, val, self, &options))
  {
    resin_quick_interceptor_clear_redirect (&options);
    return JS_EXCEPTION;
  }

  resin_interceptor_set_default_options (self->interceptor, &options);

  if (self->default_redirect_closure != NULL)
    resin_quick_redirect_closure_free (self->default_redirect_closure);
  self->default_redirect_closure = options.write_redirect_data;

  JS_FreeValue (ctx, self->defaults_value);
  self->defaults_value = JS_DupValue (ctx, val);

  return JS_UNDEFINED;
}

RESINJS_DEFINE_FUNCTION (resinjs_interceptor_attach)
{
  JSValue target_val = args->elements[0];
  JSValue cb_val = args->elements[1];
  JSValue data_val = args->elements[2];
  ResinQuickInterceptor * self;
  gpointer target, cb_ptr;
  ResinQuickInvocationListener * listener = NULL;
  gpointer listener_function_data;
  ResinAttachOptions options = { 0, };
  ResinAttachReturn attach_ret;
  const gchar * subject = "instruction";

  self = resinjs_get_parent_module (core);

  if (!resin_quick_interceptor_parse_target (ctx, target_val, core, &target,
      &options.instrumentation))
    goto propagate_exception;

  if (JS_IsFunction (ctx, cb_val))
  {
    ResinQuickJSProbeListener * l;

    l = g_object_new (RESIN_QUICK_TYPE_JS_PROBE_LISTENER, NULL);
    l->on_hit = JS_DupValue (ctx, cb_val);

    listener = RESIN_QUICK_INVOCATION_LISTENER (l);
  }
  else if (_resin_quick_native_pointer_try_get (ctx, cb_val, core, &cb_ptr))
  {
    ResinQuickCProbeListener * l;

    l = g_object_new (RESIN_QUICK_TYPE_C_PROBE_LISTENER, NULL);
    l->on_hit = RESIN_POINTER_TO_FUNCPTR (ResinQuickCHook, cb_ptr);

    listener = RESIN_QUICK_INVOCATION_LISTENER (l);
  }
  else
  {
    JSValue on_enter_js = JS_NULL, on_leave_js = JS_NULL;
    ResinQuickCHook on_enter_c = NULL, on_leave_c = NULL;

    if (!JS_IsObject (cb_val))
      goto expected_callback;

    subject = "function";

    if (!resin_quick_listener_callback_get (ctx, cb_val, "onEnter", core,
        &on_enter_js, &on_enter_c))
      goto propagate_exception;
    if (!resin_quick_listener_callback_get (ctx, cb_val, "onLeave", core,
        &on_leave_js, &on_leave_c))
    {
      JS_FreeValue (ctx, on_enter_js);
      goto propagate_exception;
    }

    if (!JS_IsNull (on_enter_js) || !JS_IsNull (on_leave_js))
    {
      ResinQuickJSCallListener * l;

      l = g_object_new (RESIN_QUICK_TYPE_JS_CALL_LISTENER, NULL);
      l->on_enter = on_enter_js;
      l->on_leave = on_leave_js;

      listener = RESIN_QUICK_INVOCATION_LISTENER (l);
    }
    else if (on_enter_c != NULL || on_leave_c != NULL)
    {
      ResinQuickCCallListener * l;

      l = g_object_new (RESIN_QUICK_TYPE_C_CALL_LISTENER, NULL);
      l->on_enter = on_enter_c;
      l->on_leave = on_leave_c;

      listener = RESIN_QUICK_INVOCATION_LISTENER (l);
    }
    else
    {
      goto expected_callback;
    }
  }

  if (!JS_IsUndefined (data_val))
  {
    if (!_resin_quick_native_pointer_get (ctx, data_val, core,
        &listener_function_data))
      goto propagate_exception;
  }
  else
  {
    listener_function_data = NULL;
  }

  listener->parent = self;

  options.listener_function_data = listener_function_data;
  attach_ret = resin_interceptor_attach (self->interceptor, target,
      RESIN_INVOCATION_LISTENER (listener), &options);

  resin_quick_interceptor_clear_redirect (&options.instrumentation);

  if (attach_ret != RESIN_ATTACH_OK)
    goto unable_to_attach;

  listener->wrapper = JS_NewObjectClass (ctx, self->invocation_listener_class);
  JS_SetOpaque (listener->wrapper, listener);
  JS_DefinePropertyValue (ctx, listener->wrapper,
      RESIN_QUICK_CORE_ATOM (core, resource),
      JS_DupValue (ctx, cb_val),
      0);

  g_hash_table_add (self->invocation_listeners, listener);

  return JS_DupValue (ctx, listener->wrapper);

unable_to_attach:
  {
    switch (attach_ret)
    {
      case RESIN_ATTACH_INVALID_INSTRUCTION:
        _resin_quick_throw (ctx, "unable to intercept %s at %p; "
            "no instruction could be decoded there", subject, target);
        break;
      case RESIN_ATTACH_WRONG_SIGNATURE:
        _resin_quick_throw (ctx, "unable to intercept %s at %p; "
            "please file a bug", subject, target);
        break;
      case RESIN_ATTACH_ALREADY_ATTACHED:
        _resin_quick_throw_literal (ctx, "already attached to this function");
        break;
      case RESIN_ATTACH_POLICY_VIOLATION:
        _resin_quick_throw_literal (ctx, "not permitted by code-signing policy");
        break;
      case RESIN_ATTACH_WRONG_TYPE:
        _resin_quick_throw_literal (ctx, "wrong type");
        break;
      default:
        g_assert_not_reached ();
    }

    goto propagate_exception;
  }
expected_callback:
  {
    _resin_quick_throw_literal (ctx, "expected at least one callback");
    goto propagate_exception;
  }
propagate_exception:
  {
    resin_quick_interceptor_clear_redirect (&options.instrumentation);

    g_clear_object (&listener);

    return JS_EXCEPTION;
  }
}

static void
resin_quick_invocation_listener_destroy (ResinQuickInvocationListener * listener)
{
  resin_interceptor_detach (listener->parent->interceptor,
      RESIN_INVOCATION_LISTENER (listener));
  g_object_unref (listener);
}

static void
resin_quick_interceptor_detach (ResinQuickInterceptor * self,
                              ResinQuickInvocationListener * listener)
{
  g_hash_table_remove (self->invocation_listeners, listener);
}

RESINJS_DEFINE_FUNCTION (resinjs_interceptor_detach_all)
{
  ResinQuickInterceptor * self = resinjs_get_parent_module (core);

  g_hash_table_remove_all (self->invocation_listeners);

  return JS_UNDEFINED;
}

RESINJS_DEFINE_FUNCTION (resinjs_interceptor_replace)
{
  ResinQuickInterceptor * self;
  gpointer target, replacement_function, replacement_data;
  JSValue replacement_value;
  ResinReplaceOptions options = { 0, };
  ResinReplaceReturn replace_ret;

  self = resinjs_get_parent_module (core);

  if (args->count < 2)
  {
    _resin_quick_throw_literal (ctx, "expected a target and a replacement");
    return JS_EXCEPTION;
  }

  replacement_value = args->elements[1];
  if (!_resin_quick_native_pointer_get (ctx, replacement_value, core,
      &replacement_function))
    return JS_EXCEPTION;

  replacement_data = NULL;
  if (args->count >= 3 && !JS_IsUndefined (args->elements[2]))
  {
    if (!_resin_quick_native_pointer_get (ctx, args->elements[2], core,
        &replacement_data))
      return JS_EXCEPTION;
  }

  if (!resin_quick_interceptor_parse_target (ctx, args->elements[0], core,
      &target, &options.instrumentation))
    return JS_EXCEPTION;

  options.replacement_data = replacement_data;
  replace_ret = resin_interceptor_replace (self->interceptor, target,
      replacement_function, NULL, &options);

  resin_quick_interceptor_clear_redirect (&options.instrumentation);

  if (replace_ret != RESIN_REPLACE_OK)
    return resin_quick_handle_replace_ret (ctx, target, replace_ret);

  resin_quick_add_replace_entry (self, target, replacement_value);

  return JS_UNDEFINED;
}

RESINJS_DEFINE_FUNCTION (resinjs_interceptor_replace_fast)
{
  ResinQuickInterceptor * self;
  gpointer target, replacement_function, original_function;
  JSValue replacement_value;
  ResinInterceptorOptions options = { 0, };
  ResinReplaceReturn replace_ret;

  self = resinjs_get_parent_module (core);

  if (args->count < 2)
  {
    _resin_quick_throw_literal (ctx, "expected a target and a replacement");
    return JS_EXCEPTION;
  }

  replacement_value = args->elements[1];
  if (!_resin_quick_native_pointer_get (ctx, replacement_value, core,
      &replacement_function))
    return JS_EXCEPTION;

  if (!resin_quick_interceptor_parse_target (ctx, args->elements[0], core,
      &target, &options))
    return JS_EXCEPTION;

  replace_ret = resin_interceptor_replace_fast (self->interceptor, target,
      replacement_function, &original_function, &options);

  resin_quick_interceptor_clear_redirect (&options);

  if (replace_ret != RESIN_REPLACE_OK)
    return resin_quick_handle_replace_ret (ctx, target, replace_ret);

  resin_quick_add_replace_entry (self, target, replacement_value);

  return _resin_quick_native_pointer_new (ctx,
      GSIZE_TO_POINTER (original_function), core);
}

static gboolean
resin_quick_interceptor_parse_target (JSContext * ctx,
                                    JSValueConst value,
                                    ResinQuickCore * core,
                                    gpointer * target,
                                    ResinInterceptorOptions * instrumentation)
{
  gboolean success = FALSE;
  ResinQuickInterceptor * self;
  JSValue target_val;

  self = resinjs_get_parent_module (core);

  target_val = JS_GetPropertyStr (ctx, value, "target");
  if (JS_IsUndefined (target_val))
  {
    JS_FreeValue (ctx, target_val);
    return _resin_quick_native_pointer_get (ctx, value, core, target);
  }

  if (!_resin_quick_native_pointer_get (ctx, target_val, core, target))
    goto beach;

  if (!resin_quick_interceptor_parse_options (ctx, value, self, instrumentation))
    goto beach;

  success = TRUE;

beach:
  JS_FreeValue (ctx, target_val);

  return success;
}

static gboolean
resin_quick_interceptor_parse_options (JSContext * ctx,
                                     JSValueConst value,
                                     ResinQuickInterceptor * self,
                                     ResinInterceptorOptions * instrumentation)
{
  gboolean success = FALSE;
  JSValue scratch_val = JS_NULL;
  JSValue scenario_val = JS_NULL;
  JSValue relocation_val = JS_NULL;
  JSValue write_redirect_val = JS_NULL;
  JSValue space_hint_val = JS_NULL;
  const char * str = NULL;

  scratch_val = JS_GetPropertyStr (ctx, value, "scratchRegister");
  scenario_val = JS_GetPropertyStr (ctx, value, "scenario");
  relocation_val = JS_GetPropertyStr (ctx, value, "relocation");
  write_redirect_val = JS_GetPropertyStr (ctx, value, "writeRedirect");
  space_hint_val = JS_GetPropertyStr (ctx, value, "redirectSpaceHint");

  if (!JS_IsUndefined (scratch_val))
  {
    str = JS_ToCString (ctx, scratch_val);
    if (str == NULL)
      goto beach;

#if defined (HAVE_ARM64)
    {
      arm64_reg reg;

      if (!_resin_parse_arm64_register (ctx, str, &reg))
        goto beach;

      instrumentation->scratch_register = reg;
    }
#elif defined (HAVE_MIPS)
    {
      mips_reg reg;

      if (!_resin_parse_mips_register (ctx, str, &reg))
        goto beach;

      instrumentation->scratch_register = reg;
    }
#else
    _resin_quick_throw_literal (ctx,
        "scratchRegister is not supported on this architecture");
    goto beach;
#endif

    JS_FreeCString (ctx, str);
    str = NULL;
  }

  if (!JS_IsUndefined (scenario_val))
  {
    gint scenario;

    if (!_resin_quick_enum_get (ctx, scenario_val, RESIN_TYPE_INTERCEPTOR_SCENARIO,
        &scenario))
      goto beach;

    instrumentation->scenario = scenario;
  }

  if (!JS_IsUndefined (relocation_val))
  {
    gint policy;

    if (!_resin_quick_enum_get (ctx, relocation_val, RESIN_TYPE_RELOCATION_POLICY,
        &policy))
      goto beach;

    instrumentation->relocation_policy = policy;
  }

  if (!JS_IsUndefined (write_redirect_val))
  {
    ResinQuickRedirectClosure * closure;

    if (!JS_IsFunction (ctx, write_redirect_val))
    {
      _resin_quick_throw_literal (ctx, "writeRedirect must be a function");
      goto beach;
    }

    closure = g_slice_new (ResinQuickRedirectClosure);
    closure->parent = self;
    closure->callback = JS_DupValue (ctx, write_redirect_val);

    instrumentation->write_redirect = resin_quick_interceptor_emit_redirect;
    instrumentation->write_redirect_data = closure;
  }

  if (!JS_IsUndefined (space_hint_val))
  {
    guint32 hint;

    if (JS_ToUint32 (ctx, &hint, space_hint_val) != 0)
      goto beach;

    instrumentation->redirect_space_hint = hint;
  }

  success = TRUE;

beach:
  if (str != NULL)
    JS_FreeCString (ctx, str);
  JS_FreeValue (ctx, space_hint_val);
  JS_FreeValue (ctx, write_redirect_val);
  JS_FreeValue (ctx, relocation_val);
  JS_FreeValue (ctx, scenario_val);
  JS_FreeValue (ctx, scratch_val);

  return success;
}

static void
resin_quick_interceptor_clear_redirect (ResinInterceptorOptions * instrumentation)
{
  if (instrumentation->write_redirect == NULL)
    return;

  resin_quick_redirect_closure_free (instrumentation->write_redirect_data);
  instrumentation->write_redirect = NULL;
  instrumentation->write_redirect_data = NULL;
}

static ResinRedirectWriteResult
resin_quick_interceptor_emit_redirect (const ResinRedirectWriteDetails * details,
                                     gpointer user_data)
{
  ResinQuickRedirectClosure * closure = user_data;
  ResinQuickInterceptor * self = closure->parent;
  ResinQuickCore * core = self->core;
  JSContext * ctx = core->ctx;
  ResinRedirectWriteResult result = RESIN_REDIRECT_WRITTEN;
  ResinQuickScope scope;
  ResinQuickDefaultWriter * writer;
  JSValue wrapper, d, rv;

  _resin_quick_scope_enter (&scope, core);

  wrapper = _resin_quick_default_writer_new (ctx, NULL, self->writer, &writer);
  _resin_quick_default_writer_reset (writer, details->writer);

  d = JS_NewObject (ctx);
  JS_SetPropertyStr (ctx, d, "writer", wrapper);
  JS_SetPropertyStr (ctx, d, "target",
      _resin_quick_native_pointer_new (ctx, details->target, core));
  if (details->scratch_register != 0)
  {
    JS_SetPropertyStr (ctx, d, "scratchRegister", JS_NewString (ctx,
        cs_reg_name (self->capstone, details->scratch_register)));
  }
  JS_SetPropertyStr (ctx, d, "capacity",
      JS_NewUint32 (ctx, details->capacity));

  rv = _resin_quick_scope_call (&scope, closure->callback,
      JS_UNDEFINED, 1, (JSValueConst *) &d);
  if (JS_IsException (rv))
    result = RESIN_REDIRECT_DECLINED;

  JS_FreeValue (ctx, rv);

  _resin_quick_default_writer_reset (writer, NULL);

  JS_FreeValue (ctx, d);

  _resin_quick_scope_leave (&scope);

  return result;
}

static void
resin_quick_redirect_closure_free (gpointer data)
{
  ResinQuickRedirectClosure * closure = data;

  JS_FreeValue (closure->parent->core->ctx, closure->callback);

  g_slice_free (ResinQuickRedirectClosure, closure);
}

static gboolean
resin_quick_listener_callback_get (JSContext * ctx,
                                 JSValueConst obj,
                                 const gchar * name,
                                 ResinQuickCore * core,
                                 JSValue * js_func,
                                 ResinQuickCHook * c_func)
{
  gboolean success = FALSE;
  JSValue v;
  gpointer p;

  v = JS_GetPropertyStr (ctx, obj, name);

  if (JS_IsFunction (ctx, v))
  {
    *js_func = v;
    *c_func = NULL;
    return TRUE;
  }

  *js_func = JS_NULL;

  if (JS_IsUndefined (v) || JS_IsNull (v))
  {
    *c_func = NULL;
    success = TRUE;
  }
  else if (_resin_quick_native_pointer_get (ctx, v, core, &p))
  {
    *c_func = RESIN_POINTER_TO_FUNCPTR (ResinQuickCHook, p);
    success = TRUE;
  }

  JS_FreeValue (ctx, v);

  return success;
}

static void
resin_quick_add_replace_entry (ResinQuickInterceptor * self,
                             gpointer target,
                             JSValue replacement_value)
{
  ResinQuickCore * core = self->core;
  JSContext * ctx = core->ctx;
  ResinQuickReplaceEntry * entry;

  entry = g_slice_new (ResinQuickReplaceEntry);
  entry->interceptor = self->interceptor;
  entry->target = target;
  entry->replacement = JS_DupValue (ctx, replacement_value);
  entry->ctx = ctx;

  g_hash_table_insert (self->replacement_by_address, target, entry);
}

static JSValue
resin_quick_handle_replace_ret (JSContext * ctx,
                              gpointer target,
                              ResinReplaceReturn replace_ret)
{
  switch (replace_ret)
  {
    case RESIN_REPLACE_INVALID_INSTRUCTION:
      _resin_quick_throw (ctx, "unable to intercept function at %p; "
          "no instruction could be decoded there", target);
      break;
    case RESIN_REPLACE_WRONG_SIGNATURE:
      _resin_quick_throw (ctx, "unable to intercept function at %p; "
          "please file a bug", target);
      break;
    case RESIN_REPLACE_ALREADY_REPLACED:
      _resin_quick_throw_literal (ctx, "already replaced this function");
      break;
    case RESIN_REPLACE_POLICY_VIOLATION:
      _resin_quick_throw_literal (ctx, "not permitted by code-signing policy");
      break;
    case RESIN_REPLACE_WRONG_TYPE:
      _resin_quick_throw_literal (ctx, "wrong type");
      break;
    default:
      g_assert_not_reached ();
  }

  return JS_EXCEPTION;
}

static void
resin_quick_replace_entry_free (ResinQuickReplaceEntry * entry)
{
  if (entry == NULL)
    return;

  JS_FreeValue (entry->ctx, entry->replacement);

  g_slice_free (ResinQuickReplaceEntry, entry);
}

static void
resin_quick_replace_entry_revert_and_free (ResinQuickReplaceEntry * entry)
{
  resin_interceptor_revert (entry->interceptor, entry->target);

  resin_quick_replace_entry_free (entry);
}

RESINJS_DEFINE_FUNCTION (resinjs_interceptor_revert)
{
  ResinQuickInterceptor * self;
  gpointer target;

  self = resinjs_get_parent_module (core);

  if (!_resin_quick_args_parse (args, "p", &target))
    return JS_EXCEPTION;

  g_hash_table_remove (self->replacement_by_address, target);

  return JS_UNDEFINED;
}

RESINJS_DEFINE_FUNCTION (resinjs_interceptor_flush)
{
  ResinQuickInterceptor * self = resinjs_get_parent_module (core);

  resin_interceptor_end_transaction (self->interceptor);
  resin_interceptor_begin_transaction (self->interceptor);

  return JS_UNDEFINED;
}

RESINJS_DEFINE_FUNCTION (resinjs_invocation_listener_detach)
{
  ResinQuickInterceptor * parent;
  ResinQuickInvocationListener * listener;

  parent = resinjs_get_parent_module (core);

  if (!_resin_quick_unwrap (ctx, this_val, parent->invocation_listener_class,
      core, (gpointer *) &listener))
    return JS_EXCEPTION;

  if (listener != NULL)
    resin_quick_interceptor_detach (parent, listener);

  return JS_UNDEFINED;
}

static void
resin_quick_invocation_listener_class_init (
    ResinQuickInvocationListenerClass * klass)
{
  GObjectClass * object_class = G_OBJECT_CLASS (klass);

  object_class->dispose = resin_quick_invocation_listener_dispose;
}

static void
resin_quick_invocation_listener_init (ResinQuickInvocationListener * self)
{
  self->wrapper = JS_NULL;
}

static void
resin_quick_invocation_listener_dispose (GObject * object)
{
  g_assert (JS_IsNull (RESIN_QUICK_INVOCATION_LISTENER (object)->wrapper));

  G_OBJECT_CLASS (resin_quick_invocation_listener_parent_class)->dispose (object);
}

static void
resin_quick_invocation_listener_release_wrapper (
    ResinQuickInvocationListener * self,
    JSContext * ctx)
{
  if (!JS_IsNull (self->wrapper))
  {
    JS_SetOpaque (self->wrapper, NULL);
    JS_FreeValue (ctx, self->wrapper);
    self->wrapper = JS_NULL;
  }
}

static void
resin_quick_js_call_listener_class_init (ResinQuickJSCallListenerClass * klass)
{
  GObjectClass * object_class = G_OBJECT_CLASS (klass);

  object_class->dispose = resin_quick_js_call_listener_dispose;
}

static void
resin_quick_js_call_listener_iface_init (gpointer g_iface,
                                       gpointer iface_data)
{
  ResinInvocationListenerInterface * iface = g_iface;

  iface->on_enter = resin_quick_js_call_listener_on_enter;
  iface->on_leave = resin_quick_js_call_listener_on_leave;
}

static void
resin_quick_js_call_listener_init (ResinQuickJSCallListener * self)
{
}

static void
resin_quick_js_call_listener_dispose (GObject * object)
{
  ResinQuickJSCallListener * self;
  ResinQuickInvocationListener * base_listener;
  ResinQuickCore * core;
  JSContext * ctx;
  ResinQuickScope scope;

  self = RESIN_QUICK_JS_CALL_LISTENER (object);
  base_listener = RESIN_QUICK_INVOCATION_LISTENER (object);
  core = base_listener->parent->core;
  ctx = core->ctx;

  _resin_quick_scope_enter (&scope, core);

  JS_FreeValue (ctx, self->on_enter);
  self->on_enter = JS_NULL;

  JS_FreeValue (ctx, self->on_leave);
  self->on_leave = JS_NULL;

  resin_quick_invocation_listener_release_wrapper (base_listener, ctx);

  _resin_quick_scope_leave (&scope);

  G_OBJECT_CLASS (resin_quick_js_call_listener_parent_class)->dispose (object);
}

static void
resin_quick_js_call_listener_on_enter (ResinInvocationListener * listener,
                                     ResinInvocationContext * ic)
{
  ResinQuickJSCallListener * self;
  ResinQuickInvocationState * state;

  self = RESIN_QUICK_JS_CALL_LISTENER_CAST (listener);
  state = RESIN_IC_GET_INVOCATION_DATA (ic, ResinQuickInvocationState);

  if (!JS_IsNull (self->on_enter))
  {
    ResinQuickInterceptor * parent;
    ResinQuickScope scope;
    ResinQuickInvocationContext * jic;
    ResinQuickInvocationArgs * args;
    gboolean jic_is_dirty;

    parent = RESIN_QUICK_INVOCATION_LISTENER_CAST (listener)->parent;

    _resin_quick_scope_enter (&scope, parent->core);

    jic = _resin_quick_interceptor_obtain_invocation_context (parent);
    _resin_quick_invocation_context_reset (jic, ic);

    args = _resin_quick_interceptor_obtain_invocation_args (parent);
    _resin_quick_invocation_args_reset (args, ic);

    _resin_quick_scope_call_void (&scope, self->on_enter, jic->wrapper, 1,
        &args->wrapper);

    _resin_quick_invocation_args_reset (args, NULL);
    _resin_quick_interceptor_release_invocation_args (parent, args);

    _resin_quick_invocation_context_reset (jic, NULL);
    resin_quick_interceptor_check_invocation_context (parent, jic, &jic_is_dirty);
    if (!JS_IsNull (self->on_leave) || jic_is_dirty)
    {
      state->jic = jic;
    }
    else
    {
      _resin_quick_interceptor_release_invocation_context (parent, jic);
      state->jic = NULL;
    }

    _resin_quick_scope_leave (&scope);
  }
  else
  {
    state->jic = NULL;
  }
}

static void
resin_quick_js_call_listener_on_leave (ResinInvocationListener * listener,
                                     ResinInvocationContext * ic)
{
  ResinQuickJSCallListener * self;
  ResinQuickInterceptor * parent;
  ResinQuickInvocationState * state;

  self = RESIN_QUICK_JS_CALL_LISTENER_CAST (listener);
  parent = RESIN_QUICK_INVOCATION_LISTENER_CAST (listener)->parent;
  state = RESIN_IC_GET_INVOCATION_DATA (ic, ResinQuickInvocationState);

  if (!JS_IsNull (self->on_leave))
  {
    ResinQuickScope scope;
    gboolean has_on_enter;
    ResinQuickInvocationContext * jic;
    ResinQuickInvocationRetval * retval;

    _resin_quick_scope_enter (&scope, parent->core);

    has_on_enter = !JS_IsNull (self->on_enter);
    jic = has_on_enter ? state->jic : NULL;
    if (jic == NULL)
    {
      if (has_on_enter)
      {
        _resin_quick_scope_leave (&scope);
        return;
      }
      jic = _resin_quick_interceptor_obtain_invocation_context (parent);
    }
    _resin_quick_invocation_context_reset (jic, ic);

    retval = resin_quick_interceptor_obtain_invocation_retval (parent);
    resin_quick_invocation_retval_reset (retval, ic);

    _resin_quick_scope_call_void (&scope, self->on_leave, jic->wrapper, 1,
        &retval->wrapper);

    resin_quick_invocation_retval_reset (retval, NULL);
    resin_quick_interceptor_release_invocation_retval (parent, retval);

    _resin_quick_invocation_context_reset (jic, NULL);
    resin_quick_interceptor_check_invocation_context (parent, jic, NULL);
    _resin_quick_interceptor_release_invocation_context (parent, jic);

    _resin_quick_scope_leave (&scope);
  }
  else if (state->jic != NULL)
  {
    ResinQuickScope scope;

    _resin_quick_scope_enter (&scope, parent->core);

    _resin_quick_interceptor_release_invocation_context (parent, state->jic);

    _resin_quick_scope_leave (&scope);
  }
}

static void
resin_quick_js_probe_listener_class_init (ResinQuickJSProbeListenerClass * klass)
{
  GObjectClass * object_class = G_OBJECT_CLASS (klass);

  object_class->dispose = resin_quick_js_probe_listener_dispose;
}

static void
resin_quick_js_probe_listener_iface_init (gpointer g_iface,
                                        gpointer iface_data)
{
  ResinInvocationListenerInterface * iface = g_iface;

  iface->on_enter = resin_quick_js_probe_listener_on_enter;
  iface->on_leave = NULL;
}

static void
resin_quick_js_probe_listener_init (ResinQuickJSProbeListener * self)
{
}

static void
resin_quick_js_probe_listener_dispose (GObject * object)
{
  ResinQuickJSProbeListener * self;
  ResinQuickInvocationListener * base_listener;
  ResinQuickCore * core;
  JSContext * ctx;
  ResinQuickScope scope;

  self = RESIN_QUICK_JS_PROBE_LISTENER (object);
  base_listener = RESIN_QUICK_INVOCATION_LISTENER (object);
  core = base_listener->parent->core;
  ctx = core->ctx;

  _resin_quick_scope_enter (&scope, core);

  JS_FreeValue (ctx, self->on_hit);
  self->on_hit = JS_NULL;

  resin_quick_invocation_listener_release_wrapper (base_listener, ctx);

  _resin_quick_scope_leave (&scope);

  G_OBJECT_CLASS (resin_quick_js_probe_listener_parent_class)->dispose (object);
}

static void
resin_quick_js_probe_listener_on_enter (ResinInvocationListener * listener,
                                      ResinInvocationContext * ic)
{
  ResinQuickJSProbeListener * self;
  ResinQuickInterceptor * parent;
  ResinQuickScope scope;
  ResinQuickInvocationContext * jic;
  ResinQuickInvocationArgs * args;

  self = RESIN_QUICK_JS_PROBE_LISTENER_CAST (listener);
  parent = RESIN_QUICK_INVOCATION_LISTENER_CAST (listener)->parent;

  _resin_quick_scope_enter (&scope, parent->core);

  jic = _resin_quick_interceptor_obtain_invocation_context (parent);
  _resin_quick_invocation_context_reset (jic, ic);

  args = _resin_quick_interceptor_obtain_invocation_args (parent);
  _resin_quick_invocation_args_reset (args, ic);

  _resin_quick_scope_call_void (&scope, self->on_hit, jic->wrapper, 1,
      &args->wrapper);

  _resin_quick_invocation_args_reset (args, NULL);
  _resin_quick_interceptor_release_invocation_args (parent, args);

  _resin_quick_invocation_context_reset (jic, NULL);
  _resin_quick_interceptor_release_invocation_context (parent, jic);

  _resin_quick_scope_leave (&scope);
}

static void
resin_quick_c_call_listener_class_init (ResinQuickCCallListenerClass * klass)
{
  GObjectClass * object_class = G_OBJECT_CLASS (klass);

  object_class->dispose = resin_quick_c_call_listener_dispose;
}

static void
resin_quick_c_call_listener_iface_init (gpointer g_iface,
                                      gpointer iface_data)
{
  ResinInvocationListenerInterface * iface = g_iface;

  iface->on_enter = resin_quick_c_call_listener_on_enter;
  iface->on_leave = resin_quick_c_call_listener_on_leave;
}

static void
resin_quick_c_call_listener_init (ResinQuickCCallListener * self)
{
}

static void
resin_quick_c_call_listener_dispose (GObject * object)
{
  ResinQuickInvocationListener * base_listener;
  ResinQuickCore * core;
  ResinQuickScope scope;

  base_listener = RESIN_QUICK_INVOCATION_LISTENER (object);
  core = base_listener->parent->core;

  _resin_quick_scope_enter (&scope, core);

  resin_quick_invocation_listener_release_wrapper (base_listener, core->ctx);

  _resin_quick_scope_leave (&scope);

  G_OBJECT_CLASS (resin_quick_c_call_listener_parent_class)->dispose (object);
}

static void
resin_quick_c_call_listener_on_enter (ResinInvocationListener * listener,
                                    ResinInvocationContext * ic)
{
  ResinQuickCCallListener * self = RESIN_QUICK_C_CALL_LISTENER_CAST (listener);

  if (self->on_enter != NULL)
    self->on_enter (ic);
}

static void
resin_quick_c_call_listener_on_leave (ResinInvocationListener * listener,
                                    ResinInvocationContext * ic)
{
  ResinQuickCCallListener * self = RESIN_QUICK_C_CALL_LISTENER_CAST (listener);

  if (self->on_leave != NULL)
    self->on_leave (ic);
}

static void
resin_quick_c_probe_listener_class_init (ResinQuickCProbeListenerClass * klass)
{
  GObjectClass * object_class = G_OBJECT_CLASS (klass);

  object_class->dispose = resin_quick_c_probe_listener_dispose;
}

static void
resin_quick_c_probe_listener_iface_init (gpointer g_iface,
                                       gpointer iface_data)
{
  ResinInvocationListenerInterface * iface = g_iface;

  iface->on_enter = resin_quick_c_probe_listener_on_enter;
  iface->on_leave = NULL;
}

static void
resin_quick_c_probe_listener_init (ResinQuickCProbeListener * self)
{
}

static void
resin_quick_c_probe_listener_dispose (GObject * object)
{
  ResinQuickInvocationListener * base_listener;
  ResinQuickCore * core;
  ResinQuickScope scope;

  base_listener = RESIN_QUICK_INVOCATION_LISTENER (object);
  core = base_listener->parent->core;

  _resin_quick_scope_enter (&scope, core);

  resin_quick_invocation_listener_release_wrapper (base_listener, core->ctx);

  _resin_quick_scope_leave (&scope);

  G_OBJECT_CLASS (resin_quick_c_probe_listener_parent_class)->dispose (object);
}

static void
resin_quick_c_probe_listener_on_enter (ResinInvocationListener * listener,
                                     ResinInvocationContext * ic)
{
  RESIN_QUICK_C_PROBE_LISTENER_CAST (listener)->on_hit (ic);
}

static JSValue
resin_quick_invocation_context_new (ResinQuickInterceptor * parent,
                                  ResinQuickInvocationContext ** context)
{
  JSContext * ctx = parent->core->ctx;
  JSValue wrapper;
  ResinQuickInvocationContext * jic;

  wrapper = JS_NewObjectClass (ctx, parent->invocation_context_class);

  jic = g_slice_new (ResinQuickInvocationContext);
  jic->wrapper = wrapper;
  jic->handle = NULL;
  jic->cpu_context = NULL;
  jic->initial_property_count = JS_GetOwnPropertyCountUnchecked (wrapper);
  jic->interceptor = parent;

  JS_SetOpaque (wrapper, jic);

  *context = jic;

  return wrapper;
}

static void
resin_quick_invocation_context_release (ResinQuickInvocationContext * self)
{
  JS_FreeValue (self->interceptor->core->ctx, self->wrapper);
}

void
_resin_quick_invocation_context_reset (ResinQuickInvocationContext * self,
                                     ResinInvocationContext * handle)
{
  self->handle = handle;

  if (self->cpu_context != NULL)
  {
    _resin_quick_cpu_context_make_read_only (self->cpu_context);
    JS_FreeValue (self->interceptor->core->ctx, self->cpu_context->wrapper);
    self->cpu_context = NULL;
  }
}

static gboolean
resin_quick_invocation_context_get (JSContext * ctx,
                                  JSValueConst val,
                                  ResinQuickCore * core,
                                  ResinQuickInvocationContext ** ic)
{
  return _resin_quick_unwrap (ctx, val,
      resinjs_get_parent_module (core)->invocation_context_class, core,
      (gpointer *) ic);
}

static gboolean
resin_quick_invocation_context_is_dirty (ResinQuickInvocationContext * self)
{
  return JS_GetOwnPropertyCountUnchecked (self->wrapper) !=
      self->initial_property_count;
}

RESINJS_DEFINE_FINALIZER (resinjs_invocation_context_finalize)
{
  ResinQuickInvocationContext * c;

  c = JS_GetOpaque (val,
      resinjs_get_parent_module (core)->invocation_context_class);
  if (c == NULL)
    return;

  g_slice_free (ResinQuickInvocationContext, c);
}

RESINJS_DEFINE_GETTER (resinjs_invocation_context_get_return_address)
{
  ResinQuickInvocationContext * self;

  if (!resin_quick_invocation_context_get (ctx, this_val, core, &self))
    return JS_EXCEPTION;

  return _resin_quick_native_pointer_new (ctx,
      resin_invocation_context_get_return_address (self->handle), core);
}

RESINJS_DEFINE_GETTER (resinjs_invocation_context_get_cpu_context)
{
  ResinQuickInvocationContext * self;

  if (!resin_quick_invocation_context_get (ctx, this_val, core, &self))
    return JS_EXCEPTION;

  if (self->cpu_context == NULL)
  {
    _resin_quick_cpu_context_new (ctx, self->handle->cpu_context,
        RESIN_CPU_CONTEXT_READWRITE, core, &self->cpu_context);
  }

  return JS_DupValue (ctx, self->cpu_context->wrapper);
}

RESINJS_DEFINE_GETTER (resinjs_invocation_context_get_system_error)
{
  ResinQuickInvocationContext * self;

  if (!resin_quick_invocation_context_get (ctx, this_val, core, &self))
    return JS_EXCEPTION;

  return JS_NewInt32 (ctx, self->handle->system_error);
}

RESINJS_DEFINE_SETTER (resinjs_invocation_context_set_system_error)
{
  ResinQuickInvocationContext * self;
  gint value;

  if (!resin_quick_invocation_context_get (ctx, this_val, core, &self))
    return JS_EXCEPTION;

  if (!_resin_quick_int_get (ctx, val, &value))
    return JS_EXCEPTION;

  self->handle->system_error = value;

  return JS_UNDEFINED;
}

RESINJS_DEFINE_GETTER (resinjs_invocation_context_get_thread_id)
{
  ResinQuickInvocationContext * self;

  if (!resin_quick_invocation_context_get (ctx, this_val, core, &self))
    return JS_EXCEPTION;

  return JS_NewUint32 (ctx,
      resin_invocation_context_get_thread_id (self->handle));
}

RESINJS_DEFINE_GETTER (resinjs_invocation_context_get_depth)
{
  ResinQuickInvocationContext * self;

  if (!resin_quick_invocation_context_get (ctx, this_val, core, &self))
    return JS_EXCEPTION;

  return JS_NewUint32 (ctx, resin_invocation_context_get_depth (self->handle));
}

static JSValue
resin_quick_invocation_args_new (ResinQuickInterceptor * parent,
                               ResinQuickInvocationArgs ** args)
{
  JSContext * ctx = parent->core->ctx;
  JSValue wrapper;
  ResinQuickInvocationArgs * ia;

  wrapper = JS_NewObjectClass (ctx, parent->invocation_args_class);

  ia = g_slice_new (ResinQuickInvocationArgs);
  ia->wrapper = wrapper;
  ia->ic = NULL;
  ia->ctx = ctx;

  JS_SetOpaque (wrapper, ia);

  *args = ia;

  return wrapper;
}

static void
resin_quick_invocation_args_release (ResinQuickInvocationArgs * self)
{
  JS_FreeValue (self->ctx, self->wrapper);
}

void
_resin_quick_invocation_args_reset (ResinQuickInvocationArgs * self,
                                  ResinInvocationContext * ic)
{
  self->ic = ic;
}

static gboolean
resin_quick_invocation_args_get (JSContext * ctx,
                               JSValueConst val,
                               ResinQuickCore * core,
                               ResinQuickInvocationArgs ** args)
{
  ResinQuickInvocationArgs * a;

  if (!_resin_quick_unwrap (ctx, val,
      resinjs_get_parent_module (core)->invocation_args_class, core,
      (gpointer *) &a))
    return FALSE;

  if (a->ic == NULL)
  {
    _resin_quick_throw_literal (ctx, "invalid operation");
    return FALSE;
  }

  *args = a;
  return TRUE;
}

RESINJS_DEFINE_FINALIZER (resinjs_invocation_args_finalize)
{
  ResinQuickInvocationArgs * a;

  a = JS_GetOpaque (val, resinjs_get_parent_module (core)->invocation_args_class);
  if (a == NULL)
    return;

  g_slice_free (ResinQuickInvocationArgs, a);
}

static JSValue
resinjs_invocation_args_get_property (JSContext * ctx,
                                    JSValueConst obj,
                                    JSAtom atom,
                                    JSValueConst receiver)
{
  JSValue result;
  const char * prop_name;

  prop_name = JS_AtomToCString (ctx, atom);

  if (strcmp (prop_name, "toJSON") == 0)
  {
    result = JS_NewString (ctx, "invocation-args");
  }
  else
  {
    ResinQuickCore * core;
    ResinQuickInvocationArgs * self;
    guint64 n;
    const gchar * end;

    core = JS_GetContextOpaque (ctx);

    if (!resin_quick_invocation_args_get (ctx, receiver, core, &self))
      goto propagate_exception;

    n = g_ascii_strtoull (prop_name, (gchar **) &end, 10);
    if (end != prop_name + strlen (prop_name))
      goto invalid_array_index;

    result = _resin_quick_native_pointer_new (ctx,
        resin_invocation_context_get_nth_argument (self->ic, n), core);
  }

  JS_FreeCString (ctx, prop_name);

  return result;

invalid_array_index:
  {
    JS_ThrowRangeError (ctx, "invalid array index");
    goto propagate_exception;
  }
propagate_exception:
  {
    JS_FreeCString (ctx, prop_name);

    return JS_EXCEPTION;
  }
}

static int
resinjs_invocation_args_set_property (JSContext * ctx,
                                    JSValueConst obj,
                                    JSAtom atom,
                                    JSValueConst value,
                                    JSValueConst receiver,
                                    int flags)
{
  const char * prop_name;
  ResinQuickCore * core;
  ResinQuickInvocationArgs * self;
  guint64 n;
  const gchar * end;
  gpointer v;

  prop_name = JS_AtomToCString (ctx, atom);

  core = JS_GetContextOpaque (ctx);

  if (!resin_quick_invocation_args_get (ctx, receiver, core, &self))
    goto propagate_exception;

  n = g_ascii_strtoull (prop_name, (gchar **) &end, 10);
  if (end != prop_name + strlen (prop_name))
    goto invalid_array_index;

  if (!_resin_quick_native_pointer_get (ctx, value, core, &v))
    goto propagate_exception;

  resin_invocation_context_replace_nth_argument (self->ic, n, v);

  JS_FreeCString (ctx, prop_name);

  return TRUE;

invalid_array_index:
  {
    JS_ThrowRangeError (ctx, "invalid array index");
    goto propagate_exception;
  }
propagate_exception:
  {
    JS_FreeCString (ctx, prop_name);

    return -1;
  }
}

static JSValue
resin_quick_invocation_retval_new (ResinQuickInterceptor * parent,
                                 ResinQuickInvocationRetval ** retval)
{
  JSContext * ctx = parent->core->ctx;
  JSValue wrapper;
  ResinQuickInvocationRetval * rv;
  ResinQuickNativePointer * ptr;

  wrapper = JS_NewObjectClass (ctx, parent->invocation_retval_class);

  rv = g_slice_new (ResinQuickInvocationRetval);
  ptr = &rv->native_pointer;
  ptr->value = NULL;
  rv->wrapper = wrapper;
  rv->ic = NULL;
  rv->ctx = ctx;

  JS_SetOpaque (wrapper, rv);

  *retval = rv;

  return wrapper;
}

static void
resin_quick_invocation_retval_release (ResinQuickInvocationRetval * self)
{
  JS_FreeValue (self->ctx, self->wrapper);
}

static void
resin_quick_invocation_retval_reset (ResinQuickInvocationRetval * self,
                                   ResinInvocationContext * ic)
{
  ResinQuickNativePointer * ptr;

  ptr = &self->native_pointer;
  if (ic != NULL)
    ptr->value = resin_invocation_context_get_return_value (ic);
  else
    ptr->value = NULL;

  self->ic = ic;
}

static gboolean
resin_quick_invocation_retval_get (JSContext * ctx,
                                 JSValueConst val,
                                 ResinQuickCore * core,
                                 ResinQuickInvocationRetval ** retval)
{
  ResinQuickInvocationRetval * r;

  if (!_resin_quick_unwrap (ctx, val,
      resinjs_get_parent_module (core)->invocation_retval_class, core,
      (gpointer *) &r))
    return FALSE;

  if (r->ic == NULL)
  {
    _resin_quick_throw_literal (ctx, "invalid operation");
    return FALSE;
  }

  *retval = r;
  return TRUE;
}

RESINJS_DEFINE_FINALIZER (resinjs_invocation_retval_finalize)
{
  ResinQuickInvocationRetval * r;

  r = JS_GetOpaque (val,
      resinjs_get_parent_module (core)->invocation_retval_class);
  if (r == NULL)
    return;

  g_slice_free (ResinQuickInvocationRetval, r);
}

RESINJS_DEFINE_FUNCTION (resinjs_invocation_retval_replace)
{
  ResinQuickInvocationRetval * self;
  gpointer v;

  if (!resin_quick_invocation_retval_get (ctx, this_val, core, &self))
    return JS_EXCEPTION;

  if (!_resin_quick_args_parse (args, "p~", &v))
    return JS_EXCEPTION;

  self->native_pointer.value = v;

  resin_invocation_context_replace_return_value (self->ic, v);

  return JS_UNDEFINED;
}

ResinQuickInvocationContext *
_resin_quick_interceptor_obtain_invocation_context (ResinQuickInterceptor * self)
{
  ResinQuickInvocationContext * jic;

  if (!self->cached_invocation_context_in_use)
  {
    jic = self->cached_invocation_context;
    self->cached_invocation_context_in_use = TRUE;
  }
  else
  {
    resin_quick_invocation_context_new (self, &jic);
  }

  return jic;
}

void
_resin_quick_interceptor_release_invocation_context (
    ResinQuickInterceptor * self,
    ResinQuickInvocationContext * jic)
{
  if (jic == self->cached_invocation_context)
    self->cached_invocation_context_in_use = FALSE;
  else
    resin_quick_invocation_context_release (jic);
}

static void
resin_quick_interceptor_check_invocation_context (ResinQuickInterceptor * self,
                                                ResinQuickInvocationContext * jic,
                                                gboolean * jic_is_dirty)
{
  gboolean is_dirty;

  is_dirty = resin_quick_invocation_context_is_dirty (jic);

  if (is_dirty && jic == self->cached_invocation_context)
  {
    resin_quick_invocation_context_new (self, &self->cached_invocation_context);
    self->cached_invocation_context_in_use = FALSE;
  }

  if (jic_is_dirty != NULL)
    *jic_is_dirty = is_dirty;
}

ResinQuickInvocationArgs *
_resin_quick_interceptor_obtain_invocation_args (ResinQuickInterceptor * self)
{
  ResinQuickInvocationArgs * args;

  if (!self->cached_invocation_args_in_use)
  {
    args = self->cached_invocation_args;
    self->cached_invocation_args_in_use = TRUE;
  }
  else
  {
    resin_quick_invocation_args_new (self, &args);
  }

  return args;
}

void
_resin_quick_interceptor_release_invocation_args (ResinQuickInterceptor * self,
                                                ResinQuickInvocationArgs * args)
{
  if (args == self->cached_invocation_args)
    self->cached_invocation_args_in_use = FALSE;
  else
    resin_quick_invocation_args_release (args);
}

static ResinQuickInvocationRetval *
resin_quick_interceptor_obtain_invocation_retval (ResinQuickInterceptor * self)
{
  ResinQuickInvocationRetval * retval;

  if (!self->cached_invocation_retval_in_use)
  {
    retval = self->cached_invocation_retval;
    self->cached_invocation_retval_in_use = TRUE;
  }
  else
  {
    resin_quick_invocation_retval_new (self, &retval);
  }

  return retval;
}

static void
resin_quick_interceptor_release_invocation_retval (
    ResinQuickInterceptor * self,
    ResinQuickInvocationRetval * retval)
{
  if (retval == self->cached_invocation_retval)
    self->cached_invocation_retval_in_use = FALSE;
  else
    resin_quick_invocation_retval_release (retval);
}
