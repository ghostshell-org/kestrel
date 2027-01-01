/*
 * Copyright (C) 2010-2026 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#include "resinv8interceptor.h"

#include "resinv8codewriter.h"
#include "resinv8macros.h"
#include "resinv8scope.h"

#include <errno.h>

#define RESINJS_MODULE_NAME Interceptor

#define RESIN_V8_TYPE_INVOCATION_LISTENER (resin_v8_invocation_listener_get_type ())
#define RESIN_V8_TYPE_JS_CALL_LISTENER (resin_v8_js_call_listener_get_type ())
#define RESIN_V8_TYPE_JS_PROBE_LISTENER (resin_v8_js_probe_listener_get_type ())
#define RESIN_V8_TYPE_C_CALL_LISTENER (resin_v8_c_call_listener_get_type ())
#define RESIN_V8_TYPE_C_PROBE_LISTENER (resin_v8_c_probe_listener_get_type ())

#define RESIN_V8_INVOCATION_LISTENER(obj) \
    G_TYPE_CHECK_INSTANCE_CAST (obj, RESIN_V8_TYPE_INVOCATION_LISTENER, \
        ResinV8InvocationListener)
#define RESIN_V8_JS_CALL_LISTENER(obj) \
    G_TYPE_CHECK_INSTANCE_CAST (obj, RESIN_V8_TYPE_JS_CALL_LISTENER, \
        ResinV8JSCallListener)
#define RESIN_V8_JS_PROBE_LISTENER(obj) \
    G_TYPE_CHECK_INSTANCE_CAST (obj, RESIN_V8_TYPE_JS_PROBE_LISTENER, \
        ResinV8JSProbeListener)
#define RESIN_V8_C_CALL_LISTENER(obj) \
    G_TYPE_CHECK_INSTANCE_CAST (obj, RESIN_V8_TYPE_C_CALL_LISTENER, \
        ResinV8CCallListener)
#define RESIN_V8_C_PROBE_LISTENER(obj) \
    G_TYPE_CHECK_INSTANCE_CAST (obj, RESIN_V8_TYPE_C_PROBE_LISTENER, \
        ResinV8CProbeListener)

#define RESIN_V8_INVOCATION_LISTENER_CAST(obj) ((ResinV8InvocationListener *) (obj))
#define RESIN_V8_JS_CALL_LISTENER_CAST(obj) ((ResinV8JSCallListener *) (obj))
#define RESIN_V8_JS_PROBE_LISTENER_CAST(obj) ((ResinV8JSProbeListener *) (obj))
#define RESIN_V8_C_CALL_LISTENER_CAST(obj) ((ResinV8CCallListener *) (obj))
#define RESIN_V8_C_PROBE_LISTENER_CAST(obj) ((ResinV8CProbeListener *) (obj))

using namespace v8;

typedef void (* ResinV8CHook) (ResinInvocationContext * ic);

struct ResinV8RedirectClosure
{
  ResinV8Interceptor * parent;
  v8::Global<v8::Function> * callback;
};

struct ResinV8InvocationListener
{
  GObject object;

  Global<Object> * resource;

  ResinV8Interceptor * module;
};

struct ResinV8InvocationListenerClass
{
  GObjectClass object_class;
};

struct ResinV8JSCallListener
{
  ResinV8InvocationListener listener;

  Global<Function> * on_enter;
  Global<Function> * on_leave;
};

struct ResinV8JSCallListenerClass
{
  ResinV8InvocationListenerClass listener_class;
};

struct ResinV8JSProbeListener
{
  ResinV8InvocationListener listener;

  Global<Function> * on_hit;
};

struct ResinV8JSProbeListenerClass
{
  ResinV8InvocationListenerClass listener_class;
};

struct ResinV8CCallListener
{
  ResinV8InvocationListener listener;

  ResinV8CHook on_enter;
  ResinV8CHook on_leave;
};

struct ResinV8CCallListenerClass
{
  ResinV8InvocationListenerClass listener_class;
};

struct ResinV8CProbeListener
{
  ResinV8InvocationListener listener;

  ResinV8CHook on_hit;
};

struct ResinV8CProbeListenerClass
{
  ResinV8InvocationListenerClass listener_class;
};

struct ResinV8InvocationState
{
  ResinV8InvocationContext * jic;
};

struct ResinV8InvocationReturnValue
{
  Global<Object> * object;
  ResinInvocationContext * ic;

  ResinV8Interceptor * module;
};

struct ResinV8ReplaceEntry
{
  ResinInterceptor * interceptor;
  gpointer target;
  Global<Value> * replacement;
};

static gboolean resin_v8_interceptor_on_flush_timer_tick (
    ResinV8Interceptor * self);

RESINJS_DECLARE_GETTER (resinjs_interceptor_get_defaults)
RESINJS_DECLARE_SETTER (resinjs_interceptor_set_defaults)
RESINJS_DECLARE_FUNCTION (resinjs_interceptor_attach)
static void resin_v8_invocation_listener_destroy (
    ResinV8InvocationListener * listener);
RESINJS_DECLARE_FUNCTION (resinjs_interceptor_detach_all)
RESINJS_DECLARE_FUNCTION (resinjs_interceptor_replace)
RESINJS_DECLARE_FUNCTION (resinjs_interceptor_replace_fast)
static gboolean resin_v8_interceptor_parse_target (Local<Value> value,
    gpointer * target, ResinInterceptorOptions * instrumentation,
    ResinV8Interceptor * module);
static gboolean resin_v8_interceptor_parse_options (
    Local<Object> options, ResinInterceptorOptions * instrumentation,
    ResinV8Interceptor * module);
static void resin_v8_interceptor_clear_redirect (
    ResinInterceptorOptions * instrumentation);
static ResinRedirectWriteResult resin_v8_interceptor_emit_redirect (
    const ResinRedirectWriteDetails * details, gpointer user_data);
static void resin_v8_redirect_closure_free (ResinV8RedirectClosure * closure);
static gboolean resin_v8_interceptor_get_callback (Local<Object> obj,
    const gchar * name, Local<Function> * js_func, ResinV8CHook * c_func,
    ResinV8Interceptor * module);
static void resin_v8_handle_replace_ret (ResinV8Interceptor * self,
    gpointer target, Local<Value> replacement_value,
    ResinReplaceReturn replace_ret);
static void resin_v8_replace_entry_free (ResinV8ReplaceEntry * entry);
RESINJS_DECLARE_FUNCTION (resinjs_interceptor_revert)
RESINJS_DECLARE_FUNCTION (resinjs_interceptor_flush)

RESINJS_DECLARE_FUNCTION (resinjs_invocation_listener_detach)
static void resin_v8_invocation_listener_dispose (GObject * object);
static void resin_v8_invocation_listener_release_resource (
    ResinV8InvocationListener * self);
G_DEFINE_TYPE_EXTENDED (ResinV8InvocationListener,
                        resin_v8_invocation_listener,
                        G_TYPE_OBJECT,
                        G_TYPE_FLAG_ABSTRACT,
                        {})

static void resin_v8_js_call_listener_iface_init (gpointer g_iface,
    gpointer iface_data);
static void resin_v8_js_call_listener_dispose (GObject * object);
static void resin_v8_js_call_listener_on_enter (
    ResinInvocationListener * listener, ResinInvocationContext * ic);
static void resin_v8_js_call_listener_on_leave (
    ResinInvocationListener * listener, ResinInvocationContext * ic);
G_DEFINE_TYPE_EXTENDED (ResinV8JSCallListener,
                        resin_v8_js_call_listener,
                        RESIN_V8_TYPE_INVOCATION_LISTENER,
                        0,
                        G_IMPLEMENT_INTERFACE (RESIN_TYPE_INVOCATION_LISTENER,
                            resin_v8_js_call_listener_iface_init))

static void resin_v8_js_probe_listener_iface_init (gpointer g_iface,
    gpointer iface_data);
static void resin_v8_js_probe_listener_dispose (GObject * object);
static void resin_v8_js_probe_listener_on_enter (
    ResinInvocationListener * listener, ResinInvocationContext * ic);
G_DEFINE_TYPE_EXTENDED (ResinV8JSProbeListener,
                        resin_v8_js_probe_listener,
                        RESIN_V8_TYPE_INVOCATION_LISTENER,
                        0,
                        G_IMPLEMENT_INTERFACE (RESIN_TYPE_INVOCATION_LISTENER,
                            resin_v8_js_probe_listener_iface_init))

static void resin_v8_c_call_listener_iface_init (gpointer g_iface,
    gpointer iface_data);
static void resin_v8_c_call_listener_dispose (GObject * object);
static void resin_v8_c_call_listener_on_enter (
    ResinInvocationListener * listener, ResinInvocationContext * ic);
static void resin_v8_c_call_listener_on_leave (
    ResinInvocationListener * listener, ResinInvocationContext * ic);
G_DEFINE_TYPE_EXTENDED (ResinV8CCallListener,
                        resin_v8_c_call_listener,
                        RESIN_V8_TYPE_INVOCATION_LISTENER,
                        0,
                        G_IMPLEMENT_INTERFACE (RESIN_TYPE_INVOCATION_LISTENER,
                            resin_v8_c_call_listener_iface_init))

static void resin_v8_c_probe_listener_iface_init (gpointer g_iface,
    gpointer iface_data);
static void resin_v8_c_probe_listener_dispose (GObject * object);
static void resin_v8_c_probe_listener_on_enter (
    ResinInvocationListener * listener, ResinInvocationContext * ic);
G_DEFINE_TYPE_EXTENDED (ResinV8CProbeListener,
                        resin_v8_c_probe_listener,
                        RESIN_V8_TYPE_INVOCATION_LISTENER,
                        0,
                        G_IMPLEMENT_INTERFACE (RESIN_TYPE_INVOCATION_LISTENER,
                            resin_v8_c_probe_listener_iface_init))

static ResinV8InvocationContext * resin_v8_invocation_context_new_persistent (
    ResinV8Interceptor * parent);
static void resin_v8_invocation_context_release_persistent (
    ResinV8InvocationContext * self);
static void resin_v8_invocation_context_on_weak_notify (
    const WeakCallbackInfo<ResinV8InvocationContext> & info);
static void resin_v8_invocation_context_free (ResinV8InvocationContext * self);
RESINJS_DECLARE_GETTER (resinjs_invocation_context_get_return_address)
RESINJS_DECLARE_GETTER (resinjs_invocation_context_get_cpu_context)
RESINJS_DECLARE_GETTER (resinjs_invocation_context_get_system_error)
RESINJS_DECLARE_SETTER (resinjs_invocation_context_set_system_error)
RESINJS_DECLARE_GETTER (resinjs_invocation_context_get_thread_id)
RESINJS_DECLARE_GETTER (resinjs_invocation_context_get_depth)
static Intercepted resinjs_invocation_context_set_property (
    Local<Name> property, Local<Value> value,
    const PropertyCallbackInfo<Boolean> & info);

static ResinV8InvocationArgs * resin_v8_invocation_args_new_persistent (
    ResinV8Interceptor * parent);
static void resin_v8_invocation_args_release_persistent (
    ResinV8InvocationArgs * self);
static void resin_v8_invocation_args_on_weak_notify (
    const WeakCallbackInfo<ResinV8InvocationArgs> & info);
static void resin_v8_invocation_args_free (ResinV8InvocationArgs * self);
static Intercepted resinjs_invocation_args_get_nth (uint32_t index,
    const PropertyCallbackInfo<Value> & info);
static Intercepted resinjs_invocation_args_set_nth (uint32_t index,
    Local<Value> value, const PropertyCallbackInfo<Boolean> & info);

static ResinV8InvocationReturnValue *
    resin_v8_invocation_return_value_new_persistent (ResinV8Interceptor * parent);
static void resin_v8_invocation_return_value_release_persistent (
    ResinV8InvocationReturnValue * self);
static void resin_v8_invocation_return_value_on_weak_notify (
    const WeakCallbackInfo<ResinV8InvocationReturnValue> & info);
static void resin_v8_invocation_return_value_free (
    ResinV8InvocationReturnValue * self);
static void resin_v8_invocation_return_value_reset (
    ResinV8InvocationReturnValue * self, ResinInvocationContext * ic);
RESINJS_DECLARE_FUNCTION (resinjs_invocation_return_value_replace)

static ResinV8InvocationReturnValue *
    resin_v8_interceptor_obtain_invocation_return_value (ResinV8Interceptor * self);
static void resin_v8_interceptor_release_invocation_return_value (
    ResinV8Interceptor * self, ResinV8InvocationReturnValue * retval);

static const ResinV8Property resinjs_interceptor_values[] =
{
  {
    "defaults",
    resinjs_interceptor_get_defaults,
    resinjs_interceptor_set_defaults
  },

  { NULL, NULL, NULL }
};

static const ResinV8Function resinjs_interceptor_functions[] =
{
  { "_attach", resinjs_interceptor_attach },
  { "detachAll", resinjs_interceptor_detach_all },
  { "_replace", resinjs_interceptor_replace },
  { "_replaceFast", resinjs_interceptor_replace_fast },
  { "revert", resinjs_interceptor_revert },
  { "flush", resinjs_interceptor_flush },

  { NULL, NULL }
};

static const ResinV8Function resinjs_invocation_listener_functions[] =
{
  { "detach", resinjs_invocation_listener_detach },

  { NULL, NULL }
};

static const ResinV8Property resinjs_invocation_context_values[] =
{
  {
    "returnAddress",
    resinjs_invocation_context_get_return_address,
    NULL
  },
  {
    "context",
    resinjs_invocation_context_get_cpu_context,
    NULL
  },
  {
    RESINJS_SYSTEM_ERROR_FIELD,
    resinjs_invocation_context_get_system_error,
    resinjs_invocation_context_set_system_error
  },
  {
    "threadId",
    resinjs_invocation_context_get_thread_id,
    NULL
  },
  {
    "depth",
    resinjs_invocation_context_get_depth,
    NULL
  },

  { NULL, NULL, NULL }
};

static const ResinV8Function resinjs_invocation_return_value_functions[] =
{
  { "replace", resinjs_invocation_return_value_replace },

  { NULL, NULL }
};

void
_resin_v8_interceptor_init (ResinV8Interceptor * self,
                          ResinV8Core * core,
                          ResinV8CodeWriter * writer,
                          Local<ObjectTemplate> scope)
{
  auto isolate = core->isolate;

  self->core = core;

  self->interceptor = resin_interceptor_obtain ();

  cs_open (RESIN_DEFAULT_CS_ARCH, RESIN_DEFAULT_CS_MODE, &self->capstone);

  self->writer = writer;
  self->defaults_value = nullptr;
  self->default_redirect_closure = nullptr;

  self->invocation_listeners = g_hash_table_new_full (NULL, NULL, NULL,
      (GDestroyNotify) resin_v8_invocation_listener_destroy);
  self->invocation_context_values = g_hash_table_new_full (NULL, NULL, NULL,
      (GDestroyNotify) resin_v8_invocation_context_free);
  self->invocation_args_values = g_hash_table_new_full (NULL, NULL, NULL,
      (GDestroyNotify) resin_v8_invocation_args_free);
  self->invocation_return_values = g_hash_table_new_full (NULL, NULL, NULL,
      (GDestroyNotify) resin_v8_invocation_return_value_free);
  self->replacement_by_address = g_hash_table_new_full (NULL, NULL, NULL,
      (GDestroyNotify) resin_v8_replace_entry_free);
  self->flush_timer = NULL;

  auto module = External::New (isolate, self, kExternalPointerTypeTagDefault);

  auto interceptor = _resin_v8_create_module ("Interceptor", scope, isolate);
  _resin_v8_module_add (module, interceptor, resinjs_interceptor_functions,
      isolate);
  _resin_v8_module_add (module, interceptor, resinjs_interceptor_values,
      isolate);

  auto listener = _resin_v8_create_class ("InvocationListener", nullptr, scope,
      module, isolate);
  _resin_v8_class_add (listener, resinjs_invocation_listener_functions, module,
      isolate);
  self->invocation_listener = new Global<FunctionTemplate> (isolate, listener);

  auto ic = _resin_v8_create_class ("InvocationContext", nullptr, scope,
      module, isolate);
  _resin_v8_class_add (ic, resinjs_invocation_context_values, module, isolate);
  ic->InstanceTemplate ()->SetHandler (NamedPropertyHandlerConfiguration (
      nullptr, resinjs_invocation_context_set_property, nullptr, nullptr,
      nullptr, module, PropertyHandlerFlags::kNonMasking));
  self->invocation_context = new Global<FunctionTemplate> (isolate, ic);

  auto ia = _resin_v8_create_class ("InvocationArgs", nullptr, scope, module,
      isolate);
  ia->InstanceTemplate ()->SetHandler (IndexedPropertyHandlerConfiguration (
      resinjs_invocation_args_get_nth, resinjs_invocation_args_set_nth, nullptr,
      nullptr, nullptr, module));
  self->invocation_args = new Global<FunctionTemplate> (isolate, ia);

  auto ir = _resin_v8_create_class ("InvocationReturnValue", nullptr, scope,
      module, isolate);
  auto native_pointer = Local<FunctionTemplate>::New (isolate,
      *core->native_pointer);
  ir->Inherit (native_pointer);
  _resin_v8_class_add (ir, resinjs_invocation_return_value_functions, module,
      isolate);
  ir->InstanceTemplate ()->SetInternalFieldCount (2);
  self->invocation_return = new Global<FunctionTemplate> (isolate, ir);
}

void
_resin_v8_interceptor_realize (ResinV8Interceptor * self)
{
  auto isolate = self->core->isolate;
  auto context = isolate->GetCurrentContext ();

  auto listener = Local<FunctionTemplate>::New (isolate,
      *self->invocation_listener);
  auto listener_value = listener->GetFunction (context).ToLocalChecked ()
      ->NewInstance (context, 0, nullptr).ToLocalChecked ();
  self->invocation_listener_value =
      new Global<Object> (isolate, listener_value);

  auto ic = Local<FunctionTemplate>::New (isolate, *self->invocation_context);
  auto ic_value = ic->GetFunction (context).ToLocalChecked ()
      ->NewInstance (context, 0, nullptr).ToLocalChecked ();
  self->invocation_context_value = new Global<Object> (isolate, ic_value);

  auto ia = Local<FunctionTemplate>::New (isolate, *self->invocation_args);
  auto ia_value = ia->GetFunction (context).ToLocalChecked ()
      ->NewInstance (context, 0, nullptr).ToLocalChecked ();
  self->invocation_args_value = new Global<Object> (isolate, ia_value);

  auto ir = Local<FunctionTemplate>::New (isolate, *self->invocation_return);
  auto ir_value = ir->GetFunction (context).ToLocalChecked ()
      ->NewInstance (context, 0, nullptr).ToLocalChecked ();
  self->invocation_return_value = new Global<Object> (isolate, ir_value);

  self->cached_invocation_context =
      resin_v8_invocation_context_new_persistent (self);
  self->cached_invocation_context_in_use = FALSE;

  self->cached_invocation_args =
      resin_v8_invocation_args_new_persistent (self);
  self->cached_invocation_args_in_use = FALSE;

  self->cached_invocation_return_value =
      resin_v8_invocation_return_value_new_persistent (self);
  self->cached_invocation_return_value_in_use = FALSE;
}

void
_resin_v8_interceptor_flush (ResinV8Interceptor * self)
{
  auto core = self->core;
  gboolean flushed;

  g_hash_table_remove_all (self->invocation_listeners);
  g_hash_table_remove_all (self->replacement_by_address);

  {
    ScriptUnlocker unlocker (core);

    flushed = resin_interceptor_flush (self->interceptor);
  }

  if (!flushed && self->flush_timer == NULL)
  {
    auto source = g_timeout_source_new (10);
    g_source_set_callback (source,
        (GSourceFunc) resin_v8_interceptor_on_flush_timer_tick, self, NULL);
    self->flush_timer = source;

    _resin_v8_core_pin (core);

    {
      ScriptUnlocker unlocker (core);

      g_source_attach (source,
          resin_script_scheduler_get_js_context (core->scheduler));
      g_source_unref (source);
    }
  }
}

static gboolean
resin_v8_interceptor_on_flush_timer_tick (ResinV8Interceptor * self)
{
  gboolean flushed = resin_interceptor_flush (self->interceptor);
  if (flushed)
  {
    ResinV8Core * core = self->core;

    ScriptScope scope (core->script);
    _resin_v8_core_unpin (core);
    self->flush_timer = NULL;
  }

  return !flushed;
}

void
_resin_v8_interceptor_dispose (ResinV8Interceptor * self)
{
  g_assert (self->flush_timer == NULL);

  if (self->defaults_value != nullptr)
  {
    ResinInterceptorOptions empty = { 0, };

    resin_interceptor_set_default_options (self->interceptor, &empty);

    delete self->defaults_value;
    self->defaults_value = nullptr;
  }

  if (self->default_redirect_closure != nullptr)
  {
    resin_v8_redirect_closure_free (
        (ResinV8RedirectClosure *) self->default_redirect_closure);
    self->default_redirect_closure = nullptr;
  }

  resin_v8_invocation_context_release_persistent (
      self->cached_invocation_context);
  resin_v8_invocation_args_release_persistent (
      self->cached_invocation_args);
  resin_v8_invocation_return_value_release_persistent (
      self->cached_invocation_return_value);
  self->cached_invocation_context = NULL;
  self->cached_invocation_args = NULL;
  self->cached_invocation_return_value = NULL;

  delete self->invocation_return_value;
  self->invocation_return_value = nullptr;

  delete self->invocation_args_value;
  self->invocation_args_value = nullptr;

  delete self->invocation_context_value;
  self->invocation_context_value = nullptr;

  delete self->invocation_listener_value;
  self->invocation_listener_value = nullptr;

  delete self->invocation_return;
  self->invocation_return = nullptr;

  delete self->invocation_args;
  self->invocation_args = nullptr;

  delete self->invocation_context;
  self->invocation_context = nullptr;

  delete self->invocation_listener;
  self->invocation_listener = nullptr;

  g_hash_table_unref (self->invocation_context_values);
  self->invocation_context_values = NULL;

  g_hash_table_unref (self->invocation_args_values);
  self->invocation_args_values = NULL;

  g_hash_table_unref (self->invocation_return_values);
  self->invocation_return_values = NULL;
}

void
_resin_v8_interceptor_finalize (ResinV8Interceptor * self)
{
  g_hash_table_unref (self->invocation_listeners);
  g_hash_table_unref (self->replacement_by_address);

  g_object_unref (self->interceptor);
  self->interceptor = NULL;

  cs_close (&self->capstone);
}

RESINJS_DEFINE_GETTER (resinjs_interceptor_get_defaults)
{
  if (module->defaults_value == nullptr)
  {
    info.GetReturnValue ().Set (Object::New (isolate));
    return;
  }

  info.GetReturnValue ().Set (
      Local<Object>::New (isolate, *module->defaults_value));
}

RESINJS_DEFINE_SETTER (resinjs_interceptor_set_defaults)
{
  if (!value->IsObject ())
  {
    _resin_v8_throw_ascii_literal (isolate, "expected an object");
    return;
  }

  auto options_obj = value.As<Object> ();

  ResinInterceptorOptions options = {};
  if (!resin_v8_interceptor_parse_options (options_obj, &options, module))
  {
    resin_v8_interceptor_clear_redirect (&options);
    return;
  }

  resin_interceptor_set_default_options (module->interceptor, &options);

  if (module->default_redirect_closure != nullptr)
    resin_v8_redirect_closure_free (
        (ResinV8RedirectClosure *) module->default_redirect_closure);
  module->default_redirect_closure = options.write_redirect_data;

  delete module->defaults_value;
  module->defaults_value = new Global<Object> (isolate, options_obj);
}

RESINJS_DEFINE_FUNCTION (resinjs_interceptor_attach)
{
  if (info.Length () < 3)
  {
    _resin_v8_throw_ascii_literal (isolate, "missing argument");
    return;
  }

  gpointer target;
  ResinV8InvocationListener * listener;
  ResinAttachOptions options = {};
  auto target_val = info[0];
  auto callback_val = info[1];
  const gchar * subject = "instruction";

  auto native_pointer = Local<FunctionTemplate>::New (isolate,
      *core->native_pointer);
  if (callback_val->IsFunction ())
  {
    auto l = RESIN_V8_JS_PROBE_LISTENER (
        g_object_new (RESIN_V8_TYPE_JS_PROBE_LISTENER, NULL));
    l->on_hit = new Global<Function> (isolate, callback_val.As<Function> ());

    listener = RESIN_V8_INVOCATION_LISTENER (l);
  }
  else if (native_pointer->HasInstance (callback_val))
  {
    auto l = RESIN_V8_C_PROBE_LISTENER (
        g_object_new (RESIN_V8_TYPE_C_PROBE_LISTENER, NULL));
    l->on_hit = RESIN_POINTER_TO_FUNCPTR (ResinV8CHook,
        RESINJS_NATIVE_POINTER_VALUE (callback_val.As<Object> ()));

    listener = RESIN_V8_INVOCATION_LISTENER (l);
  }
  else
  {
    Local<Function> on_enter_js, on_leave_js;
    ResinV8CHook on_enter_c = NULL, on_leave_c = NULL;

    if (!callback_val->IsObject ())
    {
      _resin_v8_throw_ascii_literal (isolate, "expected at least one callback");
      return;
    }

    subject = "function";

    auto callbacks = callback_val.As<Object> ();
    if (!resin_v8_interceptor_get_callback (callbacks, "onEnter", &on_enter_js,
        &on_enter_c, module))
      return;
    if (!resin_v8_interceptor_get_callback (callbacks, "onLeave", &on_leave_js,
        &on_leave_c, module))
      return;

    if (!on_enter_js.IsEmpty () || !on_leave_js.IsEmpty ())
    {
      auto l = RESIN_V8_JS_CALL_LISTENER (
          g_object_new (RESIN_V8_TYPE_JS_CALL_LISTENER, NULL));
      if (!on_enter_js.IsEmpty ())
        l->on_enter = new Global<Function> (isolate, on_enter_js);
      if (!on_leave_js.IsEmpty ())
        l->on_leave = new Global<Function> (isolate, on_leave_js);

      listener = RESIN_V8_INVOCATION_LISTENER (l);
    }
    else if (on_enter_c != NULL || on_leave_c != NULL)
    {
      auto l = RESIN_V8_C_CALL_LISTENER (
          g_object_new (RESIN_V8_TYPE_C_CALL_LISTENER, NULL));
      l->on_enter = on_enter_c;
      l->on_leave = on_leave_c;

      listener = RESIN_V8_INVOCATION_LISTENER (l);
    }
    else
    {
      _resin_v8_throw_ascii_literal (isolate, "expected at least one callback");
      return;
    }
  }

  listener->resource = new Global<Object> (isolate, callback_val.As<Object> ());
  listener->module = module;

  gpointer listener_function_data;
  auto data_val = info[2];
  if (!data_val->IsUndefined ())
  {
    if (!_resin_v8_native_pointer_get (data_val, &listener_function_data, core))
    {
      g_object_unref (listener);
      return;
    }
  }
  else
  {
    listener_function_data = NULL;
  }

  if (!resin_v8_interceptor_parse_target (target_val, &target,
      &options.instrumentation, module))
  {
    g_object_unref (listener);
    return;
  }

  options.listener_function_data = listener_function_data;
  auto attach_ret = resin_interceptor_attach (module->interceptor, target,
      RESIN_INVOCATION_LISTENER (listener), &options);

  resin_v8_interceptor_clear_redirect (&options.instrumentation);

  if (attach_ret == RESIN_ATTACH_OK)
  {
    auto listener_template_value (Local<Object>::New (isolate,
        *module->invocation_listener_value));
    auto listener_value (listener_template_value->Clone ());
    listener_value->SetAlignedPointerInInternalField (0, listener,
        kEmbedderDataTypeTagDefault);

    g_hash_table_add (module->invocation_listeners, listener);

    info.GetReturnValue ().Set (listener_value);
  }
  else
  {
    g_object_unref (listener);
  }

  switch (attach_ret)
  {
    case RESIN_ATTACH_OK:
      break;
    case RESIN_ATTACH_INVALID_INSTRUCTION:
    {
      _resin_v8_throw_ascii (isolate, "unable to intercept %s at %p; "
          "no instruction could be decoded there", subject, target);
      break;
    }
    case RESIN_ATTACH_WRONG_SIGNATURE:
    {
      _resin_v8_throw_ascii (isolate, "unable to intercept %s at %p; "
          "please file a bug", subject, target);
      break;
    }
    case RESIN_ATTACH_ALREADY_ATTACHED:
      _resin_v8_throw_ascii_literal (isolate,
          "already attached to this function");
      break;
    case RESIN_ATTACH_POLICY_VIOLATION:
      _resin_v8_throw_ascii_literal (isolate,
          "not permitted by code-signing policy");
      break;
    case RESIN_ATTACH_WRONG_TYPE:
      _resin_v8_throw_ascii_literal (isolate, "wrong type");
      break;
    default:
      g_assert_not_reached ();
  }
}

static void
resin_v8_invocation_listener_destroy (ResinV8InvocationListener * listener)
{
  resin_interceptor_detach (listener->module->interceptor,
      RESIN_INVOCATION_LISTENER (listener));
  g_object_unref (listener);
}

static void
resin_v8_interceptor_detach (ResinV8Interceptor * self,
                           ResinV8InvocationListener * listener)
{
  g_hash_table_remove (self->invocation_listeners, listener);
}

RESINJS_DEFINE_FUNCTION (resinjs_interceptor_detach_all)
{
  g_hash_table_remove_all (module->invocation_listeners);
}

RESINJS_DEFINE_FUNCTION (resinjs_interceptor_replace)
{
  if (info.Length () < 2)
  {
    _resin_v8_throw_ascii_literal (isolate,
        "expected a target and a replacement");
    return;
  }

  gpointer target, replacement_function, replacement_data = NULL;
  ResinReplaceOptions options = {};

  if (!_resin_v8_native_pointer_get (info[1], &replacement_function, core))
    return;

  if (info.Length () >= 3 && !info[2]->IsUndefined ())
  {
    if (!_resin_v8_native_pointer_get (info[2], &replacement_data, core))
      return;
  }

  if (!resin_v8_interceptor_parse_target (info[0], &target,
      &options.instrumentation, module))
    return;

  options.replacement_data = replacement_data;
  auto replace_ret = resin_interceptor_replace (module->interceptor, target,
      replacement_function, NULL, &options);

  resin_v8_interceptor_clear_redirect (&options.instrumentation);

  resin_v8_handle_replace_ret (module, target, info[1], replace_ret);
}

RESINJS_DEFINE_FUNCTION (resinjs_interceptor_replace_fast)
{
  if (info.Length () < 2)
  {
    _resin_v8_throw_ascii_literal (isolate,
        "expected a target and a replacement");
    return;
  }

  gpointer target, replacement_function, original_function;
  ResinInterceptorOptions options = {};

  if (!_resin_v8_native_pointer_get (info[1], &replacement_function, core))
    return;

  if (!resin_v8_interceptor_parse_target (info[0], &target, &options, module))
    return;

  auto replace_ret = resin_interceptor_replace_fast (module->interceptor, target,
      replacement_function, &original_function, &options);

  resin_v8_interceptor_clear_redirect (&options);

  resin_v8_handle_replace_ret (module, target, info[1], replace_ret);

  if (replace_ret == RESIN_REPLACE_OK)
  {
    info.GetReturnValue ().Set (_resin_v8_native_pointer_new (
          GSIZE_TO_POINTER (original_function), core));
  }
}

static gboolean
resin_v8_interceptor_parse_target (Local<Value> value,
                                 gpointer * target,
                                 ResinInterceptorOptions * instrumentation,
                                 ResinV8Interceptor * module)
{
  auto core = module->core;
  auto isolate = core->isolate;
  auto context = isolate->GetCurrentContext ();
  Local<Value> target_val;

  if (value->IsObject ())
  {
    auto obj = value.As<Object> ();

    if (!obj->Get (context, _resin_v8_string_new_ascii (isolate, "target"))
        .ToLocal (&target_val))
      return FALSE;

    if (!target_val->IsUndefined ())
    {
      if (!_resin_v8_native_pointer_get (target_val, target, core))
        return FALSE;

      return resin_v8_interceptor_parse_options (obj, instrumentation,
          module);
    }
  }

  return _resin_v8_native_pointer_get (value, target, core);
}

static gboolean
resin_v8_interceptor_parse_options (Local<Object> options,
                                  ResinInterceptorOptions * instrumentation,
                                  ResinV8Interceptor * module)
{
  auto core = module->core;
  auto isolate = core->isolate;
  auto context = isolate->GetCurrentContext ();
  Local<Value> scratch_val, scenario_val, relocation_val;

  if (!options->Get (context,
      _resin_v8_string_new_ascii (isolate, "scratchRegister"))
      .ToLocal (&scratch_val))
    return FALSE;
  if (!scratch_val->IsUndefined ())
  {
    String::Utf8Value name (isolate, scratch_val);
#if defined (HAVE_ARM64)
    arm64_reg reg;
    if (!_resin_parse_arm64_register (isolate, *name, &reg))
      return FALSE;
    instrumentation->scratch_register = reg;
#elif defined (HAVE_MIPS)
    mips_reg reg;
    if (!_resin_parse_mips_register (isolate, *name, &reg))
      return FALSE;
    instrumentation->scratch_register = reg;
#else
    _resin_v8_throw_ascii_literal (isolate,
        "scratchRegister is not supported on this architecture");
    return FALSE;
#endif
  }

  if (!options->Get (context, _resin_v8_string_new_ascii (isolate, "scenario"))
      .ToLocal (&scenario_val))
    return FALSE;
  if (!scenario_val->IsUndefined ())
  {
    gint scenario;
    if (!_resin_v8_enum_get (scenario_val, RESIN_TYPE_INTERCEPTOR_SCENARIO,
        &scenario, core))
      return FALSE;
    instrumentation->scenario = (ResinInterceptorScenario) scenario;
  }

  if (!options->Get (context, _resin_v8_string_new_ascii (isolate, "relocation"))
      .ToLocal (&relocation_val))
    return FALSE;
  if (!relocation_val->IsUndefined ())
  {
    gint policy;
    if (!_resin_v8_enum_get (relocation_val, RESIN_TYPE_RELOCATION_POLICY,
        &policy, core))
      return FALSE;
    instrumentation->relocation_policy = (ResinRelocationPolicy) policy;
  }

  Local<Value> write_redirect_val;
  if (!options->Get (context,
      _resin_v8_string_new_ascii (isolate, "writeRedirect"))
      .ToLocal (&write_redirect_val))
    return FALSE;
  if (!write_redirect_val->IsUndefined ())
  {
    if (!write_redirect_val->IsFunction ())
    {
      _resin_v8_throw_ascii_literal (isolate, "writeRedirect must be a function");
      return FALSE;
    }

    auto closure = g_slice_new (ResinV8RedirectClosure);
    closure->parent = module;
    closure->callback =
        new Global<Function> (isolate, write_redirect_val.As<Function> ());

    instrumentation->write_redirect = resin_v8_interceptor_emit_redirect;
    instrumentation->write_redirect_data = closure;
  }

  Local<Value> space_hint_val;
  if (!options->Get (context,
      _resin_v8_string_new_ascii (isolate, "redirectSpaceHint"))
      .ToLocal (&space_hint_val))
    return FALSE;
  if (!space_hint_val->IsUndefined ())
  {
    uint32_t hint;
    if (!space_hint_val->Uint32Value (context).To (&hint))
      return FALSE;
    instrumentation->redirect_space_hint = hint;
  }

  return TRUE;
}

static ResinRedirectWriteResult
resin_v8_interceptor_emit_redirect (const ResinRedirectWriteDetails * details,
                                  gpointer user_data)
{
  auto closure = (ResinV8RedirectClosure *) user_data;
  auto self = closure->parent;
  auto core = self->core;
  auto isolate = core->isolate;
  ResinRedirectWriteResult result = RESIN_REDIRECT_WRITTEN;

  ScriptScope scope (core->script);
  auto context = isolate->GetCurrentContext ();

  auto writer = _resin_v8_default_writer_new_persistent (self->writer);
  _resin_v8_default_writer_reset (writer,
      (ResinV8DefaultWriterImpl *) details->writer);

  auto writer_object = Local<Object>::New (isolate, *writer->object);

  auto d = Object::New (isolate);
  _resin_v8_object_set (d, "writer", writer_object, core);
  _resin_v8_object_set_pointer (d, "target", details->target, core);
  if (details->scratch_register != 0)
  {
    _resin_v8_object_set_ascii (d, "scratchRegister",
        cs_reg_name (self->capstone, details->scratch_register), core);
  }
  _resin_v8_object_set_uint (d, "capacity", details->capacity, core);

  auto callback = Local<Function>::New (isolate, *closure->callback);
  auto recv = Undefined (isolate);
  Local<Value> argv[] = { d };
  auto ret = callback->Call (context, recv, G_N_ELEMENTS (argv), argv);
  if (ret.IsEmpty ())
  {
    scope.ProcessAnyPendingException ();
    result = RESIN_REDIRECT_DECLINED;
  }

  _resin_v8_default_writer_reset (writer, NULL);
  _resin_v8_default_writer_release_persistent (writer);

  return result;
}

static void
resin_v8_interceptor_clear_redirect (ResinInterceptorOptions * instrumentation)
{
  if (instrumentation->write_redirect == NULL)
    return;

  resin_v8_redirect_closure_free (
      (ResinV8RedirectClosure *) instrumentation->write_redirect_data);
  instrumentation->write_redirect = NULL;
  instrumentation->write_redirect_data = NULL;
}

static void
resin_v8_redirect_closure_free (ResinV8RedirectClosure * closure)
{
  delete closure->callback;

  g_slice_free (ResinV8RedirectClosure, closure);
}

static gboolean
resin_v8_interceptor_get_callback (Local<Object> obj,
                                 const gchar * name,
                                 Local<Function> * js_func,
                                 ResinV8CHook * c_func,
                                 ResinV8Interceptor * module)
{
  auto core = module->core;
  auto isolate = core->isolate;
  auto context = isolate->GetCurrentContext ();
  auto native_pointer = Local<FunctionTemplate>::New (isolate,
      *core->native_pointer);
  Local<Value> v;

  *c_func = NULL;

  if (!obj->Get (context, _resin_v8_string_new_ascii (isolate, name))
      .ToLocal (&v))
    return FALSE;

  if (v->IsFunction ())
  {
    *js_func = v.As<Function> ();
    return TRUE;
  }

  if (v->IsUndefined () || v->IsNull ())
    return TRUE;

  if (native_pointer->HasInstance (v))
  {
    *c_func = RESIN_POINTER_TO_FUNCPTR (ResinV8CHook,
        RESINJS_NATIVE_POINTER_VALUE (v.As<Object> ()));
    return TRUE;
  }

  _resin_v8_throw_ascii_literal (isolate,
      "expected a function or a NativePointer");
  return FALSE;
}

static void
resin_v8_handle_replace_ret (ResinV8Interceptor * self,
                           gpointer target,
                           Local<Value> replacement_value,
                           ResinReplaceReturn replace_ret)
{
  ResinV8Core * core = self->core;
  auto isolate = core->isolate;

  switch (replace_ret)
  {
    case RESIN_REPLACE_OK:
    {
      auto entry = g_slice_new (ResinV8ReplaceEntry);
      entry->interceptor = self->interceptor;
      entry->target = target;
      entry->replacement = new Global<Value> (isolate, replacement_value);

      g_hash_table_insert (self->replacement_by_address, target, entry);

      break;
    }
    case RESIN_REPLACE_INVALID_INSTRUCTION:
    {
      _resin_v8_throw_ascii (isolate, "unable to intercept function at %p; "
          "no instruction could be decoded there", target);
      break;
    }
    case RESIN_REPLACE_WRONG_SIGNATURE:
    {
      _resin_v8_throw_ascii (isolate, "unable to intercept function at %p; "
          "please file a bug", target);
      break;
    }
    case RESIN_REPLACE_ALREADY_REPLACED:
      _resin_v8_throw_ascii_literal (isolate, "already replaced this function");
      break;
    case RESIN_REPLACE_POLICY_VIOLATION:
      _resin_v8_throw_ascii_literal (isolate,
          "not permitted by code-signing policy");
      break;
    case RESIN_REPLACE_WRONG_TYPE:
      _resin_v8_throw_ascii_literal (isolate, "wrong type");
      break;
    default:
      g_assert_not_reached ();
  }
}

static void
resin_v8_replace_entry_free (ResinV8ReplaceEntry * entry)
{
  resin_interceptor_revert (entry->interceptor, entry->target);

  delete entry->replacement;

  g_slice_free (ResinV8ReplaceEntry, entry);
}

RESINJS_DEFINE_FUNCTION (resinjs_interceptor_revert)
{
  gpointer target;
  if (!_resin_v8_args_parse (args, "p", &target))
    return;

  g_hash_table_remove (module->replacement_by_address, target);
}

RESINJS_DEFINE_FUNCTION (resinjs_interceptor_flush)
{
  auto interceptor = module->interceptor;

  resin_interceptor_end_transaction (interceptor);
  resin_interceptor_begin_transaction (interceptor);
}

RESINJS_DEFINE_CLASS_METHOD (resinjs_invocation_listener_detach,
                           ResinV8InvocationListener)
{
  if (self != NULL)
  {
    wrapper->SetAlignedPointerInInternalField (0, NULL,
        kEmbedderDataTypeTagDefault);

    resin_v8_interceptor_detach (module, self);
  }
}

static void
resin_v8_invocation_listener_class_init (ResinV8InvocationListenerClass * klass)
{
  auto object_class = G_OBJECT_CLASS (klass);

  object_class->dispose = resin_v8_invocation_listener_dispose;
}

static void
resin_v8_invocation_listener_init (ResinV8InvocationListener * self)
{
}

static void
resin_v8_invocation_listener_dispose (GObject * object)
{
  g_assert (RESIN_V8_INVOCATION_LISTENER (object)->resource == nullptr);

  G_OBJECT_CLASS (resin_v8_invocation_listener_parent_class)->dispose (object);
}

static void
resin_v8_invocation_listener_release_resource (ResinV8InvocationListener * self)
{
  delete self->resource;
  self->resource = nullptr;
}

static void
resin_v8_js_call_listener_class_init (ResinV8JSCallListenerClass * klass)
{
  auto object_class = G_OBJECT_CLASS (klass);

  object_class->dispose = resin_v8_js_call_listener_dispose;
}

static void
resin_v8_js_call_listener_iface_init (gpointer g_iface,
                                    gpointer iface_data)
{
  auto iface = (ResinInvocationListenerInterface *) g_iface;

  iface->on_enter = resin_v8_js_call_listener_on_enter;
  iface->on_leave = resin_v8_js_call_listener_on_leave;
}

static void
resin_v8_js_call_listener_init (ResinV8JSCallListener * self)
{
}

static void
resin_v8_js_call_listener_dispose (GObject * object)
{
  auto self = RESIN_V8_JS_CALL_LISTENER (object);
  auto base_listener = RESIN_V8_INVOCATION_LISTENER (object);

  {
    ScriptScope scope (base_listener->module->core->script);

    delete self->on_enter;
    self->on_enter = nullptr;

    delete self->on_leave;
    self->on_leave = nullptr;

    resin_v8_invocation_listener_release_resource (base_listener);
  }

  G_OBJECT_CLASS (resin_v8_js_call_listener_parent_class)->dispose (object);
}

static void
resin_v8_js_call_listener_on_enter (ResinInvocationListener * listener,
                                  ResinInvocationContext * ic)
{
  auto self = RESIN_V8_JS_CALL_LISTENER_CAST (listener);
  auto state = RESIN_IC_GET_INVOCATION_DATA (ic, ResinV8InvocationState);

  if (self->on_enter != nullptr)
  {
    auto module = RESIN_V8_INVOCATION_LISTENER_CAST (listener)->module;
    auto core = module->core;
    ScriptScope scope (core->script);
    auto isolate = core->isolate;
    auto context = isolate->GetCurrentContext ();

    auto on_enter = Local<Function>::New (isolate, *self->on_enter);

    auto jic = _resin_v8_interceptor_obtain_invocation_context (module);
    _resin_v8_invocation_context_reset (jic, ic);
    auto recv = Local<Object>::New (isolate, *jic->object);

    auto args = _resin_v8_interceptor_obtain_invocation_args (module);
    _resin_v8_invocation_args_reset (args, ic);
    auto args_object = Local<Object>::New (isolate, *args->object);

    Local<Value> argv[] = { args_object };
    auto result = on_enter->Call (context, recv, G_N_ELEMENTS (argv), argv);
    if (result.IsEmpty ())
      scope.ProcessAnyPendingException ();

    _resin_v8_invocation_args_reset (args, NULL);
    _resin_v8_interceptor_release_invocation_args (module, args);

    _resin_v8_invocation_context_reset (jic, NULL);
    if (self->on_leave != nullptr || jic->dirty)
    {
      state->jic = jic;
    }
    else
    {
      _resin_v8_interceptor_release_invocation_context (module, jic);
      state->jic = NULL;
    }
  }
  else
  {
    state->jic = NULL;
  }
}

static void
resin_v8_js_call_listener_on_leave (ResinInvocationListener * listener,
                                  ResinInvocationContext * ic)
{
  auto self = RESIN_V8_JS_CALL_LISTENER_CAST (listener);
  auto module = RESIN_V8_INVOCATION_LISTENER_CAST (listener)->module;
  auto core = module->core;
  auto state = RESIN_IC_GET_INVOCATION_DATA (ic, ResinV8InvocationState);

  if (self->on_leave != nullptr)
  {
    ScriptScope scope (core->script);

    auto jic = (self->on_enter != nullptr) ? state->jic : NULL;
    if (jic == NULL)
    {
      if (self->on_enter != nullptr)
        return;
      jic = _resin_v8_interceptor_obtain_invocation_context (module);
    }
    _resin_v8_invocation_context_reset (jic, ic);

    auto isolate = core->isolate;
    auto context = isolate->GetCurrentContext ();

    auto on_leave = Local<Function>::New (isolate, *self->on_leave);

    auto recv = Local<Object>::New (isolate, *jic->object);

    auto retval = resin_v8_interceptor_obtain_invocation_return_value (module);
    resin_v8_invocation_return_value_reset (retval, ic);
    auto retval_object = Local<Object>::New (isolate, *retval->object);
    retval_object->SetInternalField (0, BigInt::NewFromUnsigned (isolate,
        GPOINTER_TO_SIZE (resin_invocation_context_get_return_value (ic))));

    Local<Value> argv[] = { retval_object };
    auto result = on_leave->Call (context, recv, G_N_ELEMENTS (argv), argv);
    if (result.IsEmpty ())
      scope.ProcessAnyPendingException ();

    resin_v8_invocation_return_value_reset (retval, NULL);
    resin_v8_interceptor_release_invocation_return_value (module, retval);

    _resin_v8_invocation_context_reset (jic, NULL);
    _resin_v8_interceptor_release_invocation_context (module, jic);
  }
  else if (state->jic != NULL)
  {
    ScriptScope scope (core->script);

    _resin_v8_interceptor_release_invocation_context (module, state->jic);
  }
}

static void
resin_v8_js_probe_listener_class_init (ResinV8JSProbeListenerClass * klass)
{
  auto object_class = G_OBJECT_CLASS (klass);

  object_class->dispose = resin_v8_js_probe_listener_dispose;
}

static void
resin_v8_js_probe_listener_iface_init (gpointer g_iface,
                                     gpointer iface_data)
{
  auto iface = (ResinInvocationListenerInterface *) g_iface;

  iface->on_enter = resin_v8_js_probe_listener_on_enter;
  iface->on_leave = NULL;
}

static void
resin_v8_js_probe_listener_init (ResinV8JSProbeListener * self)
{
}

static void
resin_v8_js_probe_listener_dispose (GObject * object)
{
  auto self = RESIN_V8_JS_PROBE_LISTENER (object);
  auto base_listener = RESIN_V8_INVOCATION_LISTENER (object);

  {
    ScriptScope scope (base_listener->module->core->script);

    delete self->on_hit;
    self->on_hit = nullptr;

    resin_v8_invocation_listener_release_resource (base_listener);
  }

  G_OBJECT_CLASS (resin_v8_js_probe_listener_parent_class)->dispose (object);
}

static void
resin_v8_js_probe_listener_on_enter (ResinInvocationListener * listener,
                                   ResinInvocationContext * ic)
{
  auto self = RESIN_V8_JS_PROBE_LISTENER_CAST (listener);
  auto module = RESIN_V8_INVOCATION_LISTENER_CAST (listener)->module;
  auto core = module->core;

  ScriptScope scope (core->script);
  auto isolate = core->isolate;
  auto context = isolate->GetCurrentContext ();

  auto on_hit = Local<Function>::New (isolate, *self->on_hit);

  auto jic = _resin_v8_interceptor_obtain_invocation_context (module);
  _resin_v8_invocation_context_reset (jic, ic);
  auto recv = Local<Object>::New (isolate, *jic->object);

  auto args = _resin_v8_interceptor_obtain_invocation_args (module);
  _resin_v8_invocation_args_reset (args, ic);
  auto args_object = Local<Object>::New (isolate, *args->object);

  Local<Value> argv[] = { args_object };
  auto result = on_hit->Call (context, recv, G_N_ELEMENTS (argv), argv);
  if (result.IsEmpty ())
    scope.ProcessAnyPendingException ();

  _resin_v8_invocation_args_reset (args, NULL);
  _resin_v8_interceptor_release_invocation_args (module, args);

  _resin_v8_invocation_context_reset (jic, NULL);
  _resin_v8_interceptor_release_invocation_context (module, jic);
}

static void
resin_v8_c_call_listener_class_init (ResinV8CCallListenerClass * klass)
{
  auto object_class = G_OBJECT_CLASS (klass);

  object_class->dispose = resin_v8_c_call_listener_dispose;
}

static void
resin_v8_c_call_listener_iface_init (gpointer g_iface,
                                   gpointer iface_data)
{
  auto iface = (ResinInvocationListenerInterface *) g_iface;

  iface->on_enter = resin_v8_c_call_listener_on_enter;
  iface->on_leave = resin_v8_c_call_listener_on_leave;
}

static void
resin_v8_c_call_listener_init (ResinV8CCallListener * self)
{
}

static void
resin_v8_c_call_listener_dispose (GObject * object)
{
  auto base_listener = RESIN_V8_INVOCATION_LISTENER (object);

  {
    ScriptScope scope (base_listener->module->core->script);

    resin_v8_invocation_listener_release_resource (base_listener);
  }

  G_OBJECT_CLASS (resin_v8_c_call_listener_parent_class)->dispose (object);
}

static void
resin_v8_c_call_listener_on_enter (ResinInvocationListener * listener,
                                 ResinInvocationContext * ic)
{
  auto self = RESIN_V8_C_CALL_LISTENER_CAST (listener);

  if (self->on_enter != NULL)
    self->on_enter (ic);
}

static void
resin_v8_c_call_listener_on_leave (ResinInvocationListener * listener,
                                 ResinInvocationContext * ic)
{
  auto self = RESIN_V8_C_CALL_LISTENER_CAST (listener);

  if (self->on_leave != NULL)
    self->on_leave (ic);
}

static void
resin_v8_c_probe_listener_class_init (ResinV8CProbeListenerClass * klass)
{
  auto object_class = G_OBJECT_CLASS (klass);

  object_class->dispose = resin_v8_c_probe_listener_dispose;
}

static void
resin_v8_c_probe_listener_iface_init (gpointer g_iface,
                                    gpointer iface_data)
{
  auto iface = (ResinInvocationListenerInterface *) g_iface;

  iface->on_enter = resin_v8_c_probe_listener_on_enter;
  iface->on_leave = NULL;
}

static void
resin_v8_c_probe_listener_init (ResinV8CProbeListener * self)
{
}

static void
resin_v8_c_probe_listener_dispose (GObject * object)
{
  auto base_listener = RESIN_V8_INVOCATION_LISTENER (object);

  {
    ScriptScope scope (base_listener->module->core->script);

    resin_v8_invocation_listener_release_resource (base_listener);
  }

  G_OBJECT_CLASS (resin_v8_c_probe_listener_parent_class)->dispose (object);
}

static void
resin_v8_c_probe_listener_on_enter (ResinInvocationListener * listener,
                                  ResinInvocationContext * ic)
{
  RESIN_V8_C_PROBE_LISTENER_CAST (listener)->on_hit (ic);
}

static ResinV8InvocationContext *
resin_v8_invocation_context_new_persistent (ResinV8Interceptor * parent)
{
  auto isolate = parent->core->isolate;

  auto jic = g_slice_new (ResinV8InvocationContext);

  auto invocation_context_value = Local<Object>::New (isolate,
      *parent->invocation_context_value);
  auto object = invocation_context_value->Clone ();
  object->SetAlignedPointerInInternalField (0, jic,
      kEmbedderDataTypeTagDefault);
  jic->object = new Global<Object> (isolate, object);
  jic->handle = NULL;
  jic->cpu_context = nullptr;
  jic->dirty = FALSE;

  jic->module = parent;

  return jic;
}

static void
resin_v8_invocation_context_release_persistent (ResinV8InvocationContext * self)
{
  self->object->SetWeak (self, resin_v8_invocation_context_on_weak_notify,
      WeakCallbackType::kParameter);

  g_hash_table_add (self->module->invocation_context_values, self);
}

static void
resin_v8_invocation_context_on_weak_notify (
    const WeakCallbackInfo<ResinV8InvocationContext> & info)
{
  HandleScope handle_scope (info.GetIsolate ());
  auto self = info.GetParameter ();

  g_hash_table_remove (self->module->invocation_context_values, self);
}

static void
resin_v8_invocation_context_free (ResinV8InvocationContext * self)
{
  delete self->object;

  g_slice_free (ResinV8InvocationContext, self);
}

void
_resin_v8_invocation_context_reset (ResinV8InvocationContext * self,
                                  ResinInvocationContext * handle)
{
  self->handle = handle;

  if (self->cpu_context != nullptr)
  {
    _resin_v8_cpu_context_free_later (self->cpu_context, self->module->core);
    self->cpu_context = nullptr;
  }
}

static gboolean
resin_v8_invocation_context_check_valid (ResinV8InvocationContext * self,
                                       Isolate * isolate)
{
  if (self->handle == NULL)
  {
    _resin_v8_throw (isolate, "invalid operation");
    return FALSE;
  }

  return TRUE;
}

RESINJS_DEFINE_CLASS_GETTER (resinjs_invocation_context_get_return_address,
                           ResinV8InvocationContext)
{
  if (!resin_v8_invocation_context_check_valid (self, isolate))
    return;

  auto return_address =
      resin_invocation_context_get_return_address (self->handle);
  info.GetReturnValue ().Set (
      _resin_v8_native_pointer_new (return_address, core));
}

RESINJS_DEFINE_CLASS_GETTER (resinjs_invocation_context_get_cpu_context,
                           ResinV8InvocationContext)
{
  if (!resin_v8_invocation_context_check_valid (self, isolate))
    return;

  auto context = self->cpu_context;
  if (context == nullptr)
  {
    context = new Global<Object> (isolate,
        _resin_v8_cpu_context_new_mutable (self->handle->cpu_context, core));
    self->cpu_context = context;
  }

  info.GetReturnValue ().Set (Local<Object>::New (isolate, *context));
}

RESINJS_DEFINE_CLASS_GETTER (resinjs_invocation_context_get_system_error,
                           ResinV8InvocationContext)
{
  if (!resin_v8_invocation_context_check_valid (self, isolate))
    return;

  info.GetReturnValue ().Set (self->handle->system_error);
}

RESINJS_DEFINE_CLASS_SETTER (resinjs_invocation_context_set_system_error,
                           ResinV8InvocationContext)
{
  if (!resin_v8_invocation_context_check_valid (self, isolate))
    return;

  gint system_error;
  if (!_resin_v8_int_get (value, &system_error, core))
    return;

  self->handle->system_error = system_error;
}

RESINJS_DEFINE_CLASS_GETTER (resinjs_invocation_context_get_thread_id,
                           ResinV8InvocationContext)
{
  if (!resin_v8_invocation_context_check_valid (self, isolate))
    return;

  info.GetReturnValue ().Set (
      resin_invocation_context_get_thread_id (self->handle));
}

RESINJS_DEFINE_CLASS_GETTER (resinjs_invocation_context_get_depth,
                           ResinV8InvocationContext)
{
  if (!resin_v8_invocation_context_check_valid (self, isolate))
    return;

  info.GetReturnValue ().Set (
      (int32_t) resin_invocation_context_get_depth (self->handle));
}

static Intercepted
resinjs_invocation_context_set_property (
    Local<Name> property,
    Local<Value> value,
    const PropertyCallbackInfo<Boolean> & info)
{
  auto holder = info.Holder ();
  auto self =
      (ResinV8InvocationContext *) holder->GetAlignedPointerFromInternalField (0,
          kEmbedderDataTypeTagDefault);
  auto module =
      (ResinV8Interceptor *) info.DataV2 ().As<External> ()->Value (
          kExternalPointerTypeTagDefault);

  if (holder == *module->cached_invocation_context->object)
  {
    module->cached_invocation_context =
        resin_v8_invocation_context_new_persistent (module);
    module->cached_invocation_context_in_use = FALSE;
  }

  self->dirty = TRUE;

  return Intercepted::kNo;
}

static ResinV8InvocationArgs *
resin_v8_invocation_args_new_persistent (ResinV8Interceptor * parent)
{
  auto isolate = parent->core->isolate;

  auto args = g_slice_new (ResinV8InvocationArgs);

  auto invocation_args_value = Local<Object>::New (isolate,
      *parent->invocation_args_value);
  auto object = invocation_args_value->Clone ();
  object->SetAlignedPointerInInternalField (0, args,
      kEmbedderDataTypeTagDefault);
  args->object = new Global<Object> (isolate, object);
  args->ic = NULL;

  args->module = parent;

  return args;
}

static void
resin_v8_invocation_args_release_persistent (ResinV8InvocationArgs * self)
{
  self->object->SetWeak (self, resin_v8_invocation_args_on_weak_notify,
      WeakCallbackType::kParameter);

  g_hash_table_add (self->module->invocation_args_values, self);
}

static void
resin_v8_invocation_args_on_weak_notify (
    const WeakCallbackInfo<ResinV8InvocationArgs> & info)
{
  HandleScope handle_scope (info.GetIsolate ());
  auto self = info.GetParameter ();

  g_hash_table_remove (self->module->invocation_args_values, self);
}

static void
resin_v8_invocation_args_free (ResinV8InvocationArgs * self)
{
  delete self->object;

  g_slice_free (ResinV8InvocationArgs, self);
}

void
_resin_v8_invocation_args_reset (ResinV8InvocationArgs * self,
                               ResinInvocationContext * ic)
{
  self->ic = ic;
}

template<typename T>
static ResinV8InvocationArgs *
resin_v8_invocation_args_get (const PropertyCallbackInfo<T> & info)
{
  return (ResinV8InvocationArgs *)
      info.Holder ()->GetAlignedPointerFromInternalField (0,
          kEmbedderDataTypeTagDefault);
}

static Intercepted
resinjs_invocation_args_get_nth (uint32_t index,
                               const PropertyCallbackInfo<Value> & info)
{
  auto self = resin_v8_invocation_args_get (info);
  auto core = self->module->core;

  if (self->ic == NULL)
  {
    _resin_v8_throw_ascii_literal (core->isolate, "invalid operation");
    return Intercepted::kYes;
  }

  info.GetReturnValue ().Set (_resin_v8_native_pointer_new (
      resin_invocation_context_get_nth_argument (self->ic, index), core));

  return Intercepted::kYes;
}

static Intercepted
resinjs_invocation_args_set_nth (uint32_t index,
                               Local<Value> value,
                               const PropertyCallbackInfo<Boolean> & info)
{
  auto self = resin_v8_invocation_args_get (info);
  auto core = self->module->core;

  if (self->ic == NULL)
  {
    _resin_v8_throw_ascii_literal (core->isolate, "invalid operation");
    return Intercepted::kYes;
  }

  gpointer raw_value;
  if (!_resin_v8_native_pointer_get (value, &raw_value, core))
    return Intercepted::kYes;

  resin_invocation_context_replace_nth_argument (self->ic, index, raw_value);

  return Intercepted::kYes;
}

static ResinV8InvocationReturnValue *
resin_v8_invocation_return_value_new_persistent (ResinV8Interceptor * parent)
{
  auto isolate = parent->core->isolate;

  auto retval = g_slice_new (ResinV8InvocationReturnValue);

  auto template_object = Local<Object>::New (isolate,
      *parent->invocation_return_value);
  auto object = template_object->Clone ();
  object->SetAlignedPointerInInternalField (1, retval,
      kEmbedderDataTypeTagDefault);
  retval->object = new Global<Object> (isolate, object);
  retval->ic = NULL;

  retval->module = parent;

  return retval;
}

static void
resin_v8_invocation_return_value_release_persistent (
    ResinV8InvocationReturnValue * self)
{
  self->object->SetWeak (self, resin_v8_invocation_return_value_on_weak_notify,
      WeakCallbackType::kParameter);

  g_hash_table_add (self->module->invocation_return_values, self);
}

static void
resin_v8_invocation_return_value_on_weak_notify (
    const WeakCallbackInfo<ResinV8InvocationReturnValue> & info)
{
  HandleScope handle_scope (info.GetIsolate ());
  auto self = info.GetParameter ();

  g_hash_table_remove (self->module->invocation_return_values, self);
}

static void
resin_v8_invocation_return_value_free (ResinV8InvocationReturnValue * self)
{
  delete self->object;

  g_slice_free (ResinV8InvocationReturnValue, self);
}

static void
resin_v8_invocation_return_value_reset (ResinV8InvocationReturnValue * self,
                                      ResinInvocationContext * ic)
{
  self->ic = ic;
}

RESINJS_DEFINE_FUNCTION (resinjs_invocation_return_value_replace)
{
  auto wrapper = info.This ();
  auto self = (ResinV8InvocationReturnValue *)
      wrapper->GetAlignedPointerFromInternalField (1,
          kEmbedderDataTypeTagDefault);

  if (self->ic == NULL)
  {
    _resin_v8_throw_ascii_literal (isolate, "invalid operation");
    return;
  }

  gpointer value;
  if (!_resin_v8_args_parse (args, "p~", &value))
    return;

  wrapper->SetInternalField (0,
      BigInt::NewFromUnsigned (isolate, GPOINTER_TO_SIZE (value)));

  resin_invocation_context_replace_return_value (self->ic, value);
}

ResinV8InvocationContext *
_resin_v8_interceptor_obtain_invocation_context (ResinV8Interceptor * self)
{
  ResinV8InvocationContext * jic;

  if (!self->cached_invocation_context_in_use)
  {
    jic = self->cached_invocation_context;
    self->cached_invocation_context_in_use = TRUE;
  }
  else
  {
    jic = resin_v8_invocation_context_new_persistent (self);
  }

  return jic;
}

void
_resin_v8_interceptor_release_invocation_context (ResinV8Interceptor * self,
                                                ResinV8InvocationContext * jic)
{
  if (jic == self->cached_invocation_context)
    self->cached_invocation_context_in_use = FALSE;
  else
    resin_v8_invocation_context_release_persistent (jic);
}

ResinV8InvocationArgs *
_resin_v8_interceptor_obtain_invocation_args (ResinV8Interceptor * self)
{
  ResinV8InvocationArgs * args;

  if (!self->cached_invocation_args_in_use)
  {
    args = self->cached_invocation_args;
    self->cached_invocation_args_in_use = TRUE;
  }
  else
  {
    args = resin_v8_invocation_args_new_persistent (self);
  }

  return args;
}

void
_resin_v8_interceptor_release_invocation_args (ResinV8Interceptor * self,
                                             ResinV8InvocationArgs * args)
{
  if (args == self->cached_invocation_args)
    self->cached_invocation_args_in_use = FALSE;
  else
    resin_v8_invocation_args_release_persistent (args);
}

static ResinV8InvocationReturnValue *
resin_v8_interceptor_obtain_invocation_return_value (ResinV8Interceptor * self)
{
  ResinV8InvocationReturnValue * retval;

  if (!self->cached_invocation_return_value_in_use)
  {
    retval = self->cached_invocation_return_value;
    self->cached_invocation_return_value_in_use = TRUE;
  }
  else
  {
    retval = resin_v8_invocation_return_value_new_persistent (self);
  }

  return retval;
}

static void
resin_v8_interceptor_release_invocation_return_value (
    ResinV8Interceptor * self,
    ResinV8InvocationReturnValue * retval)
{
  if (retval == self->cached_invocation_return_value)
    self->cached_invocation_return_value_in_use = FALSE;
  else
    resin_v8_invocation_return_value_release_persistent (retval);
}
