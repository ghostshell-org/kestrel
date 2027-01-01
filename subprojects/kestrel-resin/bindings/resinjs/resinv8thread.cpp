/*
 * Copyright (C) 2010-2025 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 * Copyright (C) 2024 DaVinci <nstefanclaudel13@gmail.com>
 * Copyright (C) 2024 Håvard Sørbø <havard@hsorbo.no>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#include "resinv8thread.h"

#include "resinv8macros.h"

#define RESINJS_MODULE_NAME Thread

#define RESINJS_THREAD_ID(o) \
    (o)->GetInternalField (0).As<BigInt> ()->Uint64Value ()

using namespace v8;

RESINJS_DECLARE_FUNCTION (resinjs_thread_backtrace)
RESINJS_DECLARE_FUNCTION (resinjs_thread_sleep)

RESINJS_DECLARE_FUNCTION (resinjs_thread_set_hardware_breakpoint)
RESINJS_DECLARE_FUNCTION (resinjs_thread_unset_hardware_breakpoint)
RESINJS_DECLARE_FUNCTION (resinjs_thread_set_hardware_watchpoint)
RESINJS_DECLARE_FUNCTION (resinjs_thread_unset_hardware_watchpoint)

static const ResinV8Function resinjs_thread_module_functions[] =
{
  { "_backtrace", resinjs_thread_backtrace },
  { "sleep", resinjs_thread_sleep },

  { NULL, NULL }
};

static const ResinV8Function resinjs_thread_functions[] =
{
  { "setHardwareBreakpoint", resinjs_thread_set_hardware_breakpoint },
  { "unsetHardwareBreakpoint", resinjs_thread_unset_hardware_breakpoint },
  { "setHardwareWatchpoint", resinjs_thread_set_hardware_watchpoint },
  { "unsetHardwareWatchpoint", resinjs_thread_unset_hardware_watchpoint },

  { NULL, NULL }
};

void
_resin_v8_thread_init (ResinV8Thread * self,
                     ResinV8Core * core,
                     Local<ObjectTemplate> scope)
{
  auto isolate = core->isolate;

  self->core = core;

  auto module = External::New (isolate, self, kExternalPointerTypeTagDefault);

  auto klass = _resin_v8_create_class ("Thread", nullptr, scope, module, isolate);
  _resin_v8_class_add_static (klass, resinjs_thread_module_functions, module,
      isolate);
  _resin_v8_class_add (klass, resinjs_thread_functions, module, isolate);
  self->klass = new Global<FunctionTemplate> (isolate, klass);

  _resin_v8_create_module ("Backtracer", scope, isolate);
}

void
_resin_v8_thread_realize (ResinV8Thread * self)
{
  auto isolate = self->core->isolate;
  auto context = isolate->GetCurrentContext ();

  auto backtracer = context->Global ()->Get (context,
      _resin_v8_string_new_ascii (isolate, "Backtracer")).ToLocalChecked ()
      .As<Object> ();

  auto accurate = Symbol::ForApi (isolate,
      _resin_v8_string_new_ascii (isolate, "Backtracer.ACCURATE"));
  backtracer->DefineOwnProperty (context,
      _resin_v8_string_new_ascii (isolate, "ACCURATE"), accurate,
      (PropertyAttribute) (ReadOnly | DontDelete)).ToChecked ();
  self->accurate_enum_value = new Global<Symbol> (isolate, accurate);

  auto fuzzy = Symbol::ForApi (isolate,
      _resin_v8_string_new_ascii (isolate, "Backtracer.FUZZY"));
  backtracer->DefineOwnProperty (context,
      _resin_v8_string_new_ascii (isolate, "FUZZY"), fuzzy,
      (PropertyAttribute) (ReadOnly | DontDelete)).ToChecked ();
  self->fuzzy_enum_value = new Global<Symbol> (isolate, fuzzy);
}

void
_resin_v8_thread_dispose (ResinV8Thread * self)
{
  delete self->fuzzy_enum_value;
  self->fuzzy_enum_value = nullptr;

  delete self->accurate_enum_value;
  self->accurate_enum_value = nullptr;

  delete self->klass;
  self->klass = nullptr;
}

void
_resin_v8_thread_finalize (ResinV8Thread * self)
{
  g_clear_object (&self->accurate_backtracer);
  g_clear_object (&self->fuzzy_backtracer);
}

RESINJS_DEFINE_FUNCTION (resinjs_thread_backtrace)
{
  auto context = isolate->GetCurrentContext ();

  ResinCpuContext * cpu_context = NULL;
  Local<Value> raw_type;
  guint limit;
  if (!_resin_v8_args_parse (args, "C?Vu", &cpu_context, &raw_type, &limit))
    return;

  if (!raw_type->IsSymbol ())
  {
    _resin_v8_throw_ascii_literal (isolate, "invalid backtracer value");
    return;
  }
  Local<Symbol> type = raw_type.As<Symbol> ();
  gboolean accurate = TRUE;
  if (type->StrictEquals (
        Local<Symbol>::New (isolate, *module->fuzzy_enum_value)))
  {
    accurate = FALSE;
  }
  else if (!type->StrictEquals (
        Local<Symbol>::New (isolate, *module->accurate_enum_value)))
  {
    _resin_v8_throw_ascii_literal (isolate, "invalid backtracer enum value");
    return;
  }

  ResinBacktracer * backtracer;
  if (accurate)
  {
    if (module->accurate_backtracer == NULL)
      module->accurate_backtracer = resin_backtracer_make_accurate ();
    backtracer = module->accurate_backtracer;
  }
  else
  {
    if (module->fuzzy_backtracer == NULL)
      module->fuzzy_backtracer = resin_backtracer_make_fuzzy ();
    backtracer = module->fuzzy_backtracer;
  }
  if (backtracer == NULL)
  {
    _resin_v8_throw_ascii_literal (isolate, accurate
            ? "backtracer not yet available for this platform; "
            "please try Thread.backtrace(context, Backtracer.FUZZY)"
            : "backtracer not yet available for this platform; "
            "please try Thread.backtrace(context, Backtracer.ACCURATE)");
    return;
  }

  ResinReturnAddressArray ret_addrs;
  if (limit != 0)
  {
    resin_backtracer_generate_with_limit (backtracer, cpu_context, &ret_addrs,
        limit);
  }
  else
  {
    resin_backtracer_generate (backtracer, cpu_context, &ret_addrs);
  }

  auto result = Array::New (isolate, ret_addrs.len);
  for (guint i = 0; i != ret_addrs.len; i++)
  {
    result->Set (context, i,
        _resin_v8_native_pointer_new (ret_addrs.items[i], core)).Check ();
  }
  info.GetReturnValue ().Set (result);
}

RESINJS_DEFINE_FUNCTION (resinjs_thread_sleep)
{
  gdouble delay;

  if (!_resin_v8_args_parse (args, "n", &delay))
    return;

  if (delay < 0)
    return;

  {
    ScriptUnlocker unlocker (core);

    g_usleep (delay * G_USEC_PER_SEC);
  }
}

Local<Object>
_resin_v8_thread_new (const ResinThreadDetails * details,
                    ResinV8Thread * module)
{
  auto core = module->core;
  auto isolate = core->isolate;
  auto context = isolate->GetCurrentContext ();

  auto klass = Local<FunctionTemplate>::New (isolate, *module->klass);
  auto thread = klass->GetFunction (context).ToLocalChecked ()
      ->NewInstance (context, 0, nullptr).ToLocalChecked ();
  thread->SetInternalField (0, BigInt::NewFromUnsigned (isolate, details->id));

  _resin_v8_object_set (thread, "id", Number::New (isolate, details->id), core);

  if ((details->flags & RESIN_THREAD_FLAGS_NAME) != 0)
  {
    _resin_v8_object_set_utf8 (thread, "name", details->name, core);
  }

  if ((details->flags & RESIN_THREAD_FLAGS_STATE) != 0)
  {
    _resin_v8_object_set (thread, "state", _resin_v8_string_new_ascii (isolate,
        _resin_v8_thread_state_to_string (details->state)), core);
  }

  if ((details->flags & RESIN_THREAD_FLAGS_CPU_CONTEXT) != 0)
  {
    auto cpu_context =
        _resin_v8_cpu_context_new_immutable (&details->cpu_context, core);
    _resin_v8_object_set (thread, "context", cpu_context, core);
    _resin_v8_cpu_context_free_later (new Global<Object> (isolate, cpu_context),
        core);
  }

  if ((details->flags & (RESIN_THREAD_FLAGS_ENTRYPOINT_ROUTINE |
          RESIN_THREAD_FLAGS_ENTRYPOINT_PARAMETER)) != 0)
  {
    const ResinThreadEntrypoint * ep = &details->entrypoint;

    auto obj = Object::New (isolate);
    if ((details->flags & RESIN_THREAD_FLAGS_ENTRYPOINT_ROUTINE) != 0)
      _resin_v8_object_set_pointer (obj, "routine", ep->routine, core);
    if ((details->flags & RESIN_THREAD_FLAGS_ENTRYPOINT_PARAMETER) != 0)
      _resin_v8_object_set_pointer (obj, "parameter", ep->parameter, core);

    _resin_v8_object_set (thread, "entrypoint", obj, core);
  }

  return thread;
}

RESINJS_DEFINE_FUNCTION (resinjs_thread_set_hardware_breakpoint)
{
  ResinThreadId thread_id = RESINJS_THREAD_ID (info.This ());

  guint breakpoint_id;
  gpointer address;
  if (!_resin_v8_args_parse (args, "up", &breakpoint_id, &address))
    return;

  GError * error = NULL;
  resin_thread_set_hardware_breakpoint (thread_id, breakpoint_id,
      RESIN_ADDRESS (address), &error);
  _resin_v8_maybe_throw (isolate, &error);
}

RESINJS_DEFINE_FUNCTION (resinjs_thread_unset_hardware_breakpoint)
{
  ResinThreadId thread_id = RESINJS_THREAD_ID (info.This ());

  guint breakpoint_id;
  if (!_resin_v8_args_parse (args, "u", &breakpoint_id))
    return;

  GError * error = NULL;
  resin_thread_unset_hardware_breakpoint (thread_id, breakpoint_id, &error);
  _resin_v8_maybe_throw (isolate, &error);
}

RESINJS_DEFINE_FUNCTION (resinjs_thread_set_hardware_watchpoint)
{
  ResinThreadId thread_id = RESINJS_THREAD_ID (info.This ());

  guint watchpoint_id;
  gpointer address;
  gsize size;
  gchar * conditions_str;
  if (!_resin_v8_args_parse (args, "upZs", &watchpoint_id, &address, &size,
        &conditions_str))
  {
    return;
  }

  auto conditions = (ResinWatchConditions) 0;
  bool conditions_valid = true;
  for (const gchar * ch = conditions_str; *ch != '\0'; ch++)
  {
    switch (*ch)
    {
      case 'r':
        conditions = (ResinWatchConditions) (conditions | RESIN_WATCH_READ);
        break;
      case 'w':
        conditions = (ResinWatchConditions) (conditions | RESIN_WATCH_WRITE);
        break;
      default:
        conditions_valid = false;
        break;
    }
  }

  g_free (conditions_str);

  if (conditions == 0 || !conditions_valid)
  {
    _resin_v8_throw_ascii_literal (isolate,
        "expected a string specifying watch conditions, e.g. 'rw'");
    return;
  }

  GError * error = NULL;
  resin_thread_set_hardware_watchpoint (thread_id, watchpoint_id,
      RESIN_ADDRESS (address), size, conditions, &error);
  _resin_v8_maybe_throw (isolate, &error);
}

RESINJS_DEFINE_FUNCTION (resinjs_thread_unset_hardware_watchpoint)
{
  ResinThreadId thread_id = RESINJS_THREAD_ID (info.This ());

  guint watchpoint_id;
  if (!_resin_v8_args_parse (args, "u", &watchpoint_id))
    return;

  GError * error = NULL;
  resin_thread_unset_hardware_watchpoint (thread_id, watchpoint_id, &error);
  _resin_v8_maybe_throw (isolate, &error);
}
