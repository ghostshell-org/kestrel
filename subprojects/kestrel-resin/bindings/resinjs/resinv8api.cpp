/*
 * Copyright (C) 2026 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#include "resinv8api.h"

#include "resinscriptapi-priv.h"
#include "resinv8value.h"

using namespace v8;

struct ResinV8ApiEntry
{
  const ResinScriptApiFunction * function;
  ResinV8Core * core;
};

static void resin_v8_api_expose (ResinV8Api * self, ResinScriptApi * api,
    Local<ObjectTemplate> scope);
static void resin_v8_api_run_prelude (ResinV8Api * self, ResinScriptApi * api);
static void resin_v8_api_on_call (const FunctionCallbackInfo<Value> & info);
static gboolean resin_v8_api_read_argument (Local<Value> value,
    ResinScriptApiType type, ResinV8Core * core, ResinScriptApiValue * result,
    GPtrArray * strings);
static void resin_v8_api_return (const FunctionCallbackInfo<Value> & info,
    const ResinScriptApiValue * value, ResinV8Core * core);

void
_resin_v8_api_init (ResinV8Api * self,
                  ResinV8Core * core,
                  Local<ObjectTemplate> scope)
{
  GPtrArray * apis;
  guint i;

  self->core = core;
  self->entries = g_ptr_array_new_with_free_func (g_free);

  apis = _resin_script_api_registry_snapshot (resin_script_api_registry_obtain ());
  self->apis = apis;

  for (i = 0; i != apis->len; i++)
  {
    resin_v8_api_expose (self, (ResinScriptApi *) g_ptr_array_index (apis, i),
        scope);
  }
}

static void
resin_v8_api_expose (ResinV8Api * self,
                   ResinScriptApi * api,
                   Local<ObjectTemplate> scope)
{
  auto isolate = self->core->isolate;
  GArray * functions;
  guint i;

  functions = _resin_script_api_peek_functions (api);

  auto ns = _resin_v8_create_module (_resin_script_api_get_name (api), scope,
      isolate);

  for (i = 0; i != functions->len; i++)
  {
    auto function = &g_array_index (functions, ResinScriptApiFunction, i);

    auto entry = g_new (ResinV8ApiEntry, 1);
    entry->function = function;
    entry->core = self->core;
    g_ptr_array_add (self->entries, entry);

    ns->Set (_resin_v8_string_new_ascii (isolate, function->name),
        FunctionTemplate::New (isolate, resin_v8_api_on_call,
            External::New (isolate, entry, kExternalPointerTypeTagDefault)));
  }
}

void
_resin_v8_api_realize (ResinV8Api * self)
{
  guint i;

  for (i = 0; i != self->apis->len; i++)
  {
    resin_v8_api_run_prelude (self,
        (ResinScriptApi *) g_ptr_array_index (self->apis, i));
  }
}

static void
resin_v8_api_run_prelude (ResinV8Api * self,
                        ResinScriptApi * api)
{
  auto core = self->core;
  auto isolate = core->isolate;
  const gchar * source;

  source = _resin_script_api_get_prelude (api);
  if (source == NULL)
    return;

  auto context = isolate->GetCurrentContext ();

  TryCatch trycatch (isolate);

  bool success = false;
  Local<Script> code;
  if (Script::Compile (context,
      String::NewFromUtf8 (isolate, source).ToLocalChecked ()).ToLocal (&code))
  {
    success = !code->Run (context).IsEmpty ();
  }

  if (!success)
  {
    String::Utf8Value message (isolate, trycatch.Exception ());
    g_warning ("%s prelude failed: %s", _resin_script_api_get_name (api),
        *message);
  }
}

static void
resin_v8_api_on_call (const FunctionCallbackInfo<Value> & info)
{
  auto entry = (ResinV8ApiEntry *) info.DataV2 ().As<External> ()->Value (
      kExternalPointerTypeTagDefault);
  auto function = entry->function;
  auto core = entry->core;
  auto isolate = core->isolate;
  ResinScriptApiValue * args;
  ResinScriptApiValue retval;
  GPtrArray * strings;
  GError * error = NULL;
  guint i;

  if ((guint) info.Length () < function->arity)
  {
    _resin_v8_throw (isolate, "%s() expects %u argument(s)", function->name,
        function->arity);
    return;
  }

  strings = g_ptr_array_new_with_free_func (g_free);

  args = g_newa (ResinScriptApiValue, function->arity);
  for (i = 0; i != function->arity; i++)
  {
    if (!resin_v8_api_read_argument (info[i], function->arg_types[i], core,
        &args[i], strings))
    {
      g_ptr_array_unref (strings);
      return;
    }
  }

  retval.type = function->retval_type;

  if (function->func (args, &retval, function->user_data, &error))
    resin_v8_api_return (info, &retval, core);
  else
    _resin_v8_throw_literal (isolate, error->message);

  g_clear_error (&error);
  g_ptr_array_unref (strings);
}

static gboolean
resin_v8_api_read_argument (Local<Value> value,
                          ResinScriptApiType type,
                          ResinV8Core * core,
                          ResinScriptApiValue * result,
                          GPtrArray * strings)
{
  auto isolate = core->isolate;

  result->type = type;

  switch (type)
  {
    case RESIN_SCRIPT_API_BOOLEAN:
      result->b = value->BooleanValue (isolate);
      return TRUE;
    case RESIN_SCRIPT_API_INT:
      return _resin_v8_int_get (value, &result->i, core);
    case RESIN_SCRIPT_API_UINT:
      return _resin_v8_uint_get (value, &result->u, core);
    case RESIN_SCRIPT_API_INT64:
      return _resin_v8_int64_get (value, &result->i64, core);
    case RESIN_SCRIPT_API_UINT64:
      return _resin_v8_uint64_get (value, &result->u64, core);
    case RESIN_SCRIPT_API_NUMBER:
    {
      Local<Number> n;
      if (!value->ToNumber (isolate->GetCurrentContext ()).ToLocal (&n))
        return FALSE;
      result->n = n->Value ();
      return TRUE;
    }
    case RESIN_SCRIPT_API_STRING:
    {
      String::Utf8Value str (isolate, value);
      if (*str == NULL)
      {
        _resin_v8_throw_ascii_literal (isolate, "expected a string");
        return FALSE;
      }
      result->s = g_strdup (*str);
      g_ptr_array_add (strings, (gpointer) result->s);
      return TRUE;
    }
    case RESIN_SCRIPT_API_POINTER:
      return _resin_v8_native_pointer_get (value, &result->p, core);
    default:
      g_assert_not_reached ();
  }
}

static void
resin_v8_api_return (const FunctionCallbackInfo<Value> & info,
                   const ResinScriptApiValue * value,
                   ResinV8Core * core)
{
  auto isolate = core->isolate;
  auto retval = info.GetReturnValue ();

  switch (value->type)
  {
    case RESIN_SCRIPT_API_VOID:
      break;
    case RESIN_SCRIPT_API_BOOLEAN:
      retval.Set (!!value->b);
      break;
    case RESIN_SCRIPT_API_INT:
      retval.Set (value->i);
      break;
    case RESIN_SCRIPT_API_UINT:
      retval.Set (value->u);
      break;
    case RESIN_SCRIPT_API_INT64:
      retval.Set (_resin_v8_int64_new (value->i64, core));
      break;
    case RESIN_SCRIPT_API_UINT64:
      retval.Set (_resin_v8_uint64_new (value->u64, core));
      break;
    case RESIN_SCRIPT_API_NUMBER:
      retval.Set (value->n);
      break;
    case RESIN_SCRIPT_API_STRING:
      if (value->s != NULL)
        retval.Set (String::NewFromUtf8 (isolate, value->s).ToLocalChecked ());
      else
        retval.SetNull ();
      break;
    case RESIN_SCRIPT_API_POINTER:
      retval.Set (_resin_v8_native_pointer_new (value->p, core));
      break;
    default:
      g_assert_not_reached ();
  }
}

void
_resin_v8_api_finalize (ResinV8Api * self)
{
  g_ptr_array_unref (self->entries);
  g_ptr_array_unref (self->apis);
}
