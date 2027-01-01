/*
 * Copyright (C) 2015-2022 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 * Copyright (C) 2020 Matt Oh <oh.jeongwook@gmail.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#include "resinv8symbol.h"

#include "resinv8macros.h"

#include <resin/resinsymbolutil.h>

#define RESINJS_MODULE_NAME Symbol

using namespace v8;

struct ResinSymbol
{
  Global<Object> * wrapper;
  gboolean resolved;
  ResinDebugSymbolDetails details;
  ResinV8Symbol * module;
};

RESINJS_DECLARE_FUNCTION (resinjs_symbol_from_address)
RESINJS_DECLARE_FUNCTION (resinjs_symbol_from_name)
RESINJS_DECLARE_FUNCTION (resinjs_symbol_get_function_by_name)
RESINJS_DECLARE_FUNCTION (resinjs_symbol_find_functions_named)
RESINJS_DECLARE_FUNCTION (resinjs_symbol_find_functions_matching)
RESINJS_DECLARE_FUNCTION (resinjs_symbol_load)

static Local<Object> resin_symbol_new (ResinV8Symbol * module,
    ResinSymbol ** symbol);
static void resin_symbol_free (ResinSymbol * self);
RESINJS_DECLARE_GETTER (resinjs_symbol_get_address)
RESINJS_DECLARE_GETTER (resinjs_symbol_get_name)
RESINJS_DECLARE_GETTER (resinjs_symbol_get_module_name)
RESINJS_DECLARE_GETTER (resinjs_symbol_get_file_name)
RESINJS_DECLARE_GETTER (resinjs_symbol_get_line_number)
RESINJS_DECLARE_FUNCTION (resinjs_symbol_to_string)
static void resin_symbol_on_weak_notify (
    const WeakCallbackInfo<ResinSymbol> & info);

static const ResinV8Function resinjs_symbol_module_functions[] =
{
  { "fromAddress", resinjs_symbol_from_address },
  { "fromName", resinjs_symbol_from_name },
  { "getFunctionByName", resinjs_symbol_get_function_by_name },
  { "findFunctionsNamed", resinjs_symbol_find_functions_named },
  { "findFunctionsMatching", resinjs_symbol_find_functions_matching },
  { "load", resinjs_symbol_load },

  { NULL, NULL }
};

static const ResinV8Property resinjs_symbol_values[] =
{
  { "address", resinjs_symbol_get_address, NULL },
  { "name", resinjs_symbol_get_name, NULL },
  { "moduleName", resinjs_symbol_get_module_name, NULL },
  { "fileName", resinjs_symbol_get_file_name, NULL },
  { "lineNumber", resinjs_symbol_get_line_number, NULL },

  { NULL, NULL, NULL }
};

static const ResinV8Function resinjs_symbol_functions[] =
{
  { "toString", resinjs_symbol_to_string },

  { NULL, NULL }
};

void
_resin_v8_symbol_init (ResinV8Symbol * self,
                     ResinV8Core * core,
                     Local<ObjectTemplate> scope)
{
  auto isolate = core->isolate;

  self->core = core;

  auto module = External::New (isolate, self, kExternalPointerTypeTagDefault);

  auto klass = _resin_v8_create_class ("DebugSymbol", nullptr, scope, module,
      isolate);
  _resin_v8_class_add_static (klass, resinjs_symbol_module_functions, module,
      isolate);
  _resin_v8_class_add (klass, resinjs_symbol_values, module, isolate);
  _resin_v8_class_add (klass, resinjs_symbol_functions, module, isolate);
  self->klass = new Global<FunctionTemplate> (isolate, klass);
}

void
_resin_v8_symbol_realize (ResinV8Symbol * self)
{
  auto isolate = self->core->isolate;
  auto context = isolate->GetCurrentContext ();

  self->symbols = g_hash_table_new_full (NULL, NULL, NULL,
      (GDestroyNotify) resin_symbol_free);

  auto klass = Local<FunctionTemplate>::New (isolate, *self->klass);
  auto object = klass->GetFunction (context).ToLocalChecked ()
      ->NewInstance (context, 0, nullptr).ToLocalChecked ();
  self->template_object = new Global<Object> (isolate, object);
}

void
_resin_v8_symbol_dispose (ResinV8Symbol * self)
{
  g_hash_table_unref (self->symbols);
  self->symbols = NULL;

  delete self->template_object;
  self->template_object = nullptr;

  delete self->klass;
  self->klass = nullptr;
}

void
_resin_v8_symbol_finalize (ResinV8Symbol * self)
{
}

RESINJS_DEFINE_FUNCTION (resinjs_symbol_from_address)
{
  gpointer address;
  if (!_resin_v8_args_parse (args, "p", &address))
    return;

  ResinSymbol * symbol;
  auto object = resin_symbol_new (module, &symbol);

  symbol->details.address = GPOINTER_TO_SIZE (address);

  {
    ScriptUnlocker unlocker (core);

    symbol->resolved =
        resin_symbol_details_from_address (address, &symbol->details);
  }

  info.GetReturnValue ().Set (object);
}

RESINJS_DEFINE_FUNCTION (resinjs_symbol_from_name)
{
  gchar * name;
  if (!_resin_v8_args_parse (args, "s", &name))
    return;

  ResinSymbol * symbol;
  auto object = resin_symbol_new (module, &symbol);

  {
    ScriptUnlocker unlocker (core);

    auto address = resin_find_function (name);
    if (address != NULL)
    {
      symbol->resolved =
          resin_symbol_details_from_address (address, &symbol->details);
    }
    else
    {
      symbol->resolved = FALSE;
      symbol->details.address = 0;
    }
  }

  g_free (name);

  info.GetReturnValue ().Set (object);
}

RESINJS_DEFINE_FUNCTION (resinjs_symbol_get_function_by_name)
{
  gchar * name;
  if (!_resin_v8_args_parse (args, "s", &name))
    return;

  gpointer address;

  {
    ScriptUnlocker unlocker (core);

    address = resin_find_function (name);
  }

  if (address != NULL)
  {
    info.GetReturnValue ().Set (_resin_v8_native_pointer_new (address, core));
  }
  else
  {
    _resin_v8_throw (isolate, "unable to find function with name '%s'", name);
  }

  g_free (name);
}

RESINJS_DEFINE_FUNCTION (resinjs_symbol_find_functions_named)
{
  auto context = isolate->GetCurrentContext ();

  gchar * name;
  if (!_resin_v8_args_parse (args, "s", &name))
    return;

  GArray * functions;

  {
    ScriptUnlocker unlocker (core);

    functions = resin_find_functions_named (name);
  }

  auto result = Array::New (isolate, functions->len);
  for (guint i = 0; i != functions->len; i++)
  {
    auto address = g_array_index (functions, gpointer, i);
    result->Set (context, i, _resin_v8_native_pointer_new (address, core))
        .Check ();
  }

  info.GetReturnValue ().Set (result);

  g_array_free (functions, TRUE);

  g_free (name);
}

RESINJS_DEFINE_FUNCTION (resinjs_symbol_find_functions_matching)
{
  auto context = isolate->GetCurrentContext ();

  gchar * str;
  if (!_resin_v8_args_parse (args, "s", &str))
    return;

  GArray * functions;

  {
    ScriptUnlocker unlocker (core);

    functions = resin_find_functions_matching (str);
  }

  auto result = Array::New (isolate, functions->len);
  for (guint i = 0; i != functions->len; i++)
  {
    auto address = g_array_index (functions, gpointer, i);
    result->Set (context, i, _resin_v8_native_pointer_new (address, core))
        .Check ();
  }

  info.GetReturnValue ().Set (result);

  g_array_free (functions, TRUE);

  g_free (str);
}

RESINJS_DEFINE_FUNCTION (resinjs_symbol_load)
{
  gchar * path;
  if (!_resin_v8_args_parse (args, "s", &path))
    return;

  gboolean success;
  {
    ScriptUnlocker unlocker (core);

    success = resin_load_symbols (path);
  }

  if (!success)
    _resin_v8_throw (isolate, "unable to load symbols");

  g_free (path);
}

static Local<Object>
resin_symbol_new (ResinV8Symbol * module,
                ResinSymbol ** symbol)
{
  auto isolate = module->core->isolate;

  auto template_object = Local<Object>::New (isolate, *module->template_object);
  auto object = template_object->Clone ();

  auto s = g_slice_new (ResinSymbol);
  s->wrapper = new Global<Object> (isolate, object);
  s->wrapper->SetWeak (s, resin_symbol_on_weak_notify,
      WeakCallbackType::kParameter);
  s->module = module;

  object->SetAlignedPointerInInternalField (0, s, kEmbedderDataTypeTagDefault);

  module->core->external_memory->Increase (isolate, sizeof (ResinSymbol));

  g_hash_table_add (module->symbols, s);

  *symbol = s;

  return object;
}

static void
resin_symbol_free (ResinSymbol * self)
{
  self->module->core->external_memory->Decrease (self->module->core->isolate,
      sizeof (ResinSymbol));

  delete self->wrapper;

  g_slice_free (ResinSymbol, self);
}

RESINJS_DEFINE_CLASS_GETTER (resinjs_symbol_get_address, ResinSymbol)
{
  info.GetReturnValue ().Set (
      _resin_v8_native_pointer_new (GSIZE_TO_POINTER (self->details.address),
          core));
}

RESINJS_DEFINE_CLASS_GETTER (resinjs_symbol_get_name, ResinSymbol)
{
  if (self->resolved)
  {
    info.GetReturnValue ().Set (
        String::NewFromUtf8 (isolate, self->details.symbol_name)
        .ToLocalChecked ());
  }
  else
  {
    info.GetReturnValue ().SetNull ();
  }
}

RESINJS_DEFINE_CLASS_GETTER (resinjs_symbol_get_module_name, ResinSymbol)
{
  if (self->resolved)
  {
    info.GetReturnValue ().Set (
        String::NewFromUtf8 (isolate, self->details.module_name)
        .ToLocalChecked ());
  }
  else
  {
    info.GetReturnValue ().SetNull ();
  }
}

RESINJS_DEFINE_CLASS_GETTER (resinjs_symbol_get_file_name, ResinSymbol)
{
  if (self->resolved)
  {
    info.GetReturnValue ().Set (
        String::NewFromUtf8 (isolate, self->details.file_name)
        .ToLocalChecked ());
  }
  else
  {
    info.GetReturnValue ().SetNull ();
  }
}

RESINJS_DEFINE_CLASS_GETTER (resinjs_symbol_get_line_number, ResinSymbol)
{
  if (self->resolved)
  {
    info.GetReturnValue ().Set ((uint32_t) self->details.line_number);
  }
  else
  {
    info.GetReturnValue ().SetNull ();
  }
}

RESINJS_DEFINE_CLASS_METHOD (resinjs_symbol_to_string, ResinSymbol)
{
  auto * d = &self->details;

  auto s = g_string_new ("0");

  if (self->resolved)
  {
    g_string_append_printf (s, "x%" G_GINT64_MODIFIER "x %s!%s", d->address,
        d->module_name, d->symbol_name);
    if (d->file_name[0] != '\0')
    {
      g_string_append_printf (s, " %s:%u", d->file_name, d->line_number);
    }
  }
  else if (d->address != 0)
  {
    g_string_append_printf (s, "x%" G_GINT64_MODIFIER "x", d->address);
  }

  info.GetReturnValue ().Set (String::NewFromUtf8 (isolate, s->str)
      .ToLocalChecked ());

  g_string_free (s, TRUE);
}

static void
resin_symbol_on_weak_notify (const WeakCallbackInfo<ResinSymbol> & info)
{
  HandleScope handle_scope (info.GetIsolate ());
  auto self = info.GetParameter ();
  g_hash_table_remove (self->module->symbols, self);
}
