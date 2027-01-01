/*
 * Copyright (C) 2019-2026 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#include "resinv8cmodule.h"

#include "resincmodule.h"
#include "resinv8macros.h"

#define RESINJS_MODULE_NAME CModule

using namespace v8;

struct ResinV8CModuleEntry
{
  gint ref_count;
  Global<Object> * wrapper;
  GPtrArray * resources;
  ResinCModule * handle;
  ResinV8CModule * module;
};

struct ResinGetBuiltinsOperation
{
  Local<Object> container;
  ResinV8Core * core;
};

struct ResinAddCSymbolsOperation
{
  Local<Object> wrapper;
  ResinV8Core * core;
};

RESINJS_DECLARE_GETTER (resinjs_cmodule_get_builtins)
static void resin_store_builtin_define (const ResinCDefineDetails * details,
    ResinGetBuiltinsOperation * op);
static void resin_store_builtin_header (const ResinCHeaderDetails * details,
    ResinGetBuiltinsOperation * op);

RESINJS_DECLARE_CONSTRUCTOR (resinjs_cmodule_construct)
static gboolean resin_parse_cmodule_options (Local<Object> options_val,
    ResinCModuleOptions * options, Local<Context> context, ResinV8CModule * parent);
static gboolean resin_parse_cmodule_toolchain (Local<Value> val,
    ResinCModuleToolchain * toolchain, Isolate * isolate);
static gboolean resin_add_csymbol (const ResinCSymbolDetails * details,
    ResinAddCSymbolsOperation * op);
RESINJS_DECLARE_FUNCTION (resinjs_cmodule_dispose)

static ResinV8CModuleEntry * resin_cmodule_entry_new (Local<Object> wrapper,
    GPtrArray * resources, ResinCModule * handle, ResinV8CModule * module);
static void resin_cmodule_entry_on_weak_notify (
    const WeakCallbackInfo<ResinV8CModuleEntry> & info);

static const ResinV8Property resinjs_cmodule_module_values[] =
{
  { "builtins", resinjs_cmodule_get_builtins, NULL },

  { NULL, NULL, NULL }
};

static const ResinV8Function resinjs_cmodule_functions[] =
{
  { "dispose", resinjs_cmodule_dispose },

  { NULL, NULL }
};

void
_resin_v8_cmodule_init (ResinV8CModule * self,
                      ResinV8Core * core,
                      Local<ObjectTemplate> scope)
{
  auto isolate = core->isolate;

  self->core = core;

  auto module = External::New (isolate, self, kExternalPointerTypeTagDefault);

  auto cmodule = _resin_v8_create_class ("CModule", resinjs_cmodule_construct,
      scope, module, isolate);
  _resin_v8_class_add_static (cmodule, resinjs_cmodule_module_values, module,
      isolate);
  _resin_v8_class_add (cmodule, resinjs_cmodule_functions, module, isolate);
  cmodule->InstanceTemplate ()->SetInternalFieldCount (2);
}

void
_resin_v8_cmodule_realize (ResinV8CModule * self)
{
  auto isolate = self->core->isolate;

  self->cmodules = g_hash_table_new_full (NULL, NULL, NULL,
      (GDestroyNotify) _resin_v8_cmodule_entry_unref);

  self->toolchain_key = new Global<String> (isolate,
      _resin_v8_string_new_ascii (isolate, "toolchain"));
}

void
_resin_v8_cmodule_dispose (ResinV8CModule * self)
{
  g_hash_table_remove_all (self->cmodules);

  delete self->toolchain_key;
  self->toolchain_key = nullptr;
}

void
_resin_v8_cmodule_finalize (ResinV8CModule * self)
{
  g_clear_pointer (&self->cmodules, g_hash_table_unref);
}

ResinV8CModuleEntry *
_resin_v8_cmodule_find_entry (ResinV8CModule * self,
                            gconstpointer address)
{
  auto code = RESIN_ADDRESS (resin_strip_code_pointer ((gpointer) address));

  GHashTableIter iter;
  ResinV8CModuleEntry * entry;
  g_hash_table_iter_init (&iter, self->cmodules);
  while (g_hash_table_iter_next (&iter, (gpointer *) &entry, NULL))
  {
    if (RESIN_MEMORY_RANGE_INCLUDES (resin_cmodule_get_range (entry->handle),
        code))
      return entry;
  }

  return NULL;
}

RESINJS_DEFINE_GETTER (resinjs_cmodule_get_builtins)
{
  auto result = Object::New (isolate);

  ResinGetBuiltinsOperation op;
  op.core = core;

  op.container = Object::New (isolate);
  resin_cmodule_enumerate_builtin_defines (
      (ResinFoundCDefineFunc) resin_store_builtin_define, &op);
  _resin_v8_object_set (result, "defines", op.container, core);

  op.container = Object::New (isolate);
  resin_cmodule_enumerate_builtin_headers (
      (ResinFoundCHeaderFunc) resin_store_builtin_header, &op);
  _resin_v8_object_set (result, "headers", op.container, core);

  info.GetReturnValue ().Set (result);
}

static void
resin_store_builtin_define (const ResinCDefineDetails * details,
                          ResinGetBuiltinsOperation * op)
{
  auto core = op->core;

  if (details->value != NULL)
  {
    _resin_v8_object_set_utf8 (op->container, details->name, details->value,
        core);
  }
  else
  {
    _resin_v8_object_set (op->container, details->name, True (core->isolate),
        core);
  }
}

static void
resin_store_builtin_header (const ResinCHeaderDetails * details,
                          ResinGetBuiltinsOperation * op)
{
  if (details->kind != RESIN_CHEADER_KESTREL)
    return;

  _resin_v8_object_set_utf8 (op->container, details->name, details->data,
      op->core);
}

RESINJS_DEFINE_CONSTRUCTOR (resinjs_cmodule_construct)
{
  Local<Context> context = isolate->GetCurrentContext ();

  if (!info.IsConstructCall ())
  {
    _resin_v8_throw_ascii_literal (isolate,
        "use `new CModule()` to create a new instance");
    return;
  }

  if (info.Length () == 0)
  {
    _resin_v8_throw_ascii_literal (isolate, "missing argument");
    return;
  }

  gchar * source = NULL;
  GBytes * binary = NULL;
  Local<Object> symbols;
  Local<Object> options_val;
  if (!info[0]->IsObject ())
  {
    if (!_resin_v8_args_parse (args, "s|O?O?", &source, &symbols, &options_val))
      return;
  }
  else
  {
    if (!_resin_v8_args_parse (args, "B|O?O?", &binary, &symbols, &options_val))
      return;
  }

  ResinCModuleOptions options;
  if (!resin_parse_cmodule_options (options_val, &options, context, module))
  {
    g_free (source);
    g_bytes_unref (binary);
    return;
  }

  GError * error = NULL;
  auto handle = resin_cmodule_new (source, binary, &options, &error);

  g_free (source);
  g_bytes_unref (binary);

  auto resources = g_ptr_array_new_with_free_func (
      (GDestroyNotify) _resin_v8_native_resource_unref);

  if (error == NULL && !symbols.IsEmpty ())
  {
    gboolean valid = TRUE;

    Local<Array> names;
    if (symbols->GetOwnPropertyNames (context).ToLocal (&names))
    {
      guint count = names->Length ();
      for (guint i = 0; i != count; i++)
      {
        Local<Value> name_val;
        if (!names->Get (context, i).ToLocal (&name_val))
        {
          valid = FALSE;
          break;
        }

        Local<String> name_str;
        if (!name_val->ToString (context).ToLocal (&name_str))
        {
          valid = FALSE;
          break;
        }

        String::Utf8Value name_utf8 (isolate, name_str);

        Local<Value> value_val;
        if (!symbols->Get (context, name_val).ToLocal (&value_val))
        {
          valid = FALSE;
          break;
        }

        gpointer value;
        if (!_resin_v8_native_pointer_get (value_val, &value, core))
        {
          valid = FALSE;
          break;
        }

        resin_cmodule_add_symbol (handle, *name_utf8, value);

        auto resource = _resin_v8_native_resource_try_get (value_val, core);
        if (resource != NULL)
          g_ptr_array_add (resources, _resin_v8_native_resource_ref (resource));
      }
    }
    else
    {
      valid = FALSE;
    }

    if (!valid)
    {
      g_ptr_array_unref (resources);
      g_object_unref (handle);
      return;
    }

    wrapper->SetInternalField (1, symbols);
  }

  if (error == NULL)
    resin_cmodule_link (handle, &error);

  if (_resin_v8_maybe_throw (isolate, &error))
  {
    g_ptr_array_unref (resources);
    g_clear_object (&handle);
    return;
  }

  ResinAddCSymbolsOperation op;
  op.wrapper = wrapper;
  op.core = core;

  resin_cmodule_enumerate_symbols (handle, (ResinFoundCSymbolFunc) resin_add_csymbol,
      &op);

  resin_cmodule_drop_metadata (handle);

  auto entry = resin_cmodule_entry_new (wrapper, resources, handle, module);
  wrapper->SetAlignedPointerInInternalField (0, entry,
      kEmbedderDataTypeTagDefault);
}

static gboolean
resin_parse_cmodule_options (Local<Object> options_val,
                           ResinCModuleOptions * options,
                           Local<Context> context,
                           ResinV8CModule * parent)
{
  auto isolate = parent->core->isolate;
  Local<Value> v;

  options->toolchain = RESIN_CMODULE_TOOLCHAIN_ANY;

  if (options_val.IsEmpty ())
    return TRUE;

  if (!options_val->Get (context, Local<String>::New (isolate,
      *parent->toolchain_key)).ToLocal (&v))
    return FALSE;
  if (!v->IsUndefined ())
  {
    if (!resin_parse_cmodule_toolchain (v, &options->toolchain, isolate))
      return FALSE;
  }

  return TRUE;
}

static gboolean
resin_parse_cmodule_toolchain (Local<Value> val,
                             ResinCModuleToolchain * toolchain,
                             Isolate * isolate)
{
  if (val->IsString ())
  {
    String::Utf8Value str_val (isolate, val);
    auto str = *str_val;

    if (strcmp (str, "any") == 0)
    {
      *toolchain = RESIN_CMODULE_TOOLCHAIN_ANY;
      return TRUE;
    }

    if (strcmp (str, "internal") == 0)
    {
      *toolchain = RESIN_CMODULE_TOOLCHAIN_INTERNAL;
      return TRUE;
    }

    if (strcmp (str, "external") == 0)
    {
      *toolchain = RESIN_CMODULE_TOOLCHAIN_EXTERNAL;
      return TRUE;
    }
  }

  _resin_v8_throw_ascii_literal (isolate, "invalid toolchain value");
  return FALSE;
}

static gboolean
resin_add_csymbol (const ResinCSymbolDetails * details,
                 ResinAddCSymbolsOperation * op)
{
  _resin_v8_object_set_pointer (op->wrapper, details->name,
      details->address, op->core);

  return TRUE;
}

RESINJS_DEFINE_CLASS_METHOD (resinjs_cmodule_dispose, ResinV8CModuleEntry)
{
  if (self != NULL)
  {
    wrapper->SetAlignedPointerInInternalField (0, NULL,
        kEmbedderDataTypeTagDefault);

    g_hash_table_remove (module->cmodules, self);
  }
}

static ResinV8CModuleEntry *
resin_cmodule_entry_new (Local<Object> wrapper,
                       GPtrArray * resources,
                       ResinCModule * handle,
                       ResinV8CModule * module)
{
  auto isolate = module->core->isolate;
  const ResinMemoryRange * range;

  auto entry = g_slice_new (ResinV8CModuleEntry);
  entry->ref_count = 1;
  entry->wrapper = new Global<Object> (isolate, wrapper);
  entry->wrapper->SetWeak (entry, resin_cmodule_entry_on_weak_notify,
      WeakCallbackType::kParameter);
  entry->resources = resources;
  entry->handle = handle;
  entry->module = module;

  range = resin_cmodule_get_range (handle);
  module->core->external_memory->Increase (module->core->isolate,
      range->size);

  g_hash_table_add (module->cmodules, entry);

  return entry;
}

ResinV8CModuleEntry *
_resin_v8_cmodule_entry_ref (ResinV8CModuleEntry * self)
{
  g_atomic_int_inc (&self->ref_count);

  return self;
}

void
_resin_v8_cmodule_entry_unref (ResinV8CModuleEntry * self)
{
  if (!g_atomic_int_dec_and_test (&self->ref_count))
    return;

  const ResinMemoryRange * range;

  range = resin_cmodule_get_range (self->handle);
  self->module->core->external_memory->Decrease (self->module->core->isolate,
      range->size);

  g_object_unref (self->handle);
  g_ptr_array_unref (self->resources);
  delete self->wrapper;

  g_slice_free (ResinV8CModuleEntry, self);
}

static void
resin_cmodule_entry_on_weak_notify (
    const WeakCallbackInfo<ResinV8CModuleEntry> & info)
{
  HandleScope handle_scope (info.GetIsolate ());
  auto self = info.GetParameter ();
  self->wrapper->Reset ();
  g_hash_table_remove (self->module->cmodules, self);
}
