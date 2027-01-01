/*
 * Copyright (C) 2010-2026 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#include "resinv8module.h"

#include "resinv8enumeratecontext.h"
#include "resinv8macros.h"

#include <resin/resin-init.h>
#include <string.h>

#define RESINJS_MODULE_NAME Module

using namespace v8;

struct ResinV8ModuleValue
{
  Global<Object> * wrapper;
  ResinModule * handle;

  ResinV8Module * module;
};

class ResinV8ImportsContext : public ResinV8EnumerateContext<ResinV8Module>
{
public:
  ResinV8ImportsContext (Isolate * isolate, ResinV8Module * parent)
    : ResinV8EnumerateContext (isolate, parent)
  {
  }

  Local<Object> imp;
  Local<String> type;
  Local<String> name;
  Local<String> module;
  Local<String> address;
  Local<String> slot;
  Local<String> variable;
};

struct ResinV8ExportsContext : public ResinV8EnumerateContext<ResinV8Module>
{
public:
  ResinV8ExportsContext (Isolate * isolate, ResinV8Module * parent)
    : ResinV8EnumerateContext (isolate, parent)
  {
  }

  Local<Object> exp;
  Local<String> type;
  Local<String> name;
  Local<String> address;
  Local<String> variable;
};

struct ResinV8ModuleMap
{
  Global<Object> * wrapper;
  ResinModuleMap * handle;

  ResinV8Module * module;
};

struct ResinV8ModuleFilter
{
  Global<Function> * callback;

  ResinV8Module * module;
};

RESINJS_DECLARE_FUNCTION (resinjs_module_load)
RESINJS_DECLARE_FUNCTION (resinjs_module_find_global_export_by_name)
RESINJS_DECLARE_GETTER (resinjs_module_get_name)
RESINJS_DECLARE_GETTER (resinjs_module_get_version)
RESINJS_DECLARE_GETTER (resinjs_module_get_path)
RESINJS_DECLARE_GETTER (resinjs_module_get_base)
RESINJS_DECLARE_GETTER (resinjs_module_get_size)
RESINJS_DECLARE_FUNCTION (resinjs_module_ensure_initialized)
RESINJS_DECLARE_FUNCTION (resinjs_module_enumerate_imports)
static gboolean resin_emit_import (const ResinImportDetails * details,
    ResinV8ImportsContext * mc);
RESINJS_DECLARE_FUNCTION (resinjs_module_enumerate_exports)
static gboolean resin_emit_export (const ResinExportDetails * details,
    ResinV8ExportsContext * mc);
RESINJS_DECLARE_FUNCTION (resinjs_module_enumerate_symbols)
static gboolean resin_emit_symbol (const ResinSymbolDetails * details,
    ResinV8EnumerateContext<ResinV8Module> * ec);
RESINJS_DECLARE_FUNCTION (resinjs_module_enumerate_ranges)
static gboolean resin_emit_range (const ResinRangeDetails * details,
    ResinV8EnumerateContext<ResinV8Module> * ec);
RESINJS_DECLARE_FUNCTION (resinjs_module_enumerate_sections)
static gboolean resin_emit_section (const ResinSectionDetails * details,
    ResinV8EnumerateContext<ResinV8Module> * ec);
RESINJS_DECLARE_FUNCTION (resinjs_module_enumerate_dependencies)
static gboolean resin_emit_dependency (const ResinDependencyDetails * details,
    ResinV8EnumerateContext<ResinV8Module> * ec);
RESINJS_DECLARE_FUNCTION (resinjs_module_find_export_by_name)
RESINJS_DECLARE_FUNCTION (resinjs_module_find_symbol_by_name)

static void resin_v8_module_value_free (ResinV8ModuleValue * map);
static void resin_v8_module_value_on_weak_notify (
    const WeakCallbackInfo<ResinV8ModuleValue> & info);

RESINJS_DECLARE_CONSTRUCTOR (resinjs_module_map_construct)
RESINJS_DECLARE_GETTER (resinjs_module_map_get_handle)
RESINJS_DECLARE_FUNCTION (resinjs_module_map_has)
RESINJS_DECLARE_FUNCTION (resinjs_module_map_find)
RESINJS_DECLARE_FUNCTION (resinjs_module_map_find_name)
RESINJS_DECLARE_FUNCTION (resinjs_module_map_find_path)
RESINJS_DECLARE_FUNCTION (resinjs_module_map_update)
RESINJS_DECLARE_FUNCTION (resinjs_module_map_copy_values)

static ResinV8ModuleMap * resin_v8_module_map_new (Local<Object> wrapper,
    ResinModuleMap * handle, ResinV8Module * module);
static void resin_v8_module_map_free (ResinV8ModuleMap * self);
static void resin_v8_module_map_on_weak_notify (
    const WeakCallbackInfo<ResinV8ModuleMap> & info);

static void resin_v8_module_filter_free (ResinV8ModuleFilter * filter);
static gboolean resin_v8_module_filter_matches (ResinModule * module,
    ResinV8ModuleFilter * self);

static const ResinV8Function resinjs_module_static_functions[] =
{
  { "load", resinjs_module_load },
  { "findGlobalExportByName", resinjs_module_find_global_export_by_name },

  { NULL, NULL }
};

static const ResinV8Property resinjs_module_values[] =
{
  { "name", resinjs_module_get_name, NULL },
  { "version", resinjs_module_get_version, NULL },
  { "path", resinjs_module_get_path, NULL },
  { "base", resinjs_module_get_base, NULL },
  { "size", resinjs_module_get_size, NULL },

  { NULL, NULL, NULL }
};

static const ResinV8Function resinjs_module_functions[] =
{
  { "ensureInitialized", resinjs_module_ensure_initialized },
  { "enumerateImports", resinjs_module_enumerate_imports },
  { "enumerateExports", resinjs_module_enumerate_exports },
  { "enumerateSymbols", resinjs_module_enumerate_symbols },
  { "enumerateRanges", resinjs_module_enumerate_ranges },
  { "enumerateSections", resinjs_module_enumerate_sections },
  { "enumerateDependencies", resinjs_module_enumerate_dependencies },
  { "findExportByName", resinjs_module_find_export_by_name },
  { "findSymbolByName", resinjs_module_find_symbol_by_name },

  { NULL, NULL }
};

static const ResinV8Property resinjs_module_map_values[] =
{
  { "handle", resinjs_module_map_get_handle, NULL },

  { NULL, NULL, NULL }
};

static const ResinV8Function resinjs_module_map_functions[] =
{
  { "has", resinjs_module_map_has },
  { "find", resinjs_module_map_find },
  { "findName", resinjs_module_map_find_name },
  { "findPath", resinjs_module_map_find_path },
  { "update", resinjs_module_map_update },
  { "values", resinjs_module_map_copy_values },

  { NULL, NULL }
};

void
_resin_v8_module_init (ResinV8Module * self,
                     ResinV8Core * core,
                     Local<ObjectTemplate> scope)
{
  auto isolate = core->isolate;

  self->core = core;

  auto module = External::New (isolate, self, kExternalPointerTypeTagDefault);

  auto klass = _resin_v8_create_class ("Module", nullptr, scope, module, isolate);
  _resin_v8_class_add_static (klass, resinjs_module_static_functions, module,
      isolate);
  _resin_v8_class_add (klass, resinjs_module_values, module, isolate);
  _resin_v8_class_add (klass, resinjs_module_functions, module, isolate);
  self->klass = new Global<FunctionTemplate> (isolate, klass);

  auto map = _resin_v8_create_class ("ModuleMap", resinjs_module_map_construct,
      scope, module, isolate);
  _resin_v8_class_add (map, resinjs_module_map_values, module, isolate);
  _resin_v8_class_add (map, resinjs_module_map_functions, module, isolate);
}

void
_resin_v8_module_realize (ResinV8Module * self)
{
  auto isolate = self->core->isolate;
  auto context = isolate->GetCurrentContext ();

  self->values = g_hash_table_new_full (NULL, NULL, NULL,
      (GDestroyNotify) resin_v8_module_value_free);
  self->maps = g_hash_table_new_full (NULL, NULL, NULL,
      (GDestroyNotify) resin_v8_module_map_free);

  auto type_key = _resin_v8_string_new_ascii (isolate, "type");
  self->type_key = new Global<String> (isolate, type_key);
  auto name_key = _resin_v8_string_new_ascii (isolate, "name");
  self->name_key = new Global<String> (isolate, name_key);
  auto module_key = _resin_v8_string_new_ascii (isolate, "module");
  self->module_key = new Global<String> (isolate, module_key);
  auto address_key = _resin_v8_string_new_ascii (isolate, "address");
  self->address_key = new Global<String> (isolate, address_key);
  auto slot_key = _resin_v8_string_new_ascii (isolate, "slot");
  self->slot_key = new Global<String> (isolate, slot_key);

  auto function_value = _resin_v8_string_new_ascii (isolate, "function");
  auto variable_value = _resin_v8_string_new_ascii (isolate, "variable");
  self->variable_value = new Global<String> (isolate, variable_value);

  auto empty_string = String::Empty (isolate);

  auto imp = Object::New (isolate);
  imp->Set (context, type_key, function_value).FromJust ();
  imp->Set (context, name_key, empty_string).FromJust ();
  imp->Set (context, module_key, empty_string).FromJust ();
  imp->Set (context, address_key, _resin_v8_native_pointer_new (
      GSIZE_TO_POINTER (NULL), self->core)).FromJust ();
  self->import_value = new Global<Object> (isolate, imp);

  auto exp = Object::New (isolate);
  exp->Set (context, type_key, function_value).FromJust ();
  exp->Set (context, name_key, empty_string).FromJust ();
  exp->Set (context, address_key, _resin_v8_native_pointer_new (
      GSIZE_TO_POINTER (NULL), self->core)).FromJust ();
  self->export_value = new Global<Object> (isolate, exp);
}

void
_resin_v8_module_dispose (ResinV8Module * self)
{
  g_hash_table_unref (self->values);
  self->values = NULL;

  g_hash_table_unref (self->maps);
  self->maps = NULL;

  delete self->import_value;
  delete self->export_value;
  self->import_value = nullptr;
  self->export_value = nullptr;

  delete self->type_key;
  delete self->name_key;
  delete self->module_key;
  delete self->address_key;
  delete self->slot_key;
  delete self->variable_value;
  self->type_key = nullptr;
  self->name_key = nullptr;
  self->module_key = nullptr;
  self->address_key = nullptr;
  self->slot_key = nullptr;
  self->variable_value = nullptr;

  delete self->klass;
  self->klass = nullptr;
}

void
_resin_v8_module_finalize (ResinV8Module * self)
{
}

RESINJS_DEFINE_FUNCTION (resinjs_module_load)
{
  gchar * name;
  if (!_resin_v8_args_parse (args, "s", &name))
    return;

  ResinModule * handle;
  GError * error;
  {
    ScriptUnlocker unlocker (core);

    error = NULL;
    handle = resin_module_load (name, &error);
  }

  if (!_resin_v8_maybe_throw (isolate, &error))
  {
    info.GetReturnValue ().Set (
        _resin_v8_module_new_take_handle (handle, module));
  }

  g_free (name);
}

RESINJS_DEFINE_FUNCTION (resinjs_module_find_global_export_by_name)
{
  gchar * symbol_name;
  if (!_resin_v8_args_parse (args, "s", &symbol_name))
    return;

  ResinAddress address;
  {
    ScriptUnlocker unlocker (core);

    address = resin_module_find_global_export_by_name (symbol_name);
  }

  if (address != 0)
  {
    info.GetReturnValue ().Set (
        _resin_v8_native_pointer_new (GSIZE_TO_POINTER (address), core));
  }
  else
  {
    info.GetReturnValue ().SetNull ();
  }

  g_free (symbol_name);
}

RESINJS_DEFINE_CLASS_GETTER (resinjs_module_get_name, ResinV8ModuleValue)
{
  info.GetReturnValue ().Set (
      String::NewFromUtf8 (isolate, resin_module_get_name (self->handle))
      .ToLocalChecked ());
}

RESINJS_DEFINE_CLASS_GETTER (resinjs_module_get_version, ResinV8ModuleValue)
{
  auto version = resin_module_get_version (self->handle);
  auto retval = info.GetReturnValue ();
  if (version != NULL)
    retval.Set (String::NewFromUtf8 (isolate, version).ToLocalChecked ());
  else
    retval.SetNull ();
}

RESINJS_DEFINE_CLASS_GETTER (resinjs_module_get_path, ResinV8ModuleValue)
{
  info.GetReturnValue ().Set (
      String::NewFromUtf8 (isolate, resin_module_get_path (self->handle))
      .ToLocalChecked ());
}

RESINJS_DEFINE_CLASS_GETTER (resinjs_module_get_base, ResinV8ModuleValue)
{
  auto range = resin_module_get_range (self->handle);

  info.GetReturnValue ().Set (_resin_v8_native_pointer_new (
      GSIZE_TO_POINTER (range->base_address), core));
}

RESINJS_DEFINE_CLASS_GETTER (resinjs_module_get_size, ResinV8ModuleValue)
{
  auto range = resin_module_get_range (self->handle);

  info.GetReturnValue ().Set ((uint32_t) range->size);
}

RESINJS_DEFINE_CLASS_METHOD (resinjs_module_ensure_initialized, ResinV8ModuleValue)
{
  ScriptUnlocker unlocker (core);

  resin_module_ensure_initialized (self->handle);
}

RESINJS_DEFINE_CLASS_METHOD (resinjs_module_enumerate_imports, ResinV8ModuleValue)
{
  ResinV8ImportsContext ic (isolate, module);

  ic.imp = Local<Object>::New (isolate, *module->import_value);
  ic.type = Local<String>::New (isolate, *module->type_key);
  ic.name = Local<String>::New (isolate, *module->name_key);
  ic.module = Local<String>::New (isolate, *module->module_key);
  ic.address = Local<String>::New (isolate, *module->address_key);
  ic.slot = Local<String>::New (isolate, *module->slot_key);
  ic.variable = Local<String>::New (isolate, *module->variable_value);

  resin_module_enumerate_imports (self->handle,
      (ResinFoundImportFunc) resin_emit_import, &ic);

  info.GetReturnValue ().Set (ic.End ());
}

static gboolean
resin_emit_import (const ResinImportDetails * details,
                 ResinV8ImportsContext * ic)
{
  auto core = ic->parent->core;
  auto isolate = ic->isolate;
  auto context = ic->context;

  auto imp = ic->imp->Clone ();

  switch (details->type)
  {
    case RESIN_IMPORT_FUNCTION:
    {
      /* the default value in our template */
      break;
    }
    case RESIN_IMPORT_VARIABLE:
    {
      imp->Set (context, ic->type, ic->variable).FromJust ();
      break;
    }
    case RESIN_IMPORT_UNKNOWN:
    {
      imp->Delete (context, ic->type).FromJust ();
      break;
    }
    default:
    {
      g_assert_not_reached ();
      break;
    }
  }

  imp->Set (context, ic->name,
      _resin_v8_string_new_ascii (isolate, details->name)).FromJust ();

  if (details->module != NULL)
  {
    imp->Set (context, ic->module,
        _resin_v8_string_new_ascii (isolate, details->module)).FromJust ();
  }
  else
  {
    imp->Delete (context, ic->module).FromJust ();
  }

  if (details->address != 0)
  {
    imp->Set (context, ic->address,
        _resin_v8_native_pointer_new (GSIZE_TO_POINTER (details->address), core))
        .FromJust ();
  }
  else
  {
    imp->Delete (context, ic->address).FromJust ();
  }

  if (details->slot != 0)
  {
    imp->Set (context, ic->slot,
        _resin_v8_native_pointer_new (GSIZE_TO_POINTER (details->slot), core))
        .FromJust ();
  }
  else
  {
    imp->Delete (context, ic->slot).FromJust ();
  }

  return ic->Collect (imp);
}

RESINJS_DEFINE_CLASS_METHOD (resinjs_module_enumerate_exports, ResinV8ModuleValue)
{
  ResinV8ExportsContext ec (isolate, module);

  ec.exp = Local<Object>::New (isolate, *module->export_value);
  ec.type = Local<String>::New (isolate, *module->type_key);
  ec.name = Local<String>::New (isolate, *module->name_key);
  ec.address = Local<String>::New (isolate, *module->address_key);
  ec.variable = Local<String>::New (isolate, *module->variable_value);

  resin_module_enumerate_exports (self->handle,
      (ResinFoundExportFunc) resin_emit_export, &ec);

  info.GetReturnValue ().Set (ec.End ());
}

static gboolean
resin_emit_export (const ResinExportDetails * details,
                 ResinV8ExportsContext * ec)
{
  auto core = ec->parent->core;
  auto context = ec->context;

  auto exp = ec->exp->Clone ();

  if (details->type != RESIN_EXPORT_FUNCTION)
  {
    exp->Set (context, ec->type, ec->variable).FromJust ();
  }

  exp->Set (context, ec->name,
      _resin_v8_string_new_ascii (ec->isolate, details->name)).FromJust ();

  exp->Set (context, ec->address,
      _resin_v8_native_pointer_new (GSIZE_TO_POINTER (details->address), core))
      .FromJust ();

  if (details->size != -1)
    _resin_v8_object_set_uint (exp, "size", details->size, core);

  return ec->Collect (exp);
}

RESINJS_DEFINE_CLASS_METHOD (resinjs_module_enumerate_symbols, ResinV8ModuleValue)
{
  ResinV8EnumerateContext<ResinV8Module> ec (isolate, module);

  resin_module_enumerate_symbols (self->handle,
      (ResinFoundSymbolFunc) resin_emit_symbol, &ec);

  info.GetReturnValue ().Set (ec.End ());
}

static gboolean
resin_emit_symbol (const ResinSymbolDetails * details,
                 ResinV8EnumerateContext<ResinV8Module> * ec)
{
  auto core = ec->parent->core;
  auto isolate = ec->isolate;

  auto symbol = Object::New (isolate);
  _resin_v8_object_set (symbol, "isGlobal",
      Boolean::New (isolate, details->is_global), core);
  _resin_v8_object_set_ascii (symbol, "type",
      resin_symbol_type_to_string (details->type), core);

  auto s = details->section;
  if (s != NULL)
  {
    auto section = Object::New (isolate);
    _resin_v8_object_set_ascii (section, "id", s->id, core);
    _resin_v8_object_set_page_protection (section, "protection", s->protection,
        core);
    _resin_v8_object_set (symbol, "section", section, core);
  }

  _resin_v8_object_set_ascii (symbol, "name", details->name, core);
  _resin_v8_object_set_pointer (symbol, "address", details->address, core);
  if (details->size != -1)
    _resin_v8_object_set_uint (symbol, "size", details->size, core);

  return ec->Collect (symbol);
}

RESINJS_DEFINE_CLASS_METHOD (resinjs_module_enumerate_ranges, ResinV8ModuleValue)
{
  ResinPageProtection prot;
  if (!_resin_v8_args_parse (args, "m", &prot))
    return;

  ResinV8EnumerateContext<ResinV8Module> ec (isolate, module);

  resin_module_enumerate_ranges (self->handle, prot,
      (ResinFoundRangeFunc) resin_emit_range, &ec);

  info.GetReturnValue ().Set (ec.End ());
}

static gboolean
resin_emit_range (const ResinRangeDetails * details,
                ResinV8EnumerateContext<ResinV8Module> * ec)
{
  auto core = ec->parent->core;

  auto range = Object::New (ec->isolate);
  _resin_v8_object_set_pointer (range, "base", details->range->base_address,
      core);
  _resin_v8_object_set_uint (range, "size", details->range->size, core);
  _resin_v8_object_set_page_protection (range, "protection", details->protection,
      core);

  return ec->Collect (range);
}

RESINJS_DEFINE_CLASS_METHOD (resinjs_module_enumerate_sections, ResinV8ModuleValue)
{
  ResinV8EnumerateContext<ResinV8Module> ec (isolate, module);

  resin_module_enumerate_sections (self->handle,
      (ResinFoundSectionFunc) resin_emit_section, &ec);

  info.GetReturnValue ().Set (ec.End ());
}

static gboolean
resin_emit_section (const ResinSectionDetails * details,
                  ResinV8EnumerateContext<ResinV8Module> * ec)
{
  auto core = ec->parent->core;

  auto section = Object::New (ec->isolate);
  _resin_v8_object_set_utf8 (section, "id", details->id, core);
  _resin_v8_object_set_utf8 (section, "name", details->name, core);
  _resin_v8_object_set_pointer (section, "address", details->address, core);
  _resin_v8_object_set_uint (section, "size", details->size, core);

  return ec->Collect (section);
}

RESINJS_DEFINE_CLASS_METHOD (resinjs_module_enumerate_dependencies,
    ResinV8ModuleValue)
{
  ResinV8EnumerateContext<ResinV8Module> ec (isolate, module);

  resin_module_enumerate_dependencies (self->handle,
      (ResinFoundDependencyFunc) resin_emit_dependency, &ec);

  info.GetReturnValue ().Set (ec.End ());
}

static gboolean
resin_emit_dependency (const ResinDependencyDetails * details,
                     ResinV8EnumerateContext<ResinV8Module> * ec)
{
  auto core = ec->parent->core;

  auto dependency = Object::New (ec->isolate);
  _resin_v8_object_set_utf8 (dependency, "name", details->name, core);
  _resin_v8_object_set_enum (dependency, "type", details->type,
      RESIN_TYPE_DEPENDENCY_TYPE, core);

  return ec->Collect (dependency);
}

RESINJS_DEFINE_CLASS_METHOD (resinjs_module_find_export_by_name, ResinV8ModuleValue)
{
  gchar * symbol_name;
  if (!_resin_v8_args_parse (args, "s", &symbol_name))
    return;

  ResinAddress address;
  {
    ScriptUnlocker unlocker (core);

    address = resin_module_find_export_by_name (self->handle, symbol_name);
  }

  if (address != 0)
  {
    info.GetReturnValue ().Set (
        _resin_v8_native_pointer_new (GSIZE_TO_POINTER (address), core));
  }
  else
  {
    info.GetReturnValue ().SetNull ();
  }

  g_free (symbol_name);
}

RESINJS_DEFINE_CLASS_METHOD (resinjs_module_find_symbol_by_name, ResinV8ModuleValue)
{
  gchar * symbol_name;
  if (!_resin_v8_args_parse (args, "s", &symbol_name))
    return;

  ResinAddress address;
  {
    ScriptUnlocker unlocker (core);

    address = resin_module_find_symbol_by_name (self->handle, symbol_name);
  }

  if (address != 0)
  {
    info.GetReturnValue ().Set (
        _resin_v8_native_pointer_new (GSIZE_TO_POINTER (address), core));
  }
  else
  {
    info.GetReturnValue ().SetNull ();
  }

  g_free (symbol_name);
}

Local<Object>
_resin_v8_module_new_from_handle (ResinModule * handle,
                                ResinV8Module * parent)
{
  return _resin_v8_module_new_take_handle (
      RESIN_MODULE (g_object_ref (handle)), parent);
}

Local<Object>
_resin_v8_module_new_take_handle (ResinModule * handle,
                                ResinV8Module * parent)
{
  auto core = parent->core;
  auto isolate = core->isolate;
  auto context = isolate->GetCurrentContext ();

  auto constructor = Local<FunctionTemplate>::New (isolate, *parent->klass);
  auto object = constructor->GetFunction (context).ToLocalChecked ()
      ->NewInstance (context, 0, nullptr).ToLocalChecked ();

  auto value = g_slice_new (ResinV8ModuleValue);
  value->wrapper = new Global<Object> (isolate, object);
  value->wrapper->SetWeak (value, resin_v8_module_value_on_weak_notify,
      WeakCallbackType::kParameter);
  value->handle = handle;
  value->module = parent;

  object->SetAlignedPointerInInternalField (0, value,
      kEmbedderDataTypeTagDefault);

  g_hash_table_add (parent->values, value);

  return object;
}

static void
resin_v8_module_value_free (ResinV8ModuleValue * value)
{
  g_object_unref (value->handle);

  delete value->wrapper;

  g_slice_free (ResinV8ModuleValue, value);
}

static void
resin_v8_module_value_on_weak_notify (
    const WeakCallbackInfo<ResinV8ModuleValue> & info)
{
  HandleScope handle_scope (info.GetIsolate ());
  auto self = info.GetParameter ();
  g_hash_table_remove (self->module->values, self);
}

RESINJS_DEFINE_CONSTRUCTOR (resinjs_module_map_construct)
{
  if (!info.IsConstructCall ())
  {
    _resin_v8_throw_ascii_literal (isolate,
        "use constructor syntax to create a new instance");
    return;
  }

  Local<Function> filter_callback;
  if (!_resin_v8_args_parse (args, "|F", &filter_callback))
    return;

  ResinModuleMap * handle;
  if (filter_callback.IsEmpty ())
  {
    handle = resin_module_map_new ();
  }
  else
  {
    ResinV8ModuleFilter * filter;

    filter = g_slice_new (ResinV8ModuleFilter);
    filter->callback = new Global<Function> (isolate, filter_callback);
    filter->module = module;

    handle = resin_module_map_new_filtered (
        (ResinModuleMapFilterFunc) resin_v8_module_filter_matches,
        filter, (GDestroyNotify) resin_v8_module_filter_free);
  }

  auto map = resin_v8_module_map_new (wrapper, handle, module);
  wrapper->SetAlignedPointerInInternalField (0, map,
      kEmbedderDataTypeTagDefault);
}

RESINJS_DEFINE_CLASS_GETTER (resinjs_module_map_get_handle, ResinV8ModuleMap)
{
  info.GetReturnValue ().Set (_resin_v8_native_pointer_new (self->handle, core));
}

RESINJS_DEFINE_CLASS_METHOD (resinjs_module_map_has, ResinV8ModuleMap)
{
  gpointer address;
  if (!_resin_v8_args_parse (args, "p", &address))
    return;

  auto handle = resin_module_map_find (self->handle, RESIN_ADDRESS (address));

  info.GetReturnValue ().Set (handle != NULL);
}

RESINJS_DEFINE_CLASS_METHOD (resinjs_module_map_find, ResinV8ModuleMap)
{
  gpointer address;
  if (!_resin_v8_args_parse (args, "p", &address))
    return;

  auto handle = resin_module_map_find (self->handle, RESIN_ADDRESS (address));
  if (handle == NULL)
  {
    info.GetReturnValue ().SetNull ();
    return;
  }

  info.GetReturnValue ().Set (_resin_v8_module_new_from_handle (handle, module));
}

RESINJS_DEFINE_CLASS_METHOD (resinjs_module_map_find_name, ResinV8ModuleMap)
{
  gpointer address;
  if (!_resin_v8_args_parse (args, "p", &address))
    return;

  auto handle = resin_module_map_find (self->handle, RESIN_ADDRESS (address));
  if (handle == NULL)
  {
    info.GetReturnValue ().SetNull ();
    return;
  }

  info.GetReturnValue ()
      .Set (String::NewFromUtf8 (isolate, resin_module_get_name (handle))
          .ToLocalChecked ());
}

RESINJS_DEFINE_CLASS_METHOD (resinjs_module_map_find_path, ResinV8ModuleMap)
{
  gpointer address;
  if (!_resin_v8_args_parse (args, "p", &address))
    return;

  auto handle = resin_module_map_find (self->handle, RESIN_ADDRESS (address));
  if (handle == NULL)
  {
    info.GetReturnValue ().SetNull ();
    return;
  }

  info.GetReturnValue ()
      .Set (String::NewFromUtf8 (isolate, resin_module_get_path (handle))
          .ToLocalChecked ());
}

RESINJS_DEFINE_CLASS_METHOD (resinjs_module_map_update, ResinV8ModuleMap)
{
  resin_module_map_update (self->handle);
}

RESINJS_DEFINE_CLASS_METHOD (resinjs_module_map_copy_values, ResinV8ModuleMap)
{
  auto context = isolate->GetCurrentContext ();

  auto values = resin_module_map_get_values (self->handle);
  auto result = Array::New (isolate, values->len);

  for (guint i = 0; i != values->len; i++)
  {
    auto handle = (ResinModule *) g_ptr_array_index (values, i);
    auto m = _resin_v8_module_new_from_handle (handle, module);
    result->Set (context, i, m).Check ();
  }

  info.GetReturnValue ().Set (result);
}

static ResinV8ModuleMap *
resin_v8_module_map_new (Local<Object> wrapper,
                       ResinModuleMap * handle,
                       ResinV8Module * module)
{
  auto map = g_slice_new (ResinV8ModuleMap);
  map->wrapper = new Global<Object> (module->core->isolate, wrapper);
  map->wrapper->SetWeak (map, resin_v8_module_map_on_weak_notify,
      WeakCallbackType::kParameter);
  map->handle = handle;
  map->module = module;

  g_hash_table_add (module->maps, map);

  return map;
}

static void
resin_v8_module_map_free (ResinV8ModuleMap * map)
{
  g_object_unref (map->handle);

  delete map->wrapper;

  g_slice_free (ResinV8ModuleMap, map);
}

static void
resin_v8_module_map_on_weak_notify (const WeakCallbackInfo<ResinV8ModuleMap> & info)
{
  HandleScope handle_scope (info.GetIsolate ());
  auto self = info.GetParameter ();
  g_hash_table_remove (self->module->maps, self);
}

static void
resin_v8_module_filter_free (ResinV8ModuleFilter * filter)
{
  delete filter->callback;

  g_slice_free (ResinV8ModuleFilter, filter);
}

static gboolean
resin_v8_module_filter_matches (ResinModule * module,
                              ResinV8ModuleFilter * self)
{
  auto core = self->module->core;
  auto isolate = core->isolate;
  auto context = isolate->GetCurrentContext ();

  auto wrapper = _resin_v8_module_new_from_handle (module, self->module);

  auto callback (Local<Function>::New (isolate, *self->callback));
  auto recv = Undefined (isolate);
  Local<Value> argv[] = { wrapper };
  Local<Value> result;
  if (callback->Call (context, recv, G_N_ELEMENTS (argv), argv)
      .ToLocal (&result))
  {
    return result->IsBoolean () && result.As<Boolean> ()->Value ();
  }
  else
  {
    core->current_scope->ProcessAnyPendingException ();
    return FALSE;
  }
}
