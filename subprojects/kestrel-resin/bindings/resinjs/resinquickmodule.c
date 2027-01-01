/*
 * Copyright (C) 2020-2026 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#include "resinquickmodule.h"

#include "resinquickmacros.h"

typedef struct _ResinQuickEnumerateContext ResinQuickEnumerateContext;
typedef struct _ResinQuickModuleFilter ResinQuickModuleFilter;

struct _ResinQuickEnumerateContext
{
  JSValue elements;
  guint n;

  JSContext * ctx;
  ResinQuickCore * core;
};

struct _ResinQuickModuleFilter
{
  JSValue callback;

  ResinQuickModule * parent;
};

RESINJS_DECLARE_FUNCTION (resinjs_module_load)
RESINJS_DECLARE_FUNCTION (resinjs_module_find_global_export_by_name)
RESINJS_DECLARE_CONSTRUCTOR (resinjs_module_construct)
RESINJS_DECLARE_FINALIZER (resinjs_module_finalize)
RESINJS_DECLARE_GETTER (resinjs_module_get_name)
RESINJS_DECLARE_GETTER (resinjs_module_get_version)
RESINJS_DECLARE_GETTER (resinjs_module_get_path)
RESINJS_DECLARE_GETTER (resinjs_module_get_base)
RESINJS_DECLARE_GETTER (resinjs_module_get_size)
RESINJS_DECLARE_FUNCTION (resinjs_module_ensure_initialized)
RESINJS_DECLARE_FUNCTION (resinjs_module_enumerate_imports)
static gboolean resin_emit_import (const ResinImportDetails * details,
    ResinQuickEnumerateContext * ec);
RESINJS_DECLARE_FUNCTION (resinjs_module_enumerate_exports)
static gboolean resin_emit_export (const ResinExportDetails * details,
    ResinQuickEnumerateContext * ec);
RESINJS_DECLARE_FUNCTION (resinjs_module_enumerate_symbols)
static gboolean resin_emit_symbol (const ResinSymbolDetails * details,
    ResinQuickEnumerateContext * ec);
RESINJS_DECLARE_FUNCTION (resinjs_module_enumerate_ranges)
static gboolean resin_emit_range (const ResinRangeDetails * details,
    ResinQuickEnumerateContext * ec);
RESINJS_DECLARE_FUNCTION (resinjs_module_enumerate_sections)
static gboolean resin_emit_section (const ResinSectionDetails * details,
    ResinQuickEnumerateContext * ec);
RESINJS_DECLARE_FUNCTION (resinjs_module_enumerate_dependencies)
static gboolean resin_emit_dependency (const ResinDependencyDetails * details,
    ResinQuickEnumerateContext * ec);
RESINJS_DECLARE_FUNCTION (resinjs_module_find_export_by_name)
RESINJS_DECLARE_FUNCTION (resinjs_module_find_symbol_by_name)

static void resin_quick_enumerate_context_begin (ResinQuickEnumerateContext * ec,
    ResinQuickCore * core);
static JSValue resin_quick_enumerate_context_end (ResinQuickEnumerateContext * ec);
static gboolean resin_quick_enumerate_context_collect (
    ResinQuickEnumerateContext * ec, JSValue element);

RESINJS_DECLARE_CONSTRUCTOR (resinjs_module_map_construct)
RESINJS_DECLARE_FINALIZER (resinjs_module_map_finalize)
RESINJS_DECLARE_GETTER (resinjs_module_map_get_handle)
RESINJS_DECLARE_FUNCTION (resinjs_module_map_has)
RESINJS_DECLARE_FUNCTION (resinjs_module_map_find)
RESINJS_DECLARE_FUNCTION (resinjs_module_map_find_name)
RESINJS_DECLARE_FUNCTION (resinjs_module_map_find_path)
RESINJS_DECLARE_FUNCTION (resinjs_module_map_update)
RESINJS_DECLARE_FUNCTION (resinjs_module_map_copy_values)

static void resin_quick_module_filter_free (ResinQuickModuleFilter * filter);
static gboolean resin_quick_module_filter_matches (ResinModule * module,
    ResinQuickModuleFilter * self);

static const JSClassDef resinjs_module_def =
{
  .class_name = "Module",
  .finalizer = resinjs_module_finalize,
};

static const JSCFunctionListEntry resinjs_module_static_entries[] =
{
  JS_CFUNC_DEF ("load", 0, resinjs_module_load),
  JS_CFUNC_DEF ("findGlobalExportByName", 0,
      resinjs_module_find_global_export_by_name),
};

static const JSCFunctionListEntry resinjs_module_entries[] =
{
  JS_CGETSET_DEF ("name", resinjs_module_get_name, NULL),
  JS_CGETSET_DEF ("version", resinjs_module_get_version, NULL),
  JS_CGETSET_DEF ("path", resinjs_module_get_path, NULL),
  JS_CGETSET_DEF ("base", resinjs_module_get_base, NULL),
  JS_CGETSET_DEF ("size", resinjs_module_get_size, NULL),
  JS_CFUNC_DEF ("ensureInitialized", 0, resinjs_module_ensure_initialized),
  JS_CFUNC_DEF ("enumerateImports", 0, resinjs_module_enumerate_imports),
  JS_CFUNC_DEF ("enumerateExports", 0, resinjs_module_enumerate_exports),
  JS_CFUNC_DEF ("enumerateSymbols", 0, resinjs_module_enumerate_symbols),
  JS_CFUNC_DEF ("enumerateRanges", 0, resinjs_module_enumerate_ranges),
  JS_CFUNC_DEF ("enumerateSections", 0, resinjs_module_enumerate_sections),
  JS_CFUNC_DEF ("enumerateDependencies", 0,
      resinjs_module_enumerate_dependencies),
  JS_CFUNC_DEF ("findExportByName", 0, resinjs_module_find_export_by_name),
  JS_CFUNC_DEF ("findSymbolByName", 0, resinjs_module_find_symbol_by_name),
};

static const JSClassDef resinjs_module_map_def =
{
  .class_name = "ModuleMap",
  .finalizer = resinjs_module_map_finalize,
};

static const JSCFunctionListEntry resinjs_module_map_entries[] =
{
  JS_CGETSET_DEF ("handle", resinjs_module_map_get_handle, NULL),
  JS_CFUNC_DEF ("has", 0, resinjs_module_map_has),
  JS_CFUNC_DEF ("find", 0, resinjs_module_map_find),
  JS_CFUNC_DEF ("findName", 0, resinjs_module_map_find_name),
  JS_CFUNC_DEF ("findPath", 0, resinjs_module_map_find_path),
  JS_CFUNC_DEF ("update", 0, resinjs_module_map_update),
  JS_CFUNC_DEF ("values", 0, resinjs_module_map_copy_values),
};

void
_resin_quick_module_init (ResinQuickModule * self,
                        JSValue ns,
                        ResinQuickCore * core)
{
  JSContext * ctx = core->ctx;
  JSValue proto, ctor;

  self->core = core;

  _resin_quick_core_store_module_data (core, "module", self);

  _resin_quick_create_class (ctx, &resinjs_module_def, core, &self->module_class,
      &proto);
  ctor = JS_NewCFunction2 (ctx, resinjs_module_construct,
      resinjs_module_def.class_name, 0, JS_CFUNC_constructor, 0);
  JS_SetConstructor (ctx, ctor, proto);
  JS_SetPropertyFunctionList (ctx, ctor, resinjs_module_static_entries,
      G_N_ELEMENTS (resinjs_module_static_entries));
  JS_SetPropertyFunctionList (ctx, proto, resinjs_module_entries,
      G_N_ELEMENTS (resinjs_module_entries));
  JS_DefinePropertyValueStr (ctx, ns, resinjs_module_def.class_name, ctor,
      JS_PROP_C_W_E);

  _resin_quick_create_class (ctx, &resinjs_module_map_def, core,
      &self->module_map_class, &proto);
  ctor = JS_NewCFunction2 (ctx, resinjs_module_map_construct,
      resinjs_module_map_def.class_name, 0, JS_CFUNC_constructor, 0);
  JS_SetConstructor (ctx, ctor, proto);
  JS_SetPropertyFunctionList (ctx, proto, resinjs_module_map_entries,
      G_N_ELEMENTS (resinjs_module_map_entries));
  JS_DefinePropertyValueStr (ctx, ns, resinjs_module_map_def.class_name, ctor,
      JS_PROP_C_W_E);
}

void
_resin_quick_module_dispose (ResinQuickModule * self)
{
}

void
_resin_quick_module_finalize (ResinQuickModule * self)
{
}

JSValue
_resin_quick_module_new_from_handle (JSContext * ctx,
                                   ResinModule * module,
                                   ResinQuickModule * parent)
{
  return _resin_quick_module_new_take_handle (ctx, g_object_ref (module), parent);
}

JSValue
_resin_quick_module_new_take_handle (JSContext * ctx,
                                   ResinModule * module,
                                   ResinQuickModule * parent)
{
  JSValue wrapper = JS_NewObjectClass (ctx, parent->module_class);

  JS_SetOpaque (wrapper, module);

  return wrapper;
}

static ResinQuickModule *
resinjs_get_parent_module (ResinQuickCore * core)
{
  return _resin_quick_core_load_module_data (core, "module");
}

RESINJS_DEFINE_FUNCTION (resinjs_module_load)
{
  ResinModule * module;
  const gchar * name;
  ResinQuickScope scope = RESIN_QUICK_SCOPE_INIT (core);
  GError * error;

  if (!_resin_quick_args_parse (args, "s", &name))
    return JS_EXCEPTION;

  _resin_quick_scope_suspend (&scope);

  error = NULL;
  module = resin_module_load (name, &error);

  _resin_quick_scope_resume (&scope);

  if (error != NULL)
    return _resin_quick_throw_error (ctx, &error);

  return _resin_quick_module_new_take_handle (ctx, module,
      resinjs_get_parent_module (core));
}

RESINJS_DEFINE_FUNCTION (resinjs_module_find_global_export_by_name)
{
  const gchar * symbol_name;
  ResinQuickScope scope = RESIN_QUICK_SCOPE_INIT (core);
  ResinAddress address;

  if (!_resin_quick_args_parse (args, "s", &symbol_name))
    return JS_EXCEPTION;

  _resin_quick_scope_suspend (&scope);

  address = resin_module_find_global_export_by_name (symbol_name);

  _resin_quick_scope_resume (&scope);

  if (address == 0)
    return JS_NULL;

  return _resin_quick_native_pointer_new (ctx, GSIZE_TO_POINTER (address), core);
}

static gboolean
resin_module_entry_get (JSContext * ctx,
                      JSValueConst val,
                      ResinQuickCore * core,
                      ResinModule ** module)
{
  return _resin_quick_unwrap (ctx, val,
      resinjs_get_parent_module (core)->module_class, core, (gpointer *) module);
}

RESINJS_DEFINE_CONSTRUCTOR (resinjs_module_construct)
{
  return _resin_quick_throw_literal (ctx, "not user-instantiable");
}

RESINJS_DEFINE_FINALIZER (resinjs_module_finalize)
{
  ResinModule * m;

  m = JS_GetOpaque (val, resinjs_get_parent_module (core)->module_class);
  if (m == NULL)
    return;

  g_object_unref (m);
}

RESINJS_DEFINE_GETTER (resinjs_module_get_name)
{
  ResinModule * self;

  if (!resin_module_entry_get (ctx, this_val, core, &self))
    return JS_EXCEPTION;

  return JS_NewString (ctx, resin_module_get_name (self));
}

RESINJS_DEFINE_GETTER (resinjs_module_get_version)
{
  ResinModule * self;
  const gchar * version;

  if (!resin_module_entry_get (ctx, this_val, core, &self))
    return JS_EXCEPTION;

  version = resin_module_get_version (self);
  if (version == NULL)
    return JS_NULL;

  return JS_NewString (ctx, version);
}

RESINJS_DEFINE_GETTER (resinjs_module_get_path)
{
  ResinModule * self;

  if (!resin_module_entry_get (ctx, this_val, core, &self))
    return JS_EXCEPTION;

  return JS_NewString (ctx, resin_module_get_path (self));
}

RESINJS_DEFINE_GETTER (resinjs_module_get_base)
{
  ResinModule * self;

  if (!resin_module_entry_get (ctx, this_val, core, &self))
    return JS_EXCEPTION;

  return _resin_quick_native_pointer_new (ctx,
      GSIZE_TO_POINTER (resin_module_get_range (self)->base_address),
      core);
}

RESINJS_DEFINE_GETTER (resinjs_module_get_size)
{
  ResinModule * self;

  if (!resin_module_entry_get (ctx, this_val, core, &self))
    return JS_EXCEPTION;

  return JS_NewInt32 (ctx, resin_module_get_range (self)->size);
}

RESINJS_DEFINE_FUNCTION (resinjs_module_ensure_initialized)
{
  ResinModule * self;
  ResinQuickScope scope = RESIN_QUICK_SCOPE_INIT (core);

  if (!resin_module_entry_get (ctx, this_val, core, &self))
    return JS_EXCEPTION;

  _resin_quick_scope_suspend (&scope);

  resin_module_ensure_initialized (self);

  _resin_quick_scope_resume (&scope);

  return JS_UNDEFINED;
}

RESINJS_DEFINE_FUNCTION (resinjs_module_enumerate_imports)
{
  ResinModule * self;
  ResinQuickEnumerateContext ec;

  if (!resin_module_entry_get (ctx, this_val, core, &self))
    return JS_EXCEPTION;

  resin_quick_enumerate_context_begin (&ec, core);

  resin_module_enumerate_imports (self, (ResinFoundImportFunc) resin_emit_import,
      &ec);

  return resin_quick_enumerate_context_end (&ec);
}

static gboolean
resin_emit_import (const ResinImportDetails * details,
                 ResinQuickEnumerateContext * ec)
{
  JSContext * ctx = ec->ctx;
  ResinQuickCore * core = ec->core;
  JSValue imp;

  imp = JS_NewObject (ctx);

  if (details->type != RESIN_IMPORT_UNKNOWN)
  {
    JS_DefinePropertyValue (ctx, imp,
        RESIN_QUICK_CORE_ATOM (core, type),
        JS_NewString (ctx, (details->type == RESIN_IMPORT_FUNCTION)
            ? "function" : "variable"),
        JS_PROP_C_W_E);
  }
  JS_DefinePropertyValue (ctx, imp,
      RESIN_QUICK_CORE_ATOM (core, name),
      JS_NewString (ctx, details->name),
      JS_PROP_C_W_E);
  if (details->module != NULL)
  {
    JS_DefinePropertyValue (ctx, imp,
        RESIN_QUICK_CORE_ATOM (core, module),
        JS_NewString (ctx, details->module),
        JS_PROP_C_W_E);
  }
  if (details->address != 0)
  {
    JS_DefinePropertyValue (ctx, imp,
        RESIN_QUICK_CORE_ATOM (core, address),
        _resin_quick_native_pointer_new (ctx, GSIZE_TO_POINTER (details->address),
            core),
        JS_PROP_C_W_E);
  }
  if (details->slot != 0)
  {
    JS_DefinePropertyValue (ctx, imp,
        RESIN_QUICK_CORE_ATOM (core, slot),
        _resin_quick_native_pointer_new (ctx, GSIZE_TO_POINTER (details->slot),
            core),
        JS_PROP_C_W_E);
  }

  return resin_quick_enumerate_context_collect (ec, imp);
}

RESINJS_DEFINE_FUNCTION (resinjs_module_enumerate_exports)
{
  ResinModule * self;
  ResinQuickEnumerateContext ec;

  if (!resin_module_entry_get (ctx, this_val, core, &self))
    return JS_EXCEPTION;

  resin_quick_enumerate_context_begin (&ec, core);

  resin_module_enumerate_exports (self, (ResinFoundExportFunc) resin_emit_export,
      &ec);

  return resin_quick_enumerate_context_end (&ec);
}

static gboolean
resin_emit_export (const ResinExportDetails * details,
                 ResinQuickEnumerateContext * ec)
{
  JSContext * ctx = ec->ctx;
  ResinQuickCore * core = ec->core;
  JSValue exp;

  exp = JS_NewObject (ctx);

  JS_DefinePropertyValue (ctx, exp,
      RESIN_QUICK_CORE_ATOM (core, type),
      JS_NewString (ctx, (details->type == RESIN_EXPORT_FUNCTION)
          ? "function" : "variable"),
      JS_PROP_C_W_E);
  JS_DefinePropertyValue (ctx, exp,
      RESIN_QUICK_CORE_ATOM (core, name),
      JS_NewString (ctx, details->name),
      JS_PROP_C_W_E);
  JS_DefinePropertyValue (ctx, exp,
      RESIN_QUICK_CORE_ATOM (core, address),
      _resin_quick_native_pointer_new (ctx, GSIZE_TO_POINTER (details->address),
          core),
      JS_PROP_C_W_E);
  if (details->size != -1)
  {
    JS_DefinePropertyValue (ctx, exp,
        RESIN_QUICK_CORE_ATOM (core, size),
        JS_NewInt64 (ctx, details->size),
        JS_PROP_C_W_E);
  }

  return resin_quick_enumerate_context_collect (ec, exp);
}

RESINJS_DEFINE_FUNCTION (resinjs_module_enumerate_symbols)
{
  ResinModule * self;
  ResinQuickEnumerateContext ec;

  if (!resin_module_entry_get (ctx, this_val, core, &self))
    return JS_EXCEPTION;

  resin_quick_enumerate_context_begin (&ec, core);

  resin_module_enumerate_symbols (self, (ResinFoundSymbolFunc) resin_emit_symbol,
      &ec);

  return resin_quick_enumerate_context_end (&ec);
}

static gboolean
resin_emit_symbol (const ResinSymbolDetails * details,
                 ResinQuickEnumerateContext * ec)
{
  const ResinSymbolSection * section = details->section;
  JSContext * ctx = ec->ctx;
  ResinQuickCore * core = ec->core;
  JSValue sym;

  sym = JS_NewObject (ctx);

  JS_DefinePropertyValue (ctx, sym,
      RESIN_QUICK_CORE_ATOM (core, isGlobal),
      JS_NewBool (ctx, details->is_global),
      JS_PROP_C_W_E);
  JS_DefinePropertyValue (ctx, sym,
      RESIN_QUICK_CORE_ATOM (core, type),
      JS_NewString (ctx, resin_symbol_type_to_string (details->type)),
      JS_PROP_C_W_E);
  if (section != NULL)
  {
    JSValue sect = JS_NewObject (ctx);

    JS_DefinePropertyValue (ctx, sect,
        RESIN_QUICK_CORE_ATOM (core, id),
        JS_NewString (ctx, section->id),
        JS_PROP_C_W_E);
    JS_DefinePropertyValue (ctx, sect,
        RESIN_QUICK_CORE_ATOM (core, protection),
        _resin_quick_page_protection_new (ctx, section->protection),
        JS_PROP_C_W_E);

    JS_DefinePropertyValue (ctx, sym,
        RESIN_QUICK_CORE_ATOM (core, section),
        sect,
        JS_PROP_C_W_E);
  }
  JS_DefinePropertyValue (ctx, sym,
      RESIN_QUICK_CORE_ATOM (core, name),
      JS_NewString (ctx, details->name),
      JS_PROP_C_W_E);
  JS_DefinePropertyValue (ctx, sym,
      RESIN_QUICK_CORE_ATOM (core, address),
      _resin_quick_native_pointer_new (ctx, GSIZE_TO_POINTER (details->address),
          core),
      JS_PROP_C_W_E);
  if (details->size != -1)
  {
    JS_DefinePropertyValue (ctx, sym,
        RESIN_QUICK_CORE_ATOM (core, size),
        JS_NewInt64 (ctx, details->size),
        JS_PROP_C_W_E);
  }

  return resin_quick_enumerate_context_collect (ec, sym);
}

RESINJS_DEFINE_FUNCTION (resinjs_module_enumerate_ranges)
{
  ResinModule * self;
  ResinPageProtection prot;
  ResinQuickEnumerateContext ec;

  if (!resin_module_entry_get (ctx, this_val, core, &self))
    return JS_EXCEPTION;

  if (!_resin_quick_args_parse (args, "m", &prot))
    return JS_EXCEPTION;

  resin_quick_enumerate_context_begin (&ec, core);

  resin_module_enumerate_ranges (self, prot, (ResinFoundRangeFunc) resin_emit_range,
      &ec);

  return resin_quick_enumerate_context_end (&ec);
}

static gboolean
resin_emit_range (const ResinRangeDetails * details,
                ResinQuickEnumerateContext * ec)
{
  return resin_quick_enumerate_context_collect (ec,
      _resin_quick_range_details_new (ec->ctx, details, ec->core));
}

RESINJS_DEFINE_FUNCTION (resinjs_module_enumerate_sections)
{
  ResinModule * self;
  ResinQuickEnumerateContext ec;

  if (!resin_module_entry_get (ctx, this_val, core, &self))
    return JS_EXCEPTION;

  resin_quick_enumerate_context_begin (&ec, core);

  resin_module_enumerate_sections (self, (ResinFoundSectionFunc) resin_emit_section,
      &ec);

  return resin_quick_enumerate_context_end (&ec);
}

static gboolean
resin_emit_section (const ResinSectionDetails * details,
                  ResinQuickEnumerateContext * ec)
{
  JSContext * ctx = ec->ctx;
  ResinQuickCore * core = ec->core;
  JSValue section;

  section = JS_NewObject (ctx);
  JS_DefinePropertyValue (ctx, section,
      RESIN_QUICK_CORE_ATOM (core, id),
      JS_NewString (ctx, details->id),
      JS_PROP_C_W_E);
  JS_DefinePropertyValue (ctx, section,
      RESIN_QUICK_CORE_ATOM (core, name),
      JS_NewString (ctx, details->name),
      JS_PROP_C_W_E);
  JS_DefinePropertyValue (ctx, section,
      RESIN_QUICK_CORE_ATOM (core, address),
      _resin_quick_native_pointer_new (ctx, GSIZE_TO_POINTER (details->address),
          core),
      JS_PROP_C_W_E);
  JS_DefinePropertyValue (ctx, section,
      RESIN_QUICK_CORE_ATOM (core, size),
      JS_NewUint32 (ctx, details->size),
      JS_PROP_C_W_E);

  return resin_quick_enumerate_context_collect (ec, section);
}

RESINJS_DEFINE_FUNCTION (resinjs_module_enumerate_dependencies)
{
  ResinModule * self;
  ResinQuickEnumerateContext ec;

  if (!resin_module_entry_get (ctx, this_val, core, &self))
    return JS_EXCEPTION;

  resin_quick_enumerate_context_begin (&ec, core);

  resin_module_enumerate_dependencies (self,
      (ResinFoundDependencyFunc) resin_emit_dependency, &ec);

  return resin_quick_enumerate_context_end (&ec);
}

static gboolean
resin_emit_dependency (const ResinDependencyDetails * details,
                     ResinQuickEnumerateContext * ec)
{
  JSContext * ctx = ec->ctx;
  ResinQuickCore * core = ec->core;
  JSValue dep;

  dep = JS_NewObject (ctx);
  JS_DefinePropertyValue (ctx, dep,
      RESIN_QUICK_CORE_ATOM (core, name),
      JS_NewString (ctx, details->name),
      JS_PROP_C_W_E);
  JS_DefinePropertyValue (ctx, dep,
      RESIN_QUICK_CORE_ATOM (core, type),
      _resin_quick_enum_new (ctx, details->type, RESIN_TYPE_DEPENDENCY_TYPE),
      JS_PROP_C_W_E);

  return resin_quick_enumerate_context_collect (ec, dep);
}

RESINJS_DEFINE_FUNCTION (resinjs_module_find_export_by_name)
{
  ResinModule * self;
  const gchar * symbol_name;
  ResinQuickScope scope = RESIN_QUICK_SCOPE_INIT (core);
  ResinAddress address;

  if (!resin_module_entry_get (ctx, this_val, core, &self))
    return JS_EXCEPTION;

  if (!_resin_quick_args_parse (args, "s", &symbol_name))
    return JS_EXCEPTION;

  _resin_quick_scope_suspend (&scope);

  address = resin_module_find_export_by_name (self, symbol_name);

  _resin_quick_scope_resume (&scope);

  if (address == 0)
    return JS_NULL;

  return _resin_quick_native_pointer_new (ctx, GSIZE_TO_POINTER (address), core);
}

RESINJS_DEFINE_FUNCTION (resinjs_module_find_symbol_by_name)
{
  ResinModule * self;
  const gchar * symbol_name;
  ResinQuickScope scope = RESIN_QUICK_SCOPE_INIT (core);
  ResinAddress address;

  if (!resin_module_entry_get (ctx, this_val, core, &self))
    return JS_EXCEPTION;

  if (!_resin_quick_args_parse (args, "s", &symbol_name))
    return JS_EXCEPTION;

  _resin_quick_scope_suspend (&scope);

  address = resin_module_find_symbol_by_name (self, symbol_name);

  _resin_quick_scope_resume (&scope);

  if (address == 0)
    return JS_NULL;

  return _resin_quick_native_pointer_new (ctx, GSIZE_TO_POINTER (address), core);
}

static void
resin_quick_enumerate_context_begin (ResinQuickEnumerateContext * ec,
                                   ResinQuickCore * core)
{
  ec->elements = JS_NewArray (core->ctx);
  ec->n = 0;

  ec->ctx = core->ctx;
  ec->core = core;
}

static JSValue
resin_quick_enumerate_context_end (ResinQuickEnumerateContext * ec)
{
  return ec->elements;
}

static gboolean
resin_quick_enumerate_context_collect (ResinQuickEnumerateContext * ec,
                                     JSValue element)
{
  JS_DefinePropertyValueUint32 (ec->ctx, ec->elements, ec->n++, element,
      JS_PROP_C_W_E);
  return TRUE;
}

static gboolean
resin_quick_module_map_get (JSContext * ctx,
                          JSValueConst val,
                          ResinQuickCore * core,
                          ResinModuleMap ** map)
{
  return _resin_quick_unwrap (ctx, val,
      resinjs_get_parent_module (core)->module_map_class, core,
      (gpointer *) map);
}

RESINJS_DEFINE_CONSTRUCTOR (resinjs_module_map_construct)
{
  JSValue wrapper = JS_NULL;
  ResinQuickModule * parent;
  JSValue filter_callback;
  JSValue proto;
  ResinModuleMap * map;

  parent = resinjs_get_parent_module (core);

  filter_callback = JS_NULL;
  if (!_resin_quick_args_parse (args, "|F", &filter_callback))
    return JS_EXCEPTION;

  proto = JS_GetProperty (ctx, new_target,
      RESIN_QUICK_CORE_ATOM (core, prototype));
  wrapper = JS_NewObjectProtoClass (ctx, proto, parent->module_map_class);
  JS_FreeValue (ctx, proto);
  if (JS_IsException (wrapper))
    return JS_EXCEPTION;

  if (JS_IsNull (filter_callback))
  {
    map = resin_module_map_new ();
  }
  else
  {
    ResinQuickModuleFilter * filter;

    filter = g_slice_new (ResinQuickModuleFilter);
    filter->callback = filter_callback;
    filter->parent = parent;

    map = resin_module_map_new_filtered (
        (ResinModuleMapFilterFunc) resin_quick_module_filter_matches,
        filter, (GDestroyNotify) resin_quick_module_filter_free);

    JS_DefinePropertyValue (ctx, wrapper,
        RESIN_QUICK_CORE_ATOM (core, resource),
        JS_DupValue (ctx, filter_callback),
        0);
  }

  JS_SetOpaque (wrapper, map);

  return wrapper;
}

RESINJS_DEFINE_FINALIZER (resinjs_module_map_finalize)
{
  ResinModuleMap * m;

  m = JS_GetOpaque (val, resinjs_get_parent_module (core)->module_map_class);
  if (m == NULL)
    return;

  g_object_unref (m);
}

RESINJS_DEFINE_GETTER (resinjs_module_map_get_handle)
{
  ResinModuleMap * self;

  if (!resin_quick_module_map_get (ctx, this_val, core, &self))
    return JS_EXCEPTION;

  return _resin_quick_native_pointer_new (ctx, self, core);
}

RESINJS_DEFINE_FUNCTION (resinjs_module_map_has)
{
  ResinModuleMap * self;
  gpointer address;
  ResinModule * module;

  if (!resin_quick_module_map_get (ctx, this_val, core, &self))
    return JS_EXCEPTION;

  if (!_resin_quick_args_parse (args, "p", &address))
    return JS_EXCEPTION;

  module = resin_module_map_find (self, RESIN_ADDRESS (address));

  return JS_NewBool (ctx, module != NULL);
}

RESINJS_DEFINE_FUNCTION (resinjs_module_map_find)
{
  ResinModuleMap * self;
  gpointer address;
  ResinModule * module;

  if (!resin_quick_module_map_get (ctx, this_val, core, &self))
    return JS_EXCEPTION;

  if (!_resin_quick_args_parse (args, "p", &address))
    return JS_EXCEPTION;

  module = resin_module_map_find (self, RESIN_ADDRESS (address));
  if (module == NULL)
    return JS_NULL;

  return _resin_quick_module_new_from_handle (ctx, module,
      resinjs_get_parent_module (core));
}

RESINJS_DEFINE_FUNCTION (resinjs_module_map_find_name)
{
  ResinModuleMap * self;
  gpointer address;
  ResinModule * module;

  if (!resin_quick_module_map_get (ctx, this_val, core, &self))
    return JS_EXCEPTION;

  if (!_resin_quick_args_parse (args, "p", &address))
    return JS_EXCEPTION;

  module = resin_module_map_find (self, RESIN_ADDRESS (address));
  if (module == NULL)
    return JS_NULL;

  return JS_NewString (ctx, resin_module_get_name (module));
}

RESINJS_DEFINE_FUNCTION (resinjs_module_map_find_path)
{
  ResinModuleMap * self;
  gpointer address;
  ResinModule * module;

  if (!resin_quick_module_map_get (ctx, this_val, core, &self))
    return JS_EXCEPTION;

  if (!_resin_quick_args_parse (args, "p", &address))
    return JS_EXCEPTION;

  module = resin_module_map_find (self, RESIN_ADDRESS (address));
  if (module == NULL)
    return JS_NULL;

  return JS_NewString (ctx, resin_module_get_path (module));
}

RESINJS_DEFINE_FUNCTION (resinjs_module_map_update)
{
  ResinModuleMap * self;

  if (!resin_quick_module_map_get (ctx, this_val, core, &self))
    return JS_EXCEPTION;

  resin_module_map_update (self);

  return JS_UNDEFINED;
}

RESINJS_DEFINE_FUNCTION (resinjs_module_map_copy_values)
{
  JSValue result;
  ResinModuleMap * self;
  ResinQuickModule * parent;
  const GPtrArray * values;
  guint i;

  if (!resin_quick_module_map_get (ctx, this_val, core, &self))
    return JS_EXCEPTION;

  parent = resinjs_get_parent_module (core);

  values = resin_module_map_get_values (self);

  result = JS_NewArray (ctx);
  for (i = 0; i != values->len; i++)
  {
    ResinModule * m = g_ptr_array_index (values, i);
    JS_DefinePropertyValueUint32 (ctx, result, i,
        _resin_quick_module_new_from_handle (ctx, m, parent),
        JS_PROP_C_W_E);
  }

  return result;
}

static void
resin_quick_module_filter_free (ResinQuickModuleFilter * filter)
{
  g_slice_free (ResinQuickModuleFilter, filter);
}

static gboolean
resin_quick_module_filter_matches (ResinModule * module,
                                 ResinQuickModuleFilter * self)
{
  ResinQuickModule * parent = self->parent;
  ResinQuickCore * core = parent->core;
  JSContext * ctx = core->ctx;
  gboolean is_match;
  JSValue m, v;

  m = _resin_quick_module_new_from_handle (ctx, module, parent);

  v = _resin_quick_scope_call (core->current_scope, self->callback, JS_UNDEFINED,
      1, &m);

  is_match = JS_IsBool (v) && JS_VALUE_GET_BOOL (v);

  JS_FreeValue (ctx, v);
  JS_FreeValue (ctx, m);

  return is_match;
}
