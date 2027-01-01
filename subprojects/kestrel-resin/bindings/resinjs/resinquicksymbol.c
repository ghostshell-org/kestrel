/*
 * Copyright (C) 2020 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 * Copyright (C) 2020 Matt Oh <oh.jeongwook@gmail.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#include "resinquicksymbol.h"

#include "resinquickmacros.h"

#include <resin/resinsymbolutil.h>

typedef struct _ResinSymbol ResinSymbol;

struct _ResinSymbol
{
  gboolean resolved;
  ResinDebugSymbolDetails details;
};

RESINJS_DECLARE_FUNCTION (resinjs_symbol_from_address)
RESINJS_DECLARE_FUNCTION (resinjs_symbol_from_name)
RESINJS_DECLARE_FUNCTION (resinjs_symbol_get_function_by_name)
RESINJS_DECLARE_FUNCTION (resinjs_symbol_find_functions_named)
RESINJS_DECLARE_FUNCTION (resinjs_symbol_find_functions_matching)
RESINJS_DECLARE_FUNCTION (resinjs_symbol_load)

static JSValue resin_symbol_new (JSContext * ctx, ResinQuickSymbol * parent,
    ResinSymbol ** symbol);
RESINJS_DECLARE_CONSTRUCTOR (resinjs_symbol_construct)
RESINJS_DECLARE_FINALIZER (resinjs_symbol_finalize)
RESINJS_DECLARE_GETTER (resinjs_symbol_get_address)
RESINJS_DECLARE_GETTER (resinjs_symbol_get_name)
RESINJS_DECLARE_GETTER (resinjs_symbol_get_module_name)
RESINJS_DECLARE_GETTER (resinjs_symbol_get_file_name)
RESINJS_DECLARE_GETTER (resinjs_symbol_get_line_number)
RESINJS_DECLARE_GETTER (resinjs_symbol_get_column)
RESINJS_DECLARE_FUNCTION (resinjs_symbol_to_string)
RESINJS_DECLARE_FUNCTION (resinjs_symbol_to_json)

static JSValue resin_quick_pointer_array_new (JSContext * ctx, GArray * pointers,
    ResinQuickCore * core);

static const JSClassDef resinjs_symbol_def =
{
  .class_name = "DebugSymbol",
  .finalizer = resinjs_symbol_finalize,
};

static const JSCFunctionListEntry resinjs_symbol_module_entries[] =
{
  JS_CFUNC_DEF ("fromAddress", 0, resinjs_symbol_from_address),
  JS_CFUNC_DEF ("fromName", 0, resinjs_symbol_from_name),
  JS_CFUNC_DEF ("getFunctionByName", 0, resinjs_symbol_get_function_by_name),
  JS_CFUNC_DEF ("findFunctionsNamed", 0, resinjs_symbol_find_functions_named),
  JS_CFUNC_DEF ("findFunctionsMatching", 0,
      resinjs_symbol_find_functions_matching),
  JS_CFUNC_DEF ("load", 0, resinjs_symbol_load),
};

static const JSCFunctionListEntry resinjs_symbol_entries[] =
{
  JS_CGETSET_DEF ("address", resinjs_symbol_get_address, NULL),
  JS_CGETSET_DEF ("name", resinjs_symbol_get_name, NULL),
  JS_CGETSET_DEF ("moduleName", resinjs_symbol_get_module_name, NULL),
  JS_CGETSET_DEF ("fileName", resinjs_symbol_get_file_name, NULL),
  JS_CGETSET_DEF ("lineNumber", resinjs_symbol_get_line_number, NULL),
  JS_CGETSET_DEF ("column", resinjs_symbol_get_column, NULL),
  JS_CFUNC_DEF ("toString", 0, resinjs_symbol_to_string),
  JS_CFUNC_DEF ("toJSON", 0, resinjs_symbol_to_json),
};

void
_resin_quick_symbol_init (ResinQuickSymbol * self,
                        JSValue ns,
                        ResinQuickCore * core)
{
  JSContext * ctx = core->ctx;
  JSValue proto, ctor;

  self->core = core;

  _resin_quick_core_store_module_data (core, "debug-symbol", self);

  _resin_quick_create_class (ctx, &resinjs_symbol_def, core, &self->symbol_class,
      &proto);
  ctor = JS_NewCFunction2 (ctx, resinjs_symbol_construct,
      resinjs_symbol_def.class_name, 0, JS_CFUNC_constructor, 0);
  JS_SetConstructor (ctx, ctor, proto);
  JS_SetPropertyFunctionList (ctx, ctor, resinjs_symbol_module_entries,
      G_N_ELEMENTS (resinjs_symbol_module_entries));
  JS_SetPropertyFunctionList (ctx, proto, resinjs_symbol_entries,
      G_N_ELEMENTS (resinjs_symbol_entries));
  JS_DefinePropertyValueStr (ctx, ns, resinjs_symbol_def.class_name, ctor,
      JS_PROP_C_W_E);
}

void
_resin_quick_symbol_dispose (ResinQuickSymbol * self)
{
}

void
_resin_quick_symbol_finalize (ResinQuickSymbol * self)
{
}

static ResinQuickSymbol *
resinjs_get_parent_module (ResinQuickCore * core)
{
  return _resin_quick_core_load_module_data (core, "debug-symbol");
}

RESINJS_DEFINE_FUNCTION (resinjs_symbol_from_address)
{
  JSValue wrapper;
  gpointer address;
  ResinSymbol * sym;
  ResinQuickScope scope = RESIN_QUICK_SCOPE_INIT (core);

  if (!_resin_quick_args_parse (args, "p", &address))
    return JS_EXCEPTION;

  wrapper = resin_symbol_new (ctx, resinjs_get_parent_module (core), &sym);

  sym->details.address = GPOINTER_TO_SIZE (address);

  _resin_quick_scope_suspend (&scope);

  sym->resolved = resin_symbol_details_from_address (address, &sym->details);

  _resin_quick_scope_resume (&scope);

  return wrapper;
}

RESINJS_DEFINE_FUNCTION (resinjs_symbol_from_name)
{
  JSValue wrapper;
  const gchar * name;
  ResinSymbol * sym;
  ResinQuickScope scope = RESIN_QUICK_SCOPE_INIT (core);
  gpointer address;

  if (!_resin_quick_args_parse (args, "s", &name))
    return JS_EXCEPTION;

  wrapper = resin_symbol_new (ctx, resinjs_get_parent_module (core), &sym);

  _resin_quick_scope_suspend (&scope);

  address = resin_find_function (name);
  if (address != NULL)
    sym->resolved = resin_symbol_details_from_address (address, &sym->details);

  _resin_quick_scope_resume (&scope);

  return wrapper;
}

RESINJS_DEFINE_FUNCTION (resinjs_symbol_get_function_by_name)
{
  ResinQuickScope scope = RESIN_QUICK_SCOPE_INIT (core);
  const gchar * name;
  gpointer address;

  if (!_resin_quick_args_parse (args, "s", &name))
    return JS_EXCEPTION;

  _resin_quick_scope_suspend (&scope);

  address = resin_find_function (name);

  _resin_quick_scope_resume (&scope);

  if (address == NULL)
  {
    return _resin_quick_throw (ctx,
        "unable to find function with name '%s'",
        name);
  }

  return _resin_quick_native_pointer_new (ctx, address, core);
}

RESINJS_DEFINE_FUNCTION (resinjs_symbol_find_functions_named)
{
  ResinQuickScope scope = RESIN_QUICK_SCOPE_INIT (core);
  gchar * name;
  GArray * functions;

  if (!_resin_quick_args_parse (args, "s", &name))
    return JS_EXCEPTION;

  _resin_quick_scope_suspend (&scope);

  functions = resin_find_functions_named (name);

  _resin_quick_scope_resume (&scope);

  return resin_quick_pointer_array_new (ctx, functions, core);
}

RESINJS_DEFINE_FUNCTION (resinjs_symbol_find_functions_matching)
{
  ResinQuickScope scope = RESIN_QUICK_SCOPE_INIT (core);
  const gchar * str;
  GArray * functions;

  if (!_resin_quick_args_parse (args, "s", &str))
    return JS_EXCEPTION;

  _resin_quick_scope_suspend (&scope);

  functions = resin_find_functions_matching (str);

  _resin_quick_scope_resume (&scope);

  return resin_quick_pointer_array_new (ctx, functions, core);
}

RESINJS_DEFINE_FUNCTION (resinjs_symbol_load)
{
  ResinQuickScope scope = RESIN_QUICK_SCOPE_INIT (core);
  const gchar * path;
  gboolean success;

  if (!_resin_quick_args_parse (args, "s", &path))
    return JS_EXCEPTION;

  _resin_quick_scope_suspend (&scope);

  success = resin_load_symbols (path);

  _resin_quick_scope_resume (&scope);

  if (!success)
    return _resin_quick_throw_literal (ctx, "unable to load symbols");

  return JS_UNDEFINED;
}

static JSValue
resin_symbol_new (JSContext * ctx,
                ResinQuickSymbol * parent,
                ResinSymbol ** symbol)
{
  JSValue wrapper;
  ResinSymbol * sym;

  wrapper = JS_NewObjectClass (ctx, parent->symbol_class);

  sym = g_slice_new0 (ResinSymbol);

  JS_SetOpaque (wrapper, sym);

  *symbol = sym;
  return wrapper;
}

static gboolean
resin_symbol_get (JSContext * ctx,
                JSValueConst val,
                ResinQuickCore * core,
                ResinSymbol ** symbol)
{
  return _resin_quick_unwrap (ctx, val,
      resinjs_get_parent_module (core)->symbol_class, core, (gpointer *) symbol);
}

RESINJS_DEFINE_CONSTRUCTOR (resinjs_symbol_construct)
{
  return _resin_quick_throw_literal (ctx, "not user-instantiable");
}

RESINJS_DEFINE_FINALIZER (resinjs_symbol_finalize)
{
  ResinSymbol * s;

  s = JS_GetOpaque (val, resinjs_get_parent_module (core)->symbol_class);
  if (s == NULL)
    return;

  g_slice_free (ResinSymbol, s);
}

RESINJS_DEFINE_GETTER (resinjs_symbol_get_address)
{
  ResinSymbol * self;

  if (!resin_symbol_get (ctx, this_val, core, &self))
    return JS_EXCEPTION;

  return _resin_quick_native_pointer_new (ctx,
      GSIZE_TO_POINTER (self->details.address), core);
}

RESINJS_DEFINE_GETTER (resinjs_symbol_get_name)
{
  ResinSymbol * self;

  if (!resin_symbol_get (ctx, this_val, core, &self))
    return JS_EXCEPTION;

  if (!self->resolved)
    return JS_NULL;

  return JS_NewString (ctx, self->details.symbol_name);
}

RESINJS_DEFINE_GETTER (resinjs_symbol_get_module_name)
{
  ResinSymbol * self;

  if (!resin_symbol_get (ctx, this_val, core, &self))
    return JS_EXCEPTION;

  if (!self->resolved)
    return JS_NULL;

  return JS_NewString (ctx, self->details.module_name);
}

RESINJS_DEFINE_GETTER (resinjs_symbol_get_file_name)
{
  ResinSymbol * self;

  if (!resin_symbol_get (ctx, this_val, core, &self))
    return JS_EXCEPTION;

  if (!self->resolved)
    return JS_NULL;

  return JS_NewString (ctx, self->details.file_name);
}

RESINJS_DEFINE_GETTER (resinjs_symbol_get_line_number)
{
  ResinSymbol * self;

  if (!resin_symbol_get (ctx, this_val, core, &self))
    return JS_EXCEPTION;

  if (!self->resolved)
    return JS_NULL;

  return JS_NewInt32 (ctx, self->details.line_number);
}

RESINJS_DEFINE_GETTER (resinjs_symbol_get_column)
{
  ResinSymbol * self;

  if (!resin_symbol_get (ctx, this_val, core, &self))
    return JS_EXCEPTION;

  if (!self->resolved)
    return JS_NULL;

  return JS_NewInt32 (ctx, self->details.column);
}

RESINJS_DEFINE_FUNCTION (resinjs_symbol_to_string)
{
  JSValue result;
  ResinSymbol * self;
  const ResinDebugSymbolDetails * d;
  GString * s;

  if (!resin_symbol_get (ctx, this_val, core, &self))
    return JS_EXCEPTION;

  d = &self->details;

  s = g_string_new ("0");

  if (self->resolved)
  {
    g_string_append_printf (s, "x%" G_GINT64_MODIFIER "x %s!%s", d->address,
        d->module_name, d->symbol_name);
    if (d->file_name[0] != '\0')
    {
      if (d->column != 0)
      {
        g_string_append_printf (s, " %s:%u:%u", d->file_name, d->line_number,
            d->column);
      }
      else
      {
        g_string_append_printf (s, " %s:%u", d->file_name, d->line_number);
      }
    }
  }
  else if (d->address != 0)
  {
    g_string_append_printf (s, "x%" G_GINT64_MODIFIER "x", d->address);
  }

  result = JS_NewString (ctx, s->str);

  g_string_free (s, TRUE);

  return result;
}

RESINJS_DEFINE_FUNCTION (resinjs_symbol_to_json)
{
  JSValue result;
  guint i;

  result = JS_NewObject (ctx);

  for (i = 0; i != G_N_ELEMENTS (resinjs_symbol_entries); i++)
  {
    const JSCFunctionListEntry * e = &resinjs_symbol_entries[i];
    JSValue val;

    if (e->def_type != JS_DEF_CGETSET)
      continue;

    val = JS_GetPropertyStr (ctx, this_val, e->name);
    if (JS_IsException (val))
      goto propagate_exception;
    JS_SetPropertyStr (ctx, result, e->name, val);
  }

  return result;

propagate_exception:
  {
    JS_FreeValue (ctx, result);

    return JS_EXCEPTION;
  }
}

static JSValue
resin_quick_pointer_array_new (JSContext * ctx,
                             GArray * pointers,
                             ResinQuickCore * core)
{
  JSValue result;
  guint i;

  result = JS_NewArray (ctx);

  for (i = 0; i != pointers->len; i++)
  {
    gpointer address = g_array_index (pointers, gpointer, i);

    JS_DefinePropertyValueUint32 (ctx, result, i,
        _resin_quick_native_pointer_new (ctx, address, core),
        JS_PROP_C_W_E);
  }

  g_array_free (pointers, TRUE);

  return result;
}
