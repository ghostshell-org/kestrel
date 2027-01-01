/*
 * Copyright (C) 2020-2026 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#include "resinquickcmodule.h"

#include "resincmodule.h"
#include "resinquickmacros.h"

#include <string.h>

typedef struct _ResinGetBuiltinsOperation ResinGetBuiltinsOperation;
typedef struct _ResinAddCSymbolsOperation ResinAddCSymbolsOperation;

struct _ResinQuickCModuleEntry
{
  gint ref_count;
  GPtrArray * resources;
  ResinCModule * handle;
};

struct _ResinGetBuiltinsOperation
{
  JSContext * ctx;
  JSValue container;
};

struct _ResinAddCSymbolsOperation
{
  JSValue wrapper;
  ResinQuickCore * core;
};

RESINJS_DECLARE_GETTER (resinjs_cmodule_get_builtins)
static void resin_store_builtin_define (const ResinCDefineDetails * details,
    ResinGetBuiltinsOperation * op);
static void resin_store_builtin_header (const ResinCHeaderDetails * details,
    ResinGetBuiltinsOperation * op);

RESINJS_DECLARE_CONSTRUCTOR (resinjs_cmodule_construct)
static gboolean resin_parse_cmodule_options (JSContext * ctx, JSValue options_val,
    ResinQuickCore * core, ResinCModuleOptions * options);
static gboolean resin_parse_cmodule_toolchain (JSContext * ctx, JSValue val,
    ResinCModuleToolchain * toolchain);
static gboolean resin_add_csymbol (const ResinCSymbolDetails * details,
    ResinAddCSymbolsOperation * op);
RESINJS_DECLARE_FINALIZER (resinjs_cmodule_finalize)
RESINJS_DECLARE_FUNCTION (resinjs_cmodule_dispose)

static ResinQuickCModuleEntry * resin_cmodule_entry_new (GPtrArray * resources,
    ResinCModule * handle);

static const JSCFunctionListEntry resinjs_cmodule_module_entries[] =
{
  JS_CGETSET_DEF ("builtins", resinjs_cmodule_get_builtins, NULL),
};

static const JSClassDef resinjs_cmodule_def =
{
  .class_name = "CModule",
  .finalizer = resinjs_cmodule_finalize,
};

static const JSCFunctionListEntry resinjs_cmodule_entries[] =
{
  JS_CFUNC_DEF ("dispose", 0, resinjs_cmodule_dispose),
};

void
_resin_quick_cmodule_init (ResinQuickCModule * self,
                         JSValue ns,
                         ResinQuickCore * core)
{
  JSContext * ctx = core->ctx;
  JSValue proto, ctor;

  self->core = core;

  self->cmodules = g_hash_table_new_full (NULL, NULL, NULL,
      (GDestroyNotify) _resin_quick_cmodule_entry_unref);

  _resin_quick_core_store_module_data (core, "cmodule", self);

  _resin_quick_create_class (ctx, &resinjs_cmodule_def, core, &self->cmodule_class,
      &proto);
  ctor = JS_NewCFunction2 (ctx, resinjs_cmodule_construct,
      resinjs_cmodule_def.class_name, 1, JS_CFUNC_constructor, 0);
  JS_SetConstructor (ctx, ctor, proto);
  JS_SetPropertyFunctionList (ctx, ctor, resinjs_cmodule_module_entries,
      G_N_ELEMENTS (resinjs_cmodule_module_entries));
  JS_SetPropertyFunctionList (ctx, proto, resinjs_cmodule_entries,
      G_N_ELEMENTS (resinjs_cmodule_entries));
  JS_DefinePropertyValueStr (ctx, ns, resinjs_cmodule_def.class_name, ctor,
      JS_PROP_C_W_E);
}

void
_resin_quick_cmodule_dispose (ResinQuickCModule * self)
{
  g_hash_table_remove_all (self->cmodules);
}

void
_resin_quick_cmodule_finalize (ResinQuickCModule * self)
{
  g_clear_pointer (&self->cmodules, g_hash_table_unref);
}

ResinQuickCModuleEntry *
_resin_quick_cmodule_find_entry (ResinQuickCModule * self,
                               gconstpointer address)
{
  ResinAddress code;
  GHashTableIter iter;
  ResinQuickCModuleEntry * entry;

  code = RESIN_ADDRESS (resin_strip_code_pointer ((gpointer) address));

  g_hash_table_iter_init (&iter, self->cmodules);
  while (g_hash_table_iter_next (&iter, (gpointer *) &entry, NULL))
  {
    if (RESIN_MEMORY_RANGE_INCLUDES (resin_cmodule_get_range (entry->handle),
        code))
      return entry;
  }

  return NULL;
}

static ResinQuickCModule *
resinjs_get_parent_module (ResinQuickCore * core)
{
  return _resin_quick_core_load_module_data (core, "cmodule");
}

static gboolean
resin_quick_cmodule_get (JSContext * ctx,
                       JSValueConst val,
                       ResinQuickCore * core,
                       ResinQuickCModuleEntry ** entry)
{
  return _resin_quick_unwrap (ctx, val,
      resinjs_get_parent_module (core)->cmodule_class, core,
      (gpointer *) entry);
}

RESINJS_DEFINE_GETTER (resinjs_cmodule_get_builtins)
{
  JSValue result;
  ResinGetBuiltinsOperation op;

  result = JS_NewObject (ctx);

  op.ctx = ctx;

  op.container = JS_NewObject (ctx);
  resin_cmodule_enumerate_builtin_defines (
      (ResinFoundCDefineFunc) resin_store_builtin_define, &op);
  JS_DefinePropertyValueStr (ctx, result, "defines", op.container,
      JS_PROP_C_W_E);

  op.container = JS_NewObject (ctx);
  resin_cmodule_enumerate_builtin_headers (
      (ResinFoundCHeaderFunc) resin_store_builtin_header, &op);
  JS_DefinePropertyValueStr (ctx, result, "headers", op.container,
      JS_PROP_C_W_E);

  return result;
}

static void
resin_store_builtin_define (const ResinCDefineDetails * details,
                          ResinGetBuiltinsOperation * op)
{
  JSContext * ctx = op->ctx;

  JS_DefinePropertyValueStr (ctx, op->container, details->name,
      (details->value != NULL) ? JS_NewString (ctx, details->value) : JS_TRUE,
      JS_PROP_C_W_E);
}

static void
resin_store_builtin_header (const ResinCHeaderDetails * details,
                          ResinGetBuiltinsOperation * op)
{
  JSContext * ctx = op->ctx;

  if (details->kind != RESIN_CHEADER_KESTREL)
    return;

  JS_DefinePropertyValueStr (ctx, op->container, details->name,
      JS_NewString (ctx, details->data),
      JS_PROP_C_W_E);
}

RESINJS_DEFINE_CONSTRUCTOR (resinjs_cmodule_construct)
{
  JSValue result;
  ResinQuickCModule * parent;
  const gchar * source;
  GBytes * binary;
  JSValue symbols;
  JSValue options_val;
  ResinCModuleOptions options;
  JSValue proto;
  JSValue wrapper = JS_NULL;
  ResinCModule * cmodule = NULL;
  GError * error;
  GPtrArray * resources = NULL;
  JSPropertyEnum * properties = NULL;
  uint32_t n = 0;
  uint32_t i;
  const char * name = NULL;
  JSValue val = JS_NULL;
  ResinAddCSymbolsOperation add_op;
  ResinQuickCModuleEntry * entry;

  parent = resinjs_get_parent_module (core);

  source = NULL;
  binary = NULL;
  symbols = JS_NULL;
  options_val = JS_NULL;
  if (!JS_IsObject (args->elements[0]))
  {
    if (!_resin_quick_args_parse (args, "s|O?O?", &source, &symbols,
        &options_val))
      goto propagate_exception;
  }
  else
  {
    if (!_resin_quick_args_parse (args, "B|O?O?", &binary, &symbols,
        &options_val))
      goto propagate_exception;
  }

  if (!resin_parse_cmodule_options (ctx, options_val, core, &options))
    goto propagate_exception;

  proto = JS_GetProperty (ctx, new_target,
      RESIN_QUICK_CORE_ATOM (core, prototype));
  wrapper = JS_NewObjectProtoClass (ctx, proto, parent->cmodule_class);
  JS_FreeValue (ctx, proto);
  if (JS_IsException (wrapper))
    goto propagate_exception;

  error = NULL;
  cmodule = resin_cmodule_new (source, binary, &options, &error);
  if (error != NULL)
    goto propagate_error;

  resources = g_ptr_array_new_with_free_func (
      (GDestroyNotify) _resin_quick_native_resource_unref);

  if (!JS_IsNull (symbols))
  {
    if (JS_GetOwnPropertyNames (ctx, &properties, &n, symbols,
        JS_GPN_STRING_MASK | JS_GPN_ENUM_ONLY) != 0)
      goto propagate_exception;

    for (i = 0; i != n; i++)
    {
      JSAtom name_atom = properties[i].atom;
      gpointer v;
      ResinQuickNativeResource * resource;

      name = JS_AtomToCString (ctx, name_atom);
      if (name == NULL)
        goto propagate_exception;

      val = JS_GetProperty (ctx, symbols, name_atom);
      if (JS_IsException (val))
        goto propagate_exception;

      if (!_resin_quick_native_pointer_get (ctx, val, core, &v))
        goto propagate_exception;

      resin_cmodule_add_symbol (cmodule, name, v);

      resource = _resin_quick_native_resource_try_get (ctx, val, core);
      if (resource != NULL)
        g_ptr_array_add (resources, _resin_quick_native_resource_ref (resource));

      JS_FreeValue (ctx, val);
      val = JS_NULL;

      JS_FreeCString (ctx, name);
      name = NULL;
    }

    /* Anchor lifetime to CModule instance. */
    JS_DefinePropertyValue (ctx, wrapper,
        RESIN_QUICK_CORE_ATOM (core, resource),
        JS_DupValue (ctx, symbols),
        0);
  }

  if (!resin_cmodule_link (cmodule, &error))
    goto propagate_error;

  add_op.wrapper = wrapper;
  add_op.core = core;
  resin_cmodule_enumerate_symbols (cmodule, (ResinFoundCSymbolFunc) resin_add_csymbol,
      &add_op);

  resin_cmodule_drop_metadata (cmodule);

  entry = resin_cmodule_entry_new (g_steal_pointer (&resources),
      g_steal_pointer (&cmodule));
  g_hash_table_add (parent->cmodules, entry);

  JS_SetOpaque (wrapper, entry);

  result = wrapper;
  wrapper = JS_NULL;

  goto beach;

propagate_error:
  {
    _resin_quick_throw_error (ctx, &error);
    goto propagate_exception;
  }
propagate_exception:
  {
    result = JS_EXCEPTION;
    goto beach;
  }
beach:
  {
    JS_FreeValue (ctx, val);
    JS_FreeCString (ctx, name);

    for (i = 0; i != n; i++)
      JS_FreeAtom (ctx, properties[i].atom);
    js_free (ctx, properties);

    g_clear_pointer (&resources, g_ptr_array_unref);
    g_clear_object (&cmodule);

    JS_FreeValue (ctx, wrapper);

    return result;
  }
}

static gboolean
resin_parse_cmodule_options (JSContext * ctx,
                           JSValue options_val,
                           ResinQuickCore * core,
                           ResinCModuleOptions * options)
{
  JSValue val;

  options->toolchain = RESIN_CMODULE_TOOLCHAIN_ANY;

  if (JS_IsNull (options_val))
    return TRUE;

  val = JS_GetProperty (ctx, options_val,
      RESIN_QUICK_CORE_ATOM (core, toolchain));
  if (JS_IsException (val))
    return FALSE;
  if (!JS_IsUndefined (val))
  {
    if (!resin_parse_cmodule_toolchain (ctx, val, &options->toolchain))
      goto invalid_value;
    JS_FreeValue (ctx, val);
  }

  return TRUE;

invalid_value:
  {
    JS_FreeValue (ctx, val);

    return FALSE;
  }
}

static gboolean
resin_parse_cmodule_toolchain (JSContext * ctx,
                             JSValue val,
                             ResinCModuleToolchain * toolchain)
{
  gboolean valid;
  const char * str;

  if (!_resin_quick_string_get (ctx, val, &str))
    return FALSE;

  valid = TRUE;

  if (strcmp (str, "any") == 0)
  {
    *toolchain = RESIN_CMODULE_TOOLCHAIN_ANY;
  }
  else if (strcmp (str, "internal") == 0)
  {
    *toolchain = RESIN_CMODULE_TOOLCHAIN_INTERNAL;
  }
  else if (strcmp (str, "external") == 0)
  {
    *toolchain = RESIN_CMODULE_TOOLCHAIN_EXTERNAL;
  }
  else
  {
    _resin_quick_throw_literal (ctx, "invalid toolchain value");
    valid = FALSE;
  }

  JS_FreeCString (ctx, str);

  return valid;
}

static gboolean
resin_add_csymbol (const ResinCSymbolDetails * details,
                 ResinAddCSymbolsOperation * op)
{
  ResinQuickCore * core = op->core;
  JSContext * ctx = core->ctx;

  JS_DefinePropertyValueStr (ctx, op->wrapper,
      details->name,
      _resin_quick_native_pointer_new (ctx, details->address, core),
      JS_PROP_C_W_E);

  return TRUE;
}

RESINJS_DEFINE_FINALIZER (resinjs_cmodule_finalize)
{
  ResinQuickCModule * parent;
  ResinQuickCModuleEntry * entry;

  parent = resinjs_get_parent_module (core);

  entry = JS_GetOpaque (val, parent->cmodule_class);
  if (entry == NULL)
    return;

  g_hash_table_remove (parent->cmodules, entry);
}

RESINJS_DEFINE_FUNCTION (resinjs_cmodule_dispose)
{
  ResinQuickCModuleEntry * self;

  if (!resin_quick_cmodule_get (ctx, this_val, core, &self))
    return JS_EXCEPTION;

  if (self != NULL)
  {
    g_hash_table_remove (resinjs_get_parent_module (core)->cmodules, self);

    JS_SetOpaque (this_val, NULL);
  }

  return JS_UNDEFINED;
}

static ResinQuickCModuleEntry *
resin_cmodule_entry_new (GPtrArray * resources,
                       ResinCModule * handle)
{
  ResinQuickCModuleEntry * entry;

  entry = g_slice_new (ResinQuickCModuleEntry);
  entry->ref_count = 1;
  entry->resources = resources;
  entry->handle = handle;

  return entry;
}

ResinQuickCModuleEntry *
_resin_quick_cmodule_entry_ref (ResinQuickCModuleEntry * self)
{
  g_atomic_int_inc (&self->ref_count);

  return self;
}

void
_resin_quick_cmodule_entry_unref (ResinQuickCModuleEntry * self)
{
  if (!g_atomic_int_dec_and_test (&self->ref_count))
    return;

  g_object_unref (self->handle);
  g_ptr_array_unref (self->resources);

  g_slice_free (ResinQuickCModuleEntry, self);
}
