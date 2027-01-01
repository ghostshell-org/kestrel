/*
 * Copyright (C) 2020-2025 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#include "resinquickapiresolver.h"

#include "resinquickmacros.h"

#include <resin/resinapiresolver.h>

typedef struct _ResinQuickEnumerateContext ResinQuickEnumerateContext;

struct _ResinQuickEnumerateContext
{
  JSValue elements;
  guint n;

  JSContext * ctx;
  ResinQuickCore * core;
};

RESINJS_DECLARE_CONSTRUCTOR (resinjs_api_resolver_construct)
RESINJS_DECLARE_FUNCTION (resinjs_api_resolver_enumerate_matches)
static gboolean resin_emit_match (const ResinApiDetails * details,
    ResinQuickEnumerateContext * ec);

static void resin_quick_enumerate_context_begin (ResinQuickEnumerateContext * ec,
    ResinQuickCore * core);
static JSValue resin_quick_enumerate_context_end (ResinQuickEnumerateContext * ec);
static void resin_quick_enumerate_context_cancel (ResinQuickEnumerateContext * ec);
static gboolean resin_quick_enumerate_context_collect (
    ResinQuickEnumerateContext * ec, JSValue element);

static const JSClassDef resinjs_api_resolver_def =
{
  .class_name = "ApiResolver",
};

static const JSCFunctionListEntry resinjs_api_resolver_entries[] =
{
  JS_CFUNC_DEF ("enumerateMatches", 0, resinjs_api_resolver_enumerate_matches),
};

void
_resin_quick_api_resolver_init (ResinQuickApiResolver * self,
                              JSValue ns,
                              ResinQuickCore * core)
{
  JSContext * ctx = core->ctx;
  JSValue proto, ctor;

  self->core = core;

  _resin_quick_core_store_module_data (core, "api-resolver", self);

  _resin_quick_create_class (ctx, &resinjs_api_resolver_def, core,
      &self->api_resolver_class, &proto);
  ctor = JS_NewCFunction2 (ctx, resinjs_api_resolver_construct,
      resinjs_api_resolver_def.class_name, 0, JS_CFUNC_constructor, 0);
  JS_SetConstructor (ctx, ctor, proto);
  JS_SetPropertyFunctionList (ctx, proto, resinjs_api_resolver_entries,
      G_N_ELEMENTS (resinjs_api_resolver_entries));
  JS_DefinePropertyValueStr (ctx, ns, resinjs_api_resolver_def.class_name, ctor,
      JS_PROP_C_W_E);

  _resin_quick_object_manager_init (&self->objects, self, core);
}

void
_resin_quick_api_resolver_dispose (ResinQuickApiResolver * self)
{
  _resin_quick_object_manager_free (&self->objects);
}

void
_resin_quick_api_resolver_finalize (ResinQuickApiResolver * self)
{
}

static ResinQuickApiResolver *
resinjs_get_parent_module (ResinQuickCore * core)
{
  return _resin_quick_core_load_module_data (core, "api-resolver");
}

static gboolean
resin_quick_api_resolver_get (JSContext * ctx,
                            JSValueConst val,
                            ResinQuickCore * core,
                            ResinQuickObject ** object)
{
  return _resin_quick_unwrap (ctx, val,
      resinjs_get_parent_module (core)->api_resolver_class, core,
      (gpointer *) object);
}

RESINJS_DEFINE_CONSTRUCTOR (resinjs_api_resolver_construct)
{
  JSValue wrapper = JS_NULL;
  ResinQuickApiResolver * parent;
  const gchar * type;
  JSValue proto;
  ResinQuickScope scope = RESIN_QUICK_SCOPE_INIT (core);
  ResinApiResolver * resolver;

  parent = resinjs_get_parent_module (core);

  if (!_resin_quick_args_parse (args, "s", &type))
    goto propagate_exception;

  proto = JS_GetProperty (ctx, new_target,
      RESIN_QUICK_CORE_ATOM (core, prototype));
  wrapper = JS_NewObjectProtoClass (ctx, proto, parent->api_resolver_class);
  JS_FreeValue (ctx, proto);
  if (JS_IsException (wrapper))
    goto propagate_exception;

  _resin_quick_scope_suspend (&scope);

  resolver = resin_api_resolver_make (type);

  _resin_quick_scope_resume (&scope);

  if (resolver == NULL)
    goto not_available;

  _resin_quick_object_manager_add (&parent->objects, ctx, wrapper, resolver);

  return wrapper;

not_available:
  {
    _resin_quick_throw_literal (ctx,
        "the specified ApiResolver is not available");
    goto propagate_exception;
  }
propagate_exception:
  {
    JS_FreeValue (ctx, wrapper);

    return JS_EXCEPTION;
  }
}

RESINJS_DEFINE_FUNCTION (resinjs_api_resolver_enumerate_matches)
{
  ResinQuickObject * self;
  const gchar * query;
  ResinQuickEnumerateContext ec;
  GError * error;

  if (!resin_quick_api_resolver_get (ctx, this_val, core, &self))
    return JS_EXCEPTION;

  if (!_resin_quick_args_parse (args, "s", &query))
    return JS_EXCEPTION;

  resin_quick_enumerate_context_begin (&ec, core);

  error = NULL;
  resin_api_resolver_enumerate_matches (self->handle, query,
      (ResinFoundApiFunc) resin_emit_match, &ec, &error);
  if (error != NULL)
  {
    resin_quick_enumerate_context_cancel (&ec);
    return _resin_quick_throw_error (ctx, &error);
  }

  return resin_quick_enumerate_context_end (&ec);
}

static gboolean
resin_emit_match (const ResinApiDetails * details,
                ResinQuickEnumerateContext * ec)
{
  JSContext * ctx = ec->ctx;
  ResinQuickCore * core = ec->core;
  JSValue match;

  match = JS_NewObject (ctx);

  JS_DefinePropertyValue (ctx, match,
      RESIN_QUICK_CORE_ATOM (core, name),
      JS_NewString (ctx, details->name),
      JS_PROP_C_W_E);
  JS_DefinePropertyValue (ctx, match,
      RESIN_QUICK_CORE_ATOM (core, address),
      _resin_quick_native_pointer_new (ctx, GSIZE_TO_POINTER (details->address),
          core),
      JS_PROP_C_W_E);
  if (details->size != RESIN_API_SIZE_NONE)
  {
    JS_DefinePropertyValue (ctx, match,
        RESIN_QUICK_CORE_ATOM (core, size),
        JS_NewUint32 (ctx, details->size),
        JS_PROP_C_W_E);
  }

  return resin_quick_enumerate_context_collect (ec, match);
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

static void
resin_quick_enumerate_context_cancel (ResinQuickEnumerateContext * ec)
{
  JS_FreeValue (ec->ctx, ec->elements);
}

static gboolean
resin_quick_enumerate_context_collect (ResinQuickEnumerateContext * ec,
                                     JSValue element)
{
  JS_DefinePropertyValueUint32 (ec->ctx, ec->elements, ec->n++, element,
      JS_PROP_C_W_E);
  return TRUE;
}
