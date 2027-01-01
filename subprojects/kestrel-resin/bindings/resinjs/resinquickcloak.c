/*
 * Copyright (C) 2024 Francesco Tamagni <mrmacete@protonmail.ch>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#include "resinquickcloak.h"

#include "resinquickmacros.h"

#include <resin/resincloak.h>

RESINJS_DECLARE_FUNCTION (resinjs_cloak_add_thread)
RESINJS_DECLARE_FUNCTION (resinjs_cloak_remove_thread)
RESINJS_DECLARE_FUNCTION (resinjs_cloak_has_thread)

RESINJS_DECLARE_FUNCTION (resinjs_cloak_add_range)
RESINJS_DECLARE_FUNCTION (resinjs_cloak_remove_range)
RESINJS_DECLARE_FUNCTION (resinjs_cloak_has_range_containing)
RESINJS_DECLARE_FUNCTION (resinjs_cloak_clip_range)

RESINJS_DECLARE_FUNCTION (resinjs_cloak_add_file_descriptor)
RESINJS_DECLARE_FUNCTION (resinjs_cloak_remove_file_descriptor)
RESINJS_DECLARE_FUNCTION (resinjs_cloak_has_file_descriptor)

static const JSCFunctionListEntry resinjs_cloak_entries[] =
{
  JS_CFUNC_DEF ("addThread", 0, resinjs_cloak_add_thread),
  JS_CFUNC_DEF ("removeThread", 0, resinjs_cloak_remove_thread),
  JS_CFUNC_DEF ("hasThread", 0, resinjs_cloak_has_thread),

  JS_CFUNC_DEF ("_addRange", 0, resinjs_cloak_add_range),
  JS_CFUNC_DEF ("_removeRange", 0, resinjs_cloak_remove_range),
  JS_CFUNC_DEF ("hasRangeContaining", 0, resinjs_cloak_has_range_containing),
  JS_CFUNC_DEF ("_clipRange", 0, resinjs_cloak_clip_range),

  JS_CFUNC_DEF ("addFileDescriptor", 0, resinjs_cloak_add_file_descriptor),
  JS_CFUNC_DEF ("removeFileDescriptor", 0, resinjs_cloak_remove_file_descriptor),
  JS_CFUNC_DEF ("hasFileDescriptor", 0, resinjs_cloak_has_file_descriptor),
};

void
_resin_quick_cloak_init (ResinQuickCloak * self,
                       JSValue ns,
                       ResinQuickCore * core)
{
  JSContext * ctx = core->ctx;
  JSValue obj;

  self->core = core;

  _resin_quick_core_store_module_data (core, "cloak", self);

  obj = JS_NewObject (ctx);
  JS_SetPropertyFunctionList (ctx, obj, resinjs_cloak_entries,
      G_N_ELEMENTS (resinjs_cloak_entries));
  JS_DefinePropertyValueStr (ctx, ns, "Cloak", obj, JS_PROP_C_W_E);
}

void
_resin_quick_cloak_dispose (ResinQuickCloak * self)
{
}

void
_resin_quick_cloak_finalize (ResinQuickCloak * self)
{
}

RESINJS_DEFINE_FUNCTION (resinjs_cloak_add_thread)
{
  ResinThreadId thread_id;

  if (!_resin_quick_args_parse (args, "Z", &thread_id))
    return JS_EXCEPTION;

  resin_cloak_add_thread (thread_id);

  return JS_UNDEFINED;
}

RESINJS_DEFINE_FUNCTION (resinjs_cloak_remove_thread)
{
  ResinThreadId thread_id;

  if (!_resin_quick_args_parse (args, "Z", &thread_id))
    return JS_EXCEPTION;

  resin_cloak_remove_thread (thread_id);

  return JS_UNDEFINED;
}

RESINJS_DEFINE_FUNCTION (resinjs_cloak_has_thread)
{
  ResinThreadId thread_id;

  if (!_resin_quick_args_parse (args, "Z", &thread_id))
    return JS_EXCEPTION;

  return JS_NewBool (ctx, resin_cloak_has_thread (thread_id));
}

RESINJS_DEFINE_FUNCTION (resinjs_cloak_add_range)
{
  gpointer address;
  gsize size;
  ResinMemoryRange range;

  if (!_resin_quick_args_parse (args, "pZ", &address, &size))
    return JS_EXCEPTION;

  range.base_address = RESIN_ADDRESS (address);
  range.size = size;

  resin_cloak_add_range (&range);

  return JS_UNDEFINED;
}

RESINJS_DEFINE_FUNCTION (resinjs_cloak_remove_range)
{
  gpointer address;
  gsize size;
  ResinMemoryRange range;

  if (!_resin_quick_args_parse (args, "pZ", &address, &size))
    return JS_EXCEPTION;

  range.base_address = RESIN_ADDRESS (address);
  range.size = size;

  resin_cloak_remove_range (&range);

  return JS_UNDEFINED;
}

RESINJS_DEFINE_FUNCTION (resinjs_cloak_has_range_containing)
{
  gpointer address;

  if (!_resin_quick_args_parse (args, "p", &address))
    return JS_EXCEPTION;

  return JS_NewBool (ctx, resin_cloak_has_range_containing (
        RESIN_ADDRESS (address)));
}

RESINJS_DEFINE_FUNCTION (resinjs_cloak_clip_range)
{
  JSValue result;
  gpointer address;
  gsize size;
  ResinMemoryRange range;
  GArray * visible;
  guint i;

  if (!_resin_quick_args_parse (args, "pZ", &address, &size))
    return JS_EXCEPTION;

  range.base_address = RESIN_ADDRESS (address);
  range.size = size;

  visible = resin_cloak_clip_range (&range);
  if (visible == NULL)
    return JS_NULL;

  result = JS_NewArray (ctx);
  for (i = 0; i != visible->len; i++)
  {
    const ResinMemoryRange * r = &g_array_index (visible, ResinMemoryRange, i);

    JS_DefinePropertyValueUint32 (ctx, result, i,
        _resin_quick_memory_range_new (ctx, r, core),
        JS_PROP_C_W_E);
  }

  g_array_free (visible, TRUE);

  return result;
}

RESINJS_DEFINE_FUNCTION (resinjs_cloak_add_file_descriptor)
{
  gint fd;

  if (!_resin_quick_args_parse (args, "i", &fd))
    return JS_EXCEPTION;

  resin_cloak_add_file_descriptor (fd);

  return JS_UNDEFINED;
}

RESINJS_DEFINE_FUNCTION (resinjs_cloak_remove_file_descriptor)
{
  gint fd;

  if (!_resin_quick_args_parse (args, "i", &fd))
    return JS_EXCEPTION;

  resin_cloak_remove_file_descriptor (fd);

  return JS_UNDEFINED;
}

RESINJS_DEFINE_FUNCTION (resinjs_cloak_has_file_descriptor)
{
  gint fd;

  if (!_resin_quick_args_parse (args, "i", &fd))
    return JS_EXCEPTION;

  return JS_NewBool (ctx, resin_cloak_has_file_descriptor (fd));
}
