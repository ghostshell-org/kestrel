/*
 * Copyright (C) 2022 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#include "resinquickchecksum.h"

#include "resinquickmacros.h"

#include <string.h>

typedef struct _ResinChecksum ResinChecksum;

struct _ResinChecksum
{
  GChecksum * handle;
  GChecksumType type;
  gboolean closed;
};

RESINJS_DECLARE_FUNCTION (resinjs_checksum_compute)

RESINJS_DECLARE_CONSTRUCTOR (resinjs_checksum_construct)
RESINJS_DECLARE_FINALIZER (resinjs_checksum_finalize)
RESINJS_DECLARE_FUNCTION (resinjs_checksum_update)
RESINJS_DECLARE_FUNCTION (resinjs_checksum_copy)
RESINJS_DECLARE_FUNCTION (resinjs_checksum_get_string)
RESINJS_DECLARE_FUNCTION (resinjs_checksum_peek_string)
RESINJS_DECLARE_FUNCTION (resinjs_checksum_get_digest)
RESINJS_DECLARE_FUNCTION (resinjs_checksum_peek_digest)

static ResinChecksum * resin_checksum_new (GChecksumType type);
static void resin_checksum_free (ResinChecksum * self);

static ResinChecksum * resin_checksum_copy (ResinChecksum * self);

static gboolean resin_quick_checksum_type_get (JSContext * ctx,
    const gchar * name, GChecksumType * type);

static const JSClassDef resinjs_checksum_def =
{
  .class_name = "Checksum",
  .finalizer = resinjs_checksum_finalize,
};

static const JSCFunctionListEntry resinjs_checksum_module_entries[] =
{
  JS_CFUNC_DEF ("compute", 2, resinjs_checksum_compute),
};

static const JSCFunctionListEntry resinjs_checksum_entries[] =
{
  JS_CFUNC_DEF ("update", 1, resinjs_checksum_update),
  JS_CFUNC_DEF ("copy", 0, resinjs_checksum_copy),
  JS_CFUNC_DEF ("getString", 0, resinjs_checksum_get_string),
  JS_CFUNC_DEF ("peekString", 0, resinjs_checksum_peek_string),
  JS_CFUNC_DEF ("getDigest", 0, resinjs_checksum_get_digest),
  JS_CFUNC_DEF ("peekDigest", 0, resinjs_checksum_peek_digest),
};

void
_resin_quick_checksum_init (ResinQuickChecksum * self,
                          JSValue ns,
                          ResinQuickCore * core)
{
  JSContext * ctx = core->ctx;
  JSValue proto, ctor;

  self->core = core;

  _resin_quick_core_store_module_data (core, "checksum", self);

  _resin_quick_create_class (ctx, &resinjs_checksum_def, core,
      &self->checksum_class, &proto);
  ctor = JS_NewCFunction2 (ctx, resinjs_checksum_construct,
      resinjs_checksum_def.class_name, 0, JS_CFUNC_constructor, 0);
  JS_SetConstructor (ctx, ctor, proto);
  JS_SetPropertyFunctionList (ctx, ctor, resinjs_checksum_module_entries,
      G_N_ELEMENTS (resinjs_checksum_module_entries));
  JS_SetPropertyFunctionList (ctx, proto, resinjs_checksum_entries,
      G_N_ELEMENTS (resinjs_checksum_entries));
  JS_DefinePropertyValueStr (ctx, ns, resinjs_checksum_def.class_name, ctor,
      JS_PROP_C_W_E);
}

void
_resin_quick_checksum_dispose (ResinQuickChecksum * self)
{
}

void
_resin_quick_checksum_finalize (ResinQuickChecksum * self)
{
}

static ResinQuickChecksum *
resinjs_get_parent_module (ResinQuickCore * core)
{
  return _resin_quick_core_load_module_data (core, "checksum");
}

RESINJS_DEFINE_FUNCTION (resinjs_checksum_compute)
{
  JSValue result;
  JSValue data_val = args->elements[1];
  const gchar * type_str, * str;
  GBytes * bytes;
  GChecksumType type;
  gchar * result_str;

  if (JS_IsString (data_val))
  {
    if (!_resin_quick_args_parse (args, "ss", &type_str, &str))
      return JS_EXCEPTION;
    bytes = NULL;
  }
  else
  {
    if (!_resin_quick_args_parse (args, "sB", &type_str, &bytes))
      return JS_EXCEPTION;
    str = NULL;
  }

  if (!resin_quick_checksum_type_get (ctx, type_str, &type))
    return JS_EXCEPTION;

  if (str != NULL)
    result_str = g_compute_checksum_for_string (type, str, -1);
  else
    result_str = g_compute_checksum_for_bytes (type, bytes);
  result = JS_NewString (ctx, result_str);
  g_free (result_str);

  return result;
}

static gboolean
resin_checksum_get (JSContext * ctx,
                  JSValueConst val,
                  ResinQuickCore * core,
                  ResinChecksum ** checksum)
{
  return _resin_quick_unwrap (ctx, val,
      resinjs_get_parent_module (core)->checksum_class, core,
      (gpointer *) checksum);
}

RESINJS_DEFINE_CONSTRUCTOR (resinjs_checksum_construct)
{
  JSValue wrapper = JS_NULL;
  const gchar * type_str;
  GChecksumType type;
  JSValue proto;

  if (!_resin_quick_args_parse (args, "s", &type_str))
    return JS_EXCEPTION;

  if (!resin_quick_checksum_type_get (ctx, type_str, &type))
    return JS_EXCEPTION;

  proto = JS_GetProperty (ctx, new_target,
      RESIN_QUICK_CORE_ATOM (core, prototype));
  wrapper = JS_NewObjectProtoClass (ctx, proto,
      resinjs_get_parent_module (core)->checksum_class);
  JS_FreeValue (ctx, proto);
  if (JS_IsException (wrapper))
    return JS_EXCEPTION;

  JS_SetOpaque (wrapper, resin_checksum_new (type));

  return wrapper;
}

RESINJS_DEFINE_FINALIZER (resinjs_checksum_finalize)
{
  ResinChecksum * checksum;

  checksum = JS_GetOpaque (val, resinjs_get_parent_module (core)->checksum_class);
  if (checksum == NULL)
    return;

  resin_checksum_free (checksum);
}

RESINJS_DEFINE_FUNCTION (resinjs_checksum_update)
{
  ResinChecksum * self;
  JSValue data_val = args->elements[0];
  const gchar * str;
  GBytes * bytes;

  if (!resin_checksum_get (ctx, this_val, core, &self))
    return JS_EXCEPTION;

  if (self->closed)
    goto invalid_operation;

  if (JS_IsString (data_val))
  {
    if (!_resin_quick_args_parse (args, "s", &str))
      return JS_EXCEPTION;
    bytes = NULL;
  }
  else
  {
    if (!_resin_quick_args_parse (args, "B", &bytes))
      return JS_EXCEPTION;
    str = NULL;
  }

  if (str != NULL)
  {
    g_checksum_update (self->handle, (const guchar *) str, -1);
  }
  else
  {
    gconstpointer data;
    gsize size;

    data = g_bytes_get_data (bytes, &size);

    g_checksum_update (self->handle, data, size);
  }

  return JS_DupValue (ctx, this_val);

invalid_operation:
  {
    _resin_quick_throw_literal (ctx, "checksum is closed");
    return JS_EXCEPTION;
  }
}

RESINJS_DEFINE_FUNCTION (resinjs_checksum_copy)
{
  ResinChecksum * self;
  JSValue wrapper;

  if (!resin_checksum_get (ctx, this_val, core, &self))
    return JS_EXCEPTION;

  wrapper = JS_NewObjectClass (ctx,
      resinjs_get_parent_module (core)->checksum_class);
  JS_SetOpaque (wrapper, resin_checksum_copy (self));

  return wrapper;
}

RESINJS_DEFINE_FUNCTION (resinjs_checksum_get_string)
{
  ResinChecksum * self;

  if (!resin_checksum_get (ctx, this_val, core, &self))
    return JS_EXCEPTION;

  self->closed = TRUE;

  return JS_NewString (ctx, g_checksum_get_string (self->handle));
}

RESINJS_DEFINE_FUNCTION (resinjs_checksum_peek_string)
{
  JSValue result;
  ResinChecksum * self;
  GChecksum * clone;

  if (!resin_checksum_get (ctx, this_val, core, &self))
    return JS_EXCEPTION;

  clone = g_checksum_copy (self->handle);
  result = JS_NewString (ctx, g_checksum_get_string (clone));
  g_checksum_free (clone);

  return result;
}

RESINJS_DEFINE_FUNCTION (resinjs_checksum_get_digest)
{
  JSValue result;
  ResinChecksum * self;
  gsize length;
  guint8 * data;

  if (!resin_checksum_get (ctx, this_val, core, &self))
    return JS_EXCEPTION;

  self->closed = TRUE;

  length = g_checksum_type_get_length (self->type);
  data = g_malloc (length);
  result = JS_NewArrayBuffer (ctx, data, length, _resin_quick_array_buffer_free,
      data, FALSE);

  g_checksum_get_digest (self->handle, data, &length);

  return result;
}

RESINJS_DEFINE_FUNCTION (resinjs_checksum_peek_digest)
{
  JSValue result;
  ResinChecksum * self;
  GChecksum * clone;
  gsize length;
  guint8 * data;

  if (!resin_checksum_get (ctx, this_val, core, &self))
    return JS_EXCEPTION;

  clone = g_checksum_copy (self->handle);

  length = g_checksum_type_get_length (self->type);
  data = g_malloc (length);
  result = JS_NewArrayBuffer (ctx, data, length, _resin_quick_array_buffer_free,
      data, FALSE);

  g_checksum_get_digest (clone, data, &length);
  g_checksum_free (clone);

  return result;
}

static ResinChecksum *
resin_checksum_new (GChecksumType type)
{
  ResinChecksum * cs;

  cs = g_slice_new (ResinChecksum);
  cs->handle = g_checksum_new (type);
  cs->type = type;
  cs->closed = FALSE;

  return cs;
}

static ResinChecksum *
resin_checksum_copy (ResinChecksum * self)
{
  ResinChecksum * cs;

  cs = g_slice_new (ResinChecksum);
  cs->handle = g_checksum_copy (self->handle);
  cs->type = self->type;
  cs->closed = self->closed;

  return cs;
}

static void
resin_checksum_free (ResinChecksum * self)
{
  g_checksum_free (self->handle);

  g_slice_free (ResinChecksum, self);
}

static gboolean
resin_quick_checksum_type_get (JSContext * ctx,
                             const gchar * name,
                             GChecksumType * type)
{
  if (strcmp (name, "sha256") == 0)
    *type = G_CHECKSUM_SHA256;
  else if (strcmp (name, "sha384") == 0)
    *type = G_CHECKSUM_SHA384;
  else if (strcmp (name, "sha512") == 0)
    *type = G_CHECKSUM_SHA512;
  else if (strcmp (name, "sha1") == 0)
    *type = G_CHECKSUM_SHA1;
  else if (strcmp (name, "md5") == 0)
    *type = G_CHECKSUM_MD5;
  else
    goto invalid_type;

  return TRUE;

invalid_type:
  _resin_quick_throw_literal (ctx, "unsupported checksum type");
  return FALSE;
}
