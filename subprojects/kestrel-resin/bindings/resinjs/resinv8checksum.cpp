/*
 * Copyright (C) 2022 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#include "resinv8checksum.h"

#include "resinv8macros.h"

#define RESINJS_MODULE_NAME Checksum

using namespace v8;

struct ResinChecksum
{
  Global<Object> * wrapper;
  GChecksum * handle;
  GChecksumType type;
  gboolean closed;
  ResinV8Checksum * module;
};

RESINJS_DECLARE_FUNCTION (resinjs_checksum_compute)

RESINJS_DECLARE_CONSTRUCTOR (resinjs_checksum_construct)
RESINJS_DECLARE_FUNCTION (resinjs_checksum_update)
RESINJS_DECLARE_FUNCTION (resinjs_checksum_copy)
RESINJS_DECLARE_FUNCTION (resinjs_checksum_get_string)
RESINJS_DECLARE_FUNCTION (resinjs_checksum_peek_string)
RESINJS_DECLARE_FUNCTION (resinjs_checksum_get_digest)
RESINJS_DECLARE_FUNCTION (resinjs_checksum_peek_digest)

static ResinChecksum * resin_checksum_new (Local<Object> wrapper,
    GChecksumType type, ResinV8Checksum * module);
static Local<Object> resin_checksum_copy (ResinChecksum * self);

static void resin_checksum_free (ResinChecksum * self);
static void resin_checksum_on_weak_notify (
    const WeakCallbackInfo<ResinChecksum> & info);

static gboolean resin_v8_checksum_type_get (Isolate * isolate, const gchar * name,
    GChecksumType * type);

static const ResinV8Function resinjs_checksum_module_functions[] =
{
  { "compute", resinjs_checksum_compute },

  { NULL, NULL }
};

static const ResinV8Function resinjs_checksum_functions[] =
{
  { "update", resinjs_checksum_update },
  { "copy", resinjs_checksum_copy },
  { "getString", resinjs_checksum_get_string },
  { "peekString", resinjs_checksum_peek_string },
  { "getDigest", resinjs_checksum_get_digest },
  { "peekDigest", resinjs_checksum_peek_digest },

  { NULL, NULL }
};

void
_resin_v8_checksum_init (ResinV8Checksum * self,
                       ResinV8Core * core,
                       Local<ObjectTemplate> scope)
{
  auto isolate = core->isolate;

  self->core = core;

  auto module = External::New (isolate, self, kExternalPointerTypeTagDefault);

  auto checksum = _resin_v8_create_class ("Checksum", resinjs_checksum_construct,
      scope, module, isolate);
  _resin_v8_class_add_static (checksum, resinjs_checksum_module_functions, module,
      isolate);
  _resin_v8_class_add (checksum, resinjs_checksum_functions, module, isolate);
}

void
_resin_v8_checksum_realize (ResinV8Checksum * self)
{
  self->checksums = g_hash_table_new_full (NULL, NULL, NULL,
      (GDestroyNotify) resin_checksum_free);
}

void
_resin_v8_checksum_dispose (ResinV8Checksum * self)
{
  g_hash_table_unref (self->checksums);
  self->checksums = NULL;
}

void
_resin_v8_checksum_finalize (ResinV8Checksum * self)
{
}

RESINJS_DEFINE_FUNCTION (resinjs_checksum_compute)
{
  if (info.Length () < 2)
  {
    _resin_v8_throw_ascii_literal (isolate, "missing argument");
    return;
  }

  gchar * type_str, * str;
  GBytes * bytes;
  auto data_val = info[1];
  if (data_val->IsString ())
  {
    if (!_resin_v8_args_parse (args, "ss", &type_str, &str))
      return;
    bytes = NULL;
  }
  else
  {
    if (!_resin_v8_args_parse (args, "sB", &type_str, &bytes))
      return;
    str = NULL;
  }

  GChecksumType type;
  if (!resin_v8_checksum_type_get (isolate, type_str, &type))
    goto beach;

  gchar * result_str;
  if (str != NULL)
    result_str = g_compute_checksum_for_string (type, str, -1);
  else
    result_str = g_compute_checksum_for_bytes (type, bytes);

  info.GetReturnValue ().Set (_resin_v8_string_new_ascii (isolate, result_str));

  g_free (result_str);

beach:
  g_bytes_unref (bytes);
  g_free (str);
  g_free (type_str);
}

RESINJS_DEFINE_CONSTRUCTOR (resinjs_checksum_construct)
{
  if (!info.IsConstructCall ())
  {
    _resin_v8_throw_ascii_literal (isolate,
        "use `new Checksum()` to create a new instance");
    return;
  }

  gchar * type_str;
  if (!_resin_v8_args_parse (args, "s", &type_str))
    return;

  GChecksumType type;
  if (!resin_v8_checksum_type_get (isolate, type_str, &type))
  {
    g_free (type_str);
    return;
  }

  auto checksum = resin_checksum_new (wrapper, type, module);
  wrapper->SetAlignedPointerInInternalField (0, checksum,
      kEmbedderDataTypeTagDefault);

  g_free (type_str);
}

RESINJS_DEFINE_CLASS_METHOD (resinjs_checksum_update, ResinChecksum)
{
  if (self->closed)
  {
    _resin_v8_throw_ascii_literal (isolate, "checksum is closed");
    return;
  }

  if (info.Length () < 1)
  {
    _resin_v8_throw_ascii_literal (isolate, "missing argument");
    return;
  }

  gchar * str;
  GBytes * bytes;
  auto data_val = info[0];
  if (data_val->IsString ())
  {
    if (!_resin_v8_args_parse (args, "s", &str))
      return;
    bytes = NULL;
  }
  else
  {
    if (!_resin_v8_args_parse (args, "B", &bytes))
      return;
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

    g_checksum_update (self->handle, (const guchar *) data, size);
  }

  g_bytes_unref (bytes);
  g_free (str);

  info.GetReturnValue ().Set (info.This ());
}

RESINJS_DEFINE_CLASS_METHOD (resinjs_checksum_copy, ResinChecksum)
{
  info.GetReturnValue ().Set (resin_checksum_copy (self));
}

RESINJS_DEFINE_CLASS_METHOD (resinjs_checksum_get_string, ResinChecksum)
{
  self->closed = TRUE;

  info.GetReturnValue ().Set (
      _resin_v8_string_new_ascii (isolate, g_checksum_get_string (self->handle)));
}

RESINJS_DEFINE_CLASS_METHOD (resinjs_checksum_peek_string, ResinChecksum)
{
  auto clone = g_checksum_copy (self->handle);

  info.GetReturnValue ().Set (
      _resin_v8_string_new_ascii (isolate, g_checksum_get_string (clone)));

  g_checksum_free (clone);
}

RESINJS_DEFINE_CLASS_METHOD (resinjs_checksum_get_digest, ResinChecksum)
{
  self->closed = TRUE;

  size_t length = g_checksum_type_get_length (self->type);
  auto result = ArrayBuffer::New (isolate, length);
  auto store = result.As<ArrayBuffer> ()->GetBackingStore ();

  g_checksum_get_digest (self->handle, (guint8 *) store->Data (), &length);

  info.GetReturnValue ().Set (result);
}

RESINJS_DEFINE_CLASS_METHOD (resinjs_checksum_peek_digest, ResinChecksum)
{
  size_t length = g_checksum_type_get_length (self->type);
  auto result = ArrayBuffer::New (isolate, length);
  auto store = result.As<ArrayBuffer> ()->GetBackingStore ();

  auto clone = g_checksum_copy (self->handle);
  g_checksum_get_digest (clone, (guint8 *) store->Data (), &length);
  g_checksum_free (clone);

  info.GetReturnValue ().Set (result);
}

static ResinChecksum *
resin_checksum_new (Local<Object> wrapper,
                  GChecksumType type,
                  ResinV8Checksum * module)
{
  auto cs = g_slice_new (ResinChecksum);
  cs->wrapper = new Global<Object> (module->core->isolate, wrapper);
  cs->wrapper->SetWeak (cs, resin_checksum_on_weak_notify,
      WeakCallbackType::kParameter);
  cs->handle = g_checksum_new (type);
  cs->type = type;
  cs->closed = FALSE;
  cs->module = module;

  g_hash_table_add (module->checksums, cs);

  return cs;
}

static Local<Object>
resin_checksum_copy (ResinChecksum * self)
{
  auto cs = g_slice_new (ResinChecksum);
  auto clone = Local<Object>::New (self->module->core->isolate,
          *self->wrapper)->Clone ();
  cs->wrapper = new Global<Object> (self->module->core->isolate,
      clone);
  cs->handle = g_checksum_copy (self->handle);
  cs->type = self->type;
  cs->closed = self->closed;
  cs->module = self->module;

  cs->wrapper->SetWeak (cs, resin_checksum_on_weak_notify,
      WeakCallbackType::kParameter);
  clone->SetAlignedPointerInInternalField (0, cs, kEmbedderDataTypeTagDefault);

  g_hash_table_add (self->module->checksums, cs);

  return clone;
}

static void
resin_checksum_free (ResinChecksum * self)
{
  g_checksum_free (self->handle);

  delete self->wrapper;

  g_slice_free (ResinChecksum, self);
}

static void
resin_checksum_on_weak_notify (const WeakCallbackInfo<ResinChecksum> & info)
{
  HandleScope handle_scope (info.GetIsolate ());
  auto self = info.GetParameter ();
  g_hash_table_remove (self->module->checksums, self);
}

static gboolean
resin_v8_checksum_type_get (Isolate * isolate,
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
  _resin_v8_throw_ascii_literal (isolate, "unsupported checksum type");
  return FALSE;
}
