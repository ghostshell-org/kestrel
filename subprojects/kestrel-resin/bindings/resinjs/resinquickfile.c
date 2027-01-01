/*
 * Copyright (C) 2020-2023 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#include "resinquickfile.h"

#include "resinquickinterceptor.h"
#include "resinquickmacros.h"

#include <errno.h>
#include <string.h>

typedef struct _ResinFile ResinFile;

struct _ResinFile
{
  FILE * handle;
};

RESINJS_DECLARE_FUNCTION (resinjs_file_read_all_bytes)
RESINJS_DECLARE_FUNCTION (resinjs_file_read_all_text)
RESINJS_DECLARE_FUNCTION (resinjs_file_write_all_bytes)
RESINJS_DECLARE_FUNCTION (resinjs_file_write_all_text)

RESINJS_DECLARE_CONSTRUCTOR (resinjs_file_construct)
RESINJS_DECLARE_FINALIZER (resinjs_file_finalize)
RESINJS_DECLARE_FUNCTION (resinjs_file_tell)
RESINJS_DECLARE_FUNCTION (resinjs_file_seek)
RESINJS_DECLARE_FUNCTION (resinjs_file_read_bytes)
RESINJS_DECLARE_FUNCTION (resinjs_file_read_text)
RESINJS_DECLARE_FUNCTION (resinjs_file_read_line)
RESINJS_DECLARE_FUNCTION (resinjs_file_write)
RESINJS_DECLARE_FUNCTION (resinjs_file_flush)
RESINJS_DECLARE_FUNCTION (resinjs_file_close)

static ResinFile * resin_file_new (FILE * handle);
static void resin_file_free (ResinFile * self);
static void resin_file_close (ResinFile * self);
static gsize resin_file_query_num_bytes_available (ResinFile * self);
static gboolean resin_file_set_contents (const gchar * filename,
    const gchar * contents, gssize length, GError ** error);

static const JSClassDef resinjs_file_def =
{
  .class_name = "File",
  .finalizer = resinjs_file_finalize,
};

static const JSCFunctionListEntry resinjs_file_module_entries[] =
{
  JS_PROP_INT32_DEF ("SEEK_SET", SEEK_SET, JS_PROP_C_W_E),
  JS_PROP_INT32_DEF ("SEEK_CUR", SEEK_CUR, JS_PROP_C_W_E),
  JS_PROP_INT32_DEF ("SEEK_END", SEEK_END, JS_PROP_C_W_E),

  JS_CFUNC_DEF ("readAllBytes", 0, resinjs_file_read_all_bytes),
  JS_CFUNC_DEF ("readAllText", 0, resinjs_file_read_all_text),
  JS_CFUNC_DEF ("writeAllBytes", 0, resinjs_file_write_all_bytes),
  JS_CFUNC_DEF ("writeAllText", 0, resinjs_file_write_all_text),
};

static const JSCFunctionListEntry resinjs_file_entries[] =
{
  JS_CFUNC_DEF ("tell", 0, resinjs_file_tell),
  JS_CFUNC_DEF ("seek", 0, resinjs_file_seek),
  JS_CFUNC_DEF ("readBytes", 0, resinjs_file_read_bytes),
  JS_CFUNC_DEF ("readText", 0, resinjs_file_read_text),
  JS_CFUNC_DEF ("readLine", 0, resinjs_file_read_line),
  JS_CFUNC_DEF ("write", 0, resinjs_file_write),
  JS_CFUNC_DEF ("flush", 0, resinjs_file_flush),
  JS_CFUNC_DEF ("close", 0, resinjs_file_close),
};

void
_resin_quick_file_init (ResinQuickFile * self,
                      JSValue ns,
                      ResinQuickCore * core)
{
  JSContext * ctx = core->ctx;
  JSValue proto, ctor;

  self->core = core;

  _resin_quick_core_store_module_data (core, "file", self);

  _resin_quick_create_class (ctx, &resinjs_file_def, core, &self->file_class,
      &proto);
  ctor = JS_NewCFunction2 (ctx, resinjs_file_construct,
      resinjs_file_def.class_name, 0, JS_CFUNC_constructor, 0);
  JS_SetConstructor (ctx, ctor, proto);
  JS_SetPropertyFunctionList (ctx, ctor, resinjs_file_module_entries,
      G_N_ELEMENTS (resinjs_file_module_entries));
  JS_SetPropertyFunctionList (ctx, proto, resinjs_file_entries,
      G_N_ELEMENTS (resinjs_file_entries));
  JS_DefinePropertyValueStr (ctx, ns, resinjs_file_def.class_name, ctor,
      JS_PROP_C_W_E);
}

void
_resin_quick_file_dispose (ResinQuickFile * self)
{
}

void
_resin_quick_file_finalize (ResinQuickFile * self)
{
}

static ResinQuickFile *
resinjs_get_parent_module (ResinQuickCore * core)
{
  return _resin_quick_core_load_module_data (core, "file");
}

RESINJS_DEFINE_FUNCTION (resinjs_file_read_all_bytes)
{
  const gchar * filename;
  gchar * contents;
  gsize length;
  GError * error;

  if (!_resin_quick_args_parse (args, "s", &filename))
    return JS_EXCEPTION;

  error = NULL;
  if (!g_file_get_contents (filename, &contents, &length, &error))
    goto propagate_error;

  return JS_NewArrayBuffer (ctx, (uint8_t *) contents, length,
      _resin_quick_array_buffer_free, contents, FALSE);

propagate_error:
  {
    _resin_quick_throw_literal (ctx, error->message);
    g_error_free (error);

    return JS_EXCEPTION;
  }
}

RESINJS_DEFINE_FUNCTION (resinjs_file_read_all_text)
{
  JSValue result;
  const gchar * filename;
  gchar * contents;
  gsize length;
  GError * error;
  const gchar * end;

  if (!_resin_quick_args_parse (args, "s", &filename))
    return JS_EXCEPTION;

  error = NULL;
  if (!g_file_get_contents (filename, &contents, &length, &error))
    goto propagate_error;

  if (g_utf8_validate (contents, length, &end))
  {
    result = JS_NewStringLen (ctx, contents, length);
  }
  else
  {
    result = _resin_quick_throw (ctx, "can't decode byte 0x%02x in position %u",
        (guint8) *end, (guint) (end - contents));
  }

  g_free (contents);

  return result;

propagate_error:
  {
    _resin_quick_throw_literal (ctx, error->message);
    g_error_free (error);

    return JS_EXCEPTION;
  }
}

RESINJS_DEFINE_FUNCTION (resinjs_file_write_all_bytes)
{
  const gchar * filename;
  GBytes * bytes;
  gconstpointer data;
  gsize size;
  GError * error;

  if (!_resin_quick_args_parse (args, "sB", &filename, &bytes))
    return JS_EXCEPTION;

  data = g_bytes_get_data (bytes, &size);

  error = NULL;
  if (!resin_file_set_contents (filename, data, size, &error))
    goto propagate_error;

  return JS_UNDEFINED;

propagate_error:
  {
    _resin_quick_throw_literal (ctx, error->message);
    g_error_free (error);

    return JS_EXCEPTION;
  }
}

RESINJS_DEFINE_FUNCTION (resinjs_file_write_all_text)
{
  const gchar * filename, * text;
  GError * error;

  if (!_resin_quick_args_parse (args, "ss", &filename, &text))
    return JS_EXCEPTION;

  error = NULL;
  if (!resin_file_set_contents (filename, text, -1, &error))
    goto propagate_error;

  return JS_UNDEFINED;

propagate_error:
  {
    _resin_quick_throw_literal (ctx, error->message);
    g_error_free (error);

    return JS_EXCEPTION;
  }
}

static gboolean
resin_file_get (JSContext * ctx,
              JSValueConst val,
              ResinQuickCore * core,
              ResinFile ** file)
{
  ResinFile * f;

  if (!_resin_quick_unwrap (ctx, val, resinjs_get_parent_module (core)->file_class,
      core, (gpointer *) &f))
    return FALSE;

  if (f->handle == NULL)
  {
    _resin_quick_throw_literal (ctx, "file is closed");
    return FALSE;
  }

  *file = f;
  return TRUE;
}

RESINJS_DEFINE_CONSTRUCTOR (resinjs_file_construct)
{
  JSValue wrapper = JS_NULL;
  const gchar * filename, * mode;
  JSValue proto;
  FILE * handle;
  ResinFile * file;

  if (!_resin_quick_args_parse (args, "ss", &filename, &mode))
    goto propagate_exception;

  proto = JS_GetProperty (ctx, new_target,
      RESIN_QUICK_CORE_ATOM (core, prototype));
  wrapper = JS_NewObjectProtoClass (ctx, proto,
      resinjs_get_parent_module (core)->file_class);
  JS_FreeValue (ctx, proto);
  if (JS_IsException (wrapper))
    goto propagate_exception;

  RESINJS_INTERCEPTOR_IGNORE ();

  handle = fopen (filename, mode);

  RESINJS_INTERCEPTOR_UNIGNORE ();

  if (handle == NULL)
    goto fopen_failed;

  file = resin_file_new (handle);

  JS_SetOpaque (wrapper, file);

  return wrapper;

fopen_failed:
  {
    _resin_quick_throw_literal (ctx, g_strerror (errno));
    goto propagate_exception;
  }
propagate_exception:
  {
    JS_FreeValue (ctx, wrapper);

    return JS_EXCEPTION;
  }
}

RESINJS_DEFINE_FINALIZER (resinjs_file_finalize)
{
  ResinFile * f;

  f = JS_GetOpaque (val, resinjs_get_parent_module (core)->file_class);
  if (f == NULL)
    return;

  resin_file_free (f);
}

RESINJS_DEFINE_FUNCTION (resinjs_file_tell)
{
  ResinFile * self;

  if (!resin_file_get (ctx, this_val, core, &self))
    return JS_EXCEPTION;

  return JS_NewInt64 (ctx, ftell (self->handle));
}

RESINJS_DEFINE_FUNCTION (resinjs_file_seek)
{
  ResinFile * self;
  gssize offset;
  gint whence;
  int result;

  if (!resin_file_get (ctx, this_val, core, &self))
    return JS_EXCEPTION;

  whence = SEEK_SET;
  if (!_resin_quick_args_parse (args, "z|i", &offset, &whence))
    return JS_EXCEPTION;

  RESINJS_INTERCEPTOR_IGNORE ();

  result = fseek (self->handle, offset, whence);

  RESINJS_INTERCEPTOR_UNIGNORE ();

  if (result == -1)
    goto seek_failed;

  return JS_NewInt64 (ctx, result);

seek_failed:
  {
    return _resin_quick_throw_literal (ctx, g_strerror (errno));
  }
}

RESINJS_DEFINE_FUNCTION (resinjs_file_read_bytes)
{
  JSValue result;
  ResinFile * self;
  gsize n;
  gpointer data;
  size_t num_bytes_read;

  if (!resin_file_get (ctx, this_val, core, &self))
    return JS_EXCEPTION;

  n = G_MAXSIZE;
  if (!_resin_quick_args_parse (args, "|Z", &n))
    return JS_EXCEPTION;

  RESINJS_INTERCEPTOR_IGNORE ();

  if (n == G_MAXSIZE)
    n = resin_file_query_num_bytes_available (self);

  if (n == 0)
  {
    RESINJS_INTERCEPTOR_UNIGNORE ();
    return JS_NewArrayBufferCopy (ctx, NULL, 0);
  }

  data = g_malloc (n);
  result = JS_NewArrayBuffer (ctx, data, n, _resin_quick_array_buffer_free, data,
      FALSE);

  num_bytes_read = fread (data, 1, n, self->handle);

  RESINJS_INTERCEPTOR_UNIGNORE ();

  if (num_bytes_read < n)
  {
    JSValue r;

    r = JS_NewArrayBufferCopy (ctx, data, num_bytes_read);
    JS_FreeValue (ctx, result);
    result = r;
  }

  return result;
}

RESINJS_DEFINE_FUNCTION (resinjs_file_read_text)
{
  JSValue result;
  ResinFile * self;
  gsize n;
  gchar * data;
  size_t num_bytes_read;
  const gchar * end;

  if (!resin_file_get (ctx, this_val, core, &self))
    return JS_EXCEPTION;

  n = G_MAXSIZE;
  if (!_resin_quick_args_parse (args, "|Z", &n))
    return JS_EXCEPTION;

  RESINJS_INTERCEPTOR_IGNORE ();

  if (n == G_MAXSIZE)
    n = resin_file_query_num_bytes_available (self);

  if (n == 0)
  {
    RESINJS_INTERCEPTOR_UNIGNORE ();
    return JS_NewString (ctx, "");
  }

  data = g_malloc (n);
  num_bytes_read = fread (data, 1, n, self->handle);

  RESINJS_INTERCEPTOR_UNIGNORE ();

  if (g_utf8_validate (data, num_bytes_read, &end))
  {
    result = JS_NewStringLen (ctx, data, num_bytes_read);
  }
  else
  {
    result = _resin_quick_throw (ctx, "can't decode byte 0x%02x in position %u",
        (guint8) *end, (guint) (end - data));

    RESINJS_INTERCEPTOR_IGNORE ();

    fseek (self->handle, -((long) num_bytes_read), SEEK_CUR);

    RESINJS_INTERCEPTOR_UNIGNORE ();
  }

  g_free (data);

  return result;
}

RESINJS_DEFINE_FUNCTION (resinjs_file_read_line)
{
  JSValue result;
  ResinFile * self;
  gsize offset, capacity;
  GString * buffer;
  const gchar * end;

  if (!resin_file_get (ctx, this_val, core, &self))
    return JS_EXCEPTION;

  offset = 0;
  capacity = 256;
  buffer = g_string_sized_new (capacity);

  RESINJS_INTERCEPTOR_IGNORE ();

  while (TRUE)
  {
    gsize num_bytes_read;

    g_string_set_size (buffer, capacity);

    if (fgets (buffer->str + offset, capacity - offset, self->handle) == NULL)
      break;

    num_bytes_read = strlen (buffer->str + offset);
    offset += num_bytes_read;

    if (buffer->str[offset - 1] == '\n')
      break;

    if (offset == capacity - 1)
      capacity += 256;
    else
      break;
  }

  RESINJS_INTERCEPTOR_UNIGNORE ();

  g_string_set_size (buffer, offset);

  if (g_utf8_validate (buffer->str, buffer->len, &end))
  {
    result = JS_NewStringLen (ctx, buffer->str, buffer->len);
  }
  else
  {
    result = _resin_quick_throw (ctx, "can't decode byte 0x%02x in position %u",
        (guint8) *end, (guint) (end - buffer->str));

    RESINJS_INTERCEPTOR_IGNORE ();

    fseek (self->handle, -((long) buffer->len), SEEK_CUR);

    RESINJS_INTERCEPTOR_UNIGNORE ();
  }

  g_string_free (buffer, TRUE);

  return result;
}

RESINJS_DEFINE_FUNCTION (resinjs_file_write)
{
  ResinFile * self;
  GBytes * bytes;
  gconstpointer data;
  gsize size;

  if (!resin_file_get (ctx, this_val, core, &self))
    return JS_EXCEPTION;

  if (!_resin_quick_args_parse (args, "B~", &bytes))
    return JS_EXCEPTION;

  data = g_bytes_get_data (bytes, &size);

  RESINJS_INTERCEPTOR_IGNORE ();

  fwrite (data, size, 1, self->handle);

  RESINJS_INTERCEPTOR_UNIGNORE ();

  return JS_UNDEFINED;
}

RESINJS_DEFINE_FUNCTION (resinjs_file_flush)
{
  ResinFile * self;

  if (!resin_file_get (ctx, this_val, core, &self))
    return JS_EXCEPTION;

  RESINJS_INTERCEPTOR_IGNORE ();

  fflush (self->handle);

  RESINJS_INTERCEPTOR_UNIGNORE ();

  return JS_UNDEFINED;
}

RESINJS_DEFINE_FUNCTION (resinjs_file_close)
{
  ResinFile * self;

  if (!resin_file_get (ctx, this_val, core, &self))
    return JS_EXCEPTION;

  resin_file_close (self);

  return JS_UNDEFINED;
}

static ResinFile *
resin_file_new (FILE * handle)
{
  ResinFile * file;

  file = g_slice_new (ResinFile);
  file->handle = handle;

  return file;
}

static void
resin_file_free (ResinFile * self)
{
  resin_file_close (self);

  g_slice_free (ResinFile, self);
}

static void
resin_file_close (ResinFile * self)
{
  g_clear_pointer (&self->handle, fclose);
}

static gsize
resin_file_query_num_bytes_available (ResinFile * self)
{
  FILE * handle = self->handle;
  long offset, size;

  offset = ftell (handle);

  fseek (handle, 0, SEEK_END);
  size = ftell (handle);

  fseek (handle, offset, SEEK_SET);

  return size - offset;
}

static gboolean
resin_file_set_contents (const gchar * filename,
                       const gchar * contents,
                       gssize length,
                       GError ** error)
{
#if GLIB_CHECK_VERSION (2, 66, 0)
  return g_file_set_contents_full (filename, contents, length,
      G_FILE_SET_CONTENTS_NONE, 0666, error);
#else
  return g_file_set_contents (filename, contents, length, error);
#endif
}
