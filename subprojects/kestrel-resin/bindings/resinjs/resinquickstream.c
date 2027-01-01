/*
 * Copyright (C) 2020 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#include "resinquickstream.h"

#include "resinquickmacros.h"

#if defined (HAVE_WINDOWS)
# include <gio/gwin32inputstream.h>
# include <gio/gwin32outputstream.h>
#elif defined (G_OS_UNIX)
# include <gio/gunixinputstream.h>
# include <gio/gunixoutputstream.h>
#else
# include <string.h>
# include <resin/resinbarebone.h>
#endif

typedef struct _ResinQuickNativeStreamFlavor ResinQuickNativeStreamFlavor;

typedef struct _ResinQuickCloseIOStreamOperation ResinQuickCloseIOStreamOperation;

typedef struct _ResinQuickCloseInputOperation ResinQuickCloseInputOperation;
typedef struct _ResinQuickReadOperation ResinQuickReadOperation;
typedef guint ResinQuickReadStrategy;

typedef struct _ResinQuickCloseOutputOperation ResinQuickCloseOutputOperation;
typedef struct _ResinQuickWriteOperation ResinQuickWriteOperation;
typedef guint ResinQuickWriteStrategy;

struct _ResinQuickNativeStreamFlavor
{
  const JSClassDef * input_def;
  const JSClassDef * output_def;
  gboolean handle_is_pointer;
};

struct _ResinQuickCloseIOStreamOperation
{
  ResinQuickObjectOperation operation;
};

struct _ResinQuickCloseInputOperation
{
  ResinQuickObjectOperation operation;
};

struct _ResinQuickReadOperation
{
  ResinQuickObjectOperation operation;
  ResinQuickReadStrategy strategy;
  gpointer buffer;
  gsize buffer_size;
};

enum _ResinQuickReadStrategy
{
  RESIN_QUICK_READ_SOME,
  RESIN_QUICK_READ_ALL
};

struct _ResinQuickCloseOutputOperation
{
  ResinQuickObjectOperation operation;
};

struct _ResinQuickWriteOperation
{
  ResinQuickObjectOperation operation;
  ResinQuickWriteStrategy strategy;
  GBytes * bytes;
};

enum _ResinQuickWriteStrategy
{
  RESIN_QUICK_WRITE_SOME,
  RESIN_QUICK_WRITE_ALL
};

static gboolean resin_quick_native_streams_are_supported (void);
static const ResinQuickNativeStreamFlavor * resin_quick_native_stream_flavor (
    void);

RESINJS_DECLARE_CONSTRUCTOR (resinjs_io_stream_construct)
RESINJS_DECLARE_GETTER (resinjs_io_stream_get_input)
RESINJS_DECLARE_GETTER (resinjs_io_stream_get_output)
RESINJS_DECLARE_FUNCTION (resinjs_io_stream_close)
static void resin_quick_close_io_stream_operation_start (
    ResinQuickCloseIOStreamOperation * self);
static void resin_quick_close_io_stream_operation_finish (GIOStream * stream,
    GAsyncResult * result, ResinQuickCloseIOStreamOperation * self);

RESINJS_DECLARE_CONSTRUCTOR (resinjs_input_stream_construct)
RESINJS_DECLARE_FUNCTION (resinjs_input_stream_close)
static void resin_quick_close_input_operation_start (
    ResinQuickCloseInputOperation * self);
static void resin_quick_close_input_operation_finish (GInputStream * stream,
    GAsyncResult * result, ResinQuickCloseInputOperation * self);
RESINJS_DECLARE_FUNCTION (resinjs_input_stream_read)
RESINJS_DECLARE_FUNCTION (resinjs_input_stream_read_all)
static JSValue resinjs_input_stream_read_with_strategy (JSContext * ctx,
    JSValueConst this_val, ResinQuickArgs * args, ResinQuickReadStrategy strategy,
    ResinQuickCore * core);
static void resin_quick_read_operation_dispose (ResinQuickReadOperation * self);
static void resin_quick_read_operation_start (ResinQuickReadOperation * self);
static void resin_quick_read_operation_finish (GInputStream * stream,
    GAsyncResult * result, ResinQuickReadOperation * self);

RESINJS_DECLARE_CONSTRUCTOR (resinjs_output_stream_construct)
RESINJS_DECLARE_FUNCTION (resinjs_output_stream_close)
static void resin_quick_close_output_operation_start (
    ResinQuickCloseOutputOperation * self);
static void resin_quick_close_output_operation_finish (GOutputStream * stream,
    GAsyncResult * result, ResinQuickCloseOutputOperation * self);
RESINJS_DECLARE_FUNCTION (resinjs_output_stream_write)
RESINJS_DECLARE_FUNCTION (resinjs_output_stream_write_all)
RESINJS_DECLARE_FUNCTION (resinjs_output_stream_write_memory_region)
static JSValue resinjs_output_stream_write_with_strategy (JSContext * ctx,
    JSValueConst this_val, ResinQuickArgs * args, ResinQuickWriteStrategy strategy,
    ResinQuickCore * core);
static void resin_quick_write_operation_dispose (ResinQuickWriteOperation * self);
static void resin_quick_write_operation_start (ResinQuickWriteOperation * self);
static void resin_quick_write_operation_finish (GOutputStream * stream,
    GAsyncResult * result, ResinQuickWriteOperation * self);

RESINJS_DECLARE_CONSTRUCTOR (resinjs_native_input_stream_construct)

RESINJS_DECLARE_CONSTRUCTOR (resinjs_native_output_stream_construct)

static gboolean resin_quick_native_stream_ctor_args_parse (ResinQuickArgs * args,
    gpointer * handle, gboolean * auto_close);

static const JSClassDef resinjs_io_stream_def =
{
  .class_name = "IOStream",
};

static const JSCFunctionListEntry resinjs_io_stream_entries[] =
{
  JS_CGETSET_DEF ("input", resinjs_io_stream_get_input, NULL),
  JS_CGETSET_DEF ("output", resinjs_io_stream_get_output, NULL),
  JS_CFUNC_DEF ("_close", 0, resinjs_io_stream_close),
};

static const JSClassDef resinjs_input_stream_def =
{
  .class_name = "InputStream",
};

static const JSCFunctionListEntry resinjs_input_stream_entries[] =
{
  JS_CFUNC_DEF ("_close", 0, resinjs_input_stream_close),
  JS_CFUNC_DEF ("_read", 0, resinjs_input_stream_read),
  JS_CFUNC_DEF ("_readAll", 0, resinjs_input_stream_read_all),
};

static const JSClassDef resinjs_output_stream_def =
{
  .class_name = "OutputStream",
};

static const JSCFunctionListEntry resinjs_output_stream_entries[] =
{
  JS_CFUNC_DEF ("_close", 0, resinjs_output_stream_close),
  JS_CFUNC_DEF ("_write", 0, resinjs_output_stream_write),
  JS_CFUNC_DEF ("_writeAll", 0, resinjs_output_stream_write_all),
  JS_CFUNC_DEF ("_writeMemoryRegion", 0,
      resinjs_output_stream_write_memory_region),
};

#if defined (HAVE_WINDOWS) || defined (G_OS_NONE)

static const JSClassDef resinjs_win32_input_stream_def =
{
  .class_name = "Win32InputStream",
};

static const JSClassDef resinjs_win32_output_stream_def =
{
  .class_name = "Win32OutputStream",
};

static const ResinQuickNativeStreamFlavor resin_quick_win32_stream_flavor =
{
  &resinjs_win32_input_stream_def,
  &resinjs_win32_output_stream_def,
  TRUE
};

#endif

#ifndef HAVE_WINDOWS

static const JSClassDef resinjs_unix_input_stream_def =
{
  .class_name = "UnixInputStream",
};

static const JSClassDef resinjs_unix_output_stream_def =
{
  .class_name = "UnixOutputStream",
};

static const ResinQuickNativeStreamFlavor resin_quick_unix_stream_flavor =
{
  &resinjs_unix_input_stream_def,
  &resinjs_unix_output_stream_def,
  FALSE
};

#endif

void
_resin_quick_stream_init (ResinQuickStream * self,
                        JSValue ns,
                        ResinQuickCore * core)
{
  JSContext * ctx = core->ctx;
  JSValue proto, ctor, input_stream_proto, output_stream_proto;

  self->core = core;

  _resin_quick_core_store_module_data (core, "stream", self);

  _resin_quick_create_class (ctx, &resinjs_io_stream_def, core,
      &self->io_stream_class, &proto);
  self->io_stream_proto = JS_DupValue (ctx, proto);
  ctor = JS_NewCFunction2 (ctx, resinjs_io_stream_construct,
      resinjs_io_stream_def.class_name, 0, JS_CFUNC_constructor, 0);
  JS_SetConstructor (ctx, ctor, proto);
  JS_SetPropertyFunctionList (ctx, proto, resinjs_io_stream_entries,
      G_N_ELEMENTS (resinjs_io_stream_entries));
  JS_DefinePropertyValueStr (ctx, ns, resinjs_io_stream_def.class_name, ctor,
      JS_PROP_C_W_E);

  _resin_quick_create_class (ctx, &resinjs_input_stream_def, core,
      &self->input_stream_class, &proto);
  input_stream_proto = proto;
  ctor = JS_NewCFunction2 (ctx, resinjs_input_stream_construct,
      resinjs_input_stream_def.class_name, 0, JS_CFUNC_constructor, 0);
  JS_SetConstructor (ctx, ctor, proto);
  JS_SetPropertyFunctionList (ctx, proto, resinjs_input_stream_entries,
      G_N_ELEMENTS (resinjs_input_stream_entries));
  JS_DefinePropertyValueStr (ctx, ns, resinjs_input_stream_def.class_name, ctor,
      JS_PROP_C_W_E);

  _resin_quick_create_class (ctx, &resinjs_output_stream_def, core,
      &self->output_stream_class, &proto);
  output_stream_proto = proto;
  ctor = JS_NewCFunction2 (ctx, resinjs_output_stream_construct,
      resinjs_output_stream_def.class_name, 0, JS_CFUNC_constructor, 0);
  JS_SetConstructor (ctx, ctor, proto);
  JS_SetPropertyFunctionList (ctx, proto, resinjs_output_stream_entries,
      G_N_ELEMENTS (resinjs_output_stream_entries));
  JS_DefinePropertyValueStr (ctx, ns, resinjs_output_stream_def.class_name, ctor,
      JS_PROP_C_W_E);

  if (resin_quick_native_streams_are_supported ())
  {
    const ResinQuickNativeStreamFlavor * flavor =
        resin_quick_native_stream_flavor ();

    _resin_quick_create_subclass (ctx, flavor->input_def,
        self->input_stream_class, input_stream_proto, core,
        &self->native_input_stream_class, &proto);
    ctor = JS_NewCFunction2 (ctx, resinjs_native_input_stream_construct,
        flavor->input_def->class_name, 0, JS_CFUNC_constructor, 0);
    JS_SetConstructor (ctx, ctor, proto);
    JS_DefinePropertyValueStr (ctx, ns, flavor->input_def->class_name, ctor,
        JS_PROP_C_W_E);

    _resin_quick_create_subclass (ctx, flavor->output_def,
        self->output_stream_class, output_stream_proto, core,
        &self->native_output_stream_class, &proto);
    ctor = JS_NewCFunction2 (ctx, resinjs_native_output_stream_construct,
        flavor->output_def->class_name, 0, JS_CFUNC_constructor, 0);
    JS_SetConstructor (ctx, ctor, proto);
    JS_DefinePropertyValueStr (ctx, ns, flavor->output_def->class_name, ctor,
        JS_PROP_C_W_E);
  }

  _resin_quick_object_manager_init (&self->objects, self, core);
}

static gboolean
resin_quick_native_streams_are_supported (void)
{
#ifndef G_OS_NONE
  return TRUE;
#else
  return resin_barebone_query_stream_ops () != NULL;
#endif
}

static const ResinQuickNativeStreamFlavor *
resin_quick_native_stream_flavor (void)
{
#if defined (HAVE_WINDOWS)
  return &resin_quick_win32_stream_flavor;
#elif defined (G_OS_UNIX)
  return &resin_quick_unix_stream_flavor;
#else
  return (strcmp (resin_barebone_query_platform (), "windows") == 0)
      ? &resin_quick_win32_stream_flavor
      : &resin_quick_unix_stream_flavor;
#endif
}

void
_resin_quick_stream_flush (ResinQuickStream * self)
{
  _resin_quick_object_manager_flush (&self->objects);
}

void
_resin_quick_stream_dispose (ResinQuickStream * self)
{
  JSContext * ctx = self->core->ctx;

  _resin_quick_object_manager_free (&self->objects);

  JS_FreeValue (ctx, self->io_stream_proto);
}

void
_resin_quick_stream_finalize (ResinQuickStream * self)
{
}

static ResinQuickStream *
resinjs_get_parent_module (ResinQuickCore * core)
{
  return _resin_quick_core_load_module_data (core, "stream");
}

static gboolean
resin_quick_io_stream_get (JSContext * ctx,
                         JSValueConst val,
                         ResinQuickCore * core,
                         ResinQuickObject ** object)
{
  return _resin_quick_unwrap (ctx, val,
      resinjs_get_parent_module (core)->io_stream_class, core,
      (gpointer *) object);
}

RESINJS_DEFINE_CONSTRUCTOR (resinjs_io_stream_construct)
{
  return _resin_quick_throw_literal (ctx, "not user-instantiable");
}

RESINJS_DEFINE_GETTER (resinjs_io_stream_get_input)
{
  JSValue wrapper;
  ResinQuickStream * parent;
  ResinQuickObject * self;
  GInputStream * handle;
  ResinQuickObject * input;

  wrapper = JS_GetProperty (ctx, this_val,
      RESIN_QUICK_CORE_ATOM (core, cachedInput));
  if (!JS_IsUndefined (wrapper))
    return wrapper;

  parent = resinjs_get_parent_module (core);

  if (!resin_quick_io_stream_get (ctx, this_val, core, &self))
    return JS_EXCEPTION;

  handle = g_io_stream_get_input_stream (self->handle);

  input = _resin_quick_object_manager_lookup (&parent->objects, handle);
  if (input != NULL)
    return JS_DupValue (ctx, input->wrapper);

  wrapper = JS_NewObjectClass (ctx, parent->input_stream_class);

  _resin_quick_object_manager_add (&parent->objects, ctx, wrapper,
      g_object_ref (handle));

  JS_DefinePropertyValue (ctx, this_val,
      RESIN_QUICK_CORE_ATOM (core, cachedInput),
      JS_DupValue (ctx, wrapper),
      0);

  return wrapper;
}

RESINJS_DEFINE_GETTER (resinjs_io_stream_get_output)
{
  ResinQuickStream * parent;
  ResinQuickObject * self;
  GOutputStream * handle;
  ResinQuickObject * output;
  JSValue wrapper;

  wrapper = JS_GetProperty (ctx, this_val,
      RESIN_QUICK_CORE_ATOM (core, cachedOutput));
  if (!JS_IsUndefined (wrapper))
    return wrapper;

  parent = resinjs_get_parent_module (core);

  if (!resin_quick_io_stream_get (ctx, this_val, core, &self))
    return JS_EXCEPTION;

  handle = g_io_stream_get_output_stream (self->handle);

  output = _resin_quick_object_manager_lookup (&parent->objects, handle);
  if (output != NULL)
    return JS_DupValue (ctx, output->wrapper);

  wrapper = JS_NewObjectClass (ctx, parent->output_stream_class);

  _resin_quick_object_manager_add (&parent->objects, ctx, wrapper,
      g_object_ref (handle));

  JS_DefinePropertyValue (ctx, this_val,
      RESIN_QUICK_CORE_ATOM (core, cachedOutput),
      JS_DupValue (ctx, wrapper),
      0);

  return wrapper;
}

RESINJS_DEFINE_FUNCTION (resinjs_io_stream_close)
{
  ResinQuickStream * parent;
  ResinQuickObject * self;
  JSValue callback;
  ResinQuickCloseIOStreamOperation * op;
  GPtrArray * dependencies;
  ResinQuickObject * input, * output;

  parent = resinjs_get_parent_module (core);

  if (!resin_quick_io_stream_get (ctx, this_val, core, &self))
    return JS_EXCEPTION;

  if (!_resin_quick_args_parse (args, "F", &callback))
    return JS_EXCEPTION;

  op = _resin_quick_object_operation_new (ResinQuickCloseIOStreamOperation, self,
      callback, resin_quick_close_io_stream_operation_start, NULL);

  dependencies = g_ptr_array_sized_new (2);

  input = _resin_quick_object_manager_lookup (&parent->objects,
      g_io_stream_get_input_stream (self->handle));
  if (input != NULL)
  {
    g_cancellable_cancel (input->cancellable);
    g_ptr_array_add (dependencies, input);
  }

  output = _resin_quick_object_manager_lookup (&parent->objects,
      g_io_stream_get_output_stream (self->handle));
  if (output != NULL)
  {
    g_cancellable_cancel (output->cancellable);
    g_ptr_array_add (dependencies, output);
  }

  g_cancellable_cancel (self->cancellable);

  _resin_quick_object_operation_schedule_when_idle (op, dependencies);

  g_ptr_array_unref (dependencies);

  return JS_UNDEFINED;
}

static void
resin_quick_close_io_stream_operation_start (
    ResinQuickCloseIOStreamOperation * self)
{
  ResinQuickObjectOperation * op = RESIN_QUICK_OBJECT_OPERATION (self);

  g_io_stream_close_async (op->object->handle, G_PRIORITY_DEFAULT, NULL,
      (GAsyncReadyCallback) resin_quick_close_io_stream_operation_finish, self);
}

static void
resin_quick_close_io_stream_operation_finish (
    GIOStream * stream,
    GAsyncResult * result,
    ResinQuickCloseIOStreamOperation * self)
{
  ResinQuickObjectOperation * op = RESIN_QUICK_OBJECT_OPERATION (self);
  ResinQuickCore * core = op->core;
  JSContext * ctx = core->ctx;
  GError * error = NULL;
  gboolean success;
  ResinQuickScope scope;
  JSValue argv[2];

  success = g_io_stream_close_finish (stream, result, &error);

  _resin_quick_scope_enter (&scope, core);

  argv[0] = _resin_quick_error_new_take_error (ctx, &error, core);
  argv[1] = JS_NewBool (ctx, success);

  _resin_quick_scope_call_void (&scope, op->callback, JS_UNDEFINED,
      G_N_ELEMENTS (argv), argv);

  JS_FreeValue (ctx, argv[0]);

  _resin_quick_scope_leave (&scope);

  _resin_quick_object_operation_finish (op);
}

static gboolean
resin_quick_input_stream_get (JSContext * ctx,
                            JSValueConst val,
                            ResinQuickCore * core,
                            ResinQuickObject ** object)
{
  return _resin_quick_unwrap (ctx, val,
      resinjs_get_parent_module (core)->input_stream_class, core,
      (gpointer *) object);
}

RESINJS_DEFINE_CONSTRUCTOR (resinjs_input_stream_construct)
{
  return _resin_quick_throw_literal (ctx, "not user-instantiable");
}

RESINJS_DEFINE_FUNCTION (resinjs_input_stream_close)
{
  ResinQuickObject * self;
  JSValue callback;
  ResinQuickCloseInputOperation * op;

  if (!resin_quick_input_stream_get (ctx, this_val, core, &self))
    return JS_EXCEPTION;

  if (!_resin_quick_args_parse (args, "F", &callback))
    return JS_EXCEPTION;

  g_cancellable_cancel (self->cancellable);

  op = _resin_quick_object_operation_new (ResinQuickCloseInputOperation, self,
      callback, resin_quick_close_input_operation_start, NULL);
  _resin_quick_object_operation_schedule_when_idle (op, NULL);

  return JS_UNDEFINED;
}

static void
resin_quick_close_input_operation_start (ResinQuickCloseInputOperation * self)
{
  ResinQuickObjectOperation * op = RESIN_QUICK_OBJECT_OPERATION (self);

  g_input_stream_close_async (op->object->handle, G_PRIORITY_DEFAULT,
      NULL, (GAsyncReadyCallback) resin_quick_close_input_operation_finish, self);
}

static void
resin_quick_close_input_operation_finish (GInputStream * stream,
                                        GAsyncResult * result,
                                        ResinQuickCloseInputOperation * self)
{
  ResinQuickObjectOperation * op = RESIN_QUICK_OBJECT_OPERATION (self);
  ResinQuickCore * core = op->core;
  JSContext * ctx = core->ctx;
  GError * error = NULL;
  gboolean success;
  ResinQuickScope scope;
  JSValue argv[2];

  success = g_input_stream_close_finish (stream, result, &error);

  _resin_quick_scope_enter (&scope, core);

  argv[0] = _resin_quick_error_new_take_error (ctx, &error, core);
  argv[1] = JS_NewBool (ctx, success);

  _resin_quick_scope_call_void (&scope, op->callback, JS_UNDEFINED,
      G_N_ELEMENTS (argv), argv);

  JS_FreeValue (ctx, argv[0]);

  _resin_quick_scope_leave (&scope);

  _resin_quick_object_operation_finish (op);
}

RESINJS_DEFINE_FUNCTION (resinjs_input_stream_read)
{
  return resinjs_input_stream_read_with_strategy (ctx, this_val, args,
      RESIN_QUICK_READ_SOME, core);
}

RESINJS_DEFINE_FUNCTION (resinjs_input_stream_read_all)
{
  return resinjs_input_stream_read_with_strategy (ctx, this_val, args,
      RESIN_QUICK_READ_ALL, core);
}

static JSValue
resinjs_input_stream_read_with_strategy (JSContext * ctx,
                                       JSValueConst this_val,
                                       ResinQuickArgs * args,
                                       ResinQuickReadStrategy strategy,
                                       ResinQuickCore * core)
{
  ResinQuickObject * self;
  guint64 size;
  JSValue callback;
  ResinQuickReadOperation * op;

  if (!resin_quick_input_stream_get (ctx, this_val, core, &self))
    return JS_EXCEPTION;

  if (!_resin_quick_args_parse (args, "QF", &size, &callback))
    return JS_EXCEPTION;

  op = _resin_quick_object_operation_new (ResinQuickReadOperation, self, callback,
      resin_quick_read_operation_start, resin_quick_read_operation_dispose);
  op->strategy = strategy;
  op->buffer = g_malloc (size);
  op->buffer_size = size;
  _resin_quick_object_operation_schedule (op);

  return JS_UNDEFINED;
}

static void
resin_quick_read_operation_dispose (ResinQuickReadOperation * self)
{
  g_free (self->buffer);
}

static void
resin_quick_read_operation_start (ResinQuickReadOperation * self)
{
  ResinQuickObjectOperation * op = RESIN_QUICK_OBJECT_OPERATION (self);
  ResinQuickObject * stream = op->object;

  if (self->strategy == RESIN_QUICK_READ_SOME)
  {
    g_input_stream_read_async (stream->handle, self->buffer, self->buffer_size,
        G_PRIORITY_DEFAULT, stream->cancellable,
        (GAsyncReadyCallback) resin_quick_read_operation_finish, self);
  }
  else
  {
    g_assert (self->strategy == RESIN_QUICK_READ_ALL);

    g_input_stream_read_all_async (stream->handle, self->buffer,
        self->buffer_size, G_PRIORITY_DEFAULT, stream->cancellable,
        (GAsyncReadyCallback) resin_quick_read_operation_finish, self);
  }
}

static void
resin_quick_read_operation_finish (GInputStream * stream,
                                 GAsyncResult * result,
                                 ResinQuickReadOperation * self)
{
  ResinQuickObjectOperation * op = RESIN_QUICK_OBJECT_OPERATION (self);
  ResinQuickCore * core = op->core;
  JSContext * ctx = core->ctx;
  gsize bytes_read = 0;
  GError * error = NULL;
  ResinQuickScope scope;
  JSValue argv[2];
  gboolean emit_data;

  if (self->strategy == RESIN_QUICK_READ_SOME)
  {
    gsize n;

    n = g_input_stream_read_finish (stream, result, &error);
    if (n > 0)
      bytes_read = n;
  }
  else
  {
    g_assert (self->strategy == RESIN_QUICK_READ_ALL);

    g_input_stream_read_all_finish (stream, result, &bytes_read, &error);
  }

  _resin_quick_scope_enter (&scope, op->core);

  if (self->strategy == RESIN_QUICK_READ_ALL && bytes_read != self->buffer_size)
  {
    argv[0] = (error != NULL)
        ? _resin_quick_error_new_take_error (ctx, &error, core)
        : _resin_quick_error_new (ctx, "short read", core);
    emit_data = TRUE;
  }
  else if (error == NULL)
  {
    argv[0] = JS_NULL;
    emit_data = TRUE;
  }
  else
  {
    argv[0] = _resin_quick_error_new_take_error (ctx, &error, core);
    emit_data = FALSE;
  }

  if (emit_data)
    argv[1] = JS_NewArrayBufferCopy (ctx, self->buffer, bytes_read);
  else
    argv[1] = JS_NULL;

  _resin_quick_scope_call_void (&scope, op->callback, JS_UNDEFINED,
      G_N_ELEMENTS (argv), argv);

  JS_FreeValue (ctx, argv[0]);
  JS_FreeValue (ctx, argv[1]);

  _resin_quick_scope_leave (&scope);

  _resin_quick_object_operation_finish (op);
}

static gboolean
resin_quick_output_stream_get (JSContext * ctx,
                             JSValueConst val,
                             ResinQuickCore * core,
                             ResinQuickObject ** object)
{
  return _resin_quick_unwrap (ctx, val,
      resinjs_get_parent_module (core)->output_stream_class, core,
      (gpointer *) object);
}

RESINJS_DEFINE_CONSTRUCTOR (resinjs_output_stream_construct)
{
  return _resin_quick_throw_literal (ctx, "not user-instantiable");
}

RESINJS_DEFINE_FUNCTION (resinjs_output_stream_close)
{
  ResinQuickObject * self;
  JSValue callback;
  ResinQuickCloseOutputOperation * op;

  if (!resin_quick_output_stream_get (ctx, this_val, core, &self))
    return JS_EXCEPTION;

  if (!_resin_quick_args_parse (args, "F", &callback))
    return JS_EXCEPTION;

  g_cancellable_cancel (self->cancellable);

  op = _resin_quick_object_operation_new (ResinQuickCloseOutputOperation, self,
      callback, resin_quick_close_output_operation_start, NULL);
  _resin_quick_object_operation_schedule_when_idle (op, NULL);

  return JS_UNDEFINED;
}

static void
resin_quick_close_output_operation_start (ResinQuickCloseOutputOperation * self)
{
  ResinQuickObjectOperation * op = RESIN_QUICK_OBJECT_OPERATION (self);

  g_output_stream_close_async (op->object->handle, G_PRIORITY_DEFAULT, NULL,
      (GAsyncReadyCallback) resin_quick_close_output_operation_finish, self);
}

static void
resin_quick_close_output_operation_finish (GOutputStream * stream,
                                         GAsyncResult * result,
                                         ResinQuickCloseOutputOperation * self)
{
  ResinQuickObjectOperation * op = RESIN_QUICK_OBJECT_OPERATION (self);
  ResinQuickCore * core = op->core;
  JSContext * ctx = core->ctx;
  GError * error = NULL;
  gboolean success;
  ResinQuickScope scope;
  JSValue argv[2];

  success = g_output_stream_close_finish (stream, result, &error);

  _resin_quick_scope_enter (&scope, op->core);

  argv[0] = _resin_quick_error_new_take_error (ctx, &error, core);
  argv[1] = JS_NewBool (ctx, success);

  _resin_quick_scope_call_void (&scope, op->callback, JS_UNDEFINED,
      G_N_ELEMENTS (argv), argv);

  JS_FreeValue (ctx, argv[0]);

  _resin_quick_scope_leave (&scope);

  _resin_quick_object_operation_finish (op);
}

RESINJS_DEFINE_FUNCTION (resinjs_output_stream_write)
{
  return resinjs_output_stream_write_with_strategy (ctx, this_val, args,
      RESIN_QUICK_WRITE_SOME, core);
}

RESINJS_DEFINE_FUNCTION (resinjs_output_stream_write_all)
{
  return resinjs_output_stream_write_with_strategy (ctx, this_val, args,
      RESIN_QUICK_WRITE_ALL, core);
}

RESINJS_DEFINE_FUNCTION (resinjs_output_stream_write_memory_region)
{
  ResinQuickObject * self;
  gconstpointer address;
  gsize length;
  JSValue callback;
  ResinQuickWriteOperation * op;

  if (!resin_quick_output_stream_get (ctx, this_val, core, &self))
    return JS_EXCEPTION;

  if (!_resin_quick_args_parse (args, "pZF", &address, &length, &callback))
    return JS_EXCEPTION;

  op = _resin_quick_object_operation_new (ResinQuickWriteOperation, self, callback,
      resin_quick_write_operation_start, resin_quick_write_operation_dispose);
  op->strategy = RESIN_QUICK_WRITE_ALL;
  op->bytes = g_bytes_new_static (address, length);
  _resin_quick_object_operation_schedule (op);

  return JS_UNDEFINED;
}

static JSValue
resinjs_output_stream_write_with_strategy (JSContext * ctx,
                                         JSValueConst this_val,
                                         ResinQuickArgs * args,
                                         ResinQuickWriteStrategy strategy,
                                         ResinQuickCore * core)
{
  ResinQuickObject * self;
  GBytes * bytes;
  JSValue callback;
  ResinQuickWriteOperation * op;

  if (!resin_quick_output_stream_get (ctx, this_val, core, &self))
    return JS_EXCEPTION;

  if (!_resin_quick_args_parse (args, "BF", &bytes, &callback))
    return JS_EXCEPTION;

  op = _resin_quick_object_operation_new (ResinQuickWriteOperation, self, callback,
      resin_quick_write_operation_start, resin_quick_write_operation_dispose);
  op->strategy = strategy;
  op->bytes = g_bytes_ref (bytes);
  _resin_quick_object_operation_schedule (op);

  return JS_UNDEFINED;
}

static void
resin_quick_write_operation_dispose (ResinQuickWriteOperation * self)
{
  g_bytes_unref (self->bytes);
}

static void
resin_quick_write_operation_start (ResinQuickWriteOperation * self)
{
  ResinQuickObjectOperation * op = RESIN_QUICK_OBJECT_OPERATION (self);
  ResinQuickObject * stream = op->object;

  if (self->strategy == RESIN_QUICK_WRITE_SOME)
  {
    g_output_stream_write_bytes_async (stream->handle, self->bytes,
        G_PRIORITY_DEFAULT, stream->cancellable,
        (GAsyncReadyCallback) resin_quick_write_operation_finish, self);
  }
  else
  {
    gsize size;
    gconstpointer data;

    g_assert (self->strategy == RESIN_QUICK_WRITE_ALL);

    data = g_bytes_get_data (self->bytes, &size);

    g_output_stream_write_all_async (stream->handle, data, size,
        G_PRIORITY_DEFAULT, stream->cancellable,
        (GAsyncReadyCallback) resin_quick_write_operation_finish, self);
  }
}

static void
resin_quick_write_operation_finish (GOutputStream * stream,
                                  GAsyncResult * result,
                                  ResinQuickWriteOperation * self)
{
  ResinQuickObjectOperation * op = RESIN_QUICK_OBJECT_OPERATION (self);
  ResinQuickCore * core = op->core;
  JSContext * ctx = core->ctx;
  gsize bytes_written = 0;
  GError * error = NULL;
  ResinQuickScope scope;
  JSValue argv[2];

  if (self->strategy == RESIN_QUICK_WRITE_SOME)
  {
    gssize n;

    n = g_output_stream_write_bytes_finish (stream, result, &error);
    if (n > 0)
      bytes_written = n;
  }
  else
  {
    g_assert (self->strategy == RESIN_QUICK_WRITE_ALL);

    g_output_stream_write_all_finish (stream, result, &bytes_written, &error);
  }

  _resin_quick_scope_enter (&scope, op->core);

  if (self->strategy == RESIN_QUICK_WRITE_ALL &&
      bytes_written != g_bytes_get_size (self->bytes))
  {
    argv[0] = (error != NULL)
        ? _resin_quick_error_new_take_error (ctx, &error, core)
        : _resin_quick_error_new (ctx, "short write", core);
  }
  else if (error == NULL)
  {
    argv[0] = JS_NULL;
  }
  else
  {
    argv[0] = _resin_quick_error_new_take_error (ctx, &error, core);
  }

  argv[1] = JS_NewInt64 (ctx, bytes_written);

  _resin_quick_scope_call_void (&scope, op->callback, JS_UNDEFINED,
      G_N_ELEMENTS (argv), argv);

  JS_FreeValue (ctx, argv[0]);

  _resin_quick_scope_leave (&scope);

  _resin_quick_object_operation_finish (op);
}

RESINJS_DEFINE_CONSTRUCTOR (resinjs_native_input_stream_construct)
{
  ResinQuickStream * parent;
  JSValue wrapper;
  gpointer handle;
  gboolean auto_close;
  JSValue proto;
  GInputStream * stream;

  parent = resinjs_get_parent_module (core);

  if (!resin_quick_native_stream_ctor_args_parse (args, &handle, &auto_close))
    return JS_EXCEPTION;

  proto = JS_GetProperty (ctx, new_target,
      RESIN_QUICK_CORE_ATOM (core, prototype));
  wrapper = JS_NewObjectProtoClass (ctx, proto,
      parent->native_input_stream_class);
  JS_FreeValue (ctx, proto);
  if (JS_IsException (wrapper))
    return JS_EXCEPTION;

#if defined (HAVE_WINDOWS)
  stream = g_win32_input_stream_new (handle, auto_close);
#elif defined (G_OS_UNIX)
  stream = g_unix_input_stream_new (GPOINTER_TO_INT (handle), auto_close);
#else
  stream = resin_barebone_input_stream_new (handle, auto_close);
#endif

  _resin_quick_object_manager_add (&parent->objects, ctx, wrapper, stream);

  return wrapper;
}

RESINJS_DEFINE_CONSTRUCTOR (resinjs_native_output_stream_construct)
{
  ResinQuickStream * parent;
  JSValue wrapper;
  gpointer handle;
  gboolean auto_close;
  JSValue proto;
  GOutputStream * stream;

  parent = resinjs_get_parent_module (core);

  if (!resin_quick_native_stream_ctor_args_parse (args, &handle, &auto_close))
    return JS_EXCEPTION;

  proto = JS_GetProperty (ctx, new_target,
      RESIN_QUICK_CORE_ATOM (core, prototype));
  wrapper = JS_NewObjectProtoClass (ctx, proto,
      parent->native_output_stream_class);
  JS_FreeValue (ctx, proto);
  if (JS_IsException (wrapper))
    return JS_EXCEPTION;

#if defined (HAVE_WINDOWS)
  stream = g_win32_output_stream_new (handle, auto_close);
#elif defined (G_OS_UNIX)
  stream = g_unix_output_stream_new (GPOINTER_TO_INT (handle), auto_close);
#else
  stream = resin_barebone_output_stream_new (handle, auto_close);
#endif

  _resin_quick_object_manager_add (&parent->objects, ctx, wrapper, stream);

  return wrapper;
}

static gboolean
resin_quick_native_stream_ctor_args_parse (ResinQuickArgs * args,
                                         gpointer * handle,
                                         gboolean * auto_close)
{
  JSValue options = JS_NULL;

  if (resin_quick_native_stream_flavor ()->handle_is_pointer)
  {
    if (!_resin_quick_args_parse (args, "p|O", handle, &options))
      return FALSE;
  }
  else
  {
    gint fd;

    if (!_resin_quick_args_parse (args, "i|O", &fd, &options))
      return FALSE;

    *handle = GINT_TO_POINTER (fd);
  }

  *auto_close = FALSE;
  if (!JS_IsNull (options))
  {
    JSContext * ctx = args->ctx;
    ResinQuickCore * core = args->core;
    JSValue val;
    gboolean valid;

    val = JS_GetProperty (ctx, options, RESIN_QUICK_CORE_ATOM (core, autoClose));
    if (JS_IsException (val))
      return FALSE;
    valid = _resin_quick_boolean_get (ctx, val, auto_close);
    JS_FreeValue (ctx, val);

    if (!valid)
      return FALSE;
  }

  return TRUE;
}
