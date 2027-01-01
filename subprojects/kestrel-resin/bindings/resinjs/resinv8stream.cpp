/*
 * Copyright (C) 2016-2022 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#include "resinv8stream.h"

#include "resinv8macros.h"
#include "resinv8scope.h"

using namespace v8;

#ifdef HAVE_WINDOWS
# include <gio/gwin32inputstream.h>
# include <gio/gwin32outputstream.h>

# define RESIN_NATIVE_INPUT_STREAM "Win32InputStream"
# define RESIN_NATIVE_OUTPUT_STREAM "Win32OutputStream"
# define RESIN_NATIVE_FORMAT "p"
typedef gpointer ResinStreamHandle;
#else
# include <gio/gunixinputstream.h>
# include <gio/gunixoutputstream.h>

# define RESIN_NATIVE_INPUT_STREAM "UnixInputStream"
# define RESIN_NATIVE_OUTPUT_STREAM "UnixOutputStream"
# define RESIN_NATIVE_FORMAT "i"
typedef gint ResinStreamHandle;
#endif

#define RESINJS_MODULE_NAME Stream

struct ResinV8CloseIOStreamOperation
    : public ResinV8ObjectOperation<GIOStream, ResinV8Stream>
{
};

struct ResinV8CloseInputOperation
    : public ResinV8ObjectOperation<GInputStream, ResinV8Stream>
{
};

enum ResinV8ReadStrategy
{
  RESIN_V8_READ_SOME,
  RESIN_V8_READ_ALL
};

struct ResinV8ReadOperation
    : public ResinV8ObjectOperation<GInputStream, ResinV8Stream>
{
  ResinV8ReadStrategy strategy;
  gpointer buffer;
  gsize buffer_size;
};

struct ResinV8CloseOutputOperation
    : public ResinV8ObjectOperation<GOutputStream, ResinV8Stream>
{
};

enum ResinV8WriteStrategy
{
  RESIN_V8_WRITE_SOME,
  RESIN_V8_WRITE_ALL
};

struct ResinV8WriteOperation
    : public ResinV8ObjectOperation<GOutputStream, ResinV8Stream>
{
  ResinV8WriteStrategy strategy;
  GBytes * bytes;
};

RESINJS_DECLARE_CONSTRUCTOR (resinjs_io_stream_construct)
RESINJS_DECLARE_FUNCTION (resinjs_io_stream_close)
static void resin_v8_close_io_stream_operation_start (
    ResinV8CloseIOStreamOperation * self);
static void resin_v8_close_io_stream_operation_finish (GIOStream * stream,
    GAsyncResult * result, ResinV8CloseIOStreamOperation * self);

RESINJS_DECLARE_CONSTRUCTOR (resinjs_input_stream_construct)
RESINJS_DECLARE_FUNCTION (resinjs_input_stream_close)
static void resin_v8_close_input_operation_start (
    ResinV8CloseInputOperation * self);
static void resin_v8_close_input_operation_finish (GInputStream * stream,
    GAsyncResult * result, ResinV8CloseInputOperation * self);
RESINJS_DECLARE_FUNCTION (resinjs_input_stream_read)
RESINJS_DECLARE_FUNCTION (resinjs_input_stream_read_all)
static void resinjs_input_stream_read_with_strategy (ResinV8InputStream * self,
    const ResinV8Args * args, ResinV8ReadStrategy strategy);
static void resin_v8_read_operation_dispose (ResinV8ReadOperation * self);
static void resin_v8_read_operation_start (ResinV8ReadOperation * self);
static void resin_v8_read_operation_finish (GInputStream * stream,
    GAsyncResult * result, ResinV8ReadOperation * self);

RESINJS_DECLARE_CONSTRUCTOR (resinjs_output_stream_construct)
RESINJS_DECLARE_FUNCTION (resinjs_output_stream_close)
static void resin_v8_close_output_operation_start (
    ResinV8CloseOutputOperation * self);
static void resin_v8_close_output_operation_finish (GOutputStream * stream,
    GAsyncResult * result, ResinV8CloseOutputOperation * self);
RESINJS_DECLARE_FUNCTION (resinjs_output_stream_write)
RESINJS_DECLARE_FUNCTION (resinjs_output_stream_write_all)
RESINJS_DECLARE_FUNCTION (resinjs_output_stream_write_memory_region)
static void resinjs_output_stream_write_with_strategy (ResinV8OutputStream * self,
    const ResinV8Args * args, ResinV8WriteStrategy strategy);
static void resin_v8_write_operation_dispose (ResinV8WriteOperation * self);
static void resin_v8_write_operation_start (ResinV8WriteOperation * self);
static void resin_v8_write_operation_finish (GOutputStream * stream,
    GAsyncResult * result, ResinV8WriteOperation * self);

RESINJS_DECLARE_CONSTRUCTOR (resinjs_native_input_stream_construct)

RESINJS_DECLARE_CONSTRUCTOR (resinjs_native_output_stream_construct)

static gboolean resin_v8_native_stream_ctor_args_parse (const ResinV8Args * args,
    ResinStreamHandle * handle, gboolean * auto_close, ResinV8Core * core);

static const ResinV8Function resinjs_io_stream_functions[] =
{
  { "_close", resinjs_io_stream_close },

  { NULL, NULL }
};

static const ResinV8Function resinjs_input_stream_functions[] =
{
  { "_close", resinjs_input_stream_close },
  { "_read", resinjs_input_stream_read },
  { "_readAll", resinjs_input_stream_read_all },

  { NULL, NULL }
};

static const ResinV8Function resinjs_output_stream_functions[] =
{
  { "_close", resinjs_output_stream_close },
  { "_write", resinjs_output_stream_write },
  { "_writeAll", resinjs_output_stream_write_all },
  { "_writeMemoryRegion", resinjs_output_stream_write_memory_region },

  { NULL, NULL }
};

void
_resin_v8_stream_init (ResinV8Stream * self,
                     ResinV8Core * core,
                     Local<ObjectTemplate> scope)
{
  auto isolate = core->isolate;

  self->core = core;

  auto module = External::New (isolate, self, kExternalPointerTypeTagDefault);

  auto io_stream = _resin_v8_create_class ("IOStream",
      resinjs_io_stream_construct, scope, module, isolate);
  _resin_v8_class_add (io_stream, resinjs_io_stream_functions, module, isolate);
  self->io_stream = new Global<FunctionTemplate> (isolate, io_stream);

  auto input_stream = _resin_v8_create_class ("InputStream",
      resinjs_input_stream_construct, scope, module, isolate);
  _resin_v8_class_add (input_stream, resinjs_input_stream_functions, module,
      isolate);
  self->input_stream = new Global<FunctionTemplate> (isolate, input_stream);

  auto output_stream = _resin_v8_create_class ("OutputStream",
      resinjs_output_stream_construct, scope, module, isolate);
  _resin_v8_class_add (output_stream, resinjs_output_stream_functions, module,
      isolate);
  self->output_stream = new Global<FunctionTemplate> (isolate, output_stream);

  auto native_input_stream = _resin_v8_create_class (RESIN_NATIVE_INPUT_STREAM,
      resinjs_native_input_stream_construct, scope, module, isolate);
  native_input_stream->Inherit (input_stream);

  auto native_output_stream = _resin_v8_create_class (RESIN_NATIVE_OUTPUT_STREAM,
      resinjs_native_output_stream_construct, scope, module, isolate);
  native_output_stream->Inherit (output_stream);
}

void
_resin_v8_stream_realize (ResinV8Stream * self)
{
  resin_v8_object_manager_init (&self->objects);
}

void
_resin_v8_stream_flush (ResinV8Stream * self)
{
  resin_v8_object_manager_flush (&self->objects);
}

void
_resin_v8_stream_dispose (ResinV8Stream * self)
{
  resin_v8_object_manager_free (&self->objects);
}

void
_resin_v8_stream_finalize (ResinV8Stream * self)
{
  delete self->io_stream;
  delete self->input_stream;
  delete self->output_stream;
  self->io_stream = nullptr;
  self->input_stream = nullptr;
  self->output_stream = nullptr;
}

RESINJS_DEFINE_CONSTRUCTOR (resinjs_io_stream_construct)
{
  auto context = isolate->GetCurrentContext ();

  GIOStream * stream;
  if (!_resin_v8_args_parse (args, "X", &stream))
    return;

  resin_v8_object_manager_add (&module->objects, wrapper, stream, module);

  {
    auto ctor (Local<FunctionTemplate>::New (isolate, *module->input_stream));
    Local<Value> argv[] = {
      External::New (isolate, g_object_ref (
          g_io_stream_get_input_stream (stream)),
              kExternalPointerTypeTagDefault)
    };
    auto input = ctor->GetFunction (context).ToLocalChecked ()
        ->NewInstance (context, G_N_ELEMENTS (argv), argv).ToLocalChecked ();
    _resin_v8_object_set (wrapper, "input", input, core);
  }

  {
    auto ctor (Local<FunctionTemplate>::New (isolate, *module->output_stream));
    Local<Value> argv[] = {
      External::New (isolate, g_object_ref (
          g_io_stream_get_output_stream (stream)),
              kExternalPointerTypeTagDefault)
    };
    auto output = ctor->GetFunction (context).ToLocalChecked ()
        ->NewInstance (context, G_N_ELEMENTS (argv), argv).ToLocalChecked ();
    _resin_v8_object_set (wrapper, "output", output, core);
  }
}

RESINJS_DEFINE_CLASS_METHOD (resinjs_io_stream_close, ResinV8IOStream)
{
  Local<Function> callback;
  if (!_resin_v8_args_parse (args, "F", &callback))
    return;

  auto op = resin_v8_object_operation_new (self, callback,
      resin_v8_close_io_stream_operation_start);

  auto dependencies = g_ptr_array_sized_new (2);

  auto objects = &module->objects;
  auto stream = self->handle;

  auto input =
      resin_v8_object_manager_lookup<GInputStream, ResinV8Stream> (objects,
          g_io_stream_get_input_stream (stream));
  if (input != NULL)
  {
    g_cancellable_cancel (input->cancellable);
    g_ptr_array_add (dependencies, input);
  }

  auto output =
      resin_v8_object_manager_lookup<GOutputStream, ResinV8Stream> (objects,
          g_io_stream_get_output_stream (stream));
  if (output != NULL)
  {
    g_cancellable_cancel (output->cancellable);
    g_ptr_array_add (dependencies, output);
  }

  g_cancellable_cancel (self->cancellable);

  resin_v8_object_operation_schedule_when_idle (op, dependencies);

  g_ptr_array_unref (dependencies);
}

static void
resin_v8_close_io_stream_operation_start (ResinV8CloseIOStreamOperation * self)
{
  g_io_stream_close_async (self->object->handle, G_PRIORITY_DEFAULT, NULL,
      (GAsyncReadyCallback) resin_v8_close_io_stream_operation_finish, self);
}

static void
resin_v8_close_io_stream_operation_finish (GIOStream * stream,
                                         GAsyncResult * result,
                                         ResinV8CloseIOStreamOperation * self)
{
  GError * error = NULL;
  gboolean success;

  success = g_io_stream_close_finish (stream, result, &error);

  {
    auto core = self->core;
    ScriptScope scope (core->script);
    auto isolate = core->isolate;
    auto context = isolate->GetCurrentContext ();

    auto error_value = _resin_v8_error_new_take_error (isolate, &error);
    auto success_value = success ? True (isolate) : False (isolate);

    Local<Value> argv[] = { error_value, success_value };
    auto callback (Local<Function>::New (isolate, *self->callback));
    auto recv = Undefined (isolate);
    auto res = callback->Call (context, recv, G_N_ELEMENTS (argv), argv);
    _resin_v8_ignore_result (res);
  }

  resin_v8_object_operation_finish (self);
}

RESINJS_DEFINE_CONSTRUCTOR (resinjs_input_stream_construct)
{
  GInputStream * stream;
  if (!_resin_v8_args_parse (args, "X", &stream))
    return;

  resin_v8_object_manager_add (&module->objects, wrapper, stream, module);
}

RESINJS_DEFINE_CLASS_METHOD (resinjs_input_stream_close, ResinV8InputStream)
{
  Local<Function> callback;
  if (!_resin_v8_args_parse (args, "F", &callback))
    return;

  g_cancellable_cancel (self->cancellable);

  auto op = resin_v8_object_operation_new (self, callback,
      resin_v8_close_input_operation_start);
  resin_v8_object_operation_schedule_when_idle (op);
}

static void
resin_v8_close_input_operation_start (ResinV8CloseInputOperation * self)
{
  g_input_stream_close_async (self->object->handle, G_PRIORITY_DEFAULT, NULL,
      (GAsyncReadyCallback) resin_v8_close_input_operation_finish, self);
}

static void
resin_v8_close_input_operation_finish (GInputStream * stream,
                                     GAsyncResult * result,
                                     ResinV8CloseInputOperation * self)
{
  GError * error = NULL;
  gboolean success;

  success = g_input_stream_close_finish (stream, result, &error);

  {
    auto core = self->core;
    ScriptScope scope (core->script);
    auto isolate = core->isolate;
    auto context = isolate->GetCurrentContext ();

    Local<Value> error_value = _resin_v8_error_new_take_error (isolate, &error);
    auto success_value = success ? True (isolate) : False (isolate);

    Local<Value> argv[] = { error_value, success_value };
    auto callback (Local<Function>::New (isolate, *self->callback));
    auto recv = Undefined (isolate);
    auto res = callback->Call (context, recv, G_N_ELEMENTS (argv), argv);
    _resin_v8_ignore_result (res);
  }

  resin_v8_object_operation_finish (self);
}

RESINJS_DEFINE_CLASS_METHOD (resinjs_input_stream_read, ResinV8InputStream)
{
  resinjs_input_stream_read_with_strategy (self, args, RESIN_V8_READ_SOME);
}

RESINJS_DEFINE_CLASS_METHOD (resinjs_input_stream_read_all, ResinV8InputStream)
{
  resinjs_input_stream_read_with_strategy (self, args, RESIN_V8_READ_ALL);
}

static void
resinjs_input_stream_read_with_strategy (ResinV8InputStream * self,
                                       const ResinV8Args * args,
                                       ResinV8ReadStrategy strategy)
{
  guint64 size;
  Local<Function> callback;
  if (!_resin_v8_args_parse (args, "QF", &size, &callback))
    return;

  auto op = resin_v8_object_operation_new (self, callback,
      resin_v8_read_operation_start, resin_v8_read_operation_dispose);
  op->strategy = strategy;
  op->buffer = g_malloc (size);
  op->buffer_size = size;
  resin_v8_object_operation_schedule (op);
}

static void
resin_v8_read_operation_dispose (ResinV8ReadOperation * self)
{
  g_free (self->buffer);
}

static void
resin_v8_read_operation_start (ResinV8ReadOperation * self)
{
  auto stream = self->object;

  if (self->strategy == RESIN_V8_READ_SOME)
  {
    g_input_stream_read_async (stream->handle, self->buffer, self->buffer_size,
        G_PRIORITY_DEFAULT, stream->cancellable,
        (GAsyncReadyCallback) resin_v8_read_operation_finish, self);
  }
  else
  {
    g_assert (self->strategy == RESIN_V8_READ_ALL);

    g_input_stream_read_all_async (stream->handle, self->buffer,
        self->buffer_size, G_PRIORITY_DEFAULT, stream->cancellable,
        (GAsyncReadyCallback) resin_v8_read_operation_finish, self);
  }
}

static void
resin_v8_read_operation_finish (GInputStream * stream,
                              GAsyncResult * result,
                              ResinV8ReadOperation * self)
{
  gsize bytes_read = 0;
  GError * error = NULL;

  if (self->strategy == RESIN_V8_READ_SOME)
  {
    gsize n;

    n = g_input_stream_read_finish (stream, result, &error);
    if (n > 0)
      bytes_read = n;
  }
  else
  {
    g_assert (self->strategy == RESIN_V8_READ_ALL);

    g_input_stream_read_all_finish (stream, result, &bytes_read, &error);
  }

  {
    auto core = self->core;
    ScriptScope scope (core->script);
    auto isolate = core->isolate;
    auto context = isolate->GetCurrentContext ();

    Local<Value> error_value, data_value;
    if (self->strategy == RESIN_V8_READ_ALL && bytes_read != self->buffer_size)
    {
      if (error != NULL)
      {
        error_value = _resin_v8_error_new_take_error (isolate, &error);
      }
      else
      {
        error_value = Exception::Error (
            String::NewFromUtf8 (isolate, "short read").ToLocalChecked ());
      }
      data_value = _resin_v8_array_buffer_new_take (isolate,
          g_steal_pointer (&self->buffer), bytes_read);
    }
    else if (error == NULL)
    {
      error_value = Null (isolate);
      data_value = _resin_v8_array_buffer_new_take (isolate,
          g_steal_pointer (&self->buffer), bytes_read);
    }
    else
    {
      error_value = _resin_v8_error_new_take_error (isolate, &error);
      data_value = Null (isolate);
    }

    Local<Value> argv[] = { error_value, data_value };
    auto callback (Local<Function>::New (isolate, *self->callback));
    auto recv = Undefined (isolate);
    auto res = callback->Call (context, recv, G_N_ELEMENTS (argv), argv);
    _resin_v8_ignore_result (res);
  }

  resin_v8_object_operation_finish (self);
}

RESINJS_DEFINE_CONSTRUCTOR (resinjs_output_stream_construct)
{
  GOutputStream * stream;
  if (!_resin_v8_args_parse (args, "X", &stream))
    return;

  resin_v8_object_manager_add (&module->objects, wrapper, stream, module);
}

RESINJS_DEFINE_CLASS_METHOD (resinjs_output_stream_close, ResinV8OutputStream)
{
  Local<Function> callback;
  if (!_resin_v8_args_parse (args, "F", &callback))
    return;

  g_cancellable_cancel (self->cancellable);

  auto op = resin_v8_object_operation_new (self, callback,
      resin_v8_close_output_operation_start);
  resin_v8_object_operation_schedule_when_idle (op);
}

static void
resin_v8_close_output_operation_start (ResinV8CloseOutputOperation * self)
{
  g_output_stream_close_async (self->object->handle, G_PRIORITY_DEFAULT, NULL,
      (GAsyncReadyCallback) resin_v8_close_output_operation_finish, self);
}

static void
resin_v8_close_output_operation_finish (GOutputStream * stream,
                                      GAsyncResult * result,
                                      ResinV8CloseOutputOperation * self)
{
  GError * error = NULL;
  gboolean success;

  success = g_output_stream_close_finish (stream, result, &error);

  {
    auto core = self->core;
    ScriptScope scope (core->script);
    auto isolate = core->isolate;
    auto context = isolate->GetCurrentContext ();

    auto error_value = _resin_v8_error_new_take_error (isolate, &error);
    auto success_value = success ? True (isolate) : False (isolate);

    Local<Value> argv[] = { error_value, success_value };
    auto callback (Local<Function>::New (isolate, *self->callback));
    auto recv = Undefined (isolate);
    auto res = callback->Call (context, recv, G_N_ELEMENTS (argv), argv);
    _resin_v8_ignore_result (res);
  }

  resin_v8_object_operation_finish (self);
}

RESINJS_DEFINE_CLASS_METHOD (resinjs_output_stream_write, ResinV8OutputStream)
{
  resinjs_output_stream_write_with_strategy (self, args, RESIN_V8_WRITE_SOME);
}

RESINJS_DEFINE_CLASS_METHOD (resinjs_output_stream_write_all, ResinV8OutputStream)
{
  resinjs_output_stream_write_with_strategy (self, args, RESIN_V8_WRITE_ALL);
}

RESINJS_DEFINE_CLASS_METHOD (resinjs_output_stream_write_memory_region,
    ResinV8OutputStream)
{
  gconstpointer address;
  gsize length;
  Local<Function> callback;
  if (!_resin_v8_args_parse (args, "pZF", &address, &length, &callback))
    return;

  auto op = resin_v8_object_operation_new (self, callback,
      resin_v8_write_operation_start, resin_v8_write_operation_dispose);
  op->strategy = RESIN_V8_WRITE_ALL;
  op->bytes = g_bytes_new_static (address, length);
  resin_v8_object_operation_schedule (op);
}

static void
resinjs_output_stream_write_with_strategy (ResinV8OutputStream * self,
                                         const ResinV8Args * args,
                                         ResinV8WriteStrategy strategy)
{
  GBytes * bytes;
  Local<Function> callback;
  if (!_resin_v8_args_parse (args, "BF", &bytes, &callback))
    return;

  auto op = resin_v8_object_operation_new (self, callback,
      resin_v8_write_operation_start, resin_v8_write_operation_dispose);
  op->strategy = strategy;
  op->bytes = bytes;
  resin_v8_object_operation_schedule (op);
}

static void
resin_v8_write_operation_dispose (ResinV8WriteOperation * self)
{
  g_bytes_unref (self->bytes);
}

static void
resin_v8_write_operation_start (ResinV8WriteOperation * self)
{
  auto stream = self->object;

  if (self->strategy == RESIN_V8_WRITE_SOME)
  {
    g_output_stream_write_bytes_async (stream->handle, self->bytes,
        G_PRIORITY_DEFAULT, stream->cancellable,
        (GAsyncReadyCallback) resin_v8_write_operation_finish, self);
  }
  else
  {
    g_assert (self->strategy == RESIN_V8_WRITE_ALL);

    gsize size;
    gconstpointer data = g_bytes_get_data (self->bytes, &size);

    g_output_stream_write_all_async (stream->handle, data, size,
        G_PRIORITY_DEFAULT, stream->cancellable,
        (GAsyncReadyCallback) resin_v8_write_operation_finish, self);
  }
}

static void
resin_v8_write_operation_finish (GOutputStream * stream,
                               GAsyncResult * result,
                               ResinV8WriteOperation * self)
{
  gsize bytes_written = 0;
  GError * error = NULL;

  if (self->strategy == RESIN_V8_WRITE_SOME)
  {
    gssize n;

    n = g_output_stream_write_bytes_finish (stream, result, &error);
    if (n > 0)
      bytes_written = n;
  }
  else
  {
    g_assert (self->strategy == RESIN_V8_WRITE_ALL);

    g_output_stream_write_all_finish (stream, result, &bytes_written, &error);
  }

  {
    auto core = self->core;
    ScriptScope scope (core->script);
    auto isolate = core->isolate;
    auto context = isolate->GetCurrentContext ();

    Local<Value> error_value;
    auto size_value = Integer::NewFromUnsigned (isolate, bytes_written);
    if (self->strategy == RESIN_V8_WRITE_ALL &&
        bytes_written != g_bytes_get_size (self->bytes))
    {
      if (error != NULL)
      {
        error_value = _resin_v8_error_new_take_error (isolate, &error);
      }
      else
      {
        error_value = Exception::Error (
            String::NewFromUtf8 (isolate, "short write").ToLocalChecked ());
      }
    }
    else
    {
      error_value = _resin_v8_error_new_take_error (isolate, &error);
    }

    Local<Value> argv[] = { error_value, size_value };
    auto callback (Local<Function>::New (isolate, *self->callback));
    auto recv = Undefined (isolate);
    auto res = callback->Call (context, recv, G_N_ELEMENTS (argv), argv);
    _resin_v8_ignore_result (res);
  }

  resin_v8_object_operation_finish (self);
}

RESINJS_DEFINE_CONSTRUCTOR (resinjs_native_input_stream_construct)
{
  if (!info.IsConstructCall ())
  {
    _resin_v8_throw_ascii_literal (isolate, "use `new " RESIN_NATIVE_INPUT_STREAM
        "()` to create a new instance");
    return;
  }

  ResinStreamHandle handle;
  gboolean auto_close;
  if (!resin_v8_native_stream_ctor_args_parse (args, &handle, &auto_close, core))
    return;

#ifdef HAVE_WINDOWS
  auto stream = g_win32_input_stream_new (handle, auto_close);
#else
  auto stream = g_unix_input_stream_new (handle, auto_close);
#endif

  auto context = isolate->GetCurrentContext ();
  auto base_ctor (Local<FunctionTemplate>::New (isolate,
      *module->input_stream));
  Local<Value> argv[] = { External::New (isolate, stream,
      kExternalPointerTypeTagDefault) };
  base_ctor->GetFunction (context).ToLocalChecked ()
      ->Call (context, wrapper, G_N_ELEMENTS (argv), argv).ToLocalChecked ();
}

RESINJS_DEFINE_CONSTRUCTOR (resinjs_native_output_stream_construct)
{
  if (!info.IsConstructCall ())
  {
    _resin_v8_throw_ascii_literal (isolate, "use `new " RESIN_NATIVE_OUTPUT_STREAM
        "()` to create a new instance");
    return;
  }

  ResinStreamHandle handle;
  gboolean auto_close;
  if (!resin_v8_native_stream_ctor_args_parse (args, &handle, &auto_close, core))
    return;

#ifdef HAVE_WINDOWS
  auto stream = g_win32_output_stream_new (handle, auto_close);
#else
  auto stream = g_unix_output_stream_new (handle, auto_close);
#endif

  auto context = isolate->GetCurrentContext ();
  auto base_ctor (Local<FunctionTemplate>::New (isolate,
      *module->output_stream));
  Local<Value> argv[] = { External::New (isolate, stream,
      kExternalPointerTypeTagDefault) };
  base_ctor->GetFunction (context).ToLocalChecked ()
      ->Call (context, wrapper, G_N_ELEMENTS (argv), argv).ToLocalChecked ();
}

static gboolean
resin_v8_native_stream_ctor_args_parse (const ResinV8Args * args,
                                      ResinStreamHandle * handle,
                                      gboolean * auto_close,
                                      ResinV8Core * core)
{
  Local<Object> options;
  if (!_resin_v8_args_parse (args, RESIN_NATIVE_FORMAT "|O", handle, &options))
    return FALSE;

  *auto_close = FALSE;
  if (!options.IsEmpty ())
  {
    auto isolate = core->isolate;
    auto context = isolate->GetCurrentContext ();

    auto auto_close_key = _resin_v8_string_new_ascii (isolate, "autoClose");
    Local<Value> value;
    if (options->Get (context, auto_close_key).ToLocal (&value) &&
        value->IsBoolean ())
    {
      *auto_close = value.As<Boolean> ()->BooleanValue (isolate);
    }
  }

  return TRUE;
}
