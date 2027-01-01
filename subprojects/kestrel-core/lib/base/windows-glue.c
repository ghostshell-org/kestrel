#include "kestrel-base.h"

#include <windows.h>

#define KESTREL_TYPE_WINDOWS_HANDLE_STREAM (kestrel_windows_handle_stream_get_type ())
#define KESTREL_TYPE_WINDOWS_HANDLE_INPUT_STREAM (kestrel_windows_handle_input_stream_get_type ())
#define KESTREL_TYPE_WINDOWS_HANDLE_OUTPUT_STREAM (kestrel_windows_handle_output_stream_get_type ())

#define KESTREL_WINDOWS_HANDLE_STREAM(o) ((KestrelWindowsHandleStream *) (o))
#define KESTREL_WINDOWS_HANDLE_INPUT_STREAM(o) ((KestrelWindowsHandleInputStream *) (o))
#define KESTREL_WINDOWS_HANDLE_OUTPUT_STREAM(o) ((KestrelWindowsHandleOutputStream *) (o))

typedef struct _KestrelWindowsHandleStream KestrelWindowsHandleStream;
typedef struct _KestrelWindowsHandleStreamClass KestrelWindowsHandleStreamClass;
typedef struct _KestrelWindowsHandleInputStream KestrelWindowsHandleInputStream;
typedef struct _KestrelWindowsHandleInputStreamClass KestrelWindowsHandleInputStreamClass;
typedef struct _KestrelWindowsHandleOutputStream KestrelWindowsHandleOutputStream;
typedef struct _KestrelWindowsHandleOutputStreamClass KestrelWindowsHandleOutputStreamClass;

struct _KestrelWindowsHandleStream
{
  GIOStream parent;

  HANDLE handle;
  HANDLE read_complete;
  HANDLE read_cancel;
  HANDLE write_complete;
  HANDLE write_cancel;

  GInputStream * input;
  GOutputStream * output;
};

struct _KestrelWindowsHandleStreamClass
{
  GIOStreamClass parent_class;
};

struct _KestrelWindowsHandleInputStream
{
  GInputStream parent;

  KestrelWindowsHandleStream * stream;
};

struct _KestrelWindowsHandleInputStreamClass
{
  GInputStreamClass parent_class;
};

struct _KestrelWindowsHandleOutputStream
{
  GOutputStream parent;

  KestrelWindowsHandleStream * stream;
};

struct _KestrelWindowsHandleOutputStreamClass
{
  GOutputStreamClass parent_class;
};

static GIOStream * kestrel_windows_handle_stream_new (HANDLE handle);

static void kestrel_windows_handle_stream_finalize (GObject * object);
static GInputStream * kestrel_windows_handle_stream_get_input_stream (GIOStream * stream);
static GOutputStream * kestrel_windows_handle_stream_get_output_stream (GIOStream * stream);
static gboolean kestrel_windows_handle_stream_close_fn (GIOStream * stream, GCancellable * cancellable, GError ** error);

static gssize kestrel_windows_handle_input_stream_read (GInputStream * base, void * buffer, gsize count,
    GCancellable * cancellable, GError ** error);
static gboolean kestrel_windows_handle_input_stream_close (GInputStream * base, GCancellable * cancellable, GError ** error);

static gssize kestrel_windows_handle_output_stream_write (GOutputStream * base, const void * buffer, gsize count,
    GCancellable * cancellable, GError ** error);
static gboolean kestrel_windows_handle_output_stream_close (GOutputStream * base, GCancellable * cancellable,
    GError ** error);

static gboolean kestrel_windows_handle_stream_await (KestrelWindowsHandleStream * self, HANDLE complete, HANDLE cancel,
    GCancellable * cancellable, GError ** error);
static void kestrel_windows_handle_stream_on_cancel (GCancellable * cancellable, gpointer user_data);

G_DEFINE_TYPE (KestrelWindowsHandleStream, kestrel_windows_handle_stream, G_TYPE_IO_STREAM)
G_DEFINE_TYPE (KestrelWindowsHandleInputStream, kestrel_windows_handle_input_stream, G_TYPE_INPUT_STREAM)
G_DEFINE_TYPE (KestrelWindowsHandleOutputStream, kestrel_windows_handle_output_stream, G_TYPE_OUTPUT_STREAM)

GIOStream *
kestrel_windows_named_pipe_open_client (const gchar * path, GError ** error)
{
  HANDLE handle;
  WCHAR * path_utf16;
  DWORD last_error;

  path_utf16 = (WCHAR *) g_utf8_to_utf16 (path, -1, NULL, NULL, NULL);
  if (path_utf16 == NULL)
    goto invalid_path;

  handle = CreateFileW (path_utf16,
      GENERIC_READ | GENERIC_WRITE,
      0,
      NULL,
      OPEN_EXISTING,
      FILE_FLAG_OVERLAPPED,
      NULL);
  last_error = GetLastError ();
  g_free (path_utf16);

  if (handle == INVALID_HANDLE_VALUE)
    goto cannot_open;

  return kestrel_windows_handle_stream_new (handle);

invalid_path:
  {
    g_set_error (error, G_IO_ERROR, G_IO_ERROR_INVALID_ARGUMENT, "Invalid pipe path");
    return NULL;
  }
cannot_open:
  {
    g_set_error (error,
        G_IO_ERROR,
        g_io_error_from_win32_error (last_error),
        "Unable to open %s (CreateFile returned 0x%08lx)",
        path, last_error);
    return NULL;
  }
}

static GIOStream *
kestrel_windows_handle_stream_new (HANDLE handle)
{
  KestrelWindowsHandleStream * stream;
  KestrelWindowsHandleInputStream * input;
  KestrelWindowsHandleOutputStream * output;

  stream = g_object_new (KESTREL_TYPE_WINDOWS_HANDLE_STREAM, NULL);
  stream->handle = handle;
  stream->read_complete = CreateEvent (NULL, TRUE, FALSE, NULL);
  stream->read_cancel = CreateEvent (NULL, TRUE, FALSE, NULL);
  stream->write_complete = CreateEvent (NULL, TRUE, FALSE, NULL);
  stream->write_cancel = CreateEvent (NULL, TRUE, FALSE, NULL);

  input = g_object_new (KESTREL_TYPE_WINDOWS_HANDLE_INPUT_STREAM, NULL);
  input->stream = stream;
  stream->input = G_INPUT_STREAM (input);

  output = g_object_new (KESTREL_TYPE_WINDOWS_HANDLE_OUTPUT_STREAM, NULL);
  output->stream = stream;
  stream->output = G_OUTPUT_STREAM (output);

  return G_IO_STREAM (stream);
}

static void
kestrel_windows_handle_stream_class_init (KestrelWindowsHandleStreamClass * klass)
{
  GObjectClass * object_class = G_OBJECT_CLASS (klass);
  GIOStreamClass * stream_class = G_IO_STREAM_CLASS (klass);

  object_class->finalize = kestrel_windows_handle_stream_finalize;

  stream_class->get_input_stream = kestrel_windows_handle_stream_get_input_stream;
  stream_class->get_output_stream = kestrel_windows_handle_stream_get_output_stream;
  stream_class->close_fn = kestrel_windows_handle_stream_close_fn;
}

static void
kestrel_windows_handle_stream_init (KestrelWindowsHandleStream * self)
{
  self->handle = INVALID_HANDLE_VALUE;
}

static void
kestrel_windows_handle_stream_finalize (GObject * object)
{
  KestrelWindowsHandleStream * self = KESTREL_WINDOWS_HANDLE_STREAM (object);

  g_clear_object (&self->input);
  g_clear_object (&self->output);

  CloseHandle (self->read_complete);
  CloseHandle (self->read_cancel);
  CloseHandle (self->write_complete);
  CloseHandle (self->write_cancel);

  if (self->handle != INVALID_HANDLE_VALUE)
    CloseHandle (self->handle);

  G_OBJECT_CLASS (kestrel_windows_handle_stream_parent_class)->finalize (object);
}

static GInputStream *
kestrel_windows_handle_stream_get_input_stream (GIOStream * stream)
{
  return KESTREL_WINDOWS_HANDLE_STREAM (stream)->input;
}

static GOutputStream *
kestrel_windows_handle_stream_get_output_stream (GIOStream * stream)
{
  return KESTREL_WINDOWS_HANDLE_STREAM (stream)->output;
}

static gboolean
kestrel_windows_handle_stream_close_fn (GIOStream * stream, GCancellable * cancellable, GError ** error)
{
  KestrelWindowsHandleStream * self = KESTREL_WINDOWS_HANDLE_STREAM (stream);

  SetEvent (self->read_cancel);
  SetEvent (self->write_cancel);

  if (self->handle != INVALID_HANDLE_VALUE)
  {
    CancelIo (self->handle);
    CloseHandle (self->handle);
    self->handle = INVALID_HANDLE_VALUE;
  }

  return TRUE;
}

static void
kestrel_windows_handle_input_stream_class_init (KestrelWindowsHandleInputStreamClass * klass)
{
  GInputStreamClass * stream_class = G_INPUT_STREAM_CLASS (klass);

  stream_class->read_fn = kestrel_windows_handle_input_stream_read;
  stream_class->close_fn = kestrel_windows_handle_input_stream_close;
}

static void
kestrel_windows_handle_input_stream_init (KestrelWindowsHandleInputStream * self)
{
}

static gssize
kestrel_windows_handle_input_stream_read (GInputStream * base, void * buffer, gsize count, GCancellable * cancellable,
    GError ** error)
{
  KestrelWindowsHandleStream * stream = KESTREL_WINDOWS_HANDLE_INPUT_STREAM (base)->stream;
  OVERLAPPED overlapped = { 0, };
  DWORD bytes_transferred, last_error;

  if (stream->handle == INVALID_HANDLE_VALUE)
    return 0;

  overlapped.hEvent = stream->read_complete;
  if (!ReadFile (stream->handle, buffer, count, NULL, &overlapped) && GetLastError () != ERROR_IO_PENDING)
    goto failure;

  if (!kestrel_windows_handle_stream_await (stream, stream->read_complete, stream->read_cancel, cancellable, error))
    return -1;

  if (!GetOverlappedResult (stream->handle, &overlapped, &bytes_transferred, FALSE))
    goto failure;

  return bytes_transferred;

failure:
  {
    last_error = GetLastError ();
    if (last_error == ERROR_BROKEN_PIPE || last_error == ERROR_PIPE_NOT_CONNECTED)
      return 0;
    g_set_error (error,
        G_IO_ERROR,
        g_io_error_from_win32_error (last_error),
        "Error reading from pipe");
    return -1;
  }
}

static gboolean
kestrel_windows_handle_input_stream_close (GInputStream * base, GCancellable * cancellable, GError ** error)
{
  return TRUE;
}

static void
kestrel_windows_handle_output_stream_class_init (KestrelWindowsHandleOutputStreamClass * klass)
{
  GOutputStreamClass * stream_class = G_OUTPUT_STREAM_CLASS (klass);

  stream_class->write_fn = kestrel_windows_handle_output_stream_write;
  stream_class->close_fn = kestrel_windows_handle_output_stream_close;
}

static void
kestrel_windows_handle_output_stream_init (KestrelWindowsHandleOutputStream * self)
{
}

static gssize
kestrel_windows_handle_output_stream_write (GOutputStream * base, const void * buffer, gsize count,
    GCancellable * cancellable, GError ** error)
{
  KestrelWindowsHandleStream * stream = KESTREL_WINDOWS_HANDLE_OUTPUT_STREAM (base)->stream;
  OVERLAPPED overlapped = { 0, };
  DWORD bytes_transferred, last_error;

  if (stream->handle == INVALID_HANDLE_VALUE)
    goto closed;

  overlapped.hEvent = stream->write_complete;
  if (!WriteFile (stream->handle, buffer, count, NULL, &overlapped) && GetLastError () != ERROR_IO_PENDING)
    goto failure;

  if (!kestrel_windows_handle_stream_await (stream, stream->write_complete, stream->write_cancel, cancellable, error))
    return -1;

  if (!GetOverlappedResult (stream->handle, &overlapped, &bytes_transferred, FALSE))
    goto failure;

  return bytes_transferred;

closed:
  {
    g_set_error (error, G_IO_ERROR, G_IO_ERROR_CLOSED, "Pipe is closed");
    return -1;
  }
failure:
  {
    last_error = GetLastError ();
    g_set_error (error,
        G_IO_ERROR,
        g_io_error_from_win32_error (last_error),
        "Error writing to pipe");
    return -1;
  }
}

static gboolean
kestrel_windows_handle_output_stream_close (GOutputStream * base, GCancellable * cancellable, GError ** error)
{
  return TRUE;
}

static gboolean
kestrel_windows_handle_stream_await (KestrelWindowsHandleStream * self, HANDLE complete, HANDLE cancel,
    GCancellable * cancellable, GError ** error)
{
  gulong handler_id = 0;
  HANDLE events[2];

  if (cancellable != NULL)
    handler_id = g_cancellable_connect (cancellable, G_CALLBACK (kestrel_windows_handle_stream_on_cancel), cancel, NULL);

  events[0] = complete;
  events[1] = cancel;
  WaitForMultipleObjects (G_N_ELEMENTS (events), events, FALSE, INFINITE);

  if (cancellable != NULL)
  {
    g_cancellable_disconnect (cancellable, handler_id);
    if (g_cancellable_set_error_if_cancelled (cancellable, error))
    {
      CancelIo (self->handle);
      return FALSE;
    }
  }

  if (WaitForSingleObject (cancel, 0) == WAIT_OBJECT_0)
  {
    g_set_error (error, G_IO_ERROR, G_IO_ERROR_CLOSED, "Pipe is closed");
    return FALSE;
  }

  return TRUE;
}

static void
kestrel_windows_handle_stream_on_cancel (GCancellable * cancellable, gpointer user_data)
{
  HANDLE cancel = (HANDLE) user_data;

  SetEvent (cancel);
}
