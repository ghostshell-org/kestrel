/*
 * Copyright (C) 2026 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#include "resin/resinbarebone.h"

#define RESIN_TYPE_BAREBONE_INPUT_STREAM (resin_barebone_input_stream_get_type ())
#define RESIN_TYPE_BAREBONE_OUTPUT_STREAM (resin_barebone_output_stream_get_type ())

G_DECLARE_FINAL_TYPE (ResinBareboneInputStream, resin_barebone_input_stream, RESIN,
    BAREBONE_INPUT_STREAM, GInputStream)
G_DECLARE_FINAL_TYPE (ResinBareboneOutputStream, resin_barebone_output_stream,
    RESIN, BAREBONE_OUTPUT_STREAM, GOutputStream)

typedef struct _ResinBareboneHandleSource ResinBareboneHandleSource;

struct _ResinBareboneInputStream
{
  GInputStream parent;

  gpointer handle;
  gboolean close_handle;
};

struct _ResinBareboneOutputStream
{
  GOutputStream parent;

  gpointer handle;
  gboolean close_handle;
};

struct _ResinBareboneHandleSource
{
  GSource source;

  GPollFD handle;
};

static void resin_barebone_input_stream_pollable_iface_init (gpointer g_iface,
    gpointer iface_data);
static gssize resin_barebone_input_stream_read (GInputStream * stream,
    void * buffer, gsize count, GCancellable * cancellable, GError ** error);
static gboolean resin_barebone_input_stream_close (GInputStream * stream,
    GCancellable * cancellable, GError ** error);
static gboolean resin_barebone_input_stream_is_readable (
    GPollableInputStream * stream);
static GSource * resin_barebone_input_stream_create_source (
    GPollableInputStream * stream, GCancellable * cancellable);

static void resin_barebone_output_stream_pollable_iface_init (gpointer g_iface,
    gpointer iface_data);
static gssize resin_barebone_output_stream_write (GOutputStream * stream,
    const void * buffer, gsize count, GCancellable * cancellable,
    GError ** error);
static gboolean resin_barebone_output_stream_close (GOutputStream * stream,
    GCancellable * cancellable, GError ** error);
static gboolean resin_barebone_output_stream_is_writable (
    GPollableOutputStream * stream);
static GSource * resin_barebone_output_stream_create_source (
    GPollableOutputStream * stream, GCancellable * cancellable);

static gboolean resin_barebone_handle_is_ready (gpointer handle,
    GIOCondition condition);
static GSource * resin_barebone_pollable_source_new (gpointer stream,
    gpointer handle, GIOCondition condition, GCancellable * cancellable);
static gboolean resin_barebone_keep_cancellable_source (
    GCancellable * cancellable, gpointer user_data);
static GSource * resin_barebone_handle_source_new (gpointer handle,
    GIOCondition condition);
static gboolean resin_barebone_handle_source_check (GSource * source);
static gboolean resin_barebone_handle_source_dispatch (GSource * source,
    GSourceFunc callback, gpointer user_data);

G_DEFINE_TYPE_EXTENDED (ResinBareboneInputStream,
                        resin_barebone_input_stream,
                        G_TYPE_INPUT_STREAM,
                        0,
                        G_IMPLEMENT_INTERFACE (G_TYPE_POLLABLE_INPUT_STREAM,
                            resin_barebone_input_stream_pollable_iface_init))

G_DEFINE_TYPE_EXTENDED (ResinBareboneOutputStream,
                        resin_barebone_output_stream,
                        G_TYPE_OUTPUT_STREAM,
                        0,
                        G_IMPLEMENT_INTERFACE (G_TYPE_POLLABLE_OUTPUT_STREAM,
                            resin_barebone_output_stream_pollable_iface_init))

static GSourceFuncs resin_barebone_handle_source_funcs =
{
  NULL,
  resin_barebone_handle_source_check,
  resin_barebone_handle_source_dispatch,
  NULL,
  NULL,
  NULL
};

GInputStream *
resin_barebone_input_stream_new (gpointer handle,
                               gboolean close_handle)
{
  ResinBareboneInputStream * stream;

  stream = g_object_new (RESIN_TYPE_BAREBONE_INPUT_STREAM, NULL);
  stream->handle = handle;
  stream->close_handle = close_handle;

  return G_INPUT_STREAM (stream);
}

static void
resin_barebone_input_stream_class_init (ResinBareboneInputStreamClass * klass)
{
  GInputStreamClass * stream_class = G_INPUT_STREAM_CLASS (klass);

  stream_class->read_fn = resin_barebone_input_stream_read;
  stream_class->close_fn = resin_barebone_input_stream_close;
}

static void
resin_barebone_input_stream_pollable_iface_init (gpointer g_iface,
                                               gpointer iface_data)
{
  GPollableInputStreamInterface * iface = g_iface;

  iface->is_readable = resin_barebone_input_stream_is_readable;
  iface->create_source = resin_barebone_input_stream_create_source;
}

static void
resin_barebone_input_stream_init (ResinBareboneInputStream * self)
{
}

static gssize
resin_barebone_input_stream_read (GInputStream * stream,
                                void * buffer,
                                gsize count,
                                GCancellable * cancellable,
                                GError ** error)
{
  ResinBareboneInputStream * self = RESIN_BAREBONE_INPUT_STREAM (stream);

  return resin_barebone_query_stream_ops ()->read (self->handle, buffer, count,
      error);
}

static gboolean
resin_barebone_input_stream_close (GInputStream * stream,
                                 GCancellable * cancellable,
                                 GError ** error)
{
  ResinBareboneInputStream * self = RESIN_BAREBONE_INPUT_STREAM (stream);

  if (!self->close_handle)
    return TRUE;

  return resin_barebone_query_stream_ops ()->close (self->handle, error);
}

static gboolean
resin_barebone_input_stream_is_readable (GPollableInputStream * stream)
{
  ResinBareboneInputStream * self = RESIN_BAREBONE_INPUT_STREAM (stream);

  return resin_barebone_handle_is_ready (self->handle, G_IO_IN);
}

static GSource *
resin_barebone_input_stream_create_source (GPollableInputStream * stream,
                                         GCancellable * cancellable)
{
  ResinBareboneInputStream * self = RESIN_BAREBONE_INPUT_STREAM (stream);

  return resin_barebone_pollable_source_new (stream, self->handle, G_IO_IN,
      cancellable);
}

GOutputStream *
resin_barebone_output_stream_new (gpointer handle,
                                gboolean close_handle)
{
  ResinBareboneOutputStream * stream;

  stream = g_object_new (RESIN_TYPE_BAREBONE_OUTPUT_STREAM, NULL);
  stream->handle = handle;
  stream->close_handle = close_handle;

  return G_OUTPUT_STREAM (stream);
}

static void
resin_barebone_output_stream_class_init (ResinBareboneOutputStreamClass * klass)
{
  GOutputStreamClass * stream_class = G_OUTPUT_STREAM_CLASS (klass);

  stream_class->write_fn = resin_barebone_output_stream_write;
  stream_class->close_fn = resin_barebone_output_stream_close;
}

static void
resin_barebone_output_stream_pollable_iface_init (gpointer g_iface,
                                                gpointer iface_data)
{
  GPollableOutputStreamInterface * iface = g_iface;

  iface->is_writable = resin_barebone_output_stream_is_writable;
  iface->create_source = resin_barebone_output_stream_create_source;
}

static void
resin_barebone_output_stream_init (ResinBareboneOutputStream * self)
{
}

static gssize
resin_barebone_output_stream_write (GOutputStream * stream,
                                  const void * buffer,
                                  gsize count,
                                  GCancellable * cancellable,
                                  GError ** error)
{
  ResinBareboneOutputStream * self = RESIN_BAREBONE_OUTPUT_STREAM (stream);

  return resin_barebone_query_stream_ops ()->write (self->handle, buffer, count,
      error);
}

static gboolean
resin_barebone_output_stream_close (GOutputStream * stream,
                                  GCancellable * cancellable,
                                  GError ** error)
{
  ResinBareboneOutputStream * self = RESIN_BAREBONE_OUTPUT_STREAM (stream);

  if (!self->close_handle)
    return TRUE;

  return resin_barebone_query_stream_ops ()->close (self->handle, error);
}

static gboolean
resin_barebone_output_stream_is_writable (GPollableOutputStream * stream)
{
  ResinBareboneOutputStream * self = RESIN_BAREBONE_OUTPUT_STREAM (stream);

  return resin_barebone_handle_is_ready (self->handle, G_IO_OUT);
}

static GSource *
resin_barebone_output_stream_create_source (GPollableOutputStream * stream,
                                          GCancellable * cancellable)
{
  ResinBareboneOutputStream * self = RESIN_BAREBONE_OUTPUT_STREAM (stream);

  return resin_barebone_pollable_source_new (stream, self->handle, G_IO_OUT,
      cancellable);
}

static gboolean
resin_barebone_handle_is_ready (gpointer handle,
                              GIOCondition condition)
{
  GPollFD fd = { .fd = GPOINTER_TO_INT (handle), .events = condition, };

  resin_barebone_query_stream_ops ()->poll (&fd, 1, 0);

  return fd.revents != 0;
}

static GSource *
resin_barebone_pollable_source_new (gpointer stream,
                                  gpointer handle,
                                  GIOCondition condition,
                                  GCancellable * cancellable)
{
  GSource * source, * handle_source, * cancellable_source;

  source = g_pollable_source_new (stream);

  handle_source = resin_barebone_handle_source_new (handle, condition);
  g_source_add_child_source (source, handle_source);
  g_source_unref (handle_source);

  if (cancellable != NULL)
  {
    cancellable_source = g_cancellable_source_new (cancellable);
    g_source_set_callback (cancellable_source,
        G_SOURCE_FUNC (resin_barebone_keep_cancellable_source), NULL, NULL);
    g_source_add_child_source (source, cancellable_source);
    g_source_unref (cancellable_source);
  }

  return source;
}

static gboolean
resin_barebone_keep_cancellable_source (GCancellable * cancellable,
                                      gpointer user_data)
{
  return G_SOURCE_CONTINUE;
}

static GSource *
resin_barebone_handle_source_new (gpointer handle,
                                GIOCondition condition)
{
  GSource * source;
  ResinBareboneHandleSource * self;

  source = g_source_new (&resin_barebone_handle_source_funcs,
      sizeof (ResinBareboneHandleSource));
  self = (ResinBareboneHandleSource *) source;

  self->handle.fd = GPOINTER_TO_INT (handle);
  self->handle.events = condition;
  g_source_add_poll (source, &self->handle);

  return source;
}

static gboolean
resin_barebone_handle_source_check (GSource * source)
{
  ResinBareboneHandleSource * self = (ResinBareboneHandleSource *) source;

  return self->handle.revents != 0;
}

static gboolean
resin_barebone_handle_source_dispatch (GSource * source,
                                     GSourceFunc callback,
                                     gpointer user_data)
{
  return G_SOURCE_CONTINUE;
}

G_GNUC_WEAK const ResinBareboneStreamOps *
resin_barebone_query_stream_ops (void)
{
  return NULL;
}
