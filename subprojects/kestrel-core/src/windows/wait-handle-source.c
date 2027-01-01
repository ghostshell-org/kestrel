#include "kestrel-helper-backend.h"

#include <windows.h>

#define KESTREL_WAIT_HANDLE_SOURCE(s) ((KestrelWaitHandleSource *) (s))

typedef struct _KestrelWaitHandleSource KestrelWaitHandleSource;

struct _KestrelWaitHandleSource
{
  GSource source;

  HANDLE handle;
  gboolean owns_handle;
  GPollFD handle_poll_fd;
};

static void kestrel_wait_handle_source_finalize (GSource * source);

static gboolean kestrel_wait_handle_source_prepare (GSource * source,
    gint * timeout);
static gboolean kestrel_wait_handle_source_check (GSource * source);
static gboolean kestrel_wait_handle_source_dispatch (GSource * source,
    GSourceFunc callback, gpointer user_data);

static GSourceFuncs kestrel_wait_handle_source_funcs = {
  kestrel_wait_handle_source_prepare,
  kestrel_wait_handle_source_check,
  kestrel_wait_handle_source_dispatch,
  kestrel_wait_handle_source_finalize
};

GSource *
kestrel_wait_handle_source_create (void * handle, gboolean owns_handle)
{
  GSource * source;
  GPollFD * pfd;
  KestrelWaitHandleSource * whsrc;

  source = g_source_new (&kestrel_wait_handle_source_funcs,
      sizeof (KestrelWaitHandleSource));
  whsrc = KESTREL_WAIT_HANDLE_SOURCE (source);
  whsrc->handle = handle;
  whsrc->owns_handle = owns_handle;

  pfd = &KESTREL_WAIT_HANDLE_SOURCE (source)->handle_poll_fd;
#if GLIB_SIZEOF_VOID_P == 8
  pfd->fd = (gint64) handle;
#else
  pfd->fd = (gint) handle;
#endif
  pfd->events = G_IO_IN | G_IO_OUT | G_IO_HUP | G_IO_ERR;
  pfd->revents = 0;
  g_source_add_poll (source, pfd);

  return source;
}

static void
kestrel_wait_handle_source_finalize (GSource * source)
{
  KestrelWaitHandleSource * self = KESTREL_WAIT_HANDLE_SOURCE (source);

  if (self->owns_handle)
    CloseHandle (self->handle);
}

static gboolean
kestrel_wait_handle_source_prepare (GSource * source, gint * timeout)
{
  KestrelWaitHandleSource * self = KESTREL_WAIT_HANDLE_SOURCE (source);

  *timeout = -1;

  return WaitForSingleObject (self->handle, 0) == WAIT_OBJECT_0;
}

static gboolean
kestrel_wait_handle_source_check (GSource * source)
{
  KestrelWaitHandleSource * self = KESTREL_WAIT_HANDLE_SOURCE (source);

  return WaitForSingleObject (self->handle, 0) == WAIT_OBJECT_0;
}

static gboolean
kestrel_wait_handle_source_dispatch (GSource * source, GSourceFunc callback,
    gpointer user_data)
{
  g_assert (WaitForSingleObject (KESTREL_WAIT_HANDLE_SOURCE (source)->handle, 0) == WAIT_OBJECT_0);

  return callback (user_data);
}
