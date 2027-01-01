#include "pipe-glue.h"

#include <unistd.h>

#if defined (HAVE_ANDROID)
# define KESTREL_TEMP_PATH "/data/local/tmp"
#else
# define KESTREL_TEMP_PATH "/tmp"
#endif

typedef struct _KestrelPipeTransportBackend KestrelPipeTransportBackend;

struct _KestrelPipeTransportBackend
{
  gchar * path;
};

static gchar * kestrel_pipe_generate_name (void);

static gchar * temp_directory = NULL;

static const gchar *
kestrel_pipe_transport_get_temp_directory (void)
{
  if (temp_directory != NULL)
    return temp_directory;
  else
    return KESTREL_TEMP_PATH;
}

void
kestrel_pipe_transport_set_temp_directory (const gchar * path)
{
  g_free (temp_directory);
  temp_directory = g_strdup (path);
}

void *
_kestrel_pipe_transport_create_backend (gchar ** local_address, gchar ** remote_address, GError ** error)
{
  KestrelPipeTransportBackend * backend;

  backend = g_slice_new (KestrelPipeTransportBackend);
  backend->path = kestrel_pipe_generate_name ();

  *local_address = g_strdup_printf ("pipe:role=server,path=%s", backend->path);
  *remote_address = g_strdup_printf ("pipe:role=client,path=%s", backend->path);

  return backend;
}

void
_kestrel_pipe_transport_destroy_backend (void * opaque_backend)
{
  KestrelPipeTransportBackend * backend = opaque_backend;

  unlink (backend->path);
  g_free (backend->path);

  g_slice_free (KestrelPipeTransportBackend, backend);
}

static gchar *
kestrel_pipe_generate_name (void)
{
  GString * s;
  guint i;

  s = g_string_new (kestrel_pipe_transport_get_temp_directory ());
  g_string_append (s, "/pipe-");
  for (i = 0; i != 16; i++)
    g_string_append_printf (s, "%02x", g_random_int_range (0, 255));

  return g_string_free (s, FALSE);
}
