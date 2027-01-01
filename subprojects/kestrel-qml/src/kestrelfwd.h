#ifndef KESTRELQML_KESTRELFWD_H
#define KESTRELQML_KESTRELFWD_H

// FIXME: Investigate compatibility issue between Qt and Kestrel headers.

extern "C"
{
    typedef struct _KestrelApplication KestrelApplication;
    typedef struct _KestrelCrash KestrelCrash;
    typedef struct _KestrelDevice KestrelDevice;
    typedef struct _KestrelDeviceManager KestrelDeviceManager;
    typedef struct _KestrelIcon KestrelIcon;
    typedef struct _KestrelProcess KestrelProcess;
    typedef struct _KestrelScript KestrelScript;
    typedef struct _KestrelSession KestrelSession;
    typedef struct _KestrelSpawnOptions KestrelSpawnOptions;

    typedef struct _GAsyncResult GAsyncResult;
    typedef struct _GBytes GBytes;
    typedef struct _GError GError;
    typedef struct _GObject GObject;
    typedef struct _GSource GSource;

    typedef void *gpointer;
    typedef int gint;
    typedef gint gboolean;
    typedef char gchar;
}

#endif
