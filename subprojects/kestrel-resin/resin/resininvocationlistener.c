/*
 * Copyright (C) 2008-2026 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#include "resininvocationlistener.h"

#define RESIN_TYPE_CALL_LISTENER (resin_call_listener_get_type ())
G_DECLARE_FINAL_TYPE (ResinCallListener, resin_call_listener, RESIN, CALL_LISTENER,
                      GObject)

#define RESIN_TYPE_PROBE_LISTENER (resin_probe_listener_get_type ())
G_DECLARE_FINAL_TYPE (ResinProbeListener, resin_probe_listener, RESIN, PROBE_LISTENER,
                      GObject)

struct _ResinCallListener
{
  GObject parent;

  ResinInvocationCallback on_enter;
  ResinInvocationCallback on_leave;

  gpointer data;
  GDestroyNotify data_destroy;
};

struct _ResinProbeListener
{
  GObject parent;

  ResinInvocationCallback on_hit;

  gpointer data;
  GDestroyNotify data_destroy;
};

G_DEFINE_INTERFACE (ResinInvocationListener, resin_invocation_listener,
                    G_TYPE_OBJECT)

static void resin_call_listener_iface_init (gpointer g_iface,
    gpointer iface_data);
static void resin_call_listener_finalize (GObject * object);
static void resin_call_listener_on_enter (ResinInvocationListener * listener,
    ResinInvocationContext * context);
static void resin_call_listener_on_leave (ResinInvocationListener * listener,
    ResinInvocationContext * context);
G_DEFINE_TYPE_EXTENDED (ResinCallListener,
                        resin_call_listener,
                        G_TYPE_OBJECT,
                        0,
                        G_IMPLEMENT_INTERFACE (RESIN_TYPE_INVOCATION_LISTENER,
                            resin_call_listener_iface_init))

static void resin_probe_listener_iface_init (gpointer g_iface,
    gpointer iface_data);
static void resin_probe_listener_finalize (GObject * object);
static void resin_probe_listener_on_enter (ResinInvocationListener * listener,
    ResinInvocationContext * context);
G_DEFINE_TYPE_EXTENDED (ResinProbeListener,
                        resin_probe_listener,
                        G_TYPE_OBJECT,
                        0,
                        G_IMPLEMENT_INTERFACE (RESIN_TYPE_INVOCATION_LISTENER,
                            resin_probe_listener_iface_init))

static void
resin_invocation_listener_default_init (ResinInvocationListenerInterface * iface)
{
}

/**
 * resin_make_call_listener:
 * @on_enter: (scope forever) (nullable): callback for function entry
 * @on_leave: (scope forever) (nullable): callback for function exit
 * @data: data to pass to the callbacks
 * @data_destroy: function to destroy @data
 *
 * Creates a new call listener.
 *
 * Returns: (transfer full): the newly created listener
 */
ResinInvocationListener *
resin_make_call_listener (ResinInvocationCallback on_enter,
                        ResinInvocationCallback on_leave,
                        gpointer data,
                        GDestroyNotify data_destroy)
{
  ResinCallListener * listener;

  listener = g_object_new (RESIN_TYPE_CALL_LISTENER, NULL);
  listener->on_enter = on_enter;
  listener->on_leave = on_leave;
  listener->data = data;
  listener->data_destroy = data_destroy;

  return RESIN_INVOCATION_LISTENER (listener);
}

/**
 * resin_make_probe_listener:
 * @on_hit: (scope forever): callback for each invocation
 * @data: data to pass to @on_hit
 * @data_destroy: function to destroy @data
 *
 * Creates a new probe listener.
 *
 * Returns: (transfer full): the newly created listener
 */
ResinInvocationListener *
resin_make_probe_listener (ResinInvocationCallback on_hit,
                         gpointer data,
                         GDestroyNotify data_destroy)
{
  ResinProbeListener * listener;

  listener = g_object_new (RESIN_TYPE_PROBE_LISTENER, NULL);
  listener->on_hit = on_hit;
  listener->data = data;
  listener->data_destroy = data_destroy;

  return RESIN_INVOCATION_LISTENER (listener);
}

void
resin_invocation_listener_on_enter (ResinInvocationListener * self,
                                  ResinInvocationContext * context)
{
  ResinInvocationListenerInterface * iface =
      RESIN_INVOCATION_LISTENER_GET_IFACE (self);

  if (iface->on_enter != NULL)
    iface->on_enter (self, context);
}

void
resin_invocation_listener_on_leave (ResinInvocationListener * self,
                                  ResinInvocationContext * context)
{
  ResinInvocationListenerInterface * iface =
      RESIN_INVOCATION_LISTENER_GET_IFACE (self);

  if (iface->on_leave != NULL)
    iface->on_leave (self, context);
}

static void
resin_call_listener_class_init (ResinCallListenerClass * klass)
{
  GObjectClass * object_class = G_OBJECT_CLASS (klass);

  object_class->finalize = resin_call_listener_finalize;
}

static void
resin_call_listener_iface_init (gpointer g_iface,
                              gpointer iface_data)
{
  ResinInvocationListenerInterface * iface = g_iface;

  iface->on_enter = resin_call_listener_on_enter;
  iface->on_leave = resin_call_listener_on_leave;
}

static void
resin_call_listener_init (ResinCallListener * self)
{
}

static void
resin_call_listener_finalize (GObject * object)
{
  ResinCallListener * self = RESIN_CALL_LISTENER (object);

  if (self->data_destroy != NULL)
    self->data_destroy (self->data);

  G_OBJECT_CLASS (resin_call_listener_parent_class)->finalize (object);
}

static void
resin_call_listener_on_enter (ResinInvocationListener * listener,
                            ResinInvocationContext * context)
{
  ResinCallListener * self = RESIN_CALL_LISTENER (listener);

  if (self->on_enter != NULL)
    self->on_enter (context, self->data);
}

static void
resin_call_listener_on_leave (ResinInvocationListener * listener,
                            ResinInvocationContext * context)
{
  ResinCallListener * self = RESIN_CALL_LISTENER (listener);

  if (self->on_leave != NULL)
    self->on_leave (context, self->data);
}

static void
resin_probe_listener_class_init (ResinProbeListenerClass * klass)
{
  GObjectClass * object_class = G_OBJECT_CLASS (klass);

  object_class->finalize = resin_probe_listener_finalize;
}

static void
resin_probe_listener_iface_init (gpointer g_iface,
                               gpointer iface_data)
{
  ResinInvocationListenerInterface * iface = g_iface;

  iface->on_enter = resin_probe_listener_on_enter;
}

static void
resin_probe_listener_init (ResinProbeListener * self)
{
}

static void
resin_probe_listener_finalize (GObject * object)
{
  ResinProbeListener * self = RESIN_PROBE_LISTENER (object);

  if (self->data_destroy != NULL)
    self->data_destroy (self->data);

  G_OBJECT_CLASS (resin_probe_listener_parent_class)->finalize (object);
}

static void
resin_probe_listener_on_enter (ResinInvocationListener * listener,
                             ResinInvocationContext * context)
{
  ResinProbeListener * self = RESIN_PROBE_LISTENER (listener);

  self->on_hit (context, self->data);
}
