/*
 * Copyright (C) 2021 Francesco Tamagni <mrmacete@protonmail.ch>
 * Copyright (C) 2024-2026 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#include "resinobjcdisposeclasspairmonitor.h"

#include <resin/resininvocationlistener.h>

static void resin_objc_dispose_class_pair_monitor_iface_init (gpointer g_iface,
    gpointer iface_data);
static void resin_objc_dispose_class_pair_monitor_dispose (GObject * object);
static void resin_objc_dispose_class_pair_monitor_finalize (GObject * object);
static void resin_on_weak_notify (gpointer data, GObject * where_the_object_was);
static void resin_objc_dispose_class_pair_monitor_on_enter (
    ResinInvocationListener * listener, ResinInvocationContext * context);
static void resin_objc_dispose_class_pair_monitor_on_leave (
    ResinInvocationListener * listener, ResinInvocationContext * context);

G_DEFINE_TYPE_EXTENDED (ResinObjcDisposeClassPairMonitor,
                        resin_objc_dispose_class_pair_monitor,
                        G_TYPE_OBJECT,
                        0,
                        G_IMPLEMENT_INTERFACE (RESIN_TYPE_INVOCATION_LISTENER,
                            resin_objc_dispose_class_pair_monitor_iface_init))

static GMutex _resin_objc_dispose_class_pair_monitor_lock;
static ResinObjcDisposeClassPairMonitor * _the_monitor = NULL;

static void
resin_objc_dispose_class_pair_monitor_class_init (
    ResinObjcDisposeClassPairMonitorClass * klass)
{
  GObjectClass * object_class = G_OBJECT_CLASS (klass);

  object_class->dispose = resin_objc_dispose_class_pair_monitor_dispose;
  object_class->finalize = resin_objc_dispose_class_pair_monitor_finalize;
}

static void
resin_objc_dispose_class_pair_monitor_iface_init (gpointer g_iface,
                                                gpointer iface_data)
{
  ResinInvocationListenerInterface * iface = g_iface;

  iface->on_enter = resin_objc_dispose_class_pair_monitor_on_enter;
  iface->on_leave = resin_objc_dispose_class_pair_monitor_on_leave;
}

static void
resin_objc_dispose_class_pair_monitor_init (ResinObjcDisposeClassPairMonitor * self)
{
  ResinModule * libobjc;
  gpointer dispose_impl;
  ResinAttachOptions options = { .ignorability = RESIN_INVOCATION_UNIGNORABLE };

  g_rec_mutex_init (&self->mutex);

  libobjc = resin_process_find_module_by_name ("/usr/lib/libobjc.A.dylib");
  dispose_impl = GSIZE_TO_POINTER (
      resin_module_find_export_by_name (libobjc, "objc_disposeClassPair"));
  g_assert (dispose_impl != NULL);
  g_object_unref (libobjc);

  self->interceptor = resin_interceptor_obtain ();
  resin_interceptor_attach (self->interceptor, dispose_impl,
      RESIN_INVOCATION_LISTENER (self), &options);
}

static void
resin_objc_dispose_class_pair_monitor_dispose (GObject * object)
{
  ResinObjcDisposeClassPairMonitor * self =
      RESIN_OBJC_DISPOSE_CLASS_PAIR_MONITOR (object);

  if (self->interceptor != NULL)
  {
    g_rec_mutex_lock (&self->mutex);
    resin_interceptor_detach (self->interceptor, RESIN_INVOCATION_LISTENER (self));
    g_rec_mutex_unlock (&self->mutex);

    g_object_unref (self->interceptor);
    self->interceptor = NULL;
  }

  G_OBJECT_CLASS (
      resin_objc_dispose_class_pair_monitor_parent_class)->dispose (object);
}

static void
resin_objc_dispose_class_pair_monitor_finalize (GObject * object)
{
  ResinObjcDisposeClassPairMonitor * self =
      RESIN_OBJC_DISPOSE_CLASS_PAIR_MONITOR (object);

  g_rec_mutex_clear (&self->mutex);

  G_OBJECT_CLASS (
      resin_objc_dispose_class_pair_monitor_parent_class)->finalize (object);
}

ResinObjcDisposeClassPairMonitor *
resin_objc_dispose_class_pair_monitor_obtain (void)
{
  ResinObjcDisposeClassPairMonitor * monitor;

  g_mutex_lock (&_resin_objc_dispose_class_pair_monitor_lock);

  if (_the_monitor != NULL)
  {
    monitor = RESIN_OBJC_DISPOSE_CLASS_PAIR_MONITOR (g_object_ref (_the_monitor));
  }
  else
  {
    _the_monitor = g_object_new (RESIN_TYPE_OBJC_DISPOSE_CLASS_PAIR_MONITOR,
        NULL);
    g_object_weak_ref (G_OBJECT (_the_monitor), resin_on_weak_notify, NULL);

    monitor = _the_monitor;
  }

  g_mutex_unlock (&_resin_objc_dispose_class_pair_monitor_lock);

  return monitor;
}

static void
resin_on_weak_notify (gpointer data,
                    GObject * where_the_object_was)
{
  g_mutex_lock (&_resin_objc_dispose_class_pair_monitor_lock);

  g_assert (_the_monitor == (ResinObjcDisposeClassPairMonitor *)
      where_the_object_was);
  _the_monitor = NULL;

  g_mutex_unlock (&_resin_objc_dispose_class_pair_monitor_lock);
}

static void
resin_objc_dispose_class_pair_monitor_on_enter (ResinInvocationListener * listener,
                                              ResinInvocationContext * context)
{
  ResinObjcDisposeClassPairMonitor * self =
      RESIN_OBJC_DISPOSE_CLASS_PAIR_MONITOR (listener);

  g_rec_mutex_lock (&self->mutex);
}

static void
resin_objc_dispose_class_pair_monitor_on_leave (ResinInvocationListener * listener,
                                              ResinInvocationContext * context)
{
  ResinObjcDisposeClassPairMonitor * self =
      RESIN_OBJC_DISPOSE_CLASS_PAIR_MONITOR (listener);

  g_rec_mutex_unlock (&self->mutex);
}
