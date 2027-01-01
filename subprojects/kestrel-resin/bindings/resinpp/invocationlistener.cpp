#include "invocationlistener.hpp"

#include "invocationcontext.hpp"

#include <resin/resin.h>

namespace Resin
{
  class InvocationListenerProxy;

  typedef struct _ResinInvocationListenerProxyClass ResinInvocationListenerProxyClass;

  struct _ResinInvocationListenerProxy
  {
    GObject parent;
    InvocationListenerProxy * proxy;
  };

  struct _ResinInvocationListenerProxyClass
  {
    GObjectClass parent_class;
  };

  static GType resin_invocation_listener_proxy_get_type ();
  static void resin_invocation_listener_proxy_iface_init (gpointer g_iface, gpointer iface_data);
  static void resin_probe_listener_proxy_on_hit (ResinInvocationContext * context, gpointer user_data);
  static void resin_probe_listener_proxy_destroy (gpointer data);

  InvocationListenerProxy::InvocationListenerProxy (InvocationListener * listener)
    : cproxy (static_cast<ResinInvocationListenerProxy *> (g_object_new (resin_invocation_listener_proxy_get_type (), NULL))),
      listener (listener)
  {
    cproxy->proxy = this;
  }

  InvocationListenerProxy::~InvocationListenerProxy ()
  {
  }

  void InvocationListenerProxy::ref ()
  {
    g_object_ref (cproxy);
  }

  void InvocationListenerProxy::unref ()
  {
    g_object_unref (cproxy);
  }

  void * InvocationListenerProxy::get_handle () const
  {
    return cproxy;
  }

  void InvocationListenerProxy::on_enter (InvocationContext * context)
  {
    listener->on_enter (context);
  }

  void InvocationListenerProxy::on_leave (InvocationContext * context)
  {
    listener->on_leave (context);
  }

  ProbeListenerProxy::ProbeListenerProxy (ProbeListener * listener)
    : cproxy (resin_make_probe_listener (resin_probe_listener_proxy_on_hit, this, resin_probe_listener_proxy_destroy)),
      listener (listener)
  {
  }

  ProbeListenerProxy::~ProbeListenerProxy ()
  {
  }

  void ProbeListenerProxy::ref ()
  {
    g_object_ref (cproxy);
  }

  void ProbeListenerProxy::unref ()
  {
    g_object_unref (cproxy);
  }

  void * ProbeListenerProxy::get_handle () const
  {
    return cproxy;
  }

  void ProbeListenerProxy::on_hit (InvocationContext * context)
  {
    listener->on_hit (context);
  }

  static void
  resin_probe_listener_proxy_on_hit (ResinInvocationContext * context,
                                   gpointer user_data)
  {
    InvocationContextImpl ic (context);
    static_cast<ProbeListenerProxy *> (user_data)->on_hit (&ic);
  }

  static void
  resin_probe_listener_proxy_destroy (gpointer data)
  {
    delete static_cast<ProbeListenerProxy *> (data);
  }

  G_DEFINE_TYPE_EXTENDED (ResinInvocationListenerProxy,
                          resin_invocation_listener_proxy,
                          G_TYPE_OBJECT,
                          0,
                          G_IMPLEMENT_INTERFACE (RESIN_TYPE_INVOCATION_LISTENER,
                              resin_invocation_listener_proxy_iface_init))

  static void
  resin_invocation_listener_proxy_init (ResinInvocationListenerProxy * self)
  {
  }

  static void
  resin_invocation_listener_proxy_finalize (GObject * obj)
  {
    delete reinterpret_cast<ResinInvocationListenerProxy *> (obj)->proxy;

    G_OBJECT_CLASS (resin_invocation_listener_proxy_parent_class)->finalize (obj);
  }

  static void
  resin_invocation_listener_proxy_class_init (ResinInvocationListenerProxyClass * klass)
  {
    G_OBJECT_CLASS (klass)->finalize = resin_invocation_listener_proxy_finalize;
  }

  static void
  resin_invocation_listener_proxy_on_enter (ResinInvocationListener * listener,
                                          ResinInvocationContext * context)
  {
    InvocationContextImpl ic (context);
    reinterpret_cast<ResinInvocationListenerProxy *> (listener)->proxy->on_enter (&ic);
  }

  static void
  resin_invocation_listener_proxy_on_leave (ResinInvocationListener * listener,
                                          ResinInvocationContext * context)
  {
    InvocationContextImpl ic (context);
    reinterpret_cast<ResinInvocationListenerProxy *> (listener)->proxy->on_leave (&ic);
  }

  static void
  resin_invocation_listener_proxy_iface_init (gpointer g_iface,
                                            gpointer iface_data)
  {
    ResinInvocationListenerInterface * iface =
        static_cast<ResinInvocationListenerInterface *> (g_iface);

    iface->on_enter = resin_invocation_listener_proxy_on_enter;
    iface->on_leave = resin_invocation_listener_proxy_on_leave;
  }
}
