#ifndef __RESINPP_INVOCATION_LISTENER_HPP__
#define __RESINPP_INVOCATION_LISTENER_HPP__

#include "resinpp.hpp"

typedef struct _ResinInvocationListener ResinInvocationListener;

namespace Resin
{
  typedef struct _ResinInvocationListenerProxy ResinInvocationListenerProxy;

  class InvocationListenerProxy : public Object
  {
  public:
    InvocationListenerProxy (InvocationListener * listener);
    virtual ~InvocationListenerProxy ();

    virtual void ref ();
    virtual void unref ();
    virtual void * get_handle () const;

    virtual void on_enter (InvocationContext * context);
    virtual void on_leave (InvocationContext * context);

  protected:
    ResinInvocationListenerProxy * cproxy;
    InvocationListener * listener;
  };

  class ProbeListenerProxy : public Object
  {
  public:
    ProbeListenerProxy (ProbeListener * listener);
    virtual ~ProbeListenerProxy ();

    virtual void ref ();
    virtual void unref ();
    virtual void * get_handle () const;

    virtual void on_hit (InvocationContext * context);

  protected:
    ResinInvocationListener * cproxy;
    ProbeListener * listener;
  };
}

#endif
