#include "resinpp.hpp"

#include "objectwrapper.hpp"
#include "runtime.hpp"

#include <resin/resin.h>

namespace Resin
{
  class BacktracerImpl : public ObjectWrapper<BacktracerImpl, Backtracer, ResinBacktracer>
  {
  public:
    BacktracerImpl (ResinBacktracer * handle)
    {
      assign_handle (handle);
    }

    virtual ~BacktracerImpl ()
    {
      Runtime::unref ();
    }

    virtual void generate (const CpuContext * cpu_context, ReturnAddressArray & return_addresses) const
    {
      resin_backtracer_generate (handle, reinterpret_cast<const ResinCpuContext *> (cpu_context), reinterpret_cast<ResinReturnAddressArray *> (&return_addresses));
    }
  };

  extern "C" Backtracer * Backtracer_make_accurate ()
  {
    Runtime::ref ();
    ResinBacktracer * handle = resin_backtracer_make_accurate ();
    if (handle == NULL)
    {
      Runtime::unref ();
      return nullptr;
    }
    return new BacktracerImpl (handle);
  }

  extern "C" Backtracer * Backtracer_make_fuzzy ()
  {
    Runtime::ref ();
    ResinBacktracer * handle = resin_backtracer_make_fuzzy ();
    if (handle == NULL)
    {
      Runtime::unref ();
      return nullptr;
    }
    return new BacktracerImpl (handle);
  }
}
