#include "resinpp.hpp"

#include "objectwrapper.hpp"
#include "runtime.hpp"

#include <resin/resin-prof.h>

namespace Resin
{
  class SamplerImpl : public ObjectWrapper<SamplerImpl, Sampler, ResinSampler>
  {
  public:
    SamplerImpl (ResinSampler * handle)
    {
      assign_handle (handle);
    }

    virtual ~SamplerImpl ()
    {
      Runtime::unref ();
    }

    virtual Sample sample () const
    {
      return resin_sampler_sample (handle);
    }
  };

  class CallCountSamplerImpl : public ObjectWrapper<CallCountSamplerImpl, CallCountSampler, ResinCallCountSampler>
  {
  public:
    CallCountSamplerImpl (ResinCallCountSampler * handle)
    {
      assign_handle (handle);
    }

    virtual ~CallCountSamplerImpl ()
    {
      Runtime::unref ();
    }

    virtual Sample sample () const
    {
      return resin_sampler_sample (RESIN_SAMPLER (handle));
    }

    virtual void add_function (void * function_address)
    {
      resin_call_count_sampler_add_function (handle, function_address);
    }

    virtual Sample peek_total_count () const
    {
      return resin_call_count_sampler_peek_total_count (handle);
    }
  };

  extern "C" Sampler * BusyCycleSampler_new () { Runtime::ref (); return new SamplerImpl (resin_busy_cycle_sampler_new ()); }
  extern "C" Sampler * CycleSampler_new () { Runtime::ref (); return new SamplerImpl (resin_cycle_sampler_new ()); }
  extern "C" Sampler * MallocCountSampler_new () { Runtime::ref (); return new SamplerImpl (resin_malloc_count_sampler_new ()); }
  extern "C" Sampler * WallClockSampler_new () { Runtime::ref (); return new SamplerImpl (resin_wall_clock_sampler_new ()); }

  extern "C" CallCountSampler * CallCountSampler_new (void * first_function, ...)
  {
    Runtime::ref ();

    va_list args;
    va_start (args, first_function);
    ResinSampler * sampler = resin_call_count_sampler_new_valist (first_function, args);
    va_end (args);

    return new CallCountSamplerImpl (RESIN_CALL_COUNT_SAMPLER (sampler));
  }

  extern "C" CallCountSampler * CallCountSampler_new_by_name (const char * first_function_name, ...)
  {
    Runtime::ref ();

    va_list args;
    va_start (args, first_function_name);
    ResinSampler * sampler = resin_call_count_sampler_new_by_name_valist (first_function_name, args);
    va_end (args);

    return new CallCountSamplerImpl (RESIN_CALL_COUNT_SAMPLER (sampler));
  }
}
