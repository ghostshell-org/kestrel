#include "resinpp.hpp"

#include "podwrapper.hpp"
#include "runtime.hpp"

#include <resin/resin-heap.h>
#include <iostream>

namespace Resin
{
  class SanityCheckerImpl : public PodWrapper<SanityCheckerImpl, SanityChecker, ResinSanityChecker>
  {
  public:
    explicit SanityCheckerImpl (const HeapApi * heap_api)
    {
      Runtime::ref ();

      if (heap_api != 0)
      {
        ResinHeapApiList * heap_apis = resin_heap_api_list_new ();
        resin_heap_api_list_add (heap_apis, reinterpret_cast<const ResinHeapApi *> (heap_api));
        assign_handle (resin_sanity_checker_new_with_heap_apis (heap_apis, output_to_stderr, NULL));
        resin_heap_api_list_free (heap_apis);
      }
      else
      {
        assign_handle (resin_sanity_checker_new (output_to_stderr, NULL));
      }
    }

    ~SanityCheckerImpl ()
    {
      resin_sanity_checker_destroy (handle);

      Runtime::unref ();
    }

    virtual void enable_backtraces_for_blocks_of_all_sizes ()
    {
      resin_sanity_checker_enable_backtraces_for_blocks_of_all_sizes (handle);
    }

    virtual void enable_backtraces_for_blocks_of_size (unsigned int size)
    {
      resin_sanity_checker_enable_backtraces_for_blocks_of_size (handle, size);
    }

    virtual void set_front_alignment_granularity (unsigned int granularity)
    {
      resin_sanity_checker_set_front_alignment_granularity (handle, granularity);
    }

    virtual void begin (unsigned int flags)
    {
      resin_sanity_checker_begin (handle, flags);
    }

    virtual bool end ()
    {
      return resin_sanity_checker_end (handle) != FALSE;
    }

  protected:
    static void output_to_stderr (const gchar * text, gpointer user_data)
    {
      std::cerr << text;
    }
  };

  extern "C" SanityChecker * SanityChecker_new (void) { return new SanityCheckerImpl (0); }
  extern "C" SanityChecker * SanityChecker_new_with_heap_api (const HeapApi * api)  { return new SanityCheckerImpl (api); }
}
