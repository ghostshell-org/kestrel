#include "resinpp.hpp"

#include "invocationcontext.hpp"
#include "objectwrapper.hpp"
#include "runtime.hpp"
#include "string.hpp"

#include <resin/resin-prof.h>

namespace Resin
{
  class ProfileReportImpl : public ObjectWrapper<ProfileReportImpl, ProfileReport, ResinProfileReport>
  {
  public:
    ProfileReportImpl (ResinProfileReport * handle)
    {
      assign_handle (handle);
    }

    virtual String * emit_xml ()
    {
      return new StringImpl (resin_profile_report_emit_xml (handle));
    }
  };

  class ProfilerImpl : public ObjectWrapper<ProfilerImpl, Profiler, ResinProfiler>
  {
  public:
    ProfilerImpl ()
    {
      Runtime::ref ();
      assign_handle (resin_profiler_new ());
    }

    virtual ~ProfilerImpl ()
    {
      Runtime::unref ();
    }

    virtual void instrument_functions_matching (const char * match_str, Sampler * sampler, FunctionMatchCallbacks * match_callbacks)
    {
      resin_profiler_instrument_functions_matching (handle, match_str, RESIN_SAMPLER (sampler->get_handle ()),
          match_callbacks != NULL ? match_cb : NULL, match_callbacks);
    }

    virtual bool instrument_function (void * function_address, Sampler * sampler)
    {
      return resin_profiler_instrument_function (handle, function_address, RESIN_SAMPLER (sampler->get_handle ())) == RESIN_INSTRUMENT_OK;
    }

    virtual bool instrument_function_with_inspector (void * function_address, Sampler * sampler, InspectorCallbacks * inspector_callbacks)
    {
      return resin_profiler_instrument_function_with_inspector (handle, function_address, RESIN_SAMPLER (sampler->get_handle ()), inspector_cb,
          inspector_callbacks, NULL) == RESIN_INSTRUMENT_OK;
    }

    virtual ProfileReport * generate_report ()
    {
      return new ProfileReportImpl (resin_profiler_generate_report (handle));
    }

  private:
    static gboolean match_cb (const gchar * function_name, gpointer user_data)
    {
      return static_cast<FunctionMatchCallbacks *> (user_data)->match_should_include (function_name) ? TRUE : FALSE;
    }

    static void inspector_cb (ResinInvocationContext * context, gchar * output_buf, guint output_buf_len, gpointer user_data)
    {
      InvocationContextImpl ic (context);
      static_cast<InspectorCallbacks *> (user_data)->inspect_worst_case (&ic, output_buf, output_buf_len);
    }
  };

  extern "C" Profiler * Profiler_new (void) { return new ProfilerImpl; }
}
