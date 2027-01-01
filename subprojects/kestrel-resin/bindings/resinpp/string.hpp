#ifndef __RESINPP_STRING_HPP__
#define __RESINPP_STRING_HPP__

#include "resinpp.hpp"

#include "podwrapper.hpp"

#include <cstring>

namespace Resin
{
  class StringImpl : public PodWrapper<StringImpl, String, gchar>
  {
  public:
    StringImpl (gchar * str)
    {
      assign_handle (str);
    }

    virtual ~StringImpl ()
    {
      g_free (handle);
    }

    virtual const char * c_str ()
    {
      return handle;
    }

    virtual size_t length () const
    {
      return strlen (handle);
    }
  };
}

#endif
