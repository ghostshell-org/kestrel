#include "resinpp.hpp"

#include "runtime.hpp"

#include <resin/resin.h>

namespace Resin
{
  extern "C" bool ReturnAddressDetails_from_address (ReturnAddress address, ReturnAddressDetails & details)
  {
    Runtime::ref ();
    bool success = resin_return_address_details_from_address (address, reinterpret_cast<ResinReturnAddressDetails *> (&details)) != FALSE;
    Runtime::unref ();
    return success;
  }
}