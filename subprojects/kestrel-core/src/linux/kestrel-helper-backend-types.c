#include "kestrel-helper-backend.h"
#include "helpers/inject-context.h"

G_STATIC_ASSERT (sizeof (KestrelHelperBootstrapContext) == sizeof (KestrelBootstrapContext));
G_STATIC_ASSERT (sizeof (KestrelHelperLoaderContext) == sizeof (KestrelLoaderContext));
G_STATIC_ASSERT (sizeof (KestrelHelperLibcApi) == sizeof (KestrelLibcApi));
G_STATIC_ASSERT (sizeof (KestrelHelperByeMessage) == sizeof (KestrelByeMessage));
