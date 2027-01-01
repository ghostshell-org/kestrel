#include "inject-glue.h"

#include "kestrel-core.h"
#ifdef HAVE_ANDROID
# include "kestrel-selinux.h"
#endif

void
kestrel_inject_environment_init (void)
{
  kestrel_init_with_runtime (KESTREL_RUNTIME_GLIB);

#ifdef HAVE_ANDROID
  kestrel_selinux_patch_policy ();
#endif
}
