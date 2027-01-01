#ifndef __KESTREL_HELPER_PROCESS_GLUE_H__
#define __KESTREL_HELPER_PROCESS_GLUE_H__

#include "kestrel-helper-backend.h"

G_BEGIN_DECLS

G_GNUC_INTERNAL void * kestrel_helper_factory_spawn (const gchar * path, const gchar * parameters, KestrelPrivilegeLevel level,
    GError ** error);

G_GNUC_INTERNAL gboolean kestrel_helper_instance_is_process_still_running (void * handle);
G_GNUC_INTERNAL void kestrel_helper_instance_close_process_handle (void * handle);

G_END_DECLS

#endif
