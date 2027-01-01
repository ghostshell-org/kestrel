#ifndef __RESIN_MODULE_H__
#define __RESIN_MODULE_H__

#include "resindefs.h"

typedef struct _ResinModule ResinModule;

const gchar * resin_module_get_name (ResinModule * self);
const gchar * resin_module_get_path (ResinModule * self);
const ResinMemoryRange * resin_module_get_range (ResinModule * self);

#endif
