/*
 * Copyright (C) 2025 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#ifndef __RESIN_THREAD_REGISTRY_PRIV_H__
#define __RESIN_THREAD_REGISTRY_PRIV_H__

#include "resinthreadregistry.h"

G_BEGIN_DECLS

G_GNUC_INTERNAL void _resin_thread_registry_activate (ResinThreadRegistry * self);
G_GNUC_INTERNAL void _resin_thread_registry_deactivate (ResinThreadRegistry * self);

G_END_DECLS

#endif
