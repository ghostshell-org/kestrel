/*
 * Copyright (C) 2024 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#ifndef __RESIN_MODULE_FACADE_H__
#define __RESIN_MODULE_FACADE_H__

#include <resin/resinmodule.h>

G_BEGIN_DECLS

#define RESIN_TYPE_MODULE_FACADE (resin_module_facade_get_type ())
G_DECLARE_FINAL_TYPE (ResinModuleFacade, resin_module_facade, RESIN, MODULE_FACADE,
                      GObject)

G_GNUC_INTERNAL ResinModuleFacade * _resin_module_facade_new (ResinModule * module,
    GObject * resolver);

G_GNUC_INTERNAL ResinModule * _resin_module_facade_get_module (
    ResinModuleFacade * self);

G_END_DECLS

#endif
