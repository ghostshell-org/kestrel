/*
 * Copyright (C) 2026 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#ifndef __RESIN_ELF_MODULE_RESOLVER_H__
#define __RESIN_ELF_MODULE_RESOLVER_H__

#include <resin/resinelfmodule.h>
#include <resin/resinmoduleresolver.h>

G_BEGIN_DECLS

#define RESIN_TYPE_ELF_MODULE_RESOLVER (resin_elf_module_resolver_get_type ())
G_DECLARE_FINAL_TYPE (ResinElfModuleResolver, resin_elf_module_resolver, RESIN,
                      ELF_MODULE_RESOLVER, GObject)

RESIN_API ResinElfModuleResolver * resin_elf_module_resolver_new (void);

RESIN_API void resin_elf_module_resolver_add_module (ResinElfModuleResolver * self,
    ResinElfModule * module, ResinAddress base_address);

G_END_DECLS

#endif
