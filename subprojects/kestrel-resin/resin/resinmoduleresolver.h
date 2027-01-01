/*
 * Copyright (C) 2026 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#ifndef __RESIN_MODULE_RESOLVER_H__
#define __RESIN_MODULE_RESOLVER_H__

#include <resin/resinmodule.h>

G_BEGIN_DECLS

#define RESIN_TYPE_MODULE_RESOLVER (resin_module_resolver_get_type ())
G_DECLARE_INTERFACE (ResinModuleResolver, resin_module_resolver, RESIN,
                     MODULE_RESOLVER, GObject)

typedef struct _ResinDynamicSymbolDetails ResinDynamicSymbolDetails;

struct _ResinModuleResolverInterface
{
  GTypeInterface parent;

  ResinModule * (* find_module_by_name) (ResinModuleResolver * self,
      const gchar * name);
  ResinAddress (* find_dynamic_address) (ResinModuleResolver * self,
      const gchar * symbol);
  gboolean (* find_dynamic_symbol) (ResinModuleResolver * self,
      const gchar * symbol, ResinDynamicSymbolDetails * details);
};

struct _ResinDynamicSymbolDetails
{
  ResinAddress address;
  gboolean indirect;
};

RESIN_API ResinModule * resin_module_resolver_find_module_by_name (
    ResinModuleResolver * self, const gchar * name);
RESIN_API ResinAddress resin_module_resolver_find_dynamic_address (
    ResinModuleResolver * self, const gchar * symbol);
RESIN_API gboolean resin_module_resolver_find_dynamic_symbol (
    ResinModuleResolver * self, const gchar * symbol,
    ResinDynamicSymbolDetails * details);

G_END_DECLS

#endif
