/*
 * Copyright (C) 2026 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#include "resinmoduleresolver.h"

static gboolean resin_module_resolver_real_find_dynamic_symbol (
    ResinModuleResolver * self, const gchar * symbol,
    ResinDynamicSymbolDetails * details);

G_DEFINE_INTERFACE (ResinModuleResolver, resin_module_resolver, G_TYPE_OBJECT)

static void
resin_module_resolver_default_init (ResinModuleResolverInterface * iface)
{
  iface->find_dynamic_symbol = resin_module_resolver_real_find_dynamic_symbol;
}

ResinModule *
resin_module_resolver_find_module_by_name (ResinModuleResolver * self,
                                         const gchar * name)
{
  return RESIN_MODULE_RESOLVER_GET_IFACE (self)->find_module_by_name (self, name);
}

ResinAddress
resin_module_resolver_find_dynamic_address (ResinModuleResolver * self,
                                          const gchar * symbol)
{
  return RESIN_MODULE_RESOLVER_GET_IFACE (self)->find_dynamic_address (self,
      symbol);
}

gboolean
resin_module_resolver_find_dynamic_symbol (ResinModuleResolver * self,
                                         const gchar * symbol,
                                         ResinDynamicSymbolDetails * details)
{
  return RESIN_MODULE_RESOLVER_GET_IFACE (self)->find_dynamic_symbol (self,
      symbol, details);
}

static gboolean
resin_module_resolver_real_find_dynamic_symbol (
    ResinModuleResolver * self,
    const gchar * symbol,
    ResinDynamicSymbolDetails * details)
{
  details->address = resin_module_resolver_find_dynamic_address (self, symbol);
  details->indirect = FALSE;

  return details->address != 0;
}
