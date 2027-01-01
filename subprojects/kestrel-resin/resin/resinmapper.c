/*
 * Copyright (C) 2026 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#include "resinmapper.h"

G_DEFINE_INTERFACE (ResinMapper, resin_mapper, G_TYPE_OBJECT)

static void
resin_mapper_default_init (ResinMapperInterface * iface)
{
}

void
resin_mapper_set_target (ResinMapper * self,
                       ResinProcessMemory * target)
{
  ResinMapperInterface * iface = RESIN_MAPPER_GET_IFACE (self);

  if (iface->set_target != NULL)
    iface->set_target (self, target);
}

void
resin_mapper_add_apple_parameter (ResinMapper * self,
                                const gchar * key,
                                const gchar * value)
{
  ResinMapperInterface * iface = RESIN_MAPPER_GET_IFACE (self);

  if (iface->add_apple_parameter != NULL)
    iface->add_apple_parameter (self, key, value);
}

gboolean
resin_mapper_map (ResinMapper * self,
                gsize extra_size,
                ResinAddress * extra_address,
                GError ** error)
{
  return RESIN_MAPPER_GET_IFACE (self)->map (self, extra_size, extra_address,
      error);
}

void
resin_mapper_unmap (ResinMapper * self)
{
  RESIN_MAPPER_GET_IFACE (self)->unmap (self);
}

const ResinMemoryRange *
resin_mapper_get_range (ResinMapper * self)
{
  return RESIN_MAPPER_GET_IFACE (self)->get_range (self);
}

ResinAddress
resin_mapper_constructor (ResinMapper * self)
{
  return RESIN_MAPPER_GET_IFACE (self)->constructor (self);
}

ResinAddress
resin_mapper_destructor (ResinMapper * self)
{
  return RESIN_MAPPER_GET_IFACE (self)->destructor (self);
}

ResinAddress
resin_mapper_resolve (ResinMapper * self,
                    const gchar * symbol)
{
  return RESIN_MAPPER_GET_IFACE (self)->resolve (self, symbol);
}

void
resin_mapper_enumerate_exports (ResinMapper * self,
                              ResinFoundExportFunc func,
                              gpointer user_data)
{
  RESIN_MAPPER_GET_IFACE (self)->enumerate_exports (self, func, user_data);
}
