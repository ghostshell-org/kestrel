/*
 * Copyright (C) 2026 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#ifndef __RESIN_MAPPER_H__
#define __RESIN_MAPPER_H__

#include <resin/resinmoduleresolver.h>
#include <resin/resinprocessmemory.h>

G_BEGIN_DECLS

#define RESIN_TYPE_MAPPER (resin_mapper_get_type ())
G_DECLARE_INTERFACE (ResinMapper, resin_mapper, RESIN, MAPPER, GObject)

typedef void (* ResinMapperConstructor) (void);
typedef void (* ResinMapperDestructor) (void);

struct _ResinMapperInterface
{
  GTypeInterface parent;

  void (* set_target) (ResinMapper * self, ResinProcessMemory * target);
  void (* add_apple_parameter) (ResinMapper * self, const gchar * key,
      const gchar * value);
  gboolean (* map) (ResinMapper * self, gsize extra_size,
      ResinAddress * extra_address, GError ** error);
  void (* unmap) (ResinMapper * self);
  const ResinMemoryRange * (* get_range) (ResinMapper * self);
  ResinAddress (* constructor) (ResinMapper * self);
  ResinAddress (* destructor) (ResinMapper * self);
  ResinAddress (* resolve) (ResinMapper * self, const gchar * symbol);
  void (* enumerate_exports) (ResinMapper * self, ResinFoundExportFunc func,
      gpointer user_data);
};

RESIN_API ResinMapper * resin_mapper_new_from_file (const gchar * path,
    ResinModuleResolver * resolver, GError ** error);
RESIN_API ResinMapper * resin_mapper_new_take_blob (const gchar * name,
    GBytes * blob, ResinModuleResolver * resolver, GError ** error);

RESIN_API void resin_mapper_set_target (ResinMapper * self,
    ResinProcessMemory * target);
RESIN_API void resin_mapper_add_apple_parameter (ResinMapper * self,
    const gchar * key, const gchar * value);

RESIN_API gboolean resin_mapper_map (ResinMapper * self, gsize extra_size,
    ResinAddress * extra_address, GError ** error);
RESIN_API void resin_mapper_unmap (ResinMapper * self);
RESIN_API const ResinMemoryRange * resin_mapper_get_range (ResinMapper * self);

RESIN_API ResinAddress resin_mapper_constructor (ResinMapper * self);
RESIN_API ResinAddress resin_mapper_destructor (ResinMapper * self);
RESIN_API ResinAddress resin_mapper_resolve (ResinMapper * self, const gchar * symbol);
RESIN_API void resin_mapper_enumerate_exports (ResinMapper * self,
    ResinFoundExportFunc func, gpointer user_data);

G_END_DECLS

#endif
