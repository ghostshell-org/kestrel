/*
 * Copyright (C) 2022-2026 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#ifndef __RESIN_MODULE_ELF_H__
#define __RESIN_MODULE_ELF_H__

#include "resinelfmodule.h"
#include "resinmodule.h"

G_BEGIN_DECLS

#define RESIN_TYPE_NATIVE_MODULE (resin_native_module_get_type ())
G_DECLARE_FINAL_TYPE (ResinNativeModule, resin_native_module, RESIN, NATIVE_MODULE,
                      GObject)

typedef gpointer (* ResinCreateModuleHandleFunc) (ResinNativeModule * module,
    gpointer user_data);

struct _ResinNativeModule
{
  GObject parent;

  gchar * name;
  gchar * path;
  ResinMemoryRange range;
  ResinCreateModuleHandleFunc create_handle;
  gpointer create_handle_data;
  GDestroyNotify create_handle_data_destroy;
  GDestroyNotify destroy_handle;

  GRecMutex mutex;

  gint initialized;

  ResinElfModule * cached_elf;
  gboolean attempted_elf_creation;
};

G_GNUC_INTERNAL ResinNativeModule * _resin_native_module_make (const gchar * path,
    const ResinMemoryRange * range, ResinCreateModuleHandleFunc create_handle,
    gpointer create_handle_data, GDestroyNotify create_handle_data_destroy,
    GDestroyNotify destroy_handle);
G_GNUC_INTERNAL ResinNativeModule * _resin_native_module_make_handleless (
    const gchar * path, const ResinMemoryRange * range);

G_GNUC_INTERNAL ResinElfModule * _resin_native_module_get_elf_module (
    ResinNativeModule * self);

G_GNUC_INTERNAL gchar * _resin_native_module_find_path_by_address (
    ResinAddress address);

G_END_DECLS

#endif
