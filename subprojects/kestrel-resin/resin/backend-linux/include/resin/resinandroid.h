/*
 * Copyright (C) 2010-2024 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#ifndef __RESIN_ANDROID_H__
#define __RESIN_ANDROID_H__

#include "resinelfmodule.h"
#include "resinprocess.h"

G_BEGIN_DECLS

typedef gint ResinAndroidLinkerFlavor;
typedef struct _ResinAndroidUnrestrictedLinkerApi ResinAndroidUnrestrictedLinkerApi;

typedef void * (* ResinGenericDlopenImpl) (const char * filename, int flags);
typedef void * (* ResinGenericDlsymImpl) (void * handle, const char * symbol);

typedef void * (* ResinAndroidDlopenImpl) (const char * filename, int flags,
    void * caller_addr);
typedef void * (* ResinAndroidDlsymImpl) (void * handle, const char * symbol,
    const char * version, const void * caller_addr);

enum _ResinAndroidLinkerFlavor
{
  RESIN_ANDROID_LINKER_NATIVE,
  RESIN_ANDROID_LINKER_EMULATED
};

struct _ResinAndroidUnrestrictedLinkerApi
{
  ResinAndroidDlopenImpl dlopen;
  ResinAndroidDlsymImpl dlsym;
};

RESIN_API ResinAndroidLinkerFlavor resin_android_get_linker_flavor (void);

RESIN_API guint resin_android_get_api_level (void);

RESIN_API gboolean resin_android_is_linker_module_name (const gchar * name);
RESIN_API ResinModule * resin_android_get_linker_module (void);
RESIN_API const gchar ** resin_android_get_magic_linker_export_names (void);
RESIN_API gboolean resin_android_try_resolve_magic_export (
    const gchar * module_name, const gchar * symbol_name, ResinAddress * result);

RESIN_API void resin_android_enumerate_modules (ResinFoundModuleFunc func,
    gpointer user_data);

RESIN_API gboolean resin_android_find_unrestricted_dlopen (
    ResinGenericDlopenImpl * generic_dlopen);
RESIN_API gboolean resin_android_find_unrestricted_dlsym (
    ResinGenericDlsymImpl * generic_dlsym);
RESIN_API gboolean resin_android_find_unrestricted_linker_api (
    ResinAndroidUnrestrictedLinkerApi * api);

G_END_DECLS

#endif
