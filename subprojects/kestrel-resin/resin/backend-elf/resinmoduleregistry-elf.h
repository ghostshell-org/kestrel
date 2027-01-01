/*
 * Copyright (C) 2025-2026 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#ifndef __RESIN_MODULE_REGISTRY_ELF_H__
#define __RESIN_MODULE_REGISTRY_ELF_H__

#include "resininvocationcontext.h"
#include "resinmoduleregistry-priv.h"

G_BEGIN_DECLS

typedef struct _ResinRtldNotifierDetails ResinRtldNotifierDetails;

typedef void (* ResinFoundRtldNotifierFunc) (
    const ResinRtldNotifierDetails * details, gpointer user_data);
typedef void (* ResinSynchronizeModulesFunc) (void);

struct _ResinRtldNotifierDetails
{
  gpointer location;
  ResinPointCut point_cut;
};

G_GNUC_INTERNAL void _resin_module_registry_enumerate_loaded_modules (
    ResinFoundModuleFunc func, gpointer user_data);
G_GNUC_INTERNAL void _resin_module_registry_enumerate_rtld_notifiers (
    ResinFoundRtldNotifierFunc func, gpointer user_data);
G_GNUC_INTERNAL void _resin_module_registry_handle_rtld_notification (
    ResinSynchronizeModulesFunc sync, ResinInvocationContext * ic);
G_GNUC_INTERNAL struct r_debug * _resin_module_registry_find_r_debug (void);

G_END_DECLS

#endif
