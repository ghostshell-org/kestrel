/*
 * Copyright (C) 2026 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#ifndef __RESIN_MODULE_PROSPERO_H__
#define __RESIN_MODULE_PROSPERO_H__

#include "resinmodule.h"

#define RESIN_PROSPERO_MAX_MODULE_SEGMENTS 4

G_BEGIN_DECLS

typedef struct _ResinProsperoModuleInfo ResinProsperoModuleInfo;
typedef struct _ResinProsperoModuleSegment ResinProsperoModuleSegment;
typedef gboolean (* ResinFoundProsperoModuleFunc) (int handle,
    const ResinProsperoModuleInfo * info, gpointer user_data);

struct _ResinProsperoModuleSegment
{
  gpointer base_address;
  guint32 size;
  gint32 prot;
};

struct _ResinProsperoModuleInfo
{
  gsize size;
  gchar name[256];
  ResinProsperoModuleSegment segments[RESIN_PROSPERO_MAX_MODULE_SEGMENTS];
  guint32 num_segments;
  guint8 fingerprint[20];
};

G_GNUC_INTERNAL void _resin_prospero_enumerate_modules (
    ResinFoundProsperoModuleFunc func, gpointer user_data);

G_GNUC_INTERNAL void _resin_prospero_module_enumerate_exports (
    const gchar * path, ResinFoundExportFunc func, gpointer user_data);
G_GNUC_INTERNAL void _resin_prospero_module_enumerate_symbols (
    const gchar * path, ResinFoundSymbolFunc func, gpointer user_data);
G_GNUC_INTERNAL void _resin_prospero_module_enumerate_sections (
    const gchar * path, ResinFoundSectionFunc func, gpointer user_data);

G_END_DECLS

#endif
