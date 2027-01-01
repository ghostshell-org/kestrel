/*
 * Copyright (C) 2008-2018 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 * Copyright (C) 2008 Christian Berentsen <jc.berentsen@gmail.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#ifndef __RESIN_PROFILE_REPORT_H__
#define __RESIN_PROFILE_REPORT_H__

#include "resinsampler.h"

G_BEGIN_DECLS

#define RESIN_TYPE_PROFILE_REPORT (resin_profile_report_get_type ())
G_DECLARE_FINAL_TYPE (ResinProfileReport, resin_profile_report, RESIN, PROFILE_REPORT,
    GObject)

typedef struct _ResinProfileReportNode ResinProfileReportNode;

struct _ResinProfileReportNode
{
  gchar * name;
  guint64 total_calls;
  ResinSample total_duration;
  ResinSample worst_case_duration;
  gchar * worst_case_info;
  ResinProfileReportNode * child;
};

RESIN_API ResinProfileReport * resin_profile_report_new (void);

RESIN_API gchar * resin_profile_report_emit_xml (ResinProfileReport * self);

RESIN_API GPtrArray * resin_profile_report_get_root_nodes_for_thread (
    ResinProfileReport * self, guint thread_index);

void _resin_profile_report_append_thread_root_node (
    ResinProfileReport * self, guint thread_id,
    ResinProfileReportNode * root_node);
void _resin_profile_report_sort (ResinProfileReport * self);

G_END_DECLS

#endif
