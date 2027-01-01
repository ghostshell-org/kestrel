/*
 * Copyright (C) 2008-2025 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 * Copyright (C) 2008 Christian Berentsen <jc.berentsen@gmail.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#ifndef __RESIN_PROFILER_H__
#define __RESIN_PROFILER_H__

#include "resinprofilereport.h"
#include "resinsampler.h"

#include <resin/resininvocationcontext.h>

G_BEGIN_DECLS

#define RESIN_TYPE_PROFILER (resin_profiler_get_type ())
G_DECLARE_FINAL_TYPE (ResinProfiler, resin_profiler, RESIN, PROFILER, GObject)

typedef enum
{
  RESIN_INSTRUMENT_OK               =  0,
  RESIN_INSTRUMENT_WRONG_SIGNATURE  = -1,
  RESIN_INSTRUMENT_WAS_INSTRUMENTED = -2
} ResinInstrumentReturn;

typedef gboolean (* ResinFunctionMatchFilterFunc) (const gchar * function_name,
    gpointer user_data);
typedef void (* ResinWorstCaseInspectorFunc) (ResinInvocationContext * context,
    gchar * output_buf, guint output_buf_len, gpointer user_data);

RESIN_API ResinProfiler * resin_profiler_new (void);

RESIN_API void resin_profiler_instrument_functions_matching (ResinProfiler * self,
    const gchar * match_str, ResinSampler * sampler,
    ResinFunctionMatchFilterFunc filter_func, gpointer user_data);
RESIN_API ResinInstrumentReturn resin_profiler_instrument_function (
    ResinProfiler * self, gpointer function_address, ResinSampler * sampler);
RESIN_API ResinInstrumentReturn resin_profiler_instrument_function_with_inspector (
    ResinProfiler * self, gpointer function_address, ResinSampler * sampler,
    ResinWorstCaseInspectorFunc inspector_func, gpointer data,
    GDestroyNotify data_destroy);

RESIN_API ResinProfileReport * resin_profiler_generate_report (ResinProfiler * self);

RESIN_API guint resin_profiler_get_number_of_threads (ResinProfiler * self);
RESIN_API ResinSample resin_profiler_get_total_duration_of (ResinProfiler * self,
    guint thread_index, gpointer function_address);
RESIN_API ResinSample resin_profiler_get_worst_case_duration_of (ResinProfiler * self,
    guint thread_index, gpointer function_address);
RESIN_API const gchar * resin_profiler_get_worst_case_info_of (ResinProfiler * self,
    guint thread_index, gpointer function_address);

G_END_DECLS

#endif
