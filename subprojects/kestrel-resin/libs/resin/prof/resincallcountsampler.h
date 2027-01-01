/*
 * Copyright (C) 2008-2025 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 * Copyright (C) 2008 Christian Berentsen <jc.berentsen@gmail.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#ifndef __RESIN_CALL_COUNT_SAMPLER_H__
#define __RESIN_CALL_COUNT_SAMPLER_H__

#include "resinsampler.h"

G_BEGIN_DECLS

#define RESIN_TYPE_CALL_COUNT_SAMPLER (resin_call_count_sampler_get_type ())
G_DECLARE_FINAL_TYPE (ResinCallCountSampler, resin_call_count_sampler, RESIN,
    CALL_COUNT_SAMPLER, GObject)

RESIN_API ResinSampler * resin_call_count_sampler_new (gpointer first_function, ...);
RESIN_API ResinSampler * resin_call_count_sampler_new_valist (gpointer first_function,
    va_list args);
RESIN_API ResinSampler * resin_call_count_sampler_newv (gpointer * functions,
    guint n_functions);
RESIN_API ResinSampler * resin_call_count_sampler_new_by_name (
    const gchar * first_function_name, ...);
RESIN_API ResinSampler * resin_call_count_sampler_new_by_name_valist (
    const gchar * first_function_name, va_list args);

RESIN_API void resin_call_count_sampler_add_function (ResinCallCountSampler * self,
    gpointer function);

RESIN_API ResinSample resin_call_count_sampler_peek_total_count (
    ResinCallCountSampler * self);

G_END_DECLS

#endif
