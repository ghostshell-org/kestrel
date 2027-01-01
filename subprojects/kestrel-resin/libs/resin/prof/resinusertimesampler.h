/*
 * Copyright (C) 2025 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#ifndef __RESIN_USER_TIME_SAMPLER_H__
#define __RESIN_USER_TIME_SAMPLER_H__

#include "resinsampler.h"

#include <resin/resinprocess.h>

G_BEGIN_DECLS

#define RESIN_TYPE_USER_TIME_SAMPLER (resin_user_time_sampler_get_type ())
G_DECLARE_FINAL_TYPE (ResinUserTimeSampler, resin_user_time_sampler, RESIN,
                      USER_TIME_SAMPLER, GObject)

RESIN_API ResinSampler * resin_user_time_sampler_new (void);
RESIN_API ResinSampler * resin_user_time_sampler_new_with_thread_id (
    ResinThreadId thread_id);

RESIN_API gboolean resin_user_time_sampler_is_available (ResinUserTimeSampler * self);

G_END_DECLS

#endif
