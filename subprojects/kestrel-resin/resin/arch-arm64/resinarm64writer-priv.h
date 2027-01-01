/*
 * Copyright (C) 2026 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#ifndef __RESIN_ARM64_WRITER_PRIV_H__
#define __RESIN_ARM64_WRITER_PRIV_H__

#include "resinarm64writer.h"

G_BEGIN_DECLS

G_GNUC_INTERNAL guint _resin_arm64_writer_count_pending_literals (
    ResinArm64Writer * self);
G_GNUC_INTERNAL void _resin_arm64_writer_log_pending_literals (
    ResinArm64Writer * self, guint start, ResinMetalArray * log);

G_END_DECLS

#endif
