/*
 * Copyright (C) 2026 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#ifndef __RESIN_ARM_WRITER_PRIV_H__
#define __RESIN_ARM_WRITER_PRIV_H__

#include "resinarmwriter.h"

G_BEGIN_DECLS

G_GNUC_INTERNAL void _resin_arm_writer_log_pending_literals (
    ResinArmWriter * self, ResinMetalArray * log);
G_GNUC_INTERNAL void _resin_arm_writer_put_address (ResinArmWriter * self,
    ResinAddress address);

G_END_DECLS

#endif
