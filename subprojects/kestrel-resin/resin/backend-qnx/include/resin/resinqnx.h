/*
 * Copyright (C) 2022 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#ifndef __RESIN_QNX_H__
#define __RESIN_QNX_H__

#include "resinprocess.h"

#include <sys/debug.h>

G_BEGIN_DECLS

RESIN_API ResinCpuType resin_qnx_cpu_type_from_file (const gchar * path,
    GError ** error);
RESIN_API ResinCpuType resin_qnx_cpu_type_from_pid (pid_t pid, GError ** error);
RESIN_API gchar * resin_qnx_query_program_path_for_self (GError ** error);
RESIN_API void resin_qnx_enumerate_ranges (pid_t pid, ResinPageProtection prot,
    ResinFoundRangeFunc func, gpointer user_data);

RESIN_API void resin_qnx_parse_ucontext (const ucontext_t * uc,
    ResinCpuContext * ctx);
RESIN_API void resin_qnx_unparse_ucontext (const ResinCpuContext * ctx,
    ucontext_t * uc);

G_END_DECLS

#endif
