/*
 * Copyright (C) 2022 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#ifndef __RESIN_FREEBSD_H__
#define __RESIN_FREEBSD_H__

#include "resinprocess.h"

#include <ucontext.h>
#include <machine/reg.h>

G_BEGIN_DECLS

RESIN_API gchar * resin_freebsd_query_program_path_for_self (GError ** error);
RESIN_API gchar * resin_freebsd_query_program_path_for_pid (pid_t pid,
    GError ** error);
RESIN_API void resin_freebsd_enumerate_ranges (pid_t pid, ResinPageProtection prot,
    ResinFoundRangeFunc func, gpointer user_data);

RESIN_API void resin_freebsd_parse_ucontext (const ucontext_t * uc,
    ResinCpuContext * ctx);
RESIN_API void resin_freebsd_unparse_ucontext (const ResinCpuContext * ctx,
    ucontext_t * uc);
RESIN_API void resin_freebsd_parse_regs (const struct reg * regs,
    ResinCpuContext * ctx);
RESIN_API void resin_freebsd_unparse_regs (const ResinCpuContext * ctx,
    struct reg * regs);

G_END_DECLS

#endif
