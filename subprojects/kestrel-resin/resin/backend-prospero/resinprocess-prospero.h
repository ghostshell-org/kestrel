/*
 * Copyright (C) 2026 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#ifndef __RESIN_PROCESS_PROSPERO_H__
#define __RESIN_PROCESS_PROSPERO_H__

#include "resinprocess.h"

#include <ucontext.h>
#include <sys/ptrace.h>

G_BEGIN_DECLS

G_GNUC_INTERNAL int _resin_prospero_ptrace (int request, pid_t pid,
    caddr_t addr, int data);
G_GNUC_INTERNAL gboolean _resin_prospero_modify_current_thread (
    ResinThreadId thread_id, ResinModifyThreadFunc func, gpointer user_data);
G_GNUC_INTERNAL ResinThreadDetails * _resin_prospero_find_thread_by_id (
    ResinThreadId thread_id, ResinThreadFlags flags);
G_GNUC_INTERNAL void _resin_prospero_enumerate_threads (ResinFoundThreadFunc func,
    gpointer user_data, ResinThreadFlags flags);

G_END_DECLS

#endif
