/*
 * Copyright (C) 2017-2025 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 * Copyright (C) 2023 Francesco Tamagni <mrmacete@protonmail.ch>
 * Copyright (C) 2024-2026 Håvard Sørbø <havard@hsorbo.no>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#ifndef __RESIN_PROCESS_PRIV_H__
#define __RESIN_PROCESS_PRIV_H__

#include "resinprocess.h"

G_BEGIN_DECLS

G_GNUC_INTERNAL void _resin_process_enumerate_threads (ResinFoundThreadFunc func,
    gpointer user_data, ResinThreadFlags flags);
G_GNUC_INTERNAL gboolean _resin_process_collect_main_module (ResinModule * module,
    gpointer user_data);
G_GNUC_INTERNAL void _resin_process_enumerate_ranges (ResinPageProtection prot,
    ResinFoundRangeFunc func, gpointer user_data);

#ifdef HAVE_WINDOWS
G_GNUC_INTERNAL gboolean _resin_windows_is_win7_wow64 (void);
G_GNUC_INTERNAL gboolean _resin_windows_is_process_terminating (void);
# if defined (HAVE_I386) && GLIB_SIZEOF_VOID_P == 4
G_GNUC_INTERNAL gboolean _resin_windows_follows_wow64_transition_call (
    const guint8 * pc);
# endif
#endif

#ifdef HAVE_DARWIN
G_GNUC_INTERNAL gboolean _resin_darwin_find_function_range_from_function_starts (
    gconstpointer address, ResinMemoryRange * range);
#endif

#if defined (HAVE_I386)
G_GNUC_INTERNAL void _resin_x86_set_breakpoint (gsize * dr7, gsize * dr0,
    guint breakpoint_id, ResinAddress address);
G_GNUC_INTERNAL void _resin_x86_unset_breakpoint (gsize * dr7, gsize * dr0,
    guint breakpoint_id);
G_GNUC_INTERNAL void _resin_x86_set_watchpoint (gsize * dr7, gsize * dr0,
    guint watchpoint_id, ResinAddress address, gsize size,
    ResinWatchConditions conditions);
G_GNUC_INTERNAL void _resin_x86_unset_watchpoint (gsize * dr7, gsize * dr0,
    guint watchpoint_id);
#elif defined (HAVE_ARM)
G_GNUC_INTERNAL void _resin_arm_set_breakpoint (guint32 * bcr, guint32 * bvr,
    guint breakpoint_id, ResinAddress address);
G_GNUC_INTERNAL void _resin_arm_unset_breakpoint (guint32 * bcr, guint32 * bvr,
    guint breakpoint_id);
G_GNUC_INTERNAL void _resin_arm_set_watchpoint (guint32 * wcr, guint32 * wvr,
    guint watchpoint_id, ResinAddress address, gsize size,
    ResinWatchConditions conditions);
G_GNUC_INTERNAL void _resin_arm_unset_watchpoint (guint32 * wcr, guint32 * wvr,
    guint watchpoint_id);
#elif defined (HAVE_ARM64)
# if defined (HAVE_WINDOWS)
typedef guint32 ResinArm64CtrlReg;
# else
typedef guint64 ResinArm64CtrlReg;
# endif
G_GNUC_INTERNAL void _resin_arm64_set_breakpoint (ResinArm64CtrlReg * bcr,
    guint64 * bvr, guint breakpoint_id, ResinAddress address);
G_GNUC_INTERNAL void _resin_arm64_unset_breakpoint (ResinArm64CtrlReg * bcr,
    guint64 * bvr, guint breakpoint_id);
G_GNUC_INTERNAL void _resin_arm64_set_watchpoint (ResinArm64CtrlReg * wcr,
    guint64 * wvr, guint watchpoint_id, ResinAddress address, gsize size,
    ResinWatchConditions conditions);
G_GNUC_INTERNAL void _resin_arm64_unset_watchpoint (ResinArm64CtrlReg * wcr,
    guint64 * wvr, guint watchpoint_id);
#elif defined (HAVE_MIPS)
G_GNUC_INTERNAL void _resin_mips_set_breakpoint (gsize * watch_lo,
    guint16 * watch_hi, guint breakpoint_id, ResinAddress address);
G_GNUC_INTERNAL void _resin_mips_unset_breakpoint (gsize * watch_lo,
    guint16 * watch_hi, guint breakpoint_id);
G_GNUC_INTERNAL void _resin_mips_set_watchpoint (gsize * watch_lo,
    guint16 * watch_hi, guint watchpoint_id, ResinAddress address, gsize size,
    ResinWatchConditions conditions);
G_GNUC_INTERNAL void _resin_mips_unset_watchpoint (gsize * watch_lo,
    guint16 * watch_hi, guint watchpoint_id);
#endif

G_END_DECLS

#endif
