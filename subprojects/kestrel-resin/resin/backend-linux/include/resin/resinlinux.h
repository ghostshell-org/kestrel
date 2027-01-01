/*
 * Copyright (C) 2012-2025 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#ifndef __RESIN_LINUX_H__
#define __RESIN_LINUX_H__

#include "resinprocess.h"

#include <ucontext.h>

G_BEGIN_DECLS

typedef struct _ResinLinuxPThreadIter ResinLinuxPThreadIter;
typedef struct _ResinLinuxPThreadSpec ResinLinuxPThreadSpec;
typedef struct _ResinLinuxNamedRange ResinLinuxNamedRange;

struct _ResinLinuxPThreadIter
{
#ifdef HAVE_GLIBC
  GList * list;
#else
  gpointer list;
  gpointer node;
  const ResinLinuxPThreadSpec * spec;
#endif
};

struct _ResinLinuxNamedRange
{
  const gchar * name;
  gpointer base;
  gsize size;
};

RESIN_API gboolean resin_linux_check_kernel_version (guint major, guint minor,
    guint micro);
RESIN_API ResinCpuType resin_linux_cpu_type_from_file (const gchar * path,
    GError ** error);
RESIN_API ResinCpuType resin_linux_cpu_type_from_pid (pid_t pid, GError ** error);
RESIN_API ResinCpuType resin_linux_cpu_type_from_auxv (gconstpointer auxv,
    gsize auxv_size);
RESIN_API void resin_linux_pthread_iter_init (ResinLinuxPThreadIter * iter,
    const ResinLinuxPThreadSpec * spec);
RESIN_API gboolean resin_linux_pthread_iter_next (ResinLinuxPThreadIter * self,
    pthread_t * thread);
RESIN_API void resin_linux_enumerate_ranges (pid_t pid, ResinPageProtection prot,
    ResinFoundRangeFunc func, gpointer user_data);
RESIN_API GHashTable * resin_linux_collect_named_ranges (void);
RESIN_API gchar * resin_linux_query_thread_name (ResinThreadId id);
RESIN_API gboolean resin_linux_query_thread_state (ResinThreadId tid,
    ResinThreadState * state);
RESIN_API gboolean resin_linux_query_thread_cpu_context (ResinThreadId tid,
    ResinCpuContext * ctx);
RESIN_API ResinThreadId resin_linux_query_pthread_tid (pthread_t thread,
    const ResinLinuxPThreadSpec * spec);
RESIN_API gpointer resin_linux_query_pthread_start_routine (pthread_t thread,
    const ResinLinuxPThreadSpec * spec);
RESIN_API gpointer resin_linux_query_pthread_start_parameter (pthread_t thread,
    const ResinLinuxPThreadSpec * spec);
RESIN_API void resin_linux_lock_pthread_list (const ResinLinuxPThreadSpec * spec);
RESIN_API void resin_linux_unlock_pthread_list (const ResinLinuxPThreadSpec * spec);
RESIN_API const ResinLinuxPThreadSpec * resin_linux_query_pthread_spec (void);

RESIN_API gboolean resin_linux_module_path_matches (const gchar * path,
    const gchar * name_or_path);

RESIN_API void resin_linux_parse_ucontext (const ucontext_t * uc,
    ResinCpuContext * ctx);
RESIN_API void resin_linux_unparse_ucontext (const ResinCpuContext * ctx,
    ucontext_t * uc);

G_END_DECLS

#endif
