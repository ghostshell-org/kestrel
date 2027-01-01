/*
 * Copyright (C) 2022-2026 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#ifndef __RESIN_LINUX_PRIV_H__
#define __RESIN_LINUX_PRIV_H__

#include "resinmodule.h"

#include <dlfcn.h>
#include <fcntl.h>
#include <glib.h>
#include <pthread.h>
#include <unistd.h>

#ifndef O_CLOEXEC
# define O_CLOEXEC 0x80000
#endif

G_BEGIN_DECLS

typedef struct _ResinProgramModules ResinProgramModules;
typedef guint ResinProgramRuntimeLinker;
typedef struct _ResinProcMapsIter ResinProcMapsIter;

#ifndef HAVE_GLIBC
typedef struct _ResinLinuxPThread ResinLinuxPThread;
#endif
typedef struct _ResinGlibcList ResinGlibcList;
typedef int ResinGlibcLock;

struct _ResinProgramModules
{
  ResinModule * program;
  ResinModule * interpreter;
  ResinModule * vdso;
  ResinProgramRuntimeLinker rtld;
};

enum _ResinProgramRuntimeLinker
{
  RESIN_PROGRAM_RTLD_NONE,
  RESIN_PROGRAM_RTLD_SHARED,
};

struct _ResinProcMapsIter
{
  gint fd;
  gchar buffer[(2 * PATH_MAX) + 1];
  gchar * read_cursor;
  gchar * write_cursor;
};

struct _ResinLinuxPThreadSpec
{
  int (* set_name) (pthread_t thread, const char * name);

#if defined (HAVE_GLIBC)
  gsize flink_offset;
  gsize blink_offset;
  ResinGlibcList * stack_used;
  ResinGlibcList * stack_user;
  ResinGlibcLock * stack_lock;
  gsize tid_offset;
#elif defined (HAVE_MUSL)
  ResinLinuxPThread * main_thread;
  void (* tl_lock) (void);
  void (* tl_unlock) (void);
#elif defined (HAVE_ANDROID)
  ResinLinuxPThread ** thread_list;
  pthread_rwlock_t * thread_list_lock;
  guint tcb_offset;
#endif

  gpointer start_impl;
  gpointer start_c11_impl;
  guint start_routine_offset;
  guint start_parameter_offset;

  gpointer terminate_impl;
};

struct _ResinGlibcList
{
  ResinGlibcList * next;
  ResinGlibcList * prev;
};

#ifndef HAVE_GLIBC
struct _ResinLinuxPThread
{
# if defined (HAVE_MUSL)
  gpointer self;
#  ifdef HAVE_I386
  gpointer dtv;
#  endif
  ResinLinuxPThread * prev;
  ResinLinuxPThread * next;
  gpointer sysinfo;
#  ifdef HAVE_I386
  gsize canary;
#  endif
  int tid;
  int errno_val;
  volatile int detach_state;
  volatile int cancel;
  volatile guint8 canceldisable;
  volatile guint8 cancelasync;
  guint8 tsd_used : 1;
  guint8 dlerror_flag : 1;
  guint8 * map_base;
  gsize map_size;
  gpointer stack;
# elif defined (HAVE_ANDROID)
  ResinLinuxPThread * next;
  ResinLinuxPThread * prev;
  pid_t tid;
# endif
};
#endif

G_GNUC_INTERNAL const ResinProgramModules * _resin_query_program_modules (void);

G_GNUC_INTERNAL const Dl_info * _resin_process_get_libc_info (void);
#ifdef HAVE_GLIBC
G_GNUC_INTERNAL gpointer _resin_linux_find_thread_terminate_impl (void);
#endif

G_GNUC_INTERNAL void resin_proc_maps_iter_init_for_self (ResinProcMapsIter * iter);
G_GNUC_INTERNAL void resin_proc_maps_iter_init_for_pid (ResinProcMapsIter * iter,
    pid_t pid);
G_GNUC_INTERNAL void resin_proc_maps_iter_destroy (ResinProcMapsIter * iter);

G_GNUC_INTERNAL gboolean resin_proc_maps_iter_next (ResinProcMapsIter * iter,
    const gchar ** line);

G_GNUC_INTERNAL gboolean _resin_try_translate_vdso_name (gchar * name);

G_GNUC_INTERNAL void _resin_acquire_dumpability (void);
G_GNUC_INTERNAL void _resin_release_dumpability (void);

G_END_DECLS

#endif
