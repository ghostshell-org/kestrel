/*
 * Copyright (C) 2022-2026 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 * Copyright (C) 2023 Francesco Tamagni <mrmacete@protonmail.ch>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#include "resinprocess-priv.h"

#include "resin-init.h"
#include "resinmodule-elf.h"
#include "resin/resinfreebsd.h"
#include "resinfreebsd-priv.h"
#ifdef HAVE_PROSPERO
# include "resinprocess-prospero.h"
#endif

#include <dlfcn.h>
#include <errno.h>
#include <pthread_np.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <ucontext.h>
#include <unistd.h>
#include <sys/ptrace.h>
#include <sys/syscall.h>
#include <sys/sysctl.h>
#include <sys/thr.h>
#include <sys/types.h>
#include <sys/user.h>
#include <sys/wait.h>

#define RESIN_TEMP_FAILURE_RETRY(expression) \
    ({ \
      gssize __result; \
      \
      do __result = (expression); \
      while (__result == -EINTR); \
      \
      __result; \
    })

#define resin_sys_fork() resin_freebsd_syscall (SYS_fork, 0, 0, 0, 0)
#define resin_sys_exit(status) resin_freebsd_syscall (SYS_exit, status, 0, 0, 0)
#define resin_sys_socketpair(domain, type, protocol, fds) \
    resin_freebsd_syscall (SYS_socketpair, domain, type, protocol, \
        GPOINTER_TO_SIZE (fds))
#define resin_sys_read(fd, buffer, length) \
    resin_freebsd_syscall (SYS_read, fd, GPOINTER_TO_SIZE (buffer), length, 0)
#define resin_sys_write(fd, buffer, length) \
    resin_freebsd_syscall (SYS_write, fd, GPOINTER_TO_SIZE (buffer), length, 0)
#define resin_sys_close(fd) resin_freebsd_syscall (SYS_close, fd, 0, 0, 0)
#define resin_sys_waitpid(pid, status) \
    resin_freebsd_syscall (SYS_wait4, pid, GPOINTER_TO_SIZE (status), 0, 0)
#ifdef HAVE_PROSPERO
# define resin_sys_ptrace(request, pid, addr, data) \
    ({ \
      gssize __result = _resin_prospero_ptrace (request, pid, \
          (caddr_t) (addr), data); \
      \
      (__result == -1) ? -errno : __result; \
    })
# define resin_sys_interrupt_thread(pid, tid) \
    resin_freebsd_syscall (SYS_kill, pid, SIGSTOP, 0, 0)
#else
# define resin_sys_ptrace(request, pid, addr, data) \
    resin_freebsd_syscall (SYS_ptrace, request, pid, GPOINTER_TO_SIZE (addr), \
        data)
# define resin_sys_interrupt_thread(pid, tid) \
    resin_freebsd_syscall (SYS_thr_kill2, pid, tid, SIGSTOP, 0)
#endif

typedef struct _ResinModifyThreadContext ResinModifyThreadContext;
typedef struct _ResinEmitRangesContext ResinEmitRangesContext;

struct _ResinModifyThreadContext
{
  gint fd[2];
  pid_t pid;
  lwpid_t target_thread;
  lwpid_t interruptible_thread;
};

struct _ResinEmitRangesContext
{
  ResinPageProtection prot;
  ResinFoundRangeFunc func;
  gpointer user_data;
};

static void resin_deinit_libc_module (void);

static void resin_do_modify_thread (ResinModifyThreadContext * ctx);
static gboolean resin_regs_differ (const struct reg * a, const struct reg * b);
static void resin_apply_modified_regs (lwpid_t thread,
    const struct reg * observed, const struct reg * modified);
static void resin_merge_regs (struct reg * current, const struct reg * observed,
    const struct reg * modified);
static gboolean resin_read_chunk (gint fd, gpointer buffer, gsize length);
static gboolean resin_write_chunk (gint fd, gconstpointer buffer, gsize length);
static gboolean resin_wait_for_child_signal (pid_t pid, gint expected_signal);
static gssize resin_freebsd_syscall (gsize n, gsize a, gsize b, gsize c,
    gsize d);

static gchar * resin_query_program_path_for_target (int target, GError ** error);

#ifndef HAVE_PROSPERO
static struct kinfo_proc * resin_query_threads (guint * count);
static gboolean resin_thread_details_from_proc (ResinThreadDetails * thread,
    const struct kinfo_proc * p, ResinThreadFlags flags);
static void resin_store_cpu_context (ResinThreadId thread_id,
    ResinCpuContext * cpu_context, gpointer user_data);
static ResinThreadState resin_thread_state_from_proc (const struct kinfo_proc * p);
#endif
static gboolean resin_emit_range_from_vm_entry (
    const struct kinfo_vmentry * entry, gpointer user_data);
static ResinPageProtection resin_page_protection_from_vmentry (int native_prot);

static ResinModule * resin_libc_module;

ResinModule *
resin_process_get_libc_module (void)
{
  static gsize modules_value = 0;

  if (g_once_init_enter (&modules_value))
  {
    const gchar * symbol_in_libc = "exit";
    gpointer addr_in_libc;

    addr_in_libc = dlsym (RTLD_NEXT, symbol_in_libc);
    if (addr_in_libc == NULL)
    {
      addr_in_libc = dlsym (RTLD_DEFAULT, symbol_in_libc);
      g_assert (addr_in_libc != NULL);
    }

    resin_libc_module =
        resin_process_find_module_by_address (RESIN_ADDRESS (addr_in_libc));

    _resin_register_destructor (resin_deinit_libc_module);

    g_once_init_leave (&modules_value, GPOINTER_TO_SIZE (resin_libc_module));
  }

  return GSIZE_TO_POINTER (modules_value);
}

static void
resin_deinit_libc_module (void)
{
  g_object_unref (resin_libc_module);
}

gboolean
resin_process_is_debugger_attached (void)
{
  int mib[4];
  struct kinfo_proc info;
  size_t size;
  int result G_GNUC_UNUSED;

  mib[0] = CTL_KERN;
  mib[1] = KERN_PROC;
  mib[2] = KERN_PROC_PID;
  mib[3] = getpid ();

  size = sizeof (info);

  result = sysctl (mib, G_N_ELEMENTS (mib), &info, &size, NULL, 0);
  g_assert (result == 0);

  return (info.ki_flag & P_TRACED) != 0;
}

ResinProcessId
resin_process_get_id (void)
{
  return getpid ();
}

ResinThreadId
resin_process_get_current_thread_id (void)
{
  return pthread_getthreadid_np ();
}

gboolean
resin_process_has_thread (ResinThreadId thread_id)
{
  return thr_kill (thread_id, 0) == 0;
}

ResinThreadDetails *
resin_process_find_thread_by_id (ResinThreadId thread_id,
                               ResinThreadFlags flags)
{
#ifdef HAVE_PROSPERO
  return _resin_prospero_find_thread_by_id (thread_id, flags);
#else
  ResinThreadDetails * result = NULL;
  struct kinfo_proc * threads;
  guint n, i;

  threads = resin_query_threads (&n);
  if (threads == NULL)
    return NULL;

  for (i = 0; i != n; i++)
  {
    const struct kinfo_proc * p = &threads[i];
    ResinThreadDetails thread = { 0, };

    if (p->ki_tid != thread_id)
      continue;

    if (resin_thread_details_from_proc (&thread, p, flags))
      result = resin_thread_details_copy (&thread);
    break;
  }

  g_free (threads);

  return result;
#endif
}

gboolean
resin_process_modify_thread (ResinThreadId thread_id,
                           ResinModifyThreadFunc func,
                           gpointer user_data,
                           ResinModifyThreadFlags flags)
{
  gboolean success = FALSE;

  if (thread_id == resin_process_get_current_thread_id ())
  {
#ifdef HAVE_PROSPERO
    success = _resin_prospero_modify_current_thread (thread_id, func, user_data);
#else
    ucontext_t uc;
    volatile gboolean modified = FALSE;

    getcontext (&uc);
    if (!modified)
    {
      ResinCpuContext cpu_context;

      resin_freebsd_parse_ucontext (&uc, &cpu_context);
      func (thread_id, &cpu_context, user_data);
      resin_freebsd_unparse_ucontext (&cpu_context, &uc);

      modified = TRUE;
      setcontext (&uc);
    }

    success = TRUE;
#endif
  }
  else
  {
    ResinModifyThreadContext ctx;
    gssize child;
    gint fd;
    struct reg regs;
    ResinCpuContext cpu_context;
    guint i;
    guint8 close_ack;
    gssize n;
    int status;

    if (resin_sys_socketpair (AF_UNIX, SOCK_STREAM, 0, ctx.fd) != 0)
      return FALSE;
    ctx.pid = getpid ();
    ctx.target_thread = thread_id;
    ctx.interruptible_thread = pthread_getthreadid_np ();

    child = resin_sys_fork ();
    if (child < 0)
      goto beach;
    if (child == 0)
    {
      resin_do_modify_thread (&ctx);
      resin_sys_exit (0);
    }

    fd = ctx.fd[0];
    resin_sys_close (ctx.fd[1]);
    ctx.fd[1] = -1;

    if (!resin_read_chunk (fd, &regs, sizeof (regs)))
      goto beach;

    resin_freebsd_parse_regs (&regs, &cpu_context);
    func (thread_id, &cpu_context, user_data);
    resin_freebsd_unparse_regs (&cpu_context, &regs);

    if (!resin_write_chunk (fd, &regs, sizeof (regs)))
      goto beach;

    n = RESIN_TEMP_FAILURE_RETRY (
        resin_sys_read (fd, &close_ack, sizeof (close_ack)));
    if (n != 0)
      goto beach;

    RESIN_TEMP_FAILURE_RETRY (resin_sys_waitpid (child, &status));

    success = TRUE;

beach:
    for (i = 0; i != G_N_ELEMENTS (ctx.fd); i++)
    {
      gint sockfd = ctx.fd[i];
      if (sockfd != -1)
        resin_sys_close (sockfd);
    }
  }

  return success;
}

static void
resin_do_modify_thread (ResinModifyThreadContext * ctx)
{
  const gint fd = ctx->fd[1];
  gboolean attached;
  struct reg observed, modified;

  attached = FALSE;

  resin_sys_close (ctx->fd[0]);
  ctx->fd[0] = -1;

  if (resin_sys_ptrace (PT_ATTACH, ctx->pid, NULL, 0) != 0)
    goto beach;
  attached = TRUE;
  if (!resin_wait_for_child_signal (ctx->pid, SIGSTOP))
    goto beach;

  if (resin_sys_ptrace (PT_GETREGS, ctx->target_thread, &observed, 0) != 0)
    goto beach;
  if (resin_sys_ptrace (PT_SUSPEND, ctx->target_thread, NULL, 0) != 0)
    goto beach;
  if (resin_sys_ptrace (PT_CONTINUE, ctx->pid, GSIZE_TO_POINTER (1), 0) != 0)
    goto beach;

  if (!resin_write_chunk (fd, &observed, sizeof (observed)))
    goto beach;

  if (!resin_read_chunk (fd, &modified, sizeof (modified)))
    goto beach;

  if (resin_sys_interrupt_thread (ctx->pid, ctx->interruptible_thread) != 0)
    goto beach;
  if (!resin_wait_for_child_signal (ctx->pid, SIGSTOP))
    goto beach;
  if (resin_regs_differ (&modified, &observed))
    resin_apply_modified_regs (ctx->target_thread, &observed, &modified);

  goto beach;

beach:
  {
    if (attached)
      resin_sys_ptrace (PT_DETACH, ctx->pid, NULL, 0);

    resin_sys_close (fd);

    return;
  }
}

static gboolean
resin_regs_differ (const struct reg * a,
                 const struct reg * b)
{
  const guint8 * x = (const guint8 *) a;
  const guint8 * y = (const guint8 *) b;
  gsize i;

  for (i = 0; i != sizeof (struct reg); i++)
  {
    if (x[i] != y[i])
      return TRUE;
  }

  return FALSE;
}

static void
resin_apply_modified_regs (lwpid_t thread,
                         const struct reg * observed,
                         const struct reg * modified)
{
  struct reg regs;

  if (resin_sys_ptrace (PT_GETREGS, thread, &regs, 0) != 0)
    return;

  resin_merge_regs (&regs, observed, modified);
  resin_sys_ptrace (PT_SETREGS, thread, &regs, 0);
}

static void
resin_merge_regs (struct reg * current,
                const struct reg * observed,
                const struct reg * modified)
{
  guint8 * c = (guint8 *) current;
  const guint8 * o = (const guint8 *) observed;
  const guint8 * m = (const guint8 *) modified;
  gsize i;

  for (i = 0; i != sizeof (struct reg); i++)
  {
    if (m[i] != o[i])
      c[i] = m[i];
  }
}

static gboolean
resin_read_chunk (gint fd,
                gpointer buffer,
                gsize length)
{
  gpointer cursor = buffer;
  gsize remaining = length;

  while (remaining != 0)
  {
    ssize_t n;

    n = RESIN_TEMP_FAILURE_RETRY (resin_sys_read (fd, cursor, remaining));
    if (n <= 0)
      return FALSE;

    cursor += n;
    remaining -= n;
  }

  return TRUE;
}

static gboolean
resin_write_chunk (gint fd,
                 gconstpointer buffer,
                 gsize length)
{
  gconstpointer cursor = buffer;
  gsize remaining = length;

  while (remaining != 0)
  {
    ssize_t n;

    n = RESIN_TEMP_FAILURE_RETRY (resin_sys_write (fd, cursor, remaining));
    if (n <= 0)
      return FALSE;

    cursor += n;
    remaining -= n;
  }

  return TRUE;
}

static gboolean
resin_wait_for_child_signal (pid_t pid,
                           gint expected_signal)
{
  int status;

  if (RESIN_TEMP_FAILURE_RETRY (resin_sys_waitpid (pid, &status)) < 0)
    return FALSE;

  if (!WIFSTOPPED (status))
    return FALSE;

  return WSTOPSIG (status) == expected_signal;
}

static gssize
resin_freebsd_syscall (gsize n,
                     gsize a,
                     gsize b,
                     gsize c,
                     gsize d)
{
  gssize result;

#if defined (HAVE_PROSPERO)
  result = syscall (n, a, b, c, d);
  if (result == -1)
    result = -errno;
#elif defined (HAVE_I386) && GLIB_SIZEOF_VOID_P == 4
  asm volatile (
      "pushl %%edx\n\t"
      "pushl %%ecx\n\t"
      "pushl %%edi\n\t"
      "pushl %%esi\n\t"
      "pushl %%eax\n\t"
      "int $0x80\n\t"
      "jnc 1f\n\t"
      "negl %%eax\n\t"
      "1:\n\t"
      "addl $20, %%esp\n\t"
      : "=a" (result),
        "+c" (c),
        "+d" (d)
      : "0" (n),
        "S" (a),
        "D" (b)
      : "memory", "cc"
  );
#elif defined (HAVE_I386) && GLIB_SIZEOF_VOID_P == 8
  register gsize r10 asm ("r10") = d;

  asm volatile (
      "syscall\n\t"
      "jnc 1f\n\t"
      "negq %%rax\n\t"
      "1:\n\t"
      : "=a" (result),
        "+D" (a),
        "+S" (b),
        "+d" (c),
        "+r" (r10)
      : "0" (n)
      : "rcx", "r8", "r9", "r11", "memory", "cc"
  );
#elif defined (HAVE_ARM64)
  register gsize x8 asm ("x8") = n;
  register gsize x0 asm ("x0") = a;
  register gsize x1 asm ("x1") = b;
  register gsize x2 asm ("x2") = c;
  register gsize x3 asm ("x3") = d;

  asm volatile (
      "svc 0\n\t"
      "b.cc 1f\n\t"
      "neg x0, x0\n\t"
      "1:\n\t"
      : "+r" (x0),
        "+r" (x1),
        "+r" (x2),
        "+r" (x3)
      : "r" (x8)
      : "memory", "cc"
  );

  result = x0;
#else
# error FIXME
#endif

  return result;
}

void
_resin_process_enumerate_threads (ResinFoundThreadFunc func,
                                gpointer user_data,
                                ResinThreadFlags flags)
{
#ifdef HAVE_PROSPERO
  _resin_prospero_enumerate_threads (func, user_data, flags);
#else
  struct kinfo_proc * threads;
  guint n, i;

  threads = resin_query_threads (&n);
  if (threads == NULL)
    return;

  for (i = 0; i != n; i++)
  {
    ResinThreadDetails thread = { 0, };

    if (!resin_thread_details_from_proc (&thread, &threads[i], flags))
      continue;

    if (!func (&thread, user_data))
      break;
  }

  g_free (threads);
#endif
}

#ifndef HAVE_PROSPERO

static struct kinfo_proc *
resin_query_threads (guint * count)
{
  struct kinfo_proc * threads = NULL;
  int mib[4];
  size_t size;

  mib[0] = CTL_KERN;
  mib[1] = KERN_PROC;
  mib[2] = KERN_PROC_PID | KERN_PROC_INC_THREAD;
  mib[3] = getpid ();

  size = 0;
  if (sysctl (mib, G_N_ELEMENTS (mib), NULL, &size, NULL, 0) != 0)
    return NULL;

  while (TRUE)
  {
    size_t previous_size;
    gboolean still_too_small;

    threads = g_realloc (threads, size);

    previous_size = size;
    if (sysctl (mib, G_N_ELEMENTS (mib), threads, &size, NULL, 0) == 0)
      break;

    still_too_small = errno == ENOMEM && size == previous_size;
    if (!still_too_small)
    {
      g_free (threads);
      return NULL;
    }

    size += size / 10;
  }

  *count = size / sizeof (struct kinfo_proc);

  return threads;
}

static gboolean
resin_thread_details_from_proc (ResinThreadDetails * thread,
                              const struct kinfo_proc * p,
                              ResinThreadFlags flags)
{
  thread->id = p->ki_tid;

  if ((flags & RESIN_THREAD_FLAGS_NAME) != 0)
  {
    if (p->ki_tdname[0] != '\0')
    {
      thread->name = p->ki_tdname;
      thread->flags |= RESIN_THREAD_FLAGS_NAME;
    }
  }

  if ((flags & RESIN_THREAD_FLAGS_STATE) != 0)
  {
    thread->state = resin_thread_state_from_proc (p);
    thread->flags |= RESIN_THREAD_FLAGS_STATE;
  }

  if ((flags & RESIN_THREAD_FLAGS_CPU_CONTEXT) != 0)
  {
    if (!resin_process_modify_thread (thread->id, resin_store_cpu_context,
          &thread->cpu_context, RESIN_MODIFY_THREAD_FLAGS_ABORT_SAFELY))
      return FALSE;
    thread->flags |= RESIN_THREAD_FLAGS_CPU_CONTEXT;
  }

  return TRUE;
}

static void
resin_store_cpu_context (ResinThreadId thread_id,
                       ResinCpuContext * cpu_context,
                       gpointer user_data)
{
  memcpy (user_data, cpu_context, sizeof (ResinCpuContext));
}

#endif

gchar *
resin_freebsd_query_program_path_for_self (GError ** error)
{
  return resin_query_program_path_for_target (-1, error);
}

gchar *
resin_freebsd_query_program_path_for_pid (pid_t pid,
                                        GError ** error)
{
  return resin_query_program_path_for_target (pid, error);
}

static gchar *
resin_query_program_path_for_target (int target,
                                   GError ** error)
{
  gchar * path;
  size_t size;
  int mib[4];

  size = PATH_MAX;
  path = g_malloc (size);

  mib[0] = CTL_KERN;
  mib[1] = KERN_PROC;
  mib[2] = KERN_PROC_PATHNAME;
  mib[3] = target;

  if (sysctl (mib, G_N_ELEMENTS (mib), path, &size, NULL, 0) != 0)
    goto failure;

  if (size == 0)
    path[0] = '\0';

  return path;

failure:
  {
    g_set_error (error, RESIN_ERROR, RESIN_ERROR_FAILED, "%s", g_strerror (errno));
    g_free (path);
    return NULL;
  }
}

gboolean
_resin_process_collect_main_module (ResinModule * module,
                                  gpointer user_data)
{
  ResinModule ** out = user_data;

  *out = g_object_ref (module);

  return FALSE;
}

void
_resin_process_enumerate_modules (ResinFoundModuleFunc func,
                                gpointer user_data)
{
}

void
_resin_process_enumerate_ranges (ResinPageProtection prot,
                               ResinFoundRangeFunc func,
                               gpointer user_data)
{
  resin_freebsd_enumerate_ranges (getpid (), prot, func, user_data);
}

void
resin_freebsd_enumerate_ranges (pid_t pid,
                              ResinPageProtection prot,
                              ResinFoundRangeFunc func,
                              gpointer user_data)
{
  ResinEmitRangesContext ctx;

  ctx.prot = prot;
  ctx.func = func;
  ctx.user_data = user_data;

  _resin_freebsd_enumerate_vm_entries (pid, resin_emit_range_from_vm_entry, &ctx);
}

static gboolean
resin_emit_range_from_vm_entry (const struct kinfo_vmentry * entry,
                              gpointer user_data)
{
  ResinEmitRangesContext * ctx = user_data;
  ResinRangeDetails details;
  ResinMemoryRange range;
  ResinFileMapping file;

  range.base_address = entry->kve_start;
  range.size = entry->kve_end - entry->kve_start;

  details.range = &range;
  details.protection = resin_page_protection_from_vmentry (entry->kve_protection);
  if (entry->kve_type == KVME_TYPE_VNODE)
  {
    file.path = entry->kve_path;
    file.offset = entry->kve_offset;
    file.size = entry->kve_vn_size;

    details.file = &file;
  }
  else
  {
    details.file = NULL;
  }

  if ((details.protection & ctx->prot) != ctx->prot)
    return TRUE;

  return ctx->func (&details, ctx->user_data);
}

void
_resin_freebsd_enumerate_vm_entries (pid_t pid,
                                   ResinFoundVmEntryFunc func,
                                   gpointer user_data)
{
  int mib[4];
  gpointer entries = NULL;
  gpointer cursor, end;
  size_t size;

  mib[0] = CTL_KERN;
  mib[1] = KERN_PROC;
  mib[2] = KERN_PROC_VMMAP;
  mib[3] = pid;

  size = 0;
  if (sysctl (mib, G_N_ELEMENTS (mib), NULL, &size, NULL, 0) != 0)
    goto beach;

  while (TRUE)
  {
    size_t previous_size;
    gboolean still_too_small;

    entries = g_realloc (entries, size);

    previous_size = size;
    if (sysctl (mib, G_N_ELEMENTS (mib), entries, &size, NULL, 0) == 0)
      break;

    still_too_small = errno == ENOMEM && size == previous_size;
    if (!still_too_small)
      goto beach;

    size = size * 4 / 3;
  }

  cursor = entries;
  end = entries + size;

  while (cursor != end)
  {
    const struct kinfo_vmentry * e = cursor;

    if (e->kve_structsize == 0)
      break;

    if (!func (e, user_data))
      goto beach;

    cursor += e->kve_structsize;
  }

beach:
  g_free (entries);
}

void
resin_process_enumerate_malloc_ranges (ResinFoundMallocRangeFunc func,
                                     gpointer user_data)
{
  /* Not implemented */
}

guint
resin_thread_try_get_ranges (ResinMemoryRange * ranges,
                           guint max_length)
{
  guint n = 0;
  pthread_attr_t attr;
  void * stack_addr;
  size_t stack_size;
  ResinMemoryRange * range;

  pthread_attr_init (&attr);

  if (pthread_attr_get_np (pthread_self (), &attr) != 0)
    goto beach;

  if (pthread_attr_getstack (&attr, &stack_addr, &stack_size) != 0)
    goto beach;

  range = &ranges[0];
  range->base_address = RESIN_ADDRESS (stack_addr);
  range->size = stack_size;

  n = 1;

beach:
  pthread_attr_destroy (&attr);

  return n;
}

gint
resin_thread_get_system_error (void)
{
  return errno;
}

void
resin_thread_set_system_error (gint value)
{
  errno = value;
}

gboolean
resin_thread_suspend (ResinThreadId thread_id,
                    GError ** error)
{
  if (thr_kill (thread_id, SIGSTOP) != 0)
    goto failure;

  return TRUE;

failure:
  {
    g_set_error (error, RESIN_ERROR, RESIN_ERROR_FAILED, "%s", g_strerror (errno));
    return FALSE;
  }
}

gboolean
resin_thread_resume (ResinThreadId thread_id,
                   GError ** error)
{
  if (thr_kill (thread_id, SIGCONT) != 0)
    goto failure;

  return TRUE;

failure:
  {
    g_set_error (error, RESIN_ERROR, RESIN_ERROR_FAILED, "%s", g_strerror (errno));
    return FALSE;
  }
}

gboolean
resin_thread_set_hardware_breakpoint (ResinThreadId thread_id,
                                    guint breakpoint_id,
                                    ResinAddress address,
                                    GError ** error)
{
  g_set_error (error, RESIN_ERROR, RESIN_ERROR_NOT_SUPPORTED,
      "Hardware breakpoints are not yet supported on this platform");
  return FALSE;
}

gboolean
resin_thread_unset_hardware_breakpoint (ResinThreadId thread_id,
                                      guint breakpoint_id,
                                      GError ** error)
{
  g_set_error (error, RESIN_ERROR, RESIN_ERROR_NOT_SUPPORTED,
      "Hardware breakpoints are not yet supported on this platform");
  return FALSE;
}

gboolean
resin_thread_set_hardware_watchpoint (ResinThreadId thread_id,
                                    guint watchpoint_id,
                                    ResinAddress address,
                                    gsize size,
                                    ResinWatchConditions wc,
                                    GError ** error)
{
  g_set_error (error, RESIN_ERROR, RESIN_ERROR_NOT_SUPPORTED,
      "Hardware watchpoints are not yet supported on this platform");
  return FALSE;
}

gboolean
resin_thread_unset_hardware_watchpoint (ResinThreadId thread_id,
                                      guint watchpoint_id,
                                      GError ** error)
{
  g_set_error (error, RESIN_ERROR, RESIN_ERROR_NOT_SUPPORTED,
      "Hardware watchpoints are not yet supported on this platform");
  return FALSE;
}

#ifndef HAVE_PROSPERO

static ResinThreadState
resin_thread_state_from_proc (const struct kinfo_proc * p)
{
  switch (p->ki_stat)
  {
    case SRUN:
      return RESIN_THREAD_RUNNING;
    case SSTOP:
      return RESIN_THREAD_STOPPED;
    case SIDL:
    case SSLEEP:
    case SWAIT:
    case SLOCK:
      return RESIN_THREAD_WAITING;
    case SZOMB:
      return RESIN_THREAD_UNINTERRUPTIBLE;
    default:
      g_assert_not_reached ();
  }
}

#endif

static ResinPageProtection
resin_page_protection_from_vmentry (int native_prot)
{
  ResinPageProtection prot = RESIN_PAGE_NO_ACCESS;

  if ((native_prot & KVME_PROT_READ) != 0)
    prot |= RESIN_PAGE_READ;
  if ((native_prot & KVME_PROT_WRITE) != 0)
    prot |= RESIN_PAGE_WRITE;
  if ((native_prot & KVME_PROT_EXEC) != 0)
    prot |= RESIN_PAGE_EXECUTE;

  return prot;
}

void
resin_freebsd_parse_ucontext (const ucontext_t * uc,
                            ResinCpuContext * ctx)
{
#if defined (HAVE_I386) && GLIB_SIZEOF_VOID_P == 4
  const mcontext_t * mc = &uc->uc_mcontext;

  ctx->eip = mc->mc_eip;

  ctx->edi = mc->mc_edi;
  ctx->esi = mc->mc_esi;
  ctx->ebp = mc->mc_ebp;
  ctx->esp = mc->mc_esp;
  ctx->ebx = mc->mc_ebx;
  ctx->edx = mc->mc_edx;
  ctx->ecx = mc->mc_ecx;
  ctx->eax = mc->mc_eax;

  ctx->xmm = NULL;
#elif defined (HAVE_I386) && GLIB_SIZEOF_VOID_P == 8
  const mcontext_t * mc = &uc->uc_mcontext;

  ctx->rip = mc->mc_rip;

  ctx->r15 = mc->mc_r15;
  ctx->r14 = mc->mc_r14;
  ctx->r13 = mc->mc_r13;
  ctx->r12 = mc->mc_r12;
  ctx->r11 = mc->mc_r11;
  ctx->r10 = mc->mc_r10;
  ctx->r9 = mc->mc_r9;
  ctx->r8 = mc->mc_r8;

  ctx->rdi = mc->mc_rdi;
  ctx->rsi = mc->mc_rsi;
  ctx->rbp = mc->mc_rbp;
  ctx->rsp = mc->mc_rsp;
  ctx->rbx = mc->mc_rbx;
  ctx->rdx = mc->mc_rdx;
  ctx->rcx = mc->mc_rcx;
  ctx->rax = mc->mc_rax;

  ctx->xmm = (ResinX86VectorReg *)
      ((const guint8 *) mc->mc_fpstate + RESIN_FXSAVE_OFFSET_XMM);
#elif defined (HAVE_ARM64)
  const struct gpregs * gp = &uc->uc_mcontext.mc_gpregs;
  gsize i;

  ctx->pc = gp->gp_elr;
  ctx->sp = gp->gp_sp;
  ctx->nzcv = 0;

  for (i = 0; i != G_N_ELEMENTS (ctx->x); i++)
    ctx->x[i] = gp->gp_x[i];
  ctx->fp = gp->gp_x[29];
  ctx->lr = gp->gp_lr;

  if ((uc->uc_mcontext.mc_flags & _MC_FP_VALID) != 0)
    memcpy (ctx->v, uc->uc_mcontext.mc_fpregs.fp_q, sizeof (ctx->v));
  else
    memset (ctx->v, 0, sizeof (ctx->v));
#else
# error FIXME
#endif
}

void
resin_freebsd_unparse_ucontext (const ResinCpuContext * ctx,
                              ucontext_t * uc)
{
#if defined (HAVE_I386) && GLIB_SIZEOF_VOID_P == 4
  mcontext_t * mc = &uc->uc_mcontext;

  mc->mc_eip = ctx->eip;

  mc->mc_edi = ctx->edi;
  mc->mc_esi = ctx->esi;
  mc->mc_ebp = ctx->ebp;
  mc->mc_esp = ctx->esp;
  mc->mc_ebx = ctx->ebx;
  mc->mc_edx = ctx->edx;
  mc->mc_ecx = ctx->ecx;
  mc->mc_eax = ctx->eax;
#elif defined (HAVE_I386) && GLIB_SIZEOF_VOID_P == 8
  mcontext_t * mc = &uc->uc_mcontext;

  mc->mc_rip = ctx->rip;

  mc->mc_r15 = ctx->r15;
  mc->mc_r14 = ctx->r14;
  mc->mc_r13 = ctx->r13;
  mc->mc_r12 = ctx->r12;
  mc->mc_r11 = ctx->r11;
  mc->mc_r10 = ctx->r10;
  mc->mc_r9 = ctx->r9;
  mc->mc_r8 = ctx->r8;

  mc->mc_rdi = ctx->rdi;
  mc->mc_rsi = ctx->rsi;
  mc->mc_rbp = ctx->rbp;
  mc->mc_rsp = ctx->rsp;
  mc->mc_rbx = ctx->rbx;
  mc->mc_rdx = ctx->rdx;
  mc->mc_rcx = ctx->rcx;
  mc->mc_rax = ctx->rax;
#elif defined (HAVE_ARM64)
  struct gpregs * gp = &uc->uc_mcontext.mc_gpregs;
  gsize i;

  gp->gp_elr = ctx->pc;
  gp->gp_sp = ctx->sp;

  for (i = 0; i != G_N_ELEMENTS (ctx->x); i++)
    gp->gp_x[i] = ctx->x[i];
  gp->gp_x[29] = ctx->fp;
  gp->gp_lr = ctx->lr;

  uc->uc_mcontext.mc_flags = _MC_FP_VALID;
  memcpy (uc->uc_mcontext.mc_fpregs.fp_q, ctx->v, sizeof (ctx->v));
#else
# error FIXME
#endif
}

void
resin_freebsd_parse_regs (const struct reg * regs,
                        ResinCpuContext * ctx)
{
#if defined (HAVE_I386) && GLIB_SIZEOF_VOID_P == 4
  ctx->eip = regs->r_eip;

  ctx->edi = regs->r_edi;
  ctx->esi = regs->r_esi;
  ctx->ebp = regs->r_ebp;
  ctx->esp = regs->r_esp;
  ctx->ebx = regs->r_ebx;
  ctx->edx = regs->r_edx;
  ctx->ecx = regs->r_ecx;
  ctx->eax = regs->r_eax;

  ctx->xmm = NULL;
#elif defined (HAVE_I386) && GLIB_SIZEOF_VOID_P == 8
  ctx->rip = regs->r_rip;

  ctx->r15 = regs->r_r15;
  ctx->r14 = regs->r_r14;
  ctx->r13 = regs->r_r13;
  ctx->r12 = regs->r_r12;
  ctx->r11 = regs->r_r11;
  ctx->r10 = regs->r_r10;
  ctx->r9 = regs->r_r9;
  ctx->r8 = regs->r_r8;

  ctx->rdi = regs->r_rdi;
  ctx->rsi = regs->r_rsi;
  ctx->rbp = regs->r_rbp;
  ctx->rsp = regs->r_rsp;
  ctx->rbx = regs->r_rbx;
  ctx->rdx = regs->r_rdx;
  ctx->rcx = regs->r_rcx;
  ctx->rax = regs->r_rax;

  ctx->xmm = NULL;
#elif defined (HAVE_ARM64)
  gsize i;

  ctx->pc = regs->elr;
  ctx->sp = regs->sp;

  for (i = 0; i != G_N_ELEMENTS (ctx->x); i++)
    ctx->x[i] = regs->x[i];
  ctx->fp = regs->x[29];
  ctx->lr = regs->lr;
#else
# error FIXME
#endif
}

void
resin_freebsd_unparse_regs (const ResinCpuContext * ctx,
                          struct reg * regs)
{
#if defined (HAVE_I386) && GLIB_SIZEOF_VOID_P == 4
  regs->r_eip = ctx->eip;

  regs->r_edi = ctx->edi;
  regs->r_esi = ctx->esi;
  regs->r_ebp = ctx->ebp;
  regs->r_esp = ctx->esp;
  regs->r_ebx = ctx->ebx;
  regs->r_edx = ctx->edx;
  regs->r_ecx = ctx->ecx;
  regs->r_eax = ctx->eax;
#elif defined (HAVE_I386) && GLIB_SIZEOF_VOID_P == 8
  regs->r_rip = ctx->rip;

  regs->r_r15 = ctx->r15;
  regs->r_r14 = ctx->r14;
  regs->r_r13 = ctx->r13;
  regs->r_r12 = ctx->r12;
  regs->r_r11 = ctx->r11;
  regs->r_r10 = ctx->r10;
  regs->r_r9 = ctx->r9;
  regs->r_r8 = ctx->r8;

  regs->r_rdi = ctx->rdi;
  regs->r_rsi = ctx->rsi;
  regs->r_rbp = ctx->rbp;
  regs->r_rsp = ctx->rsp;
  regs->r_rbx = ctx->rbx;
  regs->r_rdx = ctx->rdx;
  regs->r_rcx = ctx->rcx;
  regs->r_rax = ctx->rax;
#elif defined (HAVE_ARM64)
  gsize i;

  regs->elr = ctx->pc;
  regs->sp = ctx->sp;

  for (i = 0; i != G_N_ELEMENTS (ctx->x); i++)
    regs->x[i] = ctx->x[i];
  regs->x[29] = ctx->fp;
  regs->lr = ctx->lr;
#else
# error FIXME
#endif
}
