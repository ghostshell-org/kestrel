/*
 * Copyright (C) 2026 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#include "resinprocess-prospero.h"

#include <string.h>
#include <unistd.h>
#include <ps5/kernel.h>

#define RESIN_UCONTEXT_SIZE 1216
#define RESIN_SYS_PTRACE 26
#define RESIN_DEBUGGER_AUTHID 0x4800000000010003

#define RESIN_PROC_THREAD_LIST_OFFSET 0x10
#define RESIN_THREAD_LINK_OFFSET      0x10
#define RESIN_THREAD_ID_OFFSET        0x9c
#define RESIN_THREAD_NAME_OFFSET      0x294
#define RESIN_MAX_THREAD_NAME         20

typedef struct _ResinProsperoUcontext ResinProsperoUcontext;
typedef struct _ResinFindThreadContext ResinFindThreadContext;

struct _ResinProsperoUcontext
{
  guint64 reserved_a[9];
  guint64 rsp;
  guint64 rip;
  guint64 reserved_b[5];
  guint64 rbx;
  guint64 rbp;
  guint64 reserved_c[2];
  guint64 r12;
  guint64 r13;
  guint64 r14;
  guint64 r15;
};

struct _ResinFindThreadContext
{
  ResinThreadId id;
  ResinThreadDetails * details;
};

static gboolean resin_store_matching_thread (const ResinThreadDetails * details,
    gpointer user_data);
static void resin_store_cpu_context (ResinThreadId thread_id,
    ResinCpuContext * cpu_context, gpointer user_data);

static void resin_parse_ucontext (const ucontext_t * uc, ResinCpuContext * ctx);
static void resin_unparse_ucontext (const ResinCpuContext * ctx, ucontext_t * uc);

int
_resin_prospero_ptrace (int request,
                      pid_t pid,
                      caddr_t addr,
                      int data)
{
  int result;
  pid_t self = getpid ();
  guint64 saved_authid;
  guint8 saved_caps[16], all_caps[16];

  saved_authid = kernel_get_ucred_authid (self);
  kernel_get_ucred_caps (self, saved_caps);

  memset (all_caps, 0xff, sizeof (all_caps));
  kernel_set_ucred_authid (self, RESIN_DEBUGGER_AUTHID);
  kernel_set_ucred_caps (self, all_caps);

  result = syscall (RESIN_SYS_PTRACE, request, pid, addr, data);

  kernel_set_ucred_authid (self, saved_authid);
  kernel_set_ucred_caps (self, saved_caps);

  return result;
}

gboolean
_resin_prospero_modify_current_thread (ResinThreadId thread_id,
                                     ResinModifyThreadFunc func,
                                     gpointer user_data)
{
  guint8 storage[RESIN_UCONTEXT_SIZE] __attribute__ ((aligned (16)));
  ucontext_t * uc = (ucontext_t *) storage;
  volatile gboolean modified = FALSE;

  getcontext (uc);
  if (!modified)
  {
    ResinCpuContext cpu_context;

    resin_parse_ucontext (uc, &cpu_context);
    func (thread_id, &cpu_context, user_data);
    resin_unparse_ucontext (&cpu_context, uc);

    modified = TRUE;
    setcontext (uc);
  }

  return TRUE;
}

ResinThreadDetails *
_resin_prospero_find_thread_by_id (ResinThreadId thread_id,
                                 ResinThreadFlags flags)
{
  ResinFindThreadContext ctx = { thread_id, NULL };

  _resin_prospero_enumerate_threads (resin_store_matching_thread, &ctx, flags);

  return ctx.details;
}

static gboolean
resin_store_matching_thread (const ResinThreadDetails * details,
                           gpointer user_data)
{
  ResinFindThreadContext * ctx = user_data;

  if (details->id != ctx->id)
    return TRUE;

  ctx->details = resin_thread_details_copy (details);

  return FALSE;
}

void
_resin_prospero_enumerate_threads (ResinFoundThreadFunc func,
                                 gpointer user_data,
                                 ResinThreadFlags flags)
{
  intptr_t proc, td;

  proc = kernel_get_proc (getpid ());

  for (td = kernel_getlong (proc + RESIN_PROC_THREAD_LIST_OFFSET);
      td != 0;
      td = kernel_getlong (td + RESIN_THREAD_LINK_OFFSET))
  {
    ResinThreadDetails thread = { 0, };
    gchar name[RESIN_MAX_THREAD_NAME];

    thread.id = kernel_getint (td + RESIN_THREAD_ID_OFFSET);

    if ((flags & RESIN_THREAD_FLAGS_NAME) != 0)
    {
      kernel_copyout (td + RESIN_THREAD_NAME_OFFSET, name, sizeof (name));
      if (name[0] != '\0')
      {
        thread.name = name;
        thread.flags |= RESIN_THREAD_FLAGS_NAME;
      }
    }

    if ((flags & RESIN_THREAD_FLAGS_CPU_CONTEXT) != 0)
    {
      if (!resin_process_modify_thread (thread.id, resin_store_cpu_context,
            &thread.cpu_context, RESIN_MODIFY_THREAD_FLAGS_ABORT_SAFELY))
        continue;
      thread.flags |= RESIN_THREAD_FLAGS_CPU_CONTEXT;
    }

    if (!func (&thread, user_data))
      break;
  }
}

static void
resin_store_cpu_context (ResinThreadId thread_id,
                       ResinCpuContext * cpu_context,
                       gpointer user_data)
{
  memcpy (user_data, cpu_context, sizeof (ResinCpuContext));
}

static void
resin_parse_ucontext (const ucontext_t * uc,
                    ResinCpuContext * ctx)
{
  const ResinProsperoUcontext * mc = (const ResinProsperoUcontext *) uc;

  ctx->rip = mc->rip;
  ctx->rsp = mc->rsp;
  ctx->rbp = mc->rbp;
  ctx->rbx = mc->rbx;
  ctx->r12 = mc->r12;
  ctx->r13 = mc->r13;
  ctx->r14 = mc->r14;
  ctx->r15 = mc->r15;

  ctx->rax = 0;
  ctx->rcx = 0;
  ctx->rdx = 0;
  ctx->rsi = 0;
  ctx->rdi = 0;
  ctx->r8 = 0;
  ctx->r9 = 0;
  ctx->r10 = 0;
  ctx->r11 = 0;

  ctx->xmm = NULL;
}

static void
resin_unparse_ucontext (const ResinCpuContext * ctx,
                      ucontext_t * uc)
{
  ResinProsperoUcontext * mc = (ResinProsperoUcontext *) uc;

  mc->rip = ctx->rip;
  mc->rsp = ctx->rsp;
  mc->rbp = ctx->rbp;
  mc->rbx = ctx->rbx;
  mc->r12 = ctx->r12;
  mc->r13 = ctx->r13;
  mc->r14 = ctx->r14;
  mc->r15 = ctx->r15;
}
