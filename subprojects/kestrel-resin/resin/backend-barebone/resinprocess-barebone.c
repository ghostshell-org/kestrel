/*
 * Copyright (C) 2025-2026 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#include "resinprocess-priv.h"

#include "resin/resinbarebone.h"

typedef struct _ResinFindThreadContext ResinFindThreadContext;

struct _ResinFindThreadContext
{
  ResinThreadId id;
  ResinThreadDetails * thread;
};

static gboolean resin_store_matching_thread (const ResinThreadDetails * thread,
    gpointer user_data);
static void resin_throw_not_supported (GError ** error);

G_GNUC_WEAK const gchar *
resin_barebone_query_platform (void)
{
  return "barebone";
}

G_GNUC_WEAK gsize
resin_barebone_query_stack_size (void)
{
  return 0;
}

/**
 * resin_barebone_query_thread_exit_routine:
 *
 * Asks the integrator for the routine that ends the calling thread. When a
 * thread that Stalker follows reaches it, by a call or a jump, Stalker stops
 * following the thread and lets the routine run uninstrumented, releasing
 * its state for the thread while the thread still exists. The routine must
 * not return.
 *
 * Resin calls this once per process, when the first #ResinStalker is created.
 * Return the address in the form a C function pointer to the routine
 * holds; on 32-bit ARM, with the low bit set if the routine is Thumb code.
 *
 * Stalker only shares generated code between threads, and only offers its
 * code cache, if this returns non-%NULL and
 * resin_barebone_query_thread_words() describes the threads' words.
 *
 * The default implementation returns %NULL.
 *
 * Returns: (nullable): the routine's address, or %NULL if there is none
 */
G_GNUC_WEAK gpointer
resin_barebone_query_thread_exit_routine (void)
{
  return NULL;
}

ResinModule *
resin_process_get_libc_module (void)
{
  return NULL;
}

gboolean
resin_process_is_debugger_attached (void)
{
  return FALSE;
}

G_GNUC_WEAK ResinProcessId
resin_process_get_id (void)
{
  return 0;
}

G_GNUC_WEAK ResinThreadId
resin_process_get_current_thread_id (void)
{
  G_PANIC_MISSING_IMPLEMENTATION ();
  return 1;
}

gboolean
resin_process_has_thread (ResinThreadId thread_id)
{
  ResinThreadDetails * thread;

  thread = resin_process_find_thread_by_id (thread_id, RESIN_THREAD_FLAGS_NONE);
  if (thread == NULL)
    return FALSE;

  resin_thread_details_free (thread);

  return TRUE;
}

ResinThreadDetails *
resin_process_find_thread_by_id (ResinThreadId thread_id,
                               ResinThreadFlags flags)
{
  return resin_barebone_find_thread_by_id (thread_id, flags);
}

G_GNUC_WEAK ResinThreadDetails *
resin_barebone_find_thread_by_id (ResinThreadId thread_id,
                                ResinThreadFlags flags)
{
  ResinFindThreadContext ctx;

  ctx.id = thread_id;
  ctx.thread = NULL;

  resin_barebone_enumerate_threads (resin_store_matching_thread, &ctx, flags);

  return ctx.thread;
}

gboolean
resin_process_modify_thread (ResinThreadId thread_id,
                           ResinModifyThreadFunc func,
                           gpointer user_data,
                           ResinModifyThreadFlags flags)
{
  return resin_barebone_modify_thread (thread_id, func, user_data, flags);
}

G_GNUC_WEAK gboolean
resin_barebone_modify_thread (ResinThreadId thread_id,
                            ResinModifyThreadFunc func,
                            gpointer user_data,
                            ResinModifyThreadFlags flags)
{
  return FALSE;
}

void
_resin_process_enumerate_threads (ResinFoundThreadFunc func,
                                gpointer user_data,
                                ResinThreadFlags flags)
{
  resin_barebone_enumerate_threads (func, user_data, flags);
}

G_GNUC_WEAK void
resin_barebone_enumerate_threads (ResinFoundThreadFunc func,
                                gpointer user_data,
                                ResinThreadFlags flags)
{
}

gboolean
_resin_process_collect_main_module (ResinModule * module,
                                  gpointer user_data)
{
  ResinModule ** out = user_data;

  *out = g_object_ref (module);

  return FALSE;
}

G_GNUC_WEAK void
_resin_process_enumerate_ranges (ResinPageProtection prot,
                               ResinFoundRangeFunc func,
                               gpointer user_data)
{
}

void
resin_process_enumerate_malloc_ranges (ResinFoundMallocRangeFunc func,
                                     gpointer user_data)
{
}

guint
resin_thread_try_get_ranges (ResinMemoryRange * ranges,
                           guint max_length)
{
  return 0;
}

G_GNUC_WEAK gint
resin_thread_get_system_error (void)
{
  return 0;
}

G_GNUC_WEAK void
resin_thread_set_system_error (gint value)
{
}

gboolean
resin_thread_suspend (ResinThreadId thread_id,
                    GError ** error)
{
  resin_throw_not_supported (error);
  return FALSE;
}

gboolean
resin_thread_resume (ResinThreadId thread_id,
                   GError ** error)
{
  resin_throw_not_supported (error);
  return FALSE;
}

gboolean
resin_thread_set_hardware_breakpoint (ResinThreadId thread_id,
                                    guint breakpoint_id,
                                    ResinAddress address,
                                    GError ** error)
{
  resin_throw_not_supported (error);
  return FALSE;
}

gboolean
resin_thread_unset_hardware_breakpoint (ResinThreadId thread_id,
                                      guint breakpoint_id,
                                      GError ** error)
{
  resin_throw_not_supported (error);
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
  resin_throw_not_supported (error);
  return FALSE;
}

gboolean
resin_thread_unset_hardware_watchpoint (ResinThreadId thread_id,
                                      guint watchpoint_id,
                                      GError ** error)
{
  resin_throw_not_supported (error);
  return FALSE;
}

static gboolean
resin_store_matching_thread (const ResinThreadDetails * thread,
                           gpointer user_data)
{
  ResinFindThreadContext * ctx = user_data;

  if (thread->id != ctx->id)
    return TRUE;

  ctx->thread = resin_thread_details_copy (thread);

  return FALSE;
}

static void
resin_throw_not_supported (GError ** error)
{
  g_set_error (error, RESIN_ERROR, RESIN_ERROR_NOT_SUPPORTED,
      "Not supported by the Barebone backend");
}

G_GNUC_WEAK gchar *
resin_barebone_ansi_string_to_utf8 (const gchar * str_ansi,
                                  gint length)
{
  return NULL;
}

G_GNUC_WEAK gchar *
resin_barebone_ansi_string_from_utf8 (const gchar * str_utf8)
{
  return NULL;
}
