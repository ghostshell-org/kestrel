/*
 * Copyright (C) 2008-2026 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 * Copyright (C) 2020-2024 Francesco Tamagni <mrmacete@protonmail.ch>
 * Copyright (C) 2023 Grant Douglas <me@hexplo.it>
 * Copyright (C) 2024 Håvard Sørbø <havard@hsorbo.no>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#ifndef __RESIN_PROCESS_H__
#define __RESIN_PROCESS_H__

#include <resin/resinmemory.h>
#include <resin/resinmodule.h>

#define RESIN_THREAD_ID_INVALID ((ResinThreadId) -1)
#define RESIN_TYPE_THREAD_DETAILS (resin_thread_details_get_type ())

G_BEGIN_DECLS

typedef guint ResinProcessId;
typedef gsize ResinThreadId;
typedef struct _ResinThreadDetails ResinThreadDetails;
typedef struct _ResinThreadEntrypoint ResinThreadEntrypoint;
typedef struct _ResinMallocRangeDetails ResinMallocRangeDetails;

typedef enum {
  RESIN_TEARDOWN_REQUIREMENT_FULL,
  RESIN_TEARDOWN_REQUIREMENT_MINIMAL
} ResinTeardownRequirement;

typedef enum {
  RESIN_CODE_SIGNING_OPTIONAL,
  RESIN_CODE_SIGNING_REQUIRED
} ResinCodeSigningPolicy;

typedef enum {
  RESIN_MODIFY_THREAD_FLAGS_NONE         = 0,
  RESIN_MODIFY_THREAD_FLAGS_ABORT_SAFELY = (1 << 0),
} ResinModifyThreadFlags;

typedef enum {
  RESIN_THREAD_FLAGS_NAME                 = (1 << 0),
  RESIN_THREAD_FLAGS_STATE                = (1 << 1),
  RESIN_THREAD_FLAGS_CPU_CONTEXT          = (1 << 2),
  RESIN_THREAD_FLAGS_ENTRYPOINT_ROUTINE   = (1 << 3),
  RESIN_THREAD_FLAGS_ENTRYPOINT_PARAMETER = (1 << 4),

  RESIN_THREAD_FLAGS_NONE                 = 0,
  RESIN_THREAD_FLAGS_ALL                  = ((1 << 5) - 1),
} ResinThreadFlags;

typedef enum {
  RESIN_THREAD_RUNNING = 1,
  RESIN_THREAD_STOPPED,
  RESIN_THREAD_WAITING,
  RESIN_THREAD_UNINTERRUPTIBLE,
  RESIN_THREAD_HALTED
} ResinThreadState;

struct _ResinThreadEntrypoint
{
  ResinAddress routine;
  ResinAddress parameter;
};

struct _ResinThreadDetails
{
  ResinThreadFlags flags;
  ResinThreadId id;
  const gchar * name;
  ResinThreadState state;
  ResinCpuContext cpu_context;
  ResinThreadEntrypoint entrypoint;
};

typedef enum {
  RESIN_WATCH_READ  = (1 << 0),
  RESIN_WATCH_WRITE = (1 << 1),
} ResinWatchConditions;

struct _ResinMallocRangeDetails
{
  const ResinMemoryRange * range;
};

typedef void (* ResinModifyThreadFunc) (ResinThreadId thread_id,
    ResinCpuContext * cpu_context, gpointer user_data);
typedef gboolean (* ResinFoundThreadFunc) (const ResinThreadDetails * details,
    gpointer user_data);
typedef gboolean (* ResinFoundModuleFunc) (ResinModule * module,
    gpointer user_data);
typedef gboolean (* ResinFoundMallocRangeFunc) (
    const ResinMallocRangeDetails * details, gpointer user_data);

RESIN_API ResinOS resin_process_get_native_os (void);
RESIN_API ResinTeardownRequirement resin_process_get_teardown_requirement (void);
RESIN_API void resin_process_set_teardown_requirement (
    ResinTeardownRequirement requirement);
RESIN_API ResinCodeSigningPolicy resin_process_get_code_signing_policy (void);
RESIN_API void resin_process_set_code_signing_policy (ResinCodeSigningPolicy policy);
RESIN_API gboolean resin_process_is_debugger_attached (void);
RESIN_API ResinProcessId resin_process_get_id (void);
RESIN_API ResinThreadId resin_process_get_current_thread_id (void);
RESIN_API gboolean resin_process_has_thread (ResinThreadId thread_id);
RESIN_API ResinThreadDetails * resin_process_find_thread_by_id (ResinThreadId thread_id,
    ResinThreadFlags flags);
RESIN_API gboolean resin_process_modify_thread (ResinThreadId thread_id,
    ResinModifyThreadFunc func, gpointer user_data, ResinModifyThreadFlags flags);
RESIN_API void resin_process_enumerate_threads (ResinFoundThreadFunc func,
    gpointer user_data, ResinThreadFlags flags);
RESIN_API ResinModule * resin_process_get_main_module (void);
RESIN_API ResinModule * resin_process_get_libc_module (void);
RESIN_API ResinModule * resin_process_find_module_by_name (const gchar * name);
RESIN_API ResinModule * resin_process_find_module_by_address (ResinAddress address);
RESIN_API gboolean resin_process_find_function_range (gconstpointer address,
    ResinMemoryRange * range);
RESIN_API void resin_process_enumerate_modules (ResinFoundModuleFunc func,
    gpointer user_data);
RESIN_API void resin_process_enumerate_ranges (ResinPageProtection prot,
    ResinFoundRangeFunc func, gpointer user_data);
RESIN_API void resin_process_enumerate_malloc_ranges (
    ResinFoundMallocRangeFunc func, gpointer user_data);
RESIN_API guint resin_thread_try_get_ranges (ResinMemoryRange * ranges,
    guint max_length);
RESIN_API gint resin_thread_get_system_error (void);
RESIN_API void resin_thread_set_system_error (gint value);
RESIN_API gboolean resin_thread_suspend (ResinThreadId thread_id, GError ** error);
RESIN_API gboolean resin_thread_resume (ResinThreadId thread_id, GError ** error);
RESIN_API gboolean resin_thread_set_hardware_breakpoint (ResinThreadId thread_id,
    guint breakpoint_id, ResinAddress address, GError ** error);
RESIN_API gboolean resin_thread_unset_hardware_breakpoint (ResinThreadId thread_id,
    guint breakpoint_id, GError ** error);
RESIN_API gboolean resin_thread_set_hardware_watchpoint (ResinThreadId thread_id,
    guint watchpoint_id, ResinAddress address, gsize size, ResinWatchConditions wc,
    GError ** error);
RESIN_API gboolean resin_thread_unset_hardware_watchpoint (ResinThreadId thread_id,
    guint watchpoint_id, GError ** error);

RESIN_API const gchar * resin_code_signing_policy_to_string (
    ResinCodeSigningPolicy policy);

RESIN_API GType resin_thread_details_get_type (void) G_GNUC_CONST;
RESIN_API ResinThreadDetails * resin_thread_details_copy (
    const ResinThreadDetails * details);
RESIN_API void resin_thread_details_free (ResinThreadDetails * details);

G_END_DECLS

#endif
