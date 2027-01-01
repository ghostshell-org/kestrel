/*
 * Copyright (C) 2008-2026 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 * Copyright (C) 2008 Christian Berentsen <jc.berentsen@gmail.com>
 * Copyright (C) 2024 Yannis Juglaret <yjuglaret@mozilla.com>
 * Copyright (C) 2026 Sam Sun <samsun@nvidia.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#ifndef __RESIN_INTERCEPTOR_PRIV_H__
#define __RESIN_INTERCEPTOR_PRIV_H__

#include "resininterceptor.h"

#include "resincodeallocator.h"
#include "resinmemory.h"
#include "resinspinlock.h"
#include "resintls.h"

typedef struct _ResinInterceptorBackend ResinInterceptorBackend;
typedef guint8 ResinInterceptorType;
typedef guint ResinInstrumentationError;
typedef struct _ResinFunctionContext ResinFunctionContext;
typedef union _ResinFunctionContextBackendData ResinFunctionContextBackendData;

enum _ResinInterceptorType
{
  RESIN_INTERCEPTOR_TYPE_DEFAULT = 0,
  RESIN_INTERCEPTOR_TYPE_FAST    = 1
};

enum _ResinInstrumentationError
{
  RESIN_INSTRUMENTATION_ERROR_NONE,
  RESIN_INSTRUMENTATION_ERROR_INVALID_INSTRUCTION,
  RESIN_INSTRUMENTATION_ERROR_WRONG_SIGNATURE,
  RESIN_INSTRUMENTATION_ERROR_POLICY_VIOLATION,
  RESIN_INSTRUMENTATION_ERROR_WRONG_TYPE,
};

union _ResinFunctionContextBackendData
{
  gchar storage[4 * GLIB_SIZEOF_VOID_P];
  gpointer p[4];
};

#define RESIN_INTERCEPTOR_MAX_REDIRECT_SIZE 128

struct _ResinFunctionContext
{
  gpointer function_address;

  gpointer grafted_hook;
  gpointer import_target;

  ResinInterceptorType type;
  guint8 destroyed;
  guint8 activated;
  guint8 has_on_leave_listener;
  guint8 has_unignorable_listener;

  ResinCodeSlice * trampoline_slice;
  ResinCodeDeflector * trampoline_deflector;
  volatile gint trampoline_usage_counter;

  gpointer on_enter_trampoline;
  guint8 * overwritten_prologue;
  guint overwritten_prologue_len;
  guint8 * redirect_code;

  gpointer on_invoke_trampoline;

  gpointer on_leave_trampoline;

  volatile GPtrArray * listener_entries;

  gpointer replacement_function;
  gpointer replacement_data;

  gint scratch_register;
  ResinInterceptorScenario scenario;
  ResinRelocationPolicy relocation_policy;
  ResinWriteRedirectFunc write_redirect;
  gpointer write_redirect_data;
  guint redirect_space_hint;

  ResinFunctionContextBackendData backend_data;

  ResinInterceptor * interceptor;
};

G_GNUC_INTERNAL void _resin_interceptor_init (void);
G_GNUC_INTERNAL void _resin_interceptor_deinit (void);

G_GNUC_INTERNAL void _resin_interceptor_retain_unwind_broker (
    ResinInterceptor * self);
G_GNUC_INTERNAL void _resin_interceptor_release_unwind_broker (
    ResinInterceptor * self);

G_GNUC_INTERNAL void _resin_interceptor_forget_all_hooks_in_range (
    const ResinMemoryRange * range);

G_GNUC_INTERNAL gboolean _resin_function_context_begin_invocation (
    ResinFunctionContext * function_ctx, ResinCpuContext * cpu_context,
    gpointer * caller_ret_addr, gpointer * next_hop);
G_GNUC_INTERNAL void _resin_function_context_end_invocation (
    ResinFunctionContext * function_ctx, ResinCpuContext * cpu_context,
    gpointer * next_hop);

G_GNUC_INTERNAL ResinInterceptorBackend * _resin_interceptor_backend_create (
    GRecMutex * mutex, ResinCodeAllocator * allocator);
G_GNUC_INTERNAL void _resin_interceptor_backend_destroy (
    ResinInterceptorBackend * backend);
G_GNUC_INTERNAL gboolean _resin_interceptor_backend_claim_grafted_trampoline (
    ResinInterceptorBackend * self, ResinFunctionContext * ctx);
G_GNUC_INTERNAL gboolean _resin_interceptor_backend_create_trampoline (
    ResinInterceptorBackend * self, ResinFunctionContext * ctx, gboolean overwrite,
    ResinInstrumentationError * error);
G_GNUC_INTERNAL void _resin_interceptor_backend_destroy_trampoline (
    ResinInterceptorBackend * self, ResinFunctionContext * ctx);
G_GNUC_INTERNAL void _resin_interceptor_backend_activate_trampoline (
    ResinInterceptorBackend * self, ResinFunctionContext * ctx, gpointer prologue);
G_GNUC_INTERNAL void _resin_interceptor_backend_deactivate_trampoline (
    ResinInterceptorBackend * self, ResinFunctionContext * ctx, gpointer prologue);

G_GNUC_INTERNAL gpointer _resin_interceptor_backend_get_function_address (
    ResinFunctionContext * ctx);
G_GNUC_INTERNAL gpointer _resin_interceptor_backend_resolve_redirect (
    ResinInterceptorBackend * self, gpointer address);
G_GNUC_INTERNAL gsize _resin_interceptor_backend_detect_hook_size (
    gconstpointer code, csh capstone, cs_insn * insn);

G_GNUC_INTERNAL gpointer _resin_interceptor_peek_top_caller_return_address (void);
G_GNUC_INTERNAL gpointer _resin_interceptor_translate_top_return_address (
    gpointer return_address);

#endif
