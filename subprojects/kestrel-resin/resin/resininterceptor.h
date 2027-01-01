/*
 * Copyright (C) 2008-2026 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 * Copyright (C) 2008 Christian Berentsen <jc.berentsen@gmail.com>
 * Copyright (C) 2024 Francesco Tamagni <mrmacete@protonmail.ch>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#ifndef __RESIN_INTERCEPTOR_H__
#define __RESIN_INTERCEPTOR_H__

#include <resin/resindefs.h>
#include <resin/resininvocationlistener.h>

#include <capstone.h>

G_BEGIN_DECLS

#define RESIN_TYPE_INTERCEPTOR (resin_interceptor_get_type ())
G_DECLARE_FINAL_TYPE (ResinInterceptor, resin_interceptor, RESIN, INTERCEPTOR,
                      GObject)

typedef GArray ResinInvocationStack;
typedef guint ResinInvocationState;
typedef void (* ResinInterceptorLockedFunc) (gpointer user_data);

typedef enum {
  RESIN_INTERCEPTOR_SCENARIO_DEFAULT,
  RESIN_INTERCEPTOR_SCENARIO_ONLINE,
  RESIN_INTERCEPTOR_SCENARIO_OFFLINE,
} ResinInterceptorScenario;

typedef enum {
  RESIN_INVOCATION_IGNORABLE,
  RESIN_INVOCATION_UNIGNORABLE,
} ResinInvocationIgnorability;

typedef enum _ResinRedirectWriteResult {
  RESIN_REDIRECT_WRITTEN,
  RESIN_REDIRECT_DECLINED,
} ResinRedirectWriteResult;

typedef struct _ResinInterceptorOptions ResinInterceptorOptions;
typedef struct _ResinAttachOptions ResinAttachOptions;
typedef struct _ResinReplaceOptions ResinReplaceOptions;
typedef struct _ResinRedirectWriteDetails ResinRedirectWriteDetails;

typedef ResinRedirectWriteResult (* ResinWriteRedirectFunc) (
    const ResinRedirectWriteDetails * details, gpointer user_data);

struct _ResinInterceptorOptions
{
  gint scratch_register;
  ResinInterceptorScenario scenario;
  ResinRelocationPolicy relocation_policy;
  ResinWriteRedirectFunc write_redirect;
  gpointer write_redirect_data;
  guint redirect_space_hint;
};

struct _ResinAttachOptions
{
  ResinInterceptorOptions instrumentation;
  gpointer listener_function_data;
  ResinInvocationIgnorability ignorability;
};

struct _ResinReplaceOptions
{
  ResinInterceptorOptions instrumentation;
  gpointer replacement_data;
};

struct _ResinRedirectWriteDetails
{
  gpointer writer;
  gpointer target;
  gint scratch_register;
  guint capacity;
};

typedef enum
{
  RESIN_ATTACH_OK                  =  0,
  RESIN_ATTACH_INVALID_INSTRUCTION = -1,
  RESIN_ATTACH_WRONG_SIGNATURE     = -2,
  RESIN_ATTACH_ALREADY_ATTACHED    = -3,
  RESIN_ATTACH_POLICY_VIOLATION    = -4,
  RESIN_ATTACH_WRONG_TYPE          = -5,
} ResinAttachReturn;

typedef enum
{
  RESIN_REPLACE_OK                  =  0,
  RESIN_REPLACE_INVALID_INSTRUCTION = -1,
  RESIN_REPLACE_WRONG_SIGNATURE     = -2,
  RESIN_REPLACE_ALREADY_REPLACED    = -3,
  RESIN_REPLACE_POLICY_VIOLATION    = -4,
  RESIN_REPLACE_WRONG_TYPE          = -5,
} ResinReplaceReturn;

RESIN_API ResinInterceptor * resin_interceptor_obtain (void);

RESIN_API void resin_interceptor_set_default_options (ResinInterceptor * self,
    const ResinInterceptorOptions * options);

RESIN_API ResinAttachReturn resin_interceptor_attach (ResinInterceptor * self,
    gpointer target, ResinInvocationListener * listener,
    const ResinAttachOptions * options);
RESIN_API void resin_interceptor_detach (ResinInterceptor * self,
    ResinInvocationListener * listener);

RESIN_API ResinReplaceReturn resin_interceptor_replace (ResinInterceptor * self,
    gpointer function_address, gpointer replacement_function,
    gpointer * original_function, const ResinReplaceOptions * options);
ResinReplaceReturn resin_interceptor_replace_fast (ResinInterceptor * self,
    gpointer function_address, gpointer replacement_function,
    gpointer * original_function, const ResinInterceptorOptions * options);
RESIN_API void resin_interceptor_revert (ResinInterceptor * self,
    gpointer target);

RESIN_API void resin_interceptor_begin_transaction (ResinInterceptor * self);
RESIN_API void resin_interceptor_end_transaction (ResinInterceptor * self);
RESIN_API gboolean resin_interceptor_flush (ResinInterceptor * self);
RESIN_API gboolean resin_interceptor_flush_function (ResinInterceptor * self,
    gconstpointer function_address);
RESIN_API gboolean resin_interceptor_flush_listener (ResinInterceptor * self,
    ResinInvocationListener * listener);

RESIN_API ResinInvocationContext * resin_interceptor_get_current_invocation (void);
RESIN_API ResinInvocationContext * resin_interceptor_get_live_replacement_invocation (
    gpointer replacement_function);
RESIN_API ResinInvocationStack * resin_interceptor_get_current_stack (void);

RESIN_API void resin_interceptor_ignore_current_thread (ResinInterceptor * self);
RESIN_API void resin_interceptor_unignore_current_thread (ResinInterceptor * self);
RESIN_API gboolean resin_interceptor_maybe_unignore_current_thread (
    ResinInterceptor * self);

RESIN_API void resin_interceptor_ignore_other_threads (ResinInterceptor * self);
RESIN_API void resin_interceptor_unignore_other_threads (ResinInterceptor * self);

RESIN_API gpointer resin_invocation_stack_translate (ResinInvocationStack * self,
    gpointer return_address);

RESIN_API void resin_interceptor_save (ResinInvocationState * state);
RESIN_API void resin_interceptor_restore (ResinInvocationState * state);

RESIN_API void resin_interceptor_with_lock_held (ResinInterceptor * self,
    ResinInterceptorLockedFunc func, gpointer user_data);
RESIN_API gboolean resin_interceptor_is_locked (ResinInterceptor * self);

RESIN_API gsize resin_interceptor_detect_hook_size (gconstpointer code,
    csh capstone, cs_insn * insn);

G_END_DECLS

#endif
