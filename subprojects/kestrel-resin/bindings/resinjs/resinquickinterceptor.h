/*
 * Copyright (C) 2020-2025 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#ifndef __RESIN_QUICK_INTERCEPTOR_H__
#define __RESIN_QUICK_INTERCEPTOR_H__

#include "resinquickcodewriter.h"
#include "resinquickcore.h"

#include <capstone.h>
#include <resin/resininterceptor.h>

G_BEGIN_DECLS

typedef struct _ResinQuickInvocationContext ResinQuickInvocationContext;
typedef struct _ResinQuickInvocationArgs ResinQuickInvocationArgs;
typedef struct _ResinQuickInvocationRetval ResinQuickInvocationRetval;

struct _ResinQuickInterceptor
{
  ResinQuickCore * core;

  ResinInterceptor * interceptor;

  GHashTable * invocation_listeners;
  GHashTable * replacement_by_address;
  GSource * flush_timer;

  JSClassID invocation_listener_class;
  JSClassID invocation_context_class;
  JSClassID invocation_args_class;
  JSClassID invocation_retval_class;

  ResinQuickInvocationContext * cached_invocation_context;
  gboolean cached_invocation_context_in_use;

  ResinQuickInvocationArgs * cached_invocation_args;
  gboolean cached_invocation_args_in_use;

  ResinQuickInvocationRetval * cached_invocation_retval;
  gboolean cached_invocation_retval_in_use;

  ResinQuickCodeWriter * writer;
  JSValue defaults_value;
  gpointer default_redirect_closure;
  csh capstone;
};

struct _ResinQuickInvocationContext
{
  JSValue wrapper;
  ResinInvocationContext * handle;
  ResinQuickCpuContext * cpu_context;
  int initial_property_count;

  ResinQuickInterceptor * interceptor;
};

struct _ResinQuickInvocationArgs
{
  JSValue wrapper;
  ResinInvocationContext * ic;
  JSContext * ctx;
};

G_GNUC_INTERNAL void _resin_quick_interceptor_init (ResinQuickInterceptor * self,
    JSValue ns, ResinQuickCodeWriter * writer, ResinQuickCore * core);
G_GNUC_INTERNAL void _resin_quick_interceptor_flush (ResinQuickInterceptor * self);
G_GNUC_INTERNAL void _resin_quick_interceptor_dispose (
    ResinQuickInterceptor * self);
G_GNUC_INTERNAL void _resin_quick_interceptor_finalize (
    ResinQuickInterceptor * self);

G_GNUC_INTERNAL ResinQuickInvocationContext *
    _resin_quick_interceptor_obtain_invocation_context (
        ResinQuickInterceptor * self);
G_GNUC_INTERNAL void _resin_quick_interceptor_release_invocation_context (
    ResinQuickInterceptor * self, ResinQuickInvocationContext * jic);
G_GNUC_INTERNAL void _resin_quick_invocation_context_reset (
    ResinQuickInvocationContext * self, ResinInvocationContext * handle);

G_GNUC_INTERNAL ResinQuickInvocationArgs *
    _resin_quick_interceptor_obtain_invocation_args (ResinQuickInterceptor * self);
G_GNUC_INTERNAL void _resin_quick_interceptor_release_invocation_args (
    ResinQuickInterceptor * self, ResinQuickInvocationArgs * args);
G_GNUC_INTERNAL void _resin_quick_invocation_args_reset (
    ResinQuickInvocationArgs * self, ResinInvocationContext * ic);

G_END_DECLS

#endif
