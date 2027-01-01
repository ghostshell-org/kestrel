/*
 * Copyright (C) 2010-2022 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#ifndef __RESIN_V8_INTERCEPTOR_H__
#define __RESIN_V8_INTERCEPTOR_H__

#include "resinv8codewriter.h"
#include "resinv8core.h"

#include <capstone.h>
#include <resin/resininterceptor.h>

struct ResinV8InvocationContext;
struct ResinV8InvocationArgs;
struct ResinV8InvocationReturnValue;

struct ResinV8Interceptor
{
  ResinV8Core * core;

  ResinInterceptor * interceptor;

  GHashTable * invocation_listeners;
  GHashTable * invocation_context_values;
  GHashTable * invocation_args_values;
  GHashTable * invocation_return_values;
  GHashTable * replacement_by_address;
  GSource * flush_timer;

  v8::Global<v8::FunctionTemplate> * invocation_listener;
  v8::Global<v8::FunctionTemplate> * invocation_context;
  v8::Global<v8::FunctionTemplate> * invocation_args;
  v8::Global<v8::FunctionTemplate> * invocation_return;

  v8::Global<v8::Object> * invocation_listener_value;
  v8::Global<v8::Object> * invocation_context_value;
  v8::Global<v8::Object> * invocation_args_value;
  v8::Global<v8::Object> * invocation_return_value;

  ResinV8InvocationContext * cached_invocation_context;
  gboolean cached_invocation_context_in_use;

  ResinV8InvocationArgs * cached_invocation_args;
  gboolean cached_invocation_args_in_use;

  ResinV8InvocationReturnValue * cached_invocation_return_value;
  gboolean cached_invocation_return_value_in_use;

  ResinV8CodeWriter * writer;
  v8::Global<v8::Object> * defaults_value;
  gpointer default_redirect_closure;
  csh capstone;
};

struct ResinV8InvocationContext
{
  v8::Global<v8::Object> * object;
  ResinInvocationContext * handle;
  v8::Global<v8::Object> * cpu_context;
  gboolean dirty;

  ResinV8Interceptor * module;
};

struct ResinV8InvocationArgs
{
  v8::Global<v8::Object> * object;
  ResinInvocationContext * ic;

  ResinV8Interceptor * module;
};

G_GNUC_INTERNAL void _resin_v8_interceptor_init (ResinV8Interceptor * self,
    ResinV8Core * core, ResinV8CodeWriter * writer,
    v8::Local<v8::ObjectTemplate> scope);
G_GNUC_INTERNAL void _resin_v8_interceptor_realize (ResinV8Interceptor * self);
G_GNUC_INTERNAL void _resin_v8_interceptor_flush (ResinV8Interceptor * self);
G_GNUC_INTERNAL void _resin_v8_interceptor_dispose (ResinV8Interceptor * self);
G_GNUC_INTERNAL void _resin_v8_interceptor_finalize (ResinV8Interceptor * self);

G_GNUC_INTERNAL ResinV8InvocationContext *
    _resin_v8_interceptor_obtain_invocation_context (ResinV8Interceptor * self);
G_GNUC_INTERNAL void _resin_v8_interceptor_release_invocation_context (
    ResinV8Interceptor * self, ResinV8InvocationContext * jic);
G_GNUC_INTERNAL void _resin_v8_invocation_context_reset (
    ResinV8InvocationContext * self, ResinInvocationContext * handle);

G_GNUC_INTERNAL ResinV8InvocationArgs *
    _resin_v8_interceptor_obtain_invocation_args (ResinV8Interceptor * self);
G_GNUC_INTERNAL void _resin_v8_interceptor_release_invocation_args (
    ResinV8Interceptor * self, ResinV8InvocationArgs * args);
G_GNUC_INTERNAL void _resin_v8_invocation_args_reset (ResinV8InvocationArgs * self,
    ResinInvocationContext * ic);

#endif
