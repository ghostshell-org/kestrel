/*
 * Copyright (C) 2010-2020 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 * Copyright (C) 2020 Francesco Tamagni <mrmacete@protonmail.ch>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#ifndef __RESIN_V8_SCOPE_H__
#define __RESIN_V8_SCOPE_H__

#include "resinv8script.h"

#include <optional>
#include <v8.h>

struct ResinV8Core;
struct ResinV8ThreadState;

class ScriptInterceptorScope
{
public:
  ScriptInterceptorScope (ResinV8Script * parent);
  ~ScriptInterceptorScope ();

private:
  ResinV8Script * parent;
};

class ScriptStalkerScope
{
public:
  ScriptStalkerScope (ResinV8Script * parent);
  ~ScriptStalkerScope ();

  gint pending_level;
  ResinStalkerTransformer * transformer;
  ResinEventSink * sink;

private:
  ResinV8Script * parent;
};

class ResinV8StackLimitScope
{
public:
  ResinV8StackLimitScope (ResinV8Script * script);
  ~ResinV8StackLimitScope ();

  void EnterStalkerStack (ResinStalker * stalker);

private:
  gboolean IsolateIsOnStalkerStack (const ResinV8ThreadState * state) const;

  v8::Isolate * isolate;
  std::optional<v8::Isolate::SecondaryStackScope> secondary_stack;
  ResinV8StackLimitScope * outer;
};

class ScriptScope
{
public:
  ScriptScope (ResinV8Script * parent);
  ~ScriptScope ();

  bool HasPendingException () const { return trycatch.HasCaught (); }
  void ProcessAnyPendingException ();
  void PerformPendingIO ();
  void UseStalkerStack (ResinStalker * stalker);

  void AddTickCallback (v8::Local<v8::Function> callback);
  void AddScheduledSource (GSource * source);

  ResinV8Script * parent;
  ScriptStalkerScope stalker_scope;

private:
  ScriptInterceptorScope interceptor_scope;
  v8::Locker locker;
  v8::Isolate::Scope isolate_scope;
  ResinV8StackLimitScope stack_limit_scope;
  v8::HandleScope handle_scope;
  v8::Local<v8::Context> context;
  v8::Context::Scope context_scope;
  v8::TryCatch trycatch;
  ScriptScope * root_scope;
  ScriptScope * next_scope;
  ResinThreadId next_owner;
  GQueue * tick_callbacks;
  GQueue * scheduled_sources;
  GQueue tick_callbacks_storage;
  GQueue scheduled_sources_storage;
};

class ScriptUnlocker
{
public:
  ScriptUnlocker (ResinV8Core * core);

private:
  class ExitCurrentScope
  {
  public:
    ExitCurrentScope (ResinV8Core * core);
    ~ExitCurrentScope ();

  private:
    ResinV8Core * core;
    ScriptScope * scope;
    ResinThreadId owner;
  };

  class ExitIsolateScope
  {
  public:
    ExitIsolateScope (v8::Isolate * isolate);
    ~ExitIsolateScope ();

  private:
    v8::Isolate * isolate;
  };

  class ExitInterceptorScope
  {
  public:
    ExitInterceptorScope (ResinV8Core * core);
    ~ExitInterceptorScope ();

  private:
    ResinInterceptor * interceptor;
  };

  ExitCurrentScope exit_current_scope;
  ExitIsolateScope exit_isolate_scope;
  v8::Unlocker unlocker;
  ExitInterceptorScope exit_interceptor_scope;
};

class ResinV8InterceptorIgnoreScope
{
public:
  ResinV8InterceptorIgnoreScope ();
  ~ResinV8InterceptorIgnoreScope ();

private:
  ResinInterceptor * interceptor;
};

#endif
