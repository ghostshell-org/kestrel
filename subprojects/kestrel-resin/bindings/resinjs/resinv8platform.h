/*
 * Copyright (C) 2015-2025 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#ifndef __RESIN_V8_PLATFORM_H__
#define __RESIN_V8_PLATFORM_H__

#include "resinscriptscheduler.h"

#include <functional>
#include <map>
#include <unordered_set>
#include <v8.h>
#include <v8-platform.h>

class ResinV8Operation;
class ResinV8MainContextOperation;
class ResinV8ThreadPoolOperation;
class ResinV8DelayedThreadPoolOperation;
class ResinV8PlatformLocker;
class ResinV8PlatformUnlocker;

class ResinV8Platform : public v8::Platform
{
public:
  ResinV8Platform ();
  ResinV8Platform (const ResinV8Platform &) = delete;
  ResinV8Platform & operator= (const ResinV8Platform &) = delete;
  ~ResinV8Platform ();

  void DisposeIsolate (v8::Isolate ** isolate);
  void ForgetIsolate (v8::Isolate * isolate);

  ResinScriptScheduler * GetScheduler () const { return scheduler; }
  std::shared_ptr<ResinV8Operation> ScheduleOnJSThread (std::function<void ()> f);
  std::shared_ptr<ResinV8Operation> ScheduleOnJSThread (gint priority,
      std::function<void ()> f);
  std::shared_ptr<ResinV8Operation> ScheduleOnJSThreadDelayed (
      guint delay_in_milliseconds, std::function<void ()> f);
  std::shared_ptr<ResinV8Operation> ScheduleOnJSThreadDelayed (
      guint delay_in_milliseconds, gint priority, std::function<void ()> f);
  void PerformOnJSThread (std::function<void ()> f);
  void PerformOnJSThread (gint priority, std::function<void ()> f);
  std::shared_ptr<ResinV8Operation> ScheduleOnThreadPool (
      std::function<void ()> f);
  std::shared_ptr<ResinV8Operation> ScheduleOnThreadPoolDelayed (
      guint delay_in_milliseconds, std::function<void ()> f);

  v8::PageAllocator * GetPageAllocator () override;
  int NumberOfWorkerThreads () override;
  std::shared_ptr<v8::TaskRunner> GetForegroundTaskRunner (
      v8::Isolate * isolate, v8::TaskPriority priority) override;
  void PostTaskOnWorkerThreadImpl (v8::TaskPriority priority,
      std::unique_ptr<v8::Task> task,
      const v8::SourceLocation & location) override;
  void PostDelayedTaskOnWorkerThreadImpl (v8::TaskPriority priority,
      std::unique_ptr<v8::Task> task, double delay_in_seconds,
      const v8::SourceLocation & location) override;
  bool IdleTasksEnabled (v8::Isolate * isolate) override;
  std::unique_ptr<v8::JobHandle> CreateJobImpl (v8::TaskPriority priority,
      std::unique_ptr<v8::JobTask> job_task,
      const v8::SourceLocation & location) override;
  double MonotonicallyIncreasingTime () override;
  double CurrentClockTimeMillis () override;
  v8::ThreadingBackend * GetThreadingBackend () override;
  v8::TracingController * GetTracingController () override;

  v8::ArrayBuffer::Allocator * GetArrayBufferAllocator () const;

private:
  void InitRuntime ();
  void Dispose ();
  void CancelPendingOperations ();
  void MaybeDisposeIsolate (v8::Isolate * isolate);
  std::unordered_set<std::shared_ptr<ResinV8Operation>> GetPendingOperationsFor (
      v8::Isolate * isolate);
  void OnOperationRemoved (ResinV8Operation * op);

  static gboolean PerformMainContextOperation (gpointer data);
  static void ReleaseMainContextOperation (gpointer data);
  static void ReleaseSynchronousMainContextOperation (gpointer data);
  static void PerformThreadPoolOperation (gpointer data);
  static void ReleaseThreadPoolOperation (gpointer data);
  static gboolean StartDelayedThreadPoolOperation (gpointer data);
  static void PerformDelayedThreadPoolOperation (gpointer data);
  static void ReleaseDelayedThreadPoolOperation (gpointer data);

  GMutex mutex;
  bool disposing;
  ResinScriptScheduler * scheduler;
  std::unordered_set<v8::Isolate *> dying_isolates;
  std::unordered_set<std::shared_ptr<ResinV8Operation>> js_ops;
  std::unordered_set<std::shared_ptr<ResinV8Operation>> pool_ops;
  std::map<v8::Isolate *, std::shared_ptr<v8::TaskRunner>> foreground_runners;
  std::unique_ptr<v8::PageAllocator> page_allocator;
  std::unique_ptr<v8::ArrayBuffer::Allocator> array_buffer_allocator;
  std::unique_ptr<v8::ThreadingBackend> threading_backend;
  std::unique_ptr<v8::TracingController> tracing_controller;

  friend class ResinV8MainContextOperation;
  friend class ResinV8ThreadPoolOperation;
  friend class ResinV8DelayedThreadPoolOperation;
  friend class ResinV8PlatformLocker;
  friend class ResinV8PlatformUnlocker;
};

class ResinV8Operation
{
public:
  ResinV8Operation ();
  ResinV8Operation (const ResinV8Operation &) = delete;
  ResinV8Operation & operator= (const ResinV8Operation &) = delete;
  virtual ~ResinV8Operation () = default;

  void AnchorTo (v8::Isolate * i);
  bool IsAnchoredTo (v8::Isolate * i) const;

  virtual void Cancel () = 0;
  virtual void Await () = 0;

private:
  v8::Isolate * isolate;

  friend class ResinV8Platform;
};

#endif
