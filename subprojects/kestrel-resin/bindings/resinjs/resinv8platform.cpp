/*
 * Copyright (C) 2015-2026 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#include "resinv8platform.h"

#include "resinscriptbackend.h"
#include "resinv8scope.h"

#include <algorithm>
#include <resin/resincloak.h>
#include <resin/resincodesegment.h>
#include <resin/resinmemory.h>
#ifdef HAVE_DARWIN
# include <mach/mach.h>
# include <sys/mman.h>
#endif

using namespace v8;

namespace
{
  constexpr size_t kMaxWorkerPerJob = 32;
}

static ResinPageProtection resin_page_protection_from_v8 (
    PageAllocator::Permission permission);

class ResinV8MainContextOperation : public ResinV8Operation
{
public:
  ResinV8MainContextOperation (ResinV8Platform * platform,
      std::function<void ()> func, GSource * source,
      guint delay_in_milliseconds);
  ~ResinV8MainContextOperation () override;

  void Perform ();
  void Cancel () override;
  void Await () override;

private:
  enum State
  {
    kScheduled,
    kRunning,
    kCompleted,
    kCanceling,
    kCanceled
  };

  ResinV8Platform * platform;
  std::function<void ()> func;
  GSource * source;
  guint delay_in_milliseconds;
  volatile State state;
  GCond cond;

  friend class ResinV8Platform;
};

class ResinV8ThreadPoolOperation : public ResinV8Operation
{
public:
  ResinV8ThreadPoolOperation (ResinV8Platform * platform,
      std::function<void ()> func);
  ~ResinV8ThreadPoolOperation () override;

  void Perform ();
  void Cancel () override;
  void Await () override;

private:
  enum State
  {
    kScheduled,
    kRunning,
    kCompleted,
    kCanceled
  };

  ResinV8Platform * platform;
  std::function<void ()> func;
  volatile State state;
  GCond cond;

  friend class ResinV8Platform;
};

class ResinV8DelayedThreadPoolOperation : public ResinV8Operation
{
public:
  ResinV8DelayedThreadPoolOperation (ResinV8Platform * platform,
      std::function<void ()> func, GSource * source);
  ~ResinV8DelayedThreadPoolOperation () override;

  void Perform ();
  void Cancel () override;
  void Await () override;

private:
  enum State
  {
    kScheduled,
    kRunning,
    kCompleted,
    kCanceling,
    kCanceled
  };

  ResinV8Platform * platform;
  std::function<void ()> func;
  GSource * source;
  volatile State state;
  GCond cond;

  friend class ResinV8Platform;
};

class ResinV8ForegroundTaskRunner : public TaskRunner
{
public:
  ResinV8ForegroundTaskRunner (ResinV8Platform * platform, Isolate * isolate);
  ~ResinV8ForegroundTaskRunner () override;

  void PostTaskImpl (std::unique_ptr<Task> task,
      const SourceLocation & location) override;
  void PostNonNestableTaskImpl (std::unique_ptr<Task> task,
      const SourceLocation & location) override;
  void PostDelayedTaskImpl (std::unique_ptr<Task> task,
      double delay_in_seconds, const SourceLocation & location) override;
  void PostNonNestableDelayedTaskImpl (std::unique_ptr<Task> task,
      double delay_in_seconds, const SourceLocation & location) override;
  void PostIdleTaskImpl (std::unique_ptr<IdleTask> task,
      const SourceLocation & location) override;
  bool IdleTasksEnabled () override;
  bool NonNestableTasksEnabled () const override;
  bool NonNestableDelayedTasksEnabled () const override;

private:
  void Run (Task * task);
  void Run (IdleTask * task);

  ResinV8Platform * platform;
  Isolate * isolate;
  GHashTable * pending;
};

/* The following three classes are based on the default implementation in V8. */

class ResinV8JobState : public std::enable_shared_from_this<ResinV8JobState>
{
public:
  ResinV8JobState (ResinV8Platform * platform, std::unique_ptr<JobTask> job_task,
      TaskPriority priority, size_t num_worker_threads);
  ResinV8JobState (const ResinV8JobState &) = delete;
  ResinV8JobState & operator= (const ResinV8JobState &) = delete;
  virtual ~ResinV8JobState ();

  void NotifyConcurrencyIncrease ();
  uint8_t AcquireTaskId ();
  void ReleaseTaskId (uint8_t task_id);
  void Join ();
  void CancelAndWait ();
  void CancelAndDetach ();
  bool IsActive ();
  void UpdatePriority (TaskPriority new_priority);
  bool CanRunFirstTask ();
  bool DidRunTask ();

private:
  bool WaitForParticipationOpportunityLocked ();
  size_t CappedMaxConcurrency (size_t worker_count) const;
  void CallOnWorkerThread (TaskPriority with_priority,
      std::unique_ptr<Task> task);

public:
  class JobDelegate : public v8::JobDelegate
  {
  public:
    explicit JobDelegate (ResinV8JobState * parent, bool is_joining_thread);
    virtual ~JobDelegate ();

    void NotifyConcurrencyIncrease () override;
    bool ShouldYield () override;
    uint8_t GetTaskId () override;
    bool IsJoiningThread () const override { return is_joining_thread; }

  private:
    static constexpr uint8_t kInvalidTaskId = G_MAXUINT8;

    ResinV8JobState * parent;
    uint8_t task_id = kInvalidTaskId;
    bool is_joining_thread;
  };

private:
  GMutex mutex;
  Isolate * isolate;
  ResinV8Platform * platform;
  std::unique_ptr<JobTask> job_task;
  TaskPriority priority;
  size_t num_worker_threads;
  size_t active_workers = 0;
  GCond worker_released_cond;
  size_t pending_tasks = 0;
  std::atomic<uint32_t> assigned_task_ids { 0 };
  std::atomic_bool is_canceled { false };
};

class ResinV8JobHandle : public JobHandle
{
public:
  ResinV8JobHandle (std::shared_ptr<ResinV8JobState> state);
  ResinV8JobHandle (const ResinV8JobHandle &) = delete;
  ResinV8JobHandle & operator= (const ResinV8JobHandle &) = delete;
  ~ResinV8JobHandle () override;

  void NotifyConcurrencyIncrease () override;
  void Join () override;
  void Cancel () override;
  void CancelAndDetach () override;
  bool IsActive () override;
  bool IsValid () override { return state != nullptr; }
  void UpdatePriority (TaskPriority new_priority) override;

private:
  std::shared_ptr<ResinV8JobState> state;
};

class ResinV8JobWorker : public Task
{
public:
  ResinV8JobWorker (std::weak_ptr<ResinV8JobState> state, JobTask * job_task);
  ResinV8JobWorker (const ResinV8JobWorker &) = delete;
  ResinV8JobWorker & operator= (const ResinV8JobWorker &) = delete;
  ~ResinV8JobWorker () override = default;

  void Run () override;

private:
  std::weak_ptr<ResinV8JobState> state;
  JobTask * job_task;
};

class ResinV8PageAllocator : public PageAllocator
{
public:
  ResinV8PageAllocator () = default;

  size_t AllocatePageSize () override;
  size_t CommitPageSize () override;
  void SetRandomMmapSeed (int64_t seed) override;
  void * GetRandomMmapAddr () override;
  void * AllocatePages (void * address, size_t length, size_t alignment,
      Permission permissions) override;
  bool FreePages (void * address, size_t length) override;
  bool ReleasePages (void * address, size_t length, size_t new_length) override;
  bool SetPermissions (void * address, size_t length,
      Permission permissions) override;
  bool RecommitPages (void * address, size_t length, Permission permissions)
      override;
  bool DiscardSystemPages (void * address, size_t size) override;
  bool DecommitPages (void * address, size_t size) override;
};

class ResinV8ArrayBufferAllocator : public ArrayBuffer::Allocator
{
public:
  ResinV8ArrayBufferAllocator () = default;

  void * Allocate (size_t length) override;
  void * AllocateUninitialized (size_t length) override;
  void Free (void * data, size_t length) override;
};

class ResinV8ThreadingBackend : public ThreadingBackend
{
public:
  ResinV8ThreadingBackend () = default;

  MutexImpl * CreatePlainMutex () override;
  MutexImpl * CreateRecursiveMutex () override;
  ConditionVariableImpl * CreateConditionVariable () override;
};

class ResinMutex : public MutexImpl
{
public:
  ResinMutex ();
  ~ResinMutex () override;

  void Lock () override;
  void Unlock () override;
  bool TryLock () override;

private:
  GMutex mutex;

  friend class ResinConditionVariable;
};

class ResinRecursiveMutex : public MutexImpl
{
public:
  ResinRecursiveMutex ();
  ~ResinRecursiveMutex () override;

  void Lock () override;
  void Unlock () override;
  bool TryLock () override;

private:
  GRecMutex mutex;
};

class ResinConditionVariable : public ConditionVariableImpl
{
public:
  ResinConditionVariable ();
  ~ResinConditionVariable () override;

  void NotifyOne () override;
  void NotifyAll () override;
  void Wait (MutexImpl * mutex) override;
  bool WaitFor (MutexImpl * mutex, int64_t delta_in_microseconds) override;

private:
  GCond cond;
};

class ResinMutexLocker
{
public:
  ResinMutexLocker (GMutex * mutex)
    : mutex (mutex)
  {
    g_mutex_lock (mutex);
  }

  ResinMutexLocker (const ResinMutexLocker &) = delete;

  ResinMutexLocker & operator= (const ResinMutexLocker &) = delete;

  ~ResinMutexLocker ()
  {
    g_mutex_unlock (mutex);
  }

private:
  GMutex * mutex;
};

class ResinMutexUnlocker
{
public:
  ResinMutexUnlocker (GMutex * mutex)
    : mutex (mutex)
  {
    g_mutex_unlock (mutex);
  }

  ResinMutexUnlocker (const ResinMutexUnlocker &) = delete;

  ResinMutexUnlocker & operator= (const ResinMutexUnlocker &) = delete;

  ~ResinMutexUnlocker ()
  {
    g_mutex_lock (mutex);
  }

private:
  GMutex * mutex;
};

class ResinV8PlatformLocker
{
public:
  ResinV8PlatformLocker (ResinV8Platform * platform)
    : locker (&platform->mutex)
  {
  }

private:
  ResinMutexLocker locker;
};

class ResinV8PlatformUnlocker
{
public:
  ResinV8PlatformUnlocker (ResinV8Platform * platform)
    : unlocker (&platform->mutex)
  {
  }

private:
  ResinMutexUnlocker unlocker;
};

ResinV8Platform::ResinV8Platform ()
  : disposing (false),
    scheduler (resin_script_backend_get_scheduler ()),
    page_allocator (new ResinV8PageAllocator ()),
    array_buffer_allocator (new ResinV8ArrayBufferAllocator ()),
    threading_backend (new ResinV8ThreadingBackend ()),
    tracing_controller (new TracingController ())
{
  g_mutex_init (&mutex);

  g_object_ref (scheduler);

  V8::InitializePlatform (this);
  V8::Initialize ();
}

ResinV8Platform::~ResinV8Platform ()
{
  PerformOnJSThread (G_PRIORITY_HIGH, [=, this]() { Dispose (); });

  g_object_unref (scheduler);

  g_mutex_clear (&mutex);
}

void
ResinV8Platform::Dispose ()
{
  disposing = true;

  CancelPendingOperations ();

  for (const auto & isolate : dying_isolates)
    isolate->Dispose ();
  dying_isolates.clear ();

  V8::Dispose ();
  V8::DisposePlatform ();
}

void
ResinV8Platform::CancelPendingOperations ()
{
  GMainContext * main_context = resin_script_scheduler_get_js_context (scheduler);

  while (true)
  {
    std::unordered_set<std::shared_ptr<ResinV8Operation>> js_ops_copy;
    std::unordered_set<std::shared_ptr<ResinV8Operation>> pool_ops_copy;
    {
      ResinV8PlatformLocker locker (this);

      js_ops_copy = js_ops;
      pool_ops_copy = pool_ops;
    }

    for (const auto & op : js_ops_copy)
      op->Cancel ();

    for (const auto & op : pool_ops_copy)
      op->Cancel ();
    for (const auto & op : pool_ops_copy)
      op->Await ();

    {
      ResinV8PlatformLocker locker (this);
      if (js_ops.empty () && pool_ops.empty ())
        break;
    }

    bool anything_pending = false;
    while (g_main_context_pending (main_context))
    {
      anything_pending = true;
      g_main_context_iteration (main_context, FALSE);
    }
    if (!anything_pending)
      g_thread_yield ();
  }
}

void
ResinV8Platform::DisposeIsolate (Isolate ** isolate)
{
  Isolate * i = (Isolate *) g_steal_pointer (isolate);

  {
    ResinV8PlatformLocker locker (this);
    dying_isolates.insert (i);
  }

  MaybeDisposeIsolate (i);
}

void
ResinV8Platform::MaybeDisposeIsolate (Isolate * isolate)
{
  auto isolate_ops = GetPendingOperationsFor (isolate);
  for (const auto & op : isolate_ops)
    op->Cancel ();
  if (!isolate_ops.empty ())
    return;

  {
    ResinV8PlatformLocker locker (this);

    if (disposing || dying_isolates.find (isolate) == dying_isolates.end ())
      return;

    foreground_runners.erase (isolate);
    dying_isolates.erase (isolate);
  }

  isolate->Dispose ();
}

void
ResinV8Platform::ForgetIsolate (Isolate * isolate)
{
  std::unordered_set<std::shared_ptr<ResinV8Operation>> isolate_ops;
  do
  {
    isolate_ops = GetPendingOperationsFor (isolate);

    for (const auto & op : isolate_ops)
      op->Cancel ();
    for (const auto & op : isolate_ops)
      op->Await ();
  }
  while (!isolate_ops.empty ());

  {
    ResinV8PlatformLocker locker (this);

    foreground_runners.erase (isolate);
  }
}

std::unordered_set<std::shared_ptr<ResinV8Operation>>
ResinV8Platform::GetPendingOperationsFor (Isolate * isolate)
{
  std::unordered_set<std::shared_ptr<ResinV8Operation>> isolate_ops;

  ResinV8PlatformLocker locker (this);

  for (const auto & op : js_ops)
  {
    if (op->IsAnchoredTo (isolate))
      isolate_ops.insert (op);
  }

  for (const auto & op : pool_ops)
  {
    if (op->IsAnchoredTo (isolate))
      isolate_ops.insert (op);
  }

  return isolate_ops;
}

void
ResinV8Platform::OnOperationRemoved (ResinV8Operation * op)
{
  Isolate * isolate = op->isolate;
  if (isolate == nullptr)
    return;

  {
    ResinV8PlatformLocker locker (this);
    if (dying_isolates.find (isolate) == dying_isolates.end ())
      return;
  }

  ScheduleOnJSThread (G_PRIORITY_HIGH, [=, this]()
      {
        MaybeDisposeIsolate (isolate);
      });
}

std::shared_ptr<ResinV8Operation>
ResinV8Platform::ScheduleOnJSThread (std::function<void ()> f)
{
  return ScheduleOnJSThreadDelayed (0, G_PRIORITY_DEFAULT, f);
}

std::shared_ptr<ResinV8Operation>
ResinV8Platform::ScheduleOnJSThread (gint priority,
                                   std::function<void ()> f)
{
  return ScheduleOnJSThreadDelayed (0, priority, f);
}

std::shared_ptr<ResinV8Operation>
ResinV8Platform::ScheduleOnJSThreadDelayed (guint delay_in_milliseconds,
                                          std::function<void ()> f)
{
  return ScheduleOnJSThreadDelayed (delay_in_milliseconds, G_PRIORITY_DEFAULT,
      f);
}

std::shared_ptr<ResinV8Operation>
ResinV8Platform::ScheduleOnJSThreadDelayed (guint delay_in_milliseconds,
                                          gint priority,
                                          std::function<void ()> f)
{
  GSource * source = (delay_in_milliseconds != 0)
      ? g_timeout_source_new (delay_in_milliseconds)
      : g_idle_source_new ();
  g_source_set_priority (source, priority);

  auto op = std::make_shared<ResinV8MainContextOperation> (this, f, source,
      delay_in_milliseconds);

  {
    ResinV8PlatformLocker locker (this);
    js_ops.insert (op);
  }

  g_source_set_callback (source, PerformMainContextOperation,
      new std::shared_ptr<ResinV8MainContextOperation> (op),
      ReleaseMainContextOperation);
  g_source_attach (source, resin_script_scheduler_get_js_context (scheduler));

  return op;
}

void
ResinV8Platform::PerformOnJSThread (std::function<void ()> f)
{
  PerformOnJSThread (G_PRIORITY_DEFAULT, f);
}

void
ResinV8Platform::PerformOnJSThread (gint priority,
                                  std::function<void ()> f)
{
  GSource * source = g_idle_source_new ();
  g_source_set_priority (source, priority);

  auto op = std::make_shared<ResinV8MainContextOperation> (this, f, source, 0);

  g_source_set_callback (source, PerformMainContextOperation,
      new std::shared_ptr<ResinV8MainContextOperation> (op),
      ReleaseSynchronousMainContextOperation);
  g_source_attach (source, resin_script_scheduler_get_js_context (scheduler));

  op->Await ();
}

std::shared_ptr<ResinV8Operation>
ResinV8Platform::ScheduleOnThreadPool (std::function<void ()> f)
{
  auto op = std::make_shared<ResinV8ThreadPoolOperation> (this, f);

  {
    ResinV8PlatformLocker locker (this);
    pool_ops.insert (op);
  }

  resin_script_scheduler_push_job_on_thread_pool (scheduler,
      PerformThreadPoolOperation,
      new std::shared_ptr<ResinV8ThreadPoolOperation> (op),
      ReleaseThreadPoolOperation);

  return op;
}

std::shared_ptr<ResinV8Operation>
ResinV8Platform::ScheduleOnThreadPoolDelayed (guint delay_in_milliseconds,
                                            std::function<void ()> f)
{
  GSource * source = g_timeout_source_new (delay_in_milliseconds);
  g_source_set_priority (source, G_PRIORITY_HIGH);

  auto op = std::make_shared<ResinV8DelayedThreadPoolOperation> (this, f, source);

  {
    ResinV8PlatformLocker locker (this);
    pool_ops.insert (op);
  }

  g_source_set_callback (source, StartDelayedThreadPoolOperation,
      new std::shared_ptr<ResinV8DelayedThreadPoolOperation> (op),
      ReleaseDelayedThreadPoolOperation);
  g_source_attach (source, resin_script_scheduler_get_js_context (scheduler));

  return op;
}

gboolean
ResinV8Platform::PerformMainContextOperation (gpointer data)
{
  auto operation = (std::shared_ptr<ResinV8MainContextOperation> *) data;

  (*operation)->Perform ();

  return FALSE;
}

void
ResinV8Platform::ReleaseMainContextOperation (gpointer data)
{
  auto ptr = (std::shared_ptr<ResinV8MainContextOperation> *) data;

  auto op = *ptr;
  auto platform = op->platform;
  {
    ResinV8PlatformLocker locker (platform);

    platform->js_ops.erase (op);
  }

  platform->OnOperationRemoved (op.get ());

  delete ptr;
}

void
ResinV8Platform::ReleaseSynchronousMainContextOperation (gpointer data)
{
  auto ptr = (std::shared_ptr<ResinV8MainContextOperation> *) data;

  delete ptr;
}

void
ResinV8Platform::PerformThreadPoolOperation (gpointer data)
{
  auto operation = (std::shared_ptr<ResinV8ThreadPoolOperation> *) data;

  (*operation)->Perform ();
}

void
ResinV8Platform::ReleaseThreadPoolOperation (gpointer data)
{
  auto ptr = (std::shared_ptr<ResinV8ThreadPoolOperation> *) data;

  auto op = *ptr;
  auto platform = op->platform;
  {
    ResinV8PlatformLocker locker (platform);

    platform->pool_ops.erase (op);
  }

  platform->OnOperationRemoved (op.get ());

  delete ptr;
}

gboolean
ResinV8Platform::StartDelayedThreadPoolOperation (gpointer data)
{
  auto ptr = (std::shared_ptr<ResinV8DelayedThreadPoolOperation> *) data;
  auto op = *ptr;

  resin_script_scheduler_push_job_on_thread_pool (op->platform->scheduler,
      PerformDelayedThreadPoolOperation,
      new std::shared_ptr<ResinV8DelayedThreadPoolOperation> (op),
      ReleaseDelayedThreadPoolOperation);

  return FALSE;
}

void
ResinV8Platform::PerformDelayedThreadPoolOperation (gpointer data)
{
  auto operation = (std::shared_ptr<ResinV8DelayedThreadPoolOperation> *) data;

  (*operation)->Perform ();
}

void
ResinV8Platform::ReleaseDelayedThreadPoolOperation (gpointer data)
{
  auto ptr = (std::shared_ptr<ResinV8DelayedThreadPoolOperation> *) data;

  auto op = *ptr;
  auto platform = op->platform;
  bool removed = false;
  {
    ResinV8PlatformLocker locker (platform);

    switch (op->state)
    {
      case ResinV8DelayedThreadPoolOperation::kScheduled:
      case ResinV8DelayedThreadPoolOperation::kRunning:
        break;
      case ResinV8DelayedThreadPoolOperation::kCompleted:
      case ResinV8DelayedThreadPoolOperation::kCanceling:
      case ResinV8DelayedThreadPoolOperation::kCanceled:
        platform->pool_ops.erase (op);
        removed = true;
        break;
    }
  }

  if (removed)
    platform->OnOperationRemoved (op.get ());

  delete ptr;
}

PageAllocator *
ResinV8Platform::GetPageAllocator ()
{
  return page_allocator.get ();
}

int
ResinV8Platform::NumberOfWorkerThreads ()
{
  return g_get_num_processors ();
}

std::shared_ptr<TaskRunner>
ResinV8Platform::GetForegroundTaskRunner (Isolate * isolate,
                                        TaskPriority priority)
{
  ResinV8PlatformLocker locker (this);

  auto runner = foreground_runners[isolate];
  if (!runner)
  {
    runner = std::make_shared<ResinV8ForegroundTaskRunner> (this, isolate);
    foreground_runners[isolate] = runner;
  }

  return runner;
}

void
ResinV8Platform::PostTaskOnWorkerThreadImpl (TaskPriority priority,
                                           std::unique_ptr<Task> task,
                                           const SourceLocation & location)
{
  std::shared_ptr<Task> t (std::move (task));
  ScheduleOnThreadPool ([=]() { t->Run (); });
}

void
ResinV8Platform::PostDelayedTaskOnWorkerThreadImpl (
    TaskPriority priority,
    std::unique_ptr<Task> task,
    double delay_in_seconds,
    const SourceLocation & location)
{
  std::shared_ptr<Task> t (std::move (task));
  ScheduleOnThreadPoolDelayed (delay_in_seconds * 1000.0, [=]()
      {
        t->Run ();
      });
}

bool
ResinV8Platform::IdleTasksEnabled (Isolate * isolate)
{
  return true;
}

std::unique_ptr<JobHandle>
ResinV8Platform::CreateJobImpl (TaskPriority priority,
                              std::unique_ptr<JobTask> job_task,
                              const SourceLocation & location)
{
  size_t num_worker_threads = NumberOfWorkerThreads ();
  if (priority == TaskPriority::kBestEffort)
    num_worker_threads = std::min (num_worker_threads, (size_t) 2);

  return std::make_unique<ResinV8JobHandle> (std::make_shared<ResinV8JobState> (
      this, std::move (job_task), priority, num_worker_threads));
}

double
ResinV8Platform::MonotonicallyIncreasingTime ()
{
  gint64 usec = g_get_monotonic_time ();

  double result = (double) (usec / G_USEC_PER_SEC);
  result += (double) (usec % G_USEC_PER_SEC) / (double) G_USEC_PER_SEC;
  return result;
}

double
ResinV8Platform::CurrentClockTimeMillis ()
{
  gint64 usec = g_get_real_time ();

  double result = (double) (usec / 1000);
  result += (double) (usec % 1000) / 1000.0;
  return result;
}

ThreadingBackend *
ResinV8Platform::GetThreadingBackend ()
{
  return threading_backend.get ();
}

TracingController *
ResinV8Platform::GetTracingController ()
{
  return tracing_controller.get ();
}

ArrayBuffer::Allocator *
ResinV8Platform::GetArrayBufferAllocator () const
{
  return array_buffer_allocator.get ();
}

ResinV8Operation::ResinV8Operation ()
  : isolate (Isolate::TryGetCurrent ())
{
}

void
ResinV8Operation::AnchorTo (v8::Isolate * i)
{
  isolate = i;
}

bool
ResinV8Operation::IsAnchoredTo (Isolate * i) const
{
  return isolate == i;
}

ResinV8MainContextOperation::ResinV8MainContextOperation (
    ResinV8Platform * platform,
    std::function<void ()> func,
    GSource * source,
    guint delay_in_milliseconds)
  : platform (platform),
    func (func),
    source (source),
    delay_in_milliseconds (delay_in_milliseconds),
    state (kScheduled)
{
  g_cond_init (&cond);
}

ResinV8MainContextOperation::~ResinV8MainContextOperation ()
{
  g_source_unref (source);
  g_cond_clear (&cond);
}

void
ResinV8MainContextOperation::Perform ()
{
  {
    ResinV8PlatformLocker locker (platform);
    if (state != kScheduled)
      return;
    state = kRunning;
  }

  func ();

  {
    ResinV8PlatformLocker locker (platform);
    state = kCompleted;
    g_cond_signal (&cond);
  }
}

void
ResinV8MainContextOperation::Cancel ()
{
  if (delay_in_milliseconds == 0)
    return;

  {
    ResinV8PlatformLocker locker (platform);
    if (state != kScheduled)
      return;
    state = kCanceling;
  }

  g_source_destroy (source);

  {
    ResinV8PlatformLocker locker (platform);
    state = kCanceled;
    g_cond_signal (&cond);
  }
}

void
ResinV8MainContextOperation::Await ()
{
  ResinV8PlatformLocker locker (platform);

  GMainContext * context =
      resin_script_scheduler_get_js_context (platform->scheduler);
  gboolean called_from_js_thread = g_main_context_is_owner (context);

  while (state != kCompleted && state != kCanceled)
  {
    if (called_from_js_thread)
    {
      g_mutex_unlock (&platform->mutex);
      g_main_context_iteration (context, TRUE);
      g_mutex_lock (&platform->mutex);
    }
    else
    {
      g_cond_wait (&cond, &platform->mutex);
    }
  }
}

ResinV8ThreadPoolOperation::ResinV8ThreadPoolOperation (
    ResinV8Platform * platform,
    std::function<void ()> func)
  : platform (platform),
    func (func),
    state (kScheduled)
{
  g_cond_init (&cond);
}

ResinV8ThreadPoolOperation::~ResinV8ThreadPoolOperation ()
{
  g_cond_clear (&cond);
}

void
ResinV8ThreadPoolOperation::Perform ()
{
  {
    ResinV8PlatformLocker locker (platform);
    if (state != kScheduled)
      return;
    state = kRunning;
  }

  func ();

  {
    ResinV8PlatformLocker locker (platform);
    state = kCompleted;
    g_cond_signal (&cond);
  }
}

void
ResinV8ThreadPoolOperation::Cancel ()
{
}

void
ResinV8ThreadPoolOperation::Await ()
{
  ResinV8PlatformLocker locker (platform);
  while (state != kCompleted && state != kCanceled)
    g_cond_wait (&cond, &platform->mutex);
}

ResinV8DelayedThreadPoolOperation::ResinV8DelayedThreadPoolOperation (
    ResinV8Platform * platform,
    std::function<void ()> func,
    GSource * source)
  : platform (platform),
    func (func),
    source (source),
    state (kScheduled)
{
  g_cond_init (&cond);
}

ResinV8DelayedThreadPoolOperation::~ResinV8DelayedThreadPoolOperation ()
{
  g_source_unref (source);
  g_cond_clear (&cond);
}

void
ResinV8DelayedThreadPoolOperation::Perform ()
{
  {
    ResinV8PlatformLocker locker (platform);
    if (state != kScheduled)
      return;
    state = kRunning;
  }

  func ();

  {
    ResinV8PlatformLocker locker (platform);
    state = kCompleted;
    g_cond_signal (&cond);
  }
}

void
ResinV8DelayedThreadPoolOperation::Cancel ()
{
  {
    ResinV8PlatformLocker locker (platform);
    if (state != kScheduled)
      return;
    state = kCanceling;
  }

  g_source_destroy (source);

  {
    ResinV8PlatformLocker locker (platform);
    state = kCanceled;
    g_cond_signal (&cond);
  }
}

void
ResinV8DelayedThreadPoolOperation::Await ()
{
  ResinV8PlatformLocker locker (platform);
  while (state != kCompleted && state != kCanceled)
    g_cond_wait (&cond, &platform->mutex);
}

ResinV8ForegroundTaskRunner::ResinV8ForegroundTaskRunner (ResinV8Platform * platform,
                                                      Isolate * isolate)
  : platform (platform),
    isolate (isolate),
    pending (g_hash_table_new (NULL, NULL))
{
}

ResinV8ForegroundTaskRunner::~ResinV8ForegroundTaskRunner ()
{
  g_hash_table_unref (pending);
}

void
ResinV8ForegroundTaskRunner::PostTaskImpl (std::unique_ptr<Task> task,
                                         const SourceLocation & location)
{
  std::shared_ptr<Task> t (std::move (task));
  platform->ScheduleOnJSThread ([=, this]()
      {
        Run (t.get ());
      });
}

void
ResinV8ForegroundTaskRunner::PostNonNestableTaskImpl (
    std::unique_ptr<Task> task,
    const SourceLocation & location)
{
  PostTaskImpl (std::move (task), location);
}

void
ResinV8ForegroundTaskRunner::PostDelayedTaskImpl (std::unique_ptr<Task> task,
                                                double delay_in_seconds,
                                                const SourceLocation & location)
{
  std::shared_ptr<Task> t (std::move (task));
  platform->ScheduleOnJSThreadDelayed (delay_in_seconds * 1000.0, [=, this]()
      {
        Run (t.get ());
      });
}

void
ResinV8ForegroundTaskRunner::PostNonNestableDelayedTaskImpl (
    std::unique_ptr<Task> task,
    double delay_in_seconds,
    const SourceLocation & location)
{
  PostDelayedTaskImpl (std::move (task), delay_in_seconds, location);
}

void
ResinV8ForegroundTaskRunner::PostIdleTaskImpl (std::unique_ptr<IdleTask> task,
                                             const SourceLocation & location)
{
  std::shared_ptr<IdleTask> t (std::move (task));
  platform->ScheduleOnJSThread (G_PRIORITY_LOW, [=, this]()
      {
        Run (t.get ());
      });
}

bool
ResinV8ForegroundTaskRunner::IdleTasksEnabled ()
{
  return true;
}

bool
ResinV8ForegroundTaskRunner::NonNestableTasksEnabled () const
{
  return true;
}

bool
ResinV8ForegroundTaskRunner::NonNestableDelayedTasksEnabled () const
{
  return true;
}

void
ResinV8ForegroundTaskRunner::Run (Task * task)
{
  Locker locker (isolate);
  Isolate::Scope isolate_scope (isolate);
  HandleScope handle_scope (isolate);

  task->Run ();
}

void
ResinV8ForegroundTaskRunner::Run (IdleTask * task)
{
  Locker locker (isolate);
  Isolate::Scope isolate_scope (isolate);
  HandleScope handle_scope (isolate);

  const double deadline_in_seconds =
      platform->MonotonicallyIncreasingTime () + (1.0 / 60.0);
  task->Run (deadline_in_seconds);
}

ResinV8JobState::ResinV8JobState (ResinV8Platform * platform,
                              std::unique_ptr<JobTask> job_task,
                              TaskPriority priority,
                              size_t num_worker_threads)
  : isolate (Isolate::GetCurrent ()),
    platform (platform),
    job_task (std::move (job_task)),
    priority (priority),
    num_worker_threads (std::min (num_worker_threads, kMaxWorkerPerJob))
{
  g_mutex_init (&mutex);
  g_cond_init (&worker_released_cond);
}

ResinV8JobState::~ResinV8JobState ()
{
  g_assert (active_workers == 0);

  g_cond_clear (&worker_released_cond);
  g_mutex_clear (&mutex);
}

void
ResinV8JobState::NotifyConcurrencyIncrease ()
{
  if (is_canceled.load (std::memory_order_relaxed))
    return;

  size_t num_tasks_to_post = 0;
  TaskPriority priority_to_use;
  {
    ResinMutexLocker locker (&mutex);

    const size_t max_concurrency = CappedMaxConcurrency (active_workers);
    if (active_workers + pending_tasks < max_concurrency)
    {
      num_tasks_to_post = max_concurrency - active_workers - pending_tasks;
      pending_tasks += num_tasks_to_post;
    }

    priority_to_use = priority;
  }

  for (size_t i = 0; i != num_tasks_to_post; i++)
  {
    CallOnWorkerThread (priority_to_use, std::make_unique<ResinV8JobWorker> (
        shared_from_this (), job_task.get ()));
  }
}

uint8_t
ResinV8JobState::AcquireTaskId ()
{
  uint32_t task_ids = assigned_task_ids.load (std::memory_order_relaxed);
  uint32_t new_task_ids = 0;

  uint8_t task_id = 0;
  do
  {
    task_id = g_bit_nth_lsf (~task_ids, -1);
    new_task_ids = task_ids | (uint32_t (1) << task_id);
  }
  while (!assigned_task_ids.compare_exchange_weak (task_ids, new_task_ids,
      std::memory_order_acquire, std::memory_order_relaxed));

  return task_id;
}

void
ResinV8JobState::ReleaseTaskId (uint8_t task_id)
{
  assigned_task_ids.fetch_and (~(uint32_t (1) << task_id),
      std::memory_order_release);
}

void
ResinV8JobState::Join ()
{
  bool can_run = false;

  {
    ResinMutexLocker locker (&mutex);

    priority = TaskPriority::kUserBlocking;
    num_worker_threads = platform->NumberOfWorkerThreads () + 1;
    active_workers++;

    can_run = WaitForParticipationOpportunityLocked ();
  }

  ResinV8JobState::JobDelegate delegate (this, true);
  while (can_run)
  {
    {
      Locker locker (isolate);
      job_task->Run (&delegate);
    }

    ResinMutexLocker locker (&mutex);
    can_run = WaitForParticipationOpportunityLocked ();
  }
}

void
ResinV8JobState::CancelAndWait ()
{
  ResinMutexLocker locker (&mutex);

  is_canceled.store (true, std::memory_order_relaxed);

  while (active_workers > 0)
    g_cond_wait (&worker_released_cond, &mutex);
}

void
ResinV8JobState::CancelAndDetach ()
{
  ResinMutexLocker locker (&mutex);

  is_canceled.store (true, std::memory_order_relaxed);
}

bool
ResinV8JobState::IsActive ()
{
  ResinMutexLocker locker (&mutex);

  return job_task->GetMaxConcurrency (active_workers) != 0 ||
      active_workers != 0;
}

void
ResinV8JobState::UpdatePriority (TaskPriority new_priority)
{
  ResinMutexLocker locker (&mutex);

  priority = new_priority;
}

bool
ResinV8JobState::CanRunFirstTask ()
{
  ResinMutexLocker locker (&mutex);

  pending_tasks--;

  if (is_canceled.load (std::memory_order_relaxed))
    return false;

  const size_t max_workers = std::min (
      job_task->GetMaxConcurrency (active_workers), num_worker_threads);
  if (active_workers >= max_workers)
    return false;

  active_workers++;
  return true;
}

bool
ResinV8JobState::DidRunTask ()
{
  size_t num_tasks_to_post = 0;
  TaskPriority priority_to_use;
  {
    ResinMutexLocker locker (&mutex);

    const size_t max_concurrency = CappedMaxConcurrency (active_workers - 1);
    if (is_canceled.load (std::memory_order_relaxed) ||
        active_workers > max_concurrency)
    {
      active_workers--;
      g_cond_signal (&worker_released_cond);
      return false;
    }

    if (active_workers + pending_tasks < max_concurrency)
    {
      num_tasks_to_post = max_concurrency - active_workers - pending_tasks;
      pending_tasks += num_tasks_to_post;
    }

    priority_to_use = priority;
  }

  for (size_t i = 0; i != num_tasks_to_post; i++)
  {
    CallOnWorkerThread (priority_to_use, std::make_unique<ResinV8JobWorker> (
        shared_from_this (), job_task.get ()));
  }

  return true;
}

bool
ResinV8JobState::WaitForParticipationOpportunityLocked ()
{
  size_t max_concurrency = CappedMaxConcurrency (active_workers - 1);
  while (active_workers > max_concurrency && active_workers > 1)
  {
    g_cond_wait (&worker_released_cond, &mutex);
    max_concurrency = CappedMaxConcurrency (active_workers - 1);
  }

  if (active_workers <= max_concurrency)
    return true;

  g_assert (active_workers == 1);
  g_assert (max_concurrency == 0);

  active_workers = 0;
  is_canceled.store (true, std::memory_order_relaxed);

  return false;
}

size_t
ResinV8JobState::CappedMaxConcurrency (size_t worker_count) const
{
  return std::min (job_task->GetMaxConcurrency (worker_count),
      num_worker_threads);
}

void
ResinV8JobState::CallOnWorkerThread (TaskPriority with_priority,
                                   std::unique_ptr<Task> task)
{
  std::shared_ptr<Task> t (std::move (task));
  Isolate * job_isolate = this->isolate;
  auto op = platform->ScheduleOnThreadPool ([=]()
      {
        Locker locker (job_isolate);
        t->Run ();
      });

  {
    ResinV8PlatformLocker locker (platform);
    op->AnchorTo (isolate);
  }
}

ResinV8JobState::JobDelegate::JobDelegate (ResinV8JobState * parent,
                                         bool is_joining_thread)
  : parent (parent),
    is_joining_thread (is_joining_thread)
{
}

ResinV8JobState::JobDelegate::~JobDelegate ()
{
  if (task_id != kInvalidTaskId)
    parent->ReleaseTaskId (task_id);
}

void
ResinV8JobState::JobDelegate::NotifyConcurrencyIncrease ()
{
  parent->NotifyConcurrencyIncrease ();
}

bool
ResinV8JobState::JobDelegate::ShouldYield ()
{
  return parent->is_canceled.load (std::memory_order_relaxed);
}

uint8_t
ResinV8JobState::JobDelegate::GetTaskId ()
{
  if (task_id == kInvalidTaskId)
    task_id = parent->AcquireTaskId ();
  return task_id;
}

ResinV8JobHandle::ResinV8JobHandle (std::shared_ptr<ResinV8JobState> state)
  : state (std::move (state))
{
}

ResinV8JobHandle::~ResinV8JobHandle ()
{
  g_assert (state == nullptr);
}

void
ResinV8JobHandle::NotifyConcurrencyIncrease ()
{
  state->NotifyConcurrencyIncrease ();
}

void
ResinV8JobHandle::Join ()
{
  state->Join ();
  state = nullptr;
}

void
ResinV8JobHandle::Cancel ()
{
  state->CancelAndWait ();
  state = nullptr;
}

void
ResinV8JobHandle::CancelAndDetach ()
{
  state->CancelAndDetach ();
  state = nullptr;
}

bool
ResinV8JobHandle::IsActive ()
{
  return state->IsActive ();
}

void
ResinV8JobHandle::UpdatePriority (TaskPriority new_priority)
{
  state->UpdatePriority (new_priority);
}

ResinV8JobWorker::ResinV8JobWorker (std::weak_ptr<ResinV8JobState> state,
                                JobTask * job_task)
  : state (std::move (state)),
    job_task (job_task)
{
}

void
ResinV8JobWorker::Run ()
{
  auto shared_state = state.lock ();
  if (shared_state == nullptr)
    return;

  if (!shared_state->CanRunFirstTask ())
    return;

  do
  {
    ResinV8JobState::JobDelegate delegate (shared_state.get (), false);
    job_task->Run (&delegate);
  }
  while (shared_state->DidRunTask ());
}

size_t
ResinV8PageAllocator::AllocatePageSize ()
{
  return resin_query_page_size ();
}

size_t
ResinV8PageAllocator::CommitPageSize ()
{
  return resin_query_page_size ();
}

void
ResinV8PageAllocator::SetRandomMmapSeed (int64_t seed)
{
}

void *
ResinV8PageAllocator::GetRandomMmapAddr ()
{
  return GSIZE_TO_POINTER (16384);
}

void *
ResinV8PageAllocator::AllocatePages (void * address,
                                   size_t length,
                                   size_t alignment,
                                   Permission permissions)
{
  ResinV8InterceptorIgnoreScope interceptor_ignore_scope;

  gpointer base = NULL;
  /*
   * Restricted to macOS: on iOS these MAP_JIT pages resist our
   * SetPermissions(), so we let resin_memory_allocate() serve V8's code range.
   */
#ifdef HAVE_MACOS
  if (permissions == PageAllocator::kNoAccessWillJitLater)
  {
    g_assert (alignment == resin_query_page_size ());

    base = mmap (address, length, PROT_NONE,
        MAP_PRIVATE | MAP_ANONYMOUS | MAP_JIT, VM_MAKE_TAG (255), 0);
    if (base == MAP_FAILED)
      base = NULL;
  }
#endif
  if (base == NULL)
  {
    base = resin_memory_allocate (address, length, alignment,
        resin_page_protection_from_v8 (permissions));
  }
  if (base == NULL)
    return nullptr;

  ResinMemoryRange range;
  range.base_address = GPOINTER_TO_SIZE (base);
  range.size = length;
  resin_cloak_add_range (&range);

  return base;
}

bool
ResinV8PageAllocator::FreePages (void * address,
                               size_t length)
{
  ResinV8InterceptorIgnoreScope interceptor_ignore_scope;

  if (!resin_memory_free (address, length))
    return false;

  ResinMemoryRange range;
  range.base_address = GPOINTER_TO_SIZE (address);
  range.size = length;
  resin_cloak_remove_range (&range);

  return true;
}

bool
ResinV8PageAllocator::ReleasePages (void * address,
                                  size_t length,
                                  size_t new_length)
{
  ResinV8InterceptorIgnoreScope interceptor_ignore_scope;

  const gpointer released_base = (guint8 *) address + new_length;
  const gsize released_size = length - new_length;
  if (!resin_memory_release (released_base, released_size))
    return false;

#ifndef HAVE_WINDOWS
  ResinMemoryRange range;
  range.base_address = GPOINTER_TO_SIZE (released_base);
  range.size = released_size;
  resin_cloak_remove_range (&range);
#endif

  return true;
}

bool
ResinV8PageAllocator::SetPermissions (void * address,
                                    size_t length,
                                    Permission permissions)
{
  ResinV8InterceptorIgnoreScope interceptor_ignore_scope;

  ResinPageProtection prot = resin_page_protection_from_v8 (permissions);

  gboolean success;
#if defined (HAVE_WINDOWS)
  if (permissions == PageAllocator::kNoAccess)
    success = resin_memory_decommit (address, length);
  else
    success = resin_memory_recommit (address, length, prot);
#elif defined (HAVE_DARWIN)
  if (permissions == PageAllocator::kReadExecute &&
      resin_code_segment_is_supported ())
  {
    success = resin_code_segment_mark (address, length, NULL);
  }
  else
  {
    int bsd_prot = 0;
    switch (permissions)
    {
      case PageAllocator::kNoAccess:
      case PageAllocator::kNoAccessWillJitLater:
        bsd_prot = PROT_NONE;
        break;
      case PageAllocator::kRead:
        bsd_prot = PROT_READ;
        break;
      case PageAllocator::kReadWrite:
        bsd_prot = PROT_READ | PROT_WRITE;
        break;
      case PageAllocator::kReadWriteExecute:
        bsd_prot = PROT_READ | PROT_WRITE | PROT_EXEC;
        break;
      case PageAllocator::kReadExecute:
        bsd_prot = PROT_READ | PROT_EXEC;
        break;
      default:
        g_assert_not_reached ();
    }

    success = mprotect (address, length, bsd_prot) == 0;

    if (!success && permissions == PageAllocator::kNoAccess)
    {
      /*
       * XNU refuses to transition from ReadWriteExecute to NoAccess, so do what
       * the default v8::PageAllocator does and just discard the pages.
       */
      return resin_memory_discard (address, length) != FALSE;
    }
  }

  if (success && permissions == PageAllocator::kNoAccess)
    resin_memory_discard (address, length);

  if (permissions != PageAllocator::kNoAccess)
    resin_memory_recommit (address, length, prot);
#else
  success = resin_try_mprotect (address, length, prot);

  if (success && permissions == PageAllocator::kNoAccess)
    resin_memory_discard (address, length);
#endif

  return success != FALSE;
}

bool
ResinV8PageAllocator::RecommitPages (void * address,
                                   size_t length,
                                   Permission permissions)
{
  ResinV8InterceptorIgnoreScope interceptor_ignore_scope;

  return resin_memory_recommit (address, length,
      resin_page_protection_from_v8 (permissions)) != FALSE;
}

bool
ResinV8PageAllocator::DiscardSystemPages (void * address,
                                        size_t size)
{
  ResinV8InterceptorIgnoreScope interceptor_ignore_scope;

  return resin_memory_discard (address, size) != FALSE;
}

bool
ResinV8PageAllocator::DecommitPages (void * address,
                                   size_t size)
{
  ResinV8InterceptorIgnoreScope interceptor_ignore_scope;

  return resin_memory_decommit (address, size) != FALSE;
}

void *
ResinV8ArrayBufferAllocator::Allocate (size_t length)
{
  return g_malloc0 (MAX (length, 1));
}

void *
ResinV8ArrayBufferAllocator::AllocateUninitialized (size_t length)
{
  return g_malloc (MAX (length, 1));
}

void
ResinV8ArrayBufferAllocator::Free (void * data,
                                 size_t length)
{
  g_free (data);
}

MutexImpl *
ResinV8ThreadingBackend::CreatePlainMutex ()
{
  return new ResinMutex ();
}

MutexImpl *
ResinV8ThreadingBackend::CreateRecursiveMutex ()
{
  return new ResinRecursiveMutex ();
}

ConditionVariableImpl *
ResinV8ThreadingBackend::CreateConditionVariable ()
{
  return new ResinConditionVariable ();
}

ResinMutex::ResinMutex ()
{
  g_mutex_init (&mutex);
}

ResinMutex::~ResinMutex ()
{
  g_mutex_clear (&mutex);
}

void
ResinMutex::Lock ()
{
  g_mutex_lock (&mutex);
}

void
ResinMutex::Unlock ()
{
  g_mutex_unlock (&mutex);
}

bool
ResinMutex::TryLock ()
{
  return !!g_mutex_trylock (&mutex);
}

ResinRecursiveMutex::ResinRecursiveMutex ()
{
  g_rec_mutex_init (&mutex);
}

ResinRecursiveMutex::~ResinRecursiveMutex ()
{
  g_rec_mutex_clear (&mutex);
}

void
ResinRecursiveMutex::Lock ()
{
  g_rec_mutex_lock (&mutex);
}

void
ResinRecursiveMutex::Unlock ()
{
  g_rec_mutex_unlock (&mutex);
}

bool
ResinRecursiveMutex::TryLock ()
{
  return !!g_rec_mutex_trylock (&mutex);
}

ResinConditionVariable::ResinConditionVariable ()
{
  g_cond_init (&cond);
}

ResinConditionVariable::~ResinConditionVariable ()
{
  g_cond_clear (&cond);
}

void
ResinConditionVariable::NotifyOne ()
{
  g_cond_signal (&cond);
}

void
ResinConditionVariable::NotifyAll ()
{
  g_cond_broadcast (&cond);
}

void
ResinConditionVariable::Wait (MutexImpl * mutex)
{
  ResinMutex * m = (ResinMutex *) mutex;
  g_cond_wait (&cond, &m->mutex);
}

bool
ResinConditionVariable::WaitFor (MutexImpl * mutex,
                               int64_t delta_in_microseconds)
{
  ResinMutex * m = (ResinMutex *) mutex;
  gint64 deadline = g_get_monotonic_time () + delta_in_microseconds;
  return !!g_cond_wait_until (&cond, &m->mutex, deadline);
}

static ResinPageProtection
resin_page_protection_from_v8 (PageAllocator::Permission permission)
{
  switch (permission)
  {
    case PageAllocator::kNoAccess:
    case PageAllocator::kNoAccessWillJitLater:
      return RESIN_PAGE_NO_ACCESS;
    case PageAllocator::kRead:
      return RESIN_PAGE_READ;
    case PageAllocator::kReadWrite:
      return RESIN_PAGE_RW;
    case PageAllocator::kReadWriteExecute:
      return RESIN_PAGE_RWX;
    case PageAllocator::kReadExecute:
      return RESIN_PAGE_RX;
    default:
      g_assert_not_reached ();
      return RESIN_PAGE_NO_ACCESS;
  }
}
