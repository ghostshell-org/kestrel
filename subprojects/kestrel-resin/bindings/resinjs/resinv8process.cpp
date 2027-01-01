/*
 * Copyright (C) 2010-2026 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 * Copyright (C) 2020-2023 Francesco Tamagni <mrmacete@protonmail.ch>
 * Copyright (C) 2023 Grant Douglas <me@hexplo.it>
 * Copyright (C) 2024 Håvard Sørbø <havard@hsorbo.no>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#include "resinv8process.h"

#include "resinv8enumeratecontext.h"
#include "resinv8macros.h"
#include "resinv8scope.h"
#include "resinv8script-priv.h"
#include "resinv8stalker.h"

#include <string.h>
#ifdef G_OS_NONE
# include "resin/resinbarebone.h"
#endif
#ifdef HAVE_DARWIN
# include <resin/resindarwin.h>
#endif

#define RESINJS_MODULE_NAME Process

#if defined (HAVE_I386)
# if GLIB_SIZEOF_VOID_P == 4
#  define RESIN_SCRIPT_ARCH "ia32"
# else
#  define RESIN_SCRIPT_ARCH "x64"
# endif
#elif defined (HAVE_ARM)
# define RESIN_SCRIPT_ARCH "arm"
#elif defined (HAVE_ARM64)
# define RESIN_SCRIPT_ARCH "arm64"
#elif defined (HAVE_MIPS)
# define RESIN_SCRIPT_ARCH "mips"
#endif

#if defined (HAVE_LINUX)
# define RESIN_SCRIPT_PLATFORM "linux"
#elif defined (HAVE_DARWIN)
# define RESIN_SCRIPT_PLATFORM "darwin"
#elif defined (HAVE_WINDOWS)
# define RESIN_SCRIPT_PLATFORM "windows"
#elif defined (HAVE_FREEBSD)
# define RESIN_SCRIPT_PLATFORM "freebsd"
#elif defined (HAVE_QNX)
# define RESIN_SCRIPT_PLATFORM "qnx"
#elif defined (G_OS_NONE)
# define RESIN_SCRIPT_PLATFORM resin_barebone_query_platform ()
#endif

using namespace v8;

struct ResinV8ExceptionHandler
{
  Global<Function> * callback;

  ResinV8Core * core;
};

struct ResinV8ThreadObserver
{
  gint ref_count;

  Global<Function> * on_added;
  Global<Function> * on_removed;
  Global<Function> * on_renamed;
  Global<Object> * resource;

  gulong added_handler;
  gulong removed_handler;
  gulong renamed_handler;

  ResinV8Process * parent;
};

struct ResinV8RunOnThreadContext
{
  Global<Function> * user_func;

  ResinV8Core * core;
  ResinStalker * stalker;
};

struct ResinV8ModuleObserver
{
  gint ref_count;

  Global<Function> * on_added;
  Global<Function> * on_removed;
  Global<Object> * resource;

  gulong added_handler;
  gulong removed_handler;

  ResinV8Process * parent;
};

struct ResinV8FindRangeByAddressContext
{
  ResinAddress address;
  Local<Value> result;

  ResinV8Core * core;
};

RESINJS_DECLARE_GETTER (resinjs_process_get_main_module)
RESINJS_DECLARE_FUNCTION (resinjs_process_get_current_dir)
RESINJS_DECLARE_FUNCTION (resinjs_process_get_home_dir)
RESINJS_DECLARE_FUNCTION (resinjs_process_get_tmp_dir)
RESINJS_DECLARE_FUNCTION (resinjs_process_is_debugger_attached)
RESINJS_DECLARE_FUNCTION (resinjs_process_get_current_thread_id)
RESINJS_DECLARE_FUNCTION (resinjs_process_find_thread_by_id)
RESINJS_DECLARE_FUNCTION (resinjs_process_enumerate_threads)
static gboolean resin_collect_thread (const ResinThreadDetails * details,
    GPtrArray * threads);
RESINJS_DECLARE_FUNCTION (resinjs_process_attach_thread_observer)
static ResinV8ThreadObserver * resin_v8_thread_observer_ref (
    ResinV8ThreadObserver * observer);
static void resin_v8_thread_observer_unref (ResinV8ThreadObserver * observer);
static void resin_v8_thread_observer_destroy (ResinV8ThreadObserver * self);
static gboolean resin_emit_existing_thread (const ResinThreadDetails * thread,
    ResinV8ThreadObserver * observer);
static void resin_emit_added_thread (ResinThreadRegistry * registry,
    const ResinThreadDetails * thread, ResinV8ThreadObserver * observer);
static void resin_emit_removed_thread (ResinThreadRegistry * registry,
    const ResinThreadDetails * thread, ResinV8ThreadObserver * observer);
static void resin_emit_renamed_thread (ResinThreadRegistry * registry,
    const ResinThreadDetails * thread, const gchar * previous_name,
    ResinV8ThreadObserver * observer);
static void resin_v8_thread_observer_invoke (ResinV8ThreadObserver * self,
    Global<Function> * callback, const ResinThreadDetails * thread,
    guint n_extra_args, ...);
RESINJS_DECLARE_FUNCTION (resinjs_process_run_on_thread)
static void resin_v8_run_on_thread_context_free (ResinV8RunOnThreadContext * rc);
static void resin_do_call_on_thread (const ResinCpuContext * cpu_context,
    gpointer user_data);
static void resin_v8_process_maybe_start_stalker_gc_timer (ResinV8Process * self);
static gboolean resin_v8_process_on_stalker_gc_timer_tick (ResinV8Process * self);
RESINJS_DECLARE_FUNCTION (resinjs_process_find_module_by_name)
RESINJS_DECLARE_FUNCTION (resinjs_process_find_module_by_address)
RESINJS_DECLARE_FUNCTION (resinjs_process_enumerate_modules)
static gboolean resin_emit_module (ResinModule * module,
    ResinV8EnumerateContext<ResinV8Process> * ec);
RESINJS_DECLARE_FUNCTION (resinjs_process_attach_module_observer)
static ResinV8ModuleObserver * resin_v8_module_observer_ref (
    ResinV8ModuleObserver * observer);
static void resin_v8_module_observer_unref (ResinV8ModuleObserver * observer);
static void resin_v8_module_observer_destroy (ResinV8ModuleObserver * self);
static gboolean resin_store_existing_module (ResinModule * module,
    GPtrArray * modules);
static void resin_v8_module_observer_replay (ResinV8ModuleObserver * self,
    GPtrArray * modules);
static void resin_emit_added_module (ResinModuleRegistry * registry,
    ResinModule * module, ResinV8ModuleObserver * observer);
static void resin_emit_removed_module (ResinModuleRegistry * registry,
    ResinModule * module, ResinV8ModuleObserver * observer);
static void resin_v8_module_observer_invoke (ResinV8ModuleObserver * self,
    Global<Function> * callback, ResinModule * module);
RESINJS_DECLARE_FUNCTION (resinjs_process_find_range_by_address)
static gboolean resin_store_range_if_containing_address (
    const ResinRangeDetails * details, ResinV8FindRangeByAddressContext * fc);
RESINJS_DECLARE_FUNCTION (resinjs_process_find_function_range)
RESINJS_DECLARE_FUNCTION (resinjs_process_enumerate_ranges)
static gboolean resin_emit_range (const ResinRangeDetails * details,
    ResinV8EnumerateContext<ResinV8Process> * ec);
RESINJS_DECLARE_FUNCTION (resinjs_process_enumerate_system_ranges)
RESINJS_DECLARE_FUNCTION (resinjs_process_enumerate_malloc_ranges)
RESINJS_DECLARE_FUNCTION (resinjs_process_set_exception_handler)

static ResinV8ExceptionHandler * resin_v8_exception_handler_new (
    Local<Function> callback, ResinV8Core * core);
static void resin_v8_exception_handler_free (
    ResinV8ExceptionHandler * handler);
static gboolean resin_v8_exception_handler_on_exception (
    ResinExceptionDetails * details, ResinV8ExceptionHandler * handler);

RESINJS_DECLARE_FUNCTION (resinjs_thread_observer_detach)

RESINJS_DECLARE_FUNCTION (resinjs_module_observer_detach)

static const ResinV8Property resinjs_process_values[] =
{
  { "mainModule", resinjs_process_get_main_module, NULL },

  { NULL, NULL }
};

static const ResinV8Function resinjs_process_functions[] =
{
  { "getCurrentDir", resinjs_process_get_current_dir },
  { "getHomeDir", resinjs_process_get_home_dir },
  { "getTmpDir", resinjs_process_get_tmp_dir },
  { "isDebuggerAttached", resinjs_process_is_debugger_attached },
  { "getCurrentThreadId", resinjs_process_get_current_thread_id },
  { "findThreadById", resinjs_process_find_thread_by_id },
  { "enumerateThreads", resinjs_process_enumerate_threads },
  { "attachThreadObserver", resinjs_process_attach_thread_observer },
  { "_runOnThread", resinjs_process_run_on_thread },
  { "findModuleByName", resinjs_process_find_module_by_name },
  { "findModuleByAddress", resinjs_process_find_module_by_address },
  { "enumerateModules", resinjs_process_enumerate_modules },
  { "attachModuleObserver", resinjs_process_attach_module_observer },
  { "findRangeByAddress", resinjs_process_find_range_by_address },
  { "findFunctionRange", resinjs_process_find_function_range },
  { "_enumerateRanges", resinjs_process_enumerate_ranges },
  { "enumerateSystemRanges", resinjs_process_enumerate_system_ranges },
  { "enumerateMallocRanges", resinjs_process_enumerate_malloc_ranges },
  { "setExceptionHandler", resinjs_process_set_exception_handler },
  { NULL, NULL }
};

static const ResinV8Function resinjs_thread_observer_functions[] =
{
  { "detach", resinjs_thread_observer_detach },

  { NULL, NULL }
};

static const ResinV8Function resinjs_module_observer_functions[] =
{
  { "detach", resinjs_module_observer_detach },

  { NULL, NULL }
};

void
_resin_v8_process_init (ResinV8Process * self,
                      ResinV8Module * module,
                      ResinV8Thread * thread,
                      ResinV8Core * core,
                      Local<ObjectTemplate> scope)
{
  auto isolate = core->isolate;

  self->module = module;
  self->thread = thread;
  self->core = core;

  self->stalker = NULL;

  self->thread_observers = g_hash_table_new_full (NULL, NULL, NULL,
      (GDestroyNotify) resin_v8_thread_observer_destroy);
  self->module_observers = g_hash_table_new_full (NULL, NULL, NULL,
      (GDestroyNotify) resin_v8_module_observer_destroy);

  auto process_module = External::New (isolate, self,
      kExternalPointerTypeTagDefault);

  auto process = _resin_v8_create_module ("Process", scope, isolate);
  process->Set (_resin_v8_string_new_ascii (isolate, "id"),
      Number::New (isolate, resin_process_get_id ()), ReadOnly);
  process->Set (_resin_v8_string_new_ascii (isolate, "arch"),
      String::NewFromUtf8Literal (isolate, RESIN_SCRIPT_ARCH), ReadOnly);
  process->Set (_resin_v8_string_new_ascii (isolate, "platform"),
      _resin_v8_string_new_ascii (isolate, RESIN_SCRIPT_PLATFORM), ReadOnly);
  process->Set (_resin_v8_string_new_ascii (isolate, "pageSize"),
      Number::New (isolate, resin_query_page_size ()), ReadOnly);
  process->Set (_resin_v8_string_new_ascii (isolate, "pointerSize"),
      Number::New (isolate, GLIB_SIZEOF_VOID_P), ReadOnly);
  process->Set (_resin_v8_string_new_ascii (isolate, "codeSigningPolicy"),
      String::NewFromUtf8 (isolate, resin_code_signing_policy_to_string (
      resin_process_get_code_signing_policy ())).ToLocalChecked (), ReadOnly);
  _resin_v8_module_add (process_module, process, resinjs_process_values, isolate);
  _resin_v8_module_add (process_module, process,
      resinjs_process_functions, isolate);

  auto thread_observer = _resin_v8_create_class ("ThreadObserver", nullptr, scope,
      process_module, isolate);
  _resin_v8_class_add (thread_observer, resinjs_thread_observer_functions,
      process_module, isolate);
  self->thread_observer =
      new Global<FunctionTemplate> (isolate, thread_observer);

  auto module_observer = _resin_v8_create_class ("ModuleObserver", nullptr, scope,
      process_module, isolate);
  _resin_v8_class_add (module_observer, resinjs_module_observer_functions,
      process_module, isolate);
  self->module_observer =
      new Global<FunctionTemplate> (isolate, module_observer);
}

void
_resin_v8_process_realize (ResinV8Process * self)
{
  auto isolate = self->core->isolate;
  auto context = isolate->GetCurrentContext ();

  {
    auto observer = Local<FunctionTemplate>::New (isolate,
        *self->thread_observer);
    auto val = observer->GetFunction (context).ToLocalChecked ()
        ->NewInstance (context, 0, nullptr).ToLocalChecked ();
    self->thread_observer_value = new Global<Object> (isolate, val);
  }

  {
    auto observer = Local<FunctionTemplate>::New (isolate,
        *self->module_observer);
    auto val = observer->GetFunction (context).ToLocalChecked ()
        ->NewInstance (context, 0, nullptr).ToLocalChecked ();
    self->module_observer_value = new Global<Object> (isolate, val);
  }
}

void
_resin_v8_process_flush (ResinV8Process * self)
{
  g_hash_table_remove_all (self->module_observers);
  g_hash_table_remove_all (self->thread_observers);

  g_clear_pointer (&self->exception_handler, resin_v8_exception_handler_free);

  delete self->main_module_value;
  self->main_module_value = nullptr;
}

void
_resin_v8_process_dispose (ResinV8Process * self)
{
  g_assert (self->stalker_gc_timer == NULL);

  g_clear_pointer (&self->exception_handler, resin_v8_exception_handler_free);

  delete self->main_module_value;
  self->main_module_value = nullptr;

  delete self->module_observer_value;
  self->module_observer_value = nullptr;

  delete self->thread_observer_value;
  self->thread_observer_value = nullptr;

  delete self->module_observer;
  self->module_observer = nullptr;

  delete self->thread_observer;
  self->thread_observer = nullptr;
}

void
_resin_v8_process_finalize (ResinV8Process * self)
{
  g_clear_object (&self->stalker);

  g_hash_table_unref (self->module_observers);
  g_hash_table_unref (self->thread_observers);
}

RESINJS_DEFINE_GETTER (resinjs_process_get_main_module)
{
  auto self = module;

  if (self->main_module_value == nullptr)
  {
    self->main_module_value = new Global<Object> (isolate,
        _resin_v8_module_new_from_handle (resin_process_get_main_module (),
          self->module));
  }

  info.GetReturnValue ().Set (
      Local<Object>::New (isolate, *module->main_module_value));
}

RESINJS_DEFINE_FUNCTION (resinjs_process_get_current_dir)
{
  gchar * dir_opsys = g_get_current_dir ();
  gchar * dir_utf8 = g_filename_display_name (dir_opsys);
  info.GetReturnValue ().Set (
      String::NewFromUtf8 (isolate, dir_utf8).ToLocalChecked ());
  g_free (dir_utf8);
  g_free (dir_opsys);
}

RESINJS_DEFINE_FUNCTION (resinjs_process_get_home_dir)
{
  gchar * dir = g_filename_display_name (g_get_home_dir ());
  info.GetReturnValue ().Set (
      String::NewFromUtf8 (isolate, dir).ToLocalChecked ());
  g_free (dir);
}

RESINJS_DEFINE_FUNCTION (resinjs_process_get_tmp_dir)
{
  gchar * dir = g_filename_display_name (g_get_tmp_dir ());
  info.GetReturnValue ().Set (
      String::NewFromUtf8 (isolate, dir).ToLocalChecked ());
  g_free (dir);
}

RESINJS_DEFINE_FUNCTION (resinjs_process_is_debugger_attached)
{
  info.GetReturnValue ().Set (!!resin_process_is_debugger_attached ());
}

RESINJS_DEFINE_FUNCTION (resinjs_process_get_current_thread_id)
{
  info.GetReturnValue ().Set ((uint32_t) resin_process_get_current_thread_id ());
}

RESINJS_DEFINE_FUNCTION (resinjs_process_find_thread_by_id)
{
  ResinThreadId thread_id;
  if (!_resin_v8_args_parse (args, "Z", &thread_id))
    return;

  ResinThreadDetails * details;
  {
    ScriptUnlocker unlocker (core);

    details = resin_process_find_thread_by_id (thread_id, RESIN_THREAD_FLAGS_ALL);
  }

  if (details == NULL)
  {
    info.GetReturnValue ().SetNull ();
    return;
  }

  info.GetReturnValue ().Set (_resin_v8_thread_new (details, module->thread));

  resin_thread_details_free (details);
}

RESINJS_DEFINE_FUNCTION (resinjs_process_enumerate_threads)
{
  GPtrArray * threads = g_ptr_array_new_with_free_func (
      (GDestroyNotify) resin_thread_details_free);

  {
    ScriptUnlocker unlocker (core);

    resin_process_enumerate_threads ((ResinFoundThreadFunc) resin_collect_thread,
        threads, RESIN_THREAD_FLAGS_ALL);
  }

  ResinV8EnumerateContext<ResinV8Process> ec (isolate, module);

  for (guint i = 0; i != threads->len; i++)
  {
    auto details = (const ResinThreadDetails *) g_ptr_array_index (threads, i);

    if (!ec.Collect (_resin_v8_thread_new (details, ec.parent->thread)))
      break;
  }

  g_ptr_array_unref (threads);

  info.GetReturnValue ().Set (ec.End ());
}

static gboolean
resin_collect_thread (const ResinThreadDetails * details,
                    GPtrArray * threads)
{
  g_ptr_array_add (threads, resin_thread_details_copy (details));

  return TRUE;
}

RESINJS_DEFINE_FUNCTION (resinjs_process_attach_thread_observer)
{
  Local<Function> on_added, on_removed, on_renamed;
  if (!_resin_v8_args_parse (args, "F{onAdded?,onRemoved?,onRenamed?}",
        &on_added, &on_removed, &on_renamed))
    return;
  auto callback_val = info[0];

  bool observe_added = !on_added.IsEmpty ();
  bool observe_removed = !on_removed.IsEmpty ();
  bool observe_renamed = !on_renamed.IsEmpty ();

  if (!observe_added && !observe_removed && !observe_renamed)
  {
    _resin_v8_throw_ascii_literal (isolate,
        "at least one callback must be provided");
  }

  auto observer = g_slice_new (ResinV8ThreadObserver);
  observer->ref_count = 1;
  observer->on_added = observe_added
      ? new Global<Function> (isolate, on_added)
      : nullptr;
  observer->on_removed = observe_removed
      ? new Global<Function> (isolate, on_removed)
      : nullptr;
  observer->on_renamed = observe_renamed
      ? new Global<Function> (isolate, on_renamed)
      : nullptr;
  observer->resource = new Global<Object> (isolate, callback_val.As<Object> ());
  observer->added_handler = 0;
  observer->removed_handler = 0;
  observer->renamed_handler = 0;
  observer->parent = module;

  {
    ScriptUnlocker unlocker (core);

    auto registry = resin_thread_registry_obtain ();

    resin_thread_registry_lock (registry);

    if (observe_added)
    {
      observer->added_handler = g_signal_connect_data (registry,
          "thread-added",
          G_CALLBACK (resin_emit_added_thread),
          resin_v8_thread_observer_ref (observer),
          (GClosureNotify) resin_v8_thread_observer_unref,
          (GConnectFlags) 0);
    }

    if (observe_removed)
    {
      observer->removed_handler = g_signal_connect_data (registry,
          "thread-removed",
          G_CALLBACK (resin_emit_removed_thread),
          resin_v8_thread_observer_ref (observer),
          (GClosureNotify) resin_v8_thread_observer_unref,
          (GConnectFlags) 0);
    }

    if (observe_renamed)
    {
      observer->renamed_handler = g_signal_connect_data (registry,
          "thread-renamed",
          G_CALLBACK (resin_emit_renamed_thread),
          resin_v8_thread_observer_ref (observer),
          (GClosureNotify) resin_v8_thread_observer_unref,
          (GConnectFlags) 0);
    }

    if (observe_added)
    {
      resin_thread_registry_enumerate_threads (registry,
          (ResinFoundThreadFunc) resin_emit_existing_thread, observer);
    }

    resin_thread_registry_unlock (registry);
  }

  auto observer_template_value (Local<Object>::New (isolate,
      *module->thread_observer_value));
  auto observer_value (observer_template_value->Clone ());
  observer_value->SetAlignedPointerInInternalField (0, observer,
      kEmbedderDataTypeTagDefault);

  g_hash_table_add (module->thread_observers, observer);

  info.GetReturnValue ().Set (observer_value);
}

static ResinV8ThreadObserver *
resin_v8_thread_observer_ref (ResinV8ThreadObserver * observer)
{
  g_atomic_int_inc (&observer->ref_count);

  return observer;
}

static void
resin_v8_thread_observer_unref (ResinV8ThreadObserver * observer)
{
  if (!g_atomic_int_dec_and_test (&observer->ref_count))
    return;

  {
    ScriptScope scope (observer->parent->core->script);

    delete observer->on_added;
    delete observer->on_removed;
    delete observer->on_renamed;
    delete observer->resource;
  }

  g_slice_free (ResinV8ThreadObserver, observer);
}

static void
resin_v8_thread_observer_destroy (ResinV8ThreadObserver * self)
{
  auto registry = resin_thread_registry_obtain ();

  gulong * handlers[] = {
    &self->added_handler,
    &self->removed_handler,
    &self->renamed_handler,
  };
  for (guint i = 0; i != G_N_ELEMENTS (handlers); i++)
  {
    gulong * handler = handlers[i];

    if (*handler != 0)
    {
      g_signal_handler_disconnect (registry, *handler);
      *handler = 0;
    }
  }

  resin_v8_thread_observer_unref (self);
}

static void
resin_v8_process_detach_thread_observer (ResinV8Process * self,
                                       ResinV8ThreadObserver * observer)
{
  g_hash_table_remove (self->thread_observers, observer);
}

static gboolean
resin_emit_existing_thread (const ResinThreadDetails * thread,
                          ResinV8ThreadObserver * observer)
{
  resin_v8_thread_observer_invoke (observer, observer->on_added, thread, 0);

  return TRUE;
}

static void
resin_emit_added_thread (ResinThreadRegistry * registry,
                       const ResinThreadDetails * thread,
                       ResinV8ThreadObserver * observer)
{
  resin_v8_thread_observer_invoke (observer, observer->on_added, thread, 0);
}

static void
resin_emit_removed_thread (ResinThreadRegistry * registry,
                         const ResinThreadDetails * thread,
                         ResinV8ThreadObserver * observer)
{
  resin_v8_thread_observer_invoke (observer, observer->on_removed, thread, 0);
}

static void
resin_emit_renamed_thread (ResinThreadRegistry * registry,
                         const ResinThreadDetails * thread,
                         const gchar * previous_name,
                         ResinV8ThreadObserver * observer)
{
  resin_v8_thread_observer_invoke (observer, observer->on_renamed, thread, 1,
      G_TYPE_STRING, previous_name);
}

static void
resin_v8_thread_observer_invoke (ResinV8ThreadObserver * self,
                               Global<Function> * callback,
                               const ResinThreadDetails * thread,
                               guint n_extra_args,
                               ...)
{
  auto parent = self->parent;
  auto core = parent->core;

  ScriptScope scope (core->script);
  auto isolate = core->isolate;

  guint argc = 1 + n_extra_args;
  auto argv = g_newa (Local<Value>, argc);
  for (guint i = 0; i != argc; i++)
    new (&argv[i]) Local<Value> ();

  argv[0] = _resin_v8_thread_new (thread, parent->thread);

  va_list args;
  va_start (args, n_extra_args);
  for (guint i = 0; i != n_extra_args; i++)
  {
    GType type = va_arg (args, GType);

    Local<Value> val;
    if (type == G_TYPE_STRING)
    {
      const gchar * str = va_arg (args, gchar *);
      val = (str != NULL)
          ? String::NewFromUtf8 (isolate, str).ToLocalChecked ().As<Value> ()
          : Null (isolate).As<Value> ();
    }
    else
    {
      g_assert_not_reached ();
    }

    argv[1 + i] = val;
  }
  va_end (args);

  auto callback_value = Local<Function>::New (isolate, *callback);
  Local<Value> result;
  _resin_v8_ignore_result (callback_value->Call (isolate->GetCurrentContext (),
        Undefined (isolate), argc, argv).ToLocal (&result));

  for (guint i = 0; i != argc; i++)
    argv[i].~Local<Value> ();
}

RESINJS_DEFINE_FUNCTION (resinjs_process_run_on_thread)
{
  ResinThreadId thread_id;
  Local<Function> user_func;
  if (!_resin_v8_args_parse (args, "ZF", &thread_id, &user_func))
    return;

  if (module->stalker == NULL)
    module->stalker = resin_stalker_new ();

  auto rc = g_slice_new (ResinV8RunOnThreadContext);
  rc->user_func = new Global<Function> (isolate, user_func);
  rc->core = core;
  rc->stalker = module->stalker;

  gboolean success;
  {
    ScriptUnlocker unlocker (core);

    success = resin_stalker_run_on_thread (module->stalker, thread_id,
        resin_do_call_on_thread, rc,
        (GDestroyNotify) resin_v8_run_on_thread_context_free);
  }

  resin_v8_process_maybe_start_stalker_gc_timer (module);

  if (!success)
    _resin_v8_throw_ascii_literal (isolate, "failed to run on thread");

  return;
}

static void
resin_v8_run_on_thread_context_free (ResinV8RunOnThreadContext * rc)
{
  ScriptScope scope (rc->core->script);
  delete rc->user_func;

  g_slice_free (ResinV8RunOnThreadContext, rc);
}

static void
resin_do_call_on_thread (const ResinCpuContext * cpu_context,
                       gpointer user_data)
{
  auto rc = (ResinV8RunOnThreadContext *) user_data;
  auto core = rc->core;

  ScriptScope scope (core->script);
  scope.UseStalkerStack (rc->stalker);
  auto isolate = core->isolate;

  auto user_func = Local<Function>::New (isolate, *rc->user_func);
  auto result = user_func->Call (isolate->GetCurrentContext (),
      Undefined (isolate), 0, nullptr);
  _resin_v8_ignore_result (result);
}

static void
resin_v8_process_maybe_start_stalker_gc_timer (ResinV8Process * self)
{
  ResinV8Core * core = self->core;

  if (self->stalker_gc_timer != NULL)
    return;

  if (!resin_stalker_garbage_collect (self->stalker))
    return;

  auto source = g_timeout_source_new (10);
  g_source_set_callback (source,
      (GSourceFunc) resin_v8_process_on_stalker_gc_timer_tick, self, NULL);
  self->stalker_gc_timer = source;

  _resin_v8_core_pin (core);

  {
    ScriptUnlocker unlocker (core);

    g_source_attach (source,
        resin_script_scheduler_get_js_context (core->scheduler));
    g_source_unref (source);
  }
}

static gboolean
resin_v8_process_on_stalker_gc_timer_tick (ResinV8Process * self)
{
  gboolean pending_garbage;

  pending_garbage = resin_stalker_garbage_collect (self->stalker);
  if (!pending_garbage)
  {
    ResinV8Core * core = self->core;

    ScriptScope scope (core->script);

    _resin_v8_core_unpin (core);
    self->stalker_gc_timer = NULL;
  }

  return pending_garbage ? G_SOURCE_CONTINUE : G_SOURCE_REMOVE;
}

RESINJS_DEFINE_FUNCTION (resinjs_process_find_module_by_name)
{
  gchar * name;
  if (!_resin_v8_args_parse (args, "s", &name))
    return;

  auto handle = resin_process_find_module_by_name (name);
  if (handle != NULL)
  {
    info.GetReturnValue ().Set (
        _resin_v8_module_new_take_handle (handle, module->module));
  }
  else
  {
    info.GetReturnValue ().SetNull ();
  }

  g_free (name);
}

RESINJS_DEFINE_FUNCTION (resinjs_process_find_module_by_address)
{
  gpointer address;
  if (!_resin_v8_args_parse (args, "p", &address))
    return;

  auto handle = resin_process_find_module_by_address (RESIN_ADDRESS (address));
  if (handle != NULL)
  {
    info.GetReturnValue ().Set (
        _resin_v8_module_new_take_handle (handle, module->module));
  }
  else
  {
    info.GetReturnValue ().SetNull ();
  }
}

RESINJS_DEFINE_FUNCTION (resinjs_process_enumerate_modules)
{
  ResinV8EnumerateContext<ResinV8Process> ec (isolate, module);

  resin_process_enumerate_modules ((ResinFoundModuleFunc) resin_emit_module, &ec);

  info.GetReturnValue ().Set (ec.End ());
}

static gboolean
resin_emit_module (ResinModule * module,
                 ResinV8EnumerateContext<ResinV8Process> * ec)
{
  return ec->Collect (
      _resin_v8_module_new_from_handle (module, ec->parent->module));
}

RESINJS_DEFINE_FUNCTION (resinjs_process_attach_module_observer)
{
  Local<Function> on_added, on_removed;
  if (!_resin_v8_args_parse (args, "F{onAdded?,onRemoved?}", &on_added,
        &on_removed))
    return;
  auto callback_val = info[0];

  bool observe_added = !on_added.IsEmpty ();
  bool observe_removed = !on_removed.IsEmpty ();

  if (!observe_added && !observe_removed)
  {
    _resin_v8_throw_ascii_literal (isolate,
        "at least one callback must be provided");
  }

  auto observer = g_slice_new (ResinV8ModuleObserver);
  observer->ref_count = 1;
  observer->on_added = observe_added
      ? new Global<Function> (isolate, on_added)
      : nullptr;
  observer->on_removed = observe_removed
      ? new Global<Function> (isolate, on_removed)
      : nullptr;
  observer->resource = new Global<Object> (isolate, callback_val.As<Object> ());
  observer->added_handler = 0;
  observer->removed_handler = 0;
  observer->parent = module;

  {
    ScriptUnlocker unlocker (core);

    auto registry = resin_module_registry_obtain ();

    resin_module_registry_begin_replay (registry);

    if (observe_added)
    {
      observer->added_handler = g_signal_connect_data (registry,
          "module-added",
          G_CALLBACK (resin_emit_added_module),
          resin_v8_module_observer_ref (observer),
          (GClosureNotify) resin_v8_module_observer_unref,
          (GConnectFlags) 0);
    }

    if (observe_removed)
    {
      observer->removed_handler = g_signal_connect_data (registry,
          "module-removed",
          G_CALLBACK (resin_emit_removed_module),
          resin_v8_module_observer_ref (observer),
          (GClosureNotify) resin_v8_module_observer_unref,
          (GConnectFlags) 0);
    }

    GPtrArray * existing_modules = nullptr;
    if (observe_added)
    {
      existing_modules = g_ptr_array_new_with_free_func (g_object_unref);
      resin_module_registry_enumerate_modules (registry,
          (ResinFoundModuleFunc) resin_store_existing_module, existing_modules);
    }

    resin_module_registry_unlock (registry);

    if (observe_added)
      resin_v8_module_observer_replay (observer, existing_modules);

    resin_module_registry_end_replay (registry);
  }

  auto observer_template_value (Local<Object>::New (isolate,
      *module->module_observer_value));
  auto observer_value (observer_template_value->Clone ());
  observer_value->SetAlignedPointerInInternalField (0, observer,
      kEmbedderDataTypeTagDefault);

  g_hash_table_add (module->module_observers, observer);

  info.GetReturnValue ().Set (observer_value);
}

static ResinV8ModuleObserver *
resin_v8_module_observer_ref (ResinV8ModuleObserver * observer)
{
  g_atomic_int_inc (&observer->ref_count);

  return observer;
}

static void
resin_v8_module_observer_unref (ResinV8ModuleObserver * observer)
{
  if (!g_atomic_int_dec_and_test (&observer->ref_count))
    return;

  {
    ScriptScope scope (observer->parent->core->script);

    delete observer->on_added;
    delete observer->on_removed;
    delete observer->resource;
  }

  g_slice_free (ResinV8ModuleObserver, observer);
}

static void
resin_v8_module_observer_destroy (ResinV8ModuleObserver * self)
{
  auto registry = resin_module_registry_obtain ();

  gulong * handlers[] = {
    &self->added_handler,
    &self->removed_handler,
  };
  for (guint i = 0; i != G_N_ELEMENTS (handlers); i++)
  {
    gulong * handler = handlers[i];

    if (*handler != 0)
    {
      g_signal_handler_disconnect (registry, *handler);
      *handler = 0;
    }
  }

  resin_v8_module_observer_unref (self);
}

static void
resin_v8_process_detach_module_observer (ResinV8Process * self,
                                       ResinV8ModuleObserver * observer)
{
  g_hash_table_remove (self->module_observers, observer);
}

static gboolean
resin_store_existing_module (ResinModule * module,
                           GPtrArray * modules)
{
  g_ptr_array_add (modules, g_object_ref (module));

  return TRUE;
}

static void
resin_v8_module_observer_replay (ResinV8ModuleObserver * self,
                               GPtrArray * modules)
{
  for (guint i = 0; i != modules->len; i++)
  {
    resin_v8_module_observer_invoke (self, self->on_added,
        RESIN_MODULE (g_ptr_array_index (modules, i)));
  }

  g_ptr_array_unref (modules);
}

static void
resin_emit_added_module (ResinModuleRegistry * registry,
                       ResinModule * module,
                       ResinV8ModuleObserver * observer)
{
  resin_v8_module_observer_invoke (observer, observer->on_added, module);
}

static void
resin_emit_removed_module (ResinModuleRegistry * registry,
                         ResinModule * module,
                         ResinV8ModuleObserver * observer)
{
  resin_v8_module_observer_invoke (observer, observer->on_removed, module);
}

static void
resin_v8_module_observer_invoke (ResinV8ModuleObserver * self,
                               Global<Function> * callback,
                               ResinModule * module)
{
  auto parent = self->parent;
  auto core = parent->core;

  ScriptScope scope (core->script);
  auto isolate = core->isolate;

  Local<Value> wrapper =
      _resin_v8_module_new_from_handle (module, parent->module);

  auto callback_value = Local<Function>::New (isolate, *callback);
  Local<Value> result;
  _resin_v8_ignore_result (callback_value->Call (isolate->GetCurrentContext (),
        Undefined (isolate), 1, &wrapper).ToLocal (&result));
}

RESINJS_DEFINE_FUNCTION (resinjs_process_find_range_by_address)
{
  gpointer ptr;
  if (!_resin_v8_args_parse (args, "p", &ptr))
    return;

  ResinV8FindRangeByAddressContext fc;
  fc.address = RESIN_ADDRESS (ptr);
  fc.result = Null (isolate);
  fc.core = core;

  resin_process_enumerate_ranges (RESIN_PAGE_NO_ACCESS,
      (ResinFoundRangeFunc) resin_store_range_if_containing_address, &fc);

  info.GetReturnValue ().Set (fc.result);
}

static gboolean
resin_store_range_if_containing_address (const ResinRangeDetails * details,
                                       ResinV8FindRangeByAddressContext * fc)
{
  gboolean proceed = TRUE;

  if (RESIN_MEMORY_RANGE_INCLUDES (details->range, fc->address))
  {
    fc->result = _resin_v8_range_details_new (details, fc->core);

    proceed = FALSE;
  }

  return proceed;
}

RESINJS_DEFINE_FUNCTION (resinjs_process_find_function_range)
{
  gpointer ptr;
  if (!_resin_v8_args_parse (args, "p", &ptr))
    return;

  ResinMemoryRange range;
  if (!resin_process_find_function_range (ptr, &range))
  {
    info.GetReturnValue ().SetNull ();
    return;
  }

  auto result = Object::New (isolate);
  _resin_v8_object_set_pointer (result, "base", range.base_address, core);
  _resin_v8_object_set_uint (result, "size", range.size, core);

  info.GetReturnValue ().Set (result);
}

RESINJS_DEFINE_FUNCTION (resinjs_process_enumerate_ranges)
{
  ResinPageProtection prot;
  if (!_resin_v8_args_parse (args, "m", &prot))
    return;

  ResinV8EnumerateContext<ResinV8Process> ec (isolate, module);

  resin_process_enumerate_ranges (prot, (ResinFoundRangeFunc) resin_emit_range, &ec);

  info.GetReturnValue ().Set (ec.End ());
}

static gboolean
resin_emit_range (const ResinRangeDetails * details,
                ResinV8EnumerateContext<ResinV8Process> * ec)
{
  return ec->Collect (_resin_v8_range_details_new (details, ec->parent->core));
}

RESINJS_DEFINE_FUNCTION (resinjs_process_enumerate_system_ranges)
{
  auto ranges = Object::New (isolate);

#ifdef HAVE_DARWIN
  {
    ResinMemoryRange dsc;

    if (resin_darwin_query_shared_cache_range (mach_task_self (), &dsc))
    {
      auto range = Object::New (isolate);
      _resin_v8_object_set_pointer (range, "base", dsc.base_address, core);
      _resin_v8_object_set_uint (range, "size", dsc.size, core);
      _resin_v8_object_set (ranges, "dyldSharedCache", range, core);
    }
  }
#endif

  info.GetReturnValue ().Set (ranges);
}

#if defined (HAVE_WINDOWS) || defined (HAVE_DARWIN)

static gboolean resin_emit_malloc_range (const ResinMallocRangeDetails * details,
    ResinV8EnumerateContext<ResinV8Process> * ec);

RESINJS_DEFINE_FUNCTION (resinjs_process_enumerate_malloc_ranges)
{
  ResinV8EnumerateContext<ResinV8Process> ec (isolate, module);

  resin_process_enumerate_malloc_ranges (
      (ResinFoundMallocRangeFunc) resin_emit_malloc_range, &ec);

  info.GetReturnValue ().Set (ec.End ());
}

static gboolean
resin_emit_malloc_range (const ResinMallocRangeDetails * details,
                       ResinV8EnumerateContext<ResinV8Process> * ec)
{
  auto core = ec->parent->core;

  auto range = Object::New (ec->isolate);
  _resin_v8_object_set_pointer (range, "base", details->range->base_address,
      core);
  _resin_v8_object_set_uint (range, "size", details->range->size, core);

  return ec->Collect (range);
}

#else

RESINJS_DEFINE_FUNCTION (resinjs_process_enumerate_malloc_ranges)
{
  _resin_v8_throw_ascii (isolate,
      "not yet implemented for %s", RESIN_SCRIPT_PLATFORM);
}

#endif

RESINJS_DEFINE_FUNCTION (resinjs_process_set_exception_handler)
{
  Local<Function> callback;
  if (!_resin_v8_args_parse (args, "F?", &callback))
    return;

  auto new_handler = !callback.IsEmpty ()
      ? resin_v8_exception_handler_new (callback, core)
      : NULL;

  auto old_handler = module->exception_handler;
  module->exception_handler = new_handler;

  if (old_handler != NULL)
    resin_v8_exception_handler_free (old_handler);
}

static ResinV8ExceptionHandler *
resin_v8_exception_handler_new (Local<Function> callback,
                              ResinV8Core * core)
{
  auto handler = g_slice_new (ResinV8ExceptionHandler);
  handler->callback = new Global<Function> (core->isolate, callback);
  handler->core = core;

  resin_exceptor_add (core->exceptor,
      (ResinExceptionHandler) resin_v8_exception_handler_on_exception, handler);

  return handler;
}

static void
resin_v8_exception_handler_free (ResinV8ExceptionHandler * handler)
{
  resin_exceptor_remove (handler->core->exceptor,
      (ResinExceptionHandler) resin_v8_exception_handler_on_exception, handler);

  delete handler->callback;

  g_slice_free (ResinV8ExceptionHandler, handler);
}

static gboolean
resin_v8_exception_handler_on_exception (ResinExceptionDetails * details,
                                       ResinV8ExceptionHandler * handler)
{
  auto core = handler->core;

  if (resin_v8_script_backend_is_scope_mutex_trapped (core->backend))
    return FALSE;

  ScriptScope scope (core->script);
  auto isolate = core->isolate;

  auto callback = Local<Function>::New (isolate, *handler->callback);

  Local<Object> ex, context;
  _resin_v8_parse_exception_details (details, ex, context, core);

  gboolean handled = FALSE;
  Local<Value> argv[] = { ex };
  Local<Value> result;
  if (callback->Call (isolate->GetCurrentContext (), Undefined (isolate),
      G_N_ELEMENTS (argv), argv).ToLocal (&result))
  {
    if (result->IsBoolean ())
      handled = result.As<Boolean> ()->Value ();
  }

  _resin_v8_cpu_context_free_later (new Global<Object> (isolate, context), core);

  return handled;
}

RESINJS_DEFINE_CLASS_METHOD (resinjs_thread_observer_detach,
                           ResinV8ThreadObserver)
{
  if (self != NULL)
  {
    wrapper->SetAlignedPointerInInternalField (0, NULL,
        kEmbedderDataTypeTagDefault);

    resin_v8_process_detach_thread_observer (module, self);
  }
}

RESINJS_DEFINE_CLASS_METHOD (resinjs_module_observer_detach,
                           ResinV8ModuleObserver)
{
  if (self != NULL)
  {
    wrapper->SetAlignedPointerInInternalField (0, NULL,
        kEmbedderDataTypeTagDefault);

    resin_v8_process_detach_module_observer (module, self);
  }
}
