/*
 * Copyright (C) 2020-2026 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 * Copyright (C) 2020-2023 Francesco Tamagni <mrmacete@protonmail.ch>
 * Copyright (C) 2023 Grant Douglas <me@hexplo.it>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#include "resinquickprocess.h"

#include "resinquickmacros.h"
#ifdef G_OS_NONE
# include "resin/resinbarebone.h"
#endif

#ifdef HAVE_DARWIN
# include <resin/resindarwin.h>
#endif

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

typedef struct _ResinQuickEnumerateContext ResinQuickEnumerateContext;
typedef struct _ResinQuickThreadObserver ResinQuickThreadObserver;
typedef struct _ResinQuickRunOnThreadContext ResinQuickRunOnThreadContext;
typedef struct _ResinQuickModuleObserver ResinQuickModuleObserver;
typedef struct _ResinQuickFindRangeByAddressContext
    ResinQuickFindRangeByAddressContext;

struct _ResinQuickExceptionHandler
{
  JSValue callback;
  ResinQuickCore * core;
};

struct _ResinQuickEnumerateContext
{
  JSValue elements;
  guint n;

  JSContext * ctx;
  ResinQuickProcess * parent;
};

struct _ResinQuickThreadObserver
{
  gint ref_count;

  JSValue wrapper;

  JSValue on_added;
  JSValue on_removed;
  JSValue on_renamed;

  gulong added_handler;
  gulong removed_handler;
  gulong renamed_handler;

  ResinQuickProcess * parent;
};

struct _ResinQuickRunOnThreadContext
{
  JSValue user_func;
  ResinQuickCore * core;
};

struct _ResinQuickModuleObserver
{
  gint ref_count;

  JSValue wrapper;

  JSValue on_added;
  JSValue on_removed;

  gulong added_handler;
  gulong removed_handler;

  ResinQuickProcess * parent;
};

struct _ResinQuickFindRangeByAddressContext
{
  ResinAddress address;
  JSValue result;

  JSContext * ctx;
  ResinQuickCore * core;
};

static void resinjs_free_main_module_value (ResinQuickProcess * self);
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
static ResinQuickThreadObserver * resin_quick_thread_observer_ref (
    ResinQuickThreadObserver * observer);
static void resin_quick_thread_observer_unref (ResinQuickThreadObserver * observer);
static void resin_quick_thread_observer_destroy (ResinQuickThreadObserver * self);
static gboolean resin_emit_existing_thread (const ResinThreadDetails * thread,
    ResinQuickThreadObserver * observer);
static void resin_emit_added_thread (ResinThreadRegistry * registry,
    const ResinThreadDetails * thread, ResinQuickThreadObserver * observer);
static void resin_emit_removed_thread (ResinThreadRegistry * registry,
    const ResinThreadDetails * thread, ResinQuickThreadObserver * observer);
static void resin_emit_renamed_thread (ResinThreadRegistry * registry,
    const ResinThreadDetails * thread, const gchar * previous_name,
    ResinQuickThreadObserver * observer);
static void resin_quick_thread_observer_invoke (ResinQuickThreadObserver * self,
    JSValue callback, const ResinThreadDetails * thread, guint n_extra_args, ...);
RESINJS_DECLARE_FUNCTION (resinjs_process_run_on_thread)
static void resin_quick_run_on_thread_context_free (
    ResinQuickRunOnThreadContext * rc);
static void resin_do_call_on_thread (const ResinCpuContext * cpu_context,
    gpointer user_data);
static void resin_quick_process_maybe_start_stalker_gc_timer (
    ResinQuickProcess * self, ResinQuickScope * scope);
static gboolean resin_quick_process_on_stalker_gc_timer_tick (
    ResinQuickProcess * self);
RESINJS_DECLARE_FUNCTION (resinjs_process_find_module_by_name)
RESINJS_DECLARE_FUNCTION (resinjs_process_find_module_by_address)
RESINJS_DECLARE_FUNCTION (resinjs_process_enumerate_modules)
static gboolean resin_emit_module (ResinModule * module,
    ResinQuickEnumerateContext * ec);
RESINJS_DECLARE_FUNCTION (resinjs_process_attach_module_observer)
static ResinQuickModuleObserver * resin_quick_module_observer_ref (
    ResinQuickModuleObserver * observer);
static void resin_quick_module_observer_unref (ResinQuickModuleObserver * observer);
static void resin_quick_module_observer_destroy (ResinQuickModuleObserver * self);
static gboolean resin_store_existing_module (ResinModule * module,
    GPtrArray * modules);
static void resin_quick_module_observer_replay (ResinQuickModuleObserver * self,
    GPtrArray * modules);
static void resin_emit_added_module (ResinModuleRegistry * registry,
    ResinModule * module, ResinQuickModuleObserver * observer);
static void resin_emit_removed_module (ResinModuleRegistry * registry,
    ResinModule * module, ResinQuickModuleObserver * observer);
static void resin_quick_module_observer_invoke (ResinQuickModuleObserver * self,
    JSValue callback, ResinModule * module);
RESINJS_DECLARE_FUNCTION (resinjs_process_find_range_by_address)
static gboolean resin_store_range_if_containing_address (
    const ResinRangeDetails * details, ResinQuickFindRangeByAddressContext * fc);
RESINJS_DECLARE_FUNCTION (resinjs_process_find_function_range)
RESINJS_DECLARE_FUNCTION (resinjs_process_enumerate_ranges)
static gboolean resin_emit_range (const ResinRangeDetails * details,
    ResinQuickEnumerateContext * ec);
RESINJS_DECLARE_FUNCTION (resinjs_process_enumerate_system_ranges)
RESINJS_DECLARE_FUNCTION (resinjs_process_enumerate_malloc_ranges)
RESINJS_DECLARE_FUNCTION (resinjs_process_set_exception_handler)

static void resin_quick_enumerate_context_begin (ResinQuickEnumerateContext * ec,
    ResinQuickCore * core);
static JSValue resin_quick_enumerate_context_end (ResinQuickEnumerateContext * ec);
static gboolean resin_quick_enumerate_context_collect (
    ResinQuickEnumerateContext * ec, JSValue element);

static ResinQuickExceptionHandler * resin_quick_exception_handler_new (
    JSValue callback, ResinQuickCore * core);
static void resin_quick_exception_handler_free (
    ResinQuickExceptionHandler * handler);
static gboolean resin_quick_exception_handler_on_exception (
    ResinExceptionDetails * details, ResinQuickExceptionHandler * handler);

RESINJS_DECLARE_FUNCTION (resinjs_thread_observer_detach)

RESINJS_DECLARE_FUNCTION (resinjs_module_observer_detach)

static const JSCFunctionListEntry resinjs_process_entries[] =
{
  JS_PROP_STRING_DEF ("arch", RESIN_SCRIPT_ARCH, JS_PROP_C_W_E),
  JS_PROP_INT32_DEF ("pointerSize", GLIB_SIZEOF_VOID_P, JS_PROP_C_W_E),
  JS_CGETSET_DEF ("mainModule", resinjs_process_get_main_module, NULL),
  JS_CFUNC_DEF ("getCurrentDir", 0, resinjs_process_get_current_dir),
  JS_CFUNC_DEF ("getHomeDir", 0, resinjs_process_get_home_dir),
  JS_CFUNC_DEF ("getTmpDir", 0, resinjs_process_get_tmp_dir),
  JS_CFUNC_DEF ("isDebuggerAttached", 0, resinjs_process_is_debugger_attached),
  JS_CFUNC_DEF ("getCurrentThreadId", 0, resinjs_process_get_current_thread_id),
  JS_CFUNC_DEF ("findThreadById", 0, resinjs_process_find_thread_by_id),
  JS_CFUNC_DEF ("enumerateThreads", 0, resinjs_process_enumerate_threads),
  JS_CFUNC_DEF ("attachThreadObserver", 0,
      resinjs_process_attach_thread_observer),
  JS_CFUNC_DEF ("_runOnThread", 0, resinjs_process_run_on_thread),
  JS_CFUNC_DEF ("findModuleByName", 0, resinjs_process_find_module_by_name),
  JS_CFUNC_DEF ("findModuleByAddress", 0, resinjs_process_find_module_by_address),
  JS_CFUNC_DEF ("enumerateModules", 0, resinjs_process_enumerate_modules),
  JS_CFUNC_DEF ("attachModuleObserver", 0,
      resinjs_process_attach_module_observer),
  JS_CFUNC_DEF ("findRangeByAddress", 0, resinjs_process_find_range_by_address),
  JS_CFUNC_DEF ("findFunctionRange", 0, resinjs_process_find_function_range),
  JS_CFUNC_DEF ("_enumerateRanges", 0, resinjs_process_enumerate_ranges),
  JS_CFUNC_DEF ("enumerateSystemRanges", 0,
      resinjs_process_enumerate_system_ranges),
  JS_CFUNC_DEF ("enumerateMallocRanges", 0,
      resinjs_process_enumerate_malloc_ranges),
  JS_CFUNC_DEF ("setExceptionHandler", 0, resinjs_process_set_exception_handler),
};

static const JSClassDef resinjs_thread_observer_def =
{
  .class_name = "ThreadObserver",
};

static const JSCFunctionListEntry resinjs_thread_observer_entries[] =
{
  JS_CFUNC_DEF ("detach", 0, resinjs_thread_observer_detach),
};

static const JSClassDef resinjs_module_observer_def =
{
  .class_name = "ModuleObserver",
};

static const JSCFunctionListEntry resinjs_module_observer_entries[] =
{
  JS_CFUNC_DEF ("detach", 0, resinjs_module_observer_detach),
};

void
_resin_quick_process_init (ResinQuickProcess * self,
                         JSValue ns,
                         ResinQuickModule * module,
                         ResinQuickThread * thread,
                         ResinQuickCore * core)
{
  JSContext * ctx = core->ctx;
  JSValue obj, proto;

  self->module = module;
  self->thread = thread;
  self->core = core;

  self->thread_observers = g_hash_table_new_full (NULL, NULL, NULL,
      (GDestroyNotify) resin_quick_thread_observer_destroy);
  self->module_observers = g_hash_table_new_full (NULL, NULL, NULL,
      (GDestroyNotify) resin_quick_module_observer_destroy);

  self->main_module_value = JS_UNINITIALIZED;

  self->stalker = NULL;
  self->stalker_gc_timer = NULL;

  _resin_quick_core_store_module_data (core, "process", self);

  obj = JS_NewObject (ctx);
  JS_SetPropertyFunctionList (ctx, obj, resinjs_process_entries,
      G_N_ELEMENTS (resinjs_process_entries));
  JS_DefinePropertyValueStr (ctx, obj, "platform",
      JS_NewString (ctx, RESIN_SCRIPT_PLATFORM), JS_PROP_C_W_E);
  JS_DefinePropertyValueStr (ctx, obj, "id",
      JS_NewUint32 (ctx, resin_process_get_id ()), JS_PROP_C_W_E);
  JS_DefinePropertyValueStr (ctx, obj, "pageSize",
      JS_NewInt32 (ctx, resin_query_page_size ()), JS_PROP_C_W_E);
  JS_DefinePropertyValueStr (ctx, obj, "codeSigningPolicy",
      JS_NewString (ctx, resin_code_signing_policy_to_string (
          resin_process_get_code_signing_policy ())),
      JS_PROP_C_W_E);
  JS_DefinePropertyValueStr (ctx, ns, "Process", obj, JS_PROP_C_W_E);

  _resin_quick_create_class (ctx, &resinjs_thread_observer_def, core,
      &self->thread_observer_class, &proto);
  JS_SetPropertyFunctionList (ctx, proto, resinjs_thread_observer_entries,
      G_N_ELEMENTS (resinjs_thread_observer_entries));

  _resin_quick_create_class (ctx, &resinjs_module_observer_def, core,
      &self->module_observer_class, &proto);
  JS_SetPropertyFunctionList (ctx, proto, resinjs_module_observer_entries,
      G_N_ELEMENTS (resinjs_module_observer_entries));
}

void
_resin_quick_process_flush (ResinQuickProcess * self)
{
  g_clear_pointer (&self->exception_handler, resin_quick_exception_handler_free);

  resinjs_free_main_module_value (self);

  g_hash_table_remove_all (self->module_observers);
  g_hash_table_remove_all (self->thread_observers);
}

void
_resin_quick_process_dispose (ResinQuickProcess * self)
{
  g_assert (self->stalker_gc_timer == NULL);

  g_clear_pointer (&self->exception_handler, resin_quick_exception_handler_free);
  resinjs_free_main_module_value (self);
}

static void
resinjs_free_main_module_value (ResinQuickProcess * self)
{
  if (JS_IsUninitialized (self->main_module_value))
    return;

  JS_FreeValue (self->core->ctx, self->main_module_value);
  self->main_module_value = JS_UNINITIALIZED;
}

void
_resin_quick_process_finalize (ResinQuickProcess * self)
{
  g_clear_object (&self->stalker);

  g_clear_pointer (&self->module_observers, g_hash_table_unref);
  g_clear_pointer (&self->thread_observers, g_hash_table_unref);
}

static ResinQuickProcess *
resinjs_get_parent_module (ResinQuickCore * core)
{
  return _resin_quick_core_load_module_data (core, "process");
}

RESINJS_DEFINE_GETTER (resinjs_process_get_main_module)
{
  ResinQuickProcess * self;

  self = resinjs_get_parent_module (core);

  if (JS_IsUninitialized (self->main_module_value))
  {
    self->main_module_value = _resin_quick_module_new_from_handle (ctx,
        resin_process_get_main_module (), self->module);
  }

  return JS_DupValue (ctx, self->main_module_value);
}

RESINJS_DEFINE_FUNCTION (resinjs_process_get_current_dir)
{
  JSValue result;
  gchar * dir_opsys, * dir_utf8;

  dir_opsys = g_get_current_dir ();
  dir_utf8 = g_filename_display_name (dir_opsys);
  result = JS_NewString (ctx, dir_utf8);
  g_free (dir_utf8);
  g_free (dir_opsys);

  return result;
}

RESINJS_DEFINE_FUNCTION (resinjs_process_get_home_dir)
{
  JSValue result;
  gchar * dir;

  dir = g_filename_display_name (g_get_home_dir ());
  result = JS_NewString (ctx, dir);
  g_free (dir);

  return result;
}

RESINJS_DEFINE_FUNCTION (resinjs_process_get_tmp_dir)
{
  JSValue result;
  gchar * dir;

  dir = g_filename_display_name (g_get_tmp_dir ());
  result = JS_NewString (ctx, dir);
  g_free (dir);

  return result;
}

RESINJS_DEFINE_FUNCTION (resinjs_process_is_debugger_attached)
{
  return JS_NewBool (ctx, resin_process_is_debugger_attached ());
}

RESINJS_DEFINE_FUNCTION (resinjs_process_get_current_thread_id)
{
  return JS_NewInt64 (ctx, resin_process_get_current_thread_id ());
}

RESINJS_DEFINE_FUNCTION (resinjs_process_find_thread_by_id)
{
  ResinThreadId thread_id;
  ResinQuickScope scope = RESIN_QUICK_SCOPE_INIT (core);
  ResinThreadDetails * details;
  JSValue result;

  if (!_resin_quick_args_parse (args, "Z", &thread_id))
    return JS_EXCEPTION;

  _resin_quick_scope_suspend (&scope);

  details = resin_process_find_thread_by_id (thread_id, RESIN_THREAD_FLAGS_ALL);

  _resin_quick_scope_resume (&scope);

  if (details == NULL)
    return JS_NULL;

  result = _resin_quick_thread_new (ctx, details,
      resinjs_get_parent_module (core)->thread);

  resin_thread_details_free (details);

  return result;
}

RESINJS_DEFINE_FUNCTION (resinjs_process_enumerate_threads)
{
  ResinQuickScope scope = RESIN_QUICK_SCOPE_INIT (core);
  GPtrArray * threads;
  ResinQuickEnumerateContext ec;
  guint i;

  threads = g_ptr_array_new_with_free_func (
      (GDestroyNotify) resin_thread_details_free);

  _resin_quick_scope_suspend (&scope);

  resin_process_enumerate_threads ((ResinFoundThreadFunc) resin_collect_thread,
      threads, RESIN_THREAD_FLAGS_ALL);

  _resin_quick_scope_resume (&scope);

  resin_quick_enumerate_context_begin (&ec, core);

  for (i = 0; i != threads->len; i++)
  {
    const ResinThreadDetails * details = g_ptr_array_index (threads, i);

    if (!resin_quick_enumerate_context_collect (&ec,
        _resin_quick_thread_new (ec.ctx, details, ec.parent->thread)))
      break;
  }

  g_ptr_array_unref (threads);

  return resin_quick_enumerate_context_end (&ec);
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
  JSValue cb_val = args->elements[0];
  ResinQuickProcess * parent;
  JSValue on_added, on_removed, on_renamed;
  gboolean observe_added, observe_removed, observe_renamed;
  ResinQuickThreadObserver * observer;
  ResinQuickScope scope = RESIN_QUICK_SCOPE_INIT (core);
  ResinThreadRegistry * registry;

  parent = resinjs_get_parent_module (core);

  if (!_resin_quick_args_parse (args, "F{onAdded?,onRemoved?,onRenamed?}",
        &on_added, &on_removed, &on_renamed))
    return JS_EXCEPTION;

  observe_added = !JS_IsNull (on_added);
  observe_removed = !JS_IsNull (on_removed);
  observe_renamed = !JS_IsNull (on_renamed);

  if (!observe_added && !observe_removed && !observe_renamed)
    goto missing_callback;

  observer = g_slice_new (ResinQuickThreadObserver);
  observer->ref_count = 1;
  observer->on_added = observe_added
      ? JS_DupValue (ctx, on_added)
      : JS_NULL;
  observer->on_removed = observe_removed
      ? JS_DupValue (ctx, on_removed)
      : JS_NULL;
  observer->on_renamed = observe_renamed
      ? JS_DupValue (ctx, on_renamed)
      : JS_NULL;
  observer->added_handler = 0;
  observer->removed_handler = 0;
  observer->renamed_handler = 0;
  observer->parent = parent;

  _resin_quick_scope_suspend (&scope);

  registry = resin_thread_registry_obtain ();

  resin_thread_registry_lock (registry);

  if (observe_added)
  {
    observer->added_handler = g_signal_connect_data (registry,
        "thread-added",
        G_CALLBACK (resin_emit_added_thread),
        resin_quick_thread_observer_ref (observer),
        (GClosureNotify) resin_quick_thread_observer_unref,
        0);
  }

  if (observe_removed)
  {
    observer->removed_handler = g_signal_connect_data (registry,
        "thread-removed",
        G_CALLBACK (resin_emit_removed_thread),
        resin_quick_thread_observer_ref (observer),
        (GClosureNotify) resin_quick_thread_observer_unref,
        0);
  }

  if (observe_renamed)
  {
    observer->renamed_handler = g_signal_connect_data (registry,
        "thread-renamed",
        G_CALLBACK (resin_emit_renamed_thread),
        resin_quick_thread_observer_ref (observer),
        (GClosureNotify) resin_quick_thread_observer_unref,
        0);
  }

  if (observe_added)
  {
    resin_thread_registry_enumerate_threads (registry,
        (ResinFoundThreadFunc) resin_emit_existing_thread, observer);
  }

  resin_thread_registry_unlock (registry);

  _resin_quick_scope_resume (&scope);

  observer->wrapper = JS_NewObjectClass (ctx, parent->thread_observer_class);
  JS_SetOpaque (observer->wrapper, observer);
  JS_DefinePropertyValue (ctx, observer->wrapper,
      RESIN_QUICK_CORE_ATOM (core, resource),
      JS_DupValue (ctx, cb_val),
      0);

  g_hash_table_add (parent->thread_observers, observer);

  return JS_DupValue (ctx, observer->wrapper);

missing_callback:
  {
    _resin_quick_throw_literal (ctx, "at least one callback must be provided");
    return JS_EXCEPTION;
  }
}

static ResinQuickThreadObserver *
resin_quick_thread_observer_ref (ResinQuickThreadObserver * observer)
{
  g_atomic_int_inc (&observer->ref_count);

  return observer;
}

static void
resin_quick_thread_observer_unref (ResinQuickThreadObserver * observer)
{
  ResinQuickProcess * parent = observer->parent;
  JSContext * ctx = parent->core->ctx;
  ResinQuickScope scope;

  if (!g_atomic_int_dec_and_test (&observer->ref_count))
    return;

  _resin_quick_scope_enter (&scope, parent->core);

  JS_FreeValue (ctx, observer->on_added);
  JS_FreeValue (ctx, observer->on_removed);
  JS_FreeValue (ctx, observer->on_renamed);

  JS_FreeValue (ctx, observer->wrapper);

  _resin_quick_scope_leave (&scope);

  g_slice_free (ResinQuickThreadObserver, observer);
}

static void
resin_quick_thread_observer_destroy (ResinQuickThreadObserver * self)
{
  ResinThreadRegistry * registry;
  gulong * handlers[] = {
    &self->added_handler,
    &self->removed_handler,
    &self->renamed_handler,
  };
  guint i;

  registry = resin_thread_registry_obtain ();

  for (i = 0; i != G_N_ELEMENTS (handlers); i++)
  {
    gulong * handler = handlers[i];

    if (*handler != 0)
    {
      g_signal_handler_disconnect (registry, *handler);
      *handler = 0;
    }
  }

  JS_SetOpaque (self->wrapper, NULL);

  resin_quick_thread_observer_unref (self);
}

static void
resin_quick_process_detach_thread_observer (ResinQuickProcess * self,
                                          ResinQuickThreadObserver * observer)
{
  g_hash_table_remove (self->thread_observers, observer);
}

static gboolean
resin_emit_existing_thread (const ResinThreadDetails * thread,
                          ResinQuickThreadObserver * observer)
{
  resin_quick_thread_observer_invoke (observer, observer->on_added, thread, 0);

  return TRUE;
}

static void
resin_emit_added_thread (ResinThreadRegistry * registry,
                       const ResinThreadDetails * thread,
                       ResinQuickThreadObserver * observer)
{
  resin_quick_thread_observer_invoke (observer, observer->on_added, thread, 0);
}

static void
resin_emit_removed_thread (ResinThreadRegistry * registry,
                         const ResinThreadDetails * thread,
                         ResinQuickThreadObserver * observer)
{
  resin_quick_thread_observer_invoke (observer, observer->on_removed, thread, 0);
}

static void
resin_emit_renamed_thread (ResinThreadRegistry * registry,
                         const ResinThreadDetails * thread,
                         const gchar * previous_name,
                         ResinQuickThreadObserver * observer)
{
  resin_quick_thread_observer_invoke (observer, observer->on_renamed, thread, 1,
      G_TYPE_STRING, previous_name);
}

static void
resin_quick_thread_observer_invoke (ResinQuickThreadObserver * self,
                                  JSValue callback,
                                  const ResinThreadDetails * thread,
                                  guint n_extra_args,
                                  ...)
{
  ResinQuickProcess * parent = self->parent;
  JSContext * ctx = parent->core->ctx;
  ResinQuickScope scope;
  JSValue thread_val;
  guint argc;
  JSValue * argv;
  va_list args;
  guint i;

  _resin_quick_scope_enter (&scope, parent->core);

  thread_val = _resin_quick_thread_new (ctx, thread, parent->thread);

  argc = 1 + n_extra_args;

  argv = g_newa (JSValue, argc);
  argv[0] = thread_val;

  va_start (args, n_extra_args);
  for (i = 0; i != n_extra_args; i++)
  {
    GType type;
    JSValue val;

    type = va_arg (args, GType);

    if (type == G_TYPE_STRING)
    {
      const gchar * str = va_arg (args, gchar *);
      val = (str != NULL) ? JS_NewString (ctx, str) : JS_NULL;
    }
    else
    {
      g_assert_not_reached ();
    }

    argv[1 + i] = val;
  }
  va_end (args);

  _resin_quick_scope_call_void (&scope, callback, JS_UNDEFINED, argc, argv);

  for (i = 0; i != 1 + n_extra_args; i++)
    JS_FreeValue (ctx, argv[i]);

  _resin_quick_scope_leave (&scope);
}

RESINJS_DEFINE_FUNCTION (resinjs_process_run_on_thread)
{
  ResinQuickProcess * self;
  ResinThreadId thread_id;
  JSValue user_func;
  ResinQuickScope scope = RESIN_QUICK_SCOPE_INIT (core);
  ResinQuickRunOnThreadContext * rc;
  gboolean success;

  self = resinjs_get_parent_module (core);

  if (!_resin_quick_args_parse (args, "ZF", &thread_id, &user_func))
    return JS_EXCEPTION;

  if (self->stalker == NULL)
    self->stalker = resin_stalker_new ();

  rc = g_slice_new (ResinQuickRunOnThreadContext);
  rc->user_func = JS_DupValue (core->ctx, user_func);
  rc->core = core;

  _resin_quick_scope_suspend (&scope);

  success = resin_stalker_run_on_thread (self->stalker, thread_id,
      resin_do_call_on_thread, rc,
      (GDestroyNotify) resin_quick_run_on_thread_context_free);

  _resin_quick_scope_resume (&scope);

  resin_quick_process_maybe_start_stalker_gc_timer (self, &scope);

  if (!success)
    goto run_failed;

  return JS_UNDEFINED;

run_failed:
  {
    _resin_quick_throw_literal (ctx, "failed to run on thread");

    return JS_EXCEPTION;
  }
}

static void
resin_quick_run_on_thread_context_free (ResinQuickRunOnThreadContext * rc)
{
  ResinQuickCore * core = rc->core;
  ResinQuickScope scope;

  _resin_quick_scope_enter (&scope, core);
  JS_FreeValue (core->ctx, rc->user_func);
  _resin_quick_scope_leave (&scope);

  g_slice_free (ResinQuickRunOnThreadContext, rc);
}

static void
resin_do_call_on_thread (const ResinCpuContext * cpu_context,
                       gpointer user_data)
{
  ResinQuickRunOnThreadContext * rc = user_data;
  ResinQuickScope scope;

  _resin_quick_scope_enter (&scope, rc->core);
  _resin_quick_scope_call (&scope, rc->user_func, JS_UNDEFINED, 0, NULL);
  _resin_quick_scope_leave (&scope);
}

static void
resin_quick_process_maybe_start_stalker_gc_timer (ResinQuickProcess * self,
                                                ResinQuickScope * scope)
{
  ResinQuickCore * core = self->core;
  GSource * source;

  if (self->stalker_gc_timer != NULL)
    return;

  if (!resin_stalker_garbage_collect (self->stalker))
    return;

  source = g_timeout_source_new (10);
  g_source_set_callback (source,
      (GSourceFunc) resin_quick_process_on_stalker_gc_timer_tick, self, NULL);
  self->stalker_gc_timer = source;

  _resin_quick_core_pin (core);
  _resin_quick_scope_suspend (scope);

  g_source_attach (source,
      resin_script_scheduler_get_js_context (core->scheduler));
  g_source_unref (source);

  _resin_quick_scope_resume (scope);
}

static gboolean
resin_quick_process_on_stalker_gc_timer_tick (ResinQuickProcess * self)
{
  gboolean pending_garbage;

  pending_garbage = resin_stalker_garbage_collect (self->stalker);
  if (!pending_garbage)
  {
    ResinQuickCore * core = self->core;
    ResinQuickScope scope;

    _resin_quick_scope_enter (&scope, core);

    _resin_quick_core_unpin (core);
    self->stalker_gc_timer = NULL;

    _resin_quick_scope_leave (&scope);
  }

  return pending_garbage ? G_SOURCE_CONTINUE : G_SOURCE_REMOVE;
}

RESINJS_DEFINE_FUNCTION (resinjs_process_find_module_by_name)
{
  const gchar * name;
  ResinModule * module;

  if (!_resin_quick_args_parse (args, "s", &name))
    return JS_EXCEPTION;

  module = resin_process_find_module_by_name (name);
  if (module == NULL)
    return JS_NULL;

  return _resin_quick_module_new_take_handle (ctx, module,
      resinjs_get_parent_module (core)->module);
}

RESINJS_DEFINE_FUNCTION (resinjs_process_find_module_by_address)
{
  gpointer address;
  ResinModule * module;

  if (!_resin_quick_args_parse (args, "p", &address))
    return JS_EXCEPTION;

  module = resin_process_find_module_by_address (RESIN_ADDRESS (address));
  if (module == NULL)
    return JS_NULL;

  return _resin_quick_module_new_take_handle (ctx, module,
      resinjs_get_parent_module (core)->module);
}

RESINJS_DEFINE_FUNCTION (resinjs_process_enumerate_modules)
{
  ResinQuickEnumerateContext ec;

  resin_quick_enumerate_context_begin (&ec, core);

  resin_process_enumerate_modules ((ResinFoundModuleFunc) resin_emit_module, &ec);

  return resin_quick_enumerate_context_end (&ec);
}

static gboolean
resin_emit_module (ResinModule * module,
                 ResinQuickEnumerateContext * ec)
{
  return resin_quick_enumerate_context_collect (ec,
      _resin_quick_module_new_from_handle (ec->ctx, module, ec->parent->module));
}

RESINJS_DEFINE_FUNCTION (resinjs_process_attach_module_observer)
{
  JSValue cb_val = args->elements[0];
  ResinQuickProcess * parent;
  JSValue on_added, on_removed;
  gboolean observe_added, observe_removed;
  ResinQuickModuleObserver * observer;
  ResinQuickScope scope = RESIN_QUICK_SCOPE_INIT (core);
  ResinModuleRegistry * registry;
  GPtrArray * existing_modules = NULL;

  parent = resinjs_get_parent_module (core);

  if (!_resin_quick_args_parse (args, "F{onAdded?,onRemoved?}", &on_added,
        &on_removed))
    return JS_EXCEPTION;

  observe_added = !JS_IsNull (on_added);
  observe_removed = !JS_IsNull (on_removed);

  if (!observe_added && !observe_removed)
    goto missing_callback;

  observer = g_slice_new (ResinQuickModuleObserver);
  observer->ref_count = 1;
  observer->on_added = observe_added
      ? JS_DupValue (ctx, on_added)
      : JS_NULL;
  observer->on_removed = observe_removed
      ? JS_DupValue (ctx, on_removed)
      : JS_NULL;
  observer->added_handler = 0;
  observer->removed_handler = 0;
  observer->parent = parent;

  _resin_quick_scope_suspend (&scope);

  registry = resin_module_registry_obtain ();

  resin_module_registry_begin_replay (registry);

  if (observe_added)
  {
    observer->added_handler = g_signal_connect_data (registry,
        "module-added",
        G_CALLBACK (resin_emit_added_module),
        resin_quick_module_observer_ref (observer),
        (GClosureNotify) resin_quick_module_observer_unref,
        0);
  }

  if (observe_removed)
  {
    observer->removed_handler = g_signal_connect_data (registry,
        "module-removed",
        G_CALLBACK (resin_emit_removed_module),
        resin_quick_module_observer_ref (observer),
        (GClosureNotify) resin_quick_module_observer_unref,
        0);
  }

  if (observe_added)
  {
    existing_modules = g_ptr_array_new_with_free_func (g_object_unref);
    resin_module_registry_enumerate_modules (registry,
        (ResinFoundModuleFunc) resin_store_existing_module, existing_modules);
  }

  resin_module_registry_unlock (registry);

  if (observe_added)
    resin_quick_module_observer_replay (observer, existing_modules);

  resin_module_registry_end_replay (registry);

  _resin_quick_scope_resume (&scope);

  observer->wrapper = JS_NewObjectClass (ctx, parent->module_observer_class);
  JS_SetOpaque (observer->wrapper, observer);
  JS_DefinePropertyValue (ctx, observer->wrapper,
      RESIN_QUICK_CORE_ATOM (core, resource),
      JS_DupValue (ctx, cb_val),
      0);

  g_hash_table_add (parent->module_observers, observer);

  return JS_DupValue (ctx, observer->wrapper);

missing_callback:
  {
    _resin_quick_throw_literal (ctx, "at least one callback must be provided");
    return JS_EXCEPTION;
  }
}

static ResinQuickModuleObserver *
resin_quick_module_observer_ref (ResinQuickModuleObserver * observer)
{
  g_atomic_int_inc (&observer->ref_count);

  return observer;
}

static void
resin_quick_module_observer_unref (ResinQuickModuleObserver * observer)
{
  ResinQuickProcess * parent = observer->parent;
  JSContext * ctx = parent->core->ctx;
  ResinQuickScope scope;

  if (!g_atomic_int_dec_and_test (&observer->ref_count))
    return;

  _resin_quick_scope_enter (&scope, parent->core);

  JS_FreeValue (ctx, observer->on_added);
  JS_FreeValue (ctx, observer->on_removed);

  JS_FreeValue (ctx, observer->wrapper);

  _resin_quick_scope_leave (&scope);

  g_slice_free (ResinQuickModuleObserver, observer);
}

static void
resin_quick_module_observer_destroy (ResinQuickModuleObserver * self)
{
  ResinModuleRegistry * registry;
  gulong * handlers[] = {
    &self->added_handler,
    &self->removed_handler,
  };
  guint i;

  registry = resin_module_registry_obtain ();

  for (i = 0; i != G_N_ELEMENTS (handlers); i++)
  {
    gulong * handler = handlers[i];

    if (*handler != 0)
    {
      g_signal_handler_disconnect (registry, *handler);
      *handler = 0;
    }
  }

  JS_SetOpaque (self->wrapper, NULL);

  resin_quick_module_observer_unref (self);
}

static void
resin_quick_process_detach_module_observer (ResinQuickProcess * self,
                                          ResinQuickModuleObserver * observer)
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
resin_quick_module_observer_replay (ResinQuickModuleObserver * self,
                                  GPtrArray * modules)
{
  guint i;

  for (i = 0; i != modules->len; i++)
  {
    resin_quick_module_observer_invoke (self, self->on_added,
        g_ptr_array_index (modules, i));
  }

  g_ptr_array_unref (modules);
}

static void
resin_emit_added_module (ResinModuleRegistry * registry,
                       ResinModule * module,
                       ResinQuickModuleObserver * observer)
{
  resin_quick_module_observer_invoke (observer, observer->on_added, module);
}

static void
resin_emit_removed_module (ResinModuleRegistry * registry,
                         ResinModule * module,
                         ResinQuickModuleObserver * observer)
{
  resin_quick_module_observer_invoke (observer, observer->on_removed, module);
}

static void
resin_quick_module_observer_invoke (ResinQuickModuleObserver * self,
                                  JSValue callback,
                                  ResinModule * module)
{
  ResinQuickProcess * parent = self->parent;
  JSContext * ctx = parent->core->ctx;
  ResinQuickScope scope;
  JSValue wrapper;

  _resin_quick_scope_enter (&scope, parent->core);

  wrapper = _resin_quick_module_new_from_handle (ctx, module, parent->module);

  _resin_quick_scope_call_void (&scope, callback, JS_UNDEFINED, 1, &wrapper);

  JS_FreeValue (ctx, wrapper);

  _resin_quick_scope_leave (&scope);
}

RESINJS_DEFINE_FUNCTION (resinjs_process_find_range_by_address)
{
  ResinQuickFindRangeByAddressContext fc;
  gpointer ptr;

  if (!_resin_quick_args_parse (args, "p", &ptr))
    return JS_EXCEPTION;
  fc.address = RESIN_ADDRESS (ptr);
  fc.result = JS_NULL;
  fc.ctx = ctx;
  fc.core = core;

  resin_process_enumerate_ranges (RESIN_PAGE_NO_ACCESS,
      (ResinFoundRangeFunc) resin_store_range_if_containing_address, &fc);

  return fc.result;
}

static gboolean
resin_store_range_if_containing_address (const ResinRangeDetails * details,
                                       ResinQuickFindRangeByAddressContext * fc)
{
  gboolean proceed = TRUE;

  if (RESIN_MEMORY_RANGE_INCLUDES (details->range, fc->address))
  {
    fc->result = _resin_quick_range_details_new (fc->ctx, details, fc->core);

    proceed = FALSE;
  }

  return proceed;
}

RESINJS_DEFINE_FUNCTION (resinjs_process_find_function_range)
{
  gpointer ptr;
  ResinMemoryRange range;

  if (!_resin_quick_args_parse (args, "p", &ptr))
    return JS_EXCEPTION;

  if (!resin_process_find_function_range (ptr, &range))
    return JS_NULL;

  return _resin_quick_memory_range_new (ctx, &range, core);
}

RESINJS_DEFINE_FUNCTION (resinjs_process_enumerate_ranges)
{
  ResinPageProtection prot;
  ResinQuickEnumerateContext ec;

  if (!_resin_quick_args_parse (args, "m", &prot))
    return JS_EXCEPTION;

  resin_quick_enumerate_context_begin (&ec, core);

  resin_process_enumerate_ranges (prot, (ResinFoundRangeFunc) resin_emit_range, &ec);

  return resin_quick_enumerate_context_end (&ec);
}

static gboolean
resin_emit_range (const ResinRangeDetails * details,
                ResinQuickEnumerateContext * ec)
{
  return resin_quick_enumerate_context_collect (ec,
      _resin_quick_range_details_new (ec->ctx, details, ec->parent->core));
}

RESINJS_DEFINE_FUNCTION (resinjs_process_enumerate_system_ranges)
{
  JSValue ranges = JS_NewObject (ctx);

#ifdef HAVE_DARWIN
  {
    ResinMemoryRange dsc;

    if (resin_darwin_query_shared_cache_range (mach_task_self (), &dsc))
    {
      JS_DefinePropertyValueStr (ctx, ranges, "dyldSharedCache",
          _resin_quick_memory_range_new (ctx, &dsc, args->core),
          JS_PROP_C_W_E);
    }
  }
#endif

  return ranges;
}

#if defined (HAVE_WINDOWS) || defined (HAVE_DARWIN)

static gboolean resin_emit_malloc_range (const ResinMallocRangeDetails * details,
    ResinQuickEnumerateContext * ec);

RESINJS_DEFINE_FUNCTION (resinjs_process_enumerate_malloc_ranges)
{
  ResinQuickEnumerateContext ec;

  resin_quick_enumerate_context_begin (&ec, core);

  resin_process_enumerate_malloc_ranges (
      (ResinFoundMallocRangeFunc) resin_emit_malloc_range, &ec);

  return resin_quick_enumerate_context_end (&ec);
}

static gboolean
resin_emit_malloc_range (const ResinMallocRangeDetails * details,
                       ResinQuickEnumerateContext * ec)
{
  JSContext * ctx = ec->ctx;
  ResinQuickCore * core = ec->parent->core;
  JSValue range;

  range = JS_NewObject (ctx);

  JS_DefinePropertyValue (ctx, range,
      RESIN_QUICK_CORE_ATOM (core, base),
      _resin_quick_native_pointer_new (ctx,
          GSIZE_TO_POINTER (details->range->base_address), core),
      JS_PROP_C_W_E);
  JS_DefinePropertyValue (ctx, range,
      RESIN_QUICK_CORE_ATOM (core, size),
      JS_NewInt64 (ctx, details->range->size),
      JS_PROP_C_W_E);

  return resin_quick_enumerate_context_collect (ec, range);
}

#else

RESINJS_DEFINE_FUNCTION (resinjs_process_enumerate_malloc_ranges)
{
  return _resin_quick_throw (ctx,
      "not yet implemented for %s", RESIN_SCRIPT_PLATFORM);
}

#endif

RESINJS_DEFINE_FUNCTION (resinjs_process_set_exception_handler)
{
  ResinQuickProcess * self;
  JSValue callback;
  ResinQuickExceptionHandler * new_handler, * old_handler;

  self = resinjs_get_parent_module (core);

  if (!_resin_quick_args_parse (args, "F?", &callback))
    return JS_EXCEPTION;

  new_handler = !JS_IsNull (callback)
      ? resin_quick_exception_handler_new (callback, self->core)
      : NULL;

  old_handler = self->exception_handler;
  self->exception_handler = new_handler;

  if (old_handler != NULL)
    resin_quick_exception_handler_free (old_handler);

  return JS_UNDEFINED;
}

static void
resin_quick_enumerate_context_begin (ResinQuickEnumerateContext * ec,
                                   ResinQuickCore * core)
{
  ec->elements = JS_NewArray (core->ctx);
  ec->n = 0;

  ec->ctx = core->ctx;
  ec->parent = resinjs_get_parent_module (core);
}

static JSValue
resin_quick_enumerate_context_end (ResinQuickEnumerateContext * ec)
{
  return ec->elements;
}

static gboolean
resin_quick_enumerate_context_collect (ResinQuickEnumerateContext * ec,
                                     JSValue element)
{
  JS_DefinePropertyValueUint32 (ec->ctx, ec->elements, ec->n++, element,
      JS_PROP_C_W_E);
  return TRUE;
}

static ResinQuickExceptionHandler *
resin_quick_exception_handler_new (JSValue callback,
                                 ResinQuickCore * core)
{
  ResinQuickExceptionHandler * handler;

  handler = g_slice_new (ResinQuickExceptionHandler);
  handler->callback = JS_DupValue (core->ctx, callback);
  handler->core = core;

  resin_exceptor_add (core->exceptor,
      (ResinExceptionHandler) resin_quick_exception_handler_on_exception, handler);

  return handler;
}

static void
resin_quick_exception_handler_free (ResinQuickExceptionHandler * handler)
{
  ResinQuickCore * core = handler->core;

  resin_exceptor_remove (core->exceptor,
      (ResinExceptionHandler) resin_quick_exception_handler_on_exception, handler);

  JS_FreeValue (core->ctx, handler->callback);

  g_slice_free (ResinQuickExceptionHandler, handler);
}

static gboolean
resin_quick_exception_handler_on_exception (ResinExceptionDetails * details,
                                          ResinQuickExceptionHandler * handler)
{
  ResinQuickCore * core = handler->core;
  JSContext * ctx = core->ctx;
  gboolean handled;
  ResinQuickScope scope;
  JSValue d, r;
  ResinQuickCpuContext * cpu_context;

  if (resin_quick_script_backend_is_scope_mutex_trapped (core->backend))
    return FALSE;

  _resin_quick_scope_enter (&scope, core);

  d = _resin_quick_exception_details_new (ctx, details, core, &cpu_context);

  r = _resin_quick_scope_call (&scope, handler->callback, JS_UNDEFINED, 1, &d);

  handled = JS_IsBool (r) && JS_VALUE_GET_BOOL (r);

  _resin_quick_cpu_context_make_read_only (cpu_context);

  JS_FreeValue (ctx, r);
  JS_FreeValue (ctx, d);

  _resin_quick_scope_leave (&scope);

  return handled;
}

RESINJS_DEFINE_FUNCTION (resinjs_thread_observer_detach)
{
  ResinQuickProcess * parent;
  ResinQuickThreadObserver * observer;

  parent = resinjs_get_parent_module (core);

  if (!_resin_quick_unwrap (ctx, this_val, parent->thread_observer_class,
      core, (gpointer *) &observer))
    return JS_EXCEPTION;

  if (observer != NULL)
    resin_quick_process_detach_thread_observer (parent, observer);

  return JS_UNDEFINED;
}

RESINJS_DEFINE_FUNCTION (resinjs_module_observer_detach)
{
  ResinQuickProcess * parent;
  ResinQuickModuleObserver * observer;

  parent = resinjs_get_parent_module (core);

  if (!_resin_quick_unwrap (ctx, this_val, parent->module_observer_class,
      core, (gpointer *) &observer))
    return JS_EXCEPTION;

  if (observer != NULL)
    resin_quick_process_detach_module_observer (parent, observer);

  return JS_UNDEFINED;
}
