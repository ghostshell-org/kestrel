/*
 * Copyright (C) 2020-2026 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 * Copyright (C) 2026 Thanos Petsas <thanpetsas@gmail.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#include "resinquickscript.h"

#include "resinquickapi.h"
#include "resinquickapiresolver.h"
#include "resinquickchecksum.h"
#include "resinquickcloak.h"
#include "resinquickcmodule.h"
#include "resinquickcoderelocator.h"
#include "resinquickcodewriter.h"
#include "resinquickcontrolflowgraph.h"
#include "resinquickcore.h"
#include "resinquickfile.h"
#include "resinquickinstruction.h"
#include "resinquickinterceptor.h"
#include "resinquickkernel.h"
#include "resinquickmemory.h"
#include "resinquickmodule.h"
#include "resinquickprocess.h"
#include "resinquickprofiler.h"
#include "resinquicksampler.h"
#include "resinquickscript-priv.h"
#include "resinquickscriptbackend-priv.h"
#include "resinquickscriptbackend.h"
#include "resinquicksocket.h"
#include "resinquickstalker.h"
#include "resinquickstream.h"
#include "resinquicksymbol.h"
#include "resinquickthread.h"
#include "resinscripttask.h"
#ifdef HAVE_SQLITE
# include "resinquickdatabase.h"
#endif

typedef guint ResinScriptState;
typedef guint ResinInterruptState;
typedef struct _ResinUnloadNotifyCallback ResinUnloadNotifyCallback;
typedef void (* ResinUnloadNotifyFunc) (ResinQuickScript * self,
    gpointer user_data);
typedef struct _ResinEmitData ResinEmitData;
typedef struct _ResinPostData ResinPostData;
typedef guint ResinWorkerState;
typedef struct _ResinWorkerMessageDelivery ResinWorkerMessageDelivery;

struct _ResinQuickScript
{
  GObject parent;

  gchar * name;
  gchar * source;
  GBytes * bytecode;
  GMainContext * main_context;
  ResinQuickScriptBackend * backend;

  ResinScriptState state;
  GRecMutex interrupt_mutex;
  ResinInterruptState interrupt;
  gboolean executing;
  GSList * on_unload;
  JSRuntime * rt;
  JSContext * ctx;
  ResinESProgram * program;
  ResinQuickCore core;
  ResinQuickKernel kernel;
  ResinQuickMemory memory;
  ResinQuickModule module;
  ResinQuickThread thread;
  ResinQuickProcess process;
  ResinQuickFile file;
  ResinQuickChecksum checksum;
  ResinQuickStream stream;
#ifndef G_OS_NONE
  ResinQuickSocket socket;
#endif
#ifdef HAVE_SQLITE
  ResinQuickDatabase database;
#endif
  ResinQuickInterceptor interceptor;
  ResinQuickApiResolver api_resolver;
  ResinQuickSymbol symbol;
  ResinQuickCModule cmodule;
  ResinQuickInstruction instruction;
  ResinQuickControlFlowGraph control_flow_graph;
  ResinQuickCodeWriter code_writer;
  ResinQuickCodeRelocator code_relocator;
  ResinQuickStalker stalker;
  ResinQuickCloak cloak;
  ResinQuickSampler sampler;
  ResinQuickProfiler profiler;
  ResinQuickApi api;

  ResinScriptMessageHandler message_handler;
  gpointer message_handler_data;
  GDestroyNotify message_handler_data_destroy;
};

enum
{
  PROP_0,
  PROP_NAME,
  PROP_SOURCE,
  PROP_BYTECODE,
  PROP_MAIN_CONTEXT,
  PROP_BACKEND
};

enum _ResinScriptState
{
  RESIN_SCRIPT_STATE_CREATED,
  RESIN_SCRIPT_STATE_LOADING,
  RESIN_SCRIPT_STATE_LOADED,
  RESIN_SCRIPT_STATE_UNLOADING,
  RESIN_SCRIPT_STATE_UNLOADED
};

enum _ResinInterruptState
{
  RESIN_INTERRUPT_NONE,
  RESIN_INTERRUPT_ONCE,
  RESIN_INTERRUPT_FOREVER
};

struct _ResinUnloadNotifyCallback
{
  ResinUnloadNotifyFunc func;
  gpointer data;
  GDestroyNotify data_destroy;
};

struct _ResinEmitData
{
  ResinQuickScript * script;
  gchar * message;
  GBytes * data;
};

struct _ResinPostData
{
  ResinQuickScript * script;
  gchar * message;
  GBytes * data;
};

struct _ResinQuickWorker
{
  gint ref_count;

  ResinWorkerState state;

  gboolean flushed;
  GMutex flush_mutex;
  GCond flush_cond;

  ResinQuickScript * script;
  ResinESAsset * asset;
  JSValue on_message;

  ResinScriptScheduler * scheduler;

  GRecMutex scope_mutex;

  JSRuntime * rt;
  JSContext * ctx;

  JSValue entrypoint;

  ResinQuickCore core;
  ResinQuickKernel kernel;
  ResinQuickMemory memory;
  ResinQuickModule module;
  ResinQuickProcess process;
  ResinQuickThread thread;
  ResinQuickFile file;
  ResinQuickChecksum checksum;
  ResinQuickStream stream;
#ifndef G_OS_NONE
  ResinQuickSocket socket;
#endif
#ifdef HAVE_SQLITE
  ResinQuickDatabase database;
#endif
  ResinQuickApiResolver api_resolver;
  ResinQuickSymbol symbol;
  ResinQuickCModule cmodule;
  ResinQuickInstruction instruction;
  ResinQuickControlFlowGraph control_flow_graph;
  ResinQuickCodeWriter code_writer;
  ResinQuickCodeRelocator code_relocator;
  ResinQuickCloak cloak;
  ResinQuickApi api;
};

enum _ResinWorkerState
{
  RESIN_WORKER_CREATED,
  RESIN_WORKER_INITIALIZED,
  RESIN_WORKER_LOADED,
  RESIN_WORKER_RUNNING,
  RESIN_WORKER_TERMINATED,
};

struct _ResinWorkerMessageDelivery
{
  ResinQuickWorker * worker;
  gchar * message;
  GBytes * data;
};

static void resin_quick_script_iface_init (gpointer g_iface, gpointer iface_data);

static void resin_quick_script_dispose (GObject * object);
static void resin_quick_script_finalize (GObject * object);
static void resin_quick_script_get_property (GObject * object, guint property_id,
    GValue * value, GParamSpec * pspec);
static void resin_quick_script_set_property (GObject * object, guint property_id,
    const GValue * value, GParamSpec * pspec);
static void resin_quick_script_destroy_context (ResinQuickScript * self);

static void resin_quick_script_load (ResinScript * script,
    GCancellable * cancellable, GAsyncReadyCallback callback,
    gpointer user_data);
static void resin_quick_script_load_finish (ResinScript * script,
    GAsyncResult * result);
static void resin_quick_script_load_sync (ResinScript * script,
    GCancellable * cancellable);
static void resin_quick_script_do_load (ResinScriptTask * task,
    ResinQuickScript * self, gpointer task_data, GCancellable * cancellable);
static void resin_quick_script_execute_runtime (ResinQuickScript * self,
    ResinScriptTask * task);
static void resin_quick_script_on_runtime_loaded (JSValue error,
    gpointer user_data);
static void resin_quick_script_execute_entrypoints (ResinQuickScript * self,
    ResinScriptTask * task);
static JSValue resin_quick_script_on_entrypoints_executed (JSContext * ctx,
    JSValueConst this_val, int argc, JSValueConst * argv, int magic,
    JSValue * func_data);
static void resin_quick_script_schedule_load_task_completion (
    ResinQuickScript * self, ResinScriptTask * task);
static gboolean resin_quick_script_complete_load_task (ResinScriptTask * task);
static void resin_quick_script_unload (ResinScript * script,
    GCancellable * cancellable, GAsyncReadyCallback callback,
    gpointer user_data);
static void resin_quick_script_unload_finish (ResinScript * script,
    GAsyncResult * result);
static void resin_quick_script_unload_sync (ResinScript * script,
    GCancellable * cancellable);
static void resin_quick_script_do_unload (ResinScriptTask * task,
    ResinQuickScript * self, gpointer task_data, GCancellable * cancellable);
static void resin_quick_script_complete_unload_task (ResinQuickScript * self,
    ResinScriptTask * task);
static void resin_quick_script_try_unload (ResinQuickScript * self);
static void resin_quick_script_once_unloaded (ResinQuickScript * self,
    ResinUnloadNotifyFunc func, gpointer data, GDestroyNotify data_destroy);
static void resin_quick_script_interrupt (ResinScript * script);
static void resin_quick_script_terminate (ResinScript * script);

static int resin_quick_script_interrupt_handler (JSRuntime * runtime,
    void * opaque);
static void resin_quick_register_interrupt_handler (ResinQuickScript * script);
static void resin_quick_remove_interrupt_handler (ResinQuickScript * script);

static void resin_quick_script_set_message_handler (ResinScript * script,
    ResinScriptMessageHandler handler, gpointer data,
    GDestroyNotify data_destroy);
static void resin_quick_script_post (ResinScript * script, const gchar * message,
    GBytes * data);
static void resin_quick_script_do_post (ResinPostData * d);
static void resin_quick_post_data_free (ResinPostData * d);

static void resin_quick_script_set_debug_message_handler (ResinScript * backend,
    ResinScriptDebugMessageHandler handler, gpointer data,
    GDestroyNotify data_destroy);
static void resin_quick_script_post_debug_message (ResinScript * backend,
    const gchar * message);

static ResinStalker * resin_quick_script_get_stalker (ResinScript * script);

static void resin_quick_script_emit (const gchar * message, GBytes * data,
    ResinQuickScript * self);
static gboolean resin_quick_script_do_emit (ResinEmitData * d);
static void resin_quick_emit_data_free (ResinEmitData * d);

static ResinQuickWorker * resin_quick_worker_new (ResinQuickScript * script,
    ResinESAsset * asset, JSValue on_message);
static void resin_quick_worker_run (ResinQuickWorker * self);
static void resin_quick_worker_on_runtime_loaded (JSValue error,
    gpointer user_data);
static void resin_quick_worker_flush (ResinQuickWorker * self);
static void resin_quick_worker_do_post (ResinWorkerMessageDelivery * d);
static void resin_quick_worker_emit (const gchar * message, GBytes * data,
    ResinQuickWorker * self);
static void resin_quick_worker_do_emit (ResinWorkerMessageDelivery * d);

static ResinWorkerMessageDelivery * resin_worker_message_delivery_new (
    ResinQuickWorker * worker, const gchar * message, GBytes * data);
static void resin_worker_message_delivery_free (ResinWorkerMessageDelivery * d);

G_DEFINE_TYPE_EXTENDED (ResinQuickScript,
                        resin_quick_script,
                        G_TYPE_OBJECT,
                        0,
                        G_IMPLEMENT_INTERFACE (RESIN_TYPE_SCRIPT,
                            resin_quick_script_iface_init))

static void
resin_quick_script_class_init (ResinQuickScriptClass * klass)
{
  GObjectClass * object_class = G_OBJECT_CLASS (klass);

  object_class->dispose = resin_quick_script_dispose;
  object_class->finalize = resin_quick_script_finalize;
  object_class->get_property = resin_quick_script_get_property;
  object_class->set_property = resin_quick_script_set_property;

  g_object_class_install_property (object_class, PROP_NAME,
      g_param_spec_string ("name", "Name", "Name", NULL,
      G_PARAM_READWRITE | G_PARAM_CONSTRUCT_ONLY | G_PARAM_STATIC_STRINGS));
  g_object_class_install_property (object_class, PROP_SOURCE,
      g_param_spec_string ("source", "Source", "Source code", NULL,
      G_PARAM_WRITABLE | G_PARAM_CONSTRUCT_ONLY | G_PARAM_STATIC_STRINGS));
  g_object_class_install_property (object_class, PROP_BYTECODE,
      g_param_spec_boxed ("bytecode", "Bytecode", "Bytecode", G_TYPE_BYTES,
      G_PARAM_WRITABLE | G_PARAM_CONSTRUCT_ONLY | G_PARAM_STATIC_STRINGS));
  g_object_class_install_property (object_class, PROP_MAIN_CONTEXT,
      g_param_spec_boxed ("main-context", "MainContext",
      "MainContext being used", G_TYPE_MAIN_CONTEXT,
      G_PARAM_READWRITE | G_PARAM_CONSTRUCT_ONLY | G_PARAM_STATIC_STRINGS));
  g_object_class_install_property (object_class, PROP_BACKEND,
      g_param_spec_object ("backend", "Backend", "Backend being used",
      RESIN_QUICK_TYPE_SCRIPT_BACKEND,
      G_PARAM_READWRITE | G_PARAM_CONSTRUCT_ONLY | G_PARAM_STATIC_STRINGS));
}

static void
resin_quick_script_iface_init (gpointer g_iface,
                             gpointer iface_data)
{
  ResinScriptInterface * iface = g_iface;

  iface->load = resin_quick_script_load;
  iface->load_finish = resin_quick_script_load_finish;
  iface->load_sync = resin_quick_script_load_sync;
  iface->unload = resin_quick_script_unload;
  iface->unload_finish = resin_quick_script_unload_finish;
  iface->unload_sync = resin_quick_script_unload_sync;
  iface->interrupt = resin_quick_script_interrupt;
  iface->terminate = resin_quick_script_terminate;

  iface->set_message_handler = resin_quick_script_set_message_handler;
  iface->post = resin_quick_script_post;

  iface->set_debug_message_handler = resin_quick_script_set_debug_message_handler;
  iface->post_debug_message = resin_quick_script_post_debug_message;

  iface->get_stalker = resin_quick_script_get_stalker;
}

static void
resin_quick_script_init (ResinQuickScript * self)
{
  self->name = g_strdup ("agent");

  self->state = RESIN_SCRIPT_STATE_CREATED;
  self->on_unload = NULL;
}

static void
resin_quick_script_dispose (GObject * object)
{
  ResinQuickScript * self = RESIN_QUICK_SCRIPT (object);
  ResinScript * script = RESIN_SCRIPT (self);

  resin_quick_script_set_message_handler (script, NULL, NULL, NULL);

  g_rec_mutex_lock (&self->interrupt_mutex);
  if (self->state == RESIN_SCRIPT_STATE_LOADED)
  {
    /* dispose() will be triggered again at the end of unload() */
    resin_quick_script_unload (script, NULL, NULL, NULL);
  }
  else
  {
    if (self->state == RESIN_SCRIPT_STATE_CREATED && self->ctx != NULL)
      resin_quick_script_destroy_context (self);

    g_clear_pointer (&self->main_context, g_main_context_unref);
    g_clear_pointer (&self->backend, g_object_unref);
  }
  g_rec_mutex_unlock (&self->interrupt_mutex);

  G_OBJECT_CLASS (resin_quick_script_parent_class)->dispose (object);
}

static void
resin_quick_script_finalize (GObject * object)
{
  ResinQuickScript * self = RESIN_QUICK_SCRIPT (object);

  g_rec_mutex_clear (&self->interrupt_mutex);

  g_free (self->name);
  g_free (self->source);
  g_bytes_unref (self->bytecode);

  G_OBJECT_CLASS (resin_quick_script_parent_class)->finalize (object);
}

static void
resin_quick_script_get_property (GObject * object,
                               guint property_id,
                               GValue * value,
                               GParamSpec * pspec)
{
  ResinQuickScript * self = RESIN_QUICK_SCRIPT (object);

  switch (property_id)
  {
    case PROP_NAME:
      g_value_set_string (value, self->name);
      break;
    case PROP_MAIN_CONTEXT:
      g_value_set_boxed (value, self->main_context);
      break;
    case PROP_BACKEND:
      g_value_set_object (value, self->backend);
      break;
    default:
      G_OBJECT_WARN_INVALID_PROPERTY_ID (object, property_id, pspec);
  }
}

static void
resin_quick_script_set_property (GObject * object,
                               guint property_id,
                               const GValue * value,
                               GParamSpec * pspec)
{
  ResinQuickScript * self = RESIN_QUICK_SCRIPT (object);

  switch (property_id)
  {
    case PROP_NAME:
      g_free (self->name);
      self->name = g_value_dup_string (value);
      break;
    case PROP_SOURCE:
      g_free (self->source);
      self->source = g_value_dup_string (value);
      break;
    case PROP_BYTECODE:
      g_bytes_unref (self->bytecode);
      self->bytecode = g_value_dup_boxed (value);
      break;
    case PROP_MAIN_CONTEXT:
      if (self->main_context != NULL)
        g_main_context_unref (self->main_context);
      self->main_context = g_value_dup_boxed (value);
      break;
    case PROP_BACKEND:
      if (self->backend != NULL)
        g_object_unref (self->backend);
      self->backend = RESIN_QUICK_SCRIPT_BACKEND (g_value_dup_object (value));
      break;
    default:
      G_OBJECT_WARN_INVALID_PROPERTY_ID (object, property_id, pspec);
  }
}

gboolean
resin_quick_script_create_context (ResinQuickScript * self,
                                 GError ** error)
{
  ResinQuickCore * core = &self->core;
  JSRuntime * rt;
  JSContext * ctx;
  ResinESProgram * program;
  JSValue global_obj;
  ResinQuickScope scope = { core, NULL, };

  g_assert (self->ctx == NULL);

  rt = resin_quick_script_backend_make_runtime (self->backend);
  JS_SetRuntimeOpaque (rt, core);

  ctx = JS_NewContext (rt);
  JS_SetContextOpaque (ctx, core);

  if (self->bytecode != NULL)
  {
    program = resin_quick_script_backend_read_program (self->backend, ctx,
        self->bytecode, error);
  }
  else
  {
    program = resin_quick_script_backend_compile_program (self->backend, ctx,
        self->name, self->source, error);
  }
  if (program == NULL)
    goto malformed_program;

  self->rt = rt;
  self->ctx = ctx;
  self->program = program;

  global_obj = JS_GetGlobalObject (ctx);

  _resin_quick_core_init (core, self, ctx, global_obj,
      resin_quick_script_backend_get_scope_mutex (self->backend),
      program, &self->interceptor, &self->stalker,
      (ResinQuickMessageEmitter) resin_quick_script_emit, self,
      resin_quick_script_backend_get_scheduler (self->backend));

  core->current_scope = &scope;

  _resin_quick_kernel_init (&self->kernel, global_obj, core);
  _resin_quick_memory_init (&self->memory, global_obj, core);
  _resin_quick_module_init (&self->module, global_obj, core);
  _resin_quick_thread_init (&self->thread, global_obj, core);
  _resin_quick_process_init (&self->process, global_obj, &self->module,
      &self->thread, core);
  _resin_quick_file_init (&self->file, global_obj, core);
  _resin_quick_checksum_init (&self->checksum, global_obj, core);
  _resin_quick_stream_init (&self->stream, global_obj, core);
#ifndef G_OS_NONE
  _resin_quick_socket_init (&self->socket, global_obj, &self->stream, core);
#endif
#ifdef HAVE_SQLITE
  _resin_quick_database_init (&self->database, global_obj, core);
#endif
  _resin_quick_interceptor_init (&self->interceptor, global_obj,
      &self->code_writer, core);
  _resin_quick_api_resolver_init (&self->api_resolver, global_obj, core);
  _resin_quick_symbol_init (&self->symbol, global_obj, core);
  _resin_quick_cmodule_init (&self->cmodule, global_obj, core);
  _resin_quick_instruction_init (&self->instruction, global_obj, core);
  _resin_quick_control_flow_graph_init (&self->control_flow_graph, global_obj,
      &self->instruction, core);
  _resin_quick_code_writer_init (&self->code_writer, global_obj, core);
  _resin_quick_code_relocator_init (&self->code_relocator, global_obj,
      &self->code_writer, &self->instruction, core);
  _resin_quick_stalker_init (&self->stalker, global_obj, &self->code_writer,
      &self->instruction, &self->cmodule, core);
  _resin_quick_cloak_init (&self->cloak, global_obj, core);
  _resin_quick_sampler_init (&self->sampler, global_obj, core);
  _resin_quick_profiler_init (&self->profiler, global_obj, &self->sampler,
      &self->interceptor, core);
  _resin_quick_api_init (&self->api, global_obj, core);

  JS_FreeValue (ctx, global_obj);

  core->current_scope = NULL;

  g_free (self->source);
  self->source = NULL;

  g_bytes_unref (self->bytecode);
  self->bytecode = NULL;

  g_rec_mutex_init (&self->interrupt_mutex);
  self->interrupt = RESIN_INTERRUPT_NONE;
  self->executing = FALSE;
  resin_quick_register_interrupt_handler (self);

  return TRUE;

malformed_program:
  {
    JS_FreeContext (ctx);
    JS_FreeRuntime (rt);

    return FALSE;
  }
}

static void
resin_quick_script_destroy_context (ResinQuickScript * self)
{
  ResinQuickCore * core = &self->core;

  g_assert (self->ctx != NULL);

  {
    ResinQuickScope scope;

    _resin_quick_scope_enter (&scope, core);

    _resin_quick_profiler_dispose (&self->profiler);
    _resin_quick_sampler_dispose (&self->sampler);
    _resin_quick_cloak_dispose (&self->cloak);
    _resin_quick_stalker_dispose (&self->stalker);
    _resin_quick_code_relocator_dispose (&self->code_relocator);
    _resin_quick_code_writer_dispose (&self->code_writer);
    _resin_quick_control_flow_graph_dispose (&self->control_flow_graph);
    _resin_quick_instruction_dispose (&self->instruction);
    _resin_quick_cmodule_dispose (&self->cmodule);
    _resin_quick_symbol_dispose (&self->symbol);
    _resin_quick_api_resolver_dispose (&self->api_resolver);
    _resin_quick_interceptor_dispose (&self->interceptor);
#ifdef HAVE_SQLITE
    _resin_quick_database_dispose (&self->database);
#endif
#ifndef G_OS_NONE
    _resin_quick_socket_dispose (&self->socket);
#endif
    _resin_quick_stream_dispose (&self->stream);
    _resin_quick_checksum_dispose (&self->checksum);
    _resin_quick_file_dispose (&self->file);
    _resin_quick_process_dispose (&self->process);
    _resin_quick_thread_dispose (&self->thread);
    _resin_quick_module_dispose (&self->module);
    _resin_quick_memory_dispose (&self->memory);
    _resin_quick_kernel_dispose (&self->kernel);
    _resin_quick_core_dispose (core);

    _resin_quick_scope_leave (&scope);
  }

  {
    ResinQuickScope scope = { core, NULL, };

    core->current_scope = &scope;

    resin_es_program_free (self->program, self->ctx);
    self->program = NULL;

    JS_FreeContext (self->ctx);
    self->ctx = NULL;

    resin_quick_remove_interrupt_handler (self);
    self->interrupt = RESIN_INTERRUPT_NONE;
    /*
     * NOTE: interrupt_mutex is NOT cleared here. dispose() locks it after
     * destroy_context runs (via unload), so it must remain valid until
     * finalize().
     */

    JS_FreeRuntime (self->rt);
    self->rt = NULL;

    core->current_scope = NULL;
  }

  _resin_quick_api_finalize (&self->api);
  _resin_quick_profiler_finalize (&self->profiler);
  _resin_quick_sampler_finalize (&self->sampler);
  _resin_quick_cloak_finalize (&self->cloak);
  _resin_quick_stalker_finalize (&self->stalker);
  _resin_quick_code_relocator_finalize (&self->code_relocator);
  _resin_quick_code_writer_finalize (&self->code_writer);
  _resin_quick_control_flow_graph_finalize (&self->control_flow_graph);
  _resin_quick_instruction_finalize (&self->instruction);
  _resin_quick_cmodule_finalize (&self->cmodule);
  _resin_quick_symbol_finalize (&self->symbol);
  _resin_quick_api_resolver_finalize (&self->api_resolver);
  _resin_quick_interceptor_finalize (&self->interceptor);
#ifdef HAVE_SQLITE
  _resin_quick_database_finalize (&self->database);
#endif
#ifndef G_OS_NONE
  _resin_quick_socket_finalize (&self->socket);
#endif
  _resin_quick_stream_finalize (&self->stream);
  _resin_quick_checksum_finalize (&self->checksum);
  _resin_quick_file_finalize (&self->file);
  _resin_quick_process_finalize (&self->process);
  _resin_quick_thread_finalize (&self->thread);
  _resin_quick_module_finalize (&self->module);
  _resin_quick_memory_finalize (&self->memory);
  _resin_quick_kernel_finalize (&self->kernel);
  _resin_quick_core_finalize (core);
}

static void
resin_quick_script_load (ResinScript * script,
                       GCancellable * cancellable,
                       GAsyncReadyCallback callback,
                       gpointer user_data)
{
  ResinQuickScript * self = RESIN_QUICK_SCRIPT (script);
  ResinScriptTask * task;

  task = resin_script_task_new ((ResinScriptTaskFunc) resin_quick_script_do_load,
      self, cancellable, callback, user_data);
  resin_script_task_run_in_js_thread (task,
      resin_quick_script_backend_get_scheduler (self->backend));
  g_object_unref (task);
}

static void
resin_quick_script_load_finish (ResinScript * script,
                              GAsyncResult * result)
{
  resin_script_task_propagate_pointer (RESIN_SCRIPT_TASK (result), NULL);
}

static void
resin_quick_script_load_sync (ResinScript * script,
                            GCancellable * cancellable)
{
  ResinQuickScript * self = RESIN_QUICK_SCRIPT (script);
  ResinScriptTask * task;

  task = resin_script_task_new ((ResinScriptTaskFunc) resin_quick_script_do_load,
      self, cancellable, NULL, NULL);
  resin_script_task_run_in_js_thread_sync (task,
      resin_quick_script_backend_get_scheduler (self->backend));
  resin_script_task_propagate_pointer (task, NULL);
  g_object_unref (task);
}

static void
resin_quick_script_do_load (ResinScriptTask * task,
                          ResinQuickScript * self,
                          gpointer task_data,
                          GCancellable * cancellable)
{
  if (self->state != RESIN_SCRIPT_STATE_CREATED)
    goto invalid_operation;

  self->state = RESIN_SCRIPT_STATE_LOADING;

  resin_quick_script_execute_runtime (self, task);

  return;

invalid_operation:
  {
    resin_script_task_return_error (task,
        g_error_new_literal (
          RESIN_ERROR,
          RESIN_ERROR_NOT_SUPPORTED,
          "Invalid operation"));
  }
}

static void
resin_quick_script_execute_runtime (ResinQuickScript * self,
                                  ResinScriptTask * task)
{
  ResinQuickScope scope;

  _resin_quick_scope_enter (&scope, &self->core);

  resin_es_program_load_runtime (self->program, self->ctx,
      resin_quick_script_on_runtime_loaded, g_object_ref (task),
      g_object_unref);

  _resin_quick_scope_leave (&scope);
}

static void
resin_quick_script_on_runtime_loaded (JSValue error,
                                    gpointer user_data)
{
  ResinScriptTask * task = user_data;
  ResinQuickScript * self;

  self = RESIN_QUICK_SCRIPT (
      g_async_result_get_source_object (G_ASYNC_RESULT (task)));

  if (JS_IsNull (error))
  {
    resin_quick_script_execute_entrypoints (self, task);
  }
  else
  {
    _resin_quick_core_on_unhandled_exception (&self->core, error);
    resin_quick_script_schedule_load_task_completion (self, task);
  }

  g_object_unref (self);
}

static void
resin_quick_script_execute_entrypoints (ResinQuickScript * self,
                                      ResinScriptTask * task)
{
  ResinQuickScope scope = RESIN_QUICK_SCOPE_INIT (&self->core);
  JSContext * ctx = self->ctx;
  GArray * entrypoints;
  guint i;

  entrypoints = self->program->entrypoints;

  if (resin_es_program_is_esm (self->program))
  {
    JSValue pending;
    guint num_results;
    JSValue global_obj, promise_class, all_settled, loaded_promise, then;
    JSValue task_obj, on_loaded, val;

    pending = JS_NewArray (ctx);
    num_results = 0;
    for (i = 0; i != entrypoints->len; i++)
    {
      JSValue result;

      result = JS_EvalFunction (ctx, g_array_index (entrypoints, JSValue, i));
      if (JS_IsException (result))
      {
        _resin_quick_scope_catch_and_emit (&scope);
      }
      else
      {
        JS_DefinePropertyValueUint32 (ctx, pending, num_results++, result,
            JS_PROP_C_W_E);
      }
    }

    global_obj = JS_GetGlobalObject (ctx);
    promise_class = JS_GetPropertyStr (ctx, global_obj, "Promise");
    all_settled = JS_GetPropertyStr (ctx, promise_class, "allSettled");

    loaded_promise = JS_Call (ctx, all_settled, promise_class, 1, &pending);

    then = JS_GetPropertyStr (ctx, loaded_promise, "then");

    task_obj = JS_NewObject (ctx);
    JS_SetOpaque (task_obj, g_object_ref (task));

    on_loaded = JS_NewCFunctionData (ctx,
        resin_quick_script_on_entrypoints_executed, 1, 0, 1, &task_obj);

    val = JS_Call (ctx, then, loaded_promise, 1, &on_loaded);

    JS_FreeValue (ctx, val);
    JS_FreeValue (ctx, on_loaded);
    JS_FreeValue (ctx, task_obj);
    JS_FreeValue (ctx, then);
    JS_FreeValue (ctx, loaded_promise);
    JS_FreeValue (ctx, all_settled);
    JS_FreeValue (ctx, promise_class);
    JS_FreeValue (ctx, global_obj);
    JS_FreeValue (ctx, pending);
  }
  else
  {
    for (i = 0; i != entrypoints->len; i++)
    {
      JSValue result;

      result = JS_EvalFunction (ctx, g_array_index (entrypoints, JSValue, i));
      if (JS_IsException (result))
        _resin_quick_scope_catch_and_emit (&scope);

      JS_FreeValue (ctx, result);
    }

    resin_quick_script_schedule_load_task_completion (self, task);
  }

  g_array_set_size (entrypoints, 0);
}

static JSValue
resin_quick_script_on_entrypoints_executed (JSContext * ctx,
                                          JSValueConst this_val,
                                          int argc,
                                          JSValueConst * argv,
                                          int magic,
                                          JSValue * func_data)
{
  JSValueConst results = argv[0];
  ResinScriptTask * task;
  JSClassID class_id;
  ResinQuickScript * self;
  ResinQuickCore * core;
  guint n, i;

  task = JS_GetAnyOpaque (func_data[0], &class_id);
  self = RESIN_QUICK_SCRIPT (
      g_async_result_get_source_object (G_ASYNC_RESULT (task)));
  core = &self->core;

  _resin_quick_array_get_length (ctx, results, core, &n);
  for (i = 0; i != n; i++)
  {
    JSValue result, reason;

    result = JS_GetPropertyUint32 (ctx, results, i);

    reason = JS_GetPropertyStr (ctx, result, "reason");
    if (!JS_IsUndefined (reason))
      _resin_quick_core_on_unhandled_exception (core, reason);

    JS_FreeValue (ctx, reason);
    JS_FreeValue (ctx, result);
  }

  resin_quick_script_schedule_load_task_completion (self, task);

  g_object_unref (self);
  g_object_unref (task);

  return JS_UNDEFINED;
}

static void
resin_quick_script_schedule_load_task_completion (ResinQuickScript * self,
                                                ResinScriptTask * task)
{
  ResinQuickCore * core = &self->core;
  GSource * source;

  source = g_idle_source_new ();
  g_source_set_callback (source,
      (GSourceFunc) resin_quick_script_complete_load_task,
      g_object_ref (task), g_object_unref);
  g_source_attach (source,
      resin_script_scheduler_get_js_context (core->scheduler));
  g_source_unref (source);

  _resin_quick_core_pin (core);
}

static gboolean
resin_quick_script_complete_load_task (ResinScriptTask * task)
{
  ResinQuickScript * self;
  ResinQuickCore * core;
  ResinQuickScope scope;
  gboolean terminating;

  self = RESIN_QUICK_SCRIPT (
      g_async_result_get_source_object (G_ASYNC_RESULT (task)));
  core = &self->core;

  _resin_quick_scope_enter (&scope, core);
  _resin_quick_core_unpin (core);
  _resin_quick_scope_leave (&scope);

  g_rec_mutex_lock (&self->interrupt_mutex);
  self->state = RESIN_SCRIPT_STATE_LOADED;
  terminating = self->interrupt == RESIN_INTERRUPT_FOREVER;
  g_rec_mutex_unlock (&self->interrupt_mutex);

  resin_script_task_return_pointer (task, NULL, NULL);

  if (terminating)
    resin_quick_script_unload (RESIN_SCRIPT (self), NULL, NULL, NULL);

  g_object_unref (self);

  return G_SOURCE_REMOVE;
}

static void
resin_quick_script_unload (ResinScript * script,
                         GCancellable * cancellable,
                         GAsyncReadyCallback callback,
                         gpointer user_data)
{
  ResinQuickScript * self = RESIN_QUICK_SCRIPT (script);
  ResinScriptTask * task;

  task = resin_script_task_new ((ResinScriptTaskFunc) resin_quick_script_do_unload,
      self, cancellable, callback, user_data);
  resin_script_task_run_in_js_thread (task,
      resin_quick_script_backend_get_scheduler (self->backend));
  g_object_unref (task);
}

static void
resin_quick_script_unload_finish (ResinScript * script,
                                GAsyncResult * result)
{
  resin_script_task_propagate_pointer (RESIN_SCRIPT_TASK (result), NULL);
}

static void
resin_quick_script_unload_sync (ResinScript * script,
                              GCancellable * cancellable)
{
  ResinQuickScript * self = RESIN_QUICK_SCRIPT (script);
  ResinScriptTask * task;

  task = resin_script_task_new ((ResinScriptTaskFunc) resin_quick_script_do_unload,
      self, cancellable, NULL, NULL);
  resin_script_task_run_in_js_thread_sync (task,
      resin_quick_script_backend_get_scheduler (self->backend));
  resin_script_task_propagate_pointer (task, NULL);
  g_object_unref (task);
}

static void
resin_quick_script_do_unload (ResinScriptTask * task,
                            ResinQuickScript * self,
                            gpointer task_data,
                            GCancellable * cancellable)
{
  g_rec_mutex_lock (&self->interrupt_mutex);
  if (self->state != RESIN_SCRIPT_STATE_LOADED)
  {
    g_rec_mutex_unlock (&self->interrupt_mutex);
    goto invalid_operation;
  }
  self->state = RESIN_SCRIPT_STATE_UNLOADING;
  self->interrupt = RESIN_INTERRUPT_NONE;
  g_rec_mutex_unlock (&self->interrupt_mutex);

  resin_quick_script_once_unloaded (self,
      (ResinUnloadNotifyFunc) resin_quick_script_complete_unload_task,
      g_object_ref (task), g_object_unref);

  resin_quick_script_try_unload (self);

  return;

invalid_operation:
  {
    resin_script_task_return_error (task,
        g_error_new_literal (
          RESIN_ERROR,
          RESIN_ERROR_NOT_SUPPORTED,
          "Invalid operation"));
  }
}

static void
resin_quick_script_complete_unload_task (ResinQuickScript * self,
                                       ResinScriptTask * task)
{
  resin_script_task_return_pointer (task, NULL, NULL);
}

static void
resin_quick_script_try_unload (ResinQuickScript * self)
{
  ResinQuickScope scope;
  gboolean success;

  g_assert (self->state == RESIN_SCRIPT_STATE_UNLOADING);

  _resin_quick_scope_enter (&scope, &self->core);

  _resin_quick_stalker_flush (&self->stalker);
  _resin_quick_interceptor_flush (&self->interceptor);
#ifndef G_OS_NONE
  _resin_quick_socket_flush (&self->socket);
#endif
  _resin_quick_stream_flush (&self->stream);
  _resin_quick_process_flush (&self->process);
  success = _resin_quick_core_flush (&self->core,
      (ResinQuickFlushNotify) resin_quick_script_try_unload,
      g_object_ref (self), g_object_unref);

  _resin_quick_scope_leave (&scope);

  if (success)
  {
    resin_quick_script_destroy_context (self);

    self->state = RESIN_SCRIPT_STATE_UNLOADED;

    while (self->on_unload != NULL)
    {
      GSList * link = self->on_unload;
      ResinUnloadNotifyCallback * callback = link->data;

      callback->func (self, callback->data);
      if (callback->data_destroy != NULL)
        callback->data_destroy (callback->data);
      g_slice_free (ResinUnloadNotifyCallback, callback);

      self->on_unload = g_slist_delete_link (self->on_unload, link);
    }
  }
}

static void
resin_quick_script_once_unloaded (ResinQuickScript * self,
                                ResinUnloadNotifyFunc func,
                                gpointer data,
                                GDestroyNotify data_destroy)
{
  ResinUnloadNotifyCallback * callback;

  callback = g_slice_new (ResinUnloadNotifyCallback);
  callback->func = func;
  callback->data = data;
  callback->data_destroy = data_destroy;

  self->on_unload = g_slist_append (self->on_unload, callback);
}

static void
resin_quick_script_interrupt (ResinScript * script)
{
  ResinQuickScript * self = RESIN_QUICK_SCRIPT (script);

  g_rec_mutex_lock (&self->interrupt_mutex);
  if (self->executing && self->interrupt == RESIN_INTERRUPT_NONE)
    self->interrupt = RESIN_INTERRUPT_ONCE;
  g_rec_mutex_unlock (&self->interrupt_mutex);
}

static void
resin_quick_script_terminate (ResinScript * script)
{
  ResinQuickScript * self = RESIN_QUICK_SCRIPT (script);

  g_rec_mutex_lock (&self->interrupt_mutex);
  self->interrupt = RESIN_INTERRUPT_FOREVER;
  if (self->state == RESIN_SCRIPT_STATE_LOADED)
    resin_quick_script_unload (script, NULL, NULL, NULL);
  g_rec_mutex_unlock (&self->interrupt_mutex);
}

void
_resin_quick_script_on_scope_entered (ResinQuickCore * core)
{
  ResinQuickScript * self = core->script;

  if (core != &self->core)
    return;

  g_rec_mutex_lock (&self->interrupt_mutex);
  self->executing = TRUE;
  g_rec_mutex_unlock (&self->interrupt_mutex);
}

void
_resin_quick_script_on_scope_left (ResinQuickCore * core)
{
  ResinQuickScript * self = core->script;

  if (core != &self->core)
    return;

  g_rec_mutex_lock (&self->interrupt_mutex);
  self->executing = FALSE;
  if (self->interrupt == RESIN_INTERRUPT_ONCE)
    self->interrupt = RESIN_INTERRUPT_NONE;
  g_rec_mutex_unlock (&self->interrupt_mutex);
}

static int
resin_quick_script_interrupt_handler (JSRuntime * runtime,
                                    void * opaque)
{
  ResinQuickScript * script = opaque;
  int rc;

  g_rec_mutex_lock (&script->interrupt_mutex);
  rc = script->interrupt != RESIN_INTERRUPT_NONE;
  if (script->interrupt == RESIN_INTERRUPT_ONCE)
    script->interrupt = RESIN_INTERRUPT_NONE;
  g_rec_mutex_unlock (&script->interrupt_mutex);

  return rc;
}

static void
resin_quick_register_interrupt_handler (ResinQuickScript * script)
{
  g_rec_mutex_lock (&script->interrupt_mutex);
  g_assert (script->interrupt == RESIN_INTERRUPT_NONE);
  g_rec_mutex_unlock (&script->interrupt_mutex);

  JS_SetInterruptHandler (script->rt, resin_quick_script_interrupt_handler,
      script);
}

static void
resin_quick_remove_interrupt_handler (ResinQuickScript * script)
{
  JS_SetInterruptHandler (script->rt, NULL, NULL);
}

static void
resin_quick_script_set_message_handler (ResinScript * script,
                                      ResinScriptMessageHandler handler,
                                      gpointer data,
                                      GDestroyNotify data_destroy)
{
  ResinQuickScript * self = RESIN_QUICK_SCRIPT (script);

  if (self->message_handler_data_destroy != NULL)
    self->message_handler_data_destroy (self->message_handler_data);
  self->message_handler = handler;
  self->message_handler_data = data;
  self->message_handler_data_destroy = data_destroy;
}

static void
resin_quick_script_post (ResinScript * script,
                       const gchar * message,
                       GBytes * data)
{
  ResinQuickScript * self = RESIN_QUICK_SCRIPT (script);
  ResinPostData * d;

  d = g_slice_new (ResinPostData);
  d->script = self;
  g_object_ref (self);
  d->message = g_strdup (message);
  d->data = (data != NULL) ? g_bytes_ref (data) : NULL;

  resin_script_scheduler_push_job_on_js_thread (
      resin_quick_script_backend_get_scheduler (self->backend),
      G_PRIORITY_DEFAULT, (ResinScriptJobFunc) resin_quick_script_do_post, d,
      (GDestroyNotify) resin_quick_post_data_free);
}

static void
resin_quick_script_do_post (ResinPostData * d)
{
  GBytes * data;

  data = d->data;
  d->data = NULL;

  _resin_quick_core_post (&d->script->core, d->message, data);
}

static void
resin_quick_post_data_free (ResinPostData * d)
{
  g_free (d->message);
  g_object_unref (d->script);

  g_slice_free (ResinPostData, d);
}

static void
resin_quick_script_set_debug_message_handler (
    ResinScript * backend,
    ResinScriptDebugMessageHandler handler,
    gpointer data,
    GDestroyNotify data_destroy)
{
  if (data_destroy != NULL)
    data_destroy (data);
}

static void
resin_quick_script_post_debug_message (ResinScript * backend,
                                     const gchar * message)
{
}

static ResinStalker *
resin_quick_script_get_stalker (ResinScript * script)
{
  ResinQuickScript * self = RESIN_QUICK_SCRIPT (script);

  return _resin_quick_stalker_get (&self->stalker);
}

static void
resin_quick_script_emit (const gchar * message,
                       GBytes * data,
                       ResinQuickScript * self)
{
  ResinEmitData * d;
  GSource * source;

  d = g_slice_new (ResinEmitData);
  d->script = self;
  g_object_ref (self);
  d->message = g_strdup (message);
  d->data = (data != NULL) ? g_bytes_ref (data) : NULL;

  source = g_idle_source_new ();
  g_source_set_callback (source,
      (GSourceFunc) resin_quick_script_do_emit,
      d,
      (GDestroyNotify) resin_quick_emit_data_free);
  g_source_attach (source, self->main_context);
  g_source_unref (source);
}

static gboolean
resin_quick_script_do_emit (ResinEmitData * d)
{
  ResinQuickScript * self = d->script;

  if (self->message_handler != NULL)
    self->message_handler (d->message, d->data, self->message_handler_data);

  return FALSE;
}

static void
resin_quick_emit_data_free (ResinEmitData * d)
{
  g_bytes_unref (d->data);
  g_free (d->message);
  g_object_unref (d->script);

  g_slice_free (ResinEmitData, d);
}

ResinQuickWorker *
_resin_quick_script_make_worker (ResinQuickScript * self,
                               const gchar * url,
                               JSValue on_message)
{
  ResinQuickWorker * worker;
  ResinESAsset * asset;
  JSContext * ctx;
  JSValue mod;
  JSValue global_obj;
  ResinQuickCore * core;

  if (!g_str_has_prefix (url, "file://"))
    goto invalid_url;

  asset = g_hash_table_lookup (self->program->es_assets,
      url + strlen ("file://"));
  if (asset == NULL)
    goto invalid_url;

  worker = resin_quick_worker_new (self, asset, on_message);
  ctx = worker->ctx;

  mod = resin_es_program_compile_worker (self->program, ctx, asset);
  if (JS_IsException (mod))
    goto malformed_module;
  worker->entrypoint = mod;

  global_obj = JS_GetGlobalObject (ctx);

  core = &worker->core;

  {
    ResinQuickScope scope = { core, NULL, };

    _resin_quick_core_init (core, self, ctx, global_obj, &worker->scope_mutex,
        self->program, NULL, NULL,
        (ResinQuickMessageEmitter) resin_quick_worker_emit, worker,
        worker->scheduler);

    core->current_scope = &scope;

    _resin_quick_kernel_init (&worker->kernel, global_obj, core);
    _resin_quick_memory_init (&worker->memory, global_obj, core);
    _resin_quick_module_init (&worker->module, global_obj, core);
    _resin_quick_thread_init (&worker->thread, global_obj, core);
    _resin_quick_process_init (&worker->process, global_obj, &worker->module,
        &worker->thread, core);
    _resin_quick_file_init (&worker->file, global_obj, core);
    _resin_quick_checksum_init (&worker->checksum, global_obj, core);
    _resin_quick_stream_init (&worker->stream, global_obj, core);
#ifndef G_OS_NONE
    _resin_quick_socket_init (&worker->socket, global_obj, &worker->stream, core);
#endif
#ifdef HAVE_SQLITE
    _resin_quick_database_init (&worker->database, global_obj, core);
#endif
    _resin_quick_api_resolver_init (&worker->api_resolver, global_obj, core);
    _resin_quick_symbol_init (&worker->symbol, global_obj, core);
    _resin_quick_cmodule_init (&worker->cmodule, global_obj, core);
    _resin_quick_instruction_init (&worker->instruction, global_obj, core);
    _resin_quick_control_flow_graph_init (&worker->control_flow_graph, global_obj,
        &worker->instruction, core);
    _resin_quick_code_writer_init (&worker->code_writer, global_obj, core);
    _resin_quick_code_relocator_init (&worker->code_relocator, global_obj,
        &worker->code_writer, &worker->instruction, core);
    _resin_quick_cloak_init (&worker->cloak, global_obj, core);
    _resin_quick_api_init (&worker->api, global_obj, core);

    core->current_scope = NULL;
  }

  JS_FreeValue (ctx, global_obj);

  worker->state = RESIN_WORKER_INITIALIZED;

  resin_script_scheduler_push_job_on_js_thread (worker->scheduler,
      G_PRIORITY_DEFAULT, (ResinScriptJobFunc) resin_quick_worker_run,
      _resin_quick_worker_ref (worker),
      (GDestroyNotify) _resin_quick_worker_unref);

  return worker;

invalid_url:
  {
    _resin_quick_throw_literal (self->ctx, "invalid URL");

    return NULL;
  }
malformed_module:
  {
    _resin_quick_script_rethrow_parse_error_with_decorations (self, ctx,
        asset->name);

    _resin_quick_worker_unref (worker);

    return NULL;
  }
}

static ResinQuickWorker *
resin_quick_worker_new (ResinQuickScript * script,
                      ResinESAsset * asset,
                      JSValue on_message)
{
  ResinQuickWorker * worker;

  worker = g_slice_new0 (ResinQuickWorker);
  worker->ref_count = 1;

  worker->state = RESIN_WORKER_CREATED;

  worker->flushed = FALSE;
  g_mutex_init (&worker->flush_mutex);
  g_cond_init (&worker->flush_cond);

  worker->script = script;
  worker->asset = resin_es_asset_ref (asset);
  worker->on_message = JS_DupValue (script->ctx, on_message);

  worker->scheduler = resin_script_scheduler_new ();

  g_rec_mutex_init (&worker->scope_mutex);

  worker->rt = resin_quick_script_backend_make_runtime (script->backend);
  JS_SetRuntimeOpaque (worker->rt, &worker->core);

  worker->ctx = JS_NewContext (worker->rt);
  JS_SetContextOpaque (worker->ctx, &worker->core);

  worker->entrypoint = JS_NULL;

  return worker;
}

ResinQuickWorker *
_resin_quick_worker_ref (ResinQuickWorker * worker)
{
  g_atomic_int_inc (&worker->ref_count);

  return worker;
}

void
_resin_quick_worker_unref (ResinQuickWorker * worker)
{
  ResinQuickCore * core;

  if (worker == NULL)
    return;

  if (!g_atomic_int_dec_and_test (&worker->ref_count))
    return;

  g_assert (worker->state == RESIN_WORKER_CREATED ||
      worker->state == RESIN_WORKER_TERMINATED);

  g_object_unref (worker->scheduler);

  core = &worker->core;

  if (worker->state != RESIN_WORKER_CREATED)
  {
    ResinQuickScope scope;

    _resin_quick_scope_enter (&scope, core);

    _resin_quick_code_relocator_dispose (&worker->code_relocator);
    _resin_quick_code_writer_dispose (&worker->code_writer);
    _resin_quick_control_flow_graph_dispose (&worker->control_flow_graph);
    _resin_quick_instruction_dispose (&worker->instruction);
    _resin_quick_cmodule_dispose (&worker->cmodule);
    _resin_quick_symbol_dispose (&worker->symbol);
    _resin_quick_api_resolver_dispose (&worker->api_resolver);
#ifdef HAVE_SQLITE
    _resin_quick_database_dispose (&worker->database);
#endif
#ifndef G_OS_NONE
    _resin_quick_socket_dispose (&worker->socket);
#endif
    _resin_quick_stream_dispose (&worker->stream);
    _resin_quick_checksum_dispose (&worker->checksum);
    _resin_quick_file_dispose (&worker->file);
    _resin_quick_thread_dispose (&worker->thread);
    _resin_quick_process_dispose (&worker->process);
    _resin_quick_module_dispose (&worker->module);
    _resin_quick_memory_dispose (&worker->memory);
    _resin_quick_kernel_dispose (&worker->kernel);
    _resin_quick_core_dispose (core);

    _resin_quick_scope_leave (&scope);
  }

  {
    ResinQuickScope scope = { core, NULL, };

    core->current_scope = &scope;

    JS_FreeContext (worker->ctx);
    JS_FreeRuntime (worker->rt);

    core->current_scope = NULL;
  }

  if (worker->state != RESIN_WORKER_CREATED)
  {
    _resin_quick_api_finalize (&worker->api);
    _resin_quick_code_relocator_finalize (&worker->code_relocator);
    _resin_quick_code_writer_finalize (&worker->code_writer);
    _resin_quick_control_flow_graph_finalize (&worker->control_flow_graph);
    _resin_quick_instruction_finalize (&worker->instruction);
    _resin_quick_cmodule_finalize (&worker->cmodule);
    _resin_quick_symbol_finalize (&worker->symbol);
    _resin_quick_api_resolver_finalize (&worker->api_resolver);
#ifdef HAVE_SQLITE
    _resin_quick_database_finalize (&worker->database);
#endif
#ifndef G_OS_NONE
    _resin_quick_socket_finalize (&worker->socket);
#endif
    _resin_quick_stream_finalize (&worker->stream);
    _resin_quick_checksum_finalize (&worker->checksum);
    _resin_quick_file_finalize (&worker->file);
    _resin_quick_thread_finalize (&worker->thread);
    _resin_quick_process_finalize (&worker->process);
    _resin_quick_module_finalize (&worker->module);
    _resin_quick_memory_finalize (&worker->memory);
    _resin_quick_kernel_finalize (&worker->kernel);
    _resin_quick_core_finalize (core);
  }

  g_rec_mutex_clear (&worker->scope_mutex);

  JS_FreeValue (worker->script->ctx, worker->on_message);

  resin_es_asset_unref (worker->asset);

  g_cond_clear (&worker->flush_cond);
  g_mutex_clear (&worker->flush_mutex);

  g_slice_free (ResinQuickWorker, worker);
}

static void
resin_quick_worker_run (ResinQuickWorker * self)
{
  ResinQuickScope scope;

  _resin_quick_scope_enter (&scope, &self->core);

  resin_es_program_load_runtime (self->script->program, self->ctx,
      resin_quick_worker_on_runtime_loaded, _resin_quick_worker_ref (self),
      (GDestroyNotify) _resin_quick_worker_unref);

  _resin_quick_scope_leave (&scope);
}

static void
resin_quick_worker_on_runtime_loaded (JSValue error,
                                    gpointer user_data)
{
  ResinQuickWorker * self = user_data;
  ResinQuickScope scope = RESIN_QUICK_SCOPE_INIT (&self->core);
  JSContext * ctx = self->ctx;
  JSValue val;

  if (!JS_IsNull (error))
  {
    _resin_quick_core_on_unhandled_exception (&self->core, error);
    return;
  }

  val = JS_EvalFunction (ctx, self->entrypoint);
  if (!JS_IsException (val))
    self->state = RESIN_WORKER_LOADED;
  else
    _resin_quick_scope_catch_and_emit (&scope);

  JS_FreeValue (ctx, val);

  if (self->state == RESIN_WORKER_LOADED)
  {
    gchar * init_code;

    init_code = g_strdup_printf (
        "(async () => {\n"
        "  try {\n"
        "    const w = await import('%s');\n"
        "    await w.run();\n"
        "  } catch (e) {\n"
        "    Script.nextTick(() => { throw e; });\n"
        "  }\n"
        "})();\n",
        self->asset->name);

    val = JS_Eval (ctx, init_code, strlen (init_code),
        "/_kestrel_worker_runtime.js",
        JS_EVAL_TYPE_GLOBAL | JS_EVAL_FLAG_STRICT);
    if (!JS_IsException (val))
      self->state = RESIN_WORKER_RUNNING;
    else
      _resin_quick_scope_catch_and_emit (&scope);

    JS_FreeValue (ctx, val);
    g_free (init_code);
  }
}

void
_resin_quick_worker_terminate (ResinQuickWorker * self)
{
  if (self->state == RESIN_WORKER_TERMINATED)
    return;

  resin_script_scheduler_push_job_on_js_thread (self->scheduler,
      G_PRIORITY_DEFAULT, (ResinScriptJobFunc) resin_quick_worker_flush,
      self, NULL);

  g_mutex_lock (&self->flush_mutex);
  while (!self->flushed)
    g_cond_wait (&self->flush_cond, &self->flush_mutex);
  g_mutex_unlock (&self->flush_mutex);

  resin_script_scheduler_stop (self->scheduler);

  self->state = RESIN_WORKER_TERMINATED;
}

static void
resin_quick_worker_flush (ResinQuickWorker * self)
{
  ResinQuickScope scope;
  gboolean success;

  _resin_quick_scope_enter (&scope, &self->core);

#ifndef G_OS_NONE
  _resin_quick_socket_flush (&self->socket);
#endif
  _resin_quick_stream_flush (&self->stream);
  _resin_quick_process_flush (&self->process);
  success = _resin_quick_core_flush (&self->core,
      (ResinQuickFlushNotify) resin_quick_worker_flush,
      _resin_quick_worker_ref (self),
      (GDestroyNotify) _resin_quick_worker_unref);

  _resin_quick_scope_leave (&scope);

  if (success)
  {
    g_mutex_lock (&self->flush_mutex);
    self->flushed = TRUE;
    g_cond_signal (&self->flush_cond);
    g_mutex_unlock (&self->flush_mutex);
  }
}

void
_resin_quick_worker_post (ResinQuickWorker * self,
                        const gchar * message,
                        GBytes * data)
{
  resin_script_scheduler_push_job_on_js_thread (self->scheduler,
      G_PRIORITY_DEFAULT, (ResinScriptJobFunc) resin_quick_worker_do_post,
      resin_worker_message_delivery_new (self, message, data),
      (GDestroyNotify) resin_worker_message_delivery_free);
}

static void
resin_quick_worker_do_post (ResinWorkerMessageDelivery * d)
{
  _resin_quick_core_post (&d->worker->core, d->message,
      g_steal_pointer (&d->data));
}

static void
resin_quick_worker_emit (const gchar * message,
                       GBytes * data,
                       ResinQuickWorker * self)
{
  resin_script_scheduler_push_job_on_js_thread (
      resin_quick_script_backend_get_scheduler (self->core.backend),
      G_PRIORITY_DEFAULT, (ResinScriptJobFunc) resin_quick_worker_do_emit,
      resin_worker_message_delivery_new (self, message, data),
      (GDestroyNotify) resin_worker_message_delivery_free);
}

static void
resin_quick_worker_do_emit (ResinWorkerMessageDelivery * d)
{
  ResinQuickWorker * self = d->worker;
  ResinQuickScript * script = self->script;
  JSContext * ctx = script->ctx;
  ResinQuickScope scope;
  JSValue argv[2];

  _resin_quick_scope_enter (&scope, &script->core);

  argv[0] = JS_NewString (ctx, d->message);

  if (d->data != NULL)
  {
    gpointer data_buffer;
    gsize data_size;

    data_buffer =
        g_bytes_unref_to_data (g_steal_pointer (&d->data), &data_size);

    argv[1] = JS_NewArrayBuffer (ctx, data_buffer, data_size,
        _resin_quick_array_buffer_free, data_buffer, FALSE);
  }
  else
  {
    argv[1] = JS_NULL;
  }

  _resin_quick_scope_call_void (&scope, self->on_message, JS_UNDEFINED,
      G_N_ELEMENTS (argv), argv);

  JS_FreeValue (ctx, argv[1]);
  JS_FreeValue (ctx, argv[0]);

  _resin_quick_scope_leave (&scope);
}

static ResinWorkerMessageDelivery *
resin_worker_message_delivery_new (ResinQuickWorker * worker,
                                 const gchar * message,
                                 GBytes * data)
{
  ResinWorkerMessageDelivery * d;

  d = g_slice_new (ResinWorkerMessageDelivery);
  d->worker = _resin_quick_worker_ref (worker);
  d->message = g_strdup (message);
  d->data = (data != NULL) ? g_bytes_ref (data) : NULL;

  return d;
}

static void
resin_worker_message_delivery_free (ResinWorkerMessageDelivery * d)
{
  g_bytes_unref (d->data);
  g_free (d->message);
  _resin_quick_worker_unref (d->worker);

  g_slice_free (ResinWorkerMessageDelivery, d);
}

JSValue
_resin_quick_script_rethrow_parse_error_with_decorations (ResinQuickScript * self,
                                                        JSContext * ctx,
                                                        const gchar * name)
{
  JSValue exception_val, message_val, line_val;
  const char * message;
  uint32_t line;

  exception_val = JS_GetException (ctx);
  message_val = JS_GetPropertyStr (ctx, exception_val, "message");
  line_val = JS_GetPropertyStr (ctx, exception_val, "lineNumber");

  message = JS_ToCString (ctx, message_val);
  JS_ToUint32 (ctx, &line, line_val);

  _resin_quick_throw (self->ctx, "could not parse '%s' line %u: %s",
      name, line, message);

  JS_FreeCString (ctx, message);
  JS_FreeValue (ctx, line_val);
  JS_FreeValue (ctx, message_val);
  JS_FreeValue (ctx, exception_val);

  return JS_EXCEPTION;
}

void
_resin_quick_panic (JSContext * ctx,
                  const gchar * prefix)
{
  JSValue exception_val, stack_val;
  const char * message, * stack;

  exception_val = JS_GetException (ctx);

  message = JS_ToCString (ctx, exception_val);

  stack_val = JS_GetPropertyStr (ctx, exception_val, "stack");
  stack = JS_ToCString (ctx, stack_val);

  if (stack[0] != '\0')
    resin_panic ("%s: %s [stack: %s]", prefix, message, stack);
  else
    resin_panic ("%s: %s", prefix, message);
}
