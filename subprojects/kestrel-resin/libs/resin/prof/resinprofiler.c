/*
 * Copyright (C) 2008-2026 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 * Copyright (C) 2008 Christian Berentsen <jc.berentsen@gmail.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#include "resinprofiler.h"

#include "resininterceptor.h"
#include "resinsymbolutil.h"

#include <string.h>

#define RESIN_PROFILER_LOCK()   (g_mutex_lock (&self->mutex))
#define RESIN_PROFILER_UNLOCK() (g_mutex_unlock (&self->mutex))

typedef struct _ResinProfilerInvocation ResinProfilerInvocation;
typedef struct _ResinProfilerContext ResinProfilerContext;
typedef struct _ResinFunctionContext ResinFunctionContext;
typedef struct _ResinWorstCaseInfo ResinWorstCaseInfo;
typedef struct _ResinWorstCase ResinWorstCase;
typedef struct _ResinFunctionThreadContext ResinFunctionThreadContext;

struct _ResinProfiler
{
  GObject parent;

  gboolean disposed;

  GMutex mutex;

  ResinInterceptor * interceptor;
  GHashTable * function_by_address;
  GSList * stacks;
};

struct _ResinProfilerInvocation
{
  ResinProfilerContext * profiler;
  ResinFunctionContext * function;
  ResinFunctionThreadContext * thread;

  ResinSample start_time;
};

struct _ResinProfilerContext
{
  GArray * stack;
};

struct _ResinWorstCaseInfo
{
  gchar buf[RESIN_MAX_WORST_CASE_INFO_SIZE];
};

struct _ResinWorstCase
{
  ResinSample duration;
  ResinWorstCaseInfo info;
};

struct _ResinFunctionThreadContext
{
  ResinFunctionContext * function_ctx;
  guint thread_id;

  /* statistics */
  guint64 total_calls;
  ResinSample total_duration;
  ResinWorstCase worst_case;

  /* state */
  gboolean is_root_node;
  gint recurse_count;
  ResinWorstCaseInfo potential_info;

  ResinFunctionThreadContext * child_ctx;
};

struct _ResinFunctionContext
{
  gpointer function_address;

  ResinSamplerInterface * sampler_interface;
  ResinSampler * sampler_instance;
  ResinWorstCaseInspectorFunc inspector_func;
  gpointer inspector_data;
  GDestroyNotify inspector_data_destroy;

  ResinFunctionThreadContext thread_contexts[RESIN_MAX_THREADS];
  volatile gint thread_context_count;
};

static void resin_profiler_invocation_listener_iface_init (gpointer g_iface,
    gpointer iface_data);
static void resin_profiler_dispose (GObject * object);
static void resin_profiler_finalize (GObject * object);

static void resin_profiler_on_enter (ResinInvocationListener * listener,
    ResinInvocationContext * context);
static void resin_profiler_on_leave (ResinInvocationListener * listener,
    ResinInvocationContext * context);

static void unstrument_and_free_function (gpointer key, gpointer value,
    gpointer user_data);

static void add_to_report_if_root_node (gpointer key, gpointer value,
    gpointer user_data);
static ResinProfileReportNode * make_node_from_thread_context (
    ResinFunctionThreadContext * thread_ctx, GHashTable ** processed_nodes);
static ResinProfileReportNode * make_node (gchar * name, guint64 total_calls,
    ResinSample total_duration, ResinSample worst_case_duration,
    gchar * worst_case_info, ResinProfileReportNode * child);
static void thread_context_register_child_timing (
    ResinFunctionThreadContext * parent_ctx,
    ResinFunctionThreadContext * child_ctx);

static void get_number_of_threads_foreach (gpointer key, gpointer value,
    gpointer user_data);

static ResinFunctionThreadContext * resin_function_context_get_current_thread (
    ResinFunctionContext * function_ctx, ResinInvocationContext * context);

G_DEFINE_TYPE_EXTENDED (ResinProfiler,
                        resin_profiler,
                        G_TYPE_OBJECT,
                        0,
                        G_IMPLEMENT_INTERFACE (RESIN_TYPE_INVOCATION_LISTENER,
                            resin_profiler_invocation_listener_iface_init))

static void
resin_profiler_class_init (ResinProfilerClass * klass)
{
  GObjectClass * object_class = G_OBJECT_CLASS (klass);

  object_class->dispose = resin_profiler_dispose;
  object_class->finalize = resin_profiler_finalize;
}

static void
resin_profiler_invocation_listener_iface_init (gpointer g_iface,
                                             gpointer iface_data)
{
  ResinInvocationListenerInterface * iface = g_iface;

  iface->on_enter = resin_profiler_on_enter;
  iface->on_leave = resin_profiler_on_leave;
}

static void
resin_profiler_init (ResinProfiler * self)
{
  g_mutex_init (&self->mutex);

  self->interceptor = resin_interceptor_obtain ();
  self->function_by_address = g_hash_table_new_full (g_direct_hash,
      g_direct_equal, NULL, NULL);
}

static void
resin_profiler_dispose (GObject * object)
{
  ResinProfiler * self = RESIN_PROFILER (object);

  if (!self->disposed)
  {
    self->disposed = TRUE;

    resin_interceptor_detach (self->interceptor, RESIN_INVOCATION_LISTENER (self));

    g_hash_table_foreach (self->function_by_address,
        unstrument_and_free_function, self);
    g_hash_table_remove_all (self->function_by_address);

    g_object_unref (self->interceptor);
    self->interceptor = NULL;
  }

  G_OBJECT_CLASS (resin_profiler_parent_class)->dispose (object);
}

static void
resin_profiler_finalize (GObject * object)
{
  ResinProfiler * self = RESIN_PROFILER (object);

  while (self->stacks != NULL)
  {
    GArray * stack = (GArray *) self->stacks->data;
    g_array_free (stack, TRUE);
    self->stacks = g_slist_delete_link (self->stacks, self->stacks);
  }

  g_hash_table_unref (self->function_by_address);

  g_mutex_clear (&self->mutex);

  G_OBJECT_CLASS (resin_profiler_parent_class)->finalize (object);
}

static void
resin_profiler_on_enter (ResinInvocationListener * listener,
                       ResinInvocationContext * context)
{
  ResinProfilerInvocation * inv;
  ResinFunctionContext * fctx;
  ResinFunctionThreadContext * tctx;

  inv = RESIN_IC_GET_INVOCATION_DATA (context, ResinProfilerInvocation);

  inv->profiler = RESIN_IC_GET_THREAD_DATA (context, ResinProfilerContext);
  if (inv->profiler->stack == NULL)
  {
    ResinProfiler * self = RESIN_PROFILER (listener);

    inv->profiler->stack = g_array_sized_new (FALSE, FALSE,
        sizeof (ResinFunctionThreadContext *), RESIN_MAX_CALL_DEPTH);

    RESIN_PROFILER_LOCK ();
    self->stacks = g_slist_prepend (self->stacks, inv->profiler->stack);
    RESIN_PROFILER_UNLOCK ();
  }

  inv->function = RESIN_IC_GET_FUNC_DATA (context, ResinFunctionContext *);
  inv->thread = resin_function_context_get_current_thread (inv->function,
      context);

  fctx = inv->function;
  tctx = inv->thread;

  g_array_append_val (inv->profiler->stack, tctx);

  tctx->total_calls++;

  if (tctx->recurse_count == 0)
  {
    ResinWorstCaseInspectorFunc inspector_func;

    if ((inspector_func = fctx->inspector_func) != NULL)
    {
      inspector_func (context, tctx->potential_info.buf,
          sizeof (tctx->potential_info.buf), fctx->inspector_data);
    }

    inv->start_time = fctx->sampler_interface->sample (fctx->sampler_instance);
  }

  tctx->recurse_count++;
}

static void
resin_profiler_on_leave (ResinInvocationListener * listener,
                       ResinInvocationContext * context)
{
  ResinProfilerInvocation * inv;
  ResinFunctionContext * fctx;
  ResinFunctionThreadContext * tctx;
  GArray * stack;

  inv = RESIN_IC_GET_INVOCATION_DATA (context, ResinProfilerInvocation);

  fctx = inv->function;
  tctx = inv->thread;
  stack = inv->profiler->stack;

  if (tctx->recurse_count == 1)
  {
    ResinSample now, duration;
    ResinFunctionThreadContext * parent;
    guint i;

    now = fctx->sampler_interface->sample (fctx->sampler_instance);
    duration = now - inv->start_time;

    tctx->total_duration += duration;

    if (duration > tctx->worst_case.duration)
    {
      tctx->worst_case.duration = duration;
      memcpy (&tctx->worst_case.info, &tctx->potential_info,
          sizeof (tctx->potential_info));
    }

    parent = NULL;
    for (i = 0; i != stack->len; i++)
    {
      ResinFunctionThreadContext * cur;

      cur = g_array_index (stack, ResinFunctionThreadContext *, i);
      if (cur != tctx)
        parent = cur;
      else
        break;
    }

    if (parent == NULL)
      tctx->is_root_node = TRUE;
    else
      thread_context_register_child_timing (parent, tctx);
  }

  tctx->recurse_count--;

  g_array_set_size (stack, stack->len - 1);
}

ResinProfiler *
resin_profiler_new (void)
{
  return g_object_new (RESIN_TYPE_PROFILER, NULL);
}

void
resin_profiler_instrument_functions_matching (ResinProfiler * self,
                                            const gchar * match_str,
                                            ResinSampler * sampler,
                                            ResinFunctionMatchFilterFunc filter,
                                            gpointer user_data)
{
  ResinInterceptor * interceptor = self->interceptor;
  GArray * matches;
  guint i;

  matches = resin_find_functions_matching (match_str);

  resin_interceptor_begin_transaction (interceptor);

  for (i = 0; i < matches->len; i++)
  {
    gpointer address = g_array_index (matches, gpointer, i);
    gboolean approved = TRUE;

    if (filter != NULL)
    {
      gchar * func_name;

      func_name = resin_symbol_name_from_address (address);
      approved = filter (func_name, user_data);
      g_free (func_name);
    }

    if (approved)
      resin_profiler_instrument_function (self, address, sampler);
  }

  resin_interceptor_end_transaction (interceptor);

  g_array_free (matches, TRUE);
}

ResinInstrumentReturn
resin_profiler_instrument_function (ResinProfiler * self,
                                  gpointer function_address,
                                  ResinSampler * sampler)
{
  return resin_profiler_instrument_function_with_inspector (self,
      function_address, sampler, NULL, NULL, NULL);
}

ResinInstrumentReturn
resin_profiler_instrument_function_with_inspector (
    ResinProfiler * self,
    gpointer function_address,
    ResinSampler * sampler,
    ResinWorstCaseInspectorFunc inspector_func,
    gpointer data,
    GDestroyNotify data_destroy)
{
  ResinInstrumentReturn result = RESIN_INSTRUMENT_OK;
  ResinFunctionContext * ctx;
  ResinAttachOptions options = { 0, };
  ResinAttachReturn attach_ret;

  ctx = g_new0 (ResinFunctionContext, 1);

  options.listener_function_data = ctx;
  attach_ret = resin_interceptor_attach (self->interceptor, function_address,
      RESIN_INVOCATION_LISTENER (self), &options);
  if (attach_ret != RESIN_ATTACH_OK)
    goto error;

  ctx->function_address = function_address;
  ctx->sampler_interface = RESIN_SAMPLER_GET_IFACE (sampler);
  ctx->sampler_instance = g_object_ref (sampler);
  ctx->inspector_func = inspector_func;
  ctx->inspector_data = data;
  ctx->inspector_data_destroy = data_destroy;

  RESIN_PROFILER_LOCK ();
  g_hash_table_insert (self->function_by_address, function_address, ctx);
  RESIN_PROFILER_UNLOCK ();

  return result;

error:
  g_free (ctx);

  if (attach_ret == RESIN_ATTACH_WRONG_SIGNATURE)
    result = RESIN_INSTRUMENT_WRONG_SIGNATURE;
  else if (attach_ret == RESIN_ATTACH_ALREADY_ATTACHED)
    result = RESIN_INSTRUMENT_WAS_INSTRUMENTED;
  else
    g_assert_not_reached ();

  return result;
}

static void
unstrument_and_free_function (gpointer key,
                              gpointer value,
                              gpointer user_data)
{
  ResinFunctionContext * function_ctx = (ResinFunctionContext *) value;

  if (function_ctx->inspector_data_destroy != NULL)
    function_ctx->inspector_data_destroy (function_ctx->inspector_data);

  g_object_unref (function_ctx->sampler_instance);

  g_free (function_ctx);
}

ResinProfileReport *
resin_profiler_generate_report (ResinProfiler * self)
{
  ResinProfileReport * report;

  report = resin_profile_report_new ();
  RESIN_PROFILER_LOCK ();
  g_hash_table_foreach (self->function_by_address, add_to_report_if_root_node,
      report);
  RESIN_PROFILER_UNLOCK ();
  _resin_profile_report_sort (report);

  return report;
}

static void
add_to_report_if_root_node (gpointer key,
                            gpointer value,
                            gpointer user_data)
{
  ResinProfileReport * report = RESIN_PROFILE_REPORT (user_data);
  ResinFunctionContext * function_ctx = (ResinFunctionContext *) value;

  if (function_ctx->thread_context_count > 0)
  {
    gint i;

    for (i = 0; i != function_ctx->thread_context_count; i++)
    {
      ResinFunctionThreadContext * thread_ctx =
          &function_ctx->thread_contexts[i];

      if (thread_ctx->is_root_node)
      {
        GHashTable * processed_nodes = NULL;
        ResinProfileReportNode * root_node;

        root_node = make_node_from_thread_context (thread_ctx,
            &processed_nodes);
        _resin_profile_report_append_thread_root_node (report,
            thread_ctx->thread_id, root_node);
      }
    }
  }
}

static ResinProfileReportNode *
make_node_from_thread_context (ResinFunctionThreadContext * thread_ctx,
                               GHashTable ** processed_nodes)
{
  gpointer parent_function_address;
  gchar * parent_node_name;
  ResinProfileReportNode * parent_node;
  ResinFunctionThreadContext * child_ctx;
  ResinProfileReportNode * child_node = NULL;

  if (*processed_nodes != NULL)
    g_hash_table_ref (*processed_nodes);

  parent_function_address = thread_ctx->function_ctx->function_address;
  parent_node_name = resin_symbol_name_from_address (parent_function_address);

  child_ctx = thread_ctx->child_ctx;
  if (child_ctx != NULL)
  {
    if (*processed_nodes == NULL)
      *processed_nodes = g_hash_table_new (g_direct_hash, g_direct_equal);

    if (g_hash_table_lookup (*processed_nodes, child_ctx) == NULL)
    {
      g_hash_table_insert (*processed_nodes, thread_ctx, GSIZE_TO_POINTER (1));

      child_node = make_node_from_thread_context (child_ctx, processed_nodes);
    }
  }

  parent_node = make_node (parent_node_name, thread_ctx->total_calls,
      thread_ctx->total_duration, thread_ctx->worst_case.duration,
      g_strdup (thread_ctx->worst_case.info.buf),
      child_node);

  if (*processed_nodes != NULL)
    g_hash_table_unref (*processed_nodes);

  return parent_node;
}

static ResinProfileReportNode *
make_node (gchar * name,
           guint64 total_calls,
           ResinSample total_duration,
           ResinSample worst_case_duration,
           gchar * worst_case_info,
           ResinProfileReportNode * child)
{
  ResinProfileReportNode * node;

  node = g_new (ResinProfileReportNode, 1);
  node->name = name;
  node->total_calls = total_calls;
  node->total_duration = total_duration;
  node->worst_case_duration = worst_case_duration;
  node->worst_case_info = worst_case_info;
  node->child = child;

  return node;
}

guint
resin_profiler_get_number_of_threads (ResinProfiler * self)
{
  guint result;
  GHashTable * unique_thread_id_set;

  unique_thread_id_set = g_hash_table_new (g_direct_hash, g_direct_equal);
  RESIN_PROFILER_LOCK ();
  g_hash_table_foreach (self->function_by_address,
      get_number_of_threads_foreach, unique_thread_id_set);
  RESIN_PROFILER_UNLOCK ();
  result = g_hash_table_size (unique_thread_id_set);
  g_hash_table_unref (unique_thread_id_set);

  return result;
}

ResinSample
resin_profiler_get_total_duration_of (ResinProfiler * self,
                                    guint thread_index,
                                    gpointer function_address)
{
  ResinFunctionContext * function_ctx;

  RESIN_PROFILER_LOCK ();
  function_ctx = (ResinFunctionContext *)
      g_hash_table_lookup (self->function_by_address, function_address);
  RESIN_PROFILER_UNLOCK ();

  if (function_ctx != NULL
      && (gint) thread_index < function_ctx->thread_context_count)
    return function_ctx->thread_contexts[thread_index].total_duration;
  else
    return 0;
}

ResinSample
resin_profiler_get_worst_case_duration_of (ResinProfiler * self,
                                         guint thread_index,
                                         gpointer function_address)
{
  ResinFunctionContext * function_ctx;

  RESIN_PROFILER_LOCK ();
  function_ctx = (ResinFunctionContext *)
      g_hash_table_lookup (self->function_by_address, function_address);
  RESIN_PROFILER_UNLOCK ();

  if (function_ctx != NULL
      && (gint) thread_index < function_ctx->thread_context_count)
    return function_ctx->thread_contexts[thread_index].worst_case.duration;
  else
    return 0;
}

const gchar *
resin_profiler_get_worst_case_info_of (ResinProfiler * self,
                                     guint thread_index,
                                     gpointer function_address)
{
  ResinFunctionContext * function_ctx;

  RESIN_PROFILER_LOCK ();
  function_ctx = (ResinFunctionContext *)
      g_hash_table_lookup (self->function_by_address, function_address);
  RESIN_PROFILER_UNLOCK ();

  if (function_ctx != NULL
      && (gint) thread_index < function_ctx->thread_context_count)
    return function_ctx->thread_contexts[thread_index].worst_case.info.buf;
  else
    return "";
}

static void
thread_context_register_child_timing (ResinFunctionThreadContext * parent_ctx,
                                      ResinFunctionThreadContext * child_ctx)
{
  ResinFunctionThreadContext * cur_child = parent_ctx->child_ctx;

  if (cur_child != NULL)
  {
    if (child_ctx->total_duration > cur_child->total_duration)
      parent_ctx->child_ctx = child_ctx;
  }
  else
  {
    parent_ctx->child_ctx = child_ctx;
  }
}

static void
get_number_of_threads_foreach (gpointer key,
                               gpointer value,
                               gpointer user_data)
{
  ResinFunctionContext * function_ctx = value;
  GHashTable * unique_thread_id_set = user_data;
  guint thread_count = function_ctx->thread_context_count;
  guint i;

  for (i = 0; i < thread_count; i++)
  {
    g_hash_table_insert (unique_thread_id_set,
        GUINT_TO_POINTER (function_ctx->thread_contexts[i].thread_id), NULL);
  }
}

ResinFunctionThreadContext *
resin_function_context_get_current_thread (ResinFunctionContext * function_ctx,
                                         ResinInvocationContext * context)
{
  guint32 current_thread_id;
  guint thread_count;
  guint i;
  ResinFunctionThreadContext * thread_ctx;

  current_thread_id = resin_invocation_context_get_thread_id (context);

  thread_count = g_atomic_int_get (&function_ctx->thread_context_count);
  for (i = 0; i != thread_count; i++)
  {
    thread_ctx = &function_ctx->thread_contexts[i];

    if (thread_ctx->thread_id == current_thread_id)
      return thread_ctx;
  }

  i = g_atomic_int_add (&function_ctx->thread_context_count, 1);
  g_assert (i < G_N_ELEMENTS (function_ctx->thread_contexts));
  thread_ctx = &function_ctx->thread_contexts[i];
  thread_ctx->function_ctx = function_ctx;
  thread_ctx->thread_id = current_thread_id;

  return thread_ctx;
}
