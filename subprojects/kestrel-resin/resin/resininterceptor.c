/*
 * Copyright (C) 2008-2026 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 * Copyright (C) 2008 Christian Berentsen <jc.berentsen@gmail.com>
 * Copyright (C) 2024-2025 Francesco Tamagni <mrmacete@protonmail.ch>
 * Copyright (C) 2024 Yannis Juglaret <yjuglaret@mozilla.com>
 * Copyright (C) 2026 Sam Sun <samsun@nvidia.com>
 * Copyright (C) 2026 Håvard Sørbø <havard@hsorbo.no>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#include "resininterceptor.h"

#include "resincodesegment.h"
#include "resininterceptor-priv.h"
#include "resinlibc.h"
#include "resinmemory.h"
#include "resinmetalarray.h"
#include "resinprocess-priv.h"
#include "resintls.h"
#include "resinunwindbroker-priv.h"

#include <string.h>
#ifdef HAVE_DARWIN
# include <mach/mach.h>
#endif

#if defined (HAVE_I386)
# define RESIN_INTERCEPTOR_CODE_SLICE_SIZE 512
#elif defined (HAVE_MIPS)
# define RESIN_INTERCEPTOR_CODE_SLICE_SIZE 1024
#else
# define RESIN_INTERCEPTOR_CODE_SLICE_SIZE 256
#endif

#define RESIN_INTERCEPTOR_LOCK(o) g_rec_mutex_lock (&(o)->mutex)
#define RESIN_INTERCEPTOR_UNLOCK(o) g_rec_mutex_unlock (&(o)->mutex)

#define RESIN_INTERCEPTOR_MAX_KNOWN_STACKS 8

#if defined (HAVE_I386)
# define RESIN_INTERCEPTOR_CPU_CONTEXT_SP(c) \
    ((gpointer) RESIN_CPU_CONTEXT_XSP (c))
#else
# define RESIN_INTERCEPTOR_CPU_CONTEXT_SP(c) ((gpointer) (c)->sp)
#endif

typedef struct _ResinInterceptorTransaction ResinInterceptorTransaction;
typedef struct _ResinDestroyTask ResinDestroyTask;
typedef struct _ResinUpdateTask ResinUpdateTask;
typedef struct _ListenerEntry ListenerEntry;
typedef struct _InterceptorThreadContext InterceptorThreadContext;
typedef struct _ResinInvocationStackEntry ResinInvocationStackEntry;
typedef struct _ListenerDataSlot ListenerDataSlot;
typedef struct _ListenerInvocationState ListenerInvocationState;

typedef void (* ResinUpdateTaskFunc) (ResinInterceptor * self,
    ResinFunctionContext * ctx, gpointer prologue);

struct _ResinInterceptorTransaction
{
  gboolean is_dirty;
  GQueue * pending_destroy_tasks;
  GHashTable * pending_update_tasks;

  ResinInterceptor * interceptor;
};

struct _ResinInterceptor
{
  GObject parent;

  GRecMutex mutex;

  GHashTable * function_by_address;

  ResinInterceptorBackend * backend;
  ResinCodeAllocator allocator;

  gboolean is_singleton;
  guint unwind_broker_refs;
  gboolean needs_unwind_broker;
  guint n_unwind_broker_contexts;

  ResinInterceptorOptions options;

  volatile guint selected_thread_id;

  ResinInterceptorTransaction current_transaction;
};

struct _ResinDestroyTask
{
  ResinFunctionContext * ctx;
  GDestroyNotify notify;
  gpointer data;
};

struct _ResinUpdateTask
{
  ResinFunctionContext * ctx;
  ResinUpdateTaskFunc func;
};

struct _ListenerEntry
{
  ResinInvocationListenerInterface * listener_interface;
  ResinInvocationListener * listener_instance;
  gpointer function_data;
  gboolean unignorable;
};

struct _InterceptorThreadContext
{
  ResinInvocationBackend listener_backend;
  ResinInvocationBackend replacement_backend;

  gint ignore_level;
  gint transaction_level;

  ResinInvocationStack * stack;

  ResinMemoryRange known_stacks[RESIN_INTERCEPTOR_MAX_KNOWN_STACKS];
  guint n_known_stacks;
  guint next_stack_slot;

  GArray * listener_data_slots;
};

struct _ResinInvocationStackEntry
{
  ResinFunctionContext * function_ctx;
  gpointer caller_ret_addr;
  gpointer stack_address;
  ResinAddress stack_id;
  ResinInvocationContext invocation_context;
  ResinCpuContext cpu_context;
#ifdef RESIN_CPU_CONTEXT_HAS_OUT_OF_LINE_VECTORS
  ResinX86VectorReg cpu_context_vectors[RESIN_X86_XMM_REG_COUNT];
#endif
  guint8 listener_invocation_data[RESIN_MAX_LISTENERS_PER_FUNCTION]
      [RESIN_MAX_LISTENER_DATA];
  gboolean calling_replacement;
  gboolean only_invoke_unignorable_listeners;
  gint original_system_error;
};

struct _ListenerDataSlot
{
  ResinInvocationListener * owner;
  guint8 data[RESIN_MAX_LISTENER_DATA];
};

struct _ListenerInvocationState
{
  ResinPointCut point_cut;
  ListenerEntry * entry;
  InterceptorThreadContext * interceptor_ctx;
  guint8 * invocation_data;
};

static void resin_interceptor_dispose (GObject * object);
static void resin_interceptor_finalize (GObject * object);
static void resin_interceptor_options_init (ResinInterceptorOptions * options);

static ResinReplaceReturn resin_interceptor_replace_with_type (
    ResinInterceptor * self, ResinInterceptorType type, gpointer function_address,
    gpointer replacement_function, gpointer replacement_data,
    gpointer * original_function, const ResinInterceptorOptions * options);
static void resin_interceptor_ensure_unwind_broker (ResinInterceptor * self);
static void resin_interceptor_activate_unwind_broker (ResinInterceptor * self);
static void resin_interceptor_deactivate_unwind_broker (ResinInterceptor * self);
static ResinFunctionContext * resin_interceptor_instrument (ResinInterceptor * self,
    ResinInterceptorType type, gpointer function_address,
    const ResinInterceptorOptions * instrumentation,
    ResinInstrumentationError * error);
static ResinFunctionContext * resin_interceptor_transaction_reclaim (
    ResinInterceptorTransaction * self, gpointer function_address,
    ResinInterceptorType type);
static GList * resin_interceptor_transaction_find_pending_deactivation (
    ResinInterceptorTransaction * self, gpointer function_address);
static void resin_interceptor_transaction_deactivate_now (
    ResinInterceptorTransaction * self, ResinFunctionContext * ctx);
static void resin_interceptor_transaction_cancel_deactivation (
    ResinInterceptorTransaction * self, ResinFunctionContext * ctx);
static void resin_interceptor_activate (ResinInterceptor * self,
    ResinFunctionContext * ctx, gpointer prologue);
static void resin_interceptor_deactivate (ResinInterceptor * self,
    ResinFunctionContext * ctx, gpointer prologue);

static void resin_interceptor_transaction_init (
    ResinInterceptorTransaction * transaction, ResinInterceptor * interceptor);
static void resin_interceptor_transaction_destroy (
    ResinInterceptorTransaction * transaction);
static void resin_interceptor_transaction_begin (
    ResinInterceptorTransaction * self);
static void resin_interceptor_transaction_end (ResinInterceptorTransaction * self);
static gboolean resin_interceptor_transaction_is_open_on_current_thread (void);
static void resin_interceptor_release_unwind_broker_if_unused (
    ResinInterceptor * self);
static void resin_interceptor_stop_needing_unwind_broker (ResinInterceptor * self);
static void resin_interceptor_transaction_perform_updates (
    ResinInterceptorTransaction * self);
static void resin_apply_updates (gpointer source_page, gpointer target_page,
    guint n_pages, gpointer user_data);
static void resin_interceptor_transaction_schedule_destroy (
    ResinInterceptorTransaction * self, ResinFunctionContext * ctx,
    GDestroyNotify notify, gpointer data);
static void resin_interceptor_transaction_schedule_update (
    ResinInterceptorTransaction * self, ResinFunctionContext * ctx,
    ResinUpdateTaskFunc func);

static ResinFunctionContext * resin_function_context_new (
    ResinInterceptor * interceptor, gpointer function_address,
    ResinInterceptorType type);
static void resin_function_context_finalize (ResinFunctionContext * function_ctx);
static void resin_function_context_destroy (ResinFunctionContext * function_ctx);
static void resin_function_context_discard (ResinFunctionContext * function_ctx);
static void resin_function_context_perform_destroy (
    ResinFunctionContext * function_ctx);
static gboolean resin_function_context_is_empty (
    ResinFunctionContext * function_ctx);
static void resin_function_context_add_listener (
    ResinFunctionContext * function_ctx, ResinInvocationListener * listener,
    gpointer function_data, gboolean unignorable);
static void resin_function_context_remove_listener (
    ResinFunctionContext * function_ctx, ResinInvocationListener * listener);
static void listener_entry_free (ListenerEntry * entry);
static gboolean resin_function_context_has_listener (
    ResinFunctionContext * function_ctx, ResinInvocationListener * listener);
static ListenerEntry ** resin_function_context_find_listener (
    ResinFunctionContext * function_ctx, ResinInvocationListener * listener);
static ListenerEntry ** resin_function_context_find_taken_listener_slot (
    ResinFunctionContext * function_ctx);
static void resin_function_context_fixup_cpu_context (
    ResinFunctionContext * function_ctx, ResinCpuContext * cpu_context);

static InterceptorThreadContext * get_interceptor_thread_context (void);
static void release_interceptor_thread_context (
    InterceptorThreadContext * context);
static InterceptorThreadContext * interceptor_thread_context_new (void);
static void interceptor_thread_context_destroy (
    InterceptorThreadContext * context);
static gpointer interceptor_thread_context_get_listener_data (
    InterceptorThreadContext * self, ResinInvocationListener * listener,
    gsize required_size);
static void interceptor_thread_context_forget_listener_data (
    InterceptorThreadContext * self, ResinInvocationListener * listener);
static ResinInvocationStackEntry * interceptor_thread_context_peek_current_frame (
    InterceptorThreadContext * self);
static ResinAddress interceptor_thread_context_identify_current_stack (
    InterceptorThreadContext * self);
static ResinAddress interceptor_thread_context_identify_stack (
    InterceptorThreadContext * self, gconstpointer sp);
static void interceptor_thread_context_remember_stack (
    InterceptorThreadContext * self, const ResinMemoryRange * stack);
static ResinAddress resin_stack_range_get_top (const ResinMemoryRange * range);
static ResinInvocationStackEntry * resin_invocation_stack_push (
    ResinInvocationStack * stack, ResinFunctionContext * function_ctx,
    gpointer caller_ret_addr, gpointer stack_address, ResinAddress stack_id,
    gboolean only_invoke_unignorable_listeners);
static gpointer resin_invocation_stack_pop (ResinInvocationStack * stack);
static void resin_invocation_stack_reap_unwound (ResinInvocationStack * stack,
    gpointer live_stack_address, ResinAddress stack_id);
static guint resin_invocation_stack_reap_unwound_above (
    ResinInvocationStack * stack, ResinFunctionContext * returning_ctx,
    ResinAddress stack_id);
static guint resin_invocation_stack_find_frame (ResinInvocationStack * stack,
    ResinFunctionContext * returning_ctx, ResinAddress stack_id);
static void resin_invocation_stack_entry_snapshot_cpu_context (
    ResinInvocationStackEntry * entry, const ResinCpuContext * cpu_context);
static gboolean resin_invocation_stack_entry_was_unwound_past (
    const ResinInvocationStackEntry * entry, gpointer live_stack_address);
static void resin_invocation_stack_entry_release_trampoline (
    const ResinInvocationStackEntry * entry);
static ResinInvocationStackEntry * resin_invocation_stack_peek_top_on (
    ResinInvocationStack * stack, ResinAddress stack_id);

static gpointer resin_interceptor_resolve (ResinInterceptor * self,
    gpointer address);
static gboolean resin_interceptor_has (ResinInterceptor * self,
    gpointer function_address);
static void resin_interceptor_discard_function_contexts_in_range (
    ResinInterceptor * self, const ResinMemoryRange * range);

static gpointer resin_page_address_from_pointer (gpointer ptr);
static gint resin_page_address_compare (gconstpointer * a, gconstpointer * b);

/**
 * ResinInterceptor:
 *
 * Intercepts execution through inline hooking.
 *
 * Three complementary mechanisms are offered:
 *
 * - *Attaching* a [iface@Resin.InvocationListener] to a function, to be notified
 *   right before it is entered and right after it returns, while leaving the
 *   original function in place. This is the classic enter/leave hook.
 * - *Probing* a single point in the code with a listener that implements only
 *   `on_enter`, typically one from [func@Resin.make_probe_listener]. Because the
 *   target is an arbitrary address rather than a function entry, a probe can be
 *   placed in the middle of a function to observe execution reaching a specific
 *   instruction. A call listener given a %NULL `on_leave` is not equivalent: it
 *   still traps the return and counts toward
 *   [method@Resin.InvocationContext.get_depth].
 * - *Replacing* a function outright with your own implementation. Your
 *   replacement can still reach the original by calling the function's own
 *   address: the interceptor routes such a call to the original instead of
 *   recursing back into the replacement. (The lighter
 *   [method@Resin.Interceptor.replace_fast] instead hands you a dedicated
 *   pointer for this.)
 *
 * A batch of changes can be grouped into a transaction so that they are
 * activated together, which is faster; see
 * [method@Resin.Interceptor.begin_transaction].
 *
 * ## Attaching a listener
 *
 * ```c
 * static void on_enter (ResinInvocationContext * ic, gpointer user_data);
 * static void on_leave (ResinInvocationContext * ic, gpointer user_data);
 *
 * void
 * instrument (void)
 * {
 *   g_autoptr(ResinInterceptor) interceptor = resin_interceptor_obtain ();
 *   ResinInvocationListener * listener =
 *       resin_make_call_listener (on_enter, on_leave, NULL, NULL);
 *
 *   resin_interceptor_begin_transaction (interceptor);
 *   resin_interceptor_attach (interceptor,
 *       GSIZE_TO_POINTER (resin_module_find_global_export_by_name ("open")),
 *       listener, NULL);
 *   resin_interceptor_end_transaction (interceptor);
 * }
 * ```
 *
 * ## Replacing a function
 *
 * ```c
 * static int (* libc_open) (const char * path, int oflag, ...);
 *
 * static int
 * replacement_open (const char * path, int oflag, ...)
 * {
 *   g_printerr ("open(\"%s\")\n", path);
 *   return libc_open (path, oflag); // reaches the original
 * }
 *
 * void
 * instrument (void)
 * {
 *   g_autoptr(ResinInterceptor) interceptor = resin_interceptor_obtain ();
 *
 *   libc_open = GSIZE_TO_POINTER (
 *       resin_module_find_global_export_by_name ("open"));
 *
 *   resin_interceptor_replace (interceptor, libc_open, replacement_open,
 *       NULL, NULL);
 * }
 * ```
 *
 * ## Ahead-of-time instrumentation
 *
 * Inline hooking normally rewrites code at runtime, but some platforms forbid
 * that: where code signing is strictly enforced (e.g. iOS), executable pages
 * cannot be patched on the fly. For these, trampolines can be *grafted* into a
 * Mach-O binary ahead of time with [class@Resin.DarwinGrafter] — exposed as the
 * `resin-graft` command-line tool — which reserves a trampoline at each code
 * offset you intend to hook.
 *
 * At runtime [method@Resin.Interceptor.attach] and
 * [method@Resin.Interceptor.replace] then claim the matching grafted trampoline
 * instead of patching code, so interception works without writable code. If a
 * target has no grafted trampoline while code signing requires one, the attach
 * or replace fails with `RESIN_ATTACH_POLICY_VIOLATION` /
 * `RESIN_REPLACE_POLICY_VIOLATION`.
 */

/**
 * ResinInterceptorScenario:
 * @RESIN_INTERCEPTOR_SCENARIO_DEFAULT: use the interceptor's configured default
 * @RESIN_INTERCEPTOR_SCENARIO_ONLINE: other threads may be executing the target
 *   code, so it must be instrumented conservatively
 * @RESIN_INTERCEPTOR_SCENARIO_OFFLINE: the target is quiescent, allowing more
 *   aggressive rewriting
 *
 * Whether other threads may be running the code being instrumented. When the
 * target is known to be quiescent — for example a process freshly created with
 * `spawn()` whose main thread is still suspended before `main()` —
 * %RESIN_INTERCEPTOR_SCENARIO_OFFLINE lets it rewrite more freely, e.g.
 * overwriting past a `CALL` since no other thread can already be inside the
 * call waiting to return. %RESIN_INTERCEPTOR_SCENARIO_ONLINE is the safe choice
 * for live processes where such concurrency is possible.
 */

G_DEFINE_TYPE (ResinInterceptor, resin_interceptor, G_TYPE_OBJECT)

static GMutex _resin_interceptor_lock;
static GCond _resin_interceptor_cond;
static GWeakRef _the_interceptor;
static ResinInterceptor * _the_undisposed_interceptor = NULL;

static ResinSpinlock resin_interceptor_thread_context_lock = RESIN_SPINLOCK_INIT;
static GHashTable * resin_interceptor_thread_contexts;
static GPrivate resin_interceptor_context_private =
    G_PRIVATE_INIT ((GDestroyNotify) release_interceptor_thread_context);
static ResinTlsKey resin_interceptor_guard_key;

static ResinInvocationStack _resin_interceptor_empty_stack = { NULL, 0 };

static void
resin_interceptor_class_init (ResinInterceptorClass * klass)
{
  GObjectClass * object_class = G_OBJECT_CLASS (klass);

  object_class->dispose = resin_interceptor_dispose;
  object_class->finalize = resin_interceptor_finalize;
}

void
_resin_interceptor_init (void)
{
  resin_interceptor_thread_contexts = g_hash_table_new_full (NULL, NULL,
      (GDestroyNotify) interceptor_thread_context_destroy, NULL);

  resin_interceptor_guard_key = resin_tls_key_new ();
}

void
_resin_interceptor_deinit (void)
{
  resin_tls_key_free (resin_interceptor_guard_key);

  g_hash_table_unref (resin_interceptor_thread_contexts);
  resin_interceptor_thread_contexts = NULL;
}

static void
resin_interceptor_init (ResinInterceptor * self)
{
  g_rec_mutex_init (&self->mutex);

  self->function_by_address = g_hash_table_new_full (NULL, NULL, NULL,
      (GDestroyNotify) resin_function_context_destroy);

  resin_code_allocator_init (&self->allocator, RESIN_INTERCEPTOR_CODE_SLICE_SIZE);

  resin_interceptor_options_init (&self->options);

  resin_interceptor_transaction_init (&self->current_transaction, self);
}

static void
resin_interceptor_dispose (GObject * object)
{
  ResinInterceptor * self = RESIN_INTERCEPTOR (object);
  gboolean was_singleton;

  g_mutex_lock (&_resin_interceptor_lock);
  was_singleton = _the_undisposed_interceptor == self;
  g_mutex_unlock (&_resin_interceptor_lock);

  RESIN_INTERCEPTOR_LOCK (self);

  if (self->needs_unwind_broker)
    resin_interceptor_stop_needing_unwind_broker (self);

  resin_interceptor_transaction_begin (&self->current_transaction);
  self->current_transaction.is_dirty = TRUE;

  g_hash_table_remove_all (self->function_by_address);

  resin_interceptor_transaction_end (&self->current_transaction);
  RESIN_INTERCEPTOR_UNLOCK (self);

  if (was_singleton)
  {
    g_mutex_lock (&_resin_interceptor_lock);
    _the_undisposed_interceptor = NULL;
    g_cond_broadcast (&_resin_interceptor_cond);
    g_mutex_unlock (&_resin_interceptor_lock);
  }

  G_OBJECT_CLASS (resin_interceptor_parent_class)->dispose (object);
}

static void
resin_interceptor_finalize (GObject * object)
{
  ResinInterceptor * self = RESIN_INTERCEPTOR (object);

  resin_interceptor_transaction_destroy (&self->current_transaction);

  if (self->backend != NULL)
    _resin_interceptor_backend_destroy (self->backend);

  g_rec_mutex_clear (&self->mutex);

  g_hash_table_unref (self->function_by_address);

  resin_code_allocator_free (&self->allocator);

  G_OBJECT_CLASS (resin_interceptor_parent_class)->finalize (object);
}

/**
 * resin_interceptor_obtain:
 *
 * Obtains the interceptor singleton.
 *
 * Returns: (transfer full): the interceptor
 */
ResinInterceptor *
resin_interceptor_obtain (void)
{
  ResinInterceptor * interceptor;

  g_mutex_lock (&_resin_interceptor_lock);

  interceptor = g_weak_ref_get (&_the_interceptor);
  if (interceptor == NULL)
  {
    while (_the_undisposed_interceptor != NULL)
      g_cond_wait (&_resin_interceptor_cond, &_resin_interceptor_lock);

    interceptor = g_weak_ref_get (&_the_interceptor);
  }

  if (interceptor == NULL)
  {
    interceptor = g_object_new (RESIN_TYPE_INTERCEPTOR, NULL);
    interceptor->is_singleton = TRUE;
    g_weak_ref_set (&_the_interceptor, interceptor);
    _the_undisposed_interceptor = interceptor;
  }

  g_mutex_unlock (&_resin_interceptor_lock);

  return interceptor;
}

/**
 * resin_interceptor_set_default_options:
 * @self: the interceptor
 * @options: (not nullable): the options to use as defaults
 *
 * Sets the instrumentation options applied when a subsequent attach or replace
 * is given no options of its own.
 */
void
resin_interceptor_set_default_options (ResinInterceptor * self,
                                     const ResinInterceptorOptions * options)
{
  ResinInterceptorOptions * defaults = &self->options;

  *defaults = *options;

  if (defaults->scenario == RESIN_INTERCEPTOR_SCENARIO_DEFAULT)
    defaults->scenario = RESIN_INTERCEPTOR_SCENARIO_ONLINE;
  if (defaults->relocation_policy == RESIN_RELOCATION_DEFAULT)
    defaults->relocation_policy = RESIN_RELOCATION_CHECKED;
}

/**
 * resin_interceptor_attach:
 * @self: the interceptor
 * @target: (not nullable): address to intercept
 * @listener: (transfer none): listener notified on enter and leave
 * @options: (nullable): attach options, or %NULL for the defaults
 *
 * Attaches @listener so that it is notified right before @target is entered and
 * right after it returns. The same listener may be attached to any number of
 * addresses, and multiple listeners may be attached to the same address. The
 * original code is left in place.
 *
 * @target need not be a function entry: a listener that implements
 * only `on_enter` acts as a probe and may be placed at an arbitrary
 * instruction to observe execution reaching that point.
 *
 * The change takes effect immediately unless the calling thread has a
 * transaction open.
 *
 * Returns: %RESIN_ATTACH_OK on success, or another [enum@Resin.AttachReturn]
 *   describing why the function could not be instrumented
 */
ResinAttachReturn
resin_interceptor_attach (ResinInterceptor * self,
                        gpointer target,
                        ResinInvocationListener * listener,
                        const ResinAttachOptions * options)
{
  ResinAttachReturn result = RESIN_ATTACH_OK;
  ResinAttachOptions default_options = { 0, };
  ResinFunctionContext * function_ctx;
  ResinInstrumentationError error;

  if (options == NULL)
    options = &default_options;

  resin_interceptor_ensure_unwind_broker (self);

  resin_interceptor_ignore_current_thread (self);
  RESIN_INTERCEPTOR_LOCK (self);
  resin_interceptor_transaction_begin (&self->current_transaction);
  self->current_transaction.is_dirty = TRUE;

  target = resin_interceptor_resolve (self, target);

  function_ctx = resin_interceptor_instrument (self, RESIN_INTERCEPTOR_TYPE_DEFAULT,
      target, &options->instrumentation, &error);

  if (function_ctx == NULL)
    goto instrumentation_error;

  if (resin_function_context_has_listener (function_ctx, listener))
    goto already_attached;

  resin_function_context_add_listener (function_ctx, listener,
      options->listener_function_data,
      options->ignorability == RESIN_INVOCATION_UNIGNORABLE);

  goto beach;

instrumentation_error:
  {
    switch (error)
    {
      case RESIN_INSTRUMENTATION_ERROR_INVALID_INSTRUCTION:
        result = RESIN_ATTACH_INVALID_INSTRUCTION;
        break;
      case RESIN_INSTRUMENTATION_ERROR_WRONG_SIGNATURE:
        result = RESIN_ATTACH_WRONG_SIGNATURE;
        break;
      case RESIN_INSTRUMENTATION_ERROR_POLICY_VIOLATION:
        result = RESIN_ATTACH_POLICY_VIOLATION;
        break;
      case RESIN_INSTRUMENTATION_ERROR_WRONG_TYPE:
        result = RESIN_ATTACH_WRONG_TYPE;
        break;
      default:
        g_assert_not_reached ();
    }
    goto beach;
  }
already_attached:
  {
    result = RESIN_ATTACH_ALREADY_ATTACHED;
    goto beach;
  }
beach:
  {
    resin_interceptor_transaction_end (&self->current_transaction);
    RESIN_INTERCEPTOR_UNLOCK (self);
    resin_interceptor_unignore_current_thread (self);

    return result;
  }
}

/**
 * resin_interceptor_detach:
 * @self: the interceptor
 * @listener: (transfer none): the listener to detach
 *
 * Detaches @listener from every function it is currently attached to, undoing
 * any [method@Resin.Interceptor.attach] calls made with it. Functions left
 * without any listeners or replacement are restored to their original state.
 *
 * The change takes effect immediately unless the calling thread has a
 * transaction open.
 */
void
resin_interceptor_detach (ResinInterceptor * self,
                        ResinInvocationListener * listener)
{
  GHashTableIter iter;
  gpointer key, value;

  resin_interceptor_ignore_current_thread (self);
  RESIN_INTERCEPTOR_LOCK (self);
  resin_interceptor_transaction_begin (&self->current_transaction);
  self->current_transaction.is_dirty = TRUE;

  g_hash_table_iter_init (&iter, self->function_by_address);
  while (g_hash_table_iter_next (&iter, NULL, &value))
  {
    ResinFunctionContext * function_ctx = value;

    if (resin_function_context_has_listener (function_ctx, listener))
    {
      resin_function_context_remove_listener (function_ctx, listener);

      resin_interceptor_transaction_schedule_destroy (&self->current_transaction,
          function_ctx, g_object_unref, g_object_ref (listener));

      if (resin_function_context_is_empty (function_ctx))
      {
        g_hash_table_iter_remove (&iter);
      }
    }
  }

  resin_spinlock_acquire (&resin_interceptor_thread_context_lock);
  g_hash_table_iter_init (&iter, resin_interceptor_thread_contexts);
  while (g_hash_table_iter_next (&iter, &key, NULL))
  {
    InterceptorThreadContext * thread_ctx = key;

    interceptor_thread_context_forget_listener_data (thread_ctx, listener);
  }
  resin_spinlock_release (&resin_interceptor_thread_context_lock);

  resin_interceptor_transaction_end (&self->current_transaction);
  RESIN_INTERCEPTOR_UNLOCK (self);
  resin_interceptor_unignore_current_thread (self);
}

/**
 * resin_interceptor_replace:
 * @self: the interceptor
 * @function_address: (not nullable): address of the function to replace
 * @replacement_function: (not nullable): address of the replacement
 * @original_function: (out) (optional) (nullable): return location for a
 *   pointer through which the original function can be called, or %NULL
 * @options: (nullable): replace options, or %NULL for the defaults
 *
 * Replaces @function_address with @replacement_function, so that any call to
 * it ends up in the replacement instead. The replacement can still reach the
 * original by calling @function_address itself — the interceptor routes that
 * call to the original rather than recursing — or through @original_function
 * if a pointer is more convenient.
 *
 * Undo with [method@Resin.Interceptor.revert]. The change takes effect
 * immediately unless the calling thread has a transaction open.
 *
 * Returns: %RESIN_REPLACE_OK on success, or another [enum@Resin.ReplaceReturn]
 *   describing why the function could not be instrumented
 */
ResinReplaceReturn
resin_interceptor_replace (ResinInterceptor * self,
                         gpointer function_address,
                         gpointer replacement_function,
                         gpointer * original_function,
                         const ResinReplaceOptions * options)
{
  ResinReplaceOptions default_options = { 0, };

  if (options == NULL)
    options = &default_options;

  return resin_interceptor_replace_with_type (self, RESIN_INTERCEPTOR_TYPE_DEFAULT,
      function_address, replacement_function, options->replacement_data,
      original_function, &options->instrumentation);
}

/**
 * resin_interceptor_replace_fast:
 * @self: the interceptor
 * @function_address: (not nullable): address of the function to replace
 * @replacement_function: (not nullable): address of the replacement
 * @original_function: (out) (optional) (nullable): return location for a
 *   pointer through which the original function can still be called, or %NULL
 * @options: (nullable): instrumentation options, or %NULL for the defaults
 *
 * Like [method@Resin.Interceptor.replace], but trades flexibility for speed by
 * patching @function_address to branch straight to @replacement_function with
 * no trampoline in between. A trampoline is only involved if you ask for
 * @original_function, which you must use to reach the original — unlike
 * [method@Resin.Interceptor.replace], calling @function_address again would just
 * re-enter the replacement. A target replaced this way cannot also be attached
 * to; use [method@Resin.Interceptor.replace] if you need that.
 *
 * Prefer this when the hook is on a hot path and the extra machinery of the
 * default replacement is not needed.
 *
 * Returns: %RESIN_REPLACE_OK on success, or another [enum@Resin.ReplaceReturn]
 *   describing why the function could not be instrumented
 */
ResinReplaceReturn
resin_interceptor_replace_fast (ResinInterceptor * self,
                              gpointer function_address,
                              gpointer replacement_function,
                              gpointer * original_function,
                              const ResinInterceptorOptions * options)
{
  ResinInterceptorOptions default_options = { 0, };

  if (options == NULL)
    options = &default_options;

  return resin_interceptor_replace_with_type (self, RESIN_INTERCEPTOR_TYPE_FAST,
      function_address, replacement_function, NULL,
      original_function, options);
}

static ResinReplaceReturn
resin_interceptor_replace_with_type (ResinInterceptor * self,
                                   ResinInterceptorType type,
                                   gpointer function_address,
                                   gpointer replacement_function,
                                   gpointer replacement_data,
                                   gpointer * original_function,
                                   const ResinInterceptorOptions * options)
{
  ResinReplaceReturn result = RESIN_REPLACE_OK;
  ResinFunctionContext * function_ctx;
  ResinInstrumentationError error;

  resin_interceptor_ensure_unwind_broker (self);

  RESIN_INTERCEPTOR_LOCK (self);
  resin_interceptor_transaction_begin (&self->current_transaction);
  self->current_transaction.is_dirty = TRUE;

  function_address = resin_interceptor_resolve (self, function_address);

  function_ctx = resin_interceptor_instrument (self, type, function_address,
      options, &error);

  if (function_ctx == NULL)
    goto instrumentation_error;

  if (function_ctx->replacement_function != NULL)
    goto already_replaced;

  function_ctx->replacement_data = replacement_data;
  function_ctx->replacement_function = replacement_function;

  if (original_function != NULL)
    *original_function = function_ctx->on_invoke_trampoline;

  goto beach;

instrumentation_error:
  {
    switch (error)
    {
      case RESIN_INSTRUMENTATION_ERROR_INVALID_INSTRUCTION:
        result = RESIN_REPLACE_INVALID_INSTRUCTION;
        break;
      case RESIN_INSTRUMENTATION_ERROR_WRONG_SIGNATURE:
        result = RESIN_REPLACE_WRONG_SIGNATURE;
        break;
      case RESIN_INSTRUMENTATION_ERROR_POLICY_VIOLATION:
        result = RESIN_REPLACE_POLICY_VIOLATION;
        break;
      case RESIN_INSTRUMENTATION_ERROR_WRONG_TYPE:
        result = RESIN_REPLACE_WRONG_TYPE;
        break;
      default:
        g_assert_not_reached ();
    }
    goto beach;
  }
already_replaced:
  {
    result = RESIN_REPLACE_ALREADY_REPLACED;
    goto beach;
  }
beach:
  {
    resin_interceptor_transaction_end (&self->current_transaction);
    RESIN_INTERCEPTOR_UNLOCK (self);

    return result;
  }
}

static void
resin_interceptor_ensure_unwind_broker (ResinInterceptor * self)
{
  if (!self->is_singleton)
    return;

  RESIN_INTERCEPTOR_LOCK (self);

  if (!self->needs_unwind_broker)
  {
    self->needs_unwind_broker = TRUE;
    _resin_interceptor_retain_unwind_broker (self);
  }

  RESIN_INTERCEPTOR_UNLOCK (self);
}

void
_resin_interceptor_retain_unwind_broker (ResinInterceptor * self)
{
  RESIN_INTERCEPTOR_LOCK (self);

  if (self->unwind_broker_refs++ == 0)
    resin_interceptor_activate_unwind_broker (self);

  RESIN_INTERCEPTOR_UNLOCK (self);
}

void
_resin_interceptor_release_unwind_broker (ResinInterceptor * self)
{
  RESIN_INTERCEPTOR_LOCK (self);

  if (--self->unwind_broker_refs == 0)
    resin_interceptor_deactivate_unwind_broker (self);

  RESIN_INTERCEPTOR_UNLOCK (self);
}

static void
resin_interceptor_activate_unwind_broker (ResinInterceptor * self)
{
#ifndef G_OS_NONE
  ResinInterceptorOptions user_defaults;
  guint n_contexts_before;

  user_defaults = self->options;
  resin_interceptor_options_init (&self->options);
  n_contexts_before = g_hash_table_size (self->function_by_address);

  _resin_unwind_broker_backend_activate (self);

  self->n_unwind_broker_contexts =
      g_hash_table_size (self->function_by_address) - n_contexts_before;
  self->options = user_defaults;
#endif
}

static void
resin_interceptor_deactivate_unwind_broker (ResinInterceptor * self)
{
#ifndef G_OS_NONE
  _resin_unwind_broker_backend_deactivate ();

  self->n_unwind_broker_contexts = 0;
#endif
}

static void
resin_interceptor_options_init (ResinInterceptorOptions * options)
{
  static const ResinInterceptorOptions no_options = { 0, };

  *options = no_options;
  options->scenario = RESIN_INTERCEPTOR_SCENARIO_ONLINE;
  options->relocation_policy = RESIN_RELOCATION_CHECKED;
}

/**
 * resin_interceptor_revert:
 * @self: the interceptor
 * @target: (not nullable): address of the function to revert
 *
 * Reverts a previous [method@Resin.Interceptor.replace] of @target, restoring the
 * original function. Has no effect if the function was not replaced.
 *
 * The change takes effect immediately unless the calling thread has a
 * transaction open.
 */
void
resin_interceptor_revert (ResinInterceptor * self,
                        gpointer target)
{
  ResinFunctionContext * function_ctx;

  RESIN_INTERCEPTOR_LOCK (self);
  resin_interceptor_transaction_begin (&self->current_transaction);
  self->current_transaction.is_dirty = TRUE;

  target = resin_interceptor_resolve (self, target);

  function_ctx = (ResinFunctionContext *) g_hash_table_lookup (
      self->function_by_address, target);
  if (function_ctx == NULL)
    goto beach;

  function_ctx->replacement_function = NULL;
  function_ctx->replacement_data = NULL;

  if (resin_function_context_is_empty (function_ctx))
  {
    g_hash_table_remove (self->function_by_address, target);
  }

beach:
  resin_interceptor_transaction_end (&self->current_transaction);
  RESIN_INTERCEPTOR_UNLOCK (self);
}

/**
 * resin_interceptor_begin_transaction:
 * @self: the interceptor
 *
 * Begins a transaction on the calling thread, deferring activation of any
 * attach, replace and revert operations until the matching
 * [method@Resin.Interceptor.end_transaction]. Batching changes this way is
 * faster. Transactions nest per thread; only ending the outermost one applies
 * the changes. A transaction does not hold back other threads: when one of
 * them ends its outermost transaction, or makes a change outside of one,
 * everything pending is applied, including changes made inside this one.
 */
void
resin_interceptor_begin_transaction (ResinInterceptor * self)
{
  RESIN_INTERCEPTOR_LOCK (self);
  resin_interceptor_transaction_begin (&self->current_transaction);
  RESIN_INTERCEPTOR_UNLOCK (self);
}

/**
 * resin_interceptor_end_transaction:
 * @self: the interceptor
 *
 * Ends a transaction started with [method@Resin.Interceptor.begin_transaction]
 * on the calling thread. Ending the calling thread's outermost transaction
 * activates all pending changes, including those made by other threads that
 * are still inside their own transactions.
 */
void
resin_interceptor_end_transaction (ResinInterceptor * self)
{
  RESIN_INTERCEPTOR_LOCK (self);
  resin_interceptor_transaction_end (&self->current_transaction);
  RESIN_INTERCEPTOR_UNLOCK (self);
}

/**
 * resin_interceptor_flush:
 * @self: the interceptor
 *
 * Completes any teardown still pending from earlier detaches and reverts. When
 * a listener is detached or a replacement reverted the hook stops firing
 * immediately, but the memory backing its instrumentation can only be released
 * once no thread is left executing inside it, so that step is deferred. Call
 * this to force a pass and learn whether it finished. Does nothing while the
 * calling thread has a transaction open.
 *
 * Returns: %TRUE if no teardown remains pending, %FALSE if some instrumented
 *   code may still be executing
 */
gboolean
resin_interceptor_flush (ResinInterceptor * self)
{
  gboolean flushed = FALSE;

  RESIN_INTERCEPTOR_LOCK (self);

  if (!resin_interceptor_transaction_is_open_on_current_thread ())
  {
    resin_interceptor_transaction_begin (&self->current_transaction);
    resin_interceptor_transaction_end (&self->current_transaction);

    flushed =
        g_queue_is_empty (self->current_transaction.pending_destroy_tasks);
  }

  RESIN_INTERCEPTOR_UNLOCK (self);

  return flushed;
}

/**
 * resin_interceptor_flush_function:
 * @self: the interceptor
 * @function_address: (not nullable): address of the function of interest
 *
 * Like [method@Resin.Interceptor.flush], but reports specifically whether the
 * instrumentation for @function_address is no longer in use, so its memory can
 * be reclaimed.
 *
 * Returns: %TRUE if @function_address has no pending teardown left
 */
gboolean
resin_interceptor_flush_function (ResinInterceptor * self,
                                gconstpointer function_address)
{
  gboolean flushed = TRUE;

  RESIN_INTERCEPTOR_LOCK (self);

  if (!resin_interceptor_transaction_is_open_on_current_thread ())
  {
    gpointer target;
    GList * cur;

    resin_interceptor_transaction_begin (&self->current_transaction);
    resin_interceptor_transaction_end (&self->current_transaction);

    target = resin_interceptor_resolve (self, (gpointer) function_address);

    for (cur = self->current_transaction.pending_destroy_tasks->head;
        cur != NULL;
        cur = cur->next)
    {
      ResinDestroyTask * task = cur->data;

      if (task->ctx->function_address == target)
      {
        flushed = FALSE;
        break;
      }
    }
  }
  else
  {
    flushed = FALSE;
  }

  RESIN_INTERCEPTOR_UNLOCK (self);

  return flushed;
}

/**
 * resin_interceptor_flush_listener:
 * @self: the interceptor
 * @listener: (transfer none): the listener of interest
 *
 * Like [method@Resin.Interceptor.flush], but reports specifically whether
 * @listener is no longer referenced by any in-flight invocation, so it is safe
 * to release.
 *
 * Returns: %TRUE if @listener has no pending teardown left
 */
gboolean
resin_interceptor_flush_listener (ResinInterceptor * self,
                                ResinInvocationListener * listener)
{
  gboolean flushed = TRUE;

  RESIN_INTERCEPTOR_LOCK (self);

  if (!resin_interceptor_transaction_is_open_on_current_thread ())
  {
    GList * cur;

    resin_interceptor_transaction_begin (&self->current_transaction);
    resin_interceptor_transaction_end (&self->current_transaction);

    for (cur = self->current_transaction.pending_destroy_tasks->head;
        cur != NULL;
        cur = cur->next)
    {
      ResinDestroyTask * task = cur->data;

      if (task->data == listener)
      {
        flushed = FALSE;
        break;
      }
    }
  }
  else
  {
    flushed = FALSE;
  }

  RESIN_INTERCEPTOR_UNLOCK (self);

  return flushed;
}

/**
 * resin_interceptor_get_current_invocation:
 *
 * Returns the current invocation context.
 *
 * Returns: (transfer none) (nullable): the invocation context, or
 *   %NULL if not in an intercepted call
 */
ResinInvocationContext *
resin_interceptor_get_current_invocation (void)
{
  InterceptorThreadContext * interceptor_ctx;
  ResinInvocationStackEntry * entry;

  interceptor_ctx = get_interceptor_thread_context ();
  entry = interceptor_thread_context_peek_current_frame (interceptor_ctx);
  if (entry == NULL)
    return NULL;

  return &entry->invocation_context;
}

/**
 * resin_interceptor_get_live_replacement_invocation:
 * @replacement_function: the replacement function
 *
 * Returns the invocation context for the given replacement
 * function, if currently active.
 *
 * Returns: (transfer none) (nullable): the invocation context, or
 *   %NULL if not in the specified replacement
 */
ResinInvocationContext *
resin_interceptor_get_live_replacement_invocation (gpointer replacement_function)
{
  InterceptorThreadContext * interceptor_ctx;
  ResinInvocationStackEntry * entry;

  interceptor_ctx = get_interceptor_thread_context ();
  entry = interceptor_thread_context_peek_current_frame (interceptor_ctx);
  if (entry == NULL)
    return NULL;
  if (!entry->calling_replacement)
    return NULL;
  if (replacement_function != entry->function_ctx->replacement_function)
    return NULL;

  return &entry->invocation_context;
}

/**
 * resin_interceptor_get_current_stack:
 *
 * Returns the invocation stack for the current thread.
 *
 * Returns: (transfer none): the invocation stack
 */
ResinInvocationStack *
resin_interceptor_get_current_stack (void)
{
  InterceptorThreadContext * context;

  context = g_private_get (&resin_interceptor_context_private);
  if (context == NULL)
    return &_resin_interceptor_empty_stack;

  return context->stack;
}

/**
 * resin_interceptor_ignore_current_thread:
 * @self: the interceptor
 *
 * Temporarily stops the calling thread's calls into hooked code from
 * triggering listeners. The typical use is to bracket work done internally by
 * an injected payload — for example its own worker threads — so that a user's
 * hooks observe only the target process's activity, not the payload's own
 * calls into the functions it has hooked.
 *
 * Listeners marked unignorable still fire (see
 * [enum@Resin.InvocationIgnorability]). Note that re-entrancy from within a
 * listener's own `on_enter`/`on_leave` is already prevented automatically, so
 * this is not needed for that.
 *
 * Nestable, and balanced by [method@Resin.Interceptor.unignore_current_thread].
 */
void
resin_interceptor_ignore_current_thread (ResinInterceptor * self)
{
  InterceptorThreadContext * interceptor_ctx;

  interceptor_ctx = get_interceptor_thread_context ();
  interceptor_ctx->ignore_level++;
}

/**
 * resin_interceptor_unignore_current_thread:
 * @self: the interceptor
 *
 * Undoes one [method@Resin.Interceptor.ignore_current_thread] on the calling
 * thread.
 */
void
resin_interceptor_unignore_current_thread (ResinInterceptor * self)
{
  InterceptorThreadContext * interceptor_ctx;

  interceptor_ctx = get_interceptor_thread_context ();
  interceptor_ctx->ignore_level--;
}

/**
 * resin_interceptor_maybe_unignore_current_thread:
 * @self: the interceptor
 *
 * Undoes one [method@Resin.Interceptor.ignore_current_thread], but only if the
 * calling thread is currently being ignored.
 *
 * Returns: %TRUE if the thread was being ignored and is now one level less so
 */
gboolean
resin_interceptor_maybe_unignore_current_thread (ResinInterceptor * self)
{
  InterceptorThreadContext * interceptor_ctx;

  interceptor_ctx = get_interceptor_thread_context ();
  if (interceptor_ctx->ignore_level <= 0)
    return FALSE;

  interceptor_ctx->ignore_level--;
  return TRUE;
}

/**
 * resin_interceptor_ignore_other_threads:
 * @self: the interceptor
 *
 * Restricts interception to the calling thread: invocations on all other
 * threads stop triggering listeners until
 * [method@Resin.Interceptor.unignore_other_threads] is called.
 */
void
resin_interceptor_ignore_other_threads (ResinInterceptor * self)
{
  self->selected_thread_id = resin_process_get_current_thread_id ();
}

/**
 * resin_interceptor_unignore_other_threads:
 * @self: the interceptor
 *
 * Lifts a previous [method@Resin.Interceptor.ignore_other_threads], resuming
 * interception on all threads. Must be called from the same thread that
 * ignored the others.
 */
void
resin_interceptor_unignore_other_threads (ResinInterceptor * self)
{
  g_assert (self->selected_thread_id == resin_process_get_current_thread_id ());
  self->selected_thread_id = 0;
}

/**
 * resin_invocation_stack_translate:
 * @self: the invocation stack
 * @return_address: a potentially hijacked return address
 *
 * Translates @return_address back to its real value. While a listener is
 * active the interceptor temporarily replaces on-stack return addresses with
 * its own trampoline; this resolves such an address to the caller's true
 * return address, leaving any unrelated address unchanged.
 *
 * Returns: the real return address
 */
gpointer
resin_invocation_stack_translate (ResinInvocationStack * self,
                                gpointer return_address)
{
  guint i;

  for (i = 0; i != self->len; i++)
  {
    ResinInvocationStackEntry * entry;

    entry = &g_array_index (self, ResinInvocationStackEntry, i);
    if (entry->function_ctx->on_leave_trampoline == return_address)
      return entry->caller_ret_addr;
  }

  return return_address;
}

/**
 * resin_interceptor_save:
 * @state: (out): return location for the saved state
 *
 * Records the calling thread's current invocation depth into @state, to be
 * restored later with [func@Resin.Interceptor.restore]. Use this around a
 * non-local exit such as a `longjmp()` that would otherwise skip the
 * bookkeeping the interceptor does as intercepted calls return.
 */
void
resin_interceptor_save (ResinInvocationState * state)
{
  *state = resin_interceptor_get_current_stack ()->len;
}

/**
 * resin_interceptor_restore:
 * @state: (in): the state previously saved with [func@Resin.Interceptor.save]
 *
 * Unwinds the calling thread's invocation stack back to the depth recorded in
 * @state, releasing any entries skipped by a non-local exit.
 */
void
resin_interceptor_restore (ResinInvocationState * state)
{
  ResinInvocationStack * stack;
  guint old_depth, new_depth, i;

  stack = resin_interceptor_get_current_stack ();

  old_depth = *state;
  new_depth = stack->len;
  if (new_depth == old_depth)
    return;

  for (i = old_depth; i != new_depth; i++)
  {
    ResinInvocationStackEntry * entry;

    entry = &g_array_index (stack, ResinInvocationStackEntry, i);

    g_atomic_int_dec_and_test (&entry->function_ctx->trampoline_usage_counter);
  }

  g_array_set_size (stack, old_depth);
}

/**
 * resin_interceptor_with_lock_held:
 * @self: the interceptor
 * @func: (scope call): function to call while holding the lock
 * @user_data: data to pass to @func
 *
 * Calls @func while holding the interceptor lock.
 */
void
resin_interceptor_with_lock_held (ResinInterceptor * self,
                                ResinInterceptorLockedFunc func,
                                gpointer user_data)
{
  RESIN_INTERCEPTOR_LOCK (self);
  func (user_data);
  RESIN_INTERCEPTOR_UNLOCK (self);
}

/**
 * resin_interceptor_is_locked:
 * @self: the interceptor
 *
 * Checks whether the interceptor lock is currently held, e.g. to decide
 * whether it is safe to make changes from a signal handler.
 *
 * Returns: %TRUE if the lock is held
 */
gboolean
resin_interceptor_is_locked (ResinInterceptor * self)
{
  if (!g_rec_mutex_trylock (&self->mutex))
    return TRUE;

  RESIN_INTERCEPTOR_UNLOCK (self);
  return FALSE;
}

/**
 * resin_interceptor_detect_hook_size: (skip)
 * @code: code address to analyze
 * @capstone: Capstone handle
 * @insn: Capstone instruction
 *
 * Detects the minimum hook size needed at the given code address.
 *
 * Returns: the hook size in bytes
 */
gsize
resin_interceptor_detect_hook_size (gconstpointer code,
                                  csh capstone,
                                  cs_insn * insn)
{
  return _resin_interceptor_backend_detect_hook_size (code, capstone, insn);
}

void
_resin_interceptor_forget_all_hooks_in_range (const ResinMemoryRange * range)
{
  ResinInterceptor * interceptor;

  interceptor = g_weak_ref_get (&_the_interceptor);
  if (interceptor == NULL)
    return;

  resin_interceptor_discard_function_contexts_in_range (interceptor, range);

  g_object_unref (interceptor);
}

static void
resin_interceptor_discard_function_contexts_in_range (
    ResinInterceptor * self,
    const ResinMemoryRange * range)
{
  GHashTableIter iter;
  gpointer value;

  RESIN_INTERCEPTOR_LOCK (self);
  resin_interceptor_transaction_begin (&self->current_transaction);

  g_hash_table_iter_init (&iter, self->function_by_address);
  while (g_hash_table_iter_next (&iter, NULL, &value))
  {
    ResinFunctionContext * function_ctx = value;
    ResinAddress function_address = RESIN_ADDRESS (
        _resin_interceptor_backend_get_function_address (function_ctx));

    if (!RESIN_MEMORY_RANGE_INCLUDES (range, function_address))
      continue;

    self->current_transaction.is_dirty = TRUE;

    g_hash_table_iter_steal (&iter);
    resin_function_context_discard (function_ctx);
  }

  resin_interceptor_transaction_end (&self->current_transaction);
  RESIN_INTERCEPTOR_UNLOCK (self);
}

gpointer
_resin_interceptor_peek_top_caller_return_address (void)
{
  InterceptorThreadContext * interceptor_ctx;
  ResinInvocationStackEntry * entry;

  interceptor_ctx = get_interceptor_thread_context ();
  entry = interceptor_thread_context_peek_current_frame (interceptor_ctx);
  if (entry == NULL)
    return NULL;

  return entry->caller_ret_addr;
}

gpointer
_resin_interceptor_translate_top_return_address (gpointer return_address)
{
  InterceptorThreadContext * interceptor_ctx;
  ResinInvocationStackEntry * entry;

  interceptor_ctx = get_interceptor_thread_context ();
  entry = interceptor_thread_context_peek_current_frame (interceptor_ctx);
  if (entry == NULL)
    goto fallback;
  if (entry->function_ctx->on_leave_trampoline != return_address)
    goto fallback;

  return entry->caller_ret_addr;

fallback:
  return return_address;
}

static ResinFunctionContext *
resin_interceptor_instrument (ResinInterceptor * self,
                            ResinInterceptorType type,
                            gpointer function_address,
                            const ResinInterceptorOptions * instrumentation,
                            ResinInstrumentationError * error)
{
  ResinFunctionContext * ctx;
  ResinInterceptorOptions effective;
  const ResinInterceptorOptions * defaults;
  gboolean force;

  *error = RESIN_INSTRUMENTATION_ERROR_NONE;

  ctx = (ResinFunctionContext *) g_hash_table_lookup (self->function_by_address,
      function_address);
  if (ctx == NULL)
  {
    ctx = resin_interceptor_transaction_reclaim (&self->current_transaction,
        function_address, type);
  }

  if (ctx != NULL)
  {
    if (ctx->type != type)
    {
      *error = RESIN_INSTRUMENTATION_ERROR_WRONG_TYPE;
      return NULL;
    }
    return ctx;
  }

  if (self->backend == NULL)
  {
    self->backend =
        _resin_interceptor_backend_create (&self->mutex, &self->allocator);
    if (self->backend == NULL)
    {
      *error = RESIN_INSTRUMENTATION_ERROR_POLICY_VIOLATION;
      return NULL;
    }
  }

  ctx = resin_function_context_new (self, function_address, type);
  effective = *instrumentation;
  defaults = &self->options;
  if (effective.scratch_register == 0)
    effective.scratch_register = defaults->scratch_register;
  if (effective.scenario == RESIN_INTERCEPTOR_SCENARIO_DEFAULT)
    effective.scenario = defaults->scenario;
  if (effective.relocation_policy == RESIN_RELOCATION_DEFAULT)
    effective.relocation_policy = defaults->relocation_policy;
  if (effective.write_redirect == NULL)
  {
    effective.write_redirect = defaults->write_redirect;
    effective.write_redirect_data = defaults->write_redirect_data;
  }
  if (effective.redirect_space_hint == 0)
    effective.redirect_space_hint = defaults->redirect_space_hint;

  ctx->scratch_register = effective.scratch_register;
  ctx->scenario = effective.scenario;
  ctx->relocation_policy = effective.relocation_policy;
  ctx->write_redirect = effective.write_redirect;
  ctx->write_redirect_data = effective.write_redirect_data;
  ctx->redirect_space_hint = effective.redirect_space_hint;

  force = effective.relocation_policy == RESIN_RELOCATION_FORCED;

  if (resin_process_get_code_signing_policy () == RESIN_CODE_SIGNING_REQUIRED)
  {
    if (!_resin_interceptor_backend_claim_grafted_trampoline (self->backend, ctx))
      goto policy_violation;
  }
  else
  {
    ResinInstrumentationError trampoline_error;

    if (!_resin_interceptor_backend_create_trampoline (self->backend, ctx, force,
        &trampoline_error))
    {
      *error = trampoline_error;
      goto propagate_error;
    }
  }

  g_hash_table_insert (self->function_by_address, function_address, ctx);

  resin_interceptor_transaction_schedule_update (&self->current_transaction, ctx,
      resin_interceptor_activate);

  return ctx;

policy_violation:
  {
    *error = RESIN_INSTRUMENTATION_ERROR_POLICY_VIOLATION;
    goto propagate_error;
  }
propagate_error:
  {
    resin_function_context_finalize (ctx);

    return NULL;
  }
}

static ResinFunctionContext *
resin_interceptor_transaction_reclaim (ResinInterceptorTransaction * self,
                                     gpointer function_address,
                                     ResinInterceptorType type)
{
  ResinFunctionContext * ctx;
  GList * link;
  ResinDestroyTask * task;
  gboolean redirect_is_reusable;

  link = resin_interceptor_transaction_find_pending_deactivation (self,
      function_address);
  if (link == NULL)
    return NULL;
  task = link->data;
  ctx = task->ctx;

  redirect_is_reusable = ctx->type == RESIN_INTERCEPTOR_TYPE_DEFAULT &&
      type == RESIN_INTERCEPTOR_TYPE_DEFAULT;
  if (!redirect_is_reusable)
  {
    resin_interceptor_transaction_deactivate_now (self, ctx);
    return NULL;
  }

  resin_interceptor_transaction_cancel_deactivation (self, ctx);
  g_queue_delete_link (self->pending_destroy_tasks, link);
  g_slice_free (ResinDestroyTask, task);

  ctx->destroyed = FALSE;
  g_hash_table_insert (self->interceptor->function_by_address,
      ctx->function_address, ctx);

  return ctx;
}

static GList *
resin_interceptor_transaction_find_pending_deactivation (
    ResinInterceptorTransaction * self,
    gpointer function_address)
{
  GList * cur;

  for (cur = self->pending_destroy_tasks->head; cur != NULL; cur = cur->next)
  {
    ResinDestroyTask * task = cur->data;
    ResinFunctionContext * ctx = task->ctx;

    if (task->notify != (GDestroyNotify) resin_function_context_perform_destroy)
      continue;
    if (ctx->function_address == function_address && ctx->activated)
      return cur;
  }

  return NULL;
}

static void
resin_interceptor_transaction_deactivate_now (ResinInterceptorTransaction * self,
                                            ResinFunctionContext * ctx)
{
  ResinInterceptor * interceptor = self->interceptor;
  ResinInterceptorTransaction deactivation;

  resin_interceptor_transaction_cancel_deactivation (self, ctx);

  resin_interceptor_ignore_current_thread (interceptor);

  resin_interceptor_transaction_init (&deactivation, interceptor);
  resin_interceptor_transaction_schedule_update (&deactivation, ctx,
      resin_interceptor_deactivate);
  resin_interceptor_transaction_perform_updates (&deactivation);
  resin_interceptor_transaction_destroy (&deactivation);

  resin_interceptor_unignore_current_thread (interceptor);
}

static void
resin_interceptor_transaction_cancel_deactivation (
    ResinInterceptorTransaction * self,
    ResinFunctionContext * ctx)
{
  GArray * pending;
  guint i;

  pending = g_hash_table_lookup (self->pending_update_tasks,
      resin_page_address_from_pointer (
        _resin_interceptor_backend_get_function_address (ctx)));

  for (i = 0; i != pending->len; i++)
  {
    ResinUpdateTask * update = &g_array_index (pending, ResinUpdateTask, i);

    if (update->ctx == ctx && update->func == resin_interceptor_deactivate)
    {
      g_array_remove_index (pending, i);
      return;
    }
  }
}

static void
resin_interceptor_activate (ResinInterceptor * self,
                          ResinFunctionContext * ctx,
                          gpointer prologue)
{
  if (ctx->destroyed)
    return;

  g_assert (!ctx->activated);
  ctx->activated = TRUE;

  _resin_interceptor_backend_activate_trampoline (self->backend, ctx,
      prologue);
}

static void
resin_interceptor_deactivate (ResinInterceptor * self,
                            ResinFunctionContext * ctx,
                            gpointer prologue)
{
  ResinInterceptorBackend * backend = self->backend;

  g_assert (ctx->activated);
  ctx->activated = FALSE;

  _resin_interceptor_backend_deactivate_trampoline (backend, ctx, prologue);
}

static void
resin_interceptor_transaction_init (ResinInterceptorTransaction * transaction,
                                  ResinInterceptor * interceptor)
{
  transaction->is_dirty = FALSE;
  transaction->pending_destroy_tasks = g_queue_new ();
  transaction->pending_update_tasks = g_hash_table_new_full (
      NULL, NULL, NULL, (GDestroyNotify) g_array_unref);

  transaction->interceptor = interceptor;
}

static void
resin_interceptor_transaction_destroy (ResinInterceptorTransaction * transaction)
{
  ResinDestroyTask * task;

  g_hash_table_unref (transaction->pending_update_tasks);

  while ((task = g_queue_pop_head (transaction->pending_destroy_tasks)) != NULL)
  {
    task->notify (task->data);

    g_slice_free (ResinDestroyTask, task);
  }
  g_queue_free (transaction->pending_destroy_tasks);
}

static void
resin_interceptor_transaction_begin (ResinInterceptorTransaction * self)
{
  get_interceptor_thread_context ()->transaction_level++;
}

static void
resin_interceptor_transaction_end (ResinInterceptorTransaction * self)
{
  ResinInterceptor * interceptor = self->interceptor;
  InterceptorThreadContext * interceptor_ctx;
  ResinInterceptorTransaction transaction_copy;
  gpointer previous_guard;

  interceptor_ctx = get_interceptor_thread_context ();
  interceptor_ctx->transaction_level--;
  if (interceptor_ctx->transaction_level > 0)
    return;

  if (!self->is_dirty)
    return;

  resin_interceptor_ignore_current_thread (interceptor);

  resin_code_allocator_commit (&interceptor->allocator);

  if (g_queue_is_empty (self->pending_destroy_tasks) &&
      g_hash_table_size (self->pending_update_tasks) == 0)
  {
    interceptor->current_transaction.is_dirty = FALSE;
    goto no_changes;
  }

  transaction_copy = interceptor->current_transaction;
  self = &transaction_copy;
  resin_interceptor_transaction_init (&interceptor->current_transaction,
      interceptor);

  previous_guard = resin_tls_key_get_value (resin_interceptor_guard_key);
  resin_tls_key_set_value (resin_interceptor_guard_key, interceptor);
  resin_interceptor_transaction_perform_updates (self);
  resin_tls_key_set_value (resin_interceptor_guard_key, previous_guard);

  {
    ResinDestroyTask * task;

    while ((task = g_queue_pop_head (self->pending_destroy_tasks)) != NULL)
    {
      if (task->ctx->trampoline_usage_counter == 0)
      {
        RESIN_INTERCEPTOR_UNLOCK (interceptor);
        task->notify (task->data);
        RESIN_INTERCEPTOR_LOCK (interceptor);

        g_slice_free (ResinDestroyTask, task);
      }
      else
      {
        interceptor->current_transaction.is_dirty = TRUE;
        g_queue_push_tail (
            interceptor->current_transaction.pending_destroy_tasks, task);
      }
    }
  }

  resin_interceptor_transaction_destroy (self);

no_changes:
  resin_interceptor_release_unwind_broker_if_unused (interceptor);

  resin_interceptor_unignore_current_thread (interceptor);
}

static gboolean
resin_interceptor_transaction_is_open_on_current_thread (void)
{
  return get_interceptor_thread_context ()->transaction_level != 0;
}

static void
resin_interceptor_release_unwind_broker_if_unused (ResinInterceptor * self)
{
  if (!self->needs_unwind_broker)
    return;

  if (g_hash_table_size (self->function_by_address) !=
      self->n_unwind_broker_contexts)
    return;

  resin_interceptor_stop_needing_unwind_broker (self);
}

static void
resin_interceptor_stop_needing_unwind_broker (ResinInterceptor * self)
{
  self->needs_unwind_broker = FALSE;
  _resin_interceptor_release_unwind_broker (self);
}

static void
resin_interceptor_transaction_perform_updates (ResinInterceptorTransaction * self)
{
  ResinInterceptor * interceptor = self->interceptor;
  GPtrArray * addresses;
  GHashTableIter iter;
  gpointer address;

  addresses =
      g_ptr_array_sized_new (g_hash_table_size (self->pending_update_tasks));
  g_hash_table_iter_init (&iter, self->pending_update_tasks);
  while (g_hash_table_iter_next (&iter, &address, NULL))
    g_ptr_array_add (addresses, address);
  g_ptr_array_sort (addresses, (GCompareFunc) resin_page_address_compare);

  if (resin_process_get_code_signing_policy () == RESIN_CODE_SIGNING_REQUIRED)
  {
    guint addr_index;

    for (addr_index = 0; addr_index != addresses->len; addr_index++)
    {
      gpointer target_page;
      GArray * pending;
      guint i;

      target_page = g_ptr_array_index (addresses, addr_index);

      pending = g_hash_table_lookup (self->pending_update_tasks, target_page);
      g_assert (pending != NULL);

      for (i = 0; i != pending->len; i++)
      {
        ResinUpdateTask * update;

        update = &g_array_index (pending, ResinUpdateTask, i);

        update->func (interceptor, update->ctx,
            _resin_interceptor_backend_get_function_address (update->ctx));
      }
    }
  }
  else if (!resin_memory_patch_code_pages (addresses, FALSE, resin_apply_updates,
        self))
  {
    g_abort ();
  }

  g_ptr_array_unref (addresses);
}

static void
resin_apply_updates (gpointer source_page,
                   gpointer target_page,
                   guint n_pages,
                   gpointer user_data)
{
  ResinInterceptorTransaction * self = user_data;
  GArray * pending;
  guint i;

  pending = g_hash_table_lookup (self->pending_update_tasks, target_page);
  g_assert (pending != NULL);

  for (i = 0; i != pending->len; i++)
  {
    ResinUpdateTask * update;
    gsize offset;

    update = &g_array_index (pending, ResinUpdateTask, i);

    offset = (guint8 *)
        _resin_interceptor_backend_get_function_address (update->ctx) -
        (guint8 *) target_page;

    update->func (self->interceptor, update->ctx,
        (guint8 *) source_page + offset);
  }
}

static void
resin_interceptor_transaction_schedule_destroy (ResinInterceptorTransaction * self,
                                              ResinFunctionContext * ctx,
                                              GDestroyNotify notify,
                                              gpointer data)
{
  ResinDestroyTask * task;

  task = g_slice_new (ResinDestroyTask);
  task->ctx = ctx;
  task->notify = notify;
  task->data = data;

  g_queue_push_tail (self->pending_destroy_tasks, task);
}

static void
resin_interceptor_transaction_schedule_update (ResinInterceptorTransaction * self,
                                             ResinFunctionContext * ctx,
                                             ResinUpdateTaskFunc func)
{
  guint8 * function_address;
  gpointer start_page, end_page;
  GArray * pending;
  ResinUpdateTask update;

  function_address = _resin_interceptor_backend_get_function_address (ctx);

  start_page = resin_page_address_from_pointer (function_address);
  end_page = resin_page_address_from_pointer (function_address +
      ctx->overwritten_prologue_len - 1);

  pending = g_hash_table_lookup (self->pending_update_tasks, start_page);
  if (pending == NULL)
  {
    pending = g_array_new (FALSE, FALSE, sizeof (ResinUpdateTask));
    g_hash_table_insert (self->pending_update_tasks, start_page, pending);
  }

  update.ctx = ctx;
  update.func = func;
  g_array_append_val (pending, update);

  if (end_page != start_page)
  {
    pending = g_hash_table_lookup (self->pending_update_tasks, end_page);
    if (pending == NULL)
    {
      pending = g_array_new (FALSE, FALSE, sizeof (ResinUpdateTask));
      g_hash_table_insert (self->pending_update_tasks, end_page, pending);
    }
  }
}

static ResinFunctionContext *
resin_function_context_new (ResinInterceptor * interceptor,
                          gpointer function_address,
                          ResinInterceptorType type)
{
  ResinFunctionContext * ctx;

  ctx = g_slice_new0 (ResinFunctionContext);
  ctx->function_address = function_address;
  ctx->type = type;
  ctx->listener_entries =
      g_ptr_array_new_full (1, (GDestroyNotify) listener_entry_free);
  ctx->interceptor = interceptor;

  return ctx;
}

static void
resin_function_context_finalize (ResinFunctionContext * function_ctx)
{
  g_assert (function_ctx->trampoline_slice == NULL);

  g_ptr_array_unref (
      (GPtrArray *) g_atomic_pointer_get (&function_ctx->listener_entries));

  g_free (function_ctx->overwritten_prologue);
  g_free (function_ctx->redirect_code);

  g_slice_free (ResinFunctionContext, function_ctx);
}

static void
resin_function_context_destroy (ResinFunctionContext * function_ctx)
{
  ResinInterceptorTransaction * transaction =
      &function_ctx->interceptor->current_transaction;

  g_assert (!function_ctx->destroyed);
  function_ctx->destroyed = TRUE;

  if (function_ctx->activated)
  {
    resin_interceptor_transaction_schedule_update (transaction, function_ctx,
        resin_interceptor_deactivate);
  }

  resin_interceptor_transaction_schedule_destroy (transaction, function_ctx,
      (GDestroyNotify) resin_function_context_perform_destroy, function_ctx);
}

static void
resin_function_context_discard (ResinFunctionContext * function_ctx)
{
  ResinInterceptorTransaction * transaction =
      &function_ctx->interceptor->current_transaction;

  function_ctx->destroyed = TRUE;
  function_ctx->activated = FALSE;

  resin_interceptor_transaction_schedule_destroy (transaction, function_ctx,
      (GDestroyNotify) resin_function_context_perform_destroy, function_ctx);
}

static void
resin_function_context_perform_destroy (ResinFunctionContext * function_ctx)
{
  _resin_interceptor_backend_destroy_trampoline (
      function_ctx->interceptor->backend, function_ctx);

  resin_function_context_finalize (function_ctx);
}

static gboolean
resin_function_context_is_empty (ResinFunctionContext * function_ctx)
{
  if (function_ctx->replacement_function != NULL)
    return FALSE;

  return resin_function_context_find_taken_listener_slot (function_ctx) == NULL;
}

static void
resin_function_context_add_listener (ResinFunctionContext * function_ctx,
                                   ResinInvocationListener * listener,
                                   gpointer function_data,
                                   gboolean unignorable)
{
  ListenerEntry * entry;
  GPtrArray * old_entries, * new_entries;
  guint i;

  entry = g_slice_new (ListenerEntry);
  entry->listener_interface = RESIN_INVOCATION_LISTENER_GET_IFACE (listener);
  entry->listener_instance = listener;
  entry->function_data = function_data;
  entry->unignorable = unignorable;

  old_entries =
      (GPtrArray *) g_atomic_pointer_get (&function_ctx->listener_entries);
  new_entries = g_ptr_array_new_full (old_entries->len + 1,
      (GDestroyNotify) listener_entry_free);
  for (i = 0; i != old_entries->len; i++)
  {
    ListenerEntry * old_entry = g_ptr_array_index (old_entries, i);
    if (old_entry != NULL)
      g_ptr_array_add (new_entries, g_slice_dup (ListenerEntry, old_entry));
  }
  g_ptr_array_add (new_entries, entry);

  g_atomic_pointer_set (&function_ctx->listener_entries, new_entries);
  resin_interceptor_transaction_schedule_destroy (
      &function_ctx->interceptor->current_transaction, function_ctx,
      (GDestroyNotify) g_ptr_array_unref, old_entries);

  if (entry->listener_interface->on_leave != NULL)
    function_ctx->has_on_leave_listener = TRUE;

  if (unignorable)
    function_ctx->has_unignorable_listener = TRUE;
}

static void
listener_entry_free (ListenerEntry * entry)
{
  g_slice_free (ListenerEntry, entry);
}

static void
resin_function_context_remove_listener (ResinFunctionContext * function_ctx,
                                      ResinInvocationListener * listener)
{
  ListenerEntry ** slot;
  ListenerEntry * entry;
  gboolean has_on_leave_listener, has_unignorable_listener;
  GPtrArray * listener_entries;
  guint i;

  slot = resin_function_context_find_listener (function_ctx, listener);
  g_assert (slot != NULL);
  entry = *slot;
  *slot = NULL;
  resin_interceptor_transaction_schedule_destroy (
      &function_ctx->interceptor->current_transaction, function_ctx,
      (GDestroyNotify) listener_entry_free, entry);

  has_on_leave_listener = FALSE;
  has_unignorable_listener = FALSE;
  listener_entries =
      (GPtrArray *) g_atomic_pointer_get (&function_ctx->listener_entries);
  for (i = 0; i != listener_entries->len; i++)
  {
    entry = g_ptr_array_index (listener_entries, i);

    if (entry == NULL)
      continue;

    if (entry->listener_interface->on_leave != NULL)
      has_on_leave_listener = TRUE;

    if (entry->unignorable)
      has_unignorable_listener = TRUE;
  }
  function_ctx->has_on_leave_listener = has_on_leave_listener;
  function_ctx->has_unignorable_listener = has_unignorable_listener;
}

static gboolean
resin_function_context_has_listener (ResinFunctionContext * function_ctx,
                                   ResinInvocationListener * listener)
{
  return resin_function_context_find_listener (function_ctx, listener) != NULL;
}

static ListenerEntry **
resin_function_context_find_listener (ResinFunctionContext * function_ctx,
                                    ResinInvocationListener * listener)
{
  GPtrArray * listener_entries;
  guint i;

  listener_entries =
      (GPtrArray *) g_atomic_pointer_get (&function_ctx->listener_entries);
  for (i = 0; i != listener_entries->len; i++)
  {
    ListenerEntry ** slot = (ListenerEntry **)
        &g_ptr_array_index (listener_entries, i);
    if (*slot != NULL && (*slot)->listener_instance == listener)
      return slot;
  }

  return NULL;
}

static ListenerEntry **
resin_function_context_find_taken_listener_slot (
    ResinFunctionContext * function_ctx)
{
  GPtrArray * listener_entries;
  guint i;

  listener_entries =
      (GPtrArray *) g_atomic_pointer_get (&function_ctx->listener_entries);
  for (i = 0; i != listener_entries->len; i++)
  {
    ListenerEntry ** slot = (ListenerEntry **)
        &g_ptr_array_index (listener_entries, i);
    if (*slot != NULL)
      return slot;
  }

  return NULL;
}

gboolean
_resin_function_context_begin_invocation (ResinFunctionContext * function_ctx,
                                        ResinCpuContext * cpu_context,
                                        gpointer * caller_ret_addr,
                                        gpointer * next_hop)
{
  ResinInterceptor * interceptor;
  InterceptorThreadContext * interceptor_ctx;
  ResinInvocationStack * stack;
  gpointer stack_address;
  ResinAddress stack_id;
  ResinInvocationStackEntry * stack_entry;
  ResinInvocationContext * invocation_ctx = NULL;
  gint system_error;
  gboolean invoke_listeners = TRUE;
  gboolean only_invoke_unignorable_listeners = FALSE;
  gboolean will_trap_on_leave = FALSE;

  g_atomic_int_inc (&function_ctx->trampoline_usage_counter);

  interceptor = function_ctx->interceptor;

#ifdef HAVE_WINDOWS
  system_error = resin_thread_get_system_error ();
#endif

  if (resin_tls_key_get_value (resin_interceptor_guard_key) == interceptor)
  {
    *next_hop = function_ctx->on_invoke_trampoline;
    goto bypass;
  }
  resin_tls_key_set_value (resin_interceptor_guard_key, interceptor);

#ifdef HAVE_WINDOWS
  if (_resin_windows_is_process_terminating ())
  {
    resin_tls_key_set_value (resin_interceptor_guard_key, NULL);
    *next_hop = function_ctx->on_invoke_trampoline;
    goto bypass;
  }
#endif

  interceptor_ctx = get_interceptor_thread_context ();
  stack = interceptor_ctx->stack;
  stack_address = RESIN_INTERCEPTOR_CPU_CONTEXT_SP (cpu_context);
  stack_id = interceptor_thread_context_identify_stack (interceptor_ctx,
      stack_address);

  stack_entry = resin_invocation_stack_peek_top_on (stack, stack_id);
  if (stack_entry != NULL &&
      stack_entry->calling_replacement &&
      resin_strip_code_pointer (RESIN_FUNCPTR_TO_POINTER (
          stack_entry->invocation_context.function)) ==
          function_ctx->function_address)
  {
    resin_tls_key_set_value (resin_interceptor_guard_key, NULL);
    *next_hop = function_ctx->on_invoke_trampoline;
    goto bypass;
  }

#ifndef HAVE_WINDOWS
  system_error = resin_thread_get_system_error ();
#endif

  if (interceptor->selected_thread_id != 0)
  {
    invoke_listeners =
        resin_process_get_current_thread_id () == interceptor->selected_thread_id;
  }

  if (invoke_listeners)
  {
    invoke_listeners = (interceptor_ctx->ignore_level <= 0);
  }

  if (!invoke_listeners && function_ctx->has_unignorable_listener)
  {
    invoke_listeners = TRUE;
    only_invoke_unignorable_listeners = TRUE;
  }

  resin_invocation_stack_reap_unwound (stack, stack_address, stack_id);

  will_trap_on_leave = function_ctx->replacement_function != NULL ||
      (invoke_listeners && function_ctx->has_on_leave_listener);
  if (will_trap_on_leave)
  {
    stack_entry = resin_invocation_stack_push (stack, function_ctx,
        *caller_ret_addr, stack_address, stack_id,
        only_invoke_unignorable_listeners);
    invocation_ctx = &stack_entry->invocation_context;
  }
  else if (invoke_listeners)
  {
    stack_entry = resin_invocation_stack_push (stack, function_ctx,
        function_ctx->function_address, stack_address, stack_id,
        only_invoke_unignorable_listeners);
    invocation_ctx = &stack_entry->invocation_context;
  }

  if (invocation_ctx != NULL)
    invocation_ctx->system_error = system_error;

  resin_function_context_fixup_cpu_context (function_ctx, cpu_context);

  if (invoke_listeners)
  {
    GPtrArray * listener_entries;
    guint i;

    invocation_ctx->cpu_context = cpu_context;
    invocation_ctx->backend = &interceptor_ctx->listener_backend;

    listener_entries =
        (GPtrArray *) g_atomic_pointer_get (&function_ctx->listener_entries);
    for (i = 0; i != listener_entries->len; i++)
    {
      ListenerEntry * listener_entry;
      ListenerInvocationState state;

      listener_entry = g_ptr_array_index (listener_entries, i);
      if (listener_entry == NULL)
        continue;

      if (only_invoke_unignorable_listeners && !listener_entry->unignorable)
        continue;

      state.point_cut = RESIN_POINT_ENTER;
      state.entry = listener_entry;
      state.interceptor_ctx = interceptor_ctx;
      state.invocation_data = stack_entry->listener_invocation_data[i];
      invocation_ctx->backend->data = &state;

      if (listener_entry->listener_interface->on_enter != NULL)
      {
        listener_entry->listener_interface->on_enter (
            listener_entry->listener_instance, invocation_ctx);
      }
    }

    system_error = invocation_ctx->system_error;
  }

  if (!will_trap_on_leave && invoke_listeners)
  {
    resin_invocation_stack_pop (interceptor_ctx->stack);
  }

  resin_thread_set_system_error (system_error);

  resin_tls_key_set_value (resin_interceptor_guard_key, NULL);

  if (will_trap_on_leave)
  {
    *caller_ret_addr = function_ctx->on_leave_trampoline;
  }

  if (function_ctx->replacement_function != NULL)
  {
    stack_entry->calling_replacement = TRUE;
    resin_invocation_stack_entry_snapshot_cpu_context (stack_entry, cpu_context);
    stack_entry->original_system_error = system_error;
    invocation_ctx->cpu_context = &stack_entry->cpu_context;
    invocation_ctx->backend = &interceptor_ctx->replacement_backend;
    invocation_ctx->backend->data = function_ctx->replacement_data;

    *next_hop = function_ctx->replacement_function;
  }
  else
  {
    *next_hop = function_ctx->on_invoke_trampoline;
  }

bypass:
  if (!will_trap_on_leave)
  {
    g_atomic_int_dec_and_test (&function_ctx->trampoline_usage_counter);
  }

  return will_trap_on_leave;
}

void
_resin_function_context_end_invocation (ResinFunctionContext * function_ctx,
                                      ResinCpuContext * cpu_context,
                                      gpointer * next_hop)
{
  gint system_error;
  InterceptorThreadContext * interceptor_ctx;
  ResinAddress stack_id;
  guint entry_index;
  ResinInvocationStackEntry * stack_entry;
  ResinInvocationContext * invocation_ctx;
  GPtrArray * listener_entries;
  gboolean only_invoke_unignorable_listeners;
  guint i;

#ifdef HAVE_WINDOWS
  system_error = resin_thread_get_system_error ();
#endif

  resin_tls_key_set_value (resin_interceptor_guard_key, function_ctx->interceptor);

#ifndef HAVE_WINDOWS
  system_error = resin_thread_get_system_error ();
#endif

  interceptor_ctx = get_interceptor_thread_context ();
  stack_id = interceptor_thread_context_identify_stack (interceptor_ctx,
      RESIN_INTERCEPTOR_CPU_CONTEXT_SP (cpu_context));

  entry_index = resin_invocation_stack_reap_unwound_above (interceptor_ctx->stack,
      function_ctx, stack_id);

  stack_entry = &g_array_index (interceptor_ctx->stack,
      ResinInvocationStackEntry, entry_index);
  *next_hop = resin_sign_code_pointer (stack_entry->caller_ret_addr);

  invocation_ctx = &stack_entry->invocation_context;
  invocation_ctx->cpu_context = cpu_context;
  if (stack_entry->calling_replacement &&
      invocation_ctx->system_error != stack_entry->original_system_error)
  {
    system_error = invocation_ctx->system_error;
  }
  else
  {
    invocation_ctx->system_error = system_error;
  }
  invocation_ctx->backend = &interceptor_ctx->listener_backend;

  resin_function_context_fixup_cpu_context (function_ctx, cpu_context);

  listener_entries =
      (GPtrArray *) g_atomic_pointer_get (&function_ctx->listener_entries);
  only_invoke_unignorable_listeners =
      stack_entry->only_invoke_unignorable_listeners;
  for (i = 0; i != listener_entries->len; i++)
  {
    ListenerEntry * listener_entry;
    ListenerInvocationState state;

    listener_entry = g_ptr_array_index (listener_entries, i);
    if (listener_entry == NULL)
      continue;

    if (only_invoke_unignorable_listeners && !listener_entry->unignorable)
      continue;

    state.point_cut = RESIN_POINT_LEAVE;
    state.entry = listener_entry;
    state.interceptor_ctx = interceptor_ctx;
    state.invocation_data = stack_entry->listener_invocation_data[i];
    invocation_ctx->backend->data = &state;

    if (listener_entry->listener_interface->on_leave != NULL)
    {
      listener_entry->listener_interface->on_leave (
          listener_entry->listener_instance, invocation_ctx);
    }
  }

  resin_thread_set_system_error (invocation_ctx->system_error);

  g_array_remove_index (interceptor_ctx->stack, entry_index);

  resin_tls_key_set_value (resin_interceptor_guard_key, NULL);

  g_atomic_int_dec_and_test (&function_ctx->trampoline_usage_counter);
}

static void
resin_function_context_fixup_cpu_context (ResinFunctionContext * function_ctx,
                                        ResinCpuContext * cpu_context)
{
  gsize pc;

  pc = GPOINTER_TO_SIZE (function_ctx->function_address);
#ifdef HAVE_ARM
  pc &= ~1;
#endif

#if defined (HAVE_I386)
# if GLIB_SIZEOF_VOID_P == 4
  cpu_context->eip = pc;
# else
  cpu_context->rip = pc;
# endif
#elif defined (HAVE_ARM)
  cpu_context->pc = pc;
#elif defined (HAVE_ARM64)
  cpu_context->pc = pc;
#elif defined (HAVE_MIPS)
  cpu_context->pc = pc;
#else
# error Unsupported architecture
#endif
}

static InterceptorThreadContext *
get_interceptor_thread_context (void)
{
  InterceptorThreadContext * context;

  context = g_private_get (&resin_interceptor_context_private);
  if (context == NULL)
  {
    context = interceptor_thread_context_new ();

    resin_spinlock_acquire (&resin_interceptor_thread_context_lock);
    g_hash_table_add (resin_interceptor_thread_contexts, context);
    resin_spinlock_release (&resin_interceptor_thread_context_lock);

    g_private_set (&resin_interceptor_context_private, context);
  }

  return context;
}

static void
release_interceptor_thread_context (InterceptorThreadContext * context)
{
  if (resin_interceptor_thread_contexts == NULL)
    return;

  resin_spinlock_acquire (&resin_interceptor_thread_context_lock);
  g_hash_table_remove (resin_interceptor_thread_contexts, context);
  resin_spinlock_release (&resin_interceptor_thread_context_lock);
}

static ResinPointCut
resin_interceptor_invocation_get_listener_point_cut (
    ResinInvocationContext * context)
{
  return ((ListenerInvocationState *) context->backend->data)->point_cut;
}

static ResinPointCut
resin_interceptor_invocation_get_replacement_point_cut (
    ResinInvocationContext * context)
{
  return RESIN_POINT_ENTER;
}

static ResinThreadId
resin_interceptor_invocation_get_thread_id (ResinInvocationContext * context)
{
  return resin_process_get_current_thread_id ();
}

static guint
resin_interceptor_invocation_get_depth (ResinInvocationContext * context)
{
  guint depth = 0;
  InterceptorThreadContext * interceptor_ctx;
  ResinAddress stack_id;
  ResinInvocationStack * stack;
  guint i;

  interceptor_ctx = (InterceptorThreadContext *) context->backend->state;
  stack_id =
      interceptor_thread_context_identify_current_stack (interceptor_ctx);

  stack = interceptor_ctx->stack;
  for (i = 0; i != stack->len; i++)
  {
    ResinInvocationStackEntry * entry;

    entry = &g_array_index (stack, ResinInvocationStackEntry, i);
    if (entry->stack_id == stack_id)
      depth++;
  }

  return depth - 1;
}

static gpointer
resin_interceptor_invocation_get_listener_thread_data (
    ResinInvocationContext * context,
    gsize required_size)
{
  ListenerInvocationState * data =
      (ListenerInvocationState *) context->backend->data;

  return interceptor_thread_context_get_listener_data (data->interceptor_ctx,
      data->entry->listener_instance, required_size);
}

static gpointer
resin_interceptor_invocation_get_listener_function_data (
    ResinInvocationContext * context)
{
  return ((ListenerInvocationState *)
      context->backend->data)->entry->function_data;
}

static gpointer
resin_interceptor_invocation_get_listener_invocation_data (
    ResinInvocationContext * context,
    gsize required_size)
{
  ListenerInvocationState * data;

  data = (ListenerInvocationState *) context->backend->data;

  if (required_size > RESIN_MAX_LISTENER_DATA)
    return NULL;

  return data->invocation_data;
}

static gpointer
resin_interceptor_invocation_get_replacement_data (ResinInvocationContext * context)
{
  return context->backend->data;
}

static const ResinInvocationBackend
resin_interceptor_listener_invocation_backend =
{
  resin_interceptor_invocation_get_listener_point_cut,

  resin_interceptor_invocation_get_thread_id,
  resin_interceptor_invocation_get_depth,

  resin_interceptor_invocation_get_listener_thread_data,
  resin_interceptor_invocation_get_listener_function_data,
  resin_interceptor_invocation_get_listener_invocation_data,

  NULL,

  NULL,
  NULL
};

static const ResinInvocationBackend
resin_interceptor_replacement_invocation_backend =
{
  resin_interceptor_invocation_get_replacement_point_cut,

  resin_interceptor_invocation_get_thread_id,
  resin_interceptor_invocation_get_depth,

  NULL,
  NULL,
  NULL,

  resin_interceptor_invocation_get_replacement_data,

  NULL,
  NULL
};

static InterceptorThreadContext *
interceptor_thread_context_new (void)
{
  InterceptorThreadContext * context;

  context = g_slice_new0 (InterceptorThreadContext);

  resin_memcpy (&context->listener_backend,
      &resin_interceptor_listener_invocation_backend,
      sizeof (ResinInvocationBackend));
  resin_memcpy (&context->replacement_backend,
      &resin_interceptor_replacement_invocation_backend,
      sizeof (ResinInvocationBackend));
  context->listener_backend.state = context;
  context->replacement_backend.state = context;

  context->ignore_level = 0;
  context->transaction_level = 0;

  context->stack = g_array_sized_new (FALSE, TRUE,
      sizeof (ResinInvocationStackEntry), RESIN_MAX_CALL_DEPTH);

  context->listener_data_slots = g_array_sized_new (FALSE, TRUE,
      sizeof (ListenerDataSlot), RESIN_MAX_LISTENERS_PER_FUNCTION);

  return context;
}

static void
interceptor_thread_context_destroy (InterceptorThreadContext * context)
{
  ResinInvocationStack * stack = context->stack;
  guint i;

  g_array_free (context->listener_data_slots, TRUE);

  for (i = 0; i != stack->len; i++)
  {
    resin_invocation_stack_entry_release_trampoline (
        &g_array_index (stack, ResinInvocationStackEntry, i));
  }

  g_array_free (stack, TRUE);

  g_slice_free (InterceptorThreadContext, context);
}

static gpointer
interceptor_thread_context_get_listener_data (InterceptorThreadContext * self,
                                              ResinInvocationListener * listener,
                                              gsize required_size)
{
  guint i;
  ListenerDataSlot * available_slot = NULL;

  if (required_size > RESIN_MAX_LISTENER_DATA)
    return NULL;

  for (i = 0; i != self->listener_data_slots->len; i++)
  {
    ListenerDataSlot * slot;

    slot = &g_array_index (self->listener_data_slots, ListenerDataSlot, i);
    if (slot->owner == listener)
      return slot->data;
    else if (slot->owner == NULL)
      available_slot = slot;
  }

  if (available_slot == NULL)
  {
    g_array_set_size (self->listener_data_slots,
        self->listener_data_slots->len + 1);
    available_slot = &g_array_index (self->listener_data_slots,
        ListenerDataSlot, self->listener_data_slots->len - 1);
  }
  else
  {
    resin_memset (available_slot->data, 0, sizeof (available_slot->data));
  }

  available_slot->owner = listener;

  return available_slot->data;
}

static void
interceptor_thread_context_forget_listener_data (
    InterceptorThreadContext * self,
    ResinInvocationListener * listener)
{
  guint i;

  for (i = 0; i != self->listener_data_slots->len; i++)
  {
    ListenerDataSlot * slot;

    slot = &g_array_index (self->listener_data_slots, ListenerDataSlot, i);
    if (slot->owner == listener)
    {
      slot->owner = NULL;
      return;
    }
  }
}

static ResinInvocationStackEntry *
interceptor_thread_context_peek_current_frame (InterceptorThreadContext * self)
{
  return resin_invocation_stack_peek_top_on (self->stack,
      interceptor_thread_context_identify_current_stack (self));
}

static ResinAddress
interceptor_thread_context_identify_current_stack (
    InterceptorThreadContext * self)
{
  guint8 probe = 0;

  return interceptor_thread_context_identify_stack (self, &probe);
}

static ResinAddress
interceptor_thread_context_identify_stack (InterceptorThreadContext * self,
                                           gconstpointer sp)
{
  ResinAddress byte_below_sp = RESIN_ADDRESS (sp) - 1;
  guint i;
  ResinMemoryRange range;
  ResinPageProtection prot;

  for (i = 0; i != self->n_known_stacks; i++)
  {
    const ResinMemoryRange * stack = &self->known_stacks[i];

    if (RESIN_MEMORY_RANGE_INCLUDES (stack, byte_below_sp))
      return resin_stack_range_get_top (stack);
  }

  if (!resin_memory_query_region (GSIZE_TO_POINTER (byte_below_sp), &range,
        &prot))
    return 0;

  interceptor_thread_context_remember_stack (self, &range);

  return resin_stack_range_get_top (&range);
}

static void
interceptor_thread_context_remember_stack (InterceptorThreadContext * self,
                                           const ResinMemoryRange * stack)
{
  ResinAddress top = resin_stack_range_get_top (stack);
  guint capacity = G_N_ELEMENTS (self->known_stacks);
  guint i, slot;

  for (i = 0; i != self->n_known_stacks; i++)
  {
    ResinMemoryRange * known = &self->known_stacks[i];

    if (resin_stack_range_get_top (known) == top)
    {
      *known = *stack;
      return;
    }
  }

  if (self->n_known_stacks != capacity)
    slot = self->n_known_stacks++;
  else
    slot = self->next_stack_slot++ % capacity;

  self->known_stacks[slot] = *stack;
}

static ResinAddress
resin_stack_range_get_top (const ResinMemoryRange * range)
{
  return range->base_address + range->size;
}

static ResinInvocationStackEntry *
resin_invocation_stack_push (ResinInvocationStack * stack,
                           ResinFunctionContext * function_ctx,
                           gpointer caller_ret_addr,
                           gpointer stack_address,
                           ResinAddress stack_id,
                           gboolean only_invoke_unignorable_listeners)
{
  ResinInvocationStackEntry * entry;
  ResinInvocationContext * ctx;

  g_array_set_size (stack, stack->len + 1);
  entry = (ResinInvocationStackEntry *)
      &g_array_index (stack, ResinInvocationStackEntry, stack->len - 1);
  entry->function_ctx = function_ctx;
  entry->caller_ret_addr = caller_ret_addr;
  entry->stack_address = stack_address;
  entry->stack_id = stack_id;
  entry->only_invoke_unignorable_listeners = only_invoke_unignorable_listeners;

  ctx = &entry->invocation_context;
  ctx->function = resin_sign_code_pointer (function_ctx->function_address);

  ctx->backend = NULL;

  return entry;
}

static gpointer
resin_invocation_stack_pop (ResinInvocationStack * stack)
{
  ResinInvocationStackEntry * entry;
  gpointer caller_ret_addr;

  entry = (ResinInvocationStackEntry *)
      &g_array_index (stack, ResinInvocationStackEntry, stack->len - 1);
  caller_ret_addr = entry->caller_ret_addr;
  g_array_set_size (stack, stack->len - 1);

  return caller_ret_addr;
}

static void
resin_invocation_stack_reap_unwound (ResinInvocationStack * stack,
                                   gpointer live_stack_address,
                                   ResinAddress stack_id)
{
  guint i;

  i = stack->len;
  while (i != 0)
  {
    ResinInvocationStackEntry * entry;

    i--;
    entry = (ResinInvocationStackEntry *)
        &g_array_index (stack, ResinInvocationStackEntry, i);
    if (entry->stack_id != stack_id)
      continue;

    if (!resin_invocation_stack_entry_was_unwound_past (entry,
        live_stack_address))
      break;

    resin_invocation_stack_entry_release_trampoline (entry);
    g_array_remove_index (stack, i);
  }
}

static guint
resin_invocation_stack_reap_unwound_above (ResinInvocationStack * stack,
                                         ResinFunctionContext * returning_ctx,
                                         ResinAddress stack_id)
{
  /*
   * Reap entries sitting above the frame we are about to return from. Calls
   * nest last-in-first-out, and entries that don't trap on leave are popped
   * right away on enter, so any entry still stacked above our frame belongs
   * to a deeper call that was unwound past by a C++ exception or longjmp(),
   * skipping its on-leave trampoline.
   *
   * We cannot lean on the leave-time stack pointer the way the on-enter path
   * does: a callee-clean calling convention such as x86 stdcall pops the
   * arguments on return, so the leave-time stack pointer sits above our own
   * recorded stack address, and a frame-pointer-omitting caller and callee
   * may even share one. Matching on the returning function context sidesteps
   * both pitfalls.
   */
  guint returning_index, i;
  ResinAddress returning_stack_id;

  returning_index = resin_invocation_stack_find_frame (stack, returning_ctx,
      stack_id);
  returning_stack_id = g_array_index (stack, ResinInvocationStackEntry,
      returning_index).stack_id;

  i = stack->len;
  while (i != returning_index + 1)
  {
    ResinInvocationStackEntry * entry;

    i--;
    entry = (ResinInvocationStackEntry *)
        &g_array_index (stack, ResinInvocationStackEntry, i);
    if (entry->stack_id != returning_stack_id)
      continue;

    resin_invocation_stack_entry_release_trampoline (entry);
    g_array_remove_index (stack, i);
  }

  return returning_index;
}

static guint
resin_invocation_stack_find_frame (ResinInvocationStack * stack,
                                 ResinFunctionContext * returning_ctx,
                                 ResinAddress stack_id)
{
  guint i;

  for (i = stack->len; i != 0; i--)
  {
    ResinInvocationStackEntry * entry;

    entry = &g_array_index (stack, ResinInvocationStackEntry, i - 1);
    if (entry->function_ctx == returning_ctx && entry->stack_id == stack_id)
      return i - 1;
  }

  for (i = stack->len; i != 0; i--)
  {
    ResinInvocationStackEntry * entry;

    entry = &g_array_index (stack, ResinInvocationStackEntry, i - 1);
    if (entry->function_ctx == returning_ctx)
      return i - 1;
  }

  return 0;
}

static void
resin_invocation_stack_entry_snapshot_cpu_context (
    ResinInvocationStackEntry * entry,
    const ResinCpuContext * cpu_context)
{
  entry->cpu_context = *cpu_context;
#ifdef RESIN_CPU_CONTEXT_HAS_OUT_OF_LINE_VECTORS
  resin_memcpy (entry->cpu_context_vectors, cpu_context->xmm,
      sizeof (entry->cpu_context_vectors));
  entry->cpu_context.xmm = entry->cpu_context_vectors;
#endif
}

static gboolean
resin_invocation_stack_entry_was_unwound_past (
    const ResinInvocationStackEntry * entry,
    gpointer live_stack_address)
{
  return (guint8 *) entry->stack_address < (guint8 *) live_stack_address;
}

static void
resin_invocation_stack_entry_release_trampoline (
    const ResinInvocationStackEntry * entry)
{
  g_atomic_int_dec_and_test (&entry->function_ctx->trampoline_usage_counter);
}

static ResinInvocationStackEntry *
resin_invocation_stack_peek_top_on (ResinInvocationStack * stack,
                                  ResinAddress stack_id)
{
  guint i;

  for (i = stack->len; i != 0; i--)
  {
    ResinInvocationStackEntry * entry;

    entry = &g_array_index (stack, ResinInvocationStackEntry, i - 1);
    if (entry->stack_id == stack_id)
      return entry;
  }

  return NULL;
}

static gpointer
resin_interceptor_resolve (ResinInterceptor * self,
                         gpointer address)
{
  address = resin_strip_code_pointer (address);

  if (!resin_interceptor_has (self, address))
  {
    const gsize max_redirect_size = 16;
    gpointer target;

    resin_ensure_code_readable (address, max_redirect_size);

    /* Avoid following grafted branches. */
    if (resin_process_get_code_signing_policy () == RESIN_CODE_SIGNING_REQUIRED)
      return address;

    target = _resin_interceptor_backend_resolve_redirect (self->backend,
        address);
    if (target != NULL)
      return resin_interceptor_resolve (self, target);
  }

  return address;
}

static gboolean
resin_interceptor_has (ResinInterceptor * self,
                     gpointer function_address)
{
  if (g_hash_table_lookup (self->function_by_address, function_address) != NULL)
    return TRUE;

  return resin_interceptor_transaction_find_pending_deactivation (
      &self->current_transaction, function_address) != NULL;
}

static gpointer
resin_page_address_from_pointer (gpointer ptr)
{
  return GSIZE_TO_POINTER (
      GPOINTER_TO_SIZE (ptr) & ~((gsize) resin_query_page_size () - 1));
}

static gint
resin_page_address_compare (gconstpointer * a,
                          gconstpointer * b)
{
  gssize diff = (gssize) GPOINTER_TO_SIZE (*a) - (gssize) GPOINTER_TO_SIZE (*b);

  return diff < 0 ? -1 : (diff > 0 ? 1 : 0);
}
