/*
 * Copyright (C) 2015-2026 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 * Copyright (C) 2020 Francesco Tamagni <mrmacete@protonmail.ch>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#include "resinexceptor.h"

#include "resinexceptorbackend.h"

#include <string.h>
#if defined (G_OS_WIN32) && defined (HAVE_ARM64)
# include <windows.h>
#endif

typedef struct _ResinExceptionHandlerEntry ResinExceptionHandlerEntry;

#define RESIN_EXCEPTOR_LOCK()   (g_mutex_lock (&self->mutex))
#define RESIN_EXCEPTOR_UNLOCK() (g_mutex_unlock (&self->mutex))

#define RESIN_LONGJMP_VALUE 1

struct _ResinExceptor
{
  GObject parent;

  GMutex mutex;

  GSList * handlers;
  GHashTable * scopes;

  ResinExceptorBackend * backend;
};

struct _ResinExceptionHandlerEntry
{
  ResinExceptionHandler func;
  gpointer user_data;
};

static void resin_exceptor_dispose (GObject * object);
static void resin_exceptor_finalize (GObject * object);
static void the_exceptor_weak_notify (gpointer data,
    GObject * where_the_object_was);

static gboolean resin_exceptor_handle_exception (ResinExceptionDetails * details,
    ResinExceptor * self);

static void resin_exceptor_scope_perform_longjmp (ResinExceptorScope * scope);
#if defined (G_OS_WIN32) && defined (HAVE_ARM64)
static void resin_exceptor_scope_restore_context (ResinExceptorScope * scope);
#endif

/**
 * ResinExceptor:
 *
 * Catches and handles hardware and software exceptions, such as access
 * violations, illegal instructions and arithmetic errors.
 *
 * It serves two complementary needs:
 *
 * - *Scoped recovery*: wrap risky code in a `resin_exceptor_try()` /
 *   [method@Resin.Exceptor.catch] pair to recover from a fault instead of
 *   crashing, much like structured exception handling.
 * - *Handlers*: register a [callback@Resin.ExceptionHandler] with
 *   [method@Resin.Exceptor.add] to be consulted whenever an exception occurs —
 *   the mechanism behind [class@Resin.MemoryAccessMonitor] and the Interceptor's
 *   exception-aware trampolines.
 *
 * ## Recovering from a fault
 *
 * ```c
 * g_autoptr(ResinExceptor) exceptor = resin_exceptor_obtain ();
 * ResinExceptorScope scope;
 *
 * if (resin_exceptor_try (exceptor, &scope))
 * {
 *   // Risky operation that might fault.
 *   read_possibly_unmapped (ptr);
 * }
 *
 * if (resin_exceptor_catch (exceptor, &scope))
 * {
 *   g_autofree gchar * desc =
 *       resin_exception_details_to_string (&scope.exception);
 *   g_print ("Caught: %s\n", desc);
 * }
 * ```
 */

/**
 * ResinExceptorScope:
 * @exception: details of the caught exception, valid once
 *   [method@Resin.Exceptor.catch] has returned %TRUE
 *
 * An exception-handling scope established by `resin_exceptor_try()`. Declare one
 * on the stack and pass its address to the try/catch pair.
 */

/**
 * ResinExceptionDetails:
 * @thread_id: ID of the thread that raised the exception
 * @type: the kind of exception
 * @address: address of the instruction that triggered it
 * @memory: for access violations, details of the offending access
 * @context: CPU context at the point of the exception, which a handler may
 *   modify to change how execution resumes
 * @native_context: (nullable): the platform-native context structure
 *
 * Describes an exception, as delivered to a [callback@Resin.ExceptionHandler] or
 * exposed through a [struct@Resin.ExceptorScope].
 */

/**
 * ResinExceptionType:
 * @RESIN_EXCEPTION_ABORT: an abort
 * @RESIN_EXCEPTION_ACCESS_VIOLATION: an invalid memory access
 * @RESIN_EXCEPTION_GUARD_PAGE: a guard-page access
 * @RESIN_EXCEPTION_ILLEGAL_INSTRUCTION: an illegal instruction
 * @RESIN_EXCEPTION_STACK_OVERFLOW: a stack overflow
 * @RESIN_EXCEPTION_ARITHMETIC: an arithmetic error, e.g. division by zero
 * @RESIN_EXCEPTION_BREAKPOINT: a breakpoint trap
 * @RESIN_EXCEPTION_SINGLE_STEP: a single-step trap
 * @RESIN_EXCEPTION_SYSTEM: some other system exception
 *
 * The kind of exception that occurred.
 */

/**
 * ResinExceptionMemoryDetails:
 * @operation: the kind of memory access attempted
 * @address: the address that was accessed
 *
 * Memory-access information for an access-violation exception.
 */

/**
 * ResinExceptionHandler:
 * @details: details of the exception
 * @user_data: data passed to [method@Resin.Exceptor.add]
 *
 * The type of function invoked when an exception occurs. A handler may inspect
 * and modify @details — including its CPU context — and return %TRUE to mark
 * the exception handled so execution resumes, or %FALSE to let the next handler
 * try.
 *
 * Returns: %TRUE if the exception was handled
 */

/**
 * ResinExceptorMode:
 * @RESIN_EXCEPTOR_MODE_FULL: install handlers and hook signal()/sigaction() so
 *   the target cannot override them
 * @RESIN_EXCEPTOR_MODE_HANDLER_ONLY: install handlers but leave
 *   signal()/sigaction() alone
 * @RESIN_EXCEPTOR_MODE_OFF: install nothing
 *
 * How aggressively the exceptor takes over exception handling. See
 * [func@Resin.Exceptor.set_mode].
 */

G_DEFINE_TYPE (ResinExceptor, resin_exceptor, G_TYPE_OBJECT)

G_LOCK_DEFINE_STATIC (the_exceptor);
static ResinExceptor * the_exceptor = NULL;
static ResinExceptorMode resin_exceptor_mode = RESIN_EXCEPTOR_MODE_FULL;

static void
resin_exceptor_class_init (ResinExceptorClass * klass)
{
  GObjectClass * object_class = G_OBJECT_CLASS (klass);

  object_class->dispose = resin_exceptor_dispose;
  object_class->finalize = resin_exceptor_finalize;
}

static void
resin_exceptor_init (ResinExceptor * self)
{
  g_mutex_init (&self->mutex);

  self->scopes = g_hash_table_new (NULL, NULL);

  resin_exceptor_add (self, _resin_exceptor_handle_scope_exception, self);

  resin_exceptor_reset (self);
}

static void
resin_exceptor_dispose (GObject * object)
{
  ResinExceptor * self = RESIN_EXCEPTOR (object);

  g_clear_object (&self->backend);

  G_OBJECT_CLASS (resin_exceptor_parent_class)->dispose (object);
}

static void
resin_exceptor_finalize (GObject * object)
{
  ResinExceptor * self = RESIN_EXCEPTOR (object);

  resin_exceptor_remove (self, _resin_exceptor_handle_scope_exception, self);

  g_hash_table_unref (self->scopes);

  g_mutex_clear (&self->mutex);

  G_OBJECT_CLASS (resin_exceptor_parent_class)->finalize (object);
}

/**
 * resin_exceptor_set_mode:
 * @mode: the desired exceptor mode
 *
 * Configures how the exceptor handles exceptions:
 *
 * - %RESIN_EXCEPTOR_MODE_FULL: install signal handlers and hook
 *   signal()/sigaction() so the target cannot override them (default).
 * - %RESIN_EXCEPTOR_MODE_HANDLER_ONLY: install signal handlers but leave
 *   signal()/sigaction() alone, so the target is free to replace them.
 * - %RESIN_EXCEPTOR_MODE_OFF: don't install anything.
 *
 * The signal()/sigaction() distinction is only meaningful on POSIX backends.
 * Must be called before the first resin_exceptor_obtain(), as the backend is
 * created on first obtain.
 */
void
resin_exceptor_set_mode (ResinExceptorMode mode)
{
  g_assert (the_exceptor == NULL);

  resin_exceptor_mode = mode;
}

ResinExceptorMode
_resin_exceptor_get_mode (void)
{
  return resin_exceptor_mode;
}

/**
 * resin_exceptor_obtain:
 *
 * Obtains the exceptor singleton.
 *
 * Returns: (transfer full): the exceptor
 */
ResinExceptor *
resin_exceptor_obtain (void)
{
  ResinExceptor * exceptor;

  G_LOCK (the_exceptor);

  if (the_exceptor != NULL)
  {
    exceptor = g_object_ref (the_exceptor);
  }
  else
  {
    the_exceptor = g_object_new (RESIN_TYPE_EXCEPTOR, NULL);
    g_object_weak_ref (G_OBJECT (the_exceptor), the_exceptor_weak_notify, NULL);

    exceptor = the_exceptor;
  }

  G_UNLOCK (the_exceptor);

  return exceptor;
}

static void
the_exceptor_weak_notify (gpointer data,
                          GObject * where_the_object_was)
{
  G_LOCK (the_exceptor);

  g_assert (the_exceptor == (ResinExceptor *) where_the_object_was);
  the_exceptor = NULL;

  G_UNLOCK (the_exceptor);
}

/**
 * resin_exceptor_reset:
 * @self: the exceptor
 *
 * Re-installs the exceptor's backend, reasserting its exception handling in
 * case something has taken over the relevant signal handlers since it was last
 * set up. Does nothing in %RESIN_EXCEPTOR_MODE_OFF.
 */
void
resin_exceptor_reset (ResinExceptor * self)
{
  g_clear_object (&self->backend);

  if (resin_exceptor_mode != RESIN_EXCEPTOR_MODE_OFF)
  {
    self->backend = resin_exceptor_backend_new (
        (ResinExceptionHandler) resin_exceptor_handle_exception, self);
  }
}

/**
 * resin_exceptor_add:
 * @self: the exceptor
 * @func: (scope forever): handler to add
 * @user_data: data to pass to @func
 *
 * Adds an exception handler.
 */
void
resin_exceptor_add (ResinExceptor * self,
                  ResinExceptionHandler func,
                  gpointer user_data)
{
  ResinExceptionHandlerEntry * entry;

  entry = g_slice_new (ResinExceptionHandlerEntry);
  entry->func = func;
  entry->user_data = user_data;

  RESIN_EXCEPTOR_LOCK ();
  self->handlers = g_slist_append (self->handlers, entry);
  RESIN_EXCEPTOR_UNLOCK ();
}

/**
 * resin_exceptor_remove:
 * @self: the exceptor
 * @func: (scope forever): handler to remove
 * @user_data: data that was passed to resin_exceptor_add()
 *
 * Removes a previously added exception handler.
 */
void
resin_exceptor_remove (ResinExceptor * self,
                     ResinExceptionHandler func,
                     gpointer user_data)
{
  ResinExceptionHandlerEntry * matching_entry;
  GSList * cur;

  RESIN_EXCEPTOR_LOCK ();

  for (matching_entry = NULL, cur = self->handlers;
      matching_entry == NULL && cur != NULL;
      cur = cur->next)
  {
    ResinExceptionHandlerEntry * entry = (ResinExceptionHandlerEntry *) cur->data;

    if (entry->func == func && entry->user_data == user_data)
      matching_entry = entry;
  }

  g_assert (matching_entry != NULL);

  self->handlers = g_slist_remove (self->handlers, matching_entry);

  RESIN_EXCEPTOR_UNLOCK ();

  g_slice_free (ResinExceptionHandlerEntry, matching_entry);
}

static gboolean
resin_exceptor_handle_exception (ResinExceptionDetails * details,
                               ResinExceptor * self)
{
  gboolean handled = FALSE;
  GSList * invoked = NULL;
  ResinExceptionHandlerEntry e;

  do
  {
    GSList * cur;

    e.func = NULL;
    e.user_data = NULL;

    RESIN_EXCEPTOR_LOCK ();
    for (cur = self->handlers; e.func == NULL && cur != NULL; cur = cur->next)
    {
      ResinExceptionHandlerEntry * entry = (ResinExceptionHandlerEntry *) cur->data;

      if (g_slist_find (invoked, entry) == NULL)
      {
        invoked = g_slist_prepend (invoked, entry);
        e = *entry;
      }
    }
    RESIN_EXCEPTOR_UNLOCK ();

    if (e.func != NULL)
      handled = e.func (details, e.user_data);
  }
  while (!handled && e.func != NULL);

  g_slist_free (invoked);

  return handled;
}

void
_resin_exceptor_prepare_try (ResinExceptor * self,
                           ResinExceptorScope * scope)
{
  gpointer thread_id_key;

  thread_id_key = GSIZE_TO_POINTER (resin_process_get_current_thread_id ());

#ifdef HAVE_DARWIN
  if (self->backend != NULL)
    _resin_exceptor_backend_prepare_try (self->backend);
#endif

  scope->exception_occurred = FALSE;

  RESIN_EXCEPTOR_LOCK ();
  scope->next = g_hash_table_lookup (self->scopes, thread_id_key);
  g_hash_table_insert (self->scopes, thread_id_key, scope);
  RESIN_EXCEPTOR_UNLOCK ();
}

/**
 * resin_exceptor_catch:
 * @self: the exceptor
 * @scope: the scope previously passed to `resin_exceptor_try()`
 *
 * Ends an exception-handling scope opened with `resin_exceptor_try()` and reports
 * whether an exception was caught. When it returns %TRUE, the exception is
 * described by @scope's `exception` field.
 *
 * Returns: %TRUE if an exception occurred within the scope
 */
gboolean
resin_exceptor_catch (ResinExceptor * self,
                    ResinExceptorScope * scope)
{
  gpointer thread_id_key;

  thread_id_key = GSIZE_TO_POINTER (resin_process_get_current_thread_id ());

  RESIN_EXCEPTOR_LOCK ();
  g_hash_table_insert (self->scopes, thread_id_key, scope->next);
  RESIN_EXCEPTOR_UNLOCK ();

  return scope->exception_occurred;
}

/**
 * resin_exceptor_has_scope:
 * @self: the exceptor
 * @thread_id: ID of the thread to check
 *
 * Checks whether the given thread is currently inside a `resin_exceptor_try()`
 * scope.
 *
 * Returns: %TRUE if @thread_id has an active try scope
 */
gboolean
resin_exceptor_has_scope (ResinExceptor * self, ResinThreadId thread_id)
{
  ResinExceptorScope * scope;

  RESIN_EXCEPTOR_LOCK ();
  scope = g_hash_table_lookup (self->scopes, GSIZE_TO_POINTER (thread_id));
  RESIN_EXCEPTOR_UNLOCK ();

  return scope != NULL;
}

/**
 * resin_exception_details_to_string:
 * @details: the exception details
 *
 * Formats @details as a human-readable string.
 *
 * Returns: (transfer full): a newly-allocated description; free with g_free()
 */
gchar *
resin_exception_details_to_string (const ResinExceptionDetails * details)
{
  GString * message;

  message = g_string_new ("");

  switch (details->type)
  {
    case RESIN_EXCEPTION_ABORT:
      g_string_append (message, "abort was called");
      break;
    case RESIN_EXCEPTION_ACCESS_VIOLATION:
      g_string_append (message, "access violation");
      break;
    case RESIN_EXCEPTION_GUARD_PAGE:
      g_string_append (message, "guard page was hit");
      break;
    case RESIN_EXCEPTION_ILLEGAL_INSTRUCTION:
      g_string_append (message, "illegal instruction");
      break;
    case RESIN_EXCEPTION_STACK_OVERFLOW:
      g_string_append (message, "stack overflow");
      break;
    case RESIN_EXCEPTION_ARITHMETIC:
      g_string_append (message, "arithmetic error");
      break;
    case RESIN_EXCEPTION_BREAKPOINT:
      g_string_append (message, "breakpoint triggered");
      break;
    case RESIN_EXCEPTION_SINGLE_STEP:
      g_string_append (message, "single-step triggered");
      break;
    case RESIN_EXCEPTION_SYSTEM:
      g_string_append (message, "system error");
      break;
    default:
      break;
  }

  if (details->memory.operation != RESIN_MEMOP_INVALID)
  {
    g_string_append_printf (message, " accessing 0x%" G_GSIZE_MODIFIER "x",
        GPOINTER_TO_SIZE (details->memory.address));
  }

  return g_string_free (message, FALSE);
}

gboolean
_resin_exceptor_handle_scope_exception (ResinExceptionDetails * details,
                                      gpointer user_data)
{
  ResinExceptor * self = RESIN_EXCEPTOR (user_data);
  ResinExceptorScope * scope;
  G_GNUC_UNUSED ResinCpuContext * context = &details->context;

  RESIN_EXCEPTOR_LOCK ();
  scope = g_hash_table_lookup (self->scopes,
      GSIZE_TO_POINTER (details->thread_id));
  RESIN_EXCEPTOR_UNLOCK ();
  if (scope == NULL)
    return FALSE;

  if (scope->exception_occurred)
    return FALSE;

  scope->exception_occurred = TRUE;
  memcpy (&scope->exception, details, sizeof (ResinExceptionDetails));
  scope->exception.native_context = NULL;

  /*
   * Place IP at the start of the function as if the call already happened,
   * and set up stack and registers accordingly.
   */
#if defined (HAVE_I386)
  RESIN_CPU_CONTEXT_XIP (context) = GPOINTER_TO_SIZE (
      RESIN_FUNCPTR_TO_POINTER (resin_exceptor_scope_perform_longjmp));

  /* Align to 16 byte boundary (macOS ABI) */
  RESIN_CPU_CONTEXT_XSP (context) &= ~(gsize) (16 - 1);
  /* Avoid the red zone (when applicable) */
  RESIN_CPU_CONTEXT_XSP (context) -= RESIN_RED_ZONE_SIZE;
  /* Reserve spill space for first four arguments (Win64 ABI) */
  RESIN_CPU_CONTEXT_XSP (context) -= 4 * 8;

# if GLIB_SIZEOF_VOID_P == 4
  /* 32-bit: First argument goes on the stack (cdecl) */
  *((ResinExceptorScope **) context->esp) = scope;
# else
  /* 64-bit: First argument goes in a register */
#  if RESIN_NATIVE_ABI_IS_WINDOWS
  context->rcx = GPOINTER_TO_SIZE (scope);
#  else
  context->rdi = GPOINTER_TO_SIZE (scope);
#  endif
# endif

  /* Dummy return address (we won't return) */
  RESIN_CPU_CONTEXT_XSP (context) -= sizeof (gpointer);
  *((gsize *) RESIN_CPU_CONTEXT_XSP (context)) = 1337;
#elif defined (HAVE_ARM)
  context->pc = GPOINTER_TO_SIZE (
      RESIN_FUNCPTR_TO_POINTER (resin_exceptor_scope_perform_longjmp));
  if ((context->pc & 1) != 0)
    context->cpsr |= RESIN_PSR_T_BIT;
  else
    context->cpsr &= ~RESIN_PSR_T_BIT;
  context->pc &= ~1;

  /* Align to 16 byte boundary */
  context->sp &= ~(gsize) (16 - 1);
  /* Avoid the red zone (when applicable) */
  context->sp -= RESIN_RED_ZONE_SIZE;

  context->r[0] = GPOINTER_TO_SIZE (scope);

  /* Dummy return address (we won't return) */
  context->lr = 1337;
#elif defined (HAVE_ARM64)
# ifdef HAVE_PTRAUTH
  /*
   * arm64e XNU rejects sigreturn with a modified PC: it validates against a
   * per-signal kernel-private token that we cannot reproduce. Long-jump
   * straight from the signal handler instead.
   */
  if (details->thread_id == resin_process_get_current_thread_id ())
  {
    resin_exceptor_scope_perform_longjmp (scope);
    g_assert_not_reached ();
  }
# endif
  {
    gsize pc, sp, lr;

    pc = GPOINTER_TO_SIZE (resin_strip_code_pointer (
        RESIN_FUNCPTR_TO_POINTER (resin_exceptor_scope_perform_longjmp)));
    sp = context->sp;

    /* Align to 16 byte boundary */
    sp &= ~(gsize) (16 - 1);
    /* Avoid the red zone (when applicable) */
    sp -= RESIN_RED_ZONE_SIZE;

    /* Dummy return address (we won't return) */
    lr = 1337;

    context->pc = pc;
    context->sp = sp;
    context->lr = lr;

    context->x[0] = GPOINTER_TO_SIZE (scope);
  }
#elif defined (HAVE_MIPS)
  context->pc = GPOINTER_TO_SIZE (
      RESIN_FUNCPTR_TO_POINTER (resin_exceptor_scope_perform_longjmp));

  /*
   * Set t9 to resin_exceptor_scope_perform_longjmp, as it is PIC and needs
   * t9 for the gp calculation.
   */
  context->t9 = context->pc;

  /* Align to 16 byte boundary */
  context->sp &= ~(gsize) (16 - 1);
  /* Avoid the red zone (when applicable) */
  context->sp -= RESIN_RED_ZONE_SIZE;

  context->a0 = GPOINTER_TO_SIZE (scope);

  /* Dummy return address (we won't return) */
  context->ra = 1337;
#else
# error Unsupported architecture
#endif

  return TRUE;
}

static void
resin_exceptor_scope_perform_longjmp (ResinExceptorScope * self)
{
#if defined (G_OS_WIN32) && defined (HAVE_ARM64)
  resin_exceptor_scope_restore_context (self);
#else
  RESIN_NATIVE_LONGJMP (self->env, RESIN_LONGJMP_VALUE);
#endif
}

#if defined (G_OS_WIN32) && defined (HAVE_ARM64)

/*
 * Windows longjmp() unwinds the stack with RtlUnwindEx(), but recovery resumes
 * into a synthetic frame whose return address is a sentinel (see
 * resin_exceptor_handle_scope_exception()), so unwinding through it makes the
 * arm64 unwinder abort with STATUS_BAD_FUNCTION_TABLE. The x86_64 path dodges
 * this with a non-unwinding _setjmp(env, NULL); arm64 has no equivalent, so
 * restore the registers saved by setjmp() ourselves.
 */
static void
resin_exceptor_scope_restore_context (ResinExceptorScope * self)
{
  const _JUMP_BUFFER * jb = (const _JUMP_BUFFER *) (gconstpointer) self->env;
  CONTEXT ctx;
  guint i;

  RtlCaptureContext (&ctx);

  ctx.X19 = jb->X19;
  ctx.X20 = jb->X20;
  ctx.X21 = jb->X21;
  ctx.X22 = jb->X22;
  ctx.X23 = jb->X23;
  ctx.X24 = jb->X24;
  ctx.X25 = jb->X25;
  ctx.X26 = jb->X26;
  ctx.X27 = jb->X27;
  ctx.X28 = jb->X28;
  ctx.Fp = jb->Fp;
  ctx.Lr = jb->Lr;
  ctx.Sp = jb->Sp;
  ctx.Pc = jb->Lr;
  ctx.Fpcr = jb->Fpcr;
  ctx.Fpsr = jb->Fpsr;
  for (i = 0; i != G_N_ELEMENTS (jb->D); i++)
    ctx.V[8 + i].D[0] = jb->D[i];

  ctx.X0 = RESIN_LONGJMP_VALUE;

  RtlRestoreContext (&ctx, NULL);
}

#endif
