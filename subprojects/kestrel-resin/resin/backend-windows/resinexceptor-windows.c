/*
 * Copyright (C) 2015-2026 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#include "resinexceptorbackend.h"

#include "resin/resinwindows.h"

struct _ResinExceptorBackend
{
  GObject parent;

  ResinExceptionHandler handler;
  gpointer handler_data;

  void * vectored_handler;
};

static void resin_exceptor_backend_finalize (GObject * object);

static LONG NTAPI resin_exceptor_backend_dispatch (
    EXCEPTION_POINTERS * exception_info);

G_DEFINE_TYPE (ResinExceptorBackend, resin_exceptor_backend, G_TYPE_OBJECT)

static ResinExceptorBackend * the_backend = NULL;
static GPrivate resin_active_context_key;

void
_resin_exceptor_backend_prepare_to_fork (void)
{
}

void
_resin_exceptor_backend_recover_from_fork_in_parent (void)
{
}

void
_resin_exceptor_backend_recover_from_fork_in_child (void)
{
}

static void
resin_exceptor_backend_class_init (ResinExceptorBackendClass * klass)
{
  GObjectClass * object_class = G_OBJECT_CLASS (klass);

  object_class->finalize = resin_exceptor_backend_finalize;
}

static void
resin_exceptor_backend_init (ResinExceptorBackend * self)
{
  the_backend = self;

  self->vectored_handler =
      AddVectoredExceptionHandler (TRUE, resin_exceptor_backend_dispatch);
}

static void
resin_exceptor_backend_finalize (GObject * object)
{
  ResinExceptorBackend * self = RESIN_EXCEPTOR_BACKEND (object);

  RemoveVectoredExceptionHandler (self->vectored_handler);

  the_backend = NULL;

  G_OBJECT_CLASS (resin_exceptor_backend_parent_class)->finalize (object);
}

ResinExceptorBackend *
resin_exceptor_backend_new (ResinExceptionHandler handler,
                          gpointer user_data)
{
  ResinExceptorBackend * backend;

  backend = g_object_new (RESIN_TYPE_EXCEPTOR_BACKEND, NULL);
  backend->handler = handler;
  backend->handler_data = user_data;

  return backend;
}

static LONG NTAPI
resin_exceptor_backend_dispatch (EXCEPTION_POINTERS * exception_info)
{
  EXCEPTION_RECORD * exception_record = exception_info->ExceptionRecord;
  CONTEXT * context = exception_info->ContextRecord;
  ResinExceptorBackend * self = the_backend;
  ResinExceptionDetails ed;
  ResinExceptionMemoryDetails * md = &ed.memory;
  ResinCpuContext * cpu_context = &ed.context;
  gboolean handled;

  ed.thread_id = resin_process_get_current_thread_id ();

  switch (exception_record->ExceptionCode)
  {
    case EXCEPTION_ACCESS_VIOLATION:
    case EXCEPTION_DATATYPE_MISALIGNMENT:
    case EXCEPTION_ARRAY_BOUNDS_EXCEEDED:
      ed.type = RESIN_EXCEPTION_ACCESS_VIOLATION;
      break;
    case EXCEPTION_GUARD_PAGE:
      ed.type = RESIN_EXCEPTION_GUARD_PAGE;
      break;
    case EXCEPTION_ILLEGAL_INSTRUCTION:
    case EXCEPTION_PRIV_INSTRUCTION:
      ed.type = RESIN_EXCEPTION_ILLEGAL_INSTRUCTION;
      break;
    case EXCEPTION_STACK_OVERFLOW:
      ed.type = RESIN_EXCEPTION_STACK_OVERFLOW;
      break;
    case EXCEPTION_FLT_DENORMAL_OPERAND:
    case EXCEPTION_FLT_DIVIDE_BY_ZERO:
    case EXCEPTION_FLT_INEXACT_RESULT:
    case EXCEPTION_FLT_INVALID_OPERATION:
    case EXCEPTION_FLT_OVERFLOW:
    case EXCEPTION_FLT_STACK_CHECK:
    case EXCEPTION_FLT_UNDERFLOW:
    case EXCEPTION_INT_DIVIDE_BY_ZERO:
    case EXCEPTION_INT_OVERFLOW:
      ed.type = RESIN_EXCEPTION_ARITHMETIC;
      break;
    case EXCEPTION_BREAKPOINT:
      ed.type = RESIN_EXCEPTION_BREAKPOINT;
      break;
    case EXCEPTION_SINGLE_STEP:
      ed.type = RESIN_EXCEPTION_SINGLE_STEP;
      break;
    default:
      ed.type = RESIN_EXCEPTION_SYSTEM;
      break;
  }

  ed.address = exception_record->ExceptionAddress;

  switch (exception_record->ExceptionCode)
  {
    case EXCEPTION_ACCESS_VIOLATION:
    case EXCEPTION_GUARD_PAGE:
    case EXCEPTION_IN_PAGE_ERROR:
      switch (exception_record->ExceptionInformation[0])
      {
        case 0:
          md->operation = RESIN_MEMOP_READ;
          break;
        case 1:
          md->operation = RESIN_MEMOP_WRITE;
          break;
        case 8:
          md->operation = RESIN_MEMOP_EXECUTE;
          break;
        default:
          md->operation = RESIN_MEMOP_INVALID;
          break;
      }
      md->address =
          GSIZE_TO_POINTER (exception_record->ExceptionInformation[1]);
      break;
    default:
      md->operation = RESIN_MEMOP_INVALID;
      md->address = 0;
      break;
  }

  resin_windows_parse_context (context, cpu_context);
#if defined (HAVE_I386) && GLIB_SIZEOF_VOID_P == 8
  cpu_context->xmm = (ResinX86VectorReg *) &context->Xmm0;
#endif
  ed.native_context = context;

  g_private_set (&resin_active_context_key, context);
  handled = self->handler (&ed, self->handler_data);
  g_private_set (&resin_active_context_key, NULL);

  if (handled)
  {
    resin_windows_unparse_context (cpu_context, context);
    return EXCEPTION_CONTINUE_EXECUTION;
  }

  return EXCEPTION_CONTINUE_SEARCH;
}

CONTEXT *
resin_windows_get_active_exceptor_context (void)
{
  return g_private_get (&resin_active_context_key);
}
