/*
 * Copyright (C) 2015-2026 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 * Copyright (C) 2020 Francesco Tamagni <mrmacete@protonmail.ch>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#ifndef __RESIN_EXCEPTOR_H__
#define __RESIN_EXCEPTOR_H__

#include <resin/resinmemory.h>
#include <resin/resinprocess.h>
#include <setjmp.h>

G_BEGIN_DECLS

#define RESIN_TYPE_EXCEPTOR (resin_exceptor_get_type ())
G_DECLARE_FINAL_TYPE (ResinExceptor, resin_exceptor, RESIN, EXCEPTOR, GObject)

typedef enum {
  RESIN_EXCEPTOR_MODE_FULL,
  RESIN_EXCEPTOR_MODE_HANDLER_ONLY,
  RESIN_EXCEPTOR_MODE_OFF
} ResinExceptorMode;

#if defined (RESIN_GIR_COMPILATION)
  typedef int ResinExceptorNativeJmpBuf;
#elif defined (G_OS_WIN32) || defined (G_OS_NONE)
# define RESIN_NATIVE_SETJMP(env) setjmp (env)
# define RESIN_NATIVE_LONGJMP longjmp
  typedef jmp_buf ResinExceptorNativeJmpBuf;
#else
# define RESIN_NATIVE_SETJMP(env) sigsetjmp (env, FALSE)
# define RESIN_NATIVE_LONGJMP siglongjmp
  typedef sigjmp_buf ResinExceptorNativeJmpBuf;
#endif

typedef struct _ResinExceptionDetails ResinExceptionDetails;
typedef guint ResinExceptionType;
typedef struct _ResinExceptionMemoryDetails ResinExceptionMemoryDetails;
typedef gboolean (* ResinExceptionHandler) (ResinExceptionDetails * details,
    gpointer user_data);

typedef struct _ResinExceptorScope ResinExceptorScope;

enum _ResinExceptionType
{
  RESIN_EXCEPTION_ABORT = 1,
  RESIN_EXCEPTION_ACCESS_VIOLATION,
  RESIN_EXCEPTION_GUARD_PAGE,
  RESIN_EXCEPTION_ILLEGAL_INSTRUCTION,
  RESIN_EXCEPTION_STACK_OVERFLOW,
  RESIN_EXCEPTION_ARITHMETIC,
  RESIN_EXCEPTION_BREAKPOINT,
  RESIN_EXCEPTION_SINGLE_STEP,
  RESIN_EXCEPTION_SYSTEM
};

struct _ResinExceptionMemoryDetails
{
  ResinMemoryOperation operation;
  gpointer address;
};

struct _ResinExceptionDetails
{
  ResinThreadId thread_id;
  ResinExceptionType type;
  gpointer address;
  ResinExceptionMemoryDetails memory;
  ResinCpuContext context;
  gpointer native_context;
};

struct _ResinExceptorScope
{
  ResinExceptionDetails exception;

  /*< private */
  gboolean exception_occurred;
  gpointer padding[2];
  ResinExceptorNativeJmpBuf env;

  ResinExceptorScope * next;
};

RESIN_API void resin_exceptor_set_mode (ResinExceptorMode mode);

RESIN_API ResinExceptor * resin_exceptor_obtain (void);

RESIN_API void resin_exceptor_reset (ResinExceptor * self);

RESIN_API void resin_exceptor_add (ResinExceptor * self, ResinExceptionHandler func,
    gpointer user_data);
RESIN_API void resin_exceptor_remove (ResinExceptor * self, ResinExceptionHandler func,
    gpointer user_data);

#if defined (_MSC_VER) && defined (HAVE_I386) && GLIB_SIZEOF_VOID_P == 8
/*
 * On MSVC/x86_64 setjmp() is actually an intrinsic that calls _setjmp() with a
 * a hidden second argument specifying the frame pointer. This makes sense when
 * the longjmp() is guaranteed to happen from code we control, but is not
 * reliable otherwise.
 */
# define resin_exceptor_try(self, scope) ( \
    _resin_exceptor_prepare_try (self, scope), \
    ((int (*) (jmp_buf env, void * frame_pointer)) _setjmp) ( \
        (scope)->env, NULL) == 0)
#else
# define resin_exceptor_try(self, scope) ( \
    _resin_exceptor_prepare_try (self, scope), \
    RESIN_NATIVE_SETJMP ((scope)->env) == 0)
#endif
RESIN_API gboolean resin_exceptor_catch (ResinExceptor * self,
    ResinExceptorScope * scope);
RESIN_API gboolean resin_exceptor_has_scope (ResinExceptor * self,
    ResinThreadId thread_id);

RESIN_API gchar * resin_exception_details_to_string (
    const ResinExceptionDetails * details);

RESIN_API void _resin_exceptor_prepare_try (ResinExceptor * self,
    ResinExceptorScope * scope);

G_END_DECLS

#endif
