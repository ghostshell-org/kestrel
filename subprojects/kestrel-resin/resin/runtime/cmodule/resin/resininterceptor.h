#ifndef __RESIN_INTERCEPTOR_H__
#define __RESIN_INTERCEPTOR_H__

#include "resindefs.h"

#define RESIN_IC_GET_THREAD_DATA(ic, data_type) ((data_type *) \
    resin_invocation_context_get_listener_thread_data (ic, sizeof (data_type)))
#define RESIN_IC_GET_FUNC_DATA(ic, data_type) ((data_type) \
    resin_invocation_context_get_listener_function_data (ic))
#define RESIN_IC_GET_INVOCATION_DATA(ic, data_type) ((data_type *) \
    resin_invocation_context_get_listener_invocation_data (ic, \
        sizeof (data_type)))

#define RESIN_IC_GET_REPLACEMENT_DATA(ctx, data_type) \
    ((data_type) resin_invocation_context_get_replacement_data (ctx))

typedef struct _ResinInvocationContext ResinInvocationContext;
typedef struct _ResinInvocationBackend ResinInvocationBackend;

struct _ResinInvocationContext
{
  GCallback function;
  ResinCpuContext * cpu_context;
  gint system_error;

  ResinInvocationBackend * backend;
};

ResinInvocationContext * resin_interceptor_get_current_invocation (void);

gpointer resin_invocation_context_get_nth_argument (ResinInvocationContext * ic,
    guint n);
void resin_invocation_context_replace_nth_argument (ResinInvocationContext * ic,
    guint n, gpointer value);
gpointer resin_invocation_context_get_return_value (ResinInvocationContext * ic);
void resin_invocation_context_replace_return_value (ResinInvocationContext * ic,
    gpointer value);

gpointer resin_invocation_context_get_return_address (ResinInvocationContext * ic);

guint resin_invocation_context_get_thread_id (ResinInvocationContext * ic);
guint resin_invocation_context_get_depth (ResinInvocationContext * ic);

gpointer resin_invocation_context_get_listener_thread_data (
    ResinInvocationContext * ic, gsize required_size);
gpointer resin_invocation_context_get_listener_function_data (
    ResinInvocationContext * ic);
gpointer resin_invocation_context_get_listener_invocation_data (
    ResinInvocationContext * ic, gsize required_size);

gpointer resin_invocation_context_get_replacement_data (
    ResinInvocationContext * ic);

#endif
