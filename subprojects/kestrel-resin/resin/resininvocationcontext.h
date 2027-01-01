/*
 * Copyright (C) 2008-2022 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#ifndef __RESIN_INVOCATION_CONTEXT_H__
#define __RESIN_INVOCATION_CONTEXT_H__

#include "resinprocess.h"

#include <resin/resindefs.h>

#define RESIN_IC_GET_THREAD_DATA(context, data_type) \
    ((data_type *) resin_invocation_context_get_listener_thread_data (context, \
        sizeof (data_type)))
#define RESIN_IC_GET_FUNC_DATA(context, data_type) \
    ((data_type) resin_invocation_context_get_listener_function_data (context))
#define RESIN_IC_GET_INVOCATION_DATA(context, data_type) \
    ((data_type *) \
        resin_invocation_context_get_listener_invocation_data (context,\
            sizeof (data_type)))

#define RESIN_IC_GET_REPLACEMENT_DATA(ctx, data_type) \
    ((data_type) resin_invocation_context_get_replacement_data (ctx))

typedef struct _ResinInvocationBackend ResinInvocationBackend;
typedef struct _ResinInvocationContext ResinInvocationContext;
typedef guint ResinPointCut;

struct _ResinInvocationBackend
{
  ResinPointCut (* get_point_cut) (ResinInvocationContext * context);

  ResinThreadId (* get_thread_id) (ResinInvocationContext * context);
  guint (* get_depth) (ResinInvocationContext * context);

  gpointer (* get_listener_thread_data) (ResinInvocationContext * context,
      gsize required_size);
  gpointer (* get_listener_function_data) (ResinInvocationContext * context);
  gpointer (* get_listener_invocation_data) (
      ResinInvocationContext * context, gsize required_size);

  gpointer (* get_replacement_data) (ResinInvocationContext * context);

  gpointer state;
  gpointer data;
};

struct _ResinInvocationContext
{
  gpointer function;
  ResinCpuContext * cpu_context;
  gint system_error;

  /*< private */
  ResinInvocationBackend * backend;
};

enum _ResinPointCut
{
  RESIN_POINT_ENTER,
  RESIN_POINT_LEAVE
};

G_BEGIN_DECLS

RESIN_API ResinPointCut resin_invocation_context_get_point_cut (
    ResinInvocationContext * context);

RESIN_API gpointer resin_invocation_context_get_nth_argument (
    ResinInvocationContext * context, guint n);
RESIN_API void resin_invocation_context_replace_nth_argument (
    ResinInvocationContext * context, guint n, gpointer value);
RESIN_API gpointer resin_invocation_context_get_return_value (
    ResinInvocationContext * context);
RESIN_API void resin_invocation_context_replace_return_value (
    ResinInvocationContext * context, gpointer value);

RESIN_API gpointer resin_invocation_context_get_return_address (
    ResinInvocationContext * context);

RESIN_API guint resin_invocation_context_get_thread_id (
    ResinInvocationContext * context);
RESIN_API guint resin_invocation_context_get_depth (
    ResinInvocationContext * context);

RESIN_API gpointer resin_invocation_context_get_listener_thread_data (
    ResinInvocationContext * context, gsize required_size);
RESIN_API gpointer resin_invocation_context_get_listener_function_data (
    ResinInvocationContext * context);
RESIN_API gpointer resin_invocation_context_get_listener_invocation_data (
    ResinInvocationContext * context, gsize required_size);

RESIN_API gpointer resin_invocation_context_get_replacement_data (
    ResinInvocationContext * context);

G_END_DECLS

#endif
