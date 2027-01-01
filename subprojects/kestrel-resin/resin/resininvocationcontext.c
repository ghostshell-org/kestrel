/*
 * Copyright (C) 2008-2019 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#include "resininvocationcontext.h"

#include "resininterceptor-priv.h"

ResinPointCut
resin_invocation_context_get_point_cut (ResinInvocationContext * context)
{
  return context->backend->get_point_cut (context);
}

gpointer
resin_invocation_context_get_nth_argument (ResinInvocationContext * context,
                                         guint n)
{
  return resin_cpu_context_get_nth_argument (context->cpu_context, n);
}

void
resin_invocation_context_replace_nth_argument (ResinInvocationContext * context,
                                             guint n,
                                             gpointer value)
{
  resin_cpu_context_replace_nth_argument (context->cpu_context, n, value);
}

gpointer
resin_invocation_context_get_return_value (ResinInvocationContext * context)
{
  return resin_cpu_context_get_return_value (context->cpu_context);
}

void
resin_invocation_context_replace_return_value (ResinInvocationContext * context,
                                             gpointer value)
{
  resin_cpu_context_replace_return_value (context->cpu_context, value);
}

gpointer
resin_invocation_context_get_return_address (ResinInvocationContext * context)
{
  return _resin_interceptor_peek_top_caller_return_address ();
}

guint
resin_invocation_context_get_thread_id (ResinInvocationContext * context)
{
  return context->backend->get_thread_id (context);
}

guint
resin_invocation_context_get_depth (ResinInvocationContext * context)
{
  return context->backend->get_depth (context);
}

gpointer
resin_invocation_context_get_listener_thread_data (
    ResinInvocationContext * context,
    gsize required_size)
{
  return context->backend->get_listener_thread_data (context, required_size);
}

gpointer
resin_invocation_context_get_listener_function_data (
    ResinInvocationContext * context)
{
  return context->backend->get_listener_function_data (context);
}

gpointer
resin_invocation_context_get_listener_invocation_data (
    ResinInvocationContext * context,
    gsize required_size)
{
  return context->backend->get_listener_invocation_data (context,
      required_size);
}

gpointer
resin_invocation_context_get_replacement_data (ResinInvocationContext * context)
{
  return context->backend->get_replacement_data (context);
}
