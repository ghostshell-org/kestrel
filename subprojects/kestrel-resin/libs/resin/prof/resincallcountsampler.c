/*
 * Copyright (C) 2008-2026 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 * Copyright (C) 2008 Christian Berentsen <jc.berentsen@gmail.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#include "resincallcountsampler.h"

#include "resininterceptor.h"
#include "resinsymbolutil.h"
#include "resintls.h"

static void resin_call_count_sampler_sampler_iface_init (gpointer g_iface,
    gpointer iface_data);
static void resin_call_count_sampler_listener_iface_init (gpointer g_iface,
    gpointer iface_data);
static void resin_call_count_sampler_dispose (GObject * object);
static void resin_call_count_sampler_finalize (GObject * object);

static ResinSample resin_call_count_sampler_sample (ResinSampler * sampler);

static void resin_call_count_sampler_on_enter (
    ResinInvocationListener * listener, ResinInvocationContext * context);
static void resin_call_count_sampler_on_leave (
    ResinInvocationListener * listener, ResinInvocationContext * context);

struct _ResinCallCountSampler
{
  GObject parent;

  gboolean disposed;

  ResinInterceptor * interceptor;

  volatile gint total_count;

  ResinTlsKey tls_key;
  GMutex mutex;
  GSList * counters;
};

G_DEFINE_TYPE_EXTENDED (ResinCallCountSampler,
                        resin_call_count_sampler,
                        G_TYPE_OBJECT,
                        0,
                        G_IMPLEMENT_INTERFACE (RESIN_TYPE_SAMPLER,
                            resin_call_count_sampler_sampler_iface_init)
                        G_IMPLEMENT_INTERFACE (RESIN_TYPE_INVOCATION_LISTENER,
                            resin_call_count_sampler_listener_iface_init))

static void
resin_call_count_sampler_class_init (ResinCallCountSamplerClass * klass)
{
  GObjectClass * gobject_class = G_OBJECT_CLASS (klass);

  gobject_class->dispose = resin_call_count_sampler_dispose;
  gobject_class->finalize = resin_call_count_sampler_finalize;
}

static void
resin_call_count_sampler_sampler_iface_init (gpointer g_iface,
                                           gpointer iface_data)
{
  ResinSamplerInterface * iface = g_iface;

  iface->sample = resin_call_count_sampler_sample;
}

static void
resin_call_count_sampler_listener_iface_init (gpointer g_iface,
                                            gpointer iface_data)
{
  ResinInvocationListenerInterface * iface = g_iface;

  iface->on_enter = resin_call_count_sampler_on_enter;
  iface->on_leave = resin_call_count_sampler_on_leave;
}

static void
resin_call_count_sampler_init (ResinCallCountSampler * self)
{
  self->interceptor = resin_interceptor_obtain ();

  self->tls_key = resin_tls_key_new ();
  g_mutex_init (&self->mutex);
}

static void
resin_call_count_sampler_dispose (GObject * object)
{
  ResinCallCountSampler * self = RESIN_CALL_COUNT_SAMPLER (object);

  if (!self->disposed)
  {
    self->disposed = TRUE;

    resin_interceptor_detach (self->interceptor, RESIN_INVOCATION_LISTENER (self));
    g_object_unref (self->interceptor);
  }

  G_OBJECT_CLASS (resin_call_count_sampler_parent_class)->dispose (object);
}

static void
resin_call_count_sampler_finalize (GObject * object)
{
  ResinCallCountSampler * self = RESIN_CALL_COUNT_SAMPLER (object);

  resin_tls_key_free (self->tls_key);
  g_mutex_clear (&self->mutex);

  g_slist_foreach (self->counters, (GFunc) g_free, NULL);
  g_slist_free (self->counters);

  G_OBJECT_CLASS (resin_call_count_sampler_parent_class)->finalize (object);
}

ResinSampler *
resin_call_count_sampler_new (gpointer first_function,
                            ...)
{
  ResinSampler * sampler;
  va_list args;

  va_start (args, first_function);
  sampler = resin_call_count_sampler_new_valist (first_function, args);
  va_end (args);

  return sampler;
}

ResinSampler *
resin_call_count_sampler_new_valist (gpointer first_function,
                                   va_list args)
{
  ResinSampler * sampler;
  GPtrArray * functions;
  gpointer function;

  functions = g_ptr_array_sized_new (16);

  for (function = first_function;
      function != NULL;
      function = va_arg (args, gpointer))
  {
    g_ptr_array_add (functions, function);
  }

  sampler = resin_call_count_sampler_newv (functions->pdata, functions->len);

  g_ptr_array_unref (functions);

  return sampler;
}

ResinSampler *
resin_call_count_sampler_newv (gpointer * functions,
                             guint n_functions)
{
  ResinCallCountSampler * sampler;

  sampler = g_object_new (RESIN_TYPE_CALL_COUNT_SAMPLER, NULL);

  if (n_functions > 0)
  {
    ResinInterceptor * interceptor;
    guint i;

    interceptor = resin_interceptor_obtain ();
    resin_interceptor_ignore_current_thread (interceptor);
    resin_interceptor_begin_transaction (interceptor);

    for (i = 0; i != n_functions; i++)
      resin_call_count_sampler_add_function (sampler, functions[i]);

    resin_interceptor_end_transaction (interceptor);
    resin_interceptor_unignore_current_thread (interceptor);
    g_object_unref (interceptor);
  }

  return RESIN_SAMPLER (sampler);
}

ResinSampler *
resin_call_count_sampler_new_by_name (const gchar * first_function_name,
                                    ...)
{
  ResinSampler * sampler;
  va_list args;

  va_start (args, first_function_name);
  sampler = resin_call_count_sampler_new_by_name_valist (first_function_name,
      args);
  va_end (args);

  return sampler;
}

ResinSampler *
resin_call_count_sampler_new_by_name_valist (const gchar * first_function_name,
                                           va_list args)
{
  ResinSampler * sampler;
  GPtrArray * functions;
  const gchar * name;

  functions = g_ptr_array_sized_new (16);

  for (name = first_function_name;
      name != NULL;
      name = va_arg (args, const gchar *))
  {
    gpointer address = resin_find_function (name);
    if (address != NULL)
      g_ptr_array_add (functions, address);
  }

  sampler = resin_call_count_sampler_newv (functions->pdata, functions->len);

  g_ptr_array_unref (functions);

  return sampler;
}

void
resin_call_count_sampler_add_function (ResinCallCountSampler * self,
                                     gpointer function)
{
  resin_interceptor_attach (self->interceptor, function,
      RESIN_INVOCATION_LISTENER (self), NULL);
}

ResinSample
resin_call_count_sampler_peek_total_count (ResinCallCountSampler * self)
{
  return g_atomic_int_get (&self->total_count);
}

static ResinSample
resin_call_count_sampler_sample (ResinSampler * sampler)
{
  ResinCallCountSampler * self;
  ResinSample * counter;

  self = RESIN_CALL_COUNT_SAMPLER (sampler);

  counter = (ResinSample *) resin_tls_key_get_value (self->tls_key);
  if (counter != NULL)
    return *counter;
  else
    return 0;
}

static void
resin_call_count_sampler_on_enter (ResinInvocationListener * listener,
                                 ResinInvocationContext * context)
{
  ResinCallCountSampler * self;
  ResinSample * counter;

  self = RESIN_CALL_COUNT_SAMPLER (listener);

  resin_interceptor_ignore_current_thread (self->interceptor);

  counter = (ResinSample *) resin_tls_key_get_value (self->tls_key);
  if (counter == NULL)
  {
    counter = g_new0 (ResinSample, 1);

    g_mutex_lock (&self->mutex);
    self->counters = g_slist_prepend (self->counters, counter);
    g_mutex_unlock (&self->mutex);

    resin_tls_key_set_value (self->tls_key, counter);
  }

  g_atomic_int_inc (&self->total_count);
  (*counter)++;
}

static void
resin_call_count_sampler_on_leave (ResinInvocationListener * listener,
                                 ResinInvocationContext * context)
{
  ResinCallCountSampler * self = RESIN_CALL_COUNT_SAMPLER (listener);

  resin_interceptor_unignore_current_thread (self->interceptor);
}
