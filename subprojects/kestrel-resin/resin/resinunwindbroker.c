/*
 * Copyright (C) 2024-2025 Francesco Tamagni <mrmacete@protonmail.ch>
 * Copyright (C) 2024-2026 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#include "resinunwindbroker.h"

#include "resininterceptor-priv.h"
#include "resinunwindbroker-priv.h"

struct _ResinUnwindBroker
{
  GObject parent;

  GMutex mutex;

  GPtrArray * sections_providers;
  GPtrArray * pc_translators;

  ResinInterceptor * interceptor;
};

G_DEFINE_TYPE (ResinUnwindBroker, resin_unwind_broker, G_TYPE_OBJECT)
G_DEFINE_INTERFACE (ResinUnwindSectionsProvider, resin_unwind_sections_provider,
                    G_TYPE_OBJECT)
G_DEFINE_INTERFACE (ResinUnwindPcTranslator, resin_unwind_pc_translator,
                    G_TYPE_OBJECT)

static void resin_unwind_broker_dispose (GObject * object);
static void resin_unwind_broker_finalize (GObject * object);

static void the_unwind_broker_weak_notify (gpointer data,
    GObject * where_the_object_was);

static gboolean resin_unwind_pc_translator_default_install_resume_context (
    ResinUnwindPcTranslator * self, gpointer unwind_context,
    ResinAddress real_resume_ip);

G_LOCK_DEFINE_STATIC (the_unwind_broker);
static ResinUnwindBroker * the_unwind_broker = NULL;

static void
resin_unwind_sections_provider_default_init (
    ResinUnwindSectionsProviderInterface * iface)
{
}

static void
resin_unwind_pc_translator_default_init (
    ResinUnwindPcTranslatorInterface * iface)
{
  iface->install_resume_context =
      resin_unwind_pc_translator_default_install_resume_context;
}

static void
resin_unwind_broker_class_init (ResinUnwindBrokerClass * klass)
{
  GObjectClass * object_class = G_OBJECT_CLASS (klass);

  object_class->dispose = resin_unwind_broker_dispose;
  object_class->finalize = resin_unwind_broker_finalize;
}

static void
resin_unwind_broker_init (ResinUnwindBroker * self)
{
  g_mutex_init (&self->mutex);

  self->sections_providers = g_ptr_array_new ();
  self->pc_translators = g_ptr_array_new ();
}

static void
resin_unwind_broker_dispose (GObject * object)
{
  ResinUnwindBroker * self = RESIN_UNWIND_BROKER (object);

  g_mutex_lock (&self->mutex);
  g_ptr_array_set_size (self->sections_providers, 0);
  g_ptr_array_set_size (self->pc_translators, 0);
  g_mutex_unlock (&self->mutex);

  if (self->interceptor != NULL)
  {
    _resin_interceptor_release_unwind_broker (self->interceptor);
    g_clear_object (&self->interceptor);
  }

  G_OBJECT_CLASS (resin_unwind_broker_parent_class)->dispose (object);
}

static void
resin_unwind_broker_finalize (GObject * object)
{
  ResinUnwindBroker * self = RESIN_UNWIND_BROKER (object);

  g_ptr_array_unref (self->sections_providers);
  g_ptr_array_unref (self->pc_translators);

  g_mutex_clear (&self->mutex);

  G_OBJECT_CLASS (resin_unwind_broker_parent_class)->finalize (object);
}

ResinUnwindBroker *
resin_unwind_broker_obtain (void)
{
  ResinUnwindBroker * broker;
  gboolean newly_created = FALSE;

  G_LOCK (the_unwind_broker);

  if (the_unwind_broker != NULL)
  {
    broker = g_object_ref (the_unwind_broker);
  }
  else
  {
    the_unwind_broker = g_object_new (RESIN_TYPE_UNWIND_BROKER, NULL);
    g_object_weak_ref (G_OBJECT (the_unwind_broker),
        the_unwind_broker_weak_notify, NULL);

    broker = the_unwind_broker;
    newly_created = TRUE;
  }

  G_UNLOCK (the_unwind_broker);

  if (newly_created)
  {
    broker->interceptor = resin_interceptor_obtain ();
    _resin_interceptor_retain_unwind_broker (broker->interceptor);
  }

  return broker;
}

static void
the_unwind_broker_weak_notify (gpointer data,
                               GObject * where_the_object_was)
{
  G_LOCK (the_unwind_broker);

  the_unwind_broker = NULL;

  G_UNLOCK (the_unwind_broker);
}

void
resin_unwind_broker_add_sections_provider (ResinUnwindBroker * self,
                                         ResinUnwindSectionsProvider * provider)
{
  g_mutex_lock (&self->mutex);
  g_ptr_array_add (self->sections_providers, provider);
  g_mutex_unlock (&self->mutex);
}

void
resin_unwind_broker_remove_sections_provider (
    ResinUnwindBroker * self,
    ResinUnwindSectionsProvider * provider)
{
  g_mutex_lock (&self->mutex);
  g_ptr_array_remove (self->sections_providers, provider);
  g_mutex_unlock (&self->mutex);
}

void
resin_unwind_broker_add_pc_translator (ResinUnwindBroker * self,
                                     ResinUnwindPcTranslator * translator)
{
  g_mutex_lock (&self->mutex);
  g_ptr_array_add (self->pc_translators, translator);
  g_mutex_unlock (&self->mutex);
}

void
resin_unwind_broker_remove_pc_translator (ResinUnwindBroker * self,
                                        ResinUnwindPcTranslator * translator)
{
  g_mutex_lock (&self->mutex);
  g_ptr_array_remove (self->pc_translators, translator);
  g_mutex_unlock (&self->mutex);
}

gboolean
_resin_unwind_broker_dispatch_sections (ResinAddress address,
                                      gpointer info)
{
  gboolean handled = FALSE;
  ResinUnwindBroker * self;
  guint i;

  G_LOCK (the_unwind_broker);
  self = (the_unwind_broker != NULL) ? g_object_ref (the_unwind_broker) : NULL;
  G_UNLOCK (the_unwind_broker);

  if (self == NULL)
    return FALSE;

  g_mutex_lock (&self->mutex);
  for (i = 0; i != self->sections_providers->len; i++)
  {
    ResinUnwindSectionsProvider * provider =
        g_ptr_array_index (self->sections_providers, i);
    const ResinMemoryRange * range =
        resin_unwind_sections_provider_get_range (provider);
    ResinAddress end = range->base_address + range->size;

    if (address >= range->base_address && address < end)
    {
      handled = resin_unwind_sections_provider_fill (provider, address, info);
      if (handled)
        break;
    }
  }
  g_mutex_unlock (&self->mutex);

  g_object_unref (self);

  return handled;
}

ResinAddress
_resin_unwind_broker_dispatch_translate (ResinAddress code_address)
{
  ResinAddress result = 0;
  ResinUnwindBroker * self;
  guint i;

  G_LOCK (the_unwind_broker);
  self = (the_unwind_broker != NULL) ? g_object_ref (the_unwind_broker) : NULL;
  G_UNLOCK (the_unwind_broker);

  if (self == NULL)
    return 0;

  g_mutex_lock (&self->mutex);
  for (i = 0; i != self->pc_translators->len; i++)
  {
    ResinUnwindPcTranslator * translator =
        g_ptr_array_index (self->pc_translators, i);

    result = resin_unwind_pc_translator_translate (translator, code_address);
    if (result != 0)
      break;
  }
  g_mutex_unlock (&self->mutex);

  g_object_unref (self);

  return result;
}

gboolean
_resin_unwind_broker_dispatch_install_resume_context (gpointer unwind_context,
                                                    ResinAddress real_resume_ip)
{
  gboolean handled = FALSE;
  ResinUnwindBroker * self;
  guint i;

  G_LOCK (the_unwind_broker);
  self = (the_unwind_broker != NULL) ? g_object_ref (the_unwind_broker) : NULL;
  G_UNLOCK (the_unwind_broker);

  if (self == NULL)
    return FALSE;

  g_mutex_lock (&self->mutex);
  for (i = 0; i != self->pc_translators->len; i++)
  {
    ResinUnwindPcTranslator * translator =
        g_ptr_array_index (self->pc_translators, i);

    handled = resin_unwind_pc_translator_install_resume_context (translator,
        unwind_context, real_resume_ip);
    if (handled)
      break;
  }
  g_mutex_unlock (&self->mutex);

  g_object_unref (self);

  return handled;
}

const ResinMemoryRange *
resin_unwind_sections_provider_get_range (ResinUnwindSectionsProvider * self)
{
  return RESIN_UNWIND_SECTIONS_PROVIDER_GET_IFACE (self)->get_range (self);
}

gboolean
resin_unwind_sections_provider_fill (ResinUnwindSectionsProvider * self,
                                   ResinAddress address,
                                   gpointer info)
{
  return RESIN_UNWIND_SECTIONS_PROVIDER_GET_IFACE (self)->fill (self, address,
      info);
}

ResinAddress
resin_unwind_pc_translator_translate (ResinUnwindPcTranslator * self,
                                    ResinAddress code_address)
{
  return RESIN_UNWIND_PC_TRANSLATOR_GET_IFACE (self)->translate (self,
      code_address);
}

gboolean
resin_unwind_pc_translator_install_resume_context (ResinUnwindPcTranslator * self,
                                                 gpointer unwind_context,
                                                 ResinAddress real_resume_ip)
{
  return RESIN_UNWIND_PC_TRANSLATOR_GET_IFACE (self)->install_resume_context (
      self, unwind_context, real_resume_ip);
}

static gboolean
resin_unwind_pc_translator_default_install_resume_context (
    ResinUnwindPcTranslator * self,
    gpointer unwind_context,
    ResinAddress real_resume_ip)
{
  return FALSE;
}

#if !defined (HAVE_DARWIN) && !defined (HAVE_LINUX) && \
    !(defined (HAVE_WINDOWS) && GLIB_SIZEOF_VOID_P == 8)

void
_resin_unwind_broker_backend_activate (ResinInterceptor * interceptor)
{
}

void
_resin_unwind_broker_backend_deactivate (void)
{
}

#endif
