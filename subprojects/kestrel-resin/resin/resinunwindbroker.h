/*
 * Copyright (C) 2024-2025 Francesco Tamagni <mrmacete@protonmail.ch>
 * Copyright (C) 2024-2026 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#ifndef __RESIN_UNWIND_BROKER_H__
#define __RESIN_UNWIND_BROKER_H__

#include <resin/resindefs.h>
#include <resin/resinmemory.h>

G_BEGIN_DECLS

#define RESIN_TYPE_UNWIND_BROKER (resin_unwind_broker_get_type ())
G_DECLARE_FINAL_TYPE (ResinUnwindBroker, resin_unwind_broker, RESIN, UNWIND_BROKER,
                      GObject)

#define RESIN_TYPE_UNWIND_SECTIONS_PROVIDER \
    (resin_unwind_sections_provider_get_type ())
G_DECLARE_INTERFACE (ResinUnwindSectionsProvider, resin_unwind_sections_provider,
                     RESIN, UNWIND_SECTIONS_PROVIDER, GObject)

#define RESIN_TYPE_UNWIND_PC_TRANSLATOR (resin_unwind_pc_translator_get_type ())
G_DECLARE_INTERFACE (ResinUnwindPcTranslator, resin_unwind_pc_translator, RESIN,
                     UNWIND_PC_TRANSLATOR, GObject)

struct _ResinUnwindSectionsProviderInterface
{
  GTypeInterface parent;

  const ResinMemoryRange * (* get_range) (ResinUnwindSectionsProvider * self);
  gboolean (* fill) (ResinUnwindSectionsProvider * self, ResinAddress address,
      gpointer info);
};

struct _ResinUnwindPcTranslatorInterface
{
  GTypeInterface parent;

  ResinAddress (* translate) (ResinUnwindPcTranslator * self,
      ResinAddress code_address);
  gboolean (* install_resume_context) (ResinUnwindPcTranslator * self,
      gpointer unwind_context, ResinAddress real_resume_ip);
};

RESIN_API ResinUnwindBroker * resin_unwind_broker_obtain (void);

RESIN_API void resin_unwind_broker_add_sections_provider (ResinUnwindBroker * self,
    ResinUnwindSectionsProvider * provider);
RESIN_API void resin_unwind_broker_remove_sections_provider (ResinUnwindBroker * self,
    ResinUnwindSectionsProvider * provider);

RESIN_API void resin_unwind_broker_add_pc_translator (ResinUnwindBroker * self,
    ResinUnwindPcTranslator * translator);
RESIN_API void resin_unwind_broker_remove_pc_translator (ResinUnwindBroker * self,
    ResinUnwindPcTranslator * translator);

RESIN_API const ResinMemoryRange * resin_unwind_sections_provider_get_range (
    ResinUnwindSectionsProvider * self);
RESIN_API gboolean resin_unwind_sections_provider_fill (
    ResinUnwindSectionsProvider * self, ResinAddress address, gpointer info);

RESIN_API ResinAddress resin_unwind_pc_translator_translate (
    ResinUnwindPcTranslator * self, ResinAddress code_address);
RESIN_API gboolean resin_unwind_pc_translator_install_resume_context (
    ResinUnwindPcTranslator * self, gpointer unwind_context,
    ResinAddress real_resume_ip);

G_END_DECLS

#endif
