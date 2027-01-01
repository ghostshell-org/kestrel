/*
 * Copyright (C) 2019-2026 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#ifndef __RESIN_CMODULE_H__
#define __RESIN_CMODULE_H__

#include <resin/resinmemory.h>

G_BEGIN_DECLS

#define RESIN_TYPE_CMODULE (resin_cmodule_get_type ())
G_DECLARE_DERIVABLE_TYPE (ResinCModule, resin_cmodule, RESIN, CMODULE, GObject)

typedef struct _ResinCModuleOptions ResinCModuleOptions;
typedef guint ResinCModuleToolchain;
typedef struct _ResinCDefineDetails ResinCDefineDetails;
typedef struct _ResinCHeaderDetails ResinCHeaderDetails;
typedef guint ResinCHeaderKind;
typedef struct _ResinCSymbolDetails ResinCSymbolDetails;

typedef void (* ResinFoundCDefineFunc) (const ResinCDefineDetails * details,
    gpointer user_data);
typedef void (* ResinFoundCHeaderFunc) (const ResinCHeaderDetails * details,
    gpointer user_data);
typedef void (* ResinFoundCSymbolFunc) (const ResinCSymbolDetails * details,
    gpointer user_data);

struct _ResinCModuleClass
{
  GObjectClass parent_class;

  void (* add_define) (ResinCModule * cm, const gchar * name,
      const gchar * value);
  void (* add_symbol) (ResinCModule * cm, const gchar * name,
      gconstpointer value);
  gboolean (* load) (ResinCModule * cm, ResinMemoryRange * range,
      GError ** error);
  void (* unload) (ResinCModule * cm, const ResinMemoryRange * range);
  void (* enumerate_symbols) (ResinCModule * cm, ResinFoundCSymbolFunc func,
      gpointer user_data);
  gpointer (* find_symbol_by_name) (ResinCModule * cm, const gchar * name);
  void (* drop_metadata) (ResinCModule * cm);
};

struct _ResinCModuleOptions
{
  ResinCModuleToolchain toolchain;
};

enum _ResinCModuleToolchain
{
  RESIN_CMODULE_TOOLCHAIN_ANY,
  RESIN_CMODULE_TOOLCHAIN_INTERNAL,
  RESIN_CMODULE_TOOLCHAIN_EXTERNAL
};

struct _ResinCDefineDetails
{
  const gchar * name;
  const gchar * value;
};

struct _ResinCHeaderDetails
{
  const gchar * name;
  const gchar * data;
  guint size;
  ResinCHeaderKind kind;
};

enum _ResinCHeaderKind
{
  RESIN_CHEADER_KESTREL,
  RESIN_CHEADER_TCC
};

struct _ResinCSymbolDetails
{
  const gchar * name;
  gpointer address;
};

RESIN_API ResinCModule * resin_cmodule_new (const gchar * source, GBytes * binary,
    const ResinCModuleOptions * options, GError ** error);

RESIN_API const ResinMemoryRange * resin_cmodule_get_range (ResinCModule * self);

RESIN_API void resin_cmodule_add_symbol (ResinCModule * self, const gchar * name,
    gconstpointer value);

RESIN_API gboolean resin_cmodule_link (ResinCModule * self, GError ** error);

RESIN_API void resin_cmodule_enumerate_builtin_defines (ResinFoundCDefineFunc func,
    gpointer user_data);
RESIN_API void resin_cmodule_enumerate_builtin_headers (ResinFoundCHeaderFunc func,
    gpointer user_data);
RESIN_API void resin_cmodule_enumerate_symbols (ResinCModule * self,
    ResinFoundCSymbolFunc func, gpointer user_data);
RESIN_API gpointer resin_cmodule_find_symbol_by_name (ResinCModule * self,
    const gchar * name);

RESIN_API void resin_cmodule_drop_metadata (ResinCModule * self);

G_END_DECLS

#endif
