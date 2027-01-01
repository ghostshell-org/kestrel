/*
 * Copyright (C) 2026 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#include "resinelfmoduleresolver.h"

#include "resinelfmodule-priv.h"

typedef struct _ResinElfResolverModule ResinElfResolverModule;

struct _ResinElfModuleResolver
{
  GObject parent;

  GPtrArray * modules;
};

struct _ResinElfResolverModule
{
  ResinElfModule * module;
  ResinAddress load_bias;
  GHashTable * symbols;
};

static void resin_elf_module_resolver_iface_init (gpointer g_iface,
    gpointer iface_data);
static void resin_elf_module_resolver_finalize (GObject * object);
static ResinModule * resin_elf_module_resolver_find_module_by_name (
    ResinModuleResolver * resolver, const gchar * name);
static ResinAddress resin_elf_module_resolver_find_dynamic_address (
    ResinModuleResolver * resolver, const gchar * symbol);
static gboolean resin_elf_module_resolver_find_dynamic_symbol (
    ResinModuleResolver * resolver, const gchar * symbol,
    ResinDynamicSymbolDetails * details);

static GHashTable * resin_elf_resolver_module_get_symbols (
    ResinElfResolverModule * self);
static gboolean resin_elf_resolver_module_collect_symbol (
    const ResinElfSymbolDetails * details, gpointer user_data);
static void resin_elf_resolver_module_free (ResinElfResolverModule * self);

G_DEFINE_TYPE_WITH_CODE (ResinElfModuleResolver,
                         resin_elf_module_resolver,
                         G_TYPE_OBJECT,
                         G_IMPLEMENT_INTERFACE (RESIN_TYPE_MODULE_RESOLVER,
                             resin_elf_module_resolver_iface_init))

static void
resin_elf_module_resolver_class_init (ResinElfModuleResolverClass * klass)
{
  GObjectClass * object_class = G_OBJECT_CLASS (klass);

  object_class->finalize = resin_elf_module_resolver_finalize;
}

static void
resin_elf_module_resolver_iface_init (gpointer g_iface,
                                    gpointer iface_data)
{
  ResinModuleResolverInterface * iface = g_iface;

  iface->find_module_by_name = resin_elf_module_resolver_find_module_by_name;
  iface->find_dynamic_address = resin_elf_module_resolver_find_dynamic_address;
  iface->find_dynamic_symbol = resin_elf_module_resolver_find_dynamic_symbol;
}

static void
resin_elf_module_resolver_init (ResinElfModuleResolver * self)
{
  self->modules = g_ptr_array_new_with_free_func (
      (GDestroyNotify) resin_elf_resolver_module_free);
}

static void
resin_elf_module_resolver_finalize (GObject * object)
{
  ResinElfModuleResolver * self = RESIN_ELF_MODULE_RESOLVER (object);

  g_ptr_array_unref (self->modules);

  G_OBJECT_CLASS (resin_elf_module_resolver_parent_class)->finalize (object);
}

ResinElfModuleResolver *
resin_elf_module_resolver_new (void)
{
  return g_object_new (RESIN_TYPE_ELF_MODULE_RESOLVER, NULL);
}

void
resin_elf_module_resolver_add_module (ResinElfModuleResolver * self,
                                    ResinElfModule * module,
                                    ResinAddress base_address)
{
  ResinElfResolverModule * m;

  m = g_slice_new (ResinElfResolverModule);
  m->module = g_object_ref (module);
  m->load_bias = base_address - resin_elf_module_get_base_address (module);
  m->symbols = NULL;

  g_ptr_array_add (self->modules, m);
}

static ResinModule *
resin_elf_module_resolver_find_module_by_name (ResinModuleResolver * resolver,
                                             const gchar * name)
{
  return NULL;
}

static ResinAddress
resin_elf_module_resolver_find_dynamic_address (ResinModuleResolver * resolver,
                                              const gchar * symbol)
{
  ResinDynamicSymbolDetails details;

  if (!resin_elf_module_resolver_find_dynamic_symbol (resolver, symbol,
      &details) || details.indirect)
  {
    return 0;
  }

  return details.address;
}

static gboolean
resin_elf_module_resolver_find_dynamic_symbol (ResinModuleResolver * resolver,
                                             const gchar * symbol,
                                             ResinDynamicSymbolDetails * details)
{
  ResinElfModuleResolver * self = RESIN_ELF_MODULE_RESOLVER (resolver);
  guint i;

  for (i = 0; i != self->modules->len; i++)
  {
    ResinElfResolverModule * m = g_ptr_array_index (self->modules, i);
    const ResinDynamicSymbolDetails * d;

    d = g_hash_table_lookup (resin_elf_resolver_module_get_symbols (m), symbol);
    if (d != NULL)
    {
      *details = *d;
      return TRUE;
    }
  }

  details->address = 0;
  details->indirect = FALSE;

  return FALSE;
}

static GHashTable *
resin_elf_resolver_module_get_symbols (ResinElfResolverModule * self)
{
  if (self->symbols == NULL)
  {
    self->symbols =
        g_hash_table_new_full (g_str_hash, g_str_equal, NULL, g_free);
    _resin_elf_module_enumerate_default_dynamic_symbols (self->module,
        resin_elf_resolver_module_collect_symbol, self);
  }

  return self->symbols;
}

static gboolean
resin_elf_resolver_module_collect_symbol (const ResinElfSymbolDetails * details,
                                        gpointer user_data)
{
  ResinElfResolverModule * self = user_data;
  ResinDynamicSymbolDetails * d;

  if (details->shdr_index == RESIN_ELF_SHDR_INDEX_UNDEF)
    return TRUE;

  if (details->bind != RESIN_ELF_BIND_GLOBAL &&
      details->bind != RESIN_ELF_BIND_WEAK)
  {
    return TRUE;
  }

  if (details->type != RESIN_ELF_SYMBOL_FUNC &&
      details->type != RESIN_ELF_SYMBOL_OBJECT &&
      details->type != RESIN_ELF_SYMBOL_GNU_IFUNC)
  {
    return TRUE;
  }

  if (g_hash_table_contains (self->symbols, details->name))
    return TRUE;

  d = g_new (ResinDynamicSymbolDetails, 1);
  d->address = details->address + self->load_bias;
  d->indirect = details->type == RESIN_ELF_SYMBOL_GNU_IFUNC;
  g_hash_table_insert (self->symbols, (gpointer) details->name, d);

  return TRUE;
}

static void
resin_elf_resolver_module_free (ResinElfResolverModule * self)
{
  g_clear_pointer (&self->symbols, g_hash_table_unref);
  g_object_unref (self->module);

  g_slice_free (ResinElfResolverModule, self);
}
