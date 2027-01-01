/*
 * Copyright (C) 2010-2025 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 * Copyright (C) 2020 Matt Oh <oh.jeongwook@gmail.com>
 * Copyright (C) 2024 Francesco Tamagni <mrmacete@protonmail.ch>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#include "resinsymbolutil.h"

#include "resin-init.h"
#include "resindarwinsymbolicator-priv.h"

#include <mach-o/dyld.h>

#include <capstone.h>
#if defined (HAVE_I386)
# include "resinx86reader.h"
#elif defined (HAVE_ARM64)
# include "resinarm64reader.h"
#endif

static void do_deinit (void);

static GArray * resin_pointer_array_new_empty (void);
static GArray * resin_pointer_array_new_take_addresses (ResinAddress * addresses,
    gsize len);

static void resin_add_symbolicator_module (ResinModuleRegistry * registry,
    ResinModule * module, gpointer user_data);
static void resin_clear_symbolicator_object (void);

G_LOCK_DEFINE_STATIC (symbolicator);
static ResinDarwinSymbolicator * symbolicator = NULL;
static GPtrArray * added_module_paths = NULL;

static gulong invalidator_added_handler = 0;
static gulong invalidator_removed_handler = 0;

static ResinDarwinSymbolicator *
resin_try_obtain_symbolicator (void)
{
  ResinDarwinSymbolicator * result = NULL;

  G_LOCK (symbolicator);

  if (symbolicator != NULL && added_module_paths->len != 0)
  {
    if (!_resin_darwin_symbolicator_add_modules (symbolicator,
        added_module_paths))
    {
      g_clear_object (&symbolicator);
    }
    g_ptr_array_set_size (added_module_paths, 0);
  }

  if (symbolicator == NULL)
  {
    symbolicator =
        resin_darwin_symbolicator_new_with_task (mach_task_self (), NULL);
  }

  if (invalidator_added_handler == 0)
  {
    ResinModuleRegistry * registry;

    g_assert (invalidator_removed_handler == 0);
    registry = resin_module_registry_obtain ();

    added_module_paths = g_ptr_array_new_with_free_func (g_free);

    resin_module_registry_lock (registry);

    invalidator_added_handler = g_signal_connect (registry, "module-added",
        G_CALLBACK (resin_add_symbolicator_module), NULL);
    invalidator_removed_handler = g_signal_connect (registry, "module-removed",
        G_CALLBACK ((GClosureNotify) resin_clear_symbolicator_object), NULL);

    resin_module_registry_unlock (registry);

    _resin_register_early_destructor (do_deinit);
  }

  if (symbolicator != NULL)
    result = g_object_ref (symbolicator);

  G_UNLOCK (symbolicator);

  return result;
}

static void
do_deinit (void)
{
  G_LOCK (symbolicator);

  g_clear_object (&symbolicator);

  if (invalidator_added_handler != 0)
  {
    ResinModuleRegistry * registry;

    g_assert (invalidator_removed_handler != 0);
    registry = resin_module_registry_obtain ();

    resin_module_registry_lock (registry);

    g_signal_handler_disconnect (registry, invalidator_added_handler);
    invalidator_added_handler = 0;

    g_signal_handler_disconnect (registry, invalidator_removed_handler);
    invalidator_removed_handler = 0;

    resin_module_registry_unlock (registry);

    g_clear_pointer (&added_module_paths, g_ptr_array_unref);
  }

  G_UNLOCK (symbolicator);
}

gboolean
resin_symbol_details_from_address (gpointer address,
                                 ResinDebugSymbolDetails * details)
{
  gboolean success;
  ResinDarwinSymbolicator * symbolicator;

  if ((symbolicator = resin_try_obtain_symbolicator ()) == NULL)
    return FALSE;

  success = resin_darwin_symbolicator_details_from_address (symbolicator,
      RESIN_ADDRESS (address), details);

  g_object_unref (symbolicator);

  return success;
}

gchar *
resin_symbol_name_from_address (gpointer address)
{
  gchar * name;
  ResinDarwinSymbolicator * symbolicator;

  if ((symbolicator = resin_try_obtain_symbolicator ()) == NULL)
    return NULL;

  name = resin_darwin_symbolicator_name_from_address (symbolicator,
      RESIN_ADDRESS (address));

  g_object_unref (symbolicator);

  return name;
}

gpointer
resin_find_function (const gchar * name)
{
  gpointer address;
  ResinDarwinSymbolicator * symbolicator;

  if ((symbolicator = resin_try_obtain_symbolicator ()) == NULL)
    return NULL;

  address = GSIZE_TO_POINTER (
      resin_darwin_symbolicator_find_function (symbolicator, name));

  g_object_unref (symbolicator);

  return address;
}

GArray *
resin_find_functions_named (const gchar * name)
{
  ResinDarwinSymbolicator * symbolicator;
  ResinAddress * addresses;
  gsize len;

  if ((symbolicator = resin_try_obtain_symbolicator ()) == NULL)
    return resin_pointer_array_new_empty ();

  addresses =
      resin_darwin_symbolicator_find_functions_named (symbolicator, name, &len);

  g_object_unref (symbolicator);

  return resin_pointer_array_new_take_addresses (addresses, len);
}

GArray *
resin_find_functions_matching (const gchar * str)
{
  ResinDarwinSymbolicator * symbolicator;
  ResinAddress * addresses;
  gsize len;

  if ((symbolicator = resin_try_obtain_symbolicator ()) == NULL)
    return resin_pointer_array_new_empty ();

  addresses =
      resin_darwin_symbolicator_find_functions_matching (symbolicator, str, &len);

  g_object_unref (symbolicator);

  return resin_pointer_array_new_take_addresses (addresses, len);
}

gboolean
resin_load_symbols (const gchar * path)
{
  return FALSE;
}

static GArray *
resin_pointer_array_new_empty (void)
{
  return g_array_new (FALSE, FALSE, sizeof (gpointer));
}

static GArray *
resin_pointer_array_new_take_addresses (ResinAddress * addresses,
                                      gsize len)
{
  GArray * result;
  gsize i;

  result = g_array_sized_new (FALSE, FALSE, sizeof (gpointer), len);

  for (i = 0; i != len; i++)
  {
    gpointer address = GSIZE_TO_POINTER (addresses[i]);
    g_array_append_val (result, address);
  }

  g_free (addresses);

  return result;
}

static void
resin_add_symbolicator_module (ResinModuleRegistry * registry,
                             ResinModule * module,
                             gpointer user_data)
{
  G_LOCK (symbolicator);

  if (symbolicator != NULL)
  {
    g_ptr_array_add (added_module_paths,
        g_strdup (resin_module_get_path (module)));
  }

  G_UNLOCK (symbolicator);
}

static void
resin_clear_symbolicator_object (void)
{
  G_LOCK (symbolicator);

  g_clear_object (&symbolicator);
  g_ptr_array_set_size (added_module_paths, 0);

  G_UNLOCK (symbolicator);
}
