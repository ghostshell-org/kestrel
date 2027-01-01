/*
 * Copyright (C) 2025-2026 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#include "resinmoduleregistry-elf.h"

#include "resininterceptor.h"
#if defined (HAVE_I386)
# include "resinx86reader.h"
#elif defined (HAVE_ARM64)
# include "resinarm64reader.h"
#endif

static gboolean resin_register_module (ResinModule * module, gpointer user_data);
static void resin_hook_rtld_notifier (const ResinRtldNotifierDetails * details,
    gpointer user_data);
static void resin_module_registry_on_rtld_notification (ResinInvocationContext * ic,
    gpointer user_data);
static void resin_module_registry_synchronize_modules (void);
static gboolean resin_store_module (ResinModule * module, gpointer user_data);

static ResinModuleRegistry * resin_registry;
static GHashTable * resin_current_modules;
static ResinInterceptor * resin_rtld_interceptor;
static ResinInvocationListener * resin_rtld_call_handler = NULL;
static ResinInvocationListener * resin_rtld_probe_handler = NULL;

void
_resin_module_registry_activate (ResinModuleRegistry * self)
{
  resin_registry = self;
  resin_current_modules =
      g_hash_table_new_full (NULL, NULL, NULL, g_object_unref);
  resin_rtld_interceptor = resin_interceptor_obtain ();

  _resin_module_registry_enumerate_loaded_modules (resin_register_module, self);

  resin_interceptor_begin_transaction (resin_rtld_interceptor);
  _resin_module_registry_enumerate_rtld_notifiers (resin_hook_rtld_notifier, self);
  resin_interceptor_end_transaction (resin_rtld_interceptor);

  /*
   * Ideally we'd want to hook the notifiers first, and then add the initial
   * modules, given that we're holding the registry lock, so any call to a
   * notifier will end up waiting. However, in the event that there's not enough
   * space in the function prologue, Interceptor/CodeAllocator will have to look
   * for a nearby ELF header it can jump through. And to do that it needs to be
   * able to enumerate the modules, and that's why we need to populate the list
   * first. This means there's a small window where a notifier may have been
   * invoked, but we didn't catch it. So we need to synchronize our modules here
   * just in case that happened.
   */
  resin_module_registry_synchronize_modules ();
}

void
_resin_module_registry_deactivate (ResinModuleRegistry * self)
{
  ResinInvocationListener ** handlers[] = {
    &resin_rtld_probe_handler,
    &resin_rtld_call_handler
  };
  guint i;

  for (i = 0; i != G_N_ELEMENTS (handlers); i++)
  {
    ResinInvocationListener ** handler = handlers[i];

    if (*handler != NULL)
    {
      resin_interceptor_detach (resin_rtld_interceptor, *handler);
      g_object_unref (*handler);
      *handler = NULL;
    }
  }

  g_clear_object (&resin_rtld_interceptor);

  g_clear_pointer (&resin_current_modules, g_hash_table_unref);
}

static gboolean
resin_register_module (ResinModule * module,
                     gpointer user_data)
{
  ResinModuleRegistry * registry = user_data;

  g_hash_table_insert (resin_current_modules,
      GSIZE_TO_POINTER (resin_module_get_range (module)->base_address),
      g_object_ref (module));
  _resin_module_registry_register (registry, module);

  return TRUE;
}

static void
resin_hook_rtld_notifier (const ResinRtldNotifierDetails * details,
                        gpointer user_data)
{
  gpointer impl = details->location;
#if defined (HAVE_I386) || defined (HAVE_ARM64)
  G_GNUC_UNUSED cs_insn * first_instruction;
#endif
  gsize offset = 0;
  ResinInvocationListener ** handler;
  ResinAttachOptions options = { .ignorability = RESIN_INVOCATION_UNIGNORABLE };

#if defined (HAVE_I386)
  first_instruction = resin_x86_reader_disassemble_instruction_at (impl);
  if (first_instruction != NULL && first_instruction->id == X86_INS_INT3)
    offset = first_instruction->size;
#elif defined (HAVE_ARM64)
  first_instruction = resin_arm64_reader_disassemble_instruction_at (impl);
  if (first_instruction != NULL && first_instruction->id == ARM64_INS_BRK)
    offset = first_instruction->size;
#endif

  handler = (details->point_cut == RESIN_POINT_LEAVE)
      ? &resin_rtld_call_handler
      : &resin_rtld_probe_handler;
  if (*handler == NULL)
  {
    if (details->point_cut == RESIN_POINT_LEAVE)
    {
      *handler = resin_make_call_listener (NULL,
          resin_module_registry_on_rtld_notification, NULL, NULL);
    }
    else
    {
      *handler = resin_make_probe_listener (
          resin_module_registry_on_rtld_notification, NULL, NULL);
    }
  }

  if (resin_interceptor_attach (resin_rtld_interceptor, impl + offset, *handler,
        &options) == RESIN_ATTACH_WRONG_SIGNATURE)
  {
    options.instrumentation.relocation_policy = RESIN_RELOCATION_FORCED;
    resin_interceptor_attach (resin_rtld_interceptor, impl + offset, *handler,
        &options);
  }
}

static void
resin_module_registry_on_rtld_notification (ResinInvocationContext * ic,
                                          gpointer user_data)
{
  _resin_module_registry_handle_rtld_notification (
      resin_module_registry_synchronize_modules, ic);
}

static void
resin_module_registry_synchronize_modules (void)
{
  GPtrArray * modules;
  GHashTable * loaded_modules;
  guint i;
  ResinModule * module;
  gpointer base_address;
  GQueue added = G_QUEUE_INIT;
  GHashTableIter iter;
  GQueue removed = G_QUEUE_INIT;

  modules = g_ptr_array_new_with_free_func (g_object_unref);
  _resin_module_registry_enumerate_loaded_modules (resin_store_module, modules);

  loaded_modules = g_hash_table_new_full (NULL, NULL, NULL, g_object_unref);

  resin_module_registry_lock (resin_registry);

  for (i = 0; i != modules->len; i++)
  {
    module = g_ptr_array_index (modules, i);
    base_address =
        GSIZE_TO_POINTER (resin_module_get_range (module)->base_address);

    if (!g_hash_table_contains (resin_current_modules, base_address))
      g_queue_push_tail (&added, g_object_ref (module));

    g_hash_table_insert (loaded_modules, base_address, g_object_ref (module));
  }

  g_hash_table_iter_init (&iter, resin_current_modules);
  while (g_hash_table_iter_next (&iter, &base_address, NULL))
  {
    if (!g_hash_table_contains (loaded_modules, base_address))
      g_queue_push_tail (&removed, base_address);
  }

  g_hash_table_unref (resin_current_modules);
  resin_current_modules = loaded_modules;

  resin_module_registry_unlock (resin_registry);

  g_ptr_array_unref (modules);

  while ((base_address = g_queue_pop_head (&removed)) != NULL)
    _resin_module_registry_unregister (resin_registry, RESIN_ADDRESS (base_address));

  while ((module = g_queue_pop_head (&added)) != NULL)
  {
    _resin_module_registry_register (resin_registry, module);
    g_object_unref (module);
  }
}

static gboolean
resin_store_module (ResinModule * module,
                  gpointer user_data)
{
  GPtrArray * modules = user_data;

  g_ptr_array_add (modules, g_object_ref (module));

  return TRUE;
}
