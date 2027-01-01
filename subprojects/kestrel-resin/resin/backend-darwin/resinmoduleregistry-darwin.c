/*
 * Copyright (C) 2025-2026 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#include "resinmoduleregistry-priv.h"

#include "resindarwin-priv.h"
#include "resininterceptor.h"
#include "resininvocationlistener.h"
#include "resinmodule-darwin.h"
#include "resin/resindarwin.h"
#ifdef HAVE_I386
# include "resinx86writer.h"
#else
# include "resinarm64writer.h"
#endif

#include <dlfcn.h>
#include <string.h>
#include <mach-o/dyld.h>
#include <mach-o/dyld_images.h>

typedef struct _ResinDyldNotifierContext ResinDyldNotifierContext;
typedef void (* DyldImageNotifier) (enum dyld_image_mode mode,
    guint32 info_count, const struct dyld_image_info info[]);
typedef struct _ResinResidentNotifier ResinResidentNotifier;
typedef void (* ResinAddImageNotifier) (const struct mach_header * mh,
    intptr_t vmaddr_slide);
typedef struct _ResinResidentStubLayout ResinResidentStubLayout;

struct _ResinDyldNotifierContext
{
  gpointer * slot;
  DyldImageNotifier original;
};

struct _ResinResidentNotifier
{
  gpointer magic;
  ResinAddImageNotifier handler;
  ResinAddImageNotifier noop;
};

struct _ResinResidentStubLayout
{
  gpointer pc;
  gpointer handler_slot;
  gsize entry_offset;
  gsize noop_offset;
};

#define RESIN_RESIDENT_NOTIFIER_MAGIC G_GUINT64_CONSTANT (0x4d6f644e6f746679)

static void resin_module_registry_on_image_added (const struct mach_header * mh,
    intptr_t vmaddr_slide);
static void resin_module_registry_on_image_removed (const struct mach_header * mh,
    intptr_t vmaddr_slide);
static void resin_lldb_image_notifier (enum dyld_image_mode mode,
    guint32 info_count, const struct dyld_image_info info[]);

static ResinNativeModule * resin_make_image_module (const struct mach_header * mh,
    const gchar * name);
static const gchar * resin_query_image_name_from_all_image_infos (
    const struct mach_header * mh);
static void resin_add_image (const struct mach_header * mh, const gchar * name);
static void resin_remove_image (const struct mach_header * mh);
static void resin_module_registry_synchronize_modules (void);
static void resin_module_registry_on_rtld_notification (
    ResinInvocationContext * ic, gpointer user_data);

static gboolean resin_try_drive_registry_via_dyld_internals (
    const ResinDarwinAllImageInfos * infos);
static ResinAddress resin_resolve_dyld_dec_dl_ref_count (ResinAddress dyld_base);
static gboolean resin_collect_dyld_dec_dl_ref_count (
    const ResinMachoSymbolDetails * details, gpointer user_data);
static void resin_arm_resident_add_notifier (void);
static ResinResidentNotifier * resin_find_resident_notifier (void);
static gboolean resin_resident_notifier_matches (ResinResidentNotifier * candidate,
    gpointer handler);
static ResinResidentNotifier * resin_create_resident_notifier (void);
static void resin_write_resident_stub (gpointer mem, gpointer user_data);
static void resin_resident_add_notifier_on_image_event (
    const struct mach_header * mh, intptr_t vmaddr_slide);

static void resin_module_registry_begin_tracking (gboolean on_leave);
static void resin_module_registry_snapshot_modules (void);
static void resin_module_registry_start_change_tracking (gboolean on_leave);
static void resin_module_registry_attach_notifier (gpointer location);

static gsize resin_detect_macho_size (const struct mach_header * mh);

static ResinModuleRegistry * resin_registry;
static ResinDarwinModuleResolver * resin_resolver;
static ResinDyldNotifierContext * resin_dyld_notifier_context;
static ResinResidentNotifier * resin_resident_notifier;
static GHashTable * resin_current_modules;
static ResinInterceptor * resin_rtld_interceptor;
static ResinInvocationListener * resin_rtld_handler;

void
_resin_module_registry_activate (ResinModuleRegistry * self)
{
  ResinDarwinAllImageInfos infos = { 0, };

  resin_registry = self;
  resin_resolver = resin_darwin_module_resolver_new_with_loader (mach_task_self (),
      (ResinDarwinModuleResolverLoadFunc) _resin_module_registry_get_modules,
      resin_registry, NULL, NULL);

  if (!resin_darwin_query_all_image_infos (mach_task_self (), &infos, NULL))
    return;

  {
    const guint * offsets;
    guint n_offsets;

    offsets = _resin_module_registry_get_rtld_notifier_offsets (&n_offsets);
    if (n_offsets != 0)
    {
      ResinAddress dyld_base = infos.dyld_image_load_address;
      guint i;

      resin_module_registry_begin_tracking (FALSE);

      resin_interceptor_begin_transaction (resin_rtld_interceptor);
      for (i = 0; i != n_offsets; i++)
        resin_module_registry_attach_notifier (
            GSIZE_TO_POINTER (dyld_base + offsets[i]));
      resin_interceptor_end_transaction (resin_rtld_interceptor);

      resin_add_image (GSIZE_TO_POINTER (dyld_base), NULL);

      resin_module_registry_synchronize_modules ();

      return;
    }
  }

  if (resin_process_get_teardown_requirement () == RESIN_TEARDOWN_REQUIREMENT_FULL)
  {
    gpointer * slot;
    uint32_t count, i;

    if (resin_try_drive_registry_via_dyld_internals (&infos))
    {
      resin_add_image (GSIZE_TO_POINTER (infos.dyld_image_load_address), NULL);
      return;
    }

    g_assert (infos.dyld_all_image_infos_address != 0);

    if (infos.format == TASK_DYLD_ALL_IMAGE_INFO_64)
    {
      slot = resin_strip_code_pointer (
          GSIZE_TO_POINTER (infos.dyld_all_image_infos_address +
              offsetof (DyldAllImageInfos64, notification)));
    }
    else
    {
      slot = GSIZE_TO_POINTER (infos.dyld_all_image_infos_address +
          offsetof (DyldAllImageInfos32, notification));
    }

    resin_dyld_notifier_context = g_slice_new (ResinDyldNotifierContext);

    resin_dyld_notifier_context->slot = slot;
    resin_dyld_notifier_context->original = *slot;

    *slot = resin_sign_code_pointer (
        resin_strip_code_pointer (resin_lldb_image_notifier));

    do
    {
      _resin_module_registry_reset (resin_registry);

      count = _dyld_image_count ();
      for (i = 0; i != count; i++)
        resin_add_image (_dyld_get_image_header (i), _dyld_get_image_name (i));
    }
    while (_dyld_image_count () != count);
  }
  else
  {
    _dyld_register_func_for_add_image (resin_module_registry_on_image_added);
    _dyld_register_func_for_remove_image (resin_module_registry_on_image_removed);
  }

  resin_add_image (GSIZE_TO_POINTER (infos.dyld_image_load_address), NULL);
}

void
_resin_module_registry_deactivate (ResinModuleRegistry * self)
{
  if (resin_rtld_interceptor != NULL)
  {
    resin_interceptor_detach (resin_rtld_interceptor, resin_rtld_handler);

    g_object_unref (resin_rtld_handler);
    resin_rtld_handler = NULL;

    g_object_unref (resin_rtld_interceptor);
    resin_rtld_interceptor = NULL;

    g_hash_table_unref (resin_current_modules);
    resin_current_modules = NULL;
  }

  if (resin_dyld_notifier_context != NULL)
  {
    ResinDyldNotifierContext * context = resin_dyld_notifier_context;
    resin_dyld_notifier_context = NULL;

    *context->slot = context->original;
    g_slice_free (ResinDyldNotifierContext, context);
  }

  if (resin_resident_notifier != NULL)
  {
    g_atomic_pointer_set (&resin_resident_notifier->handler,
        resin_resident_notifier->noop);
    resin_resident_notifier = NULL;
  }

  g_clear_object (&resin_resolver);
}

static void
resin_module_registry_on_image_added (const struct mach_header * mh,
                                    intptr_t vmaddr_slide)
{
  resin_add_image (mh, NULL);
}

static void
resin_module_registry_on_image_removed (const struct mach_header * mh,
                                      intptr_t vmaddr_slide)
{
  resin_remove_image (mh);
}

static void
resin_lldb_image_notifier (enum dyld_image_mode mode,
                         guint32 info_count,
                         const struct dyld_image_info info[])
{
  uint32_t i;

  for (i = 0; i != info_count; i++)
  {
    if (mode == dyld_image_adding)
      resin_add_image (info[i].imageLoadAddress, info[i].imageFilePath);
    else
      resin_remove_image (info[i].imageLoadAddress);
  }

  return resin_dyld_notifier_context->original (mode, info_count, info);
}

static ResinNativeModule *
resin_make_image_module (const struct mach_header * mh,
                       const gchar * name)
{
  ResinFileMapping file;
  struct proc_regionwithpathinfo region;
  ResinMemoryRange range;
  const gchar * sysroot;

  if (name == NULL)
    name = resin_query_image_name_from_all_image_infos (mh);
  if (name == NULL)
  {
    G_GNUC_UNUSED gboolean resolved;

    resolved = _resin_darwin_fill_file_mapping (getpid (),
        GPOINTER_TO_SIZE (mh), &file, &region);
    g_assert (resolved);

    name = file.path;
  }

  sysroot = resin_darwin_query_sysroot ();
  if (sysroot != NULL && g_str_has_prefix (name, sysroot))
    name += strlen (sysroot);

  range.base_address = RESIN_ADDRESS (mh);
  range.size = resin_detect_macho_size (mh);

  return _resin_native_module_make (name, &range, resin_resolver);
}

static const gchar *
resin_query_image_name_from_all_image_infos (const struct mach_header * mh)
{
  ResinDarwinAllImageInfos infos;
  const struct dyld_image_info * entries;
  gsize i;

  if (!resin_darwin_query_all_image_infos (mach_task_self (), &infos, NULL))
    return NULL;

  if ((const struct mach_header *)
      GSIZE_TO_POINTER (infos.dyld_image_load_address) == mh)
    return GSIZE_TO_POINTER (infos.dyld_path);

  if (infos.info_array_address == 0)
    return NULL;

  entries = GSIZE_TO_POINTER (infos.info_array_address);
  for (i = 0; i != infos.info_array_count; i++)
  {
    if (entries[i].imageLoadAddress == mh)
      return entries[i].imageFilePath;
  }

  return NULL;
}

static void
resin_add_image (const struct mach_header * mh,
               const gchar * name)
{
  ResinNativeModule * mod = resin_make_image_module (mh, name);

  _resin_module_registry_register (resin_registry, RESIN_MODULE (mod));

  g_object_unref (mod);
}

static void
resin_remove_image (const struct mach_header * mh)
{
  _resin_module_registry_unregister (resin_registry, RESIN_ADDRESS (mh));
}

static void
resin_module_registry_synchronize_modules (void)
{
  GPtrArray * modules;
  uint32_t count, i;
  GHashTable * loaded_modules;
  ResinModule * module;
  gpointer base_address;
  GQueue added = G_QUEUE_INIT;
  GHashTableIter iter;
  GQueue removed = G_QUEUE_INIT;

  modules = g_ptr_array_new_with_free_func (g_object_unref);

  count = _dyld_image_count ();
  for (i = 0; i != count; i++)
  {
    g_ptr_array_add (modules, resin_make_image_module (
        _dyld_get_image_header (i), _dyld_get_image_name (i)));
  }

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

static void
resin_module_registry_on_rtld_notification (ResinInvocationContext * ic,
                                          gpointer user_data)
{
  resin_module_registry_synchronize_modules ();
}

static gboolean
resin_try_drive_registry_via_dyld_internals (
    const ResinDarwinAllImageInfos * infos)
{
  ResinAddress dec_dl_ref_count;

  dec_dl_ref_count =
      resin_resolve_dyld_dec_dl_ref_count (infos->dyld_image_load_address);
  if (dec_dl_ref_count == 0)
    return FALSE;

  resin_module_registry_begin_tracking (TRUE);

  resin_interceptor_begin_transaction (resin_rtld_interceptor);
  resin_module_registry_attach_notifier (GSIZE_TO_POINTER (dec_dl_ref_count));
  resin_interceptor_end_transaction (resin_rtld_interceptor);

  resin_arm_resident_add_notifier ();

  resin_module_registry_synchronize_modules ();

  return TRUE;
}

static ResinAddress
resin_resolve_dyld_dec_dl_ref_count (ResinAddress dyld_base)
{
  ResinAddress result = 0;
  ResinMachoModule * dyld;

  dyld = resin_macho_module_new_from_memory (NULL, mach_task_self (), dyld_base,
      RESIN_MACHO_MODULE_FLAGS_NONE, NULL);
  if (dyld == NULL)
    return 0;

  resin_macho_module_enumerate_symbols (dyld, resin_collect_dyld_dec_dl_ref_count,
      &result);

  g_object_unref (dyld);

  return result;
}

static gboolean
resin_collect_dyld_dec_dl_ref_count (const ResinMachoSymbolDetails * details,
                                   gpointer user_data)
{
  ResinAddress * result = user_data;
  const gchar * name = details->name;

  if (g_str_has_prefix (name, "__ZN") &&
      strstr (name, "RuntimeState") != NULL &&
      strstr (name, "decDlRefCount") != NULL &&
      strstr (name, "block_invoke") == NULL &&
      strstr (name, ".cold") == NULL)
  {
    *result = details->address;
    return FALSE;
  }

  return TRUE;
}

static void
resin_arm_resident_add_notifier (void)
{
  ResinResidentNotifier * notifier;

  notifier = resin_find_resident_notifier ();
  if (notifier == NULL)
    notifier = resin_create_resident_notifier ();

  resin_resident_notifier = notifier;
}

static ResinResidentNotifier *
resin_find_resident_notifier (void)
{
  gpointer handler;
  mach_port_t self;
  mach_vm_address_t address = 0;

  handler = resin_sign_code_pointer (resin_strip_code_pointer (
      RESIN_FUNCPTR_TO_POINTER (resin_resident_add_notifier_on_image_event)));
  self = mach_task_self ();

  while (TRUE)
  {
    mach_vm_size_t size = 0;
    natural_t depth = 0;
    vm_region_submap_info_data_64_t info;
    mach_msg_type_number_t info_count = VM_REGION_SUBMAP_INFO_COUNT_64;
    ResinResidentNotifier * candidate;

    if (mach_vm_region_recurse (self, &address, &size, &depth,
          (vm_region_recurse_info_t) &info, &info_count) != KERN_SUCCESS)
    {
      return NULL;
    }

    candidate = GSIZE_TO_POINTER (address);

    if (info.protection == (VM_PROT_READ | VM_PROT_WRITE) &&
        info.share_mode == SM_PRIVATE &&
        size >= sizeof (ResinResidentNotifier) &&
        resin_resident_notifier_matches (candidate, handler))
    {
      return candidate;
    }

    address += size;
  }
}

static gboolean
resin_resident_notifier_matches (ResinResidentNotifier * candidate,
                               gpointer handler)
{
  gboolean matches;

  resin_suspend_tag_checks ();

  matches = g_atomic_pointer_get (&candidate->magic) ==
      GSIZE_TO_POINTER (RESIN_RESIDENT_NOTIFIER_MAGIC) &&
      g_atomic_pointer_compare_and_exchange (&candidate->handler,
          candidate->noop, handler);

  resin_resume_tag_checks ();

  return matches;
}

static ResinResidentNotifier *
resin_create_resident_notifier (void)
{
  ResinResidentNotifier * notifier;
  gsize page_size;
  ResinPageProtection code_prot;
  gpointer code;
  ResinResidentStubLayout layout;

  page_size = resin_query_page_size ();

  notifier = resin_memory_allocate (NULL, page_size, page_size,
      RESIN_PAGE_READ | RESIN_PAGE_WRITE);

  code_prot = resin_memory_can_remap_writable () ? RESIN_PAGE_RX : RESIN_PAGE_RW;
  code = resin_memory_allocate (NULL, page_size, page_size, code_prot);

  layout.pc = code;
  layout.handler_slot = &notifier->handler;
  resin_memory_patch_code (code, page_size, resin_write_resident_stub, &layout);

  notifier->noop = RESIN_POINTER_TO_FUNCPTR (ResinAddImageNotifier,
      resin_sign_code_pointer ((guint8 *) code + layout.noop_offset));
  notifier->handler = notifier->noop;

  _dyld_register_func_for_add_image (RESIN_POINTER_TO_FUNCPTR (
      ResinAddImageNotifier,
      resin_sign_code_pointer ((guint8 *) code + layout.entry_offset)));

  notifier->handler = RESIN_POINTER_TO_FUNCPTR (ResinAddImageNotifier,
      resin_sign_code_pointer (resin_strip_code_pointer (
          RESIN_FUNCPTR_TO_POINTER (resin_resident_add_notifier_on_image_event))));
  g_atomic_pointer_set (&notifier->magic,
      GSIZE_TO_POINTER (RESIN_RESIDENT_NOTIFIER_MAGIC));

  return notifier;
}

static void
resin_write_resident_stub (gpointer mem,
                         gpointer user_data)
{
  ResinResidentStubLayout * layout = user_data;

#ifdef HAVE_I386
  ResinX86Writer cw;

  resin_x86_writer_init (&cw, mem);
  cw.pc = RESIN_ADDRESS (layout->pc);

  layout->entry_offset = resin_x86_writer_offset (&cw);
  resin_x86_writer_put_mov_reg_address (&cw, RESIN_X86_XAX,
      RESIN_ADDRESS (layout->handler_slot));
  resin_x86_writer_put_jmp_reg_offset_ptr (&cw, RESIN_X86_XAX, 0);

  layout->noop_offset = resin_x86_writer_offset (&cw);
  resin_x86_writer_put_ret (&cw);

  resin_x86_writer_clear (&cw);
#else
  ResinArm64Writer cw;

  resin_arm64_writer_init (&cw, mem);
  cw.pc = RESIN_ADDRESS (layout->pc);

  layout->entry_offset = resin_arm64_writer_offset (&cw);
  resin_arm64_writer_put_ldr_reg_address (&cw, ARM64_REG_X16,
      RESIN_ADDRESS (layout->handler_slot));
  resin_arm64_writer_put_ldr_reg_reg_offset (&cw, ARM64_REG_X16, ARM64_REG_X16,
      0);
  resin_arm64_writer_put_br_reg (&cw, ARM64_REG_X16);

  layout->noop_offset = resin_arm64_writer_offset (&cw);
  resin_arm64_writer_put_ret (&cw);

  resin_arm64_writer_clear (&cw);
#endif
}

static void
resin_resident_add_notifier_on_image_event (const struct mach_header * mh,
                                          intptr_t vmaddr_slide)
{
  ResinNativeModule * mod;
  gboolean is_new;

  mod = resin_make_image_module (mh, NULL);

  resin_module_registry_lock (resin_registry);

  is_new = !g_hash_table_contains (resin_current_modules, mh);
  if (is_new)
  {
    g_hash_table_insert (resin_current_modules, (gpointer) mh,
        g_object_ref (mod));
  }

  resin_module_registry_unlock (resin_registry);

  if (is_new)
    _resin_module_registry_register (resin_registry, RESIN_MODULE (mod));

  g_object_unref (mod);
}

static void
resin_module_registry_begin_tracking (gboolean on_leave)
{
  resin_module_registry_snapshot_modules ();
  resin_module_registry_start_change_tracking (on_leave);
}

static void
resin_module_registry_snapshot_modules (void)
{
  uint32_t count, i;

  resin_current_modules =
      g_hash_table_new_full (NULL, NULL, NULL, g_object_unref);

  _resin_module_registry_reset (resin_registry);

  count = _dyld_image_count ();
  for (i = 0; i != count; i++)
  {
    const struct mach_header * mh = _dyld_get_image_header (i);
    ResinNativeModule * mod =
        resin_make_image_module (mh, _dyld_get_image_name (i));

    g_hash_table_insert (resin_current_modules,
        GSIZE_TO_POINTER (RESIN_ADDRESS (mh)), g_object_ref (mod));
    _resin_module_registry_register (resin_registry, RESIN_MODULE (mod));

    g_object_unref (mod);
  }
}

static void
resin_module_registry_start_change_tracking (gboolean on_leave)
{
  resin_rtld_interceptor = resin_interceptor_obtain ();
  resin_rtld_handler = on_leave
      ? resin_make_call_listener (NULL,
          resin_module_registry_on_rtld_notification, NULL, NULL)
      : resin_make_probe_listener (
          resin_module_registry_on_rtld_notification, NULL, NULL);
}

static void
resin_module_registry_attach_notifier (gpointer location)
{
  ResinAttachOptions options = {
    .ignorability = RESIN_INVOCATION_UNIGNORABLE
  };

  if (resin_interceptor_attach (resin_rtld_interceptor, location, resin_rtld_handler,
        &options) == RESIN_ATTACH_WRONG_SIGNATURE)
  {
    options.instrumentation.relocation_policy = RESIN_RELOCATION_FORCED;
    resin_interceptor_attach (resin_rtld_interceptor, location, resin_rtld_handler,
        &options);
  }
}

static gsize
resin_detect_macho_size (const struct mach_header * mh)
{
  gconstpointer first_command, p;
  guint i;

#if GLIB_SIZEOF_VOID_P == 8
  first_command = (const guint8 *) mh + sizeof (struct mach_header_64);
#else
  first_command = (const guint8 *) mh + sizeof (struct mach_header);
#endif

  p = first_command;
  for (i = 0; i != mh->ncmds; i++)
  {
    const struct load_command * lc = p;

    if (lc->cmd == LC_SEGMENT)
    {
      const struct segment_command * sc = p;
      if (strcmp (sc->segname, "__TEXT") == 0)
        return sc->vmsize;
    }
    else if (lc->cmd == LC_SEGMENT_64)
    {
      const struct segment_command_64 * sc = p;
      if (strcmp (sc->segname, "__TEXT") == 0)
        return sc->vmsize;
    }

    p += lc->cmdsize;
  }

  g_assert_not_reached ();
}
