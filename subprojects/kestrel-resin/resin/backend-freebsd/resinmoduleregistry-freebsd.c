/*
 * Copyright (C) 2025 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 * Copyright (C) 2025 Håvard Sørbø <havard@hsorbo.no>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#include "resinmoduleregistry-elf.h"

#include "resinmodule-elf.h"
#if defined (HAVE_I386)
# include "resinx86reader.h"
#elif defined (HAVE_ARM64)
# include "resinarm64reader.h"
#endif

#include <dlfcn.h>
#include <link.h>

typedef struct _ResinEnumerateModulesContext ResinEnumerateModulesContext;

struct _ResinEnumerateModulesContext
{
  ResinFoundModuleFunc func;
  gpointer user_data;
};

static int resin_emit_module_from_phdr (struct dl_phdr_info * info, size_t size,
    void * user_data);
static gpointer resin_create_module_handle (ResinNativeModule * module,
    gpointer user_data);
static int resin_find_r_debug (struct dl_phdr_info * info, size_t size,
    void * user_data);
static gboolean resin_find_debug_entry (const ResinElfDynamicEntryDetails * details,
    gpointer user_data);
static gpointer resin_find_dlopen_object (const struct r_debug * dbg);
static gboolean resin_find_text_range (const ResinElfSegmentDetails * details,
    gpointer user_data);
static gboolean resin_store_first_match (ResinAddress address, gsize size,
    gpointer user_data);

static const gchar * resin_path_from_phdr_info (
    const struct dl_phdr_info * info);
static void resin_compute_elf_range_from_phdr_info (
    const struct dl_phdr_info * info, ResinMemoryRange * range);
static ResinAddress resin_compute_elf_base_address_from_phdr_info (
    const struct dl_phdr_info * info);

void
_resin_module_registry_enumerate_loaded_modules (ResinFoundModuleFunc func,
                                               gpointer user_data)
{
  ResinEnumerateModulesContext ctx;

  ctx.func = func;
  ctx.user_data = user_data;

  dl_iterate_phdr (resin_emit_module_from_phdr, &ctx);
}

static int
resin_emit_module_from_phdr (struct dl_phdr_info * info,
                           size_t size,
                           void * user_data)
{
  ResinEnumerateModulesContext * ctx = user_data;
  ResinMemoryRange range;
  gboolean carry_on;
  ResinNativeModule * module;

  resin_compute_elf_range_from_phdr_info (info, &range);

  module = _resin_native_module_make (resin_path_from_phdr_info (info), &range,
      resin_create_module_handle, NULL, NULL, (GDestroyNotify) dlclose);

  carry_on = ctx->func (RESIN_MODULE (module), ctx->user_data);

  g_object_unref (module);

  return carry_on ? 0 : 1;
}

static gpointer
resin_create_module_handle (ResinNativeModule * module,
                          gpointer user_data)
{
  return dlopen (module->path, RTLD_LAZY | RTLD_NOLOAD);
}

void
_resin_module_registry_enumerate_rtld_notifiers (ResinFoundRtldNotifierFunc func,
                                               gpointer user_data)
{
  struct r_debug * dbg;
  ResinRtldNotifierDetails notifier;

  dbg = _resin_module_registry_find_r_debug ();
  g_assert (dbg != NULL);

  notifier.point_cut = RESIN_POINT_LEAVE;

  notifier.location = resin_find_dlopen_object (dbg);
  func (&notifier, user_data);

  notifier.location = dlsym (RTLD_DEFAULT, "dlclose");
  func (&notifier, user_data);
}

struct r_debug *
_resin_module_registry_find_r_debug (void)
{
  struct r_debug * dbg = NULL;

  dl_iterate_phdr (resin_find_r_debug, &dbg);

  return dbg;
}

static int
resin_find_r_debug (struct dl_phdr_info * info,
                  size_t size,
                  void * user_data)
{
  struct r_debug ** dbg = user_data;
  ResinElfModule * elf;

  elf = resin_elf_module_new_from_memory (resin_path_from_phdr_info (info),
      resin_compute_elf_base_address_from_phdr_info (info), NULL);

  resin_elf_module_enumerate_dynamic_entries (elf, resin_find_debug_entry, dbg);

  g_object_unref (elf);

  return (*dbg == NULL) ? 0 : 1;
}

static gboolean
resin_find_debug_entry (const ResinElfDynamicEntryDetails * details,
                      gpointer user_data)
{
  struct r_debug ** dbg = user_data;

  if (details->tag == RESIN_ELF_DYNAMIC_DEBUG)
  {
    *dbg = GSIZE_TO_POINTER (details->val);
    return FALSE;
  }

  return TRUE;
}

static gpointer
resin_find_dlopen_object (const struct r_debug * dbg)
{
  ResinElfModule * elf;
  ResinMemoryRange text;
  ResinMatchPattern * setup_flags_arg;
  gpointer location;

#if defined (HAVE_I386) && GLIB_SIZEOF_VOID_P == 4
  elf = resin_elf_module_new_from_memory ("/libexec/ld-elf32.so.1",
      RESIN_ADDRESS (dbg->r_ldbase), NULL);
#else
  elf = resin_elf_module_new_from_memory ("/libexec/ld-elf.so.1",
      RESIN_ADDRESS (dbg->r_ldbase), NULL);
#endif
  resin_elf_module_enumerate_segments (elf, resin_find_text_range, &text);
  text.base_address += RESIN_ADDRESS (dbg->r_ldbase);
  g_object_unref (elf);

#if defined (HAVE_I386) && GLIB_SIZEOF_VOID_P == 4
  setup_flags_arg = resin_match_pattern_new_from_string ("81 e7 03 01 00 00");
#elif defined (HAVE_I386) && GLIB_SIZEOF_VOID_P == 8
  setup_flags_arg = resin_match_pattern_new_from_string ("41 81 e7 03 01 00 00");
#elif defined (HAVE_ARM64)
  setup_flags_arg = resin_match_pattern_new_from_string ("68 20 80 52");
#else
# error Unsupported architecture
#endif

  location = NULL;
  resin_memory_scan (&text, setup_flags_arg, resin_store_first_match, &location);
  g_assert (location != NULL);

  resin_match_pattern_unref (setup_flags_arg);

#if defined (HAVE_I386)
  return resin_x86_reader_find_next_call_target (location);
#elif defined (HAVE_ARM64)
  return resin_arm64_reader_find_next_bl_target (location);
#else
# error Unsupported architecture
#endif
}

static gboolean
resin_find_text_range (const ResinElfSegmentDetails * details,
                     gpointer user_data)
{
  ResinMemoryRange * text = user_data;

  if ((details->protection & RESIN_PAGE_EXECUTE) != 0)
  {
    text->base_address = details->vm_address;
    text->size = details->vm_size;
    return FALSE;
  }

  return TRUE;
}

static gboolean
resin_store_first_match (ResinAddress address,
                       gsize size,
                       gpointer user_data)
{
  gpointer * location = user_data;

  *location = GSIZE_TO_POINTER (address);

  return FALSE;
}

void
_resin_module_registry_handle_rtld_notification (ResinSynchronizeModulesFunc sync,
                                               ResinInvocationContext * ic)
{
  sync ();
}

static const gchar *
resin_path_from_phdr_info (const struct dl_phdr_info * info)
{
  return (info->dlpi_name != NULL) ? info->dlpi_name : "";
}

static void
resin_compute_elf_range_from_phdr_info (const struct dl_phdr_info * info,
                                      ResinMemoryRange * range)
{
  ResinAddress bias, lowest, highest;
  gboolean bias_known;
  gsize page_size_mask;
  ElfW(Half) i;

  bias = info->dlpi_addr;
  bias_known = bias != 0;
  lowest = ~0;
  highest = 0;
  page_size_mask = ~((gsize) resin_query_page_size () - 1);

  for (i = 0; i != info->dlpi_phnum; i++)
  {
    const ElfW(Phdr) * h = &info->dlpi_phdr[i];

    if (h->p_type == PT_PHDR && !bias_known)
    {
      bias = GPOINTER_TO_SIZE (info->dlpi_phdr) - h->p_vaddr;
      bias_known = TRUE;
    }

    if (h->p_type == PT_LOAD)
    {
      lowest = MIN (h->p_vaddr & page_size_mask, lowest);
      highest = MAX (h->p_vaddr + h->p_memsz, highest);
    }
  }

  if (!bias_known)
    bias = (GPOINTER_TO_SIZE (info->dlpi_phdr) & page_size_mask) - lowest;

  range->base_address = bias + lowest;
  range->size = highest - lowest;
}

static ResinAddress
resin_compute_elf_base_address_from_phdr_info (const struct dl_phdr_info * info)
{
  ResinMemoryRange range;

  resin_compute_elf_range_from_phdr_info (info, &range);

  return range.base_address;
}
