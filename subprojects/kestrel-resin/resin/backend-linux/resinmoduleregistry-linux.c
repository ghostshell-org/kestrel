/*
 * Copyright (C) 2025-2026 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 * Copyright (C) 2026 JC Liang <jcl@nvidia.com>
 * Copyright (C) 2026 Håvard Sørbø <havard@hsorbo.no>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#include "resinmoduleregistry-elf.h"

#include "resin-init.h"
#include "resinelfmodule-priv.h"
#include "resinlinux-priv.h"
#include "resinmodule-elf.h"
#include "valgrind.h"
#include "resin/resinandroid.h"
#include "resin/resinlinux.h"

#include <sys/stat.h>
#include <sys/sysmacros.h>
#ifdef HAVE_LINK_H
# include <link.h>
#endif

#define RESIN_PAGE_START(value, page_size) \
    (RESIN_ADDRESS (value) & ~RESIN_ADDRESS (page_size - 1))

typedef struct _ResinEnumerateModulesContext ResinEnumerateModulesContext;

typedef gint (* ResinFoundDlPhdrFunc) (struct dl_phdr_info * info,
    gsize size, gpointer data);
typedef void (* ResinDlIteratePhdrImpl) (ResinFoundDlPhdrFunc func, gpointer data);

typedef struct _ResinProgramRanges ResinProgramRanges;
typedef ElfW(auxv_t) * (* ResinReadAuxvFunc) (void);

typedef struct _ResinFileId ResinFileId;
typedef struct _ResinDebugEntrySearch ResinDebugEntrySearch;

#ifdef HAVE_MUSL
typedef struct _ResinRtldNotifierScan ResinRtldNotifierScan;
#endif

struct _ResinEnumerateModulesContext
{
  ResinFoundModuleFunc func;
  gpointer user_data;

  GHashTable * named_ranges;
};

struct _ResinProgramRanges
{
  ResinMemoryRange program;
  ResinMemoryRange interpreter;
  ResinMemoryRange vdso;
};

struct _ResinFileId
{
  dev_t device;
  ino_t inode;
};

struct _ResinDebugEntrySearch
{
  ResinAddress dynamic;
  guint index;
  struct r_debug * debug;
  struct r_debug ** debug_slot;
};

#ifdef HAVE_MUSL
struct _ResinRtldNotifierScan
{
  ResinAddress base;
  ResinAddress stub_offset;
  gconstpointer file_data;
  gsize file_size;
  ResinFoundRtldNotifierFunc func;
  gpointer user_data;
  gboolean found;
};
#endif

static void resin_enumerate_modules_using_libc (ResinDlIteratePhdrImpl iterate_phdr,
    ResinFoundModuleFunc func, gpointer user_data);
static gint resin_emit_module_from_phdr (struct dl_phdr_info * info, gsize size,
    gpointer user_data);
static void resin_enumerate_modules_using_r_debug (const ResinProgramModules * pm,
    ResinFoundModuleFunc func, gpointer user_data);
static void resin_enumerate_modules_using_proc_maps (ResinFoundModuleFunc func,
    gpointer user_data);
static gpointer resin_create_module_handle (ResinNativeModule * module,
    gpointer user_data);
static ResinAddress resin_query_rtld_base (void);
#ifdef HAVE_MUSL
static gboolean resin_emit_rtld_notifier_call_sites (gpointer stub,
    ResinModule * linker, ResinFoundRtldNotifierFunc func, gpointer user_data);
static gboolean resin_emit_rtld_notifier_call_sites_in_segment (
    const ResinElfSegmentDetails * segment, gpointer user_data);
#endif
static gboolean resin_find_r_debug (ResinModule * module, gpointer user_data);
static gboolean resin_find_debug_entry (const ResinElfDynamicEntryDetails * details,
    gpointer user_data);

static void resin_deinit_program_modules (void);
static gboolean resin_query_program_ranges (ResinReadAuxvFunc read_auxv,
    ResinProgramRanges * ranges);
static ElfW(auxv_t) * resin_read_auxv_from_proc (void);
static ElfW(auxv_t) * resin_read_auxv_from_stack (void);
static gboolean resin_query_main_thread_stack_range (ResinMemoryRange * range);
static gboolean resin_compute_elf_range_from_link_map (
    const struct link_map * lm, const ElfW(Ehdr) * ehdr,
    ResinMemoryRange * range);
static gboolean resin_compute_vdso_range_from_link_map (
    const struct link_map * lm, const ResinProgramModules * pm,
    ResinMemoryRange * range);
static ResinLinuxNamedRange * resin_find_named_range_containing (
    GHashTable * named_ranges, gconstpointer address);
static gboolean resin_find_registered_range_containing (gconstpointer address,
    ResinMemoryRange * range);
static gboolean resin_is_readable_elf_header (const ElfW(Ehdr) * ehdr);
static gboolean resin_compute_elf_range_from_ehdr (const ElfW(Ehdr) * ehdr,
    ResinMemoryRange * range, ResinAddress * lowest_vaddr);
static gboolean resin_phdrs_mapped_at_offset (const ElfW(Phdr) * phdrs,
    ElfW(Half) phdr_size, ElfW(Half) phdr_count, ElfW(Off) offset,
    ResinAddress * lowest);
static void resin_compute_elf_range_from_phdrs (const ElfW(Phdr) * phdrs,
    ElfW(Half) phdr_size, ElfW(Half) phdr_count, ResinAddress bias,
    ResinMemoryRange * range);
static gboolean resin_detect_interpreter_exec_wrapper (
    const gchar * main_image_path, gchar ** payload_path);
static gboolean resin_read_argv_from_cmdline (GPtrArray ** argv);

static gboolean resin_paths_refer_to_same_file (const gchar * a, const gchar * b);
static gboolean resin_get_file_id (const gchar * path, ResinFileId * id);
static gchar * resin_find_mapped_path_by_start (ResinAddress wanted_start);
static gboolean resin_find_range_for_file_id_offset0 (ResinFileId * wanted,
    ResinMemoryRange * range);

static struct r_debug * resin_r_debug;
static ResinProgramModules resin_program_modules;
static gboolean resin_syncing_modules_from_rtld;

void
_resin_module_registry_enumerate_loaded_modules (ResinFoundModuleFunc func,
                                               gpointer user_data)
{
  const ResinProgramModules * pm;
  static gsize iterate_phdr_value = 0;
  ResinDlIteratePhdrImpl iterate_phdr;

  pm = _resin_query_program_modules ();

  if (pm->rtld == RESIN_PROGRAM_RTLD_NONE)
  {
    if (!func (pm->program, user_data))
      return;

    if (pm->vdso != NULL)
      func (pm->vdso, user_data);

    return;
  }

#ifdef HAVE_ANDROID
  if (resin_android_get_linker_flavor () == RESIN_ANDROID_LINKER_NATIVE)
  {
    resin_android_enumerate_modules (func, user_data);
    return;
  }
#endif

  if (resin_syncing_modules_from_rtld && resin_r_debug != NULL)
  {
    resin_enumerate_modules_using_r_debug (pm, func, user_data);
    return;
  }

  if (g_once_init_enter (&iterate_phdr_value))
  {
    gpointer libc, impl;

    libc = dlopen (_resin_process_get_libc_info ()->dli_fname,
        RTLD_LAZY | RTLD_GLOBAL);
    g_assert (libc != NULL);

    impl = dlsym (libc, "dl_iterate_phdr");

    dlclose (libc);

    g_once_init_leave (&iterate_phdr_value, GPOINTER_TO_SIZE (impl) + 1);
  }

  iterate_phdr = GSIZE_TO_POINTER (iterate_phdr_value - 1);
  if (iterate_phdr != NULL)
    resin_enumerate_modules_using_libc (iterate_phdr, func, user_data);
  else
    resin_enumerate_modules_using_proc_maps (func, user_data);
}

static void
resin_enumerate_modules_using_libc (ResinDlIteratePhdrImpl iterate_phdr,
                                  ResinFoundModuleFunc func,
                                  gpointer user_data)
{
  ResinEnumerateModulesContext ctx;

  ctx.func = func;
  ctx.user_data = user_data;

  ctx.named_ranges = resin_linux_collect_named_ranges ();

  iterate_phdr (resin_emit_module_from_phdr, &ctx);

  g_hash_table_unref (ctx.named_ranges);
}

static gint
resin_emit_module_from_phdr (struct dl_phdr_info * info,
                           gsize size,
                           gpointer user_data)
{
  ResinEnumerateModulesContext * ctx = user_data;
  ResinMemoryRange range;
  ResinLinuxNamedRange * named_range;
  const gchar * path;
  ResinNativeModule * module;
  gboolean carry_on;

  resin_compute_elf_range_from_phdrs (info->dlpi_phdr, sizeof (ElfW(Phdr)),
      info->dlpi_phnum, info->dlpi_addr, &range);

  named_range = g_hash_table_lookup (ctx->named_ranges,
      GSIZE_TO_POINTER (range.base_address));

  path = (named_range != NULL) ? named_range->name : info->dlpi_name;

  module = _resin_native_module_make (path, &range, resin_create_module_handle,
      NULL, NULL, (GDestroyNotify) dlclose);

  carry_on = ctx->func (RESIN_MODULE (module), ctx->user_data);

  g_object_unref (module);

  return carry_on ? 0 : 1;
}

static void
resin_enumerate_modules_using_r_debug (const ResinProgramModules * pm,
                                     ResinFoundModuleFunc func,
                                     gpointer user_data)
{
  GHashTable * named_ranges = NULL;
  const struct link_map * lm;
  gboolean carry_on = TRUE;

  for (lm = resin_r_debug->r_map; lm != NULL && carry_on; lm = lm->l_next)
  {
    ResinMemoryRange range;
    ResinNativeModule * module;

    if (lm->l_name[0] == '\0')
    {
      carry_on = func (pm->program, user_data);
      continue;
    }

    if (!resin_compute_elf_range_from_link_map (lm,
        GSIZE_TO_POINTER (lm->l_addr), &range) &&
        !resin_compute_vdso_range_from_link_map (lm, pm, &range))
    {
      ResinLinuxNamedRange * named_range;

      if (named_ranges == NULL)
        named_ranges = resin_linux_collect_named_ranges ();

      named_range = resin_find_named_range_containing (named_ranges, lm->l_ld);
      if ((named_range == NULL ||
          !resin_compute_elf_range_from_link_map (lm, named_range->base,
              &range)) &&
          !resin_find_registered_range_containing (lm->l_ld, &range))
      {
        if (named_range == NULL)
          continue;

        range.base_address = RESIN_ADDRESS (named_range->base);
        range.size = named_range->size;
      }
    }

    module = _resin_native_module_make (lm->l_name, &range,
        resin_create_module_handle, NULL, NULL, (GDestroyNotify) dlclose);

    carry_on = func (RESIN_MODULE (module), user_data);

    g_object_unref (module);
  }

  if (carry_on && pm->vdso != NULL)
    func (pm->vdso, user_data);

  if (named_ranges != NULL)
    g_hash_table_unref (named_ranges);
}

static void
resin_enumerate_modules_using_proc_maps (ResinFoundModuleFunc func,
                                       gpointer user_data)
{
  ResinProcMapsIter iter;
  gchar * path, * next_path;
  const gchar * line;
  gboolean carry_on = TRUE;
  gboolean got_line = FALSE;

  resin_proc_maps_iter_init_for_self (&iter);

  path = g_malloc (PATH_MAX);
  next_path = g_malloc (PATH_MAX);

  do
  {
    const guint8 elf_magic[] = { 0x7f, 'E', 'L', 'F' };
    ResinMemoryRange range;
    ResinAddress end;
    gchar perms[5] = { 0, };
    gint n;
    gboolean is_vdso, readable, shared;
    ResinNativeModule * module;

    if (!got_line)
    {
      if (!resin_proc_maps_iter_next (&iter, &line))
        break;
    }
    else
    {
      got_line = FALSE;
    }

    n = sscanf (line,
        "%" G_GINT64_MODIFIER "x-%" G_GINT64_MODIFIER "x "
        "%4c "
        "%*x %*s %*d "
        "%[^\n]",
        &range.base_address, &end,
        perms,
        path);
    if (n == 3)
      continue;
    g_assert (n == 4);

    is_vdso = _resin_try_translate_vdso_name (path);

    readable = perms[0] == 'r';
    shared = perms[3] == 's';
    if (!readable || shared)
      continue;
    else if ((path[0] != '/' && !is_vdso) || g_str_has_prefix (path, "/dev/"))
      continue;
    else if (RUNNING_ON_VALGRIND && strstr (path, "/valgrind/") != NULL)
      continue;
    else if (memcmp (GSIZE_TO_POINTER (range.base_address), elf_magic,
        sizeof (elf_magic)) != 0)
      continue;

    range.size = end - range.base_address;

    while (resin_proc_maps_iter_next (&iter, &line))
    {
      n = sscanf (line,
          "%*x-%" G_GINT64_MODIFIER "x %*c%*c%*c%*c %*x %*s %*d %[^\n]",
          &end,
          next_path);
      if (n == 1)
      {
        continue;
      }
      else if (n == 2 && next_path[0] == '[')
      {
        if (!_resin_try_translate_vdso_name (next_path))
          continue;
      }

      if (n == 2 && strcmp (next_path, path) == 0)
      {
        range.size = end - range.base_address;
      }
      else
      {
        got_line = TRUE;
        break;
      }
    }

    module = _resin_native_module_make (path, &range, resin_create_module_handle,
        NULL, NULL, (GDestroyNotify) dlclose);

    carry_on = func (RESIN_MODULE (module), user_data);

    g_object_unref (module);
  }
  while (carry_on);

  g_free (path);
  g_free (next_path);

  resin_proc_maps_iter_destroy (&iter);
}

static gpointer
resin_create_module_handle (ResinNativeModule * module,
                          gpointer user_data)
{
#if defined (HAVE_MUSL)
  struct link_map * cur;

  for (cur = dlopen (NULL, 0); cur != NULL; cur = cur->l_next)
  {
    if (resin_linux_module_path_matches (cur->l_name, module->path))
      return cur;
  }

  for (cur = dlopen (NULL, 0); cur != NULL; cur = cur->l_next)
  {
    gchar * target, * parent_dir, * canonical_path;
    gboolean is_match;

    target = g_file_read_link (cur->l_name, NULL);
    if (target == NULL)
      continue;
    parent_dir = g_path_get_dirname (cur->l_name);
    canonical_path = g_canonicalize_filename (target, parent_dir);

    is_match = resin_linux_module_path_matches (canonical_path, module->path);

    g_free (canonical_path);
    g_free (parent_dir);
    g_free (target);

    if (is_match)
      return cur;
  }

  return NULL;
#else
  return dlopen (module->path, RTLD_LAZY | RTLD_NOLOAD);
#endif
}

void
_resin_module_registry_enumerate_rtld_notifiers (ResinFoundRtldNotifierFunc func,
                                               gpointer user_data)
{
  struct r_debug * dbg;
  const guint * offsets;
  guint n_offsets;
  ResinAddress linker_base;
  ResinRtldNotifierDetails notifier;

  dbg = _resin_module_registry_find_r_debug ();
  if (dbg == NULL)
    return;

  resin_r_debug = dbg;

  offsets = _resin_module_registry_get_rtld_notifier_offsets (&n_offsets);
  linker_base = (n_offsets != 0) ? resin_query_rtld_base () : 0;
  if (linker_base != 0)
  {
    guint i;

    notifier.point_cut = RESIN_POINT_ENTER;
    for (i = 0; i != n_offsets; i++)
    {
      notifier.location = GSIZE_TO_POINTER (linker_base + offsets[i]);
      func (&notifier, user_data);
    }

    return;
  }

#ifdef HAVE_MUSL
  {
    const ResinProgramModules * pm = _resin_query_program_modules ();

    resin_emit_rtld_notifier_call_sites (GSIZE_TO_POINTER (dbg->r_brk),
        pm->interpreter, func, user_data);
  }
#else
  notifier.location = GSIZE_TO_POINTER (dbg->r_brk);
  notifier.point_cut = RESIN_POINT_ENTER;
  func (&notifier, user_data);
#endif
}

static ResinAddress
resin_query_rtld_base (void)
{
  const ResinProgramModules * pm = _resin_query_program_modules ();

  if (pm->rtld == RESIN_PROGRAM_RTLD_NONE || pm->interpreter == NULL)
    return 0;

  return resin_module_get_range (pm->interpreter)->base_address;
}

#ifdef HAVE_MUSL

static gboolean
resin_emit_rtld_notifier_call_sites (gpointer stub,
                                   ResinModule * linker,
                                   ResinFoundRtldNotifierFunc func,
                                   gpointer user_data)
{
  ResinRtldNotifierScan scan;
  ResinElfModule * image;

  image = resin_elf_module_new_from_file (resin_module_get_path (linker), NULL);
  if (image == NULL)
    return FALSE;

  scan.base = resin_module_get_range (linker)->base_address;
  scan.stub_offset = RESIN_ADDRESS (stub) - scan.base;
  scan.file_data = resin_elf_module_get_file_data (image, &scan.file_size);
  scan.func = func;
  scan.user_data = user_data;
  scan.found = FALSE;

  resin_elf_module_enumerate_segments (image,
      resin_emit_rtld_notifier_call_sites_in_segment, &scan);

  g_object_unref (image);

  return scan.found;
}

static gboolean
resin_emit_rtld_notifier_call_sites_in_segment (
    const ResinElfSegmentDetails * segment,
    gpointer user_data)
{
  ResinRtldNotifierScan * scan = user_data;
  const guint8 * code, * end, * cursor;

  if ((segment->protection & RESIN_PAGE_EXECUTE) == 0)
    return TRUE;

  code = (const guint8 *) scan->file_data + segment->file_offset;
  end = code + segment->file_size;

# if defined (HAVE_I386)
  {
    const guint8 call_near_relative = 0xe8;

    for (cursor = code; end - cursor >= 5; cursor++)
    {
      ResinAddress site_offset, target_offset;
      ResinRtldNotifierDetails notifier;

      if (*cursor != call_near_relative)
        continue;

      site_offset = segment->vm_address + (cursor - code);
      target_offset = site_offset + 5 +
          GINT32_FROM_LE (*((const gint32 *) (cursor + 1)));
      if (target_offset != scan->stub_offset)
        continue;

      notifier.location = GSIZE_TO_POINTER (scan->base + site_offset);
      notifier.point_cut = RESIN_POINT_ENTER;
      scan->func (&notifier, scan->user_data);

      scan->found = TRUE;
    }
  }
# elif defined (HAVE_ARM64)
  {
    const guint32 branch_with_link = 0x25;

    for (cursor = code; end - cursor >= 4; cursor += 4)
    {
      guint32 insn;
      gint32 imm26;
      ResinAddress site_offset, target_offset;
      ResinRtldNotifierDetails notifier;

      insn = GUINT32_FROM_LE (*((const guint32 *) cursor));
      if ((insn >> 26) != branch_with_link)
        continue;

      imm26 = (gint32) (insn << 6) >> 6;
      site_offset = segment->vm_address + (cursor - code);
      target_offset = site_offset + (gssize) imm26 * 4;
      if (target_offset != scan->stub_offset)
        continue;

      notifier.location = GSIZE_TO_POINTER (scan->base + site_offset);
      notifier.point_cut = RESIN_POINT_ENTER;
      scan->func (&notifier, scan->user_data);

      scan->found = TRUE;
    }
  }
# endif

  return TRUE;
}

#endif

struct r_debug *
_resin_module_registry_find_r_debug (void)
{
  struct r_debug * dbg = NULL;

  _resin_module_registry_enumerate_loaded_modules (resin_find_r_debug, &dbg);

  return dbg;
}

static gboolean
resin_find_r_debug (ResinModule * module,
                  gpointer user_data)
{
  struct r_debug ** dbg = user_data;
  ResinElfModule * elf;
  ResinDebugEntrySearch search = { 0, };

  elf = _resin_native_module_get_elf_module (RESIN_NATIVE_MODULE (module));
  if (elf == NULL)
    return TRUE;

  search.dynamic = _resin_elf_module_get_dynamic_address (elf);
  resin_elf_module_enumerate_dynamic_entries (elf, resin_find_debug_entry, &search);

  *dbg = (search.debug_slot != NULL) ? *search.debug_slot : search.debug;

  return *dbg == NULL;
}

static gboolean
resin_find_debug_entry (const ResinElfDynamicEntryDetails * details,
                      gpointer user_data)
{
  ResinDebugEntrySearch * search = user_data;

  switch (details->tag)
  {
    case RESIN_ELF_DYNAMIC_DEBUG:
      search->debug = GSIZE_TO_POINTER (details->val);
      break;
#ifdef HAVE_MIPS
    case RESIN_ELF_DYNAMIC_MIPS_RLD_MAP:
      if (search->debug_slot == NULL)
        search->debug_slot = GSIZE_TO_POINTER (details->val);
      break;
    case RESIN_ELF_DYNAMIC_MIPS_RLD_MAP_REL:
      search->debug_slot = GSIZE_TO_POINTER (search->dynamic +
          search->index * sizeof (ElfW(Dyn)) + details->val);
      break;
#endif
    default:
      break;
  }

  search->index++;

  return TRUE;
}

void
_resin_module_registry_handle_rtld_notification (ResinSynchronizeModulesFunc sync,
                                               ResinInvocationContext * ic)
{
  if (resin_r_debug->r_state == RT_CONSISTENT)
  {
    resin_syncing_modules_from_rtld = TRUE;
    sync ();
    resin_syncing_modules_from_rtld = FALSE;
  }
}

const ResinProgramModules *
_resin_query_program_modules (void)
{
  static gsize modules_value = 0;

  if (g_once_init_enter (&modules_value))
  {
    static ResinProgramRanges ranges;
    gboolean got_kern, got_user;
    ResinProgramRanges kern, user;
    ResinProcMapsIter iter;
    gchar * path;
    const gchar * line;

    got_kern = resin_query_program_ranges (resin_read_auxv_from_proc, &kern);
    got_user = resin_query_program_ranges (resin_read_auxv_from_stack, &user);
    if (got_kern && got_user &&
        user.program.base_address != kern.program.base_address)
    {
      ranges = user;
      ranges.interpreter = kern.program;
    }
    else if (got_kern)
      ranges = kern;
    else
      ranges = user;

    if (ranges.interpreter.base_address == 0)
    {
      gchar * main_path, * payload_path;

      main_path = resin_find_mapped_path_by_start (ranges.program.base_address);

      if (resin_detect_interpreter_exec_wrapper (main_path, &payload_path))
      {
        ResinFileId interp_id, prog_id;
        ResinMemoryRange interp_range, prog_range;

        if (resin_get_file_id (main_path, &interp_id) &&
            resin_get_file_id (payload_path, &prog_id) &&
            resin_find_range_for_file_id_offset0 (&interp_id, &interp_range) &&
            resin_find_range_for_file_id_offset0 (&prog_id, &prog_range))
        {
          ranges.interpreter = interp_range;
          ranges.program = prog_range;
        }

        g_free (payload_path);
      }

      g_free (main_path);
    }

    resin_program_modules.rtld = (ranges.interpreter.base_address == 0)
        ? RESIN_PROGRAM_RTLD_NONE
        : RESIN_PROGRAM_RTLD_SHARED;

    resin_proc_maps_iter_init_for_self (&iter);
    path = g_malloc (PATH_MAX);

    while (resin_proc_maps_iter_next (&iter, &line))
    {
      ResinAddress start;
      ResinModule ** m;
      const ResinMemoryRange * r;

      sscanf (line, "%" G_GINT64_MODIFIER "x-", &start);

      if (start == ranges.program.base_address)
      {
        m = &resin_program_modules.program;
        r = &ranges.program;
      }
      else if (start == ranges.interpreter.base_address)
      {
        m = &resin_program_modules.interpreter;
        r = &ranges.interpreter;
      }
      else
        continue;

      sscanf (line, "%*x-%*x %*c%*c%*c%*c %*x %*s %*d %[^\n]", path);

      *m = RESIN_MODULE (_resin_native_module_make_handleless (path, r));
    }

    g_free (path);
    resin_proc_maps_iter_destroy (&iter);

    if (ranges.vdso.base_address != 0)
    {
      /* FIXME: Parse soname instead of hardcoding: */
      resin_program_modules.vdso = RESIN_MODULE (
          _resin_native_module_make_handleless ("linux-vdso.so.1", &ranges.vdso));
    }

    _resin_register_destructor (resin_deinit_program_modules);

    g_once_init_leave (&modules_value, GPOINTER_TO_SIZE (&resin_program_modules));
  }

  return GSIZE_TO_POINTER (modules_value);
}

static void
resin_deinit_program_modules (void)
{
  ResinProgramModules * m = &resin_program_modules;

  g_object_unref (m->program);
  if (m->interpreter != NULL)
    g_object_unref (m->interpreter);
  if (m->vdso != NULL)
    g_object_unref (m->vdso);
}

static gboolean
resin_query_program_ranges (ResinReadAuxvFunc read_auxv,
                          ResinProgramRanges * ranges)
{
  gboolean success = FALSE;
  ElfW(auxv_t) * auxv;
  const ElfW(Phdr) * phdrs;
  ElfW(Half) phdr_size, phdr_count;
  const ElfW(Ehdr) * interpreter, * vdso;
  ElfW(auxv_t) * entry;

  bzero (ranges, sizeof (ResinProgramRanges));

  auxv = read_auxv ();
  if (auxv == NULL)
    goto beach;

  phdrs = NULL;
  phdr_size = 0;
  phdr_count = 0;
  interpreter = NULL;
  vdso = NULL;
  for (entry = auxv; entry->a_type != AT_NULL; entry++)
  {
    switch (entry->a_type)
    {
      case AT_PHDR:
        phdrs = (ElfW(Phdr) *) entry->a_un.a_val;
        break;
      case AT_PHENT:
        phdr_size = entry->a_un.a_val;
        break;
      case AT_PHNUM:
        phdr_count = entry->a_un.a_val;
        break;
      case AT_BASE:
        interpreter = (const ElfW(Ehdr) *) entry->a_un.a_val;
        break;
      case AT_SYSINFO_EHDR:
        vdso = (const ElfW(Ehdr) *) entry->a_un.a_val;
        break;
    }
  }
  if (phdrs == NULL || phdr_size == 0 || phdr_count == 0)
    goto beach;

  if (!resin_memory_is_readable (phdrs, (gsize) phdr_size * phdr_count))
    goto beach;

  resin_compute_elf_range_from_phdrs (phdrs, phdr_size, phdr_count, 0,
      &ranges->program);
  resin_compute_elf_range_from_ehdr (interpreter, &ranges->interpreter, NULL);
  resin_compute_elf_range_from_ehdr (vdso, &ranges->vdso, NULL);

  success = TRUE;

beach:
  g_free (auxv);

  return success;
}

static ElfW(auxv_t) *
resin_read_auxv_from_proc (void)
{
  ElfW(auxv_t) * auxv = NULL;

  _resin_acquire_dumpability ();

  g_file_get_contents ("/proc/self/auxv", (gchar **) &auxv, NULL, NULL);

  _resin_release_dumpability ();

  return auxv;
}

static ElfW(auxv_t) *
resin_read_auxv_from_stack (void)
{
  ResinMemoryRange stack;
  gpointer stack_start, stack_end;
  ElfW(auxv_t) needle;
  const ElfW(auxv_t) * match, * last_match;
  gsize offset;
  const ElfW(auxv_t) * cursor, * auxv_start, * auxv_end;
  gsize page_size;

  if (!resin_query_main_thread_stack_range (&stack))
    return NULL;
  stack_start = GSIZE_TO_POINTER (stack.base_address);
  stack_end = stack_start + stack.size;

  needle.a_type = AT_PHENT;
  needle.a_un.a_val = sizeof (ElfW(Phdr));

  match = NULL;
  last_match = NULL;
  offset = 0;
  while (offset != stack.size)
  {
    match = memmem (GSIZE_TO_POINTER (stack.base_address) + offset,
        stack.size - offset, &needle, sizeof (needle));
    if (match == NULL)
      break;

    last_match = match;
    offset = (RESIN_ADDRESS (match) - stack.base_address) + 1;
  }
  if (last_match == NULL)
    return NULL;

  auxv_start = NULL;
  page_size = resin_query_page_size ();
  for (cursor = last_match - 1;
      (gpointer) cursor >= stack_start;
      cursor--)
  {
    gboolean probably_an_invalid_type = cursor->a_type >= page_size;
    if (probably_an_invalid_type)
    {
      auxv_start = cursor + 1;
      break;
    }
  }

  auxv_end = NULL;
  for (cursor = last_match + 1;
      (gpointer) cursor <= stack_end - sizeof (ElfW(auxv_t));
      cursor++)
  {
    if (cursor->a_type == AT_NULL)
    {
      auxv_end = cursor + 1;
      break;
    }
  }
  if (auxv_end == NULL)
    return NULL;

  return g_memdup (auxv_start, (guint8 *) auxv_end - (guint8 *) auxv_start);
}

static gboolean
resin_query_main_thread_stack_range (ResinMemoryRange * range)
{
  ResinProcMapsIter iter;
  ResinAddress stack_bottom, stack_top;
  const gchar * line;

  resin_proc_maps_iter_init_for_self (&iter);

  stack_bottom = 0;
  stack_top = 0;

  while (resin_proc_maps_iter_next (&iter, &line))
  {
    if (g_str_has_suffix (line, " [stack]"))
    {
      sscanf (line,
          "%" G_GINT64_MODIFIER "x-%" G_GINT64_MODIFIER "x ",
          &stack_bottom,
          &stack_top);
      break;
    }
  }

  range->base_address = stack_bottom;
  range->size = stack_top - stack_bottom;

  resin_proc_maps_iter_destroy (&iter);

  return range->size != 0;
}

static gboolean
resin_compute_elf_range_from_link_map (const struct link_map * lm,
                                     const ElfW(Ehdr) * ehdr,
                                     ResinMemoryRange * range)
{
  ResinAddress lowest_vaddr;

  if (!resin_is_readable_elf_header (ehdr))
    return FALSE;

  if (!resin_compute_elf_range_from_ehdr (ehdr, range, &lowest_vaddr))
    return FALSE;

  range->base_address = (ElfW(Addr)) (lm->l_addr + lowest_vaddr);

  return RESIN_MEMORY_RANGE_INCLUDES (range, RESIN_ADDRESS (lm->l_ld));
}

static gboolean
resin_compute_vdso_range_from_link_map (const struct link_map * lm,
                                      const ResinProgramModules * pm,
                                      ResinMemoryRange * range)
{
  const ResinMemoryRange * vdso_range;

  if (pm->vdso == NULL)
    return FALSE;

  vdso_range = resin_module_get_range (pm->vdso);
  if (!RESIN_MEMORY_RANGE_INCLUDES (vdso_range, RESIN_ADDRESS (lm->l_ld)))
    return FALSE;

  *range = *vdso_range;

  return TRUE;
}

static ResinLinuxNamedRange *
resin_find_named_range_containing (GHashTable * named_ranges,
                                 gconstpointer address)
{
  ResinLinuxNamedRange * range;
  GHashTableIter iter;

  g_hash_table_iter_init (&iter, named_ranges);
  while (g_hash_table_iter_next (&iter, NULL, (gpointer *) &range))
  {
    if (RESIN_ADDRESS (address) >= RESIN_ADDRESS (range->base) &&
        RESIN_ADDRESS (address) < RESIN_ADDRESS (range->base) + range->size)
      return range;
  }

  return NULL;
}

static gboolean
resin_find_registered_range_containing (gconstpointer address,
                                      ResinMemoryRange * range)
{
  gboolean found = FALSE;
  GPtrArray * modules;
  guint i;

  modules = _resin_module_registry_get_modules (resin_module_registry_obtain ());

  for (i = 0; i != modules->len; i++)
  {
    ResinModule * module = g_ptr_array_index (modules, i);
    const ResinMemoryRange * candidate = resin_module_get_range (module);

    if (RESIN_MEMORY_RANGE_INCLUDES (candidate, RESIN_ADDRESS (address)))
    {
      *range = *candidate;
      found = TRUE;
      break;
    }
  }

  g_ptr_array_unref (modules);

  return found;
}

static gboolean
resin_is_readable_elf_header (const ElfW(Ehdr) * ehdr)
{
  gboolean is_elf;
  guint8 * data;
  gsize n_bytes_read;

  data = resin_memory_read (ehdr, sizeof (ElfW(Ehdr)), &n_bytes_read);
  is_elf = n_bytes_read == sizeof (ElfW(Ehdr)) &&
      memcmp (data, ELFMAG, SELFMAG) == 0;
  g_free (data);

  return is_elf;
}

static gboolean
resin_compute_elf_range_from_ehdr (const ElfW(Ehdr) * ehdr,
                                 ResinMemoryRange * range,
                                 ResinAddress * lowest_vaddr)
{
  const ElfW(Phdr) * phdrs;
  gsize phdrs_size;
  ResinAddress lowest;

  range->base_address = 0;
  range->size = 0;

  if (ehdr == NULL)
    return TRUE;

  phdrs = (gconstpointer) ehdr + ehdr->e_phoff;
  phdrs_size = (gsize) ehdr->e_phnum * ehdr->e_phentsize;

  if (ehdr->e_phoff + phdrs_size > resin_query_page_size () &&
      !resin_memory_is_readable (phdrs, phdrs_size))
    return FALSE;

  if (!resin_phdrs_mapped_at_offset (phdrs, ehdr->e_phentsize, ehdr->e_phnum,
      ehdr->e_phoff, &lowest))
    return FALSE;

  resin_compute_elf_range_from_phdrs (phdrs, ehdr->e_phentsize, ehdr->e_phnum,
      RESIN_ADDRESS (ehdr) - lowest, range);

  if (lowest_vaddr != NULL)
    *lowest_vaddr = lowest;

  return TRUE;
}

static gboolean
resin_phdrs_mapped_at_offset (const ElfW(Phdr) * phdrs,
                            ElfW(Half) phdr_size,
                            ElfW(Half) phdr_count,
                            ElfW(Off) offset,
                            ResinAddress * lowest)
{
  const ElfW(Phdr) * holder;
  ResinAddress lowest_vaddr;
  gsize page_size;
  ElfW(Half) i;
  const ElfW(Phdr) * phdr;

  holder = NULL;
  lowest_vaddr = ~0;
  page_size = resin_query_page_size ();

  for (i = 0, phdr = phdrs;
      i != phdr_count;
      i++, phdr = (gconstpointer) phdr + phdr_size)
  {
    if (phdr->p_type != PT_LOAD)
      continue;

    lowest_vaddr = MIN (RESIN_PAGE_START (phdr->p_vaddr, page_size),
        lowest_vaddr);

    if (offset >= phdr->p_offset && offset < phdr->p_offset + phdr->p_filesz)
      holder = phdr;
  }

  if (holder == NULL)
    return FALSE;

  *lowest = lowest_vaddr;

  return holder->p_vaddr - holder->p_offset == lowest_vaddr;
}

static void
resin_compute_elf_range_from_phdrs (const ElfW(Phdr) * phdrs,
                                  ElfW(Half) phdr_size,
                                  ElfW(Half) phdr_count,
                                  ResinAddress bias,
                                  ResinMemoryRange * range)
{
  gboolean bias_known;
  ResinAddress lowest, highest;
  gsize page_size;
  ElfW(Half) i;
  const ElfW(Phdr) * phdr;

  bias_known = bias != 0;
  lowest = ~0;
  highest = 0;
  page_size = resin_query_page_size ();

  for (i = 0, phdr = phdrs;
      i != phdr_count;
      i++, phdr = (gconstpointer) phdr + phdr_size)
  {
    if (phdr->p_type == PT_PHDR && !bias_known)
    {
      bias = GPOINTER_TO_SIZE (phdrs) - phdr->p_vaddr;
      bias_known = TRUE;
    }

    if (phdr->p_type == PT_LOAD)
    {
      lowest = MIN (RESIN_PAGE_START (phdr->p_vaddr, page_size), lowest);
      highest = MAX (phdr->p_vaddr + phdr->p_memsz, highest);
    }
  }

  if (!bias_known)
    bias = RESIN_PAGE_START (phdrs, page_size) - lowest;

  range->base_address = bias + lowest;
  range->size = highest - lowest;
}

static gboolean
resin_detect_interpreter_exec_wrapper (const gchar * main_image_path,
                                     gchar ** payload_path)
{
  gboolean found = FALSE;
  GPtrArray * argv;
  guint i;

  *payload_path = NULL;

  if (!resin_read_argv_from_cmdline (&argv))
    return FALSE;

  for (i = 1; i != argv->len && !found; i++)
  {
    const gchar * candidate;
    ResinElfModule * m;
    const gchar * interp;

    candidate = g_ptr_array_index (argv, i);
    if (candidate[0] == '\0' || candidate[0] == '-')
      continue;

    m = resin_elf_module_new_from_file (candidate, NULL);
    if (m == NULL)
      continue;

    interp = resin_elf_module_get_interpreter (m);

    if (interp != NULL &&
        resin_paths_refer_to_same_file (interp, main_image_path))
    {
      found = TRUE;
      *payload_path = g_strdup (candidate);
    }

    g_object_unref (m);
  }

  g_ptr_array_unref (argv);

  return found;
}

static gboolean
resin_read_argv_from_cmdline (GPtrArray ** argv)
{
  gchar * contents;
  gsize length;
  GPtrArray * arr;
  gsize cursor;

  if (!g_file_get_contents ("/proc/self/cmdline", &contents, &length, NULL))
    return FALSE;

  arr = g_ptr_array_new_with_free_func (g_free);

  cursor = 0;
  while (cursor != length)
  {
    gsize n = strlen (contents + cursor);
    if (n == 0)
      break;

    g_ptr_array_add (arr, g_strdup (contents + cursor));
    cursor += n + 1;
  }

  g_free (contents);

  if (arr->len == 0)
  {
    g_ptr_array_unref (arr);
    return FALSE;
  }

  *argv = arr;
  return TRUE;
}

static gboolean
resin_paths_refer_to_same_file (const gchar * a,
                              const gchar * b)
{
  ResinFileId id_a, id_b;

  if (!resin_get_file_id (a, &id_a) || !resin_get_file_id (b, &id_b))
    return FALSE;

  return id_a.device == id_b.device && id_a.inode == id_b.inode;
}

static gboolean
resin_get_file_id (const gchar * path,
                 ResinFileId * id)
{
  struct stat st;

  if (stat (path, &st) != 0)
    return FALSE;

  id->device = st.st_dev;
  id->inode = st.st_ino;
  return TRUE;
}

static gchar *
resin_find_mapped_path_by_start (ResinAddress wanted_start)
{
  gchar * result = NULL;
  ResinProcMapsIter iter;
  const gchar * line;

  resin_proc_maps_iter_init_for_self (&iter);

  while (resin_proc_maps_iter_next (&iter, &line))
  {
    ResinAddress start;
    gchar path[PATH_MAX];

    if (sscanf (line, "%" G_GINT64_MODIFIER "x-", &start) != 1)
      continue;

    if (start != wanted_start)
      continue;

    path[0] = '\0';
    sscanf (line, "%*x-%*x %*c%*c%*c%*c %*x %*s %*d %[^\n]", path);

    if (path[0] != '\0')
      result = g_strdup (path);
    break;
  }

  resin_proc_maps_iter_destroy (&iter);

  return result;
}

static gboolean
resin_find_range_for_file_id_offset0 (ResinFileId * wanted,
                                    ResinMemoryRange * range)
{
  gboolean success = FALSE;
  ResinProcMapsIter iter;
  const gchar * line;

  resin_proc_maps_iter_init_for_self (&iter);

  while (resin_proc_maps_iter_next (&iter, &line))
  {
    int n;
    ResinAddress start, end;
    guint64 offset;
    guint dev_major, dev_minor;
    guint64 inode;
    dev_t dev;

    n = sscanf (line,
        "%" G_GINT64_MODIFIER "x-%" G_GINT64_MODIFIER "x %*4s %"
        G_GINT64_MODIFIER "x %x:%x %" G_GINT64_MODIFIER "u",
        &start, &end, &offset, &dev_major, &dev_minor, &inode);
    if (n != 6)
      continue;

    if (offset != 0)
      continue;

    dev = makedev (dev_major, dev_minor);
    if (dev != wanted->device)
      continue;

    if ((ino_t) inode != wanted->inode)
      continue;

    range->base_address = start;
    range->size = end - start;

    success = TRUE;
    break;
  }

  resin_proc_maps_iter_destroy (&iter);

  return success;
}
