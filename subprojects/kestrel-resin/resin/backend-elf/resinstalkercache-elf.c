/*
 * Copyright (C) 2026 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#include "resinstalkercache-priv.h"

#ifdef HAVE_LINUX
# include "backend-linux/resinlinux-priv.h"
#endif
#ifdef HAVE_FREEBSD
# include "backend-freebsd/resinfreebsd-priv.h"
#endif
#ifdef HAVE_QNX
# include "backend-qnx/resinqnx-priv.h"
#endif
#include "resinmemory-priv.h"
#include "resinmoduleregistry-elf.h"

#ifdef HAVE_QNX
# include <devctl.h>
# include <fcntl.h>
# include <sys/elf.h>
# include <sys/link.h>
# include <sys/procfs.h>
#else
# include <elf.h>
# include <link.h>
#endif
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#if defined (HAVE_LINUX) && !defined (HAVE_GLIBC)
# include <sys/auxv.h>
#endif
#include <sys/stat.h>
#ifdef HAVE_LINUX
# include <sys/sysmacros.h>
#endif
#include <sys/utsname.h>

#ifdef HAVE_QNX
# define ELF_NOTE_GNU "GNU"
# define NT_GNU_BUILD_ID 3
# define PN_XNUM 0xffff
#endif

#define RESIN_ELF_MAX_NOTES_SIZE 1024
#define RESIN_ELF_HEADER_SCAN_LIMIT (64 * 1024 * 1024)
#define RESIN_MODULE_DIGEST_INITIAL G_GUINT64_CONSTANT (0xcbf29ce484222325)
#define RESIN_MODULE_DIGEST_PRIME   G_GUINT64_CONSTANT (0x100000001b3)
#define RESIN_FILE_IDENTITY_TAG G_GUINT64_CONSTANT (0x656c69662d6d7567)

typedef struct _ResinElfProgramHeaders ResinElfProgramHeaders;
typedef struct _ResinMappedFile ResinMappedFile;
#ifdef HAVE_FREEBSD
typedef struct _ResinMappedModuleSearch ResinMappedModuleSearch;
#endif
typedef struct _ResinFileIdentity ResinFileIdentity;

struct _ResinElfProgramHeaders
{
  const ElfW(Phdr) * items;
  guint count;
};

struct _ResinMappedFile
{
  ResinAddress start;
  ResinAddress end;
  guint64 offset;
  guint64 inode;
  const gchar * path;
};

#ifdef HAVE_FREEBSD
struct _ResinMappedModuleSearch
{
  ResinAddress base;
  guint8 * id;
  gboolean identified;
};
#endif

struct _ResinFileIdentity
{
  guint64 tag;
  guint64 major;
  guint64 minor;
  guint64 inode;
  guint64 size;
  guint64 mtime_sec;
  guint64 mtime_nsec;
  guint64 offset;
};

struct _ResinStalkerCacheModuleTracker
{
  const struct r_debug * debug;
  gsize page_size;

  ResinAddress program_dynamic;
  ResinElfProgramHeaders program_phdrs;

  ResinMetalArray phdrs;
  ResinMetalArray segments;

  guint module_count;
  guint64 module_digest;
};

#if defined (HAVE_LINUX) || defined (HAVE_FREEBSD)
static void resin_stalker_cache_module_tracker_init_program (
    ResinStalkerCacheModuleTracker * self);
#endif
#if defined (HAVE_GLIBC) || defined (HAVE_FREEBSD)
static int resin_store_program_phdrs (struct dl_phdr_info * info, size_t size,
    void * data);
#endif
static void resin_stalker_cache_module_tracker_measure (
    ResinStalkerCacheModuleTracker * self, guint * count, guint64 * digest);
static guint64 resin_mix_module_digest (guint64 digest,
    const struct link_map * lm);
static gboolean resin_stalker_cache_module_tracker_describe (
    ResinStalkerCacheModuleTracker * self, const struct link_map * lm,
    guint8 * id, ResinStalkerCacheModule * module);
static void resin_describe_module (ResinAddress bias,
    const ResinElfProgramHeaders * phdrs, gsize page_size, guint8 * id,
    ResinMetalArray * segments, ResinStalkerCacheModule * module);
static gboolean resin_stalker_cache_module_tracker_read_phdrs (
    ResinStalkerCacheModuleTracker * self, const struct link_map * lm,
    ResinElfProgramHeaders * phdrs);
static gboolean resin_read_phdrs_below (const struct link_map * lm,
    ResinAddress start, ResinAddress end, gsize page_size, ResinMetalArray * buffer,
    ResinElfProgramHeaders * phdrs);
static gboolean resin_read_phdrs_at (const struct link_map * lm,
    ResinAddress header, ResinMetalArray * buffer, ResinElfProgramHeaders * phdrs);
static gboolean resin_phdrs_describe_dynamic_of (
    const ResinElfProgramHeaders * phdrs, const struct link_map * lm);
static ResinAddress resin_link_map_get_bias (const struct link_map * lm,
    const ResinElfProgramHeaders * phdrs);
static gboolean resin_read_build_id (ResinAddress bias,
    const ResinElfProgramHeaders * phdrs, guint8 * id);
static gboolean resin_find_build_id_note (const guint8 * notes, gsize size,
    gsize alignment, guint8 * id);
static gboolean resin_r_debug_is_consistent (const struct r_debug * debug);
static gboolean resin_identify_mapped_module (ResinAddress base, guint8 * id);
#if defined (HAVE_LINUX)
static void resin_parse_mapped_file (const gchar * line, ResinMappedFile * file);
#elif defined (HAVE_FREEBSD)
static gboolean resin_identify_vm_entry_if_containing (
    const struct kinfo_vmentry * entry, gpointer user_data);
#endif
static gboolean resin_identify_mapped_file (const ResinMappedFile * file,
    guint8 * id);

G_GNUC_INTERNAL extern const ElfW(Ehdr) __ehdr_start;

ResinStalkerCacheModuleTracker *
_resin_stalker_cache_module_tracker_new (void)
{
  ResinStalkerCacheModuleTracker * self;

  self = g_new0 (ResinStalkerCacheModuleTracker, 1);
  self->debug = _resin_module_registry_find_r_debug ();
  self->page_size = resin_query_page_size ();
  resin_metal_array_init (&self->phdrs, sizeof (ElfW(Phdr)));
  resin_metal_array_init (&self->segments, sizeof (ResinStalkerCacheSegment));

#if defined (HAVE_LINUX) || defined (HAVE_FREEBSD)
  resin_stalker_cache_module_tracker_init_program (self);
#endif

  return self;
}

void
_resin_stalker_cache_module_tracker_free (ResinStalkerCacheModuleTracker * self)
{
  resin_metal_array_free (&self->segments);
  resin_metal_array_free (&self->phdrs);

  g_free (self);
}

#if defined (HAVE_LINUX) || defined (HAVE_FREEBSD)

static void
resin_stalker_cache_module_tracker_init_program (
    ResinStalkerCacheModuleTracker * self)
{
#if defined (HAVE_GLIBC) || defined (HAVE_FREEBSD)
  struct dl_phdr_info program = { 0, };
#endif
  const ElfW(Phdr) * phdrs;
  guint count, i;
  const ElfW(Phdr) * self_phdr = NULL;
  const ElfW(Phdr) * dynamic_phdr = NULL;

#if defined (HAVE_GLIBC) || defined (HAVE_FREEBSD)
  dl_iterate_phdr (resin_store_program_phdrs, &program);
  phdrs = program.dlpi_phdr;
  count = program.dlpi_phnum;
#else
  phdrs = GSIZE_TO_POINTER (getauxval (AT_PHDR));
  count = getauxval (AT_PHNUM);
#endif
  if (phdrs == NULL)
    return;

  for (i = 0; i != count; i++)
  {
    const ElfW(Phdr) * phdr = &phdrs[i];

    if (phdr->p_type == PT_PHDR)
      self_phdr = phdr;
    else if (phdr->p_type == PT_DYNAMIC)
      dynamic_phdr = phdr;
  }
  if (self_phdr == NULL || dynamic_phdr == NULL)
    return;

  self->program_dynamic = RESIN_ADDRESS (phdrs) - self_phdr->p_vaddr +
      dynamic_phdr->p_vaddr;
  self->program_phdrs.items = phdrs;
  self->program_phdrs.count = count;
}

#endif

#if defined (HAVE_GLIBC) || defined (HAVE_FREEBSD)

static int
resin_store_program_phdrs (struct dl_phdr_info * info,
                         size_t size,
                         void * data)
{
  struct dl_phdr_info * program = data;

  program->dlpi_phdr = info->dlpi_phdr;
  program->dlpi_phnum = info->dlpi_phnum;

  return 1;
}

#endif

gboolean
_resin_stalker_cache_module_tracker_has_changed (
    ResinStalkerCacheModuleTracker * self)
{
  guint count;
  guint64 digest;

  if (self->debug == NULL || !resin_r_debug_is_consistent (self->debug))
    return FALSE;

  resin_stalker_cache_module_tracker_measure (self, &count, &digest);

  return count != self->module_count || digest != self->module_digest;
}

gboolean
_resin_stalker_cache_module_tracker_enumerate_modules (
    ResinStalkerCacheModuleTracker * self,
    ResinFoundStalkerCacheModuleFunc func,
    gpointer user_data)
{
  guint count, count_after;
  guint64 digest, digest_after;
  const struct link_map * lm;

  if (self->debug == NULL || !resin_r_debug_is_consistent (self->debug))
    return FALSE;

  count = 0;
  digest = RESIN_MODULE_DIGEST_INITIAL;

  for (lm = self->debug->r_map; lm != NULL; lm = lm->l_next)
  {
    guint8 id[RESIN_STALKER_CACHE_UNIT_ID_SIZE];
    ResinStalkerCacheModule module;

    if (resin_stalker_cache_module_tracker_describe (self, lm, id, &module))
      func (&module, user_data);

    count++;
    digest = resin_mix_module_digest (digest, lm);
  }

  if (!resin_r_debug_is_consistent (self->debug))
    return FALSE;

  resin_stalker_cache_module_tracker_measure (self, &count_after, &digest_after);
  if (count_after != count || digest_after != digest)
    return FALSE;

  self->module_count = count;
  self->module_digest = digest;

  return TRUE;
}

static void
resin_stalker_cache_module_tracker_measure (ResinStalkerCacheModuleTracker * self,
                                          guint * count,
                                          guint64 * digest)
{
  const struct link_map * lm;

  *count = 0;
  *digest = RESIN_MODULE_DIGEST_INITIAL;

  for (lm = self->debug->r_map; lm != NULL; lm = lm->l_next)
  {
    (*count)++;
    *digest = resin_mix_module_digest (*digest, lm);
  }
}

static guint64
resin_mix_module_digest (guint64 digest,
                       const struct link_map * lm)
{
  digest = (digest ^ RESIN_ADDRESS (lm)) * RESIN_MODULE_DIGEST_PRIME;
  digest = (digest ^ RESIN_ADDRESS (lm->l_addr)) * RESIN_MODULE_DIGEST_PRIME;
  digest = (digest ^ RESIN_ADDRESS (lm->l_ld)) * RESIN_MODULE_DIGEST_PRIME;

  return digest;
}

static gboolean
resin_stalker_cache_module_tracker_describe (ResinStalkerCacheModuleTracker * self,
                                           const struct link_map * lm,
                                           guint8 * id,
                                           ResinStalkerCacheModule * module)
{
  ResinElfProgramHeaders phdrs;

  if (!resin_stalker_cache_module_tracker_read_phdrs (self, lm, &phdrs))
    return FALSE;

  resin_describe_module (resin_link_map_get_bias (lm, &phdrs), &phdrs,
      self->page_size, id, &self->segments, module);

  return module->size != 0;
}

static void
resin_describe_module (ResinAddress bias,
                     const ResinElfProgramHeaders * phdrs,
                     gsize page_size,
                     guint8 * id,
                     ResinMetalArray * segments,
                     ResinStalkerCacheModule * module)
{
  ResinAddress lowest, highest, page_mask;
  guint i;
  ResinStalkerCacheSegment * last;

  lowest = G_MAXUINT64;
  highest = 0;
  for (i = 0; i != phdrs->count; i++)
  {
    const ElfW(Phdr) * phdr = &phdrs->items[i];

    if (phdr->p_type != PT_LOAD)
      continue;

    lowest = MIN (lowest, phdr->p_vaddr);
    highest = MAX (highest, phdr->p_vaddr + phdr->p_memsz);
  }

  module->id = resin_read_build_id (bias, phdrs, id) ? id : NULL;
  module->base = bias + lowest;
  module->size = (highest != 0) ? highest - lowest : 0;

  page_mask = ~RESIN_ADDRESS (page_size - 1);

  resin_metal_array_remove_all (segments);
  last = NULL;
  for (i = 0; i != phdrs->count; i++)
  {
    const ElfW(Phdr) * phdr = &phdrs->items[i];
    ResinAddress start, end;

    if (phdr->p_type != PT_LOAD)
      continue;

    start = MAX ((bias + phdr->p_vaddr) & page_mask, module->base) -
        module->base;
    end = ((bias + phdr->p_vaddr + phdr->p_memsz + page_size - 1) & page_mask) -
        module->base;

    if (last != NULL && start <= last->offset + last->size)
    {
      last->size = MAX (last->size, end - last->offset);
      continue;
    }

    last = resin_metal_array_append (segments);
    last->offset = start;
    last->size = end - start;
  }

  module->segments = segments->data;
  module->n_segments = segments->length;
}

static gboolean
resin_stalker_cache_module_tracker_read_phdrs (
    ResinStalkerCacheModuleTracker * self,
    const struct link_map * lm,
    ResinElfProgramHeaders * phdrs)
{
  ResinAddress dynamic = RESIN_ADDRESS (lm->l_ld);

  if (dynamic == 0)
    return FALSE;

  if (dynamic == self->program_dynamic)
  {
    *phdrs = self->program_phdrs;
    return TRUE;
  }

  if (resin_read_phdrs_at (lm, RESIN_ADDRESS (lm->l_addr), &self->phdrs, phdrs))
    return TRUE;

  return resin_read_phdrs_below (lm, dynamic & ~RESIN_ADDRESS (self->page_size - 1),
      MAX (RESIN_ADDRESS (lm->l_addr), (dynamic > RESIN_ELF_HEADER_SCAN_LIMIT)
          ? dynamic - RESIN_ELF_HEADER_SCAN_LIMIT
          : 0),
      self->page_size, &self->phdrs, phdrs);
}

static gboolean
resin_read_phdrs_below (const struct link_map * lm,
                      ResinAddress start,
                      ResinAddress end,
                      gsize page_size,
                      ResinMetalArray * buffer,
                      ResinElfProgramHeaders * phdrs)
{
  ResinAddress header;

  for (header = start; header > end; header -= page_size)
  {
    if (resin_read_phdrs_at (lm, header, buffer, phdrs))
      return TRUE;
  }

  return FALSE;
}

static gboolean
resin_read_phdrs_at (const struct link_map * lm,
                   ResinAddress header,
                   ResinMetalArray * buffer,
                   ResinElfProgramHeaders * phdrs)
{
  ElfW(Ehdr) ehdr;

  if (!_resin_memory_read_page_into (GSIZE_TO_POINTER (header), sizeof (ehdr),
      (guint8 *) &ehdr))
  {
    return FALSE;
  }

  if (memcmp (ehdr.e_ident, __ehdr_start.e_ident, EI_OSABI) != 0 ||
      (ehdr.e_type != ET_EXEC && ehdr.e_type != ET_DYN) ||
      ehdr.e_machine != __ehdr_start.e_machine ||
      ehdr.e_version != EV_CURRENT ||
      ehdr.e_ehsize != sizeof (ElfW(Ehdr)) ||
      ehdr.e_phentsize != sizeof (ElfW(Phdr)) ||
      ehdr.e_phnum == 0 ||
      ehdr.e_phnum == PN_XNUM)
  {
    return FALSE;
  }

  resin_metal_array_ensure_capacity (buffer, ehdr.e_phnum);
  if (!_resin_memory_read_page_into (GSIZE_TO_POINTER (header + ehdr.e_phoff),
      ehdr.e_phnum * sizeof (ElfW(Phdr)), buffer->data))
  {
    return FALSE;
  }
  phdrs->items = buffer->data;
  phdrs->count = ehdr.e_phnum;

  return resin_phdrs_describe_dynamic_of (phdrs, lm);
}

static gboolean
resin_phdrs_describe_dynamic_of (const ResinElfProgramHeaders * phdrs,
                               const struct link_map * lm)
{
  guint i;

  for (i = 0; i != phdrs->count; i++)
  {
    const ElfW(Phdr) * phdr = &phdrs->items[i];

    if (phdr->p_type == PT_DYNAMIC)
      return resin_link_map_get_bias (lm, phdrs) + phdr->p_vaddr ==
          RESIN_ADDRESS (lm->l_ld);
  }

  return FALSE;
}

static ResinAddress
resin_link_map_get_bias (const struct link_map * lm,
                       const ResinElfProgramHeaders * phdrs)
{
#ifdef HAVE_QNX
  guint i;

  for (i = 0; i != phdrs->count; i++)
  {
    const ElfW(Phdr) * phdr = &phdrs->items[i];

    if (phdr->p_type == PT_LOAD && phdr->p_offset == 0)
      return lm->l_addr - phdr->p_vaddr;
  }
#endif

  return RESIN_ADDRESS (lm->l_addr);
}

static gboolean
resin_read_build_id (ResinAddress bias,
                   const ResinElfProgramHeaders * phdrs,
                   guint8 * id)
{
  guint i;

  for (i = 0; i != phdrs->count; i++)
  {
    const ElfW(Phdr) * phdr = &phdrs->items[i];
    guint64 notes[RESIN_ELF_MAX_NOTES_SIZE / sizeof (guint64)];
    gsize size;

    if (phdr->p_type != PT_NOTE)
      continue;

    size = MIN (phdr->p_filesz, sizeof (notes));
    if (!_resin_memory_read_page_into (
        GSIZE_TO_POINTER (bias + phdr->p_vaddr), size,
        (guint8 *) notes))
    {
      continue;
    }

    if (resin_find_build_id_note ((const guint8 *) notes, size,
        (phdr->p_align == 8) ? 8 : 4, id))
    {
      return TRUE;
    }
  }

  return FALSE;
}

static gboolean
resin_find_build_id_note (const guint8 * notes,
                        gsize size,
                        gsize alignment,
                        guint8 * id)
{
  gsize offset = 0;

  while (offset + sizeof (ElfW(Nhdr)) <= size)
  {
    const ElfW(Nhdr) * note = (const ElfW(Nhdr) *) (notes + offset);
    guint64 name_offset, desc_offset, desc_end;

    name_offset = offset + sizeof (ElfW(Nhdr));
    desc_offset = name_offset + RESIN_ALIGN_UINT64 (note->n_namesz, alignment);
    desc_end = desc_offset + note->n_descsz;
    if (desc_end > size)
      return FALSE;

    if (note->n_type == NT_GNU_BUILD_ID &&
        note->n_namesz == sizeof (ELF_NOTE_GNU) &&
        memcmp (notes + name_offset, ELF_NOTE_GNU, sizeof (ELF_NOTE_GNU)) ==
          0 &&
        note->n_descsz != 0)
    {
      memset (id, 0, RESIN_STALKER_CACHE_UNIT_ID_SIZE);
      memcpy (id, notes + desc_offset,
          MIN (note->n_descsz, RESIN_STALKER_CACHE_UNIT_ID_SIZE));
      return TRUE;
    }

    offset = RESIN_ALIGN_SIZE (desc_end, alignment);
  }

  return FALSE;
}

static gboolean
resin_r_debug_is_consistent (const struct r_debug * debug)
{
  return g_atomic_int_get ((const gint *) &debug->r_state) == RT_CONSISTENT;
}

gboolean
_resin_stalker_cache_module_tracker_identify_module (
    ResinStalkerCacheModuleTracker * self,
    ResinAddress base,
    guint8 * id)
{
  return resin_identify_mapped_module (base, id);
}

#ifdef HAVE_LINUX

gboolean
_resin_stalker_cache_identify_mapping (const gchar * line,
                                     guint8 * id)
{
  ResinMappedFile file;

  resin_parse_mapped_file (line, &file);

  return resin_identify_mapped_file (&file, id);
}

#endif

#if defined (HAVE_LINUX)

static gboolean
resin_identify_mapped_module (ResinAddress base,
                            guint8 * id)
{
  gboolean identified = FALSE;
  ResinProcMapsIter iter;
  const gchar * line;

  resin_proc_maps_iter_init_for_self (&iter);

  while (resin_proc_maps_iter_next (&iter, &line))
  {
    ResinMappedFile file;

    resin_parse_mapped_file (line, &file);
    if (base < file.start)
      break;

    if (base < file.end)
    {
      identified = resin_identify_mapped_file (&file, id);
      break;
    }
  }

  resin_proc_maps_iter_destroy (&iter);

  return identified;
}

static void
resin_parse_mapped_file (const gchar * line,
                       ResinMappedFile * file)
{
  gchar * cursor;

  file->start = strtoull (line, &cursor, 16);
  file->end = strtoull (cursor + 1, &cursor, 16);
  cursor = strchr (cursor + 1, ' ');
  file->offset = strtoull (cursor, &cursor, 16);
  cursor = strchr (cursor + 1, ' ');
  file->inode = strtoull (cursor, &cursor, 10);
  file->path = cursor + strspn (cursor, " ");
}

#elif defined (HAVE_FREEBSD)

static gboolean
resin_identify_mapped_module (ResinAddress base,
                            guint8 * id)
{
  ResinMappedModuleSearch search;

  search.base = base;
  search.id = id;
  search.identified = FALSE;

  _resin_freebsd_enumerate_vm_entries (getpid (),
      resin_identify_vm_entry_if_containing, &search);

  return search.identified;
}

static gboolean
resin_identify_vm_entry_if_containing (const struct kinfo_vmentry * entry,
                                     gpointer user_data)
{
  ResinMappedModuleSearch * search = user_data;
  ResinMappedFile file;

  if (search->base < entry->kve_start)
    return FALSE;

  if (search->base >= entry->kve_end)
    return TRUE;

  if (entry->kve_type == KVME_TYPE_VNODE)
  {
    file.start = entry->kve_start;
    file.end = entry->kve_end;
    file.offset = entry->kve_offset;
    file.inode = entry->kve_vn_fileid;
    file.path = entry->kve_path;

    search->identified = resin_identify_mapped_file (&file, search->id);
  }

  return FALSE;
}

#elif defined (HAVE_QNX)

static gboolean
resin_identify_mapped_module (ResinAddress base,
                            guint8 * id)
{
  gboolean identified = FALSE;
  gint fd, count, i;
  procfs_mapinfo * mappings;
  struct
  {
    procfs_debuginfo info;
    gchar path[PATH_MAX];
  } debug;

  fd = open ("/proc/self/as", O_RDONLY | O_CLOEXEC);
  if (fd == -1)
    return FALSE;

  if (devctl (fd, DCMD_PROC_MAPINFO, NULL, 0, &count) != EOK)
    goto beach;

  mappings = g_new (procfs_mapinfo, count);

  if (devctl (fd, DCMD_PROC_MAPINFO, mappings,
      count * sizeof (procfs_mapinfo), &count) == EOK)
  {
    for (i = 0; i != count; i++)
    {
      const procfs_mapinfo * mapping = &mappings[i];
      ResinMappedFile file;
      gchar * path;

      if (base < mapping->vaddr || base >= mapping->vaddr + mapping->size)
        continue;

      debug.info.vaddr = mapping->vaddr;
      if (devctl (fd, DCMD_PROC_MAPDEBUG, &debug, sizeof (debug), NULL) != EOK)
        break;

      path = g_strconcat ("/", debug.info.path, NULL);

      file.start = mapping->vaddr;
      file.end = mapping->vaddr + mapping->size;
      file.offset = mapping->offset;
      file.inode = mapping->ino;
      file.path = path;

      identified = resin_identify_mapped_file (&file, id);

      g_free (path);
      break;
    }
  }

  g_free (mappings);

beach:
  close (fd);

  return identified;
}

#endif

static gboolean
resin_identify_mapped_file (const ResinMappedFile * file,
                          guint8 * id)
{
  struct stat st;
  ResinFileIdentity identity;

  if (stat (file->path, &st) != 0 || st.st_ino != file->inode)
    return FALSE;

  identity.tag = RESIN_FILE_IDENTITY_TAG;
  identity.major = major (st.st_dev);
  identity.minor = minor (st.st_dev);
  identity.inode = st.st_ino;
  identity.size = st.st_size;
#ifdef HAVE_QNX
  identity.mtime_sec = st.st_mtime;
  identity.mtime_nsec = 0;
#else
  identity.mtime_sec = st.st_mtim.tv_sec;
  identity.mtime_nsec = st.st_mtim.tv_nsec;
#endif
  identity.offset = file->offset;

  _resin_stalker_cache_hash_identity (&identity, sizeof (identity), id);

  return TRUE;
}

gboolean
_resin_stalker_cache_describe_own_module (ResinFoundStalkerCacheModuleFunc func,
                                        gpointer user_data)
{
  const ElfW(Ehdr) * ehdr = &__ehdr_start;
  ResinElfProgramHeaders phdrs;
  ResinAddress bias;
  guint i;
  guint8 id[RESIN_STALKER_CACHE_UNIT_ID_SIZE];
  ResinMetalArray segments;
  ResinStalkerCacheModule module;
  gboolean identified;

  phdrs.items = (const ElfW(Phdr) *) ((const guint8 *) ehdr + ehdr->e_phoff);
  phdrs.count = ehdr->e_phnum;

  bias = 0;
  for (i = 0; i != phdrs.count; i++)
  {
    const ElfW(Phdr) * phdr = &phdrs.items[i];

    if (phdr->p_type == PT_LOAD && phdr->p_offset == 0)
    {
      bias = RESIN_ADDRESS (ehdr) - phdr->p_vaddr;
      break;
    }
  }

  resin_metal_array_init (&segments, sizeof (ResinStalkerCacheSegment));
  resin_describe_module (bias, &phdrs, resin_query_page_size (), id, &segments,
      &module);

  identified = module.id != NULL ||
      resin_identify_mapped_module (module.base, id);
  if (identified)
  {
    module.id = id;
    func (&module, user_data);
  }

  resin_metal_array_free (&segments);

  return identified;
}

void
_resin_stalker_cache_query_target (ResinStalkerCacheTarget * target)
{
  struct utsname name;
  guint major, minor, patch;

  uname (&name);

  major = 0;
  minor = 0;
  patch = 0;
  sscanf (name.release, "%u.%u.%u", &major, &minor, &patch);

  target->os = resin_process_get_native_os ();
  target->os_version = (major << 16) | ((minor & 0xff) << 8) | (patch & 0xff);
  target->page_size = resin_query_page_size ();
}
