/*
 * Copyright (C) 2016-2026 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 * Copyright (C) 2026 Håvard Sørbø <havard@hsorbo.no>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#include "resincodesegment.h"

#include "resintvos.h"
#include "resin-init.h"
#include "resincloak.h"
#include "resinmachomodule-priv.h"
#include "resin/resindarwin.h"
#include "substratedclient.h"

#include <CommonCrypto/CommonDigest.h>
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <mach-o/loader.h>
#include <math.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

#define RESIN_OFFSET_NONE -1

typedef struct _ResinCodeLayout ResinCodeLayout;
typedef struct _ResinCsFlavor ResinCsFlavor;
typedef guint ResinSandboxFilterType;

struct _ResinCodeSegment
{
  gpointer data;
  gsize size;
  gsize virtual_size;
  gboolean owns_data;

  gint fd;
};

struct _ResinCodeLayout
{
  gsize header_file_size;

  gsize text_file_offset;
  gsize text_file_size;
  gsize text_size;

  gsize code_signature_file_offset;
  gsize code_signature_file_size;
  gsize code_signature_page_size;
  gsize code_signature_size;
  gsize code_signature_hash_count;
  gsize code_signature_hash_size;
};

struct _ResinCsFlavor
{
  guint32 cd_version;
  guint16 cd_header_size;
  guint8 hash_type;
  guint8 hash_size;
  const gchar * identifier;
};

G_GNUC_UNUSED static const ResinCsFlavor resin_cs_flavor_execseg =
{
  RESIN_CS_CD_VERSION_EXECSEG,
  RESIN_CS_CD_HEADER_SIZE_EXECSEG,
  RESIN_CS_HASH_SHA256,
  RESIN_CS_HASH_SHA256_SIZE,
  "resin",
};

G_GNUC_UNUSED static const ResinCsFlavor resin_cs_flavor_legacy =
{
  RESIN_CS_CD_VERSION_LEGACY,
  RESIN_CS_CD_HEADER_SIZE_LEGACY,
  RESIN_CS_HASH_SHA1,
  RESIN_CS_HASH_SHA1_SIZE,
  "",
};

enum _ResinSandboxFilterType
{
  RESIN_SANDBOX_FILTER_PATH = 1,
};

static ResinCodeSegment * resin_code_segment_new_full (gpointer data, gsize size,
    gsize virtual_size, gboolean owns_data);

G_GNUC_UNUSED static const ResinCsFlavor * resin_code_segment_query_flavor (void);
G_GNUC_UNUSED static gboolean resin_code_segment_probe_flavor (
    const ResinCsFlavor * flavor);
static gboolean resin_code_segment_try_map_into_place (ResinCodeSegment * self,
    gsize source_offset, gsize source_size, gpointer target_address);
G_GNUC_UNUSED static gboolean resin_code_segment_try_realize (
    ResinCodeSegment * self, const ResinCsFlavor * flavor);
G_GNUC_UNUSED static gboolean resin_code_segment_try_map (ResinCodeSegment * self,
    gsize source_offset, gsize source_size, gpointer target_address);
static gboolean resin_code_segment_try_remap_locally (ResinCodeSegment * self,
    gsize source_offset, gsize source_size, gpointer target_address);
G_GNUC_UNUSED static gboolean resin_code_segment_try_remap_using_substrated (
    ResinCodeSegment * self, gsize source_offset, gsize source_size,
    gpointer target_address);

static void resin_code_segment_compute_layout (ResinCodeSegment * self,
    const ResinCsFlavor * flavor, ResinCodeLayout * layout);

static void resin_put_mach_headers (const gchar * dylib_path,
    const ResinCodeLayout * layout, gpointer output, gsize * output_size);
static void resin_put_code_signature (gconstpointer header, gconstpointer text,
    const ResinCodeLayout * layout, const ResinCsFlavor * flavor, gpointer output);
static void resin_cs_hash (const ResinCsFlavor * flavor, gconstpointer data,
    gsize size, guint8 * digest);
static void resin_cs_put_u32_be (guint8 * p, guint32 value);
static void resin_cs_put_u64_be (guint8 * p, guint64 value);

static gint resin_file_open_tmp (const gchar * tmpl, gchar ** name_used);
static void resin_file_write_all (gint fd, gssize offset, gconstpointer data,
    gsize size);
static gboolean resin_file_check_sandbox_allows (const gchar * path,
    const gchar * operation);

static mach_port_t resin_try_get_substrated_port (void);
static void resin_deallocate_substrated_port (void);

kern_return_t bootstrap_look_up (mach_port_t bp, const char * service_name,
    mach_port_t * sp);

gboolean
resin_code_segment_is_supported (void)
{
#if (defined (HAVE_MACOS) && defined (HAVE_ARM64)) || \
    defined (HAVE_IOS) || defined (HAVE_TVOS)
  /* Not going to work on newer kernels, such as on iOS >= 15.0. */
  return !resin_darwin_check_xnu_version (8019, 0, 0);
#else
  return FALSE;
#endif
}

ResinCodeSegment *
resin_code_segment_new (gsize size,
                      const ResinAddressSpec * spec)
{
  gsize page_size, size_in_pages, virtual_size;
  gpointer data;

  page_size = resin_query_page_size ();
  size_in_pages = size / page_size;
  if (size % page_size != 0)
    size_in_pages++;
  virtual_size = size_in_pages * page_size;

  if (spec == NULL)
  {
    data = resin_memory_allocate (NULL, virtual_size, page_size, RESIN_PAGE_RW);
  }
  else
  {
    data = resin_memory_allocate_near (spec, virtual_size, page_size,
        RESIN_PAGE_RW);
    if (data == NULL)
      return NULL;
  }

  return resin_code_segment_new_full (data, size, virtual_size, TRUE);
}

G_GNUC_UNUSED static ResinCodeSegment *
resin_code_segment_new_static (gpointer data,
                             gsize size)
{
  return resin_code_segment_new_full (data, size, size, FALSE);
}

static ResinCodeSegment *
resin_code_segment_new_full (gpointer data,
                           gsize size,
                           gsize virtual_size,
                           gboolean owns_data)
{
  ResinCodeSegment * segment;

  segment = g_slice_new (ResinCodeSegment);

  segment->data = data;
  segment->size = size;
  segment->virtual_size = virtual_size;
  segment->owns_data = owns_data;

  segment->fd = -1;

  if (owns_data)
  {
    ResinMemoryRange range;

    range.base_address = RESIN_ADDRESS (segment->data);
    range.size = segment->virtual_size;

    resin_cloak_add_range (&range);
  }

  return segment;
}

void
resin_code_segment_free (ResinCodeSegment * segment)
{
  if (segment->fd != -1)
    close (segment->fd);

  if (segment->owns_data)
  {
    ResinMemoryRange range;

    range.base_address = RESIN_ADDRESS (segment->data);
    range.size = segment->virtual_size;

    resin_memory_free (segment->data, segment->virtual_size);

    resin_cloak_remove_range (&range);
  }

  g_slice_free (ResinCodeSegment, segment);
}

gpointer
resin_code_segment_get_address (ResinCodeSegment * self)
{
  return self->data;
}

gsize
resin_code_segment_get_size (ResinCodeSegment * self)
{
  return self->size;
}

gsize
resin_code_segment_get_virtual_size (ResinCodeSegment * self)
{
  return self->virtual_size;
}

void
resin_code_segment_realize (ResinCodeSegment * self)
{
#if defined (HAVE_IOS) || defined (HAVE_TVOS)
  const ResinCsFlavor * flavor = resin_code_segment_query_flavor ();
  if (flavor != NULL)
    resin_code_segment_try_realize (self, flavor);
#endif
}

static const ResinCsFlavor *
resin_code_segment_query_flavor (void)
{
#if defined (HAVE_IOS) || defined (HAVE_TVOS)
  static gsize cached_flavor = 0;

  if (g_once_init_enter (&cached_flavor))
  {
    const ResinCsFlavor * flavor;

    if (resin_code_segment_probe_flavor (&resin_cs_flavor_execseg))
      flavor = &resin_cs_flavor_execseg;
    else if (resin_code_segment_probe_flavor (&resin_cs_flavor_legacy))
      flavor = &resin_cs_flavor_legacy;
    else
      flavor = NULL;

    g_once_init_leave (&cached_flavor,
        (flavor != NULL) ? GPOINTER_TO_SIZE (flavor) : 1);
  }

  return (cached_flavor == 1) ? NULL : GSIZE_TO_POINTER (cached_flavor);
#else
  return NULL;
#endif
}

static gboolean
resin_code_segment_probe_flavor (const ResinCsFlavor * flavor)
{
  gboolean success;
  gpointer scratch_page;
  ResinCodeSegment * segment;

  segment = resin_code_segment_new (1, NULL);
  scratch_page = resin_code_segment_get_address (segment);
  success = resin_code_segment_try_realize (segment, flavor);
  if (success)
    success = resin_code_segment_try_map (segment, 0, 1, scratch_page);
  resin_code_segment_free (segment);

  return success;
}

void
resin_code_segment_map (ResinCodeSegment * self,
                      gsize source_offset,
                      gsize source_size,
                      gpointer target_address)
{
  G_GNUC_UNUSED gboolean mapped_successfully;

  mapped_successfully = resin_code_segment_try_map_into_place (self,
      source_offset, source_size, target_address);

  g_assert (mapped_successfully);
}

static gboolean
resin_code_segment_try_map_into_place (ResinCodeSegment * self,
                                     gsize source_offset,
                                     gsize source_size,
                                     gpointer target_address)
{
#if defined (HAVE_IOS) || defined (HAVE_TVOS)
  if (self->fd != -1)
  {
    return resin_code_segment_try_map (self, source_offset, source_size,
        target_address);
  }

  if (resin_code_segment_try_remap_using_substrated (self, source_offset,
      source_size, target_address))
  {
    return TRUE;
  }

  return resin_code_segment_try_remap_locally (self, source_offset, source_size,
      target_address);
#else
  return resin_code_segment_try_remap_locally (self, source_offset, source_size,
      target_address);
#endif
}

gboolean
resin_code_segment_mark (gpointer code,
                       gsize size,
                       GError ** error)
{
#if defined (HAVE_IOS) || defined (HAVE_TVOS)
  if (resin_process_is_debugger_attached ())
    goto fallback;

  if (resin_code_segment_query_flavor () != NULL)
  {
    ResinCodeSegment * segment;

    segment = resin_code_segment_new_static (code, size);

    resin_code_segment_realize (segment);
    resin_code_segment_map (segment, 0, size, code);

    resin_code_segment_free (segment);

    return TRUE;
  }
  else
  {
    mach_port_t server_port;
    mach_vm_address_t address;
    kern_return_t kr;

    server_port = resin_try_get_substrated_port ();
    if (server_port == MACH_PORT_NULL)
      goto fallback;

    address = GPOINTER_TO_SIZE (code);

    kr = substrated_mark (server_port, mach_task_self (), address, size,
        &address);

    if (kr != KERN_SUCCESS)
    {
      g_set_error (error, RESIN_ERROR, RESIN_ERROR_FAILED,
          "Unable to mark code (substrated returned %d)", kr);
      return FALSE;
    }

    return TRUE;
  }

fallback:
#endif
  {
    if (!resin_try_mprotect (code, size, RESIN_PAGE_RX))
    {
      g_set_error (error, RESIN_ERROR, RESIN_ERROR_INVALID_ARGUMENT,
          "Invalid address");
      return FALSE;
    }

    return TRUE;
  }
}

static gboolean
resin_code_segment_try_realize (ResinCodeSegment * self,
                              const ResinCsFlavor * flavor)
{
  gchar * dylib_path;
  ResinCodeLayout layout;
  guint8 * dylib_header;
  gsize dylib_header_size;
  guint8 * code_signature;
  gint res;
  fsignatures_t sigs;

  self->fd = resin_file_open_tmp ("kestrel-XXXXXX.dylib", &dylib_path);
  if (self->fd == -1)
    return FALSE;

  resin_code_segment_compute_layout (self, flavor, &layout);

  dylib_header = g_malloc0 (layout.header_file_size);
  resin_put_mach_headers (dylib_path, &layout, dylib_header, &dylib_header_size);

  code_signature = g_malloc0 (layout.code_signature_file_size);
  resin_put_code_signature (dylib_header, self->data, &layout, flavor,
      code_signature);

  resin_file_write_all (self->fd, RESIN_OFFSET_NONE, dylib_header,
      dylib_header_size);
  resin_file_write_all (self->fd, layout.text_file_offset, self->data,
      layout.text_size);
  resin_file_write_all (self->fd, layout.code_signature_file_offset,
      code_signature, layout.code_signature_file_size);

  sigs.fs_file_start = 0;
  sigs.fs_blob_start = GSIZE_TO_POINTER (layout.code_signature_file_offset);
  sigs.fs_blob_size = layout.code_signature_file_size;

  res = fcntl (self->fd, F_ADDFILESIGS, &sigs);

  unlink (dylib_path);

  g_free (code_signature);
  g_free (dylib_header);
  g_free (dylib_path);

  return res == 0;
}

static gboolean
resin_code_segment_try_map (ResinCodeSegment * self,
                          gsize source_offset,
                          gsize source_size,
                          gpointer target_address)
{
  gpointer result;

  result = mmap (target_address, source_size, PROT_READ | PROT_EXEC,
      MAP_PRIVATE | MAP_FIXED, self->fd,
      resin_query_page_size () + source_offset);

  return result != MAP_FAILED;
}

static gboolean
resin_code_segment_try_remap_locally (ResinCodeSegment * self,
                                    gsize source_offset,
                                    gsize source_size,
                                    gpointer target_address)
{
  mach_port_t self_task;
  mach_vm_address_t address;
  vm_offset_t source_address;
  vm_prot_t cur_protection, max_protection;
  kern_return_t kr;

  self_task = mach_task_self ();
  address = (mach_vm_address_t) target_address;
  source_address = (vm_offset_t) self->data + source_offset;

  mach_vm_protect (self_task, source_address, source_size, FALSE,
      VM_PROT_READ | VM_PROT_EXECUTE);
  kr = mach_vm_remap (self_task, &address, source_size, 0,
      VM_FLAGS_OVERWRITE | VM_FLAGS_FIXED, self_task, source_address, TRUE,
      &cur_protection, &max_protection, VM_INHERIT_COPY);

  if (kr == KERN_NO_SPACE)
  {
    /* Get rid of permanent map entries in target range. */
    mach_vm_protect (self_task, address, source_size, FALSE,
        VM_PROT_READ | VM_PROT_WRITE | VM_PROT_COPY);

    kr = mach_vm_remap (self_task, &address, source_size, 0,
        VM_FLAGS_OVERWRITE | VM_FLAGS_FIXED, self_task, source_address, TRUE,
        &cur_protection, &max_protection, VM_INHERIT_COPY);

    mach_vm_protect (self_task, address, source_size, FALSE,
        VM_PROT_READ | VM_PROT_EXECUTE);
  }

  return kr == KERN_SUCCESS;
}

static gboolean
resin_code_segment_try_remap_using_substrated (ResinCodeSegment * self,
                                             gsize source_offset,
                                             gsize source_size,
                                             gpointer target_address)
{
  mach_port_t server_port;
  mach_vm_address_t source_address, target_address_value;
  kern_return_t kr;

  server_port = resin_try_get_substrated_port ();
  if (server_port == MACH_PORT_NULL)
    return FALSE;

  source_address = (mach_vm_address_t) self->data + source_offset;
  target_address_value = GPOINTER_TO_SIZE (target_address);

  kr = substrated_mark (server_port, mach_task_self (), source_address,
      source_size, &target_address_value);

  return kr == KERN_SUCCESS;
}

static void
resin_code_segment_compute_layout (ResinCodeSegment * self,
                                 const ResinCsFlavor * flavor,
                                 ResinCodeLayout * layout)
{
  gsize page_size, cs_page_size, cs_hash_count, cs_hash_size;
  gsize ident_size, special_slots_size, cs_hashes_size, cs_dir_size;
  gsize cs_size, cs_file_size;

  page_size = resin_query_page_size ();

  layout->header_file_size = page_size;

  layout->text_file_offset = layout->header_file_size;
  layout->text_file_size = self->virtual_size;
  layout->text_size = self->size;

  cs_page_size = 4096;
  cs_hash_count =
      (layout->text_file_offset + layout->text_file_size) / cs_page_size;
  cs_hash_size = flavor->hash_size;

  ident_size = strlen (flavor->identifier) + 1;
  special_slots_size = RESIN_CS_NUM_SPECIAL_SLOTS * cs_hash_size;
  cs_hashes_size = cs_hash_count * cs_hash_size;
  cs_dir_size =
      flavor->cd_header_size + ident_size + special_slots_size + cs_hashes_size;

  cs_size = sizeof (ResinCsSuperBlob) + (2 * sizeof (ResinCsBlobIndex)) +
      cs_dir_size + sizeof (ResinCsRequirements);
  cs_file_size = cs_size;
  if (cs_file_size % 4 != 0)
    cs_file_size += 4 - (cs_file_size % 4);

  layout->code_signature_file_offset =
      layout->text_file_offset + layout->text_file_size;
  layout->code_signature_file_size = cs_file_size;
  layout->code_signature_page_size = cs_page_size;
  layout->code_signature_size = cs_size;
  layout->code_signature_hash_count = cs_hash_count;
  layout->code_signature_hash_size = cs_hash_size;
}

static void
resin_put_mach_headers (const gchar * dylib_path,
                      const ResinCodeLayout * layout,
                      gpointer output,
                      gsize * output_size)
{
  gsize dylib_path_size;
  resin_mach_header_t * header = output;
  resin_segment_command_t * seg, * text_segment;
  resin_section_t * sect;
  struct dylib_command * dl;
  struct linkedit_data_command * sig;

  dylib_path_size = strlen (dylib_path);

  if (sizeof (gpointer) == 4)
  {
    header->magic = MH_MAGIC;
    header->cputype = CPU_TYPE_ARM;
    header->cpusubtype = CPU_SUBTYPE_UVAXII;
  }
  else
  {
    header->magic = MH_MAGIC_64;
    header->cputype = CPU_TYPE_ARM64;
    header->cpusubtype = CPU_SUBTYPE_LITTLE_ENDIAN;
  }
  header->filetype = MH_DYLIB;
  header->ncmds = 5;
  header->flags = MH_DYLDLINK | MH_PIE;

  seg = (resin_segment_command_t *) (header + 1);
  seg->cmd = RESIN_LC_SEGMENT;
  seg->cmdsize = sizeof (resin_segment_command_t);
  strcpy (seg->segname, SEG_PAGEZERO);
  seg->vmaddr = 0;
  seg->vmsize = resin_query_page_size ();
  seg->fileoff = 0;
  seg->filesize = 0;
  seg->maxprot = PROT_NONE;
  seg->initprot = PROT_NONE;
  seg->nsects = 0;
  seg->flags = 0;

  seg++;
  seg->cmd = RESIN_LC_SEGMENT;
  seg->cmdsize =
      sizeof (resin_segment_command_t) + sizeof (resin_section_t);
  strcpy (seg->segname, SEG_TEXT);
  seg->vmaddr = layout->text_file_offset;
  seg->vmsize = layout->text_file_size;
  seg->fileoff = layout->text_file_offset;
  seg->filesize = layout->text_file_size;
  seg->maxprot = PROT_READ | PROT_WRITE | PROT_EXEC;
  seg->initprot = PROT_READ | PROT_EXEC;
  seg->nsects = 1;
  seg->flags = 0;
  sect = (resin_section_t *) (seg + 1);
  strcpy (sect->sectname, SECT_TEXT);
  strcpy (sect->segname, SEG_TEXT);
  sect->addr = layout->text_file_offset;
  sect->size = layout->text_size;
  sect->offset = layout->text_file_offset;
  sect->align = 4;
  sect->reloff = 0;
  sect->nreloc = 0;
  sect->flags =
      S_REGULAR | S_ATTR_SOME_INSTRUCTIONS | S_ATTR_PURE_INSTRUCTIONS;
  text_segment = seg;

  seg = (resin_segment_command_t *) (sect + 1);
  seg->cmd = RESIN_LC_SEGMENT;
  seg->cmdsize = sizeof (resin_segment_command_t);
  strcpy (seg->segname, SEG_LINKEDIT);
  seg->vmaddr = text_segment->vmaddr + text_segment->vmsize;
  seg->vmsize = 4096;
  seg->fileoff = layout->code_signature_file_offset;
  seg->filesize = layout->code_signature_file_size;
  seg->maxprot = PROT_READ;
  seg->initprot = PROT_READ;
  seg->nsects = 0;
  seg->flags = 0;

  dl = (struct dylib_command *) (seg + 1);
  dl->cmd = LC_ID_DYLIB;
  dl->cmdsize = sizeof (struct dylib_command) + dylib_path_size;
  if ((dl->cmdsize % 8) != 0)
    dl->cmdsize += 8 - (dl->cmdsize % 8);
  dl->dylib.name.offset = sizeof (struct dylib_command);
  dl->dylib.timestamp = 0;
  dl->dylib.current_version = 0;
  dl->dylib.compatibility_version = 0;
  memcpy ((gchar *) (dl + 1), dylib_path, dylib_path_size);

  sig = (struct linkedit_data_command *) (((guint8 *) dl) + dl->cmdsize);
  sig->cmd = LC_CODE_SIGNATURE;
  sig->cmdsize = sizeof (struct linkedit_data_command);
  sig->dataoff = layout->code_signature_file_offset;
  sig->datasize = layout->code_signature_file_size;

  header->sizeofcmds = ((guint8 *) (sig + 1)) - ((guint8 *) (header + 1));

  *output_size = sizeof (resin_mach_header_t) + header->sizeofcmds;
}

static void
resin_put_code_signature (gconstpointer header,
                        gconstpointer text,
                        const ResinCodeLayout * layout,
                        const ResinCsFlavor * flavor,
                        gpointer output)
{
  ResinCsSuperBlob * sb;
  ResinCsBlobIndex * bi;
  ResinCsDirectory * dir;
  guint8 * ident, * special_slots, * hashes;
  gsize hash_size, ident_size, special_slots_size, cs_hashes_size, cs_dir_size;
  gsize cs_page_size;
  ResinCsRequirements * req;
  gsize i;

  hash_size = flavor->hash_size;
  ident_size = strlen (flavor->identifier) + 1;
  special_slots_size = RESIN_CS_NUM_SPECIAL_SLOTS * hash_size;
  cs_hashes_size = layout->code_signature_hash_count * hash_size;
  cs_dir_size =
      flavor->cd_header_size + ident_size + special_slots_size + cs_hashes_size;

  sb = output;
  sb->magic = GUINT32_TO_BE (RESIN_CS_MAGIC_EMBEDDED_SIGNATURE);
  sb->length = GUINT32_TO_BE (layout->code_signature_size);
  sb->count = GUINT32_TO_BE (2);

  bi = &sb->index[0];
  bi->type = GUINT32_TO_BE (0);
  bi->offset = GUINT32_TO_BE (28);

  bi = &sb->index[1];
  bi->type = GUINT32_TO_BE (2);
  bi->offset = GUINT32_TO_BE (28 + cs_dir_size);

  dir = (ResinCsDirectory *) (bi + 1);

  ident = ((guint8 *) dir) + flavor->cd_header_size;
  special_slots = ident + ident_size;
  hashes = special_slots + special_slots_size;

  dir->magic = GUINT32_TO_BE (RESIN_CS_MAGIC_CODE_DIRECTORY);
  dir->length = GUINT32_TO_BE (cs_dir_size);
  dir->version = GUINT32_TO_BE (flavor->cd_version);
  dir->flags = GUINT32_TO_BE (0);
  dir->hash_offset = GUINT32_TO_BE (hashes - (guint8 *) dir);
  dir->ident_offset = GUINT32_TO_BE (ident - (guint8 *) dir);
  dir->num_special_slots = GUINT32_TO_BE (RESIN_CS_NUM_SPECIAL_SLOTS);
  dir->num_code_slots = GUINT32_TO_BE (layout->code_signature_hash_count);
  dir->code_limit =
      GUINT32_TO_BE (layout->text_file_offset + layout->text_file_size);
  dir->hash_size = hash_size;
  dir->hash_type = flavor->hash_type;
  dir->reserved_1 = 0;
  dir->page_size = log2 (layout->code_signature_page_size);
  dir->reserved_2 = 0;

  if (flavor->cd_version >= RESIN_CS_CD_VERSION_EXECSEG)
  {
    guint8 * d = (guint8 *) dir;

    resin_cs_put_u32_be (d + 44, 0);
    resin_cs_put_u32_be (d + 48, 0);
    resin_cs_put_u32_be (d + 52, 0);
    resin_cs_put_u64_be (d + 56, 0);
    resin_cs_put_u64_be (d + 64, layout->text_file_offset);
    resin_cs_put_u64_be (d + 72, layout->text_file_size);
    resin_cs_put_u64_be (d + 80, 0);
  }

  memcpy (ident, flavor->identifier, ident_size);

  req = (ResinCsRequirements *) (hashes + cs_hashes_size);
  req->magic = GUINT32_TO_BE (RESIN_CS_MAGIC_REQUIREMENTS);
  req->length = GUINT32_TO_BE (12);
  req->count = GUINT32_TO_BE (0);

  resin_cs_hash (flavor, req, 12, special_slots);

  cs_page_size = layout->code_signature_page_size;

  for (i = 0; i != layout->header_file_size / cs_page_size; i++)
  {
    resin_cs_hash (flavor, header + (i * cs_page_size), cs_page_size, hashes);
    hashes += hash_size;
  }

  for (i = 0; i != layout->text_file_size / cs_page_size; i++)
  {
    resin_cs_hash (flavor, text + (i * cs_page_size), cs_page_size, hashes);
    hashes += hash_size;
  }
}

static void
resin_cs_hash (const ResinCsFlavor * flavor,
             gconstpointer data,
             gsize size,
             guint8 * digest)
{
  if (flavor->hash_type == RESIN_CS_HASH_SHA256)
    CC_SHA256 (data, size, digest);
  else
    CC_SHA1 (data, size, digest);
}

static void
resin_cs_put_u32_be (guint8 * p,
                   guint32 value)
{
  value = GUINT32_TO_BE (value);
  memcpy (p, &value, sizeof (value));
}

static void
resin_cs_put_u64_be (guint8 * p,
                   guint64 value)
{
  value = GUINT64_TO_BE (value);
  memcpy (p, &value, sizeof (value));
}

static gint
resin_file_open_tmp (const gchar * tmpl,
                   gchar ** name_used)
{
  gint res = -1;
  gchar * path = NULL;
  const gchar * dirs[2];
  guint i;

  dirs[0] = g_get_tmp_dir ();
  dirs[1] = "/Library/Caches";

  for (i = 0; i != G_N_ELEMENTS (dirs); i++)
  {
    g_free (path);
    path = g_build_filename (dirs[i], tmpl, NULL);

    res = g_mkstemp (path);
    if (res == -1)
      continue;

    if (resin_file_check_sandbox_allows (path, "file-map-executable"))
      break;

    close (res);
    unlink (path);
    res = -1;
  }

  if (res != -1)
  {
    *name_used = path;
  }
  else
  {
    *name_used = NULL;
    g_free (path);
  }

  return res;
}

static void
resin_file_write_all (gint fd,
                    gssize offset,
                    gconstpointer data,
                    gsize size)
{
  gssize written;

  if (offset != RESIN_OFFSET_NONE)
    lseek (fd, offset, SEEK_SET);

  written = 0;
  do
  {
    gint res;

    res = write (fd, data + written, size - written);
    if (res == -1)
    {
      if (errno == EINTR)
        continue;
      else
        return;
    }

    written += res;
  }
  while (written != size);
}

static gboolean
resin_file_check_sandbox_allows (const gchar * path,
                               const gchar * operation)
{
  static gsize initialized = FALSE;
  static gint (* check) (pid_t pid, const gchar * operation,
      ResinSandboxFilterType type, ...) = NULL;
  static ResinSandboxFilterType no_report = 0;

  if (g_once_init_enter (&initialized))
  {
    void * sandbox;

    sandbox = dlopen ("/usr/lib/system/libsystem_sandbox.dylib",
        RTLD_NOLOAD | RTLD_LAZY);
    if (sandbox != NULL)
    {
      ResinSandboxFilterType * no_report_ptr;

      no_report_ptr = dlsym (sandbox, "SANDBOX_CHECK_NO_REPORT");
      if (no_report_ptr != NULL)
      {
        no_report = *no_report_ptr;

        check = dlsym (sandbox, "sandbox_check");
      }

      dlclose (sandbox);
    }

    g_once_init_leave (&initialized, TRUE);
  }

  if (check == NULL)
    return TRUE;

  return !check (getpid (), operation, RESIN_SANDBOX_FILTER_PATH | no_report,
      path);
}

static mach_port_t
resin_try_get_substrated_port (void)
{
  static gsize cached_result = 0;

  if (g_once_init_enter (&cached_result))
  {
    mach_port_t server_port = MACH_PORT_NULL;

    if (getpid () == 1)
    {
      host_get_special_port (mach_host_self (), HOST_LOCAL_NODE,
          HOST_LOCKD_PORT, &server_port);
    }
    else
    {
      mach_port_t self_task, bootstrap_port;

      self_task = mach_task_self ();

      if (task_get_bootstrap_port (self_task, &bootstrap_port) == KERN_SUCCESS)
      {
        bootstrap_look_up (bootstrap_port, "cy:com.saurik.substrated",
            &server_port);

        mach_port_deallocate (self_task, bootstrap_port);
      }
    }

    if (server_port != MACH_PORT_NULL)
      _resin_register_destructor (resin_deallocate_substrated_port);

    g_once_init_leave (&cached_result, server_port + 1);
  }

  return cached_result - 1;
}

static void
resin_deallocate_substrated_port (void)
{
  mach_port_deallocate (mach_task_self (), resin_try_get_substrated_port ());
}
