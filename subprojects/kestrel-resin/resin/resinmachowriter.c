/*
 * Copyright (C) 2026 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#include "resinstalkercache-priv.h"

#include "resinmachomodule-priv.h"
#include "resinmemory-priv.h"

#include <CommonCrypto/CommonDigest.h>
#include <string.h>

#define RESIN_MACHO_SEGMENT_ALIGNMENT (16 * 1024)
#define RESIN_MACHO_NAME_SIZE 16
#define RESIN_MACHO_CODE_ALIGNMENT_SHIFT 14
#define RESIN_MACHO_TABLE_ALIGNMENT_SHIFT 3
#define RESIN_MACHO_DATA_IN_CODE_MAX_LENGTH 0xfffc
#define RESIN_MACHO_ULEB128_MAX_SIZE 10
#define RESIN_MACHO_CACHE_HEADER_SECTION "__resin_cache"
#define RESIN_MACHO_TEXT_SEGMENT "__TEXT"
#define RESIN_MACHO_TABLES_SEGMENT "__RESIN_TABLES"
#define RESIN_MACHO_LINKEDIT_SEGMENT "__LINKEDIT"
#define RESIN_MACHO_LIBSYSTEM "/usr/lib/libSystem.B.dylib"
#define RESIN_MACHO_CODE_SIGNATURE_ALIGNMENT 16
#define RESIN_MACHO_CODE_SIGNATURE_PAGE_SHIFT 14
#define RESIN_MACHO_CODE_SIGNATURE_PAGE_SIZE \
    (1 << RESIN_MACHO_CODE_SIGNATURE_PAGE_SHIFT)
#define RESIN_MACHO_CODE_SIGNATURE_IDENTIFIER "com.kestrel.resin.stalker-cache"
#define RESIN_MACHO_CODE_SIGNATURE_FLAGS RESIN_CS_ADHOC

typedef struct _ResinMachoLinkedit ResinMachoLinkedit;
typedef struct _ResinMachoFilePiece ResinMachoFilePiece;
typedef gboolean (* ResinMachoFoundCommandFunc) (const ResinLoadCommand * command,
    gconstpointer file, gsize size, gpointer user_data);

struct _ResinMachoLinkedit
{
  guint64 offset;
  guint32 function_starts_offset;
  guint32 function_starts_size;
  guint32 data_in_code_offset;
  guint32 data_in_code_size;
  guint32 code_signature_offset;
  guint32 code_signature_size;
};

struct _ResinMachoFilePiece
{
  const guint8 * data;
  guint64 offset;
  guint64 size;
};

static void resin_macho_wrap_cache_image (const ResinStalkerCacheImage * image,
    const ResinStalkerCacheImageHeader * header,
    const ResinStalkerCacheTarget * target, const guint8 * id,
    ResinMetalArray * prefix, ResinMetalArray * suffix, guint64 * suffix_offset);
static gsize resin_macho_measure_linkedit_capacity (
    const ResinStalkerCacheImage * image);
static void resin_macho_put_function_starts (const ResinStalkerCacheImage * image,
    guint64 payload_offset, ResinMetalArray * linkedit);
static void resin_macho_put_data_in_code (const ResinStalkerCacheImage * image,
    guint64 payload_offset, ResinMetalArray * linkedit);
static void resin_macho_put_bytes (ResinMetalArray * array, gconstpointer data,
    gsize size);
static void resin_macho_put_padding (ResinMetalArray * array, gsize alignment);
static gsize resin_macho_measure_code_signature (guint64 code_limit);
static gsize resin_macho_measure_code_directory (guint64 code_limit);
static guint64 resin_macho_count_code_pages (guint64 code_limit);
static void resin_macho_put_code_signature (const ResinMetalArray * prefix,
    const ResinStalkerCacheImage * image,
    const ResinStalkerCacheImageHeader * header,
    const ResinMachoLinkedit * linkedit, ResinMetalArray * suffix);
static void resin_macho_hash_pages (const ResinMachoFilePiece * pieces,
    guint n_pieces, guint64 code_limit, guint8 * hashes);
static void resin_macho_assemble_page (const ResinMachoFilePiece * pieces,
    guint n_pieces, guint64 start, guint64 size, guint8 * page);
static void resin_macho_put_u64_be (guint8 * location, guint64 value);
static void resin_macho_add_text_segment (ResinMachHeader64 * mh,
    const ResinStalkerCacheImage * image,
    const ResinStalkerCacheImageHeader * header);
static void resin_macho_add_tables_segment (ResinMachHeader64 * mh,
    const ResinStalkerCacheImage * image,
    const ResinStalkerCacheImageHeader * header);
static guint resin_macho_count_tables_before_code (
    const ResinStalkerCacheImage * image);
static void resin_macho_add_linkedit_segment (ResinMachHeader64 * mh,
    const ResinMachoLinkedit * linkedit);
static void resin_macho_add_uuid (ResinMachHeader64 * mh, const guint8 * id);
static void resin_macho_add_build_version (ResinMachHeader64 * mh,
    const ResinStalkerCacheTarget * target);
static void resin_macho_add_libsystem (ResinMachHeader64 * mh);
static void resin_macho_add_symbol_table (ResinMachHeader64 * mh,
    const ResinMachoLinkedit * linkedit);
static void resin_macho_add_linkedit_data (ResinMachHeader64 * mh, guint32 cmd,
    guint64 linkedit_offset, guint32 offset, guint32 size);
static ResinSection64 * resin_macho_add_segment (ResinMachHeader64 * mh,
    const gchar * name, guint64 offset, guint64 file_size,
    ResinDarwinPageProtection protection, guint32 n_sections);
static gpointer resin_macho_add_command (ResinMachHeader64 * mh, guint32 cmd,
    guint32 size);
static void resin_macho_section_init (ResinSection64 * section,
    const gchar * segment_name, guint64 offset, guint64 size,
    guint32 alignment_shift, guint32 flags);
static void resin_macho_section_init_table (ResinSection64 * section,
    const gchar * segment_name, const ResinStalkerCacheImageTable * table,
    guint64 payload_offset);
static void resin_macho_copy_name (gchar * destination, const gchar * prefix,
    const gchar * name);
static ResinMachoCpuType resin_macho_cpu_type_from_resin (ResinCpuType cpu_type);
static guint32 resin_macho_platform_from_os (ResinOS os);

static gboolean resin_macho_find_cache_header (gconstpointer file, gsize size,
    ResinStalkerCacheImageHeader * header);
static gboolean resin_macho_segment_find_cache_header (
    const ResinLoadCommand * command, gconstpointer file, gsize size,
    gpointer user_data);
static gboolean resin_macho_prepare_mapping (ResinStalkerCacheFsHandle handle,
    gconstpointer file, gsize size);
static gboolean resin_macho_command_find_code_signature (
    const ResinLoadCommand * command, gconstpointer file, gsize size,
    gpointer user_data);
static gboolean resin_macho_find_command (gconstpointer file, gsize size,
    ResinMachoFoundCommandFunc func, gpointer user_data);

const ResinStalkerCacheContainer _resin_stalker_cache_macho_container =
{
  resin_macho_wrap_cache_image,
  resin_macho_find_cache_header,
  resin_macho_prepare_mapping,
};

static void
resin_macho_wrap_cache_image (const ResinStalkerCacheImage * image,
                            const ResinStalkerCacheImageHeader * header,
                            const ResinStalkerCacheTarget * target,
                            const guint8 * id,
                            ResinMetalArray * prefix,
                            ResinMetalArray * suffix,
                            guint64 * suffix_offset)
{
  ResinMachoLinkedit linkedit;
  ResinMachHeader64 * mh;

  linkedit.offset = RESIN_ALIGN_SIZE (header->payload_offset +
      header->payload_size, RESIN_MACHO_SEGMENT_ALIGNMENT);

  resin_metal_array_ensure_capacity (suffix,
      resin_macho_measure_linkedit_capacity (image));

  linkedit.function_starts_offset = suffix->length;
  resin_macho_put_function_starts (image, header->payload_offset, suffix);
  linkedit.function_starts_size =
      suffix->length - linkedit.function_starts_offset;

  linkedit.data_in_code_offset = suffix->length;
  resin_macho_put_data_in_code (image, header->payload_offset, suffix);
  linkedit.data_in_code_size = suffix->length - linkedit.data_in_code_offset;

  resin_macho_put_padding (suffix, RESIN_MACHO_CODE_SIGNATURE_ALIGNMENT);
  linkedit.code_signature_offset = suffix->length;
  linkedit.code_signature_size = resin_macho_measure_code_signature (
      linkedit.offset + linkedit.code_signature_offset);
  resin_metal_array_ensure_capacity (suffix,
      suffix->length + linkedit.code_signature_size);
  suffix->length += linkedit.code_signature_size;

  *suffix_offset = linkedit.offset;

  resin_metal_array_ensure_capacity (prefix, header->payload_offset);
  prefix->length = header->payload_offset;
  memset (prefix->data, 0, prefix->length);

  mh = prefix->data;
  mh->magic = RESIN_MH_MAGIC_64;
  mh->cputype = resin_macho_cpu_type_from_resin (image->cpu_type);
  mh->filetype = RESIN_MH_BUNDLE;
  mh->flags = RESIN_MH_NOUNDEFS | RESIN_MH_DYLDLINK | RESIN_MH_TWOLEVEL;

  resin_macho_add_text_segment (mh, image, header);
  resin_macho_add_tables_segment (mh, image, header);
  resin_macho_add_linkedit_segment (mh, &linkedit);
  resin_macho_add_uuid (mh, id);
  resin_macho_add_build_version (mh, target);
  resin_macho_add_libsystem (mh);
  resin_macho_add_symbol_table (mh, &linkedit);
  resin_macho_add_linkedit_data (mh, RESIN_LC_FUNCTION_STARTS, linkedit.offset,
      linkedit.function_starts_offset, linkedit.function_starts_size);
  resin_macho_add_linkedit_data (mh, RESIN_LC_DATA_IN_CODE, linkedit.offset,
      linkedit.data_in_code_offset, linkedit.data_in_code_size);
  resin_macho_add_linkedit_data (mh, RESIN_LC_CODE_SIGNATURE, linkedit.offset,
      linkedit.code_signature_offset, linkedit.code_signature_size);

  memcpy ((guint8 *) prefix->data + header->payload_offset - sizeof (*header),
      header, sizeof (*header));

  resin_macho_put_code_signature (prefix, image, header, &linkedit, suffix);
}

static gsize
resin_macho_measure_linkedit_capacity (const ResinStalkerCacheImage * image)
{
  const ResinStalkerCacheImageData * data = image->data_in_code.data;
  gsize n_entries;
  guint i;

  n_entries = 0;
  for (i = 0; i != image->data_in_code.length; i++)
  {
    n_entries += (data[i].range.size + RESIN_MACHO_DATA_IN_CODE_MAX_LENGTH - 1) /
        RESIN_MACHO_DATA_IN_CODE_MAX_LENGTH;
  }

  return (image->function_starts.length * RESIN_MACHO_ULEB128_MAX_SIZE) + 8 +
      (n_entries * sizeof (ResinDataInCodeEntry));
}

static void
resin_macho_put_function_starts (const ResinStalkerCacheImage * image,
                               guint64 payload_offset,
                               ResinMetalArray * linkedit)
{
  const guint32 * starts = image->function_starts.data;
  guint64 previous;
  guint i;

  previous = 0;
  for (i = 0; i != image->function_starts.length; i++)
  {
    guint64 start = payload_offset + starts[i];
    guint64 delta = start - previous;
    guint8 encoded[RESIN_MACHO_ULEB128_MAX_SIZE];
    guint n;

    n = 0;
    do
    {
      encoded[n] = delta & 0x7f;
      delta >>= 7;
      if (delta != 0)
        encoded[n] |= 0x80;
      n++;
    }
    while (delta != 0);

    resin_macho_put_bytes (linkedit, encoded, n);

    previous = start;
  }

  resin_macho_put_bytes (linkedit, "", 1);
  resin_macho_put_padding (linkedit, 8);
}

static void
resin_macho_put_data_in_code (const ResinStalkerCacheImage * image,
                            guint64 payload_offset,
                            ResinMetalArray * linkedit)
{
  const ResinStalkerCacheImageData * data = image->data_in_code.data;
  guint i;

  for (i = 0; i != image->data_in_code.length; i++)
  {
    guint64 offset = payload_offset + data[i].range.offset;
    guint32 remaining = data[i].range.size;

    while (remaining != 0)
    {
      ResinDataInCodeEntry entry;

      entry.offset = offset;
      entry.length = MIN (remaining, RESIN_MACHO_DATA_IN_CODE_MAX_LENGTH);
      entry.kind = RESIN_DICE_KIND_DATA;
      resin_macho_put_bytes (linkedit, &entry, sizeof (entry));

      offset += entry.length;
      remaining -= entry.length;
    }
  }
}

static void
resin_macho_put_bytes (ResinMetalArray * array,
                     gconstpointer data,
                     gsize size)
{
  resin_metal_array_ensure_capacity (array, array->length + size);
  memcpy ((guint8 *) array->data + array->length, data, size);
  array->length += size;
}

static void
resin_macho_put_padding (ResinMetalArray * array,
                       gsize alignment)
{
  gsize padding = RESIN_ALIGN_SIZE (array->length, alignment) - array->length;

  resin_metal_array_ensure_capacity (array, array->length + padding);
  memset ((guint8 *) array->data + array->length, 0, padding);
  array->length += padding;
}

static gsize
resin_macho_measure_code_signature (guint64 code_limit)
{
  return sizeof (ResinCsSuperBlob) + sizeof (ResinCsBlobIndex) +
      resin_macho_measure_code_directory (code_limit);
}

static gsize
resin_macho_measure_code_directory (guint64 code_limit)
{
  return RESIN_CS_CD_HEADER_SIZE_EXECSEG +
      sizeof (RESIN_MACHO_CODE_SIGNATURE_IDENTIFIER) +
      (resin_macho_count_code_pages (code_limit) * RESIN_CS_HASH_SHA256_SIZE);
}

static guint64
resin_macho_count_code_pages (guint64 code_limit)
{
  return (code_limit + RESIN_MACHO_CODE_SIGNATURE_PAGE_SIZE - 1) /
      RESIN_MACHO_CODE_SIGNATURE_PAGE_SIZE;
}

static void
resin_macho_put_code_signature (const ResinMetalArray * prefix,
                              const ResinStalkerCacheImage * image,
                              const ResinStalkerCacheImageHeader * header,
                              const ResinMachoLinkedit * linkedit,
                              ResinMetalArray * suffix)
{
  guint64 code_limit;
  gsize directory_size;
  guint8 * signature, * directory, * hashes;
  ResinCsSuperBlob * sb;
  ResinCsDirectory * cd;
  const ResinMachoFilePiece pieces[] = {
    { prefix->data, 0, prefix->length },
    { image->payload.data, header->payload_offset, image->payload.length },
    { suffix->data, linkedit->offset, linkedit->code_signature_offset },
  };

  code_limit = linkedit->offset + linkedit->code_signature_offset;
  directory_size = resin_macho_measure_code_directory (code_limit);

  signature = (guint8 *) suffix->data + linkedit->code_signature_offset;
  memset (signature, 0, linkedit->code_signature_size);

  sb = (ResinCsSuperBlob *) signature;
  sb->magic = GUINT32_TO_BE (RESIN_CS_MAGIC_EMBEDDED_SIGNATURE);
  sb->length = GUINT32_TO_BE (linkedit->code_signature_size);
  sb->count = GUINT32_TO_BE (1);

  directory = (guint8 *) &sb->index[1];
  sb->index[0].type = GUINT32_TO_BE (RESIN_CS_SLOT_CODE_DIRECTORY);
  sb->index[0].offset = GUINT32_TO_BE (directory - signature);

  hashes = directory + RESIN_CS_CD_HEADER_SIZE_EXECSEG +
      sizeof (RESIN_MACHO_CODE_SIGNATURE_IDENTIFIER);

  cd = (ResinCsDirectory *) directory;
  cd->magic = GUINT32_TO_BE (RESIN_CS_MAGIC_CODE_DIRECTORY);
  cd->length = GUINT32_TO_BE (directory_size);
  cd->version = GUINT32_TO_BE (RESIN_CS_CD_VERSION_EXECSEG);
  cd->flags = GUINT32_TO_BE (RESIN_MACHO_CODE_SIGNATURE_FLAGS);
  cd->hash_offset = GUINT32_TO_BE (hashes - directory);
  cd->ident_offset = GUINT32_TO_BE (RESIN_CS_CD_HEADER_SIZE_EXECSEG);
  cd->num_code_slots = GUINT32_TO_BE (resin_macho_count_code_pages (code_limit));
  cd->code_limit = GUINT32_TO_BE (code_limit);
  cd->hash_size = RESIN_CS_HASH_SHA256_SIZE;
  cd->hash_type = RESIN_CS_HASH_SHA256;
  cd->page_size = RESIN_MACHO_CODE_SIGNATURE_PAGE_SHIFT;
  resin_macho_put_u64_be (directory + RESIN_CS_CD_EXEC_SEG_LIMIT_OFFSET,
      header->payload_offset + image->code.offset + image->code.size);

  memcpy (directory + RESIN_CS_CD_HEADER_SIZE_EXECSEG,
      RESIN_MACHO_CODE_SIGNATURE_IDENTIFIER,
      sizeof (RESIN_MACHO_CODE_SIGNATURE_IDENTIFIER));

  resin_macho_hash_pages (pieces, G_N_ELEMENTS (pieces), code_limit, hashes);
}

static void
resin_macho_hash_pages (const ResinMachoFilePiece * pieces,
                      guint n_pieces,
                      guint64 code_limit,
                      guint8 * hashes)
{
  guint8 * scratch;
  guint64 start;
  guint i;

  scratch = resin_internal_malloc (RESIN_MACHO_CODE_SIGNATURE_PAGE_SIZE);

  for (start = 0, i = 0;
      start < code_limit;
      start += RESIN_MACHO_CODE_SIGNATURE_PAGE_SIZE,
        hashes += RESIN_CS_HASH_SHA256_SIZE)
  {
    guint64 size = MIN (RESIN_MACHO_CODE_SIGNATURE_PAGE_SIZE, code_limit - start);
    const ResinMachoFilePiece * piece;

    while (pieces[i].offset + pieces[i].size <= start)
      i++;
    piece = &pieces[i];

    if (piece->offset <= start && start + size <= piece->offset + piece->size)
    {
      CC_SHA256 (piece->data + (start - piece->offset), size, hashes);
      continue;
    }

    resin_macho_assemble_page (pieces, n_pieces, start, size, scratch);
    CC_SHA256 (scratch, size, hashes);
  }

  resin_internal_free (scratch);
}

static void
resin_macho_assemble_page (const ResinMachoFilePiece * pieces,
                         guint n_pieces,
                         guint64 start,
                         guint64 size,
                         guint8 * page)
{
  guint i;

  memset (page, 0, size);

  for (i = 0; i != n_pieces; i++)
  {
    const ResinMachoFilePiece * piece = &pieces[i];
    guint64 from = MAX (start, piece->offset);
    guint64 to = MIN (start + size, piece->offset + piece->size);

    if (from < to)
      memcpy (page + (from - start), piece->data + (from - piece->offset),
          to - from);
  }
}

static void
resin_macho_put_u64_be (guint8 * location,
                      guint64 value)
{
  value = GUINT64_TO_BE (value);
  memcpy (location, &value, sizeof (value));
}

static void
resin_macho_add_text_segment (ResinMachHeader64 * mh,
                            const ResinStalkerCacheImage * image,
                            const ResinStalkerCacheImageHeader * header)
{
  const ResinStalkerCacheImageTable * tables = image->tables.data;
  guint64 end;
  guint n_tables, i;
  ResinSection64 * section;

  end = header->payload_offset + image->code.offset + image->code.size;
  n_tables = resin_macho_count_tables_before_code (image);

  section = resin_macho_add_segment (mh, RESIN_MACHO_TEXT_SEGMENT, 0, end,
      RESIN_VM_PROT_READ | RESIN_VM_PROT_EXECUTE, 1 + n_tables + 1);

  resin_macho_copy_name (section->sectname, "", RESIN_MACHO_CACHE_HEADER_SECTION);
  resin_macho_section_init (section++, RESIN_MACHO_TEXT_SEGMENT,
      header->payload_offset - sizeof (*header), sizeof (*header),
      RESIN_MACHO_TABLE_ALIGNMENT_SHIFT, 0);

  for (i = 0; i != n_tables; i++)
  {
    resin_macho_section_init_table (section++, RESIN_MACHO_TEXT_SEGMENT,
        &tables[i], header->payload_offset);
  }

  resin_macho_copy_name (section->sectname, "", "__text");
  resin_macho_section_init (section, RESIN_MACHO_TEXT_SEGMENT,
      header->payload_offset + image->code.offset, image->code.size,
      RESIN_MACHO_CODE_ALIGNMENT_SHIFT,
      RESIN_S_ATTR_PURE_INSTRUCTIONS | RESIN_S_ATTR_SOME_INSTRUCTIONS);
}

static void
resin_macho_add_tables_segment (ResinMachHeader64 * mh,
                              const ResinStalkerCacheImage * image,
                              const ResinStalkerCacheImageHeader * header)
{
  const ResinStalkerCacheImageTable * tables = image->tables.data;
  guint64 start;
  guint first, i;
  ResinSection64 * section;

  start = header->payload_offset + image->code.offset + image->code.size;
  first = resin_macho_count_tables_before_code (image);

  section = resin_macho_add_segment (mh, RESIN_MACHO_TABLES_SEGMENT, start,
      header->payload_offset + header->payload_size - start, RESIN_VM_PROT_READ,
      image->tables.length - first);

  for (i = first; i != image->tables.length; i++)
  {
    resin_macho_section_init_table (section++, RESIN_MACHO_TABLES_SEGMENT,
        &tables[i], header->payload_offset);
  }
}

static guint
resin_macho_count_tables_before_code (const ResinStalkerCacheImage * image)
{
  const ResinStalkerCacheImageTable * tables = image->tables.data;
  guint n;

  n = 0;
  while (n != image->tables.length &&
      tables[n].range.offset < image->code.offset)
  {
    n++;
  }

  return n;
}

static void
resin_macho_add_linkedit_segment (ResinMachHeader64 * mh,
                                const ResinMachoLinkedit * linkedit)
{
  resin_macho_add_segment (mh, RESIN_MACHO_LINKEDIT_SEGMENT, linkedit->offset,
      linkedit->code_signature_offset + linkedit->code_signature_size,
      RESIN_VM_PROT_READ, 0);
}

static void
resin_macho_add_uuid (ResinMachHeader64 * mh,
                    const guint8 * id)
{
  ResinUUIDCommand * command;

  command = resin_macho_add_command (mh, RESIN_LC_UUID, sizeof (ResinUUIDCommand));
  memcpy (command->uuid, id, sizeof (command->uuid));
}

static void
resin_macho_add_build_version (ResinMachHeader64 * mh,
                             const ResinStalkerCacheTarget * target)
{
  ResinBuildVersionCommand * command;

  command = resin_macho_add_command (mh, RESIN_LC_BUILD_VERSION,
      sizeof (ResinBuildVersionCommand));
  command->platform = resin_macho_platform_from_os (target->os);
  command->minos = target->os_version;
  command->sdk = target->os_version;
}

static void
resin_macho_add_libsystem (ResinMachHeader64 * mh)
{
  ResinDylibCommand * command;

  command = resin_macho_add_command (mh, RESIN_LC_LOAD_DYLIB,
      RESIN_ALIGN_SIZE (sizeof (ResinDylibCommand) + sizeof (RESIN_MACHO_LIBSYSTEM),
        8));
  command->dylib.name.offset = sizeof (ResinDylibCommand);
  command->dylib.current_version = 0x10000;
  command->dylib.compatibility_version = 0x10000;
  memcpy (command + 1, RESIN_MACHO_LIBSYSTEM, sizeof (RESIN_MACHO_LIBSYSTEM));
}

static void
resin_macho_add_symbol_table (ResinMachHeader64 * mh,
                            const ResinMachoLinkedit * linkedit)
{
  ResinSymtabCommand * command;

  command = resin_macho_add_command (mh, RESIN_LC_SYMTAB,
      sizeof (ResinSymtabCommand));
  command->symoff = linkedit->offset;
  command->stroff = linkedit->offset;
}

static void
resin_macho_add_linkedit_data (ResinMachHeader64 * mh,
                             guint32 cmd,
                             guint64 linkedit_offset,
                             guint32 offset,
                             guint32 size)
{
  ResinLinkeditDataCommand * command;

  command = resin_macho_add_command (mh, cmd, sizeof (ResinLinkeditDataCommand));
  command->dataoff = linkedit_offset + offset;
  command->datasize = size;
}

static ResinSection64 *
resin_macho_add_segment (ResinMachHeader64 * mh,
                       const gchar * name,
                       guint64 offset,
                       guint64 file_size,
                       ResinDarwinPageProtection protection,
                       guint32 n_sections)
{
  ResinSegmentCommand64 * command;

  command = resin_macho_add_command (mh, RESIN_LC_SEGMENT_64,
      sizeof (ResinSegmentCommand64) + (n_sections * sizeof (ResinSection64)));
  resin_macho_copy_name (command->segname, "", name);
  command->vmaddr = offset;
  command->vmsize = RESIN_ALIGN_SIZE (file_size, RESIN_MACHO_SEGMENT_ALIGNMENT);
  command->fileoff = offset;
  command->filesize = file_size;
  command->maxprot = protection;
  command->initprot = protection;
  command->nsects = n_sections;

  return (ResinSection64 *) (command + 1);
}

static gpointer
resin_macho_add_command (ResinMachHeader64 * mh,
                       guint32 cmd,
                       guint32 size)
{
  ResinLoadCommand * command;

  command = (ResinLoadCommand *) ((guint8 *) (mh + 1) + mh->sizeofcmds);
  command->cmd = cmd;
  command->cmdsize = size;

  mh->ncmds++;
  mh->sizeofcmds += size;

  return command;
}

static void
resin_macho_section_init (ResinSection64 * section,
                        const gchar * segment_name,
                        guint64 offset,
                        guint64 size,
                        guint32 alignment_shift,
                        guint32 flags)
{
  resin_macho_copy_name (section->segname, "", segment_name);
  section->addr = offset;
  section->size = size;
  section->offset = offset;
  section->align = alignment_shift;
  section->flags = flags;
}

static void
resin_macho_section_init_table (ResinSection64 * section,
                              const gchar * segment_name,
                              const ResinStalkerCacheImageTable * table,
                              guint64 payload_offset)
{
  resin_macho_copy_name (section->sectname, "__", table->name);
  resin_macho_section_init (section, segment_name,
      payload_offset + table->range.offset, table->range.size,
      RESIN_MACHO_TABLE_ALIGNMENT_SHIFT, 0);
}

static void
resin_macho_copy_name (gchar * destination,
                     const gchar * prefix,
                     const gchar * name)
{
  gsize prefix_length;

  prefix_length = strlen (prefix);
  memcpy (destination, prefix, prefix_length);
  memcpy (destination + prefix_length, name,
      strnlen (name, RESIN_MACHO_NAME_SIZE - prefix_length));
}

static ResinMachoCpuType
resin_macho_cpu_type_from_resin (ResinCpuType cpu_type)
{
  switch (cpu_type)
  {
    case RESIN_CPU_IA32:
      return RESIN_MACHO_CPU_X86;
    case RESIN_CPU_AMD64:
      return RESIN_MACHO_CPU_X86_64;
    case RESIN_CPU_ARM:
      return RESIN_MACHO_CPU_ARM;
    case RESIN_CPU_ARM64:
      return RESIN_MACHO_CPU_ARM64;
    default:
      return 0;
  }
}

static guint32
resin_macho_platform_from_os (ResinOS os)
{
  switch (os)
  {
    case RESIN_OS_MACOS:
      return RESIN_PLATFORM_MACOS;
    case RESIN_OS_IOS:
      return RESIN_PLATFORM_IOS;
    case RESIN_OS_WATCHOS:
      return RESIN_PLATFORM_WATCHOS;
    case RESIN_OS_TVOS:
      return RESIN_PLATFORM_TVOS;
    case RESIN_OS_XROS:
      return RESIN_PLATFORM_XROS;
    default:
      return 0;
  }
}

static gboolean
resin_macho_find_cache_header (gconstpointer file,
                             gsize size,
                             ResinStalkerCacheImageHeader * header)
{
  return resin_macho_find_command (file, size,
      resin_macho_segment_find_cache_header, header);
}

static gboolean
resin_macho_segment_find_cache_header (const ResinLoadCommand * command,
                                     gconstpointer file,
                                     gsize size,
                                     gpointer user_data)
{
  ResinStalkerCacheImageHeader * header = user_data;
  const ResinSegmentCommand64 * segment = (const ResinSegmentCommand64 *) command;
  const ResinSection64 * sections = (const ResinSection64 *) (segment + 1);
  guint32 i;

  if (command->cmd != RESIN_LC_SEGMENT_64 ||
      command->cmdsize < sizeof (ResinSegmentCommand64) ||
      segment->nsects > (command->cmdsize - sizeof (ResinSegmentCommand64)) /
          sizeof (ResinSection64))
  {
    return FALSE;
  }

  for (i = 0; i != segment->nsects; i++)
  {
    const ResinSection64 * section = &sections[i];

    if (strncmp (section->sectname, RESIN_MACHO_CACHE_HEADER_SECTION,
          sizeof (section->sectname)) == 0 &&
        section->size == sizeof (ResinStalkerCacheImageHeader) &&
        section->offset <= size &&
        size - section->offset >= sizeof (ResinStalkerCacheImageHeader))
    {
      memcpy (header, (const guint8 *) file + section->offset,
          sizeof (ResinStalkerCacheImageHeader));
      return TRUE;
    }
  }

  return FALSE;
}

static gboolean
resin_macho_prepare_mapping (ResinStalkerCacheFsHandle handle,
                           gconstpointer file,
                           gsize size)
{
  const ResinLinkeditDataCommand * signature;

  return resin_macho_find_command (file, size,
        resin_macho_command_find_code_signature, &signature) &&
      _resin_stalker_cache_fs_attach_signature (handle, signature->dataoff,
        signature->datasize);
}

static gboolean
resin_macho_command_find_code_signature (const ResinLoadCommand * command,
                                       gconstpointer file,
                                       gsize size,
                                       gpointer user_data)
{
  const ResinLinkeditDataCommand ** signature = user_data;
  const ResinLinkeditDataCommand * candidate =
      (const ResinLinkeditDataCommand *) command;

  if (command->cmd != RESIN_LC_CODE_SIGNATURE ||
      command->cmdsize < sizeof (ResinLinkeditDataCommand) ||
      candidate->dataoff > size ||
      size - candidate->dataoff < candidate->datasize)
  {
    return FALSE;
  }

  *signature = candidate;

  return TRUE;
}

static gboolean
resin_macho_find_command (gconstpointer file,
                        gsize size,
                        ResinMachoFoundCommandFunc func,
                        gpointer user_data)
{
  const ResinMachHeader64 * mh = file;
  const guint8 * command, * end;
  guint32 i;

  if (size < sizeof (ResinMachHeader64) ||
      mh->magic != RESIN_MH_MAGIC_64 ||
      mh->sizeofcmds > size - sizeof (ResinMachHeader64))
  {
    return FALSE;
  }

  command = (const guint8 *) (mh + 1);
  end = command + mh->sizeofcmds;

  for (i = 0; i != mh->ncmds; i++)
  {
    const ResinLoadCommand * lc = (const ResinLoadCommand *) command;

    if ((gsize) (end - command) < sizeof (ResinLoadCommand) ||
        lc->cmdsize < sizeof (ResinLoadCommand) ||
        lc->cmdsize > (gsize) (end - command))
    {
      return FALSE;
    }

    if (func (lc, file, size, user_data))
      return TRUE;

    command += lc->cmdsize;
  }

  return FALSE;
}
