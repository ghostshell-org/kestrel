/*
 * Copyright (C) 2026 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#include "resinstalkercache-priv.h"

#include "resinelfmodule-priv.h"

#include <string.h>

#define RESIN_ELF_SEGMENT_ALIGNMENT (16 * 1024)
#define RESIN_ELF_N_SEGMENTS 3
#define RESIN_ELF_CODE_ALIGNMENT (16 * 1024)
#define RESIN_ELF_TABLE_ALIGNMENT 8
#define RESIN_ELF_NOTE_ALIGNMENT 4
#define RESIN_ELF_NOTE_OWNER_RESIN "Resin"
#define RESIN_ELF_NOTE_RESIN_STALKER_CACHE 0x67616d69
#define RESIN_ELF_TABLE_SECTION_PREFIX ".resin."
#define RESIN_ELF_ARM64_MAPPING_SYMBOL_NAMES "\0$x\0$d"
#define RESIN_ELF_ARM_MAPPING_SYMBOL_NAMES "\0$a\0$d\0$t"
#define RESIN_ELF_MAPPING_SYMBOL_CODE 1
#define RESIN_ELF_MAPPING_SYMBOL_DATA 4
#define RESIN_ELF_MAPPING_SYMBOL_THUMB 7

typedef struct _ResinElfSectionTable ResinElfSectionTable;
typedef struct _ResinElfModeChange ResinElfModeChange;

struct _ResinElfSectionTable
{
  ResinMetalArray headers;
  ResinMetalArray names;
};

struct _ResinElfModeChange
{
  guint64 offset;
  gint data_delta;
  gint thumb_delta;
};

static void resin_elf_wrap_cache_image (const ResinStalkerCacheImage * image,
    const ResinStalkerCacheImageHeader * header,
    const ResinStalkerCacheTarget * target, const guint8 * id,
    ResinMetalArray * prefix, ResinMetalArray * suffix, guint64 * suffix_offset);
static void resin_elf_add_notes (ResinElfSectionTable * sections,
    const ResinStalkerCacheImageHeader * header, const guint8 * id,
    ResinMetalArray * prefix, ResinElfPhdr * segment);
static void resin_elf_add_note (ResinElfSectionTable * sections,
    const gchar * section_name, const gchar * owner, guint32 type,
    gconstpointer description, gsize description_size,
    ResinMetalArray * prefix);
static guint resin_elf_add_payload_sections (ResinElfSectionTable * sections,
    const ResinStalkerCacheImage * image,
    const ResinStalkerCacheImageHeader * header);
static void resin_elf_add_table_section (ResinElfSectionTable * sections,
    const ResinStalkerCacheImageTable * table, guint64 payload_offset);
static void resin_elf_add_mapping_symbols (ResinElfSectionTable * sections,
    const ResinStalkerCacheImage * image, ResinElfClass klass,
    guint64 payload_offset, guint code_section, ResinMetalArray * suffix,
    guint64 suffix_offset);
static void resin_elf_put_arm64_mapping_symbols (
    const ResinStalkerCacheImage * image, ResinElfClass klass,
    guint64 payload_offset, guint code_section, ResinMetalArray * suffix);
static void resin_elf_put_arm_mapping_symbols (const ResinStalkerCacheImage * image,
    ResinElfClass klass, guint64 payload_offset, guint code_section,
    ResinMetalArray * suffix);
static void resin_elf_add_mode_change (ResinMetalArray * changes, guint64 offset,
    gint data_delta, gint thumb_delta);
static gint resin_elf_compare_mode_changes (gconstpointer a, gconstpointer b);
static void resin_elf_put_symbol (ResinMetalArray * array, ResinElfClass klass,
    guint32 name, guint16 section, guint64 value);
static gsize resin_elf_measure_symbol (ResinElfClass klass);
static void resin_elf_put_section_headers (ResinElfSectionTable * sections,
    ResinElfClass klass, ResinMetalArray * prefix, ResinElfEhdr * ehdr);
static void resin_elf_put_section_header (ResinMetalArray * array,
    ResinElfClass klass, const ResinElfShdr * shdr);
static void resin_elf_section_table_init (ResinElfSectionTable * self);
static void resin_elf_section_table_free (ResinElfSectionTable * self);
static ResinElfShdr * resin_elf_section_table_add (ResinElfSectionTable * self,
    const gchar * prefix, const gchar * name, ResinElfSectionType type,
    guint64 flags, guint64 offset, guint64 size, guint64 alignment);
static void resin_elf_put_bytes (ResinMetalArray * array, gconstpointer data,
    gsize size);
static void resin_elf_put_padding (ResinMetalArray * array, gsize alignment);
static gsize resin_elf_measure_headers (ResinElfClass klass);
static void resin_elf_header_init (ResinElfEhdr * ehdr, ResinElfClass klass,
    ResinCpuType cpu_type);
static void resin_elf_segment_init (ResinElfPhdr * segment, ResinElfPhdrType type,
    guint64 offset, guint64 size, ResinElfPhdrFlags flags, guint64 alignment);
static void resin_elf_put_headers (const ResinElfEhdr * ehdr,
    const ResinElfPhdr * segments, ResinElfClass klass, guint8 * data);
static ResinElfClass resin_elf_class_from_cpu_type (ResinCpuType cpu_type);
static ResinElfMachine resin_elf_machine_from_cpu_type (ResinCpuType cpu_type);

static gboolean resin_elf_find_cache_header (gconstpointer file, gsize size,
    ResinStalkerCacheImageHeader * header);
static void resin_elf_read_segment (const guint8 * data, ResinElfClass klass,
    ResinElfPhdr * segment);
static gboolean resin_elf_notes_find_cache_header (const guint8 * notes,
    gsize size, ResinStalkerCacheImageHeader * header);
static gboolean resin_elf_prepare_mapping (ResinStalkerCacheFsHandle handle,
    gconstpointer file, gsize size);

const ResinStalkerCacheContainer _resin_stalker_cache_elf_container =
{
  resin_elf_wrap_cache_image,
  resin_elf_find_cache_header,
  resin_elf_prepare_mapping,
};

static void
resin_elf_wrap_cache_image (const ResinStalkerCacheImage * image,
                          const ResinStalkerCacheImageHeader * header,
                          const ResinStalkerCacheTarget * target,
                          const guint8 * id,
                          ResinMetalArray * prefix,
                          ResinMetalArray * suffix,
                          guint64 * suffix_offset)
{
  const ResinElfClass klass = resin_elf_class_from_cpu_type (image->cpu_type);
  ResinElfEhdr ehdr;
  ResinElfPhdr segments[RESIN_ELF_N_SEGMENTS];
  ResinElfSectionTable sections;
  guint code_section;
  guint64 code_end, payload_end;

  resin_metal_array_ensure_capacity (prefix, header->payload_offset);
  memset (prefix->data, 0, header->payload_offset);
  prefix->length = resin_elf_measure_headers (klass);

  memset (&ehdr, 0, sizeof (ehdr));

  resin_elf_section_table_init (&sections);
  resin_elf_add_notes (&sections, header, id, prefix, &segments[2]);
  code_section = resin_elf_add_payload_sections (&sections, image, header);

  code_end = header->payload_offset + image->code.offset + image->code.size;
  payload_end = header->payload_offset + header->payload_size;
  *suffix_offset = RESIN_ALIGN_SIZE (payload_end, sizeof (guint64));

  resin_elf_add_mapping_symbols (&sections, image, klass, header->payload_offset,
      code_section, suffix, *suffix_offset);
  resin_elf_put_section_headers (&sections, klass, prefix, &ehdr);
  resin_elf_section_table_free (&sections);

  prefix->length = header->payload_offset;

  resin_elf_header_init (&ehdr, klass, image->cpu_type);
  resin_elf_segment_init (&segments[0], RESIN_ELF_PHDR_LOAD, 0, code_end,
      RESIN_ELF_PHDR_R | RESIN_ELF_PHDR_X, RESIN_ELF_SEGMENT_ALIGNMENT);
  resin_elf_segment_init (&segments[1], RESIN_ELF_PHDR_LOAD, code_end,
      payload_end - code_end, RESIN_ELF_PHDR_R, RESIN_ELF_SEGMENT_ALIGNMENT);
  resin_elf_put_headers (&ehdr, segments, klass, prefix->data);
}

static void
resin_elf_add_notes (ResinElfSectionTable * sections,
                   const ResinStalkerCacheImageHeader * header,
                   const guint8 * id,
                   ResinMetalArray * prefix,
                   ResinElfPhdr * segment)
{
  guint64 start = prefix->length;

  resin_elf_add_note (sections, ".note.gnu.build-id", RESIN_ELF_NOTE_OWNER_GNU,
      RESIN_ELF_NOTE_GNU_BUILD_ID, id, RESIN_STALKER_CACHE_IMAGE_ID_SIZE, prefix);
  resin_elf_add_note (sections, ".note.resin.stalker-cache",
      RESIN_ELF_NOTE_OWNER_RESIN, RESIN_ELF_NOTE_RESIN_STALKER_CACHE, header,
      sizeof (ResinStalkerCacheImageHeader), prefix);

  resin_elf_segment_init (segment, RESIN_ELF_PHDR_NOTE, start,
      prefix->length - start, RESIN_ELF_PHDR_R, RESIN_ELF_NOTE_ALIGNMENT);
}

static void
resin_elf_add_note (ResinElfSectionTable * sections,
                  const gchar * section_name,
                  const gchar * owner,
                  guint32 type,
                  gconstpointer description,
                  gsize description_size,
                  ResinMetalArray * prefix)
{
  guint64 offset = prefix->length;
  ResinElfNoteHeader note;

  note.name_size = strlen (owner) + 1;
  note.desc_size = description_size;
  note.type = type;

  resin_elf_put_bytes (prefix, &note, sizeof (note));
  resin_elf_put_bytes (prefix, owner, note.name_size);
  resin_elf_put_padding (prefix, RESIN_ELF_NOTE_ALIGNMENT);
  resin_elf_put_bytes (prefix, description, description_size);
  resin_elf_put_padding (prefix, RESIN_ELF_NOTE_ALIGNMENT);

  resin_elf_section_table_add (sections, "", section_name, RESIN_ELF_SECTION_NOTE,
      RESIN_ELF_SECTION_FLAG_ALLOC, offset, prefix->length - offset,
      RESIN_ELF_NOTE_ALIGNMENT);
}

static guint
resin_elf_add_payload_sections (ResinElfSectionTable * sections,
                              const ResinStalkerCacheImage * image,
                              const ResinStalkerCacheImageHeader * header)
{
  const ResinStalkerCacheImageTable * tables = image->tables.data;
  guint i, code_section;

  for (i = 0; i != image->tables.length &&
      tables[i].range.offset < image->code.offset; i++)
  {
    resin_elf_add_table_section (sections, &tables[i], header->payload_offset);
  }

  resin_elf_section_table_add (sections, "", ".text",
      RESIN_ELF_SECTION_PROGBITS,
      RESIN_ELF_SECTION_FLAG_ALLOC | RESIN_ELF_SECTION_FLAG_EXECINSTR,
      header->payload_offset + image->code.offset, image->code.size,
      RESIN_ELF_CODE_ALIGNMENT);
  code_section = sections->headers.length - 1;

  for (; i != image->tables.length; i++)
    resin_elf_add_table_section (sections, &tables[i], header->payload_offset);

  return code_section;
}

static void
resin_elf_add_table_section (ResinElfSectionTable * sections,
                           const ResinStalkerCacheImageTable * table,
                           guint64 payload_offset)
{
  resin_elf_section_table_add (sections, RESIN_ELF_TABLE_SECTION_PREFIX,
      table->name, RESIN_ELF_SECTION_PROGBITS, RESIN_ELF_SECTION_FLAG_ALLOC,
      payload_offset + table->range.offset, table->range.size,
      RESIN_ELF_TABLE_ALIGNMENT);
}

static void
resin_elf_add_mapping_symbols (ResinElfSectionTable * sections,
                             const ResinStalkerCacheImage * image,
                             ResinElfClass klass,
                             guint64 payload_offset,
                             guint code_section,
                             ResinMetalArray * suffix,
                             guint64 suffix_offset)
{
  const gchar * names;
  gsize names_size;
  guint64 symbols_offset;
  ResinElfShdr * symbols;

  switch (image->cpu_type)
  {
    case RESIN_CPU_ARM:
      names = RESIN_ELF_ARM_MAPPING_SYMBOL_NAMES;
      names_size = sizeof (RESIN_ELF_ARM_MAPPING_SYMBOL_NAMES);
      break;
    case RESIN_CPU_ARM64:
      names = RESIN_ELF_ARM64_MAPPING_SYMBOL_NAMES;
      names_size = sizeof (RESIN_ELF_ARM64_MAPPING_SYMBOL_NAMES);
      break;
    default:
      return;
  }

  symbols_offset = suffix_offset + suffix->length;

  resin_elf_put_symbol (suffix, klass, 0, RESIN_ELF_SHDR_INDEX_UNDEF, 0);
  if (image->cpu_type == RESIN_CPU_ARM)
  {
    resin_elf_put_arm_mapping_symbols (image, klass, payload_offset,
        code_section, suffix);
  }
  else
  {
    resin_elf_put_arm64_mapping_symbols (image, klass, payload_offset,
        code_section, suffix);
  }

  symbols = resin_elf_section_table_add (sections, "", ".symtab",
      RESIN_ELF_SECTION_SYMTAB, 0, symbols_offset,
      suffix_offset + suffix->length - symbols_offset,
      (klass == RESIN_ELF_CLASS_32) ? sizeof (guint32) : sizeof (guint64));
  symbols->link = sections->headers.length;
  symbols->info = symbols->size / resin_elf_measure_symbol (klass);
  symbols->entsize = resin_elf_measure_symbol (klass);

  resin_elf_section_table_add (sections, "", ".strtab", RESIN_ELF_SECTION_STRTAB,
      0, suffix_offset + suffix->length, names_size, 1);
  resin_elf_put_bytes (suffix, names, names_size);
}

static void
resin_elf_put_arm64_mapping_symbols (const ResinStalkerCacheImage * image,
                                   ResinElfClass klass,
                                   guint64 payload_offset,
                                   guint code_section,
                                   ResinMetalArray * suffix)
{
  const ResinStalkerCacheImageData * data = image->data_in_code.data;
  guint64 code_start, code_end;
  guint i;

  code_start = payload_offset + image->code.offset;
  code_end = code_start + image->code.size;

  resin_elf_put_symbol (suffix, klass, RESIN_ELF_MAPPING_SYMBOL_CODE, code_section,
      code_start);

  for (i = 0; i != image->data_in_code.length; i++)
  {
    const ResinStalkerCacheImageData * entry = &data[i];
    guint64 start, end;

    if (entry->kind != RESIN_STALKER_CACHE_IMAGE_DATA_LITERAL_POOL)
      continue;

    start = payload_offset + entry->range.offset;
    end = start + entry->range.size;

    resin_elf_put_symbol (suffix, klass, RESIN_ELF_MAPPING_SYMBOL_DATA,
        code_section, start);
    if (end != code_end)
    {
      resin_elf_put_symbol (suffix, klass, RESIN_ELF_MAPPING_SYMBOL_CODE,
          code_section, end);
    }
  }
}

static void
resin_elf_put_arm_mapping_symbols (const ResinStalkerCacheImage * image,
                                 ResinElfClass klass,
                                 guint64 payload_offset,
                                 guint code_section,
                                 ResinMetalArray * suffix)
{
  const ResinStalkerCacheImageData * data = image->data_in_code.data;
  const ResinStalkerCacheImageRange * thumb = image->thumb_code.data;
  const ResinElfModeChange * changes;
  ResinMetalArray array;
  guint64 code_start, code_end, offset;
  gint in_data, in_thumb;
  guint32 mode, i, n;

  resin_metal_array_init (&array, sizeof (ResinElfModeChange));

  for (i = 0; i != image->data_in_code.length; i++)
  {
    const ResinStalkerCacheImageData * entry = &data[i];
    guint64 start;

    if (entry->kind != RESIN_STALKER_CACHE_IMAGE_DATA_LITERAL_POOL)
      continue;

    start = payload_offset + entry->range.offset;
    resin_elf_add_mode_change (&array, start, 1, 0);
    resin_elf_add_mode_change (&array, start + entry->range.size, -1, 0);
  }

  for (i = 0; i != image->thumb_code.length; i++)
  {
    guint64 start = payload_offset + thumb[i].offset;

    resin_elf_add_mode_change (&array, start, 0, 1);
    resin_elf_add_mode_change (&array, start + thumb[i].size, 0, -1);
  }

  qsort (array.data, array.length, sizeof (ResinElfModeChange),
      resin_elf_compare_mode_changes);

  code_start = payload_offset + image->code.offset;
  code_end = code_start + image->code.size;

  changes = array.data;
  n = array.length;
  in_data = 0;
  in_thumb = 0;
  mode = 0;
  offset = code_start;
  i = 0;

  while (TRUE)
  {
    guint32 current;

    for (; i != n && changes[i].offset == offset; i++)
    {
      in_data += changes[i].data_delta;
      in_thumb += changes[i].thumb_delta;
    }

    if (in_data != 0)
      current = RESIN_ELF_MAPPING_SYMBOL_DATA;
    else if (in_thumb != 0)
      current = RESIN_ELF_MAPPING_SYMBOL_THUMB;
    else
      current = RESIN_ELF_MAPPING_SYMBOL_CODE;

    if (current != mode && offset != code_end)
    {
      resin_elf_put_symbol (suffix, klass, current, code_section, offset);
      mode = current;
    }

    if (i == n)
      break;

    offset = changes[i].offset;
  }

  resin_metal_array_free (&array);
}

static void
resin_elf_add_mode_change (ResinMetalArray * changes,
                         guint64 offset,
                         gint data_delta,
                         gint thumb_delta)
{
  ResinElfModeChange * change = resin_metal_array_append (changes);

  change->offset = offset;
  change->data_delta = data_delta;
  change->thumb_delta = thumb_delta;
}

static gint
resin_elf_compare_mode_changes (gconstpointer a,
                              gconstpointer b)
{
  const ResinElfModeChange * change_a = a;
  const ResinElfModeChange * change_b = b;

  if (change_a->offset < change_b->offset)
    return -1;
  if (change_a->offset > change_b->offset)
    return 1;
  return 0;
}

static void
resin_elf_put_symbol (ResinMetalArray * array,
                    ResinElfClass klass,
                    guint32 name,
                    guint16 section,
                    guint64 value)
{
  const guint8 info =
      RESIN_ELF_ST_INFO (RESIN_ELF_BIND_LOCAL, RESIN_ELF_SYMBOL_NOTYPE);

  if (klass == RESIN_ELF_CLASS_32)
  {
    ResinElfSym32 symbol;

    symbol.name = name;
    symbol.value = value;
    symbol.size = 0;
    symbol.info = info;
    symbol.other = 0;
    symbol.shndx = section;

    resin_elf_put_bytes (array, &symbol, sizeof (symbol));
  }
  else
  {
    ResinElfSym symbol;

    symbol.name = name;
    symbol.info = info;
    symbol.other = 0;
    symbol.shndx = section;
    symbol.value = value;
    symbol.size = 0;

    resin_elf_put_bytes (array, &symbol, sizeof (symbol));
  }
}

static gsize
resin_elf_measure_symbol (ResinElfClass klass)
{
  return (klass == RESIN_ELF_CLASS_32)
      ? sizeof (ResinElfSym32)
      : sizeof (ResinElfSym);
}

static void
resin_elf_put_section_headers (ResinElfSectionTable * sections,
                             ResinElfClass klass,
                             ResinMetalArray * prefix,
                             ResinElfEhdr * ehdr)
{
  ResinElfShdr * names_section;
  guint i;

  names_section = resin_elf_section_table_add (sections, "", ".shstrtab",
      RESIN_ELF_SECTION_STRTAB, 0, prefix->length, 0, 1);
  names_section->size = sections->names.length;
  resin_elf_put_bytes (prefix, sections->names.data, sections->names.length);

  resin_elf_put_padding (prefix, sizeof (guint64));
  ehdr->shoff = prefix->length;
  ehdr->shnum = sections->headers.length;
  ehdr->shstrndx = sections->headers.length - 1;
  for (i = 0; i != sections->headers.length; i++)
  {
    resin_elf_put_section_header (prefix, klass,
        resin_metal_array_element_at (&sections->headers, i));
  }
}

static void
resin_elf_put_section_header (ResinMetalArray * array,
                            ResinElfClass klass,
                            const ResinElfShdr * shdr)
{
  ResinElfShdr32 shdr32;

  if (klass == RESIN_ELF_CLASS_64)
  {
    resin_elf_put_bytes (array, shdr, sizeof (ResinElfShdr));
    return;
  }

  shdr32.name = shdr->name;
  shdr32.type = shdr->type;
  shdr32.flags = shdr->flags;
  shdr32.addr = shdr->addr;
  shdr32.offset = shdr->offset;
  shdr32.size = shdr->size;
  shdr32.link = shdr->link;
  shdr32.info = shdr->info;
  shdr32.addralign = shdr->addralign;
  shdr32.entsize = shdr->entsize;

  resin_elf_put_bytes (array, &shdr32, sizeof (shdr32));
}

static void
resin_elf_section_table_init (ResinElfSectionTable * self)
{
  resin_metal_array_init (&self->headers, sizeof (ResinElfShdr));
  resin_metal_array_init (&self->names, sizeof (gchar));

  resin_elf_section_table_add (self, "", "", RESIN_ELF_SECTION_NULL, 0, 0, 0, 0);
}

static void
resin_elf_section_table_free (ResinElfSectionTable * self)
{
  resin_metal_array_free (&self->names);
  resin_metal_array_free (&self->headers);
}

static ResinElfShdr *
resin_elf_section_table_add (ResinElfSectionTable * self,
                           const gchar * prefix,
                           const gchar * name,
                           ResinElfSectionType type,
                           guint64 flags,
                           guint64 offset,
                           guint64 size,
                           guint64 alignment)
{
  ResinElfShdr * section;

  section = resin_metal_array_append (&self->headers);
  memset (section, 0, sizeof (ResinElfShdr));
  section->name = self->names.length;
  section->type = type;
  section->flags = flags;
  section->addr = ((flags & RESIN_ELF_SECTION_FLAG_ALLOC) != 0) ? offset : 0;
  section->offset = offset;
  section->size = size;
  section->addralign = alignment;

  resin_elf_put_bytes (&self->names, prefix, strlen (prefix));
  resin_elf_put_bytes (&self->names, name, strlen (name) + 1);

  return section;
}

static void
resin_elf_put_bytes (ResinMetalArray * array,
                   gconstpointer data,
                   gsize size)
{
  resin_metal_array_ensure_capacity (array, array->length + size);
  memcpy ((guint8 *) array->data + array->length, data, size);
  array->length += size;
}

static void
resin_elf_put_padding (ResinMetalArray * array,
                     gsize alignment)
{
  gsize padding = RESIN_ALIGN_SIZE (array->length, alignment) - array->length;

  resin_metal_array_ensure_capacity (array, array->length + padding);
  memset ((guint8 *) array->data + array->length, 0, padding);
  array->length += padding;
}

static gsize
resin_elf_measure_headers (ResinElfClass klass)
{
  return (klass == RESIN_ELF_CLASS_32)
      ? sizeof (ResinElfEhdr32) + (RESIN_ELF_N_SEGMENTS * sizeof (ResinElfPhdr32))
      : sizeof (ResinElfEhdr) + (RESIN_ELF_N_SEGMENTS * sizeof (ResinElfPhdr));
}

static void
resin_elf_header_init (ResinElfEhdr * ehdr,
                     ResinElfClass klass,
                     ResinCpuType cpu_type)
{
  const gboolean is_32 = klass == RESIN_ELF_CLASS_32;

  memcpy (&ehdr->identity.magic, RESIN_ELF_MAGIC, sizeof (ehdr->identity.magic));
  ehdr->identity.klass = klass;
  ehdr->identity.data_encoding = (G_BYTE_ORDER == G_LITTLE_ENDIAN)
      ? RESIN_ELF_DATA_ENCODING_LSB
      : RESIN_ELF_DATA_ENCODING_MSB;
  ehdr->identity.version = RESIN_ELF_VERSION_CURRENT;
  ehdr->type = RESIN_ELF_DYN;
  ehdr->machine = resin_elf_machine_from_cpu_type (cpu_type);
  ehdr->version = RESIN_ELF_VERSION_CURRENT;
  ehdr->phoff = is_32 ? sizeof (ResinElfEhdr32) : sizeof (ResinElfEhdr);
  ehdr->ehsize = ehdr->phoff;
  ehdr->phentsize = is_32 ? sizeof (ResinElfPhdr32) : sizeof (ResinElfPhdr);
  ehdr->phnum = RESIN_ELF_N_SEGMENTS;
  ehdr->shentsize = is_32 ? sizeof (ResinElfShdr32) : sizeof (ResinElfShdr);
}

static void
resin_elf_segment_init (ResinElfPhdr * segment,
                      ResinElfPhdrType type,
                      guint64 offset,
                      guint64 size,
                      ResinElfPhdrFlags flags,
                      guint64 alignment)
{
  segment->type = type;
  segment->flags = flags;
  segment->offset = offset;
  segment->vaddr = offset;
  segment->paddr = offset;
  segment->filesz = size;
  segment->memsz = size;
  segment->align = alignment;
}

static void
resin_elf_put_headers (const ResinElfEhdr * ehdr,
                     const ResinElfPhdr * segments,
                     ResinElfClass klass,
                     guint8 * data)
{
  ResinElfEhdr32 ehdr32;
  guint i;

  if (klass == RESIN_ELF_CLASS_64)
  {
    memcpy (data, ehdr, sizeof (ResinElfEhdr));
    memcpy (data + sizeof (ResinElfEhdr), segments,
        RESIN_ELF_N_SEGMENTS * sizeof (ResinElfPhdr));
    return;
  }

  ehdr32.identity = ehdr->identity;
  ehdr32.type = ehdr->type;
  ehdr32.machine = ehdr->machine;
  ehdr32.version = ehdr->version;
  ehdr32.entry = ehdr->entry;
  ehdr32.phoff = ehdr->phoff;
  ehdr32.shoff = ehdr->shoff;
  ehdr32.flags = ehdr->flags;
  ehdr32.ehsize = ehdr->ehsize;
  ehdr32.phentsize = ehdr->phentsize;
  ehdr32.phnum = ehdr->phnum;
  ehdr32.shentsize = ehdr->shentsize;
  ehdr32.shnum = ehdr->shnum;
  ehdr32.shstrndx = ehdr->shstrndx;
  memcpy (data, &ehdr32, sizeof (ehdr32));

  for (i = 0; i != RESIN_ELF_N_SEGMENTS; i++)
  {
    const ResinElfPhdr * segment = &segments[i];
    ResinElfPhdr32 segment32;

    segment32.type = segment->type;
    segment32.offset = segment->offset;
    segment32.vaddr = segment->vaddr;
    segment32.paddr = segment->paddr;
    segment32.filesz = segment->filesz;
    segment32.memsz = segment->memsz;
    segment32.flags = segment->flags;
    segment32.align = segment->align;
    memcpy (data + sizeof (ehdr32) + (i * sizeof (segment32)), &segment32,
        sizeof (segment32));
  }
}

static ResinElfClass
resin_elf_class_from_cpu_type (ResinCpuType cpu_type)
{
  switch (cpu_type)
  {
    case RESIN_CPU_IA32:
    case RESIN_CPU_ARM:
    case RESIN_CPU_MIPS:
      return RESIN_ELF_CLASS_32;
    default:
      return RESIN_ELF_CLASS_64;
  }
}

static ResinElfMachine
resin_elf_machine_from_cpu_type (ResinCpuType cpu_type)
{
  switch (cpu_type)
  {
    case RESIN_CPU_IA32:
      return RESIN_ELF_MACHINE_386;
    case RESIN_CPU_AMD64:
      return RESIN_ELF_MACHINE_X86_64;
    case RESIN_CPU_ARM:
      return RESIN_ELF_MACHINE_ARM;
    case RESIN_CPU_ARM64:
      return RESIN_ELF_MACHINE_AARCH64;
    case RESIN_CPU_MIPS:
      return RESIN_ELF_MACHINE_MIPS;
    default:
      return RESIN_ELF_MACHINE_NONE;
  }
}

static gboolean
resin_elf_find_cache_header (gconstpointer file,
                           gsize size,
                           ResinStalkerCacheImageHeader * header)
{
  const ResinElfIdentity * identity = file;
  ResinElfClass klass;
  guint64 phoff;
  guint phnum, i;
  gsize phentsize;

  if (size < sizeof (ResinElfEhdr32) ||
      memcmp (&identity->magic, RESIN_ELF_MAGIC, sizeof (identity->magic)) != 0)
  {
    return FALSE;
  }

  klass = identity->klass;
  switch (klass)
  {
    case RESIN_ELF_CLASS_32:
    {
      const ResinElfEhdr32 * ehdr = file;

      phoff = ehdr->phoff;
      phnum = ehdr->phnum;
      phentsize = sizeof (ResinElfPhdr32);
      if (ehdr->phentsize != phentsize)
        return FALSE;

      break;
    }
    case RESIN_ELF_CLASS_64:
    {
      const ResinElfEhdr * ehdr = file;

      if (size < sizeof (ResinElfEhdr))
        return FALSE;

      phoff = ehdr->phoff;
      phnum = ehdr->phnum;
      phentsize = sizeof (ResinElfPhdr);
      if (ehdr->phentsize != phentsize)
        return FALSE;

      break;
    }
    default:
      return FALSE;
  }

  if (phoff > size || phnum > (size - phoff) / phentsize)
    return FALSE;

  for (i = 0; i != phnum; i++)
  {
    ResinElfPhdr segment;

    resin_elf_read_segment ((const guint8 *) file + phoff + (i * phentsize),
        klass, &segment);

    if (segment.type == RESIN_ELF_PHDR_NOTE &&
        segment.offset <= size &&
        segment.filesz <= size - segment.offset &&
        resin_elf_notes_find_cache_header (
          (const guint8 *) file + segment.offset, segment.filesz, header))
    {
      return TRUE;
    }
  }

  return FALSE;
}

static void
resin_elf_read_segment (const guint8 * data,
                      ResinElfClass klass,
                      ResinElfPhdr * segment)
{
  ResinElfPhdr32 segment32;

  if (klass == RESIN_ELF_CLASS_64)
  {
    memcpy (segment, data, sizeof (ResinElfPhdr));
    return;
  }

  memcpy (&segment32, data, sizeof (segment32));
  segment->type = segment32.type;
  segment->flags = segment32.flags;
  segment->offset = segment32.offset;
  segment->vaddr = segment32.vaddr;
  segment->paddr = segment32.paddr;
  segment->filesz = segment32.filesz;
  segment->memsz = segment32.memsz;
  segment->align = segment32.align;
}

static gboolean
resin_elf_notes_find_cache_header (const guint8 * notes,
                                 gsize size,
                                 ResinStalkerCacheImageHeader * header)
{
  gsize offset = 0;

  while (offset + sizeof (ResinElfNoteHeader) <= size)
  {
    ResinElfNoteHeader note;
    guint64 name_offset, description_offset, description_end;

    memcpy (&note, notes + offset, sizeof (note));

    name_offset = offset + sizeof (ResinElfNoteHeader);
    description_offset = name_offset +
        RESIN_ALIGN_UINT64 (note.name_size, RESIN_ELF_NOTE_ALIGNMENT);
    description_end = description_offset + note.desc_size;
    if (description_end > size)
      return FALSE;

    if (note.type == RESIN_ELF_NOTE_RESIN_STALKER_CACHE &&
        note.name_size == sizeof (RESIN_ELF_NOTE_OWNER_RESIN) &&
        memcmp (notes + name_offset, RESIN_ELF_NOTE_OWNER_RESIN,
          sizeof (RESIN_ELF_NOTE_OWNER_RESIN)) == 0 &&
        note.desc_size == sizeof (ResinStalkerCacheImageHeader))
    {
      memcpy (header, notes + description_offset,
          sizeof (ResinStalkerCacheImageHeader));
      return TRUE;
    }

    offset = RESIN_ALIGN_SIZE (description_end, RESIN_ELF_NOTE_ALIGNMENT);
  }

  return FALSE;
}

static gboolean
resin_elf_prepare_mapping (ResinStalkerCacheFsHandle handle,
                         gconstpointer file,
                         gsize size)
{
  return TRUE;
}
