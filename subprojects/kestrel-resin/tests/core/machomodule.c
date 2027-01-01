/*
 * Copyright (C) 2026 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#include "testutil.h"

#include "resinmachomodule-priv.h"

#include <glib/gstdio.h>
#include <string.h>

#define TESTCASE(NAME) \
    void test_macho_module_ ## NAME (void)
#define TESTENTRY(NAME) \
    TESTENTRY_SIMPLE ("Core/MachoModule", test_macho_module, NAME)

#define RESIN_TEST_IMAGE_SIZE 0x1000
#define RESIN_TEST_DATA_OFFSET 0x800
#define RESIN_TEST_STRINGS_OFFSET 0x900

TESTLIST_BEGIN (macho_module)
  TESTENTRY (symbols_with_malformed_names_are_skipped)
  TESTENTRY (out_of_range_symbol_table_is_ignored)
  TESTENTRY (cyclic_export_trie_is_visited_once)
  TESTENTRY (malformed_export_trie_is_ignored)
  TESTENTRY (out_of_range_export_trie_is_ignored)
  TESTENTRY (unterminated_bind_symbol_ends_enumeration)
  TESTENTRY (rebase_repeats_stay_within_segment)
  TESTENTRY (out_of_range_function_starts_are_skipped)
  TESTENTRY (dylib_name_is_read_from_its_offset)
  TESTENTRY (unterminated_dylib_name_is_rejected)
  TESTENTRY (wrapping_segment_is_rejected)
  TESTENTRY (out_of_range_fat_slice_is_rejected)
TESTLIST_END ()

static guint8 * resin_test_make_macho_image (void);
static void resin_test_add_segment (guint8 * image, const gchar * name);
static void resin_test_add_load_command (guint8 * image, gconstpointer command,
    gsize size);
static void resin_test_add_symtab (guint8 * image, guint32 symoff, guint32 nsyms,
    guint32 stroff, guint32 strsize);
static void resin_test_add_exports_trie (guint8 * image, guint32 dataoff,
    guint32 datasize);
static ResinMachoModule * resin_test_load_macho_image (guint8 * image);
static ResinMachoModule * resin_test_try_load_macho_image (guint8 * image);
static gboolean resin_test_count_symbol (const ResinMachoSymbolDetails * details,
    gpointer user_data);
static gboolean resin_test_count_export (const ResinMachoExportDetails * details,
    gpointer user_data);
static gboolean resin_test_count_bind (const ResinMachoBindDetails * details,
    gpointer user_data);
static gboolean resin_test_count_rebase (const ResinMachoRebaseDetails * details,
    gpointer user_data);
static gboolean resin_test_count_function_starts (
    const ResinMachoFunctionStartsDetails * details, gpointer user_data);

TESTCASE (symbols_with_malformed_names_are_skipped)
{
  const gchar strings[8] = { '\0', '_', 'a', '\0', 'z', 'z', 'z', 'z' };
  const guint32 name_offsets[] = { 1, 0x100, 4 };
  guint8 * image;
  ResinNList64 * symbols;
  guint i;
  ResinMachoModule * module;
  guint count = 0;

  image = resin_test_make_macho_image ();
  symbols = (ResinNList64 *) (image + RESIN_TEST_DATA_OFFSET);
  for (i = 0; i != G_N_ELEMENTS (name_offsets); i++)
    symbols[i].n_strx = name_offsets[i];
  memcpy (image + RESIN_TEST_STRINGS_OFFSET, strings, sizeof (strings));
  resin_test_add_symtab (image, RESIN_TEST_DATA_OFFSET,
      G_N_ELEMENTS (name_offsets), RESIN_TEST_STRINGS_OFFSET, sizeof (strings));
  module = resin_test_load_macho_image (image);

  resin_macho_module_enumerate_symbols (module, resin_test_count_symbol, &count);
  g_assert_cmpuint (count, ==, 1);

  g_object_unref (module);
}

TESTCASE (out_of_range_symbol_table_is_ignored)
{
  guint8 * image;
  ResinMachoModule * module;
  guint count = 0;

  image = resin_test_make_macho_image ();
  resin_test_add_symtab (image, RESIN_TEST_IMAGE_SIZE - sizeof (ResinNList64), 2,
      RESIN_TEST_STRINGS_OFFSET, 8);
  module = resin_test_load_macho_image (image);

  resin_macho_module_enumerate_symbols (module, resin_test_count_symbol, &count);
  g_assert_cmpuint (count, ==, 0);

  g_object_unref (module);
}

TESTCASE (cyclic_export_trie_is_visited_once)
{
  const guint8 trie[] = {
    0x00, 0x01, '_', 'a', '\0', 0x06,
    0x02, 0x00, 0x10, 0x01, 'b', '\0', 0x06,
  };
  guint8 * image;
  ResinMachoModule * module;
  guint count = 0;
  ResinMachoExportDetails details;

  image = resin_test_make_macho_image ();
  memcpy (image + RESIN_TEST_DATA_OFFSET, trie, sizeof (trie));
  resin_test_add_exports_trie (image, RESIN_TEST_DATA_OFFSET, sizeof (trie));
  module = resin_test_load_macho_image (image);

  resin_macho_module_enumerate_exports (module, resin_test_count_export, &count);
  g_assert_cmpuint (count, ==, 1);

  g_assert_true (resin_macho_module_resolve_export (module, "_a", &details));
  g_assert_cmpuint (details.offset, ==, 0x10);
  g_assert_false (resin_macho_module_resolve_export (module, "_ac", &details));

  g_object_unref (module);
}

TESTCASE (malformed_export_trie_is_ignored)
{
  const guint8 trie[] = {
    0x00, 0x02, '_', 'a', '\0', 0x40,
    '_', 'b',
  };
  guint8 * image;
  ResinMachoModule * module;
  guint count = 0;
  ResinMachoExportDetails details;

  image = resin_test_make_macho_image ();
  memcpy (image + RESIN_TEST_DATA_OFFSET, trie, sizeof (trie));
  memset (image + RESIN_TEST_DATA_OFFSET + sizeof (trie), 'c', 16);
  resin_test_add_exports_trie (image, RESIN_TEST_DATA_OFFSET, sizeof (trie));
  module = resin_test_load_macho_image (image);

  resin_macho_module_enumerate_exports (module, resin_test_count_export, &count);
  g_assert_cmpuint (count, ==, 0);

  g_assert_false (resin_macho_module_resolve_export (module, "_a", &details));
  g_assert_false (resin_macho_module_resolve_export (module, "_b", &details));

  g_object_unref (module);
}

TESTCASE (out_of_range_export_trie_is_ignored)
{
  const guint32 trie_offset = RESIN_TEST_IMAGE_SIZE - 0x10;
  guint8 * image;
  ResinMachoModule * module;
  guint count = 0;

  image = resin_test_make_macho_image ();
  image[trie_offset + 1] = 1;
  memset (image + trie_offset + 2, 'x', RESIN_TEST_IMAGE_SIZE - trie_offset - 2);
  resin_test_add_exports_trie (image, trie_offset, 0x100);
  module = resin_test_load_macho_image (image);

  resin_macho_module_enumerate_exports (module, resin_test_count_export, &count);
  g_assert_cmpuint (count, ==, 0);

  g_object_unref (module);
}

TESTCASE (unterminated_bind_symbol_ends_enumeration)
{
  const guint8 binds[] = {
    RESIN_BIND_OPCODE_SET_SYMBOL_TRAILING_FLAGS_IMM, 'a', 'b', 'c',
  };
  const guint32 binds_offset = RESIN_TEST_IMAGE_SIZE - sizeof (binds);
  guint8 * image;
  ResinDyldInfoCommand info = { 0, };
  ResinMachoModule * module;
  guint count = 0;

  image = resin_test_make_macho_image ();
  memcpy (image + binds_offset, binds, sizeof (binds));
  info.cmd = RESIN_LC_DYLD_INFO_ONLY;
  info.cmdsize = sizeof (info);
  info.bind_off = binds_offset;
  info.bind_size = sizeof (binds);
  resin_test_add_load_command (image, &info, sizeof (info));
  module = resin_test_load_macho_image (image);

  resin_macho_module_enumerate_binds (module, resin_test_count_bind, &count);
  g_assert_cmpuint (count, ==, 0);

  g_object_unref (module);
}

TESTCASE (rebase_repeats_stay_within_segment)
{
  const guint8 rebases[] = {
    RESIN_REBASE_OPCODE_DO_REBASE_ULEB_TIMES,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x01,
  };
  guint8 * image;
  ResinDyldInfoCommand info = { 0, };
  ResinMachoModule * module;
  guint count = 0;

  image = resin_test_make_macho_image ();
  memcpy (image + RESIN_TEST_DATA_OFFSET, rebases, sizeof (rebases));
  info.cmd = RESIN_LC_DYLD_INFO_ONLY;
  info.cmdsize = sizeof (info);
  info.rebase_off = RESIN_TEST_DATA_OFFSET;
  info.rebase_size = sizeof (rebases);
  resin_test_add_load_command (image, &info, sizeof (info));
  module = resin_test_load_macho_image (image);

  resin_macho_module_enumerate_rebases (module, resin_test_count_rebase, &count);
  g_assert_cmpuint (count, ==, RESIN_TEST_IMAGE_SIZE / 8);

  g_object_unref (module);
}

TESTCASE (out_of_range_function_starts_are_skipped)
{
  const guint32 ranges[][2] = {
    { RESIN_TEST_DATA_OFFSET, 4 },
    { RESIN_TEST_IMAGE_SIZE - 4, 8 },
  };
  guint8 * image;
  guint i;
  ResinMachoModule * module;
  guint count = 0;

  image = resin_test_make_macho_image ();
  for (i = 0; i != G_N_ELEMENTS (ranges); i++)
  {
    ResinLinkeditDataCommand starts = { 0, };

    starts.cmd = RESIN_LC_FUNCTION_STARTS;
    starts.cmdsize = sizeof (starts);
    starts.dataoff = ranges[i][0];
    starts.datasize = ranges[i][1];
    resin_test_add_load_command (image, &starts, sizeof (starts));
  }
  module = resin_test_load_macho_image (image);

  resin_macho_module_enumerate_function_starts (module,
      resin_test_count_function_starts, &count);
  g_assert_cmpuint (count, ==, 1);

  g_object_unref (module);
}

TESTCASE (dylib_name_is_read_from_its_offset)
{
  guint8 command[sizeof (ResinDylibCommand) + 16] = { 0, };
  ResinDylibCommand * dc = (ResinDylibCommand *) command;
  guint8 * image;
  ResinMachoModule * module;

  dc->cmd = RESIN_LC_ID_DYLIB;
  dc->cmdsize = sizeof (command);
  dc->dylib.name.offset = sizeof (ResinDylibCommand) + 4;
  memset (command + sizeof (ResinDylibCommand), 'x', 4);
  memcpy (command + dc->dylib.name.offset, "libfoo", 7);

  image = resin_test_make_macho_image ();
  resin_test_add_load_command (image, command, sizeof (command));
  module = resin_test_load_macho_image (image);

  g_assert_cmpstr (module->name, ==, "libfoo");

  g_object_unref (module);
}

TESTCASE (unterminated_dylib_name_is_rejected)
{
  guint8 command[sizeof (ResinDylibCommand) + 8];
  ResinDylibCommand * dc = (ResinDylibCommand *) command;
  guint8 * image;

  memset (command, 'x', sizeof (command));
  dc->cmd = RESIN_LC_ID_DYLIB;
  dc->cmdsize = sizeof (command);
  dc->dylib.name.offset = sizeof (ResinDylibCommand);

  image = resin_test_make_macho_image ();
  resin_test_add_load_command (image, command, sizeof (command));

  g_assert_null (resin_test_try_load_macho_image (image));
}

TESTCASE (wrapping_segment_is_rejected)
{
  guint8 * image;
  ResinSegmentCommand64 * text;

  image = resin_test_make_macho_image ();
  text = (ResinSegmentCommand64 *) (image + sizeof (ResinMachHeader64));
  text->vmaddr = 0x1000;
  text->vmsize = G_MAXUINT64;

  g_assert_null (resin_test_try_load_macho_image (image));
}

TESTCASE (out_of_range_fat_slice_is_rejected)
{
  guint8 * image;
  ResinFatHeader * fat_header;
  ResinFatArch32 * fat_arch;
  gint fd;
  gchar * path;
  ResinMachoModule * module;
  GError * error = NULL;

  image = g_malloc0 (RESIN_TEST_IMAGE_SIZE);
  fat_header = (ResinFatHeader *) image;
  fat_header->magic = RESIN_FAT_CIGAM_32;
  fat_header->nfat_arch = GUINT32_TO_BE (1);
  fat_arch = (ResinFatArch32 *) (fat_header + 1);
  fat_arch->cputype = GUINT32_TO_BE (RESIN_MACHO_CPU_ARM64);
  fat_arch->offset = GUINT32_TO_BE (0x40000000);
  fat_arch->size = GUINT32_TO_BE (RESIN_TEST_IMAGE_SIZE);

  fd = g_file_open_tmp ("machomodule-XXXXXX", &path, NULL);
  g_assert_cmpint (fd, !=, -1);
  g_close (fd, NULL);
  g_file_set_contents_full (path, (const gchar *) image, RESIN_TEST_IMAGE_SIZE,
      G_FILE_SET_CONTENTS_NONE, 0600, &error);
  g_assert_no_error (error);

  module = resin_macho_module_new_from_file (path, RESIN_CPU_ARM64,
      RESIN_PTRAUTH_INVALID, RESIN_MACHO_MODULE_FLAGS_HEADER_ONLY, &error);
  g_assert_null (module);
  g_assert_error (error, RESIN_ERROR, RESIN_ERROR_INVALID_ARGUMENT);

  g_error_free (error);
  g_unlink (path);
  g_free (path);
  g_free (image);
}

static guint8 *
resin_test_make_macho_image (void)
{
  guint8 * image;
  ResinMachHeader64 * header;

  image = g_malloc0 (RESIN_TEST_IMAGE_SIZE);

  header = (ResinMachHeader64 *) image;
  header->magic = RESIN_MH_MAGIC_64;
  header->cputype = RESIN_MACHO_CPU_ARM64;
  header->filetype = RESIN_MH_EXECUTE;

  resin_test_add_segment (image, "__TEXT");
  resin_test_add_segment (image, "__LINKEDIT");

  return image;
}

static void
resin_test_add_segment (guint8 * image,
                      const gchar * name)
{
  ResinSegmentCommand64 segment = { 0, };

  segment.cmd = RESIN_LC_SEGMENT_64;
  segment.cmdsize = sizeof (segment);
  strcpy (segment.segname, name);
  segment.vmsize = RESIN_TEST_IMAGE_SIZE;
  segment.filesize = RESIN_TEST_IMAGE_SIZE;

  resin_test_add_load_command (image, &segment, sizeof (segment));
}

static void
resin_test_add_load_command (guint8 * image,
                           gconstpointer command,
                           gsize size)
{
  ResinMachHeader64 * header = (ResinMachHeader64 *) image;

  memcpy (image + sizeof (ResinMachHeader64) + header->sizeofcmds, command,
      size);
  header->ncmds++;
  header->sizeofcmds += size;
}

static void
resin_test_add_symtab (guint8 * image,
                     guint32 symoff,
                     guint32 nsyms,
                     guint32 stroff,
                     guint32 strsize)
{
  ResinSymtabCommand symtab = { 0, };

  symtab.cmd = RESIN_LC_SYMTAB;
  symtab.cmdsize = sizeof (symtab);
  symtab.symoff = symoff;
  symtab.nsyms = nsyms;
  symtab.stroff = stroff;
  symtab.strsize = strsize;

  resin_test_add_load_command (image, &symtab, sizeof (symtab));
}

static void
resin_test_add_exports_trie (guint8 * image,
                           guint32 dataoff,
                           guint32 datasize)
{
  ResinLinkeditDataCommand trie = { 0, };

  trie.cmd = RESIN_LC_DYLD_EXPORTS_TRIE;
  trie.cmdsize = sizeof (trie);
  trie.dataoff = dataoff;
  trie.datasize = datasize;

  resin_test_add_load_command (image, &trie, sizeof (trie));
}

static ResinMachoModule *
resin_test_load_macho_image (guint8 * image)
{
  ResinMachoModule * module;

  module = resin_test_try_load_macho_image (image);
  g_assert_nonnull (module);

  return module;
}

static ResinMachoModule *
resin_test_try_load_macho_image (guint8 * image)
{
  ResinMachoModule * module;
  GBytes * blob;

  blob = g_bytes_new_take (image, RESIN_TEST_IMAGE_SIZE);
  module = resin_macho_module_new_from_blob (blob, RESIN_CPU_ARM64,
      RESIN_PTRAUTH_INVALID, RESIN_MACHO_MODULE_FLAGS_NONE, NULL);
  g_bytes_unref (blob);

  return module;
}

static gboolean
resin_test_count_symbol (const ResinMachoSymbolDetails * details,
                       gpointer user_data)
{
  guint * count = user_data;

  g_assert_cmpstr (details->name, ==, "_a");
  (*count)++;

  return TRUE;
}

static gboolean
resin_test_count_export (const ResinMachoExportDetails * details,
                       gpointer user_data)
{
  guint * count = user_data;

  (*count)++;

  return TRUE;
}

static gboolean
resin_test_count_bind (const ResinMachoBindDetails * details,
                     gpointer user_data)
{
  guint * count = user_data;

  (*count)++;

  return TRUE;
}

static gboolean
resin_test_count_rebase (const ResinMachoRebaseDetails * details,
                       gpointer user_data)
{
  guint * count = user_data;

  (*count)++;

  return TRUE;
}

static gboolean
resin_test_count_function_starts (const ResinMachoFunctionStartsDetails * details,
                                gpointer user_data)
{
  guint * count = user_data;

  g_assert_cmpuint (details->file_offset, ==, RESIN_TEST_DATA_OFFSET);
  (*count)++;

  return TRUE;
}
