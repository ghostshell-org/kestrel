/*
 * Copyright (C) 2026 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#include "testutil.h"

#ifdef HAVE_WINDOWS
# include <windows.h>
#endif
#include <string.h>

#define TESTCASE(NAME) \
    void test_pe_module_ ## NAME (void)
#define TESTENTRY(NAME) \
    TESTENTRY_SIMPLE ("Core/PeModule", test_pe_module, NAME)

#define RESIN_TEST_IMAGE_SIZE 0x1000
#define RESIN_TEST_NT_OFFSET 0x40
#define RESIN_TEST_PDATA_RVA 0x400
#define RESIN_TEST_XDATA_RVA 0x800
#define RESIN_TEST_DATA_RVA 0xc00

#define RESIN_TEST_XDATA(index) (RESIN_TEST_XDATA_RVA + ((index) * 4))

#define RESIN_TEST_ARM64_XDATA_HEADER(single_epilog, epilog_count, code_words) \
    (((single_epilog) << 21) | ((epilog_count) << 22) | ((code_words) << 27))
#define RESIN_TEST_ARM64_END 0xe4
#define RESIN_TEST_ARM64_END_C 0xe5
#define RESIN_TEST_ARM_XDATA_FRAGMENT (1U << 22)

#define RESIN_TEST_RSRC_DIRECTORY(num_id_entries) \
    0, 0, 0, ((num_id_entries) << 16)
#define RESIN_TEST_RSRC_SUBDIRECTORY(offset) (0x80000000U | (offset))

TESTLIST_BEGIN (pe_module)
  TESTENTRY (amd64_function_starts_skip_chained_entries)
  TESTENTRY (arm64_function_starts_skip_fragments)
  TESTENTRY (arm_function_starts_skip_fragments)
  TESTENTRY (truncated_image_is_rejected)
  TESTENTRY (empty_relocation_block_ends_enumeration)
  TESTENTRY (malformed_export_names_are_skipped)
  TESTENTRY (version_is_read_from_resources)
  TESTENTRY (version_is_absent_without_resources)
  TESTENTRY (version_is_absent_with_truncated_resources)
  TESTENTRY (version_is_absent_with_out_of_range_resources)
#if defined (HAVE_WINDOWS) && GLIB_SIZEOF_VOID_P == 8
  TESTENTRY (function_starts_include_system_exports)
#endif
TESTLIST_END ()

#if defined (HAVE_WINDOWS) && GLIB_SIZEOF_VOID_P == 8
typedef struct _ResinTestExportCheckContext ResinTestExportCheckContext;

struct _ResinTestExportCheckContext
{
  ResinAddress base;
  GHashTable * starts;
  guint num_checked;
};
#endif

static ResinPeModule * resin_test_make_pe_module (ResinPeMachine machine,
    const guint32 * pdata, gsize pdata_size, const guint32 * xdata,
    gsize xdata_size);
static ResinPeModule * resin_test_make_pe_module_with_resources (
    guint32 resources_rva, guint32 resources_size);
static guint8 * resin_test_make_pe_image (ResinPeMachine machine);
static void resin_test_set_pe_directory (guint8 * image,
    ResinPeDirectoryIndex index, guint32 rva, guint32 size);
static void resin_test_copy_u32s_le (guint8 * dest, const guint32 * src,
    gsize size);
static ResinPeModule * resin_test_load_pe_image (guint8 * image);
static GArray * resin_test_collect_function_starts (ResinPeModule * module);
static gboolean resin_test_collect_function_start (ResinAddress rva,
    gpointer user_data);
static void resin_test_assert_function_starts (GArray * starts,
    const guint32 * expected, guint n);
static gboolean resin_test_count_relocation (
    const ResinPeRelocationDetails * details, gpointer user_data);
static gboolean resin_test_count_unnamed_export (
    const ResinPeExportDetails * details, gpointer user_data);
#if defined (HAVE_WINDOWS) && GLIB_SIZEOF_VOID_P == 8
static guint resin_test_check_exports_are_function_starts (
    const gchar * module_name);
static gboolean resin_test_check_export_is_function_start (
    const ResinPeExportDetails * details, gpointer user_data);
#endif

TESTCASE (amd64_function_starts_skip_chained_entries)
{
  const guint32 pdata[] = {
    0x1000, 0x1010, RESIN_TEST_XDATA (0),
    0x1010, 0x1020, RESIN_TEST_XDATA (1),
    0x1020, 0x1030, RESIN_TEST_PDATA_RVA | 1,
    0x1030, 0x1040, RESIN_TEST_XDATA (0),
  };
  const guint32 xdata[] = {
    0x01,
    0x01 | (0x4 << 3),
  };
  const guint32 expected[] = { 0x1000, 0x1030 };
  ResinPeModule * module;
  GArray * starts;

  module = resin_test_make_pe_module (RESIN_PE_MACHINE_AMD64, pdata, sizeof (pdata),
      xdata, sizeof (xdata));
  starts = resin_test_collect_function_starts (module);

  resin_test_assert_function_starts (starts, expected, G_N_ELEMENTS (expected));

  g_array_unref (starts);
  g_object_unref (module);
}

TESTCASE (arm64_function_starts_skip_fragments)
{
  const guint32 pdata[] = {
    0x1000, 0x00200001,
    0x1100, 0x00200002,
    0x1200, RESIN_TEST_PDATA_RVA | 3,
    0x1300, RESIN_TEST_XDATA (0),
    0x1400, RESIN_TEST_XDATA (3),
    0x1500, RESIN_TEST_XDATA (6),
    0x1600, RESIN_TEST_XDATA (8),
    0x1700, RESIN_TEST_XDATA (13),
  };
  const guint32 xdata[] = {
    RESIN_TEST_ARM64_XDATA_HEADER (0, 1, 1),
    0,
    RESIN_TEST_ARM64_END,

    RESIN_TEST_ARM64_XDATA_HEADER (0, 1, 1),
    0,
    RESIN_TEST_ARM64_END_C | (RESIN_TEST_ARM64_END << 8),

    RESIN_TEST_ARM64_XDATA_HEADER (1, 0, 1),
    RESIN_TEST_ARM64_END_C | (RESIN_TEST_ARM64_END << 8),

    RESIN_TEST_ARM64_XDATA_HEADER (0, 0, 0),
    2 | (1 << 16),
    0,
    0,
    RESIN_TEST_ARM64_END_C | (RESIN_TEST_ARM64_END << 8),

    RESIN_TEST_ARM64_XDATA_HEADER (0, 0, 0),
    1 | (1 << 16),
    RESIN_TEST_ARM64_END_C,
    RESIN_TEST_ARM64_END,
  };
  const guint32 expected[] = { 0x1000, 0x1300, 0x1700 };
  ResinPeModule * module;
  GArray * starts;

  module = resin_test_make_pe_module (RESIN_PE_MACHINE_ARM64, pdata, sizeof (pdata),
      xdata, sizeof (xdata));
  starts = resin_test_collect_function_starts (module);

  resin_test_assert_function_starts (starts, expected, G_N_ELEMENTS (expected));

  g_array_unref (starts);
  g_object_unref (module);
}

TESTCASE (arm_function_starts_skip_fragments)
{
  const guint32 pdata[] = {
    0x1001, 0x00200001,
    0x1101, 0x00200002,
    0x1201, RESIN_TEST_XDATA (0),
    0x1301, RESIN_TEST_XDATA (1),
  };
  const guint32 xdata[] = {
    0x00000010,
    0x00000010 | RESIN_TEST_ARM_XDATA_FRAGMENT,
  };
  const guint32 expected[] = { 0x1001, 0x1201 };
  ResinPeModule * module;
  GArray * starts;

  module = resin_test_make_pe_module (RESIN_PE_MACHINE_ARMNT, pdata, sizeof (pdata),
      xdata, sizeof (xdata));
  starts = resin_test_collect_function_starts (module);

  resin_test_assert_function_starts (starts, expected, G_N_ELEMENTS (expected));

  g_array_unref (starts);
  g_object_unref (module);
}

TESTCASE (truncated_image_is_rejected)
{
  GBytes * blob;
  GError * error = NULL;

  blob = g_bytes_new_take (resin_test_make_pe_image (RESIN_PE_MACHINE_AMD64),
      RESIN_TEST_NT_OFFSET + 0x40);

  g_assert_null (resin_pe_module_new_from_blob (blob, &error));
  g_assert_error (error, RESIN_ERROR, RESIN_ERROR_INVALID_DATA);

  g_error_free (error);
  g_bytes_unref (blob);
}

TESTCASE (empty_relocation_block_ends_enumeration)
{
  const guint32 relocations[] = { 0x1000, 0 };
  guint8 * image;
  ResinPeModule * module;
  guint count = 0;

  image = resin_test_make_pe_image (RESIN_PE_MACHINE_AMD64);
  resin_test_set_pe_directory (image, RESIN_PE_DIRECTORY_BASERELOC,
      RESIN_TEST_DATA_RVA, sizeof (relocations));
  resin_test_copy_u32s_le (image + RESIN_TEST_DATA_RVA, relocations,
      sizeof (relocations));
  module = resin_test_load_pe_image (image);

  resin_pe_module_enumerate_relocations (module, resin_test_count_relocation,
      &count);
  g_assert_cmpuint (count, ==, 0);

  g_object_unref (module);
}

TESTCASE (malformed_export_names_are_skipped)
{
  const guint32 exports[] = {
    0, 0, 0, 0, 1, 2, 2,
    RESIN_TEST_DATA_RVA + 0x30,
    RESIN_TEST_DATA_RVA + 0x38,
    RESIN_TEST_DATA_RVA + 0x40,
    0, 0,
    0x500, 0x504,
    RESIN_TEST_DATA_RVA + 0x44, RESIN_TEST_IMAGE_SIZE - 4,
    (1 << 16) | 0x1234,
    0x00636261,
  };
  const guint32 unterminated_name = 0x68676665;
  guint8 * image;
  ResinPeModule * module;
  guint count = 0;

  image = resin_test_make_pe_image (RESIN_PE_MACHINE_AMD64);
  resin_test_set_pe_directory (image, RESIN_PE_DIRECTORY_EXPORT,
      RESIN_TEST_DATA_RVA, sizeof (exports));
  resin_test_copy_u32s_le (image + RESIN_TEST_DATA_RVA, exports,
      sizeof (exports));
  resin_test_copy_u32s_le (image + RESIN_TEST_IMAGE_SIZE - 4, &unterminated_name,
      sizeof (unterminated_name));
  module = resin_test_load_pe_image (image);

  resin_pe_module_enumerate_exports (module, resin_test_count_unnamed_export,
      &count);
  g_assert_cmpuint (count, ==, 2);

  g_object_unref (module);
}

TESTCASE (version_is_read_from_resources)
{
  ResinPeModule * module;

  module = resin_test_make_pe_module_with_resources (RESIN_TEST_DATA_RVA,
      0xb4);

  g_assert_cmpstr (resin_pe_module_get_version (module), ==, "10.0.26100.2861");

  g_object_unref (module);
}

TESTCASE (version_is_absent_without_resources)
{
  ResinPeModule * module;

  module = resin_test_load_pe_image (
      resin_test_make_pe_image (RESIN_PE_MACHINE_AMD64));

  g_assert_null (resin_pe_module_get_version (module));

  g_object_unref (module);
}

TESTCASE (version_is_absent_with_truncated_resources)
{
  ResinPeModule * module;

  module = resin_test_make_pe_module_with_resources (RESIN_TEST_DATA_RVA,
      0x40);

  g_assert_null (resin_pe_module_get_version (module));

  g_object_unref (module);
}

TESTCASE (version_is_absent_with_out_of_range_resources)
{
  ResinPeModule * module;

  module = resin_test_make_pe_module_with_resources (RESIN_TEST_IMAGE_SIZE - 8,
      0xb4);

  g_assert_null (resin_pe_module_get_version (module));

  g_object_unref (module);
}

#if defined (HAVE_WINDOWS) && GLIB_SIZEOF_VOID_P == 8

TESTCASE (function_starts_include_system_exports)
{
  g_assert_cmpuint (resin_test_check_exports_are_function_starts ("ntdll.dll"),
      >, 500);
  g_assert_cmpuint (
      resin_test_check_exports_are_function_starts ("kernelbase.dll"), >, 500);
}

static guint
resin_test_check_exports_are_function_starts (const gchar * module_name)
{
  ResinTestExportCheckContext ctx;
  ResinPeModule * module;
  GArray * starts;
  guint i;

  ctx.base = RESIN_ADDRESS (GetModuleHandleA (module_name));
  ctx.starts = g_hash_table_new (NULL, NULL);
  ctx.num_checked = 0;

  module = resin_pe_module_new_from_memory (ctx.base, NULL);
  starts = resin_test_collect_function_starts (module);
  for (i = 0; i != starts->len; i++)
  {
    g_hash_table_add (ctx.starts,
        GSIZE_TO_POINTER (g_array_index (starts, guint32, i)));
  }

  resin_pe_module_enumerate_exports (module,
      resin_test_check_export_is_function_start, &ctx);

  g_array_unref (starts);
  g_object_unref (module);
  g_hash_table_unref (ctx.starts);

  return ctx.num_checked;
}

static gboolean
resin_test_check_export_is_function_start (const ResinPeExportDetails * details,
                                         gpointer user_data)
{
  ResinTestExportCheckContext * ctx = user_data;
  DWORD64 image_base;
  PRUNTIME_FUNCTION entry;

  if (details->type != RESIN_PE_EXPORT_REGULAR)
    return TRUE;

  entry = RtlLookupFunctionEntry (ctx->base + details->rva, &image_base, NULL);
  if (entry == NULL || entry->BeginAddress != details->rva)
    return TRUE;

  if (!g_hash_table_contains (ctx->starts, GSIZE_TO_POINTER (details->rva)))
  {
    g_error ("%s (RVA 0x%x) not reported as a function start",
        (details->name != NULL) ? details->name : "<ordinal>", details->rva);
  }

  ctx->num_checked++;

  return TRUE;
}

#endif

static ResinPeModule *
resin_test_make_pe_module (ResinPeMachine machine,
                         const guint32 * pdata,
                         gsize pdata_size,
                         const guint32 * xdata,
                         gsize xdata_size)
{
  guint8 * image;

  image = resin_test_make_pe_image (machine);
  resin_test_set_pe_directory (image, RESIN_PE_DIRECTORY_EXCEPTION,
      RESIN_TEST_PDATA_RVA, pdata_size);
  resin_test_copy_u32s_le (image + RESIN_TEST_PDATA_RVA, pdata, pdata_size);
  resin_test_copy_u32s_le (image + RESIN_TEST_XDATA_RVA, xdata, xdata_size);

  return resin_test_load_pe_image (image);
}

static ResinPeModule *
resin_test_make_pe_module_with_resources (guint32 resources_rva,
                                        guint32 resources_size)
{
  const guint32 resources[] = {
    RESIN_TEST_RSRC_DIRECTORY (1),
    16, RESIN_TEST_RSRC_SUBDIRECTORY (0x18),
    RESIN_TEST_RSRC_DIRECTORY (1),
    1, RESIN_TEST_RSRC_SUBDIRECTORY (0x30),
    RESIN_TEST_RSRC_DIRECTORY (1),
    0x409, 0x48,
    RESIN_TEST_DATA_RVA + 0x58, 92, 0, 0,
    92 | (52 << 16), 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0xfeef04bd, 0x00010000, 0x000a0000, 0x65f40b2d,
    0, 0, 0, 0, 0, 0, 0, 0, 0,
  };
  guint8 * image;

  image = resin_test_make_pe_image (RESIN_PE_MACHINE_AMD64);
  resin_test_set_pe_directory (image, RESIN_PE_DIRECTORY_RESOURCE, resources_rva,
      resources_size);
  resin_test_copy_u32s_le (image + RESIN_TEST_DATA_RVA, resources,
      sizeof (resources));

  return resin_test_load_pe_image (image);
}

static guint8 *
resin_test_make_pe_image (ResinPeMachine machine)
{
  guint8 * image;
  gboolean is_pe32_plus = machine != RESIN_PE_MACHINE_ARMNT;
  guint8 * file_header, * optional_header;

  image = g_malloc0 (RESIN_TEST_IMAGE_SIZE);

  image[0] = 'M';
  image[1] = 'Z';
  *((guint32 *) (image + 0x3c)) = GUINT32_TO_LE (RESIN_TEST_NT_OFFSET);

  memcpy (image + RESIN_TEST_NT_OFFSET, "PE\0\0", 4);

  file_header = image + RESIN_TEST_NT_OFFSET + 4;
  *((guint16 *) (file_header + 0)) = GUINT16_TO_LE (machine);
  *((guint16 *) (file_header + 16)) =
      GUINT16_TO_LE (is_pe32_plus ? 0xf0 : 0xe0);

  optional_header = file_header + 20;
  *((guint16 *) (optional_header + 0)) =
      GUINT16_TO_LE (is_pe32_plus ? 0x20b : 0x10b);
  *((guint32 *) (optional_header + 56)) = GUINT32_TO_LE (RESIN_TEST_IMAGE_SIZE);
  *((guint32 *) (optional_header + 60)) = GUINT32_TO_LE (RESIN_TEST_IMAGE_SIZE);
  *((guint32 *) (optional_header + (is_pe32_plus ? 108 : 92))) =
      GUINT32_TO_LE (16);

  return image;
}

static void
resin_test_set_pe_directory (guint8 * image,
                           ResinPeDirectoryIndex index,
                           guint32 rva,
                           guint32 size)
{
  guint8 * optional_header = image + RESIN_TEST_NT_OFFSET + 4 + 20;
  gboolean is_pe32_plus =
      GUINT16_FROM_LE (*((guint16 *) optional_header)) == 0x20b;
  guint32 * directory = (guint32 *) (optional_header +
      (is_pe32_plus ? 112 : 96) + (index * 8));

  directory[0] = GUINT32_TO_LE (rva);
  directory[1] = GUINT32_TO_LE (size);
}

static void
resin_test_copy_u32s_le (guint8 * dest,
                       const guint32 * src,
                       gsize size)
{
  guint32 * words = (guint32 *) dest;
  gsize i;

  for (i = 0; i != size / sizeof (guint32); i++)
    words[i] = GUINT32_TO_LE (src[i]);
}

static ResinPeModule *
resin_test_load_pe_image (guint8 * image)
{
  ResinPeModule * module;
  GBytes * blob;

  blob = g_bytes_new_take (image, RESIN_TEST_IMAGE_SIZE);
  module = resin_pe_module_new_from_blob (blob, NULL);
  g_assert_nonnull (module);
  g_bytes_unref (blob);

  return module;
}

static GArray *
resin_test_collect_function_starts (ResinPeModule * module)
{
  GArray * starts = g_array_new (FALSE, FALSE, sizeof (guint32));

  resin_pe_module_enumerate_function_starts (module,
      resin_test_collect_function_start, starts);

  return starts;
}

static gboolean
resin_test_collect_function_start (ResinAddress rva,
                                 gpointer user_data)
{
  GArray * starts = user_data;
  guint32 start = rva;

  g_array_append_val (starts, start);

  return TRUE;
}

static void
resin_test_assert_function_starts (GArray * starts,
                                 const guint32 * expected,
                                 guint n)
{
  guint i;

  g_assert_cmpuint (starts->len, ==, n);
  for (i = 0; i != n; i++)
    g_assert_cmphex (g_array_index (starts, guint32, i), ==, expected[i]);
}

static gboolean
resin_test_count_relocation (const ResinPeRelocationDetails * details,
                           gpointer user_data)
{
  guint * count = user_data;

  (*count)++;

  return TRUE;
}

static gboolean
resin_test_count_unnamed_export (const ResinPeExportDetails * details,
                               gpointer user_data)
{
  guint * count = user_data;

  g_assert_null (details->name);
  (*count)++;

  return TRUE;
}
