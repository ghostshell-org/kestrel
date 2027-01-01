/*
 * Copyright (C) 2026 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#include "testutil.h"
#include "resin/resindarwin.h"
#include "resin/resinmapper.h"
#include "resin/resinmemory.h"
#include "resin/resinunwindbroker.h"

#include <mach/mach.h>
#include <unwind.h>

#define RESIN_TEST_MH_MAGIC_64 0xfeedfacf

#define TESTCASE(NAME) \
    void test_unwind_broker_ ## NAME (void)
#define TESTENTRY(NAME) \
    TESTENTRY_SIMPLE ("Core/UnwindBroker", test_unwind_broker, NAME)

TESTLIST_BEGIN (unwind_broker)
  TESTENTRY (can_unwind_through_manually_mapped_dylib)
TESTLIST_END ()

typedef unsigned int (* ResinTestMappedInvokeFunc) (
    void (* callback) (gpointer user_data), gpointer user_data);

typedef struct _ResinTestUnwindProbe ResinTestUnwindProbe;
typedef struct _ResinTestDyldUnwindSections ResinTestDyldUnwindSections;
typedef struct _ResinTestFillContext ResinTestFillContext;

struct _ResinTestUnwindProbe
{
  ResinMemoryRange mapped_range;
  gboolean saw_mapped_frame;
  guint frames_after_mapped;
};

struct _ResinTestDyldUnwindSections
{
  const void * mh;
  const void * dwarf_section;
  uintptr_t dwarf_section_length;
  const void * compact_unwind_section;
  uintptr_t compact_unwind_section_length;
};

struct _ResinTestFillContext
{
  ResinTestDyldUnwindSections * sections;
  guint remaining;
};

#define RESIN_TEST_TYPE_SECTIONS_PROVIDER \
    (resin_test_sections_provider_get_type ())
G_DECLARE_FINAL_TYPE (ResinTestSectionsProvider, resin_test_sections_provider,
    RESIN_TEST, SECTIONS_PROVIDER, GObject)

struct _ResinTestSectionsProvider
{
  GObject parent;

  ResinMemoryRange range;
  ResinTestDyldUnwindSections sections;
};

static ResinTestSectionsProvider * resin_test_sections_provider_new (
    const ResinMemoryRange * range);
static void resin_test_sections_provider_iface_init (gpointer g_iface,
    gpointer iface_data);
static const ResinMemoryRange * resin_test_sections_provider_get_range (
    ResinUnwindSectionsProvider * provider);
static gboolean resin_test_sections_provider_fill (
    ResinUnwindSectionsProvider * provider, ResinAddress address, gpointer info);
static gboolean resin_test_collect_section (
    const ResinMachoSectionDetails * details, ResinTestFillContext * ctx);

static void resin_test_backtrace_from_mapped_frame (gpointer user_data);
static _Unwind_Reason_Code resin_test_examine_frame (
    struct _Unwind_Context * context, gpointer user_data);

G_DEFINE_TYPE_EXTENDED (ResinTestSectionsProvider, resin_test_sections_provider,
    G_TYPE_OBJECT, 0,
    G_IMPLEMENT_INTERFACE (RESIN_TYPE_UNWIND_SECTIONS_PROVIDER,
        resin_test_sections_provider_iface_init))

TESTCASE (can_unwind_through_manually_mapped_dylib)
{
  GError * error = NULL;
  ResinDarwinModuleResolver * resolver;
  ResinMapper * mapper;
  ResinMemoryRange range;
  ResinTestSectionsProvider * provider;
  ResinUnwindBroker * broker;
  void (* constructor) (void);
  ResinTestMappedInvokeFunc invoke;
  ResinTestUnwindProbe probe;

  resolver = resin_darwin_module_resolver_new (mach_task_self (), &error);
  g_assert_no_error (error);

  mapper = resin_mapper_new_from_file (RESIN_TESTS_MAPPER_UNWIND_TARGET,
      RESIN_MODULE_RESOLVER (resolver), &error);
  g_assert_no_error (error);

  resin_mapper_map (mapper, 0, NULL, &error);
  g_assert_no_error (error);

  range = *resin_mapper_get_range (mapper);

  provider = resin_test_sections_provider_new (&range);
  broker = resin_unwind_broker_obtain ();
  resin_unwind_broker_add_sections_provider (broker,
      RESIN_UNWIND_SECTIONS_PROVIDER (provider));

  constructor = GSIZE_TO_POINTER (resin_mapper_constructor (mapper));
  constructor ();

  invoke = GSIZE_TO_POINTER (
      resin_mapper_resolve (mapper, "resin_test_mapped_invoke"));
  g_assert_nonnull (invoke);

  probe.mapped_range = range;
  probe.saw_mapped_frame = FALSE;
  probe.frames_after_mapped = 0;
  invoke (resin_test_backtrace_from_mapped_frame, &probe);

  g_assert_true (probe.saw_mapped_frame);
  g_assert_cmpuint (probe.frames_after_mapped, >, 0);

  resin_unwind_broker_remove_sections_provider (broker,
      RESIN_UNWIND_SECTIONS_PROVIDER (provider));
  g_object_unref (broker);
  g_object_unref (provider);

  resin_mapper_unmap (mapper);
  g_object_unref (mapper);
  g_object_unref (resolver);
}

static void
resin_test_backtrace_from_mapped_frame (gpointer user_data)
{
  ResinTestUnwindProbe * probe = user_data;

  _Unwind_Backtrace (resin_test_examine_frame, probe);
}

static _Unwind_Reason_Code
resin_test_examine_frame (struct _Unwind_Context * context,
                        gpointer user_data)
{
  ResinTestUnwindProbe * probe = user_data;
  ResinAddress ip;

  ip = resin_strip_code_address (RESIN_ADDRESS (_Unwind_GetIP (context)));

  if (probe->saw_mapped_frame)
  {
    probe->frames_after_mapped++;
  }
  else if (ip >= probe->mapped_range.base_address &&
      ip < probe->mapped_range.base_address + probe->mapped_range.size)
  {
    probe->saw_mapped_frame = TRUE;
  }

  return _URC_NO_REASON;
}

static ResinTestSectionsProvider *
resin_test_sections_provider_new (const ResinMemoryRange * range)
{
  ResinTestSectionsProvider * provider;
  gsize page_size;
  guint8 * header, * end;
  ResinMachoModule * module;
  ResinTestFillContext ctx;

  provider = g_object_new (RESIN_TEST_TYPE_SECTIONS_PROVIDER, NULL);
  provider->range = *range;

  page_size = resin_query_page_size ();
  header = GSIZE_TO_POINTER (range->base_address);
  end = GSIZE_TO_POINTER (range->base_address + range->size);
  while (header + sizeof (guint32) <= end &&
      *(guint32 *) header != RESIN_TEST_MH_MAGIC_64)
  {
    header += page_size;
  }
  g_assert_cmphex (*(guint32 *) header, ==, RESIN_TEST_MH_MAGIC_64);

  provider->sections.mh = header;

  module = resin_macho_module_new_from_memory ("mapped", mach_task_self (),
      GPOINTER_TO_SIZE (header), RESIN_MACHO_MODULE_FLAGS_NONE, NULL);
  g_assert_nonnull (module);

  ctx.sections = &provider->sections;
  ctx.remaining = 2;
  resin_macho_module_enumerate_sections (module,
      (ResinFoundMachoSectionFunc) resin_test_collect_section, &ctx);

  g_object_unref (module);

  return provider;
}

static gboolean
resin_test_collect_section (const ResinMachoSectionDetails * details,
                          ResinTestFillContext * ctx)
{
  if (strcmp (details->segment_name, "__TEXT") != 0)
    return TRUE;

  if (strcmp (details->section_name, "__eh_frame") == 0)
  {
    ctx->sections->dwarf_section = GSIZE_TO_POINTER (details->vm_address);
    ctx->sections->dwarf_section_length = details->size;
    ctx->remaining--;
  }
  else if (strcmp (details->section_name, "__unwind_info") == 0)
  {
    ctx->sections->compact_unwind_section =
        GSIZE_TO_POINTER (details->vm_address);
    ctx->sections->compact_unwind_section_length = details->size;
    ctx->remaining--;
  }

  return ctx->remaining > 0;
}

static void
resin_test_sections_provider_iface_init (gpointer g_iface,
                                       gpointer iface_data)
{
  ResinUnwindSectionsProviderInterface * iface = g_iface;

  iface->get_range = resin_test_sections_provider_get_range;
  iface->fill = resin_test_sections_provider_fill;
}

static const ResinMemoryRange *
resin_test_sections_provider_get_range (ResinUnwindSectionsProvider * provider)
{
  return &RESIN_TEST_SECTIONS_PROVIDER (provider)->range;
}

static gboolean
resin_test_sections_provider_fill (ResinUnwindSectionsProvider * provider,
                                 ResinAddress address,
                                 gpointer info)
{
  ResinTestSectionsProvider * self = RESIN_TEST_SECTIONS_PROVIDER (provider);

  memcpy (info, &self->sections, sizeof (self->sections));

  return TRUE;
}

static void
resin_test_sections_provider_class_init (ResinTestSectionsProviderClass * klass)
{
}

static void
resin_test_sections_provider_init (ResinTestSectionsProvider * self)
{
}
