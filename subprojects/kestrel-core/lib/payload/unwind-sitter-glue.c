#include "kestrel-payload.h"

#ifdef HAVE_DARWIN

#include <resin/resindarwin.h>
#include <resin/resinmemory.h>

#define KESTREL_MH_MAGIC_64 0xfeedfacf

typedef struct _KestrelFillInfoContext KestrelFillInfoContext;
typedef struct _KestrelDyldUnwindSections KestrelDyldUnwindSections;
typedef struct _KestrelCreateArgs KestrelCreateArgs;

struct _KestrelFillInfoContext
{
  KestrelDyldUnwindSections * info;
  guint missing_info;
};

struct _KestrelDyldUnwindSections
{
  const void * mh;
  const void * dwarf_section;
  uintptr_t dwarf_section_length;
  const void * compact_unwind_section;
  uintptr_t compact_unwind_section_length;
};

struct _KestrelCreateArgs
{
  ResinAddress range_start;
  ResinAddress range_end;
};

static KestrelDyldUnwindSections * kestrel_get_cached_sections (ResinAddress range_start, ResinAddress range_end);
static KestrelDyldUnwindSections * kestrel_create_cached_sections (KestrelCreateArgs * args);
static gboolean kestrel_fill_info (const ResinMachoSectionDetails * details, KestrelFillInfoContext * ctx);

void
_kestrel_unwind_sitter_fill_unwind_sections (ResinAddress invader_start, ResinAddress invader_end, void * info)
{
  KestrelDyldUnwindSections * unwind_sections = info;
  KestrelDyldUnwindSections * cached;

  cached = kestrel_get_cached_sections (invader_start, invader_end);
  if (cached == NULL)
    return;

  memcpy (unwind_sections, cached, sizeof (KestrelDyldUnwindSections));
}

static KestrelDyldUnwindSections *
kestrel_get_cached_sections (ResinAddress range_start, ResinAddress range_end)
{
  static GOnce get_sections_once = G_ONCE_INIT;
  KestrelCreateArgs args;

  args.range_start = range_start;
  args.range_end = range_end;

  g_once (&get_sections_once, (GThreadFunc) kestrel_create_cached_sections, &args);

  return (KestrelDyldUnwindSections *) get_sections_once.retval;
}

static KestrelDyldUnwindSections *
kestrel_create_cached_sections (KestrelCreateArgs * args)
{
  KestrelDyldUnwindSections * cached_sections;
  gsize page_size;
  gpointer header;
  ResinPageProtection prot;
  ResinMachoModule * module;
  KestrelFillInfoContext ctx;

  page_size = resin_query_page_size ();
  header = GSIZE_TO_POINTER (args->range_start);

  while ((resin_memory_query_protection (header, &prot) && (prot & RESIN_PAGE_READ) == 0) ||
      (*(guint32 *) header != KESTREL_MH_MAGIC_64 && header + 4 <= GSIZE_TO_POINTER (args->range_end)))
  {
    header += page_size;
  }
  if (*(guint32 *) header != KESTREL_MH_MAGIC_64)
    return NULL;

  cached_sections = g_slice_new0 (KestrelDyldUnwindSections);
  cached_sections->mh = header;

  module = resin_macho_module_new_from_memory ("Kestrel", mach_task_self (), GPOINTER_TO_SIZE (header),
      RESIN_MACHO_MODULE_FLAGS_NONE, NULL);
  if (module == NULL)
    return cached_sections;

  ctx.info = cached_sections;
  ctx.missing_info = 2;
  resin_macho_module_enumerate_sections (module, (ResinFoundMachoSectionFunc) kestrel_fill_info, &ctx);

  g_object_unref (module);

  return cached_sections;
}

static gboolean
kestrel_fill_info (const ResinMachoSectionDetails * details, KestrelFillInfoContext * ctx)
{
  if (strcmp ("__TEXT", details->segment_name) != 0)
    return TRUE;

  if (strcmp ("__eh_frame", details->section_name) == 0)
  {
    ctx->missing_info--;
    ctx->info->dwarf_section = GSIZE_TO_POINTER (details->vm_address);
    ctx->info->dwarf_section_length = details->size;
  }
  else if (strcmp ("__unwind_info", details->section_name) == 0)
  {
    ctx->missing_info--;
    ctx->info->compact_unwind_section = GSIZE_TO_POINTER (details->vm_address);
    ctx->info->compact_unwind_section_length = details->size;
  }

  return ctx->missing_info > 0;
}

#endif
