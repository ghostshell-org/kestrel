/*
 * Copyright (C) 2026 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#include "resinstalkercache-priv.h"

#include "resin/resindarwin.h"

#include <stdio.h>
#include <string.h>
#include <mach-o/dyld_images.h>
#include <mach-o/loader.h>
#include <sys/sysctl.h>

struct _ResinStalkerCacheModuleTracker
{
  const struct dyld_all_image_infos * image_infos;
  guint32 image_count;

  guint8 shared_cache_id[RESIN_STALKER_CACHE_UNIT_ID_SIZE];
  ResinAddress shared_cache_base;
  gsize shared_cache_size;
};

static void resin_stalker_cache_module_tracker_add_image (
    ResinStalkerCacheModuleTracker * self, const struct mach_header_64 * header,
    ResinFoundStalkerCacheModuleFunc func, gpointer user_data);
static gboolean resin_describe_image (const struct mach_header_64 * header,
    ResinStalkerCacheSegment * whole, ResinStalkerCacheModule * module);

extern const struct mach_header_64 __dso_handle;

ResinStalkerCacheModuleTracker *
_resin_stalker_cache_module_tracker_new (void)
{
  ResinStalkerCacheModuleTracker * self;
  ResinDarwinAllImageInfos infos;

  self = g_new0 (ResinStalkerCacheModuleTracker, 1);

  if (resin_darwin_query_all_image_infos (mach_task_self (), &infos, NULL))
  {
    self->image_infos = GSIZE_TO_POINTER (infos.dyld_all_image_infos_address);

    memcpy (self->shared_cache_id, infos.shared_cache_uuid,
        sizeof (self->shared_cache_id));
    self->shared_cache_base = infos.shared_cache_base_address;
  }

  return self;
}

void
_resin_stalker_cache_module_tracker_free (ResinStalkerCacheModuleTracker * self)
{
  g_free (self);
}

gboolean
_resin_stalker_cache_module_tracker_has_changed (
    ResinStalkerCacheModuleTracker * self)
{
  return self->image_infos != NULL &&
      self->image_infos->infoArrayCount != self->image_count;
}

gboolean
_resin_stalker_cache_module_tracker_enumerate_modules (
    ResinStalkerCacheModuleTracker * self,
    ResinFoundStalkerCacheModuleFunc func,
    gpointer user_data)
{
  const struct dyld_image_info * images;
  guint32 count, i;

  if (self->image_infos == NULL)
    return FALSE;

  images = self->image_infos->infoArray;
  count = self->image_infos->infoArrayCount;
  if (images == NULL)
    return FALSE;

  for (i = 0; i != count; i++)
  {
    resin_stalker_cache_module_tracker_add_image (self,
        (const struct mach_header_64 *) images[i].imageLoadAddress, func,
        user_data);
  }

  resin_stalker_cache_module_tracker_add_image (self,
      (const struct mach_header_64 *) self->image_infos->dyldImageLoadAddress,
      func, user_data);

  if (self->shared_cache_base != 0)
  {
    ResinStalkerCacheModule shared_cache;
    ResinStalkerCacheSegment whole;

    shared_cache.id = self->shared_cache_id;
    shared_cache.base = self->shared_cache_base;
    shared_cache.size = self->shared_cache_size;
    whole.offset = 0;
    whole.size = shared_cache.size;
    shared_cache.segments = &whole;
    shared_cache.n_segments = 1;

    func (&shared_cache, user_data);
  }

  self->image_count = count;

  return TRUE;
}

static void
resin_stalker_cache_module_tracker_add_image (
    ResinStalkerCacheModuleTracker * self,
    const struct mach_header_64 * header,
    ResinFoundStalkerCacheModuleFunc func,
    gpointer user_data)
{
  ResinStalkerCacheModule module;
  ResinStalkerCacheSegment whole;

  if (!resin_describe_image (header, &whole, &module))
    return;

  if ((header->flags & MH_DYLIB_IN_CACHE) != 0)
  {
    if (self->shared_cache_base != 0 &&
        module.base >= self->shared_cache_base)
    {
      self->shared_cache_size = MAX (self->shared_cache_size,
          module.base + module.size - self->shared_cache_base);
    }
    return;
  }

  func (&module, user_data);
}

static gboolean
resin_describe_image (const struct mach_header_64 * header,
                    ResinStalkerCacheSegment * whole,
                    ResinStalkerCacheModule * module)
{
  const guint8 * command;
  guint32 i;
  const guint8 * id = NULL;
  ResinAddress text_vmaddr = 0;
  gboolean have_text = FALSE;
  ResinAddress end_vmaddr = 0;

  command = (const guint8 *) (header + 1);
  for (i = 0; i != header->ncmds; i++)
  {
    const struct load_command * lc = (const struct load_command *) command;

    if (lc->cmd == LC_UUID)
    {
      id = ((const struct uuid_command *) lc)->uuid;
    }
    else if (lc->cmd == LC_SEGMENT_64)
    {
      const struct segment_command_64 * segment =
          (const struct segment_command_64 *) lc;

      if (segment->initprot != 0 || segment->maxprot != 0)
      {
        if (strcmp (segment->segname, "__TEXT") == 0)
        {
          text_vmaddr = segment->vmaddr;
          have_text = TRUE;
        }

        end_vmaddr = MAX (end_vmaddr, segment->vmaddr + segment->vmsize);
      }
    }

    command += lc->cmdsize;
  }

  if (!have_text)
    return FALSE;

  module->id = id;
  module->base = RESIN_ADDRESS (header);
  module->size = end_vmaddr - text_vmaddr;
  whole->offset = 0;
  whole->size = module->size;
  module->segments = whole;
  module->n_segments = 1;

  return TRUE;
}

gboolean
_resin_stalker_cache_module_tracker_identify_module (
    ResinStalkerCacheModuleTracker * self,
    ResinAddress base,
    guint8 * id)
{
  return FALSE;
}

gboolean
_resin_stalker_cache_describe_own_module (ResinFoundStalkerCacheModuleFunc func,
                                        gpointer user_data)
{
  ResinStalkerCacheModule module;
  ResinStalkerCacheSegment whole;

  resin_describe_image (&__dso_handle, &whole, &module);
  if (module.id == NULL)
    return FALSE;

  func (&module, user_data);

  return TRUE;
}

void
_resin_stalker_cache_query_target (ResinStalkerCacheTarget * target)
{
  gchar version[32] = { 0, };
  size_t size;
  guint major, minor, patch;

  size = sizeof (version) - 1;
  sysctlbyname ("kern.osproductversion", version, &size, NULL, 0);

  major = 0;
  minor = 0;
  patch = 0;
  sscanf (version, "%u.%u.%u", &major, &minor, &patch);

  target->os = resin_process_get_native_os ();
  target->os_version = (major << 16) | ((minor & 0xff) << 8) | (patch & 0xff);
  target->page_size = resin_query_page_size ();
}

gboolean
_resin_stalker_cache_runs_translated (void)
{
  int translated = 0;
  size_t size = sizeof (translated);

  if (sysctlbyname ("sysctl.proc_translated", &translated, &size, NULL, 0) != 0)
    return FALSE;

  return translated != 0;
}
