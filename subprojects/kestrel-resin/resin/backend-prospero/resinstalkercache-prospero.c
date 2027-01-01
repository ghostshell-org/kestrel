/*
 * Copyright (C) 2026 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#include "resinstalkercache-priv.h"

#include "resinmodule-prospero.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/utsname.h>

#define RESIN_MODULE_DIGEST_INITIAL G_GUINT64_CONSTANT (0xcbf29ce484222325)
#define RESIN_MODULE_DIGEST_PRIME   G_GUINT64_CONSTANT (0x100000001b3)
#define RESIN_MODULE_IDENTITY_TAG G_GUINT64_CONSTANT (0x787270732d6d7567)

typedef struct _ResinModuleWalk ResinModuleWalk;
typedef struct _ResinModuleIdentity ResinModuleIdentity;

struct _ResinStalkerCacheModuleTracker
{
  gsize page_size;

  guint module_count;
  guint64 module_digest;
};

struct _ResinModuleWalk
{
  gsize page_size;
  ResinFoundStalkerCacheModuleFunc func;
  gpointer user_data;

  guint count;
  guint64 digest;
};

struct _ResinModuleIdentity
{
  guint64 tag;
  guint8 fingerprint[24];
  ResinStalkerCacheSegment segments[RESIN_PROSPERO_MAX_MODULE_SEGMENTS];
};

static void resin_stalker_cache_module_tracker_measure (
    ResinStalkerCacheModuleTracker * self, guint * count, guint64 * digest);
static gboolean resin_measure_module (int handle,
    const ResinProsperoModuleInfo * info, gpointer user_data);
static gboolean resin_emit_module (int handle,
    const ResinProsperoModuleInfo * info, gpointer user_data);
static void resin_module_walk_mix (ResinModuleWalk * self, int handle,
    const ResinProsperoModuleInfo * info);
static void resin_describe_module (const ResinProsperoModuleInfo * info,
    gsize page_size, guint8 * id, ResinStalkerCacheSegment * segments,
    ResinStalkerCacheModule * module);
static int resin_compare_segments (const void * a, const void * b);
static gboolean resin_fingerprint_is_present (const guint8 * fingerprint,
    gsize size);

G_GNUC_INTERNAL extern const guint8 __image_start[];
G_GNUC_INTERNAL extern const guint8 __eh_frame_hdr_start[];
G_GNUC_INTERNAL extern const guint8 __image_end[];

ResinStalkerCacheModuleTracker *
_resin_stalker_cache_module_tracker_new (void)
{
  ResinStalkerCacheModuleTracker * self;

  self = g_new0 (ResinStalkerCacheModuleTracker, 1);
  self->page_size = resin_query_page_size ();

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
  guint count;
  guint64 digest;

  resin_stalker_cache_module_tracker_measure (self, &count, &digest);

  return count != self->module_count || digest != self->module_digest;
}

gboolean
_resin_stalker_cache_module_tracker_enumerate_modules (
    ResinStalkerCacheModuleTracker * self,
    ResinFoundStalkerCacheModuleFunc func,
    gpointer user_data)
{
  ResinModuleWalk walk;
  guint count_after;
  guint64 digest_after;

  walk.page_size = self->page_size;
  walk.func = func;
  walk.user_data = user_data;
  walk.count = 0;
  walk.digest = RESIN_MODULE_DIGEST_INITIAL;

  _resin_prospero_enumerate_modules (resin_emit_module, &walk);

  resin_stalker_cache_module_tracker_measure (self, &count_after, &digest_after);
  if (count_after != walk.count || digest_after != walk.digest)
    return FALSE;

  self->module_count = walk.count;
  self->module_digest = walk.digest;

  return TRUE;
}

static void
resin_stalker_cache_module_tracker_measure (ResinStalkerCacheModuleTracker * self,
                                          guint * count,
                                          guint64 * digest)
{
  ResinModuleWalk walk;

  walk.count = 0;
  walk.digest = RESIN_MODULE_DIGEST_INITIAL;

  _resin_prospero_enumerate_modules (resin_measure_module, &walk);

  *count = walk.count;
  *digest = walk.digest;
}

static gboolean
resin_measure_module (int handle,
                    const ResinProsperoModuleInfo * info,
                    gpointer user_data)
{
  resin_module_walk_mix (user_data, handle, info);

  return TRUE;
}

static gboolean
resin_emit_module (int handle,
                 const ResinProsperoModuleInfo * info,
                 gpointer user_data)
{
  ResinModuleWalk * walk = user_data;
  guint8 id[RESIN_STALKER_CACHE_UNIT_ID_SIZE];
  ResinStalkerCacheSegment segments[RESIN_PROSPERO_MAX_MODULE_SEGMENTS];
  ResinStalkerCacheModule module;

  resin_describe_module (info, walk->page_size, id, segments, &module);
  if (module.size != 0)
    walk->func (&module, walk->user_data);

  resin_module_walk_mix (walk, handle, info);

  return TRUE;
}

static void
resin_module_walk_mix (ResinModuleWalk * self,
                     int handle,
                     const ResinProsperoModuleInfo * info)
{
  guint32 i;

  self->count++;

  self->digest = (self->digest ^ handle) * RESIN_MODULE_DIGEST_PRIME;
  for (i = 0; i != info->num_segments; i++)
  {
    const ResinProsperoModuleSegment * segment = &info->segments[i];

    self->digest = (self->digest ^ RESIN_ADDRESS (segment->base_address)) *
        RESIN_MODULE_DIGEST_PRIME;
    self->digest = (self->digest ^ segment->size) * RESIN_MODULE_DIGEST_PRIME;
  }
}

static void
resin_describe_module (const ResinProsperoModuleInfo * info,
                     gsize page_size,
                     guint8 * id,
                     ResinStalkerCacheSegment * segments,
                     ResinStalkerCacheModule * module)
{
  ResinProsperoModuleSegment sorted[RESIN_PROSPERO_MAX_MODULE_SEGMENTS];
  ResinAddress lowest, highest, page_mask;
  guint32 i;
  guint n;
  ResinStalkerCacheSegment * last;
  ResinModuleIdentity identity;

  memcpy (sorted, info->segments, info->num_segments * sizeof (sorted[0]));
  qsort (sorted, info->num_segments, sizeof (sorted[0]), resin_compare_segments);

  page_mask = ~RESIN_ADDRESS (page_size - 1);

  lowest = G_MAXUINT64;
  highest = 0;
  for (i = 0; i != info->num_segments; i++)
  {
    ResinAddress start = RESIN_ADDRESS (sorted[i].base_address);

    lowest = MIN (lowest, start & page_mask);
    highest = MAX (highest, start + sorted[i].size);
  }

  module->base = lowest;
  module->size = (highest != 0)
      ? ((highest + page_size - 1) & page_mask) - lowest
      : 0;

  n = 0;
  last = NULL;
  for (i = 0; i != info->num_segments; i++)
  {
    ResinAddress start, end;

    start = (RESIN_ADDRESS (sorted[i].base_address) & page_mask) - module->base;
    end = ((RESIN_ADDRESS (sorted[i].base_address) + sorted[i].size +
        page_size - 1) & page_mask) - module->base;

    if (last != NULL && start <= last->offset + last->size)
    {
      last->size = MAX (last->size, end - last->offset);
      continue;
    }

    last = &segments[n++];
    last->offset = start;
    last->size = end - start;
  }

  module->segments = segments;
  module->n_segments = n;

  if (!resin_fingerprint_is_present (info->fingerprint,
      sizeof (info->fingerprint)))
  {
    module->id = NULL;
    return;
  }

  memset (&identity, 0, sizeof (identity));
  identity.tag = RESIN_MODULE_IDENTITY_TAG;
  memcpy (identity.fingerprint, info->fingerprint, sizeof (info->fingerprint));
  memcpy (identity.segments, segments, n * sizeof (segments[0]));

  _resin_stalker_cache_hash_identity (&identity, sizeof (identity), id);

  module->id = id;
}

static int
resin_compare_segments (const void * a,
                      const void * b)
{
  ResinAddress lhs = RESIN_ADDRESS (((const ResinProsperoModuleSegment *) a)->
      base_address);
  ResinAddress rhs = RESIN_ADDRESS (((const ResinProsperoModuleSegment *) b)->
      base_address);

  return (lhs > rhs) - (lhs < rhs);
}

static gboolean
resin_fingerprint_is_present (const guint8 * fingerprint,
                            gsize size)
{
  gsize i;

  for (i = 0; i != size; i++)
  {
    if (fingerprint[i] != 0)
      return TRUE;
  }

  return FALSE;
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
  gsize page_size;
  guint8 id[RESIN_STALKER_CACHE_UNIT_ID_SIZE];
  ResinStalkerCacheSegment whole;
  ResinStalkerCacheModule module;

  page_size = resin_query_page_size ();

  _resin_stalker_cache_hash_identity (__image_start,
      __eh_frame_hdr_start - __image_start, id);

  module.id = id;
  module.base = RESIN_ADDRESS (__image_start);
  module.size = RESIN_ALIGN_SIZE ((gsize) (__image_end - __image_start),
      page_size);
  whole.offset = 0;
  whole.size = module.size;
  module.segments = &whole;
  module.n_segments = 1;

  func (&module, user_data);

  return TRUE;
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
