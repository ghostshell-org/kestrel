/*
 * Copyright (C) 2009-2026 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#include "resinstalker.h"

#include "resinstalker-priv.h"

struct _ResinStalker
{
  GObject parent;
};

G_DEFINE_TYPE (ResinStalker, resin_stalker, G_TYPE_OBJECT)

gboolean
resin_stalker_is_supported (void)
{
  return FALSE;
}

static void
resin_stalker_class_init (ResinStalkerClass * klass)
{
}

static void
resin_stalker_init (ResinStalker * self)
{
}

ResinStalker *
resin_stalker_new (void)
{
  return g_object_new (RESIN_TYPE_STALKER, NULL);
}

void
resin_stalker_exclude (ResinStalker * self,
                     const ResinMemoryRange * range)
{
}

gint
resin_stalker_get_trust_threshold (ResinStalker * self)
{
  return -1;
}

void
resin_stalker_set_trust_threshold (ResinStalker * self,
                                 gint trust_threshold)
{
}

const gchar *
resin_stalker_get_cache_dir (ResinStalker * self)
{
  return NULL;
}

gboolean
resin_stalker_set_cache_dir (ResinStalker * self,
                           const gchar * path,
                           GError ** error)
{
  if (path != NULL)
    return resin_stalker_check_cache_support (self, error);

  return TRUE;
}

gboolean
resin_stalker_check_cache_support (ResinStalker * self,
                                 GError ** error)
{
  g_set_error (error, RESIN_ERROR, RESIN_ERROR_NOT_SUPPORTED,
      "Stalker's code cache is not supported on MIPS");
  return FALSE;
}

void
resin_stalker_flush (ResinStalker * self)
{
}

void
resin_stalker_stop (ResinStalker * self)
{
}

gboolean
resin_stalker_garbage_collect (ResinStalker * self)
{
  return FALSE;
}

void
resin_stalker_follow_me (ResinStalker * self,
                       ResinStalkerTransformer * transformer,
                       ResinEventSink * sink)
{
}

void
resin_stalker_unfollow_me (ResinStalker * self)
{
}

gboolean
resin_stalker_is_following_me (ResinStalker * self)
{
  return FALSE;
}

ResinStalkerTransformer *
_resin_stalker_get_current_transformer (void)
{
  return NULL;
}

ResinStalkerTransformer *
_resin_stalker_get_current_store_transformer (void)
{
  return NULL;
}

ResinThreadId
_resin_stalker_iterator_get_thread_id (ResinStalkerIterator * self)
{
  return 0;
}

void
resin_stalker_follow (ResinStalker * self,
                    ResinThreadId thread_id,
                    ResinStalkerTransformer * transformer,
                    ResinEventSink * sink)
{
}

void
resin_stalker_unfollow (ResinStalker * self,
                      ResinThreadId thread_id)
{
}

void
resin_stalker_activate (ResinStalker * self,
                      gconstpointer target)
{
}

void
resin_stalker_deactivate (ResinStalker * self)
{
}

void
resin_stalker_set_observer (ResinStalker * self,
                          ResinStalkerObserver * observer)
{
}

void
resin_stalker_prefetch (ResinStalker * self,
                      gconstpointer address,
                      gint recycle_count)
{
}

void
resin_stalker_prefetch_backpatch (ResinStalker * self,
                                const ResinBackpatch * backpatch)
{
}

void
resin_stalker_recompile (ResinStalker * self,
                       gconstpointer address)
{
}

gpointer
resin_stalker_backpatch_get_from (const ResinBackpatch * backpatch)
{
  return NULL;
}

gpointer
resin_stalker_backpatch_get_to (const ResinBackpatch * backpatch)
{
  return NULL;
}

void
resin_stalker_invalidate (ResinStalker * self,
                        gconstpointer address)
{
}

void
resin_stalker_invalidate_for_thread (ResinStalker * self,
                                   ResinThreadId thread_id,
                                   gconstpointer address)
{
}

ResinProbeId
resin_stalker_add_call_probe (ResinStalker * self,
                            gpointer target_address,
                            ResinCallProbeCallback callback,
                            gpointer data,
                            GDestroyNotify notify)
{
  return 0;
}

void
resin_stalker_remove_call_probe (ResinStalker * self,
                               ResinProbeId id)
{
}

gboolean
_resin_stalker_run_on_thread (ResinStalker * self,
                            ResinThreadId thread_id,
                            ResinStalkerRunOnThreadFunc func,
                            gpointer data)
{
  return FALSE;
}

gboolean
resin_stalker_iterator_next (ResinStalkerIterator * self,
                           const cs_insn ** insn)
{
  return FALSE;
}

void
resin_stalker_iterator_keep (ResinStalkerIterator * self)
{
}

ResinMemoryAccess
resin_stalker_iterator_get_memory_access (ResinStalkerIterator * self)
{
  return RESIN_MEMORY_ACCESS_OPEN;
}

void
resin_stalker_iterator_put_callout (ResinStalkerIterator * self,
                                  ResinStalkerCallout callout,
                                  gpointer data,
                                  GDestroyNotify data_destroy)
{
}

gpointer
_resin_stalker_iterator_reserve_data (ResinStalkerIterator * self,
                                    gsize size)
{
  return NULL;
}

gboolean
_resin_stalker_iterator_note_address (ResinStalkerIterator * self,
                                    gconstpointer * field)
{
  return TRUE;
}

gboolean
_resin_stalker_iterator_find_uncacheable_address (ResinStalkerIterator * self,
                                                ResinAddress * address)
{
  return FALSE;
}

void
resin_stalker_iterator_put_chaining_jump (ResinStalkerIterator * self,
                                        gconstpointer target)
{
}

void
resin_stalker_iterator_put_chaining_return (ResinStalkerIterator * self)
{
}

ResinCpuReg
resin_stalker_iterator_get_user_data_reg (ResinStalkerIterator * self)
{
  g_assert_not_reached ();
  return MIPS_REG_INVALID;
}

void
resin_stalker_iterator_release_user_data_reg (ResinStalkerIterator * self)
{
}

void
resin_stalker_iterator_set_cache_data (ResinStalkerIterator * self,
                                     gconstpointer data,
                                     gsize size)
{
}

void
resin_stalker_iterator_mark_uncacheable (ResinStalkerIterator * self)
{
}

csh
resin_stalker_iterator_get_capstone (ResinStalkerIterator * self)
{
  return 0;
}
