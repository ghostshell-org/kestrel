/*
 * Copyright (C) 2009-2026 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 * Copyright (C)      2010 Karl Trygve Kalleberg <karltk@boblycat.org>
 * Copyright (C)      2023 Håvard Sørbø <havard@hsorbo.no>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#ifndef __RESIN_STALKER_H__
#define __RESIN_STALKER_H__

#include <capstone.h>
#include <resin/arch-x86/resinx86writer.h>
#include <resin/arch-arm/resinarmwriter.h>
#include <resin/arch-arm/resinthumbwriter.h>
#include <resin/arch-arm64/resinarm64writer.h>
#include <resin/arch-mips/resinmipswriter.h>
#include <resin/resindefs.h>
#include <resin/resineventsink.h>
#include <resin/resinprocess.h>

G_BEGIN_DECLS

#define RESIN_TYPE_STALKER (resin_stalker_get_type ())
G_DECLARE_FINAL_TYPE (ResinStalker, resin_stalker, RESIN, STALKER, GObject)

#define RESIN_TYPE_STALKER_TRANSFORMER (resin_stalker_transformer_get_type ())
G_DECLARE_INTERFACE (ResinStalkerTransformer, resin_stalker_transformer, RESIN,
                     STALKER_TRANSFORMER, GObject)

#define RESIN_TYPE_DEFAULT_STALKER_TRANSFORMER \
    (resin_default_stalker_transformer_get_type ())
G_DECLARE_FINAL_TYPE (ResinDefaultStalkerTransformer,
                      resin_default_stalker_transformer,
                      RESIN, DEFAULT_STALKER_TRANSFORMER,
                      GObject)

#define RESIN_TYPE_CALLBACK_STALKER_TRANSFORMER \
    (resin_callback_stalker_transformer_get_type ())
G_DECLARE_FINAL_TYPE (ResinCallbackStalkerTransformer,
                      resin_callback_stalker_transformer,
                      RESIN, CALLBACK_STALKER_TRANSFORMER,
                      GObject)

#define RESIN_TYPE_STALKER_OBSERVER (resin_stalker_observer_get_type ())
G_DECLARE_INTERFACE (ResinStalkerObserver, resin_stalker_observer, RESIN,
                     STALKER_OBSERVER, GObject)

typedef struct _ResinStalkerIterator ResinStalkerIterator;
typedef struct _ResinStalkerOutput ResinStalkerOutput;
typedef struct _ResinBackpatch ResinBackpatch;
typedef struct _ResinBackpatchInstruction ResinBackpatchInstruction;
typedef void (* ResinStalkerIncrementFunc) (ResinStalkerObserver * self);
typedef void (* ResinStalkerNotifyBackpatchFunc) (ResinStalkerObserver * self,
    const ResinBackpatch * backpatch, gsize size);
typedef void (* ResinStalkerSwitchCallbackFunc) (ResinStalkerObserver * self,
    gpointer from_address, gpointer start_address, gpointer from_insn,
    gpointer * target);
typedef union _ResinStalkerWriter ResinStalkerWriter;
typedef void (* ResinStalkerTransformerCallback) (ResinStalkerIterator * iterator,
    ResinStalkerOutput * output, gpointer user_data);
typedef void (* ResinStalkerCallout) (ResinCpuContext * cpu_context,
    gpointer user_data);
typedef struct _ResinStalkerCacheRegion ResinStalkerCacheRegion;
typedef struct _ResinStalkerCachedBlock ResinStalkerCachedBlock;
typedef guint ResinStalkerUserDataUse;
typedef guint ResinStalkerRestoreResult;
typedef void (* ResinStalkerRestoreBlocksFunc) (
    const ResinStalkerCachedBlock * available_blocks, guint n_blocks,
    const ResinStalkerCachedBlock * requested_block,
    ResinStalkerRestoreResult * results, gpointer user_data);

typedef guint ResinProbeId;
typedef struct _ResinCallDetails ResinCallDetails;
typedef void (* ResinCallProbeCallback) (ResinCallDetails * details,
    gpointer user_data);
typedef void (* ResinStalkerRunOnThreadFunc) (const ResinCpuContext * cpu_context,
    gpointer user_data);

struct _ResinStalkerTransformerInterface
{
  GTypeInterface parent;

  void (* transform_block) (ResinStalkerTransformer * self,
      ResinStalkerIterator * iterator, ResinStalkerOutput * output);

  gpointer (* get_user_data) (ResinStalkerTransformer * self,
      ResinThreadId thread_id);
  const ResinMemoryRange * (* get_exclusions) (ResinStalkerTransformer * self,
      ResinThreadId thread_id, guint * n_exclusions);

  const gchar * (* get_cache_key) (ResinStalkerTransformer * self);
  const ResinStalkerCacheRegion * (* get_cache_regions) (
      ResinStalkerTransformer * self, guint * n_regions);
  ResinStalkerUserDataUse (* get_user_data_use) (ResinStalkerTransformer * self);
  void (* restore_blocks) (ResinStalkerTransformer * self,
      const ResinStalkerCachedBlock * available_blocks, guint n_blocks,
      const ResinStalkerCachedBlock * requested_block,
      ResinStalkerRestoreResult * results);
};

struct _ResinStalkerObserverInterface
{
  GTypeInterface parent;

  /* Common */
  ResinStalkerIncrementFunc increment_total;

  ResinStalkerIncrementFunc increment_call_imm;
  ResinStalkerIncrementFunc increment_call_reg;

  /* x86 only */
  ResinStalkerIncrementFunc increment_call_mem;

  /* Arm64 only */
  ResinStalkerIncrementFunc increment_excluded_call_reg;

  /* x86 only */
  ResinStalkerIncrementFunc increment_ret_slow_path;

  /* Arm64 only */
  ResinStalkerIncrementFunc increment_ret;

  /* Common */
  ResinStalkerIncrementFunc increment_post_call_invoke;
  ResinStalkerIncrementFunc increment_excluded_call_imm;

  /* Common */
  ResinStalkerIncrementFunc increment_jmp_imm;
  ResinStalkerIncrementFunc increment_jmp_reg;

  /* x86 only */
  ResinStalkerIncrementFunc increment_jmp_mem;
  ResinStalkerIncrementFunc increment_jmp_cond_imm;
  ResinStalkerIncrementFunc increment_jmp_cond_mem;
  ResinStalkerIncrementFunc increment_jmp_cond_reg;
  ResinStalkerIncrementFunc increment_jmp_cond_jcxz;

  /* Arm64 only */
  ResinStalkerIncrementFunc increment_jmp_cond_cc;
  ResinStalkerIncrementFunc increment_jmp_cond_cbz;
  ResinStalkerIncrementFunc increment_jmp_cond_cbnz;
  ResinStalkerIncrementFunc increment_jmp_cond_tbz;
  ResinStalkerIncrementFunc increment_jmp_cond_tbnz;

  /* Common */
  ResinStalkerIncrementFunc increment_jmp_continuation;

  /* x86 only */
  ResinStalkerIncrementFunc increment_sysenter_slow_path;

  ResinStalkerNotifyBackpatchFunc notify_backpatch;

  ResinStalkerSwitchCallbackFunc switch_callback;
};

union _ResinStalkerWriter
{
  gpointer instance;
  ResinX86Writer * x86;
  ResinArmWriter * arm;
  ResinThumbWriter * thumb;
  ResinArm64Writer * arm64;
  ResinMipsWriter * mips;
};

struct _ResinStalkerOutput
{
  ResinStalkerWriter writer;
  ResinInstructionEncoding encoding;
};

struct _ResinStalkerCacheRegion
{
  const gchar * name;
  ResinMemoryRange range;
};

struct _ResinStalkerCachedBlock
{
  gconstpointer real_start;
  gsize real_size;
  gpointer code_start;
  gsize code_size;
  gconstpointer cache_data;
  gsize cache_data_size;
};

enum _ResinStalkerUserDataUse
{
  RESIN_STALKER_USER_DATA_EMBEDDED,
  RESIN_STALKER_USER_DATA_INDIRECT,
};

enum _ResinStalkerRestoreResult
{
  RESIN_STALKER_RESTORE_ACCEPTED,
  RESIN_STALKER_RESTORE_REJECTED,
  RESIN_STALKER_RESTORE_DEFERRED,
};

struct _ResinCallDetails
{
  gpointer target_address;
  gpointer return_address;
  gpointer stack_data;
  ResinCpuContext * cpu_context;
};

RESIN_API gboolean resin_stalker_is_supported (void);

RESIN_API ResinStalker * resin_stalker_new (void);

RESIN_API void resin_stalker_exclude (ResinStalker * self,
    const ResinMemoryRange * range);

RESIN_API gint resin_stalker_get_trust_threshold (ResinStalker * self);
RESIN_API void resin_stalker_set_trust_threshold (ResinStalker * self,
    gint trust_threshold);

RESIN_API const gchar * resin_stalker_get_cache_dir (ResinStalker * self);
RESIN_API gboolean resin_stalker_set_cache_dir (ResinStalker * self,
    const gchar * path, GError ** error);
RESIN_API gboolean resin_stalker_check_cache_support (ResinStalker * self,
    GError ** error);

RESIN_API void resin_stalker_flush (ResinStalker * self);
RESIN_API void resin_stalker_stop (ResinStalker * self);
RESIN_API gboolean resin_stalker_garbage_collect (ResinStalker * self);

RESIN_API void resin_stalker_follow_me (ResinStalker * self,
    ResinStalkerTransformer * transformer, ResinEventSink * sink);
RESIN_API void resin_stalker_unfollow_me (ResinStalker * self);
RESIN_API gboolean resin_stalker_is_following_me (ResinStalker * self);

RESIN_API void resin_stalker_follow (ResinStalker * self, ResinThreadId thread_id,
    ResinStalkerTransformer * transformer, ResinEventSink * sink);
RESIN_API void resin_stalker_unfollow (ResinStalker * self, ResinThreadId thread_id);

RESIN_API void resin_stalker_activate (ResinStalker * self, gconstpointer target);
RESIN_API void resin_stalker_deactivate (ResinStalker * self);

RESIN_API void resin_stalker_set_observer (ResinStalker * self,
    ResinStalkerObserver * observer);

RESIN_API void resin_stalker_prefetch (ResinStalker * self, gconstpointer address,
    gint recycle_count);
RESIN_API void resin_stalker_prefetch_backpatch (ResinStalker * self,
    const ResinBackpatch * notification);
RESIN_API void resin_stalker_recompile (ResinStalker * self, gconstpointer address);

RESIN_API gpointer resin_stalker_backpatch_get_from (
    const ResinBackpatch * backpatch);
RESIN_API gpointer resin_stalker_backpatch_get_to (
    const ResinBackpatch * backpatch);

RESIN_API void resin_stalker_invalidate (ResinStalker * self, gconstpointer address);
RESIN_API void resin_stalker_invalidate_for_thread (ResinStalker * self,
    ResinThreadId thread_id, gconstpointer address);

RESIN_API ResinProbeId resin_stalker_add_call_probe (ResinStalker * self,
    gpointer target_address, ResinCallProbeCallback callback, gpointer data,
    GDestroyNotify notify);
RESIN_API void resin_stalker_remove_call_probe (ResinStalker * self,
    ResinProbeId id);

RESIN_API gboolean resin_stalker_run_on_thread (ResinStalker * self,
    ResinThreadId thread_id, ResinStalkerRunOnThreadFunc func, gpointer data,
    GDestroyNotify data_destroy);
RESIN_API gboolean resin_stalker_run_on_thread_sync (ResinStalker * self,
    ResinThreadId thread_id, ResinStalkerRunOnThreadFunc func, gpointer data);

RESIN_API ResinStalkerTransformer * resin_stalker_transformer_make_default (void);
RESIN_API ResinStalkerTransformer * resin_stalker_transformer_make_from_callback (
    ResinStalkerTransformerCallback callback, gpointer data,
    GDestroyNotify data_destroy);
RESIN_API ResinStalkerTransformer * resin_stalker_transformer_make_excluding (
    ResinStalkerTransformer * transformer, const ResinMemoryRange * ranges,
    guint n_ranges);
RESIN_API ResinStalkerTransformer * resin_stalker_transformer_make_cacheable (
    ResinStalkerTransformer * transformer, const gchar * cache_key,
    const ResinStalkerCacheRegion * regions, guint n_regions,
    ResinStalkerUserDataUse user_data_use, ResinStalkerRestoreBlocksFunc restore,
    gpointer data, GDestroyNotify data_destroy);

RESIN_API void resin_stalker_transformer_transform_block (
    ResinStalkerTransformer * self, ResinStalkerIterator * iterator,
    ResinStalkerOutput * output);
RESIN_API const gchar * resin_stalker_transformer_get_cache_key (
    ResinStalkerTransformer * self);

RESIN_API gboolean resin_stalker_iterator_next (ResinStalkerIterator * self,
    const cs_insn ** insn);
RESIN_API void resin_stalker_iterator_keep (ResinStalkerIterator * self);
RESIN_API ResinMemoryAccess resin_stalker_iterator_get_memory_access (
    ResinStalkerIterator * self);
RESIN_API void resin_stalker_iterator_put_callout (ResinStalkerIterator * self,
    ResinStalkerCallout callout, gpointer data, GDestroyNotify data_destroy);
RESIN_API void resin_stalker_iterator_put_chaining_jump (
    ResinStalkerIterator * self, gconstpointer target);
RESIN_API void resin_stalker_iterator_put_chaining_return (
    ResinStalkerIterator * self);
RESIN_API csh resin_stalker_iterator_get_capstone (ResinStalkerIterator * self);
RESIN_API ResinCpuReg resin_stalker_iterator_get_user_data_reg (
    ResinStalkerIterator * self);
RESIN_API void resin_stalker_iterator_release_user_data_reg (
    ResinStalkerIterator * self);
RESIN_API void resin_stalker_iterator_set_cache_data (ResinStalkerIterator * self,
    gconstpointer data, gsize size);
RESIN_API void resin_stalker_iterator_mark_uncacheable (ResinStalkerIterator * self);

#define RESIN_DECLARE_OBSERVER_INCREMENT(name) \
    RESIN_API void resin_stalker_observer_increment_##name ( \
        ResinStalkerObserver * observer);

RESIN_DECLARE_OBSERVER_INCREMENT (total)

RESIN_DECLARE_OBSERVER_INCREMENT (call_imm)
RESIN_DECLARE_OBSERVER_INCREMENT (call_reg)

RESIN_DECLARE_OBSERVER_INCREMENT (call_mem)

RESIN_DECLARE_OBSERVER_INCREMENT (excluded_call_reg)

RESIN_DECLARE_OBSERVER_INCREMENT (ret_slow_path)

RESIN_DECLARE_OBSERVER_INCREMENT (ret)

RESIN_DECLARE_OBSERVER_INCREMENT (post_call_invoke)
RESIN_DECLARE_OBSERVER_INCREMENT (excluded_call_imm)

RESIN_DECLARE_OBSERVER_INCREMENT (jmp_imm)
RESIN_DECLARE_OBSERVER_INCREMENT (jmp_reg)

RESIN_DECLARE_OBSERVER_INCREMENT (jmp_mem)
RESIN_DECLARE_OBSERVER_INCREMENT (jmp_cond_imm)
RESIN_DECLARE_OBSERVER_INCREMENT (jmp_cond_mem)
RESIN_DECLARE_OBSERVER_INCREMENT (jmp_cond_reg)
RESIN_DECLARE_OBSERVER_INCREMENT (jmp_cond_jcxz)

RESIN_DECLARE_OBSERVER_INCREMENT (jmp_cond_cc)
RESIN_DECLARE_OBSERVER_INCREMENT (jmp_cond_cbz)
RESIN_DECLARE_OBSERVER_INCREMENT (jmp_cond_cbnz)
RESIN_DECLARE_OBSERVER_INCREMENT (jmp_cond_tbz)
RESIN_DECLARE_OBSERVER_INCREMENT (jmp_cond_tbnz)

RESIN_DECLARE_OBSERVER_INCREMENT (jmp_continuation)

RESIN_DECLARE_OBSERVER_INCREMENT (sysenter_slow_path)

RESIN_API void resin_stalker_observer_notify_backpatch (
    ResinStalkerObserver * observer, const ResinBackpatch * backpatch, gsize size);

RESIN_API void resin_stalker_observer_switch_callback (
    ResinStalkerObserver * observer, gpointer from_address,
    gpointer start_address, gpointer from_insn, gpointer * target);

G_END_DECLS

#endif
