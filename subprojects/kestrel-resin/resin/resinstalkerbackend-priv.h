/*
 * Copyright (C) 2026 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#ifndef __RESIN_STALKER_BACKEND_PRIV_H__
#define __RESIN_STALKER_BACKEND_PRIV_H__

#include "resinstalker-priv.h"
#include "resintls.h"
#include "resinstalkercache-priv.h"

#define RESIN_STALKER_LOCK(o) g_mutex_lock (&(o)->mutex)
#define RESIN_STALKER_UNLOCK(o) g_mutex_unlock (&(o)->mutex)

#define RESIN_EXEC_CTX_SLOT_MAX_CELLS 3
#define RESIN_THREAD_CELL_MAX_HOPS 2

G_BEGIN_DECLS

typedef guint ResinCodeWriteMode;
typedef struct _ResinCodeReference ResinCodeReference;
typedef guint ResinCodeReferenceKind;
typedef struct _ResinCodeReferenceMark ResinCodeReferenceMark;
typedef struct _ResinExecCtx ResinExecCtx;
typedef struct _ResinThreadCellLayout ResinThreadCellLayout;
typedef struct _ResinThreadCell ResinThreadCell;
typedef struct _ResinExecCtxSlot ResinExecCtxSlot;
typedef struct _ResinCodeStore ResinCodeStore;
typedef struct _ResinTailSlot ResinTailSlot;
typedef struct _ResinCodeStoreKey ResinCodeStoreKey;
typedef struct _ResinCodeStoreWriters ResinCodeStoreWriters;
typedef struct _ResinExecBlock ResinExecBlock;
typedef guint ResinExecBlockFlags;
typedef guint ResinFieldWriteMode;
typedef struct _ResinCodeWriteBatch ResinCodeWriteBatch;
typedef struct _ResinCodeSlab ResinCodeSlab;
typedef struct _ResinIcEntry ResinIcEntry;
typedef struct _ResinExcludedCallReturn ResinExcludedCallReturn;
typedef struct _ResinCacheRecipe ResinCacheRecipe;
typedef guint ResinCachedFixupForm;
typedef struct _ResinCacheImageTemplates ResinCacheImageTemplates;

struct _ResinCodeReference
{
  ResinCodeReferenceKind kind;
  ResinCachedFixupForm form;
  ResinAddress field;
  ResinAddress target;
};

struct _ResinCodeReferenceMark
{
  guint code_references;
  guint slow_references;
  guint code_literals;
  guint slow_literals;
};

enum _ResinCodeReferenceKind
{
  RESIN_CODE_REFERENCE_ADDRESS,
  RESIN_CODE_REFERENCE_INTEGER,
  RESIN_CODE_REFERENCE_PC_RELATIVE,
};

struct _ResinThreadCellLayout
{
  gint32 thread_pointer_bias;
  guint32 value_offset;
#ifdef HAVE_QNX
  guint32 cpupage;
#endif
#ifdef G_OS_NONE
  guint32 anchor;
  guint32 n_hops;
  guint64 anchor_value;
  guint64 anchor_clear_bits;
  gint32 hops[RESIN_THREAD_CELL_MAX_HOPS];
#endif
};

struct _ResinThreadCell
{
  ResinTlsKey key;
  ResinThreadCellLayout layout;
#if defined (HAVE_GLIBC) || defined (HAVE_ANDROID)
  gsize key_sequence;
#endif
};

struct _ResinExecCtxSlot
{
  guint n_cells;
  gboolean has_layout;
  ResinThreadCell cells[RESIN_EXEC_CTX_SLOT_MAX_CELLS];
#ifdef G_OS_NONE
  const gchar * obstacle;
#endif
};

G_END_DECLS

#ifdef HAVE_ARM
# define RESIN_STALKER_BIONIC_TLS_SLOT_OFFSET (-4)
#endif
#ifdef HAVE_I386
# include "backend-x86/resinstalker-x86-priv.h"
#endif
#ifdef HAVE_ARM
# include "backend-arm/resinstalker-arm-priv.h"
#endif
#ifdef HAVE_ARM64
# include "backend-arm64/resinstalker-arm64-priv.h"
#endif

G_BEGIN_DECLS

G_GNUC_INTERNAL extern ResinExecCtxSlot _resin_stalker_exec_ctx_slot;

G_GNUC_INTERNAL void _resin_exec_ctx_slot_claim (ResinExecCtxSlot * self,
    guint n_cells);
G_GNUC_INTERNAL void _resin_exec_ctx_slot_set_value (const ResinExecCtxSlot * self,
    guint cell, gpointer value);
G_GNUC_INTERNAL gpointer _resin_exec_ctx_slot_get_value (
    const ResinExecCtxSlot * self, guint cell);
#if defined (RESIN_HAVE_THREAD_AGNOSTIC_CODE) && defined (G_OS_NONE)
G_GNUC_INTERNAL gboolean _resin_exec_ctx_slot_check_layout (
    const ResinExecCtxSlot * self, GError ** error);
#endif
#ifdef RESIN_HAVE_SEGMENT_BASE_CELLS
G_GNUC_INTERNAL gboolean _resin_exec_ctx_slot_attach (
    const ResinExecCtxSlot * self);
G_GNUC_INTERNAL gboolean _resin_exec_ctx_slot_adopt_segment_base (
    const ResinExecCtxSlot * self, gsize * base);
#endif

G_GNUC_INTERNAL void _resin_stalker_thaw (ResinStalker * self, gpointer code,
    gsize size);
G_GNUC_INTERNAL void _resin_stalker_freeze (ResinStalker * self, gpointer code,
    gsize size);
G_GNUC_INTERNAL void _resin_stalker_seal_code (ResinStalker * self, gpointer code,
    gsize size);
G_GNUC_INTERNAL gssize _resin_stalker_alias_code (ResinStalker * self,
    gpointer code, gsize size);
G_GNUC_INTERNAL void _resin_stalker_unalias_code (gpointer code, gsize size,
    gssize writable_delta);

G_GNUC_INTERNAL gsize _resin_stalker_snapshot_space_needed_for (ResinStalker * self,
    gsize real_size);
G_GNUC_INTERNAL gsize _resin_stalker_get_ic_entry_size (ResinStalker * self);
G_GNUC_INTERNAL gboolean _resin_stalker_backpatch_links_blocks (
    const ResinBackpatch * backpatch);
G_GNUC_INTERNAL void _resin_code_store_writers_init (ResinCodeStoreWriters * self,
    ResinStalker * stalker, const ResinCodeStoreKey * key);
G_GNUC_INTERNAL void _resin_code_store_writers_clear (ResinCodeStoreWriters * self);

G_GNUC_INTERNAL void _resin_exec_ctx_compile_new_block (ResinExecCtx * ctx,
    ResinExecBlock * block);
G_GNUC_INTERNAL ResinExecBlock * _resin_exec_ctx_compile_storage_block (
    ResinExecCtx * ctx, ResinExecBlock * block);
G_GNUC_INTERNAL void _resin_exec_block_write_trampoline (ResinExecBlock * block);
G_GNUC_INTERNAL void _resin_exec_block_route_entry (ResinExecBlock * block,
    gconstpointer target, ResinFieldWriteMode mode, ResinCodeWriteBatch * batch);

G_GNUC_INTERNAL guint32 _resin_stalker_encode_jump (ResinAddress field,
    ResinAddress target);
G_GNUC_INTERNAL gboolean _resin_stalker_can_jump (ResinAddress field,
    ResinAddress target);
G_GNUC_INTERNAL gsize _resin_exec_ctx_put_helper (ResinExecCtx * ctx, guint helper,
    ResinCodeSlab * code_slab, gpointer code);
G_GNUC_INTERNAL gsize _resin_exec_ctx_put_far_link_stub (ResinExecCtx * ctx,
    ResinCodeSlab * code_slab, gpointer code, gpointer target);

G_GNUC_INTERNAL gboolean _resin_stalker_is_excluding (ResinStalker * self,
    gconstpointer address);
G_GNUC_INTERNAL gpointer _resin_stalker_resolve_indirect_jump (
    gconstpointer code);

#if defined (HAVE_GLIBC) || defined (HAVE_ANDROID) || \
    (defined (HAVE_FREEBSD) && !defined (HAVE_PROSPERO))
G_GNUC_INTERNAL const guint8 * _resin_stalker_get_thread_pointer (void);
#endif
#if defined (RESIN_HAVE_THREAD_AGNOSTIC_CODE) && defined (G_OS_NONE)
G_GNUC_INTERNAL const gchar * _resin_stalker_explain_unusable_thread_cell (
    const ResinThreadCellLayout * layout);
#elif defined (RESIN_HAVE_THREAD_AGNOSTIC_CODE)
G_GNUC_INTERNAL gboolean _resin_stalker_can_use_thread_cell (
    const ResinThreadCellLayout * layout);
#endif
G_GNUC_INTERNAL gpointer _resin_stalker_toggle_thread_cell_mask (gpointer value);
G_GNUC_INTERNAL ResinAddress _resin_stalker_decode_code_address (
    ResinAddress address, ResinExecBlockFlags * mode);
G_GNUC_INTERNAL ResinAddress _resin_stalker_encode_code_address (
    ResinAddress address, ResinExecBlockFlags mode);

G_GNUC_INTERNAL ResinCpuFeatures _resin_stalker_query_code_features (
    ResinStalker * self);
G_GNUC_INTERNAL ResinAddress _resin_stalker_get_recompile_impl (void);
G_GNUC_INTERNAL gboolean _resin_stalker_has_call_probes_at (ResinStalker * self,
    gconstpointer address);

G_GNUC_INTERNAL void _resin_code_store_writers_init_logs (
    ResinCodeStoreWriters * self);
G_GNUC_INTERNAL void _resin_code_store_writers_clear_logs (
    ResinCodeStoreWriters * self);
G_GNUC_INTERNAL void _resin_code_store_start_logging_references (
    ResinCodeStore * self);
G_GNUC_INTERNAL void _resin_code_store_stop_logging_references (
    ResinCodeStore * self, ResinMetalArray * references);
G_GNUC_INTERNAL void _resin_code_store_peek_references (ResinCodeStore * self,
    ResinMetalArray * references);
G_GNUC_INTERNAL void _resin_code_store_mark_references (ResinCodeStore * self,
    ResinCodeReferenceMark * mark);
G_GNUC_INTERNAL void _resin_code_store_collect_references_since (
    ResinCodeStore * self, const ResinCodeReferenceMark * mark,
    ResinMetalArray * references);
G_GNUC_INTERNAL void _resin_code_store_log_address (ResinCodeStore * self,
    ResinAddress field, ResinAddress target);

G_GNUC_INTERNAL guint _resin_stalker_measure_fixup_form (ResinCachedFixupForm form);
G_GNUC_INTERNAL gboolean _resin_stalker_apply_fixup_form (ResinCachedFixupForm form,
    guint8 * field, ResinAddress field_address, ResinAddress target);
G_GNUC_INTERNAL ResinAddress _resin_stalker_decode_jump (guint32 value,
    ResinAddress field);

G_GNUC_INTERNAL void _resin_exec_ctx_restore_blocks (ResinExecCtx * ctx,
    const ResinStalkerCachedBlock * available_blocks, guint n_blocks,
    const ResinStalkerCachedBlock * requested_block,
    ResinStalkerRestoreResult * results);
G_GNUC_INTERNAL gboolean _resin_exec_ctx_may_link_image (ResinExecCtx * ctx);
G_GNUC_INTERNAL gboolean _resin_exec_block_enters_through (ResinExecBlock * block,
    gconstpointer target);

G_GNUC_INTERNAL void _resin_cache_image_write_templates (
    const ResinCacheRecipe * recipe, ResinCacheImageTemplates * templates);
G_GNUC_INTERNAL void _resin_cache_image_put_late_link_stub (
    const ResinCacheImageTemplates * self, guint8 * code, ResinAddress pc,
    ResinAddress cell, ResinAddress miss_target);
G_GNUC_INTERNAL void _resin_cache_image_put_far_link_stub (
    const ResinCacheImageTemplates * self, guint8 * code, ResinAddress pc,
    ResinAddress literal, ResinExecBlockFlags mode);
G_GNUC_INTERNAL gboolean _resin_cache_image_put_trampoline (
    const ResinCacheImageTemplates * self, guint8 * code, ResinAddress pc,
    ResinAddress literal, ResinAddress helpers, ResinExecBlockFlags mode);

G_END_DECLS

#endif
