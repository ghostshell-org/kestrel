/*
 * Copyright (C) 2026 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#include "resinstalkerbackend-priv.h"

#include "resinmemory.h"
#ifdef RESIN_HAVE_SEGMENT_BASE_CELLS
# include "resinprocess.h"
#endif

#ifdef HAVE_WINDOWS
# include <windows.h>
#endif
#if defined (HAVE_DARWIN) || defined (HAVE_LINUX) || defined (HAVE_QNX)
# include <pthread.h>
#endif
#ifdef HAVE_QNX
# include <limits.h>
# include <sys/syspage.h>
#endif
#ifdef RESIN_HAVE_SEGMENT_BASE_CELLS
# include <string.h>
# include <machine/sysarch.h>
#endif

#if defined (RESIN_HAVE_THREAD_AGNOSTIC_CODE) && defined (G_OS_NONE)
# define RESIN_HAVE_DESCRIBED_THREAD_CELLS 1
#elif defined (RESIN_HAVE_THREAD_AGNOSTIC_CODE) && \
    defined (HAVE_FREEBSD) && !defined (RESIN_HAVE_SEGMENT_BASE_CELLS)
# define RESIN_HAVE_RESERVED_THREAD_CELLS 1
#elif defined (RESIN_HAVE_THREAD_AGNOSTIC_CODE) && \
    !defined (RESIN_HAVE_SEGMENT_BASE_CELLS)
# define RESIN_HAVE_TLS_KEY_CELLS 1
#endif

#ifdef RESIN_HAVE_RESERVED_THREAD_CELLS
# include "backend-freebsd/resinfreebsd-priv.h"
#endif
#ifdef RESIN_HAVE_DESCRIBED_THREAD_CELLS
# include "resin/resinbarebone.h"
# ifdef HAVE_ARM
#  include "resinarmwriter.h"
# endif
# ifdef HAVE_ARM64
#  include "resinarm64writer.h"
# endif
#endif

#if defined (HAVE_WINDOWS)
# define RESIN_PREFERRED_EXEC_CTX_KEY  63
# define RESIN_EXEC_CTX_KEY_LIMIT      TLS_MINIMUM_AVAILABLE
# if GLIB_SIZEOF_VOID_P == 8
#  define RESIN_TEB_TLS_SLOTS_OFFSET   0x1480
# else
#  define RESIN_TEB_TLS_SLOTS_OFFSET   0xe10
# endif
#elif defined (HAVE_DARWIN)
# define RESIN_PREFERRED_EXEC_CTX_KEY  700
# define RESIN_EXEC_CTX_KEY_LIMIT      G_MAXUINT
#elif defined (HAVE_GLIBC)
# define RESIN_PREFERRED_EXEC_CTX_KEY  31
# define RESIN_EXEC_CTX_KEY_LIMIT      32
#elif defined (HAVE_ANDROID)
# define RESIN_PREFERRED_EXEC_CTX_KEY  128
# define RESIN_EXEC_CTX_KEY_LIMIT      G_MAXUINT
#elif defined (HAVE_QNX)
# define RESIN_PREFERRED_EXEC_CTX_KEY  31
# define RESIN_EXEC_CTX_KEY_LIMIT      32
# define RESIN_LAST_TLS_KEY            (PTHREAD_KEYS_MAX - 1)
#endif
#if defined (RESIN_HAVE_THREAD_AGNOSTIC_CODE) && \
    (defined (HAVE_GLIBC) || defined (HAVE_ANDROID))
# define RESIN_HAVE_TLS_KEY_SEARCH 1
#endif
#if defined (RESIN_HAVE_TLS_KEY_CELLS) && defined (HAVE_QNX)
# define RESIN_HAVE_PINNED_TLS_KEY_ARRAYS 1
#endif
#ifdef HAVE_ANDROID
# define RESIN_TLS_KEY_INDEX(k)        ((guint) ((k) & 0x7fffffff))
#else
# define RESIN_TLS_KEY_INDEX(k)        ((guint) (k))
#endif
#ifdef RESIN_HAVE_TLS_KEY_SEARCH
# define RESIN_TLS_SEARCH_SIZE         4096
# define RESIN_TLS_KEY_SENTINEL \
    ((gsize) G_GUINT64_CONSTANT (0x5e17e1a1c0de0001))
# define RESIN_TLS_HELPER_KEY_SENTINEL \
    ((gsize) G_GUINT64_CONSTANT (0x5e17e1a1c0de0002))
#endif

#ifdef RESIN_HAVE_SEGMENT_BASE_CELLS
typedef struct _ResinSegmentChunk ResinSegmentChunk;
typedef struct _ResinSegmentBlock ResinSegmentBlock;

struct _ResinSegmentBlock
{
  ResinSegmentBlock * self;
  ResinThreadId owner;
  gpointer cells[RESIN_EXEC_CTX_SLOT_MAX_CELLS];
};

struct _ResinSegmentChunk
{
  ResinSegmentChunk * next;
  guint n_blocks;
  ResinSegmentBlock blocks[1];
};
#endif

#if defined (RESIN_HAVE_DESCRIBED_THREAD_CELLS) && \
    (defined (HAVE_ARM) || defined (HAVE_ARM64))
# define RESIN_HAVE_THREAD_ANCHOR_READER 1
#endif

#ifdef RESIN_HAVE_THREAD_ANCHOR_READER
typedef gsize (* ResinReadThreadAnchorFunc) (void);
#endif

#ifdef RESIN_HAVE_TLS_KEY_SEARCH
typedef struct _ResinTlsKeyData ResinTlsKeyData;

struct _ResinTlsKeyData
{
  gsize sequence;
  gpointer value;
};
#endif

#ifdef RESIN_HAVE_SEGMENT_BASE_CELLS
static gboolean resin_probe_segment_base (void);
#endif
#ifndef RESIN_HAVE_DESCRIBED_THREAD_CELLS
static gboolean resin_thread_cell_claim (ResinThreadCell * self, guint rank);
#endif
#ifdef RESIN_HAVE_SEGMENT_BASE_CELLS
static ResinSegmentBlock * resin_segment_block_obtain (void);
static ResinSegmentBlock * resin_segment_block_take (ResinThreadId owner);
static ResinSegmentBlock * resin_segment_block_find_free (ResinThreadId owner);
static ResinSegmentChunk * resin_segment_chunk_new (void);
static gboolean resin_segment_block_install (ResinSegmentBlock * self);
static gboolean resin_segment_block_is_known (gsize address);
static gboolean resin_get_segment_base (gsize * base);
static gboolean resin_set_segment_base (gsize base);
static gsize resin_read_segment_self (void);
#endif
#ifdef RESIN_HAVE_DESCRIBED_THREAD_CELLS
static const gchar * resin_thread_cell_describe (ResinThreadCell * self,
    guint index);
#endif
#ifdef RESIN_HAVE_THREAD_ANCHOR_READER
static ResinReadThreadAnchorFunc resin_thread_anchor_reader_new (
    const ResinThreadCellLayout * layout);
#endif
#ifdef RESIN_HAVE_RESERVED_THREAD_CELLS
static void resin_thread_cell_place (ResinThreadCell * self, guint rank);
static gpointer * resin_thread_cell_get_location (const ResinThreadCell * self);
#endif
#ifdef RESIN_HAVE_TLS_KEY_CELLS
static void resin_thread_cell_claim_key (ResinThreadCell * self,
    guint preferred_key);
static gboolean resin_try_create_tls_key (ResinTlsKey * key);
static gboolean resin_thread_cell_locate (ResinThreadCell * self);
#endif
#ifdef RESIN_HAVE_PINNED_TLS_KEY_ARRAYS
static gboolean resin_claim_last_tls_key (void);
#endif
#ifdef RESIN_HAVE_TLS_KEY_SEARCH
static gboolean resin_thread_cell_find_layout (ResinThreadCell * self,
    ResinTlsKey helper);
static const guint8 * resin_find_tls_key_value (const guint8 * start,
    gsize size, ResinTlsKey key, ResinTlsKey helper);
static const ResinTlsKeyData * resin_thread_cell_get_data (
    const ResinThreadCell * self);
#endif
#ifdef RESIN_HAVE_DESCRIBED_THREAD_CELLS
static void resin_thread_cell_store (const ResinThreadCell * self,
    gpointer value);
#endif
#ifdef RESIN_HAVE_PINNED_TLS_KEY_ARRAYS
static void resin_pin_tls_key_array (void);
#endif
static gpointer resin_exec_ctx_slot_get_masked_value (const ResinExecCtxSlot * self,
    const ResinThreadCell * cell);

ResinExecCtxSlot _resin_stalker_exec_ctx_slot;

#ifdef RESIN_HAVE_SEGMENT_BASE_CELLS
G_LOCK_DEFINE_STATIC (resin_segment_chunks);
static ResinSegmentChunk * resin_segment_chunks;
static ResinTlsKey resin_segment_block_key;
static gboolean resin_segment_base_usable;
#endif
#ifdef RESIN_HAVE_DESCRIBED_THREAD_CELLS
static const ResinBareboneThreadWords * resin_thread_words;
#endif
#ifdef RESIN_HAVE_THREAD_ANCHOR_READER
static ResinReadThreadAnchorFunc resin_read_thread_anchor;
#endif
#ifdef RESIN_HAVE_RESERVED_THREAD_CELLS
static gboolean resin_thread_cells_reserved;
static gssize resin_thread_cells_offset;
#endif
#ifdef RESIN_HAVE_PINNED_TLS_KEY_ARRAYS
static gboolean resin_last_tls_key_claimed = FALSE;
#endif

void
_resin_exec_ctx_slot_claim (ResinExecCtxSlot * self,
                          guint n_cells)
{
  guint i;

  self->n_cells = n_cells;
  self->has_layout = TRUE;

#ifdef RESIN_HAVE_SEGMENT_BASE_CELLS
  resin_segment_block_key = resin_tls_key_new ();
  resin_segment_base_usable = resin_probe_segment_base ();
#endif
#ifdef RESIN_HAVE_RESERVED_THREAD_CELLS
  resin_thread_cells_reserved = _resin_freebsd_reserve_static_tls (
      _resin_stalker_get_thread_pointer (), n_cells * sizeof (gpointer),
      &resin_thread_cells_offset);
#endif
#ifdef RESIN_HAVE_DESCRIBED_THREAD_CELLS
  resin_thread_words = resin_barebone_query_thread_words (n_cells);
  self->obstacle = NULL;
#endif

  for (i = 0; i != n_cells; i++)
  {
#ifdef RESIN_HAVE_DESCRIBED_THREAD_CELLS
    const gchar * obstacle;

    self->cells[i].key = resin_tls_key_new ();

    obstacle = resin_thread_cell_describe (&self->cells[i], i);
    if (obstacle != NULL)
    {
      self->has_layout = FALSE;
      if (self->obstacle == NULL)
        self->obstacle = obstacle;
    }
#else
    if (!resin_thread_cell_claim (&self->cells[i], n_cells - 1 - i))
      self->has_layout = FALSE;
#endif
  }

#ifdef RESIN_HAVE_THREAD_ANCHOR_READER
  if (self->has_layout)
  {
    resin_read_thread_anchor =
        resin_thread_anchor_reader_new (&self->cells[0].layout);
  }
#endif
}

#ifdef RESIN_HAVE_SEGMENT_BASE_CELLS

static gboolean
resin_probe_segment_base (void)
{
  gsize base;
  ResinSegmentBlock * block;
  gboolean usable;

  if (!resin_get_segment_base (&base) || base != 0)
    return FALSE;

  block = resin_segment_block_obtain ();
  if (block == NULL)
    return FALSE;

  usable = resin_segment_block_install (block);

  resin_set_segment_base (0);

  return usable;
}

#endif

#ifndef RESIN_HAVE_DESCRIBED_THREAD_CELLS

static gboolean
resin_thread_cell_claim (ResinThreadCell * self,
                       guint rank)
{
#if defined (RESIN_HAVE_SEGMENT_BASE_CELLS)
  self->key = resin_tls_key_new ();

  if (!resin_segment_base_usable)
    return FALSE;

  self->layout.thread_pointer_bias = 0;
  self->layout.value_offset = G_STRUCT_OFFSET (ResinSegmentBlock, cells) +
      (rank * sizeof (gpointer));

  return _resin_stalker_can_use_thread_cell (&self->layout);
#elif defined (RESIN_HAVE_RESERVED_THREAD_CELLS)
  self->key = resin_tls_key_new ();

  if (!resin_thread_cells_reserved)
    return FALSE;

  resin_thread_cell_place (self, rank);

  return _resin_stalker_can_use_thread_cell (&self->layout);
#elif defined (RESIN_HAVE_TLS_KEY_CELLS)
  resin_thread_cell_claim_key (self, RESIN_PREFERRED_EXEC_CTX_KEY - rank);

  return RESIN_TLS_KEY_INDEX (self->key) < RESIN_EXEC_CTX_KEY_LIMIT &&
      resin_thread_cell_locate (self) &&
      _resin_stalker_can_use_thread_cell (&self->layout);
#else
  self->key = resin_tls_key_new ();

  return FALSE;
#endif
}

#endif

#ifdef RESIN_HAVE_DESCRIBED_THREAD_CELLS

static const gchar *
resin_thread_cell_describe (ResinThreadCell * self,
                          guint index)
{
  const ResinBareboneThreadWords * words = resin_thread_words;
  ResinThreadCellLayout * layout = &self->layout;
  gint64 offset;
  guint i;

  if (words == NULL)
  {
    return "no thread words were provided through "
        "resin_barebone_query_thread_words()";
  }

  if (words->n_hops > RESIN_THREAD_CELL_MAX_HOPS)
    return "the thread words are more than two hops away";

  offset = words->offsets[index];
  if (offset < G_MININT32 || offset > G_MAXINT32)
    return "the offset of a thread word does not fit in 32 bits";

  layout->thread_pointer_bias = MIN (offset, 0);
  layout->value_offset = MAX (offset, 0);
  layout->anchor = words->anchor;
  layout->n_hops = words->n_hops;
  layout->anchor_value = words->anchor_value;
  layout->anchor_clear_bits = words->anchor_clear_bits;
  for (i = 0; i != words->n_hops; i++)
  {
    const gint64 hop = words->hops[i];

    if (hop < G_MININT32 || hop > G_MAXINT32)
      return "a hop to the thread words does not fit in 32 bits";

    layout->hops[i] = hop;
  }

  return _resin_stalker_explain_unusable_thread_cell (layout);
}

#endif

#ifdef RESIN_HAVE_THREAD_ANCHOR_READER

static ResinReadThreadAnchorFunc
resin_thread_anchor_reader_new (const ResinThreadCellLayout * layout)
{
  gsize page_size;
  gpointer code;
#ifdef HAVE_ARM
  const guint32 r = layout->anchor_value;
  ResinArmWriter cw;
#else
  ResinArm64Writer cw;
#endif

  if (layout->anchor == RESIN_BAREBONE_THREAD_ANCHOR_ADDRESS ||
      layout->anchor == RESIN_BAREBONE_THREAD_ANCHOR_ARM64_REGISTER)
  {
    return NULL;
  }

  page_size = resin_query_page_size ();
  code = resin_memory_allocate (NULL, page_size, page_size, RESIN_PAGE_RW);

#ifdef HAVE_ARM
  resin_arm_writer_init (&cw, code);
  resin_arm_writer_put_mrc (&cw, (r >> 16) & 0xf, (r >> 12) & 0x7, ARM_REG_R0,
      (r >> 8) & 0xf, (r >> 4) & 0xf, r & 0x7);
  resin_arm_writer_put_bx_reg (&cw, ARM_REG_LR);
  resin_arm_writer_flush (&cw);
  resin_arm_writer_clear (&cw);
#else
  resin_arm64_writer_init (&cw, code);
  resin_arm64_writer_put_mrs (&cw, ARM64_REG_X0, layout->anchor_value);
  resin_arm64_writer_put_ret (&cw);
  resin_arm64_writer_flush (&cw);
  resin_arm64_writer_clear (&cw);
#endif

  resin_mprotect (code, page_size, RESIN_PAGE_RX);
  resin_clear_cache (code, page_size);

  return RESIN_POINTER_TO_FUNCPTR (ResinReadThreadAnchorFunc,
      resin_sign_code_pointer (code));
}

#endif

#ifdef RESIN_HAVE_SEGMENT_BASE_CELLS

static ResinSegmentBlock *
resin_segment_block_obtain (void)
{
  ResinSegmentBlock * block;

  block = resin_tls_key_get_value (resin_segment_block_key);
  if (block != NULL)
    return block;

  block = resin_segment_block_take (resin_process_get_current_thread_id ());
  if (block != NULL)
    resin_tls_key_set_value (resin_segment_block_key, block);

  return block;
}

static ResinSegmentBlock *
resin_segment_block_take (ResinThreadId owner)
{
  ResinSegmentBlock * block;

  G_LOCK (resin_segment_chunks);

  block = resin_segment_block_find_free (owner);
  if (block == NULL)
  {
    ResinSegmentChunk * chunk = resin_segment_chunk_new ();

    if (chunk != NULL)
    {
      chunk->next = resin_segment_chunks;
      resin_segment_chunks = chunk;

      block = &chunk->blocks[0];
    }
  }

  if (block != NULL)
  {
    memset (block, 0, sizeof (ResinSegmentBlock));
    block->self = block;
    block->owner = owner;
  }

  G_UNLOCK (resin_segment_chunks);

  return block;
}

static ResinSegmentBlock *
resin_segment_block_find_free (ResinThreadId owner)
{
  ResinSegmentChunk * chunk;
  guint i;

  for (chunk = resin_segment_chunks; chunk != NULL; chunk = chunk->next)
  {
    for (i = 0; i != chunk->n_blocks; i++)
    {
      ResinSegmentBlock * block = &chunk->blocks[i];

      if (block->owner == 0 || block->owner == owner)
        return block;
    }
  }

  for (chunk = resin_segment_chunks; chunk != NULL; chunk = chunk->next)
  {
    for (i = 0; i != chunk->n_blocks; i++)
    {
      ResinSegmentBlock * block = &chunk->blocks[i];

      if (!resin_process_has_thread (block->owner))
        return block;
    }
  }

  return NULL;
}

static ResinSegmentChunk *
resin_segment_chunk_new (void)
{
  ResinSegmentChunk * chunk;
  gsize size;

  size = resin_query_page_size ();

  chunk = resin_memory_allocate (NULL, size, size, RESIN_PAGE_RW);
  if (chunk == NULL)
    return NULL;

  chunk->n_blocks = 1 + ((size - sizeof (ResinSegmentChunk)) /
      sizeof (ResinSegmentBlock));

  return chunk;
}

static gboolean
resin_segment_block_install (ResinSegmentBlock * self)
{
  gsize base;

  if (!resin_set_segment_base (GPOINTER_TO_SIZE (self)))
    return FALSE;

  return resin_read_segment_self () == GPOINTER_TO_SIZE (self) &&
      resin_get_segment_base (&base) &&
      base == GPOINTER_TO_SIZE (self);
}

static gboolean
resin_segment_block_is_known (gsize address)
{
  gboolean known = FALSE;
  ResinSegmentChunk * chunk;

  G_LOCK (resin_segment_chunks);

  for (chunk = resin_segment_chunks;
      chunk != NULL && !known;
      chunk = chunk->next)
  {
    const gsize first = GPOINTER_TO_SIZE (&chunk->blocks[0]);

    known = address >= first &&
        address < first + (chunk->n_blocks * sizeof (ResinSegmentBlock)) &&
        (address - first) % sizeof (ResinSegmentBlock) == 0;
  }

  G_UNLOCK (resin_segment_chunks);

  return known;
}

static gboolean
resin_get_segment_base (gsize * base)
{
  gpointer value;

  if (sysarch (AMD64_GET_GSBASE, &value) != 0)
    return FALSE;

  *base = GPOINTER_TO_SIZE (value);

  return TRUE;
}

static gboolean
resin_set_segment_base (gsize base)
{
  gpointer value = GSIZE_TO_POINTER (base);

  return sysarch (AMD64_SET_GSBASE, &value) == 0;
}

static gsize
resin_read_segment_self (void)
{
  gsize self;

  asm volatile ("movq %%gs:0, %0" : "=r" (self));

  return self;
}

#endif

#ifdef RESIN_HAVE_RESERVED_THREAD_CELLS

static void
resin_thread_cell_place (ResinThreadCell * self,
                       guint rank)
{
  gssize offset;

  offset = resin_thread_cells_offset + (gssize) (rank * sizeof (gpointer));

  self->layout.thread_pointer_bias = MIN (offset, 0);
  self->layout.value_offset = MAX (offset, 0);
}

static gpointer *
resin_thread_cell_get_location (const ResinThreadCell * self)
{
  return (gpointer *) (_resin_stalker_get_thread_pointer () +
      self->layout.thread_pointer_bias + self->layout.value_offset);
}

#endif

#ifdef RESIN_HAVE_TLS_KEY_CELLS

static void
resin_thread_cell_claim_key (ResinThreadCell * self,
                           guint preferred_key)
{
  GArray * skipped;
  ResinTlsKey candidate;
  gboolean claimed;
  guint i;

  skipped = g_array_new (FALSE, FALSE, sizeof (ResinTlsKey));

  while ((claimed = resin_try_create_tls_key (&candidate)) &&
      RESIN_TLS_KEY_INDEX (candidate) < preferred_key)
  {
    g_array_append_val (skipped, candidate);
  }

  if (claimed && RESIN_TLS_KEY_INDEX (candidate) < RESIN_EXEC_CTX_KEY_LIMIT)
  {
    self->key = candidate;
  }
  else if (skipped->len != 0)
  {
    self->key = g_array_index (skipped, ResinTlsKey, skipped->len - 1);
    g_array_set_size (skipped, skipped->len - 1);

    if (claimed)
      resin_tls_key_free (candidate);
  }
  else
  {
    self->key = claimed ? candidate : resin_tls_key_new ();
  }

  for (i = 0; i != skipped->len; i++)
    resin_tls_key_free (g_array_index (skipped, ResinTlsKey, i));
  g_array_free (skipped, TRUE);
}

static gboolean
resin_try_create_tls_key (ResinTlsKey * key)
{
#ifdef HAVE_WINDOWS
  *key = TlsAlloc ();

  return *key != TLS_OUT_OF_INDEXES;
#else
  pthread_key_t candidate;

  if (pthread_key_create (&candidate, NULL) != 0)
    return FALSE;

  *key = candidate;

  return TRUE;
#endif
}

#endif

#if defined (HAVE_WINDOWS)

static gboolean
resin_thread_cell_locate (ResinThreadCell * self)
{
  self->layout.thread_pointer_bias = 0;
  self->layout.value_offset =
      RESIN_TEB_TLS_SLOTS_OFFSET + (self->key * sizeof (gpointer));

  return TRUE;
}

#elif defined (HAVE_DARWIN)

static gboolean
resin_thread_cell_locate (ResinThreadCell * self)
{
  self->layout.thread_pointer_bias = 0;
  self->layout.value_offset = self->key * sizeof (gpointer);

  return TRUE;
}

#elif defined (RESIN_HAVE_TLS_KEY_SEARCH)

static gboolean
resin_thread_cell_locate (ResinThreadCell * self)
{
  gboolean found;
  ResinTlsKey helper;

  if (!resin_try_create_tls_key (&helper))
    return FALSE;

  resin_tls_key_set_value (self->key, GSIZE_TO_POINTER (RESIN_TLS_KEY_SENTINEL));
  resin_tls_key_set_value (helper,
      GSIZE_TO_POINTER (RESIN_TLS_HELPER_KEY_SENTINEL));

  found = resin_thread_cell_find_layout (self, helper);
  if (found)
    self->key_sequence = resin_thread_cell_get_data (self)->sequence;

  resin_tls_key_set_value (helper, NULL);
  resin_tls_key_set_value (self->key, NULL);
  resin_tls_key_free (helper);

  return found;
}

#elif defined (RESIN_HAVE_PINNED_TLS_KEY_ARRAYS)

static gboolean
resin_thread_cell_locate (ResinThreadCell * self)
{
  if (!resin_claim_last_tls_key ())
    return FALSE;

  self->layout.thread_pointer_bias = 0;
  self->layout.value_offset = self->key * sizeof (gpointer);
  self->layout.cpupage = GPOINTER_TO_SIZE (_cpupage_ptr);

  return TRUE;
}

static gboolean
resin_claim_last_tls_key (void)
{
  GArray * skipped;
  ResinTlsKey candidate;
  guint i;

  if (resin_last_tls_key_claimed)
    return TRUE;

  skipped = g_array_new (FALSE, FALSE, sizeof (ResinTlsKey));

  while ((resin_last_tls_key_claimed = resin_try_create_tls_key (&candidate)) &&
      candidate != RESIN_LAST_TLS_KEY)
  {
    g_array_append_val (skipped, candidate);
  }

  for (i = 0; i != skipped->len; i++)
    resin_tls_key_free (g_array_index (skipped, ResinTlsKey, i));
  g_array_free (skipped, TRUE);

  return resin_last_tls_key_claimed;
}

#endif

#if defined (RESIN_HAVE_TLS_KEY_SEARCH) && defined (HAVE_GLIBC)

static gboolean
resin_thread_cell_find_layout (ResinThreadCell * self,
                             ResinTlsKey helper)
{
  const guint8 * thread_pointer, * descriptor, * value;
  gsize size;

  thread_pointer = _resin_stalker_get_thread_pointer ();
  descriptor = (const guint8 *) pthread_self ();
  size = (thread_pointer > descriptor)
      ? thread_pointer - descriptor
      : RESIN_TLS_SEARCH_SIZE;

  value = resin_find_tls_key_value (descriptor, size, self->key, helper);
  if (value == NULL)
    return FALSE;

  self->layout.value_offset =
      RESIN_TLS_KEY_INDEX (self->key) * sizeof (ResinTlsKeyData);
  self->layout.thread_pointer_bias =
      (value - thread_pointer) - (gssize) self->layout.value_offset;

  return TRUE;
}

#elif defined (RESIN_HAVE_TLS_KEY_SEARCH) && defined (HAVE_ANDROID)

static gboolean
resin_thread_cell_find_layout (ResinThreadCell * self,
                             ResinTlsKey helper)
{
  const guint8 * bionic_tls, * value;

  bionic_tls = *((const guint8 * const *) (_resin_stalker_get_thread_pointer () +
      RESIN_STALKER_BIONIC_TLS_SLOT_OFFSET));

  value = resin_find_tls_key_value (bionic_tls, RESIN_TLS_SEARCH_SIZE, self->key,
      helper);
  if (value == NULL)
    return FALSE;

  self->layout.thread_pointer_bias = 0;
  self->layout.value_offset = value - bionic_tls;

  return TRUE;
}

#endif

#ifdef RESIN_HAVE_TLS_KEY_SEARCH

static const guint8 *
resin_find_tls_key_value (const guint8 * start,
                        gsize size,
                        ResinTlsKey key,
                        ResinTlsKey helper)
{
  const guint8 * value = NULL;
  gssize helper_delta;
  guint8 * copy;
  gsize n_bytes_read, offset;

  helper_delta = ((gssize) RESIN_TLS_KEY_INDEX (helper) -
      (gssize) RESIN_TLS_KEY_INDEX (key)) * (gssize) sizeof (ResinTlsKeyData);

  copy = resin_memory_read (start, size, &n_bytes_read);
  if (copy == NULL)
    return NULL;

  for (offset = 0;
      value == NULL && offset + sizeof (gsize) <= n_bytes_read;
      offset += sizeof (gsize))
  {
    gssize helper_offset = offset + helper_delta;

    if (*((gsize *) (copy + offset)) == RESIN_TLS_KEY_SENTINEL &&
        helper_offset >= 0 &&
        helper_offset + sizeof (gsize) <= n_bytes_read &&
        *((gsize *) (copy + helper_offset)) == RESIN_TLS_HELPER_KEY_SENTINEL)
    {
      value = start + offset;
    }
  }

  g_free (copy);

  return value;
}

static const ResinTlsKeyData *
resin_thread_cell_get_data (const ResinThreadCell * self)
{
  const guint8 * thread_pointer, * value;

  thread_pointer = _resin_stalker_get_thread_pointer ();
#if defined (HAVE_GLIBC)
  value = thread_pointer + self->layout.thread_pointer_bias +
      self->layout.value_offset;
#else
  value = *((const guint8 * const *)
      (thread_pointer + RESIN_STALKER_BIONIC_TLS_SLOT_OFFSET)) +
      self->layout.value_offset;
#endif

  return (const ResinTlsKeyData *) (value - G_STRUCT_OFFSET (ResinTlsKeyData,
      value));
}

#endif

void
_resin_exec_ctx_slot_set_value (const ResinExecCtxSlot * self,
                              guint cell,
                              gpointer value)
{
  gpointer masked_value;

  masked_value = (value != NULL)
      ? _resin_stalker_toggle_thread_cell_mask (value)
      : NULL;

#if defined (RESIN_HAVE_SEGMENT_BASE_CELLS)
  if (self->has_layout)
  {
    ResinSegmentBlock * block = resin_tls_key_get_value (resin_segment_block_key);

    if (block != NULL)
    {
      *((gpointer *) ((guint8 *) block +
          self->cells[cell].layout.value_offset)) = masked_value;
    }
  }
#elif defined (RESIN_HAVE_DESCRIBED_THREAD_CELLS)
  if (self->has_layout)
    resin_thread_cell_store (&self->cells[cell], masked_value);
#elif defined (RESIN_HAVE_RESERVED_THREAD_CELLS)
  if (self->has_layout)
    *resin_thread_cell_get_location (&self->cells[cell]) = masked_value;
#elif defined (RESIN_HAVE_PINNED_TLS_KEY_ARRAYS)
  if (self->has_layout)
    resin_pin_tls_key_array ();
#endif
  resin_tls_key_set_value (self->cells[cell].key, masked_value);
}

#ifdef RESIN_HAVE_DESCRIBED_THREAD_CELLS

static void
resin_thread_cell_store (const ResinThreadCell * self,
                       gpointer value)
{
  const ResinThreadCellLayout * layout = &self->layout;
  const gssize offset =
      layout->thread_pointer_bias + (gssize) layout->value_offset;
#ifdef HAVE_I386
  switch (layout->anchor)
  {
    case RESIN_BAREBONE_THREAD_ANCHOR_X86_FS:
      asm volatile ("mov %1, %%fs:(%0)" : : "r" (offset), "r" (value)
          : "memory");
      break;
    case RESIN_BAREBONE_THREAD_ANCHOR_X86_GS:
      asm volatile ("mov %1, %%gs:(%0)" : : "r" (offset), "r" (value)
          : "memory");
      break;
    default:
      *((gpointer *) GSIZE_TO_POINTER (
          (layout->anchor_value & ~layout->anchor_clear_bits) + offset)) =
          value;
      break;
  }
#else
  gsize p;
  guint i;

  switch (layout->anchor)
  {
    case RESIN_BAREBONE_THREAD_ANCHOR_ADDRESS:
      p = layout->anchor_value;
      break;
# ifdef HAVE_ARM64
    case RESIN_BAREBONE_THREAD_ANCHOR_ARM64_REGISTER:
      asm ("mov %0, x18" : "=r" (p));
      break;
# endif
    default:
      p = resin_read_thread_anchor ();
      break;
  }
  p &= ~layout->anchor_clear_bits;
  for (i = 0; i != layout->n_hops; i++)
    p = *((gsize *) GSIZE_TO_POINTER (p + layout->hops[i]));

  *((gpointer *) GSIZE_TO_POINTER (p + offset)) = value;
#endif
}

#endif

#ifdef RESIN_HAVE_PINNED_TLS_KEY_ARRAYS

static void
resin_pin_tls_key_array (void)
{
  resin_tls_key_set_value (RESIN_LAST_TLS_KEY, NULL);
}

#endif

gpointer
_resin_exec_ctx_slot_get_value (const ResinExecCtxSlot * self,
                              guint cell)
{
  gpointer masked_value;

  masked_value = resin_exec_ctx_slot_get_masked_value (self, &self->cells[cell]);
  if (masked_value == NULL)
    return NULL;

  return _resin_stalker_toggle_thread_cell_mask (masked_value);
}

static gpointer
resin_exec_ctx_slot_get_masked_value (const ResinExecCtxSlot * self,
                                    const ResinThreadCell * cell)
{
#ifdef RESIN_HAVE_TLS_KEY_SEARCH
  if (self->has_layout)
  {
    const ResinTlsKeyData * data = resin_thread_cell_get_data (cell);

    return (data->sequence == cell->key_sequence) ? data->value : NULL;
  }
#endif

  return resin_tls_key_get_value (cell->key);
}

#ifdef RESIN_HAVE_SEGMENT_BASE_CELLS

gboolean
_resin_exec_ctx_slot_attach (const ResinExecCtxSlot * self)
{
  gsize base;
  ResinSegmentBlock * block;

  if (!self->has_layout)
    return TRUE;

  if (!resin_get_segment_base (&base))
    return FALSE;

  block = resin_tls_key_get_value (resin_segment_block_key);
  if (block != NULL && base == GPOINTER_TO_SIZE (block))
    return TRUE;

  if (base != 0 && !resin_segment_block_is_known (base))
    return FALSE;

  block = resin_segment_block_obtain ();
  if (block == NULL)
    return FALSE;

  if (resin_segment_block_install (block))
    return TRUE;

  resin_set_segment_base (base);

  return FALSE;
}

gboolean
_resin_exec_ctx_slot_adopt_segment_base (const ResinExecCtxSlot * self,
                                       gsize * base)
{
  if (*base != 0 && !resin_segment_block_is_known (*base))
    return FALSE;

  *base = GPOINTER_TO_SIZE (resin_tls_key_get_value (resin_segment_block_key));

  return TRUE;
}

#endif

#ifdef RESIN_HAVE_DESCRIBED_THREAD_CELLS

gboolean
_resin_exec_ctx_slot_check_layout (const ResinExecCtxSlot * self,
                                 GError ** error)
{
  if (self->has_layout)
    return TRUE;

  g_set_error (error, RESIN_ERROR, RESIN_ERROR_NOT_SUPPORTED,
      "Stalker's code cache is unavailable in this process: %s",
      self->obstacle);
  return FALSE;
}

#endif
