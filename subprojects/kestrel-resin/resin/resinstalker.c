/*
 * Copyright (C) 2017-2026 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#include "resinstalker.h"

#include "resinstalker-priv.h"
#ifndef HAVE_MIPS
# include "resincodestore-priv.h"
#endif

#define RESIN_RUN_RETRY_DEADLINE (G_USEC_PER_SEC / 10)
#define RESIN_RUN_RETRY_MIN_ATTEMPTS 100
#define RESIN_RUN_RETRY_SPIN_PERIOD (G_USEC_PER_SEC / 1000)
#define RESIN_RUN_RETRY_SLEEP_INTERVAL (G_USEC_PER_SEC / 1000)

typedef struct _ResinRunOnThreadCtx ResinRunOnThreadCtx;
typedef struct _ResinRunOnThreadSyncCtx ResinRunOnThreadSyncCtx;

struct _ResinRunOnThreadCtx
{
  ResinStalkerRunOnThreadFunc func;
  gpointer data;
  GDestroyNotify data_destroy;
};

struct _ResinRunOnThreadSyncCtx
{
  GMutex mutex;
  GCond cond;
  gboolean done;
  ResinStalkerRunOnThreadFunc func;
  gpointer data;
};

struct _ResinDefaultStalkerTransformer
{
  GObject parent;
};

struct _ResinCallbackStalkerTransformer
{
  GObject parent;

  ResinStalkerTransformerCallback callback;
  gpointer data;
  GDestroyNotify data_destroy;
};

#define RESIN_TYPE_EXCLUDING_STALKER_TRANSFORMER \
    (resin_excluding_stalker_transformer_get_type ())
G_DECLARE_FINAL_TYPE (ResinExcludingStalkerTransformer,
                      resin_excluding_stalker_transformer,
                      RESIN, EXCLUDING_STALKER_TRANSFORMER,
                      GObject)

struct _ResinExcludingStalkerTransformer
{
  GObject parent;

  ResinStalkerTransformer * transformer;
  GArray * exclusions;
};

#define RESIN_TYPE_CACHEABLE_STALKER_TRANSFORMER \
    (resin_cacheable_stalker_transformer_get_type ())
G_DECLARE_FINAL_TYPE (ResinCacheableStalkerTransformer,
                      resin_cacheable_stalker_transformer,
                      RESIN, CACHEABLE_STALKER_TRANSFORMER,
                      GObject)

struct _ResinCacheableStalkerTransformer
{
  GObject parent;

  ResinStalkerTransformer * transformer;
  gchar * cache_key;
  GArray * regions;
  ResinStalkerUserDataUse user_data_use;
  ResinStalkerRestoreBlocksFunc restore;
  gpointer restore_data;
  GDestroyNotify restore_data_destroy;
};

static void resin_do_run_on_thread (const ResinCpuContext * cpu_context,
    gpointer user_data);
static void resin_do_run_on_thread_sync (const ResinCpuContext * cpu_context,
    gpointer user_data);

#ifndef HAVE_MIPS
static gboolean resin_stalker_identify_own_cache_unit (ResinStalker * self,
    GError ** error);
#endif

static void resin_default_stalker_transformer_iface_init (gpointer g_iface,
    gpointer iface_data);
static void resin_default_stalker_transformer_transform_block (
    ResinStalkerTransformer * transformer, ResinStalkerIterator * iterator,
    ResinStalkerOutput * output);
static const gchar * resin_default_stalker_transformer_get_cache_key (
    ResinStalkerTransformer * transformer);

static void resin_callback_stalker_transformer_iface_init (gpointer g_iface,
    gpointer iface_data);
static void resin_callback_stalker_transformer_finalize (GObject * object);
static void resin_callback_stalker_transformer_transform_block (
    ResinStalkerTransformer * transformer, ResinStalkerIterator * iterator,
    ResinStalkerOutput * output);
static gpointer resin_callback_stalker_transformer_get_user_data (
    ResinStalkerTransformer * transformer, ResinThreadId thread_id);

static void resin_excluding_stalker_transformer_iface_init (gpointer g_iface,
    gpointer iface_data);
static void resin_excluding_stalker_transformer_dispose (GObject * object);
static void resin_excluding_stalker_transformer_finalize (GObject * object);
static void resin_excluding_stalker_transformer_transform_block (
    ResinStalkerTransformer * transformer, ResinStalkerIterator * iterator,
    ResinStalkerOutput * output);
static gpointer resin_excluding_stalker_transformer_get_user_data (
    ResinStalkerTransformer * transformer, ResinThreadId thread_id);
static const ResinMemoryRange * resin_excluding_stalker_transformer_get_exclusions (
    ResinStalkerTransformer * transformer, ResinThreadId thread_id,
    guint * n_exclusions);
static const gchar * resin_excluding_stalker_transformer_get_cache_key (
    ResinStalkerTransformer * transformer);
static const ResinStalkerCacheRegion *
    resin_excluding_stalker_transformer_get_cache_regions (
    ResinStalkerTransformer * transformer, guint * n_regions);
static ResinStalkerUserDataUse
    resin_excluding_stalker_transformer_get_user_data_use (
    ResinStalkerTransformer * transformer);
static void resin_excluding_stalker_transformer_restore_blocks (
    ResinStalkerTransformer * transformer,
    const ResinStalkerCachedBlock * available_blocks, guint n_blocks,
    const ResinStalkerCachedBlock * requested_block,
    ResinStalkerRestoreResult * results);

static void resin_cacheable_stalker_transformer_iface_init (gpointer g_iface,
    gpointer iface_data);
static void resin_cacheable_stalker_transformer_dispose (GObject * object);
static void resin_cacheable_stalker_transformer_finalize (GObject * object);
static void resin_cacheable_stalker_transformer_transform_block (
    ResinStalkerTransformer * transformer, ResinStalkerIterator * iterator,
    ResinStalkerOutput * output);
static gpointer resin_cacheable_stalker_transformer_get_user_data (
    ResinStalkerTransformer * transformer, ResinThreadId thread_id);
static const ResinMemoryRange * resin_cacheable_stalker_transformer_get_exclusions (
    ResinStalkerTransformer * transformer, ResinThreadId thread_id,
    guint * n_exclusions);
static const gchar * resin_cacheable_stalker_transformer_get_cache_key (
    ResinStalkerTransformer * transformer);
static const ResinStalkerCacheRegion *
    resin_cacheable_stalker_transformer_get_cache_regions (
    ResinStalkerTransformer * transformer, guint * n_regions);
static ResinStalkerUserDataUse
    resin_cacheable_stalker_transformer_get_user_data_use (
    ResinStalkerTransformer * transformer);
static void resin_cacheable_stalker_transformer_restore_blocks (
    ResinStalkerTransformer * transformer,
    const ResinStalkerCachedBlock * available_blocks, guint n_blocks,
    const ResinStalkerCachedBlock * requested_block,
    ResinStalkerRestoreResult * results);

static void resin_stalker_observer_default_init (
    ResinStalkerObserverInterface * iface);

G_DEFINE_INTERFACE (ResinStalkerTransformer, resin_stalker_transformer,
                    G_TYPE_OBJECT)

G_DEFINE_TYPE_EXTENDED (ResinDefaultStalkerTransformer,
                        resin_default_stalker_transformer,
                        G_TYPE_OBJECT,
                        0,
                        G_IMPLEMENT_INTERFACE (RESIN_TYPE_STALKER_TRANSFORMER,
                            resin_default_stalker_transformer_iface_init))

G_DEFINE_TYPE_EXTENDED (ResinCallbackStalkerTransformer,
                        resin_callback_stalker_transformer,
                        G_TYPE_OBJECT,
                        0,
                        G_IMPLEMENT_INTERFACE (RESIN_TYPE_STALKER_TRANSFORMER,
                            resin_callback_stalker_transformer_iface_init))

G_DEFINE_TYPE_EXTENDED (ResinExcludingStalkerTransformer,
                        resin_excluding_stalker_transformer,
                        G_TYPE_OBJECT,
                        0,
                        G_IMPLEMENT_INTERFACE (RESIN_TYPE_STALKER_TRANSFORMER,
                            resin_excluding_stalker_transformer_iface_init))

G_DEFINE_TYPE_EXTENDED (ResinCacheableStalkerTransformer,
                        resin_cacheable_stalker_transformer,
                        G_TYPE_OBJECT,
                        0,
                        G_IMPLEMENT_INTERFACE (RESIN_TYPE_STALKER_TRANSFORMER,
                            resin_cacheable_stalker_transformer_iface_init))

G_DEFINE_INTERFACE (ResinStalkerObserver, resin_stalker_observer, G_TYPE_OBJECT)

/**
 * ResinStalker:
 *
 * Traces execution by dynamically recompiling code as a thread runs.
 *
 * Stalker follows a thread one basic block at a time, JIT-compiling a shadow
 * copy of each block just before it executes. That shadow copy can be observed
 * and rewritten on the way through, which makes it possible to:
 *
 * - Receive a stream of events — every call, return, block and instruction —
 *   through a [iface@Resin.EventSink].
 * - Inspect and rewrite the instructions of each block through a
 *   [iface@Resin.StalkerTransformer], for instance to insert a
 *   [callback@Resin.StalkerCallout] that runs your own C function with access to
 *   the live register state. For hot paths, emitting instrumentation inline is
 *   much cheaper than a callout — see [method@Resin.StalkerIterator.put_callout].
 *
 * Compiled blocks are cached per thread. On Apple platforms, threads whose
 * transformers have the same cache key (see
 * [func@Resin.StalkerTransformer.make_cacheable]) and whose event masks and
 * exclusions match share one cache, provided that they also have the same user
 * data or their transformers declare %RESIN_STALKER_USER_DATA_INDIRECT; so do
 * threads using the default transformer. Such threads see each other's
 * invalidations, and transformers run once per block for all of them. The trust
 * threshold ([method@Resin.Stalker.set_trust_threshold]) governs how aggressively
 * that cache is reused in the presence of self-modifying code. Ranges of memory
 * can be left to run uninstrumented with [method@Resin.Stalker.exclude], which is
 * also much faster for code you have no interest in.
 *
 * Tracing begins with [method@Resin.Stalker.follow_me] for the calling thread, or
 * [method@Resin.Stalker.follow] for another thread, and ends at the matching
 * unfollow.
 *
 * ## Tracing the current thread
 *
 * ```c
 * static void on_exec (ResinStalkerIterator * iterator,
 *     ResinStalkerOutput * output, gpointer user_data);
 *
 * void
 * trace (void)
 * {
 *   g_autoptr(ResinStalker) stalker = resin_stalker_new ();
 *   ResinStalkerTransformer * transformer =
 *       resin_stalker_transformer_make_from_callback (on_exec, NULL, NULL);
 *
 *   resin_stalker_follow_me (stalker, transformer, NULL);
 *   // ... code to trace runs here ...
 *   resin_stalker_unfollow_me (stalker);
 *
 *   g_object_unref (transformer);
 * }
 *
 * static void
 * on_exec (ResinStalkerIterator * iterator,
 *          ResinStalkerOutput * output,
 *          gpointer user_data)
 * {
 *   const cs_insn * insn;
 *
 *   while (resin_stalker_iterator_next (iterator, &insn))
 *   {
 *     // Inspect insn here, then emit it into the recompiled block.
 *     resin_stalker_iterator_keep (iterator);
 *   }
 * }
 * ```
 */

/**
 * resin_stalker_is_supported:
 *
 * Checks whether Stalker is available on the current architecture and OS.
 *
 * Returns: %TRUE if Stalker is supported
 */

/**
 * resin_stalker_new:
 *
 * Creates a new Stalker.
 *
 * Returns: (transfer full): a new #ResinStalker
 */

/**
 * resin_stalker_exclude:
 * @self: a #ResinStalker
 * @range: the memory range to exclude
 *
 * Marks @range as off-limits: while a followed thread executes inside it, it
 * runs natively instead of being traced, resuming tracing once it returns.
 * Besides skipping code you have no interest in — which is also much faster —
 * this is essential for ranges that must not be instrumented, such as the
 * runtime backing Stalker itself.
 */

/**
 * resin_stalker_get_trust_threshold:
 * @self: a #ResinStalker
 *
 * Gets the trust threshold; see [method@Resin.Stalker.set_trust_threshold].
 *
 * Returns: the current trust threshold
 */

/**
 * resin_stalker_set_trust_threshold:
 * @self: a #ResinStalker
 * @trust_threshold: number of times a block must be seen unchanged before it is
 *   trusted
 *
 * Controls how Stalker copes with self-modifying code. Each recompiled block is
 * cached alongside a snapshot of the original bytes; when the block is reached
 * again Stalker compares the current code against that snapshot and recompiles
 * only if it actually changed. The trust threshold is how many times a block
 * must be found unchanged before Stalker stops doing that comparison and trusts
 * the cached copy outright.
 *
 * Higher values keep re-validating for longer, paying for the comparison (plus
 * the prolog/epilog needed to enter Stalker) on each execution. 0 trusts a
 * block immediately, never re-checking it. -1 never trusts the cache, so the
 * snapshot is always compared — but even then a block is only recompiled when
 * the code has genuinely changed, not on every execution. The default is 1.
 */

/**
 * resin_stalker_get_cache_dir:
 * @self: a #ResinStalker
 *
 * Gets the directory holding the code cache; see
 * [method@Resin.Stalker.set_cache_dir].
 *
 * Returns: (nullable): the cache directory, or %NULL if there is none
 */

/**
 * resin_stalker_set_cache_dir:
 * @self: a #ResinStalker
 * @path: (nullable): directory to keep the code cache in, or %NULL to stop
 *   using one
 * @error: return location for a #GError
 *
 * Lets Stalker keep the code it compiles for each block in files below @path,
 * so that a later run, or another process, can load a block instead of
 * compiling it again. The cache grows as new blocks are compiled, and may be
 * shared by any number of processes. A cached block is used only when the code
 * it was compiled from is unchanged, so stale entries are harmless.
 *
 * Only threads followed with a transformer that has a cache key take part;
 * see [func@Resin.StalkerTransformer.make_cacheable]. The default transformer
 * has one. Blocks are only cached where they belong to a loaded image. The
 * directory is created if missing, except on barebone, where @path is handed
 * to the file operations the embedder provides. Takes effect for threads
 * followed after the call.
 *
 * Fails, leaving the current setting in place, when the code cache cannot work
 * in this process; see [method@Resin.Stalker.check_cache_support].
 *
 * Returns: %TRUE on success, %FALSE if @path cannot be used
 */

/**
 * resin_stalker_check_cache_support:
 * @self: a #ResinStalker
 * @error: return location for a #GError
 *
 * Checks whether the code cache can work in this process, before following
 * anything. It cannot on platforms where Stalker does not support it, nor on
 * barebone when the embedder provides no file operations, nor when Stalker
 * cannot locate its per-thread state in a way that holds across processes, nor
 * when the image containing Resin can be identified neither by a unique ID, such
 * as a build ID, nor by the file it was mapped from.
 *
 * Returns: %TRUE if the code cache can work, %FALSE otherwise
 */

/**
 * resin_stalker_flush:
 * @self: a #ResinStalker
 *
 * Flushes the event sinks of all current sessions, ensuring any events still
 * buffered are delivered.
 */

/**
 * resin_stalker_stop:
 * @self: a #ResinStalker
 *
 * Unfollows every thread still being traced and removes all call probes, then
 * reclaims the associated resources.
 */

/**
 * resin_stalker_garbage_collect:
 * @self: a #ResinStalker
 *
 * Reclaims resources left behind by threads that have unfollowed or exited but
 * could not be cleaned up synchronously, e.g. because they might still have
 * been executing instrumented code. Call this periodically until it returns
 * %FALSE to drain such garbage.
 *
 * Returns: %TRUE if garbage still remains and another pass should be made later
 */

/**
 * resin_stalker_follow_me:
 * @self: a #ResinStalker
 * @transformer: (nullable) (transfer none): transformer to rewrite the traced
 *   code, or %NULL for the default
 * @sink: (nullable) (transfer none): sink to receive the events, or %NULL
 *
 * Starts tracing the calling thread, continuing from the caller's return
 * address. Each subsequently executed block is passed through @transformer and
 * any generated events are delivered to @sink. Stop with
 * [method@Resin.Stalker.unfollow_me].
 */

/**
 * resin_stalker_unfollow_me:
 * @self: a #ResinStalker
 *
 * Stops tracing the calling thread, which must currently be followed by
 * [method@Resin.Stalker.follow_me].
 */

/**
 * resin_stalker_is_following_me:
 * @self: a #ResinStalker
 *
 * Checks whether the calling thread is currently being traced.
 *
 * Returns: %TRUE if the calling thread is currently being traced
 */

/**
 * resin_stalker_follow:
 * @self: a #ResinStalker
 * @thread_id: ID of the thread to trace
 * @transformer: (nullable) (transfer none): transformer to rewrite the traced
 *   code, or %NULL for the default
 * @sink: (nullable) (transfer none): sink to receive the events, or %NULL
 *
 * Starts tracing the thread identified by @thread_id. When @thread_id is the
 * calling thread this behaves like [method@Resin.Stalker.follow_me]; otherwise
 * the target thread is briefly suspended so it can be made to start executing
 * instrumented code. Stop with [method@Resin.Stalker.unfollow].
 */

/**
 * resin_stalker_unfollow:
 * @self: a #ResinStalker
 * @thread_id: ID of the thread to stop tracing
 *
 * Stops tracing the thread identified by @thread_id. The thread resumes running
 * its original, uninstrumented code.
 */

/**
 * resin_stalker_activate:
 * @self: a #ResinStalker
 * @target: address at which tracing should resume in earnest
 *
 * Resumes tracing on the calling thread after a
 * [method@Resin.Stalker.deactivate], following it even through excluded ranges
 * until execution reaches @target, at which point normal behavior resumes.
 * @target must be the start of a basic block. This is primarily useful for
 * fuzzing; see [method@Resin.Stalker.prefetch] for the bigger picture.
 */

/**
 * resin_stalker_deactivate:
 * @self: a #ResinStalker
 *
 * Pauses tracing on the calling thread while leaving it followed, so it runs
 * natively until [method@Resin.Stalker.activate] is called. Has no effect if the
 * thread is not being traced.
 */

/**
 * resin_stalker_set_observer:
 * @self: a #ResinStalker
 * @observer: (nullable) (transfer none): the observer, or %NULL to remove it
 *
 * Sets a [iface@Resin.StalkerObserver] that receives fine-grained notifications
 * about Stalker's internals, such as backpatches and engine statistics. Mainly
 * of interest for diagnostics and performance work.
 */

/**
 * resin_stalker_prefetch:
 *
 * This API is intended for use during fuzzing scenarios such as AFL forkserver.
 * It allows for the child to feed back the addresses of instrumented blocks to
 * the parent so that the next time a child is forked from the parent, it will
 * already inherit the instrumented block rather than having to re-instrument
 * every basic block again from scratch.
 *
 * This API has the following caveats:
 *
 * 1. This API MUST be called from the thread which will be executed in the
 *    child. Since blocks are cached in the ResinExecCtx which is stored on a
 *    per-thread basis and accessed through Thread Local Storage, it is not
 *    possible to prefetch blocks into the cache of another thread.
 *
 * 2. This API should be called after resin_stalker_follow_me(). It is likely that
 *    the parent will wish to call resin_stalker_deactivate() immediately after
 *    following. Subsequently, resin_stalker_activate() can be called within the
 *    child after it is forked to start stalking the thread once more. The child
 *    can then communicate newly discovered basic blocks back to the parent via
 *    inter-process communications. The parent can then call
 *    resin_stalker_prefetch() to instrument those blocks before forking the next
 *    child. As a result of the fork, the child inherits a deactivated Stalker
 *    instance, thus both parent and child should release their Stalker
 *    instances upon completion if required.
 *
 * 3. Note that resin_stalker_activate() takes a `target` pointer which is used to
 *    allow Stalker to be reactivated whilst executing in an excluded range and
 *    guarantee that the thread is followed until the “activation target”
 *    address is reached. Typically for e.g. a fuzzer the target would be the
 *    function you're about to hit with inputs. When this target isn't known,
 *    the simplest solution to this is to define an empty function (marked as
 *    non-inlineable) and then subsequently call it immediately after activation
 *    to return Stalker to its normal behavior. It is important that `target` is
 *    at the start of a basic block, otherwise Stalker will not detect it.
 *    Failure to do so may mean that Stalker continues to follow the thread into
 *    code which it should not, including any calls to Stalker itself. Thus care
 *    should be taken to ensure that the function is not inlined, or optimized
 *    away by the compiler.
 *
 *    __attribute__ ((noinline))
 *    static void
 *    activation_target (void)
 *    {
        // Avoid calls being optimized out
 *      asm ("");
 *    }
 *
 * 4. Note that since both parent and child have an identical Stalker instance,
 *    they each have the exact same Transformer. Since this Transformer will
 *    be used both to generate blocks to execute in the child and to prefetch
 *    blocks in the parent, care should be taken to identify in which scenario
 *    the transformer is operating. The parent will likely also transform and
 *    execute a few blocks even if it is deactivated immediately afterwards.
 *    Thus care should also be taken when any callouts are executed to determine
 *    whether they are running in the parent or child context.
 *
 * 5. For optimal performance, the recycle_count should be set to the same value
 *    as resin_stalker_get_trust_threshold(). Unless the trust threshold is set to
 *    `-1` or `0`. When adding instrumented blocks into the cache, Stalker also
 *    retains a copy of the original bytes of the code which was instrumented.
 *    When recalling blocks from the cache, this is compared in order to detect
 *    self-modifying code. If the block is the same, then the recycle_count is
 *    incremented. The trust threshold sets the limit of how many times a block
 *    should be identical (e.g. the code has not been modified) before this
 *    comparison can be omitted. Thus when prefetching, we can also set the
 *    recycle_count to control whether this comparison takes place. When the
 *    trust threshold is less than `1`, the block_recycle count has not effect.
 *
 * 6. This API does not change the trust threshold as it is a global setting
 *    which affects all Stalker sessions running on all threads.
 *
 * 7. It is inadvisable to prefetch self-modifying code blocks, since it will
 *    mean a single static instrumented block will always be used when it is
 *    executed. The detection of self-modifying code in the child is left to the
 *    user, just as the user is free to choose which blocks to prefetch by
 *    calling the API. It may also be helpful to avoid sending the same block
 *    address to be prefetched to the parent multiple times to reduce I/O
 *    required via IPC, particularly if the same block is executed multiple
 *    times. If you are fuzzing self-modifying code, then your day is probably
 *    already going badly.
 *
 * The following is provided as an example workflow for initializing a fork
 * server based fuzzer:
 *
 *    p -> setup IPC mechanism with child (e.g. pipe)
 *    p -> create custom Transformer to send address of instrumented block to
 *         parent via IPC. Transformer should be inert until latched. Callouts
 *         should still be generated as required when not latched, but should
 *         themselves be inert until latched.
 *    p -> resin_stalker_follow_me ()
 *    p -> resin_stalker_deactivate ()
 *
 *    BEGIN LOOP:
 *
 *    p -> fork ()
 *    p -> waitpid ()
 *
 *    c -> set latch to trigger Transformer (note that this affects only the
 *         child process).
 *    c -> resin_stalker_activate (activation_target)
 *    c -> activation_target ()
 *    c -> <RUN CODE UNDER TEST HERE>
 *    c -> resin_stalker_unfollow_me () or simply exit ()
 *
 *    p -> resin_stalker_set_trust_threshold (0)
 *    p -> resin_stalker_prefetch (x) (n times for each)
 *    p -> resin_stalker_set_trust_threshold (n)
 *
 *    END LOOP:
 */

/**
 * resin_stalker_prefetch_backpatch:
 * @self: a #ResinStalker
 * @notification: the backpatch to apply
 *
 * Applies a backpatch previously reported through a
 * [iface@Resin.StalkerObserver]. The companion to [method@Resin.Stalker.prefetch]
 * for fork-server fuzzing: it lets the parent reproduce the inter-block
 * backpatches discovered by a child so forked children inherit them too.
 */

/**
 * resin_stalker_recompile:
 * @self: a #ResinStalker
 * @address: address of the block to recompile
 *
 * Forces the cached block at @address to be recompiled, e.g. after something
 * the transformer depends on has changed.
 */

/**
 * resin_stalker_backpatch_get_from:
 * @backpatch: a #ResinBackpatch
 *
 * Gets the address of the block a backpatch originates from.
 *
 * Returns: the address of the block the backpatch originates from
 */

/**
 * resin_stalker_backpatch_get_to:
 * @backpatch: a #ResinBackpatch
 *
 * Gets the address of the block a backpatch points to.
 *
 * Returns: the address of the block the backpatch points to
 */

/**
 * resin_stalker_invalidate:
 * @self: a #ResinStalker
 * @address: address whose cached block should be invalidated
 *
 * Drops the cached instrumented block covering @address on every followed
 * thread, so it is recompiled the next time it runs. Use this when the
 * underlying code, or the way you want it instrumented, has changed.
 */

/**
 * resin_stalker_invalidate_for_thread:
 * @self: a #ResinStalker
 * @thread_id: ID of the thread whose cache should be invalidated
 * @address: address whose cached block should be invalidated
 *
 * Like [method@Resin.Stalker.invalidate], but limited to the thread identified by
 * @thread_id.
 */

/**
 * resin_stalker_add_call_probe:
 * @self: a #ResinStalker
 * @target_address: address of the function whose calls should be probed
 * @callback: (scope notified): function to call for each observed call
 * @data: data to pass to @callback
 * @notify: (nullable): destroy notify for @data
 *
 * Registers @callback to be invoked whenever a followed thread calls
 * @target_address, giving it access to the call's arguments through the
 * supplied [struct@Resin.CallDetails]. Cheaper than a transformer when all you
 * need is to observe calls to a specific function.
 *
 * Returns: an ID that can be passed to [method@Resin.Stalker.remove_call_probe]
 */

/**
 * resin_stalker_remove_call_probe:
 * @self: a #ResinStalker
 * @id: ID returned by [method@Resin.Stalker.add_call_probe]
 *
 * Removes the call probe identified by @id.
 */

/**
 * resin_stalker_run_on_thread:
 * @self: a #ResinStalker
 * @thread_id: ID of the thread to run @func on
 * @func: (scope notified): function to run on the target thread
 * @data: data to pass to @func
 * @data_destroy: (nullable): destroy notify for @data
 *
 * Arranges for @func to run on the thread identified by @thread_id, with that
 * thread's register state, by briefly hijacking it through Stalker. Returns
 * once @func has been scheduled; it may not have run yet. Use
 * [method@Resin.Stalker.run_on_thread_sync] to wait for completion.
 *
 * Returns: %TRUE if the request was accepted
 */
gboolean
resin_stalker_run_on_thread (ResinStalker * self,
                           ResinThreadId thread_id,
                           ResinStalkerRunOnThreadFunc func,
                           gpointer data,
                           GDestroyNotify data_destroy)
{
  gboolean accepted = TRUE;
  gboolean finished = TRUE;

  if (thread_id == resin_process_get_current_thread_id ())
  {
    func (NULL, data);
  }
  else
  {
    ResinRunOnThreadCtx * rc;

    rc = g_slice_new (ResinRunOnThreadCtx);
    rc->func = func;
    rc->data = data;
    rc->data_destroy = data_destroy;

    accepted = _resin_stalker_run_on_thread (self, thread_id,
        resin_do_run_on_thread, rc);
    if (accepted)
      finished = FALSE;
    else
      g_slice_free (ResinRunOnThreadCtx, rc);
  }

  if (finished && data_destroy != NULL)
    data_destroy (data);

  return accepted;
}

static void
resin_do_run_on_thread (const ResinCpuContext * cpu_context,
                      gpointer user_data)
{
  ResinRunOnThreadCtx * rc = user_data;

  rc->func (cpu_context, rc->data);

  if (rc->data_destroy != NULL)
    rc->data_destroy (rc->data);
  g_slice_free (ResinRunOnThreadCtx, rc);
}

/**
 * resin_stalker_run_on_thread_sync:
 * @self: stalker
 * @thread_id: the thread to run on
 * @func: (scope call): function to run on the thread
 * @data: data to pass to @func
 *
 * Synchronously runs @func on the specified thread.
 *
 * Returns: whether the function was successfully run
 */
gboolean
resin_stalker_run_on_thread_sync (ResinStalker * self,
                                ResinThreadId thread_id,
                                ResinStalkerRunOnThreadFunc func,
                                gpointer data)
{
  gboolean success = TRUE;

  if (thread_id == resin_process_get_current_thread_id ())
  {
    func (NULL, data);
  }
  else
  {
    ResinRunOnThreadSyncCtx rc;

    g_mutex_init (&rc.mutex);
    g_cond_init (&rc.cond);
    rc.done = FALSE;
    rc.func = func;
    rc.data = data;

    g_mutex_lock (&rc.mutex);

    if (resin_stalker_run_on_thread (self, thread_id, resin_do_run_on_thread_sync,
          &rc, NULL))
    {
      while (!rc.done)
        g_cond_wait (&rc.cond, &rc.mutex);
    }
    else
    {
      success = FALSE;
    }

    g_mutex_unlock (&rc.mutex);

    g_cond_clear (&rc.cond);
    g_mutex_clear (&rc.mutex);
  }

  return success;
}

static void
resin_do_run_on_thread_sync (const ResinCpuContext * cpu_context,
                           gpointer user_data)
{
  ResinRunOnThreadSyncCtx * rc = user_data;

  rc->func (cpu_context, rc->data);

  g_mutex_lock (&rc->mutex);
  rc->done = TRUE;
  g_cond_signal (&rc->cond);
  g_mutex_unlock (&rc->mutex);
}

void
_resin_stalker_back_off_run_retry (gint64 started)
{
  if (g_get_monotonic_time () - started < RESIN_RUN_RETRY_SPIN_PERIOD)
    g_thread_yield ();
  else
    g_usleep (RESIN_RUN_RETRY_SLEEP_INTERVAL);
}

gboolean
_resin_stalker_run_retry_has_expired (gint64 started,
                                    guint attempts)
{
  return attempts >= RESIN_RUN_RETRY_MIN_ATTEMPTS &&
      g_get_monotonic_time () - started >= RESIN_RUN_RETRY_DEADLINE;
}

#ifndef HAVE_MIPS

const gchar *
resin_stalker_get_cache_dir (ResinStalker * self)
{
  return self->cache_dir;
}

gboolean
resin_stalker_set_cache_dir (ResinStalker * self,
                           const gchar * path,
                           GError ** error)
{
  ResinStalkerCache * cache = NULL;

  if (path != NULL)
  {
    if (!resin_stalker_identify_own_cache_unit (self, error))
      return FALSE;

    cache = _resin_stalker_cache_new (path, error);
    if (cache == NULL)
      return FALSE;
  }

  RESIN_STALKER_LOCK (self);

  g_free (self->cache_dir);
  self->cache_dir = g_strdup (path);

  if (self->cache != NULL)
  {
    _resin_stalker_cache_flush (self->cache);
    _resin_stalker_cache_unref (self->cache);
  }
  self->cache = cache;
  if (cache != NULL)
  {
    _resin_stalker_cache_set_journal_threshold (cache,
        self->cache_journal_threshold);
    _resin_stalker_cache_set_image_growth_limit (cache,
        self->cache_image_growth_limit);
  }

  RESIN_STALKER_UNLOCK (self);

  return TRUE;
}

gboolean
resin_stalker_check_cache_support (ResinStalker * self,
                                 GError ** error)
{
  return resin_stalker_identify_own_cache_unit (self, error);
}

static gboolean
resin_stalker_identify_own_cache_unit (ResinStalker * self,
                                     GError ** error)
{
  if (!_resin_stalker_can_cache_generated_code (error) ||
      !_resin_stalker_cache_fs_check_support (error))
  {
    return FALSE;
  }

  if (!_resin_stalker_generated_code_is_thread_agnostic () ||
      self->cache_obstacle == RESIN_STALKER_CACHE_OBSTACLE_EXEC_CTX_SLOT_LAYOUT)
  {
    g_set_error (error, RESIN_ERROR, RESIN_ERROR_NOT_SUPPORTED,
        "Stalker's code cache is unavailable in this process: unable to "
        "discover the thread-local storage layout");
    return FALSE;
  }

  if (!_resin_stalker_cache_can_identify_own_unit () ||
      self->cache_obstacle == RESIN_STALKER_CACHE_OBSTACLE_OWN_UNIT)
  {
    g_set_error (error, RESIN_ERROR, RESIN_ERROR_NOT_SUPPORTED,
        "Stalker's code cache is unavailable in this process: unable to "
        "identify the image containing Resin, as it has no unique ID and is "
        "not mapped from a file");
    return FALSE;
  }

  return TRUE;
}

void
_resin_stalker_finalize_cache (ResinStalker * self)
{
  if (self->cache != NULL)
  {
    _resin_stalker_cache_flush (self->cache);
    _resin_stalker_cache_unref (self->cache);
  }
  g_free (self->cache_dir);
}

void
_resin_stalker_flush_caches (ResinStalker * self)
{
  GSList * cur;

  if (self->cache != NULL)
    _resin_stalker_cache_flush (self->cache);

  for (cur = self->contexts; cur != NULL; cur = cur->next)
  {
    ResinExecCtx * ctx = cur->data;

    if (ctx->store->cache != NULL && ctx->store->cache != self->cache)
      _resin_stalker_cache_flush (ctx->store->cache);
  }
}

void
_resin_stalker_set_cache_image_span_size (ResinStalker * self,
                                        gsize size)
{
  self->cache_image_span_size = size;
}

void
_resin_stalker_set_cache_journal_threshold (ResinStalker * self,
                                          gsize size)
{
  RESIN_STALKER_LOCK (self);

  self->cache_journal_threshold = size;
  if (self->cache != NULL)
    _resin_stalker_cache_set_journal_threshold (self->cache, size);

  RESIN_STALKER_UNLOCK (self);
}

void
_resin_stalker_set_cache_image_growth_limit (ResinStalker * self,
                                           gsize size)
{
  RESIN_STALKER_LOCK (self);

  self->cache_image_growth_limit = size;
  if (self->cache != NULL)
    _resin_stalker_cache_set_image_growth_limit (self->cache, size);

  RESIN_STALKER_UNLOCK (self);
}

void
_resin_stalker_set_cache_load_mode (ResinStalker * self,
                                  ResinStalkerCacheLoadMode mode)
{
  self->cache_load_mode = mode;
}

void
_resin_stalker_set_cache_obstacle (ResinStalker * self,
                                 ResinStalkerCacheObstacle obstacle)
{
  self->cache_obstacle = obstacle;
}

guint
_resin_stalker_get_cached_block_loads (ResinStalker * self)
{
  return g_atomic_int_get (&self->cached_block_loads);
}

guint
_resin_stalker_count_summoned_image_blocks (ResinStalker * self,
                                          ResinThreadId thread_id,
                                          guint * n_blocks)
{
  guint n_summoned = 0;
  GSList * cur;

  *n_blocks = 0;

  RESIN_STALKER_LOCK (self);

  for (cur = self->contexts; cur != NULL; cur = cur->next)
  {
    ResinExecCtx * ctx = cur->data;
    ResinCodeStore * store = ctx->store;
    ResinMetalHashTableIter iter;
    ResinStoreImage * image;

    if (ctx->thread_id != thread_id)
      continue;

    resin_spinlock_acquire (&store->code_lock);

    resin_metal_hash_table_iter_init (&iter, store->images);
    while (resin_metal_hash_table_iter_next (&iter, NULL, (gpointer *) &image))
    {
      guint i;

      if (image->spans == NULL)
        continue;

      for (i = 0; i != image->n_blocks; i++)
      {
        ResinExecBlock * block = _resin_store_image_get_block (image, i);

        if (_resin_exec_block_enters_through (block,
              _resin_exec_block_get_trampoline (block)))
        {
          n_summoned++;
        }
      }

      *n_blocks += image->n_blocks;
    }

    resin_spinlock_release (&store->code_lock);
  }

  RESIN_STALKER_UNLOCK (self);

  return n_summoned;
}

#endif

gboolean
_resin_stalker_shares_code_stores (ResinStalker * self)
{
#ifdef RESIN_HAVE_SHARED_CODE_STORES
  return self->uses_thread_cells &&
      self->code_write_mode != RESIN_CODE_WRITE_WHILE_THAWED;
#else
  return FALSE;
#endif
}

static void
resin_stalker_transformer_default_init (ResinStalkerTransformerInterface * iface)
{
}

/**
 * resin_stalker_transformer_make_default:
 *
 * Creates a default #ResinStalkerTransformer that recompiles code without any
 * custom transformations.
 *
 * Returns: (transfer full): a newly created #ResinStalkerTransformer
 */
ResinStalkerTransformer *
resin_stalker_transformer_make_default (void)
{
  return g_object_new (RESIN_TYPE_DEFAULT_STALKER_TRANSFORMER, NULL);
}

/**
 * resin_stalker_transformer_make_from_callback:
 * @callback: (not nullable): function called to transform each basic block
 * @data: (nullable): data to pass to @callback
 * @data_destroy: (nullable) (destroy data): function to destroy @data
 *
 * Creates a #ResinStalkerTransformer that recompiles code by letting @callback
 * apply custom transformations for any given basic block.
 *
 * Returns: (transfer full): a newly created #ResinStalkerTransformer
 */
ResinStalkerTransformer *
resin_stalker_transformer_make_from_callback (
    ResinStalkerTransformerCallback callback,
    gpointer data,
    GDestroyNotify data_destroy)
{
  ResinCallbackStalkerTransformer * transformer;

  transformer = g_object_new (RESIN_TYPE_CALLBACK_STALKER_TRANSFORMER, NULL);
  transformer->callback = callback;
  transformer->data = data;
  transformer->data_destroy = data_destroy;

  return RESIN_STALKER_TRANSFORMER (transformer);
}

/**
 * resin_stalker_transformer_make_excluding:
 * @transformer: (nullable): the transformer to recompile code with, or %NULL
 *   for the default one
 * @ranges: (array length=n_ranges): the memory ranges to exclude
 * @n_ranges: the number of ranges in @ranges
 *
 * Creates a #ResinStalkerTransformer that recompiles code with @transformer,
 * and that excludes @ranges for each thread it is used to follow, just like
 * [method@Resin.Stalker.exclude] does for every thread. The exclusions are fixed
 * when a thread is followed and last for as long as it is followed, so a later
 * follow of the same thread may use different ones. Any exclusions that
 * @transformer has of its own are not consulted.
 *
 * Returns: (transfer full): a newly created #ResinStalkerTransformer
 */
ResinStalkerTransformer *
resin_stalker_transformer_make_excluding (ResinStalkerTransformer * transformer,
                                        const ResinMemoryRange * ranges,
                                        guint n_ranges)
{
  ResinExcludingStalkerTransformer * self;

  self = g_object_new (RESIN_TYPE_EXCLUDING_STALKER_TRANSFORMER, NULL);
  self->transformer = (transformer != NULL)
      ? g_object_ref (transformer)
      : resin_stalker_transformer_make_default ();
  g_array_append_vals (self->exclusions, ranges, n_ranges);

  return RESIN_STALKER_TRANSFORMER (self);
}

/**
 * resin_stalker_transformer_make_cacheable:
 * @transformer: (nullable): the transformer to recompile code with, or %NULL
 *   for the default one
 * @cache_key: (not nullable): identifies what @transformer emits
 * @regions: (array length=n_regions) (nullable): memory that the emitted code
 *   may refer to, laid out the same way in every run
 * @n_regions: the number of regions in @regions
 * @user_data_use: how the emitted code reaches the user data of the follow
 * @restore: (nullable) (scope notified) (closure data) (destroy data_destroy):
 *   function called instead of @transformer when blocks are loaded from the
 *   cache, or %NULL
 * @data: (nullable): data to pass to @restore
 * @data_destroy: (nullable): function to destroy @data
 *
 * Creates a #ResinStalkerTransformer that recompiles code with @transformer, and
 * whose output may be kept in the code cache configured through
 * [method@Resin.Stalker.set_cache_dir], keyed by @cache_key.
 *
 * In doing so you vouch that the code @transformer emits for a block is
 * determined by the code of that block and by @cache_key alone. When a block is
 * loaded from the cache @transformer is not consulted, so it must not rely on
 * side effects of being called; @restore gets to redo those instead.
 * Per-run state must be reached through
 * [method@Resin.StalkerIterator.get_user_data_reg] rather than baked into the
 * code. The emitted code may refer to the block itself, to loaded images, and
 * to @regions; raw instructions and bytes are taken to be position-independent.
 * A block whose code refers to any other memory is compiled every time, as is a
 * block marked through [method@Resin.StalkerIterator.mark_uncacheable].
 * RESIN_COMPILE events are emitted for loaded blocks too.
 *
 * Blocks are restored in bulk: loading the cached code of a module makes one
 * call to @restore covering all of its blocks that are usable, and a block
 * loaded on its own makes a call with only that block. A restored block is
 * available to run, not run: it may run many times, or never, and later blocks
 * may run without Stalker being entered, so @restore must make each block
 * ready to run before returning. The blocks and results it is handed are only
 * valid for the duration of the call. Each result starts out as
 * %RESIN_STALKER_RESTORE_ACCEPTED. Set it to %RESIN_STALKER_RESTORE_REJECTED to
 * have the block transformed as usual instead, or to
 * %RESIN_STALKER_RESTORE_DEFERRED to keep the block out of service for now:
 * each time execution reaches it, @restore is asked again about that block
 * alone, and while the answer stays deferred the block runs as transformed
 * by @transformer, which is asked to transform it once, without the cached
 * block being given up.
 *
 * The requested block given to @restore is the one of the offered blocks that
 * Stalker would be asking @transformer to transform right now if there were
 * no cache: the block whose lookup led to the call, whether execution is
 * about to enter it or it is being prefetched through
 * [method@Resin.Stalker.prefetch]. When the cached code of a module is loaded,
 * that is the block whose lookup caused the load; a block loaded on its own,
 * and a deferred block being asked about again, are the requested block of
 * their call. It is %NULL only when the block being looked up is not among
 * those offered, such as when its cached code is no longer valid; that block
 * is then either offered in a call of its own or transformed by
 * @transformer. To have just the block being looked up transformed afresh,
 * reject the requested block and accept the others, and when it is %NULL,
 * accept them all. Either way, none of the other blocks needs to enter
 * Stalker before it runs.
 *
 * @restore is called from inside Stalker, at whatever point the followed
 * thread entered it, which may be in the middle of code that holds a lock. It
 * must therefore not take locks that the thread may already hold, nor call
 * code that does: if the thread entered Stalker inside the C library's
 * environment functions, for instance, a call to g_getenv() from @restore
 * waits for a lock that the thread itself holds, and it deadlocks or aborts.
 * Like @transformer, @restore usually runs on the followed thread, but when
 * [method@Resin.Stalker.follow] starts following another thread, the first
 * block is obtained on the thread that called it, while the followed thread
 * is suspended wherever it happened to be. That thread may hold any lock,
 * including those of the memory allocator, and a lock it holds is not
 * released until @restore returns, so @restore must not take any lock that
 * other code may hold. A deferred block costs an entry into Stalker and a call
 * to @restore every time it runs, until the answer is accepted or rejected,
 * so deferral is meant for a short-lived "not yet", not for filtering blocks
 * out for good.
 *
 * The user data of a follow is what @transformer returns for the followed
 * thread, such as the data given to
 * [func@Resin.StalkerTransformer.make_from_callback]. Generated code reaches it
 * at run time through [method@Resin.StalkerIterator.get_user_data_reg], and a
 * callout whose data is the user data, without a destroy notify, is called with
 * the user data of the thread running it. With %RESIN_STALKER_USER_DATA_EMBEDDED
 * the emitted code may also contain the address of the user data; a block
 * loaded from the cache has it replaced by the user data of the loading follow.
 * Threads then only share code when followed with the same user data.
 *
 * With %RESIN_STALKER_USER_DATA_INDIRECT you vouch that the emitted code reaches
 * the user data only at run time, in the two ways above, and threads followed
 * with different user data share code. The transformer of the follow that
 * created the shared code keeps being called to compile blocks for every thread
 * sharing it, receiving the user data of that follow, for as long as any of
 * those threads is followed. It must therefore not embed that pointer in the
 * code, and whatever it dereferences while compiling must stay valid that long.
 * Blocks cached under one use are never loaded under the other.
 *
 * A reference into a region is resolved against the region of the same name
 * when the block is loaded, so a later follow must declare it for the block to
 * be used.
 *
 * Returns: (transfer full): a newly created #ResinStalkerTransformer
 */
ResinStalkerTransformer *
resin_stalker_transformer_make_cacheable (ResinStalkerTransformer * transformer,
                                        const gchar * cache_key,
                                        const ResinStalkerCacheRegion * regions,
                                        guint n_regions,
                                        ResinStalkerUserDataUse user_data_use,
                                        ResinStalkerRestoreBlocksFunc restore,
                                        gpointer data,
                                        GDestroyNotify data_destroy)
{
  ResinCacheableStalkerTransformer * self;
  guint i;

  self = g_object_new (RESIN_TYPE_CACHEABLE_STALKER_TRANSFORMER, NULL);
  self->transformer = (transformer != NULL)
      ? g_object_ref (transformer)
      : resin_stalker_transformer_make_default ();
  self->cache_key = g_strdup (cache_key);
  for (i = 0; i != n_regions; i++)
  {
    ResinStalkerCacheRegion region = regions[i];

    region.name = g_strdup (region.name);
    g_array_append_val (self->regions, region);
  }
  self->user_data_use = user_data_use;
  self->restore = restore;
  self->restore_data = data;
  self->restore_data_destroy = data_destroy;

  return RESIN_STALKER_TRANSFORMER (self);
}

/**
 * resin_stalker_transformer_transform_block:
 * @self: a #ResinStalkerTransformer
 * @iterator: iterator over the instructions of the block being recompiled
 * @output: where the recompiled instructions are written
 *
 * Transforms a single basic block, reading its instructions from @iterator and
 * emitting the recompiled form into @output. Stalker calls this for each block;
 * a [iface@Resin.StalkerTransformer] implementation overrides it to inspect and
 * rewrite the code, typically driving @iterator with
 * [method@Resin.StalkerIterator.next] and [method@Resin.StalkerIterator.keep].
 */
void
resin_stalker_transformer_transform_block (ResinStalkerTransformer * self,
                                         ResinStalkerIterator * iterator,
                                         ResinStalkerOutput * output)
{
  ResinStalkerTransformerInterface * iface =
      RESIN_STALKER_TRANSFORMER_GET_IFACE (self);

  g_assert (iface->transform_block != NULL);

  iface->transform_block (self, iterator, output);
}

/**
 * resin_stalker_transformer_get_cache_key:
 * @self: a #ResinStalkerTransformer
 *
 * Gets the key under which the code @self emits may be cached; see
 * [func@Resin.StalkerTransformer.make_cacheable].
 *
 * Returns: (nullable): the cache key, or %NULL if the code must not be cached
 */
const gchar *
resin_stalker_transformer_get_cache_key (ResinStalkerTransformer * self)
{
  ResinStalkerTransformerInterface * iface =
      RESIN_STALKER_TRANSFORMER_GET_IFACE (self);

  if (iface->get_cache_key == NULL)
    return NULL;

  return iface->get_cache_key (self);
}

static void
resin_default_stalker_transformer_class_init (
    ResinDefaultStalkerTransformerClass * klass)
{
}

static void
resin_default_stalker_transformer_iface_init (gpointer g_iface,
                                            gpointer iface_data)
{
  ResinStalkerTransformerInterface * iface = g_iface;

  iface->transform_block = resin_default_stalker_transformer_transform_block;
  iface->get_cache_key = resin_default_stalker_transformer_get_cache_key;
}

static void
resin_default_stalker_transformer_init (ResinDefaultStalkerTransformer * self)
{
}

static void
resin_default_stalker_transformer_transform_block (
    ResinStalkerTransformer * transformer,
    ResinStalkerIterator * iterator,
    ResinStalkerOutput * output)
{
  while (resin_stalker_iterator_next (iterator, NULL))
  {
    resin_stalker_iterator_keep (iterator);
  }
}

static const gchar *
resin_default_stalker_transformer_get_cache_key (
    ResinStalkerTransformer * transformer)
{
  return "default";
}

static void
resin_callback_stalker_transformer_class_init (
    ResinCallbackStalkerTransformerClass * klass)
{
  GObjectClass * object_class = G_OBJECT_CLASS (klass);

  object_class->finalize = resin_callback_stalker_transformer_finalize;
}

static void
resin_callback_stalker_transformer_iface_init (gpointer g_iface,
                                             gpointer iface_data)
{
  ResinStalkerTransformerInterface * iface = g_iface;

  iface->transform_block = resin_callback_stalker_transformer_transform_block;
  iface->get_user_data = resin_callback_stalker_transformer_get_user_data;
}

static void
resin_callback_stalker_transformer_init (ResinCallbackStalkerTransformer * self)
{
}

static void
resin_callback_stalker_transformer_finalize (GObject * object)
{
  ResinCallbackStalkerTransformer * self =
      RESIN_CALLBACK_STALKER_TRANSFORMER (object);

  if (self->data_destroy != NULL)
    self->data_destroy (self->data);

  G_OBJECT_CLASS (resin_callback_stalker_transformer_parent_class)->finalize (
      object);
}

static void
resin_callback_stalker_transformer_transform_block (
    ResinStalkerTransformer * transformer,
    ResinStalkerIterator * iterator,
    ResinStalkerOutput * output)
{
  ResinCallbackStalkerTransformer * self =
      (ResinCallbackStalkerTransformer *) transformer;

  self->callback (iterator, output, self->data);
}

static gpointer
resin_callback_stalker_transformer_get_user_data (
    ResinStalkerTransformer * transformer,
    ResinThreadId thread_id)
{
  return ((ResinCallbackStalkerTransformer *) transformer)->data;
}

static void
resin_excluding_stalker_transformer_class_init (
    ResinExcludingStalkerTransformerClass * klass)
{
  GObjectClass * object_class = G_OBJECT_CLASS (klass);

  object_class->dispose = resin_excluding_stalker_transformer_dispose;
  object_class->finalize = resin_excluding_stalker_transformer_finalize;
}

static void
resin_excluding_stalker_transformer_iface_init (gpointer g_iface,
                                              gpointer iface_data)
{
  ResinStalkerTransformerInterface * iface = g_iface;

  iface->transform_block = resin_excluding_stalker_transformer_transform_block;
  iface->get_user_data = resin_excluding_stalker_transformer_get_user_data;
  iface->get_exclusions = resin_excluding_stalker_transformer_get_exclusions;
  iface->get_cache_key = resin_excluding_stalker_transformer_get_cache_key;
  iface->get_cache_regions =
      resin_excluding_stalker_transformer_get_cache_regions;
  iface->get_user_data_use =
      resin_excluding_stalker_transformer_get_user_data_use;
  iface->restore_blocks = resin_excluding_stalker_transformer_restore_blocks;
}

static void
resin_excluding_stalker_transformer_init (ResinExcludingStalkerTransformer * self)
{
  self->exclusions = g_array_new (FALSE, FALSE, sizeof (ResinMemoryRange));
}

static void
resin_excluding_stalker_transformer_dispose (GObject * object)
{
  ResinExcludingStalkerTransformer * self =
      RESIN_EXCLUDING_STALKER_TRANSFORMER (object);

  g_clear_object (&self->transformer);

  G_OBJECT_CLASS (resin_excluding_stalker_transformer_parent_class)->dispose (
      object);
}

static void
resin_excluding_stalker_transformer_finalize (GObject * object)
{
  ResinExcludingStalkerTransformer * self =
      RESIN_EXCLUDING_STALKER_TRANSFORMER (object);

  g_array_unref (self->exclusions);

  G_OBJECT_CLASS (resin_excluding_stalker_transformer_parent_class)->finalize (
      object);
}

static void
resin_excluding_stalker_transformer_transform_block (
    ResinStalkerTransformer * transformer,
    ResinStalkerIterator * iterator,
    ResinStalkerOutput * output)
{
  ResinExcludingStalkerTransformer * self =
      (ResinExcludingStalkerTransformer *) transformer;

  resin_stalker_transformer_transform_block (self->transformer, iterator,
      output);
}

static gpointer
resin_excluding_stalker_transformer_get_user_data (
    ResinStalkerTransformer * transformer,
    ResinThreadId thread_id)
{
  ResinExcludingStalkerTransformer * self =
      (ResinExcludingStalkerTransformer *) transformer;
  ResinStalkerTransformerInterface * iface =
      RESIN_STALKER_TRANSFORMER_GET_IFACE (self->transformer);

  if (iface->get_user_data == NULL)
    return NULL;

  return iface->get_user_data (self->transformer, thread_id);
}

static const ResinMemoryRange *
resin_excluding_stalker_transformer_get_exclusions (
    ResinStalkerTransformer * transformer,
    ResinThreadId thread_id,
    guint * n_exclusions)
{
  ResinExcludingStalkerTransformer * self =
      (ResinExcludingStalkerTransformer *) transformer;

  *n_exclusions = self->exclusions->len;

  return (const ResinMemoryRange *) self->exclusions->data;
}

static const gchar *
resin_excluding_stalker_transformer_get_cache_key (
    ResinStalkerTransformer * transformer)
{
  ResinExcludingStalkerTransformer * self =
      (ResinExcludingStalkerTransformer *) transformer;

  return resin_stalker_transformer_get_cache_key (self->transformer);
}

static const ResinStalkerCacheRegion *
resin_excluding_stalker_transformer_get_cache_regions (
    ResinStalkerTransformer * transformer,
    guint * n_regions)
{
  ResinExcludingStalkerTransformer * self =
      (ResinExcludingStalkerTransformer *) transformer;
  ResinStalkerTransformerInterface * iface =
      RESIN_STALKER_TRANSFORMER_GET_IFACE (self->transformer);

  if (iface->get_cache_regions == NULL)
  {
    *n_regions = 0;
    return NULL;
  }

  return iface->get_cache_regions (self->transformer, n_regions);
}

static ResinStalkerUserDataUse
resin_excluding_stalker_transformer_get_user_data_use (
    ResinStalkerTransformer * transformer)
{
  ResinExcludingStalkerTransformer * self =
      (ResinExcludingStalkerTransformer *) transformer;
  ResinStalkerTransformerInterface * iface =
      RESIN_STALKER_TRANSFORMER_GET_IFACE (self->transformer);

  if (iface->get_user_data_use == NULL)
    return RESIN_STALKER_USER_DATA_EMBEDDED;

  return iface->get_user_data_use (self->transformer);
}

static void
resin_excluding_stalker_transformer_restore_blocks (
    ResinStalkerTransformer * transformer,
    const ResinStalkerCachedBlock * available_blocks,
    guint n_blocks,
    const ResinStalkerCachedBlock * requested_block,
    ResinStalkerRestoreResult * results)
{
  ResinExcludingStalkerTransformer * self =
      (ResinExcludingStalkerTransformer *) transformer;
  ResinStalkerTransformerInterface * iface =
      RESIN_STALKER_TRANSFORMER_GET_IFACE (self->transformer);

  if (iface->restore_blocks == NULL)
    return;

  iface->restore_blocks (self->transformer, available_blocks, n_blocks,
      requested_block, results);
}

static void
resin_cacheable_stalker_transformer_class_init (
    ResinCacheableStalkerTransformerClass * klass)
{
  GObjectClass * object_class = G_OBJECT_CLASS (klass);

  object_class->dispose = resin_cacheable_stalker_transformer_dispose;
  object_class->finalize = resin_cacheable_stalker_transformer_finalize;
}

static void
resin_cacheable_stalker_transformer_iface_init (gpointer g_iface,
                                              gpointer iface_data)
{
  ResinStalkerTransformerInterface * iface = g_iface;

  iface->transform_block = resin_cacheable_stalker_transformer_transform_block;
  iface->get_user_data = resin_cacheable_stalker_transformer_get_user_data;
  iface->get_exclusions = resin_cacheable_stalker_transformer_get_exclusions;
  iface->get_cache_key = resin_cacheable_stalker_transformer_get_cache_key;
  iface->get_cache_regions =
      resin_cacheable_stalker_transformer_get_cache_regions;
  iface->get_user_data_use =
      resin_cacheable_stalker_transformer_get_user_data_use;
  iface->restore_blocks = resin_cacheable_stalker_transformer_restore_blocks;
}

static void
resin_cacheable_stalker_transformer_init (ResinCacheableStalkerTransformer * self)
{
  self->regions = g_array_new (FALSE, FALSE, sizeof (ResinStalkerCacheRegion));
}

static void
resin_cacheable_stalker_transformer_dispose (GObject * object)
{
  ResinCacheableStalkerTransformer * self =
      RESIN_CACHEABLE_STALKER_TRANSFORMER (object);

  g_clear_object (&self->transformer);

  if (self->restore_data_destroy != NULL)
  {
    self->restore_data_destroy (self->restore_data);
    self->restore_data_destroy = NULL;
  }

  G_OBJECT_CLASS (resin_cacheable_stalker_transformer_parent_class)->dispose (
      object);
}

static void
resin_cacheable_stalker_transformer_finalize (GObject * object)
{
  ResinCacheableStalkerTransformer * self =
      RESIN_CACHEABLE_STALKER_TRANSFORMER (object);
  guint i;

  for (i = 0; i != self->regions->len; i++)
  {
    ResinStalkerCacheRegion * region =
        &g_array_index (self->regions, ResinStalkerCacheRegion, i);

    g_free ((gchar *) region->name);
  }
  g_array_unref (self->regions);

  g_free (self->cache_key);

  G_OBJECT_CLASS (resin_cacheable_stalker_transformer_parent_class)->finalize (
      object);
}

static void
resin_cacheable_stalker_transformer_transform_block (
    ResinStalkerTransformer * transformer,
    ResinStalkerIterator * iterator,
    ResinStalkerOutput * output)
{
  ResinCacheableStalkerTransformer * self =
      (ResinCacheableStalkerTransformer *) transformer;

  resin_stalker_transformer_transform_block (self->transformer, iterator,
      output);
}

static gpointer
resin_cacheable_stalker_transformer_get_user_data (
    ResinStalkerTransformer * transformer,
    ResinThreadId thread_id)
{
  ResinCacheableStalkerTransformer * self =
      (ResinCacheableStalkerTransformer *) transformer;
  ResinStalkerTransformerInterface * iface =
      RESIN_STALKER_TRANSFORMER_GET_IFACE (self->transformer);

  if (iface->get_user_data == NULL)
    return NULL;

  return iface->get_user_data (self->transformer, thread_id);
}

static const ResinMemoryRange *
resin_cacheable_stalker_transformer_get_exclusions (
    ResinStalkerTransformer * transformer,
    ResinThreadId thread_id,
    guint * n_exclusions)
{
  ResinCacheableStalkerTransformer * self =
      (ResinCacheableStalkerTransformer *) transformer;
  ResinStalkerTransformerInterface * iface =
      RESIN_STALKER_TRANSFORMER_GET_IFACE (self->transformer);

  if (iface->get_exclusions == NULL)
  {
    *n_exclusions = 0;
    return NULL;
  }

  return iface->get_exclusions (self->transformer, thread_id, n_exclusions);
}

static const gchar *
resin_cacheable_stalker_transformer_get_cache_key (
    ResinStalkerTransformer * transformer)
{
  return ((ResinCacheableStalkerTransformer *) transformer)->cache_key;
}

static const ResinStalkerCacheRegion *
resin_cacheable_stalker_transformer_get_cache_regions (
    ResinStalkerTransformer * transformer,
    guint * n_regions)
{
  ResinCacheableStalkerTransformer * self =
      (ResinCacheableStalkerTransformer *) transformer;

  *n_regions = self->regions->len;

  return (const ResinStalkerCacheRegion *) self->regions->data;
}

static ResinStalkerUserDataUse
resin_cacheable_stalker_transformer_get_user_data_use (
    ResinStalkerTransformer * transformer)
{
  return ((ResinCacheableStalkerTransformer *) transformer)->user_data_use;
}

static void
resin_cacheable_stalker_transformer_restore_blocks (
    ResinStalkerTransformer * transformer,
    const ResinStalkerCachedBlock * available_blocks,
    guint n_blocks,
    const ResinStalkerCachedBlock * requested_block,
    ResinStalkerRestoreResult * results)
{
  ResinCacheableStalkerTransformer * self =
      (ResinCacheableStalkerTransformer *) transformer;

  if (self->restore == NULL)
    return;

  self->restore (available_blocks, n_blocks, requested_block, results,
      self->restore_data);
}

/**
 * resin_stalker_iterator_next:
 * @self: a #ResinStalkerIterator
 * @insn: (type gpointer*) (out) (transfer none) (optional): return location for
 *        a pointer to the next instruction, or %NULL
 *
 * Advances the iterator to the next instruction.
 *
 * Returns: %TRUE if there is a next instruction, else %FALSE
 */

/**
 * resin_stalker_iterator_keep:
 * @self: a #ResinStalkerIterator
 *
 * Emits the current instruction — the one most recently returned by
 * [method@Resin.StalkerIterator.next] — unchanged into the recompiled block. A
 * transformer that wants to preserve an instruction must call this; skipping it
 * drops the instruction from the output.
 */

/**
 * resin_stalker_iterator_get_memory_access:
 * @self: a #ResinStalkerIterator
 *
 * Reports whether it is safe to insert instrumentation at the current position.
 * Within an exclusive load/store sequence the access is reported as restricted,
 * letting a transformer avoid inserting callouts that would clobber the
 * exclusive monitor and break the sequence.
 *
 * Returns: the memory access restriction at the current instruction
 */

/**
 * resin_stalker_iterator_put_callout:
 * @self: a #ResinStalkerIterator
 * @callout: (scope notified): function to call at this point during execution
 * @data: data to pass to @callout
 * @data_destroy: (nullable): destroy notify for @data
 *
 * Inserts a call to @callout at the current position in the recompiled block.
 * At run time @callout is invoked with the live [struct@Resin.CpuContext], which
 * it may also modify, making this the most convenient way to run your own C
 * code inline with the traced thread.
 *
 * Be aware that a callout is relatively expensive: calling out to C means
 * saving and restoring a fair amount of register state to honor the platform's
 * ABI, on every execution of the instrumented point. For hot paths such as
 * logging, it is often far faster to emit your own instructions directly into
 * the block through the [struct@Resin.StalkerOutput] writer instead — for
 * example dedicating a scratch register that points into a buffer you fill as
 * instructions execute and flush at the end of the block. This is considerably
 * harder to get right, but can move performance to a different level. (Even so,
 * a callout is still far cheaper than a tracer that single-steps the CPU.)
 */

/**
 * resin_stalker_iterator_put_chaining_jump:
 * @self: a #ResinStalkerIterator
 * @target: (not nullable): the address to continue at
 *
 * Replaces the current instruction with a jump to @target that Stalker keeps
 * following and chains like the application's own jumps, as
 * resin_stalker_iterator_put_chaining_return() does for a return. Use this
 * instead of resin_stalker_iterator_keep() to force a conditional branch either
 * way, by passing its target or the address of the next instruction. This ends
 * the block, so resin_stalker_iterator_next() returns %FALSE afterwards.
 *
 * On 32-bit ARM, set bit 0 of @target to continue in Thumb mode.
 */

/**
 * resin_stalker_iterator_put_chaining_return:
 * @self: a #ResinStalkerIterator
 *
 * Puts a chaining return at the current location in the output
 * instruction stream.
 */

/**
 * resin_stalker_iterator_get_capstone: (skip)
 * @self: the iterator
 *
 * Returns the Capstone handle for the current iterator.
 */

/**
 * resin_stalker_iterator_release_user_data_reg:
 * @self: a #ResinStalkerIterator
 *
 * Puts the application's value back in the register returned by
 * resin_stalker_iterator_get_user_data_reg(), if Stalker is holding it at this
 * point in the output instruction stream. Every register then holds the
 * application's value, until resin_stalker_iterator_get_user_data_reg() is
 * called again.
 */

/**
 * resin_stalker_iterator_set_cache_data:
 * @self: a #ResinStalkerIterator
 * @data: (array length=size) (element-type guint8): data to keep with the block
 * @size: size of @data in bytes
 *
 * Attaches @data to the block being transformed, so that it is stored with the
 * block in the code cache and handed back to the restore function given to
 * [func@Resin.StalkerTransformer.make_cacheable] when the block is loaded. The
 * data is copied. Has no effect when the block is not being cached.
 */

/**
 * resin_stalker_iterator_mark_uncacheable:
 * @self: a #ResinStalkerIterator
 *
 * Keeps the block being transformed out of the code cache, so that it is
 * transformed again in a later run.
 */

static void
resin_stalker_observer_default_init (ResinStalkerObserverInterface * iface)
{
}

#define RESIN_DEFINE_OBSERVER_INCREMENT(name) \
    void \
    resin_stalker_observer_increment_##name (ResinStalkerObserver * observer) \
    { \
      ResinStalkerObserverInterface * iface; \
      \
      iface = RESIN_STALKER_OBSERVER_GET_IFACE (observer); \
      g_assert (iface != NULL); \
      \
      if (iface->increment_##name == NULL) \
        return; \
      \
      iface->increment_##name (observer); \
    }

RESIN_DEFINE_OBSERVER_INCREMENT (total)

RESIN_DEFINE_OBSERVER_INCREMENT (call_imm)
RESIN_DEFINE_OBSERVER_INCREMENT (call_reg)

RESIN_DEFINE_OBSERVER_INCREMENT (call_mem)

RESIN_DEFINE_OBSERVER_INCREMENT (excluded_call_reg)

RESIN_DEFINE_OBSERVER_INCREMENT (ret_slow_path)

RESIN_DEFINE_OBSERVER_INCREMENT (ret)

RESIN_DEFINE_OBSERVER_INCREMENT (post_call_invoke)
RESIN_DEFINE_OBSERVER_INCREMENT (excluded_call_imm)

RESIN_DEFINE_OBSERVER_INCREMENT (jmp_imm)
RESIN_DEFINE_OBSERVER_INCREMENT (jmp_reg)

RESIN_DEFINE_OBSERVER_INCREMENT (jmp_mem)
RESIN_DEFINE_OBSERVER_INCREMENT (jmp_cond_imm)
RESIN_DEFINE_OBSERVER_INCREMENT (jmp_cond_mem)
RESIN_DEFINE_OBSERVER_INCREMENT (jmp_cond_reg)
RESIN_DEFINE_OBSERVER_INCREMENT (jmp_cond_jcxz)

RESIN_DEFINE_OBSERVER_INCREMENT (jmp_cond_cc)
RESIN_DEFINE_OBSERVER_INCREMENT (jmp_cond_cbz)
RESIN_DEFINE_OBSERVER_INCREMENT (jmp_cond_cbnz)
RESIN_DEFINE_OBSERVER_INCREMENT (jmp_cond_tbz)
RESIN_DEFINE_OBSERVER_INCREMENT (jmp_cond_tbnz)

RESIN_DEFINE_OBSERVER_INCREMENT (jmp_continuation)

RESIN_DEFINE_OBSERVER_INCREMENT (sysenter_slow_path)

void
resin_stalker_observer_notify_backpatch (ResinStalkerObserver * observer,
                                       const ResinBackpatch * backpatch,
                                       gsize size)
{
  ResinStalkerObserverInterface * iface;

  iface = RESIN_STALKER_OBSERVER_GET_IFACE (observer);
  g_assert (iface != NULL);

  if (iface->notify_backpatch == NULL)
    return;

  iface->notify_backpatch (observer, backpatch, size);
}

void
resin_stalker_observer_switch_callback (ResinStalkerObserver * observer,
                                      gpointer from_address,
                                      gpointer start_address,
                                      gpointer from_insn,
                                      gpointer * target)
{
  ResinStalkerObserverInterface * iface;

  iface = RESIN_STALKER_OBSERVER_GET_IFACE (observer);
  g_assert (iface != NULL);

  if (iface->switch_callback == NULL)
    return;

  iface->switch_callback (observer, from_address, start_address, from_insn,
      target);
}

#if !defined (HAVE_I386) && !defined (HAVE_ARM) && !defined (HAVE_ARM64)

gboolean
resin_stalker_get_current_stack_range (ResinStalker * self,
                                     gpointer * base,
                                     gpointer * top,
                                     gpointer * suspended_sp)
{
  return FALSE;
}

#endif
