#ifndef __RESIN_STALKER_H__
#define __RESIN_STALKER_H__

#include "resindefs.h"
#if defined (HAVE_I386)
# include "arch-x86/resinx86writer.h"
#elif defined (HAVE_ARM)
# include "arch-arm/resinarmwriter.h"
# include "arch-arm/resinthumbwriter.h"
#elif defined (HAVE_ARM64)
# include "arch-arm64/resinarm64writer.h"
#elif defined (HAVE_MIPS)
# include "arch-mips/resinmipswriter.h"
#endif

#include <capstone.h>

typedef struct _ResinStalkerIterator ResinStalkerIterator;
typedef struct _ResinStalkerOutput ResinStalkerOutput;
typedef union _ResinStalkerWriter ResinStalkerWriter;
typedef void (* ResinStalkerTransformerCallback) (ResinStalkerIterator * iterator,
    ResinStalkerOutput * output, gpointer user_data);
typedef void (* ResinStalkerCallout) (ResinCpuContext * cpu_context,
    gpointer user_data);
typedef struct _ResinStalkerCachedBlock ResinStalkerCachedBlock;
typedef guint ResinStalkerRestoreResult;
typedef void (* ResinStalkerRestoreBlocksFunc) (
    const ResinStalkerCachedBlock * available_blocks, guint n_blocks,
    const ResinStalkerCachedBlock * requested_block,
    ResinStalkerRestoreResult * results, gpointer user_data);

typedef struct _ResinCallSite ResinCallSite;

typedef guint ResinEventType;

typedef union _ResinEvent ResinEvent;

typedef struct _ResinAnyEvent     ResinAnyEvent;
typedef struct _ResinCallEvent    ResinCallEvent;
typedef struct _ResinRetEvent     ResinRetEvent;
typedef struct _ResinExecEvent    ResinExecEvent;
typedef struct _ResinBlockEvent   ResinBlockEvent;
typedef struct _ResinCompileEvent ResinCompileEvent;

union _ResinStalkerWriter
{
#if defined (HAVE_I386)
  ResinX86Writer * x86;
#elif defined (HAVE_ARM)
  ResinArmWriter * arm;
  ResinThumbWriter * thumb;
#elif defined (HAVE_ARM64)
  ResinArm64Writer * arm64;
#elif defined (HAVE_MIPS)
  ResinMipsWriter * mips;
#endif
};

struct _ResinStalkerOutput
{
  ResinStalkerWriter writer;
  ResinInstructionEncoding encoding;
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

enum _ResinStalkerRestoreResult
{
  RESIN_STALKER_RESTORE_ACCEPTED,
  RESIN_STALKER_RESTORE_REJECTED,
  RESIN_STALKER_RESTORE_DEFERRED,
};

struct _ResinCallSite
{
  gpointer block_address;
  gpointer stack_data;
  ResinCpuContext * cpu_context;
};

enum _ResinEventType
{
  RESIN_NOTHING     = 0,
  RESIN_CALL        = 1 << 0,
  RESIN_RET         = 1 << 1,
  RESIN_EXEC        = 1 << 2,
  RESIN_BLOCK       = 1 << 3,
  RESIN_COMPILE     = 1 << 4,
};

struct _ResinAnyEvent
{
  ResinEventType type;
};

struct _ResinCallEvent
{
  ResinEventType type;

  gpointer location;
  gpointer target;
  gint depth;
};

struct _ResinRetEvent
{
  ResinEventType type;

  gpointer location;
  gpointer target;
  gint depth;
};

struct _ResinExecEvent
{
  ResinEventType type;

  gpointer location;
};

struct _ResinBlockEvent
{
  ResinEventType type;

  gpointer start;
  gpointer end;
};

struct _ResinCompileEvent
{
  ResinEventType type;

  gpointer start;
  gpointer end;
};

union _ResinEvent
{
  ResinEventType type;

  ResinAnyEvent any;
  ResinCallEvent call;
  ResinRetEvent ret;
  ResinExecEvent exec;
  ResinBlockEvent block;
  ResinCompileEvent compile;
};

gboolean resin_stalker_iterator_next (ResinStalkerIterator * self,
    const cs_insn ** insn);
void resin_stalker_iterator_keep (ResinStalkerIterator * self);
ResinMemoryAccess resin_stalker_iterator_get_memory_access (
    ResinStalkerIterator * self);
void resin_stalker_iterator_put_callout (ResinStalkerIterator * self,
    ResinStalkerCallout callout, gpointer data, GDestroyNotify data_destroy);
void resin_stalker_iterator_put_chaining_jump (ResinStalkerIterator * self,
    gconstpointer target);
csh resin_stalker_iterator_get_capstone (ResinStalkerIterator * self);
ResinCpuReg resin_stalker_iterator_get_user_data_reg (ResinStalkerIterator * self);
void resin_stalker_iterator_release_user_data_reg (ResinStalkerIterator * self);
void resin_stalker_iterator_set_cache_data (ResinStalkerIterator * self,
    gconstpointer data, gsize size);
void resin_stalker_iterator_mark_uncacheable (ResinStalkerIterator * self);

#endif
