/*
 * Copyright (C) 2010-2019 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#ifndef __RESIN_SANITY_CHECKER_H__
#define __RESIN_SANITY_CHECKER_H__

#include <resin/resinheapapi.h>

G_BEGIN_DECLS

typedef guint ResinSanityCheckFlags;

typedef struct _ResinSanityChecker ResinSanityChecker;
typedef struct _ResinSanityCheckerPrivate ResinSanityCheckerPrivate;

typedef void (* ResinSanityOutputFunc) (const gchar * text, gpointer user_data);
typedef void (* ResinSanitySequenceFunc) (gpointer user_data);

enum _ResinSanityCheckFlags
{
  RESIN_CHECK_INSTANCE_LEAKS  = (1 << 0),
  RESIN_CHECK_BLOCK_LEAKS     = (1 << 1),
  RESIN_CHECK_BOUNDS          = (1 << 2)
};

struct _ResinSanityChecker
{
  ResinSanityCheckerPrivate * priv;
};

RESIN_API ResinSanityChecker * resin_sanity_checker_new (ResinSanityOutputFunc func,
    gpointer user_data);
RESIN_API ResinSanityChecker * resin_sanity_checker_new_with_heap_apis (
    const ResinHeapApiList * heap_apis, ResinSanityOutputFunc func,
    gpointer user_data);
RESIN_API void resin_sanity_checker_destroy (ResinSanityChecker * checker);

RESIN_API void resin_sanity_checker_enable_backtraces_for_blocks_of_all_sizes (
  ResinSanityChecker * self);
RESIN_API void resin_sanity_checker_enable_backtraces_for_blocks_of_size (
    ResinSanityChecker * self, guint size);
RESIN_API void resin_sanity_checker_set_front_alignment_granularity (
    ResinSanityChecker * self, guint granularity);

RESIN_API gboolean resin_sanity_checker_run (ResinSanityChecker * self,
    ResinSanitySequenceFunc func, gpointer user_data);

RESIN_API void resin_sanity_checker_begin (ResinSanityChecker * self, guint flags);
RESIN_API gboolean resin_sanity_checker_end (ResinSanityChecker * self);

G_END_DECLS

#endif
