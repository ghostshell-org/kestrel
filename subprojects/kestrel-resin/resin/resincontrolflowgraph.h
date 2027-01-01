/*
 * Copyright (C) 2026 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#ifndef __RESIN_CONTROL_FLOW_GRAPH_H__
#define __RESIN_CONTROL_FLOW_GRAPH_H__

#include <resin/resindefs.h>
#include <resin/resinmemory.h>

#include <capstone.h>

G_BEGIN_DECLS

#define RESIN_CONTROL_FLOW_GRAPH_NO_BLOCK G_MAXUINT

typedef struct _ResinControlFlowGraph ResinControlFlowGraph;

/**
 * ResinControlFlowGraphFindRangeFunc:
 * @address: a code address to locate
 * @range: (out): the contiguous code range covering @address
 * @user_data: data passed to resin_control_flow_graph_new()
 *
 * Resolves the contiguous range of code that @address belongs to. Called for
 * the entry, and for every direct branch target that falls outside the ranges
 * discovered so far — this is how a function split across multiple ranges (e.g.
 * a hot body plus a cold .text.unlikely fragment) gets stitched together.
 *
 * Returns: %TRUE if a range was found
 */
typedef gboolean (* ResinControlFlowGraphFindRangeFunc) (gconstpointer address,
    ResinMemoryRange * range, gpointer user_data);

/**
 * ResinFoundDominatingSiteFunc:
 * @site: instruction-aligned address that dominates the target
 * @capacity: number of contiguous bytes at @site with no incoming branch and
 *          within a single range — how much may be overwritten by a redirect
 *          without another control-flow edge landing inside it
 * @user_data: data passed to the dominating-site enumerator
 *
 * Returns: %TRUE to keep enumerating, %FALSE to stop
 */
typedef gboolean (* ResinFoundDominatingSiteFunc) (gconstpointer site,
    gsize capacity, gpointer user_data);

RESIN_API ResinControlFlowGraph * resin_control_flow_graph_new (gconstpointer entry,
    cs_arch arch, cs_mode mode, ResinControlFlowGraphFindRangeFunc find_range,
    gpointer user_data);
/*
 * Convenience constructor that resolves ranges via the platform's unwind
 * tables and derives the disassembly mode from the native architecture, with
 * the low bit selecting Thumb on 32-bit ARM.
 */
RESIN_API ResinControlFlowGraph * resin_control_flow_graph_new_for_function (
    gconstpointer entry_point);
RESIN_API void resin_control_flow_graph_free (ResinControlFlowGraph * self);

RESIN_API gboolean resin_control_flow_graph_dominates (ResinControlFlowGraph * self,
    gconstpointer a, gconstpointer b);

RESIN_API void resin_control_flow_graph_enumerate_dominating_sites (
    ResinControlFlowGraph * self, gconstpointer target,
    ResinFoundDominatingSiteFunc func, gpointer user_data);

RESIN_API guint resin_control_flow_graph_get_num_blocks (
    ResinControlFlowGraph * self);
RESIN_API guint resin_control_flow_graph_get_entry_block (
    ResinControlFlowGraph * self);
RESIN_API guint resin_control_flow_graph_find_block_containing (
    ResinControlFlowGraph * self, gconstpointer address);
RESIN_API void resin_control_flow_graph_get_block_bounds (
    ResinControlFlowGraph * self, guint index, ResinAddress * start,
    ResinAddress * end);
RESIN_API guint resin_control_flow_graph_get_block_immediate_dominator (
    ResinControlFlowGraph * self, guint index);
RESIN_API guint resin_control_flow_graph_get_block_successors (
    ResinControlFlowGraph * self, guint index, const guint ** successors);
RESIN_API guint resin_control_flow_graph_get_block_predecessors (
    ResinControlFlowGraph * self, guint index, const guint ** predecessors);

RESIN_API const cs_insn * resin_control_flow_graph_find_instruction_containing (
    ResinControlFlowGraph * self, gconstpointer address);

G_END_DECLS

#endif
