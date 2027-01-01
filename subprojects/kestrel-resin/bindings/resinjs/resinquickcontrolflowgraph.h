/*
 * Copyright (C) 2026 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#ifndef __RESIN_QUICK_CONTROL_FLOW_GRAPH_H__
#define __RESIN_QUICK_CONTROL_FLOW_GRAPH_H__

#include "resinquickinstruction.h"

G_BEGIN_DECLS

typedef struct _ResinQuickControlFlowGraph ResinQuickControlFlowGraph;

struct _ResinQuickControlFlowGraph
{
  ResinQuickCore * core;
  ResinQuickInstruction * instruction;

  JSClassID control_flow_graph_class;
  JSClassID basic_block_class;
};

G_GNUC_INTERNAL void _resin_quick_control_flow_graph_init (
    ResinQuickControlFlowGraph * self, JSValue ns,
    ResinQuickInstruction * instruction, ResinQuickCore * core);
G_GNUC_INTERNAL void _resin_quick_control_flow_graph_dispose (
    ResinQuickControlFlowGraph * self);
G_GNUC_INTERNAL void _resin_quick_control_flow_graph_finalize (
    ResinQuickControlFlowGraph * self);

G_END_DECLS

#endif
