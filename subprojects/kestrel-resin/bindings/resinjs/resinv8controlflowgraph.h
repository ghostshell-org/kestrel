/*
 * Copyright (C) 2026 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#ifndef __RESIN_V8_CONTROL_FLOW_GRAPH_H__
#define __RESIN_V8_CONTROL_FLOW_GRAPH_H__

#include "resinv8instruction.h"

struct ResinV8ControlFlowGraph
{
  ResinV8Core * core;
  ResinV8Instruction * instruction;

  GHashTable * graphs;
  GHashTable * blocks;

  v8::Global<v8::FunctionTemplate> * basic_block;
  v8::Global<v8::Object> * basic_block_value;
};

G_GNUC_INTERNAL void _resin_v8_control_flow_graph_init (
    ResinV8ControlFlowGraph * self, ResinV8Instruction * instruction,
    ResinV8Core * core, v8::Local<v8::ObjectTemplate> scope);
G_GNUC_INTERNAL void _resin_v8_control_flow_graph_realize (
    ResinV8ControlFlowGraph * self);
G_GNUC_INTERNAL void _resin_v8_control_flow_graph_dispose (
    ResinV8ControlFlowGraph * self);
G_GNUC_INTERNAL void _resin_v8_control_flow_graph_finalize (
    ResinV8ControlFlowGraph * self);

#endif
