/*
 * Copyright (C) 2026 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#include "resinv8controlflowgraph.h"

#include "resinv8macros.h"

#include <resin/resincontrolflowgraph.h>

#define RESINJS_MODULE_NAME ControlFlowGraph

using namespace v8;

struct ResinV8ControlFlowGraphValue
{
  Global<Object> * object;
  ResinControlFlowGraph * handle;
  gconstpointer entrypoint;

  ResinV8ControlFlowGraph * module;
};

struct ResinV8BasicBlockValue
{
  Global<Object> * object;
  Global<Object> * cfg;
  ResinControlFlowGraph * handle;
  guint index;

  ResinV8ControlFlowGraph * module;
};

struct ResinV8DominatingSitesContext
{
  ResinV8ControlFlowGraph * module;

  Local<Array> elements;
  guint n;
};

RESINJS_DECLARE_CONSTRUCTOR (resinjs_control_flow_graph_construct)
RESINJS_DECLARE_GETTER (resinjs_control_flow_graph_get_entrypoint)
RESINJS_DECLARE_GETTER (resinjs_control_flow_graph_get_entry_block)
RESINJS_DECLARE_GETTER (resinjs_control_flow_graph_get_blocks)
RESINJS_DECLARE_FUNCTION (resinjs_control_flow_graph_find_block_containing)
RESINJS_DECLARE_FUNCTION (resinjs_control_flow_graph_dominates)
RESINJS_DECLARE_FUNCTION (resinjs_control_flow_graph_enumerate_dominating_sites)
static gboolean resin_v8_collect_dominating_site (gconstpointer site,
    gsize capacity, ResinV8DominatingSitesContext * dc);
RESINJS_DECLARE_FUNCTION (resinjs_control_flow_graph_to_json)
static ResinV8ControlFlowGraphValue * resin_v8_control_flow_graph_value_new (
    Local<Object> wrapper, ResinControlFlowGraph * handle,
    gconstpointer entrypoint, ResinV8ControlFlowGraph * module);
static void resin_v8_control_flow_graph_value_free (
    ResinV8ControlFlowGraphValue * self);
static void resin_v8_control_flow_graph_value_on_weak_notify (
    const WeakCallbackInfo<ResinV8ControlFlowGraphValue> & info);

RESINJS_DECLARE_GETTER (resinjs_basic_block_get_start)
RESINJS_DECLARE_GETTER (resinjs_basic_block_get_end)
RESINJS_DECLARE_GETTER (resinjs_basic_block_get_successors)
RESINJS_DECLARE_GETTER (resinjs_basic_block_get_predecessors)
RESINJS_DECLARE_GETTER (resinjs_basic_block_get_immediate_dominator)
RESINJS_DECLARE_GETTER (resinjs_basic_block_get_instructions)
RESINJS_DECLARE_FUNCTION (resinjs_basic_block_to_json)
static Local<Object> resin_v8_basic_block_new (Local<Object> cfg,
    ResinControlFlowGraph * handle, guint index, ResinV8ControlFlowGraph * module);
static Local<Value> resin_v8_basic_block_start_new (ResinControlFlowGraph * handle,
    guint index, ResinV8Core * core);
static void resin_v8_basic_block_value_free (ResinV8BasicBlockValue * self);
static void resin_v8_basic_block_value_on_weak_notify (
    const WeakCallbackInfo<ResinV8BasicBlockValue> & info);

static Local<Object> resin_v8_properties_to_json (Local<Object> object,
    const ResinV8Property * properties, Isolate * isolate);

static const ResinV8Property resinjs_control_flow_graph_values[] =
{
  { "entrypoint", resinjs_control_flow_graph_get_entrypoint, NULL },
  { "entryBlock", resinjs_control_flow_graph_get_entry_block, NULL },
  { "blocks", resinjs_control_flow_graph_get_blocks, NULL },

  { NULL, NULL, NULL }
};

static const ResinV8Function resinjs_control_flow_graph_functions[] =
{
  { "findBlockContaining", resinjs_control_flow_graph_find_block_containing },
  { "dominates", resinjs_control_flow_graph_dominates },
  { "enumerateDominatingSites",
      resinjs_control_flow_graph_enumerate_dominating_sites },
  { "toJSON", resinjs_control_flow_graph_to_json },

  { NULL, NULL }
};

static const ResinV8Property resinjs_basic_block_values[] =
{
  { "start", resinjs_basic_block_get_start, NULL },
  { "end", resinjs_basic_block_get_end, NULL },
  { "successors", resinjs_basic_block_get_successors, NULL },
  { "predecessors", resinjs_basic_block_get_predecessors, NULL },
  { "immediateDominator", resinjs_basic_block_get_immediate_dominator, NULL },
  { "instructions", resinjs_basic_block_get_instructions, NULL },

  { NULL, NULL, NULL }
};

static const ResinV8Function resinjs_basic_block_functions[] =
{
  { "toJSON", resinjs_basic_block_to_json },

  { NULL, NULL }
};

void
_resin_v8_control_flow_graph_init (ResinV8ControlFlowGraph * self,
                                 ResinV8Instruction * instruction,
                                 ResinV8Core * core,
                                 Local<ObjectTemplate> scope)
{
  auto isolate = core->isolate;

  self->core = core;
  self->instruction = instruction;

  auto module = External::New (isolate, self, kExternalPointerTypeTagDefault);

  auto cfg = _resin_v8_create_class ("ControlFlowGraph",
      resinjs_control_flow_graph_construct, scope, module, isolate);
  _resin_v8_class_add (cfg, resinjs_control_flow_graph_values, module, isolate);
  _resin_v8_class_add (cfg, resinjs_control_flow_graph_functions, module, isolate);

  auto basic_block = _resin_v8_create_class ("BasicBlock", nullptr, scope, module,
      isolate);
  _resin_v8_class_add (basic_block, resinjs_basic_block_values, module, isolate);
  _resin_v8_class_add (basic_block, resinjs_basic_block_functions, module, isolate);
  self->basic_block = new Global<FunctionTemplate> (isolate, basic_block);
}

void
_resin_v8_control_flow_graph_realize (ResinV8ControlFlowGraph * self)
{
  auto isolate = self->core->isolate;
  auto context = isolate->GetCurrentContext ();

  self->graphs = g_hash_table_new_full (NULL, NULL, NULL,
      (GDestroyNotify) resin_v8_control_flow_graph_value_free);
  self->blocks = g_hash_table_new_full (NULL, NULL, NULL,
      (GDestroyNotify) resin_v8_basic_block_value_free);

  auto basic_block = Local<FunctionTemplate>::New (isolate, *self->basic_block);
  auto basic_block_value = basic_block->GetFunction (context).ToLocalChecked ()
      ->NewInstance (context, 0, nullptr).ToLocalChecked ();
  self->basic_block_value = new Global<Object> (isolate, basic_block_value);
}

void
_resin_v8_control_flow_graph_dispose (ResinV8ControlFlowGraph * self)
{
  g_hash_table_unref (self->blocks);
  self->blocks = NULL;

  g_hash_table_unref (self->graphs);
  self->graphs = NULL;

  delete self->basic_block_value;
  self->basic_block_value = nullptr;

  delete self->basic_block;
  self->basic_block = nullptr;
}

void
_resin_v8_control_flow_graph_finalize (ResinV8ControlFlowGraph * self)
{
}

RESINJS_DEFINE_CONSTRUCTOR (resinjs_control_flow_graph_construct)
{
  if (!info.IsConstructCall ())
  {
    _resin_v8_throw_ascii_literal (isolate,
        "use `new ControlFlowGraph()` to create a new instance");
    return;
  }

  gpointer entrypoint;
  if (!_resin_v8_args_parse (args, "p", &entrypoint))
    return;

  auto handle = resin_control_flow_graph_new_for_function (entrypoint);
  if (resin_control_flow_graph_get_num_blocks (handle) == 0)
  {
    resin_control_flow_graph_free (handle);
    _resin_v8_throw_ascii_literal (isolate,
        "unable to determine the bounds of the function");
    return;
  }

  auto cfg = resin_v8_control_flow_graph_value_new (wrapper, handle, entrypoint,
      module);
  wrapper->SetAlignedPointerInInternalField (0, cfg,
      kEmbedderDataTypeTagDefault);
}

RESINJS_DEFINE_CLASS_GETTER (resinjs_control_flow_graph_get_entrypoint,
                           ResinV8ControlFlowGraphValue)
{
  info.GetReturnValue ().Set (
      _resin_v8_native_pointer_new ((gpointer) self->entrypoint, core));
}

RESINJS_DEFINE_CLASS_GETTER (resinjs_control_flow_graph_get_entry_block,
                           ResinV8ControlFlowGraphValue)
{
  guint index = resin_control_flow_graph_get_entry_block (self->handle);
  if (index == RESIN_CONTROL_FLOW_GRAPH_NO_BLOCK)
  {
    info.GetReturnValue ().SetNull ();
    return;
  }

  info.GetReturnValue ().Set (
      resin_v8_basic_block_new (wrapper, self->handle, index, module));
}

RESINJS_DEFINE_CLASS_GETTER (resinjs_control_flow_graph_get_blocks,
                           ResinV8ControlFlowGraphValue)
{
  auto context = isolate->GetCurrentContext ();

  auto result = Array::New (isolate);
  guint n = resin_control_flow_graph_get_num_blocks (self->handle);
  for (guint i = 0; i != n; i++)
  {
    result->Set (context, i,
        resin_v8_basic_block_new (wrapper, self->handle, i, module)).Check ();
  }

  info.GetReturnValue ().Set (result);
}

RESINJS_DEFINE_CLASS_METHOD (resinjs_control_flow_graph_find_block_containing,
                           ResinV8ControlFlowGraphValue)
{
  gpointer address;
  if (!_resin_v8_args_parse (args, "p", &address))
    return;

  guint index =
      resin_control_flow_graph_find_block_containing (self->handle, address);
  if (index == RESIN_CONTROL_FLOW_GRAPH_NO_BLOCK)
  {
    info.GetReturnValue ().SetNull ();
    return;
  }

  info.GetReturnValue ().Set (
      resin_v8_basic_block_new (wrapper, self->handle, index, module));
}

RESINJS_DEFINE_CLASS_METHOD (resinjs_control_flow_graph_dominates,
                           ResinV8ControlFlowGraphValue)
{
  gpointer a, b;
  if (!_resin_v8_args_parse (args, "pp", &a, &b))
    return;

  info.GetReturnValue ().Set (
      (bool) resin_control_flow_graph_dominates (self->handle, a, b));
}

RESINJS_DEFINE_CLASS_METHOD (resinjs_control_flow_graph_enumerate_dominating_sites,
                           ResinV8ControlFlowGraphValue)
{
  gpointer target;
  if (!_resin_v8_args_parse (args, "p", &target))
    return;

  ResinV8DominatingSitesContext dc;
  dc.module = module;
  dc.elements = Array::New (isolate);
  dc.n = 0;

  resin_control_flow_graph_enumerate_dominating_sites (self->handle, target,
      (ResinFoundDominatingSiteFunc) resin_v8_collect_dominating_site, &dc);

  info.GetReturnValue ().Set (dc.elements);
}

static gboolean
resin_v8_collect_dominating_site (gconstpointer site,
                                gsize capacity,
                                ResinV8DominatingSitesContext * dc)
{
  auto core = dc->module->core;
  auto isolate = core->isolate;
  auto context = isolate->GetCurrentContext ();

  auto element = Object::New (isolate);
  _resin_v8_object_set_pointer (element, "address", (gpointer) site, core);
  _resin_v8_object_set_uint (element, "capacity", capacity, core);

  dc->elements->Set (context, dc->n++, element).Check ();

  return TRUE;
}

RESINJS_DEFINE_FUNCTION (resinjs_control_flow_graph_to_json)
{
  info.GetReturnValue ().Set (resin_v8_properties_to_json (info.This (),
      resinjs_control_flow_graph_values, isolate));
}

static ResinV8ControlFlowGraphValue *
resin_v8_control_flow_graph_value_new (Local<Object> wrapper,
                                     ResinControlFlowGraph * handle,
                                     gconstpointer entrypoint,
                                     ResinV8ControlFlowGraph * module)
{
  auto cfg = g_slice_new (ResinV8ControlFlowGraphValue);
  cfg->object = new Global<Object> (module->core->isolate, wrapper);
  cfg->object->SetWeak (cfg, resin_v8_control_flow_graph_value_on_weak_notify,
      WeakCallbackType::kParameter);
  cfg->handle = handle;
  cfg->entrypoint = entrypoint;
  cfg->module = module;

  g_hash_table_add (module->graphs, cfg);

  return cfg;
}

static void
resin_v8_control_flow_graph_value_free (ResinV8ControlFlowGraphValue * self)
{
  resin_control_flow_graph_free (self->handle);

  delete self->object;

  g_slice_free (ResinV8ControlFlowGraphValue, self);
}

static void
resin_v8_control_flow_graph_value_on_weak_notify (
    const WeakCallbackInfo<ResinV8ControlFlowGraphValue> & info)
{
  HandleScope handle_scope (info.GetIsolate ());
  auto self = info.GetParameter ();
  g_hash_table_remove (self->module->graphs, self);
}

RESINJS_DEFINE_CLASS_GETTER (resinjs_basic_block_get_start, ResinV8BasicBlockValue)
{
  ResinAddress start, end;
  resin_control_flow_graph_get_block_bounds (self->handle, self->index, &start,
      &end);

  info.GetReturnValue ().Set (
      _resin_v8_native_pointer_new (GSIZE_TO_POINTER (start), core));
}

RESINJS_DEFINE_CLASS_GETTER (resinjs_basic_block_get_end, ResinV8BasicBlockValue)
{
  ResinAddress start, end;
  resin_control_flow_graph_get_block_bounds (self->handle, self->index, &start,
      &end);

  info.GetReturnValue ().Set (
      _resin_v8_native_pointer_new (GSIZE_TO_POINTER (end), core));
}

RESINJS_DEFINE_CLASS_GETTER (resinjs_basic_block_get_successors,
                           ResinV8BasicBlockValue)
{
  auto context = isolate->GetCurrentContext ();
  auto cfg = Local<Object>::New (isolate, *self->cfg);

  const guint * successors;
  guint n = resin_control_flow_graph_get_block_successors (self->handle,
      self->index, &successors);
  auto result = Array::New (isolate);
  for (guint i = 0; i != n; i++)
  {
    result->Set (context, i,
        resin_v8_basic_block_new (cfg, self->handle, successors[i],
            module)).Check ();
  }

  info.GetReturnValue ().Set (result);
}

RESINJS_DEFINE_CLASS_GETTER (resinjs_basic_block_get_predecessors,
                           ResinV8BasicBlockValue)
{
  auto context = isolate->GetCurrentContext ();
  auto cfg = Local<Object>::New (isolate, *self->cfg);

  const guint * predecessors;
  guint n = resin_control_flow_graph_get_block_predecessors (self->handle,
      self->index, &predecessors);
  auto result = Array::New (isolate);
  for (guint i = 0; i != n; i++)
  {
    result->Set (context, i,
        resin_v8_basic_block_new (cfg, self->handle, predecessors[i],
            module)).Check ();
  }

  info.GetReturnValue ().Set (result);
}

RESINJS_DEFINE_CLASS_GETTER (resinjs_basic_block_get_immediate_dominator,
                           ResinV8BasicBlockValue)
{
  guint index = resin_control_flow_graph_get_block_immediate_dominator (
      self->handle, self->index);
  if (index == RESIN_CONTROL_FLOW_GRAPH_NO_BLOCK)
  {
    info.GetReturnValue ().SetNull ();
    return;
  }

  auto cfg = Local<Object>::New (isolate, *self->cfg);
  info.GetReturnValue ().Set (
      resin_v8_basic_block_new (cfg, self->handle, index, module));
}

RESINJS_DEFINE_CLASS_GETTER (resinjs_basic_block_get_instructions,
                           ResinV8BasicBlockValue)
{
  auto context = isolate->GetCurrentContext ();

  ResinAddress start, end;
  resin_control_flow_graph_get_block_bounds (self->handle, self->index, &start,
      &end);

  auto result = Array::New (isolate);
  guint i = 0;
  for (ResinAddress address = start; address != end; )
  {
    auto insn = resin_control_flow_graph_find_instruction_containing (
        self->handle, GSIZE_TO_POINTER (address));

    result->Set (context, i++,
        _resin_v8_instruction_new (module->instruction->capstone, insn, FALSE,
            GSIZE_TO_POINTER (address), module->instruction)).Check ();

    address += insn->size;
  }

  info.GetReturnValue ().Set (result);
}

RESINJS_DEFINE_FUNCTION (resinjs_basic_block_to_json)
{
  auto self = (ResinV8BasicBlockValue *)
      info.This ()->GetAlignedPointerFromInternalField (0,
          kEmbedderDataTypeTagDefault);
  auto context = isolate->GetCurrentContext ();

  ResinAddress start, end;
  resin_control_flow_graph_get_block_bounds (self->handle, self->index, &start,
      &end);

  auto result = Object::New (isolate);

  result->Set (context, _resin_v8_string_new_ascii (isolate, "start"),
      _resin_v8_native_pointer_new (GSIZE_TO_POINTER (start), core)).Check ();
  result->Set (context, _resin_v8_string_new_ascii (isolate, "end"),
      _resin_v8_native_pointer_new (GSIZE_TO_POINTER (end), core)).Check ();

  const guint * neighbors;

  guint n = resin_control_flow_graph_get_block_successors (self->handle,
      self->index, &neighbors);
  auto successors = Array::New (isolate);
  for (guint i = 0; i != n; i++)
  {
    successors->Set (context, i,
        resin_v8_basic_block_start_new (self->handle, neighbors[i], core))
        .Check ();
  }
  result->Set (context, _resin_v8_string_new_ascii (isolate, "successors"),
      successors).Check ();

  n = resin_control_flow_graph_get_block_predecessors (self->handle, self->index,
      &neighbors);
  auto predecessors = Array::New (isolate);
  for (guint i = 0; i != n; i++)
  {
    predecessors->Set (context, i,
        resin_v8_basic_block_start_new (self->handle, neighbors[i], core))
        .Check ();
  }
  result->Set (context, _resin_v8_string_new_ascii (isolate, "predecessors"),
      predecessors).Check ();

  guint dominator = resin_control_flow_graph_get_block_immediate_dominator (
      self->handle, self->index);
  Local<Value> immediate_dominator;
  if (dominator == RESIN_CONTROL_FLOW_GRAPH_NO_BLOCK)
    immediate_dominator = Null (isolate);
  else
    immediate_dominator = resin_v8_basic_block_start_new (self->handle, dominator,
        core);
  result->Set (context,
      _resin_v8_string_new_ascii (isolate, "immediateDominator"),
      immediate_dominator).Check ();

  auto instructions = info.This ()->Get (context,
      _resin_v8_string_new_ascii (isolate, "instructions")).ToLocalChecked ();
  result->Set (context, _resin_v8_string_new_ascii (isolate, "instructions"),
      instructions).Check ();

  info.GetReturnValue ().Set (result);
}

static Local<Value>
resin_v8_basic_block_start_new (ResinControlFlowGraph * handle,
                              guint index,
                              ResinV8Core * core)
{
  ResinAddress start, end;

  resin_control_flow_graph_get_block_bounds (handle, index, &start, &end);

  return _resin_v8_native_pointer_new (GSIZE_TO_POINTER (start), core);
}

static Local<Object>
resin_v8_basic_block_new (Local<Object> cfg,
                        ResinControlFlowGraph * handle,
                        guint index,
                        ResinV8ControlFlowGraph * module)
{
  auto isolate = module->core->isolate;

  auto value = g_slice_new (ResinV8BasicBlockValue);

  auto template_object = Local<Object>::New (isolate,
      *module->basic_block_value);
  auto object = template_object->Clone ();
  value->object = new Global<Object> (isolate, object);
  value->object->SetWeak (value, resin_v8_basic_block_value_on_weak_notify,
      WeakCallbackType::kParameter);
  object->SetAlignedPointerInInternalField (0, value,
      kEmbedderDataTypeTagDefault);

  value->cfg = new Global<Object> (isolate, cfg);
  value->handle = handle;
  value->index = index;
  value->module = module;

  g_hash_table_add (module->blocks, value);

  return object;
}

static void
resin_v8_basic_block_value_free (ResinV8BasicBlockValue * self)
{
  delete self->cfg;
  delete self->object;

  g_slice_free (ResinV8BasicBlockValue, self);
}

static void
resin_v8_basic_block_value_on_weak_notify (
    const WeakCallbackInfo<ResinV8BasicBlockValue> & info)
{
  HandleScope handle_scope (info.GetIsolate ());
  auto self = info.GetParameter ();
  g_hash_table_remove (self->module->blocks, self);
}

static Local<Object>
resin_v8_properties_to_json (Local<Object> object,
                           const ResinV8Property * properties,
                           Isolate * isolate)
{
  auto context = isolate->GetCurrentContext ();

  auto result = Object::New (isolate);
  for (const ResinV8Property * p = properties; p->name != NULL; p++)
  {
    auto name = _resin_v8_string_new_ascii (isolate, p->name);
    auto value = object->Get (context, name).ToLocalChecked ();
    result->Set (context, name, value).Check ();
  }

  return result;
}
