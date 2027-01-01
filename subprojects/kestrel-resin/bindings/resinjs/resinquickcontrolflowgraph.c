/*
 * Copyright (C) 2026 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#include "resinquickcontrolflowgraph.h"

#include "resinquickmacros.h"

#include <resin/resincontrolflowgraph.h>

typedef struct _ResinQuickControlFlowGraphValue ResinQuickControlFlowGraphValue;
typedef struct _ResinQuickBasicBlockValue ResinQuickBasicBlockValue;
typedef struct _ResinQuickDominatingSitesContext ResinQuickDominatingSitesContext;

struct _ResinQuickControlFlowGraphValue
{
  ResinControlFlowGraph * handle;
  gpointer entrypoint;
};

struct _ResinQuickBasicBlockValue
{
  JSValue cfg;
  ResinControlFlowGraph * handle;
  guint index;
};

struct _ResinQuickDominatingSitesContext
{
  JSContext * ctx;
  ResinQuickCore * core;

  JSValue elements;
  guint n;
};

RESINJS_DECLARE_CONSTRUCTOR (resinjs_control_flow_graph_construct)
RESINJS_DECLARE_FINALIZER (resinjs_control_flow_graph_finalize)
RESINJS_DECLARE_GETTER (resinjs_control_flow_graph_get_entrypoint)
RESINJS_DECLARE_GETTER (resinjs_control_flow_graph_get_entry_block)
RESINJS_DECLARE_GETTER (resinjs_control_flow_graph_get_blocks)
RESINJS_DECLARE_FUNCTION (resinjs_control_flow_graph_find_block_containing)
RESINJS_DECLARE_FUNCTION (resinjs_control_flow_graph_dominates)
RESINJS_DECLARE_FUNCTION (resinjs_control_flow_graph_enumerate_dominating_sites)
static gboolean resin_quick_collect_dominating_site (gconstpointer site,
    gsize capacity, ResinQuickDominatingSitesContext * dc);
RESINJS_DECLARE_FUNCTION (resinjs_control_flow_graph_to_json)

static JSValue resin_quick_basic_block_new (JSContext * ctx,
    ResinQuickControlFlowGraph * parent, JSValue cfg,
    ResinControlFlowGraph * handle, guint index);
RESINJS_DECLARE_CONSTRUCTOR (resinjs_basic_block_construct)
RESINJS_DECLARE_FINALIZER (resinjs_basic_block_finalize)
RESINJS_DECLARE_GC_MARKER (resinjs_basic_block_gc_mark)
RESINJS_DECLARE_GETTER (resinjs_basic_block_get_start)
RESINJS_DECLARE_GETTER (resinjs_basic_block_get_end)
RESINJS_DECLARE_GETTER (resinjs_basic_block_get_successors)
RESINJS_DECLARE_GETTER (resinjs_basic_block_get_predecessors)
RESINJS_DECLARE_GETTER (resinjs_basic_block_get_immediate_dominator)
RESINJS_DECLARE_GETTER (resinjs_basic_block_get_instructions)
RESINJS_DECLARE_FUNCTION (resinjs_basic_block_to_json)
static JSValue resin_quick_basic_block_start_new (JSContext * ctx,
    ResinControlFlowGraph * handle, guint index, ResinQuickCore * core);

static JSValue resin_quick_properties_to_json (JSContext * ctx, JSValue obj,
    const JSCFunctionListEntry * entries, guint n);

static const JSClassDef resinjs_control_flow_graph_def =
{
  .class_name = "ControlFlowGraph",
  .finalizer = resinjs_control_flow_graph_finalize,
};

static const JSCFunctionListEntry resinjs_control_flow_graph_entries[] =
{
  JS_CGETSET_DEF ("entrypoint", resinjs_control_flow_graph_get_entrypoint, NULL),
  JS_CGETSET_DEF ("entryBlock", resinjs_control_flow_graph_get_entry_block, NULL),
  JS_CGETSET_DEF ("blocks", resinjs_control_flow_graph_get_blocks, NULL),
  JS_CFUNC_DEF ("findBlockContaining", 0,
      resinjs_control_flow_graph_find_block_containing),
  JS_CFUNC_DEF ("dominates", 0, resinjs_control_flow_graph_dominates),
  JS_CFUNC_DEF ("enumerateDominatingSites", 0,
      resinjs_control_flow_graph_enumerate_dominating_sites),
  JS_CFUNC_DEF ("toJSON", 0, resinjs_control_flow_graph_to_json),
};

static const JSClassDef resinjs_basic_block_def =
{
  .class_name = "BasicBlock",
  .finalizer = resinjs_basic_block_finalize,
  .gc_mark = resinjs_basic_block_gc_mark,
};

static const JSCFunctionListEntry resinjs_basic_block_entries[] =
{
  JS_CGETSET_DEF ("start", resinjs_basic_block_get_start, NULL),
  JS_CGETSET_DEF ("end", resinjs_basic_block_get_end, NULL),
  JS_CGETSET_DEF ("successors", resinjs_basic_block_get_successors, NULL),
  JS_CGETSET_DEF ("predecessors", resinjs_basic_block_get_predecessors, NULL),
  JS_CGETSET_DEF ("immediateDominator",
      resinjs_basic_block_get_immediate_dominator, NULL),
  JS_CGETSET_DEF ("instructions", resinjs_basic_block_get_instructions, NULL),
  JS_CFUNC_DEF ("toJSON", 0, resinjs_basic_block_to_json),
};

void
_resin_quick_control_flow_graph_init (ResinQuickControlFlowGraph * self,
                                    JSValue ns,
                                    ResinQuickInstruction * instruction,
                                    ResinQuickCore * core)
{
  JSContext * ctx = core->ctx;
  JSValue proto, ctor;

  self->core = core;
  self->instruction = instruction;

  _resin_quick_core_store_module_data (core, "control-flow-graph", self);

  _resin_quick_create_class (ctx, &resinjs_control_flow_graph_def, core,
      &self->control_flow_graph_class, &proto);
  ctor = JS_NewCFunction2 (ctx, resinjs_control_flow_graph_construct,
      resinjs_control_flow_graph_def.class_name, 0, JS_CFUNC_constructor, 0);
  JS_SetConstructor (ctx, ctor, proto);
  JS_SetPropertyFunctionList (ctx, proto, resinjs_control_flow_graph_entries,
      G_N_ELEMENTS (resinjs_control_flow_graph_entries));
  JS_DefinePropertyValueStr (ctx, ns, resinjs_control_flow_graph_def.class_name,
      ctor, JS_PROP_C_W_E);

  _resin_quick_create_class (ctx, &resinjs_basic_block_def, core,
      &self->basic_block_class, &proto);
  ctor = JS_NewCFunction2 (ctx, resinjs_basic_block_construct,
      resinjs_basic_block_def.class_name, 0, JS_CFUNC_constructor, 0);
  JS_SetConstructor (ctx, ctor, proto);
  JS_SetPropertyFunctionList (ctx, proto, resinjs_basic_block_entries,
      G_N_ELEMENTS (resinjs_basic_block_entries));
  JS_DefinePropertyValueStr (ctx, ns, resinjs_basic_block_def.class_name,
      ctor, JS_PROP_C_W_E);
}

void
_resin_quick_control_flow_graph_dispose (ResinQuickControlFlowGraph * self)
{
}

void
_resin_quick_control_flow_graph_finalize (ResinQuickControlFlowGraph * self)
{
}

static ResinQuickControlFlowGraph *
resinjs_get_parent_module (ResinQuickCore * core)
{
  return _resin_quick_core_load_module_data (core, "control-flow-graph");
}

static gboolean
resin_quick_control_flow_graph_get (JSContext * ctx,
                                  JSValue val,
                                  ResinQuickControlFlowGraph * parent,
                                  ResinQuickControlFlowGraphValue ** cfg)
{
  return _resin_quick_unwrap (ctx, val, parent->control_flow_graph_class,
      parent->core, (gpointer *) cfg);
}

RESINJS_DEFINE_CONSTRUCTOR (resinjs_control_flow_graph_construct)
{
  JSValue wrapper;
  ResinQuickControlFlowGraph * parent;
  gpointer entrypoint;
  ResinControlFlowGraph * handle;
  JSValue proto;
  ResinQuickControlFlowGraphValue * v;

  parent = resinjs_get_parent_module (core);

  if (!_resin_quick_args_parse (args, "p", &entrypoint))
    return JS_EXCEPTION;

  handle = resin_control_flow_graph_new_for_function (entrypoint);
  if (resin_control_flow_graph_get_num_blocks (handle) == 0)
  {
    resin_control_flow_graph_free (handle);
    return _resin_quick_throw_literal (ctx,
        "unable to determine the bounds of the function");
  }

  proto = JS_GetProperty (ctx, new_target,
      RESIN_QUICK_CORE_ATOM (core, prototype));
  wrapper = JS_NewObjectProtoClass (ctx, proto,
      parent->control_flow_graph_class);
  JS_FreeValue (ctx, proto);
  if (JS_IsException (wrapper))
  {
    resin_control_flow_graph_free (handle);
    return JS_EXCEPTION;
  }

  v = g_slice_new (ResinQuickControlFlowGraphValue);
  v->handle = handle;
  v->entrypoint = entrypoint;
  JS_SetOpaque (wrapper, v);

  return wrapper;
}

RESINJS_DEFINE_FINALIZER (resinjs_control_flow_graph_finalize)
{
  ResinQuickControlFlowGraphValue * v;

  v = JS_GetOpaque (val,
      resinjs_get_parent_module (core)->control_flow_graph_class);
  if (v == NULL)
    return;

  resin_control_flow_graph_free (v->handle);

  g_slice_free (ResinQuickControlFlowGraphValue, v);
}

RESINJS_DEFINE_GETTER (resinjs_control_flow_graph_get_entrypoint)
{
  ResinQuickControlFlowGraph * parent;
  ResinQuickControlFlowGraphValue * self;

  parent = resinjs_get_parent_module (core);

  if (!resin_quick_control_flow_graph_get (ctx, this_val, parent, &self))
    return JS_EXCEPTION;

  return _resin_quick_native_pointer_new (ctx, self->entrypoint, core);
}

RESINJS_DEFINE_GETTER (resinjs_control_flow_graph_get_entry_block)
{
  ResinQuickControlFlowGraph * parent;
  ResinQuickControlFlowGraphValue * self;
  guint index;

  parent = resinjs_get_parent_module (core);

  if (!resin_quick_control_flow_graph_get (ctx, this_val, parent, &self))
    return JS_EXCEPTION;

  index = resin_control_flow_graph_get_entry_block (self->handle);
  if (index == RESIN_CONTROL_FLOW_GRAPH_NO_BLOCK)
    return JS_NULL;

  return resin_quick_basic_block_new (ctx, parent, this_val, self->handle, index);
}

RESINJS_DEFINE_GETTER (resinjs_control_flow_graph_get_blocks)
{
  JSValue result;
  ResinQuickControlFlowGraph * parent;
  ResinQuickControlFlowGraphValue * self;
  guint n, i;

  parent = resinjs_get_parent_module (core);

  if (!resin_quick_control_flow_graph_get (ctx, this_val, parent, &self))
    return JS_EXCEPTION;

  result = JS_NewArray (ctx);
  n = resin_control_flow_graph_get_num_blocks (self->handle);
  for (i = 0; i != n; i++)
  {
    JS_DefinePropertyValueUint32 (ctx, result, i,
        resin_quick_basic_block_new (ctx, parent, this_val, self->handle, i),
        JS_PROP_C_W_E);
  }

  return result;
}

RESINJS_DEFINE_FUNCTION (resinjs_control_flow_graph_find_block_containing)
{
  ResinQuickControlFlowGraph * parent;
  ResinQuickControlFlowGraphValue * self;
  gpointer address;
  guint index;

  parent = resinjs_get_parent_module (core);

  if (!resin_quick_control_flow_graph_get (ctx, this_val, parent, &self))
    return JS_EXCEPTION;

  if (!_resin_quick_args_parse (args, "p", &address))
    return JS_EXCEPTION;

  index = resin_control_flow_graph_find_block_containing (self->handle, address);
  if (index == RESIN_CONTROL_FLOW_GRAPH_NO_BLOCK)
    return JS_NULL;

  return resin_quick_basic_block_new (ctx, parent, this_val, self->handle, index);
}

RESINJS_DEFINE_FUNCTION (resinjs_control_flow_graph_dominates)
{
  ResinQuickControlFlowGraph * parent;
  ResinQuickControlFlowGraphValue * self;
  gpointer a, b;

  parent = resinjs_get_parent_module (core);

  if (!resin_quick_control_flow_graph_get (ctx, this_val, parent, &self))
    return JS_EXCEPTION;

  if (!_resin_quick_args_parse (args, "pp", &a, &b))
    return JS_EXCEPTION;

  return JS_NewBool (ctx,
      resin_control_flow_graph_dominates (self->handle, a, b));
}

RESINJS_DEFINE_FUNCTION (resinjs_control_flow_graph_enumerate_dominating_sites)
{
  ResinQuickControlFlowGraph * parent;
  ResinQuickControlFlowGraphValue * self;
  gpointer target;
  ResinQuickDominatingSitesContext dc;

  parent = resinjs_get_parent_module (core);

  if (!resin_quick_control_flow_graph_get (ctx, this_val, parent, &self))
    return JS_EXCEPTION;

  if (!_resin_quick_args_parse (args, "p", &target))
    return JS_EXCEPTION;

  dc.ctx = ctx;
  dc.core = core;
  dc.elements = JS_NewArray (ctx);
  dc.n = 0;

  resin_control_flow_graph_enumerate_dominating_sites (self->handle, target,
      (ResinFoundDominatingSiteFunc) resin_quick_collect_dominating_site, &dc);

  return dc.elements;
}

static gboolean
resin_quick_collect_dominating_site (gconstpointer site,
                                   gsize capacity,
                                   ResinQuickDominatingSitesContext * dc)
{
  JSContext * ctx = dc->ctx;
  ResinQuickCore * core = dc->core;
  JSValue element;

  element = JS_NewObject (ctx);
  JS_DefinePropertyValue (ctx, element, RESIN_QUICK_CORE_ATOM (core, address),
      _resin_quick_native_pointer_new (ctx, (gpointer) site, core),
      JS_PROP_C_W_E);
  JS_DefinePropertyValueStr (ctx, element, "capacity",
      JS_NewInt64 (ctx, capacity), JS_PROP_C_W_E);

  JS_DefinePropertyValueUint32 (ctx, dc->elements, dc->n++, element,
      JS_PROP_C_W_E);

  return TRUE;
}

RESINJS_DEFINE_FUNCTION (resinjs_control_flow_graph_to_json)
{
  return resin_quick_properties_to_json (ctx, this_val,
      resinjs_control_flow_graph_entries,
      G_N_ELEMENTS (resinjs_control_flow_graph_entries));
}

static JSValue
resin_quick_basic_block_new (JSContext * ctx,
                           ResinQuickControlFlowGraph * parent,
                           JSValue cfg,
                           ResinControlFlowGraph * handle,
                           guint index)
{
  JSValue wrapper;
  ResinQuickBasicBlockValue * v;

  wrapper = JS_NewObjectClass (ctx, parent->basic_block_class);

  v = g_slice_new (ResinQuickBasicBlockValue);
  v->cfg = JS_DupValue (ctx, cfg);
  v->handle = handle;
  v->index = index;
  JS_SetOpaque (wrapper, v);

  return wrapper;
}

static gboolean
resin_quick_basic_block_get (JSContext * ctx,
                           JSValue val,
                           ResinQuickControlFlowGraph * parent,
                           ResinQuickBasicBlockValue ** block)
{
  return _resin_quick_unwrap (ctx, val, parent->basic_block_class, parent->core,
      (gpointer *) block);
}

RESINJS_DEFINE_CONSTRUCTOR (resinjs_basic_block_construct)
{
  return _resin_quick_throw_literal (ctx, "not user-instantiable");
}

RESINJS_DEFINE_FINALIZER (resinjs_basic_block_finalize)
{
  ResinQuickBasicBlockValue * v;

  v = JS_GetOpaque (val, resinjs_get_parent_module (core)->basic_block_class);
  if (v == NULL)
    return;

  JS_FreeValue (core->ctx, v->cfg);

  g_slice_free (ResinQuickBasicBlockValue, v);
}

RESINJS_DEFINE_GC_MARKER (resinjs_basic_block_gc_mark)
{
  ResinQuickBasicBlockValue * v;

  v = JS_GetOpaque (val, resinjs_get_parent_module (core)->basic_block_class);
  if (v == NULL)
    return;

  JS_MarkValue (rt, v->cfg, mark_func);
}

RESINJS_DEFINE_GETTER (resinjs_basic_block_get_start)
{
  ResinQuickControlFlowGraph * parent;
  ResinQuickBasicBlockValue * self;
  ResinAddress start, end;

  parent = resinjs_get_parent_module (core);

  if (!resin_quick_basic_block_get (ctx, this_val, parent, &self))
    return JS_EXCEPTION;

  resin_control_flow_graph_get_block_bounds (self->handle, self->index, &start,
      &end);

  return _resin_quick_native_pointer_new (ctx, GSIZE_TO_POINTER (start), core);
}

RESINJS_DEFINE_GETTER (resinjs_basic_block_get_end)
{
  ResinQuickControlFlowGraph * parent;
  ResinQuickBasicBlockValue * self;
  ResinAddress start, end;

  parent = resinjs_get_parent_module (core);

  if (!resin_quick_basic_block_get (ctx, this_val, parent, &self))
    return JS_EXCEPTION;

  resin_control_flow_graph_get_block_bounds (self->handle, self->index, &start,
      &end);

  return _resin_quick_native_pointer_new (ctx, GSIZE_TO_POINTER (end), core);
}

RESINJS_DEFINE_GETTER (resinjs_basic_block_get_successors)
{
  JSValue result;
  ResinQuickControlFlowGraph * parent;
  ResinQuickBasicBlockValue * self;
  const guint * successors;
  guint n, i;

  parent = resinjs_get_parent_module (core);

  if (!resin_quick_basic_block_get (ctx, this_val, parent, &self))
    return JS_EXCEPTION;

  result = JS_NewArray (ctx);
  n = resin_control_flow_graph_get_block_successors (self->handle, self->index,
      &successors);
  for (i = 0; i != n; i++)
  {
    JS_DefinePropertyValueUint32 (ctx, result, i,
        resin_quick_basic_block_new (ctx, parent, self->cfg, self->handle,
            successors[i]),
        JS_PROP_C_W_E);
  }

  return result;
}

RESINJS_DEFINE_GETTER (resinjs_basic_block_get_predecessors)
{
  JSValue result;
  ResinQuickControlFlowGraph * parent;
  ResinQuickBasicBlockValue * self;
  const guint * predecessors;
  guint n, i;

  parent = resinjs_get_parent_module (core);

  if (!resin_quick_basic_block_get (ctx, this_val, parent, &self))
    return JS_EXCEPTION;

  result = JS_NewArray (ctx);
  n = resin_control_flow_graph_get_block_predecessors (self->handle,
      self->index, &predecessors);
  for (i = 0; i != n; i++)
  {
    JS_DefinePropertyValueUint32 (ctx, result, i,
        resin_quick_basic_block_new (ctx, parent, self->cfg, self->handle,
            predecessors[i]),
        JS_PROP_C_W_E);
  }

  return result;
}

RESINJS_DEFINE_GETTER (resinjs_basic_block_get_immediate_dominator)
{
  ResinQuickControlFlowGraph * parent;
  ResinQuickBasicBlockValue * self;
  guint index;

  parent = resinjs_get_parent_module (core);

  if (!resin_quick_basic_block_get (ctx, this_val, parent, &self))
    return JS_EXCEPTION;

  index = resin_control_flow_graph_get_block_immediate_dominator (self->handle,
      self->index);
  if (index == RESIN_CONTROL_FLOW_GRAPH_NO_BLOCK)
    return JS_NULL;

  return resin_quick_basic_block_new (ctx, parent, self->cfg, self->handle,
      index);
}

RESINJS_DEFINE_GETTER (resinjs_basic_block_get_instructions)
{
  JSValue result;
  ResinQuickControlFlowGraph * parent;
  ResinQuickBasicBlockValue * self;
  ResinAddress start, end, address;
  guint i;

  parent = resinjs_get_parent_module (core);

  if (!resin_quick_basic_block_get (ctx, this_val, parent, &self))
    return JS_EXCEPTION;

  resin_control_flow_graph_get_block_bounds (self->handle, self->index, &start,
      &end);

  result = JS_NewArray (ctx);
  i = 0;
  for (address = start; address != end; )
  {
    const cs_insn * insn = resin_control_flow_graph_find_instruction_containing (
        self->handle, GSIZE_TO_POINTER (address));

    JS_DefinePropertyValueUint32 (ctx, result, i++,
        _resin_quick_instruction_new (ctx, insn, FALSE,
            GSIZE_TO_POINTER (address), parent->instruction->capstone,
            parent->instruction, NULL),
        JS_PROP_C_W_E);

    address += insn->size;
  }

  return result;
}

RESINJS_DEFINE_FUNCTION (resinjs_basic_block_to_json)
{
  ResinQuickControlFlowGraph * parent;
  ResinQuickBasicBlockValue * self;
  JSValue result, successors, predecessors;
  ResinAddress start, end;
  const guint * neighbors;
  guint n, i, dominator;

  parent = resinjs_get_parent_module (core);

  if (!resin_quick_basic_block_get (ctx, this_val, parent, &self))
    return JS_EXCEPTION;

  result = JS_NewObject (ctx);

  resin_control_flow_graph_get_block_bounds (self->handle, self->index, &start,
      &end);
  JS_SetPropertyStr (ctx, result, "start",
      _resin_quick_native_pointer_new (ctx, GSIZE_TO_POINTER (start), core));
  JS_SetPropertyStr (ctx, result, "end",
      _resin_quick_native_pointer_new (ctx, GSIZE_TO_POINTER (end), core));

  successors = JS_NewArray (ctx);
  n = resin_control_flow_graph_get_block_successors (self->handle, self->index,
      &neighbors);
  for (i = 0; i != n; i++)
  {
    JS_DefinePropertyValueUint32 (ctx, successors, i,
        resin_quick_basic_block_start_new (ctx, self->handle, neighbors[i], core),
        JS_PROP_C_W_E);
  }
  JS_SetPropertyStr (ctx, result, "successors", successors);

  predecessors = JS_NewArray (ctx);
  n = resin_control_flow_graph_get_block_predecessors (self->handle, self->index,
      &neighbors);
  for (i = 0; i != n; i++)
  {
    JS_DefinePropertyValueUint32 (ctx, predecessors, i,
        resin_quick_basic_block_start_new (ctx, self->handle, neighbors[i], core),
        JS_PROP_C_W_E);
  }
  JS_SetPropertyStr (ctx, result, "predecessors", predecessors);

  dominator = resin_control_flow_graph_get_block_immediate_dominator (
      self->handle, self->index);
  JS_SetPropertyStr (ctx, result, "immediateDominator",
      (dominator == RESIN_CONTROL_FLOW_GRAPH_NO_BLOCK)
          ? JS_NULL
          : resin_quick_basic_block_start_new (ctx, self->handle, dominator,
                core));

  JS_SetPropertyStr (ctx, result, "instructions",
      JS_GetPropertyStr (ctx, this_val, "instructions"));

  return result;
}

static JSValue
resin_quick_basic_block_start_new (JSContext * ctx,
                                 ResinControlFlowGraph * handle,
                                 guint index,
                                 ResinQuickCore * core)
{
  ResinAddress start, end;

  resin_control_flow_graph_get_block_bounds (handle, index, &start, &end);

  return _resin_quick_native_pointer_new (ctx, GSIZE_TO_POINTER (start), core);
}

static JSValue
resin_quick_properties_to_json (JSContext * ctx,
                              JSValue obj,
                              const JSCFunctionListEntry * entries,
                              guint n)
{
  JSValue result;
  guint i;

  result = JS_NewObject (ctx);

  for (i = 0; i != n; i++)
  {
    const JSCFunctionListEntry * e = &entries[i];
    JSValue val;

    if (e->def_type != JS_DEF_CGETSET)
      continue;

    val = JS_GetPropertyStr (ctx, obj, e->name);
    if (JS_IsException (val))
      goto propagate_exception;
    JS_SetPropertyStr (ctx, result, e->name, val);
  }

  return result;

propagate_exception:
  {
    JS_FreeValue (ctx, result);

    return JS_EXCEPTION;
  }
}
