/*
 * Copyright (C) 2026 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#include "resincontrolflowgraph.h"

#include "resinprocess.h"

#define RESIN_CONTROL_FLOW_GRAPH_MAX_RANGES 64

typedef struct _ResinControlFlowGraphBlock ResinControlFlowGraphBlock;
typedef struct _ResinControlFlowGraphInsn ResinControlFlowGraphInsn;
typedef struct _ResinControlFlowGraphInsnRun ResinControlFlowGraphInsnRun;

struct _ResinControlFlowGraph
{
  ResinAddress entry;
  cs_arch arch;

  csh capstone;

  GArray * ranges;
  GArray * insns;
  GArray * insn_runs;
  GArray * raw_targets;
  GArray * branch_targets;
  GArray * blocks;
  GArray * reverse_postorder;

  guint entry_block;
};

struct _ResinControlFlowGraphBlock
{
  ResinAddress start;
  ResinAddress end;

  guint successors[2];
  guint num_successors;

  GArray * predecessors;

  guint idom;
  gint reverse_postorder;
};

struct _ResinControlFlowGraphInsn
{
  ResinAddress address;
  const cs_insn * raw;
  guint size;
  ResinAddress target;
  gboolean ends_block;
  gboolean falls_through;
};

struct _ResinControlFlowGraphInsnRun
{
  cs_insn * insns;
  gsize count;
};

static void resin_control_flow_graph_discover_ranges (ResinControlFlowGraph * self,
    ResinControlFlowGraphFindRangeFunc find_range, gpointer user_data);
static void resin_control_flow_graph_disassemble_range (
    ResinControlFlowGraph * self, const ResinMemoryRange * range);
static void resin_control_flow_graph_classify_insn (ResinControlFlowGraph * self,
    const cs_insn * insn, ResinControlFlowGraphInsn * ci);
static void resin_control_flow_graph_index_branch_targets (
    ResinControlFlowGraph * self);
static void resin_control_flow_graph_build_blocks (ResinControlFlowGraph * self);
static ResinAddress resin_control_flow_graph_find_block_end (
    ResinControlFlowGraph * self, ResinAddress start, ResinAddress next_leader);
static void resin_control_flow_graph_build_edges (ResinControlFlowGraph * self);
static void resin_control_flow_graph_compute_dominators (
    ResinControlFlowGraph * self);
static void resin_control_flow_graph_number_blocks (ResinControlFlowGraph * self,
    guint index, guint8 * visited, GArray * postorder);
static guint resin_control_flow_graph_intersect (ResinControlFlowGraph * self,
    guint a, guint b);

static gboolean resin_control_flow_graph_address_in_ranges (
    ResinControlFlowGraph * self, ResinAddress address);
static ResinAddress resin_control_flow_graph_range_end_for (
    ResinControlFlowGraph * self, ResinAddress address);
static void resin_control_flow_graph_add_range (ResinControlFlowGraph * self,
    const ResinMemoryRange * range);

static guint resin_control_flow_graph_block_index_for_address (
    ResinControlFlowGraph * self, ResinAddress address);
static ResinControlFlowGraphBlock * resin_control_flow_graph_get_block (
    ResinControlFlowGraph * self, guint index);
static const ResinControlFlowGraphInsn * resin_control_flow_graph_find_insn (
    ResinControlFlowGraph * self, ResinAddress address);
static ResinAddress resin_control_flow_graph_next_branch_target (
    ResinControlFlowGraph * self, ResinAddress address);

static void resin_control_flow_graph_block_clear (gpointer data);
static void resin_control_flow_graph_insn_run_clear (gpointer data);

static void resin_control_flow_graph_add_leader (GArray * leaders,
    ResinAddress address);
static gint resin_control_flow_graph_compare_addresses (gconstpointer a,
    gconstpointer b);
static gint resin_control_flow_graph_compare_block_to_address (
    const ResinControlFlowGraphBlock * block, const ResinAddress * address);
static gint resin_control_flow_graph_compare_insn_to_address (
    const ResinControlFlowGraphInsn * insn, const ResinAddress * address);
static gboolean resin_control_flow_graph_resolve_function_range (
    gconstpointer address, ResinMemoryRange * range, gpointer user_data);

ResinControlFlowGraph *
resin_control_flow_graph_new (gconstpointer entry,
                            cs_arch arch,
                            cs_mode mode,
                            ResinControlFlowGraphFindRangeFunc find_range,
                            gpointer user_data)
{
  ResinControlFlowGraph * self;

  self = g_slice_new0 (ResinControlFlowGraph);
  self->entry = RESIN_ADDRESS (entry);
  self->arch = arch;

  cs_open (arch, mode, &self->capstone);
  cs_option (self->capstone, CS_OPT_DETAIL, CS_OPT_ON);
  cs_option (self->capstone, CS_OPT_SKIPDATA, CS_OPT_ON);

  self->ranges = g_array_new (FALSE, FALSE, sizeof (ResinMemoryRange));
  self->insns = g_array_new (FALSE, FALSE, sizeof (ResinControlFlowGraphInsn));
  self->insn_runs =
      g_array_new (FALSE, FALSE, sizeof (ResinControlFlowGraphInsnRun));
  g_array_set_clear_func (self->insn_runs,
      resin_control_flow_graph_insn_run_clear);
  self->raw_targets = g_array_new (FALSE, FALSE, sizeof (ResinAddress));
  self->branch_targets = g_array_new (FALSE, FALSE, sizeof (ResinAddress));
  self->blocks = g_array_new (FALSE, FALSE, sizeof (ResinControlFlowGraphBlock));
  g_array_set_clear_func (self->blocks, resin_control_flow_graph_block_clear);
  self->reverse_postorder = g_array_new (FALSE, FALSE, sizeof (guint));

  resin_control_flow_graph_discover_ranges (self, find_range, user_data);
  g_array_sort (self->insns, resin_control_flow_graph_compare_addresses);
  resin_control_flow_graph_index_branch_targets (self);
  resin_control_flow_graph_build_blocks (self);
  resin_control_flow_graph_build_edges (self);
  resin_control_flow_graph_compute_dominators (self);

  return self;
}

ResinControlFlowGraph *
resin_control_flow_graph_new_for_function (gconstpointer entry_point)
{
  gconstpointer entry = entry_point;
  cs_mode mode = RESIN_DEFAULT_CS_MODE;

  resin_cs_arch_register_native ();

#ifdef HAVE_ARM
  if ((GPOINTER_TO_SIZE (entry_point) & 1) != 0)
  {
    mode = (cs_mode) (CS_MODE_THUMB | CS_MODE_V8 | RESIN_DEFAULT_CS_ENDIAN);
    entry = GSIZE_TO_POINTER (GPOINTER_TO_SIZE (entry_point) & ~(gsize) 1);
  }
#endif

  return resin_control_flow_graph_new (entry, RESIN_DEFAULT_CS_ARCH, mode,
      resin_control_flow_graph_resolve_function_range, NULL);
}

void
resin_control_flow_graph_free (ResinControlFlowGraph * self)
{
  if (self == NULL)
    return;

  g_array_free (self->reverse_postorder, TRUE);
  g_array_free (self->blocks, TRUE);
  g_array_free (self->branch_targets, TRUE);
  g_array_free (self->raw_targets, TRUE);
  g_array_free (self->insn_runs, TRUE);
  g_array_free (self->insns, TRUE);
  g_array_free (self->ranges, TRUE);

  cs_close (&self->capstone);

  g_slice_free (ResinControlFlowGraph, self);
}

gboolean
resin_control_flow_graph_dominates (ResinControlFlowGraph * self,
                                  gconstpointer a,
                                  gconstpointer b)
{
  ResinAddress addr_a = RESIN_ADDRESS (a);
  ResinAddress addr_b = RESIN_ADDRESS (b);
  guint block_a, block_b, cur;

  block_a = resin_control_flow_graph_block_index_for_address (self, addr_a);
  block_b = resin_control_flow_graph_block_index_for_address (self, addr_b);
  if (block_a == RESIN_CONTROL_FLOW_GRAPH_NO_BLOCK ||
      block_b == RESIN_CONTROL_FLOW_GRAPH_NO_BLOCK)
    return FALSE;

  if (block_a == block_b)
    return addr_a <= addr_b;

  cur = block_b;
  while (cur != RESIN_CONTROL_FLOW_GRAPH_NO_BLOCK)
  {
    ResinControlFlowGraphBlock * block =
        resin_control_flow_graph_get_block (self, cur);
    if (block->idom == cur)
      break;
    cur = block->idom;
    if (cur == block_a)
      return TRUE;
  }

  return FALSE;
}

void
resin_control_flow_graph_enumerate_dominating_sites (
    ResinControlFlowGraph * self,
    gconstpointer target,
    ResinFoundDominatingSiteFunc func,
    gpointer user_data)
{
  ResinAddress target_address = RESIN_ADDRESS (target);
  guint cur;
  ResinAddress ceiling;

  cur = resin_control_flow_graph_block_index_for_address (self, target_address);
  if (cur == RESIN_CONTROL_FLOW_GRAPH_NO_BLOCK)
    return;

  /*
   * Walk from the target's block up its dominator chain. Every instruction of a
   * dominating basic block lies on every path to the target, so each one is a
   * valid site; we emit them nearest-first.
   */
  ceiling = target_address;
  while (cur != RESIN_CONTROL_FLOW_GRAPH_NO_BLOCK)
  {
    ResinControlFlowGraphBlock * block =
        resin_control_flow_graph_get_block (self, cur);
    GArray * boundaries;
    ResinAddress address;
    guint i;

    boundaries = g_array_new (FALSE, FALSE, sizeof (ResinAddress));
    for (address = block->start; address != block->end && address <= ceiling; )
    {
      const ResinControlFlowGraphInsn * insn =
          resin_control_flow_graph_find_insn (self, address);
      if (insn == NULL)
        break;
      g_array_append_val (boundaries, address);
      address += insn->size;
    }

    for (i = boundaries->len; i != 0; i--)
    {
      ResinAddress site = g_array_index (boundaries, ResinAddress, i - 1);
      gsize capacity =
          resin_control_flow_graph_next_branch_target (self, site) - site;

      if (!func (GSIZE_TO_POINTER (site), capacity, user_data))
      {
        g_array_free (boundaries, TRUE);
        return;
      }
    }

    g_array_free (boundaries, TRUE);

    if (block->idom == cur)
      break;
    cur = block->idom;
    ceiling = G_MAXUINT64;
  }
}

guint
resin_control_flow_graph_get_num_blocks (ResinControlFlowGraph * self)
{
  return self->blocks->len;
}

guint
resin_control_flow_graph_get_entry_block (ResinControlFlowGraph * self)
{
  if (self->blocks->len == 0)
    return RESIN_CONTROL_FLOW_GRAPH_NO_BLOCK;

  return self->entry_block;
}

guint
resin_control_flow_graph_find_block_containing (ResinControlFlowGraph * self,
                                   gconstpointer address)
{
  return resin_control_flow_graph_block_index_for_address (self,
      RESIN_ADDRESS (address));
}

void
resin_control_flow_graph_get_block_bounds (ResinControlFlowGraph * self,
                                         guint index,
                                         ResinAddress * start,
                                         ResinAddress * end)
{
  ResinControlFlowGraphBlock * block =
      resin_control_flow_graph_get_block (self, index);

  *start = block->start;
  *end = block->end;
}

guint
resin_control_flow_graph_get_block_immediate_dominator (
    ResinControlFlowGraph * self,
    guint index)
{
  ResinControlFlowGraphBlock * block =
      resin_control_flow_graph_get_block (self, index);

  if (block->idom == index)
    return RESIN_CONTROL_FLOW_GRAPH_NO_BLOCK;

  return block->idom;
}

guint
resin_control_flow_graph_get_block_successors (ResinControlFlowGraph * self,
                                             guint index,
                                             const guint ** successors)
{
  ResinControlFlowGraphBlock * block =
      resin_control_flow_graph_get_block (self, index);

  *successors = block->successors;
  return block->num_successors;
}

guint
resin_control_flow_graph_get_block_predecessors (ResinControlFlowGraph * self,
                                               guint index,
                                               const guint ** predecessors)
{
  ResinControlFlowGraphBlock * block =
      resin_control_flow_graph_get_block (self, index);

  *predecessors = (const guint *) block->predecessors->data;
  return block->predecessors->len;
}

const cs_insn *
resin_control_flow_graph_find_instruction_containing (ResinControlFlowGraph * self,
                                         gconstpointer address)
{
  const ResinControlFlowGraphInsn * insn =
      resin_control_flow_graph_find_insn (self, RESIN_ADDRESS (address));

  if (insn == NULL)
    return NULL;

  return insn->raw;
}

static void
resin_control_flow_graph_discover_ranges (
    ResinControlFlowGraph * self,
    ResinControlFlowGraphFindRangeFunc find_range,
    gpointer user_data)
{
  ResinMemoryRange range;
  guint i;

  if (!find_range (GSIZE_TO_POINTER (self->entry), &range, user_data))
    return;
  resin_control_flow_graph_add_range (self, &range);

  i = 0;
  while (i != self->ranges->len)
  {
    ResinMemoryRange current = g_array_index (self->ranges, ResinMemoryRange, i);
    guint t;

    resin_control_flow_graph_disassemble_range (self, &current);
    i++;

    if (self->ranges->len >= RESIN_CONTROL_FLOW_GRAPH_MAX_RANGES)
      break;

    for (t = 0; t != self->raw_targets->len; t++)
    {
      ResinAddress target = g_array_index (self->raw_targets, ResinAddress, t);
      ResinMemoryRange discovered;

      if (resin_control_flow_graph_address_in_ranges (self, target))
        continue;

      if (find_range (GSIZE_TO_POINTER (target), &discovered, user_data) &&
          !resin_control_flow_graph_address_in_ranges (self,
              discovered.base_address))
      {
        if (self->ranges->len >= RESIN_CONTROL_FLOW_GRAPH_MAX_RANGES)
          break;
        resin_control_flow_graph_add_range (self, &discovered);
      }
    }
  }
}

static void
resin_control_flow_graph_disassemble_range (ResinControlFlowGraph * self,
                                          const ResinMemoryRange * range)
{
  cs_insn * insns;
  size_t count, i;
  ResinControlFlowGraphInsnRun run;

  count = cs_disasm (self->capstone,
      GSIZE_TO_POINTER (range->base_address), range->size,
      range->base_address, 0, &insns);
  if (count == 0)
    return;

  for (i = 0; i != count; i++)
  {
    ResinControlFlowGraphInsn ci;

    resin_control_flow_graph_classify_insn (self, &insns[i], &ci);
    g_array_append_val (self->insns, ci);

    if (ci.ends_block && ci.target != 0)
      g_array_append_val (self->raw_targets, ci.target);
  }

  run.insns = insns;
  run.count = count;
  g_array_append_val (self->insn_runs, run);
}

static void
resin_control_flow_graph_classify_insn (ResinControlFlowGraph * self,
                                      const cs_insn * insn,
                                      ResinControlFlowGraphInsn * ci)
{
  csh capstone = self->capstone;

  ci->raw = insn;
  ci->address = insn->address;
  ci->size = insn->size;
  ci->target = 0;
  ci->ends_block = FALSE;
  ci->falls_through = TRUE;

  if (cs_insn_group (capstone, insn, CS_GRP_RET) ||
      cs_insn_group (capstone, insn, CS_GRP_IRET))
  {
    ci->ends_block = TRUE;
    ci->falls_through = FALSE;
    return;
  }

  if (!cs_insn_group (capstone, insn, CS_GRP_JUMP))
    return;

  ci->ends_block = TRUE;

  switch (self->arch)
  {
    case CS_ARCH_X86:
    {
      const cs_x86 * x86 = &insn->detail->x86;

      ci->falls_through = (insn->id != X86_INS_JMP);

      if (x86->op_count >= 1 && x86->operands[0].type == X86_OP_IMM)
        ci->target = x86->operands[0].imm;

      break;
    }
    case CS_ARCH_ARM64:
    {
      const cs_arm64 * arm64 = &insn->detail->arm64;

      ci->falls_through = (arm64->cc != ARM64_CC_INVALID &&
          arm64->cc != ARM64_CC_AL) || insn->id == ARM64_INS_CBZ ||
          insn->id == ARM64_INS_CBNZ || insn->id == ARM64_INS_TBZ ||
          insn->id == ARM64_INS_TBNZ;

      if (arm64->op_count >= 1 &&
          arm64->operands[arm64->op_count - 1].type == ARM64_OP_IMM)
      {
        ci->target = arm64->operands[arm64->op_count - 1].imm;
      }

      break;
    }
    default:
      ci->falls_through = FALSE;
      break;
  }
}

static void
resin_control_flow_graph_index_branch_targets (ResinControlFlowGraph * self)
{
  guint i;

  for (i = 0; i != self->raw_targets->len; i++)
  {
    ResinAddress target = g_array_index (self->raw_targets, ResinAddress, i);
    if (resin_control_flow_graph_address_in_ranges (self, target))
      g_array_append_val (self->branch_targets, target);
  }

  g_array_sort (self->branch_targets, resin_control_flow_graph_compare_addresses);
}

static void
resin_control_flow_graph_build_blocks (ResinControlFlowGraph * self)
{
  GArray * leaders;
  guint i;

  leaders = g_array_new (FALSE, FALSE, sizeof (ResinAddress));
  resin_control_flow_graph_add_leader (leaders, self->entry);

  for (i = 0; i != self->ranges->len; i++)
  {
    ResinMemoryRange * r = &g_array_index (self->ranges, ResinMemoryRange, i);
    resin_control_flow_graph_add_leader (leaders, r->base_address);
  }

  for (i = 0; i != self->insns->len; i++)
  {
    ResinControlFlowGraphInsn * insn =
        &g_array_index (self->insns, ResinControlFlowGraphInsn, i);
    if (!insn->ends_block)
      continue;

    if (insn->target != 0 &&
        resin_control_flow_graph_address_in_ranges (self, insn->target))
      resin_control_flow_graph_add_leader (leaders, insn->target);

    if (insn->falls_through &&
        resin_control_flow_graph_find_insn (self,
            insn->address + insn->size) != NULL)
    {
      resin_control_flow_graph_add_leader (leaders, insn->address + insn->size);
    }
  }

  g_array_sort (leaders, resin_control_flow_graph_compare_addresses);

  for (i = 0; i != leaders->len; i++)
  {
    ResinControlFlowGraphBlock block;
    ResinAddress next_leader;

    block.start = g_array_index (leaders, ResinAddress, i);
    next_leader = (i + 1 < leaders->len)
        ? g_array_index (leaders, ResinAddress, i + 1)
        : G_MAXUINT64;
    block.end = resin_control_flow_graph_find_block_end (self, block.start,
        next_leader);

    block.num_successors = 0;
    block.predecessors = g_array_new (FALSE, FALSE, sizeof (guint));
    block.idom = RESIN_CONTROL_FLOW_GRAPH_NO_BLOCK;
    block.reverse_postorder = -1;

    if (self->entry >= block.start && self->entry < block.end)
      self->entry_block = self->blocks->len;

    g_array_append_val (self->blocks, block);
  }

  g_array_free (leaders, TRUE);
}

static ResinAddress
resin_control_flow_graph_find_block_end (ResinControlFlowGraph * self,
                                       ResinAddress start,
                                       ResinAddress next_leader)
{
  ResinAddress address = start;

  for (;;)
  {
    const ResinControlFlowGraphInsn * insn =
        resin_control_flow_graph_find_insn (self, address);
    ResinAddress next;

    if (insn == NULL)
      return address;

    next = address + insn->size;

    if (insn->ends_block)
      return next;
    if (resin_control_flow_graph_find_insn (self, next) == NULL)
      return next;
    if (next == next_leader)
      return next;

    address = next;
  }
}

static void
resin_control_flow_graph_build_edges (ResinControlFlowGraph * self)
{
  guint i;

  for (i = 0; i != self->blocks->len; i++)
  {
    ResinControlFlowGraphBlock * block =
        resin_control_flow_graph_get_block (self, i);
    const ResinControlFlowGraphInsn * last = NULL;
    ResinAddress address;
    ResinAddress fallthrough;

    for (address = block->start; address != block->end; )
    {
      last = resin_control_flow_graph_find_insn (self, address);
      if (last == NULL)
        break;
      address += last->size;
    }
    if (last == NULL)
      continue;

    fallthrough = last->address + last->size;

    if (last->ends_block)
    {
      if (last->target != 0)
      {
        guint t = resin_control_flow_graph_block_index_for_address (self,
            last->target);
        if (t != RESIN_CONTROL_FLOW_GRAPH_NO_BLOCK)
          block->successors[block->num_successors++] = t;
      }

      if (last->falls_through &&
          resin_control_flow_graph_find_insn (self, fallthrough) != NULL)
      {
        guint n = resin_control_flow_graph_block_index_for_address (self,
            fallthrough);
        if (n != RESIN_CONTROL_FLOW_GRAPH_NO_BLOCK)
          block->successors[block->num_successors++] = n;
      }
    }
    else if (resin_control_flow_graph_find_insn (self, fallthrough) != NULL)
    {
      guint n = resin_control_flow_graph_block_index_for_address (self,
          fallthrough);
      if (n != RESIN_CONTROL_FLOW_GRAPH_NO_BLOCK)
        block->successors[block->num_successors++] = n;
    }
  }

  for (i = 0; i != self->blocks->len; i++)
  {
    ResinControlFlowGraphBlock * block =
        resin_control_flow_graph_get_block (self, i);
    guint s;

    for (s = 0; s != block->num_successors; s++)
    {
      ResinControlFlowGraphBlock * succ =
          resin_control_flow_graph_get_block (self, block->successors[s]);
      g_array_append_val (succ->predecessors, i);
    }
  }
}

static void
resin_control_flow_graph_compute_dominators (ResinControlFlowGraph * self)
{
  guint n = self->blocks->len;
  guint8 * visited;
  GArray * postorder;
  guint i;
  gboolean changed;

  if (n == 0)
    return;

  visited = g_new0 (guint8, n);
  postorder = g_array_new (FALSE, FALSE, sizeof (guint));
  resin_control_flow_graph_number_blocks (self, self->entry_block, visited,
      postorder);

  for (i = postorder->len; i != 0; i--)
  {
    guint index = g_array_index (postorder, guint, i - 1);
    guint reverse_postorder = postorder->len - i;
    resin_control_flow_graph_get_block (self, index)->reverse_postorder =
        reverse_postorder;
    g_array_append_val (self->reverse_postorder, index);
  }

  resin_control_flow_graph_get_block (self, self->entry_block)->idom =
      self->entry_block;

  do
  {
    changed = FALSE;

    for (i = 0; i != self->reverse_postorder->len; i++)
    {
      guint index = g_array_index (self->reverse_postorder, guint, i);
      ResinControlFlowGraphBlock * block;
      guint new_idom = RESIN_CONTROL_FLOW_GRAPH_NO_BLOCK;
      guint p;

      if (index == self->entry_block)
        continue;

      block = resin_control_flow_graph_get_block (self, index);

      for (p = 0; p != block->predecessors->len; p++)
      {
        guint pred = g_array_index (block->predecessors, guint, p);
        if (resin_control_flow_graph_get_block (self, pred)->idom ==
            RESIN_CONTROL_FLOW_GRAPH_NO_BLOCK)
          continue;

        new_idom = (new_idom == RESIN_CONTROL_FLOW_GRAPH_NO_BLOCK)
            ? pred
            : resin_control_flow_graph_intersect (self, pred, new_idom);
      }

      if (new_idom != RESIN_CONTROL_FLOW_GRAPH_NO_BLOCK &&
          block->idom != new_idom)
      {
        block->idom = new_idom;
        changed = TRUE;
      }
    }
  }
  while (changed);

  g_array_free (postorder, TRUE);
  g_free (visited);
}

static void
resin_control_flow_graph_number_blocks (ResinControlFlowGraph * self,
                                      guint index,
                                      guint8 * visited,
                                      GArray * postorder)
{
  ResinControlFlowGraphBlock * block =
      resin_control_flow_graph_get_block (self, index);
  guint s;

  visited[index] = TRUE;

  for (s = 0; s != block->num_successors; s++)
  {
    guint succ = block->successors[s];
    if (!visited[succ])
      resin_control_flow_graph_number_blocks (self, succ, visited, postorder);
  }

  g_array_append_val (postorder, index);
}

static guint
resin_control_flow_graph_intersect (ResinControlFlowGraph * self,
                                  guint a,
                                  guint b)
{
  while (a != b)
  {
    while (resin_control_flow_graph_get_block (self, a)->reverse_postorder >
        resin_control_flow_graph_get_block (self, b)->reverse_postorder)
      a = resin_control_flow_graph_get_block (self, a)->idom;
    while (resin_control_flow_graph_get_block (self, b)->reverse_postorder >
        resin_control_flow_graph_get_block (self, a)->reverse_postorder)
      b = resin_control_flow_graph_get_block (self, b)->idom;
  }

  return a;
}

static gboolean
resin_control_flow_graph_address_in_ranges (ResinControlFlowGraph * self,
                                          ResinAddress address)
{
  guint i;

  for (i = 0; i != self->ranges->len; i++)
  {
    ResinMemoryRange * r = &g_array_index (self->ranges, ResinMemoryRange, i);
    if (address >= r->base_address && address < r->base_address + r->size)
      return TRUE;
  }

  return FALSE;
}

static ResinAddress
resin_control_flow_graph_range_end_for (ResinControlFlowGraph * self,
                                      ResinAddress address)
{
  guint i;

  for (i = 0; i != self->ranges->len; i++)
  {
    ResinMemoryRange * r = &g_array_index (self->ranges, ResinMemoryRange, i);
    if (address >= r->base_address && address < r->base_address + r->size)
      return r->base_address + r->size;
  }

  return address;
}

static void
resin_control_flow_graph_add_range (ResinControlFlowGraph * self,
                                  const ResinMemoryRange * range)
{
  g_array_append_val (self->ranges, *range);
}

static guint
resin_control_flow_graph_block_index_for_address (ResinControlFlowGraph * self,
                                                ResinAddress address)
{
  guint index;

  if (!g_array_binary_search (self->blocks, &address,
        (GCompareFunc) resin_control_flow_graph_compare_block_to_address, &index))
    return RESIN_CONTROL_FLOW_GRAPH_NO_BLOCK;

  return index;
}

static ResinControlFlowGraphBlock *
resin_control_flow_graph_get_block (ResinControlFlowGraph * self,
                                  guint index)
{
  return &g_array_index (self->blocks, ResinControlFlowGraphBlock, index);
}

static const ResinControlFlowGraphInsn *
resin_control_flow_graph_find_insn (ResinControlFlowGraph * self,
                                  ResinAddress address)
{
  guint index;

  if (!g_array_binary_search (self->insns, &address,
        (GCompareFunc) resin_control_flow_graph_compare_insn_to_address, &index))
    return NULL;

  return &g_array_index (self->insns, ResinControlFlowGraphInsn, index);
}

static ResinAddress
resin_control_flow_graph_next_branch_target (ResinControlFlowGraph * self,
                                           ResinAddress address)
{
  GArray * targets = self->branch_targets;
  guint lo = 0, hi = targets->len;
  ResinAddress next, range_end;

  while (lo < hi)
  {
    guint mid = (lo + hi) / 2;
    ResinAddress t = g_array_index (targets, ResinAddress, mid);

    if (t <= address)
      lo = mid + 1;
    else
      hi = mid;
  }

  next = (lo < targets->len)
      ? g_array_index (targets, ResinAddress, lo)
      : G_MAXUINT64;

  /* A redirect window must not span a gap between ranges. */
  range_end = resin_control_flow_graph_range_end_for (self, address);

  return MIN (next, range_end);
}

static void
resin_control_flow_graph_block_clear (gpointer data)
{
  ResinControlFlowGraphBlock * block = data;

  g_array_free (block->predecessors, TRUE);
}

static void
resin_control_flow_graph_insn_run_clear (gpointer data)
{
  ResinControlFlowGraphInsnRun * run = data;

  cs_free (run->insns, run->count);
}

static void
resin_control_flow_graph_add_leader (GArray * leaders,
                                   ResinAddress address)
{
  guint i;

  for (i = 0; i != leaders->len; i++)
  {
    if (g_array_index (leaders, ResinAddress, i) == address)
      return;
  }

  g_array_append_val (leaders, address);
}

static gint
resin_control_flow_graph_compare_addresses (gconstpointer a,
                                          gconstpointer b)
{
  ResinAddress addr_a = *(const ResinAddress *) a;
  ResinAddress addr_b = *(const ResinAddress *) b;

  if (addr_a < addr_b)
    return -1;
  if (addr_a > addr_b)
    return 1;
  return 0;
}

static gint
resin_control_flow_graph_compare_block_to_address (
    const ResinControlFlowGraphBlock * block,
    const ResinAddress * address)
{
  if (block->end <= *address)
    return -1;
  if (*address < block->start)
    return 1;
  return 0;
}

static gint
resin_control_flow_graph_compare_insn_to_address (
    const ResinControlFlowGraphInsn * insn,
    const ResinAddress * address)
{
  if (insn->address < *address)
    return -1;
  if (insn->address > *address)
    return 1;
  return 0;
}

static gboolean
resin_control_flow_graph_resolve_function_range (gconstpointer address,
                                               ResinMemoryRange * range,
                                               gpointer user_data)
{
  return resin_process_find_function_range (address, range);
}
