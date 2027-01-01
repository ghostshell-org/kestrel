/*
 * Copyright (C) 2026 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#include "resincontrolflowgraph.h"

#include "testutil.h"

#define TESTCASE(NAME) \
    void test_cfg_ ## NAME (void)
#define TESTENTRY(NAME) \
    TESTENTRY_SIMPLE ("Core/ControlFlowGraph", test_cfg, NAME)

TESTLIST_BEGIN (cfg)
  TESTENTRY (single_range_dominators_and_sites)
  TESTENTRY (multi_range_cold_rejoin_excludes_bypassed_site)
TESTLIST_END ()

typedef struct _ResinTestCode ResinTestCode;
typedef struct _ResinCollectedSites ResinCollectedSites;

struct _ResinTestCode
{
  const guint8 * a;
  gsize a_size;
  const guint8 * b;
  gsize b_size;
};

struct _ResinCollectedSites
{
  gconstpointer sites[16];
  gsize capacities[16];
  guint n;
};

static gboolean resin_test_find_range (gconstpointer address,
    ResinMemoryRange * range, gpointer user_data);
static gboolean resin_test_collect_site (gconstpointer site, gsize capacity,
    gpointer user_data);

/*
 * A start_thread-shaped function: a conditional branch to a 2-byte call that is
 * a branch target with no fall-through predecessor.
 *
 *   0x00: test rax, rax
 *   0x03: je   0x09
 *   0x05: call rax
 *   0x07: jmp  0x0c
 *   0x09: call rax        <- target
 *   0x0b: nop
 *   0x0c: ret
 */
TESTCASE (single_range_dominators_and_sites)
{
  static const guint8 code[] = {
    0x48, 0x85, 0xc0, 0x74, 0x04, 0xff, 0xd0, 0xeb, 0x03, 0xff, 0xd0, 0x90,
    0xc3,
  };
  ResinTestCode layout = { code, sizeof (code), NULL, 0 };
  ResinControlFlowGraph * cfg;
  ResinCollectedSites sites = { { NULL, }, };

  cs_arch_register_x86 ();

  cfg = resin_control_flow_graph_new (code, CS_ARCH_X86, CS_MODE_64,
      resin_test_find_range, &layout);

  g_assert_true (
      resin_control_flow_graph_dominates (cfg, code + 0x00, code + 0x09));
  g_assert_true (
      resin_control_flow_graph_dominates (cfg, code + 0x03, code + 0x09));
  g_assert_false (
      resin_control_flow_graph_dominates (cfg, code + 0x05, code + 0x09));

  resin_control_flow_graph_enumerate_dominating_sites (cfg, code + 0x09,
      resin_test_collect_site, &sites);

  g_assert_cmpuint (sites.n, ==, 3);
  g_assert_true (sites.sites[0] == code + 0x09 && sites.capacities[0] == 3);
  g_assert_true (sites.sites[1] == code + 0x03 && sites.capacities[1] == 6);
  g_assert_true (sites.sites[2] == code + 0x00 && sites.capacities[2] == 9);

  resin_control_flow_graph_free (cfg);
}

/*
 * A function split into a hot body and a cold fragment that rejoins the hot
 * path past one instruction, so that instruction is on the fall-through path
 * but bypassed by the cold path — it must not be reported as dominating.
 *
 *   hot  0x00: test rax, rax
 *        0x03: jne  <cold>
 *        0x09: nop            <- bypassed by the cold path
 *        0x0a: call rax       <- target (rejoin point)
 *        0x0c: ret
 *   cold 0x00: nop
 *        0x01: jmp  hot+0x0a
 */
TESTCASE (multi_range_cold_rejoin_excludes_bypassed_site)
{
  static guint8 hot[] = {
    0x48, 0x85, 0xc0, 0x0f, 0x85, 0, 0, 0, 0, 0x90, 0xff, 0xd0, 0xc3,
  };
  static guint8 cold[] = {
    0x90, 0xe9, 0, 0, 0, 0,
  };
  ResinTestCode layout = { hot, sizeof (hot), cold, sizeof (cold) };
  ResinControlFlowGraph * cfg;
  ResinCollectedSites sites = { { NULL, }, };
  guint i;

  cs_arch_register_x86 ();

  *(gint32 *) (hot + 5) = GINT32_TO_LE (
      (gint32) (RESIN_ADDRESS (cold) - (RESIN_ADDRESS (hot) + 0x09)));
  *(gint32 *) (cold + 2) = GINT32_TO_LE (
      (gint32) ((RESIN_ADDRESS (hot) + 0x0a) - (RESIN_ADDRESS (cold) + 0x06)));

  cfg = resin_control_flow_graph_new (hot, CS_ARCH_X86, CS_MODE_64,
      resin_test_find_range, &layout);

  g_assert_true (
      resin_control_flow_graph_dominates (cfg, hot + 0x00, hot + 0x0a));
  g_assert_true (
      resin_control_flow_graph_dominates (cfg, hot + 0x03, hot + 0x0a));
  g_assert_false (
      resin_control_flow_graph_dominates (cfg, hot + 0x09, hot + 0x0a));
  g_assert_false (
      resin_control_flow_graph_dominates (cfg, cold + 0x00, hot + 0x0a));

  resin_control_flow_graph_enumerate_dominating_sites (cfg, hot + 0x0a,
      resin_test_collect_site, &sites);

  for (i = 0; i != sites.n; i++)
  {
    g_assert_true (sites.sites[i] == hot + 0x0a ||
        sites.sites[i] == hot + 0x00 || sites.sites[i] == hot + 0x03);
  }

  resin_control_flow_graph_free (cfg);
}

static gboolean
resin_test_find_range (gconstpointer address,
                     ResinMemoryRange * range,
                     gpointer user_data)
{
  ResinTestCode * code = user_data;
  ResinAddress needle = RESIN_ADDRESS (address);

  if (needle >= RESIN_ADDRESS (code->a) &&
      needle < RESIN_ADDRESS (code->a) + code->a_size)
  {
    range->base_address = RESIN_ADDRESS (code->a);
    range->size = code->a_size;
    return TRUE;
  }

  if (code->b != NULL &&
      needle >= RESIN_ADDRESS (code->b) &&
      needle < RESIN_ADDRESS (code->b) + code->b_size)
  {
    range->base_address = RESIN_ADDRESS (code->b);
    range->size = code->b_size;
    return TRUE;
  }

  return FALSE;
}

static gboolean
resin_test_collect_site (gconstpointer site,
                       gsize capacity,
                       gpointer user_data)
{
  ResinCollectedSites * collected = user_data;

  collected->sites[collected->n] = site;
  collected->capacities[collected->n] = capacity;
  collected->n++;

  return TRUE;
}
