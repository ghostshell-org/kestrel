/*
 * Copyright (C) 2026 Håvard Sørbø <havard@hsorbo.no>
 * Copyright (C) 2026 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#include "resin/resinmapper.h"

#include "testutil.h"
#include "resin/resindarwin.h"
#include "resin/resininterceptor.h"

#include <limits.h>
#include <mach/mach.h>
#include <malloc/malloc.h>

#define TESTCASE(NAME) \
    void test_macho_mapper_ ## NAME (void)
#define TESTENTRY(NAME) \
    TESTENTRY_SIMPLE ("Core/MachoMapper", test_macho_mapper, NAME)

TESTLIST_BEGIN (macho_mapper)
  TESTENTRY (tlv_storage_is_per_thread)
  TESTENTRY (tlv_storage_is_freed_on_thread_exit)
  TESTENTRY (tlv_storage_is_freed_by_destructor)
  TESTENTRY (tlv_key_is_released_by_destructor)
TESTLIST_END ()

typedef struct _ResinTestTlvTarget ResinTestTlvTarget;
typedef struct _ResinTestTlvThreadResult ResinTestTlvThreadResult;
typedef struct _ResinTestFreeProbe ResinTestFreeProbe;

struct _ResinTestTlvTarget
{
  ResinDarwinModuleResolver * resolver;
  ResinMapper * mapper;

  void (* constructor) (void);
  void (* destructor) (void);
  guint (* bump) (void);
  gpointer (* counter_address) (void);
};

struct _ResinTestTlvThreadResult
{
  ResinTestTlvTarget * target;
  guint value;
  gpointer address;
};

struct _ResinTestFreeProbe
{
  ResinInterceptor * interceptor;
  ResinInvocationListener * listener;
  gpointer * address;
  gint hit;
};

static void resin_test_tlv_target_open (ResinTestTlvTarget * target);
static void resin_test_tlv_target_remap (ResinTestTlvTarget * target);
static void resin_test_tlv_target_close (ResinTestTlvTarget * target);
static void resin_test_tlv_target_map (ResinTestTlvTarget * target);
static gpointer resin_test_tlv_target_resolve (ResinTestTlvTarget * target,
    const gchar * symbol);
static void resin_test_tlv_target_unmap (ResinTestTlvTarget * target);
static gpointer resin_test_tlv_thread_func (gpointer data);

static void resin_test_free_probe_start (ResinTestFreeProbe * probe,
    gpointer * address);
static void resin_test_free_probe_stop (ResinTestFreeProbe * probe);
static void resin_test_free_probe_on_hit (ResinInvocationContext * context,
    gpointer user_data);

TESTCASE (tlv_storage_is_per_thread)
{
  ResinTestTlvTarget target;
  ResinTestTlvThreadResult result;
  GThread * thread;

  resin_test_tlv_target_open (&target);
  target.constructor ();

  g_assert_cmpuint (target.bump (), ==, 43);
  g_assert_cmpuint (target.bump (), ==, 44);

  result.target = &target;
  thread = g_thread_new ("tlv-thread", resin_test_tlv_thread_func, &result);
  g_thread_join (thread);

  g_assert_cmpuint (result.value, ==, 43);
  g_assert_true (result.address != target.counter_address ());

  g_assert_cmpuint (target.bump (), ==, 45);

  target.destructor ();
  resin_test_tlv_target_close (&target);
}

TESTCASE (tlv_storage_is_freed_on_thread_exit)
{
  ResinTestTlvTarget target;
  ResinTestTlvThreadResult result;
  ResinTestFreeProbe probe;
  GThread * thread;

  resin_test_tlv_target_open (&target);
  target.constructor ();

  result.target = &target;
  result.address = NULL;
  resin_test_free_probe_start (&probe, &result.address);

  thread = g_thread_new ("tlv-thread", resin_test_tlv_thread_func, &result);
  g_thread_join (thread);

  resin_test_free_probe_stop (&probe);

  g_assert_cmpuint (result.value, ==, 43);
  g_assert_true (probe.hit);

  target.destructor ();
  resin_test_tlv_target_close (&target);
}

TESTCASE (tlv_storage_is_freed_by_destructor)
{
  ResinTestTlvTarget target;
  gpointer address;
  ResinTestFreeProbe probe;

  resin_test_tlv_target_open (&target);
  target.constructor ();

  g_assert_cmpuint (target.bump (), ==, 43);
  address = target.counter_address ();

  resin_test_free_probe_start (&probe, &address);
  target.destructor ();
  resin_test_free_probe_stop (&probe);

  g_assert_true (probe.hit);

  resin_test_tlv_target_close (&target);
}

TESTCASE (tlv_key_is_released_by_destructor)
{
  ResinTestTlvTarget target;
  guint i;

  resin_test_tlv_target_open (&target);

  for (i = 0; i != PTHREAD_KEYS_MAX + 1; i++)
  {
    target.constructor ();
    g_assert_cmpuint (target.bump (), ==, 43);
    target.destructor ();
    resin_test_tlv_target_remap (&target);
  }

  resin_test_tlv_target_close (&target);
}

static void
resin_test_tlv_target_open (ResinTestTlvTarget * target)
{
  GError * error = NULL;

  target->resolver = resin_darwin_module_resolver_new (mach_task_self (),
      &error);
  g_assert_no_error (error);

  resin_test_tlv_target_map (target);
}

static void
resin_test_tlv_target_remap (ResinTestTlvTarget * target)
{
  resin_test_tlv_target_unmap (target);
  resin_test_tlv_target_map (target);
}

static void
resin_test_tlv_target_close (ResinTestTlvTarget * target)
{
  resin_test_tlv_target_unmap (target);
  g_object_unref (target->resolver);
}

static void
resin_test_tlv_target_map (ResinTestTlvTarget * target)
{
  GError * error = NULL;

  target->mapper = resin_mapper_new_from_file (RESIN_TESTS_MAPPER_TLV_TARGET,
      RESIN_MODULE_RESOLVER (target->resolver), &error);
  g_assert_no_error (error);

  resin_mapper_map (target->mapper, 0, NULL, &error);
  g_assert_no_error (error);

  target->constructor =
      GSIZE_TO_POINTER (resin_mapper_constructor (target->mapper));
  target->destructor =
      GSIZE_TO_POINTER (resin_mapper_destructor (target->mapper));
  target->bump = resin_test_tlv_target_resolve (target, "resin_test_tlv_bump");
  target->counter_address =
      resin_test_tlv_target_resolve (target, "resin_test_tlv_counter_address");
}

static gpointer
resin_test_tlv_target_resolve (ResinTestTlvTarget * target,
                             const gchar * symbol)
{
  gpointer address;

  address = GSIZE_TO_POINTER (resin_mapper_resolve (target->mapper, symbol));
  g_assert_nonnull (address);

  return address;
}

static void
resin_test_tlv_target_unmap (ResinTestTlvTarget * target)
{
  resin_mapper_unmap (target->mapper);
  g_object_unref (target->mapper);
}

static gpointer
resin_test_tlv_thread_func (gpointer data)
{
  ResinTestTlvThreadResult * result = data;
  ResinTestTlvTarget * target = result->target;

  result->value = target->bump ();
  g_atomic_pointer_set (&result->address, target->counter_address ());

  return NULL;
}

static void
resin_test_free_probe_start (ResinTestFreeProbe * probe,
                           gpointer * address)
{
  gpointer free_impl;

  probe->interceptor = resin_interceptor_obtain ();
  probe->listener = resin_make_probe_listener (resin_test_free_probe_on_hit,
      probe, NULL);
  probe->address = address;
  probe->hit = FALSE;

  free_impl = GSIZE_TO_POINTER (resin_module_find_global_export_by_name ("free"));
  g_assert_nonnull (free_impl);

  g_assert_cmpint (resin_interceptor_attach (probe->interceptor, free_impl,
      probe->listener, NULL), ==, RESIN_ATTACH_OK);
}

static void
resin_test_free_probe_stop (ResinTestFreeProbe * probe)
{
  resin_interceptor_detach (probe->interceptor, probe->listener);
  g_object_unref (probe->listener);
  g_object_unref (probe->interceptor);
}

static void
resin_test_free_probe_on_hit (ResinInvocationContext * context,
                            gpointer user_data)
{
  ResinTestFreeProbe * probe = user_data;
  guint8 * block, * address;

  block = resin_invocation_context_get_nth_argument (context, 0);
  address = g_atomic_pointer_get (probe->address);

  if (address >= block && address < block + malloc_size (block))
    g_atomic_int_set (&probe->hit, TRUE);
}
