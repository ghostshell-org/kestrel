/*
 * Copyright (C) 2016-2024 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 * Copyright (C) 2026 Håvard Sørbø <havard@hsorbo.no>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#include "resinapiresolver.h"

#include "resinswiftapiresolver-priv.h"
#include "testutil.h"
#ifdef HAVE_DARWIN
# include "backend-darwin/resinobjcapiresolver-priv.h"
#endif
#ifdef HAVE_ANDROID
# include "resin/resinandroid.h"
#endif

#include <string.h>
#ifdef HAVE_WINDOWS
# include <windows.h>
#else
# include <dlfcn.h>
#endif
#ifdef HAVE_ELF
# include <stdlib.h>
#endif

#define TESTCASE(NAME) \
    void test_api_resolver_ ## NAME ( \
        TestApiResolverFixture * fixture, gconstpointer data)
#define TESTENTRY(NAME) \
    TESTENTRY_WITH_FIXTURE ("Core/ApiResolver", test_api_resolver, NAME, \
        TestApiResolverFixture)

typedef struct _TestApiResolverFixture TestApiResolverFixture;
typedef struct _TestForEachContext TestForEachContext;

struct _TestApiResolverFixture
{
  ResinApiResolver * resolver;
};

struct _TestForEachContext
{
  gboolean value_to_return;
  guint number_of_calls;
};

static void
test_api_resolver_fixture_setup (TestApiResolverFixture * fixture,
                                 gconstpointer data)
{
}

static void
test_api_resolver_fixture_teardown (TestApiResolverFixture * fixture,
                                    gconstpointer data)
{
  g_clear_object (&fixture->resolver);
}

static gboolean check_module_import (const ResinApiDetails * details,
    gpointer user_data);
static gboolean check_section (const ResinApiDetails * details,
    gpointer user_data);
static gboolean match_found_cb (const ResinApiDetails * details,
    gpointer user_data);
static GHashTable * make_match_table (void);
static gboolean collect_match (const ResinApiDetails * details,
    gpointer user_data);
static gboolean resolve_method_impl (const ResinApiDetails * details,
    gpointer user_data);
