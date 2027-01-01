/*
 * Copyright (C) 2026 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#include "resin/resinmapper.h"

#include "testutil.h"
#include "resin/resinelfmoduleresolver.h"
#include "resin/resinnativeprocessmemory.h"
#ifdef HAVE_WINDOWS
# include "resin/resinwindows.h"
#endif
#ifdef HAVE_DARWIN
# include "resin/resindarwin.h"
#else
# include "resin/resinnativemoduleresolver.h"
#endif

#include <string.h>
#ifdef HAVE_WINDOWS
# include <windows.h>
# include <psapi.h>
#else
# include <dlfcn.h>
# include <signal.h>
# include <unistd.h>
# include <sys/wait.h>
# if defined (HAVE_LINUX) && defined (HAVE_ARM64)
#  include <sys/auxv.h>
# endif
#endif

#define TESTCASE(NAME) \
    void test_mapper_ ## NAME (void)
#define TESTENTRY(NAME) \
    TESTENTRY_SIMPLE ("Core/Mapper", test_mapper, NAME)

#if defined (HAVE_WINDOWS)
# define RESIN_TEST_MAPPER_TARGET "mapper-target.dll"
#elif defined (HAVE_DARWIN)
# define RESIN_TEST_MAPPER_TARGET "mapper-target.dylib"
#else
# define RESIN_TEST_MAPPER_TARGET "mapper-target.so"
#endif

#if !defined (HAVE_WINDOWS) && !defined (HAVE_DARWIN)
# define RESIN_TEST_HAVE_POOL_MEMORY 1
# define RESIN_TEST_POOL_SIZE (16 * 1024 * 1024)

# define RESIN_TEST_TYPE_POOL_MEMORY (resin_test_pool_memory_get_type ())
G_DECLARE_FINAL_TYPE (ResinTestPoolMemory, resin_test_pool_memory, RESIN_TEST,
    POOL_MEMORY, GObject)
#endif

#ifdef HAVE_LINUX
# define RESIN_TEST_IFUNC_ARG_HWCAP (G_GUINT64_CONSTANT (1) << 62)

# define RESIN_TEST_TYPE_INDIRECT_RESOLVER \
    (resin_test_indirect_resolver_get_type ())
G_DECLARE_FINAL_TYPE (ResinTestIndirectResolver, resin_test_indirect_resolver,
    RESIN_TEST, INDIRECT_RESOLVER, GObject)
#endif

TESTLIST_BEGIN (mapper)
  TESTENTRY (exports_can_be_resolved_and_called)
  TESTENTRY (extra_memory_follows_mapping)
  TESTENTRY (exports_can_be_enumerated)
  TESTENTRY (constructor_runs_initializers)
  TESTENTRY (destructor_runs_finalizers)
  TESTENTRY (imports_are_resolved)
  TESTENTRY (tls_storage_is_per_thread)
  TESTENTRY (tls_storage_for_multiple_modules)
  TESTENTRY (tls_storage_survives_remapping)
  TESTENTRY (maps_into_another_process)
  TESTENTRY (maps_tls_into_another_process)
#ifdef HAVE_LINUX
  TESTENTRY (indirect_imports_are_resolved)
#endif
#if defined (HAVE_LINUX) && defined (__GLIBC__)
  TESTENTRY (elf_resolver_agrees_with_loader)
  TESTENTRY (elf_resolver_supports_memory_snapshot)
#endif
#ifdef HAVE_WINDOWS
  TESTENTRY (code_is_shared_section_view)
  TESTENTRY (windows_resolver_agrees_with_loader)
  TESTENTRY (windows_resolver_supports_suspended_process)
#endif
TESTLIST_END ()

typedef struct _ResinTestTarget ResinTestTarget;
typedef struct _ResinTestExportSearch ResinTestExportSearch;
typedef struct _ResinTestTlsThreadContext ResinTestTlsThreadContext;
typedef struct _ResinTestMultiTlsContext ResinTestMultiTlsContext;
typedef struct _ResinTestRemote ResinTestRemote;
#if defined (HAVE_LINUX) && defined (__GLIBC__)
typedef struct _ResinTestSnapshot ResinTestSnapshot;
#endif
#ifdef HAVE_WINDOWS
typedef struct _ResinTestLoaderComparison ResinTestLoaderComparison;
#endif
#ifdef HAVE_DARWIN
typedef struct _ResinTestTaskPortMessage ResinTestTaskPortMessage;
typedef struct _ResinTestTaskPortReceipt ResinTestTaskPortReceipt;
#endif

struct _ResinTestTarget
{
  ResinModuleResolver * resolver;
  ResinMapper * mapper;

  void (* constructor) (void);
  void (* destructor) (void);
};

struct _ResinTestExportSearch
{
  const gchar * name;
  ResinAddress address;
};

struct _ResinTestTlsThreadContext
{
  int (* get) (void);
  void (* set) (int value);
  int observed_initial;
};

struct _ResinTestMultiTlsContext
{
  int (* get_a) (void);
  int (* get_b) (void);
  int observed_a;
  int observed_b;
};

struct _ResinTestRemote
{
  ResinModuleResolver * resolver;
  ResinMapper * mapper;

  ResinProcessMemory * memory;
#ifdef RESIN_TEST_HAVE_POOL_MEMORY
  gpointer pool;
#endif
#ifdef HAVE_WINDOWS
  HANDLE process;
#else
  ResinProcessId pid;
  int to_victim;
  int from_victim;
#endif
#ifdef HAVE_DARWIN
  mach_port_t task;
#endif
};

#ifdef HAVE_WINDOWS
struct _ResinTestLoaderComparison
{
  HMODULE local;
  ResinModule * resolved;
};
#endif

#ifdef RESIN_TEST_HAVE_POOL_MEMORY
struct _ResinTestPoolMemory
{
  GObject parent;

  ResinProcessMemory * inner;
  ResinAddress cursor;
  ResinAddress end;
};
#endif

#if defined (HAVE_LINUX) && defined (__GLIBC__)
struct _ResinTestSnapshot
{
  ResinAddress base;
  guint8 * data;
};
#endif

#ifdef HAVE_LINUX
struct _ResinTestIndirectResolver
{
  GObject parent;

  ResinModuleResolver * inner;
};
#endif

#ifdef HAVE_DARWIN
struct _ResinTestTaskPortMessage
{
  mach_msg_header_t header;
  mach_msg_body_t body;
  mach_msg_port_descriptor_t task;
};

struct _ResinTestTaskPortReceipt
{
  ResinTestTaskPortMessage message;
  mach_msg_trailer_t trailer;
};
#endif

static void resin_test_target_open (ResinTestTarget * target);
static void resin_test_target_close (ResinTestTarget * target);
static gboolean resin_test_store_export (const ResinExportDetails * details,
    gpointer user_data);
static gpointer resin_test_tls_thread (gpointer data);
static gpointer resin_test_multi_tls_thread (gpointer data);
static gboolean resin_test_remote_open (ResinTestRemote * remote);
static GBytes * resin_test_target_read (void);
static ResinModuleResolver * resin_test_resolver_new (void);
static void resin_test_remote_close (ResinTestRemote * remote);
static void resin_test_remote_spawn_victim (ResinTestRemote * remote);
static gboolean resin_test_remote_is_accessible (ResinTestRemote * remote);
static int resin_test_remote_call (ResinTestRemote * remote, ResinAddress function);
static void resin_test_remote_kill_victim (ResinTestRemote * remote);
#if defined (HAVE_LINUX) && defined (__GLIBC__)
static gboolean resin_test_copy_range (const ResinRangeDetails * details,
    gpointer user_data);
#endif
#ifdef HAVE_WINDOWS
static gboolean resin_test_compare_with_loader (
    const ResinPeExportDetails * details, gpointer user_data);
#endif
#ifdef HAVE_DARWIN
static void resin_test_send_task_port (void);
static mach_port_t resin_test_receive_task_port (mach_port_t channel);
#endif

#ifdef RESIN_TEST_HAVE_POOL_MEMORY
static void resin_test_pool_memory_iface_init (gpointer g_iface,
    gpointer iface_data);
static void resin_test_pool_memory_dispose (GObject * object);
static ResinProcessMemory * resin_test_pool_memory_new (ResinProcessMemory * inner,
    gpointer pool, gsize size);
static ResinProcessId resin_test_pool_memory_get_pid (ResinProcessMemory * memory);
static ResinAddress resin_test_pool_memory_alloc (ResinProcessMemory * memory,
    gsize size, gsize alignment);
static void resin_test_pool_memory_free (ResinProcessMemory * memory,
    ResinAddress address, gsize size);
static gboolean resin_test_pool_memory_read (ResinProcessMemory * memory,
    ResinAddress address, gpointer buffer, gsize size);
static gboolean resin_test_pool_memory_write (ResinProcessMemory * memory,
    ResinAddress address, gconstpointer data, gsize size);
static gboolean resin_test_pool_memory_protect (ResinProcessMemory * memory,
    ResinAddress address, gsize size, ResinPageProtection prot);
static gboolean resin_test_pool_memory_mark_code (ResinProcessMemory * memory,
    ResinAddress address, gsize size);

G_DEFINE_TYPE_WITH_CODE (ResinTestPoolMemory,
                         resin_test_pool_memory,
                         G_TYPE_OBJECT,
                         G_IMPLEMENT_INTERFACE (RESIN_TYPE_PROCESS_MEMORY,
                             resin_test_pool_memory_iface_init))
#endif

#ifdef HAVE_LINUX
static void resin_test_indirect_resolver_iface_init (gpointer g_iface,
    gpointer iface_data);
static void resin_test_indirect_resolver_dispose (GObject * object);
static ResinModule * resin_test_indirect_resolver_find_module_by_name (
    ResinModuleResolver * resolver, const gchar * name);
static ResinAddress resin_test_indirect_resolver_find_dynamic_address (
    ResinModuleResolver * resolver, const gchar * symbol);
static gboolean resin_test_indirect_resolver_find_dynamic_symbol (
    ResinModuleResolver * resolver, const gchar * symbol,
    ResinDynamicSymbolDetails * details);
static gpointer resin_test_resolve_getpid (guint64 hwcap, const guint64 * arg);
static gpointer resin_test_resolve_memcpy (guint64 hwcap, const guint64 * arg);
static void resin_test_check_ifunc_arguments (guint64 hwcap,
    const guint64 * arg);
static unsigned int resin_test_indirect_getpid (void);

G_DEFINE_TYPE_WITH_CODE (ResinTestIndirectResolver,
                         resin_test_indirect_resolver,
                         G_TYPE_OBJECT,
                         G_IMPLEMENT_INTERFACE (RESIN_TYPE_MODULE_RESOLVER,
                             resin_test_indirect_resolver_iface_init))

static guint resin_test_ifunc_resolver_calls;
#endif

TESTCASE (exports_can_be_resolved_and_called)
{
  ResinTestTarget target;
  int (* sum) (int a, int b);

  resin_test_target_open (&target);

  sum = GSIZE_TO_POINTER (
      resin_mapper_resolve (target.mapper, "resin_test_mapper_sum"));
  g_assert_nonnull (sum);
  g_assert_cmpint (sum (3, 4), ==, 7);

  resin_test_target_close (&target);
}

TESTCASE (extra_memory_follows_mapping)
{
  ResinModuleResolver * resolver;
  ResinMapper * mapper;
  GError * error = NULL;
  ResinAddress extra;
  const ResinMemoryRange * range;
  gsize page_size;
  ResinMapperConstructor constructor;
  int (* sum) (int a, int b);
  ResinMapperDestructor destructor;

  resolver = resin_test_resolver_new ();

  mapper = resin_mapper_new_take_blob (RESIN_TEST_MAPPER_TARGET,
      resin_test_target_read (), resolver, &error);
  g_assert_no_error (error);

  resin_mapper_map (mapper, 1, &extra, &error);
  g_assert_no_error (error);

  range = resin_mapper_get_range (mapper);
  page_size = resin_query_page_size ();
  g_assert_cmphex (extra + page_size, ==,
      range->base_address + range->size);

  memset (GSIZE_TO_POINTER (extra), 0xcc, page_size);

  constructor = GSIZE_TO_POINTER (resin_mapper_constructor (mapper));
  g_assert_cmphex (resin_strip_code_address (RESIN_ADDRESS (constructor)), <,
      extra);
  constructor ();

  sum = GSIZE_TO_POINTER (resin_mapper_resolve (mapper, "resin_test_mapper_sum"));
  g_assert_cmpint (sum (3, 4), ==, 7);

  destructor = GSIZE_TO_POINTER (resin_mapper_destructor (mapper));
  destructor ();

  resin_mapper_unmap (mapper);
  g_object_unref (mapper);
  g_object_unref (resolver);
}

TESTCASE (exports_can_be_enumerated)
{
  ResinTestTarget target;
  ResinTestExportSearch search;

  resin_test_target_open (&target);

  search.name = "resin_test_mapper_sum";
  search.address = 0;
  resin_mapper_enumerate_exports (target.mapper, resin_test_store_export, &search);

  g_assert_cmphex (search.address, !=, 0);
  g_assert_cmphex (resin_strip_code_address (search.address), ==,
      resin_strip_code_address (
          resin_mapper_resolve (target.mapper, "resin_test_mapper_sum")));

  resin_test_target_close (&target);
}

TESTCASE (constructor_runs_initializers)
{
  ResinTestTarget target;
  int (* get_magic) (void);

  resin_test_target_open (&target);

  get_magic = GSIZE_TO_POINTER (
      resin_mapper_resolve (target.mapper, "resin_test_mapper_get_magic"));
  g_assert_nonnull (get_magic);
  g_assert_cmphex (get_magic (), ==, 0x1337);

  resin_test_target_close (&target);
}

TESTCASE (destructor_runs_finalizers)
{
  ResinTestTarget target;
  int (* get_magic) (void);

  resin_test_target_open (&target);

  get_magic = GSIZE_TO_POINTER (
      resin_mapper_resolve (target.mapper, "resin_test_mapper_get_magic"));
  g_assert_cmpint (get_magic (), ==, 0x1337);

  target.destructor ();
  g_assert_cmpint (get_magic (), ==, 0);

  resin_mapper_unmap (target.mapper);
  g_object_unref (target.mapper);
  g_object_unref (target.resolver);
}

TESTCASE (imports_are_resolved)
{
  ResinTestTarget target;
  unsigned int (* get_pid) (void);

  resin_test_target_open (&target);

  get_pid = GSIZE_TO_POINTER (
      resin_mapper_resolve (target.mapper, "resin_test_mapper_get_pid"));
  g_assert_nonnull (get_pid);
  g_assert_cmpuint (get_pid (), ==, resin_process_get_id ());

  resin_test_target_close (&target);
}

TESTCASE (tls_storage_is_per_thread)
{
  ResinTestTarget target;
  ResinTestTlsThreadContext ctx;
  GThread * thread;

  resin_test_target_open (&target);

  ctx.get = GSIZE_TO_POINTER (
      resin_mapper_resolve (target.mapper, "resin_test_mapper_tls_get"));
  ctx.set = GSIZE_TO_POINTER (
      resin_mapper_resolve (target.mapper, "resin_test_mapper_tls_set"));
  g_assert_nonnull (ctx.get);
  g_assert_nonnull (ctx.set);

  g_assert_cmphex (ctx.get (), ==, 0x1234);
  ctx.set (0xaaaa);
  g_assert_cmphex (ctx.get (), ==, 0xaaaa);

  ctx.observed_initial = 0;
  thread = g_thread_new ("tls-probe", resin_test_tls_thread, &ctx);
  g_thread_join (thread);

  g_assert_cmphex (ctx.observed_initial, ==, 0x1234);
  g_assert_cmphex (ctx.get (), ==, 0xaaaa);

  resin_test_target_close (&target);
}

TESTCASE (tls_storage_for_multiple_modules)
{
  ResinTestTarget a, b;
  ResinTestMultiTlsContext multi;
  GThread * thread;
  ResinTestTlsThreadContext solo;

  resin_test_target_open (&a);
  resin_test_target_open (&b);

  multi.get_a = GSIZE_TO_POINTER (
      resin_mapper_resolve (a.mapper, "resin_test_mapper_tls_get"));
  multi.get_b = GSIZE_TO_POINTER (
      resin_mapper_resolve (b.mapper, "resin_test_mapper_tls_get"));
  g_assert_nonnull (multi.get_a);
  g_assert_nonnull (multi.get_b);

  g_assert_cmphex (multi.get_a (), ==, 0x1234);
  g_assert_cmphex (multi.get_b (), ==, 0x1234);

  multi.observed_a = 0;
  multi.observed_b = 0;
  thread = g_thread_new ("tls-multi", resin_test_multi_tls_thread, &multi);
  g_thread_join (thread);
  g_assert_cmphex (multi.observed_a, ==, 0x1234);
  g_assert_cmphex (multi.observed_b, ==, 0x1234);

  resin_test_target_close (&a);

  solo.get = multi.get_b;
  solo.set = GSIZE_TO_POINTER (
      resin_mapper_resolve (b.mapper, "resin_test_mapper_tls_set"));
  solo.observed_initial = 0;
  thread = g_thread_new ("tls-solo", resin_test_tls_thread, &solo);
  g_thread_join (thread);
  g_assert_cmphex (solo.observed_initial, ==, 0x1234);

  resin_test_target_close (&b);
}

TESTCASE (tls_storage_survives_remapping)
{
  ResinTestTarget target;
  int (* get) (void);

  resin_test_target_open (&target);
  resin_test_target_close (&target);

  resin_test_target_open (&target);

  get = GSIZE_TO_POINTER (
      resin_mapper_resolve (target.mapper, "resin_test_mapper_tls_get"));
  g_assert_cmphex (get (), ==, 0x1234);

  resin_test_target_close (&target);
}

#ifdef HAVE_LINUX

TESTCASE (indirect_imports_are_resolved)
{
  ResinModuleResolver * resolver;
  ResinMapper * mapper;
  GError * error = NULL;
  ResinMapperConstructor constructor;
  unsigned int (* get_pid) (void);
  int (* tls_get) (void);
  ResinMapperDestructor destructor;

  resin_test_ifunc_resolver_calls = 0;

  resolver = g_object_new (RESIN_TEST_TYPE_INDIRECT_RESOLVER, NULL);

  mapper = resin_mapper_new_take_blob (RESIN_TEST_MAPPER_TARGET,
      resin_test_target_read (), resolver, &error);
  g_assert_no_error (error);

  resin_mapper_map (mapper, 0, NULL, &error);
  g_assert_no_error (error);

  constructor = GSIZE_TO_POINTER (resin_mapper_constructor (mapper));
  constructor ();
  g_assert_cmpuint (resin_test_ifunc_resolver_calls, ==, 2);

  get_pid = GSIZE_TO_POINTER (
      resin_mapper_resolve (mapper, "resin_test_mapper_get_pid"));
  g_assert_cmpuint (get_pid (), ==, 0x4242);

  tls_get = GSIZE_TO_POINTER (
      resin_mapper_resolve (mapper, "resin_test_mapper_tls_get"));
  g_assert_cmphex (tls_get (), ==, 0x1234);

  destructor = GSIZE_TO_POINTER (resin_mapper_destructor (mapper));
  destructor ();

  resin_mapper_unmap (mapper);
  g_object_unref (mapper);
  g_object_unref (resolver);
}

#endif

#if defined (HAVE_LINUX) && defined (__GLIBC__)

TESTCASE (elf_resolver_agrees_with_loader)
{
  ResinModule * libc;
  void * libc_handle;
  ResinElfModule * elf;
  ResinElfModuleResolver * resolver;
  ResinDynamicSymbolDetails details;

  libc = resin_process_get_libc_module ();
  libc_handle = dlopen (resin_module_get_path (libc), RTLD_LAZY | RTLD_NOLOAD);
  g_assert_nonnull (libc_handle);
  elf = resin_elf_module_new_from_file (resin_module_get_path (libc), NULL);
  g_assert_nonnull (elf);

  resolver = resin_elf_module_resolver_new ();
  resin_elf_module_resolver_add_module (resolver, elf,
      resin_module_get_range (libc)->base_address);

  g_assert_true (resin_module_resolver_find_dynamic_symbol (
      RESIN_MODULE_RESOLVER (resolver), "getpid", &details));
  g_assert_false (details.indirect);
  g_assert_cmphex (details.address, ==,
      RESIN_ADDRESS (dlsym (libc_handle, "getpid")));

  g_assert_true (resin_module_resolver_find_dynamic_symbol (
      RESIN_MODULE_RESOLVER (resolver), "pthread_cond_wait", &details));
  g_assert_cmphex (details.address, ==,
      RESIN_ADDRESS (dlsym (libc_handle, "pthread_cond_wait")));

#ifdef HAVE_I386
  if (GLIB_SIZEOF_VOID_P == 8)
  {
    gpointer (* resolve_strlen) (void);

    g_assert_true (resin_module_resolver_find_dynamic_symbol (
        RESIN_MODULE_RESOLVER (resolver), "strlen", &details));
    g_assert_true (details.indirect);
    g_assert_cmphex (resin_module_resolver_find_dynamic_address (
        RESIN_MODULE_RESOLVER (resolver), "strlen"), ==, 0);

    resolve_strlen = GSIZE_TO_POINTER (details.address);
    g_assert_true (resolve_strlen () == dlsym (libc_handle, "strlen"));
  }
#endif

  g_object_unref (resolver);
  g_object_unref (elf);
  dlclose (libc_handle);
}

TESTCASE (elf_resolver_supports_memory_snapshot)
{
  ResinModule * libc;
  const ResinMemoryRange * range;
  void * libc_handle;
  ResinTestSnapshot snapshot;
  GBytes * blob;
  ResinElfModule * elf;
  GError * error = NULL;
  const gchar * soname;
  ResinElfModuleResolver * resolver;
  ResinDynamicSymbolDetails details;

  libc = resin_process_get_libc_module ();
  range = resin_module_get_range (libc);
  libc_handle = dlopen (resin_module_get_path (libc), RTLD_LAZY | RTLD_NOLOAD);
  g_assert_nonnull (libc_handle);

  snapshot.base = range->base_address;
  snapshot.data = g_malloc0 (range->size);
  resin_module_enumerate_ranges (libc, RESIN_PAGE_READ, resin_test_copy_range,
      &snapshot);
  blob = g_bytes_new_take (snapshot.data, range->size);

  elf = g_object_new (RESIN_TYPE_ELF_MODULE,
      "base-address", range->base_address,
      "source-path", resin_module_get_path (libc),
      "source-blob", blob,
      "source-mode", RESIN_ELF_SOURCE_MODE_ONLINE,
      NULL);
  g_assert_true (resin_elf_module_load (elf, &error));
  g_assert_no_error (error);

  soname = resin_elf_module_get_soname (elf);
  g_assert_true ((const guint8 *) soname >= snapshot.data &&
      (const guint8 *) soname < snapshot.data + range->size);

  resolver = resin_elf_module_resolver_new ();
  resin_elf_module_resolver_add_module (resolver, elf, range->base_address);

  g_assert_true (resin_module_resolver_find_dynamic_symbol (
      RESIN_MODULE_RESOLVER (resolver), "getpid", &details));
  g_assert_cmphex (details.address, ==,
      RESIN_ADDRESS (dlsym (libc_handle, "getpid")));

  g_object_unref (resolver);
  g_object_unref (elf);
  g_bytes_unref (blob);
  dlclose (libc_handle);
}

#endif

TESTCASE (maps_into_another_process)
{
  ResinTestRemote remote;
  ResinAddress get_magic;

  if (!resin_test_remote_open (&remote))
    return;

  get_magic = resin_mapper_resolve (remote.mapper, "resin_test_mapper_get_magic");
  g_assert_cmphex (get_magic, !=, 0);
  g_assert_cmphex (resin_test_remote_call (&remote, get_magic), ==, 0x1337);

  resin_test_remote_close (&remote);
}

TESTCASE (maps_tls_into_another_process)
{
  ResinTestRemote remote;
  ResinAddress tls_get;

  if (!resin_test_remote_open (&remote))
    return;

  tls_get = resin_mapper_resolve (remote.mapper, "resin_test_mapper_tls_get");
  g_assert_cmphex (tls_get, !=, 0);
  g_assert_cmphex (resin_test_remote_call (&remote, tls_get), ==, 0x1234);

  resin_test_remote_close (&remote);
}

#ifdef HAVE_WINDOWS

TESTCASE (code_is_shared_section_view)
{
  ResinTestTarget local;
  ResinTestRemote remote;
  int (* sum) (int a, int b);
  MEMORY_BASIC_INFORMATION mbi;
  BOOL (WINAPI * query_working_set_ex) (HANDLE process, PVOID info, DWORD size);
  PSAPI_WORKING_SET_EX_INFORMATION page;

  resin_test_target_open (&local);
  if (!resin_test_remote_open (&remote))
    return;

  sum = GSIZE_TO_POINTER (
      resin_mapper_resolve (local.mapper, "resin_test_mapper_sum"));
  g_assert_cmpint (sum (3, 4), ==, 7);

  g_assert_cmpuint (VirtualQuery (sum, &mbi, sizeof (mbi)), ==, sizeof (mbi));
  g_assert_cmphex (mbi.Type, ==, MEM_MAPPED);

  query_working_set_ex = GSIZE_TO_POINTER (GetProcAddress (
      GetModuleHandleW (L"psapi.dll"), "QueryWorkingSetEx"));
  page.VirtualAddress = sum;
  g_assert_true (query_working_set_ex (GetCurrentProcess (), &page,
      sizeof (page)));
  g_assert_true (page.VirtualAttributes.Valid);
  g_assert_true (page.VirtualAttributes.Shared);

  g_assert_cmpuint (VirtualQueryEx (remote.process, GSIZE_TO_POINTER (
      resin_mapper_resolve (remote.mapper, "resin_test_mapper_sum")),
      &mbi, sizeof (mbi)), ==, sizeof (mbi));
  g_assert_cmphex (mbi.Type, ==, MEM_MAPPED);

  resin_test_remote_close (&remote);
  resin_test_target_close (&local);
}

TESTCASE (windows_resolver_agrees_with_loader)
{
  ResinWindowsModuleResolver * resolver;
  ResinTestLoaderComparison comparison;
  ResinPeModule * pe;

  resolver = resin_windows_module_resolver_new (GetCurrentProcess ());

  comparison.local = GetModuleHandleW (L"kernel32.dll");
  comparison.resolved = resin_module_resolver_find_module_by_name (
      RESIN_MODULE_RESOLVER (resolver), "kernel32.dll");
  g_assert_nonnull (comparison.resolved);

  pe = resin_pe_module_new_from_memory (RESIN_ADDRESS (comparison.local), NULL);
  resin_pe_module_enumerate_exports (pe, resin_test_compare_with_loader,
      &comparison);
  g_object_unref (pe);

  g_object_unref (comparison.resolved);
  g_object_unref (resolver);
}

TESTCASE (windows_resolver_supports_suspended_process)
{
  STARTUPINFOA si = { 0, };
  PROCESS_INFORMATION pi;
  ResinWindowsModuleResolver * resolver;
  ResinModule * kernel32;

  si.cb = sizeof (si);
  g_assert_true (CreateProcessA (RESIN_TESTS_MAPPER_VICTIM, NULL, NULL, NULL,
      FALSE, CREATE_NO_WINDOW | CREATE_SUSPENDED, NULL, NULL, &si, &pi));
  CloseHandle (pi.hThread);

  resolver = resin_windows_module_resolver_new (pi.hProcess);

  kernel32 = resin_module_resolver_find_module_by_name (
      RESIN_MODULE_RESOLVER (resolver), "kernel32.dll");
  g_assert_nonnull (kernel32);
  g_assert_cmphex (resin_module_get_range (kernel32)->base_address, ==,
      RESIN_ADDRESS (GetModuleHandleW (L"kernel32.dll")));

  g_object_unref (kernel32);
  g_object_unref (resolver);

  TerminateProcess (pi.hProcess, 0);
  CloseHandle (pi.hProcess);
}

#endif

static void
resin_test_target_open (ResinTestTarget * target)
{
  GBytes * blob;
  GError * error = NULL;

  blob = resin_test_target_read ();

  target->resolver = resin_test_resolver_new ();

  target->mapper = resin_mapper_new_take_blob (RESIN_TEST_MAPPER_TARGET, blob,
      target->resolver, &error);
  g_assert_no_error (error);

  resin_mapper_map (target->mapper, 0, NULL, &error);
  g_assert_no_error (error);

  target->constructor =
      GSIZE_TO_POINTER (resin_mapper_constructor (target->mapper));
  target->destructor =
      GSIZE_TO_POINTER (resin_mapper_destructor (target->mapper));

  target->constructor ();
}

static void
resin_test_target_close (ResinTestTarget * target)
{
  target->destructor ();

  resin_mapper_unmap (target->mapper);
  g_object_unref (target->mapper);
  g_object_unref (target->resolver);
}

static gboolean
resin_test_store_export (const ResinExportDetails * details,
                       gpointer user_data)
{
  ResinTestExportSearch * search = user_data;

  if (strcmp (details->name, search->name) != 0)
    return TRUE;

  search->address = details->address;

  return FALSE;
}

static gpointer
resin_test_tls_thread (gpointer data)
{
  ResinTestTlsThreadContext * ctx = data;

  ctx->observed_initial = ctx->get ();
  ctx->set (0xbbbb);

  return NULL;
}

static gpointer
resin_test_multi_tls_thread (gpointer data)
{
  ResinTestMultiTlsContext * ctx = data;

  ctx->observed_a = ctx->get_a ();
  ctx->observed_b = ctx->get_b ();

  return NULL;
}

static gboolean
resin_test_remote_open (ResinTestRemote * remote)
{
  GBytes * blob;
  GError * error = NULL;

  resin_test_remote_spawn_victim (remote);
  if (!resin_test_remote_is_accessible (remote))
    goto inaccessible;

  blob = resin_test_target_read ();

#ifdef HAVE_WINDOWS
  remote->resolver =
      RESIN_MODULE_RESOLVER (resin_windows_module_resolver_new (remote->process));
#else
  remote->resolver = resin_test_resolver_new ();
#endif

  remote->mapper = resin_mapper_new_take_blob (RESIN_TEST_MAPPER_TARGET, blob,
      remote->resolver, &error);
  g_assert_no_error (error);

  resin_mapper_set_target (remote->mapper, remote->memory);

  resin_mapper_map (remote->mapper, 0, NULL, &error);
  g_assert_no_error (error);

  resin_test_remote_call (remote, resin_mapper_constructor (remote->mapper));

  return TRUE;

inaccessible:
  {
    resin_test_remote_kill_victim (remote);
    g_object_unref (remote->memory);

    g_print ("<skipping, not supported on this system> ");
    return FALSE;
  }
}

static GBytes *
resin_test_target_read (void)
{
  gchar * data_dir, * path;
  gchar * contents;
  gsize length;

  data_dir = test_util_get_data_dir ();
  path = g_build_filename (data_dir, RESIN_TEST_MAPPER_TARGET, NULL);
  g_assert_true (g_file_get_contents (path, &contents, &length, NULL));
  g_free (path);
  g_free (data_dir);

#ifdef HAVE_WINDOWS
  {
    HANDLE section;
    gpointer view;
    GBytes * blob;

    section = CreateFileMappingW (INVALID_HANDLE_VALUE, NULL,
        PAGE_EXECUTE_READWRITE, 0, (DWORD) length, NULL);
    g_assert_nonnull (section);

    view = MapViewOfFile (section, FILE_MAP_WRITE, 0, 0, length);
    memcpy (view, contents, length);
    UnmapViewOfFile (view);
    g_free (contents);

    blob = resin_windows_bytes_new_from_section (section, 0, length, NULL);
    CloseHandle (section);
    g_assert_nonnull (blob);

    return blob;
  }
#else
  return g_bytes_new_take (contents, length);
#endif
}

static ResinModuleResolver *
resin_test_resolver_new (void)
{
#ifdef HAVE_DARWIN
  return RESIN_MODULE_RESOLVER (
      resin_darwin_module_resolver_new (mach_task_self (), NULL));
#else
  return RESIN_MODULE_RESOLVER (resin_native_module_resolver_new ());
#endif
}

static void
resin_test_remote_close (ResinTestRemote * remote)
{
  resin_test_remote_kill_victim (remote);

  g_object_unref (remote->memory);
  g_object_unref (remote->mapper);
  g_object_unref (remote->resolver);
}

#ifdef HAVE_WINDOWS

static void
resin_test_remote_spawn_victim (ResinTestRemote * remote)
{
  STARTUPINFOA si = { 0, };
  PROCESS_INFORMATION pi;
  gchar name[64];
  HANDLE ready;

  si.cb = sizeof (si);
  g_assert_true (CreateProcessA (RESIN_TESTS_MAPPER_VICTIM, NULL, NULL, NULL,
      FALSE, CREATE_NO_WINDOW, NULL, NULL, &si, &pi));
  CloseHandle (pi.hThread);
  remote->process = pi.hProcess;

  g_snprintf (name, sizeof (name), "kestrel-mapper-victim-%lu",
      (gulong) pi.dwProcessId);
  ready = CreateEventA (NULL, TRUE, FALSE, name);
  WaitForSingleObject (ready, INFINITE);
  CloseHandle (ready);

  remote->memory = RESIN_PROCESS_MEMORY (
      resin_native_process_memory_new_remote (pi.dwProcessId, pi.hProcess));
}

static gboolean
resin_test_remote_is_accessible (ResinTestRemote * remote)
{
  return TRUE;
}

static int
resin_test_remote_call (ResinTestRemote * remote,
                      ResinAddress function)
{
  DWORD result = 0;
  HANDLE thread;

  thread = CreateRemoteThread (remote->process, NULL, 0,
      (LPTHREAD_START_ROUTINE) GSIZE_TO_POINTER (function), NULL, 0, NULL);
  g_assert_nonnull (thread);
  WaitForSingleObject (thread, INFINITE);
  GetExitCodeThread (thread, &result);
  CloseHandle (thread);

  return result;
}

static void
resin_test_remote_kill_victim (ResinTestRemote * remote)
{
  TerminateProcess (remote->process, 0);
  CloseHandle (remote->process);
}

#else

static void
resin_test_remote_spawn_victim (ResinTestRemote * remote)
{
  int to_victim[2], from_victim[2];
#ifdef HAVE_DARWIN
  mach_port_t self, bootstrap, channel;
#endif
  gpointer handle;
  ResinProcessMemory * memory;

  g_assert_cmpint (pipe (to_victim), ==, 0);
  g_assert_cmpint (pipe (from_victim), ==, 0);

#ifdef RESIN_TEST_HAVE_POOL_MEMORY
  remote->pool = resin_memory_allocate (NULL, RESIN_TEST_POOL_SIZE,
      resin_query_page_size (), RESIN_PAGE_RWX);
#endif

#ifdef HAVE_DARWIN
  self = mach_task_self ();
  task_get_special_port (self, TASK_BOOTSTRAP_PORT, &bootstrap);
  mach_port_allocate (self, MACH_PORT_RIGHT_RECEIVE, &channel);
  mach_port_insert_right (self, channel, channel, MACH_MSG_TYPE_MAKE_SEND);
  task_set_special_port (self, TASK_BOOTSTRAP_PORT, channel);
#endif

  remote->pid = fork ();
  g_assert_cmpint (remote->pid, >=, 0);

  if (remote->pid == 0)
  {
    ResinAddress function;

#ifdef HAVE_DARWIN
    resin_test_send_task_port ();
#endif

    close (to_victim[1]);
    close (from_victim[0]);

    while (read (to_victim[0], &function, sizeof (function)) ==
        sizeof (function))
    {
      int (* f) (void) = GSIZE_TO_POINTER (function);
      int result = f ();

      if (write (from_victim[1], &result, sizeof (result)) != sizeof (result))
        _exit (1);
    }

    _exit (0);
  }

  close (to_victim[0]);
  close (from_victim[1]);

  remote->to_victim = to_victim[1];
  remote->from_victim = from_victim[0];

#ifdef HAVE_DARWIN
  task_set_special_port (self, TASK_BOOTSTRAP_PORT, bootstrap);
  remote->task = resin_test_receive_task_port (channel);
  mach_port_mod_refs (self, channel, MACH_PORT_RIGHT_RECEIVE, -1);
  mach_port_deallocate (self, channel);
  mach_port_deallocate (self, bootstrap);
  handle = GSIZE_TO_POINTER (remote->task);
#else
  handle = NULL;
#endif

  memory = RESIN_PROCESS_MEMORY (
      resin_native_process_memory_new_remote (remote->pid, handle));
#ifdef RESIN_TEST_HAVE_POOL_MEMORY
  remote->memory =
      resin_test_pool_memory_new (memory, remote->pool, RESIN_TEST_POOL_SIZE);
  g_object_unref (memory);
#else
  remote->memory = memory;
#endif
}

static gboolean
resin_test_remote_is_accessible (ResinTestRemote * remote)
{
  static const guint32 probe = 0x1337;
  guint32 value = 0;

  return resin_process_memory_read (remote->memory, RESIN_ADDRESS (&probe), &value,
      sizeof (value)) && value == probe;
}

static int
resin_test_remote_call (ResinTestRemote * remote,
                      ResinAddress function)
{
  int result;

  g_assert_cmpint (write (remote->to_victim, &function, sizeof (function)),
      ==, sizeof (function));
  g_assert_cmpint (read (remote->from_victim, &result, sizeof (result)),
      ==, sizeof (result));

  return result;
}

static void
resin_test_remote_kill_victim (ResinTestRemote * remote)
{
  close (remote->to_victim);
  close (remote->from_victim);
  kill (remote->pid, SIGKILL);
  waitpid (remote->pid, NULL, 0);

#ifdef HAVE_DARWIN
  mach_port_deallocate (mach_task_self (), remote->task);
#endif
#ifdef RESIN_TEST_HAVE_POOL_MEMORY
  resin_memory_free (remote->pool, RESIN_TEST_POOL_SIZE);
#endif
}

#ifdef HAVE_DARWIN

static void
resin_test_send_task_port (void)
{
  mach_port_t bootstrap;
  ResinTestTaskPortMessage message = { { 0, }, };

  task_get_special_port (mach_task_self (), TASK_BOOTSTRAP_PORT, &bootstrap);

  message.header.msgh_bits =
      MACH_MSGH_BITS (MACH_MSG_TYPE_COPY_SEND, 0) | MACH_MSGH_BITS_COMPLEX;
  message.header.msgh_size = sizeof (message);
  message.header.msgh_remote_port = bootstrap;
  message.body.msgh_descriptor_count = 1;
  message.task.name = mach_task_self ();
  message.task.disposition = MACH_MSG_TYPE_COPY_SEND;
  message.task.type = MACH_MSG_PORT_DESCRIPTOR;

  if (mach_msg (&message.header, MACH_SEND_MSG, sizeof (message), 0,
      MACH_PORT_NULL, MACH_MSG_TIMEOUT_NONE, MACH_PORT_NULL) != KERN_SUCCESS)
  {
    _exit (1);
  }
}

static mach_port_t
resin_test_receive_task_port (mach_port_t channel)
{
  ResinTestTaskPortReceipt receipt;

  g_assert_cmpint (mach_msg (&receipt.message.header, MACH_RCV_MSG, 0,
      sizeof (receipt), channel, MACH_MSG_TIMEOUT_NONE, MACH_PORT_NULL), ==,
      KERN_SUCCESS);

  return receipt.message.task.name;
}

#endif

#endif

#if defined (HAVE_LINUX) && defined (__GLIBC__)

static gboolean
resin_test_copy_range (const ResinRangeDetails * details,
                     gpointer user_data)
{
  ResinTestSnapshot * snapshot = user_data;
  const ResinMemoryRange * range = details->range;

  memcpy (snapshot->data + (range->base_address - snapshot->base),
      GSIZE_TO_POINTER (range->base_address), range->size);

  return TRUE;
}

#endif

#ifdef HAVE_WINDOWS

static gboolean
resin_test_compare_with_loader (const ResinPeExportDetails * details,
                              gpointer user_data)
{
  ResinTestLoaderComparison * comparison = user_data;

  if (details->name == NULL)
    return TRUE;

  g_assert_cmphex (resin_module_find_export_by_name (comparison->resolved,
      details->name), ==,
      RESIN_ADDRESS (GetProcAddress (comparison->local, details->name)));

  return TRUE;
}

#endif

#ifdef RESIN_TEST_HAVE_POOL_MEMORY

static void
resin_test_pool_memory_class_init (ResinTestPoolMemoryClass * klass)
{
  GObjectClass * object_class = G_OBJECT_CLASS (klass);

  object_class->dispose = resin_test_pool_memory_dispose;
}

static void
resin_test_pool_memory_iface_init (gpointer g_iface,
                                 gpointer iface_data)
{
  ResinProcessMemoryInterface * iface = g_iface;

  iface->get_pid = resin_test_pool_memory_get_pid;
  iface->alloc = resin_test_pool_memory_alloc;
  iface->free = resin_test_pool_memory_free;
  iface->read = resin_test_pool_memory_read;
  iface->write = resin_test_pool_memory_write;
  iface->protect = resin_test_pool_memory_protect;
  iface->mark_code = resin_test_pool_memory_mark_code;
}

static void
resin_test_pool_memory_init (ResinTestPoolMemory * self)
{
}

static void
resin_test_pool_memory_dispose (GObject * object)
{
  ResinTestPoolMemory * self = RESIN_TEST_POOL_MEMORY (object);

  g_clear_object (&self->inner);

  G_OBJECT_CLASS (resin_test_pool_memory_parent_class)->dispose (object);
}

static ResinProcessMemory *
resin_test_pool_memory_new (ResinProcessMemory * inner,
                          gpointer pool,
                          gsize size)
{
  ResinTestPoolMemory * self;

  self = g_object_new (RESIN_TEST_TYPE_POOL_MEMORY, NULL);
  self->inner = g_object_ref (inner);
  self->cursor = RESIN_ADDRESS (pool);
  self->end = self->cursor + size;

  return RESIN_PROCESS_MEMORY (self);
}

static ResinProcessId
resin_test_pool_memory_get_pid (ResinProcessMemory * memory)
{
  ResinTestPoolMemory * self = RESIN_TEST_POOL_MEMORY (memory);

  return resin_process_memory_get_pid (self->inner);
}

static ResinAddress
resin_test_pool_memory_alloc (ResinProcessMemory * memory,
                            gsize size,
                            gsize alignment)
{
  ResinTestPoolMemory * self = RESIN_TEST_POOL_MEMORY (memory);
  ResinAddress address;

  address = RESIN_ALIGN_SIZE (self->cursor, alignment);
  self->cursor = address + RESIN_ALIGN_SIZE (size, resin_query_page_size ());
  g_assert_cmphex (self->cursor, <=, self->end);

  return address;
}

static void
resin_test_pool_memory_free (ResinProcessMemory * memory,
                           ResinAddress address,
                           gsize size)
{
}

static gboolean
resin_test_pool_memory_read (ResinProcessMemory * memory,
                           ResinAddress address,
                           gpointer buffer,
                           gsize size)
{
  ResinTestPoolMemory * self = RESIN_TEST_POOL_MEMORY (memory);

  return resin_process_memory_read (self->inner, address, buffer, size);
}

static gboolean
resin_test_pool_memory_write (ResinProcessMemory * memory,
                            ResinAddress address,
                            gconstpointer data,
                            gsize size)
{
  ResinTestPoolMemory * self = RESIN_TEST_POOL_MEMORY (memory);

  return resin_process_memory_write (self->inner, address, data, size);
}

static gboolean
resin_test_pool_memory_protect (ResinProcessMemory * memory,
                              ResinAddress address,
                              gsize size,
                              ResinPageProtection prot)
{
  return TRUE;
}

static gboolean
resin_test_pool_memory_mark_code (ResinProcessMemory * memory,
                                ResinAddress address,
                                gsize size)
{
  return TRUE;
}

#endif

#ifdef HAVE_LINUX

static void
resin_test_indirect_resolver_class_init (ResinTestIndirectResolverClass * klass)
{
  GObjectClass * object_class = G_OBJECT_CLASS (klass);

  object_class->dispose = resin_test_indirect_resolver_dispose;
}

static void
resin_test_indirect_resolver_iface_init (gpointer g_iface,
                                       gpointer iface_data)
{
  ResinModuleResolverInterface * iface = g_iface;

  iface->find_module_by_name = resin_test_indirect_resolver_find_module_by_name;
  iface->find_dynamic_address =
      resin_test_indirect_resolver_find_dynamic_address;
  iface->find_dynamic_symbol = resin_test_indirect_resolver_find_dynamic_symbol;
}

static void
resin_test_indirect_resolver_init (ResinTestIndirectResolver * self)
{
  self->inner = resin_test_resolver_new ();
}

static void
resin_test_indirect_resolver_dispose (GObject * object)
{
  ResinTestIndirectResolver * self = RESIN_TEST_INDIRECT_RESOLVER (object);

  g_clear_object (&self->inner);

  G_OBJECT_CLASS (resin_test_indirect_resolver_parent_class)->dispose (object);
}

static ResinModule *
resin_test_indirect_resolver_find_module_by_name (ResinModuleResolver * resolver,
                                                const gchar * name)
{
  ResinTestIndirectResolver * self = RESIN_TEST_INDIRECT_RESOLVER (resolver);

  return resin_module_resolver_find_module_by_name (self->inner, name);
}

static ResinAddress
resin_test_indirect_resolver_find_dynamic_address (ResinModuleResolver * resolver,
                                                 const gchar * symbol)
{
  ResinTestIndirectResolver * self = RESIN_TEST_INDIRECT_RESOLVER (resolver);

  return resin_module_resolver_find_dynamic_address (self->inner, symbol);
}

static gboolean
resin_test_indirect_resolver_find_dynamic_symbol (
    ResinModuleResolver * resolver,
    const gchar * symbol,
    ResinDynamicSymbolDetails * details)
{
  ResinTestIndirectResolver * self = RESIN_TEST_INDIRECT_RESOLVER (resolver);

  if (strcmp (symbol, "getpid") == 0)
  {
    details->address = RESIN_ADDRESS (resin_test_resolve_getpid);
    details->indirect = TRUE;
    return TRUE;
  }

  if (strcmp (symbol, "memcpy") == 0)
  {
    details->address = RESIN_ADDRESS (resin_test_resolve_memcpy);
    details->indirect = TRUE;
    return TRUE;
  }

  return resin_module_resolver_find_dynamic_symbol (self->inner, symbol,
      details);
}

static gpointer
resin_test_resolve_getpid (guint64 hwcap,
                         const guint64 * arg)
{
  resin_test_check_ifunc_arguments (hwcap, arg);
  resin_test_ifunc_resolver_calls++;

  return resin_test_indirect_getpid;
}

static gpointer
resin_test_resolve_memcpy (guint64 hwcap,
                         const guint64 * arg)
{
  resin_test_check_ifunc_arguments (hwcap, arg);
  resin_test_ifunc_resolver_calls++;

  return memcpy;
}

static void
resin_test_check_ifunc_arguments (guint64 hwcap,
                                const guint64 * arg)
{
#ifdef HAVE_ARM64
  g_assert_true ((hwcap & RESIN_TEST_IFUNC_ARG_HWCAP) != 0);
  g_assert_cmpuint (arg[0], ==, 24);
  g_assert_cmphex (arg[1], ==, getauxval (AT_HWCAP));
  g_assert_cmphex (arg[2], ==, getauxval (AT_HWCAP2));
#endif
}

static unsigned int
resin_test_indirect_getpid (void)
{
  return 0x4242;
}

#endif
