/*
 * Copyright (C) 2026 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#ifdef _WIN32
# include <windows.h>
# define RESIN_TEST_EXPORT __declspec (dllexport)
# define RESIN_TEST_THREAD __declspec (thread)
#else
# include <unistd.h>
# define RESIN_TEST_EXPORT
# define RESIN_TEST_THREAD __thread
#endif

static int resin_test_mapper_magic = 0;
static RESIN_TEST_THREAD int resin_test_mapper_tls_value = 0x1234;

#ifdef _WIN32

BOOL WINAPI
DllMain (HINSTANCE instance,
         DWORD reason,
         LPVOID reserved)
{
  if (reason == DLL_PROCESS_ATTACH)
    resin_test_mapper_magic = 0x1337;
  else if (reason == DLL_PROCESS_DETACH)
    resin_test_mapper_magic = 0;

  return TRUE;
}

#else

# ifndef __APPLE__
__attribute__ ((section (".init_array"), used)) static void *
    resin_test_mapper_null_initializer = NULL;
# endif

__attribute__ ((constructor)) static void
resin_test_mapper_on_load (void)
{
  resin_test_mapper_magic = 0x1337;
}

__attribute__ ((destructor)) static void
resin_test_mapper_on_unload (void)
{
  resin_test_mapper_magic = 0;
}

#endif

RESIN_TEST_EXPORT int
resin_test_mapper_sum (int a,
                     int b)
{
  return a + b;
}

RESIN_TEST_EXPORT int
resin_test_mapper_get_magic (void)
{
  return resin_test_mapper_magic;
}

RESIN_TEST_EXPORT unsigned int
resin_test_mapper_get_pid (void)
{
#ifdef _WIN32
  return GetCurrentProcessId ();
#else
  return getpid ();
#endif
}

RESIN_TEST_EXPORT int
resin_test_mapper_tls_get (void)
{
  return resin_test_mapper_tls_value;
}

RESIN_TEST_EXPORT void
resin_test_mapper_tls_set (int value)
{
  resin_test_mapper_tls_value = value;
}
