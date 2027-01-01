/*
 * Copyright (C) 2008-2026 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 * Copyright (C) 2023 Stefano Moioli <smxdev4@gmail.com>
 * Copyright (C) 2024 Yannis Juglaret <yjuglaret@mozilla.com>
 * Copyright (C) 2026 Håvard Sørbø <havard@hsorbo.no>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#include "resin.h"

#include "resin-init.h"
#include "resinexceptorbackend.h"
#include "resininterceptor-priv.h"
#include "resinmemory-priv.h"
#include "resinprintf.h"
#include "resintls-priv.h"
#include "valgrind.h"
#ifdef HAVE_I386
# ifdef _MSC_VER
#  include <intrin.h>
# else
#  include <cpuid.h>
# endif
#elif defined (HAVE_ARM64) && defined (HAVE_DARWIN)
# include "resin/resindarwin.h"
#endif

#include <stdarg.h>
#include <stdlib.h>
#include <string.h>
#ifdef HAVE_WINDOWS
# include <windows.h>
#endif
#if !defined (RESIN_USE_SYSTEM_ALLOC) && defined (HAVE_KESTREL_LIBFFI)
# include <ffi.h>
#endif
#ifdef HAVE_DARWIN
# include <sys/sysctl.h>
#endif
#if defined (HAVE_ARM64) && defined (HAVE_LINUX)
# include <sys/auxv.h>
#endif
#if defined (HAVE_ARM64) && defined (HAVE_FREEBSD)
# include <sys/auxv.h>
# include <machine/elf.h>
#endif
#if defined (HAVE_ARM) && __ARM_ARCH_ISA_THUMB < 2
# if defined (HAVE_GETAUXVAL)
#  include <sys/auxv.h>
# elif defined (HAVE_QNX)
#  include <sys/syspage.h>
# endif
#endif

#define DEBUG_HEAP_LEAKS 0

typedef struct _ResinInternalThreadDetails ResinInternalThreadDetails;

struct _ResinInternalThreadDetails
{
  ResinThreadId thread_id;
  guint n_cloaked_ranges;
  ResinMemoryRange cloaked_ranges[RESIN_MAX_THREAD_RANGES];
};

static void resin_destructor_invoke (ResinDestructorFunc destructor);

#if !defined (RESIN_USE_SYSTEM_ALLOC) && defined (HAVE_KESTREL_LIBFFI)
static void resin_on_ffi_allocate (void * base_address, size_t size);
static void resin_on_ffi_deallocate (void * base_address, size_t size);
#endif
#ifdef HAVE_KESTREL_GLIB
static void resin_on_thread_init (void);
static void resin_on_thread_realize (void);
static void resin_on_thread_dispose (void);
static void resin_on_thread_finalize (void);
# ifdef HAVE_GLIBC
static void resin_internal_thread_discard_dead_stack (
    ResinInternalThreadDetails * details);
static const ResinMemoryRange * resin_internal_thread_details_find_stack (
    ResinInternalThreadDetails * details, ResinAddress address);
static void resin_internal_thread_scrub_stack_down_to (ResinAddress end);
# endif
static void resin_internal_thread_details_free (
    ResinInternalThreadDetails * details);
static void resin_on_fd_opened (gint fd, const gchar * description);
static void resin_on_fd_closed (gint fd, const gchar * description);
#endif

static void resin_on_log_message (const gchar * log_domain,
    GLogLevelFlags log_level, const gchar * message, gpointer user_data);

#if defined (HAVE_LINUX) && defined (HAVE_GLIBC)
# include <dlfcn.h>
# define RESIN_RTLD_DLOPEN 0x80000000
extern void * __libc_dlopen_mode (char * name, int flags)
    __attribute__ ((weak));
static void resin_libdl_prevent_unload (void);
#endif

#ifdef HAVE_ANDROID
# include <android/log.h>
#else
# include <stdio.h>
# ifdef HAVE_DARWIN
#  include <CoreFoundation/CoreFoundation.h>
#  include <dlfcn.h>

typedef struct _ResinCFApi ResinCFApi;
typedef gint32 CFLogLevel;

enum _CFLogLevel
{
  kCFLogLevelEmergency = 0,
  kCFLogLevelAlert     = 1,
  kCFLogLevelCritical  = 2,
  kCFLogLevelError     = 3,
  kCFLogLevelWarning   = 4,
  kCFLogLevelNotice    = 5,
  kCFLogLevelInfo      = 6,
  kCFLogLevelDebug     = 7
};

struct _ResinCFApi
{
  CFStringRef (* CFStringCreateWithCString) (CFAllocatorRef alloc,
      const char * c_str, CFStringEncoding encoding);
  void (* CFRelease) (CFTypeRef cf);
  void (* CFLog) (CFLogLevel level, CFStringRef format, ...);
};

# endif
#endif

static void resin_do_init (void);

static ResinAddress * resin_address_copy (const ResinAddress * address);
static void resin_address_free (ResinAddress * address);

static ResinCpuFeatures resin_do_query_cpu_features (void);

static gboolean resin_initialized = FALSE;
static GSList * resin_early_destructors = NULL;
static GSList * resin_final_destructors = NULL;

#ifdef HAVE_KESTREL_GLIB
static GPrivate resin_internal_thread_details_key = G_PRIVATE_INIT (
    (GDestroyNotify) resin_internal_thread_details_free);
#endif

static ResinInterceptor * resin_cached_interceptor = NULL;

G_DEFINE_QUARK (resin-error-quark, resin_error)

G_DEFINE_BOXED_TYPE (ResinAddress, resin_address, resin_address_copy,
                     resin_address_free)

void
resin_init (void)
{
  if (resin_initialized)
    return;
  resin_initialized = TRUE;

  resin_internal_heap_ref ();
  resin_do_init ();
}

void
resin_shutdown (void)
{
  g_slist_foreach (resin_early_destructors, (GFunc) resin_destructor_invoke, NULL);
  g_slist_free (resin_early_destructors);
  resin_early_destructors = NULL;
}

void
resin_deinit (void)
{
  g_assert (resin_initialized);

  resin_shutdown ();

  _resin_tls_deinit ();

  g_slist_foreach (resin_final_destructors, (GFunc) resin_destructor_invoke, NULL);
  g_slist_free (resin_final_destructors);
  resin_final_destructors = NULL;

  _resin_interceptor_deinit ();

  resin_initialized = FALSE;
}

static void
resin_do_init (void)
{
#ifndef RESIN_USE_SYSTEM_ALLOC
  cs_opt_mem resin_cs_mem_callbacks = {
    resin_internal_malloc,
    resin_internal_calloc,
    resin_internal_realloc,
    resin_internal_free,
    (cs_vsnprintf_t) resin_vsnprintf
  };
#endif

#ifdef HAVE_KESTREL_GLIB
  glib_init ();
  gobject_init ();
#endif

#ifndef RESIN_USE_SYSTEM_ALLOC
  cs_option (0, CS_OPT_MEM, GPOINTER_TO_SIZE (&resin_cs_mem_callbacks));
#endif

  _resin_tls_init ();
  _resin_interceptor_init ();
  _resin_tls_realize ();
}

void
_resin_register_early_destructor (ResinDestructorFunc destructor)
{
  resin_early_destructors = g_slist_prepend (resin_early_destructors,
      RESIN_FUNCPTR_TO_POINTER (destructor));
}

void
_resin_register_destructor (ResinDestructorFunc destructor)
{
  resin_final_destructors = g_slist_prepend (resin_final_destructors,
      RESIN_FUNCPTR_TO_POINTER (destructor));
}

static void
resin_destructor_invoke (ResinDestructorFunc destructor)
{
  destructor ();
}

void
resin_init_embedded (void)
{
#if !defined (RESIN_USE_SYSTEM_ALLOC) && defined (HAVE_KESTREL_LIBFFI)
  ffi_mem_callbacks ffi_callbacks = {
    (void * (*) (size_t)) resin_malloc,
    (void * (*) (size_t, size_t)) resin_calloc,
    resin_free,
    resin_on_ffi_allocate,
    resin_on_ffi_deallocate
  };
#endif
#ifdef HAVE_KESTREL_GLIB
  GThreadCallbacks thread_callbacks = {
    resin_on_thread_init,
    resin_on_thread_realize,
    resin_on_thread_dispose,
    resin_on_thread_finalize
  };
  GFDCallbacks fd_callbacks = {
    resin_on_fd_opened,
    resin_on_fd_closed
  };
#endif
#if !defined (RESIN_USE_SYSTEM_ALLOC) && defined (HAVE_KESTREL_GLIB) && \
    !DEBUG_HEAP_LEAKS && !defined (HAVE_ASAN)
  GMemVTable mem_vtable = {
    resin_malloc,
    resin_realloc,
    resin_memalign,
    resin_free,
    resin_calloc,
    resin_malloc,
    resin_realloc
  };
#endif
#if defined (HAVE_WINDOWS) && DEBUG_HEAP_LEAKS
  int tmp_flag;
#endif

  if (resin_initialized)
    return;
  resin_initialized = TRUE;

#if defined (HAVE_WINDOWS) && DEBUG_HEAP_LEAKS
  /*_CrtSetBreakAlloc (1337);*/

  _CrtSetReportMode (_CRT_ERROR, _CRTDBG_MODE_FILE);
  _CrtSetReportFile (_CRT_ERROR, _CRTDBG_FILE_STDERR);

  tmp_flag = _CrtSetDbgFlag (_CRTDBG_REPORT_FLAG);

  tmp_flag |= _CRTDBG_ALLOC_MEM_DF;
  tmp_flag |= _CRTDBG_LEAK_CHECK_DF;
  tmp_flag &= ~_CRTDBG_CHECK_CRT_DF;

  _CrtSetDbgFlag (tmp_flag);
#endif

  resin_internal_heap_ref ();
#if !defined (RESIN_USE_SYSTEM_ALLOC) && defined (HAVE_KESTREL_LIBFFI)
  ffi_set_mem_callbacks (&ffi_callbacks);
#endif
#ifdef HAVE_KESTREL_GLIB
  g_thread_set_callbacks (&thread_callbacks);
  g_platform_audit_set_fd_callbacks (&fd_callbacks);
#endif
#if !DEBUG_HEAP_LEAKS && !defined (HAVE_ASAN)
  if (RUNNING_ON_VALGRIND)
  {
    g_setenv ("G_SLICE", "always-malloc", TRUE);
  }
  else
  {
#if !defined (RESIN_USE_SYSTEM_ALLOC) && defined (HAVE_KESTREL_GLIB)
    g_mem_set_vtable (&mem_vtable);
#endif
  }
#else
  g_setenv ("G_SLICE", "always-malloc", TRUE);
#endif
#ifdef HAVE_KESTREL_GLIB
  glib_init ();
#endif
  g_log_set_default_handler (resin_on_log_message, NULL);
  resin_do_init ();

  g_set_prgname ("");

#if defined (HAVE_LINUX) && defined (HAVE_GLIBC)
  resin_libdl_prevent_unload ();
#endif

  resin_cached_interceptor = resin_interceptor_obtain ();
}

void
resin_deinit_embedded (void)
{
  g_assert (resin_initialized);

  resin_shutdown ();
#ifdef HAVE_KESTREL_GLIB
  glib_shutdown ();
#endif

  g_clear_object (&resin_cached_interceptor);

  resin_deinit ();
#ifdef HAVE_KESTREL_GLIB
  glib_deinit ();
#endif
#if !defined (RESIN_USE_SYSTEM_ALLOC) && defined (HAVE_KESTREL_LIBFFI)
  ffi_deinit ();
#endif
  resin_internal_heap_unref ();

  resin_initialized = FALSE;
}

void
resin_prepare_to_fork (void)
{
  _resin_exceptor_backend_prepare_to_fork ();
}

void
resin_recover_from_fork_in_parent (void)
{
  _resin_exceptor_backend_recover_from_fork_in_parent ();
}

void
resin_recover_from_fork_in_child (void)
{
  _resin_exceptor_backend_recover_from_fork_in_child ();
}

#if !defined (RESIN_USE_SYSTEM_ALLOC) && defined (HAVE_KESTREL_LIBFFI)

static void
resin_on_ffi_allocate (void * base_address,
                     size_t size)
{
  ResinMemoryRange range;
  range.base_address = RESIN_ADDRESS (base_address);
  range.size = size;
  resin_cloak_add_range (&range);
}

static void
resin_on_ffi_deallocate (void * base_address,
                       size_t size)
{
  ResinMemoryRange range;
  range.base_address = RESIN_ADDRESS (base_address);
  range.size = size;
  resin_cloak_remove_range (&range);
}

#endif

#ifdef HAVE_KESTREL_GLIB

static void
resin_on_thread_init (void)
{
}

static void
resin_on_thread_realize (void)
{
  ResinInternalThreadDetails * details;
  guint i;

  resin_interceptor_ignore_current_thread (resin_cached_interceptor);

  details = g_slice_new (ResinInternalThreadDetails);
  details->thread_id = resin_process_get_current_thread_id ();
  details->n_cloaked_ranges =
      resin_thread_try_get_ranges (details->cloaked_ranges,
          RESIN_MAX_THREAD_RANGES);

  resin_cloak_add_thread (details->thread_id);

  for (i = 0; i != details->n_cloaked_ranges; i++)
    resin_cloak_add_range (&details->cloaked_ranges[i]);

  /* This allows us to free the data no matter how the thread exits */
  g_private_set (&resin_internal_thread_details_key, details);
}

static void
resin_on_thread_dispose (void)
{
  if (resin_cached_interceptor != NULL)
    resin_interceptor_ignore_current_thread (resin_cached_interceptor);
}

static void
resin_on_thread_finalize (void)
{
#ifdef HAVE_GLIBC
  ResinInternalThreadDetails * details;
#endif

  if (resin_cached_interceptor != NULL)
    resin_interceptor_unignore_current_thread (resin_cached_interceptor);

#ifdef HAVE_GLIBC
  details = g_private_get (&resin_internal_thread_details_key);
  if (details != NULL)
    resin_internal_thread_discard_dead_stack (details);
#endif
}

#ifdef HAVE_GLIBC

static void
resin_internal_thread_discard_dead_stack (ResinInternalThreadDetails * details)
{
  ResinAddress sp;
  const ResinMemoryRange * stack;
  gsize page_size;
  ResinAddress end;

  sp = RESIN_ADDRESS (__builtin_frame_address (0));
  stack = resin_internal_thread_details_find_stack (details, sp);
  if (stack == NULL)
    return;

  page_size = resin_query_page_size ();
  end = (sp & ~RESIN_ADDRESS (page_size - 1)) - page_size;

  resin_internal_thread_scrub_stack_down_to (end);
  resin_memory_discard (GSIZE_TO_POINTER (stack->base_address),
      end - stack->base_address);
}

static const ResinMemoryRange *
resin_internal_thread_details_find_stack (
    ResinInternalThreadDetails * details,
    ResinAddress address)
{
  guint i;

  for (i = 0; i != details->n_cloaked_ranges; i++)
  {
    const ResinMemoryRange * range = &details->cloaked_ranges[i];

    if (address >= range->base_address &&
        address < range->base_address + range->size)
    {
      return range;
    }
  }

  return NULL;
}

RESIN_NOINLINE static void
resin_internal_thread_scrub_stack_down_to (ResinAddress end)
{
  volatile guint8 * scratch;
  gsize size, i;

  size = RESIN_ADDRESS (__builtin_frame_address (0)) - end;
  scratch = g_alloca (size);
  for (i = 0; i != size; i++)
    scratch[i] = 0;
}

#endif

static void
resin_internal_thread_details_free (ResinInternalThreadDetails * details)
{
  ResinThreadId thread_id;
  guint i;

  thread_id = details->thread_id;

  for (i = 0; i != details->n_cloaked_ranges; i++)
    resin_cloak_remove_range (&details->cloaked_ranges[i]);

  g_slice_free (ResinInternalThreadDetails, details);

  resin_cloak_remove_thread (thread_id);
}

static void
resin_on_fd_opened (gint fd,
                  const gchar * description)
{
  resin_cloak_add_file_descriptor (fd);
}

static void
resin_on_fd_closed (gint fd,
                  const gchar * description)
{
  resin_cloak_remove_file_descriptor (fd);
}

#endif

#if defined (HAVE_LINUX) && defined (HAVE_GLIBC)

static void
resin_libdl_prevent_unload (void)
{
  if (__libc_dlopen_mode == NULL)
    return;

  __libc_dlopen_mode ("libdl.so.2", RTLD_LAZY | RESIN_RTLD_DLOPEN);
}

#endif

static void
resin_on_log_message (const gchar * log_domain,
                    GLogLevelFlags log_level,
                    const gchar * message,
                    gpointer user_data)
{
#if defined (HAVE_WINDOWS)
  gunichar2 * message_utf16;

  message_utf16 = g_utf8_to_utf16 (message, -1, NULL, NULL, NULL);
  OutputDebugStringW (message_utf16);
  g_free (message_utf16);
#elif defined (HAVE_ANDROID)
  int priority;

  switch (log_level & G_LOG_LEVEL_MASK)
  {
    case G_LOG_LEVEL_ERROR:
    case G_LOG_LEVEL_CRITICAL:
    case G_LOG_LEVEL_WARNING:
      priority = ANDROID_LOG_FATAL;
      break;
    case G_LOG_LEVEL_MESSAGE:
    case G_LOG_LEVEL_INFO:
      priority = ANDROID_LOG_INFO;
      break;
    case G_LOG_LEVEL_DEBUG:
    default:
      priority = ANDROID_LOG_DEBUG;
      break;
  }

  __android_log_write (priority, log_domain, message);
#else
# ifdef HAVE_DARWIN
  static gsize api_value = 0;
  ResinCFApi * api;

  if (g_once_init_enter (&api_value))
  {
    const gchar * cf_path = "/System/Library/Frameworks/"
        "CoreFoundation.framework/CoreFoundation";
    ResinModule * cf;

    /*
     * CoreFoundation must be loaded by the main thread, so we should avoid
     * loading it.
     */
    cf = resin_process_find_module_by_name (cf_path);
    if (cf != NULL)
    {
      ResinModule * foundation;

      api = g_slice_new (ResinCFApi);

      api->CFStringCreateWithCString = GSIZE_TO_POINTER (
          resin_module_find_export_by_name (cf, "CFStringCreateWithCString"));
      g_assert (api->CFStringCreateWithCString != NULL);

      api->CFRelease = GSIZE_TO_POINTER (
          resin_module_find_export_by_name (cf, "CFRelease"));
      g_assert (api->CFRelease != NULL);

      api->CFLog = GSIZE_TO_POINTER (
          resin_module_find_export_by_name (cf, "CFLog"));
      g_assert (api->CFLog != NULL);

      g_object_unref (cf);

      /*
       * In case Foundation is also loaded, make sure it's initialized
       * so CFLog() doesn't crash if called early.
       */
      foundation = resin_process_find_module_by_name (
          "/System/Library/Frameworks/Foundation.framework/Foundation");
      if (foundation != NULL)
      {
        resin_module_ensure_initialized (foundation);
        g_object_unref (foundation);
      }
    }
    else
    {
      api = NULL;
    }

    g_once_init_leave (&api_value, 1 + GPOINTER_TO_SIZE (api));
  }

  api = GSIZE_TO_POINTER (api_value - 1);
  if (api != NULL)
  {
    CFLogLevel cf_log_level;
    CFStringRef message_str, template_str;

    switch (log_level & G_LOG_LEVEL_MASK)
    {
      case G_LOG_LEVEL_ERROR:
        cf_log_level = kCFLogLevelError;
        break;
      case G_LOG_LEVEL_CRITICAL:
        cf_log_level = kCFLogLevelCritical;
        break;
      case G_LOG_LEVEL_WARNING:
        cf_log_level = kCFLogLevelWarning;
        break;
      case G_LOG_LEVEL_MESSAGE:
        cf_log_level = kCFLogLevelNotice;
        break;
      case G_LOG_LEVEL_INFO:
        cf_log_level = kCFLogLevelInfo;
        break;
      case G_LOG_LEVEL_DEBUG:
        cf_log_level = kCFLogLevelDebug;
        break;
      default:
        g_assert_not_reached ();
    }

    message_str = api->CFStringCreateWithCString (NULL, message,
        kCFStringEncodingUTF8);
    if (log_domain != NULL)
    {
      CFStringRef log_domain_str;

      template_str = api->CFStringCreateWithCString (NULL, "%@: %@",
          kCFStringEncodingUTF8);
      log_domain_str = api->CFStringCreateWithCString (NULL, log_domain,
          kCFStringEncodingUTF8);
      api->CFLog (cf_log_level, template_str, log_domain_str, message_str);
      api->CFRelease (log_domain_str);
    }
    else
    {
      template_str = api->CFStringCreateWithCString (NULL, "%@",
          kCFStringEncodingUTF8);
      api->CFLog (cf_log_level, template_str, message_str);
    }
    api->CFRelease (template_str);
    api->CFRelease (message_str);

    return;
  }
  /* else: fall through to stdout/stderr logging */
# endif

  FILE * file = NULL;
  const gchar * severity = NULL;

  switch (log_level & G_LOG_LEVEL_MASK)
  {
    case G_LOG_LEVEL_ERROR:
      file = stderr;
      severity = "ERROR";
      break;
    case G_LOG_LEVEL_CRITICAL:
      file = stderr;
      severity = "CRITICAL";
      break;
    case G_LOG_LEVEL_WARNING:
      file = stderr;
      severity = "WARNING";
      break;
    case G_LOG_LEVEL_MESSAGE:
      file = stderr;
      severity = "MESSAGE";
      break;
    case G_LOG_LEVEL_INFO:
      file = stdout;
      severity = "INFO";
      break;
    case G_LOG_LEVEL_DEBUG:
      file = stdout;
      severity = "DEBUG";
      break;
    default:
      g_assert_not_reached ();
  }

  fprintf (file, "[%s %s] %s\n", log_domain, severity, message);
  fflush (file);
#endif
}

void
resin_panic (const gchar * format,
           ...)
{
  va_list args;

  va_start (args, format);
  g_logv (G_LOG_DOMAIN, G_LOG_LEVEL_CRITICAL, format, args);
  va_end (args);

  g_abort ();
}

static ResinAddress *
resin_address_copy (const ResinAddress * address)
{
  return g_slice_dup (ResinAddress, address);
}

static void
resin_address_free (ResinAddress * address)
{
  g_slice_free (ResinAddress, address);
}

ResinCpuFeatures
resin_query_cpu_features (void)
{
  static gsize cached_result = 0;

  if (g_once_init_enter (&cached_result))
  {
    ResinCpuFeatures features = resin_do_query_cpu_features ();

    g_once_init_leave (&cached_result, features + 1);
  }

  return cached_result - 1;
}

#if defined (HAVE_I386)

static gboolean resin_get_cpuid (guint level, guint * a, guint * b, guint * c,
    guint * d);

static ResinCpuFeatures
resin_do_query_cpu_features (void)
{
  ResinCpuFeatures features = 0;
  gboolean cpu_supports_avx2 = FALSE;
  gboolean cpu_supports_avx512 = FALSE;
  gboolean cpu_supports_cet_ss = FALSE;
  gboolean cpu_supports_cet_ibt = FALSE;
  gboolean os_enabled_xsave = FALSE;
  guint a, b, c, d;

  if (resin_get_cpuid (7, &a, &b, &c, &d))
  {
    cpu_supports_avx2 = (b & (1 << 5)) != 0;
    cpu_supports_avx512 = (b & (1 << 16)) != 0;
    cpu_supports_cet_ss = (c & (1 << 7)) != 0;
    cpu_supports_cet_ibt = (d & (1 << 20)) != 0;
  }

  if (resin_get_cpuid (1, &a, &b, &c, &d))
    os_enabled_xsave = (c & (1 << 27)) != 0;

  if (cpu_supports_avx2 && os_enabled_xsave)
    features |= RESIN_CPU_AVX2;

  if (cpu_supports_avx512 && os_enabled_xsave)
    features |= RESIN_CPU_AVX512;

  if (cpu_supports_cet_ss)
    features |= RESIN_CPU_CET_SS;

  if (cpu_supports_cet_ibt)
    features |= RESIN_CPU_CET_IBT;

  return features;
}

static gboolean
resin_get_cpuid (guint level,
               guint * a,
               guint * b,
               guint * c,
               guint * d)
{
#ifdef _MSC_VER
  gint info[4];
  guint n;

  __cpuid (info, 0);
  n = info[0];
  if (n < level)
    return FALSE;

  __cpuid (info, level);

  *a = info[0];
  *b = info[1];
  *c = info[2];
  *d = info[3];

  return TRUE;
#else
  guint n;

  n = __get_cpuid_max (0, NULL);
  if (n < level)
    return FALSE;

  __cpuid_count (level, 0, *a, *b, *c, *d);

  return TRUE;
#endif
}

#elif defined (HAVE_ARM)

static ResinCpuFeatures
resin_do_query_cpu_features (void)
{
  ResinCpuFeatures features = 0;

#if defined (HAVE_LINUX) && !defined (HAVE_ANDROID)
# if __ARM_ARCH > 4 || defined (__THUMB_INTERWORK__)
  features |= RESIN_CPU_THUMB_INTERWORK;
# endif
#else
  features |= RESIN_CPU_THUMB_INTERWORK;
#endif

#if __ARM_ARCH_ISA_THUMB >= 2
  features |= RESIN_CPU_THUMB2;
#elif defined (HAVE_GETAUXVAL)
  {
    const gchar * platform = (const gchar *) getauxval (AT_PLATFORM);

    if (platform != NULL && platform[0] == 'v' && atoi (platform + 1) >= 7)
      features |= RESIN_CPU_THUMB2;
  }
#elif defined (HAVE_QNX)
  if ((SYSPAGE_ENTRY (cpuinfo)->flags & ARM_CPU_FLAG_V7) != 0)
    features |= RESIN_CPU_THUMB2;
#endif

#ifdef __ARM_VFPV2__
  features |= RESIN_CPU_VFP2;
#endif

#ifdef __ARM_VFPV3__
  features |= RESIN_CPU_VFP3;
#endif

#ifdef __ARM_NEON__
  features |= RESIN_CPU_VFPD32;
#endif

#if defined (HAVE_LINUX) && defined (__ARM_EABI__) && \
    !(defined (__ARM_VFPV2__) && defined (__ARM_VFPV3__) && \
        defined (__ARM_NEON__))
  {
    gchar * info = NULL;
    gchar ** items = NULL;
    gchar * start, * end, * item;
    guint i;

    if (!g_file_get_contents ("/proc/cpuinfo", &info, NULL, NULL))
      goto beach;

    start = strstr (info, "\nFeatures");
    if (start == NULL)
      goto beach;
    start += 9;

    start = strchr (start, ':');
    if (start == NULL)
      goto beach;
    start += 2;

    end = strchr (start, '\n');
    if (end == NULL)
      goto beach;
    *end = '\0';

    items = g_strsplit (start, " ", -1);

    for (i = 0; (item = items[i]) != NULL; i++)
    {
      if (strcmp (item, "vfp") == 0)
      {
        features |= RESIN_CPU_VFP2;
      }
      else if (strcmp (item, "vfpv3") == 0)
      {
        features |= RESIN_CPU_VFP3;
      }
      else if (strcmp (item, "vfpd32") == 0 || strcmp (item, "neon") == 0)
      {
        features |= RESIN_CPU_VFPD32;
      }
      else if (strcmp (item, "asimd") == 0)
      {
        features |= RESIN_CPU_VFP2 | RESIN_CPU_VFP3 | RESIN_CPU_VFPD32;
      }
    }

beach:
    g_strfreev (items);

    g_free (info);
  }
#endif

  return features;
}

#elif defined (HAVE_ARM64) && defined (HAVE_DARWIN)

static ResinCpuFeatures
resin_do_query_cpu_features (void)
{
  ResinCpuFeatures features = 0;
  ResinDarwinAllImageInfos infos;
  ResinMachoCpuSubtype subtype;
  gint mte = 0;
  size_t mte_size = sizeof (mte);

  resin_darwin_query_all_image_infos (mach_task_self (), &infos, NULL);

  subtype = *((ResinMachoCpuSubtype *) (infos.dyld_image_load_address + 8));
  if ((subtype & RESIN_MACHO_CPU_SUBTYPE_MASK) == RESIN_MACHO_CPU_SUBTYPE_ARM64E)
    features |= RESIN_CPU_PTRAUTH;

  sysctlbyname ("hw.optional.arm.FEAT_MTE", &mte, &mte_size, NULL, 0);
  if (mte)
    features |= RESIN_CPU_MTE;

  return features;
}

#elif defined (HAVE_ARM64) && defined (HAVE_LINUX)

#define RESIN_HWCAP_PACA (1UL << 30)

static ResinCpuFeatures
resin_do_query_cpu_features (void)
{
  ResinCpuFeatures features = 0;

  if ((getauxval (AT_HWCAP) & RESIN_HWCAP_PACA) != 0)
    features |= RESIN_CPU_PTRAUTH;

  return features;
}

#elif defined (HAVE_ARM64) && defined (HAVE_FREEBSD)

static ResinCpuFeatures
resin_do_query_cpu_features (void)
{
  ResinCpuFeatures features = 0;
  gulong hwcap = 0;

  elf_aux_info (AT_HWCAP, &hwcap, sizeof (hwcap));
  if ((hwcap & HWCAP_PACA) != 0)
    features |= RESIN_CPU_PTRAUTH;

  return features;
}

#else

static ResinCpuFeatures
resin_do_query_cpu_features (void)
{
  return 0;
}

#endif
