/*
 * Copyright (C) 2008-2024 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 * Copyright (C) 2021 Francesco Tamagni <mrmacete@protonmail.ch>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

/**
 * ResinBacktracer:
 *
 * Generates a backtrace by walking a thread's stack.
 *
 * ## Using `ResinBacktracer`
 *
 * ```c
 * g_autoptr(ResinBacktracer) backtracer = resin_backtracer_make_accurate ();
 *                                               // or: make_fuzzy
 *
 * ResinCpuContext *cpu_context = NULL; // walk from here
 * ResinReturnAddressArray retaddrs;
 * resin_backtracer_generate (backtracer, cpu_context, &retaddrs);
 *
 * for (guint i = 0; i != retaddrs.len; i++)
 *   {
 *     g_print ("retaddrs[%u] = %p\n", i, retaddrs->items[i]);
 *   }
 * ```
 */

#include "resinbacktracer.h"

#ifdef HAVE_WINDOWS
# include "resin/resindbghelpbacktracer.h"
# include "arch-x86/resinx86backtracer.h"
#elif defined (HAVE_DARWIN)
# include "resin/resindarwinbacktracer.h"
#elif defined (HAVE_LIBUNWIND)
# include "resin/resinunwbacktracer.h"
#endif

#if defined (HAVE_I386)
# include "arch-x86/resinx86backtracer.h"
#elif defined (HAVE_ARM)
# include "arch-arm/resinarmbacktracer.h"
#elif defined (HAVE_ARM64)
# include "arch-arm64/resinarm64backtracer.h"
#elif defined (HAVE_MIPS)
# include "arch-mips/resinmipsbacktracer.h"
#endif

G_DEFINE_INTERFACE (ResinBacktracer, resin_backtracer, G_TYPE_OBJECT)

static void
resin_backtracer_default_init (ResinBacktracerInterface * iface)
{
}

/**
 * resin_backtracer_make_accurate:
 *
 * Creates a new accurate backtracer, optimized for debugger-friendly binaries
 * or presence of debug information. Resulting backtraces will never contain
 * bogus entries but may be cut short when encountering code built without
 * frame pointers *and* lack of debug information.
 *
 * Returns: (nullable) (transfer full): the newly created backtracer instance
 */
ResinBacktracer *
resin_backtracer_make_accurate (void)
{
#if defined (HAVE_WINDOWS)
  ResinDbghelpImpl * dbghelp;

  dbghelp = resin_dbghelp_impl_try_obtain ();
  if (dbghelp == NULL)
    return NULL;
  return resin_dbghelp_backtracer_new (dbghelp);
#elif defined (HAVE_DARWIN)
  return resin_darwin_backtracer_new ();
#elif defined (HAVE_LIBUNWIND)
  return resin_unw_backtracer_new ();
#else
  return NULL;
#endif
}

/**
 * resin_backtracer_make_fuzzy:
 *
 * Creates a new fuzzy backtracer, optimized for debugger-unfriendly binaries
 * that lack debug information. Performs forensics on the stack in order to
 * guess the return addresses. Resulting backtraces will often contain bogus
 * entries, but will never be cut short upon encountering code built without
 * frame pointers *and* lack of debug information.
 *
 * Returns: (nullable) (transfer full): the newly created backtracer instance
 */
ResinBacktracer *
resin_backtracer_make_fuzzy (void)
{
#if defined (HAVE_I386)
  return resin_x86_backtracer_new ();
#elif defined (HAVE_ARM)
  return resin_arm_backtracer_new ();
#elif defined (HAVE_ARM64)
  return resin_arm64_backtracer_new ();
#elif defined (HAVE_MIPS)
  return resin_mips_backtracer_new ();
#else
  return NULL;
#endif
}

/**
 * resin_backtracer_generate:
 * @self: a backtracer
 * @cpu_context: (nullable): the location to start walking from
 * @return_addresses: (out caller-allocates): the resulting backtrace
 *
 * Walks a thread's stack and stores each return address in `return_addresses`.
 * Omit `cpu_context` to start walking from where this function is called from.
 */
void
resin_backtracer_generate (ResinBacktracer * self,
                         const ResinCpuContext * cpu_context,
                         ResinReturnAddressArray * return_addresses)
{
  resin_backtracer_generate_with_limit (self, cpu_context, return_addresses,
      RESIN_MAX_BACKTRACE_DEPTH);
}

/**
 * resin_backtracer_generate_with_limit:
 * @self: a backtracer
 * @cpu_context: (nullable): the location to start walking from
 * @return_addresses: (out caller-allocates): the resulting backtrace
 * @limit: the limit on how far to walk
 *
 * Walks a thread's stack and stores each return address in `return_addresses`,
 * stopping after `limit` entries. Omit `cpu_context` to start walking from
 * where this function is called from.
 */
void
resin_backtracer_generate_with_limit (ResinBacktracer * self,
                                    const ResinCpuContext * cpu_context,
                                    ResinReturnAddressArray * return_addresses,
                                    guint limit)
{
  ResinBacktracerInterface * iface = RESIN_BACKTRACER_GET_IFACE (self);

  g_assert (iface->generate != NULL);

  iface->generate (self, cpu_context, return_addresses, limit);
}
