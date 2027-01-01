/*
 * Copyright (C) 2010-2026 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 * Copyright (C) 2015 Asger Hautop Drewsen <asgerdrewsen@gmail.com>
 * Copyright (C) 2022-2025 Francesco Tamagni <mrmacete@protonmail.ch>
 * Copyright (C) 2022-2026 Håvard Sørbø <havard@hsorbo.no>
 * Copyright (C) 2023 Alex Soler <asoler@nowsecure.com>
 * Copyright (C) 2023 Grant Douglas <me@hexplo.it>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#include "resinprocess-priv.h"

#include "resin-init.h"
#include "resin/resindarwin.h"
#include "resindarwin-priv.h"
#include "resinmodule-darwin.h"
#include "resinmodulefacade.h"

#include <capstone.h>
#include <dlfcn.h>
#include <errno.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <mach-o/dyld.h>
#include <malloc/malloc.h>
#include <pthread.h>
#include <sys/sysctl.h>
#include <unistd.h>

#define RESIN_PTHREAD_FIELD_STACKADDR ((GLIB_SIZEOF_VOID_P == 8) ? 0xb0 : 0x88)
#define RESIN_PTHREAD_FIELD_FREEADDR ((GLIB_SIZEOF_VOID_P == 8) ? 0xc0 : 0x90)
#define RESIN_PTHREAD_FIELD_FREESIZE ((GLIB_SIZEOF_VOID_P == 8) ? 0xc8 : 0x94)
#define RESIN_PTHREAD_FIELD_GUARDSIZE ((GLIB_SIZEOF_VOID_P == 8) ? 0xd0 : 0x98)
#define RESIN_PTHREAD_FIELD_THREADID ((GLIB_SIZEOF_VOID_P == 8) ? 0xd8 : 0xa0)
#define RESIN_PTHREAD_GET_FIELD(thread, field, type) \
    (*((type *) ((guint8 *) thread + field)))

#define RESIN_MAX_MACH_HEADER_SIZE (64 * 1024)

#if defined (HAVE_ARM64) && !defined (__DARWIN_OPAQUE_ARM_THREAD_STATE64)
# define __darwin_arm_thread_state64_get_pc_fptr(ts) \
    ((void *) (uintptr_t) ((ts).__pc))
# define __darwin_arm_thread_state64_set_pc_fptr(ts, fptr) \
    ((ts).__pc = (uintptr_t) (fptr))
# define __darwin_arm_thread_state64_get_lr_fptr(ts) \
    ((void *) (uintptr_t) ((ts).__lr))
# define __darwin_arm_thread_state64_set_lr_fptr(ts, fptr) \
    ((ts).__lr = (uintptr_t) (fptr))
# define __darwin_arm_thread_state64_get_sp(ts) \
    ((ts).__sp)
# define __darwin_arm_thread_state64_set_sp(ts, ptr) \
    ((ts).__sp = (uintptr_t) (ptr))
# define __darwin_arm_thread_state64_get_fp(ts) \
    ((ts).__fp)
# define __darwin_arm_thread_state64_set_fp(ts, ptr) \
    ((ts).__fp = (uintptr_t) (ptr))
#endif

typedef struct _ResinEnumerateMallocRangesContext ResinEnumerateMallocRangesContext;
typedef struct _ResinSetHardwareBreakpointContext ResinSetHardwareBreakpointContext;
typedef struct _ResinSetHardwareWatchpointContext ResinSetHardwareWatchpointContext;
typedef void (* ResinModifyDebugRegistersFunc) (ResinDarwinNativeDebugState * ds,
    gpointer user_data);
typedef struct _ResinFindEntrypointContext ResinFindEntrypointContext;
typedef struct _ResinFindModuleByNameContext ResinFindModuleByNameContext;

struct _ResinEnumerateMallocRangesContext
{
  ResinFoundMallocRangeFunc func;
  gpointer user_data;
  gboolean carry_on;
};

struct _ResinSetHardwareBreakpointContext
{
  guint breakpoint_id;
  ResinAddress address;
};

struct _ResinSetHardwareWatchpointContext
{
  guint watchpoint_id;
  ResinAddress address;
  gsize size;
  ResinWatchConditions conditions;
};

struct _ResinFindEntrypointContext
{
  ResinAddress result;
  mach_port_t task;
  guint alignment;
};

struct _ResinFindModuleByNameContext
{
  const gchar * name;
  ResinModule * module;
};

struct _ResinDarwinImageSnapshot
{
  gint ref_count;
  mach_port_t task;
  GArray * images;
};

typedef enum {
  RESIN_OS_UNFAIR_LOCK_DATA_SYNCHRONIZATION = 0x10000,
  RESIN_OS_UNFAIR_LOCK_ADAPTIVE_SPIN        = 0x40000,
} ResinUnfairLockOptions;

extern int __proc_info (int callnum, int pid, int flavor, uint64_t arg,
    void * buffer, int buffersize);
extern void os_unfair_lock_lock_with_options (os_unfair_lock_t lock,
    ResinUnfairLockOptions options);

static void resin_deinit_libc_module (void);
static void resin_emit_malloc_ranges (task_t task,
    void * user_data, unsigned type, vm_range_t * ranges, unsigned count);
static kern_return_t resin_read_malloc_memory (task_t remote_task,
    vm_address_t remote_address, vm_size_t size, void ** local_memory);
static void resin_do_set_hardware_breakpoint (ResinDarwinNativeDebugState * ds,
    gpointer user_data);
static void resin_do_unset_hardware_breakpoint (ResinDarwinNativeDebugState * ds,
    gpointer user_data);
static void resin_do_set_hardware_watchpoint (ResinDarwinNativeDebugState * ds,
    gpointer user_data);
static void resin_do_unset_hardware_watchpoint (ResinDarwinNativeDebugState * ds,
    gpointer user_data);
static gboolean resin_modify_debug_registers (ResinThreadId thread_id,
    ResinModifyDebugRegistersFunc func, gpointer user_data, GError ** error);
static gboolean resin_try_infer_sysroot (const gchar * name, gchar ** sysroot);
static void resin_deinit_sysroot (void);
static gboolean resin_probe_range_for_entrypoint (const ResinRangeDetails * details,
    gpointer user_data);
static gboolean resin_try_resolve_module_by_name (ResinModule * module,
    gpointer user_data);
static gboolean resin_try_resolve_module_by_path (ResinModule * module,
    gpointer user_data);
static gboolean resin_collect_images (mach_port_t task,
    const ResinDarwinAllImageInfos * infos, ResinDarwinImageSnapshot * snapshot,
    GError ** error);
static gboolean resin_collect_images_forensically (mach_port_t task,
    ResinDarwinImageSnapshot * snapshot, GError ** error);
static gboolean resin_collect_range_of_potential_images (
    const ResinRangeDetails * details, gpointer user_data);
static void resin_collect_images_in_range (const ResinMemoryRange * range,
    mach_port_t task, ResinDarwinImageSnapshot * snapshot);
static void resin_darwin_image_destroy (ResinDarwinImage * image);

static gboolean resin_compute_pthread_spec (ResinDarwinPThreadSpec * spec);
static gboolean resin_detect_pthread_basics (csh capstone, cs_insn * insn,
    ResinDarwinPThreadSpec * spec);
static gboolean resin_detect_pthread_name_offset (csh capstone, cs_insn * insn,
    guint * name_offset);

static ResinThreadState resin_thread_state_from_darwin (integer_t run_state);

static ResinModule * resin_libc_module;

ResinModule *
resin_process_get_libc_module (void)
{
  static gsize modules_value = 0;

  if (g_once_init_enter (&modules_value))
  {
    resin_libc_module =
        resin_process_find_module_by_name ("/usr/lib/libSystem.B.dylib");
    g_assert (resin_libc_module != NULL);

    _resin_register_destructor (resin_deinit_libc_module);

    g_once_init_leave (&modules_value, GPOINTER_TO_SIZE (resin_libc_module));
  }

  return GSIZE_TO_POINTER (modules_value);
}

static void
resin_deinit_libc_module (void)
{
  g_object_unref (resin_libc_module);
}

gboolean
resin_process_is_debugger_attached (void)
{
  int mib[4];
  struct kinfo_proc info;
  size_t size;
  G_GNUC_UNUSED int result;

  mib[0] = CTL_KERN;
  mib[1] = KERN_PROC;
  mib[2] = KERN_PROC_PID;
  mib[3] = getpid ();

  size = sizeof (info);
  result = sysctl (mib, G_N_ELEMENTS (mib), &info, &size, NULL, 0);
  g_assert (result == 0);

  return (info.kp_proc.p_flag & P_TRACED) != 0;
}

ResinProcessId
resin_process_get_id (void)
{
  return getpid ();
}

ResinThreadId
resin_process_get_current_thread_id (void)
{
  return pthread_mach_thread_np (pthread_self ());
}

gboolean
resin_process_has_thread (ResinThreadId thread_id)
{
  gboolean found = FALSE;
  mach_port_t task;
  thread_act_array_t threads;
  mach_msg_type_number_t count;
  kern_return_t kr;
  guint i;

  /*
   * We won't see the same Mach port name as the one that libpthread has,
   * so we need to special-case it. This also doubles as an optimization.
   */
  if (thread_id == resin_process_get_current_thread_id ())
    return TRUE;

  task = mach_task_self ();

  kr = task_threads (task, &threads, &count);
  if (kr != KERN_SUCCESS)
    goto beach;

  for (i = 0; i != count; i++)
  {
    if (threads[i] == thread_id)
    {
      found = TRUE;
      break;
    }
  }

  for (i = 0; i != count; i++)
    mach_port_deallocate (task, threads[i]);
  vm_deallocate (task, (vm_address_t) threads, count * sizeof (thread_t));

beach:
  return found;
}

ResinThreadDetails *
resin_process_find_thread_by_id (ResinThreadId thread_id,
                               ResinThreadFlags flags)
{
  ResinThreadDetails * details;

  details = g_slice_new0 (ResinThreadDetails);
  details->id = thread_id;

  if ((flags & (RESIN_THREAD_FLAGS_NAME |
                RESIN_THREAD_FLAGS_ENTRYPOINT_ROUTINE |
                RESIN_THREAD_FLAGS_ENTRYPOINT_PARAMETER)) != 0)
  {
    const ResinDarwinPThreadSpec * spec;
    ResinDarwinPThreadIter iter;
    pthread_t pth;
    gboolean found = FALSE;

    spec = resin_darwin_query_pthread_spec ();

    resin_darwin_lock_pthread_list (spec);

    resin_darwin_pthread_iter_init (&iter, spec);
    while (resin_darwin_pthread_iter_next (&iter, &pth))
    {
      gpointer start_routine;

      if (resin_darwin_query_pthread_port (pth, spec) != thread_id)
        continue;

      found = TRUE;

      if ((flags & RESIN_THREAD_FLAGS_NAME) != 0)
      {
        const gchar * name = resin_darwin_query_pthread_name (pth, spec);
        if (name != NULL)
        {
          details->name = g_strdup (name);
          details->flags |= RESIN_THREAD_FLAGS_NAME;
        }
      }

      start_routine = resin_darwin_query_pthread_start_routine (pth, spec);
      if (start_routine != NULL)
      {
        if ((flags & RESIN_THREAD_FLAGS_ENTRYPOINT_ROUTINE) != 0)
        {
          details->entrypoint.routine = RESIN_ADDRESS (start_routine);
          details->flags |= RESIN_THREAD_FLAGS_ENTRYPOINT_ROUTINE;
        }

        if ((flags & RESIN_THREAD_FLAGS_ENTRYPOINT_PARAMETER) != 0)
        {
          details->entrypoint.parameter = RESIN_ADDRESS (
              resin_darwin_query_pthread_start_parameter (pth, spec));
          details->flags |= RESIN_THREAD_FLAGS_ENTRYPOINT_PARAMETER;
        }
      }

      break;
    }

    resin_darwin_unlock_pthread_list (spec);

    if (!found)
      goto query_failed;
  }

  if ((flags & RESIN_THREAD_FLAGS_STATE) != 0)
  {
    if (!resin_darwin_query_thread_state (thread_id, &details->state))
      goto query_failed;
    details->flags |= RESIN_THREAD_FLAGS_STATE;
  }

  if ((flags & RESIN_THREAD_FLAGS_CPU_CONTEXT) != 0)
  {
    if (!resin_darwin_query_thread_cpu_context (thread_id, &details->cpu_context))
      goto query_failed;
    details->flags |= RESIN_THREAD_FLAGS_CPU_CONTEXT;
  }

  if (flags == RESIN_THREAD_FLAGS_NONE && !resin_process_has_thread (thread_id))
    goto query_failed;

  return details;

query_failed:
  {
    resin_thread_details_free (details);
    return NULL;
  }
}

gboolean
resin_process_modify_thread (ResinThreadId thread_id,
                           ResinModifyThreadFunc func,
                           gpointer user_data,
                           ResinModifyThreadFlags flags)
{
  return resin_darwin_modify_thread (thread_id, func, user_data, flags);
}

void
_resin_process_enumerate_threads (ResinFoundThreadFunc func,
                                gpointer user_data,
                                ResinThreadFlags flags)
{
  resin_darwin_enumerate_threads (mach_task_self (), func, user_data, flags);
}

gboolean
_resin_process_collect_main_module (ResinModule * module,
                                  gpointer user_data)
{
  ResinModule ** out = user_data;
  resin_mach_header_t * header;

  header = GSIZE_TO_POINTER (resin_module_get_range (module)->base_address);
  if (header->filetype == MH_EXECUTE)
  {
    *out = g_object_ref (module);

    return FALSE;
  }

  return TRUE;
}

gboolean
_resin_darwin_find_function_range_from_function_starts (gconstpointer address,
                                                      ResinMemoryRange * range)
{
  gboolean found = FALSE;
  ResinModule * module;
  GArray * starts;
  const ResinAddress * start;
  ResinAddress target;
  guint lower, upper;

  module = resin_process_find_module_by_address (RESIN_ADDRESS (address));
  if (module == NULL)
    return FALSE;

  starts = _resin_native_module_get_function_starts (RESIN_NATIVE_MODULE (module));
  start = (const ResinAddress *) starts->data;
  target = RESIN_ADDRESS (address);

  lower = 0;
  upper = starts->len;
  while (lower != upper)
  {
    guint middle = lower + ((upper - lower) / 2);

    if (start[middle] <= target)
      lower = middle + 1;
    else
      upper = middle;
  }

  if (lower != 0 && lower != starts->len)
  {
    range->base_address = start[lower - 1];
    range->size = start[lower] - start[lower - 1];
    found = TRUE;
  }

  g_object_unref (module);

  return found;
}

void
_resin_process_enumerate_ranges (ResinPageProtection prot,
                               ResinFoundRangeFunc func,
                               gpointer user_data)
{
  resin_darwin_enumerate_ranges (mach_task_self (), prot, func, user_data);
}

void
resin_process_enumerate_malloc_ranges (ResinFoundMallocRangeFunc func,
                                     gpointer user_data)
{
  task_t task;
  kern_return_t ret;
  unsigned i;
  vm_address_t * malloc_zone_addresses;
  unsigned malloc_zone_count;

  task = mach_task_self ();

  ret = malloc_get_all_zones (task,
      resin_read_malloc_memory, &malloc_zone_addresses,
      &malloc_zone_count);
  if (ret != KERN_SUCCESS)
    return;

  for (i = 0; i != malloc_zone_count; i++)
  {
    vm_address_t zone_address = malloc_zone_addresses[i];
    malloc_zone_t * zone = (malloc_zone_t *) zone_address;

    if (zone != NULL && zone->introspect != NULL &&
        zone->introspect->enumerator != NULL)
    {
      ResinEnumerateMallocRangesContext ctx = { func, user_data, TRUE };

      zone->introspect->enumerator (task, &ctx,
          MALLOC_PTR_IN_USE_RANGE_TYPE, zone_address,
          resin_read_malloc_memory,
          resin_emit_malloc_ranges);

      if (!ctx.carry_on)
        return;
    }
  }
}

static void
resin_emit_malloc_ranges (task_t task,
                        void * user_data,
                        unsigned type,
                        vm_range_t * ranges,
                        unsigned count)
{
  ResinEnumerateMallocRangesContext * ctx =
      (ResinEnumerateMallocRangesContext *) user_data;
  ResinMemoryRange resin_range;
  ResinMallocRangeDetails details;
  unsigned i;

  if (!ctx->carry_on)
    return;

  details.range = &resin_range;

  for (i = 0; i != count; i++)
  {
    vm_range_t range = ranges[i];

    resin_range.base_address = range.address;
    resin_range.size = range.size;

    ctx->carry_on = ctx->func (&details, ctx->user_data);
    if (!ctx->carry_on)
      return;
  }
}

static kern_return_t
resin_read_malloc_memory (task_t remote_task,
                        vm_address_t remote_address,
                        vm_size_t size,
                        void ** local_memory)
{
  *local_memory = (void *) remote_address;

  return KERN_SUCCESS;
}

guint
resin_thread_try_get_ranges (ResinMemoryRange * ranges,
                           guint max_length)
{
  pthread_t thread;
  uint64_t thread_id, real_thread_id;
  guint skew;
  ResinMemoryRange * range;
  ResinAddress stack_addr;
  size_t guard_size, stack_size;
  ResinAddress stack_base;

  range = &ranges[0];

  thread = pthread_self ();

  thread_id = RESIN_PTHREAD_GET_FIELD (thread,
      RESIN_PTHREAD_FIELD_THREADID, uint64_t);
  pthread_threadid_np (thread, &real_thread_id);

  skew = (thread_id == real_thread_id) ? 0 : 8;

  range->base_address = RESIN_ADDRESS (RESIN_PTHREAD_GET_FIELD (thread,
      RESIN_PTHREAD_FIELD_FREEADDR + skew, void *));
  range->size = RESIN_PTHREAD_GET_FIELD (thread,
      RESIN_PTHREAD_FIELD_FREESIZE + skew, size_t);

  if (max_length == 1)
    return 1;

  stack_addr = RESIN_ADDRESS (RESIN_PTHREAD_GET_FIELD (thread,
      RESIN_PTHREAD_FIELD_STACKADDR + skew, void *));
  stack_size = pthread_get_stacksize_np (thread);
  guard_size = RESIN_PTHREAD_GET_FIELD (thread,
      RESIN_PTHREAD_FIELD_GUARDSIZE + skew, size_t);

  stack_base = stack_addr - stack_size - guard_size;

  if (stack_base == range->base_address)
    return 1;

  range = &ranges[1];

  range->base_address = stack_base;
  range->size = stack_addr - stack_base;

  return 2;
}

gint
resin_thread_get_system_error (void)
{
  return errno;
}

void
resin_thread_set_system_error (gint value)
{
  errno = value;
}

gboolean
resin_thread_suspend (ResinThreadId thread_id,
                    GError ** error)
{
#ifdef HAVE_WATCHOS
  g_set_error (error,
      RESIN_ERROR,
      RESIN_ERROR_NOT_SUPPORTED,
      "Not supported");
  return FALSE;
#else
  kern_return_t kr;

  kr = thread_suspend (thread_id);
  if (kr != KERN_SUCCESS)
    goto failure;

  return TRUE;

failure:
  {
    g_set_error (error,
        RESIN_ERROR,
        RESIN_ERROR_NOT_FOUND,
        "%s",
        mach_error_string (kr));
    return FALSE;
  }
#endif
}

gboolean
resin_thread_resume (ResinThreadId thread_id,
                   GError ** error)
{
#ifdef HAVE_WATCHOS
  g_set_error (error,
      RESIN_ERROR,
      RESIN_ERROR_NOT_SUPPORTED,
      "Not supported");
  return FALSE;
#else
  kern_return_t kr;

  kr = thread_resume (thread_id);
  if (kr != KERN_SUCCESS)
    goto failure;

  return TRUE;

failure:
  {
    g_set_error (error,
        RESIN_ERROR,
        RESIN_ERROR_NOT_FOUND,
        "%s",
        mach_error_string (kr));
    return FALSE;
  }
#endif
}

gboolean
resin_thread_set_hardware_breakpoint (ResinThreadId thread_id,
                                    guint breakpoint_id,
                                    ResinAddress address,
                                    GError ** error)
{
  ResinSetHardwareBreakpointContext bpc;

  bpc.breakpoint_id = breakpoint_id;
  bpc.address = address;

  return resin_modify_debug_registers (thread_id, resin_do_set_hardware_breakpoint,
      &bpc, error);
}

static void
resin_do_set_hardware_breakpoint (ResinDarwinNativeDebugState * ds,
                                gpointer user_data)
{
  ResinSetHardwareBreakpointContext * bpc = user_data;

#ifdef HAVE_ARM64
  _resin_arm64_set_breakpoint (ds->__bcr, ds->__bvr, bpc->breakpoint_id,
      bpc->address);
#else
  _resin_x86_set_breakpoint ((gsize *) &ds->__dr7, (gsize *) &ds->__dr0,
      bpc->breakpoint_id, bpc->address);
#endif
}

gboolean
resin_thread_unset_hardware_breakpoint (ResinThreadId thread_id,
                                      guint breakpoint_id,
                                      GError ** error)
{
  return resin_modify_debug_registers (thread_id,
      resin_do_unset_hardware_breakpoint, GUINT_TO_POINTER (breakpoint_id),
      error);
}

static void
resin_do_unset_hardware_breakpoint (ResinDarwinNativeDebugState * ds,
                                  gpointer user_data)
{
  guint breakpoint_id = GPOINTER_TO_UINT (user_data);

#ifdef HAVE_ARM64
  _resin_arm64_unset_breakpoint (ds->__bcr, ds->__bvr, breakpoint_id);
#else
  _resin_x86_unset_breakpoint ((gsize *) &ds->__dr7, (gsize *) &ds->__dr0,
      breakpoint_id);
#endif
}

gboolean
resin_thread_set_hardware_watchpoint (ResinThreadId thread_id,
                                    guint watchpoint_id,
                                    ResinAddress address,
                                    gsize size,
                                    ResinWatchConditions wc,
                                    GError ** error)
{
  ResinSetHardwareWatchpointContext wpc;

  wpc.watchpoint_id = watchpoint_id;
  wpc.address = address;
  wpc.size = size;
  wpc.conditions = wc;

  return resin_modify_debug_registers (thread_id, resin_do_set_hardware_watchpoint,
      &wpc, error);
}

static void
resin_do_set_hardware_watchpoint (ResinDarwinNativeDebugState * ds,
                                gpointer user_data)
{
  ResinSetHardwareWatchpointContext * wpc = user_data;

#if defined (HAVE_ARM64)
  _resin_arm64_set_watchpoint (ds->__wcr, ds->__wvr, wpc->watchpoint_id,
      wpc->address, wpc->size, wpc->conditions);
#else
  _resin_x86_set_watchpoint ((gsize *) &ds->__dr7, (gsize *) &ds->__dr0,
      wpc->watchpoint_id, wpc->address, wpc->size, wpc->conditions);
#endif
}

gboolean
resin_thread_unset_hardware_watchpoint (ResinThreadId thread_id,
                                      guint watchpoint_id,
                                      GError ** error)
{
  return resin_modify_debug_registers (thread_id,
      resin_do_unset_hardware_watchpoint, GUINT_TO_POINTER (watchpoint_id),
      error);
}

static void
resin_do_unset_hardware_watchpoint (ResinDarwinNativeDebugState * ds,
                                  gpointer user_data)
{
  guint watchpoint_id = GPOINTER_TO_UINT (user_data);

#if defined (HAVE_ARM64)
  _resin_arm64_unset_watchpoint (ds->__wcr, ds->__wvr, watchpoint_id);
#else
  _resin_x86_unset_watchpoint ((gsize *) &ds->__dr7, (gsize *) &ds->__dr0,
      watchpoint_id);
#endif
}

static gboolean
resin_modify_debug_registers (ResinThreadId thread_id,
                            ResinModifyDebugRegistersFunc func,
                            gpointer user_data,
                            GError ** error)
{
#ifdef HAVE_WATCHOS
  g_set_error (error,
      RESIN_ERROR,
      RESIN_ERROR_NOT_SUPPORTED,
      "Not supported");
  return FALSE;
#else
  gboolean success = FALSE;
  kern_return_t kr;
  ResinDarwinNativeDebugState state;
  mach_msg_type_number_t state_count = RESIN_DARWIN_DEBUG_STATE_COUNT;
  thread_state_flavor_t state_flavor = RESIN_DARWIN_DEBUG_STATE_FLAVOR;

  kr = thread_get_state (thread_id, state_flavor, (thread_state_t) &state,
      &state_count);
  if (kr != KERN_SUCCESS)
    goto failure;

  func (&state, user_data);

  kr = thread_set_state (thread_id, state_flavor, (thread_state_t) &state,
      state_count);
  if (kr != KERN_SUCCESS)
    goto failure;

  success = TRUE;
  goto beach;

failure:
  {
    g_set_error (error,
        RESIN_ERROR,
        RESIN_ERROR_FAILED,
        "Unable to modify debug registers: %s", mach_error_string (kr));
    goto beach;
  }
beach:
  {
    return success;
  }
#endif
}

gboolean
resin_darwin_check_xnu_version (guint major,
                              guint minor,
                              guint micro)
{
  static gboolean initialized = FALSE;
  static guint xnu_major = G_MAXUINT;
  static guint xnu_minor = G_MAXUINT;
  static guint xnu_micro = G_MAXUINT;

  if (!initialized)
  {
    char buf[256] = { 0, };
    size_t size;
    G_GNUC_UNUSED int res;
    const char * version_str;

    size = sizeof (buf);
    res = sysctlbyname ("kern.version", buf, &size, NULL, 0);
    if (res == 0)
    {
      version_str = strstr (buf, "xnu-");
      if (version_str != NULL)
      {
        version_str += 4;
        sscanf (version_str, "%u.%u.%u", &xnu_major, &xnu_minor, &xnu_micro);
      }
    }

    initialized = TRUE;
  }

  if (xnu_major > major)
    return TRUE;

  if (xnu_major == major && xnu_minor > minor)
    return TRUE;

  return xnu_major == major && xnu_minor == minor && xnu_micro >= micro;
}

gboolean
resin_darwin_is_debugger_mapping_enforced (void)
{
  static gsize is_enforced = 0;

  if (g_once_init_enter (&is_enforced))
  {
    mach_port_t task;
    guint page_size;
    mach_vm_address_t start;
    vm_address_t addr;
    vm_prot_t cur_prot, max_prot;
    gboolean enforced;

    task = mach_task_self ();
    page_size = resin_query_page_size ();

    mach_vm_allocate (task, &start, page_size, VM_FLAGS_ANYWHERE);
    *(guint32 *) start = 1337;
    resin_try_mprotect (GSIZE_TO_POINTER (start), page_size, RESIN_PAGE_RX);

    addr = 0;
    vm_remap (task, &addr, page_size, 0, VM_FLAGS_ANYWHERE, task, start, FALSE,
        &cur_prot, &max_prot, VM_INHERIT_NONE);

    enforced =
        (cur_prot & (VM_PROT_READ | VM_PROT_EXECUTE)) !=
        (VM_PROT_READ | VM_PROT_EXECUTE);

    mach_vm_deallocate (task, addr, page_size);
    mach_vm_deallocate (task, start, page_size);

    g_once_init_leave (&is_enforced, enforced + 1);
  }

  return is_enforced - 1;
}

gboolean
resin_darwin_cpu_type_from_pid (pid_t pid,
                              ResinCpuType * cpu_type)
{
  int mib[4] = { CTL_KERN, KERN_PROC, KERN_PROC_PID, pid };
  struct kinfo_proc kp;
  size_t bufsize = sizeof (kp);
  int err;
  gboolean is_64bit, is_x86;

  memset (&kp, 0, sizeof (kp));
  err = sysctl (mib, G_N_ELEMENTS (mib), &kp, &bufsize, NULL, 0);
  if (err != 0)
    return FALSE;

  is_64bit = (kp.kp_proc.p_flag & P_LP64) != 0;
#ifdef HAVE_I386
  is_x86 = TRUE;
#else
  is_x86 = (kp.kp_proc.p_flag & P_TRANSLATED) != 0;
#endif

  if (is_x86)
    *cpu_type = is_64bit ? RESIN_CPU_AMD64 : RESIN_CPU_IA32;
  else
    *cpu_type = is_64bit ? RESIN_CPU_ARM64 : RESIN_CPU_ARM;

  return TRUE;
}

const gchar *
resin_darwin_query_sysroot (void)
{
  static gsize cached_result = 0;

  if (g_once_init_enter (&cached_result))
  {
    gchar * result = NULL;
    guint n, i;

    n = _dyld_image_count ();
    for (i = 0; i != n; i++)
    {
      const gchar * name;
      gchar * sysroot;

      name = _dyld_get_image_name (i);
      if (name == NULL)
        break;

      if (resin_try_infer_sysroot (name, &sysroot))
      {
        if (sysroot != NULL)
        {
          result = sysroot;
          _resin_register_destructor (resin_deinit_sysroot);
        }

        break;
      }
    }

    g_once_init_leave (&cached_result, GPOINTER_TO_SIZE (result) + 1);
  }

  return GSIZE_TO_POINTER (cached_result - 1);
}

static gboolean
resin_try_infer_sysroot (const gchar * name,
                       gchar ** sysroot)
{
  const gchar * p;

  p = strstr (name, "/usr/lib/libSystem.B.dylib");
  if (p == NULL)
    return FALSE;

  *sysroot = (p != name) ? g_strndup (name, p - name) : NULL;

  return TRUE;
}

static void
resin_deinit_sysroot (void)
{
  g_free ((gchar *) resin_darwin_query_sysroot ());
}

gboolean
resin_darwin_query_hardened (void)
{
  static gsize cached_result = 0;

  if (g_once_init_enter (&cached_result))
  {
    const gchar * program_path;
    guint i;
    gboolean is_hardened;

    for (program_path = NULL, i = 0; program_path == NULL; i++)
    {
      if (_dyld_get_image_header (i)->filetype == MH_EXECUTE)
        program_path = _dyld_get_image_name (i);
    }

    is_hardened = strcmp (program_path, "/sbin/launchd") == 0 ||
        g_str_has_prefix (program_path, "/usr/libexec/") ||
        g_str_has_prefix (program_path, "/System/") ||
        g_str_has_prefix (program_path, "/Developer/");

    g_once_init_leave (&cached_result, is_hardened + 1);
  }

  return cached_result - 1;
}

gboolean
resin_darwin_query_all_image_infos (mach_port_t task,
                                  ResinDarwinAllImageInfos * infos,
                                  GError ** error)
{
  struct task_dyld_info info;
  mach_msg_type_number_t count;
  kern_return_t kr;
  gboolean inprocess;

  bzero (infos, sizeof (ResinDarwinAllImageInfos));

#if defined (HAVE_ARM) || defined (HAVE_ARM64)
  DyldInfo info_raw;
  count = DYLD_INFO_COUNT;
  kr = task_info (task, TASK_DYLD_INFO, (task_info_t) &info_raw, &count);
  if (kr != KERN_SUCCESS)
    goto propagate_kr;
  switch (count)
  {
    case DYLD_INFO_LEGACY_COUNT:
      info.all_image_info_addr = info_raw.info_legacy.all_image_info_addr;
      info.all_image_info_size = 0;
      info.all_image_info_format = TASK_DYLD_ALL_IMAGE_INFO_32;
      break;
    case DYLD_INFO_32_COUNT:
      info.all_image_info_addr = info_raw.info_32.all_image_info_addr;
      info.all_image_info_size = info_raw.info_32.all_image_info_size;
      info.all_image_info_format = info_raw.info_32.all_image_info_format;
      break;
    case DYLD_INFO_64_COUNT:
      info.all_image_info_addr = info_raw.info_64.all_image_info_addr;
      info.all_image_info_size = info_raw.info_64.all_image_info_size;
      info.all_image_info_format = info_raw.info_64.all_image_info_format;
      break;
    default:
      g_assert_not_reached ();
  }
#else
  count = TASK_DYLD_INFO_COUNT;
  kr = task_info (task, TASK_DYLD_INFO, (task_info_t) &info, &count);
  if (kr != KERN_SUCCESS)
    goto propagate_kr;
#endif

  infos->format = info.all_image_info_format;

  inprocess = task == mach_task_self ();

  if (info.all_image_info_format == TASK_DYLD_ALL_IMAGE_INFO_64)
  {
    DyldAllImageInfos64 * all_info;
    gpointer all_info_malloc_data = NULL;

    if (inprocess)
    {
      all_info = (DyldAllImageInfos64 *) info.all_image_info_addr;
    }
    else
    {
      all_info = (DyldAllImageInfos64 *) resin_darwin_read (task,
          info.all_image_info_addr,
          sizeof (DyldAllImageInfos64),
          NULL);
      all_info_malloc_data = all_info;
    }
    if (all_info == NULL)
      goto read_failed;

    infos->info_array_address = all_info->info_array;
    infos->info_array_count = all_info->info_array_count;
    infos->info_array_size =
        all_info->info_array_count * DYLD_IMAGE_INFO_64_SIZE;

    infos->notification_address = all_info->notification;

    infos->libsystem_initialized = all_info->libsystem_initialized;

    infos->dyld_image_load_address = all_info->dyld_image_load_address;

    if (all_info->version >= 16)
      infos->dyld_path = all_info->dyld_path;

    if (all_info->version >= 9)
    {
      infos->dyld_all_image_infos_address =
          all_info->dyld_all_image_infos_address;
    }

    if (all_info->version >= 13)
    {
      memcpy (infos->shared_cache_uuid, all_info->shared_cache_uuid,
          sizeof (infos->shared_cache_uuid));
    }

    if (all_info->version >= 15)
      infos->shared_cache_base_address = all_info->shared_cache_base_address;

    if (all_info->version >= 12)
      infos->shared_cache_slide = all_info->shared_cache_slide;

    g_free (all_info_malloc_data);
  }
  else
  {
    DyldAllImageInfos32 * all_info;
    gpointer all_info_malloc_data = NULL;

    if (inprocess)
    {
      all_info = (DyldAllImageInfos32 *) info.all_image_info_addr;
    }
    else
    {
      all_info = (DyldAllImageInfos32 *) resin_darwin_read (task,
          info.all_image_info_addr,
          sizeof (DyldAllImageInfos32),
          NULL);
      all_info_malloc_data = all_info;
    }
    if (all_info == NULL)
      goto read_failed;

    infos->info_array_address = all_info->info_array;
    infos->info_array_count = all_info->info_array_count;
    infos->info_array_size =
        all_info->info_array_count * DYLD_IMAGE_INFO_32_SIZE;

    infos->notification_address = all_info->notification;

    infos->libsystem_initialized = all_info->libsystem_initialized;

    infos->dyld_image_load_address = all_info->dyld_image_load_address;

    if (all_info->version >= 16)
      infos->dyld_path = all_info->dyld_path;

    if (all_info->version >= 13)
    {
      memcpy (infos->shared_cache_uuid, all_info->shared_cache_uuid,
          sizeof (infos->shared_cache_uuid));
    }

    if (all_info->version >= 15)
      infos->shared_cache_base_address = all_info->shared_cache_base_address;

    if (all_info->version >= 12)
      infos->shared_cache_slide = all_info->shared_cache_slide;

    g_free (all_info_malloc_data);
  }

  return TRUE;

propagate_kr:
  {
    g_set_error (error,
        RESIN_ERROR,
        RESIN_ERROR_FAILED,
        "Unable to query TASK_DYLD_INFO: %s",
        mach_error_string (kr));
    return FALSE;
  }
read_failed:
  {
    g_set_error (error,
        RESIN_ERROR,
        RESIN_ERROR_FAILED,
        "Unable to read from task memory");
    return FALSE;
  }
}

gboolean
resin_darwin_query_mapped_address (mach_port_t task,
                                 ResinAddress address,
                                 ResinDarwinMappingDetails * details)
{
  int pid;
  ResinFileMapping file;
  struct proc_regionwithpathinfo region;
  guint64 mapping_offset;

  if (task == mach_task_self ())
  {
    pid = getpid ();
  }
  else
  {
    if (pid_for_task (task, &pid) != KERN_SUCCESS)
      return FALSE;
  }

  if (!_resin_darwin_fill_file_mapping (pid, address, &file, &region))
    return FALSE;

  g_strlcpy (details->path, file.path, sizeof (details->path));

  mapping_offset = address - region.prp_prinfo.pri_address;
  details->offset = mapping_offset;
  details->size = region.prp_prinfo.pri_size - mapping_offset;

  return TRUE;
}

gboolean
resin_darwin_query_protection (mach_port_t task,
                             ResinAddress address,
                             ResinPageProtection * prot)
{
  ResinMemoryRange range;

  return resin_darwin_query_region (task, address, &range, prot);
}

gboolean
resin_darwin_query_region (mach_port_t task,
                         ResinAddress address,
                         ResinMemoryRange * range,
                         ResinPageProtection * prot)
{
  gint pid, retval;
  struct proc_regioninfo region;

  if (task == mach_task_self ())
  {
    pid = getpid ();
  }
  else
  {
    if (pid_for_task (task, &pid) != KERN_SUCCESS)
      return FALSE;
  }

  retval = __proc_info (PROC_INFO_CALL_PIDINFO, pid, PROC_PIDREGIONINFO,
      address, &region, sizeof (struct proc_regioninfo));
  if (retval == -1)
    return FALSE;

  if (address < region.pri_address ||
      address >= region.pri_address + region.pri_size)
  {
    return FALSE;
  }

  range->base_address = region.pri_address;
  range->size = region.pri_size;
  *prot = resin_page_protection_from_mach (region.pri_protection);

  return TRUE;
}

gboolean
resin_darwin_query_shared_cache_range (mach_port_t task,
                                     ResinMemoryRange * range)
{
  gboolean success = FALSE;
  ResinDarwinAllImageInfos infos;
  ResinDyldCacheHeaderV0 * header = NULL;
  gsize n_bytes_read;
  guint64 mapping_offset, mapping_count;
  gsize mapping_info_size, mapping_bytes;
  ResinDyldCacheMappingInfo * mappings = NULL;
  ResinAddress unslid_start, unslid_end;
  guint32 i;
  ResinAddress start, end;

  if (!resin_darwin_query_all_image_infos (task, &infos, NULL))
    goto beach;

  if (infos.shared_cache_base_address == 0)
    goto beach;

  header = (ResinDyldCacheHeaderV0 *) resin_darwin_read (task,
      infos.shared_cache_base_address, sizeof (ResinDyldCacheHeaderV0),
      &n_bytes_read);
  if (header == NULL || n_bytes_read != sizeof (ResinDyldCacheHeaderV0))
    goto beach;
  if (memcmp (header->magic, "dyld_v", 6) != 0)
    goto beach;

  if (header->mapping_count == 0)
    goto beach;
  mapping_offset = header->mapping_offset;
  mapping_count = header->mapping_count;
  mapping_info_size = sizeof (ResinDyldCacheMappingInfo);
  if (mapping_offset > UINT64_MAX - (mapping_count * mapping_info_size))
    goto beach;
  mapping_bytes = mapping_count * mapping_info_size;
  mappings = (ResinDyldCacheMappingInfo *) resin_darwin_read (task,
      infos.shared_cache_base_address + mapping_offset, mapping_bytes,
      &n_bytes_read);
  if (mappings == NULL || n_bytes_read != mapping_bytes)
    goto beach;

  unslid_start = G_MAXUINT64;
  unslid_end = 0;

  for (i = 0; i != header->mapping_count; i++)
  {
    uint64_t a, b;

    a = mappings[i].address;
    b = a + mappings[i].size;

    if (a < unslid_start)
      unslid_start = a;
    if (b > unslid_end)
      unslid_end = b;
  }

  if (unslid_start == G_MAXUINT64 || unslid_end <= unslid_start)
    goto beach;

  start = unslid_start + infos.shared_cache_slide;
  end = unslid_end + infos.shared_cache_slide;

  range->base_address = start;
  range->size = end - start;

  success = TRUE;

beach:
  g_free (mappings);
  g_free (header);

  return success;
}

ResinAddress
resin_darwin_find_entrypoint (mach_port_t task)
{
  ResinFindEntrypointContext ctx;

  ctx.result = 0;
  ctx.task = task;
  ctx.alignment = 4096;

  resin_darwin_enumerate_ranges (task, RESIN_PAGE_RX,
      resin_probe_range_for_entrypoint, &ctx);

  return ctx.result;
}

static gboolean
resin_probe_range_for_entrypoint (const ResinRangeDetails * details,
                                gpointer user_data)
{
  const ResinMemoryRange * range = details->range;
  ResinFindEntrypointContext * ctx = user_data;
  gboolean carry_on = TRUE;
  guint8 * chunk, * page, * p;
  gsize chunk_size;

  chunk = resin_darwin_read (ctx->task, range->base_address, range->size,
      &chunk_size);
  if (chunk == NULL)
    return TRUE;

  g_assert (chunk_size % ctx->alignment == 0);

  for (page = chunk; page != chunk + chunk_size; page += ctx->alignment)
  {
    struct mach_header * header;
    gint64 slide;
    guint cmd_index;
    ResinAddress text_base = 0, text_offset = 0;

    header = (struct mach_header *) page;
    if (header->magic != MH_MAGIC && header->magic != MH_MAGIC_64)
      continue;

    if (header->filetype != MH_EXECUTE)
      continue;

    if (!resin_darwin_find_slide (range->base_address + (page - chunk), page,
          chunk_size - (page - chunk), &slide))
    {
      continue;
    }

    carry_on = FALSE;

    if (header->magic == MH_MAGIC)
      p = page + sizeof (struct mach_header);
    else
      p = page + sizeof (struct mach_header_64);
    for (cmd_index = 0; cmd_index != header->ncmds; cmd_index++)
    {
      const struct load_command * lc = (struct load_command *) p;

      switch (lc->cmd)
      {
        case LC_SEGMENT:
        {
          struct segment_command * sc = (struct segment_command *) lc;
          if (strcmp (sc->segname, "__TEXT") == 0)
            text_base = sc->vmaddr + slide;
          break;
        }
        case LC_SEGMENT_64:
        {
          struct segment_command_64 * sc = (struct segment_command_64 *) lc;
          if (strcmp (sc->segname, "__TEXT") == 0)
            text_base = sc->vmaddr + slide;
          break;
        }
#ifdef HAVE_I386
        case LC_UNIXTHREAD:
        {
          guint8 * thread = p + sizeof (struct thread_command);
          while (thread != p + lc->cmdsize)
          {
            thread_state_flavor_t * flavor = (thread_state_flavor_t *) thread;
            mach_msg_type_number_t * count = (mach_msg_type_number_t *)
                (flavor + 1);
            if (header->magic == MH_MAGIC && *flavor == x86_THREAD_STATE32)
            {
              x86_thread_state32_t * ts = (x86_thread_state32_t *) (count + 1);
              ctx->result = ts->__eip + slide;
            }
            else if (header->magic == MH_MAGIC_64 &&
                *flavor == x86_THREAD_STATE64)
            {
              x86_thread_state64_t * ts = (x86_thread_state64_t *) (count + 1);
              ctx->result = ts->__rip + slide;
            }
            thread = ((guint8 *) (count + 1)) + (*count * sizeof (int));
          }
          break;
        }
#endif
        case LC_MAIN:
        {
          struct entry_point_command * ec = (struct entry_point_command *) p;
          text_offset = ec->entryoff;
          break;
        }
      }
      p += lc->cmdsize;
    }

    if (ctx->result == 0)
      ctx->result = text_base + text_offset;

    if (!carry_on)
      break;
  }

  g_free (chunk);
  return carry_on;
}

gboolean
resin_darwin_modify_thread (mach_port_t thread,
                          ResinModifyThreadFunc func,
                          gpointer user_data,
                          ResinModifyThreadFlags flags)
{
#ifdef HAVE_WATCHOS
  return FALSE;
#else
  kern_return_t kr;
  gboolean is_suspended = FALSE;
  ResinDarwinUnifiedThreadState state;
  mach_msg_type_number_t state_count = RESIN_DARWIN_THREAD_STATE_COUNT;
  thread_state_flavor_t state_flavor = RESIN_DARWIN_THREAD_STATE_FLAVOR;
  ResinCpuContext cpu_context, original_cpu_context;
# if defined (HAVE_I386)
  ResinDarwinNativeFloatState float_state, original_float_state;
  mach_msg_type_number_t float_state_count = RESIN_DARWIN_FLOAT_STATE_COUNT;
  thread_state_flavor_t float_state_flavor = RESIN_DARWIN_FLOAT_STATE_FLAVOR;
# elif defined (HAVE_ARM) || defined (HAVE_ARM64)
  ResinDarwinNativeNeonState neon_state;
  mach_msg_type_number_t neon_state_count = RESIN_DARWIN_NEON_STATE_COUNT;
  thread_state_flavor_t neon_state_flavor = RESIN_DARWIN_NEON_STATE_FLAVOR;
# endif

  kr = thread_suspend (thread);
  if (kr != KERN_SUCCESS)
    goto beach;

  is_suspended = TRUE;

  if ((flags & RESIN_MODIFY_THREAD_FLAGS_ABORT_SAFELY) != 0)
  {
    kr = thread_abort_safely (thread);
    if (kr != KERN_SUCCESS)
      goto beach;
  }

  kr = thread_get_state (thread, state_flavor, (thread_state_t) &state,
      &state_count);
  if (kr != KERN_SUCCESS)
    goto beach;

  resin_darwin_parse_unified_thread_state (&state, &cpu_context);

# if defined (HAVE_I386)
  kr = thread_get_state (thread, float_state_flavor,
      (thread_state_t) &float_state, &float_state_count);
  if (kr != KERN_SUCCESS)
    goto beach;

  cpu_context.xmm = (ResinX86VectorReg *) &float_state.__fpu_xmm0;
  memcpy (&original_float_state, &float_state, sizeof (float_state));
# elif defined (HAVE_ARM) || defined (HAVE_ARM64)
  kr = thread_get_state (thread, neon_state_flavor,
      (thread_state_t) &neon_state, &neon_state_count);
  if (kr != KERN_SUCCESS)
    goto beach;

  resin_darwin_parse_native_neon_state (&neon_state, &cpu_context);
# endif

  memcpy (&original_cpu_context, &cpu_context, sizeof (cpu_context));

  func (thread, &cpu_context, user_data);

  if (memcmp (&cpu_context, &original_cpu_context, sizeof (cpu_context)) != 0)
  {
    resin_darwin_unparse_unified_thread_state (&cpu_context, &state);

    kr = thread_set_state (thread, state_flavor, (thread_state_t) &state,
        state_count);
    if (kr != KERN_SUCCESS)
      goto beach;

# if defined (HAVE_ARM) || defined (HAVE_ARM64)
    resin_darwin_unparse_native_neon_state (&cpu_context, &neon_state);

    kr = thread_set_state (thread, neon_state_flavor,
        (thread_state_t) &neon_state, neon_state_count);
# endif
  }

# if defined (HAVE_I386)
  if (memcmp (&float_state, &original_float_state, sizeof (float_state)) != 0)
  {
    kr = thread_set_state (thread, float_state_flavor,
        (thread_state_t) &float_state, float_state_count);
    if (kr != KERN_SUCCESS)
      goto beach;
  }
# endif

beach:
  if (is_suspended)
  {
    kern_return_t resume_res;

    resume_res = thread_resume (thread);
    if (kr == KERN_SUCCESS)
      kr = resume_res;
  }

  return kr == KERN_SUCCESS;
#endif
}

void
resin_darwin_enumerate_threads (mach_port_t task,
                              ResinFoundThreadFunc func,
                              gpointer user_data,
                              ResinThreadFlags flags)
{
  mach_port_t self;
  thread_act_array_t threads;
  mach_msg_type_number_t count;
  GArray * entries;
  GPtrArray * names;
  GHashTable * pending_ports;
  guint i;
  GHashTableIter iter;
  gpointer key;

  self = mach_task_self ();

  if (task_threads (task, &threads, &count) != KERN_SUCCESS)
    return;

  if (flags == RESIN_THREAD_FLAGS_NONE)
  {
    for (i = 0; i != count; i++)
    {
      ResinThreadDetails entry = { 0, };

      entry.id = threads[i];

      if (!func (&entry, user_data))
        break;
    }

    goto beach;
  }

  entries = g_array_sized_new (FALSE, FALSE, sizeof (ResinThreadDetails), count);
  names = g_ptr_array_new_full (count, g_free);
  pending_ports = g_hash_table_new (NULL, NULL);
  for (i = 0; i != count; i++)
    g_hash_table_add (pending_ports, GUINT_TO_POINTER (threads[i]));

  if (task == self &&
      (flags & (RESIN_THREAD_FLAGS_NAME |
                RESIN_THREAD_FLAGS_ENTRYPOINT_ROUTINE |
                RESIN_THREAD_FLAGS_ENTRYPOINT_PARAMETER)) != 0)
  {
    const ResinDarwinPThreadSpec * spec;
    ResinDarwinPThreadIter iter;
    pthread_t pth;

    spec = resin_darwin_query_pthread_spec ();

    resin_darwin_lock_pthread_list (spec);

    resin_darwin_pthread_iter_init (&iter, spec);
    while (resin_darwin_pthread_iter_next (&iter, &pth))
    {
      mach_port_t thread;
      ResinThreadDetails entry = { 0, };
      gpointer start_routine;

      thread = resin_darwin_query_pthread_port (pth, spec);
      g_hash_table_remove (pending_ports, GUINT_TO_POINTER (thread));

      entry.id = thread;

      if ((flags & RESIN_THREAD_FLAGS_NAME) != 0)
      {
        gchar * name = g_strdup (resin_darwin_query_pthread_name (pth, spec));
        if (name != NULL)
        {
          entry.name = name;
          entry.flags |= RESIN_THREAD_FLAGS_NAME;

          g_ptr_array_add (names, name);
        }
      }

      if ((flags & RESIN_THREAD_FLAGS_STATE) != 0)
      {
        if (!resin_darwin_query_thread_state (thread, &entry.state))
          continue;
        entry.flags |= RESIN_THREAD_FLAGS_STATE;
      }

      if ((flags & RESIN_THREAD_FLAGS_CPU_CONTEXT) != 0)
      {
        if (!resin_darwin_query_thread_cpu_context (thread, &entry.cpu_context))
          continue;
        entry.flags |= RESIN_THREAD_FLAGS_CPU_CONTEXT;
      }

      start_routine = resin_darwin_query_pthread_start_routine (pth, spec);
      if (start_routine != NULL)
      {
        if ((flags & RESIN_THREAD_FLAGS_ENTRYPOINT_ROUTINE) != 0)
        {
          entry.entrypoint.routine = RESIN_ADDRESS (start_routine);
          entry.flags |= RESIN_THREAD_FLAGS_ENTRYPOINT_ROUTINE;
        }

        if ((flags & RESIN_THREAD_FLAGS_ENTRYPOINT_PARAMETER) != 0)
        {
          entry.entrypoint.parameter = RESIN_ADDRESS (
              resin_darwin_query_pthread_start_parameter (pth, spec));
          entry.flags |= RESIN_THREAD_FLAGS_ENTRYPOINT_PARAMETER;
        }
      }

      g_array_append_val (entries, entry);
    }

    resin_darwin_unlock_pthread_list (spec);
  }

  g_hash_table_iter_init (&iter, pending_ports);
  while (g_hash_table_iter_next (&iter, &key, NULL))
  {
    thread_t thread = GPOINTER_TO_UINT (key);
    ResinThreadDetails entry = { 0, };

    entry.id = thread;

    if ((flags & RESIN_THREAD_FLAGS_STATE) != 0)
    {
      if (!resin_darwin_query_thread_state (thread, &entry.state))
        continue;
      entry.flags |= RESIN_THREAD_FLAGS_STATE;
    }

    if ((flags & RESIN_THREAD_FLAGS_CPU_CONTEXT) != 0)
    {
      if (!resin_darwin_query_thread_cpu_context (thread, &entry.cpu_context))
        continue;
      entry.flags |= RESIN_THREAD_FLAGS_CPU_CONTEXT;
    }

    g_array_append_val (entries, entry);
  }

  for (i = 0; i != entries->len; i++)
  {
    ResinThreadDetails * entry = &g_array_index (entries, ResinThreadDetails, i);

    if (!func (entry, user_data))
      break;
  }

  g_hash_table_unref (pending_ports);
  g_ptr_array_unref (names);
  g_array_unref (entries);

beach:
  for (i = 0; i != count; i++)
    mach_port_deallocate (self, threads[i]);
  vm_deallocate (self, (vm_address_t) threads, count * sizeof (thread_t));
}

void
resin_darwin_pthread_iter_init (ResinDarwinPThreadIter * iter,
                              const ResinDarwinPThreadSpec * spec)
{
  iter->node = NULL;
  iter->spec = spec;
}

gboolean
resin_darwin_pthread_iter_next (ResinDarwinPThreadIter * self,
                              pthread_t * thread)
{
  struct _ResinDarwinPThread * pth = self->node;

  if (pth != NULL)
    pth = TAILQ_NEXT (pth, tl_plist);
  else
    pth = TAILQ_FIRST (self->spec->thread_list);
  if (pth == NULL)
    return FALSE;
  self->node = pth;

  *thread = (pthread_t) pth;
  return TRUE;
}

ResinModule *
resin_darwin_find_module_by_name (mach_port_t task,
                                const gchar * name)
{
  ResinFindModuleByNameContext ctx = {
    .name = name,
    .module = NULL
  };

  if (g_path_is_absolute (name))
    resin_darwin_enumerate_modules (task, resin_try_resolve_module_by_path, &ctx);
  else
    resin_darwin_enumerate_modules (task, resin_try_resolve_module_by_name, &ctx);

  return ctx.module;
}

static gboolean
resin_try_resolve_module_by_name (ResinModule * module,
                                gpointer user_data)
{
  ResinFindModuleByNameContext * ctx = user_data;

  if (strcmp (resin_module_get_name (module), ctx->name) == 0)
  {
    ctx->module = g_object_ref (module);
    return FALSE;
  }

  return TRUE;
}

static gboolean
resin_try_resolve_module_by_path (ResinModule * module,
                                gpointer user_data)
{
  ResinFindModuleByNameContext * ctx = user_data;

  if (strcmp (resin_module_get_path (module), ctx->name) == 0)
  {
    ctx->module = g_object_ref (module);
    return FALSE;
  }

  return TRUE;
}

void
resin_darwin_enumerate_modules (mach_port_t task,
                              ResinFoundModuleFunc func,
                              gpointer user_data)
{
  ResinDarwinModuleResolver * resolver;
  GPtrArray * modules;
  gboolean carry_on;
  guint i;

  if (task == mach_task_self ())
  {
    resin_module_registry_enumerate_modules (resin_module_registry_obtain (), func,
        user_data);
    return;
  }

  resolver = resin_darwin_module_resolver_new (task, NULL);
  if (resolver == NULL)
    return;

  resin_darwin_module_resolver_fetch_modules (resolver, &modules, NULL);

  for (carry_on = TRUE, i = 0; carry_on && i != modules->len; i++)
  {
    ResinModule * module;
    ResinModuleFacade * facade;

    module = g_ptr_array_index (modules, i);
    facade = _resin_module_facade_new (module, G_OBJECT (resolver));

    carry_on = func (RESIN_MODULE (facade), user_data);

    g_object_unref (facade);
  }

  g_ptr_array_unref (modules);

  g_object_unref (resolver);
}

ResinDarwinImageSnapshot *
resin_darwin_snapshot_images (mach_port_t task,
                            GError ** error)
{
  ResinDarwinImageSnapshot * snapshot;
  ResinDarwinAllImageInfos infos;
  gboolean success;

  snapshot = g_slice_new (ResinDarwinImageSnapshot);
  snapshot->ref_count = 1;
  snapshot->task = task;
  snapshot->images = g_array_new (FALSE, FALSE, sizeof (ResinDarwinImage));
  g_array_set_clear_func (snapshot->images,
      (GDestroyNotify) resin_darwin_image_destroy);

  if (!resin_darwin_query_all_image_infos (task, &infos, error))
    goto propagate_error;

  if (infos.info_array_address != 0)
    success = resin_collect_images (task, &infos, snapshot, error);
  else
    success = resin_collect_images_forensically (task, snapshot, error);
  if (!success)
    goto propagate_error;

  return snapshot;

propagate_error:
  {
    resin_darwin_image_snapshot_unref (snapshot);
    snapshot = NULL;

    return NULL;
  }
}

static gboolean
resin_collect_images (mach_port_t task,
                    const ResinDarwinAllImageInfos * infos,
                    ResinDarwinImageSnapshot * snapshot,
                    GError ** error)
{
  gboolean success = FALSE;
  gboolean inprocess;
  gsize i;
  gpointer info_array, info_array_malloc_data = NULL;
  gpointer header_data, header_data_end, header_malloc_data = NULL;
  const guint header_data_initial_size = 4096;
  gchar * file_path, * file_path_malloc_data = NULL;
  gboolean carry_on = TRUE;

  inprocess = task == mach_task_self ();

  if (inprocess)
  {
    info_array = GSIZE_TO_POINTER (infos->info_array_address);
  }
  else
  {
    info_array = resin_darwin_read (task,
        resin_strip_code_address (infos->info_array_address),
        infos->info_array_size, NULL);
    info_array_malloc_data = info_array;
    if (info_array == NULL)
      goto read_failed;
  }

  for (i = 0; i != infos->info_array_count + 1 && carry_on; i++)
  {
    ResinAddress load_address;
    struct mach_header * header;
    ResinDarwinImage image;
    gpointer first_command, p;
    guint cmd_index;

    if (i != infos->info_array_count)
    {
      ResinAddress file_path_address;

      if (infos->format == TASK_DYLD_ALL_IMAGE_INFO_64)
      {
        DyldImageInfo64 * info = info_array + (i * DYLD_IMAGE_INFO_64_SIZE);
        load_address = resin_strip_code_address (info->image_load_address);
        file_path_address = resin_strip_code_address (info->image_file_path);
      }
      else
      {
        DyldImageInfo32 * info = info_array + (i * DYLD_IMAGE_INFO_32_SIZE);
        load_address = info->image_load_address;
        file_path_address = info->image_file_path;
      }

      if (load_address == 0 || file_path_address == 0)
        continue;

      if (inprocess)
      {
        header_data = GSIZE_TO_POINTER (load_address);

        file_path = GSIZE_TO_POINTER (file_path_address);
      }
      else
      {
        header_data = resin_darwin_read (task, load_address,
            header_data_initial_size, NULL);
        header_malloc_data = header_data;

        if (((file_path_address + MAXPATHLEN + 1) & ~((ResinAddress) 4095))
            == load_address)
        {
          file_path = header_data + (file_path_address - load_address);
        }
        else
        {
          file_path = (gchar *) resin_darwin_read (task, file_path_address,
              MAXPATHLEN + 1, NULL);
          file_path_malloc_data = file_path;
        }
      }
      if (header_data == NULL || file_path == NULL)
        goto read_failed;
    }
    else
    {
      load_address = infos->dyld_image_load_address;

      if (inprocess)
      {
        header_data = GSIZE_TO_POINTER (load_address);
      }
      else
      {
        header_data = resin_darwin_read (task, load_address,
            header_data_initial_size, NULL);
        header_malloc_data = header_data;
      }
      if (header_data == NULL)
        goto read_failed;

      file_path = "/usr/lib/dyld";
    }

    image.range.base_address = load_address;
    image.range.size = 4096;

    header_data_end = header_data + header_data_initial_size;

    header = (struct mach_header *) header_data;
    if (infos->format == TASK_DYLD_ALL_IMAGE_INFO_64)
      first_command = header_data + sizeof (struct mach_header_64);
    else
      first_command = header_data + sizeof (struct mach_header);

    p = first_command;
    for (cmd_index = 0; cmd_index != header->ncmds; cmd_index++)
    {
      const struct load_command * lc = p;

      if (!inprocess)
      {
        while (p + sizeof (struct load_command) > header_data_end ||
            p + lc->cmdsize > header_data_end)
        {
          gsize current_offset, new_size;

          if (file_path_malloc_data == NULL)
          {
            file_path_malloc_data = g_strdup (file_path);
            file_path = file_path_malloc_data;
          }

          current_offset = p - header_data;
          new_size = (header_data_end - header_data) + 4096;

          g_free (header_malloc_data);
          header_data = resin_darwin_read (task, load_address, new_size, NULL);
          header_malloc_data = header_data;
          if (header_data == NULL)
            goto read_failed;
          header_data_end = header_data + new_size;

          header = (struct mach_header *) header_data;

          p = header_data + current_offset;
          lc = (struct load_command *) p;

          first_command = NULL;
        }
      }

      if (lc->cmd == LC_SEGMENT)
      {
        struct segment_command * sc = p;
        if (strcmp (sc->segname, "__TEXT") == 0)
        {
          image.range.size = sc->vmsize;
          break;
        }
      }
      else if (lc->cmd == LC_SEGMENT_64)
      {
        struct segment_command_64 * sc = p;
        if (strcmp (sc->segname, "__TEXT") == 0)
        {
          image.range.size = sc->vmsize;
          break;
        }
      }

      p += lc->cmdsize;
    }

    image.path = g_strdup (file_path);

    g_array_append_val (snapshot->images, image);

    g_free (file_path_malloc_data);
    file_path_malloc_data = NULL;
    g_free (header_malloc_data);
    header_malloc_data = NULL;
  }

  success = TRUE;
  goto beach;

read_failed:
  {
    g_set_error (error,
        RESIN_ERROR,
        RESIN_ERROR_FAILED,
        "Unable to read from process memory");
    goto beach;
  }
beach:
  {
    g_free (file_path_malloc_data);
    g_free (header_malloc_data);
    g_free (info_array_malloc_data);

    return success;
  }
}

static gboolean
resin_collect_images_forensically (mach_port_t task,
                                 ResinDarwinImageSnapshot * snapshot,
                                 GError ** error)
{
  gboolean success = FALSE;
  GArray * ranges;
  guint i;

  ranges = g_array_sized_new (FALSE, FALSE, sizeof (ResinMemoryRange), 64);

  resin_darwin_enumerate_ranges (task, RESIN_PAGE_RX,
      resin_collect_range_of_potential_images, ranges);
  if (ranges->len == 0)
    goto range_enumeration_failed;

  for (i = 0; i != ranges->len; i++)
  {
    ResinMemoryRange * r = &g_array_index (ranges, ResinMemoryRange, i);

    resin_collect_images_in_range (r, task, snapshot);
  }

  success = TRUE;
  goto beach;

range_enumeration_failed:
  {
    g_set_error (error,
        RESIN_ERROR,
        RESIN_ERROR_FAILED,
        "Unable to enumerate ranges");
    goto beach;
  }
beach:
  {
    g_array_unref (ranges);

    return success;
  }
}

static gboolean
resin_collect_range_of_potential_images (const ResinRangeDetails * details,
                                       gpointer user_data)
{
  GArray * ranges = user_data;

  g_array_append_val (ranges, *(details->range));

  return TRUE;
}

static void
resin_collect_images_in_range (const ResinMemoryRange * range,
                             mach_port_t task,
                             ResinDarwinImageSnapshot * snapshot)
{
  ResinAddress address = range->base_address;
  gsize remaining = range->size;
  const guint alignment = 4096;

  do
  {
    struct mach_header * header;
    gboolean is_dylib;
    guint8 * chunk;
    gsize chunk_size;
    guint8 * first_command, * p;
    guint cmd_index;
    ResinDarwinImage image;

    header = (struct mach_header *) resin_darwin_read (task, address,
        sizeof (struct mach_header), NULL);
    if (header == NULL)
      return;
    is_dylib = (header->magic == MH_MAGIC || header->magic == MH_MAGIC_64) &&
        header->filetype == MH_DYLIB;
    g_free (header);

    if (!is_dylib)
    {
      address += alignment;
      remaining -= alignment;
      continue;
    }

    chunk = resin_darwin_read (task,
        address, MIN (RESIN_MAX_MACH_HEADER_SIZE, remaining), &chunk_size);
    if (chunk == NULL)
      return;

    header = (struct mach_header *) chunk;
    if (header->magic == MH_MAGIC)
      first_command = chunk + sizeof (struct mach_header);
    else
      first_command = chunk + sizeof (struct mach_header_64);

    image.range.base_address = address;
    image.range.size = alignment;

    p = first_command;
    for (cmd_index = 0; cmd_index != header->ncmds; cmd_index++)
    {
      const struct load_command * lc = (struct load_command *) p;

      if (lc->cmd == RESIN_LC_SEGMENT)
      {
        resin_segment_command_t * sc = (resin_segment_command_t *) lc;
        if (strcmp (sc->segname, "__TEXT") == 0)
        {
          image.range.size = sc->vmsize;
          break;
        }
      }

      p += lc->cmdsize;
    }

    p = first_command;
    for (cmd_index = 0; cmd_index != header->ncmds; cmd_index++)
    {
      const struct load_command * lc = (struct load_command *) p;

      if (lc->cmd == LC_ID_DYLIB)
      {
        const struct dylib * dl = &((struct dylib_command *) lc)->dylib;
        const gchar * raw_path;
        guint raw_path_len;

        raw_path = (gchar *) p + dl->name.offset;
        raw_path_len = lc->cmdsize - sizeof (struct dylib_command);
        image.path = g_strndup (raw_path, raw_path_len);

        g_array_append_val (snapshot->images, image);

        break;
      }

      p += lc->cmdsize;
    }

    g_free (chunk);

    address += image.range.size;
    remaining -= image.range.size;
  }
  while (remaining != 0);
}

ResinDarwinImageSnapshot *
resin_darwin_image_snapshot_ref (ResinDarwinImageSnapshot * snapshot)
{
  g_atomic_int_inc (&snapshot->ref_count);

  return snapshot;
}

void
resin_darwin_image_snapshot_unref (ResinDarwinImageSnapshot * snapshot)
{
  if (g_atomic_int_dec_and_test (&snapshot->ref_count))
  {
    g_array_unref (snapshot->images);

    g_slice_free (ResinDarwinImageSnapshot, snapshot);
  }
}

gchar *
resin_darwin_image_snapshot_infer_sysroot (const ResinDarwinImageSnapshot * self)
{
  GArray * images = self->images;
  guint i;

  for (i = 0; i != images->len; i++)
  {
    const ResinDarwinImage * image;
    gchar * sysroot;

    image = &g_array_index (images, ResinDarwinImage, i);

    if (resin_try_infer_sysroot (image->path, &sysroot))
      return sysroot;
  }

  return NULL;
}

void
resin_darwin_image_iter_init (ResinDarwinImageIter * iter,
                            const ResinDarwinImageSnapshot * snapshot)
{
  iter->snapshot = snapshot;
  iter->index = -1;
}

gboolean
resin_darwin_image_iter_next (ResinDarwinImageIter * iter,
                            const ResinDarwinImage ** image)
{
  GArray * images = iter->snapshot->images;

  if (iter->index + 1 == images->len)
    return FALSE;

  iter->index++;
  *image = &g_array_index (images, ResinDarwinImage, iter->index);
  return TRUE;
}

static void
resin_darwin_image_destroy (ResinDarwinImage * image)
{
  g_free ((gpointer) image->path);
}

void
resin_darwin_enumerate_ranges (mach_port_t task,
                             ResinPageProtection prot,
                             ResinFoundRangeFunc func,
                             gpointer user_data)
{
  int pid;
  kern_return_t kr;
  mach_vm_address_t address = MACH_VM_MIN_ADDRESS;
  mach_vm_size_t size = 0;
  natural_t depth = 0;
  mach_vm_address_t next_file_address = 0;

  if (task == mach_task_self ())
  {
    pid = getpid ();
  }
  else
  {
    if (pid_for_task (task, &pid) != KERN_SUCCESS)
      return;
  }

  while (TRUE)
  {
    struct vm_region_submap_info_64 info;
    mach_msg_type_number_t info_count;
    ResinPageProtection cur_prot;

    while (TRUE)
    {
      info_count = VM_REGION_SUBMAP_INFO_COUNT_64;
      kr = mach_vm_region_recurse (task, &address, &size, &depth,
          (vm_region_recurse_info_t) &info, &info_count);
      if (kr != KERN_SUCCESS)
        break;

      if (info.is_submap)
      {
        depth++;
        continue;
      }
      else
      {
        break;
      }
    }

    if (kr != KERN_SUCCESS)
      break;

    cur_prot = resin_page_protection_from_mach (info.protection);

    if ((cur_prot & prot) == prot)
    {
      ResinMemoryRange range;
      ResinRangeDetails details;
      ResinFileMapping file;
      struct proc_regionwithpathinfo region;

      range.base_address = address;
      range.size = size;

      details.range = &range;
      details.protection = cur_prot;
      details.file = NULL;

      if (pid != 0 && info.share_mode != SM_EMPTY &&
          address >= next_file_address)
      {
        region.prp_prinfo.pri_address = G_MAXUINT64;

        if (_resin_darwin_fill_file_mapping (pid, address, &file, &region))
        {
          details.file = &file;
          _resin_darwin_clamp_range_size (&range, &file);
        }

        next_file_address = region.prp_prinfo.pri_address;
      }

      if (!func (&details, user_data))
        return;
    }

    address += size;
    size = 0;
  }
}

gboolean
_resin_darwin_fill_file_mapping (gint pid,
                               mach_vm_address_t address,
                               ResinFileMapping * file,
                               struct proc_regionwithpathinfo * region)
{
  gint flavor, retval, len;

  if (resin_darwin_check_xnu_version (2782, 1, 97))
    flavor = PROC_PIDREGIONPATHINFO2;
  else
    flavor = PROC_PIDREGIONPATHINFO;

  retval = __proc_info (PROC_INFO_CALL_PIDINFO, pid, flavor, (uint64_t) address,
      region, sizeof (struct proc_regionwithpathinfo));
  if (retval == -1)
    return FALSE;

  len = strnlen (region->prp_vip.vip_path, MAXPATHLEN - 1);
  region->prp_vip.vip_path[len] = '\0';
  if (len == 0)
    return FALSE;

  if (address < region->prp_prinfo.pri_address ||
      address >= region->prp_prinfo.pri_address + region->prp_prinfo.pri_size)
  {
    return FALSE;
  }

  file->path = region->prp_vip.vip_path;
  file->offset = region->prp_prinfo.pri_offset;
  file->size = region->prp_vip.vip_vi.vi_stat.vst_size;

  return TRUE;
}

void
_resin_darwin_clamp_range_size (ResinMemoryRange * range,
                              const ResinFileMapping * file)
{
  const gsize end_of_map = file->offset + range->size;

  if (end_of_map > file->size)
  {
    const gsize delta = end_of_map - file->size;

    range->size = MIN (
        range->size,
        (range->size - delta + (vm_kernel_page_size - 1)) &
            ~(vm_kernel_page_size - 1));
  }
}

gboolean
resin_darwin_query_thread_state (mach_port_t thread,
                               ResinThreadState * state)
{
  thread_basic_info_data_t info;
  mach_msg_type_number_t info_count = THREAD_BASIC_INFO_COUNT;

  if (thread_info (thread, THREAD_BASIC_INFO, (thread_info_t) &info,
        &info_count) != KERN_SUCCESS)
    return FALSE;

  *state = resin_thread_state_from_darwin (info.run_state);
  return TRUE;
}

gboolean
resin_darwin_query_thread_cpu_context (mach_port_t thread,
                                     ResinCpuContext * ctx)
{
#ifdef HAVE_WATCHOS
  bzero (ctx, sizeof (ResinCpuContext));
#else
  ResinDarwinUnifiedThreadState state;
  mach_msg_type_number_t state_count = RESIN_DARWIN_THREAD_STATE_COUNT;

  if (thread_get_state (thread, RESIN_DARWIN_THREAD_STATE_FLAVOR,
        (thread_state_t) &state, &state_count) != KERN_SUCCESS)
    return FALSE;

  resin_darwin_parse_unified_thread_state (&state, ctx);
  return TRUE;
#endif
}

mach_port_t
resin_darwin_query_pthread_port (pthread_t thread,
                               const ResinDarwinPThreadSpec * spec)
{
  return *((mach_port_t *) ((guint8 *) thread + spec->mach_port_offset));
}

const gchar *
resin_darwin_query_pthread_name (pthread_t thread,
                               const ResinDarwinPThreadSpec * spec)
{
  const gchar * name;

  name = (char *) thread + spec->name_offset;
  if (name[0] == '\0')
    return NULL;

  return name;
}

gpointer
resin_darwin_query_pthread_start_routine (pthread_t thread,
                                        const ResinDarwinPThreadSpec * spec)
{
  return *((gpointer *) ((guint8 *) thread + spec->start_routine_offset));
}

gpointer
resin_darwin_query_pthread_start_parameter (pthread_t thread,
                                          const ResinDarwinPThreadSpec * spec)
{
 return *((gpointer *) ((guint8 *) thread + spec->start_parameter_offset));
}

void
resin_darwin_lock_pthread_list (const ResinDarwinPThreadSpec * spec)
{
  os_unfair_lock_lock_with_options (spec->thread_list_lock,
      RESIN_OS_UNFAIR_LOCK_DATA_SYNCHRONIZATION |
      RESIN_OS_UNFAIR_LOCK_ADAPTIVE_SPIN);
}

void
resin_darwin_unlock_pthread_list (const ResinDarwinPThreadSpec * spec)
{
  os_unfair_lock_unlock (spec->thread_list_lock);
}

const ResinDarwinPThreadSpec *
resin_darwin_query_pthread_spec (void)
{
  static ResinDarwinPThreadSpec spec;
  static gsize initialized = FALSE;

  if (g_once_init_enter (&initialized))
  {
    if (!resin_compute_pthread_spec (&spec))
      g_error ("Unsupported Apple system; please file a bug");

    g_once_init_leave (&initialized, TRUE);
  }

  return &spec;
}

static gboolean
resin_compute_pthread_spec (ResinDarwinPThreadSpec * spec)
{
  gboolean success = FALSE;
  csh capstone;
  cs_insn * insn;

  resin_cs_arch_register_native ();
  cs_open (RESIN_DEFAULT_CS_ARCH, RESIN_DEFAULT_CS_MODE, &capstone);
  cs_option (capstone, CS_OPT_DETAIL, CS_OPT_ON);
  cs_option (capstone, CS_OPT_SKIPDATA, CS_OPT_ON);

  insn = cs_malloc (capstone);

  if (!resin_detect_pthread_basics (capstone, insn, spec))
    goto beach;

  if (!resin_detect_pthread_name_offset (capstone, insn, &spec->name_offset))
    goto beach;

  spec->start_routine_offset =
      spec->name_offset + RESIN_DARWIN_MAX_THREAD_NAME_SIZE;
  spec->start_parameter_offset = spec->start_routine_offset + sizeof (gpointer);

  success = TRUE;

beach:
  cs_free (insn, 1);

  cs_close (&capstone);

  return success;
}

static gboolean
resin_detect_pthread_basics (csh capstone,
                           cs_insn * insn,
                           ResinDarwinPThreadSpec * spec)
{
  gboolean success = FALSE;
  gpointer pfmt_prologue;
  const uint8_t * code;
  size_t size;
  uint64_t addr;
  gpointer locations[2];
  guint num_locations;
  guint mach_port_offset;

  pfmt_prologue = GSIZE_TO_POINTER (resin_module_find_export_by_name (
        resin_process_get_libc_module (), "pthread_from_mach_thread_np"));

  code = resin_strip_code_pointer (pfmt_prologue);
  code += resin_interceptor_detect_hook_size (code, capstone, insn);
  size = 256;
  addr = GPOINTER_TO_SIZE (code);

  num_locations = 0;
  mach_port_offset = 0;

#if defined (HAVE_I386)
  {
    while ((num_locations != 2 || mach_port_offset == 0) &&
        cs_disasm_iter (capstone, &code, &size, &addr, insn))
    {
      const cs_x86 * x86 = &insn->detail->x86;

      switch (insn->id)
      {
        case X86_INS_LEA:
        {
          const cs_x86_op * dst = &x86->operands[0];
          const cs_x86_op * src = &x86->operands[1];

          if (num_locations == 0 &&
              dst->reg == X86_REG_RDI &&
              src->mem.base == X86_REG_RIP)
          {
            locations[num_locations++] =
                GSIZE_TO_POINTER (addr + src->mem.disp);
          }

          break;
        }
        case X86_INS_MOV:
        {
          const cs_x86_op * src = &x86->operands[1];

          if (num_locations == 1 &&
              src->type == X86_OP_MEM &&
              src->mem.base == X86_REG_RIP)
          {
            locations[num_locations++] =
                GSIZE_TO_POINTER (addr + src->mem.disp);
          }

          break;
        }
        case X86_INS_CMP:
        {
          const cs_x86_op * lhs = &x86->operands[0];
          const cs_x86_op * rhs = &x86->operands[1];

          if (mach_port_offset == 0 &&
              lhs->type == X86_OP_MEM &&
              rhs->type == X86_OP_REG)
          {
            mach_port_offset = lhs->mem.disp;
          }

          break;
        }
        default:
          break;
      }
    }
  }
#elif defined (HAVE_ARM64)
  {
    const uint8_t * adrp_location = NULL;
    arm64_reg adrp_reg = ARM64_REG_INVALID;
    gsize accumulated_value = 0;

    while ((num_locations != 2 || mach_port_offset == 0) &&
        cs_disasm_iter (capstone, &code, &size, &addr, insn))
    {
      const cs_arm64 * arm64 = &insn->detail->arm64;

      switch (insn->id)
      {
        case ARM64_INS_ADRP:
        {
          adrp_location = code - insn->size;
          adrp_reg = arm64->operands[0].reg;
          accumulated_value = arm64->operands[1].imm;

          break;
        }
        case ARM64_INS_ADD:
        {
          const uint8_t * add_location = code - insn->size;
          const cs_arm64_op * dst = &arm64->operands[0];
          const cs_arm64_op * n = &arm64->operands[1];
          const cs_arm64_op * m = &arm64->operands[2];

          if (adrp_location != NULL &&
              add_location - 4 == adrp_location &&
              dst->reg == adrp_reg &&
              n->reg == dst->reg &&
              m->type == ARM64_OP_IMM)
          {
            accumulated_value += m->imm;
          }

          break;
        }
        case ARM64_INS_LDR:
        {
          const uint8_t * ldr_location = code - insn->size;
          const arm64_op_mem * src = &arm64->operands[1].mem;

          if (adrp_location != NULL &&
              ldr_location - 4 == adrp_location &&
              src->base == adrp_reg &&
              src->index == ARM64_REG_INVALID &&
              src->disp !=0)
          {
            accumulated_value += src->disp;
          }
          else if (mach_port_offset == 0 &&
              src->base != ARM64_REG_SP &&
              src->base != ARM64_REG_FP &&
              src->index == ARM64_REG_INVALID &&
              src->disp != 0)
          {
            mach_port_offset = src->disp;
          }

          break;
        }
        default:
        {
          if (num_locations != 2 && accumulated_value != 0)
          {
            locations[num_locations++] = GSIZE_TO_POINTER (accumulated_value);
            accumulated_value = 0;
          }

          break;
        }
      }
    }
  }
#else
# error Unsupported architecture
#endif

  if (num_locations == 2)
  {
    spec->thread_list_lock = locations[0];
    spec->thread_list = locations[1];

    spec->mach_port_offset = mach_port_offset;

    success = TRUE;
  }

  return success;
}

static gboolean
resin_detect_pthread_name_offset (csh capstone,
                                cs_insn * insn,
                                guint * name_offset)
{
  gpointer setname_prologue;
  const uint8_t * code;
  size_t size;
  uint64_t addr;

  setname_prologue = GSIZE_TO_POINTER (resin_module_find_export_by_name (
        resin_process_get_libc_module (), "pthread_setname_np"));

  code = resin_strip_code_pointer (setname_prologue);
  code += resin_interceptor_detect_hook_size (code, capstone, insn);
  size = 512;
  addr = GPOINTER_TO_SIZE (code);

#if defined (HAVE_I386)
  {
    while (cs_disasm_iter (capstone, &code, &size, &addr, insn))
    {
      const cs_x86 * x86 = &insn->detail->x86;

      switch (insn->id)
      {
        case X86_INS_ADD:
        {
          const cs_x86_op * dst = &x86->operands[0];
          const cs_x86_op * src = &x86->operands[1];

          if (dst->type == X86_OP_REG &&
              src->type == X86_OP_IMM)
          {
            *name_offset = src->imm;
            return TRUE;
          }

          break;
        }
        default:
          break;
      }
    }
  }
#elif defined (HAVE_ARM64)
  {
    while (cs_disasm_iter (capstone, &code, &size, &addr, insn))
    {
      const cs_arm64 * arm64 = &insn->detail->arm64;

      switch (insn->id)
      {
        case ARM64_INS_ADD:
        {
          const cs_arm64_op * dst = &arm64->operands[0];
          const cs_arm64_op * n = &arm64->operands[1];
          const cs_arm64_op * m = &arm64->operands[2];

          if (dst->reg == ARM64_REG_X0 &&
              n->reg != ARM64_REG_SP &&
              m->type == ARM64_OP_IMM)
          {
            *name_offset = m->imm;
            return TRUE;
          }

          break;
        }
        default:
          break;
      }
    }
  }
#else
# error Unsupported architecture
#endif

  return FALSE;
}

gboolean
resin_darwin_find_slide (ResinAddress module_address,
                       const guint8 * module,
                       gsize module_size,
                       gint64 * slide)
{
  struct mach_header * header;
  const guint8 * p;
  guint cmd_index;

  header = (struct mach_header *) module;
  if (header->magic == MH_MAGIC)
    p = module + sizeof (struct mach_header);
  else
    p = module + sizeof (struct mach_header_64);
  for (cmd_index = 0; cmd_index != header->ncmds; cmd_index++)
  {
    struct load_command * lc = (struct load_command *) p;

    if (lc->cmd == LC_SEGMENT || lc->cmd == LC_SEGMENT_64)
    {
      struct segment_command * sc = (struct segment_command *) lc;
      struct segment_command_64 * sc64 = (struct segment_command_64 *) lc;
      if (strcmp (sc->segname, "__TEXT") == 0)
      {
        if (header->magic == MH_MAGIC)
          *slide = module_address - sc->vmaddr;
        else
          *slide = module_address - sc64->vmaddr;
        return TRUE;
      }
    }

    p += lc->cmdsize;
  }

  return FALSE;
}

gboolean
resin_darwin_find_command (guint id,
                         const guint8 * module,
                         gsize module_size,
                         gpointer * command)
{
  struct mach_header * header;
  const guint8 * p;
  guint cmd_index;

  header = (struct mach_header *) module;
  if (header->magic == MH_MAGIC)
    p = module + sizeof (struct mach_header);
  else
    p = module + sizeof (struct mach_header_64);
  for (cmd_index = 0; cmd_index != header->ncmds; cmd_index++)
  {
    struct load_command * lc = (struct load_command *) p;

    if (lc->cmd == id)
    {
      *command = lc;
      return TRUE;
    }

    p += lc->cmdsize;
  }

  return FALSE;
}

static ResinThreadState
resin_thread_state_from_darwin (integer_t run_state)
{
  switch (run_state)
  {
    case TH_STATE_RUNNING: return RESIN_THREAD_RUNNING;
    case TH_STATE_STOPPED: return RESIN_THREAD_STOPPED;
    case TH_STATE_WAITING: return RESIN_THREAD_WAITING;
    case TH_STATE_UNINTERRUPTIBLE: return RESIN_THREAD_UNINTERRUPTIBLE;
    case TH_STATE_HALTED:
    default:
      return RESIN_THREAD_HALTED;
  }
}

void
resin_darwin_parse_unified_thread_state (const ResinDarwinUnifiedThreadState * ts,
                                       ResinCpuContext * ctx)
{
#if defined (HAVE_I386) && GLIB_SIZEOF_VOID_P == 4
  resin_darwin_parse_native_thread_state (&ts->uts.ts32, ctx);
#elif defined (HAVE_I386) && GLIB_SIZEOF_VOID_P == 8
  resin_darwin_parse_native_thread_state (&ts->uts.ts64, ctx);
#elif defined (HAVE_ARM)
  resin_darwin_parse_native_thread_state (&ts->ts_32, ctx);
#elif defined (HAVE_ARM64)
  resin_darwin_parse_native_thread_state (&ts->ts_64, ctx);
#endif
}

void
resin_darwin_parse_native_thread_state (const ResinDarwinNativeThreadState * ts,
                                      ResinCpuContext * ctx)
{
#if defined (HAVE_I386) && GLIB_SIZEOF_VOID_P == 4
  ctx->eip = ts->__eip;

  ctx->edi = ts->__edi;
  ctx->esi = ts->__esi;
  ctx->ebp = ts->__ebp;
  ctx->esp = ts->__esp;
  ctx->ebx = ts->__ebx;
  ctx->edx = ts->__edx;
  ctx->ecx = ts->__ecx;
  ctx->eax = ts->__eax;

  ctx->xmm = NULL;
#elif defined (HAVE_I386) && GLIB_SIZEOF_VOID_P == 8
  ctx->rip = ts->__rip;

  ctx->r15 = ts->__r15;
  ctx->r14 = ts->__r14;
  ctx->r13 = ts->__r13;
  ctx->r12 = ts->__r12;
  ctx->r11 = ts->__r11;
  ctx->r10 = ts->__r10;
  ctx->r9 = ts->__r9;
  ctx->r8 = ts->__r8;

  ctx->rdi = ts->__rdi;
  ctx->rsi = ts->__rsi;
  ctx->rbp = ts->__rbp;
  ctx->rsp = ts->__rsp;
  ctx->rbx = ts->__rbx;
  ctx->rdx = ts->__rdx;
  ctx->rcx = ts->__rcx;
  ctx->rax = ts->__rax;

  ctx->xmm = NULL;
#elif defined (HAVE_ARM)
  guint n;

  ctx->pc = ts->__pc;
  ctx->sp = ts->__sp;
  ctx->cpsr = ts->__cpsr;

  ctx->r8 = ts->__r[8];
  ctx->r9 = ts->__r[9];
  ctx->r10 = ts->__r[10];
  ctx->r11 = ts->__r[11];
  ctx->r12 = ts->__r[12];

  memset (ctx->v, 0, sizeof (ctx->v));

  for (n = 0; n != G_N_ELEMENTS (ctx->r); n++)
    ctx->r[n] = ts->__r[n];
  ctx->lr = ts->__lr;
#elif defined (HAVE_ARM64)
  guint n;

# ifdef HAVE_PTRAUTH
  ctx->pc = GPOINTER_TO_SIZE (ts->__opaque_pc);
  ctx->sp = GPOINTER_TO_SIZE (ts->__opaque_sp);

  ctx->fp = GPOINTER_TO_SIZE (ts->__opaque_fp);
  ctx->lr = GPOINTER_TO_SIZE (ts->__opaque_lr);
# else
  ctx->pc = GPOINTER_TO_SIZE (__darwin_arm_thread_state64_get_pc_fptr (*ts));
  ctx->sp = __darwin_arm_thread_state64_get_sp (*ts);

  ctx->fp = __darwin_arm_thread_state64_get_fp (*ts);
  ctx->lr = GPOINTER_TO_SIZE (__darwin_arm_thread_state64_get_lr_fptr (*ts));
# endif

  for (n = 0; n != G_N_ELEMENTS (ctx->x); n++)
    ctx->x[n] = ts->__x[n];

  memset (ctx->v, 0, sizeof (ctx->v));
#endif
}

#if defined (HAVE_ARM) || defined (HAVE_ARM64)

void
resin_darwin_parse_native_neon_state (const ResinDarwinNativeNeonState * ns,
                                    ResinCpuContext * ctx)
{
  memcpy (ctx->v, ns->__v, sizeof (ctx->v));
}

#endif

void
resin_darwin_unparse_unified_thread_state (const ResinCpuContext * ctx,
                                         ResinDarwinUnifiedThreadState * ts)
{
#if defined (HAVE_I386) && GLIB_SIZEOF_VOID_P == 4
  x86_state_hdr_t * header = &ts->tsh;

  header->flavor = x86_THREAD_STATE32;
  header->count = x86_THREAD_STATE32_COUNT;

  resin_darwin_unparse_native_thread_state (ctx, &ts->uts.ts32);
#elif defined (HAVE_I386) && GLIB_SIZEOF_VOID_P == 8
  x86_state_hdr_t * header = &ts->tsh;

  header->flavor = x86_THREAD_STATE64;
  header->count = x86_THREAD_STATE64_COUNT;

  resin_darwin_unparse_native_thread_state (ctx, &ts->uts.ts64);
#elif defined (HAVE_ARM)
  arm_state_hdr_t * header = &ts->ash;

  header->flavor = ARM_THREAD_STATE;
  header->count = ARM_THREAD_STATE_COUNT;

  resin_darwin_unparse_native_thread_state (ctx, &ts->ts_32);
#elif defined (HAVE_ARM64)
  arm_state_hdr_t * header = &ts->ash;

  header->flavor = ARM_THREAD_STATE64;
  header->count = ARM_THREAD_STATE64_COUNT;

  resin_darwin_unparse_native_thread_state (ctx, &ts->ts_64);
#endif
}

void
resin_darwin_unparse_native_thread_state (const ResinCpuContext * ctx,
                                        ResinDarwinNativeThreadState * ts)
{
#if defined (HAVE_I386) && GLIB_SIZEOF_VOID_P == 4
  ts->__eip = ctx->eip;

  ts->__edi = ctx->edi;
  ts->__esi = ctx->esi;
  ts->__ebp = ctx->ebp;
  ts->__esp = ctx->esp;
  ts->__ebx = ctx->ebx;
  ts->__edx = ctx->edx;
  ts->__ecx = ctx->ecx;
  ts->__eax = ctx->eax;
#elif defined (HAVE_I386) && GLIB_SIZEOF_VOID_P == 8
  ts->__rip = ctx->rip;

  ts->__r15 = ctx->r15;
  ts->__r14 = ctx->r14;
  ts->__r13 = ctx->r13;
  ts->__r12 = ctx->r12;
  ts->__r11 = ctx->r11;
  ts->__r10 = ctx->r10;
  ts->__r9 = ctx->r9;
  ts->__r8 = ctx->r8;

  ts->__rdi = ctx->rdi;
  ts->__rsi = ctx->rsi;
  ts->__rbp = ctx->rbp;
  ts->__rsp = ctx->rsp;
  ts->__rbx = ctx->rbx;
  ts->__rdx = ctx->rdx;
  ts->__rcx = ctx->rcx;
  ts->__rax = ctx->rax;
#elif defined (HAVE_ARM)
  guint n;

  ts->__pc = ctx->pc;
  ts->__sp = ctx->sp;
  ts->__cpsr = ctx->cpsr;

  ts->__r[8] = ctx->r8;
  ts->__r[9] = ctx->r9;
  ts->__r[10] = ctx->r10;
  ts->__r[11] = ctx->r11;
  ts->__r[12] = ctx->r12;

  for (n = 0; n != G_N_ELEMENTS (ctx->r); n++)
    ts->__r[n] = ctx->r[n];
  ts->__lr = ctx->lr;
#elif defined (HAVE_ARM64)
  guint n;

# ifdef HAVE_PTRAUTH
  ts->__opaque_pc = GSIZE_TO_POINTER (ctx->pc);
  ts->__opaque_sp = GSIZE_TO_POINTER (ctx->sp);

  ts->__opaque_fp = GSIZE_TO_POINTER (ctx->fp);
  ts->__opaque_lr = GSIZE_TO_POINTER (ctx->lr);
# else
  __darwin_arm_thread_state64_set_pc_fptr (*ts, GSIZE_TO_POINTER (ctx->pc));
  __darwin_arm_thread_state64_set_sp (*ts, ctx->sp);

  __darwin_arm_thread_state64_set_fp (*ts, ctx->fp);
  __darwin_arm_thread_state64_set_lr_fptr (*ts, GSIZE_TO_POINTER (ctx->lr));
# endif

  for (n = 0; n != G_N_ELEMENTS (ctx->x); n++)
    ts->__x[n] = ctx->x[n];
#endif
}

#if defined (HAVE_ARM) || defined (HAVE_ARM64)

void
resin_darwin_unparse_native_neon_state (const ResinCpuContext * ctx,
                                      ResinDarwinNativeNeonState * ns)
{
  memcpy (ns->__v, ctx->v, sizeof (ns->__v));
}

#endif

const char *
resin_symbol_name_from_darwin (const char * s)
{
  return (s[0] == '_') ? s + 1 : s;
}
