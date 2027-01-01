/*
 * Copyright (C) 2010-2026 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 * Copyright (C) 2022 Håvard Sørbø <havard@hsorbo.no>
 * Copyright (C) 2022-2025 Francesco Tamagni <mrmacete@protonmail.ch>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#ifndef __RESIN_DARWIN_H__
#define __RESIN_DARWIN_H__

#include "resindarwinmoduleresolver.h"
#include "resindarwinsymbolicator.h"
#include "resinmachomodule.h"
#include "resinmemory.h"
#include "resinprocess.h"

#include <TargetConditionals.h>
#include <mach/mach.h>
#include <os/lock.h>
#include <sys/param.h>
#include <sys/queue.h>
#if TARGET_OS_OSX
# include <mach/mach_vm.h>
#else
kern_return_t mach_vm_allocate (vm_map_t target, mach_vm_address_t * address,
    mach_vm_size_t size, int flags);
kern_return_t mach_vm_deallocate (vm_map_t target, mach_vm_address_t address,
    mach_vm_size_t size);
kern_return_t mach_vm_protect (vm_map_t target_task, mach_vm_address_t address,
    mach_vm_size_t size, boolean_t set_maximum, vm_prot_t new_protection);
kern_return_t mach_vm_inherit (vm_map_t target_task, mach_vm_address_t address,
    mach_vm_size_t size, vm_inherit_t new_inheritance);
kern_return_t mach_vm_read (vm_map_t target_task, mach_vm_address_t address,
    mach_vm_size_t size, vm_offset_t * data, mach_msg_type_number_t * data_cnt);
kern_return_t mach_vm_read_list (vm_map_t target_task,
    mach_vm_read_entry_t data_list, natural_t count);
kern_return_t mach_vm_write (vm_map_t target_task, mach_vm_address_t address,
    vm_offset_t data, mach_msg_type_number_t data_cnt);
kern_return_t mach_vm_copy (vm_map_t target_task,
    mach_vm_address_t source_address, mach_vm_size_t size,
    mach_vm_address_t dest_address);
kern_return_t mach_vm_read_overwrite (vm_map_t target_task,
    mach_vm_address_t address, mach_vm_size_t size, mach_vm_address_t data,
    mach_vm_size_t * outsize);
kern_return_t mach_vm_msync (vm_map_t target_task, mach_vm_address_t address,
    mach_vm_size_t size, vm_sync_t sync_flags);
kern_return_t mach_vm_behavior_set (vm_map_t target_task,
    mach_vm_address_t address, mach_vm_size_t size, vm_behavior_t new_behavior);
kern_return_t mach_vm_map (vm_map_t target_task, mach_vm_address_t * address,
    mach_vm_size_t size, mach_vm_offset_t mask, int flags,
    mem_entry_name_port_t object, memory_object_offset_t offset, boolean_t copy,
    vm_prot_t cur_protection, vm_prot_t max_protection,
    vm_inherit_t inheritance);
kern_return_t mach_vm_machine_attribute (vm_map_t target_task,
    mach_vm_address_t address, mach_vm_size_t size,
    vm_machine_attribute_t attribute, vm_machine_attribute_val_t * value);
kern_return_t mach_vm_remap (vm_map_t target_task,
    mach_vm_address_t * target_address, mach_vm_size_t size,
    mach_vm_offset_t mask, int flags, vm_map_t src_task,
    mach_vm_address_t src_address, boolean_t copy, vm_prot_t * cur_protection,
    vm_prot_t * max_protection, vm_inherit_t inheritance);
kern_return_t mach_vm_page_query (vm_map_t target_map, mach_vm_offset_t offset,
    integer_t * disposition, integer_t * ref_count);
kern_return_t mach_vm_region_recurse (vm_map_t target_task,
    mach_vm_address_t * address, mach_vm_size_t * size,
    natural_t * nesting_depth, vm_region_recurse_info_t info,
    mach_msg_type_number_t * info_cnt);
kern_return_t mach_vm_region (vm_map_t target_task, mach_vm_address_t * address,
    mach_vm_size_t * size, vm_region_flavor_t flavor, vm_region_info_t info,
    mach_msg_type_number_t * info_cnt, mach_port_t * object_name);
kern_return_t _mach_make_memory_entry (vm_map_t target_task,
    memory_object_size_t * size, memory_object_offset_t offset,
    vm_prot_t permission, mem_entry_name_port_t * object_handle,
    mem_entry_name_port_t parent_handle);
kern_return_t mach_vm_purgable_control (vm_map_t target_task,
    mach_vm_address_t address, vm_purgable_t control, int * state);
kern_return_t mach_vm_page_info (vm_map_t target_task,
    mach_vm_address_t address, vm_page_info_flavor_t flavor,
    vm_page_info_t info, mach_msg_type_number_t * info_cnt);
kern_return_t mach_vm_page_range_query (vm_map_t target_map,
    mach_vm_offset_t address, mach_vm_size_t size,
    mach_vm_address_t dispositions, mach_vm_size_t * dispositions_count);
#endif

G_BEGIN_DECLS

#if GLIB_SIZEOF_VOID_P == 4
# define RESIN_LC_SEGMENT LC_SEGMENT
typedef struct mach_header resin_mach_header_t;
typedef struct segment_command resin_segment_command_t;
typedef struct section resin_section_t;
typedef struct nlist resin_nlist_t;
#else
# define RESIN_LC_SEGMENT LC_SEGMENT_64
typedef struct mach_header_64 resin_mach_header_t;
typedef struct segment_command_64 resin_segment_command_t;
typedef struct section_64 resin_section_t;
typedef struct nlist_64 resin_nlist_t;
#endif

#if !defined (__arm__) && !defined (__aarch64__)
typedef x86_thread_state_t ResinDarwinUnifiedThreadState;
# if GLIB_SIZEOF_VOID_P == 4
typedef x86_thread_state32_t ResinDarwinNativeThreadState;
typedef x86_float_state32_t ResinDarwinNativeFloatState;
typedef x86_debug_state32_t ResinDarwinNativeDebugState;
#  define RESIN_DARWIN_FLOAT_STATE_COUNT x86_FLOAT_STATE32_COUNT
#  define RESIN_DARWIN_FLOAT_STATE_FLAVOR x86_FLOAT_STATE32
# else
typedef x86_thread_state64_t ResinDarwinNativeThreadState;
typedef x86_float_state64_t ResinDarwinNativeFloatState;
typedef x86_debug_state64_t ResinDarwinNativeDebugState;
#  define RESIN_DARWIN_FLOAT_STATE_COUNT x86_FLOAT_STATE64_COUNT
#  define RESIN_DARWIN_FLOAT_STATE_FLAVOR x86_FLOAT_STATE64
# endif
# define RESIN_DARWIN_THREAD_STATE_COUNT x86_THREAD_STATE_COUNT
# define RESIN_DARWIN_THREAD_STATE_FLAVOR x86_THREAD_STATE
# define RESIN_DARWIN_DEBUG_STATE_COUNT x86_DEBUG_STATE64_COUNT
# define RESIN_DARWIN_DEBUG_STATE_FLAVOR x86_DEBUG_STATE64
#else
typedef arm_unified_thread_state_t ResinDarwinUnifiedThreadState;
# if GLIB_SIZEOF_VOID_P == 4
typedef arm_thread_state32_t ResinDarwinNativeThreadState;
typedef arm_neon_state32_t ResinDarwinNativeNeonState;
typedef arm_debug_state32_t ResinDarwinNativeDebugState;
# else
typedef arm_thread_state64_t ResinDarwinNativeThreadState;
typedef arm_neon_state64_t ResinDarwinNativeNeonState;
typedef arm_debug_state64_t ResinDarwinNativeDebugState;
# endif
# define RESIN_DARWIN_THREAD_STATE_COUNT ARM_UNIFIED_THREAD_STATE_COUNT
# define RESIN_DARWIN_THREAD_STATE_FLAVOR ARM_UNIFIED_THREAD_STATE
# if GLIB_SIZEOF_VOID_P == 4
#  define RESIN_DARWIN_NEON_STATE_COUNT ARM_NEON_STATE_COUNT
#  define RESIN_DARWIN_NEON_STATE_FLAVOR ARM_NEON_STATE
#  define RESIN_DARWIN_DEBUG_STATE_COUNT ARM_DEBUG_STATE32_COUNT
#  define RESIN_DARWIN_DEBUG_STATE_FLAVOR ARM_DEBUG_STATE32
# else
#  define RESIN_DARWIN_NEON_STATE_COUNT ARM_NEON_STATE64_COUNT
#  define RESIN_DARWIN_NEON_STATE_FLAVOR ARM_NEON_STATE64
#  define RESIN_DARWIN_DEBUG_STATE_COUNT ARM_DEBUG_STATE64_COUNT
#  define RESIN_DARWIN_DEBUG_STATE_FLAVOR ARM_DEBUG_STATE64
# endif
#endif

typedef struct _ResinDarwinAllImageInfos ResinDarwinAllImageInfos;
typedef struct _ResinDarwinMappingDetails ResinDarwinMappingDetails;
typedef struct _ResinDarwinPThreadIter ResinDarwinPThreadIter;
typedef struct _ResinDarwinPThreadSpec ResinDarwinPThreadSpec;
typedef struct _ResinDarwinPThreadList ResinDarwinPThreadList;
typedef struct _ResinDarwinPThread ResinDarwinPThread;
typedef struct _ResinDarwinImageSnapshot ResinDarwinImageSnapshot;
typedef struct _ResinDarwinImage ResinDarwinImage;
typedef struct _ResinDarwinImageIter ResinDarwinImageIter;

TAILQ_HEAD (_ResinDarwinPThreadList, _ResinDarwinPThread);

struct _ResinDarwinAllImageInfos
{
  gint format;

  ResinAddress info_array_address;
  gsize info_array_count;
  gsize info_array_size;

  ResinAddress notification_address;

  gboolean libsystem_initialized;

  ResinAddress dyld_image_load_address;
  ResinAddress dyld_path;

  ResinAddress dyld_all_image_infos_address;

  guint8 shared_cache_uuid[16];
  ResinAddress shared_cache_base_address;
  ResinAddress shared_cache_slide;
};

struct _ResinDarwinMappingDetails
{
  gchar path[MAXPATHLEN];

  guint64 offset;
  guint64 size;
};

struct _ResinDarwinPThreadIter
{
  gpointer node;
  const ResinDarwinPThreadSpec * spec;
};

struct _ResinDarwinPThreadSpec
{
  struct _ResinDarwinPThreadList * thread_list;
  os_unfair_lock_t thread_list_lock;

  guint mach_port_offset;
  guint name_offset;
  guint start_routine_offset;
  guint start_parameter_offset;
};

struct _ResinDarwinPThread
{
  long sig;
  gpointer __cleanup_stack;
  TAILQ_ENTRY (_ResinDarwinPThread) tl_plist;
};

struct _ResinDarwinImage
{
  const gchar * path;
  ResinMemoryRange range;
};

struct _ResinDarwinImageIter
{
  const ResinDarwinImageSnapshot * snapshot;
  gint index;
};

RESIN_API gboolean resin_darwin_check_xnu_version (guint major, guint minor,
    guint micro);
RESIN_API gboolean resin_darwin_is_debugger_mapping_enforced (void);

RESIN_API guint8 * resin_darwin_read (mach_port_t task, ResinAddress address,
    gsize len, gsize * n_bytes_read);
RESIN_API gboolean resin_darwin_write (mach_port_t task, ResinAddress address,
    const guint8 * bytes, gsize len);
RESIN_API gboolean resin_darwin_cpu_type_from_pid (pid_t pid,
    ResinCpuType * cpu_type);
RESIN_API gboolean resin_darwin_query_ptrauth_support (mach_port_t task,
    ResinPtrauthSupport * ptrauth_support);
RESIN_API gboolean resin_darwin_query_page_size (mach_port_t task,
    guint * page_size);
RESIN_API const gchar * resin_darwin_query_sysroot (void);
RESIN_API gboolean resin_darwin_query_hardened (void);
RESIN_API gboolean resin_darwin_query_all_image_infos (mach_port_t task,
    ResinDarwinAllImageInfos * infos, GError ** error);
RESIN_API gboolean resin_darwin_query_mapped_address (mach_port_t task,
    ResinAddress address, ResinDarwinMappingDetails * details);
RESIN_API gboolean resin_darwin_query_region (mach_port_t task,
    ResinAddress address, ResinMemoryRange * range, ResinPageProtection * prot);
RESIN_API gboolean resin_darwin_query_protection (mach_port_t task,
    ResinAddress address, ResinPageProtection * prot);
RESIN_API gboolean resin_darwin_query_shared_cache_range (mach_port_t task,
    ResinMemoryRange * range);
RESIN_API ResinAddress resin_darwin_find_entrypoint (mach_port_t task);
RESIN_API gboolean resin_darwin_modify_thread (mach_port_t thread,
    ResinModifyThreadFunc func, gpointer user_data, ResinModifyThreadFlags flags);
RESIN_API void resin_darwin_enumerate_threads (mach_port_t task,
    ResinFoundThreadFunc func, gpointer user_data, ResinThreadFlags flags);
RESIN_API void resin_darwin_pthread_iter_init (ResinDarwinPThreadIter * iter,
    const ResinDarwinPThreadSpec * spec);
RESIN_API gboolean resin_darwin_pthread_iter_next (ResinDarwinPThreadIter * self,
    pthread_t * thread);
RESIN_API ResinModule * resin_darwin_find_module_by_name (mach_port_t task,
    const gchar * name);
RESIN_API void resin_darwin_enumerate_modules (mach_port_t task,
    ResinFoundModuleFunc func, gpointer user_data);
RESIN_API ResinDarwinImageSnapshot * resin_darwin_snapshot_images (mach_port_t task,
    GError ** error);
RESIN_API ResinDarwinImageSnapshot * resin_darwin_image_snapshot_ref (
    ResinDarwinImageSnapshot * snapshot);
RESIN_API void resin_darwin_image_snapshot_unref (
    ResinDarwinImageSnapshot * snapshot);
RESIN_API gchar * resin_darwin_image_snapshot_infer_sysroot (
    const ResinDarwinImageSnapshot * self);
RESIN_API void resin_darwin_image_iter_init (ResinDarwinImageIter * iter,
    const ResinDarwinImageSnapshot * snapshot);
RESIN_API gboolean resin_darwin_image_iter_next (ResinDarwinImageIter * iter,
    const ResinDarwinImage ** image);
RESIN_API void resin_darwin_enumerate_ranges (mach_port_t task,
    ResinPageProtection prot, ResinFoundRangeFunc func, gpointer user_data);
RESIN_API gboolean resin_darwin_query_thread_state (mach_port_t thread,
    ResinThreadState * state);
RESIN_API gboolean resin_darwin_query_thread_cpu_context (mach_port_t thread,
    ResinCpuContext * ctx);
RESIN_API mach_port_t resin_darwin_query_pthread_port (pthread_t thread,
    const ResinDarwinPThreadSpec * spec);
RESIN_API const gchar * resin_darwin_query_pthread_name (pthread_t thread,
    const ResinDarwinPThreadSpec * spec);
RESIN_API gpointer resin_darwin_query_pthread_start_routine (pthread_t thread,
    const ResinDarwinPThreadSpec * spec);
RESIN_API gpointer resin_darwin_query_pthread_start_parameter (pthread_t thread,
    const ResinDarwinPThreadSpec * spec);
RESIN_API void resin_darwin_lock_pthread_list (const ResinDarwinPThreadSpec * spec);
RESIN_API void resin_darwin_unlock_pthread_list (const ResinDarwinPThreadSpec * spec);
RESIN_API const ResinDarwinPThreadSpec * resin_darwin_query_pthread_spec (void);

RESIN_API gboolean resin_darwin_find_slide (ResinAddress module_address,
    const guint8 * module, gsize module_size, gint64 * slide);
RESIN_API gboolean resin_darwin_find_command (guint id, const guint8 * module,
    gsize module_size, gpointer * command);

RESIN_API void resin_darwin_parse_unified_thread_state (
    const ResinDarwinUnifiedThreadState * ts, ResinCpuContext * ctx);
RESIN_API void resin_darwin_parse_native_thread_state (
    const ResinDarwinNativeThreadState * ts, ResinCpuContext * ctx);
#if defined (__arm__) || defined (__aarch64__)
RESIN_API void resin_darwin_parse_native_neon_state (
    const ResinDarwinNativeNeonState * ns, ResinCpuContext * ctx);
#endif
RESIN_API void resin_darwin_unparse_unified_thread_state (
    const ResinCpuContext * ctx, ResinDarwinUnifiedThreadState * ts);
RESIN_API void resin_darwin_unparse_native_thread_state (
    const ResinCpuContext * ctx, ResinDarwinNativeThreadState * ts);
#if defined (__arm__) || defined (__aarch64__)
RESIN_API void resin_darwin_unparse_native_neon_state (
    const ResinCpuContext * ctx, ResinDarwinNativeNeonState * ns);
#endif

RESIN_API ResinPageProtection resin_page_protection_from_mach (vm_prot_t native_prot);
RESIN_API vm_prot_t resin_page_protection_to_mach (ResinPageProtection prot);

RESIN_API const char * resin_symbol_name_from_darwin (const char * s);

RESIN_API mach_port_t resin_kernel_get_task (void);

G_END_DECLS

#endif
