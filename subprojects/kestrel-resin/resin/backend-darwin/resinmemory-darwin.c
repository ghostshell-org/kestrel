/*
 * Copyright (C) 2010-2026 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 * Copyright (C) 2025-2026 Francesco Tamagni <mrmacete@protonmail.ch>
 * Copyright (C) 2026 Paul de Terrasson de Montleau <devnoname120@gmail.com>
 * Copyright (C) 2026 Jiska Classen <jclassen@seemoo.tu-darmstadt.de>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#include "resinmemory.h"

#include "resin/resindarwin.h"
#include "resindarwin-priv.h"
#include "resinmemory-priv.h"

#include <dlfcn.h>
#include <errno.h>
#include <unistd.h>
#include <libkern/OSCacheControl.h>
#include <mach/mach.h>
#include <sys/mman.h>
#include <sys/sysctl.h>

#define RESIN_PAGE_BLOCK_BYTES_CAPACITY 8

typedef gboolean (* ResinFoundFreeRangeFunc) (const ResinMemoryRange * range,
    gpointer user_data);
typedef kern_return_t (* ResinMachProtectFunc) (vm_map_t task,
    mach_vm_address_t address, mach_vm_size_t size, boolean_t set_maximum,
    vm_prot_t new_protection);

typedef struct _ResinJailbreakMemoryHooks ResinJailbreakMemoryHooks;
typedef struct _ResinAllocNearContext ResinAllocNearContext;

/* Process-local ABI, shared with Dopamine's memory_hooks.h. */
struct _ResinJailbreakMemoryHooks
{
  guint32 version;
  guint32 size;
  kern_return_t (* patch_code) (void * address, const void * data,
      size_t size);
  kern_return_t (* protect) (mach_port_t task, mach_vm_address_t address,
      mach_vm_size_t size, boolean_t set_maximum, vm_prot_t protection);
};

struct _ResinAllocNearContext
{
  const ResinAddressSpec * spec;
  gsize size;
  gsize alignment;
  gsize page_size;
  ResinPageProtection prot;

  gpointer result;
};

extern kern_return_t mach_vm_page_info (vm_map_read_t target_task,
    mach_vm_address_t address, vm_page_info_flavor_t flavor,
    vm_page_info_t info, mach_msg_type_number_t * infoCnt);

#ifdef HAVE_JAILBREAK
static gboolean resin_jailbreak_protect (gpointer address, gsize size,
    ResinPageProtection prot, gpointer user_data);
static gboolean resin_jailbreak_patch_code (gpointer address,
    gconstpointer data, gsize size, gpointer user_data);
#endif
static gboolean resin_probe_writable_alias (void);
static kern_return_t resin_mach_vm_protect (vm_map_t target_task,
    mach_vm_address_t address, mach_vm_size_t size, boolean_t set_maximum,
    vm_prot_t new_protection);
static kern_return_t resin_protect_with_copy_fallback (ResinMachProtectFunc protect,
    vm_map_t task, mach_vm_address_t address, mach_vm_size_t size,
    vm_prot_t prot);
static gpointer resin_allocate_page_aligned (gpointer address, gsize size,
    gint prot);
static gboolean resin_try_alloc_in_range_if_near_enough (
    const ResinMemoryRange * range, gpointer user_data);
static gboolean resin_try_suggest_allocation_base (const ResinMemoryRange * range,
    const ResinAllocNearContext * ctx, gpointer * allocation_base);
static gint resin_page_protection_to_bsd (ResinPageProtection prot);
static gboolean resin_page_is_freshly_allocated (gpointer page, gsize size);

void
_resin_memory_backend_init (void)
{
#ifdef HAVE_JAILBREAK
  const ResinJailbreakMemoryHooks * (* query) (guint32 version);
  const ResinJailbreakMemoryHooks * jb_hooks;
  ResinMemoryHooks hooks = { NULL, };

  query = dlsym (RTLD_DEFAULT, "jb_get_memory_hooks");
  if (query == NULL)
    return;

  jb_hooks = query (1);
  if (jb_hooks == NULL || jb_hooks->version != 1 ||
      jb_hooks->size < sizeof (*jb_hooks) ||
      jb_hooks->patch_code == NULL || jb_hooks->protect == NULL)
    return;

  hooks.protect = resin_jailbreak_protect;
  hooks.patch_code = resin_jailbreak_patch_code;
  hooks.user_data = (gpointer) jb_hooks;
  resin_memory_set_hooks (&hooks);
#endif
}

#ifdef HAVE_JAILBREAK

static gboolean
resin_jailbreak_protect (gpointer address,
                       gsize size,
                       ResinPageProtection prot,
                       gpointer user_data)
{
  const ResinJailbreakMemoryHooks * jb_hooks = user_data;

  return resin_protect_with_copy_fallback (jb_hooks->protect, mach_task_self (),
      GPOINTER_TO_SIZE (address), size, resin_page_protection_to_mach (prot)) ==
      KERN_SUCCESS;
}

static gboolean
resin_jailbreak_patch_code (gpointer address,
                          gconstpointer data,
                          gsize size,
                          gpointer user_data)
{
  const ResinJailbreakMemoryHooks * jb_hooks = user_data;

  return jb_hooks->patch_code (address, data, size) == KERN_SUCCESS;
}

#endif

void
_resin_memory_backend_deinit (void)
{
}

guint
_resin_memory_backend_query_page_size (void)
{
  return getpagesize ();
}

gboolean
resin_darwin_query_ptrauth_support (mach_port_t task,
                                  ResinPtrauthSupport * ptrauth_support)
{
#ifdef HAVE_ARM64
  ResinDarwinAllImageInfos infos;
  ResinAddress actual_ptr, stripped_ptr;

  if (task == mach_task_self ())
  {
    *ptrauth_support = resin_query_ptrauth_support ();
    return TRUE;
  }

  if (!resin_darwin_query_all_image_infos (task, &infos, NULL))
    return FALSE;

  actual_ptr = infos.notification_address;
  stripped_ptr = actual_ptr & G_GUINT64_CONSTANT (0x7fffffffff);

  *ptrauth_support = (stripped_ptr != actual_ptr)
      ? RESIN_PTRAUTH_SUPPORTED
      : RESIN_PTRAUTH_UNSUPPORTED;
#else
  *ptrauth_support = RESIN_PTRAUTH_UNSUPPORTED;
#endif

  return TRUE;
}

gboolean
resin_darwin_query_page_size (mach_port_t task,
                            guint * page_size)
{
  int pid;
  kern_return_t kr;
  ResinCpuType cpu_type;

  if (task == mach_task_self ())
  {
    *page_size = resin_query_page_size ();
    return TRUE;
  }

  /* FIXME: any way we can probe it without access to the task's host port? */
  kr = pid_for_task (task, &pid);
  if (kr != KERN_SUCCESS)
    return FALSE;

  if (!resin_darwin_cpu_type_from_pid (pid, &cpu_type))
    return FALSE;

  switch (cpu_type)
  {
    case RESIN_CPU_IA32:
    case RESIN_CPU_AMD64:
      *page_size = 4096;
      break;
    case RESIN_CPU_ARM:
    {
      if (resin_darwin_check_xnu_version (3216, 0, 0))
      {
        char buf[256];
        size_t size;
        G_GNUC_UNUSED int res;
        guint64 hw_page_size = 0;

        size = sizeof (buf);
        res = sysctlbyname ("hw.pagesize", buf, &size, NULL, 0);
        g_assert (res == 0);

        if (size == 8)
          hw_page_size = *((guint64 *) buf);
        else if (size == 4)
          hw_page_size = *((guint32 *) buf);
        else
          g_assert_not_reached ();

        *page_size = hw_page_size;
      }
      else
      {
        *page_size = 4096;
      }

      break;
    }
    case RESIN_CPU_ARM64:
      *page_size = 16384;
      break;
    default:
      g_assert_not_reached ();
  }

  return TRUE;
}

static void
resin_enumerate_free_ranges (ResinFoundFreeRangeFunc func,
                           gpointer user_data)
{
  mach_port_t self;
  guint page_size, index;
  mach_vm_address_t address = MACH_VM_MIN_ADDRESS;
  ResinAddress prev_end = 0;

  self = mach_task_self ();

  page_size = resin_query_page_size ();

  for (index = 0; TRUE; index++)
  {
    mach_vm_size_t size = 0;
    natural_t depth = 0;
    vm_region_submap_info_data_64_t info;
    mach_msg_type_number_t info_count = VM_REGION_SUBMAP_INFO_COUNT_64;
    kern_return_t kr;

    kr = mach_vm_region_recurse (self, &address, &size, &depth,
        (vm_region_recurse_info_t) &info, &info_count);
    if (kr != KERN_SUCCESS)
    {
      if (prev_end != 0)
      {
        ResinAddress max_address;
        ResinMemoryRange r;

#if GLIB_SIZEOF_VOID_P == 4
        max_address = 0xffffffff;
#elif defined (HAVE_I386)
        max_address = G_GUINT64_CONSTANT (0x0001000000000000);
#elif defined (HAVE_ARM64)
        max_address = G_GUINT64_CONSTANT (0x0000000200000000);
#endif

        if (max_address > prev_end)
        {
          r.base_address = prev_end;
          r.size = max_address - prev_end;

          func (&r, user_data);
        }
      }

      break;
    }

    if (index == 0 && address > page_size)
    {
      ResinMemoryRange r;

      r.base_address = page_size;
      r.size = address - page_size;

      if (!func (&r, user_data))
        break;
    }

    if (prev_end != 0)
    {
      gint64 gap_size;

      gap_size = address - prev_end;

      if (gap_size > 0)
      {
        ResinMemoryRange r;

        r.base_address = prev_end;
        r.size = gap_size;

        if (!func (&r, user_data))
          break;
      }
    }

    prev_end = address + size;

    address += size;
  }
}

gboolean
resin_memory_is_readable (gconstpointer address,
                        gsize len)
{
  gboolean is_readable;
  guint8 * bytes;
  gsize n_bytes_read;

  bytes = resin_memory_read (address, len, &n_bytes_read);
  is_readable = bytes != NULL && n_bytes_read == len;
  g_free (bytes);

  return is_readable;
}

gboolean
resin_memory_query_region (gconstpointer address,
                         ResinMemoryRange * range,
                         ResinPageProtection * prot)
{
  return resin_darwin_query_region (mach_task_self (), RESIN_ADDRESS (address),
      range, prot);
}

guint8 *
resin_memory_read (gconstpointer address,
                 gsize len,
                 gsize * n_bytes_read)
{
  return resin_darwin_read (mach_task_self (), RESIN_ADDRESS (address), len,
      n_bytes_read);
}

gboolean
_resin_memory_read_page_into (gconstpointer address,
                            gsize len,
                            guint8 * buffer)
{
  mach_vm_size_t n_bytes_read;

  return mach_vm_read_overwrite (mach_task_self (), RESIN_ADDRESS (address), len,
      RESIN_ADDRESS (buffer), &n_bytes_read) == KERN_SUCCESS;
}

gboolean
resin_memory_write (gpointer address,
                  const guint8 * bytes,
                  gsize len)
{
  return resin_darwin_write (mach_task_self (), RESIN_ADDRESS (address), bytes,
      len);
}

guint8 *
resin_darwin_read (mach_port_t task,
                 ResinAddress address,
                 gsize len,
                 gsize * n_bytes_read)
{
  guint page_size;
  guint8 * result;
  gsize offset;
  kern_return_t kr;

  if (!resin_darwin_query_page_size (task, &page_size))
    return NULL;

  result = g_malloc (len);
  offset = 0;

  while (offset != len)
  {
    ResinAddress chunk_address, page_address;
    gsize chunk_size, page_offset;

    chunk_address = address + offset;
    page_address = chunk_address & ~(ResinAddress) (page_size - 1);
    page_offset = chunk_address - page_address;
    chunk_size = MIN (len - offset, page_size - page_offset);

#if defined (HAVE_IOS) || defined (HAVE_TVOS)
    mach_vm_size_t n_bytes_read;

    /* mach_vm_read corrupts memory on iOS */
    kr = mach_vm_read_overwrite (task, chunk_address, chunk_size,
        (vm_address_t) (result + offset), &n_bytes_read);
    if (kr != KERN_SUCCESS)
      break;
    g_assert (n_bytes_read == chunk_size);
#else
    vm_offset_t result_data;
    mach_msg_type_number_t result_size;

    /* mach_vm_read_overwrite leaks memory on macOS */
    kr = mach_vm_read (task, page_address, page_size,
        &result_data, &result_size);
    if (kr != KERN_SUCCESS)
      break;
    g_assert (result_size == page_size);
    memcpy (result + offset, (gpointer) (result_data + page_offset),
        chunk_size);
    mach_vm_deallocate (mach_task_self (), result_data, result_size);
#endif

    offset += chunk_size;
  }

  if (offset == 0)
  {
    g_free (result);
    result = NULL;
  }

  if (n_bytes_read != NULL)
    *n_bytes_read = offset;

  return result;
}

gboolean
resin_darwin_write (mach_port_t task,
                  ResinAddress address,
                  const guint8 * bytes,
                  gsize len)
{
  kern_return_t kr;

  kr = mach_vm_write (task, address, (vm_offset_t) bytes, len);

  return (kr == KERN_SUCCESS);
}

gboolean
resin_memory_can_remap_writable (void)
{
  if (_resin_memory_is_protection_hooked ())
    return FALSE;

  return resin_darwin_is_debugger_mapping_enforced ();
}

gboolean
resin_memory_can_alias_writable (void)
{
  static gsize cached_result = 0;

  if (_resin_memory_is_protection_hooked ())
    return FALSE;

  if (g_once_init_enter (&cached_result))
    g_once_init_leave (&cached_result, resin_probe_writable_alias () + 1);

  return cached_result - 1;
}

static gboolean
resin_probe_writable_alias (void)
{
  gboolean aliased;
  mach_port_t task;
  guint page_size;
  mach_vm_address_t page;
  guint32 * alias;
  const guint32 magic = 1337;

  task = mach_task_self ();
  page_size = resin_query_page_size ();

  page = 0;
  mach_vm_allocate (task, &page, page_size, VM_FLAGS_ANYWHERE);

  aliased = FALSE;

  if (resin_try_mprotect (GSIZE_TO_POINTER (page), page_size, RESIN_PAGE_RX))
  {
    alias = resin_memory_try_remap_writable_pages (GSIZE_TO_POINTER (page), 1);
    if (alias != NULL)
    {
      *alias = magic;
      aliased = *((const guint32 *) GSIZE_TO_POINTER (page)) == magic;

      resin_memory_dispose_writable_pages (alias, 1);
    }
  }

  mach_vm_deallocate (task, page, page_size);

  return aliased;
}

gpointer
resin_memory_try_remap_writable_pages (gpointer first_page,
                                     guint n_pages)
{
  mach_port_t task;
  gsize size;
  vm_address_t writable_address;
  vm_prot_t cur_prot, max_prot;
  ResinMemoryRange range;

  task = mach_task_self ();
  size = n_pages * resin_query_page_size ();

  writable_address = 0;
  /* TODO: Implement shim. */
  if (vm_remap (task, &writable_address, size, 0, VM_FLAGS_ANYWHERE, task,
      GPOINTER_TO_SIZE (first_page), FALSE, &cur_prot, &max_prot,
      VM_INHERIT_NONE) != 0)
  {
    return NULL;
  }

  if (resin_protect_with_copy_fallback (resin_mach_vm_protect, task,
      writable_address, size, VM_PROT_READ | VM_PROT_WRITE) != KERN_SUCCESS)
  {
    mach_vm_deallocate (task, writable_address, size);
    return NULL;
  }

  range.base_address = writable_address;
  range.size = size;
  resin_cloak_add_range (&range);

  return GSIZE_TO_POINTER (writable_address);
}

void
resin_memory_dispose_writable_pages (gpointer first_page,
                                   guint n_pages)
{
  mach_port_t task;
  gsize size;
  ResinMemoryRange range;

  task = mach_task_self ();
  size = n_pages * resin_query_page_size ();

  range.base_address = RESIN_ADDRESS (first_page);
  range.size = size;
  resin_cloak_remove_range (&range);

  mach_vm_deallocate (task, GPOINTER_TO_SIZE (first_page), size);
}

static kern_return_t
resin_mach_vm_protect (vm_map_t target_task,
                     mach_vm_address_t address,
                     mach_vm_size_t size,
                     boolean_t set_maximum,
                     vm_prot_t new_protection)
{
#if defined (HAVE_ARM)
  kern_return_t result;
  guint32 args[] = {
    target_task,
    address & 0xffffffff,
    (address >> 32) & 0xffffffff,
    size & 0xffffffff,
    (size >> 32) & 0xffffffff,
    set_maximum,
    new_protection,
    0
  };

  /* FIXME: Should avoid clobbering R7, which is reserved. */
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Winline-asm"

  asm volatile (
      "push {r0, r1, r2, r3, r4, r5, r6, r7, r12}\n\t"
      "ldmdb %1!, {r0, r1, r2, r3, r4, r5, r6, r7}\n\t"
      "mvn r12, 0xd\n\t"
      "svc 0x80\n\t"
      "mov %0, r0\n\t"
      "pop {r0, r1, r2, r3, r4, r5, r6, r7, r12}\n\t"
      : "=r" (result)
      : "r" (args + G_N_ELEMENTS (args))
      : "r0", "r1", "r2", "r3", "r4", "r5", "r6", "r7", "r12"
  );

#pragma clang diagnostic pop

  return result;
#elif defined (HAVE_ARM64)
  kern_return_t result;

  asm volatile (
      "sub sp, sp, #16 * 3\n\t"
      "stp x0, x1, [sp, #16 * 0]\n\t"
      "stp x2, x3, [sp, #16 * 1]\n\t"
      "stp x4, x16, [sp, #16 * 2]\n\t"
      "mov x0, %1\n\t"
      "mov x1, %2\n\t"
      "mov x2, %3\n\t"
      "mov x3, %4\n\t"
      "mov x4, %5\n\t"
      "movn x16, 0xd\n\t"
      "svc 0x80\n\t"
      "mov %w0, w0\n\t"
      "ldp x0, x1, [sp, #16 * 0]\n\t"
      "ldp x2, x3, [sp, #16 * 1]\n\t"
      "ldp x4, x16, [sp, #16 * 2]\n\t"
      "add sp, sp, #16 * 3\n\t"
      : "=r" (result)
      : "r" ((gsize) target_task),
        "r" (address),
        "r" (size),
        "r" ((gsize) set_maximum),
        "r" ((gsize) new_protection)
      : "x0", "x1", "x2", "x3", "x4", "x16"
  );

  return result;
#else
  return mach_vm_protect (target_task, address, size, set_maximum,
      new_protection);
#endif
}

static kern_return_t
resin_protect_with_copy_fallback (ResinMachProtectFunc protect,
                                vm_map_t task,
                                mach_vm_address_t address,
                                mach_vm_size_t size,
                                vm_prot_t prot)
{
  kern_return_t kr;

  kr = protect (task, address, size, FALSE, prot);

  if (kr != KERN_SUCCESS && (prot & VM_PROT_WRITE) != 0)
    kr = protect (task, address, size, FALSE, prot | VM_PROT_COPY);

  return kr;
}

gboolean
resin_try_mprotect (gpointer address,
                  gsize size,
                  ResinPageProtection prot)
{
  gsize page_size;
  gpointer aligned_address;
  gsize aligned_size;
  vm_prot_t mach_prot;
  kern_return_t kr;

  g_assert (size != 0);

  page_size = resin_query_page_size ();
  aligned_address = GSIZE_TO_POINTER (
      GPOINTER_TO_SIZE (address) & ~(page_size - 1));
  aligned_size =
      (1 + ((address + size - 1 - aligned_address) / page_size)) * page_size;

  if (_resin_memory_is_protection_hooked ())
    return _resin_memory_protect_via_hooks (aligned_address, aligned_size, prot);

  mach_prot = resin_page_protection_to_mach (prot);

  kr = resin_protect_with_copy_fallback (resin_mach_vm_protect, mach_task_self (),
      GPOINTER_TO_SIZE (aligned_address), aligned_size, mach_prot);

  return kr == KERN_SUCCESS;
}

void
resin_clear_cache (gpointer address,
                 gsize size)
{
  sys_icache_invalidate (address, size);
  sys_dcache_flush (address, size);
}

gpointer
resin_memory_allocate (gpointer address,
                     gsize size,
                     gsize alignment,
                     ResinPageProtection prot)
{
  gsize page_size, allocation_size;
  guint8 * base, * aligned_base;

  if (_resin_memory_is_allocation_hooked (prot))
    return _resin_memory_allocate_via_hooks (NULL, size, alignment, prot);

  address = RESIN_ALIGN_POINTER (gpointer, address, alignment);

  page_size = resin_query_page_size ();
  allocation_size = size + (alignment - page_size);
  allocation_size = RESIN_ALIGN_SIZE (allocation_size, page_size);

  base = resin_allocate_page_aligned (address, allocation_size,
      resin_page_protection_to_bsd (prot));
  if (base == NULL)
    return NULL;

  aligned_base = RESIN_ALIGN_POINTER (guint8 *, base, alignment);

  if (aligned_base != base)
  {
    gsize prefix_size = aligned_base - base;
    resin_memory_free (base, prefix_size);
    allocation_size -= prefix_size;
  }

  if (allocation_size != size)
  {
    gsize suffix_size = allocation_size - size;
    resin_memory_free (aligned_base + size, suffix_size);
    allocation_size -= suffix_size;
  }

  g_assert (allocation_size == size);

  return aligned_base;
}

static gpointer
resin_allocate_page_aligned (gpointer address,
                           gsize size,
                           gint prot)
{
  gpointer result;

  result = mmap (address, size, prot, MAP_PRIVATE | MAP_ANONYMOUS,
      VM_MAKE_TAG (255), 0);
  if (result == MAP_FAILED)
    return NULL;

#if (defined (HAVE_IOS) || defined (HAVE_TVOS)) && !defined (HAVE_I386)
  {
    gboolean need_checkra1n_quirk;

    need_checkra1n_quirk = prot == (PROT_READ | PROT_WRITE | PROT_EXEC) &&
        resin_query_rwx_support () == RESIN_RWX_ALLOCATIONS_ONLY;
    if (need_checkra1n_quirk)
    {
      resin_mach_vm_protect (mach_task_self (), GPOINTER_TO_SIZE (result), size,
          FALSE, VM_PROT_READ | VM_PROT_WRITE | VM_PROT_EXECUTE);
    }
  }
#endif

#if HAVE_DARWIN
  {
    gboolean need_blessing;

    need_blessing = prot == (PROT_READ | PROT_EXEC) &&
        resin_memory_can_remap_writable ();
    if (need_blessing &&
        !_resin_darwin_bless_code_pages (result, size / resin_query_page_size ()))
    {
      resin_memory_free (address, size);
      return NULL;
    }
  }
#endif

  return result;
}

gpointer
resin_memory_allocate_near (const ResinAddressSpec * spec,
                          gsize size,
                          gsize alignment,
                          ResinPageProtection prot)
{
  gpointer suggested_base, received_base;
  ResinAllocNearContext ctx;

  if (_resin_memory_is_allocation_hooked (prot))
    return _resin_memory_allocate_via_hooks (spec, size, alignment,
        prot);

  suggested_base = (spec != NULL) ? spec->near_address : NULL;

  received_base = resin_memory_allocate (suggested_base, size, alignment, prot);
  if (received_base == NULL)
    return NULL;
  if (spec == NULL || resin_address_spec_is_satisfied_by (spec, received_base))
    return received_base;
  resin_memory_free (received_base, size);

  ctx.spec = spec;
  ctx.size = size;
  ctx.alignment = alignment;
  ctx.page_size = resin_query_page_size ();
  ctx.prot = prot;
  ctx.result = NULL;

  resin_enumerate_free_ranges (resin_try_alloc_in_range_if_near_enough, &ctx);

  return ctx.result;
}

static gboolean
resin_try_alloc_in_range_if_near_enough (const ResinMemoryRange * range,
                                       gpointer user_data)
{
  ResinAllocNearContext * ctx = user_data;
  gpointer suggested_base, received_base;

  if (!resin_try_suggest_allocation_base (range, ctx, &suggested_base))
    goto keep_looking;

  received_base = resin_memory_allocate (suggested_base, ctx->size,
      ctx->alignment, ctx->prot);
  if (received_base == NULL)
    goto keep_looking;

  if (!resin_address_spec_is_satisfied_by (ctx->spec, received_base))
  {
    resin_memory_free (received_base, ctx->size);
    goto keep_looking;
  }

  ctx->result = received_base;
  return FALSE;

keep_looking:
  return TRUE;
}

static gboolean
resin_try_suggest_allocation_base (const ResinMemoryRange * range,
                                 const ResinAllocNearContext * ctx,
                                 gpointer * allocation_base)
{
  const gsize allocation_size = ctx->size + (ctx->alignment - ctx->page_size);
  gpointer base;
  gsize mask;

  if (range->size < allocation_size)
    return FALSE;

  mask = ~(ctx->alignment - 1);

  base = GSIZE_TO_POINTER ((range->base_address + ctx->alignment - 1) & mask);
  if (!resin_address_spec_is_satisfied_by (ctx->spec, base))
  {
    base = GSIZE_TO_POINTER ((range->base_address + range->size -
        allocation_size) & mask);
    if (!resin_address_spec_is_satisfied_by (ctx->spec, base))
      return FALSE;
  }

  *allocation_base = base;
  return TRUE;
}

gpointer
resin_memory_allocate_bookkeeping (gsize size,
                                 gsize alignment)
{
  return resin_memory_allocate (NULL, size, alignment, RESIN_PAGE_RW);
}

gboolean
resin_memory_free (gpointer address,
                 gsize size)
{
  return munmap (address, size) == 0;
}

gboolean
resin_memory_release (gpointer address,
                    gsize size)
{
  return resin_memory_free (address, size);
}

gboolean
resin_memory_recommit (gpointer address,
                     gsize size,
                     ResinPageProtection prot)
{
  int res;

  do
    res = madvise (address, size, MADV_FREE_REUSE);
  while (res == -1 && errno == EAGAIN);

  return TRUE;
}

gboolean
resin_memory_discard (gpointer address,
                    gsize size)
{
  int res;

  do
    res = madvise (address, size, MADV_FREE_REUSABLE);
  while (res == -1 && errno == EAGAIN);

  if (res == -1)
    res = madvise (address, size, MADV_DONTNEED);

  return res == 0;
}

gboolean
resin_memory_decommit (gpointer address,
                     gsize size)
{
  return mmap (address, size, PROT_NONE,
      MAP_FIXED | MAP_PRIVATE | MAP_ANONYMOUS, -1, 0) == address;
}

ResinPageProtection
resin_page_protection_from_mach (vm_prot_t native_prot)
{
  ResinPageProtection prot = 0;

  if ((native_prot & VM_PROT_READ) == VM_PROT_READ)
    prot |= RESIN_PAGE_READ;
  if ((native_prot & VM_PROT_WRITE) == VM_PROT_WRITE)
    prot |= RESIN_PAGE_WRITE;
  if ((native_prot & VM_PROT_EXECUTE) == VM_PROT_EXECUTE)
    prot |= RESIN_PAGE_EXECUTE;

  return prot;
}

vm_prot_t
resin_page_protection_to_mach (ResinPageProtection prot)
{
  vm_prot_t mach_prot = VM_PROT_NONE;

  if ((prot & RESIN_PAGE_READ) != 0)
    mach_prot |= VM_PROT_READ;
  if ((prot & RESIN_PAGE_WRITE) != 0)
    mach_prot |= VM_PROT_WRITE;
  if ((prot & RESIN_PAGE_EXECUTE) != 0)
    mach_prot |= VM_PROT_EXECUTE;

  return mach_prot;
}

static gint
resin_page_protection_to_bsd (ResinPageProtection prot)
{
  gint posix_prot = PROT_NONE;

  if ((prot & RESIN_PAGE_READ) != 0)
    posix_prot |= PROT_READ;
  if ((prot & RESIN_PAGE_WRITE) != 0)
    posix_prot |= PROT_WRITE;
  if ((prot & RESIN_PAGE_EXECUTE) != 0)
    posix_prot |= PROT_EXEC;

  return posix_prot;
}

static gboolean
resin_memory_is_codesign_out_of_the_way (gpointer page)
{
  gboolean result;
  mach_port_t task;
  struct vm_page_info_basic page_info;
  mach_msg_type_number_t count = VM_PAGE_INFO_BASIC_COUNT;
  gsize size;
  vm_address_t writable_address;
  vm_prot_t cur_prot, max_prot;

  size = resin_query_page_size ();

  if (resin_page_is_freshly_allocated (page, size))
    return FALSE;

  task = mach_task_self ();

  /* TODO: Implement shim. */
  mach_vm_page_info (task, GPOINTER_TO_SIZE (page), VM_PAGE_INFO_BASIC,
      (int *) &page_info, &count);

  if ((page_info.disposition &
      (VM_PAGE_QUERY_PAGE_CS_VALIDATED |
      VM_PAGE_QUERY_PAGE_CS_TAINTED |
      VM_PAGE_QUERY_PAGE_CS_NX)) != 0)
  {
    return FALSE;
  }

  writable_address = 0;
  if (vm_remap (task, &writable_address, size, 0, VM_FLAGS_ANYWHERE, task,
      GPOINTER_TO_SIZE (page), FALSE, &cur_prot, &max_prot,
      VM_INHERIT_NONE) != 0)
  {
    return FALSE;
  }

  result = resin_mach_vm_protect (task, writable_address, size, FALSE,
      VM_PROT_READ | VM_PROT_WRITE) == KERN_SUCCESS;

  mach_vm_deallocate (task, writable_address, size);

  return result;
}

static gboolean
resin_page_is_freshly_allocated (gpointer page,
                               gsize size)
{
  guint8 vec = 0;

  /* TODO: Implement shim. */
  if (mincore (page, size, (char *) &vec) != 0)
    return FALSE;

  return (vec & MINCORE_ANONYMOUS) &&
      ((vec & (MINCORE_INCORE | MINCORE_REFERENCED |
          MINCORE_MODIFIED | MINCORE_PAGED_OUT)) == 0);
}

gboolean
_resin_darwin_bless_code_pages (gpointer base,
                              gsize n_pages)
{
  ResinPagePlanBuilder plan;
  gboolean success;

  if (!resin_darwin_is_debugger_mapping_enforced ())
    return TRUE;

  _resin_page_plan_builder_init (&plan);
  _resin_page_plan_builder_add_pages (&plan, base, n_pages);
  success = _resin_page_plan_builder_post (&plan);
  _resin_page_plan_builder_free (&plan);

  return success;
}

void
_resin_page_plan_builder_init (ResinPagePlanBuilder * self)
{
  self->page_blocks = g_array_new (FALSE, FALSE, sizeof (ResinPageBlock));
}

void
_resin_page_plan_builder_free (ResinPagePlanBuilder * self)
{
  guint i;

  if (self == NULL)
    return;

  for (i = 0; i != self->page_blocks->len; i++)
  {
    ResinPageBlock * block = &g_array_index (self->page_blocks, ResinPageBlock, i);

    g_byte_array_unref (block->bytes);
  }

  g_array_unref (self->page_blocks);
}

void
_resin_page_plan_builder_add_page (ResinPagePlanBuilder * self,
                                 gpointer target_page)
{
  _resin_page_plan_builder_add_pages (self, target_page, 1);
}

void
_resin_page_plan_builder_add_pages (ResinPagePlanBuilder * self,
                                  gpointer base,
                                  gsize n_pages)
{
  GArray * blocks = self->page_blocks;
  gsize page_size;
  gpointer end, page;

  page_size = resin_query_page_size ();

  end = base + n_pages * page_size;
  for (page = base; page != end; page += page_size)
  {
    ResinPageBlock * current;
    guint8 byte;

    if (resin_memory_is_codesign_out_of_the_way (page))
      continue;

    current = (blocks->len != 0)
        ? &g_array_index (blocks, ResinPageBlock, blocks->len - 1)
        : NULL;

    if (current == NULL || current->end != page)
    {
      ResinPageBlock b;

      b.start = page;
      b.end = page;
      b.bytes = g_byte_array_sized_new (RESIN_PAGE_BLOCK_BYTES_CAPACITY);

      g_array_append_val (blocks, b);

      current = &g_array_index (blocks, ResinPageBlock, blocks->len - 1);
    }

    current->end = page + page_size;

    if ((current->bytes->len % 2) == 0)
      byte = *(((guint8 *) page) + page_size - 1);
    else
      byte = *(guint8 *) page;
    g_byte_array_append (current->bytes, &byte, sizeof (byte));
  }

  g_assert (blocks->len == 0 ||
      g_array_index (blocks, ResinPageBlock, blocks->len - 1).bytes->len != 0);
}

gboolean
_resin_page_plan_builder_post (ResinPagePlanBuilder * self)
{
  GArray * blocks = self->page_blocks;
  guint32 n_blocks;
  GByteArray * buffer;
  guint32 i;
  gsize raw_result;

  /*
   * Plan packet structure:
   *
   * (guint32) n_blocks
   *    (guint64) start
   *    (guint32) n_pages
   *      (guint8) byte
   *      ...
   *    ...
   */

  n_blocks = blocks->len;
  if (n_blocks == 0)
    return TRUE;

  buffer = g_byte_array_sized_new (4 +
      (n_blocks * (8 + 4 + RESIN_PAGE_BLOCK_BYTES_CAPACITY)));

  g_byte_array_append (buffer, (guint8 *) &n_blocks, sizeof (n_blocks));

  for (i = 0; i != n_blocks; i++)
  {
    ResinPageBlock * block;
    guint32 n_pages;

    block = &g_array_index (blocks, ResinPageBlock, i);

    g_byte_array_append (buffer, (guint8 *) &block->start,
        sizeof (block->start));

    n_pages = block->bytes->len;
    g_byte_array_append (buffer, (guint8 *) &n_pages, sizeof (n_pages));

    g_byte_array_append (buffer, block->bytes->data, block->bytes->len);
  }

#ifdef HAVE_ARM64
  asm volatile (
      "mov x0, #0\n\t"
      "mov x1, #1337\n\t"
      "mov x2, #1337\n\t"
      "mov x3, #3\n\t"
      "mov x4, %1\n\t"
      "mov x5, %2\n\t"
      "brk #1337\n\t"
      "mov %0, x0\n\t"
      : "=r" (raw_result)
      : "r" ((gsize) buffer->len),
        "r" (GPOINTER_TO_SIZE (buffer->data))
      : "x0", "x1", "x2", "x3", "x4", "x5"
  );
#else
  g_abort ();
#endif

  g_byte_array_unref (buffer);

  return raw_result == 0x1337;
}
