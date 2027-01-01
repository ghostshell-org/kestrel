/*
 * Copyright (C) 2026 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#include "resinnativeprocessmemory.h"

#include "resincodesegment.h"
#include "resinmemory-priv.h"
#if defined (HAVE_WINDOWS)
# include "resin/resinwindows.h"
#elif defined (HAVE_DARWIN)
# include "resin/resindarwin.h"
#endif

#include <string.h>

struct _ResinNativeProcessMemory
{
  GObject parent;

  gboolean is_local;
  ResinProcessId pid;
  gpointer handle;
};

static void resin_native_process_memory_iface_init (gpointer g_iface,
    gpointer iface_data);
static ResinProcessId resin_native_process_memory_get_pid (
    ResinProcessMemory * memory);
static ResinAddress resin_native_process_memory_alloc (ResinProcessMemory * memory,
    gsize size, gsize alignment);
static ResinAddress resin_native_process_memory_alloc_anywhere (
    ResinNativeProcessMemory * self, gsize size);
static ResinAddress resin_native_process_memory_alloc_near (
    ResinProcessMemory * memory, ResinAddress near_address, gsize max_distance,
    gsize size, gsize alignment);
static gboolean resin_native_process_memory_try_alloc_at (
    ResinNativeProcessMemory * self, ResinAddress address, gsize size);
static void resin_native_process_memory_free (ResinProcessMemory * memory,
    ResinAddress address, gsize size);
static gboolean resin_native_process_memory_read (ResinProcessMemory * memory,
    ResinAddress address, gpointer buffer, gsize size);
static gboolean resin_native_process_memory_write (ResinProcessMemory * memory,
    ResinAddress address, gconstpointer data, gsize size);
#ifdef HAVE_DARWIN
static gboolean resin_native_process_memory_map (ResinProcessMemory * memory,
    ResinAddress address, gsize size, gconstpointer data, gsize data_size,
    ResinPageProtection prot);
#endif
static gboolean resin_native_process_memory_protect (ResinProcessMemory * memory,
    ResinAddress address, gsize size, ResinPageProtection prot);
static gboolean resin_native_process_memory_mark_code (ResinProcessMemory * memory,
    ResinAddress address, gsize size);

#ifdef HAVE_DARWIN
static gboolean resin_remap_as_code (mach_port_t task, ResinAddress address,
    gsize size);
#endif

G_DEFINE_TYPE_WITH_CODE (ResinNativeProcessMemory,
                         resin_native_process_memory,
                         G_TYPE_OBJECT,
                         G_IMPLEMENT_INTERFACE (RESIN_TYPE_PROCESS_MEMORY,
                             resin_native_process_memory_iface_init))

static void
resin_native_process_memory_class_init (ResinNativeProcessMemoryClass * klass)
{
}

static void
resin_native_process_memory_iface_init (gpointer g_iface,
                                      gpointer iface_data)
{
  ResinProcessMemoryInterface * iface = g_iface;

  iface->get_pid = resin_native_process_memory_get_pid;
  iface->alloc = resin_native_process_memory_alloc;
  iface->alloc_near = resin_native_process_memory_alloc_near;
  iface->free = resin_native_process_memory_free;
  iface->read = resin_native_process_memory_read;
  iface->write = resin_native_process_memory_write;
#ifdef HAVE_DARWIN
  iface->map = resin_native_process_memory_map;
#endif
  iface->protect = resin_native_process_memory_protect;
  iface->mark_code = resin_native_process_memory_mark_code;
}

static void
resin_native_process_memory_init (ResinNativeProcessMemory * self)
{
}

ResinNativeProcessMemory *
resin_native_process_memory_new_local (void)
{
  ResinNativeProcessMemory * self =
      g_object_new (RESIN_TYPE_NATIVE_PROCESS_MEMORY, NULL);

  self->is_local = TRUE;
  self->pid = resin_process_get_id ();
  self->handle = NULL;

  return self;
}

ResinNativeProcessMemory *
resin_native_process_memory_new_remote (ResinProcessId pid,
                                      gpointer handle)
{
  ResinNativeProcessMemory * self =
      g_object_new (RESIN_TYPE_NATIVE_PROCESS_MEMORY, NULL);

  self->is_local = FALSE;
  self->pid = pid;
  self->handle = handle;

  return self;
}

gpointer
resin_native_process_memory_get_handle (ResinNativeProcessMemory * self)
{
  return self->handle;
}

static ResinProcessId
resin_native_process_memory_get_pid (ResinProcessMemory * memory)
{
  ResinNativeProcessMemory * self = RESIN_NATIVE_PROCESS_MEMORY (memory);

  return self->pid;
}

static ResinAddress
resin_native_process_memory_alloc (ResinProcessMemory * memory,
                                 gsize size,
                                 gsize alignment)
{
  ResinNativeProcessMemory * self = RESIN_NATIVE_PROCESS_MEMORY (memory);
  ResinAddress base;
  gint retries = 3;

  if (self->is_local)
  {
    return RESIN_ADDRESS (resin_memory_allocate (NULL, size, alignment,
        RESIN_PAGE_RW));
  }

  base = resin_native_process_memory_alloc_anywhere (self, size);
  if (base == 0 || (base & (alignment - 1)) == 0)
    return base;
  resin_native_process_memory_free (memory, base, size);

  while (retries-- != 0)
  {
    ResinAddress aligned_base;

    base = resin_native_process_memory_alloc_anywhere (self, size + alignment);
    if (base == 0)
      return 0;
    resin_native_process_memory_free (memory, base, size + alignment);

    aligned_base = (base + alignment - 1) & ~((ResinAddress) alignment - 1);
    if (resin_native_process_memory_try_alloc_at (self, aligned_base, size))
      return aligned_base;
  }

  return 0;
}

static ResinAddress
resin_native_process_memory_alloc_anywhere (ResinNativeProcessMemory * self,
                                          gsize size)
{
#if defined (HAVE_WINDOWS)
  return RESIN_ADDRESS (VirtualAllocEx (self->handle, NULL, size,
      MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE));
#elif defined (HAVE_DARWIN)
  {
    mach_vm_address_t result = 0;
    mach_port_t task = (mach_port_t) GPOINTER_TO_SIZE (self->handle);

    if (mach_vm_allocate (task, &result, size, VM_FLAGS_ANYWHERE) !=
        KERN_SUCCESS)
    {
      return 0;
    }

    return result;
  }
#else
  return 0;
#endif
}

static ResinAddress
resin_native_process_memory_alloc_near (ResinProcessMemory * memory,
                                      ResinAddress near_address,
                                      gsize max_distance,
                                      gsize size,
                                      gsize alignment)
{
  ResinNativeProcessMemory * self = RESIN_NATIVE_PROCESS_MEMORY (memory);
  ResinAddress step, candidate;

  if (self->is_local)
  {
    ResinAddressSpec spec;

    spec.near_address = GSIZE_TO_POINTER (near_address);
    spec.max_distance = max_distance;

    return RESIN_ADDRESS (resin_memory_allocate_near (&spec, size, alignment,
        RESIN_PAGE_RW));
  }

  step = MAX (0x10000, alignment);

  for (candidate = (near_address & ~(step - 1)) - step;
      candidate >= step && near_address - candidate <= max_distance;
      candidate -= step)
  {
    if (resin_native_process_memory_try_alloc_at (self, candidate, size))
      return candidate;
  }

  return 0;
}

static gboolean
resin_native_process_memory_try_alloc_at (ResinNativeProcessMemory * self,
                                        ResinAddress address,
                                        gsize size)
{
#if defined (HAVE_WINDOWS)
  return VirtualAllocEx (self->handle, GSIZE_TO_POINTER (address), size,
      MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE) != NULL;
#elif defined (HAVE_DARWIN)
  mach_port_t task = (mach_port_t) GPOINTER_TO_SIZE (self->handle);
  mach_vm_address_t result = address;

  return mach_vm_allocate (task, &result, size, VM_FLAGS_FIXED) ==
      KERN_SUCCESS;
#else
  return FALSE;
#endif
}

static void
resin_native_process_memory_free (ResinProcessMemory * memory,
                                ResinAddress address,
                                gsize size)
{
  ResinNativeProcessMemory * self = RESIN_NATIVE_PROCESS_MEMORY (memory);

  if (address == 0)
    return;

  if (self->is_local)
  {
    resin_memory_free (GSIZE_TO_POINTER (address), size);
    return;
  }

#if defined (HAVE_WINDOWS)
  VirtualFreeEx (self->handle, GSIZE_TO_POINTER (address), 0, MEM_RELEASE);
#elif defined (HAVE_DARWIN)
  {
    mach_port_t task = (mach_port_t) GPOINTER_TO_SIZE (self->handle);

    mach_vm_deallocate (task, address, size);
  }
#endif
}

static gboolean
resin_native_process_memory_read (ResinProcessMemory * memory,
                                ResinAddress address,
                                gpointer buffer,
                                gsize size)
{
  ResinNativeProcessMemory * self = RESIN_NATIVE_PROCESS_MEMORY (memory);

  if (self->is_local)
  {
    memcpy (buffer, GSIZE_TO_POINTER (address), size);
    return TRUE;
  }

#if defined (HAVE_WINDOWS)
  {
    SIZE_T n = 0;

    return ReadProcessMemory (self->handle, GSIZE_TO_POINTER (address), buffer,
        size, &n) && n == size;
  }
#elif defined (HAVE_DARWIN)
  {
    mach_port_t task = (mach_port_t) GPOINTER_TO_SIZE (self->handle);
    gsize n = 0;
    guint8 * bytes;

    bytes = resin_darwin_read (task, address, size, &n);
    if (bytes == NULL)
      return FALSE;
    memcpy (buffer, bytes, n);
    g_free (bytes);

    return n == size;
  }
#elif defined (HAVE_LINUX)
  return _resin_try_read_process_memory (self->pid, address, buffer, size);
#else
  return FALSE;
#endif
}

static gboolean
resin_native_process_memory_write (ResinProcessMemory * memory,
                                 ResinAddress address,
                                 gconstpointer data,
                                 gsize size)
{
  ResinNativeProcessMemory * self = RESIN_NATIVE_PROCESS_MEMORY (memory);

  if (self->is_local)
  {
    memcpy (GSIZE_TO_POINTER (address), data, size);
    return TRUE;
  }

#if defined (HAVE_WINDOWS)
  {
    SIZE_T written = 0;

    return WriteProcessMemory (self->handle, GSIZE_TO_POINTER (address), data,
        size, &written) && written == size;
  }
#elif defined (HAVE_DARWIN)
  {
    mach_port_t task = (mach_port_t) GPOINTER_TO_SIZE (self->handle);

    return resin_darwin_write (task, address, data, size);
  }
#elif defined (HAVE_LINUX)
  return _resin_try_write_process_memory (self->pid, address, data, size);
#else
  return FALSE;
#endif
}

#ifdef HAVE_DARWIN

static gboolean
resin_native_process_memory_map (ResinProcessMemory * memory,
                               ResinAddress address,
                               gsize size,
                               gconstpointer data,
                               gsize data_size,
                               ResinPageProtection prot)
{
  static gboolean remapping_supported = TRUE;
  ResinNativeProcessMemory * self = RESIN_NATIVE_PROCESS_MEMORY (memory);
  mach_port_t task = self->is_local
      ? mach_task_self ()
      : (mach_port_t) GPOINTER_TO_SIZE (self->handle);
  vm_prot_t mach_prot = resin_page_protection_to_mach (prot);
  mach_vm_address_t mapped_address = address;
  vm_prot_t cur_protection, max_protection;
  kern_return_t kr;

  if (remapping_supported)
  {
    kr = mach_vm_remap (task, &mapped_address, data_size, 0,
        VM_FLAGS_OVERWRITE, mach_task_self (), GPOINTER_TO_SIZE (data), TRUE,
        &cur_protection, &max_protection, VM_INHERIT_COPY);
    if (kr != KERN_SUCCESS)
      return FALSE;

    kr = mach_vm_protect (task, address, size, FALSE, mach_prot);
    if (kr != KERN_PROTECTION_FAILURE)
      return kr == KERN_SUCCESS;

    remapping_supported = FALSE;

    kr = mach_vm_allocate (task, &mapped_address, size,
        VM_FLAGS_FIXED | VM_FLAGS_OVERWRITE);
    if (kr != KERN_SUCCESS)
      return FALSE;
  }

  return resin_darwin_write (task, address, data, data_size) &&
      mach_vm_protect (task, address, size, FALSE, mach_prot) == KERN_SUCCESS;
}

#endif

static gboolean
resin_native_process_memory_protect (ResinProcessMemory * memory,
                                   ResinAddress address,
                                   gsize size,
                                   ResinPageProtection prot)
{
  ResinNativeProcessMemory * self = RESIN_NATIVE_PROCESS_MEMORY (memory);

  if (self->is_local)
    return resin_try_mprotect (GSIZE_TO_POINTER (address), size, prot);

#if defined (HAVE_WINDOWS)
  {
    DWORD old_protect;

    return VirtualProtectEx (self->handle, GSIZE_TO_POINTER (address), size,
        resin_page_protection_to_windows (prot), &old_protect);
  }
#elif defined (HAVE_DARWIN)
  {
    mach_port_t task = (mach_port_t) GPOINTER_TO_SIZE (self->handle);

    return mach_vm_protect (task, address, size, FALSE,
        resin_page_protection_to_mach (prot)) == KERN_SUCCESS;
  }
#else
  return FALSE;
#endif
}

static gboolean
resin_native_process_memory_mark_code (ResinProcessMemory * memory,
                                     ResinAddress address,
                                     gsize size)
{
  ResinNativeProcessMemory * self = RESIN_NATIVE_PROCESS_MEMORY (memory);

  if (self->is_local)
    return resin_memory_mark_code (GSIZE_TO_POINTER (address), size);

#if defined (HAVE_WINDOWS)
  {
    gboolean protected;
    DWORD old_protect;

    protected = VirtualProtectEx (self->handle, GSIZE_TO_POINTER (address),
        size, PAGE_EXECUTE_READ, &old_protect);
    FlushInstructionCache (self->handle, GSIZE_TO_POINTER (address), size);

    return protected;
  }
#elif defined (HAVE_DARWIN)
  {
    mach_port_t task = (mach_port_t) GPOINTER_TO_SIZE (self->handle);

    if (resin_query_is_rwx_supported () || !resin_code_segment_is_supported ())
    {
      return mach_vm_protect (task, address, size, FALSE,
          VM_PROT_READ | VM_PROT_EXECUTE) == KERN_SUCCESS;
    }

    return resin_remap_as_code (task, address, size);
  }
#else
  return FALSE;
#endif
}

#ifdef HAVE_DARWIN

static gboolean
resin_remap_as_code (mach_port_t task,
                   ResinAddress address,
                   gsize size)
{
  gboolean success;
  guint8 * code;
  gsize n;
  ResinCodeSegment * segment;
  guint8 * scratch_page;
  mach_vm_address_t mapped_address;
  vm_prot_t cur_protection, max_protection;

  code = resin_darwin_read (task, address, size, &n);
  if (code == NULL)
    return FALSE;

  segment = resin_code_segment_new (size, NULL);

  scratch_page = resin_code_segment_get_address (segment);
  memcpy (scratch_page, code, n);

  resin_code_segment_realize (segment);
  resin_code_segment_map (segment, 0, size, scratch_page);

  mapped_address = address;
  success = mach_vm_remap (task, &mapped_address, size, 0, VM_FLAGS_OVERWRITE,
      mach_task_self (), (mach_vm_address_t) scratch_page, FALSE,
      &cur_protection, &max_protection, VM_INHERIT_COPY) == KERN_SUCCESS;

  resin_code_segment_free (segment);
  g_free (code);

  return success;
}

#endif
