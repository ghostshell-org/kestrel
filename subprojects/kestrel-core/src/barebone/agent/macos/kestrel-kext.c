
#include <libkern/libkern.h>
#include <mach/kmod.h>
#include <mach/mach_types.h>
#include <miscfs/devfs/devfs.h>
#include <sys/conf.h>
#include <sys/errno.h>
#include <sys/ioccom.h>
#include <sys/malloc.h>
#include <sys/proc.h>
#include <sys/random.h>
#include <sys/uio.h>
#include <kern/locks.h>
#include <kern/thread.h>
#include <ptrauth.h>

extern int kestrel_agent_start (uint64_t own_base, uint64_t own_size);
extern void kestrel_agent_stop (void);
extern void kestrel_agent_wake (void);

#define KESTREL_KERNEL_ADDRS(X) \
  X (panic) \
  X (kalloc) X (kfree) X (kalloc_data) X (kfree_data) \
  X (proc_iterate) X (proc_find) X (proc_rele) X (proc_pid) X (proc_best_name) X (proc_task) \
  X (current_task) X (current_thread) X (get_task_map) X (get_bsdtask_info) \
  X (mach_vm_allocate) X (mach_vm_deallocate) X (mach_vm_protect) X (mach_vm_remap) \
  X (kernel_map) X (kernel_pmap) X (pmap_find_phys) X (ml_static_ptovirt) \
  X (mach_vm_region) X (mach_vm_region_recurse) \
  X (vm_map_copyin) X (vm_map_copyout) X (vm_map_wire_external) \
  X (thread_create) X (thread_set_state) X (thread_resume) X (thread_suspend) \
  X (thread_terminate) X (kernel_thread_start) \
  X (task_suspend) X (task_resume) X (task_clear_return_wait) X (task_threads) X (task_info) \
  X (task_restartable_ranges_register) \
  X (assert_wait) X (assert_wait_timeout) X (thread_block) X (thread_wakeup) \
  X (thread_wakeup_prim) X (wakeup) X (ulock_wake) \
  X (mach_absolute_time) X (absolutetime_to_nanoseconds) X (clock_get_calendar_microtime) \
  X (ml_io_map) X (ml_vtophys) X (ml_static_vtop) \
  X (copyin) X (copyout) X (sysent) X (IOLog) \
  X (convert_port_to_thread) X (convert_port_to_thread_read) \
  X (convert_port_to_thread_inspect) \
  X (sock_socket) X (sock_connect) X (sock_send) X (sock_receive) X (sock_close)

#define KESTREL_DEFINE_SLOT(name) void * _##name;
KESTREL_KERNEL_ADDRS (KESTREL_DEFINE_SLOT)
#undef KESTREL_DEFINE_SLOT

typedef struct _KestrelKernelAddr KestrelKernelAddr;

struct _KestrelKernelAddr
{
  const char * name;
  void ** slot;
};

static const KestrelKernelAddr kestrel_kernel_addrs[] = {
#define KESTREL_LIST_SLOT(name) { #name, &_##name },
  KESTREL_KERNEL_ADDRS (KESTREL_LIST_SLOT)
#undef KESTREL_LIST_SLOT
};

extern void * kestrel_kext_init_start __asm ("section$start$__DATA$__mod_init_func");
extern void * kestrel_kext_init_end __asm ("section$end$__DATA$__mod_init_func");

const uintptr_t kestrel_agent_init_start = (uintptr_t) &kestrel_kext_init_start;
const uintptr_t kestrel_agent_init_end = (uintptr_t) &kestrel_kext_init_end;

const uintptr_t kestrel_agent_private_start = 0;
const uintptr_t kestrel_agent_heap_start = 0;
const uintptr_t kestrel_agent_relocs_start = 0;
const uintptr_t kestrel_agent_relocs_end = 0;

typedef int (* KestrelProcCallout) (proc_t process, void * argument);

const unsigned kestrel_agent_disc_thread_continue =
    ptrauth_type_discriminator (thread_continue_t);
const unsigned kestrel_agent_disc_proc_callout =
    ptrauth_type_discriminator (KestrelProcCallout);

_Static_assert (ptrauth_type_discriminator (thread_continue_t) == 0xd507,
    "the agent signs a thread's entry with 0xd507");

int
getentropy (void * buffer, size_t size)
{
  read_random (buffer, (u_int) size);

  return 0;
}

void
sys_icache_invalidate (void * start, size_t size)
{
  flush_dcache ((vm_offset_t) start, (unsigned) size, FALSE);
  invalidate_icache ((vm_offset_t) start, (unsigned) size, FALSE);
}

#define KESTREL_IOC_SET_ADDR _IOW ('F', 1, KestrelAddrRequest)
#define KESTREL_IOC_START _IO ('F', 2)
#define KESTREL_IOC_GET_IMAGE _IOR ('F', 3, KestrelImageInfo)

typedef struct _KestrelAddrRequest KestrelAddrRequest;
typedef struct _KestrelImageInfo KestrelImageInfo;

struct _KestrelAddrRequest
{
  char name[64];
  uint64_t address;
};

struct _KestrelImageInfo
{
  uint64_t base;
  uint64_t size;
};

#define KESTREL_LINK_ROOM (1024 * 1024)

typedef struct _KestrelLink KestrelLink;

struct _KestrelLink
{
  lck_mtx_t * lock;
  bool open;

  uint8_t * to_host;
  size_t to_host_len;

  uint8_t * from_host;
  size_t from_host_len;
};

static KestrelLink kestrel_link;
static lck_grp_t * kestrel_lock_group;

static int kestrel_dev_open (dev_t dev, int flags, int devtype, struct proc * p);
static int kestrel_dev_close (dev_t dev, int flags, int devtype, struct proc * p);
static int kestrel_dev_read (dev_t dev, struct uio * uio, int ioflag);
static int kestrel_dev_write (dev_t dev, struct uio * uio, int ioflag);
static int kestrel_dev_ioctl (dev_t dev, u_long cmd, caddr_t data, int fflag, struct proc * p);

static struct cdevsw kestrel_cdevsw = {
  .d_open = kestrel_dev_open,
  .d_close = kestrel_dev_close,
  .d_read = kestrel_dev_read,
  .d_write = kestrel_dev_write,
  .d_ioctl = kestrel_dev_ioctl,
  .d_stop = eno_stop,
  .d_reset = eno_reset,
  .d_ttys = NULL,
  .d_select = eno_select,
  .d_mmap = eno_mmap,
  .d_strategy = eno_strat,
  .d_reserved_1 = eno_getc,
  .d_reserved_2 = eno_putc,
  .d_type = 0
};

static int kestrel_major = -1;
static void * kestrel_node = NULL;
static bool kestrel_running = false;
static uint64_t kestrel_own_base = 0;
static uint64_t kestrel_own_size = 0;

kern_return_t
kestrel_kext_start (kmod_info_t * ki, void * d)
{
  kestrel_own_base = ki->address;
  kestrel_own_size = ki->size;

  kestrel_lock_group = lck_grp_alloc_init ("kestrel", LCK_GRP_ATTR_NULL);
  if (kestrel_lock_group == NULL)
    return KERN_FAILURE;
  kestrel_link.lock = lck_mtx_alloc_init (kestrel_lock_group, LCK_ATTR_NULL);

  kestrel_major = cdevsw_add (-1, &kestrel_cdevsw);
  if (kestrel_major == -1)
    return KERN_FAILURE;

  kestrel_node = devfs_make_node (makedev (kestrel_major, 0), DEVFS_CHAR, UID_ROOT, GID_WHEEL, 0600,
      "kestrel");
  if (kestrel_node == NULL)
  {
    cdevsw_remove (kestrel_major, &kestrel_cdevsw);
    kestrel_major = -1;
    return KERN_FAILURE;
  }

  return KERN_SUCCESS;
}

kern_return_t
kestrel_kext_stop (kmod_info_t * ki, void * d)
{
  if (kestrel_running)
  {
    kestrel_agent_stop ();
    kestrel_running = false;
  }

  if (kestrel_node != NULL)
  {
    devfs_remove (kestrel_node);
    kestrel_node = NULL;
  }

  if (kestrel_major != -1)
  {
    cdevsw_remove (kestrel_major, &kestrel_cdevsw);
    kestrel_major = -1;
  }

  return KERN_SUCCESS;
}

KMOD_EXPLICIT_DECL (com.kestrel.agent, "1.0", kestrel_kext_start, kestrel_kext_stop)

static int
kestrel_dev_open (dev_t dev, int flags, int devtype, struct proc * p)
{
  int result = 0;

  lck_mtx_lock (kestrel_link.lock);

  if (kestrel_link.open)
  {
    result = EBUSY;
  }
  else
  {
    kestrel_link.to_host = _MALLOC (KESTREL_LINK_ROOM, M_TEMP, M_WAITOK);
    kestrel_link.from_host = _MALLOC (KESTREL_LINK_ROOM, M_TEMP, M_WAITOK);
    if (kestrel_link.to_host != NULL && kestrel_link.from_host != NULL)
    {
      kestrel_link.to_host_len = 0;
      kestrel_link.from_host_len = 0;
      kestrel_link.open = true;
    }
    else
    {
      result = ENOMEM;
    }
  }

  lck_mtx_unlock (kestrel_link.lock);

  return result;
}

static int
kestrel_dev_close (dev_t dev, int flags, int devtype, struct proc * p)
{
  lck_mtx_lock (kestrel_link.lock);

  kestrel_link.open = false;
  if (kestrel_link.to_host != NULL)
  {
    _FREE (kestrel_link.to_host, M_TEMP);
    kestrel_link.to_host = NULL;
  }
  if (kestrel_link.from_host != NULL)
  {
    _FREE (kestrel_link.from_host, M_TEMP);
    kestrel_link.from_host = NULL;
  }

  wakeup (&kestrel_link);

  lck_mtx_unlock (kestrel_link.lock);

  return 0;
}

static int
kestrel_dev_read (dev_t dev, struct uio * uio, int ioflag)
{
  int result = 0;

  lck_mtx_lock (kestrel_link.lock);

  while (kestrel_link.open && kestrel_link.to_host_len == 0)
  {
    if (msleep (&kestrel_link, kestrel_link.lock, PCATCH, "kestrel", NULL) != 0)
    {
      lck_mtx_unlock (kestrel_link.lock);
      return EINTR;
    }
  }

  if (kestrel_link.to_host_len != 0)
  {
    size_t n = MIN ((size_t) uio_resid (uio), kestrel_link.to_host_len);

    result = uiomove ((const char *) kestrel_link.to_host, (int) n, uio);
    if (result == 0)
    {
      memmove (kestrel_link.to_host, kestrel_link.to_host + n, kestrel_link.to_host_len - n);
      kestrel_link.to_host_len -= n;
    }
  }

  lck_mtx_unlock (kestrel_link.lock);

  return result;
}

static int
kestrel_dev_write (dev_t dev, struct uio * uio, int ioflag)
{
  size_t n;
  int result;

  lck_mtx_lock (kestrel_link.lock);

  n = MIN ((size_t) uio_resid (uio), KESTREL_LINK_ROOM - kestrel_link.from_host_len);
  if (n == 0)
  {
    lck_mtx_unlock (kestrel_link.lock);
    return ENOBUFS;
  }

  result = uiomove ((char *) kestrel_link.from_host + kestrel_link.from_host_len, (int) n, uio);
  if (result == 0)
    kestrel_link.from_host_len += n;

  lck_mtx_unlock (kestrel_link.lock);

  if (result == 0 && kestrel_running)
    kestrel_agent_wake ();

  return result;
}

int
kestrel_kmod_link_open (void)
{
  return kestrel_link.open ? 0 : -1;
}

void
kestrel_kmod_link_close (void)
{
}

int
kestrel_kmod_link_send (const void * data, size_t size)
{
  lck_mtx_lock (kestrel_link.lock);

  if (!kestrel_link.open || kestrel_link.to_host_len + size > KESTREL_LINK_ROOM)
  {
    lck_mtx_unlock (kestrel_link.lock);
    return -1;
  }

  memcpy (kestrel_link.to_host + kestrel_link.to_host_len, data, size);
  kestrel_link.to_host_len += size;

  wakeup (&kestrel_link);

  lck_mtx_unlock (kestrel_link.lock);

  return 0;
}

bool
kestrel_kmod_link_pending (void)
{
  bool pending;

  lck_mtx_lock (kestrel_link.lock);

  pending = kestrel_link.from_host_len != 0;

  lck_mtx_unlock (kestrel_link.lock);

  return pending;
}

ssize_t
kestrel_kmod_link_recv (void * data, size_t size)
{
  size_t n;

  lck_mtx_lock (kestrel_link.lock);

  n = MIN (size, kestrel_link.from_host_len);
  if (n != 0)
  {
    memcpy (data, kestrel_link.from_host, n);
    memmove (kestrel_link.from_host, kestrel_link.from_host + n, kestrel_link.from_host_len - n);
    kestrel_link.from_host_len -= n;
  }

  lck_mtx_unlock (kestrel_link.lock);

  return (ssize_t) n;
}

static int
kestrel_dev_ioctl (dev_t dev, u_long cmd, caddr_t data, int fflag, struct proc * p)
{
  switch (cmd)
  {
    case KESTREL_IOC_SET_ADDR:
    {
      KestrelAddrRequest * r = (KestrelAddrRequest *) data;
      size_t i;

      r->name[sizeof (r->name) - 1] = '\0';

      for (i = 0; i != sizeof (kestrel_kernel_addrs) / sizeof (kestrel_kernel_addrs[0]); i++)
      {
        if (strncmp (kestrel_kernel_addrs[i].name, r->name, sizeof (r->name)) == 0)
        {
          *kestrel_kernel_addrs[i].slot = (void *) (uintptr_t) r->address;
          return 0;
        }
      }

      return ENOENT;
    }
    case KESTREL_IOC_GET_IMAGE:
    {
      KestrelImageInfo * info = (KestrelImageInfo *) data;

      info->base = kestrel_own_base;
      info->size = kestrel_own_size;

      return 0;
    }
    case KESTREL_IOC_START:
    {
      if (kestrel_running)
        return EBUSY;

      if (kestrel_agent_start (kestrel_own_base, kestrel_own_size) != 0)
        return ENOMEM;

      kestrel_running = true;

      return 0;
    }
    default:
      return ENOTTY;
  }
}
