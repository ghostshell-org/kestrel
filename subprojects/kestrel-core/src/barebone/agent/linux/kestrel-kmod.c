#include <linux/completion.h>
#include <linux/cred.h>
#include <linux/elf.h>
#include <linux/err.h>
#include <linux/fdtable.h>
#include <linux/fs_struct.h>
#include <linux/init.h>
#include <linux/kallsyms.h>
#include <linux/kasan.h>
#include <linux/kfifo.h>
#include <linux/kprobes.h>
#include <linux/kthread.h>
#include <linux/miscdevice.h>
#include <linux/mm.h>
#include <linux/module.h>
#include <linux/nsproxy.h>
#include <linux/poll.h>
#include <linux/sched.h>
#include <linux/sched/signal.h>
#include <linux/seq_file.h>
#include <linux/set_memory.h>
#include <linux/slab.h>
#include <linux/sort.h>
#include <linux/string.h>
#include <linux/vmalloc.h>
#include <linux/version.h>
#include <linux/wait.h>

#if defined (__has_include)
# if __has_include (<linux/execmem.h>)
#  include <linux/execmem.h>
#  define KESTREL_HAVE_EXECMEM
# endif
#endif

#ifdef CONFIG_X86_64
# include <asm/ibt.h>
#endif
#ifdef CONFIG_ARM64
# include <asm/cacheflush.h>
#endif

#if defined (CONFIG_X86_64)
# define KESTREL_R_ABSOLUTE R_X86_64_64
# define KESTREL_R_RELATIVE R_X86_64_RELATIVE
#elif defined (CONFIG_X86_32)
# define KESTREL_R_ABSOLUTE R_386_32
# define KESTREL_R_RELATIVE R_386_RELATIVE
#elif defined (CONFIG_ARM64)
# define KESTREL_R_ABSOLUTE R_AARCH64_ABS64
# define KESTREL_R_RELATIVE R_AARCH64_RELATIVE
#endif

#define KESTREL_LINK_CAPACITY (1024 * 1024)

#define KESTREL_TRANSPORT_CHARACTER_DEVICE 6

#define KESTREL_SYMBOL_TYPE 0xf
#define KESTREL_SYMBOL_SECTION 0x10

typedef void (* KestrelAgentStartFunc) (const void * config, size_t config_size);
typedef void (* KestrelAgentNotifyFunc) (void);
#ifdef KESTREL_HAVE_EXECMEM
typedef void * (* KestrelExecmemAllocRwFunc) (enum execmem_type type, size_t size);
typedef void (* KestrelExecmemFreeFunc) (void * ptr);
#endif

struct kestrel_agent
{
  u8 * base;
  size_t size;
  size_t text_size;
  KestrelAgentStartFunc start;
  KestrelAgentNotifyFunc wake;
  KestrelAgentNotifyFunc stop;
};

struct kestrel_elf
{
  const Elf_Ehdr * header;
  const Elf_Shdr * sections;
  const char * section_names;
  const Elf_Sym * symbols;
  unsigned int n_symbols;
  const char * symbol_names;
};

struct kestrel_loader_export
{
  const char * name;
  const void * address;
};

struct kestrel_layout_entry
{
  const char * container;
  const char * field;
  unsigned long value;
};

#ifdef CONFIG_SYSVIPC
struct sem_undo_list
{
  refcount_t refcnt;
};
#endif

struct fd_data
{
  fmode_t mode;
  unsigned int fd;
};

struct kestrel_kernel_symbol
{
  const char * name;
  u64 offset;
  u32 index;
  u32 entry_offset;
};

struct kestrel_symbol_census
{
  unsigned int n_symbols;
  size_t name_bytes;
  struct kestrel_kernel_symbol * symbols;
  char * names;
};

struct kestrel_writable_alias
{
  struct list_head node;
  void * mapping;
  unsigned long first_page;
  unsigned int n_pages;
};

struct kestrel_config_writer
{
  u8 * data;
  size_t offset;
};

int kestrel_kmod_link_open (void);
void kestrel_kmod_link_close (void);
int kestrel_kmod_link_send (const void * data, size_t size);
long kestrel_kmod_link_recv (void * data, size_t size);
bool kestrel_kmod_link_pending (void);
void * kestrel_kmod_remap_writable (unsigned long first_page, unsigned int n_pages);
bool kestrel_kmod_unmap_writable (void * mapping);
void kestrel_kmod_exit_worker (void);

static int kestrel_load_agent (struct kestrel_agent * agent);
static void kestrel_unload_agent (struct kestrel_agent * agent);
static int kestrel_build_config (const struct kestrel_agent * agent);
static void kestrel_start_agent (const struct kestrel_agent * agent);
static void kestrel_stop_agent (const struct kestrel_agent * agent);
static void kestrel_wake_agent (void);
static int kestrel_parse_elf (const u8 * image, size_t size, struct kestrel_elf * elf);
static void kestrel_copy_segments (const struct kestrel_elf * elf, struct kestrel_agent * agent);
static int kestrel_apply_relocations (const struct kestrel_elf * elf, struct kestrel_agent * agent);
static int kestrel_reject_relocation (unsigned int type);
static void kestrel_fill_kernel_addresses (const struct kestrel_elf * elf, struct kestrel_agent * agent);
static u64 kestrel_resolve_kernel_address (const char * name);
static void * kestrel_find_agent_symbol (const struct kestrel_elf * elf, const struct kestrel_agent * agent,
    const char * name);
static const Elf_Shdr * kestrel_find_section (const struct kestrel_elf * elf, const char * name);
static size_t kestrel_measure_image (const struct kestrel_elf * elf);
static size_t kestrel_measure_text (const struct kestrel_elf * elf);
static int kestrel_take_symbol_census (struct kestrel_symbol_census * census);
static void kestrel_release_symbol_census (struct kestrel_symbol_census * census);
static size_t kestrel_measure_symbol_table (const struct kestrel_symbol_census * census);
static size_t kestrel_measure_config (size_t symbol_table_size, unsigned int * offset_size);
static void kestrel_write_modules (struct kestrel_config_writer * writer);
static void kestrel_write_symbol_table (struct kestrel_symbol_census * census, u8 * table);
static int kestrel_compare_symbol_names (const void * a, const void * b);
static void kestrel_store_u32 (u8 * destination, u32 value);
static void kestrel_store_u64 (u8 * destination, u64 value);
static void kestrel_store_u16 (u8 * destination, u16 value);
static int kestrel_compare_symbol_offsets (const void * a, const void * b);
static unsigned int kestrel_framing_offset_size (size_t body_size, unsigned int n_offsets);
static void kestrel_write_u64 (struct kestrel_config_writer * writer, u64 value);
static void kestrel_write_u8 (struct kestrel_config_writer * writer, u8 value);
static void kestrel_align_writer (struct kestrel_config_writer * writer, size_t alignment);
static void kestrel_write_bytes (struct kestrel_config_writer * writer, const void * data, size_t size);
static void kestrel_write_offset (struct kestrel_config_writer * writer, size_t value, unsigned int size);
static void kestrel_resolve_kallsyms (void);
static void kestrel_resolve_kernel_range (void);
static void kestrel_resolve_memory_protection (void);
static void kestrel_resolve_code_allocator (void);
static void * kestrel_resolve_unexported (const char * name);
static void * kestrel_rewind_to_function_entry (void * address);
static void * kestrel_unseal_landing_pad (void * address);
static bool kestrel_is_kernel_text (u64 address);
static void * kestrel_alloc_code (size_t size);
static void kestrel_free_code (void * ptr);
static void kestrel_protect_text (const struct kestrel_agent * agent);
static void kestrel_unprotect_text (const struct kestrel_agent * agent);
static struct page * kestrel_page_for_virtual (unsigned long address);
static bool kestrel_is_vmalloc_or_module_addr (const void * x);
static void kestrel_flush_icache_range (unsigned long start, unsigned long size);
static int kestrel_dev_open (struct inode * inode, struct file * file);
static int kestrel_dev_release (struct inode * inode, struct file * file);
static ssize_t kestrel_dev_read (struct file * file, char __user * buffer, size_t size,
    loff_t * offset);
static ssize_t kestrel_dev_write (struct file * file, const char __user * buffer, size_t size,
    loff_t * offset);
static __poll_t kestrel_dev_poll (struct file * file, struct poll_table_struct * wait);
#if LINUX_VERSION_CODE >= KERNEL_VERSION (6, 4, 0)
static int kestrel_count_symbol (void * data, const char * name, unsigned long address);
static int kestrel_record_symbol (void * data, const char * name, unsigned long address);
#else
static int kestrel_count_symbol (void * data, const char * name, struct module * mod,
    unsigned long address);
static int kestrel_record_symbol (void * data, const char * name, struct module * mod,
    unsigned long address);
#endif

extern const u8 kestrel_agent_image_start[];
extern const u8 kestrel_agent_image_end[];

#define KESTREL_FIELD(container, field) { #container, #field, offsetof (struct container, field) }

static const struct kestrel_layout_entry kestrel_kmod_layout[] =
{
  KESTREL_FIELD (task_struct, usage),
  KESTREL_FIELD (task_struct, pid),
  KESTREL_FIELD (task_struct, tgid),
  KESTREL_FIELD (task_struct, mm),
  KESTREL_FIELD (task_struct, stack),
  KESTREL_FIELD (task_struct, real_parent),
  KESTREL_FIELD (task_struct, parent),
  KESTREL_FIELD (task_struct, group_leader),
  KESTREL_FIELD (task_struct, exit_signal),
  KESTREL_FIELD (task_struct, signal),
  KESTREL_FIELD (task_struct, sighand),
  KESTREL_FIELD (task_struct, tasks),
  KESTREL_FIELD (task_struct, sibling),
  KESTREL_FIELD (task_struct, thread_node),
#ifdef KESTREL_HAVE_TASK_THREAD_GROUP
  KESTREL_FIELD (task_struct, thread_group),
#endif
  KESTREL_FIELD (task_struct, files),
  KESTREL_FIELD (task_struct, fs),
  KESTREL_FIELD (task_struct, cred),
  KESTREL_FIELD (task_struct, real_cred),
  KESTREL_FIELD (task_struct, nsproxy),
#ifdef CONFIG_SYSVIPC
  KESTREL_FIELD (task_struct, sysvsem.undo_list),
#endif
  KESTREL_FIELD (task_struct, alloc_lock),
#ifdef CONFIG_ARM64
  KESTREL_FIELD (task_struct, thread_info.preempt_count),
#endif
#ifdef CONFIG_PREEMPT_RCU
  KESTREL_FIELD (task_struct, rcu_read_lock_nesting),
#endif
#ifdef CONFIG_X86_64
  KESTREL_FIELD (task_struct, thread.fsbase),
#endif
#ifdef KESTREL_HAVE_PCPU_HOT
  KESTREL_FIELD (pcpu_hot, current_task),
  KESTREL_FIELD (pcpu_hot, preempt_count),
  KESTREL_FIELD (pcpu_hot, top_of_stack),
#endif
#ifdef CONFIG_ARM64
  KESTREL_FIELD (task_struct, thread.uw.tp_value),
#endif
#ifdef KESTREL_HAVE_VECTOR_LENGTHS
  KESTREL_FIELD (task_struct, thread.vl),
  KESTREL_FIELD (task_struct, thread.vl_onexec),
#endif
  KESTREL_FIELD (signal_struct, nr_threads),
#ifdef KESTREL_HAVE_SIGNAL_QUICK_THREADS
  KESTREL_FIELD (signal_struct, quick_threads),
#endif
  KESTREL_FIELD (signal_struct, live),
  KESTREL_FIELD (signal_struct, sigcnt),
  KESTREL_FIELD (signal_struct, thread_head),
  KESTREL_FIELD (sighand_struct, count),
  KESTREL_FIELD (sighand_struct, siglock),
  KESTREL_FIELD (files_struct, count),
  KESTREL_FIELD (fs_struct, users),
#ifdef KESTREL_HAVE_FS_STRUCT_LOCK
  KESTREL_FIELD (fs_struct, lock),
#else
  { "fs_struct", "lock", offsetof (struct fs_struct, seq.lock) },
#endif
  KESTREL_FIELD (cred, usage),
  KESTREL_FIELD (nsproxy, count),
#ifdef CONFIG_SYSVIPC
  KESTREL_FIELD (sem_undo_list, refcnt),
#endif
  KESTREL_FIELD (fd_data, fd),
  KESTREL_FIELD (vm_area_struct, vm_mm),
  KESTREL_FIELD (vm_area_struct, vm_start),
  KESTREL_FIELD (vm_area_struct, vm_end),
  KESTREL_FIELD (seq_file, buf),
  KESTREL_FIELD (seq_file, size),
  KESTREL_FIELD (seq_file, count),
#ifdef CONFIG_X86_64
  KESTREL_FIELD (pt_regs, di),
  KESTREL_FIELD (pt_regs, si),
  KESTREL_FIELD (pt_regs, dx),
  KESTREL_FIELD (pt_regs, r10),
  KESTREL_FIELD (pt_regs, r8),
#endif
#ifdef CONFIG_ARM64
  KESTREL_FIELD (pt_regs, regs),
  KESTREL_FIELD (user_pt_regs, regs),
  KESTREL_FIELD (user_pt_regs, sp),
  KESTREL_FIELD (user_pt_regs, pc),
  KESTREL_FIELD (user_pt_regs, pstate),
#endif
  { "pt_regs", "", sizeof (struct pt_regs) },
  { "thread_union", "", sizeof (union thread_union) },
  { NULL, NULL, 0 }
};

static const struct kestrel_loader_export kestrel_loader_exports[] =
{
  { "kestrel_kmod_link_open", kestrel_kmod_link_open },
  { "kestrel_kmod_link_close", kestrel_kmod_link_close },
  { "kestrel_kmod_link_send", kestrel_kmod_link_send },
  { "kestrel_kmod_link_recv", kestrel_kmod_link_recv },
  { "kestrel_kmod_link_pending", kestrel_kmod_link_pending },
  { "kestrel_kmod_remap_writable", kestrel_kmod_remap_writable },
  { "kestrel_kmod_unmap_writable", kestrel_kmod_unmap_writable },
  { "kestrel_kmod_exit_worker", kestrel_kmod_exit_worker },
  { "kestrel_kmod_layout", kestrel_kmod_layout },
};

static struct kestrel_agent kestrel_agent;
static u8 * kestrel_config;
static size_t kestrel_config_size;
static DECLARE_COMPLETION (kestrel_worker_done);

static u64 kestrel_kernel_base;
static u64 kestrel_kernel_size;
static u64 kestrel_text_start;
static u64 kestrel_text_end;

static typeof (&kallsyms_lookup_name) kestrel_kallsyms_lookup_name_impl;
static typeof (&kallsyms_on_each_symbol) kestrel_kallsyms_on_each_symbol_impl;
static typeof (&set_memory_ro) kestrel_set_memory_ro_impl;
static typeof (&set_memory_rw) kestrel_set_memory_rw_impl;
static typeof (&set_memory_x) kestrel_set_memory_x_impl;
static typeof (&set_memory_nx) kestrel_set_memory_nx_impl;
#ifdef KESTREL_HAVE_EXECMEM
static KestrelExecmemAllocRwFunc kestrel_execmem_alloc_rw_impl;
static KestrelExecmemFreeFunc kestrel_execmem_free_impl;
#endif

static LIST_HEAD (kestrel_writable_aliases);
static DEFINE_MUTEX (kestrel_writable_aliases_mutex);

static DECLARE_KFIFO_PTR (kestrel_to_client, u8);
static DECLARE_KFIFO_PTR (kestrel_from_client, u8);
static DEFINE_MUTEX (kestrel_link_mutex);
static DECLARE_WAIT_QUEUE_HEAD (kestrel_readable_wq);
static atomic_t kestrel_client_count = ATOMIC_INIT (0);
static bool kestrel_link_registered;

static const struct file_operations kestrel_dev_fops =
{
  .owner = THIS_MODULE,
  .open = kestrel_dev_open,
  .release = kestrel_dev_release,
  .read = kestrel_dev_read,
  .write = kestrel_dev_write,
  .poll = kestrel_dev_poll,
};

static struct miscdevice kestrel_dev =
{
  .minor = MISC_DYNAMIC_MINOR,
  .name = "kestrel",
  .fops = &kestrel_dev_fops,
  .mode = 0600,
};

static int __init
kestrel_kmod_init (void)
{
  int res;

  kestrel_resolve_kallsyms ();
  if (kestrel_kallsyms_lookup_name_impl == NULL || kestrel_kallsyms_on_each_symbol_impl == NULL)
    return -ENOENT;
  kestrel_resolve_kernel_range ();
  kestrel_resolve_memory_protection ();
  kestrel_resolve_code_allocator ();

  res = kestrel_load_agent (&kestrel_agent);
  if (res != 0)
    return res;

  res = kestrel_build_config (&kestrel_agent);
  if (res != 0)
    {
      kestrel_unload_agent (&kestrel_agent);
      return res;
    }

  kestrel_start_agent (&kestrel_agent);

  return 0;
}

static void __exit
kestrel_kmod_exit (void)
{
  kestrel_stop_agent (&kestrel_agent);
  wait_for_completion (&kestrel_worker_done);

  kestrel_kmod_link_close ();
  kestrel_unload_agent (&kestrel_agent);
  kvfree (kestrel_config);
}

module_init (kestrel_kmod_init);
module_exit (kestrel_kmod_exit);

MODULE_LICENSE ("GPL");
MODULE_DESCRIPTION ("Kestrel instrumentation agent");
MODULE_VERSION ("1.0.0");

static int
kestrel_load_agent (struct kestrel_agent * agent)
{
  struct kestrel_elf elf;
  int res;

  res = kestrel_parse_elf (kestrel_agent_image_start, kestrel_agent_image_end - kestrel_agent_image_start, &elf);
  if (res != 0)
    return res;

  agent->size = PAGE_ALIGN (kestrel_measure_image (&elf));
  agent->text_size = PAGE_ALIGN (kestrel_measure_text (&elf));
  agent->base = kestrel_alloc_code (agent->size);
  if (agent->base == NULL)
    return -ENOMEM;
  memset (agent->base, 0, agent->size);

  kestrel_copy_segments (&elf, agent);

  res = kestrel_apply_relocations (&elf, agent);
  if (res != 0)
    goto failure;

  kestrel_fill_kernel_addresses (&elf, agent);

  agent->start = kestrel_find_agent_symbol (&elf, agent, "_start");
  agent->wake = kestrel_find_agent_symbol (&elf, agent, "kestrel_agent_wake");
  agent->stop = kestrel_find_agent_symbol (&elf, agent, "kestrel_agent_stop");
  if (agent->start == NULL || agent->wake == NULL || agent->stop == NULL)
    {
      res = -ENOEXEC;
      goto failure;
    }

  kestrel_protect_text (agent);

  return 0;

failure:
  kestrel_free_code (agent->base);
  agent->base = NULL;

  return res;
}

static void
kestrel_unload_agent (struct kestrel_agent * agent)
{
  kestrel_unprotect_text (agent);
  kestrel_free_code (agent->base);
  agent->base = NULL;
}

static int
kestrel_build_config (const struct kestrel_agent * agent)
{
  struct kestrel_symbol_census census;
  size_t symbol_table_size, transport_end, modules_end, symbols_end, notes_end;
  unsigned int offset_size;
  struct kestrel_config_writer writer;
  int res;

  res = kestrel_take_symbol_census (&census);
  if (res != 0)
    return res;

  symbol_table_size = kestrel_measure_symbol_table (&census);
  kestrel_config_size = kestrel_measure_config (symbol_table_size, &offset_size);
  kestrel_config = kvzalloc (kestrel_config_size, GFP_KERNEL);
  if (kestrel_config == NULL)
    {
      kestrel_release_symbol_census (&census);
      return -ENOMEM;
    }

  writer.data = kestrel_config;
  writer.offset = 0;

  kestrel_write_u64 (&writer, (u64) (uintptr_t) agent->base);
  kestrel_write_u64 (&writer, agent->size);
  kestrel_write_u8 (&writer, KESTREL_TRANSPORT_CHARACTER_DEVICE);
  kestrel_align_writer (&writer, 8);
  kestrel_write_bytes (&writer, "\0\0()", 4);
  transport_end = writer.offset;
  kestrel_align_writer (&writer, 8);
  kestrel_write_u64 (&writer, kestrel_kernel_base);
  kestrel_align_writer (&writer, 8);
  kestrel_write_modules (&writer);
  modules_end = writer.offset;
  kestrel_write_symbol_table (&census, writer.data + writer.offset);
  writer.offset += symbol_table_size;
  symbols_end = writer.offset;
  kestrel_align_writer (&writer, 8);
  notes_end = writer.offset;
  kestrel_align_writer (&writer, 8);

  kestrel_write_offset (&writer, notes_end, offset_size);
  kestrel_write_offset (&writer, symbols_end, offset_size);
  kestrel_write_offset (&writer, modules_end, offset_size);
  kestrel_write_offset (&writer, transport_end, offset_size);

  kestrel_release_symbol_census (&census);

  return 0;
}

static void __nocfi
kestrel_start_agent (const struct kestrel_agent * agent)
{
  agent->start (kestrel_config, kestrel_config_size);
}

static void __nocfi
kestrel_stop_agent (const struct kestrel_agent * agent)
{
  agent->stop ();
}

static void __nocfi
kestrel_wake_agent (void)
{
  kestrel_agent.wake ();
}

static int
kestrel_parse_elf (const u8 * image,
                 size_t size,
                 struct kestrel_elf * elf)
{
  const Elf_Shdr * symtab = NULL;
  unsigned int i;

  if (size < sizeof (Elf_Ehdr) || memcmp (image, ELFMAG, SELFMAG) != 0)
    return -ENOEXEC;

  elf->header = (const Elf_Ehdr *) image;
  elf->sections = (const Elf_Shdr *) (image + elf->header->e_shoff);
  elf->section_names = (const char *) (image + elf->sections[elf->header->e_shstrndx].sh_offset);

  for (i = 0; i != elf->header->e_shnum; i++)
    {
      if (elf->sections[i].sh_type == SHT_SYMTAB)
        {
          symtab = &elf->sections[i];
          break;
        }
    }
  if (symtab == NULL)
    return -ENOEXEC;

  elf->symbols = (const Elf_Sym *) (image + symtab->sh_offset);
  elf->n_symbols = symtab->sh_size / sizeof (Elf_Sym);
  elf->symbol_names = (const char *) (image + elf->sections[symtab->sh_link].sh_offset);

  return 0;
}

static void
kestrel_copy_segments (const struct kestrel_elf * elf,
                     struct kestrel_agent * agent)
{
  const Elf_Phdr * segments = (const Elf_Phdr *) ((const u8 *) elf->header + elf->header->e_phoff);
  unsigned int i;

  for (i = 0; i != elf->header->e_phnum; i++)
    {
      const Elf_Phdr * segment = &segments[i];

      if (segment->p_type != PT_LOAD)
        continue;

      memcpy (agent->base + segment->p_vaddr, (const u8 *) elf->header + segment->p_offset,
          segment->p_filesz);
    }
}

#ifdef CONFIG_MODULES_USE_ELF_RELA

static int
kestrel_apply_relocations (const struct kestrel_elf * elf,
                         struct kestrel_agent * agent)
{
  const Elf_Shdr * section;
  const Elf_Rela * relocations;
  unsigned int n_relocations, i;

  section = kestrel_find_section (elf, ".rela.dyn");
  if (section == NULL)
    return 0;

  relocations = (const Elf_Rela *) ((const u8 *) elf->header + section->sh_offset);
  n_relocations = section->sh_size / sizeof (Elf_Rela);

  for (i = 0; i != n_relocations; i++)
    {
      const Elf_Rela * r = &relocations[i];
      unsigned long * slot = (unsigned long *) (agent->base + r->r_offset);

      switch (ELF_R_TYPE (r->r_info))
        {
        case KESTREL_R_RELATIVE:
          *slot = (unsigned long) agent->base + r->r_addend;
          break;
        case KESTREL_R_ABSOLUTE:
          *slot += (unsigned long) agent->base;
          break;
        default:
          return kestrel_reject_relocation (ELF_R_TYPE (r->r_info));
        }
    }

  return 0;
}

#else

static int
kestrel_apply_relocations (const struct kestrel_elf * elf,
                         struct kestrel_agent * agent)
{
  const Elf_Shdr * section;
  const Elf_Rel * relocations;
  unsigned int n_relocations, i;

  section = kestrel_find_section (elf, ".rel.dyn");
  if (section == NULL)
    return 0;

  relocations = (const Elf_Rel *) ((const u8 *) elf->header + section->sh_offset);
  n_relocations = section->sh_size / sizeof (Elf_Rel);

  for (i = 0; i != n_relocations; i++)
    {
      const Elf_Rel * r = &relocations[i];
      unsigned long * slot = (unsigned long *) (agent->base + r->r_offset);

      switch (ELF_R_TYPE (r->r_info))
        {
        case KESTREL_R_RELATIVE:
        case KESTREL_R_ABSOLUTE:
          *slot += (unsigned long) agent->base;
          break;
        default:
          return kestrel_reject_relocation (ELF_R_TYPE (r->r_info));
        }
    }

  return 0;
}

#endif

static int
kestrel_reject_relocation (unsigned int type)
{
  printk (KERN_ERR "kestrel: unsupported relocation type %u\n", type);

  return -ENOEXEC;
}

static void
kestrel_fill_kernel_addresses (const struct kestrel_elf * elf,
                             struct kestrel_agent * agent)
{
  const Elf_Shdr * section;
  unsigned int section_index, i;

  section = kestrel_find_section (elf, ".kernel_addrs");
  if (section == NULL)
    return;
  section_index = section - elf->sections;

  for (i = 0; i != elf->n_symbols; i++)
    {
      const Elf_Sym * symbol = &elf->symbols[i];
      const char * name = elf->symbol_names + symbol->st_name;

      if (symbol->st_shndx != section_index || name[0] != '_')
        continue;

      *(unsigned long *) (agent->base + symbol->st_value) = kestrel_resolve_kernel_address (name + 1);
    }
}

static u64
kestrel_resolve_kernel_address (const char * name)
{
  unsigned int i;
  u64 address;

  for (i = 0; i != ARRAY_SIZE (kestrel_loader_exports); i++)
    {
      if (strcmp (kestrel_loader_exports[i].name, name) == 0)
        return (u64) (uintptr_t) kestrel_loader_exports[i].address;
    }

  address = kestrel_kallsyms_lookup_name_impl (name);
  if (kestrel_is_kernel_text (address))
    return (u64) (uintptr_t) kestrel_unseal_landing_pad ((void *) (uintptr_t) address);

  return address;
}

static void *
kestrel_find_agent_symbol (const struct kestrel_elf * elf,
                         const struct kestrel_agent * agent,
                         const char * name)
{
  unsigned int i;

  for (i = 0; i != elf->n_symbols; i++)
    {
      const Elf_Sym * symbol = &elf->symbols[i];

      if (symbol->st_shndx != SHN_UNDEF && strcmp (elf->symbol_names + symbol->st_name, name) == 0)
        return agent->base + symbol->st_value;
    }

  return NULL;
}

static const Elf_Shdr *
kestrel_find_section (const struct kestrel_elf * elf,
                    const char * name)
{
  unsigned int i;

  for (i = 0; i != elf->header->e_shnum; i++)
    {
      if (strcmp (elf->section_names + elf->sections[i].sh_name, name) == 0)
        return &elf->sections[i];
    }

  return NULL;
}

static size_t
kestrel_measure_image (const struct kestrel_elf * elf)
{
  const Elf_Phdr * segments = (const Elf_Phdr *) ((const u8 *) elf->header + elf->header->e_phoff);
  size_t end = 0;
  unsigned int i;

  for (i = 0; i != elf->header->e_phnum; i++)
    {
      if (segments[i].p_type == PT_LOAD)
        end = max_t (size_t, end, segments[i].p_vaddr + segments[i].p_memsz);
    }

  return end;
}

static size_t
kestrel_measure_text (const struct kestrel_elf * elf)
{
  const Elf_Phdr * segments = (const Elf_Phdr *) ((const u8 *) elf->header + elf->header->e_phoff);
  unsigned int i;

  for (i = 0; i != elf->header->e_phnum; i++)
    {
      if (segments[i].p_type == PT_LOAD && (segments[i].p_flags & PF_X) != 0)
        return segments[i].p_vaddr + segments[i].p_memsz;
    }

  return 0;
}

static int
kestrel_take_symbol_census (struct kestrel_symbol_census * census)
{
  census->n_symbols = 0;
  census->name_bytes = 0;
  kestrel_kallsyms_on_each_symbol_impl (kestrel_count_symbol, census);

  census->symbols = kvmalloc_array (census->n_symbols, sizeof (struct kestrel_kernel_symbol), GFP_KERNEL);
  census->names = kvmalloc (census->name_bytes, GFP_KERNEL);
  if (census->symbols == NULL || census->names == NULL)
    {
      kestrel_release_symbol_census (census);
      return -ENOMEM;
    }

  census->n_symbols = 0;
  census->name_bytes = 0;
  kestrel_kallsyms_on_each_symbol_impl (kestrel_record_symbol, census);

  return 0;
}

static void
kestrel_release_symbol_census (struct kestrel_symbol_census * census)
{
  kvfree (census->symbols);
  kvfree (census->names);
}

static size_t
kestrel_measure_symbol_table (const struct kestrel_symbol_census * census)
{
  size_t size;
  unsigned int i;

  size = sizeof (u32) + 2 * census->n_symbols * sizeof (u32);
  for (i = 0; i != census->n_symbols; i++)
    size = ALIGN (size, 8) + sizeof (u64) + 2 * sizeof (u8) + sizeof (u16)
        + strlen (census->symbols[i].name) + 1;

  return size;
}

static size_t
kestrel_measure_config (size_t symbol_table_size,
                      unsigned int * offset_size)
{
  struct kestrel_config_writer probe = { NULL, 0 };
  size_t body_size;

  probe.offset = 2 * sizeof (u64) + sizeof (u8);
  kestrel_align_writer (&probe, 8);
  probe.offset += 4;
  kestrel_align_writer (&probe, 8);
  probe.offset += sizeof (u64);
  kestrel_align_writer (&probe, 8);
  kestrel_write_modules (&probe);
  probe.offset += symbol_table_size;
  kestrel_align_writer (&probe, 8);
  kestrel_align_writer (&probe, 8);
  body_size = probe.offset;

  *offset_size = kestrel_framing_offset_size (body_size, 4);

  return body_size + 4 * *offset_size;
}

static void
kestrel_write_modules (struct kestrel_config_writer * writer)
{
  static const char element_strings[] = "kernel\0";
  const size_t name_end = 7, version_end = 8, element_size = 8 + 4 * sizeof (u64) + 2;
  struct kestrel_config_writer element;

  if (writer->data != NULL)
    {
      element.data = writer->data + writer->offset;
      element.offset = 0;

      kestrel_write_bytes (&element, element_strings, sizeof (element_strings));
      kestrel_write_u64 (&element, 0);
      kestrel_write_u64 (&element, kestrel_kernel_size);
      kestrel_write_u64 (&element, 0);
      kestrel_write_u64 (&element, 0);
      kestrel_write_offset (&element, version_end, 1);
      kestrel_write_offset (&element, name_end, 1);
      kestrel_write_offset (&element, element_size, 1);
    }

  writer->offset += element_size + 1;
}

static void
kestrel_write_symbol_table (struct kestrel_symbol_census * census,
                          u8 * table)
{
  u8 * name_index, * address_index;
  size_t offset;
  unsigned int i;

  sort (census->symbols, census->n_symbols, sizeof (struct kestrel_kernel_symbol),
      kestrel_compare_symbol_names, NULL);

  kestrel_store_u32 (table, census->n_symbols);
  name_index = table + sizeof (u32);
  address_index = name_index + census->n_symbols * sizeof (u32);

  offset = sizeof (u32) + 2 * census->n_symbols * sizeof (u32);
  for (i = 0; i != census->n_symbols; i++)
    {
      struct kestrel_kernel_symbol * symbol = &census->symbols[i];
      size_t name_size = strlen (symbol->name) + 1;
      u8 * entry;

      offset = ALIGN (offset, 8);
      entry = table + offset;
      symbol->entry_offset = offset;
      kestrel_store_u32 (name_index + i * sizeof (u32), offset);

      kestrel_store_u64 (entry, symbol->offset);
      entry[8] = KESTREL_SYMBOL_TYPE;
      entry[9] = KESTREL_SYMBOL_SECTION;
      kestrel_store_u16 (entry + 10, 0);
      memcpy (entry + 12, symbol->name, name_size);

      offset += 12 + name_size;
    }

  sort (census->symbols, census->n_symbols, sizeof (struct kestrel_kernel_symbol),
      kestrel_compare_symbol_offsets, NULL);

  for (i = 0; i != census->n_symbols; i++)
    kestrel_store_u32 (address_index + i * sizeof (u32), census->symbols[i].entry_offset);
}

static int
kestrel_compare_symbol_names (const void * a,
                            const void * b)
{
  const struct kestrel_kernel_symbol * x = a;
  const struct kestrel_kernel_symbol * y = b;
  int res;

  res = strcmp (x->name, y->name);
  if (res != 0)
    return res;

  return (x->index > y->index) - (x->index < y->index);
}

static void
kestrel_store_u32 (u8 * destination,
                 u32 value)
{
  __le32 encoded = cpu_to_le32 (value);

  memcpy (destination, &encoded, sizeof (encoded));
}

static void
kestrel_store_u64 (u8 * destination,
                 u64 value)
{
  __le64 encoded = cpu_to_le64 (value);

  memcpy (destination, &encoded, sizeof (encoded));
}

static void
kestrel_store_u16 (u8 * destination,
                 u16 value)
{
  __le16 encoded = cpu_to_le16 (value);

  memcpy (destination, &encoded, sizeof (encoded));
}

static int
kestrel_compare_symbol_offsets (const void * a,
                              const void * b)
{
  const struct kestrel_kernel_symbol * x = a;
  const struct kestrel_kernel_symbol * y = b;

  if (x->offset != y->offset)
    return (x->offset > y->offset) ? 1 : -1;

  return (x->index > y->index) - (x->index < y->index);
}

static unsigned int
kestrel_framing_offset_size (size_t body_size,
                           unsigned int n_offsets)
{
  if (body_size + n_offsets <= U8_MAX)
    return 1;
  if (body_size + 2 * n_offsets <= U16_MAX)
    return 2;
  if (body_size + 4 * n_offsets <= U32_MAX)
    return 4;
  return 8;
}

static void
kestrel_write_u64 (struct kestrel_config_writer * writer,
                 u64 value)
{
  __le64 encoded = cpu_to_le64 (value);

  kestrel_write_bytes (writer, &encoded, sizeof (encoded));
}

static void
kestrel_write_u8 (struct kestrel_config_writer * writer,
                u8 value)
{
  kestrel_write_bytes (writer, &value, sizeof (value));
}

static void
kestrel_align_writer (struct kestrel_config_writer * writer,
                    size_t alignment)
{
  writer->offset = ALIGN (writer->offset, alignment);
}

static void
kestrel_write_bytes (struct kestrel_config_writer * writer,
                   const void * data,
                   size_t size)
{
  memcpy (writer->data + writer->offset, data, size);
  writer->offset += size;
}

static void
kestrel_write_offset (struct kestrel_config_writer * writer,
                    size_t value,
                    unsigned int size)
{
  __le64 encoded = cpu_to_le64 (value);

  kestrel_write_bytes (writer, &encoded, size);
}

static void
kestrel_resolve_kallsyms (void)
{
  kestrel_kallsyms_lookup_name_impl = kestrel_resolve_unexported ("kallsyms_lookup_name");
  kestrel_kallsyms_on_each_symbol_impl = kestrel_resolve_unexported ("kallsyms_on_each_symbol");

  if (kestrel_kallsyms_lookup_name_impl == NULL)
    printk (KERN_WARNING "kestrel: kallsyms_lookup_name unavailable\n");
}

static void
kestrel_resolve_kernel_range (void)
{
  kestrel_kernel_base = kestrel_kallsyms_lookup_name_impl ("_text");
  kestrel_kernel_size = kestrel_kallsyms_lookup_name_impl ("_end") - kestrel_kernel_base;
  kestrel_text_start = kestrel_kallsyms_lookup_name_impl ("_stext");
  kestrel_text_end = kestrel_kallsyms_lookup_name_impl ("_etext");
}

static void
kestrel_resolve_memory_protection (void)
{
  /*
   * GKI trims its export table to the KMI symbol list, which leaves set_memory_*()
   * callable but unexported. Being absent from Module.symvers only stops the module
   * loader from resolving them, so go through kallsyms like everything else here.
   */
  kestrel_set_memory_ro_impl = (void *) kestrel_resolve_kernel_address ("set_memory_ro");
  kestrel_set_memory_rw_impl = (void *) kestrel_resolve_kernel_address ("set_memory_rw");
  kestrel_set_memory_x_impl = (void *) kestrel_resolve_kernel_address ("set_memory_x");
  kestrel_set_memory_nx_impl = (void *) kestrel_resolve_kernel_address ("set_memory_nx");
}

static void
kestrel_resolve_code_allocator (void)
{
#ifdef KESTREL_HAVE_EXECMEM
  KestrelExecmemAllocRwFunc alloc_rw;
  KestrelExecmemFreeFunc free;

  alloc_rw = (KestrelExecmemAllocRwFunc) kestrel_resolve_kernel_address ("execmem_alloc_rw");
  free = (KestrelExecmemFreeFunc) kestrel_resolve_kernel_address ("execmem_free");
  if (alloc_rw == NULL || free == NULL)
    return;

  kestrel_execmem_alloc_rw_impl = alloc_rw;
  kestrel_execmem_free_impl = free;
#endif
}

/*
 * kallsyms_lookup_name() and kallsyms_on_each_symbol() stopped being exported in
 * 5.7. A kprobe registered by symbol name resolves an address without needing an
 * export, which is the standard way back in.
 */
static void *
kestrel_resolve_unexported (const char * name)
{
  struct kprobe kp = { .symbol_name = name };
  void * address;

  if (register_kprobe (&kp) < 0)
    return NULL;
  address = kp.addr;
  unregister_kprobe (&kp);

  return kestrel_unseal_landing_pad (kestrel_rewind_to_function_entry (address));
}

static void *
kestrel_rewind_to_function_entry (void * address)
{
#ifdef HAS_KERNEL_IBT
  u32 * pad = (u32 *) ((u8 *) address - ENDBR_INSN_SIZE);

  if (*pad == gen_endbr () || *pad == gen_endbr_poison ())
    return pad;
#endif

  return address;
}

static void *
kestrel_unseal_landing_pad (void * address)
{
#ifdef HAS_KERNEL_IBT
  unsigned long first_page = (unsigned long) address & PAGE_MASK;
  unsigned int n_pages = ((((unsigned long) address + ENDBR_INSN_SIZE - 1) & PAGE_MASK)
      - first_page) / PAGE_SIZE + 1;
  u8 * alias;

  if (*(u32 *) address != gen_endbr_poison ())
    return address;

  alias = kestrel_kmod_remap_writable (first_page, n_pages);
  if (alias == NULL)
    return address;

  *(u32 *) (alias + ((unsigned long) address - first_page)) = gen_endbr ();

  kestrel_kmod_unmap_writable (alias);
#endif

  return address;
}

static bool
kestrel_is_kernel_text (u64 address)
{
  return address >= kestrel_text_start && address < kestrel_text_end;
}

static void *
kestrel_alloc_code (size_t size)
{
#ifdef KESTREL_HAVE_EXECMEM
  if (kestrel_execmem_alloc_rw_impl != NULL)
    return kestrel_execmem_alloc_rw_impl (EXECMEM_MODULE_TEXT, size);
#endif

  return __vmalloc (size, GFP_KERNEL);
}

static void
kestrel_free_code (void * ptr)
{
#ifdef KESTREL_HAVE_EXECMEM
  if (kestrel_execmem_alloc_rw_impl != NULL)
    {
      kestrel_execmem_free_impl (ptr);
      return;
    }
#endif

  vfree (ptr);
}

static void
kestrel_protect_text (const struct kestrel_agent * agent)
{
  unsigned long start = (unsigned long) agent->base;
  int n_pages = agent->text_size / PAGE_SIZE;

  kestrel_set_memory_ro_impl (start, n_pages);
  kestrel_set_memory_x_impl (start, n_pages);
#ifdef CONFIG_ARM64
  caches_clean_inval_pou (start, start + agent->text_size);
#endif
}

static void
kestrel_unprotect_text (const struct kestrel_agent * agent)
{
  unsigned long start = (unsigned long) agent->base;
  int n_pages = agent->text_size / PAGE_SIZE;

  kestrel_set_memory_nx_impl (start, n_pages);
  kestrel_set_memory_rw_impl (start, n_pages);
}

/*
 * The transport is a character device rather than a socket the agent dials out on:
 * userspace decides when to attach, needs no network namespace to reach us, and the
 * relay on the other side is whatever the operator points at /dev/kestrel. The 4-byte
 * length prefix framing is done by the agent, so this is a plain byte stream.
 */
int
kestrel_kmod_link_open (void)
{
  int res;

  res = kfifo_alloc (&kestrel_to_client, KESTREL_LINK_CAPACITY, GFP_KERNEL);
  if (res != 0)
    return res;

  res = kfifo_alloc (&kestrel_from_client, KESTREL_LINK_CAPACITY, GFP_KERNEL);
  if (res != 0)
    goto free_to_client;

  res = misc_register (&kestrel_dev);
  if (res != 0)
    goto free_from_client;
  kestrel_link_registered = true;

  printk (KERN_INFO "kestrel: listening on /dev/%s\n", kestrel_dev.name);

  return 0;

free_from_client:
  kfifo_free (&kestrel_from_client);
free_to_client:
  kfifo_free (&kestrel_to_client);

  return res;
}

void
kestrel_kmod_link_close (void)
{
  if (!kestrel_link_registered)
    return;
  kestrel_link_registered = false;

  misc_deregister (&kestrel_dev);

  kfifo_free (&kestrel_from_client);
  kfifo_free (&kestrel_to_client);
}

int
kestrel_kmod_link_send (const void * data,
                      size_t size)
{
  unsigned int written;

  /* Nothing is listening yet, or the client cannot keep up: the agent's replies are
   * only meaningful to a client that is still there, so drop them rather than stall
   * the runtime. */
  if (atomic_read (&kestrel_client_count) == 0)
    return -ENOTCONN;

  mutex_lock (&kestrel_link_mutex);
  written = kfifo_in (&kestrel_to_client, data, size);
  mutex_unlock (&kestrel_link_mutex);

  if (written != size)
    return -ENOSPC;

  wake_up_interruptible (&kestrel_readable_wq);

  return 0;
}

long
kestrel_kmod_link_recv (void * data,
                      size_t size)
{
  unsigned int n;

  mutex_lock (&kestrel_link_mutex);
  n = kfifo_out (&kestrel_from_client, data, size);
  mutex_unlock (&kestrel_link_mutex);

  return n;
}

bool
kestrel_kmod_link_pending (void)
{
  return !kfifo_is_empty (&kestrel_from_client);
}

/*
 * A second mapping of the same physical pages, writable regardless of what the
 * primary mapping allows. This is how the agent lands hooks in text that
 * STRICT_KERNEL_RWX has made read-only.
 */
void *
kestrel_kmod_remap_writable (unsigned long first_page,
                           unsigned int n_pages)
{
  struct page ** pages;
  unsigned int i;
  void * mapping;
  struct kestrel_writable_alias * alias;

  pages = kmalloc_array (n_pages, sizeof (struct page *), GFP_KERNEL);
  if (pages == NULL)
    return NULL;
  for (i = 0; i != n_pages; i++)
    pages[i] = kestrel_page_for_virtual (first_page + ((unsigned long) i * PAGE_SIZE));

  mapping = vmap (pages, n_pages, VM_MAP, PAGE_KERNEL);

  kfree (pages);

  if (mapping == NULL)
    return NULL;

  alias = kmalloc (sizeof (struct kestrel_writable_alias), GFP_KERNEL);
  alias->mapping = mapping;
  alias->first_page = first_page;
  alias->n_pages = n_pages;

  mutex_lock (&kestrel_writable_aliases_mutex);
  list_add (&alias->node, &kestrel_writable_aliases);
  mutex_unlock (&kestrel_writable_aliases_mutex);

  return mapping;
}

bool
kestrel_kmod_unmap_writable (void * mapping)
{
  struct kestrel_writable_alias * alias = NULL, * candidate;

  mutex_lock (&kestrel_writable_aliases_mutex);
  list_for_each_entry (candidate, &kestrel_writable_aliases, node)
    {
      if (candidate->mapping == mapping)
        {
          alias = candidate;
          list_del (&alias->node);
          break;
        }
    }
  mutex_unlock (&kestrel_writable_aliases_mutex);

  if (alias == NULL)
    return false;

  vunmap (mapping);

  kestrel_flush_icache_range (alias->first_page, (unsigned long) alias->n_pages * PAGE_SIZE);

  kfree (alias);

  return true;
}

static struct page *
kestrel_page_for_virtual (unsigned long address)
{
  if (kestrel_is_vmalloc_or_module_addr ((void *) address))
    return vmalloc_to_page ((void *) address);

  if (virt_addr_valid ((void *) address))
    return virt_to_page ((void *) address);

  /*
   * Kernel text and rodata live in the image mapping, which is neither the linear
   * map nor vmalloc space. __pa_symbol() is the sanctioned way out of there.
   */
  return pfn_to_page (__phys_to_pfn (__pa_symbol (address)));
}

/* The kernel's own is_vmalloc_or_module_addr() is not exported, and on arm64 the
 * module region sits below the vmalloc range rather than inside it, so testing for
 * vmalloc alone would miss it. */
static bool
kestrel_is_vmalloc_or_module_addr (const void * x)
{
#if defined (CONFIG_MODULES) && defined (MODULES_VADDR)
  unsigned long address = (unsigned long) kasan_reset_tag (x);

  if (address >= MODULES_VADDR && address < MODULES_END)
    return true;
#endif

  return is_vmalloc_addr (x);
}

static void
kestrel_flush_icache_range (unsigned long start,
                          unsigned long size)
{
#ifdef CONFIG_ARM64
  /* flush_icache_range() inlines a reference to __icache_flags, which GKI does not
   * export; these two are what it would have called. */
  caches_clean_inval_pou (start, start + size);
#endif

  kick_all_cpus_sync ();
}

void
kestrel_kmod_exit_worker (void)
{
#if LINUX_VERSION_CODE >= KERNEL_VERSION (5, 17, 0)
  kthread_complete_and_exit (&kestrel_worker_done, 0);
#else
  complete_and_exit (&kestrel_worker_done, 0);
#endif
}

/* One client at a time: the protocol is a single conversation, and two readers
 * would each get half of every frame. */
static int
kestrel_dev_open (struct inode * inode,
                struct file * file)
{
  if (atomic_cmpxchg (&kestrel_client_count, 0, 1) != 0)
    return -EBUSY;

  return nonseekable_open (inode, file);
}

static int
kestrel_dev_release (struct inode * inode,
                   struct file * file)
{
  mutex_lock (&kestrel_link_mutex);
  kfifo_reset (&kestrel_to_client);
  kfifo_reset (&kestrel_from_client);
  mutex_unlock (&kestrel_link_mutex);

  atomic_set (&kestrel_client_count, 0);

  return 0;
}

static ssize_t
kestrel_dev_read (struct file * file,
                char __user * buffer,
                size_t size,
                loff_t * offset)
{
  unsigned int copied;
  int res;

  while (kfifo_is_empty (&kestrel_to_client))
    {
      if ((file->f_flags & O_NONBLOCK) != 0)
        return -EAGAIN;

      if (wait_event_interruptible (kestrel_readable_wq, !kfifo_is_empty (&kestrel_to_client)) != 0)
        return -ERESTARTSYS;
    }

  mutex_lock (&kestrel_link_mutex);
  res = kfifo_to_user (&kestrel_to_client, buffer, size, &copied);
  mutex_unlock (&kestrel_link_mutex);

  return (res != 0) ? res : copied;
}

static ssize_t
kestrel_dev_write (struct file * file,
                 const char __user * buffer,
                 size_t size,
                 loff_t * offset)
{
  unsigned int copied;
  int res;

  mutex_lock (&kestrel_link_mutex);
  res = kfifo_from_user (&kestrel_from_client, buffer, size, &copied);
  mutex_unlock (&kestrel_link_mutex);

  if (res != 0)
    return res;

  kestrel_wake_agent ();

  return copied;
}

static __poll_t
kestrel_dev_poll (struct file * file,
                struct poll_table_struct * wait)
{
  __poll_t events = EPOLLOUT | EPOLLWRNORM;

  poll_wait (file, &kestrel_readable_wq, wait);

  if (!kfifo_is_empty (&kestrel_to_client))
    events |= EPOLLIN | EPOLLRDNORM;

  return events;
}

static int
kestrel_count_symbol (void * data,
                    const char * name,
#if LINUX_VERSION_CODE < KERNEL_VERSION (6, 4, 0)
                    struct module * mod,
#endif
                    unsigned long address)
{
  struct kestrel_symbol_census * census = data;

#if LINUX_VERSION_CODE < KERNEL_VERSION (6, 4, 0)
  if (mod != NULL)
    return 0;
#endif

  census->n_symbols++;
  census->name_bytes += strlen (name) + 1;

  return 0;
}

static int
kestrel_record_symbol (void * data,
                     const char * name,
#if LINUX_VERSION_CODE < KERNEL_VERSION (6, 4, 0)
                     struct module * mod,
#endif
                     unsigned long address)
{
  struct kestrel_symbol_census * census = data;
  struct kestrel_kernel_symbol * symbol;
  size_t name_size = strlen (name) + 1;

#if LINUX_VERSION_CODE < KERNEL_VERSION (6, 4, 0)
  if (mod != NULL)
    return 0;
#endif

  symbol = &census->symbols[census->n_symbols];
  symbol->name = census->names + census->name_bytes;
  symbol->offset = (address >= kestrel_kernel_base) ? address - kestrel_kernel_base : address;
  symbol->index = census->n_symbols;
  memcpy (census->names + census->name_bytes, name, name_size);

  census->n_symbols++;
  census->name_bytes += name_size;

  return 0;
}
