/*
 * Copyright (C) 2015-2026 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 * Copyright (C) 2023 Francesco Tamagni <mrmacete@protonmail.ch>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#include "resinprocess-priv.h"

#include "resin-init.h"
#include "resin/resinqnx.h"
#include "resinqnx-priv.h"

#include <devctl.h>
#include <dlfcn.h>
#include <fcntl.h>
#include <process.h>
#include <sys/elf.h>
#include <sys/neutrino.h>
#include <sys/procfs.h>
#include <ucontext.h>

#define RESIN_PSR_THUMB 0x20
#define RESIN_THREAD_ID_LIMIT 32768
#define RESIN_BRIDGES_PER_PAGE 512
#define RESIN_BRIDGE_SIZE 8
#define RESIN_BRIDGE_THUMB_ENTRY 0
#define RESIN_BRIDGE_ARM_ENTRY 4
#define RESIN_ARM_PC_OFFSET 8

#ifdef HAVE_ARM
typedef struct _ResinInstructionSetBridge ResinInstructionSetBridge;

struct _ResinInstructionSetBridge
{
  guint8 * code;
  guint32 * target;
};
#endif

static void resin_deinit_libc_module (void);

static void resin_store_cpu_context (ResinThreadId thread_id,
    ResinCpuContext * cpu_context, gpointer user_data);
static void resin_enumerate_ranges_of (const gchar * device_path,
    ResinPageProtection prot, ResinFoundRangeFunc func, gpointer user_data);

static void resin_cpu_context_from_qnx (const debug_greg_t * gregs,
    ResinCpuContext * ctx);
static void resin_cpu_context_to_qnx (const ResinCpuContext * ctx,
    debug_greg_t * gregs);

#ifdef HAVE_ARM
static void resin_obtain_instruction_set_bridge (ResinThreadId thread_id,
    ResinInstructionSetBridge * bridge);
static guint8 * resin_make_instruction_set_bridges (void);
static void resin_resolve_bridged_pc (const ResinInstructionSetBridge * bridge,
    ResinCpuContext * ctx);
static void resin_bridge_instruction_set_change (
    const ResinInstructionSetBridge * bridge, guint32 psr, ResinCpuContext * ctx);
static void resin_deinit_instruction_set_bridges (void);
#endif
static gboolean resin_transfer_thread_gregs (ResinThreadId thread_id,
    procfs_greg * gregs, gboolean write_back);
static gboolean resin_collect_thread_details (ResinThreadDetails * details,
    const debug_thread_t * thread, ResinThreadFlags flags, gchar * name_buffer);
static ResinThreadState resin_thread_state_from_system_thread_state (int state);

static ResinModule * resin_libc_module;
#ifdef HAVE_ARM
static guint8 * resin_instruction_set_bridges[
    RESIN_THREAD_ID_LIMIT / RESIN_BRIDGES_PER_PAGE];
static gint resin_instruction_set_bridge_pages = 0;
#endif

ResinModule *
resin_process_get_libc_module (void)
{
  static gsize modules_value = 0;

  if (g_once_init_enter (&modules_value))
  {
    const gchar * symbol_in_libc = "exit";
    gpointer addr_in_libc;

    addr_in_libc = dlsym (RTLD_NEXT, symbol_in_libc);
    g_assert (addr_in_libc != NULL);

    resin_libc_module =
        resin_process_find_module_by_address (RESIN_ADDRESS (addr_in_libc));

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
  gint fd, res G_GNUC_UNUSED;
  procfs_status status;

  fd = open ("/proc/self", O_RDONLY);
  g_assert (fd != -1);

  status.tid = gettid ();
  res = devctl (fd, DCMD_PROC_TIDSTATUS, &status, sizeof (status), NULL);
  g_assert (res == 0);

  close (fd);

  return status.flags != 0;
}

ResinProcessId
resin_process_get_id (void)
{
  return getpid ();
}

ResinThreadId
resin_process_get_current_thread_id (void)
{
  return gettid ();
}

gboolean
resin_process_has_thread (ResinThreadId thread_id)
{
  gboolean found = FALSE;
  gint fd;
  procfs_status status;

  fd = open ("/proc/self", O_RDONLY);
  g_assert (fd != -1);

  status.tid = thread_id;
  if (devctl (fd, DCMD_PROC_TIDSTATUS, &status, sizeof (status), NULL) != EOK)
    goto beach;

  found = status.tid == thread_id;

beach:
  close (fd);

  return found;
}

ResinThreadDetails *
resin_process_find_thread_by_id (ResinThreadId thread_id,
                               ResinThreadFlags flags)
{
  ResinThreadDetails * result = NULL;
  gint fd;
  debug_thread_t thread = { 0, };
  ResinThreadDetails details = { 0, };
  gchar thread_name[_NTO_THREAD_NAME_MAX];

  fd = open ("/proc/self/as", O_RDONLY);
  g_assert (fd != -1);

  thread.tid = thread_id;
  if (devctl (fd, DCMD_PROC_TIDSTATUS, &thread, sizeof (thread), NULL) == 0 &&
      thread.tid == thread_id && thread.state != STATE_DEAD)
  {
    if (resin_collect_thread_details (&details, &thread, flags, thread_name))
      result = resin_thread_details_copy (&details);
  }

  close (fd);

  return result;
}

gboolean
resin_process_modify_thread (ResinThreadId thread_id,
                           ResinModifyThreadFunc func,
                           gpointer user_data,
                           ResinModifyThreadFlags flags)
{
  gboolean success = FALSE;
  gboolean holding = FALSE;
  procfs_greg gregs;
  ResinCpuContext cpu_context;
#ifdef HAVE_ARM
  ResinInstructionSetBridge bridge;

  resin_obtain_instruction_set_bridge (thread_id, &bridge);
#endif

  if (ThreadCtl (_NTO_TCTL_ONE_THREAD_HOLD, GSIZE_TO_POINTER (thread_id)) == -1)
    goto beach;
  holding = TRUE;

  if (!resin_transfer_thread_gregs (thread_id, &gregs, FALSE))
    goto beach;

  resin_cpu_context_from_qnx (&gregs, &cpu_context);
#ifdef HAVE_ARM
  resin_resolve_bridged_pc (&bridge, &cpu_context);
#endif
  func (thread_id, &cpu_context, user_data);
#ifdef HAVE_ARM
  resin_bridge_instruction_set_change (&bridge, gregs.arm.spsr, &cpu_context);
#endif
  resin_cpu_context_to_qnx (&cpu_context, &gregs);

  success = resin_transfer_thread_gregs (thread_id, &gregs, TRUE);

beach:
  if (holding)
    ThreadCtl (_NTO_TCTL_ONE_THREAD_CONT, GSIZE_TO_POINTER (thread_id));

  return success;
}

#ifdef HAVE_ARM

static void
resin_obtain_instruction_set_bridge (ResinThreadId thread_id,
                                   ResinInstructionSetBridge * bridge)
{
  guint8 ** page = &resin_instruction_set_bridges[
      thread_id / RESIN_BRIDGES_PER_PAGE];
  const guint index = thread_id % RESIN_BRIDGES_PER_PAGE;
  guint8 * bridges;

  bridges = g_atomic_pointer_get (page);
  if (bridges == NULL)
  {
    guint8 * fresh = resin_make_instruction_set_bridges ();

    if (g_atomic_pointer_compare_and_exchange (page, NULL, fresh))
    {
      if (g_atomic_int_add (&resin_instruction_set_bridge_pages, 1) == 0)
        _resin_register_destructor (resin_deinit_instruction_set_bridges);
    }
    else
    {
      resin_memory_free (fresh, 2 * resin_query_page_size ());
    }

    bridges = g_atomic_pointer_get (page);
  }

  bridge->code = bridges + (index * RESIN_BRIDGE_SIZE);
  bridge->target = (guint32 *) (bridges + resin_query_page_size ()) + index;
}

static guint8 *
resin_make_instruction_set_bridges (void)
{
  const gsize page_size = resin_query_page_size ();
  guint8 * bridges;
  guint i;

  bridges = resin_memory_allocate (NULL, 2 * page_size, page_size, RESIN_PAGE_RW);

  for (i = 0; i != RESIN_BRIDGES_PER_PAGE; i++)
  {
    guint32 * code = (guint32 *) (bridges + (i * RESIN_BRIDGE_SIZE));
    const gsize distance = (page_size + (i * 4)) -
        ((i * RESIN_BRIDGE_SIZE) + RESIN_BRIDGE_ARM_ENTRY + RESIN_ARM_PC_OFFSET);

    code[0] = GUINT32_TO_LE (0x46c04778); /* bx pc; nop */
    code[1] = GUINT32_TO_LE (0xe59ff000 | distance); /* ldr pc, [pc, #d] */
  }

  resin_mprotect (bridges, page_size, RESIN_PAGE_RX);
  resin_clear_cache (bridges, page_size);

  return bridges;
}

static void
resin_resolve_bridged_pc (const ResinInstructionSetBridge * bridge,
                        ResinCpuContext * ctx)
{
  const gboolean is_thumb = (ctx->cpsr & RESIN_PSR_THUMB) != 0;
  guint32 target;

  if (ctx->pc != GPOINTER_TO_SIZE (bridge->code) +
      (is_thumb ? RESIN_BRIDGE_THUMB_ENTRY : RESIN_BRIDGE_ARM_ENTRY))
  {
    return;
  }

  target = *bridge->target;

  ctx->pc = target & ~1U;
  if ((target & 1) != 0)
    ctx->cpsr |= RESIN_PSR_THUMB;
  else
    ctx->cpsr &= ~RESIN_PSR_THUMB;
}

static void
resin_bridge_instruction_set_change (const ResinInstructionSetBridge * bridge,
                                   guint32 psr,
                                   ResinCpuContext * ctx)
{
  const gboolean is_thumb = (psr & RESIN_PSR_THUMB) != 0;
  const gboolean wants_thumb =
      (ctx->cpsr & RESIN_PSR_THUMB) != 0 || (ctx->pc & 1) != 0;
  const guint32 target = ctx->pc & ~1U;

  ctx->cpsr = (ctx->cpsr & ~RESIN_PSR_THUMB) | (psr & RESIN_PSR_THUMB);

  if (wants_thumb == is_thumb)
  {
    ctx->pc = target;
    return;
  }

  *bridge->target = target | (wants_thumb ? 1 : 0);

  ctx->pc = GPOINTER_TO_SIZE (bridge->code) +
      (is_thumb ? RESIN_BRIDGE_THUMB_ENTRY : RESIN_BRIDGE_ARM_ENTRY);
}

static void
resin_deinit_instruction_set_bridges (void)
{
  guint i;

  for (i = 0; i != G_N_ELEMENTS (resin_instruction_set_bridges); i++)
  {
    guint8 * bridges = resin_instruction_set_bridges[i];

    if (bridges != NULL)
    {
      resin_memory_free (bridges, 2 * resin_query_page_size ());
      resin_instruction_set_bridges[i] = NULL;
    }
  }

  resin_instruction_set_bridge_pages = 0;
}

#endif

static gboolean
resin_transfer_thread_gregs (ResinThreadId thread_id, procfs_greg * gregs,
                           gboolean write_back)
{
  pid_t child;
  int status;

  child = vfork ();
  if (child == -1)
    return FALSE;

  if (child == 0)
  {
    gchar as_path[PATH_MAX];
    int fd, res G_GNUC_UNUSED;

    sprintf (as_path, "/proc/%d/as", getppid ());

    fd = open (as_path, O_RDWR);
    g_assert (fd != -1);

    res = devctl (fd, DCMD_PROC_CURTHREAD, &thread_id, sizeof (thread_id),
        NULL);
    g_assert (res == 0);

    if (write_back)
      res = devctl (fd, DCMD_PROC_SETGREG, gregs, sizeof (*gregs), NULL);
    else
      res = devctl (fd, DCMD_PROC_GETGREG, gregs, sizeof (*gregs), NULL);
    g_assert (res == 0);

    close (fd);
    _exit (0);
  }

  waitpid (child, &status, 0);

  return TRUE;
}

void
_resin_process_enumerate_threads (ResinFoundThreadFunc func,
                                gpointer user_data,
                                ResinThreadFlags flags)
{
  gint fd, res G_GNUC_UNUSED;
  debug_process_t info;
  debug_thread_t thread;
  gboolean carry_on;

  fd = open ("/proc/self/as", O_RDONLY);
  g_assert (fd != -1);

  res = devctl (fd, DCMD_PROC_INFO, &info, sizeof (info), NULL);
  g_assert (res == 0);

  for (thread.tid = 1, carry_on = TRUE;
      carry_on && devctl (fd, DCMD_PROC_TIDSTATUS, &thread, sizeof (thread),
        NULL) == 0;
      thread.tid++)
  {
    ResinThreadDetails details = { 0, };
    gchar thread_name[_NTO_THREAD_NAME_MAX];

    if (thread.state == STATE_DEAD)
      continue;

    if (resin_collect_thread_details (&details, &thread, flags, thread_name))
      carry_on = func (&details, user_data);
  }

  close (fd);
}

static gboolean
resin_collect_thread_details (ResinThreadDetails * details,
                            const debug_thread_t * thread,
                            ResinThreadFlags flags,
                            gchar * name_buffer)
{
  details->id = thread->tid;

  if ((flags & RESIN_THREAD_FLAGS_NAME) != 0)
  {
    if (pthread_getname_np (thread->tid, name_buffer,
          _NTO_THREAD_NAME_MAX) == 0 && name_buffer[0] != '\0')
    {
      details->name = name_buffer;
      details->flags |= RESIN_THREAD_FLAGS_NAME;
    }
  }

  if ((flags & RESIN_THREAD_FLAGS_STATE) != 0)
  {
    details->state = resin_thread_state_from_system_thread_state (thread->state);
    details->flags |= RESIN_THREAD_FLAGS_STATE;
  }

  if ((flags & RESIN_THREAD_FLAGS_CPU_CONTEXT) != 0)
  {
    if (!resin_process_modify_thread (details->id, resin_store_cpu_context,
          &details->cpu_context, RESIN_MODIFY_THREAD_FLAGS_ABORT_SAFELY))
      return FALSE;
    details->flags |= RESIN_THREAD_FLAGS_CPU_CONTEXT;
  }

  return TRUE;
}

static void
resin_store_cpu_context (ResinThreadId thread_id,
                       ResinCpuContext * cpu_context,
                       gpointer user_data)
{
  memcpy (user_data, cpu_context, sizeof (ResinCpuContext));
}

gboolean
_resin_process_collect_main_module (ResinModule * module,
                                  gpointer user_data)
{
  ResinModule ** out = user_data;

  *out = g_object_ref (module);

  return FALSE;
}

void
resin_qnx_enumerate_ranges (pid_t pid,
                          ResinPageProtection prot,
                          ResinFoundRangeFunc func,
                          gpointer user_data)
{
  gchar * as_path = g_strdup_printf ("/proc/%d/as", pid);
  resin_enumerate_ranges_of (as_path, prot, func, user_data);
  g_free (as_path);
}

void
_resin_process_enumerate_ranges (ResinPageProtection prot,
                               ResinFoundRangeFunc func,
                               gpointer user_data)
{
  resin_enumerate_ranges_of ("/proc/self/as", prot, func, user_data);
}

static void
resin_enumerate_ranges_of (const gchar * device_path,
                         ResinPageProtection prot,
                         ResinFoundRangeFunc func,
                         gpointer user_data)
{
  gint fd, res G_GNUC_UNUSED;
  gboolean carry_on = TRUE;
  gint mapinfo_count;
  procfs_mapinfo * mapinfo_entries;
  gsize mapinfo_size;
  procfs_debuginfo * debuginfo;
  const gsize debuginfo_size = sizeof (procfs_debuginfo) + 0x100;
  gint i;

  fd = open (device_path, O_RDONLY);
  if (fd == -1)
    return;

  res = devctl (fd, DCMD_PROC_PAGEDATA, 0, 0, &mapinfo_count);
  g_assert (res == 0);
  mapinfo_size = mapinfo_count * sizeof (procfs_mapinfo);
  mapinfo_entries = g_malloc (mapinfo_size);

  debuginfo = g_malloc (debuginfo_size);

  res = devctl (fd, DCMD_PROC_PAGEDATA, mapinfo_entries, mapinfo_size,
      &mapinfo_count);
  g_assert (res == 0);

  for (i = 0; carry_on && i != mapinfo_count; i++)
  {
    const procfs_mapinfo * mapinfo = &mapinfo_entries[i];
    ResinRangeDetails details;
    ResinMemoryRange range;
    ResinFileMapping file;
    gchar * path = NULL;

    details.range = &range;
    details.protection = _resin_page_protection_from_posix (mapinfo->flags);

    range.base_address = mapinfo->vaddr;
    range.size = mapinfo->size;

    debuginfo->vaddr = mapinfo->vaddr;
    res = devctl (fd, DCMD_PROC_MAPDEBUG, debuginfo, debuginfo_size, NULL);
    g_assert (res == 0);
    if (strcmp (debuginfo->path, "/dev/zero") != 0)
    {
      if (debuginfo->path[0] != '/')
      {
        path = g_strconcat ("/", debuginfo->path, NULL);
        file.path = path;
      }
      else
      {
        file.path = debuginfo->path;
      }

      file.offset = mapinfo->offset;
      file.size = mapinfo->size;

      details.file = &file;
    }
    else
    {
      details.file = NULL;
    }

    if ((details.protection & prot) == prot)
    {
      carry_on = func (&details, user_data);
    }

    g_free (path);
  }

  g_free (debuginfo);
  g_free (mapinfo_entries);

  close (fd);
}

void
resin_process_enumerate_malloc_ranges (ResinFoundMallocRangeFunc func,
                                     gpointer user_data)
{
  /* Not implemented */
}

guint
resin_thread_try_get_ranges (ResinMemoryRange * ranges,
                           guint max_length)
{
  /* Not implemented */
  return 0;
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
  if (ThreadCtl (_NTO_TCTL_ONE_THREAD_HOLD, GSIZE_TO_POINTER (thread_id)) == -1)
    goto failure;

  return TRUE;

failure:
  {
    g_set_error (error, RESIN_ERROR, RESIN_ERROR_FAILED, "%s", g_strerror (errno));
    return FALSE;
  }
}

gboolean
resin_thread_resume (ResinThreadId thread_id,
                   GError ** error)
{
  if (ThreadCtl (_NTO_TCTL_ONE_THREAD_CONT, GSIZE_TO_POINTER (thread_id)) == -1)
    goto failure;

  return TRUE;

failure:
  {
    g_set_error (error, RESIN_ERROR, RESIN_ERROR_FAILED, "%s", g_strerror (errno));
    return FALSE;
  }
}

gboolean
resin_thread_set_hardware_breakpoint (ResinThreadId thread_id,
                                    guint breakpoint_id,
                                    ResinAddress address,
                                    GError ** error)
{
  g_set_error (error, RESIN_ERROR, RESIN_ERROR_NOT_SUPPORTED,
      "Hardware breakpoints are not yet supported on this platform");
  return FALSE;
}

gboolean
resin_thread_unset_hardware_breakpoint (ResinThreadId thread_id,
                                      guint breakpoint_id,
                                      GError ** error)
{
  g_set_error (error, RESIN_ERROR, RESIN_ERROR_NOT_SUPPORTED,
      "Hardware breakpoints are not yet supported on this platform");
  return FALSE;
}

gboolean
resin_thread_set_hardware_watchpoint (ResinThreadId thread_id,
                                    guint watchpoint_id,
                                    ResinAddress address,
                                    gsize size,
                                    ResinWatchConditions wc,
                                    GError ** error)
{
  g_set_error (error, RESIN_ERROR, RESIN_ERROR_NOT_SUPPORTED,
      "Hardware watchpoints are not yet supported on this platform");
  return FALSE;
}

gboolean
resin_thread_unset_hardware_watchpoint (ResinThreadId thread_id,
                                      guint watchpoint_id,
                                      GError ** error)
{
  g_set_error (error, RESIN_ERROR, RESIN_ERROR_NOT_SUPPORTED,
      "Hardware watchpoints are not yet supported on this platform");
  return FALSE;
}

ResinCpuType
resin_qnx_cpu_type_from_file (const gchar * path,
                            GError ** error)
{
  ResinCpuType result = -1;
  FILE * file;
  guint8 ei_data;
  guint16 e_machine;

  file = fopen (path, "rb");
  if (file == NULL)
    goto beach;

  if (fseek (file, EI_DATA, SEEK_SET) != 0)
    goto beach;
  if (fread (&ei_data, sizeof (ei_data), 1, file) != 1)
    goto beach;

  if (fseek (file, 0x12, SEEK_SET) != 0)
    goto beach;
  if (fread (&e_machine, sizeof (e_machine), 1, file) != 1)
    goto beach;

  if (ei_data == ELFDATA2LSB)
    e_machine = GUINT16_FROM_LE (e_machine);
  else if (ei_data == ELFDATA2MSB)
    e_machine = GUINT16_FROM_BE (e_machine);
  else
    goto unsupported_ei_data;

  switch (e_machine)
  {
    case 0x0003:
      result = RESIN_CPU_IA32;
      break;
    case 0x003e:
      result = RESIN_CPU_AMD64;
      break;
    case 0x0028:
      result = RESIN_CPU_ARM;
      break;
    case 0x00b7:
      result = RESIN_CPU_ARM64;
      break;
    case 0x0008:
      result = RESIN_CPU_MIPS;
      break;
    default:
      goto unsupported_executable;
  }

  goto beach;

unsupported_ei_data:
  {
    g_set_error (error, RESIN_ERROR, RESIN_ERROR_NOT_SUPPORTED,
        "Unsupported ELF EI_DATA");
    goto beach;
  }
unsupported_executable:
  {
    g_set_error (error, RESIN_ERROR, RESIN_ERROR_NOT_SUPPORTED,
        "Unsupported executable");
    goto beach;
  }
beach:
  {
    if (file != NULL)
      fclose (file);

    return result;
  }
}

ResinCpuType
resin_qnx_cpu_type_from_pid (pid_t pid,
                           GError ** error)
{
  ResinCpuType result = -1;
  gchar * auxv_path;
  guint8 * auxv;
  gsize auxv_size, i;

  auxv_path = g_strdup_printf ("/proc/%d/auxv", pid);

  auxv = NULL;
  if (!g_file_get_contents (auxv_path, (gchar **) &auxv, &auxv_size, NULL))
    goto not_found;

#ifdef HAVE_I386
  result = RESIN_CPU_AMD64;
#else
  result = RESIN_CPU_ARM64;
#endif

  for (i = 0; i < auxv_size; i += 16)
  {
    if (auxv[4] != 0 || auxv[5] != 0 ||
        auxv[6] != 0 || auxv[7] != 0)
    {
#ifdef HAVE_I386
      result = RESIN_CPU_IA32;
#else
      result = RESIN_CPU_ARM;
#endif
      break;
    }
  }

  goto beach;

not_found:
  {
    g_set_error (error, RESIN_ERROR, RESIN_ERROR_NOT_FOUND, "Process not found");
    goto beach;
  }
beach:
  {
    g_free (auxv_path);

    return result;
  }
}

gchar *
resin_qnx_query_program_path_for_self (GError ** error)
{
  gchar path[PATH_MAX];

  if (_cmdname (path) == NULL)
  {
    g_set_error (error, RESIN_ERROR, RESIN_ERROR_FAILED, "%s", g_strerror (errno));
    return NULL;
  }

  return g_canonicalize_filename (path, "/");
}

static void
resin_cpu_context_from_qnx (const debug_greg_t * gregs,
                          ResinCpuContext * ctx)
{
#if defined (HAVE_I386)
  const X86_CPU_REGISTERS * regs = &gregs->x86;

  ctx->eip = regs->eip;

  ctx->edi = regs->edi;
  ctx->esi = regs->esi;
  ctx->ebp = regs->ebp;
  ctx->esp = regs->esp;
  ctx->ebx = regs->ebx;
  ctx->edx = regs->edx;
  ctx->ecx = regs->ecx;
  ctx->eax = regs->eax;

  ctx->xmm = NULL;
#elif defined (HAVE_ARM)
  const ARM_CPU_REGISTERS * regs = &gregs->arm;

  ctx->pc = regs->gpr[ARM_REG_R15];
  ctx->sp = regs->gpr[ARM_REG_R13];
  ctx->cpsr = regs->spsr;

  ctx->r8 = regs->gpr[ARM_REG_R8];
  ctx->r9 = regs->gpr[ARM_REG_R9];
  ctx->r10 = regs->gpr[ARM_REG_R10];
  ctx->r11 = regs->gpr[ARM_REG_R11];
  ctx->r12 = regs->gpr[ARM_REG_R12];

  memset (ctx->v, 0, sizeof (ctx->v));

  memcpy (ctx->r, regs->gpr, sizeof (ctx->r));
  ctx->lr = regs->gpr[ARM_REG_R14];
#else
# error Fix this for other architectures
#endif
}

static void
resin_cpu_context_to_qnx (const ResinCpuContext * ctx,
                        debug_greg_t * gregs)
{
#if defined (HAVE_I386)
  X86_CPU_REGISTERS * regs = &gregs->x86;

  regs->eip = ctx->eip;

  regs->edi = ctx->edi;
  regs->esi = ctx->esi;
  regs->ebp = ctx->ebp;
  regs->esp = ctx->esp;
  regs->ebx = ctx->ebx;
  regs->edx = ctx->edx;
  regs->ecx = ctx->ecx;
  regs->eax = ctx->eax;
#elif defined (HAVE_ARM)
  ARM_CPU_REGISTERS * regs = &gregs->arm;

  regs->gpr[ARM_REG_R15] = ctx->pc;
  regs->gpr[ARM_REG_R13] = ctx->sp;
  regs->spsr = ctx->cpsr;

  regs->gpr[ARM_REG_R8] = ctx->r8;
  regs->gpr[ARM_REG_R9] = ctx->r9;
  regs->gpr[ARM_REG_R10] = ctx->r10;
  regs->gpr[ARM_REG_R11] = ctx->r11;
  regs->gpr[ARM_REG_R12] = ctx->r12;

  memcpy (regs->gpr, ctx->r, sizeof (ctx->r));
  regs->gpr[ARM_REG_R14] = ctx->lr;
#else
# error Fix this for other architectures
#endif
}

static ResinThreadState
resin_thread_state_from_system_thread_state (gint state)
{
  switch (state)
  {
    case STATE_RUNNING:
      return RESIN_THREAD_RUNNING;
    case STATE_CONDVAR:
    case STATE_INTR:
    case STATE_JOIN:
    case STATE_MUTEX:
    case STATE_NET_REPLY:
    case STATE_NET_SEND:
    case STATE_READY:
    case STATE_RECEIVE:
    case STATE_REPLY:
    case STATE_NANOSLEEP:
    case STATE_SEM:
    case STATE_SEND:
    case STATE_SIGSUSPEND:
    case STATE_SIGWAITINFO:
    case STATE_STACK:
    case STATE_WAITCTX:
    case STATE_WAITPAGE:
    case STATE_WAITTHREAD:
      return RESIN_THREAD_WAITING;
    case STATE_STOPPED:
      return RESIN_THREAD_STOPPED;
    case STATE_DEAD:
      return RESIN_THREAD_HALTED;
    default:
      g_assert_not_reached ();
      break;
  }
}

void
resin_qnx_parse_ucontext (const ucontext_t * uc,
                        ResinCpuContext * ctx)
{
#if defined (HAVE_I386) && GLIB_SIZEOF_VOID_P == 4
  const X86_CPU_REGISTERS * cpu = &uc->uc_mcontext.cpu;

  ctx->eip = cpu->eip;

  ctx->edi = cpu->edi;
  ctx->esi = cpu->esi;
  ctx->ebp = cpu->ebp;
  ctx->esp = cpu->esp;
  ctx->ebx = cpu->ebx;
  ctx->edx = cpu->edx;
  ctx->ecx = cpu->ecx;
  ctx->eax = cpu->eax;

  ctx->xmm = NULL;
#elif defined (HAVE_ARM)
  const ARM_CPU_REGISTERS * cpu = &uc->uc_mcontext.cpu;
  guint i;

  ctx->pc = cpu->gpr[ARM_REG_PC];
  ctx->sp = cpu->gpr[ARM_REG_SP];
  ctx->cpsr = cpu->spsr;

  ctx->r8 = cpu->gpr[ARM_REG_R8];
  ctx->r9 = cpu->gpr[ARM_REG_R9];
  ctx->r10 = cpu->gpr[ARM_REG_R10];
  ctx->r11 = cpu->gpr[ARM_REG_R11];
  ctx->r12 = cpu->gpr[ARM_REG_R12];

  memset (ctx->v, 0, sizeof (ctx->v));

  for (i = 0; i != G_N_ELEMENTS (ctx->r); i++)
    ctx->r[i] = cpu->gpr[i];
  ctx->lr = cpu->gpr[ARM_REG_LR];
#else
# error FIXME
#endif
}

void
resin_qnx_unparse_ucontext (const ResinCpuContext * ctx,
                          ucontext_t * uc)
{
#if defined (HAVE_I386) && GLIB_SIZEOF_VOID_P == 4
  X86_CPU_REGISTERS * cpu = &uc->uc_mcontext.cpu;

  cpu->eip = ctx->eip;

  cpu->edi = ctx->edi;
  cpu->esi = ctx->esi;
  cpu->ebp = ctx->ebp;
  cpu->esp = ctx->esp;
  cpu->ebx = ctx->ebx;
  cpu->edx = ctx->edx;
  cpu->ecx = ctx->ecx;
  cpu->eax = ctx->eax;
#elif defined (HAVE_ARM)
  ARM_CPU_REGISTERS * cpu = &uc->uc_mcontext.cpu;
  guint i;

  cpu->gpr[ARM_REG_PC] = ctx->pc;
  cpu->gpr[ARM_REG_SP] = ctx->sp;
  cpu->spsr = ctx->cpsr;
  if (ctx->pc & 1)
    cpu->spsr |= RESIN_PSR_THUMB;
  else
    cpu->spsr &= ~RESIN_PSR_THUMB;

  cpu->gpr[ARM_REG_R8] = ctx->r8;
  cpu->gpr[ARM_REG_R9] = ctx->r9;
  cpu->gpr[ARM_REG_R10] = ctx->r10;
  cpu->gpr[ARM_REG_R11] = ctx->r11;
  cpu->gpr[ARM_REG_R12] = ctx->r12;

  for (i = 0; i != G_N_ELEMENTS (ctx->r); i++)
    cpu->gpr[i] = ctx->r[i];
  cpu->gpr[ARM_REG_LR] = ctx->lr;
#else
# error FIXME
#endif
}

