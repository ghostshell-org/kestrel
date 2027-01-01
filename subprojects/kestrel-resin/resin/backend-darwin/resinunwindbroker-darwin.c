/*
 * Copyright (C) 2024-2025 Francesco Tamagni <mrmacete@protonmail.ch>
 * Copyright (C) 2024-2026 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#include "resinunwindbroker-priv.h"

#include "resincodesegment.h"
#include "resininterceptor.h"
#include "resinprocess.h"

#include <capstone.h>
#include <resin/resindarwin.h>
#include <resin/resinmemory.h>
#include <ptrauth.h>

#define RESIN_MH_MAGIC_64 0xfeedfacf
#define RESIN_LIBDYLD_PATH "/usr/lib/system/libdyld.dylib"
#define RESIN_LIBUNWIND_PATH "/usr/lib/system/libunwind.dylib"
#define RESIN_UNWIND_CURSOR_VTABLE_OFFSET_SET_INFO 0x68
#define RESIN_UNWIND_CURSOR_VTABLE_OFFSET_GET_REG 0x18
#define RESIN_FP_TO_SP(fp) ((fp) + 0x10)
#ifdef HAVE_ARM64
# define RESIN_UNWIND_CURSOR_unwindInfoMissing 0x268
# define RESIN_UNWAARCH64_X29 29
# define RESIN_STRIP_MASK 0x0000007fffffffffULL
#else
# define RESIN_UNWIND_CURSOR_unwindInfoMissing 0x100
# define RESIN_UNWX86_64_RBP 6
#endif

#if __has_feature (ptrauth_calls)
# define RESIN_RESIGN_PTR(x) \
    GSIZE_TO_POINTER ( \
        resin_sign_code_address (resin_strip_code_address (RESIN_ADDRESS (x))))
#else
# define RESIN_RESIGN_PTR(x) (x)
#endif

typedef struct _ResinDyldUnwindSections ResinDyldUnwindSections;
typedef struct _ResinLibunwindHook ResinLibunwindHook;
typedef int (* ResinDyldFindUnwindSectionsFunc) (void * addr, void * info);

struct _ResinDyldUnwindSections
{
  const void * mh;
  const void * dwarf_section;
  uintptr_t dwarf_section_length;
  const void * compact_unwind_section;
  uintptr_t compact_unwind_section_length;
};

struct _ResinLibunwindHook
{
  gpointer vtable;
  gssize shift;
  gpointer * set_info_slot;
  gpointer set_info_original;
  void (* set_info) (gpointer cursor, gint is_return_address);
  gpointer (* get_reg) (gpointer cursor, gint reg);
  ResinInterceptor * interceptor;
};

static ResinDyldFindUnwindSectionsFunc resin_unwind_dyld_find_sections_original;
static ResinInterceptor * resin_unwind_libdyld_interceptor = NULL;
static ResinLibunwindHook * resin_unwind_libunwind_hook = NULL;

static gboolean resin_unwind_broker_can_generate_code (void);
static int resin_unwind_broker_replacement_dyld_find_unwind_sections (
    void * addr, void * info);
static void resin_unwind_broker_install_libunwind_hook (
    ResinInterceptor * interceptor);
static void resin_unwind_broker_uninstall_libunwind_hook (void);
static void resin_unwind_broker_replacement_set_info (gpointer cursor,
    gint is_return_address);
static ResinAddress resin_unwind_broker_translate_pc (ResinAddress code_address);
static gpointer resin_unwind_broker_find_libunwind_vtable (void);
static gboolean resin_unwind_broker_compute_vtable_shift (gpointer vtable,
    gssize * shift);
#ifdef HAVE_ARM64
static gboolean resin_unwind_broker_find_bss_range (
    const ResinSectionDetails * details, ResinMemoryRange * range);
#else
static gboolean resin_unwind_broker_is_empty_function (ResinAddress address);
static gboolean resin_unwind_broker_has_first_match (ResinAddress address,
    gsize size, gboolean * matches);
#endif

void
_resin_unwind_broker_backend_activate (ResinInterceptor * interceptor)
{
  ResinModule * libdyld;
  ResinAddress export;

  if (!resin_unwind_broker_can_generate_code ())
    return;

  libdyld = resin_process_find_module_by_name (RESIN_LIBDYLD_PATH);
  g_assert (libdyld != NULL);

  export = resin_module_find_export_by_name (libdyld,
      "_dyld_find_unwind_sections");
  g_assert (export != 0);

  g_object_unref (libdyld);

  resin_unwind_dyld_find_sections_original =
      (ResinDyldFindUnwindSectionsFunc) GSIZE_TO_POINTER (export);

  resin_unwind_libdyld_interceptor = interceptor;
  resin_interceptor_replace (resin_unwind_libdyld_interceptor,
      resin_unwind_dyld_find_sections_original,
      resin_unwind_broker_replacement_dyld_find_unwind_sections, NULL, NULL);

  resin_unwind_broker_install_libunwind_hook (interceptor);
}

void
_resin_unwind_broker_backend_deactivate (void)
{
  resin_unwind_broker_uninstall_libunwind_hook ();

  if (resin_unwind_libdyld_interceptor != NULL)
  {
    resin_interceptor_revert (resin_unwind_libdyld_interceptor,
        resin_unwind_dyld_find_sections_original);
    resin_unwind_libdyld_interceptor = NULL;
    resin_unwind_dyld_find_sections_original = NULL;
  }
}

static gboolean
resin_unwind_broker_can_generate_code (void)
{
  if (resin_query_is_rwx_supported ())
    return TRUE;

  if (resin_code_segment_is_supported ())
    return TRUE;

  if (!resin_memory_can_remap_writable ())
    return TRUE;

  return resin_process_is_debugger_attached ();
}

static int
resin_unwind_broker_replacement_dyld_find_unwind_sections (void * addr,
                                                         void * info)
{
  ResinAddress address;

  address = RESIN_ADDRESS (addr);
#ifdef HAVE_ARM64
  address &= 0x7ffffffffULL;
#endif

  if (_resin_unwind_broker_dispatch_sections (address, info))
    return 1;

  return resin_unwind_dyld_find_sections_original (addr, info);
}

static void
resin_unwind_broker_install_libunwind_hook (ResinInterceptor * interceptor)
{
#if GLIB_SIZEOF_VOID_P == 8
  ResinLibunwindHook * hook;
  gpointer * set_info_slot;
  gpointer get_reg_impl;

  if (resin_unwind_libunwind_hook != NULL)
    return;

  hook = g_slice_new0 (ResinLibunwindHook);

  hook->vtable = resin_unwind_broker_find_libunwind_vtable ();
  if (hook->vtable == NULL)
    goto unsupported_version;

  if (!resin_unwind_broker_compute_vtable_shift (hook->vtable, &hook->shift))
    goto unsupported_version;

  set_info_slot = (gpointer *) (RESIN_ADDRESS (hook->vtable) +
      RESIN_UNWIND_CURSOR_VTABLE_OFFSET_SET_INFO + hook->shift);
  get_reg_impl = *(gpointer *) (RESIN_ADDRESS (hook->vtable) +
      RESIN_UNWIND_CURSOR_VTABLE_OFFSET_GET_REG + hook->shift);

  hook->set_info_slot = set_info_slot;
  hook->set_info_original = *set_info_slot;
  hook->set_info = RESIN_RESIGN_PTR (hook->set_info_original);
  hook->get_reg = RESIN_RESIGN_PTR (get_reg_impl);

  hook->interceptor = interceptor;

  if (resin_interceptor_replace (hook->interceptor, hook->set_info_original,
        resin_unwind_broker_replacement_set_info, NULL, NULL) != RESIN_REPLACE_OK)
    goto unsupported_version;

  resin_unwind_libunwind_hook = hook;
  return;

unsupported_version:
  g_slice_free (ResinLibunwindHook, hook);
#endif
}

static void
resin_unwind_broker_uninstall_libunwind_hook (void)
{
  ResinLibunwindHook * hook = resin_unwind_libunwind_hook;

  if (hook == NULL)
    return;
  resin_unwind_libunwind_hook = NULL;

  resin_interceptor_revert (hook->interceptor, hook->set_info_original);
  g_slice_free (ResinLibunwindHook, hook);
}

static void
resin_unwind_broker_replacement_set_info (gpointer self,
                                        gint is_return_address)
{
  ResinLibunwindHook * hook = resin_unwind_libunwind_hook;
  ResinAddress fp, stored_pc, translated;
  gpointer * stored_pc_slot;
  gboolean missing_info;
#if defined (HAVE_ARM64) && !__has_feature (ptrauth_calls)
  gboolean was_signed = FALSE;
#endif

  if (hook == NULL)
    return;

  hook->set_info (self, is_return_address);

#ifdef HAVE_ARM64
  fp = RESIN_ADDRESS (hook->get_reg (self, RESIN_UNWAARCH64_X29));
#else
  fp = RESIN_ADDRESS (hook->get_reg (self, RESIN_UNWX86_64_RBP));
#endif
  if (fp == 0 || fp == -1)
    return;

  missing_info = *((guint8 *) self + RESIN_UNWIND_CURSOR_unwindInfoMissing);
  if (missing_info)
    return;

  stored_pc_slot = GSIZE_TO_POINTER (fp + GLIB_SIZEOF_VOID_P);
  stored_pc = RESIN_ADDRESS (*stored_pc_slot);
#if __has_feature (ptrauth_calls)
  stored_pc = resin_strip_code_address (stored_pc);
#elif defined (HAVE_ARM64)
  was_signed = (stored_pc & ~RESIN_STRIP_MASK) != 0ULL;
  if (was_signed)
    stored_pc &= RESIN_STRIP_MASK;
#endif

  translated = resin_unwind_broker_translate_pc (stored_pc);
  if (translated == 0)
    return;

#if __has_feature (ptrauth_calls)
  *stored_pc_slot = ptrauth_sign_unauthenticated (
      ptrauth_strip (GSIZE_TO_POINTER (translated), ptrauth_key_asia),
      ptrauth_key_asib, RESIN_FP_TO_SP (fp));
#elif defined (HAVE_ARM64)
  if (was_signed)
  {
    ResinAddress resigned;

    asm volatile (
        "mov x17, %1\n\t"
        "mov x16, %2\n\t"
        ".byte 0x5f, 0x21, 0x03, 0xd5\n\t" /* pacib1716 */
        "mov %0, x17\n\t"
        : "=r" (resigned)
        : "r" (translated & RESIN_STRIP_MASK),
          "r" (RESIN_FP_TO_SP (fp))
        : "x16", "x17"
    );

    *stored_pc_slot = GSIZE_TO_POINTER (resigned);
  }
  else
  {
    *stored_pc_slot = GSIZE_TO_POINTER (translated);
  }
#else
  *stored_pc_slot = GSIZE_TO_POINTER (translated);
#endif
}

static ResinAddress
resin_unwind_broker_translate_pc (ResinAddress code_address)
{
  gpointer translated;
  ResinAddress result;

  translated = resin_invocation_stack_translate (
      resin_interceptor_get_current_stack (), GSIZE_TO_POINTER (code_address));
  if (translated != GSIZE_TO_POINTER (code_address))
    return RESIN_ADDRESS (translated);

  result = _resin_unwind_broker_dispatch_translate (code_address);
  if (result == code_address)
    return 0;

  return result;
}

static gpointer
resin_unwind_broker_find_libunwind_vtable (void)
{
  ResinAddress result = 0;
  ResinModule * libunwind;
  ResinAddress export;
  uint64_t address;
  G_GNUC_UNUSED cs_err err;
  csh capstone;
  cs_insn * insn = NULL;
  const uint8_t * code;
  size_t size;
  const size_t max_size = 2048;

  libunwind = resin_process_find_module_by_name (RESIN_LIBUNWIND_PATH);
  if (libunwind == NULL)
    goto beach;

  export = resin_module_find_export_by_name (libunwind, "unw_init_local");
  if (export == 0)
    export = resin_module_find_export_by_name (libunwind,
        "_Unwind_RaiseException");
  if (export == 0)
    goto beach;
  export = resin_strip_code_address (export);
  address = export;

#ifdef HAVE_ARM64
  cs_arch_register_arm64 ();
  err = cs_open (CS_ARCH_ARM64, CS_MODE_LITTLE_ENDIAN, &capstone);
#else
  cs_arch_register_x86 ();
  err = cs_open (CS_ARCH_X86, CS_MODE_64, &capstone);
#endif
  g_assert (err == CS_ERR_OK);

  err = cs_option (capstone, CS_OPT_DETAIL, CS_OPT_ON);
  g_assert (err == CS_ERR_OK);

  insn = cs_malloc (capstone);
  code = GSIZE_TO_POINTER (export);
  size = max_size;

#ifdef HAVE_ARM64
  {
    ResinAddress last_adrp;
    guint last_adrp_reg;
    ResinMemoryRange bss_range;

    bss_range.base_address = 0;
    resin_module_enumerate_sections (libunwind,
        (ResinFoundSectionFunc) resin_unwind_broker_find_bss_range, &bss_range);

    while (cs_disasm_iter (capstone, &code, &size, &address, insn))
    {
      if (insn->id == ARM64_INS_RET || insn->id == ARM64_INS_RETAA ||
          insn->id == ARM64_INS_RETAB)
        break;
      if (insn->id == ARM64_INS_ADRP)
      {
        if (result != 0)
          break;
        last_adrp = (ResinAddress) insn->detail->arm64.operands[1].imm;
        last_adrp_reg = insn->detail->arm64.operands[0].reg;
      }
      else if (insn->id == ARM64_INS_ADD &&
          insn->detail->arm64.operands[0].reg == last_adrp_reg)
      {
        ResinAddress candidate;
        gboolean is_bss;

        candidate = last_adrp +
            (ResinAddress) insn->detail->arm64.operands[2].imm;

        is_bss = bss_range.base_address != 0 &&
            bss_range.base_address <= candidate &&
            candidate < bss_range.base_address + bss_range.size;
        if (!is_bss)
        {
          if (result == 0)
          {
            result = candidate;
            last_adrp = candidate;
          }
          else
          {
            result = candidate;
            break;
          }
        }
      }
      else if (result != 0)
      {
        break;
      }
    }
  }
#else
  while (cs_disasm_iter (capstone, &code, &size, &address, insn))
  {
    if (insn->id == X86_INS_RET)
      break;
    if (insn->id == X86_INS_LEA)
    {
      const cs_x86_op * op = &insn->detail->x86.operands[1];
      if (op->type == X86_OP_MEM && op->mem.base == X86_REG_RIP)
      {
        result = address + op->mem.disp * op->mem.scale;
        break;
      }
    }
  }
#endif

  if (insn != NULL)
    cs_free (insn, 1);
  cs_close (&capstone);

beach:
  g_clear_object (&libunwind);

  return GSIZE_TO_POINTER (result);
}

#ifdef HAVE_ARM64

static gboolean
resin_unwind_broker_find_bss_range (const ResinSectionDetails * details,
                                  ResinMemoryRange * range)
{
  if (strcmp (details->name, "__bss") == 0)
  {
    range->base_address = details->address;
    range->size = details->size;
    return FALSE;
  }

  return TRUE;
}

static gboolean
resin_unwind_broker_compute_vtable_shift (gpointer vtable,
                                        gssize * shift)
{
  gboolean result = FALSE;
  G_GNUC_UNUSED cs_err err;
  csh capstone;
  cs_insn * insn = NULL;
  const uint8_t * code;
  uint64_t address;
  size_t size = 4;

  cs_arch_register_arm64 ();
  err = cs_open (CS_ARCH_ARM64, CS_MODE_LITTLE_ENDIAN, &capstone);
  g_assert (err == CS_ERR_OK);

  insn = cs_malloc (capstone);
  code = resin_strip_code_pointer (*(gpointer *) vtable);
  address = GPOINTER_TO_SIZE (code);

  if (cs_disasm_iter (capstone, &code, &size, &address, insn))
  {
    if (insn->id == ARM64_INS_RET || insn->id == ARM64_INS_RETAA ||
        insn->id == ARM64_INS_RETAB)
      *shift = 0;
    else
      *shift = -2 * GLIB_SIZEOF_VOID_P;

    result = TRUE;
  }

  if (insn != NULL)
    cs_free (insn, 1);
  cs_close (&capstone);

  return result;
}

#else

static gboolean
resin_unwind_broker_compute_vtable_shift (gpointer vtable,
                                        gssize * shift)
{
  ResinAddress cursor = GPOINTER_TO_SIZE (vtable);
  ResinAddress error = cursor + 16 * GLIB_SIZEOF_VOID_P;

  while (cursor < error && *(gpointer *) GSIZE_TO_POINTER (cursor) == NULL)
    cursor += GLIB_SIZEOF_VOID_P;
  if (cursor == error)
    return FALSE;

  if (resin_unwind_broker_is_empty_function (
        RESIN_ADDRESS (*(gpointer *) GSIZE_TO_POINTER (cursor))) &&
      resin_unwind_broker_is_empty_function (
        RESIN_ADDRESS (*(gpointer *) GSIZE_TO_POINTER (
            cursor + GLIB_SIZEOF_VOID_P))))
  {
    *shift = cursor - GPOINTER_TO_SIZE (vtable);
  }
  else
  {
    *shift = cursor - GPOINTER_TO_SIZE (vtable) - 2 * GLIB_SIZEOF_VOID_P;
  }

  return TRUE;
}

static gboolean
resin_unwind_broker_is_empty_function (ResinAddress address)
{
  gboolean matches = FALSE;
  ResinMemoryRange range;
  ResinMatchPattern * pattern;

  range.base_address = address;
  range.size = 6;

  pattern = resin_match_pattern_new_from_string ("55 48 89 e5 5d c3");

  resin_memory_scan (&range, pattern,
      (ResinMemoryScanMatchFunc) resin_unwind_broker_has_first_match, &matches);

  resin_match_pattern_unref (pattern);

  return matches;
}

static gboolean
resin_unwind_broker_has_first_match (ResinAddress address,
                                   gsize size,
                                   gboolean * matches)
{
  *matches = TRUE;
  return FALSE;
}

#endif
