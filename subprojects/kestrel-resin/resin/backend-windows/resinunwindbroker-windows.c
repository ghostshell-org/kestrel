/*
 * Copyright (C) 2026 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#include "resinunwindbroker-priv.h"

#include "resininterceptor.h"
#include "resin/resinwindows.h"

#include <capstone.h>

#define RESIN_VIRTUAL_UNWIND_CONTEXT_ARG_INDEX 4

typedef BOOL (WINAPI * ResinIsWow64Process2Func) (HANDLE process,
    USHORT * process_machine, USHORT * native_machine);

static gboolean resin_process_is_emulated (void);
static void resin_unwind_broker_on_virtual_unwind_enter (
    ResinInvocationContext * ic, gpointer user_data);
static void resin_unwind_broker_on_virtual_unwind_leave (
    ResinInvocationContext * ic, gpointer user_data);
static gpointer resin_find_virtual_unwind_impl (void);
static ResinAddress resin_unwind_broker_translate_pc (ResinAddress code_address);
static gpointer resin_find_last_direct_call_target (gconstpointer function);
static gboolean resin_call_is_direct (const cs_insn * insn);
static gpointer resin_get_call_target (const cs_insn * insn);

static ResinInterceptor * resin_unwind_ntdll_interceptor = NULL;
static ResinInvocationListener * resin_virtual_unwind_listener = NULL;

void
_resin_unwind_broker_backend_activate (ResinInterceptor * interceptor)
{
  if (resin_process_is_emulated ())
    return;

  resin_unwind_ntdll_interceptor = interceptor;
  resin_virtual_unwind_listener = resin_make_call_listener (
      resin_unwind_broker_on_virtual_unwind_enter,
      resin_unwind_broker_on_virtual_unwind_leave, NULL, NULL);

  if (resin_interceptor_attach (resin_unwind_ntdll_interceptor,
      resin_find_virtual_unwind_impl (), resin_virtual_unwind_listener, NULL) !=
      RESIN_ATTACH_OK)
  {
    g_clear_object (&resin_virtual_unwind_listener);
    resin_unwind_ntdll_interceptor = NULL;
  }
}

void
_resin_unwind_broker_backend_deactivate (void)
{
  if (resin_unwind_ntdll_interceptor == NULL)
    return;

  resin_interceptor_detach (resin_unwind_ntdll_interceptor,
      resin_virtual_unwind_listener);

  g_clear_object (&resin_virtual_unwind_listener);
  resin_unwind_ntdll_interceptor = NULL;
}

static gboolean
resin_process_is_emulated (void)
{
#ifdef HAVE_I386
  ResinIsWow64Process2Func is_wow64_process2;
  USHORT process_machine, native_machine;

  is_wow64_process2 = (ResinIsWow64Process2Func) GetProcAddress (
      GetModuleHandleW (L"kernel32.dll"), "IsWow64Process2");
  if (is_wow64_process2 == NULL)
    return FALSE;

  is_wow64_process2 (GetCurrentProcess (), &process_machine, &native_machine);

  return native_machine != IMAGE_FILE_MACHINE_AMD64;
#else
  return FALSE;
#endif
}

static void
resin_unwind_broker_on_virtual_unwind_enter (ResinInvocationContext * ic,
                                           gpointer user_data)
{
  PCONTEXT * context = RESIN_IC_GET_INVOCATION_DATA (ic, PCONTEXT);

  *context = resin_invocation_context_get_nth_argument (ic,
      RESIN_VIRTUAL_UNWIND_CONTEXT_ARG_INDEX);
}

static void
resin_unwind_broker_on_virtual_unwind_leave (ResinInvocationContext * ic,
                                           gpointer user_data)
{
  CONTEXT * context = *RESIN_IC_GET_INVOCATION_DATA (ic, PCONTEXT);
  ResinAddress real_pc;

#ifdef HAVE_ARM64
  real_pc = resin_unwind_broker_translate_pc (context->Pc);
  if (real_pc != 0)
    context->Pc = real_pc;
#else
  real_pc = resin_unwind_broker_translate_pc (context->Rip);
  if (real_pc != 0)
    context->Rip = real_pc;
#endif
}

static gpointer
resin_find_virtual_unwind_impl (void)
{
  gpointer virtual_unwind, impl;

  virtual_unwind = GetProcAddress (GetModuleHandleW (L"ntdll.dll"),
      "RtlVirtualUnwind");

  impl = resin_find_last_direct_call_target (virtual_unwind);

  return (impl != NULL) ? impl : virtual_unwind;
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
resin_find_last_direct_call_target (gconstpointer function)
{
  gpointer target = NULL;
  csh capstone;
  cs_insn * insn;
  const uint8_t * code;
  size_t size;
  uint64_t address;

  resin_cs_arch_register_native ();
  cs_open (RESIN_DEFAULT_CS_ARCH, RESIN_DEFAULT_CS_MODE, &capstone);
  cs_option (capstone, CS_OPT_DETAIL, CS_OPT_ON);
  insn = cs_malloc (capstone);

  code = function;
  size = 1024;
  address = RESIN_ADDRESS (function);

  while (cs_disasm_iter (capstone, &code, &size, &address, insn) &&
      !cs_insn_group (capstone, insn, CS_GRP_RET))
  {
    if (cs_insn_group (capstone, insn, CS_GRP_CALL) &&
        resin_call_is_direct (insn))
      target = resin_get_call_target (insn);
  }

  cs_free (insn, 1);
  cs_close (&capstone);

  return target;
}

static gboolean
resin_call_is_direct (const cs_insn * insn)
{
#ifdef HAVE_ARM64
  return insn->detail->arm64.operands[0].type == ARM64_OP_IMM;
#else
  return insn->detail->x86.operands[0].type == X86_OP_IMM;
#endif
}

static gpointer
resin_get_call_target (const cs_insn * insn)
{
#ifdef HAVE_ARM64
  return GSIZE_TO_POINTER (insn->detail->arm64.operands[0].imm);
#else
  return GSIZE_TO_POINTER (insn->detail->x86.operands[0].imm);
#endif
}
