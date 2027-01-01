/*
 * Copyright (C) 2008-2026 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 * Copyright (C) 2026 Jiska Classen <jclassen@seemoo.tu-darmstadt.de>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#include "lowlevelhelpers.h"

#include "resinmemory.h"
#ifdef HAVE_I386
# include "resinx86writer.h"
#endif
#ifdef HAVE_ARM
# include "resinarmwriter.h"
# include "resinthumbwriter.h"
#endif
#ifdef HAVE_ARM64
# include "resinarm64writer.h"
#endif

#ifdef HAVE_WINDOWS
#define VC_EXTRALEAN
#include <windows.h>
#else
#include <unistd.h>
#include <stdlib.h>
#include <sys/mman.h>
#endif
#include <string.h>

typedef struct _ResinEmitTestClobberRegsContext ResinEmitTestClobberRegsContext;
typedef struct _ResinEmitTestClobberFlagsContext ResinEmitTestClobberFlagsContext;

struct _ResinEmitTestClobberRegsContext
{
  ClobberTestFunc target_func;
  ResinAddress start_address;
};

struct _ResinEmitTestClobberFlagsContext
{
  ClobberTestFunc target_func;
  ResinAddress start_address;
};

ClobberTestFunc clobber_test_functions[3] = { NULL, };
static guint8 * clobber_test_invoker;

typedef void (* InvokeWithCpuContextFunc) (const ResinCpuContext * input,
    ResinCpuContext * output);
typedef void (* InvokeWithCpuFlagsFunc) (gsize * flags_input,
    gsize * flags_output);

static void resin_emit_clobber_test_functions (gpointer mem, gpointer user_data);
static void resin_emit_test_clobber_regs_function (gpointer mem,
    ResinEmitTestClobberRegsContext * ctx);
static void resin_emit_test_clobber_flags_function (gpointer mem,
    ResinEmitTestClobberFlagsContext * ctx);

void
lowlevel_helpers_init (void)
{
  gsize page_size;
  guint8 * code;

  g_assert_null (clobber_test_functions[0]);

  page_size = resin_query_page_size ();

  code = resin_memory_allocate (NULL, 2 * page_size, page_size, RESIN_PAGE_RW);
  clobber_test_invoker = code + page_size;

  clobber_test_functions[0] = RESIN_POINTER_TO_FUNCPTR (ClobberTestFunc,
      resin_sign_code_pointer (code));
  resin_memory_patch_code (clobber_test_functions[0], 64,
      resin_emit_clobber_test_functions, NULL);
}

void
lowlevel_helpers_deinit (void)
{
  g_assert_nonnull (clobber_test_functions[0]);

  resin_memory_free (
      resin_strip_code_pointer (RESIN_FUNCPTR_TO_POINTER (
          clobber_test_functions[0])),
      2 * resin_query_page_size ());
  clobber_test_functions[0] = NULL;
  clobber_test_functions[1] = NULL;
  clobber_test_invoker = NULL;
}

static void
resin_emit_clobber_test_functions (gpointer mem,
                                 gpointer user_data)
{
#if defined (HAVE_I386)
  ResinX86Writer cw;

  resin_x86_writer_init (&cw, mem);
  cw.pc = resin_strip_code_address (RESIN_ADDRESS (clobber_test_functions[0]));

  resin_x86_writer_put_nop (&cw);
  resin_x86_writer_put_nop (&cw);
  resin_x86_writer_put_nop (&cw);
  resin_x86_writer_put_nop (&cw);
  resin_x86_writer_put_nop (&cw);
  resin_x86_writer_put_ret (&cw);

  resin_x86_writer_clear (&cw);
#elif defined (HAVE_ARM)
  ResinArmWriter aw;
  ResinThumbWriter tw;

  resin_arm_writer_init (&aw, mem);
  aw.pc = resin_strip_code_address (RESIN_ADDRESS (clobber_test_functions[0]));

  resin_arm_writer_put_nop (&aw);
  resin_arm_writer_put_nop (&aw);
  resin_arm_writer_put_nop (&aw);
  resin_arm_writer_put_ret (&aw);

  resin_arm_writer_flush (&aw);

  clobber_test_functions[1] = RESIN_POINTER_TO_FUNCPTR (ClobberTestFunc,
      (guint8 *) clobber_test_functions[0] + resin_arm_writer_offset (&aw) + 1);

  resin_thumb_writer_init (&tw, (guint16 *) aw.code);
  tw.pc = aw.pc;

  resin_thumb_writer_put_nop (&tw);
  resin_thumb_writer_put_nop (&tw);
  resin_thumb_writer_put_nop (&tw);
  resin_thumb_writer_put_bx_reg (&tw, ARM_REG_LR);

  resin_thumb_writer_clear (&tw);
  resin_arm_writer_clear (&aw);
#elif defined (HAVE_ARM64)
  ResinArm64Writer cw;

  resin_arm64_writer_init (&cw, mem);
  cw.pc = resin_strip_code_address (RESIN_ADDRESS (clobber_test_functions[0]));

  resin_arm64_writer_put_nop (&cw);
  resin_arm64_writer_put_nop (&cw);
  resin_arm64_writer_put_nop (&cw);
  resin_arm64_writer_put_ret (&cw);

  resin_arm64_writer_clear (&cw);
#endif
}

void
fill_cpu_context_with_magic_values (ResinCpuContext * ctx)
{
#if defined (HAVE_I386) && GLIB_SIZEOF_VOID_P == 4
  ctx->eip = 0;

  ctx->edi = 0x1234a001;
  ctx->esi = 0x12340b02;
  ctx->ebp = 0x123400c3;
  ctx->esp = 0;
  ctx->ebx = 0x12340d04;
  ctx->edx = 0x1234e005;
  ctx->ecx = 0x12340f06;
  ctx->eax = 0x12340107;
#elif defined (HAVE_I386) && GLIB_SIZEOF_VOID_P == 8
  ctx->rip = 0;

  ctx->r15 = G_GUINT64_CONSTANT (0x8765abcd1234a001);
  ctx->r14 = G_GUINT64_CONSTANT (0x8765abcd12340b02);
  ctx->r13 = G_GUINT64_CONSTANT (0x8765abcd123400c3);
  ctx->r12 = G_GUINT64_CONSTANT (0x8765abcd12340d04);
  ctx->r11 = G_GUINT64_CONSTANT (0x8765abcd1234e005);
  ctx->r10 = G_GUINT64_CONSTANT (0x8765abcd12340f06);
  ctx->r9  = G_GUINT64_CONSTANT (0x8765abcd12340107);
  ctx->r8  = G_GUINT64_CONSTANT (0x8765abcd12340108);

  ctx->rdi = G_GUINT64_CONSTANT (0x876543211234a001);
  ctx->rsi = G_GUINT64_CONSTANT (0x8765432112340b02);
  ctx->rbp = G_GUINT64_CONSTANT (0x87654321123400c3);
  ctx->rsp = 0;
  ctx->rbx = G_GUINT64_CONSTANT (0x8765432112340d04);
  ctx->rdx = G_GUINT64_CONSTANT (0x876543211234e005);
  ctx->rcx = G_GUINT64_CONSTANT (0x8765432112340f06);
  ctx->rax = G_GUINT64_CONSTANT (0x8765432112340107);
#elif defined (HAVE_ARM)
  guint i;

  ctx->pc = 0;
  ctx->sp = 0;
  ctx->cpsr = 0;

  ctx->r8 = 0x123400c3;
  ctx->r9 = 0x12340d04;
  ctx->r10 = 0x1234e005;
  ctx->r11 = 0x12340f06;
  ctx->r12 = 0x12340107;

  for (i = 0; i != G_N_ELEMENTS (ctx->v); i++)
  {
    ctx->v[i].d[0] = (gdouble) ((2 * i) + 1);
    ctx->v[i].d[1] = (gdouble) ((2 * i) + 2);
  }

  ctx->r[0] = 0x12340908;
  ctx->r[1] = 0x12340809;
  ctx->r[2] = 0x1234070a;
  ctx->r[3] = 0x1234060b;
  ctx->r[4] = 0x1234050c;
  ctx->r[5] = 0x1234040d;
  ctx->r[6] = 0x1234030e;
  ctx->r[7] = 0x1234020f;
  ctx->lr = 0;
#elif defined (HAVE_ARM64)
  guint i;

  ctx->pc = 0;
  ctx->sp = 0;
  ctx->nzcv = 0;

  for (i = 0; i != G_N_ELEMENTS (ctx->x); i++)
  {
    if (i == 18)
    {
      /* X18 is typically reserved and should not be modified */
      ctx->x[i] = 0;
      continue;
    }
    ctx->x[i] = G_GUINT64_CONSTANT (0x8765abcd1234a001) + i;
  }
  ctx->fp = G_GUINT64_CONSTANT (0x8765abcd12340b02);
  ctx->lr = 0;

  for (i = 0; i != G_N_ELEMENTS (ctx->v); i++)
  {
    guint j;

    for (j = 0; j != sizeof (ResinArm64VectorReg); j++)
    {
      ctx->v[i].q[j] = 1 + (i * sizeof (ResinArm64VectorReg)) + j;
    }
  }
#endif
}

void
assert_cpu_contexts_are_equal (const ResinCpuContext * input,
                               const ResinCpuContext * output)
{
#define RESIN_CHECK(r) \
    g_assert_cmphex (output->r, ==, input->r)

#if defined (HAVE_I386) && GLIB_SIZEOF_VOID_P == 4
  RESIN_CHECK (edi);
  RESIN_CHECK (esi);
  RESIN_CHECK (ebp);
  RESIN_CHECK (ebx);
  RESIN_CHECK (edx);
  RESIN_CHECK (ecx);
  RESIN_CHECK (eax);
#elif defined (HAVE_I386) && GLIB_SIZEOF_VOID_P == 8
  RESIN_CHECK (rdi);
  RESIN_CHECK (rsi);
  RESIN_CHECK (rbp);
  RESIN_CHECK (rbx);
  RESIN_CHECK (rdx);
  RESIN_CHECK (rcx);
  RESIN_CHECK (rax);

  RESIN_CHECK (r15);
  RESIN_CHECK (r14);
  RESIN_CHECK (r13);
  RESIN_CHECK (r12);
  RESIN_CHECK (r11);
  RESIN_CHECK (r10);
  RESIN_CHECK (r9);
  RESIN_CHECK (r8);
#elif defined (HAVE_ARM)
  ResinCpuFeatures cpu_features;

  RESIN_CHECK (r8);
  RESIN_CHECK (r9);
  RESIN_CHECK (r10);
  RESIN_CHECK (r11);
  RESIN_CHECK (r12);

  cpu_features = resin_query_cpu_features ();

# define RESIN_CHECK_VECTOR_REG(i) \
    RESIN_CHECK (v[i].d[0]); \
    RESIN_CHECK (v[i].d[1])

  if ((cpu_features & RESIN_CPU_VFP2) != 0)
  {
    RESIN_CHECK_VECTOR_REG (0);
    RESIN_CHECK_VECTOR_REG (1);
    RESIN_CHECK_VECTOR_REG (2);
    RESIN_CHECK_VECTOR_REG (3);
    RESIN_CHECK_VECTOR_REG (4);
    RESIN_CHECK_VECTOR_REG (5);
    RESIN_CHECK_VECTOR_REG (6);
    RESIN_CHECK_VECTOR_REG (7);

    if ((cpu_features & RESIN_CPU_VFPD32) != 0)
    {
      RESIN_CHECK_VECTOR_REG (8);
      RESIN_CHECK_VECTOR_REG (9);
      RESIN_CHECK_VECTOR_REG (10);
      RESIN_CHECK_VECTOR_REG (11);
      RESIN_CHECK_VECTOR_REG (12);
      RESIN_CHECK_VECTOR_REG (13);
      RESIN_CHECK_VECTOR_REG (14);
      RESIN_CHECK_VECTOR_REG (15);
    }
  }

# undef RESIN_CHECK_VECTOR_REG

  RESIN_CHECK (r[0]);
  RESIN_CHECK (r[1]);
  RESIN_CHECK (r[2]);
  RESIN_CHECK (r[3]);
  RESIN_CHECK (r[4]);
  RESIN_CHECK (r[5]);
  RESIN_CHECK (r[6]);
  RESIN_CHECK (r[7]);
#elif defined (HAVE_ARM64)
  RESIN_CHECK (x[0]);
  RESIN_CHECK (x[1]);
  RESIN_CHECK (x[2]);
  RESIN_CHECK (x[3]);
  RESIN_CHECK (x[4]);
  RESIN_CHECK (x[5]);
  RESIN_CHECK (x[6]);
  RESIN_CHECK (x[7]);
  RESIN_CHECK (x[8]);
  RESIN_CHECK (x[9]);
  RESIN_CHECK (x[10]);
  RESIN_CHECK (x[11]);
  RESIN_CHECK (x[12]);
  RESIN_CHECK (x[13]);
  RESIN_CHECK (x[14]);
  RESIN_CHECK (x[15]);
  /* TODO: RESIN_CHECK (x[16]); */
  /* TODO: RESIN_CHECK (x[17]); */
  RESIN_CHECK (x[19]);
  RESIN_CHECK (x[20]);
  RESIN_CHECK (x[21]);
  RESIN_CHECK (x[22]);
  RESIN_CHECK (x[23]);
  RESIN_CHECK (x[24]);
  RESIN_CHECK (x[25]);
  RESIN_CHECK (x[26]);
  RESIN_CHECK (x[27]);
  RESIN_CHECK (x[28]);
  RESIN_CHECK (fp);

# define RESIN_CHECK_VECTOR_REG(i) \
    g_assert_cmpmem (output->v[i].q, sizeof (ResinArm64VectorReg), \
        input->v[i].q, sizeof (ResinArm64VectorReg))

  RESIN_CHECK_VECTOR_REG (0);
  RESIN_CHECK_VECTOR_REG (1);
  RESIN_CHECK_VECTOR_REG (2);
  RESIN_CHECK_VECTOR_REG (3);
  RESIN_CHECK_VECTOR_REG (4);
  RESIN_CHECK_VECTOR_REG (5);
  RESIN_CHECK_VECTOR_REG (6);
  RESIN_CHECK_VECTOR_REG (7);
  RESIN_CHECK_VECTOR_REG (8);
  RESIN_CHECK_VECTOR_REG (9);
  RESIN_CHECK_VECTOR_REG (10);
  RESIN_CHECK_VECTOR_REG (11);
  RESIN_CHECK_VECTOR_REG (12);
  RESIN_CHECK_VECTOR_REG (13);
  RESIN_CHECK_VECTOR_REG (14);
  RESIN_CHECK_VECTOR_REG (15);
  RESIN_CHECK_VECTOR_REG (16);
  RESIN_CHECK_VECTOR_REG (17);
  RESIN_CHECK_VECTOR_REG (18);
  RESIN_CHECK_VECTOR_REG (19);
  RESIN_CHECK_VECTOR_REG (20);
  RESIN_CHECK_VECTOR_REG (21);
  RESIN_CHECK_VECTOR_REG (22);
  RESIN_CHECK_VECTOR_REG (23);
  RESIN_CHECK_VECTOR_REG (24);
  RESIN_CHECK_VECTOR_REG (25);
  RESIN_CHECK_VECTOR_REG (26);
  RESIN_CHECK_VECTOR_REG (27);
  RESIN_CHECK_VECTOR_REG (28);
  RESIN_CHECK_VECTOR_REG (29);
  RESIN_CHECK_VECTOR_REG (30);
  RESIN_CHECK_VECTOR_REG (31);

# undef RESIN_CHECK_VECTOR_REG
#endif

#undef RESIN_CHECK
}

void
invoke_clobber_test_function_with_cpu_context (ClobberTestFunc target_func,
                                               const ResinCpuContext * input,
                                               ResinCpuContext * output)
{
  guint8 * code = clobber_test_invoker;
  ResinEmitTestClobberRegsContext ctx;
  InvokeWithCpuContextFunc func;

  ctx.target_func = target_func;
  ctx.start_address = RESIN_ADDRESS (code);

  resin_memory_patch_code (code, 1024,
      (ResinMemoryPatchApplyFunc) resin_emit_test_clobber_regs_function,
      &ctx);

  func = RESIN_POINTER_TO_FUNCPTR (InvokeWithCpuContextFunc,
      resin_sign_code_pointer (code));
  func (input, output);
}

static void
resin_emit_test_clobber_regs_function (gpointer mem,
                                     ResinEmitTestClobberRegsContext * ctx)
{
#if defined (HAVE_I386)
  ResinX86Writer cw;
  gint align_correction = 0;

# if GLIB_SIZEOF_VOID_P == 4
  align_correction = 8;
# endif

  resin_x86_writer_init (&cw, mem);
  cw.pc = ctx->start_address;

  resin_x86_writer_put_pushax (&cw);

  resin_x86_writer_put_push_reg (&cw, RESIN_X86_XAX); /* Placeholder for xip */

# if GLIB_SIZEOF_VOID_P == 4
  /* Load first argument */
  resin_x86_writer_put_mov_reg_reg_offset_ptr (&cw, RESIN_X86_ECX,
      RESIN_X86_ESP, RESIN_CPU_CONTEXT_OFFSET_XAX + sizeof (gpointer) + 4);

  resin_x86_writer_put_mov_reg_reg_offset_ptr (&cw, RESIN_X86_EAX,
      RESIN_X86_ECX, G_STRUCT_OFFSET (ResinCpuContext, eax));
  /* Leave RESIN_X86_ECX for last */
  resin_x86_writer_put_mov_reg_reg_offset_ptr (&cw, RESIN_X86_EDX,
      RESIN_X86_ECX, G_STRUCT_OFFSET (ResinCpuContext, edx));
  resin_x86_writer_put_mov_reg_reg_offset_ptr (&cw, RESIN_X86_EBX,
      RESIN_X86_ECX, G_STRUCT_OFFSET (ResinCpuContext, ebx));
  resin_x86_writer_put_mov_reg_reg_offset_ptr (&cw, RESIN_X86_EBP,
      RESIN_X86_ECX, G_STRUCT_OFFSET (ResinCpuContext, ebp));
  resin_x86_writer_put_mov_reg_reg_offset_ptr (&cw, RESIN_X86_ESI,
      RESIN_X86_ECX, G_STRUCT_OFFSET (ResinCpuContext, esi));
  resin_x86_writer_put_mov_reg_reg_offset_ptr (&cw, RESIN_X86_EDI,
      RESIN_X86_ECX, G_STRUCT_OFFSET (ResinCpuContext, edi));

  resin_x86_writer_put_mov_reg_reg_offset_ptr (&cw, RESIN_X86_ECX,
      RESIN_X86_ECX, G_STRUCT_OFFSET (ResinCpuContext, ecx));
# else
  if (cw.target_abi == RESIN_ABI_UNIX)
    resin_x86_writer_put_mov_reg_reg (&cw, RESIN_X86_RCX, RESIN_X86_RDI);

  resin_x86_writer_put_mov_reg_reg_offset_ptr (&cw, RESIN_X86_RAX,
      RESIN_X86_RCX, G_STRUCT_OFFSET (ResinCpuContext, rax));
  /* Leave RESIN_X86_RCX for last */
  resin_x86_writer_put_mov_reg_reg_offset_ptr (&cw, RESIN_X86_RDX,
      RESIN_X86_RCX, G_STRUCT_OFFSET (ResinCpuContext, rdx));
  resin_x86_writer_put_mov_reg_reg_offset_ptr (&cw, RESIN_X86_RBX,
      RESIN_X86_RCX, G_STRUCT_OFFSET (ResinCpuContext, rbx));
  resin_x86_writer_put_mov_reg_reg_offset_ptr (&cw, RESIN_X86_RBP,
      RESIN_X86_RCX, G_STRUCT_OFFSET (ResinCpuContext, rbp));
  resin_x86_writer_put_mov_reg_reg_offset_ptr (&cw, RESIN_X86_RSI,
      RESIN_X86_RCX, G_STRUCT_OFFSET (ResinCpuContext, rsi));
  resin_x86_writer_put_mov_reg_reg_offset_ptr (&cw, RESIN_X86_RDI,
      RESIN_X86_RCX, G_STRUCT_OFFSET (ResinCpuContext, rdi));

  resin_x86_writer_put_mov_reg_reg_offset_ptr (&cw, RESIN_X86_R8,
      RESIN_X86_RCX, G_STRUCT_OFFSET (ResinCpuContext, r8));
  resin_x86_writer_put_mov_reg_reg_offset_ptr (&cw, RESIN_X86_R9,
      RESIN_X86_RCX, G_STRUCT_OFFSET (ResinCpuContext, r9));
  resin_x86_writer_put_mov_reg_reg_offset_ptr (&cw, RESIN_X86_R10,
      RESIN_X86_RCX, G_STRUCT_OFFSET (ResinCpuContext, r10));
  resin_x86_writer_put_mov_reg_reg_offset_ptr (&cw, RESIN_X86_R11,
      RESIN_X86_RCX, G_STRUCT_OFFSET (ResinCpuContext, r11));
  resin_x86_writer_put_mov_reg_reg_offset_ptr (&cw, RESIN_X86_R12,
      RESIN_X86_RCX, G_STRUCT_OFFSET (ResinCpuContext, r12));
  resin_x86_writer_put_mov_reg_reg_offset_ptr (&cw, RESIN_X86_R13,
      RESIN_X86_RCX, G_STRUCT_OFFSET (ResinCpuContext, r13));
  resin_x86_writer_put_mov_reg_reg_offset_ptr (&cw, RESIN_X86_R14,
      RESIN_X86_RCX, G_STRUCT_OFFSET (ResinCpuContext, r14));
  resin_x86_writer_put_mov_reg_reg_offset_ptr (&cw, RESIN_X86_R15,
      RESIN_X86_RCX, G_STRUCT_OFFSET (ResinCpuContext, r15));

  resin_x86_writer_put_mov_reg_reg_offset_ptr (&cw, RESIN_X86_RCX,
      RESIN_X86_RCX, G_STRUCT_OFFSET (ResinCpuContext, rcx));
# endif

  if (align_correction != 0)
  {
    resin_x86_writer_put_lea_reg_reg_offset (&cw, RESIN_X86_XSP,
        RESIN_X86_XSP, -align_correction);
  }

  resin_x86_writer_put_call_address (&cw, RESIN_ADDRESS (ctx->target_func));

  if (align_correction != 0)
  {
    resin_x86_writer_put_lea_reg_reg_offset (&cw, RESIN_X86_XSP,
        RESIN_X86_XSP, align_correction);
  }

  resin_x86_writer_put_push_reg (&cw, RESIN_X86_XCX);

# if GLIB_SIZEOF_VOID_P == 4
  /* Load second argument */
  resin_x86_writer_put_mov_reg_reg_offset_ptr (&cw, RESIN_X86_ECX,
      RESIN_X86_ESP, 4 + RESIN_CPU_CONTEXT_OFFSET_XAX + sizeof (gpointer) + 8);

  resin_x86_writer_put_mov_reg_offset_ptr_reg (&cw,
      RESIN_X86_ECX, G_STRUCT_OFFSET (ResinCpuContext, eax),
      RESIN_X86_EAX);
  /* Leave RESIN_X86_ECX for last */
  resin_x86_writer_put_mov_reg_offset_ptr_reg (&cw,
      RESIN_X86_ECX, G_STRUCT_OFFSET (ResinCpuContext, edx),
      RESIN_X86_EDX);
  resin_x86_writer_put_mov_reg_offset_ptr_reg (&cw,
      RESIN_X86_ECX, G_STRUCT_OFFSET (ResinCpuContext, ebx),
      RESIN_X86_EBX);
  resin_x86_writer_put_mov_reg_offset_ptr_reg (&cw,
      RESIN_X86_ECX, G_STRUCT_OFFSET (ResinCpuContext, ebp),
      RESIN_X86_EBP);
  resin_x86_writer_put_mov_reg_offset_ptr_reg (&cw,
      RESIN_X86_ECX, G_STRUCT_OFFSET (ResinCpuContext, esi),
      RESIN_X86_ESI);
  resin_x86_writer_put_mov_reg_offset_ptr_reg (&cw,
      RESIN_X86_ECX, G_STRUCT_OFFSET (ResinCpuContext, edi),
      RESIN_X86_EDI);

  resin_x86_writer_put_pop_reg (&cw, RESIN_X86_EDX);
  resin_x86_writer_put_mov_reg_offset_ptr_reg (&cw,
      RESIN_X86_ECX, G_STRUCT_OFFSET (ResinCpuContext, ecx),
      RESIN_X86_EDX);
# else
  if (cw.target_abi == RESIN_ABI_UNIX)
  {
    resin_x86_writer_put_mov_reg_reg_offset_ptr (&cw, RESIN_X86_RCX,
        RESIN_X86_RSP, 8 + G_STRUCT_OFFSET (ResinCpuContext, rsi));
  }
  else
  {
    resin_x86_writer_put_mov_reg_reg_offset_ptr (&cw, RESIN_X86_RCX,
        RESIN_X86_RSP, 8 + G_STRUCT_OFFSET (ResinCpuContext, rdx));
  }

  resin_x86_writer_put_mov_reg_offset_ptr_reg (&cw,
      RESIN_X86_RCX, G_STRUCT_OFFSET (ResinCpuContext, rax),
      RESIN_X86_RAX);
  /* Leave RESIN_X86_RCX for last */
  resin_x86_writer_put_mov_reg_offset_ptr_reg (&cw,
      RESIN_X86_RCX, G_STRUCT_OFFSET (ResinCpuContext, rdx),
      RESIN_X86_RDX);
  resin_x86_writer_put_mov_reg_offset_ptr_reg (&cw,
      RESIN_X86_RCX, G_STRUCT_OFFSET (ResinCpuContext, rbx),
      RESIN_X86_RBX);
  resin_x86_writer_put_mov_reg_offset_ptr_reg (&cw,
      RESIN_X86_RCX, G_STRUCT_OFFSET (ResinCpuContext, rbp),
      RESIN_X86_RBP);
  resin_x86_writer_put_mov_reg_offset_ptr_reg (&cw,
      RESIN_X86_RCX, G_STRUCT_OFFSET (ResinCpuContext, rsi),
      RESIN_X86_RSI);
  resin_x86_writer_put_mov_reg_offset_ptr_reg (&cw,
      RESIN_X86_RCX, G_STRUCT_OFFSET (ResinCpuContext, rdi),
      RESIN_X86_RDI);

  resin_x86_writer_put_mov_reg_offset_ptr_reg (&cw,
      RESIN_X86_RCX, G_STRUCT_OFFSET (ResinCpuContext, r8),
      RESIN_X86_R8);
  resin_x86_writer_put_mov_reg_offset_ptr_reg (&cw,
      RESIN_X86_RCX, G_STRUCT_OFFSET (ResinCpuContext, r9),
      RESIN_X86_R9);
  resin_x86_writer_put_mov_reg_offset_ptr_reg (&cw,
      RESIN_X86_RCX, G_STRUCT_OFFSET (ResinCpuContext, r10),
      RESIN_X86_R10);
  resin_x86_writer_put_mov_reg_offset_ptr_reg (&cw,
      RESIN_X86_RCX, G_STRUCT_OFFSET (ResinCpuContext, r11),
      RESIN_X86_R11);
  resin_x86_writer_put_mov_reg_offset_ptr_reg (&cw,
      RESIN_X86_RCX, G_STRUCT_OFFSET (ResinCpuContext, r12),
      RESIN_X86_R12);
  resin_x86_writer_put_mov_reg_offset_ptr_reg (&cw,
      RESIN_X86_RCX, G_STRUCT_OFFSET (ResinCpuContext, r13),
      RESIN_X86_R13);
  resin_x86_writer_put_mov_reg_offset_ptr_reg (&cw,
      RESIN_X86_RCX, G_STRUCT_OFFSET (ResinCpuContext, r14),
      RESIN_X86_R14);
  resin_x86_writer_put_mov_reg_offset_ptr_reg (&cw,
      RESIN_X86_RCX, G_STRUCT_OFFSET (ResinCpuContext, r15),
      RESIN_X86_R15);

  resin_x86_writer_put_pop_reg (&cw, RESIN_X86_RDX);
  resin_x86_writer_put_mov_reg_offset_ptr_reg (&cw,
      RESIN_X86_RCX, G_STRUCT_OFFSET (ResinCpuContext, rcx),
      RESIN_X86_RDX);
# endif

  resin_x86_writer_put_pop_reg (&cw, RESIN_X86_XAX);
  resin_x86_writer_put_popax (&cw);
  resin_x86_writer_put_ret (&cw);

  resin_x86_writer_clear (&cw);
#elif defined (HAVE_ARM)
  ResinAddress target_func = RESIN_ADDRESS (ctx->target_func);
  ResinArmWriter cw;
  ResinCpuFeatures cpu_features;
  guint sp_distance_to_saved_r1 = 4;
  gint num_vfp_regs, i;

  resin_arm_writer_init (&cw, mem);
  cw.pc = ctx->start_address;

  resin_arm_writer_put_push_regs (&cw, 14,
      ARM_REG_R0, ARM_REG_R1, ARM_REG_R2, ARM_REG_R3,
      ARM_REG_R4, ARM_REG_R5, ARM_REG_R6, ARM_REG_R7,
      ARM_REG_R8, ARM_REG_R9, ARM_REG_R10, ARM_REG_R11,
      ARM_REG_R12, ARM_REG_LR);

  cpu_features = resin_query_cpu_features ();

  if ((cpu_features & RESIN_CPU_VFP2) != 0)
    num_vfp_regs = ((cpu_features & RESIN_CPU_VFPD32) != 0) ? 16 : 8;
  else
    num_vfp_regs = 0;

  if (num_vfp_regs != 0)
  {
    resin_arm_writer_put_vpush_range (&cw, ARM_REG_Q4, ARM_REG_Q7);
    sp_distance_to_saved_r1 += 4 * sizeof (ResinArmVectorReg);
  }

  for (i = 0; i != 5; i++)
  {
    resin_arm_writer_put_ldr_reg_reg_offset (&cw, ARM_REG_R8 + i,
        ARM_REG_R0, G_STRUCT_OFFSET (ResinCpuContext, r8) + (i * 4));
  }

  for (i = 0; i != num_vfp_regs; i++)
  {
    const guint offset =
        G_STRUCT_OFFSET (ResinCpuContext, v) + (i * sizeof (ResinArmVectorReg));

    resin_arm_writer_put_ldr_reg_reg_offset (&cw, ARM_REG_R1,
        ARM_REG_R0, offset + 0);
    resin_arm_writer_put_ldr_reg_reg_offset (&cw, ARM_REG_R2,
        ARM_REG_R0, offset + 4);
    resin_arm_writer_put_ldr_reg_reg_offset (&cw, ARM_REG_R3,
        ARM_REG_R0, offset + 8);
    resin_arm_writer_put_ldr_reg_reg_offset (&cw, ARM_REG_R4,
        ARM_REG_R0, offset + 12);
    resin_arm_writer_put_push_regs (&cw, 4,
        ARM_REG_R1, ARM_REG_R2, ARM_REG_R3, ARM_REG_R4);

    resin_arm_writer_put_vpop_range (&cw, ARM_REG_Q0 + i, ARM_REG_Q0 + i);
  }

  for (i = 7; i >= 0; i--)
  {
    resin_arm_writer_put_ldr_reg_reg_offset (&cw, ARM_REG_R0 + i,
        ARM_REG_R0, G_STRUCT_OFFSET (ResinCpuContext, r) + (i * 4));
  }

  if ((target_func & 1) != 0)
    resin_arm_writer_put_blx_imm (&cw, target_func);
  else
    resin_arm_writer_put_bl_imm (&cw, target_func);

  resin_arm_writer_put_push_regs (&cw, 1, ARM_REG_R0);
  sp_distance_to_saved_r1 += 4;
  resin_arm_writer_put_ldr_reg_reg_offset (&cw, ARM_REG_R0,
      ARM_REG_SP, sp_distance_to_saved_r1);

  for (i = 0; i != 5; i++)
  {
    resin_arm_writer_put_str_reg_reg_offset (&cw, ARM_REG_R8 + i,
        ARM_REG_R0, G_STRUCT_OFFSET (ResinCpuContext, r8) + (i * 4));
  }

  for (i = 0; i != num_vfp_regs; i++)
  {
    const guint offset =
        G_STRUCT_OFFSET (ResinCpuContext, v) + (i * sizeof (ResinArmVectorReg));

    resin_arm_writer_put_vpush_range (&cw, ARM_REG_Q0 + i, ARM_REG_Q0 + i);

    resin_arm_writer_put_pop_regs (&cw, 4,
        ARM_REG_R8, ARM_REG_R9, ARM_REG_R10, ARM_REG_R11);
    resin_arm_writer_put_str_reg_reg_offset (&cw, ARM_REG_R8,
        ARM_REG_R0, offset + 0);
    resin_arm_writer_put_str_reg_reg_offset (&cw, ARM_REG_R9,
        ARM_REG_R0, offset + 4);
    resin_arm_writer_put_str_reg_reg_offset (&cw, ARM_REG_R10,
        ARM_REG_R0, offset + 8);
    resin_arm_writer_put_str_reg_reg_offset (&cw, ARM_REG_R11,
        ARM_REG_R0, offset + 12);
  }

  for (i = 7; i >= 1; i--)
  {
    resin_arm_writer_put_str_reg_reg_offset (&cw, ARM_REG_R0 + i,
        ARM_REG_R0, G_STRUCT_OFFSET (ResinCpuContext, r) + (i * 4));
  }
  resin_arm_writer_put_pop_regs (&cw, 1, ARM_REG_R1);
  resin_arm_writer_put_str_reg_reg_offset (&cw, ARM_REG_R1,
      ARM_REG_R0, G_STRUCT_OFFSET (ResinCpuContext, r[0]));

  if (num_vfp_regs != 0)
    resin_arm_writer_put_vpop_range (&cw, ARM_REG_Q4, ARM_REG_Q7);

  resin_arm_writer_put_pop_regs (&cw, 14,
      ARM_REG_R0, ARM_REG_R1, ARM_REG_R2, ARM_REG_R3,
      ARM_REG_R4, ARM_REG_R5, ARM_REG_R6, ARM_REG_R7,
      ARM_REG_R8, ARM_REG_R9, ARM_REG_R10, ARM_REG_R11,
      ARM_REG_R12, ARM_REG_PC);

  resin_arm_writer_clear (&cw);
#elif defined (HAVE_ARM64)
  ResinArm64Writer cw;
  guint sp_distance_to_saved_x1 = (15 * 16) + 8;
  gint i;

  resin_arm64_writer_init (&cw, mem);
  cw.pc = ctx->start_address;

  resin_arm64_writer_put_push_all_q_registers (&cw);
  resin_arm64_writer_put_push_all_x_registers (&cw);

  for (i = 31; i != -1; i--)
  {
    resin_arm64_writer_put_ldr_reg_reg_offset (&cw, ARM64_REG_Q0 + i,
        ARM64_REG_X0,
        G_STRUCT_OFFSET (ResinCpuContext, v) + (i * sizeof (ResinArm64VectorReg)));
  }

  resin_arm64_writer_put_ldr_reg_reg_offset (&cw, ARM64_REG_FP,
      ARM64_REG_X0, G_STRUCT_OFFSET (ResinCpuContext, fp));
  for (i = 28; i != -1; i--)
  {
    gboolean is_platform_register = i == 18;
    if (is_platform_register)
      continue;
    resin_arm64_writer_put_ldr_reg_reg_offset (&cw, ARM64_REG_X0 + i,
        ARM64_REG_X0, G_STRUCT_OFFSET (ResinCpuContext, x) + (i * 8));
  }

  resin_arm64_writer_put_bl_imm (&cw,
      resin_strip_code_address (RESIN_ADDRESS (ctx->target_func)));

  resin_arm64_writer_put_push_reg_reg (&cw, ARM64_REG_X0, ARM64_REG_X1);
  sp_distance_to_saved_x1 += 16;
  resin_arm64_writer_put_ldr_reg_reg_offset (&cw, ARM64_REG_X0,
      ARM64_REG_SP, sp_distance_to_saved_x1);

  resin_arm64_writer_put_str_reg_reg_offset (&cw, ARM64_REG_FP,
      ARM64_REG_X0, G_STRUCT_OFFSET (ResinCpuContext, fp));
  for (i = 28; i != 0; i--)
  {
    resin_arm64_writer_put_str_reg_reg_offset (&cw, ARM64_REG_X0 + i,
        ARM64_REG_X0, G_STRUCT_OFFSET (ResinCpuContext, x) + (i * 8));
  }
  resin_arm64_writer_put_pop_reg_reg (&cw, ARM64_REG_X1, ARM64_REG_X2);
  resin_arm64_writer_put_str_reg_reg_offset (&cw, ARM64_REG_X1,
      ARM64_REG_X0, G_STRUCT_OFFSET (ResinCpuContext, x[0]));

  for (i = 31; i != -1; i--)
  {
    resin_arm64_writer_put_str_reg_reg_offset (&cw, ARM64_REG_Q0 + i,
        ARM64_REG_X0,
        G_STRUCT_OFFSET (ResinCpuContext, v) + (i * sizeof (ResinArm64VectorReg)));
  }

  resin_arm64_writer_put_pop_all_x_registers (&cw);
  resin_arm64_writer_put_pop_all_q_registers (&cw);
  resin_arm64_writer_put_ret (&cw);

  resin_arm64_writer_clear (&cw);
#endif
}

void
invoke_clobber_test_function_with_carry_set (ClobberTestFunc target_func,
                                             gsize * flags_input,
                                             gsize * flags_output)
{
  guint8 * code = clobber_test_invoker;
  ResinEmitTestClobberFlagsContext ctx;
  InvokeWithCpuFlagsFunc func;

  ctx.target_func = target_func;
  ctx.start_address = RESIN_ADDRESS (code);

  resin_memory_patch_code (code, 1024,
      (ResinMemoryPatchApplyFunc) resin_emit_test_clobber_flags_function,
      &ctx);

  func = RESIN_POINTER_TO_FUNCPTR (InvokeWithCpuFlagsFunc,
      resin_sign_code_pointer (code));
  func (flags_input, flags_output);
}

static void
resin_emit_test_clobber_flags_function (gpointer mem,
                                      ResinEmitTestClobberFlagsContext * ctx)
{
#if defined (HAVE_I386)
  ResinX86Writer cw;
  gint align_correction;

# if GLIB_SIZEOF_VOID_P == 8
  align_correction = 8;
# else
  align_correction = 12;
# endif

  resin_x86_writer_init (&cw, mem);
  cw.pc = ctx->start_address;

# if GLIB_SIZEOF_VOID_P == 4
  /* Load arguments */
  resin_x86_writer_put_mov_reg_reg_offset_ptr (&cw, RESIN_X86_ECX, RESIN_X86_ESP, 4);
  resin_x86_writer_put_mov_reg_reg_offset_ptr (&cw, RESIN_X86_EDX, RESIN_X86_ESP, 8);
# endif

  resin_x86_writer_put_stc (&cw); /* set carry flag, likely to get clobbered */

  resin_x86_writer_put_pushfx (&cw);
  resin_x86_writer_put_pop_reg (&cw, RESIN_X86_XAX);
  resin_x86_writer_put_mov_reg_ptr_reg (&cw,
      resin_x86_writer_get_cpu_register_for_nth_argument (&cw, 0), RESIN_X86_XAX);

  resin_x86_writer_put_lea_reg_reg_offset (&cw, RESIN_X86_XSP,
      RESIN_X86_XSP, -align_correction);

  resin_x86_writer_put_call_address (&cw, RESIN_ADDRESS (ctx->target_func));

  resin_x86_writer_put_lea_reg_reg_offset (&cw, RESIN_X86_XSP,
      RESIN_X86_XSP, align_correction);

  resin_x86_writer_put_pushfx (&cw);
  resin_x86_writer_put_pop_reg (&cw, RESIN_X86_XAX);
  resin_x86_writer_put_mov_reg_ptr_reg (&cw,
      resin_x86_writer_get_cpu_register_for_nth_argument (&cw, 1), RESIN_X86_XAX);

  resin_x86_writer_put_ret (&cw);

  resin_x86_writer_clear (&cw);
#elif defined (HAVE_ARM)
  ResinAddress target_func = RESIN_ADDRESS (ctx->target_func);
  ResinArmWriter cw;

  resin_arm_writer_init (&cw, mem);
  cw.pc = ctx->start_address;

  resin_arm_writer_put_push_regs (&cw, 3, ARM_REG_R0, ARM_REG_R1, ARM_REG_LR);

  resin_arm_writer_put_ldr_reg_u32 (&cw, ARM_REG_R3, 0xff);
  resin_arm_writer_put_ands_reg_reg_imm (&cw, ARM_REG_R3, ARM_REG_R3, 0xff);
  resin_arm_writer_put_mov_reg_cpsr (&cw, ARM_REG_R2);
  resin_arm_writer_put_str_reg_reg (&cw, ARM_REG_R2, ARM_REG_R0);

  if ((target_func & 1) != 0)
    resin_arm_writer_put_blx_imm (&cw, target_func);
  else
    resin_arm_writer_put_bl_imm (&cw, target_func);

  resin_arm_writer_put_pop_regs (&cw, 2, ARM_REG_R0, ARM_REG_R1);
  resin_arm_writer_put_mov_reg_cpsr (&cw, ARM_REG_R2);
  resin_arm_writer_put_str_reg_reg (&cw, ARM_REG_R2, ARM_REG_R1);

  resin_arm_writer_put_pop_regs (&cw, 1, ARM_REG_PC);

  resin_arm_writer_clear (&cw);
#elif defined (HAVE_ARM64)
  ResinArm64Writer cw;

  resin_arm64_writer_init (&cw, mem);
  cw.pc = ctx->start_address;

  resin_arm64_writer_put_push_reg_reg (&cw, ARM64_REG_X1, ARM64_REG_LR);

  resin_arm64_writer_put_mov_nzcv_reg (&cw, ARM64_REG_XZR);
  resin_arm64_writer_put_mov_reg_nzcv (&cw, ARM64_REG_X2);
  resin_arm64_writer_put_str_reg_reg (&cw, ARM64_REG_X2, ARM64_REG_X0);

  resin_arm64_writer_put_bl_imm (&cw,
      resin_strip_code_address (RESIN_ADDRESS (ctx->target_func)));

  resin_arm64_writer_put_pop_reg_reg (&cw, ARM64_REG_X1, ARM64_REG_LR);

  resin_arm64_writer_put_mov_reg_nzcv (&cw, ARM64_REG_X2);
  resin_arm64_writer_put_str_reg_reg (&cw, ARM64_REG_X2, ARM64_REG_X1);

  resin_arm64_writer_put_ret (&cw);

  resin_arm64_writer_clear (&cw);
#endif
}

UnsupportedFunction *
unsupported_function_list_new (guint * count)
{
  static const UnsupportedFunction unsupported_functions[] =
  {
#if defined (HAVE_I386)
    { "ret",   1, 0, { 0xc3                                           } },
    { "retf",  1, 0, { 0xcb                                           } },
#elif defined (HAVE_ARM)
    { "ret",   2, 1, { 0x70, 0x47                                     } },
#elif defined (HAVE_ARM64)
    { "ret",   16, 0,
      {
        0x69, 0x29, 0x00, 0xa9, /* stp x9, x10, [x11]  */
        0xcc, 0x35, 0x00, 0xa9, /* stp x12, x13, [x14] */
        0x2f, 0x42, 0x00, 0xa9, /* stp x15, x16, [x17] */
        0xc0, 0x03, 0x5f, 0xd6, /* ret                 */
      }
    },
#endif
  };
  UnsupportedFunction * result;
  gsize page_size;

  page_size = resin_query_page_size ();
  result = (UnsupportedFunction *) resin_memory_allocate (NULL, page_size,
      page_size, RESIN_PAGE_RW);
  memcpy (result, unsupported_functions, sizeof (unsupported_functions));
  *count = G_N_ELEMENTS (unsupported_functions);

  return result;
}

void
unsupported_function_list_free (UnsupportedFunction * functions)
{
  resin_memory_free (functions, resin_query_page_size ());
}

#ifdef HAVE_I386

ProxyFunc
proxy_func_new_relative_with_target (TargetFunc target_func)
{
  ResinAddressSpec addr_spec;
  gsize page_size;
  guint8 * func;

  addr_spec.near_address = target_func;
  page_size = resin_query_page_size ();
  addr_spec.max_distance = G_MAXINT32 - page_size;
  func = (guint8 *) resin_memory_allocate_near (&addr_spec,
      page_size, page_size, RESIN_PAGE_RWX);
  func[0] = 0xe9;
  *((gint32 *) (func + 1)) =
      ((gssize) target_func) - (gssize) (func + 5);

  return RESIN_POINTER_TO_FUNCPTR (ProxyFunc, func);
}

ProxyFunc
proxy_func_new_absolute_indirect_with_target (TargetFunc target_func)
{
  guint8 * func;
  gsize page_size;

  page_size = resin_query_page_size ();
  func = (guint8 *) resin_memory_allocate (NULL, page_size, page_size,
      RESIN_PAGE_RWX);
  func[0] = 0xff;
  func[1] = 0x25;
# if GLIB_SIZEOF_VOID_P == 4
  *((gpointer *) (func + 2)) = func + 6;
# else
  *((gint32 *) (func + 2)) = 0;
# endif
  *((TargetFunc *) (func + 6)) = target_func;

  return RESIN_POINTER_TO_FUNCPTR (ProxyFunc, func);
}

ProxyFunc
proxy_func_new_two_jumps_with_target (TargetFunc target_func)
{
  guint8 * func;
  gsize page_size;

  page_size = resin_query_page_size ();
  func = (guint8 *) resin_memory_allocate (NULL, page_size, page_size,
      RESIN_PAGE_RWX);
  func[0] = 0xe9;
  *((gint32 *) (func + 1)) = (guint8 *) (func + 20) - (func + 5);

  func[20] = 0xff;
  func[21] = 0x25;
# if GLIB_SIZEOF_VOID_P == 4
  *((gpointer *)   (func + 22)) = func + 30;
# else
  *((gint32 *)     (func + 22)) = 4;
# endif
  *((TargetFunc *) (func + 30)) = target_func;

  return RESIN_POINTER_TO_FUNCPTR (ProxyFunc, func);
}

ProxyFunc
proxy_func_new_early_call_with_target (TargetFunc target_func)
{
  ResinAddressSpec addr_spec;
  gsize page_size;
  guint8 * func, * code;

  addr_spec.near_address = target_func;
  page_size = resin_query_page_size ();
  addr_spec.max_distance = G_MAXINT32 - page_size;
  func = (guint8 *) resin_memory_allocate_near (&addr_spec,
      page_size, page_size, RESIN_PAGE_RWX);

  code = func;

# if GLIB_SIZEOF_VOID_P == 4
  code[0] = 0xff; /* push dword [esp + 4] */
  code[1] = 0x74;
  code[2] = 0x24;
  code[3] = 0x04;
  code += 4;
# else
  code[0] = 0x48; /* sub rsp, 0x28 (4 * sizeof (gpointer) + 8) */
  code[1] = 0x83;
  code[2] = 0xec;
  code[3] = 0x28;
  code += 4;
# endif

  code[0] = 0xe8; /* call */
  *((gssize *) (code + 1)) = (gssize) target_func - (gssize) (code + 5);
  code += 5;

# if GLIB_SIZEOF_VOID_P == 4
  code[0] = 0x83; /* add esp, 4 */
  code[1] = 0xc4;
  code[2] = 0x04;
  code += 3;
# else
  code[0] = 0x48; /* add rsp, 0x28 */
  code[1] = 0x83;
  code[2] = 0xc4;
  code[3] = 0x28;
  code += 4;
# endif

  *code++ = 0xc3; /* ret */

  return RESIN_POINTER_TO_FUNCPTR (ProxyFunc, func);
}

# if GLIB_SIZEOF_VOID_P == 8

ProxyFunc
proxy_func_new_early_rip_relative_call_with_target (TargetFunc target_func)
{
  ResinAddressSpec addr_spec;
  gsize page_size;
  guint8 * func, * code;

  addr_spec.near_address = target_func;
  page_size = resin_query_page_size ();
  addr_spec.max_distance = G_MAXINT32 - page_size;
  func = resin_memory_allocate_near (&addr_spec, page_size,
      page_size, RESIN_PAGE_RWX);

  code = func;

  code[0] = 0x48; /* sub rsp, 0x38 */
  code[1] = 0x83;
  code[2] = 0xec;
  code[3] = 0x38;
  code += 4;

  code[0] = 0xff; /* call [rip + x] */
  code[1] = 0x15;
  *((gint32 *) (code + 2)) = 13;
  code += 6;

  code[0] = 0x48; /* add rsp, 0x38 */
  code[1] = 0x83;
  code[2] = 0xc4;
  code[3] = 0x38;
  code += 4;

  code[0] = 0xc3; /* ret */
  code++;

  code += 8;
  *((TargetFunc *) code) = target_func;

  return RESIN_POINTER_TO_FUNCPTR (ProxyFunc, func);
}

# endif

void
proxy_func_free (ProxyFunc proxy_func)
{
  resin_memory_free ((gpointer) (gsize) proxy_func, resin_query_page_size ());
}

#endif
