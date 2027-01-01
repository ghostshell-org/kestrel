/*
 * Copyright (C) 2008-2026 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 * Copyright (C) 2023-2026 Håvard Sørbø <havard@hsorbo.no>
 * Copyright (C) 2024 Yannis Juglaret <yjuglaret@mozilla.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#ifndef __RESINDEFS_H__
#define __RESINDEFS_H__

#include <capstone.h>
#include <glib.h>
#include <resin/resinenumtypes.h>

#if CS_API_MAJOR >= 6
# define CS_ARCH_ARM64 CS_ARCH_AARCH64
#endif

#if !defined (RESIN_STATIC) && defined (G_OS_WIN32)
#  ifdef RESIN_EXPORTS
#    define RESIN_API __declspec(dllexport)
#  else
#    define RESIN_API __declspec(dllimport)
#  endif
#else
#  define RESIN_API
#endif

G_BEGIN_DECLS

#define RESIN_ERROR resin_error_quark ()

typedef enum {
  RESIN_ERROR_FAILED,
  RESIN_ERROR_NOT_FOUND,
  RESIN_ERROR_EXISTS,
  RESIN_ERROR_PERMISSION_DENIED,
  RESIN_ERROR_INVALID_ARGUMENT,
  RESIN_ERROR_NOT_SUPPORTED,
  RESIN_ERROR_INVALID_DATA,
} ResinError;

typedef guint64 ResinAddress;
#define RESIN_ADDRESS(a) ((ResinAddress) (guintptr) (a))
#define RESIN_TYPE_ADDRESS (resin_address_get_type ())
typedef guint ResinOS;
typedef guint ResinCallingConvention;
typedef guint ResinAbiType;
typedef guint ResinCpuFeatures;
typedef guint ResinInstructionEncoding;
typedef guint ResinArgType;
typedef struct _ResinArgument ResinArgument;
typedef guint ResinBranchHint;
typedef struct _ResinIA32CpuContext ResinIA32CpuContext;
typedef struct _ResinX64CpuContext ResinX64CpuContext;
typedef guint ResinX86Reg;
typedef union _ResinX86VectorReg ResinX86VectorReg;
typedef struct _ResinArmCpuContext ResinArmCpuContext;
typedef union _ResinArmVectorReg ResinArmVectorReg;
typedef struct _ResinArm64CpuContext ResinArm64CpuContext;
typedef union _ResinArm64VectorReg ResinArm64VectorReg;
typedef struct _ResinMipsCpuContext ResinMipsCpuContext;
typedef guint ResinRelocationScenario;

#if defined (_M_IX86) || defined (__i386__)
# define RESIN_NATIVE_CPU RESIN_CPU_IA32
# define RESIN_DEFAULT_CS_ARCH CS_ARCH_X86
# define resin_cs_arch_register_native cs_arch_register_x86
/**
 * RESIN_DEFAULT_CS_MODE: (skip)
 */
# define RESIN_DEFAULT_CS_MODE CS_MODE_32
# define RESIN_CPU_CONTEXT_HAS_OUT_OF_LINE_VECTORS 1
# define RESIN_X86_XMM_REG_COUNT 8
# define RESIN_FXSAVE_OFFSET_XMM 160
typedef ResinIA32CpuContext ResinCpuContext;
# if defined (RESIN_GIR_COMPILATION)
  typedef guint ResinCpuReg;
# else
  typedef x86_reg ResinCpuReg;
# endif
#elif defined (_M_X64) || defined (__x86_64__)
# define RESIN_NATIVE_CPU RESIN_CPU_AMD64
# define RESIN_DEFAULT_CS_ARCH CS_ARCH_X86
# define resin_cs_arch_register_native cs_arch_register_x86
/**
 * RESIN_DEFAULT_CS_MODE: (skip)
 */
# define RESIN_DEFAULT_CS_MODE CS_MODE_64
# define RESIN_CPU_CONTEXT_HAS_OUT_OF_LINE_VECTORS 1
# define RESIN_X86_XMM_REG_COUNT 16
# define RESIN_FXSAVE_OFFSET_XMM 160
typedef ResinX64CpuContext ResinCpuContext;
# if defined (RESIN_GIR_COMPILATION)
  typedef guint ResinCpuReg;
# else
  typedef x86_reg ResinCpuReg;
# endif
#elif defined (_M_ARM) || defined (__arm__)
# define RESIN_NATIVE_CPU RESIN_CPU_ARM
# define RESIN_DEFAULT_CS_ARCH CS_ARCH_ARM
# define resin_cs_arch_register_native cs_arch_register_arm
/**
 * RESIN_DEFAULT_CS_MODE: (skip)
 */
# define RESIN_DEFAULT_CS_MODE \
    ((cs_mode) (CS_MODE_ARM | CS_MODE_V8 | RESIN_DEFAULT_CS_ENDIAN))
# define RESIN_PSR_T_BIT 0x20
typedef ResinArmCpuContext ResinCpuContext;
# if defined (RESIN_GIR_COMPILATION)
  typedef guint ResinCpuReg;
# else
  typedef arm_reg ResinCpuReg;
# endif
#elif defined (_M_ARM64) || defined (__aarch64__)
# define RESIN_NATIVE_CPU RESIN_CPU_ARM64
# define RESIN_DEFAULT_CS_ARCH CS_ARCH_ARM64
# define resin_cs_arch_register_native cs_arch_register_arm64
/**
 * RESIN_DEFAULT_CS_MODE: (skip)
 */
# define RESIN_DEFAULT_CS_MODE RESIN_DEFAULT_CS_ENDIAN
typedef ResinArm64CpuContext ResinCpuContext;
# if defined (RESIN_GIR_COMPILATION)
  typedef guint ResinCpuReg;
# else
  typedef arm64_reg ResinCpuReg;
# endif
#elif defined (__mips__)
# define RESIN_NATIVE_CPU RESIN_CPU_MIPS
# define RESIN_DEFAULT_CS_ARCH CS_ARCH_MIPS
# define resin_cs_arch_register_native cs_arch_register_mips
# if GLIB_SIZEOF_VOID_P == 4
/**
 * RESIN_DEFAULT_CS_MODE: (skip)
 */
#  define RESIN_DEFAULT_CS_MODE ((cs_mode) \
    (CS_MODE_MIPS32 | RESIN_DEFAULT_CS_ENDIAN))
# else
/**
 * RESIN_DEFAULT_CS_MODE: (skip)
 */
#  define RESIN_DEFAULT_CS_MODE ((cs_mode) \
    (CS_MODE_MIPS64 | RESIN_DEFAULT_CS_ENDIAN))
# endif
typedef ResinMipsCpuContext ResinCpuContext;
# if defined (RESIN_GIR_COMPILATION)
  typedef guint ResinCpuReg;
# else
  typedef mips_reg ResinCpuReg;
# endif
#else
# error Unsupported architecture.
#endif
/*
 * The only non-legacy big-endian configuration on 32-bit ARM systems is BE8.
 * In this configuration, whilst the data is in big-endian, the code stream is
 * still in little-endian. Since Capstone is disassembling the code stream, it
 * should work in little-endian even on BE8 systems. On big-endian 64-bit ARM
 * systems, the code stream is likewise in little-endian.
 */
#if G_BYTE_ORDER == G_LITTLE_ENDIAN || \
    defined (__arm__) || \
    defined (_M_ARM64) || \
    defined (__aarch64__)
# define RESIN_DEFAULT_CS_ENDIAN CS_MODE_LITTLE_ENDIAN
#else
# define RESIN_DEFAULT_CS_ENDIAN CS_MODE_BIG_ENDIAN
#endif
#ifdef G_OS_WIN32
# define RESIN_NATIVE_ABI            RESIN_ABI_WINDOWS
# define RESIN_NATIVE_ABI_IS_WINDOWS 1
# define RESIN_NATIVE_ABI_IS_UNIX    0
#else
# define RESIN_NATIVE_ABI            RESIN_ABI_UNIX
# define RESIN_NATIVE_ABI_IS_WINDOWS 0
# define RESIN_NATIVE_ABI_IS_UNIX    1
#endif

#ifdef RESIN_TARGET_ABI_WINDOWS
# define RESIN_TARGET_ABI            RESIN_ABI_WINDOWS
# define RESIN_TARGET_ABI_IS_WINDOWS 1
# define RESIN_TARGET_ABI_IS_UNIX    0
#else
# define RESIN_TARGET_ABI            RESIN_NATIVE_ABI
# define RESIN_TARGET_ABI_IS_WINDOWS RESIN_NATIVE_ABI_IS_WINDOWS
# define RESIN_TARGET_ABI_IS_UNIX    RESIN_NATIVE_ABI_IS_UNIX
#endif

enum _ResinOS
{
  RESIN_OS_NONE,
  RESIN_OS_WINDOWS,
  RESIN_OS_MACOS,
  RESIN_OS_LINUX,
  RESIN_OS_IOS,
  RESIN_OS_WATCHOS,
  RESIN_OS_TVOS,
  RESIN_OS_XROS,
  RESIN_OS_ANDROID,
  RESIN_OS_FREEBSD,
  RESIN_OS_QNX
};

enum _ResinCallingConvention
{
  RESIN_CALL_CAPI,
  RESIN_CALL_SYSAPI
};

enum _ResinAbiType
{
  RESIN_ABI_UNIX,
  RESIN_ABI_WINDOWS
};

typedef enum {
  RESIN_CPU_INVALID,
  RESIN_CPU_IA32,
  RESIN_CPU_AMD64,
  RESIN_CPU_ARM,
  RESIN_CPU_ARM64,
  RESIN_CPU_MIPS
} ResinCpuType;

enum _ResinCpuFeatures
{
  RESIN_CPU_AVX2            = 1 << 0,
  RESIN_CPU_AVX512          = 1 << 1,
  RESIN_CPU_CET_SS          = 1 << 2,
  RESIN_CPU_CET_IBT         = 1 << 3,
  RESIN_CPU_THUMB_INTERWORK = 1 << 4,
  RESIN_CPU_VFP2            = 1 << 5,
  RESIN_CPU_VFP3            = 1 << 6,
  RESIN_CPU_VFPD32          = 1 << 7,
  RESIN_CPU_PTRAUTH         = 1 << 8,
  RESIN_CPU_MTE             = 1 << 9,
  RESIN_CPU_THUMB2          = 1 << 10,
};

typedef enum {
  RESIN_MEMORY_ACCESS_OPEN,
  RESIN_MEMORY_ACCESS_EXCLUSIVE,
} ResinMemoryAccess;

enum _ResinInstructionEncoding
{
  RESIN_INSTRUCTION_DEFAULT,
  RESIN_INSTRUCTION_SPECIAL
};

enum _ResinArgType
{
  RESIN_ARG_ADDRESS,
  RESIN_ARG_REGISTER
};

struct _ResinArgument
{
  ResinArgType type;

  union
  {
    ResinAddress address;
    gint reg;
  } value;
};

enum _ResinBranchHint
{
  RESIN_NO_HINT,
  RESIN_LIKELY,
  RESIN_UNLIKELY
};

union _ResinX86VectorReg
{
  guint8 q[16];
  gdouble d[2];
  gfloat s[4];
};

struct _ResinIA32CpuContext
{
  guint32 eip;

  guint32 edi;
  guint32 esi;
  guint32 ebp;
  guint32 esp;
  guint32 ebx;
  guint32 edx;
  guint32 ecx;
  guint32 eax;

  ResinX86VectorReg * xmm;
};

struct _ResinX64CpuContext
{
  guint64 rip;

  guint64 r15;
  guint64 r14;
  guint64 r13;
  guint64 r12;
  guint64 r11;
  guint64 r10;
  guint64 r9;
  guint64 r8;

  guint64 rdi;
  guint64 rsi;
  guint64 rbp;
  guint64 rsp;
  guint64 rbx;
  guint64 rdx;
  guint64 rcx;
  guint64 rax;

  ResinX86VectorReg * xmm;
};

union _ResinArmVectorReg
{
  guint8 q[16];
  gdouble d[2];
  gfloat s[4];
};

struct _ResinArmCpuContext
{
  guint32 pc;
  guint32 sp;
  guint32 cpsr;

  guint32 r8;
  guint32 r9;
  guint32 r10;
  guint32 r11;
  guint32 r12;

  ResinArmVectorReg v[16];

  guint32 _padding;

  guint32 r[8];
  guint32 lr;
};

union _ResinArm64VectorReg
{
  guint8 q[16];
  gdouble d;
  gfloat s;
  guint16 h;
  guint8 b;
};

struct _ResinArm64CpuContext
{
  guint64 pc;
  guint64 sp;
  guint64 nzcv;

  guint64 x[29];
  guint64 fp;
  guint64 lr;

#ifndef G_OS_NONE
  /* Bare-metal threads can be entered with a near-exhausted kernel stack, so
   * there the trampolines stay integer-only and skip the vector registers. */
  ResinArm64VectorReg v[32];
#endif
};

struct _ResinMipsCpuContext
{
  /*
   * This structure represents the register state pushed onto the stack by the
   * trampoline which allows us to vector from the original minimal assembly
   * hook to architecture agnostic C code inside kestrel-resin. These registers are
   * natively sized. Even if some have not been expanded to 64-bits from the
   * MIPS32 architecture MIPS can only perform aligned data access and as such
   * pushing zero extended values is simpler than attempting to push minimally
   * sized data types.
   */
  gsize pc;

  gsize gp;
  gsize sp;
  gsize fp;
  gsize ra;

  gsize hi;
  gsize lo;

  gsize at;

  gsize v0;
  gsize v1;

  gsize a0;
  gsize a1;
  gsize a2;
  gsize a3;

  gsize t0;
  gsize t1;
  gsize t2;
  gsize t3;
  gsize t4;
  gsize t5;
  gsize t6;
  gsize t7;
  gsize t8;
  gsize t9;

  gsize s0;
  gsize s1;
  gsize s2;
  gsize s3;
  gsize s4;
  gsize s5;
  gsize s6;
  gsize s7;

  gsize k0;
  gsize k1;
};

enum _ResinRelocationScenario
{
  RESIN_SCENARIO_OFFLINE,
  RESIN_SCENARIO_ONLINE
};

typedef enum {
  RESIN_RELOCATION_DEFAULT,
  RESIN_RELOCATION_CHECKED,
  RESIN_RELOCATION_UNCHECKED,
  RESIN_RELOCATION_FORCED,
} ResinRelocationPolicy;

#ifndef __arm__
# if GLIB_SIZEOF_VOID_P == 8
#  define RESIN_CPU_CONTEXT_XAX(c) ((c)->rax)
#  define RESIN_CPU_CONTEXT_XCX(c) ((c)->rcx)
#  define RESIN_CPU_CONTEXT_XDX(c) ((c)->rdx)
#  define RESIN_CPU_CONTEXT_XBX(c) ((c)->rbx)
#  define RESIN_CPU_CONTEXT_XSP(c) ((c)->rsp)
#  define RESIN_CPU_CONTEXT_XBP(c) ((c)->rbp)
#  define RESIN_CPU_CONTEXT_XSI(c) ((c)->rsi)
#  define RESIN_CPU_CONTEXT_XDI(c) ((c)->rdi)
#  define RESIN_CPU_CONTEXT_XIP(c) ((c)->rip)
#  define RESIN_CPU_CONTEXT_OFFSET_XAX (G_STRUCT_OFFSET (ResinCpuContext, rax))
#  define RESIN_CPU_CONTEXT_OFFSET_XCX (G_STRUCT_OFFSET (ResinCpuContext, rcx))
#  define RESIN_CPU_CONTEXT_OFFSET_XDX (G_STRUCT_OFFSET (ResinCpuContext, rdx))
#  define RESIN_CPU_CONTEXT_OFFSET_XBX (G_STRUCT_OFFSET (ResinCpuContext, rbx))
#  define RESIN_CPU_CONTEXT_OFFSET_XSP (G_STRUCT_OFFSET (ResinCpuContext, rsp))
#  define RESIN_CPU_CONTEXT_OFFSET_XBP (G_STRUCT_OFFSET (ResinCpuContext, rbp))
#  define RESIN_CPU_CONTEXT_OFFSET_XSI (G_STRUCT_OFFSET (ResinCpuContext, rsi))
#  define RESIN_CPU_CONTEXT_OFFSET_XDI (G_STRUCT_OFFSET (ResinCpuContext, rdi))
#  define RESIN_CPU_CONTEXT_OFFSET_XIP (G_STRUCT_OFFSET (ResinCpuContext, rip))
# else
#  define RESIN_CPU_CONTEXT_XAX(c) ((c)->eax)
#  define RESIN_CPU_CONTEXT_XCX(c) ((c)->ecx)
#  define RESIN_CPU_CONTEXT_XDX(c) ((c)->edx)
#  define RESIN_CPU_CONTEXT_XBX(c) ((c)->ebx)
#  define RESIN_CPU_CONTEXT_XSP(c) ((c)->esp)
#  define RESIN_CPU_CONTEXT_XBP(c) ((c)->ebp)
#  define RESIN_CPU_CONTEXT_XSI(c) ((c)->esi)
#  define RESIN_CPU_CONTEXT_XDI(c) ((c)->edi)
#  define RESIN_CPU_CONTEXT_XIP(c) ((c)->eip)
#  define RESIN_CPU_CONTEXT_OFFSET_XAX (G_STRUCT_OFFSET (ResinCpuContext, eax))
#  define RESIN_CPU_CONTEXT_OFFSET_XCX (G_STRUCT_OFFSET (ResinCpuContext, ecx))
#  define RESIN_CPU_CONTEXT_OFFSET_XDX (G_STRUCT_OFFSET (ResinCpuContext, edx))
#  define RESIN_CPU_CONTEXT_OFFSET_XBX (G_STRUCT_OFFSET (ResinCpuContext, ebx))
#  define RESIN_CPU_CONTEXT_OFFSET_XSP (G_STRUCT_OFFSET (ResinCpuContext, esp))
#  define RESIN_CPU_CONTEXT_OFFSET_XBP (G_STRUCT_OFFSET (ResinCpuContext, ebp))
#  define RESIN_CPU_CONTEXT_OFFSET_XSI (G_STRUCT_OFFSET (ResinCpuContext, esi))
#  define RESIN_CPU_CONTEXT_OFFSET_XDI (G_STRUCT_OFFSET (ResinCpuContext, edi))
#  define RESIN_CPU_CONTEXT_OFFSET_XIP (G_STRUCT_OFFSET (ResinCpuContext, eip))
# endif
#endif

#define RESIN_MAX_PATH                 260
#define RESIN_MAX_TYPE_NAME             16
#define RESIN_MAX_SYMBOL_NAME         2048

#define RESIN_MAX_THREADS              768
#define RESIN_MAX_CALL_DEPTH            32
#define RESIN_MAX_BACKTRACE_DEPTH       16
#define RESIN_MAX_WORST_CASE_INFO_SIZE 128

#define RESIN_MAX_LISTENERS_PER_FUNCTION 2
#define RESIN_MAX_LISTENER_DATA       1024

#define RESIN_MAX_THREAD_RANGES 2

#if defined (HAVE_I386)
# if GLIB_SIZEOF_VOID_P == 8
#  define RESIN_CPU_MODE CS_MODE_64
#  define RESIN_X86_THUNK
# else
#  define RESIN_CPU_MODE CS_MODE_32
#  define RESIN_X86_THUNK RESIN_FASTCALL
# endif
#else
# if G_BYTE_ORDER == G_LITTLE_ENDIAN
#  define RESIN_CPU_MODE CS_MODE_LITTLE_ENDIAN
# else
#  define RESIN_CPU_MODE CS_MODE_BIG_ENDIAN
# endif
#endif
#if !defined (G_OS_WIN32) && GLIB_SIZEOF_VOID_P == 8
# define RESIN_X86_THUNK_REG_ARG0 RESIN_X86_XDI
# define RESIN_X86_THUNK_REG_ARG1 RESIN_X86_XSI
#else
# define RESIN_X86_THUNK_REG_ARG0 RESIN_X86_XCX
# define RESIN_X86_THUNK_REG_ARG1 RESIN_X86_XDX
#endif
#define RESIN_RED_ZONE_SIZE 128

#if defined (_M_IX86) || defined (__i386__)
# ifdef _MSC_VER
#  define RESIN_CDECL __cdecl
#  define RESIN_STDCALL __stdcall
#  define RESIN_FASTCALL __fastcall
# else
#  define RESIN_CDECL __attribute__ ((cdecl))
#  define RESIN_STDCALL __attribute__ ((stdcall))
#  define RESIN_FASTCALL __attribute__ ((fastcall))
# endif
#else
# define RESIN_CDECL
# define RESIN_STDCALL
# define RESIN_FASTCALL
#endif

#ifdef _MSC_VER
# define RESIN_NOINLINE __declspec (noinline)
#else
# define RESIN_NOINLINE __attribute__ ((noinline))
#endif

#define RESIN_ALIGN_POINTER(t, p, b) \
    ((t) GSIZE_TO_POINTER (((GPOINTER_TO_SIZE (p) + ((gsize) (b - 1))) & \
        ~((gsize) (b - 1)))))
#define RESIN_ALIGN_SIZE(s, b) \
    ((((gsize) s) + ((gsize) (b - 1))) & ~((gsize) (b - 1)))
#define RESIN_ALIGN_UINT64(s, b) \
    ((((guint64) s) + ((guint64) (b - 1))) & ~((guint64) (b - 1)))

#define RESIN_FUNCPTR_TO_POINTER(f) (GSIZE_TO_POINTER (f))
#define RESIN_POINTER_TO_FUNCPTR(t, p) ((t) GPOINTER_TO_SIZE (p))

#define RESIN_INT2_MASK  0x00000003U
#define RESIN_INT3_MASK  0x00000007U
#define RESIN_INT4_MASK  0x0000000fU
#define RESIN_INT5_MASK  0x0000001fU
#define RESIN_INT6_MASK  0x0000003fU
#define RESIN_INT8_MASK  0x000000ffU
#define RESIN_INT10_MASK 0x000003ffU
#define RESIN_INT11_MASK 0x000007ffU
#define RESIN_INT12_MASK 0x00000fffU
#define RESIN_INT14_MASK 0x00003fffU
#define RESIN_INT16_MASK 0x0000ffffU
#define RESIN_INT18_MASK 0x0003ffffU
#define RESIN_INT19_MASK 0x0007ffffU
#define RESIN_INT24_MASK 0x00ffffffU
#define RESIN_INT26_MASK 0x03ffffffU
#define RESIN_INT28_MASK 0x0fffffffU
#define RESIN_INT32_MASK 0xffffffffU

#define RESIN_IS_WITHIN_UINT7_RANGE(i) \
    (((gint64) (i)) >= G_GINT64_CONSTANT (0) && \
     ((gint64) (i)) <= G_GINT64_CONSTANT (127))
#define RESIN_IS_WITHIN_UINT8_RANGE(i) \
    (((gint64) (i)) >= G_GINT64_CONSTANT (0) && \
     ((gint64) (i)) <= G_GINT64_CONSTANT (255))
#define RESIN_IS_WITHIN_INT8_RANGE(i) \
    (((gint64) (i)) >= G_GINT64_CONSTANT (-128) && \
     ((gint64) (i)) <= G_GINT64_CONSTANT (127))
#define RESIN_IS_WITHIN_INT11_RANGE(i) \
    (((gint64) (i)) >= G_GINT64_CONSTANT (-1024) && \
     ((gint64) (i)) <= G_GINT64_CONSTANT (1023))
#define RESIN_IS_WITHIN_INT14_RANGE(i) \
    (((gint64) (i)) >= G_GINT64_CONSTANT (-8192) && \
     ((gint64) (i)) <= G_GINT64_CONSTANT (8191))
#define RESIN_IS_WITHIN_INT16_RANGE(i) \
    (((gint64) (i)) >= G_GINT64_CONSTANT (-32768) && \
     ((gint64) (i)) <= G_GINT64_CONSTANT (32767))
#define RESIN_IS_WITHIN_INT18_RANGE(i) \
    (((gint64) (i)) >= G_GINT64_CONSTANT (-131072) && \
     ((gint64) (i)) <= G_GINT64_CONSTANT (131071))
#define RESIN_IS_WITHIN_INT19_RANGE(i) \
    (((gint64) (i)) >= G_GINT64_CONSTANT (-262144) && \
     ((gint64) (i)) <= G_GINT64_CONSTANT (262143))
#define RESIN_IS_WITHIN_INT20_RANGE(i) \
    (((gint64) (i)) >= G_GINT64_CONSTANT (-524288) && \
     ((gint64) (i)) <= G_GINT64_CONSTANT (524287))
#define RESIN_IS_WITHIN_INT21_RANGE(i) \
    (((gint64) (i)) >= G_GINT64_CONSTANT (-1048576) && \
     ((gint64) (i)) <= G_GINT64_CONSTANT (1048575))
#define RESIN_IS_WITHIN_INT24_RANGE(i) \
    (((gint64) (i)) >= G_GINT64_CONSTANT (-8388608) && \
     ((gint64) (i)) <= G_GINT64_CONSTANT (8388607))
#define RESIN_IS_WITHIN_INT26_RANGE(i) \
    (((gint64) (i)) >= G_GINT64_CONSTANT (-33554432) && \
     ((gint64) (i)) <= G_GINT64_CONSTANT (33554431))
#define RESIN_IS_WITHIN_INT28_RANGE(i) \
    (((gint64) (i)) >= G_GINT64_CONSTANT (-134217728) && \
     ((gint64) (i)) <= G_GINT64_CONSTANT (134217727))
#define RESIN_IS_WITHIN_INT32_RANGE(i) \
    (((gint64) (i)) >= (gint64) G_MININT32 && \
     ((gint64) (i)) <= (gint64) G_MAXINT32)

#ifdef G_NORETURN
# define RESIN_NORETURN G_NORETURN
#else
# define RESIN_NORETURN
#endif

RESIN_API GQuark resin_error_quark (void);

RESIN_API RESIN_NORETURN void resin_panic (const gchar * format, ...)
    G_ANALYZER_NORETURN;

RESIN_API ResinCpuFeatures resin_query_cpu_features (void);

RESIN_API gpointer resin_cpu_context_get_nth_argument (ResinCpuContext * self,
    guint n);
RESIN_API void resin_cpu_context_replace_nth_argument (ResinCpuContext * self,
    guint n, gpointer value);
RESIN_API gpointer resin_cpu_context_get_return_value (ResinCpuContext * self);
RESIN_API void resin_cpu_context_replace_return_value (ResinCpuContext * self,
    gpointer value);

#define RESIN_TYPE_CPU_CONTEXT (resin_cpu_context_get_type ())
RESIN_API GType resin_cpu_context_get_type (void) G_GNUC_CONST;
RESIN_API ResinCpuContext * resin_cpu_context_copy (
    const ResinCpuContext * cpu_context);
RESIN_API void resin_cpu_context_free (ResinCpuContext * cpu_context);

RESIN_API GType resin_address_get_type (void) G_GNUC_CONST;

G_END_DECLS

#endif
