#ifndef __RESINDEFS_H__
#define __RESINDEFS_H__

#include <capstone.h>
#include <glib.h>

#define RESIN_ADDRESS(a) ((ResinAddress) (guintptr) (a))

typedef guint64 ResinAddress;
typedef guint ResinOS;
typedef guint ResinCallingConvention;
typedef guint ResinAbiType;
typedef guint ResinCpuType;
typedef guint ResinCpuFeatures;
typedef guint ResinInstructionEncoding;
typedef guint ResinArgType;
typedef struct _ResinArgument ResinArgument;
typedef guint ResinBranchHint;
typedef struct _ResinCpuContext ResinCpuContext;
#if defined (HAVE_I386)
typedef guint ResinX86Reg;
typedef x86_reg ResinCpuReg;
#elif defined (HAVE_ARM)
typedef arm_reg ResinCpuReg;
#elif defined (HAVE_ARM64)
typedef arm64_reg ResinCpuReg;
#elif defined (HAVE_MIPS)
typedef mips_reg ResinCpuReg;
#endif
typedef union _ResinX86VectorReg ResinX86VectorReg;
typedef union _ResinArmVectorReg ResinArmVectorReg;
typedef union _ResinArm64VectorReg ResinArm64VectorReg;
typedef struct _ResinMemoryRange ResinMemoryRange;

enum _ResinCallingConvention
{
  RESIN_CALL_CAPI,
  RESIN_CALL_SYSAPI
};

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

union _ResinArmVectorReg
{
  guint8 q[16];
  gdouble d[2];
  gfloat s[4];
};

union _ResinArm64VectorReg
{
  guint8 q[16];
  gdouble d;
  gfloat s;
  guint16 h;
  guint8 b;
};

struct _ResinCpuContext
{
#if defined (HAVE_I386) && GLIB_SIZEOF_VOID_P == 4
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
#elif defined (HAVE_I386) && GLIB_SIZEOF_VOID_P == 8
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
#elif defined (HAVE_ARM)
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
#elif defined (HAVE_ARM64)
  guint64 pc;
  guint64 sp;
  guint64 nzcv;

  guint64 x[29];
  guint64 fp;
  guint64 lr;

  ResinArm64VectorReg v[32];
#elif defined (HAVE_MIPS)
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
#endif
};

struct _ResinMemoryRange
{
  ResinAddress base_address;
  gsize size;
};

#endif
