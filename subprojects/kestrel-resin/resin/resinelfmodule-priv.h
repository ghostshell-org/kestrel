/*
 * Copyright (C) 2023-2026 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#ifndef __RESIN_ELF_MODULE_PRIV_H__
#define __RESIN_ELF_MODULE_PRIV_H__

#include "resinelfmodule.h"

#define RESIN_ELF_MAGIC "\177ELF"
#define RESIN_ELF_VERSION_CURRENT 1

#define RESIN_ELF_ST_BIND(v) ((v) >> 4)
#define RESIN_ELF_ST_TYPE(v) ((v) & RESIN_INT4_MASK)
#define RESIN_ELF_ST_INFO(b, t) (((b) << 4) | ((t) & RESIN_INT4_MASK))

#define RESIN_STN_UNDEF 0

#define RESIN_ELF_NOTE_OWNER_GNU "GNU"
#define RESIN_ELF_NOTE_GNU_BUILD_ID 3

G_BEGIN_DECLS

typedef struct _ResinElfIdentity ResinElfIdentity;
typedef struct _ResinElfEhdr ResinElfEhdr;
typedef struct _ResinElfEhdr32 ResinElfEhdr32;
typedef struct _ResinElfPhdr ResinElfPhdr;
typedef struct _ResinElfPhdr32 ResinElfPhdr32;
typedef struct _ResinElfShdr ResinElfShdr;
typedef struct _ResinElfShdr32 ResinElfShdr32;
typedef struct _ResinElfSym ResinElfSym;
typedef struct _ResinElfSym32 ResinElfSym32;
typedef struct _ResinElfDyn ResinElfDyn;
typedef struct _ResinElfDyn32 ResinElfDyn32;

struct _ResinElfIdentity
{
  guint32 magic;
  guint8 klass;
  guint8 data_encoding;
  guint8 version;
  guint8 os_abi;
  guint8 os_abi_version;
  guint8 padding[7];
};

typedef enum {
  RESIN_ELF_CLASS_NONE,
  RESIN_ELF_CLASS_32,
  RESIN_ELF_CLASS_64,
} ResinElfClass;

typedef enum {
  RESIN_ELF_DATA_ENCODING_NONE,
  RESIN_ELF_DATA_ENCODING_LSB,
  RESIN_ELF_DATA_ENCODING_MSB,
} ResinElfDataEncoding;

struct _ResinElfEhdr
{
  ResinElfIdentity identity;
  guint16 type;
  guint16 machine;
  guint32 version;
  guint64 entry;
  guint64 phoff;
  guint64 shoff;
  guint32 flags;
  guint16 ehsize;
  guint16 phentsize;
  guint16 phnum;
  guint16 shentsize;
  guint16 shnum;
  guint16 shstrndx;
};

struct _ResinElfEhdr32
{
  ResinElfIdentity identity;
  guint16 type;
  guint16 machine;
  guint32 version;
  guint32 entry;
  guint32 phoff;
  guint32 shoff;
  guint32 flags;
  guint16 ehsize;
  guint16 phentsize;
  guint16 phnum;
  guint16 shentsize;
  guint16 shnum;
  guint16 shstrndx;
};

struct _ResinElfPhdr
{
  guint32 type;
  guint32 flags;
  guint64 offset;
  guint64 vaddr;
  guint64 paddr;
  guint64 filesz;
  guint64 memsz;
  guint64 align;
};

struct _ResinElfPhdr32
{
  guint32 type;
  guint32 offset;
  guint32 vaddr;
  guint32 paddr;
  guint32 filesz;
  guint32 memsz;
  guint32 flags;
  guint32 align;
};

typedef enum {
  RESIN_ELF_PHDR_NULL,
  RESIN_ELF_PHDR_LOAD,
  RESIN_ELF_PHDR_DYNAMIC,
  RESIN_ELF_PHDR_INTERP,
  RESIN_ELF_PHDR_NOTE,
  RESIN_ELF_PHDR_SHLIB,
  RESIN_ELF_PHDR_PHDR,
  RESIN_ELF_PHDR_TLS,
  RESIN_ELF_PHDR_GNU_EH_FRAME = 0x6474e550,
  RESIN_ELF_PHDR_GNU_STACK    = 0x6474e551,
  RESIN_ELF_PHDR_GNU_RELRO    = 0x6474e552,
  RESIN_ELF_PHDR_GNU_PROPERTY = 0x6474e553,
  RESIN_ELF_PHDR_SUNWBSS      = 0x6ffffffa,
  RESIN_ELF_PHDR_SUNWSTACK    = 0x6ffffffb,
} ResinElfPhdrType;

typedef enum {
  RESIN_ELF_PHDR_X = (1 << 0),
  RESIN_ELF_PHDR_W = (1 << 1),
  RESIN_ELF_PHDR_R = (1 << 2),
} ResinElfPhdrFlags;

struct _ResinElfShdr
{
  guint32 name;
  guint32 type;
  guint64 flags;
  guint64 addr;
  guint64 offset;
  guint64 size;
  guint32 link;
  guint32 info;
  guint64 addralign;
  guint64 entsize;
};

struct _ResinElfShdr32
{
  guint32 name;
  guint32 type;
  guint32 flags;
  guint32 addr;
  guint32 offset;
  guint32 size;
  guint32 link;
  guint32 info;
  guint32 addralign;
  guint32 entsize;
};

struct _ResinElfDyn
{
  gint64 tag;
  guint64 val;
};

struct _ResinElfDyn32
{
  gint32 tag;
  guint32 val;
};

struct _ResinElfSym
{
  guint32 name;
  guint8 info;
  guint8 other;
  guint16 shndx;
  guint64 value;
  guint64 size;
};

struct _ResinElfSym32
{
  guint32 name;
  guint32 value;
  guint32 size;
  guint8 info;
  guint8 other;
  guint16 shndx;
};

G_GNUC_INTERNAL void _resin_elf_module_enumerate_default_dynamic_symbols (
    ResinElfModule * self, ResinFoundElfSymbolFunc func, gpointer user_data);
G_GNUC_INTERNAL ResinAddress _resin_elf_module_get_dynamic_address (
    ResinElfModule * self);

G_END_DECLS

#endif
