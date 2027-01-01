/*
 * Copyright (C) 2020-2026 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#ifndef __RESIN_FIXUP_CHAIN_PROCESSOR_H__
#define __RESIN_FIXUP_CHAIN_PROCESSOR_H__

#include <mach-o/loader.h>
#include <stddef.h>

# ifndef __RESIN_MACHO_MODULE_H__

typedef struct _ResinChainedFixupsHeader ResinChainedFixupsHeader;

typedef struct _ResinChainedStartsInImage ResinChainedStartsInImage;
typedef struct _ResinChainedStartsInSegment ResinChainedStartsInSegment;
typedef uint16_t ResinChainedPtrFormat;

typedef struct _ResinChainedPtr64Rebase ResinChainedPtr64Rebase;
typedef struct _ResinChainedPtr64Bind ResinChainedPtr64Bind;
typedef struct _ResinChainedPtrArm64eRebase ResinChainedPtrArm64eRebase;
typedef struct _ResinChainedPtrArm64eBind ResinChainedPtrArm64eBind;
typedef struct _ResinChainedPtrArm64eBind24 ResinChainedPtrArm64eBind24;
typedef struct _ResinChainedPtrArm64eAuthRebase ResinChainedPtrArm64eAuthRebase;
typedef struct _ResinChainedPtrArm64eAuthBind ResinChainedPtrArm64eAuthBind;
typedef struct _ResinChainedPtrArm64eAuthBind24 ResinChainedPtrArm64eAuthBind24;

typedef uint32_t ResinChainedImportFormat;
typedef uint32_t ResinChainedSymbolFormat;

typedef struct _ResinChainedImport ResinChainedImport;
typedef struct _ResinChainedImportAddend ResinChainedImportAddend;
typedef struct _ResinChainedImportAddend64 ResinChainedImportAddend64;

struct _ResinChainedFixupsHeader
{
  uint32_t fixups_version;
  uint32_t starts_offset;
  uint32_t imports_offset;
  uint32_t symbols_offset;
  uint32_t imports_count;
  ResinChainedImportFormat imports_format;
  ResinChainedSymbolFormat symbols_format;
};

struct _ResinChainedStartsInImage
{
  uint32_t seg_count;
  uint32_t seg_info_offset[1];
};

struct _ResinChainedStartsInSegment
{
  uint32_t size;
  uint16_t page_size;
  ResinChainedPtrFormat pointer_format;
  uint64_t segment_offset;
  uint32_t max_valid_pointer;
  uint16_t page_count;
  uint16_t page_start[1];
};

enum _ResinChainedPtrStart
{
  RESIN_CHAINED_PTR_START_NONE  = 0xffff,
  RESIN_CHAINED_PTR_START_MULTI = 0x8000,
  RESIN_CHAINED_PTR_START_LAST  = 0x8000,
};

enum _ResinChainedPtrFormat
{
  RESIN_CHAINED_PTR_ARM64E              =  1,
  RESIN_CHAINED_PTR_64                  =  2,
  RESIN_CHAINED_PTR_32                  =  3,
  RESIN_CHAINED_PTR_32_CACHE            =  4,
  RESIN_CHAINED_PTR_32_FIRMWARE         =  5,
  RESIN_CHAINED_PTR_64_OFFSET           =  6,
  RESIN_CHAINED_PTR_ARM64E_OFFSET       =  7,
  RESIN_CHAINED_PTR_ARM64E_KERNEL       =  7,
  RESIN_CHAINED_PTR_64_KERNEL_CACHE     =  8,
  RESIN_CHAINED_PTR_ARM64E_USERLAND     =  9,
  RESIN_CHAINED_PTR_ARM64E_FIRMWARE     = 10,
  RESIN_CHAINED_PTR_X86_64_KERNEL_CACHE = 11,
  RESIN_CHAINED_PTR_ARM64E_USERLAND24   = 12,
};

struct _ResinChainedPtr64Rebase
{
  uint64_t target   : 36,
           high8    :  8,
           reserved :  7,
           next     : 12,
           bind     :  1;
};

struct _ResinChainedPtr64Bind
{
  uint64_t ordinal  : 24,
           addend   :  8,
           reserved : 19,
           next     : 12,
           bind     :  1;
};

struct _ResinChainedPtrArm64eRebase
{
  uint64_t target : 43,
           high8  :  8,
           next   : 11,
           bind   :  1,
           auth   :  1;
};

struct _ResinChainedPtrArm64eBind
{
  uint64_t ordinal : 16,
           zero    : 16,
           addend  : 19,
           next    : 11,
           bind    :  1,
           auth    :  1;
};

struct _ResinChainedPtrArm64eBind24
{
  uint64_t ordinal : 24,
           zero    :  8,
           addend  : 19,
           next    : 11,
           bind    :  1,
           auth    :  1;
};

struct _ResinChainedPtrArm64eAuthRebase
{
  uint64_t target    : 32,
           diversity : 16,
           addr_div  :  1,
           key       :  2,
           next      : 11,
           bind      :  1,
           auth      :  1;
};

struct _ResinChainedPtrArm64eAuthBind
{
  uint64_t ordinal   : 16,
           zero      : 16,
           diversity : 16,
           addr_div  :  1,
           key       :  2,
           next      : 11,
           bind      :  1,
           auth      :  1;
};

struct _ResinChainedPtrArm64eAuthBind24
{
  uint64_t ordinal   : 24,
           zero      :  8,
           diversity : 16,
           addr_div  :  1,
           key       :  2,
           next      : 11,
           bind      :  1,
           auth      :  1;
};

enum _ResinChainedImportFormat
{
  RESIN_CHAINED_IMPORT          = 1,
  RESIN_CHAINED_IMPORT_ADDEND   = 2,
  RESIN_CHAINED_IMPORT_ADDEND64 = 3,
};

enum _ResinChainedSymbolFormat
{
  RESIN_CHAINED_SYMBOL_UNCOMPRESSED,
  RESIN_CHAINED_SYMBOL_ZLIB_COMPRESSED,
};

struct _ResinChainedImport
{
  uint32_t lib_ordinal :  8,
           weak_import :  1,
           name_offset : 23;
};

struct _ResinChainedImportAddend
{
  uint32_t lib_ordinal :  8,
           weak_import :  1,
           name_offset : 23;
  int32_t  addend;
};

struct _ResinChainedImportAddend64
{
  uint64_t lib_ordinal : 16,
           weak_import :  1,
           reserved    : 15,
           name_offset : 32;
  uint64_t addend;
};

# endif

void resin_process_chained_fixups (const ResinChainedFixupsHeader * fixups_header,
    struct mach_header_64 * mach_header, size_t preferred_base_address,
    void ** bound_pointers);

#endif
