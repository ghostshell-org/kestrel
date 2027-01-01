/*
 * Copyright (C) 2026 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#include "resinmapper.h"
#include "resinmemory-priv.h"
#include "resinmodule-windows.h"
#include "resinnativeprocessmemory.h"
#include "resinpemodule.h"
#include "resin/resinwindows.h"
#if defined (HAVE_I386)
# include "resinx86writer.h"
#elif defined (HAVE_ARM64)
# include "resinarm64writer.h"
#endif

#include <capstone.h>
#include <tlhelp32.h>
#include <gio/gio.h>

#define RESIN_PE_MAPPER_CODE_BASE_SIZE 512
#define RESIN_PE_MAPPER_TLS_CALL_SIZE 128
#define RESIN_PE_MAPPER_UNWIND_SIZE 128
#define RESIN_PE_MAPPER_ENTRY_CALL_SIZE 128
#define RESIN_PE_MAPPER_LEGACY_TLS_SIZE 1536

#define RESIN_PE_TLS_THUNK_PATCH_SIZE 5
#define RESIN_PE_TLS_HOOK_MAX_DISTANCE 0x70000000
#define RESIN_PE_TLS_HOOK_CODE_SIZE 512
#define RESIN_PE_TLS_SHARED_SIZE 0x2000
#define RESIN_PE_TLS_SHARED_MAGIC G_GUINT64_CONSTANT (0x4750655f544c5301)
#define RESIN_PE_TLS_HANDLER_OFFSET 0x1000
#define RESIN_PE_TLS_ENTRIES_OFFSET 24
#define RESIN_PE_TLS_ENTRY_CAPACITY \
    ((RESIN_PE_TLS_HANDLER_OFFSET - RESIN_PE_TLS_ENTRIES_OFFSET) / \
        sizeof (ResinPeTlsEntry))

#define RESIN_ARM64_MOV_X1_XZR 0xaa1f03e1
#define RESIN_ARM64_LDR_X16_PC_PLUS_12 0x58000070
#define RESIN_ARM64_BR_X16 0xd61f0200
#define RESIN_ARM64_RET 0xd65f03c0

#define RESIN_PE_DLL_PROCESS_DETACH 0
#define RESIN_PE_DLL_PROCESS_ATTACH 1

#define RESIN_PE_DEFAULT_COOKIE_32 0xbb40e64e
#define RESIN_PE_DEFAULT_COOKIE_64 G_GUINT64_CONSTANT (0x00002b992ddfa232)
#define RESIN_PE_COOKIE_MASK_64 G_GUINT64_CONSTANT (0x0000ffffffffffff)

#define RESIN_PE_VIEW_UNMAP 2
#define RESIN_PE_ALLOCATION_GRANULARITY 0x10000
#define RESIN_PE_MAX_PLACEMENT_ATTEMPTS 3

#define RESIN_PE_STAGED(self, address) \
    ((self)->staging + ((address) - (self)->image_address))

#if GLIB_SIZEOF_VOID_P == 8
# define RESIN_PE_LOADER_ENTRY_SIZE 0x200
# define RESIN_PE_LOADER_ENTRY_DLL_BASE_OFFSET 0x30
# define RESIN_PE_TEB_SELF_OFFSET 0x30
# define RESIN_PE_TEB_PROCESS_ID_OFFSET 0x40
# define RESIN_PE_TEB_PEB_OFFSET 0x60
# define RESIN_PE_TEB_TLS_POINTER_OFFSET 0x58
# define RESIN_PE_PEB_PROCESS_HEAP_OFFSET 0x30
#else
# define RESIN_PE_LOADER_ENTRY_SIZE 0x100
# define RESIN_PE_LOADER_ENTRY_DLL_BASE_OFFSET 0x18
# define RESIN_PE_TEB_SELF_OFFSET 0x18
# define RESIN_PE_TEB_PROCESS_ID_OFFSET 0x20
# define RESIN_PE_TEB_PEB_OFFSET 0x30
# define RESIN_PE_TEB_TLS_POINTER_OFFSET 0x2c
# define RESIN_PE_PEB_PROCESS_HEAP_OFFSET 0x18
#endif

#define RESIN_PE_THREAD_BASIC_INFORMATION 0
#define RESIN_PE_LEGACY_TLS_FRAME_SIZE \
    (RESIN_ALIGN_SIZE (sizeof (ResinPeLegacyTlsFrame) + \
        (3 * GLIB_SIZEOF_VOID_P), 16) - (3 * GLIB_SIZEOF_VOID_P))

#define RESIN_PE_TLS_HEAD_MAX_INSNS 64
#define RESIN_PE_NT_HEADERS_TLS_DIRECTORY_OFFSET \
    G_STRUCT_OFFSET (IMAGE_NT_HEADERS, \
        OptionalHeader.DataDirectory[RESIN_PE_DIRECTORY_TLS])

#define RESIN_PE_ARM64_MAX_VALUES (5 * RESIN_PE_TLS_HEAD_MAX_INSNS)
#define RESIN_PE_ARM64_MAX_FUNCTION_INSNS 4096
#define RESIN_PE_ARM64_IP0 16
#define RESIN_PE_ARM64_PLATFORM_REG 18
#define RESIN_PE_ARM64_SP 31
#define RESIN_PE_ARM64_ZR 31
#define RESIN_PE_ARM64_UNKNOWN 0
#define RESIN_PE_ARM64_ENTRY 1
#define RESIN_PE_ARM64_STACK 2

#if defined (HAVE_I386) && GLIB_SIZEOF_VOID_P == 4
# define RESIN_PE_TLS_ENTRY_REG X86_REG_ECX
# define RESIN_PE_TLS_ENTRY_SLOT 8
# define RESIN_PE_TLS_RETURN_REG X86_REG_EAX
# define RESIN_PE_TEB_SEGMENT_REG X86_REG_FS
#elif defined (HAVE_I386)
# define RESIN_PE_TLS_ENTRY_REG X86_REG_RCX
# define RESIN_PE_TLS_RETURN_REG X86_REG_RAX
# define RESIN_PE_TEB_SEGMENT_REG X86_REG_GS
#endif

#define RESIN_TYPE_PE_MAPPER (resin_pe_mapper_get_type ())
G_DECLARE_FINAL_TYPE (ResinPeMapper, resin_pe_mapper, RESIN, PE_MAPPER, GObject)

typedef struct _ResinPeResolveContext ResinPeResolveContext;
typedef struct _ResinPeFindWritableContext ResinPeFindWritableContext;
typedef struct _ResinPeTlsCollectContext ResinPeTlsCollectContext;
typedef struct _ResinPeEnumerateExportsContext ResinPeEnumerateExportsContext;
typedef struct _ResinPeMatchOrdinalContext ResinPeMatchOrdinalContext;
typedef struct _ResinPeFindSectionContext ResinPeFindSectionContext;
typedef enum _ResinPeArm64InsnKind ResinPeArm64InsnKind;
typedef struct _ResinPeArm64Insn ResinPeArm64Insn;
typedef enum _ResinPeArm64ValueKind ResinPeArm64ValueKind;
typedef struct _ResinPeArm64Value ResinPeArm64Value;
typedef enum _ResinPeArm64EventKind ResinPeArm64EventKind;
typedef struct _ResinPeArm64Event ResinPeArm64Event;
typedef struct _ResinPeArm64Flow ResinPeArm64Flow;
#if defined (HAVE_I386) && GLIB_SIZEOF_VOID_P == 4
typedef struct _ResinPeChpeMetadataX86 ResinPeChpeMetadataX86;
#endif
#if defined (HAVE_I386)
typedef struct _ResinPeX86TlsScanner ResinPeX86TlsScanner;
typedef struct _ResinPeX86FunctionHead ResinPeX86FunctionHead;
typedef struct _ResinPeLegacyTlsEntry ResinPeLegacyTlsEntry;
typedef struct _ResinPeLegacyTlsFrame ResinPeLegacyTlsFrame;
typedef struct _ResinPeThreadBasicInformation ResinPeThreadBasicInformation;
#endif
#if GLIB_SIZEOF_VOID_P == 8 && !defined (HAVE_ARM64)
typedef struct _ResinPeTlsShared ResinPeTlsShared;
typedef struct _ResinPeTlsEntry ResinPeTlsEntry;
typedef struct _ResinPeArm64Thunk ResinPeArm64Thunk;
typedef struct _ResinPeTlsThunks ResinPeTlsThunks;
#endif

#if defined (HAVE_I386) && GLIB_SIZEOF_VOID_P == 4
typedef void (__fastcall * ResinLdrHandleTlsDataFunc) (gpointer entry);
typedef void (__fastcall * ResinLdrReleaseTlsEntryFunc) (gpointer entry,
    gsize flags);
#else
typedef void (* ResinLdrHandleTlsDataFunc) (gpointer entry);
typedef void (* ResinLdrReleaseTlsEntryFunc) (gpointer entry, gsize flags);
#endif
typedef LONG (NTAPI * ResinNtMapViewOfSectionFunc) (HANDLE section_handle,
    HANDLE process_handle, PVOID * base_address, ULONG_PTR zero_bits,
    SIZE_T commit_size, PLARGE_INTEGER section_offset, PSIZE_T view_size,
    DWORD inherit_disposition, ULONG allocation_type, ULONG win32_protect);
typedef LONG (NTAPI * ResinNtUnmapViewOfSectionFunc) (HANDLE process_handle,
    PVOID base_address);
#if defined (HAVE_I386)
typedef void (* ResinEmitThreadFunc) (ResinPeMapper * self, ResinX86Writer * cw);
#endif
#if !defined (HAVE_ARM64)
typedef BOOL (WINAPI * ResinIsWow64Process2Func) (HANDLE process,
    USHORT * process_machine, USHORT * native_machine);
#endif
#if GLIB_SIZEOF_VOID_P == 8 && !defined (HAVE_ARM64)
typedef PVOID (WINAPI * ResinVirtualAlloc2Func) (HANDLE process,
    PVOID base_address, SIZE_T size, ULONG allocation_type,
    ULONG page_protection, MEM_EXTENDED_PARAMETER * extended_parameters,
    ULONG parameter_count);
#endif

struct _ResinPeMapper
{
  GObject parent;

  gchar * name;
  gchar * path;
  GBytes * blob;
  ResinPeModule * module;
  ResinModuleResolver * resolver;
  ResinProcessMemory * target;
  ResinMemoryRange range;
  HANDLE section;
  guint64 section_offset;
  ResinMemoryRange shared_range;

  ResinCpuType cpu_type;
  guint pointer_size;

  gsize vm_size;
  gsize runtime_vm_size;
  gsize runtime_file_size;
  guint tls_callback_count;
  gboolean has_exception_table;

  gpointer runtime;
  guint8 * staging;
  ResinAddress runtime_address;
  ResinAddress image_address;
  gsize constructor_offset;
  gsize destructor_offset;

  ResinAddress entrypoint;
  GArray * tls_callbacks;
  ResinAddress function_table;
  guint function_table_count;
  ResinAddress add_function_table;
  ResinAddress delete_function_table;

  gboolean has_static_tls;
  gboolean tls_via_thread;
  gboolean tls_via_run_once;
  gboolean tls_via_legacy_loader;
  ResinAddress tls_entry;
  ResinAddress tls_handle;
  ResinAddress tls_release;
  ResinAddress tls_thunk;
  ResinAddress tls_shared_region;
  ResinAddress tls_shared_entry;
  ResinAddress create_thread;
  ResinAddress wait_for_single_object;
  ResinAddress close_handle;
  ResinAddress tls_thunks;
  ResinAddress run_once_execute_once;
  ResinAddress virtual_protect;
  ResinAddress lock_loader_lock;
  ResinAddress unlock_loader_lock;
  ResinAddress allocate_heap;
  ResinAddress free_heap;
  ResinAddress create_toolhelp_snapshot;
  ResinAddress thread32_first;
  ResinAddress thread32_next;
  ResinAddress open_thread;
  ResinAddress query_information_thread;
};

enum
{
  PROP_0,
  PROP_NAME,
  PROP_PATH,
  PROP_BLOB,
  PROP_RESOLVER
};

struct _ResinPeResolveContext
{
  ResinPeMapper * mapper;
  GHashTable * modules;
  gboolean success;
  GError ** error;
};

struct _ResinPeFindWritableContext
{
  guint32 rva;
};

struct _ResinPeTlsCollectContext
{
  ResinPeMapper * mapper;
  GArray * callbacks;
};

struct _ResinPeEnumerateExportsContext
{
  ResinFoundExportFunc func;
  gpointer user_data;

  ResinPeMapper * mapper;
};

struct _ResinPeMatchOrdinalContext
{
  guint16 ordinal;
  guint32 rva;
  gboolean found;
};

struct _ResinPeFindSectionContext
{
  guint32 rva;
  ResinPageProtection protection;
};

enum _ResinPeArm64InsnKind
{
  RESIN_PE_ARM64_INSN_OTHER,
  RESIN_PE_ARM64_INSN_MOV_REG,
  RESIN_PE_ARM64_INSN_MOV_IMM,
  RESIN_PE_ARM64_INSN_ADD_IMM,
  RESIN_PE_ARM64_INSN_AND_IMM,
  RESIN_PE_ARM64_INSN_LOAD,
  RESIN_PE_ARM64_INSN_LOAD_PAIR,
  RESIN_PE_ARM64_INSN_STORE,
  RESIN_PE_ARM64_INSN_CALL,
  RESIN_PE_ARM64_INSN_CALL_INDIRECT,
  RESIN_PE_ARM64_INSN_JUMP,
  RESIN_PE_ARM64_INSN_BRANCH_IF,
  RESIN_PE_ARM64_INSN_EXIT,
  RESIN_PE_ARM64_INSN_CLEAR_BITS,
  RESIN_PE_ARM64_INSN_INVERT,
  RESIN_PE_ARM64_INSN_AND_REG,
  RESIN_PE_ARM64_INSN_WRITE
};

struct _ResinPeArm64Insn
{
  ResinPeArm64InsnKind kind;
  guint rt;
  guint rt2;
  guint rn;
  guint rm;
  gint64 imm;
  guint size;
};

enum _ResinPeArm64ValueKind
{
  RESIN_PE_ARM64_VALUE_UNKNOWN,
  RESIN_PE_ARM64_VALUE_ENTRY,
  RESIN_PE_ARM64_VALUE_STACK,
  RESIN_PE_ARM64_VALUE_CONSTANT,
  RESIN_PE_ARM64_VALUE_CALL_RESULT,
  RESIN_PE_ARM64_VALUE_LOAD,
  RESIN_PE_ARM64_VALUE_ADDRESS,
  RESIN_PE_ARM64_VALUE_INVERTED
};

struct _ResinPeArm64Value
{
  ResinPeArm64ValueKind kind;
  guint parent;
  gint64 offset;
};

enum _ResinPeArm64EventKind
{
  RESIN_PE_ARM64_EVENT_CALL,
  RESIN_PE_ARM64_EVENT_LOAD,
  RESIN_PE_ARM64_EVENT_STORE,
  RESIN_PE_ARM64_EVENT_CLEAR_BITS
};

struct _ResinPeArm64Event
{
  ResinPeArm64EventKind kind;
  guint value;
  guint address;
  guint size;
  guint args[4];
};

struct _ResinPeArm64Flow
{
  ResinPeArm64Value values[RESIN_PE_ARM64_MAX_VALUES];
  guint num_values;
  ResinPeArm64Event events[RESIN_PE_TLS_HEAD_MAX_INSNS];
  guint num_events;
  guint regs[32];
  guint num_calls;
};

#if defined (HAVE_I386) && GLIB_SIZEOF_VOID_P == 4
struct _ResinPeChpeMetadataX86
{
  guint32 version;
  guint32 code_address_range_offset;
  guint32 code_address_range_count;
  guint32 exception_handler_function_pointer;
  guint32 dispatch_call_function_pointer;
  guint32 dispatch_indirect_call_function_pointer;
  guint32 dispatch_indirect_call_cfg_function_pointer;
};
#endif

#if defined (HAVE_I386)
struct _ResinPeX86FunctionHead
{
  cs_insn insns[RESIN_PE_TLS_HEAD_MAX_INSNS];
  cs_detail details[RESIN_PE_TLS_HEAD_MAX_INSNS];
  size_t count;
};

struct _ResinPeX86TlsScanner
{
  csh cs;
  cs_insn * insn;
  ResinAddress base;
  ResinAddress limit;
  gboolean legacy;
  ResinAddress handle;
  ResinAddress release;
  ResinAddress list;
  ResinAddress count;
  ResinPeX86FunctionHead head;
};

struct _ResinPeLegacyTlsEntry
{
  LIST_ENTRY links;
  IMAGE_TLS_DIRECTORY tls;
};

struct _ResinPeThreadBasicInformation
{
  LONG exit_status;
  gpointer teb_base_address;
  gpointer client_id[2];
  ULONG_PTR affinity_mask;
  LONG priority;
  LONG base_priority;
};

struct _ResinPeLegacyTlsFrame
{
  THREADENTRY32 thread;
  ResinPeThreadBasicInformation info;
  gpointer heap;
  ULONG_PTR cookie;
  guint32 index;
};
#endif

#if GLIB_SIZEOF_VOID_P == 8 && !defined (HAVE_ARM64)
struct _ResinPeTlsShared
{
  guint64 magic;
  guint32 used;
  guint32 live;
  guint8 orig[8];
};

struct _ResinPeTlsEntry
{
  ResinAddress index_slot;
  ResinAddress template_start;
  ResinAddress template_size;
};

struct _ResinPeArm64Thunk
{
  guint32 code[4];
  guint64 target;
};

struct _ResinPeTlsThunks
{
  ResinPeArm64Thunk handle;
  ResinPeArm64Thunk release;
};
#endif

static void resin_pe_mapper_initable_iface_init (gpointer g_iface,
    gpointer iface_data);
static void resin_pe_mapper_iface_init (gpointer g_iface, gpointer iface_data);
static void resin_pe_mapper_dispose (GObject * object);
static void resin_pe_mapper_finalize (GObject * object);
static void resin_pe_mapper_get_property (GObject * object, guint property_id,
    GValue * value, GParamSpec * pspec);
static void resin_pe_mapper_set_property (GObject * object, guint property_id,
    const GValue * value, GParamSpec * pspec);

static gboolean resin_pe_mapper_initable_init (GInitable * initable,
    GCancellable * cancellable, GError ** error);
static void resin_pe_mapper_set_target (ResinMapper * mapper,
    ResinProcessMemory * target);
static gboolean resin_pe_mapper_map (ResinMapper * mapper, gsize extra_size,
    ResinAddress * extra_address, GError ** error);
static void resin_pe_mapper_unmap (ResinMapper * mapper);
static const ResinMemoryRange * resin_pe_mapper_get_range (ResinMapper * mapper);
static ResinAddress resin_pe_mapper_constructor (ResinMapper * mapper);
static ResinAddress resin_pe_mapper_destructor (ResinMapper * mapper);
static ResinAddress resin_pe_mapper_resolve (ResinMapper * mapper,
    const gchar * symbol);
static void resin_pe_mapper_enumerate_exports (ResinMapper * mapper,
    ResinFoundExportFunc func, gpointer user_data);
static void resin_pe_mapper_init_footprint_budget (ResinPeMapper * self);
static gboolean resin_count_tls_callback (ResinAddress rva, gpointer user_data);
static gboolean resin_loader_supports_dynamic_tls (void);
static gboolean resin_pe_mapper_map_shared (ResinPeMapper * self,
    gsize extra_vm_size);
static gsize resin_pe_mapper_compute_shareable_size (ResinPeMapper * self);
static gboolean resin_find_first_writable_section (
    const ResinPeSectionDetails * details, gpointer user_data);
static ResinAddress resin_pe_mapper_find_free_range (ResinPeMapper * self,
    HANDLE process, gsize size);
static gboolean resin_pe_mapper_try_map_shared_at (ResinPeMapper * self,
    HANDLE process, ResinAddress base, gsize total_size);
static gboolean resin_pe_mapper_map_private (ResinPeMapper * self,
    gsize extra_vm_size);
static void resin_pe_mapper_copy_image (ResinPeMapper * self);
static gboolean resin_copy_section (const ResinPeSectionDetails * details,
    gpointer user_data);
static gboolean resin_apply_relocation (const ResinPeRelocationDetails * details,
    gpointer user_data);
static gboolean resin_resolve_import (const ResinPeImportDetails * details,
    gpointer user_data);
static ResinAddress resin_pe_mapper_resolve_ordinal (ResinPeMapper * self,
    ResinModule * module, guint16 ordinal);
static gboolean resin_match_ordinal (const ResinPeExportDetails * details,
    gpointer user_data);
static void resin_pe_mapper_init_security_cookie (ResinPeMapper * self);
static guint64 resin_generate_security_cookie_64 (void);
static guint32 resin_generate_security_cookie_32 (void);
static gboolean resin_collect_tls_callback (ResinAddress rva, gpointer user_data);
static void resin_pe_mapper_prepare_tls (ResinPeMapper * self);
#if defined (HAVE_I386)
static void resin_pe_mapper_prepare_legacy_tls (ResinPeMapper * self);
#endif
static gboolean resin_resolve_loader_tls (void);
#if !defined (HAVE_ARM64)
static gboolean resin_is_emulated (void);
#endif
static void resin_resolve_arm64_tls (ResinModule * ntdll, ResinAddress base,
    ResinAddress limit, ResinAddress * handle, ResinAddress * release);
static ResinAddress resin_find_arm64_loader_function (ResinModule * ntdll,
    const gchar * name);
#if !defined (HAVE_ARM64)
static gpointer resin_follow_x86_thunk (gpointer fn);
#endif
static void resin_pe_arm64_flow_trace (ResinPeArm64Flow * self,
    ResinAddress function, ResinAddress base, ResinAddress limit);
static void resin_pe_arm64_flow_reset (ResinPeArm64Flow * self);
static guint resin_pe_arm64_flow_intern (ResinPeArm64Flow * self,
    ResinPeArm64ValueKind kind, guint parent, gint64 offset);
static gboolean resin_address_list_contains (const ResinAddress * addresses,
    guint n, ResinAddress address);
static void resin_pe_arm64_insn_decode (guint32 code, ResinPeArm64Insn * insn);
static gint64 resin_sign_extend (guint32 value, guint bits);
static gboolean resin_arm64_code_writes_rt (guint32 code);
static void resin_pe_arm64_flow_step (ResinPeArm64Flow * self,
    const ResinPeArm64Insn * insn, ResinAddress pc, ResinAddress base,
    ResinAddress limit);
static void resin_pe_arm64_flow_set (ResinPeArm64Flow * self, guint reg,
    guint value);
static guint resin_pe_arm64_flow_resolve_address (ResinPeArm64Flow * self,
    guint reg, gint64 offset);
static guint resin_pe_arm64_flow_get (ResinPeArm64Flow * self, guint reg);
static guint resin_pe_arm64_flow_mask (ResinPeArm64Flow * self, guint value);
static void resin_pe_arm64_flow_add_event (ResinPeArm64Flow * self,
    ResinPeArm64EventKind kind, guint value, guint address, guint size);
static guint resin_pe_arm64_flow_load (ResinPeArm64Flow * self, guint address,
    gint64 offset);
static gboolean resin_pe_arm64_call_preserves_arguments (ResinAddress target,
    ResinAddress base, ResinAddress limit);
static void resin_pe_arm64_flow_call (ResinPeArm64Flow * self);
static void resin_pe_arm64_flow_clear_bits (ResinPeArm64Flow * self, guint reg);
static gboolean resin_pe_arm64_flow_is_inverted (ResinPeArm64Flow * self,
    guint reg);
static gboolean resin_pe_arm64_flow_is_handle_tls_data (ResinPeArm64Flow * self);
static gboolean resin_uint_list_contains (const guint * values, guint n,
    guint value);
static gboolean resin_pe_arm64_flow_is_release_tls_entry (
    ResinPeArm64Flow * self);
static gboolean resin_pe_arm64_flow_passes_field_of (ResinPeArm64Flow * self,
    const ResinPeArm64Event * event, guint record);
static void resin_enqueue_arm64_callees (ResinAddress function, ResinAddress base,
    ResinAddress limit, GHashTable * visited, GQueue * queue);
#if !defined (HAVE_ARM64)
# if GLIB_SIZEOF_VOID_P == 8
static ResinPeX86TlsScanner * resin_scan_x64_loader (ResinPeModule * ntdll,
    ResinAddress base, ResinAddress limit, gboolean legacy);
static gboolean resin_scan_x64_function (ResinAddress rva, gpointer user_data);
# else
static void resin_resolve_wowa64_dispatch_slots (ResinPeModule * ntdll,
    ResinAddress base);
static ResinPeX86TlsScanner * resin_scan_x86_loader (ResinPeModule * ntdll,
    ResinAddress base, gboolean legacy);
static gboolean resin_find_text_section (const ResinPeSectionDetails * details,
    gpointer user_data);
static GArray * resin_collect_x86_call_targets (ResinAddress base,
    ResinAddress limit);
static gint resin_compare_addresses (gconstpointer a, gconstpointer b);
# endif
#endif
#if defined (HAVE_I386)
static ResinPeX86TlsScanner * resin_pe_x86_tls_scanner_new (cs_mode mode,
    ResinAddress base, ResinAddress limit, gboolean legacy);
static gboolean resin_pe_x86_tls_scanner_consider (ResinPeX86TlsScanner * self,
    ResinAddress function);
static void resin_pe_x86_tls_scanner_free (ResinPeX86TlsScanner * scanner);
static void resin_pe_x86_tls_scanner_read_head (ResinPeX86TlsScanner * self,
    ResinAddress function);
static gboolean resin_pe_x86_function_head_contains (
    const ResinPeX86FunctionHead * head, ResinAddress address);
static ResinAddress resin_pe_x86_tls_scanner_resolve_jump (
    ResinPeX86TlsScanner * self, const cs_insn * insn);
static void resin_pe_x86_function_head_append (ResinPeX86FunctionHead * head,
    const cs_insn * insn);
static gboolean resin_function_is_ldrp_allocate_tls (
    const ResinPeX86FunctionHead * head, ResinAddress * list, ResinAddress * count);
static ResinAddress resin_x86_insn_find_global_u32 (const cs_insn * insn);
static gboolean resin_x86_insn_references_address (const cs_insn * insn,
    ResinAddress address);
static ResinAddress resin_x86_op_resolve_global (const cs_insn * insn,
    const cs_x86_op * op);
static gboolean resin_x86_op_is_teb_self (const cs_x86_op * op);
static gboolean resin_function_is_ldr_handle_tls_data (
    const ResinPeX86FunctionHead * head);
static gboolean resin_x86_insn_passes_tls_directory (const cs_insn * insn);
static gboolean resin_x86_insn_reads_dll_base (const cs_insn * insn,
    const x86_reg * entry_regs, guint num_entry_regs);
static gboolean resin_function_is_ldr_release_tls_entry (
    const ResinPeX86FunctionHead * head);
static gboolean resin_x86_op_is_field_of (const cs_x86_op * op,
    const x86_reg * regs, guint n);
static void resin_entry_regs_track (x86_reg * regs, guint * n,
    const cs_insn * insn);
static gboolean resin_x86_op_is_entry_slot (const cs_x86_op * op);
static void resin_reg_set_track (x86_reg * regs, guint * n,
    const cs_insn * insn);
static void resin_reg_set_add (x86_reg * regs, guint * n, x86_reg reg);
static void resin_reg_set_remove (x86_reg * regs, guint * n, x86_reg reg);
static gboolean resin_reg_set_contains (const x86_reg * regs, guint n,
    x86_reg reg);
#endif
#if GLIB_SIZEOF_VOID_P == 8 && !defined (HAVE_ARM64)
static ResinAddress resin_pe_mapper_emit_tls_thunks (ResinPeMapper * self);
static void resin_init_arm64_thunk (ResinPeArm64Thunk * thunk, ResinAddress target);
static void resin_pe_mapper_install_thread_init_hook (ResinPeMapper * self);
static ResinAddress resin_pe_mapper_resolve_shared_region (ResinPeMapper * self);
static gsize resin_emit_shared_hook (ResinPeMapper * self, ResinAddress code_address,
    gpointer output);
static void resin_pe_mapper_add_tls_entry (ResinPeMapper * self);
static void resin_pe_mapper_restore_thread_init_hook (ResinPeMapper * self);
static void resin_pe_mapper_remove_tls_entry (ResinPeMapper * self);
static void resin_pe_mapper_patch_target_code (ResinPeMapper * self,
    ResinAddress address, gconstpointer data, gsize size);
#endif
static void resin_pe_mapper_alloc_and_emit_runtime (ResinPeMapper * self);
static void resin_emit_runtime (ResinPeMapper * self, gpointer output_buffer,
    ResinAddress pc, gsize * size);
#if defined (HAVE_I386) && GLIB_SIZEOF_VOID_P == 8
static void resin_emit_tls_thread_init (ResinPeMapper * self, ResinX86Writer * cw);
static void resin_emit_tls_thread_release (ResinPeMapper * self,
    ResinX86Writer * cw);
static void resin_emit_call_on_new_thread (ResinPeMapper * self, ResinX86Writer * cw,
    ResinAddress start, ResinAddress parameter);
#elif defined (HAVE_I386)
static void resin_emit_call_via_run_once (ResinPeMapper * self,
    ResinX86Writer * cw, ResinAddress routine);
#endif
#if defined (HAVE_I386)
static void resin_emit_legacy_tls_attach (ResinPeMapper * self,
    ResinX86Writer * cw);
static void resin_emit_legacy_tls_enter (ResinPeMapper * self, ResinX86Writer * cw);
static void resin_emit_mov_reg_teb_field (ResinX86Writer * cw, ResinX86Reg reg,
    guint32 offset);
static void resin_emit_for_each_thread (ResinPeMapper * self, ResinX86Writer * cw,
    ResinEmitThreadFunc func);
static void resin_emit_attach_to_thread (ResinPeMapper * self, ResinX86Writer * cw);
static void resin_emit_legacy_tls_leave (ResinPeMapper * self, ResinX86Writer * cw);
static void resin_emit_legacy_tls_detach (ResinPeMapper * self,
    ResinX86Writer * cw);
static void resin_emit_detach_from_thread (ResinPeMapper * self,
    ResinX86Writer * cw);
#endif
static void resin_pe_mapper_commit_image (ResinPeMapper * self);
static gboolean resin_protect_section (const ResinPeSectionDetails * details,
    gpointer user_data);
#if GLIB_SIZEOF_VOID_P == 8 && !defined (HAVE_ARM64)
static void resin_pe_mapper_get_tls_entry (ResinPeMapper * self,
    ResinPeTlsEntry * entry);
#endif
static gboolean resin_emit_export (const ResinPeExportDetails * details,
    gpointer user_data);
static ResinExportType resin_pe_mapper_classify_export (ResinPeMapper * self,
    const ResinPeExportDetails * details);
static gboolean resin_match_section (const ResinPeSectionDetails * details,
    gpointer user_data);
static ResinAddress resin_pe_mapper_resolve_export (ResinPeMapper * self,
    const ResinPeExportDetails * details);

static HANDLE resin_pe_mapper_get_process_handle (ResinPeMapper * self);
static void resin_resolve_section_api (void);

static ResinCpuType resin_cpu_type_from_pe (ResinPeMachine machine);

G_DEFINE_TYPE_WITH_CODE (ResinPeMapper,
                         resin_pe_mapper,
                         G_TYPE_OBJECT,
                         G_IMPLEMENT_INTERFACE (G_TYPE_INITABLE,
                             resin_pe_mapper_initable_iface_init)
                         G_IMPLEMENT_INTERFACE (RESIN_TYPE_MAPPER,
                             resin_pe_mapper_iface_init))

static gboolean resin_loader_tls_found;
static ResinLdrHandleTlsDataFunc resin_ldr_handle_tls_data;
static ResinLdrReleaseTlsEntryFunc resin_ldr_release_tls_entry;
static ResinAddress resin_ldrp_tls_list;
static ResinAddress resin_ldrp_number_of_tls_entries;
#if defined (HAVE_I386) && GLIB_SIZEOF_VOID_P == 4
static ResinAddress resin_dispatch_icall_slot;
static ResinAddress resin_dispatch_icall_cfg_slot;
#endif

static ResinNtMapViewOfSectionFunc resin_nt_map_view_of_section;
static ResinNtUnmapViewOfSectionFunc resin_nt_unmap_view_of_section;

static void
resin_pe_mapper_class_init (ResinPeMapperClass * klass)
{
  GObjectClass * object_class = G_OBJECT_CLASS (klass);

  object_class->dispose = resin_pe_mapper_dispose;
  object_class->finalize = resin_pe_mapper_finalize;
  object_class->get_property = resin_pe_mapper_get_property;
  object_class->set_property = resin_pe_mapper_set_property;

  g_object_class_install_property (object_class, PROP_NAME,
      g_param_spec_string ("name", "Name", "Name", NULL,
      G_PARAM_READWRITE | G_PARAM_CONSTRUCT_ONLY | G_PARAM_STATIC_STRINGS));
  g_object_class_install_property (object_class, PROP_PATH,
      g_param_spec_string ("path", "Path", "Path", NULL,
      G_PARAM_READWRITE | G_PARAM_CONSTRUCT_ONLY | G_PARAM_STATIC_STRINGS));
  g_object_class_install_property (object_class, PROP_BLOB,
      g_param_spec_boxed ("blob", "Blob", "Blob", G_TYPE_BYTES,
      G_PARAM_READWRITE | G_PARAM_CONSTRUCT_ONLY | G_PARAM_STATIC_STRINGS));
  g_object_class_install_property (object_class, PROP_RESOLVER,
      g_param_spec_object ("resolver", "Resolver", "Module resolver",
      RESIN_TYPE_MODULE_RESOLVER, G_PARAM_READWRITE | G_PARAM_CONSTRUCT_ONLY |
      G_PARAM_STATIC_STRINGS));
}

static void
resin_pe_mapper_initable_iface_init (gpointer g_iface,
                                   gpointer iface_data)
{
  GInitableIface * iface = g_iface;

  iface->init = resin_pe_mapper_initable_init;
}

static void
resin_pe_mapper_iface_init (gpointer g_iface,
                          gpointer iface_data)
{
  ResinMapperInterface * iface = g_iface;

  iface->set_target = resin_pe_mapper_set_target;
  iface->map = resin_pe_mapper_map;
  iface->unmap = resin_pe_mapper_unmap;
  iface->get_range = resin_pe_mapper_get_range;
  iface->constructor = resin_pe_mapper_constructor;
  iface->destructor = resin_pe_mapper_destructor;
  iface->resolve = resin_pe_mapper_resolve;
  iface->enumerate_exports = resin_pe_mapper_enumerate_exports;
}

static void
resin_pe_mapper_init (ResinPeMapper * self)
{
  self->tls_callbacks = g_array_new (FALSE, FALSE, sizeof (ResinAddress));
  self->target =
      RESIN_PROCESS_MEMORY (resin_native_process_memory_new_local ());
}

static void
resin_pe_mapper_dispose (GObject * object)
{
  ResinPeMapper * self = RESIN_PE_MAPPER (object);

  g_clear_object (&self->target);
  g_clear_object (&self->resolver);
  g_clear_object (&self->module);

  G_OBJECT_CLASS (resin_pe_mapper_parent_class)->dispose (object);
}

static void
resin_pe_mapper_finalize (GObject * object)
{
  ResinPeMapper * self = RESIN_PE_MAPPER (object);

  g_array_unref (self->tls_callbacks);
  g_free (self->staging);
  g_free (self->runtime);
  g_clear_pointer (&self->blob, g_bytes_unref);
  g_free (self->path);
  g_free (self->name);

  G_OBJECT_CLASS (resin_pe_mapper_parent_class)->finalize (object);
}

static void
resin_pe_mapper_get_property (GObject * object,
                            guint property_id,
                            GValue * value,
                            GParamSpec * pspec)
{
  ResinPeMapper * self = RESIN_PE_MAPPER (object);

  switch (property_id)
  {
    case PROP_NAME:
      g_value_set_string (value, self->name);
      break;
    case PROP_PATH:
      g_value_set_string (value, self->path);
      break;
    case PROP_BLOB:
      g_value_set_boxed (value, self->blob);
      break;
    case PROP_RESOLVER:
      g_value_set_object (value, self->resolver);
      break;
    default:
      G_OBJECT_WARN_INVALID_PROPERTY_ID (object, property_id, pspec);
  }
}

static void
resin_pe_mapper_set_property (GObject * object,
                            guint property_id,
                            const GValue * value,
                            GParamSpec * pspec)
{
  ResinPeMapper * self = RESIN_PE_MAPPER (object);

  switch (property_id)
  {
    case PROP_NAME:
      g_free (self->name);
      self->name = g_value_dup_string (value);
      break;
    case PROP_PATH:
      g_free (self->path);
      self->path = g_value_dup_string (value);
      break;
    case PROP_BLOB:
      g_clear_pointer (&self->blob, g_bytes_unref);
      self->blob = g_value_dup_boxed (value);
      break;
    case PROP_RESOLVER:
      g_clear_object (&self->resolver);
      self->resolver = g_value_dup_object (value);
      break;
    default:
      G_OBJECT_WARN_INVALID_PROPERTY_ID (object, property_id, pspec);
  }
}

ResinMapper *
resin_mapper_new_from_file (const gchar * path,
                          ResinModuleResolver * resolver,
                          GError ** error)
{
  return g_initable_new (RESIN_TYPE_PE_MAPPER, NULL, error,
      "name", path,
      "path", path,
      "resolver", resolver,
      NULL);
}

ResinMapper *
resin_mapper_new_take_blob (const gchar * name,
                          GBytes * blob,
                          ResinModuleResolver * resolver,
                          GError ** error)
{
  ResinMapper * mapper;

  mapper = g_initable_new (RESIN_TYPE_PE_MAPPER, NULL, error,
      "name", name,
      "blob", blob,
      "resolver", resolver,
      NULL);
  g_bytes_unref (blob);

  return mapper;
}

static gboolean
resin_pe_mapper_initable_init (GInitable * initable,
                             GCancellable * cancellable,
                             GError ** error)
{
  ResinPeMapper * self = RESIN_PE_MAPPER (initable);

  self->module = (self->path != NULL)
      ? resin_pe_module_new_from_file (self->path, error)
      : resin_pe_module_new_from_blob (self->blob, error);
  if (self->module == NULL)
    return FALSE;

  self->cpu_type =
      resin_cpu_type_from_pe (resin_pe_module_get_machine (self->module));
  self->pointer_size = resin_pe_module_get_pointer_size (self->module);

  return TRUE;
}

static void
resin_pe_mapper_set_target (ResinMapper * mapper,
                          ResinProcessMemory * target)
{
  ResinPeMapper * self = RESIN_PE_MAPPER (mapper);

  g_set_object (&self->target, target);
}

static gboolean
resin_pe_mapper_map (ResinMapper * mapper,
                   gsize extra_size,
                   ResinAddress * extra_address,
                   GError ** error)
{
  ResinPeMapper * self = RESIN_PE_MAPPER (mapper);
  ResinPeModule * module = self->module;
  gsize extra_vm_size;
  gboolean shared;
  ResinPeResolveContext ctx;
  guint32 entrypoint_rva;
  ResinPeTlsCollectContext tls_ctx;
  const ResinPeDataDirectory * exception;

  resin_pe_mapper_init_footprint_budget (self);

  if (self->has_static_tls && !resin_resolve_loader_tls ())
    goto tls_unsupported;

  extra_vm_size = RESIN_ALIGN_SIZE (extra_size, resin_query_page_size ());

  shared = RESIN_IS_NATIVE_PROCESS_MEMORY (self->target) &&
      resin_pe_mapper_map_shared (self, extra_vm_size);
  if (!shared && !resin_pe_mapper_map_private (self, extra_vm_size))
    goto alloc_failed;
  if (extra_address != NULL)
    *extra_address = self->runtime_address + self->runtime_vm_size;

  self->staging = g_malloc0 (self->vm_size);

  resin_pe_mapper_copy_image (self);

  resin_pe_module_enumerate_relocations (module, resin_apply_relocation, self);

  ctx.mapper = self;
  ctx.modules = g_hash_table_new_full (g_str_hash, g_str_equal, g_free,
      g_object_unref);
  ctx.success = TRUE;
  ctx.error = error;
  resin_pe_module_enumerate_imports (module, resin_resolve_import, &ctx);
  g_hash_table_unref (ctx.modules);
  if (!ctx.success)
    goto import_failed;

  resin_pe_mapper_init_security_cookie (self);

  entrypoint_rva = resin_pe_module_get_entrypoint (module);
  self->entrypoint = (entrypoint_rva != 0)
      ? self->image_address + entrypoint_rva
      : 0;

  tls_ctx.mapper = self;
  tls_ctx.callbacks = self->tls_callbacks;
  resin_pe_module_enumerate_tls_callbacks (module, resin_collect_tls_callback,
      &tls_ctx);

  exception = resin_pe_module_get_directory (module, RESIN_PE_DIRECTORY_EXCEPTION);
  if (exception->size != 0 && self->pointer_size == 8)
  {
    self->function_table = self->image_address + exception->rva;
    self->function_table_count = resin_pe_module_get_function_count (module);
    self->add_function_table = resin_module_resolver_find_dynamic_address (
        self->resolver, "RtlAddFunctionTable");
    self->delete_function_table = resin_module_resolver_find_dynamic_address (
        self->resolver, "RtlDeleteFunctionTable");
  }

  resin_pe_mapper_prepare_tls (self);
#if GLIB_SIZEOF_VOID_P == 8 && !defined (HAVE_ARM64)
  if (self->tls_via_thread)
    resin_pe_mapper_install_thread_init_hook (self);
#endif

  resin_pe_mapper_alloc_and_emit_runtime (self);

  memcpy (RESIN_PE_STAGED (self, self->runtime_address), self->runtime,
      self->runtime_file_size);

  resin_process_memory_write (self->target, self->runtime_address,
      RESIN_PE_STAGED (self, self->runtime_address), self->runtime_vm_size);
  resin_pe_mapper_commit_image (self);

  resin_pe_module_enumerate_sections (module, resin_protect_section, self);

  resin_process_memory_mark_code (self->target, self->runtime_address,
      self->runtime_vm_size);

  g_clear_pointer (&self->staging, g_free);

  return TRUE;

tls_unsupported:
  {
    g_set_error (error, RESIN_ERROR, RESIN_ERROR_NOT_SUPPORTED,
        "Unable to locate the ntdll loader TLS routines");
    return FALSE;
  }
alloc_failed:
  {
    g_set_error (error, RESIN_ERROR, RESIN_ERROR_FAILED,
        "Unable to allocate target memory");
    return FALSE;
  }
import_failed:
  {
    g_clear_pointer (&self->staging, g_free);
    resin_pe_mapper_unmap (RESIN_MAPPER (self));
    return FALSE;
  }
}

static void
resin_pe_mapper_unmap (ResinMapper * mapper)
{
  ResinPeMapper * self = RESIN_PE_MAPPER (mapper);

#if GLIB_SIZEOF_VOID_P == 8 && !defined (HAVE_ARM64)
  if (self->tls_via_thread)
  {
    resin_pe_mapper_restore_thread_init_hook (self);
    resin_process_memory_free (self->target, self->tls_thunks,
        resin_query_page_size ());
  }
#endif

  resin_process_memory_free (self->target, self->tls_entry,
      RESIN_PE_LOADER_ENTRY_SIZE);
  self->tls_entry = 0;

  if (self->shared_range.size != 0)
  {
    HANDLE process = resin_pe_mapper_get_process_handle (self);

    resin_nt_unmap_view_of_section (process,
        GSIZE_TO_POINTER (self->shared_range.base_address));
    VirtualFreeEx (process, GSIZE_TO_POINTER (self->shared_range.base_address +
        self->shared_range.size), 0, MEM_RELEASE);

    self->shared_range.base_address = 0;
    self->shared_range.size = 0;
  }
  else
  {
    resin_process_memory_free (self->target, self->range.base_address,
        self->range.size);
  }
  self->range.base_address = 0;
  self->range.size = 0;
}

static const ResinMemoryRange *
resin_pe_mapper_get_range (ResinMapper * mapper)
{
  ResinPeMapper * self = RESIN_PE_MAPPER (mapper);

  return &self->range;
}

static ResinAddress
resin_pe_mapper_constructor (ResinMapper * mapper)
{
  ResinPeMapper * self = RESIN_PE_MAPPER (mapper);

  return self->runtime_address + self->constructor_offset;
}

static ResinAddress
resin_pe_mapper_destructor (ResinMapper * mapper)
{
  ResinPeMapper * self = RESIN_PE_MAPPER (mapper);

  return self->runtime_address + self->destructor_offset;
}

static ResinAddress
resin_pe_mapper_resolve (ResinMapper * mapper,
                       const gchar * symbol)
{
  ResinPeMapper * self = RESIN_PE_MAPPER (mapper);
  ResinPeExportDetails details;

  if (!resin_pe_module_find_export_by_name (self->module, symbol, &details))
    return 0;

  return resin_pe_mapper_resolve_export (self, &details);
}

static void
resin_pe_mapper_enumerate_exports (ResinMapper * mapper,
                                 ResinFoundExportFunc func,
                                 gpointer user_data)
{
  ResinPeMapper * self = RESIN_PE_MAPPER (mapper);
  ResinPeEnumerateExportsContext ctx;

  ctx.func = func;
  ctx.user_data = user_data;
  ctx.mapper = self;

  resin_pe_module_enumerate_exports (self->module, resin_emit_export, &ctx);
}

static void
resin_pe_mapper_init_footprint_budget (ResinPeMapper * self)
{
  ResinPeModule * module = self->module;
  guint page_size = resin_query_page_size ();
  gsize image_vm_size;
  gsize runtime_size;

  image_vm_size =
      RESIN_ALIGN_SIZE (resin_pe_module_get_size_of_image (module), page_size);

  self->tls_callback_count = 0;
  resin_pe_module_enumerate_tls_callbacks (module, resin_count_tls_callback, self);

  self->has_exception_table =
      resin_pe_module_get_directory (module, RESIN_PE_DIRECTORY_EXCEPTION)->size
      != 0;

  self->has_static_tls =
      resin_pe_module_get_directory (module, RESIN_PE_DIRECTORY_TLS)->size != 0;
  self->tls_via_legacy_loader =
      self->has_static_tls && !resin_loader_supports_dynamic_tls ();

  runtime_size = RESIN_PE_MAPPER_CODE_BASE_SIZE +
      (2 * self->tls_callback_count * RESIN_PE_MAPPER_TLS_CALL_SIZE) +
      RESIN_PE_MAPPER_ENTRY_CALL_SIZE;
  if (self->has_exception_table && self->pointer_size == 8)
    runtime_size += 2 * RESIN_PE_MAPPER_UNWIND_SIZE;
  if (self->has_static_tls)
    runtime_size += 4 * RESIN_PE_MAPPER_TLS_CALL_SIZE;
  if (self->tls_via_legacy_loader)
    runtime_size += RESIN_PE_MAPPER_LEGACY_TLS_SIZE;

  self->runtime_file_size = runtime_size;
  self->runtime_vm_size = RESIN_ALIGN_SIZE (runtime_size, page_size);

  self->vm_size = image_vm_size + self->runtime_vm_size;
}

static gboolean
resin_count_tls_callback (ResinAddress rva,
                        gpointer user_data)
{
  ResinPeMapper * self = user_data;

  self->tls_callback_count++;

  return TRUE;
}

static gboolean
resin_loader_supports_dynamic_tls (void)
{
  NTSTATUS (WINAPI * rtl_get_version) (PRTL_OSVERSIONINFOW info);
  RTL_OSVERSIONINFOW info = { 0, };

  rtl_get_version = (NTSTATUS (WINAPI *) (PRTL_OSVERSIONINFOW))
      GetProcAddress (GetModuleHandleW (L"ntdll.dll"), "RtlGetVersion");

  info.dwOSVersionInfoSize = sizeof (info);
  rtl_get_version (&info);

  return info.dwMajorVersion >= 6;
}

static gboolean
resin_pe_mapper_map_shared (ResinPeMapper * self,
                          gsize extra_vm_size)
{
  gconstpointer data;
  gsize blob_size, shared_size, total_size;
  HANDLE process;
  guint attempt;

  data = g_bytes_get_data (resin_pe_module_get_source_blob (self->module),
      &blob_size);
  if (!_resin_windows_find_section_view (data, &self->section,
      &self->section_offset))
  {
    return FALSE;
  }
  if (self->section_offset % RESIN_PE_ALLOCATION_GRANULARITY != 0)
    return FALSE;

  shared_size = MIN (resin_pe_mapper_compute_shareable_size (self),
      blob_size & ~(RESIN_PE_ALLOCATION_GRANULARITY - 1));
  if (shared_size == 0)
    return FALSE;
  self->shared_range.size = shared_size;

  total_size = self->vm_size + extra_vm_size;

  resin_resolve_section_api ();

  process = resin_pe_mapper_get_process_handle (self);

  if (resin_pe_mapper_try_map_shared_at (self, process,
      resin_pe_module_get_image_base (self->module), total_size))
  {
    return TRUE;
  }

  for (attempt = 0; attempt != RESIN_PE_MAX_PLACEMENT_ATTEMPTS; attempt++)
  {
    ResinAddress base;

    base = resin_pe_mapper_find_free_range (self, process, total_size);
    if (base == 0)
      break;

    if (resin_pe_mapper_try_map_shared_at (self, process, base, total_size))
      return TRUE;
  }

  self->shared_range.size = 0;

  return FALSE;
}

static gsize
resin_pe_mapper_compute_shareable_size (ResinPeMapper * self)
{
  ResinPeFindWritableContext ctx;

  ctx.rva = G_MAXUINT32;
  resin_pe_module_enumerate_sections (self->module,
      resin_find_first_writable_section, &ctx);

  return MIN (ctx.rva, self->vm_size - self->runtime_vm_size) &
      ~(RESIN_PE_ALLOCATION_GRANULARITY - 1);
}

static gboolean
resin_find_first_writable_section (const ResinPeSectionDetails * details,
                                 gpointer user_data)
{
  ResinPeFindWritableContext * ctx = user_data;

  if ((details->protection & RESIN_PAGE_WRITE) != 0)
    ctx->rva = MIN (ctx->rva, details->virtual_address);

  return TRUE;
}

static ResinAddress
resin_pe_mapper_find_free_range (ResinPeMapper * self,
                               HANDLE process,
                               gsize size)
{
  gpointer base;

  base = VirtualAllocEx (process, NULL, size, MEM_RESERVE, PAGE_NOACCESS);
  if (base == NULL)
    return 0;

  VirtualFreeEx (process, base, 0, MEM_RELEASE);

  return RESIN_ADDRESS (base);
}

static gboolean
resin_pe_mapper_try_map_shared_at (ResinPeMapper * self,
                                 HANDLE process,
                                 ResinAddress base,
                                 gsize total_size)
{
  gsize shared_size = self->shared_range.size;
  PVOID view;
  LARGE_INTEGER offset;
  SIZE_T view_size;

  view = GSIZE_TO_POINTER (base);
  offset.QuadPart = self->section_offset;
  view_size = shared_size;
  if (resin_nt_map_view_of_section (self->section, process, &view, 0, 0,
      &offset, &view_size, RESIN_PE_VIEW_UNMAP, 0, PAGE_EXECUTE_WRITECOPY) < 0)
  {
    return FALSE;
  }

  if (VirtualAllocEx (process, GSIZE_TO_POINTER (base + shared_size),
      total_size - shared_size, MEM_RESERVE | MEM_COMMIT,
      PAGE_READWRITE) == NULL)
  {
    resin_nt_unmap_view_of_section (process, view);
    return FALSE;
  }

  self->range.base_address = base;
  self->range.size = total_size;
  self->shared_range.base_address = base;
  self->image_address = base;
  self->runtime_address = base + (self->vm_size - self->runtime_vm_size);

  return TRUE;
}

static gboolean
resin_pe_mapper_map_private (ResinPeMapper * self,
                           gsize extra_vm_size)
{
  ResinAddress base_address;

  base_address = resin_process_memory_alloc (self->target,
      self->vm_size + extra_vm_size, resin_query_page_size ());
  if (base_address == 0)
    return FALSE;

  self->range.base_address = base_address;
  self->range.size = self->vm_size + extra_vm_size;
  self->image_address = base_address;
  self->runtime_address = base_address +
      (self->vm_size - self->runtime_vm_size);

  return TRUE;
}

static void
resin_pe_mapper_copy_image (ResinPeMapper * self)
{
  ResinPeModule * module = self->module;
  guint8 * image = RESIN_PE_STAGED (self, self->image_address);

  memcpy (image, resin_pe_module_get_data_at_rva (module, 0, NULL),
      resin_pe_module_get_size_of_headers (module));

  resin_pe_module_enumerate_sections (module, resin_copy_section, self);
}

static gboolean
resin_copy_section (const ResinPeSectionDetails * details,
                  gpointer user_data)
{
  ResinPeMapper * self = user_data;
  guint8 * image = RESIN_PE_STAGED (self, self->image_address);
  gconstpointer source;
  gsize available;

  if (details->raw_data_size == 0)
    return TRUE;

  source = resin_pe_module_get_data_at_rva (self->module,
      details->virtual_address, &available);
  memcpy (image + details->virtual_address, source,
      MIN (details->raw_data_size, available));

  return TRUE;
}

static gboolean
resin_apply_relocation (const ResinPeRelocationDetails * details,
                      gpointer user_data)
{
  ResinPeMapper * self = user_data;
  guint64 delta = self->image_address - resin_pe_module_get_image_base (
      self->module);
  guint8 * target = RESIN_PE_STAGED (self, self->image_address + details->rva);

  switch (details->type)
  {
    case RESIN_PE_RELOCATION_DIR64:
      *((guint64 *) target) += delta;
      break;
    case RESIN_PE_RELOCATION_HIGHLOW:
      *((guint32 *) target) += delta;
      break;
    case RESIN_PE_RELOCATION_HIGH:
      *((guint16 *) target) += delta >> 16;
      break;
    case RESIN_PE_RELOCATION_LOW:
      *((guint16 *) target) += delta & 0xffff;
      break;
    default:
      break;
  }

  return TRUE;
}

static gboolean
resin_resolve_import (const ResinPeImportDetails * details,
                    gpointer user_data)
{
  ResinPeResolveContext * ctx = user_data;
  ResinModule * module;
  ResinPeMapper * self = ctx->mapper;
  ResinAddress address;

  module = g_hash_table_lookup (ctx->modules, details->module_name);
  if (module == NULL)
  {
    module = resin_module_resolver_find_module_by_name (self->resolver,
        details->module_name);
    if (module != NULL)
    {
      g_hash_table_insert (ctx->modules, g_strdup (details->module_name),
          module);
    }
  }

  address = 0;
  if (module != NULL)
  {
    address = (details->type == RESIN_PE_IMPORT_BY_NAME)
        ? resin_module_find_export_by_name (module, details->name)
        : resin_pe_mapper_resolve_ordinal (self, module, details->ordinal);
  }

  if (address == 0 && details->type == RESIN_PE_IMPORT_BY_NAME)
  {
    address = resin_module_resolver_find_dynamic_address (self->resolver,
        details->name);
  }

  if (address == 0)
    goto missing_symbol;

  if (self->pointer_size == 8)
  {
    *((guint64 *) RESIN_PE_STAGED (self, self->image_address + details->slot_rva))
        = address;
  }
  else
  {
    *((guint32 *) RESIN_PE_STAGED (self, self->image_address + details->slot_rva))
        = address;
  }

  return TRUE;

missing_symbol:
  {
    if (details->type == RESIN_PE_IMPORT_BY_NAME)
    {
      g_set_error (ctx->error, RESIN_ERROR, RESIN_ERROR_NOT_FOUND,
          "Unable to resolve “%s” from “%s”", details->name,
          details->module_name);
    }
    else
    {
      g_set_error (ctx->error, RESIN_ERROR, RESIN_ERROR_NOT_FOUND,
          "Unable to resolve ordinal %u from “%s”", details->ordinal,
          details->module_name);
    }
    ctx->success = FALSE;
    return FALSE;
  }
}

static ResinAddress
resin_pe_mapper_resolve_ordinal (ResinPeMapper * self,
                               ResinModule * module,
                               guint16 ordinal)
{
  ResinPeMatchOrdinalContext ctx;

  ctx.ordinal = ordinal;
  ctx.rva = 0;
  ctx.found = FALSE;
  resin_pe_module_enumerate_exports (
      _resin_native_module_get_pe_module (RESIN_NATIVE_MODULE (module)),
      resin_match_ordinal, &ctx);

  if (!ctx.found)
    return 0;

  return resin_module_get_range (module)->base_address + ctx.rva;
}

static gboolean
resin_match_ordinal (const ResinPeExportDetails * details,
                   gpointer user_data)
{
  ResinPeMatchOrdinalContext * ctx = user_data;

  if (details->type != RESIN_PE_EXPORT_REGULAR ||
      details->ordinal != ctx->ordinal)
    return TRUE;

  ctx->rva = details->rva;
  ctx->found = TRUE;

  return FALSE;
}

static void
resin_pe_mapper_init_security_cookie (ResinPeMapper * self)
{
  guint32 rva;
  gpointer cookie;

  rva = resin_pe_module_get_security_cookie_rva (self->module);
  if (rva == 0)
    return;

  cookie = RESIN_PE_STAGED (self, self->image_address + rva);
  if (self->pointer_size == 8)
    *((guint64 *) cookie) = resin_generate_security_cookie_64 ();
  else
    *((guint32 *) cookie) = resin_generate_security_cookie_32 ();
}

static guint64
resin_generate_security_cookie_64 (void)
{
  guint64 cookie;

  do
  {
    cookie = (((guint64) g_random_int () << 32) | g_random_int ()) &
        RESIN_PE_COOKIE_MASK_64;
  }
  while (cookie == 0 || cookie == RESIN_PE_DEFAULT_COOKIE_64);

  return cookie;
}

static guint32
resin_generate_security_cookie_32 (void)
{
  guint32 cookie;

  do
  {
    cookie = g_random_int ();
  }
  while ((cookie & 0xffff0000) == 0 ||
      cookie == RESIN_PE_DEFAULT_COOKIE_32);

  return cookie;
}

static gboolean
resin_collect_tls_callback (ResinAddress rva,
                          gpointer user_data)
{
  ResinPeTlsCollectContext * ctx = user_data;
  ResinAddress address = ctx->mapper->image_address + rva;

  g_array_append_val (ctx->callbacks, address);

  return TRUE;
}

static void
resin_pe_mapper_prepare_tls (ResinPeMapper * self)
{
  ResinAddress dll_base;

  if (!self->has_static_tls)
    return;

#if defined (HAVE_I386)
  if (self->tls_via_legacy_loader)
  {
    resin_pe_mapper_prepare_legacy_tls (self);
    return;
  }
#endif

  self->tls_handle = RESIN_ADDRESS (resin_ldr_handle_tls_data);
  self->tls_release = RESIN_ADDRESS (resin_ldr_release_tls_entry);
#if GLIB_SIZEOF_VOID_P == 8 && !defined (HAVE_ARM64)
  self->tls_via_thread = resin_is_emulated ();
  if (self->tls_via_thread)
  {
    self->create_thread = resin_module_resolver_find_dynamic_address (
        self->resolver, "CreateThread");
    self->wait_for_single_object = resin_module_resolver_find_dynamic_address (
        self->resolver, "WaitForSingleObject");
    self->close_handle = resin_module_resolver_find_dynamic_address (
        self->resolver, "CloseHandle");
    self->tls_thunks = resin_pe_mapper_emit_tls_thunks (self);
  }
#elif defined (HAVE_I386)
  self->tls_via_run_once = resin_is_emulated ();
  if (self->tls_via_run_once)
  {
    self->run_once_execute_once = resin_module_resolver_find_dynamic_address (
        self->resolver, "RtlRunOnceExecuteOnce");
    self->virtual_protect = resin_module_resolver_find_dynamic_address (
        self->resolver, "VirtualProtect");
  }
#else
  self->tls_via_thread = FALSE;
#endif
  self->tls_entry = resin_process_memory_alloc (self->target,
      RESIN_PE_LOADER_ENTRY_SIZE, resin_query_page_size ());

  dll_base = self->image_address;
  resin_process_memory_write (self->target,
      self->tls_entry + RESIN_PE_LOADER_ENTRY_DLL_BASE_OFFSET, &dll_base,
      self->pointer_size);
}

#if defined (HAVE_I386)

static void
resin_pe_mapper_prepare_legacy_tls (ResinPeMapper * self)
{
  ResinPeTlsDetails tls;
  ResinPeLegacyTlsEntry entry = { 0, };

  self->lock_loader_lock = resin_module_resolver_find_dynamic_address (
      self->resolver, "LdrLockLoaderLock");
  self->unlock_loader_lock = resin_module_resolver_find_dynamic_address (
      self->resolver, "LdrUnlockLoaderLock");
  self->allocate_heap = resin_module_resolver_find_dynamic_address (
      self->resolver, "RtlAllocateHeap");
  self->free_heap = resin_module_resolver_find_dynamic_address (
      self->resolver, "RtlFreeHeap");
  self->create_toolhelp_snapshot = resin_module_resolver_find_dynamic_address (
      self->resolver, "CreateToolhelp32Snapshot");
  self->thread32_first = resin_module_resolver_find_dynamic_address (
      self->resolver, "Thread32First");
  self->thread32_next = resin_module_resolver_find_dynamic_address (
      self->resolver, "Thread32Next");
  self->open_thread = resin_module_resolver_find_dynamic_address (
      self->resolver, "OpenThread");
  self->query_information_thread = resin_module_resolver_find_dynamic_address (
      self->resolver, "NtQueryInformationThread");
  self->close_handle = resin_module_resolver_find_dynamic_address (
      self->resolver, "CloseHandle");

  resin_pe_module_get_tls_details (self->module, &tls);

  entry.tls.StartAddressOfRawData = self->image_address + tls.template_rva;
  entry.tls.EndAddressOfRawData =
      entry.tls.StartAddressOfRawData + tls.template_size;
  entry.tls.AddressOfIndex = self->image_address + tls.index_rva;
  entry.tls.SizeOfZeroFill = tls.zero_fill_size;

  self->tls_entry = resin_process_memory_alloc (self->target,
      RESIN_PE_LOADER_ENTRY_SIZE, resin_query_page_size ());
  resin_process_memory_write (self->target, self->tls_entry, &entry,
      sizeof (entry));
}

#endif

static gboolean
resin_resolve_loader_tls (void)
{
  static gsize initialized = 0;

  if (g_once_init_enter (&initialized))
  {
    ResinNativeModule * ntdll;
    const ResinMemoryRange * range;
    ResinAddress base, limit, handle = 0, release = 0, list = 0, count = 0;
    gboolean legacy;

    ntdll = _resin_native_module_make (GetModuleHandleW (L"ntdll.dll"));
    range = resin_module_get_range (RESIN_MODULE (ntdll));
    base = range->base_address;
    limit = base + range->size;
    legacy = !resin_loader_supports_dynamic_tls ();

#if defined (HAVE_ARM64)
    resin_resolve_arm64_tls (RESIN_MODULE (ntdll), base, limit, &handle, &release);
#else
    if (resin_is_emulated ())
    {
      resin_resolve_arm64_tls (RESIN_MODULE (ntdll), base, limit, &handle,
          &release);
# if GLIB_SIZEOF_VOID_P == 4
      resin_resolve_wowa64_dispatch_slots (
          _resin_native_module_get_pe_module (ntdll), base);
# endif
    }
    else
    {
      ResinPeX86TlsScanner * scanner;

# if GLIB_SIZEOF_VOID_P == 8
      scanner = resin_scan_x64_loader (_resin_native_module_get_pe_module (ntdll),
          base, limit, legacy);
# else
      scanner = resin_scan_x86_loader (_resin_native_module_get_pe_module (ntdll),
          base, legacy);
# endif

      handle = scanner->handle;
      release = scanner->release;
      list = scanner->list;
      count = scanner->count;

      resin_pe_x86_tls_scanner_free (scanner);
    }
#endif

    g_object_unref (ntdll);

    resin_loader_tls_found = legacy
        ? (list != 0 && count != 0)
        : (handle != 0 && release != 0);
    resin_ldr_handle_tls_data = GSIZE_TO_POINTER (handle);
    resin_ldr_release_tls_entry = GSIZE_TO_POINTER (release);
    resin_ldrp_tls_list = list;
    resin_ldrp_number_of_tls_entries = count;

    g_once_init_leave (&initialized, 1);
  }

  return resin_loader_tls_found;
}

#if !defined (HAVE_ARM64)

static gboolean
resin_is_emulated (void)
{
  ResinIsWow64Process2Func is_wow64_process2;
  USHORT process_machine = 0, native_machine = 0;

  is_wow64_process2 = (ResinIsWow64Process2Func) GetProcAddress (
      GetModuleHandleW (L"kernel32.dll"), "IsWow64Process2");
  if (is_wow64_process2 == NULL)
    return FALSE;

  if (!is_wow64_process2 (GetCurrentProcess (), &process_machine,
      &native_machine))
    return FALSE;

  return native_machine == IMAGE_FILE_MACHINE_ARM64;
}

#endif

static void
resin_resolve_arm64_tls (ResinModule * ntdll,
                       ResinAddress base,
                       ResinAddress limit,
                       ResinAddress * handle,
                       ResinAddress * release)
{
  GHashTable * visited;
  guint i;
  const gchar * anchors[] = { "LdrLoadDll", "LdrUnloadDll" };
  GQueue queue = G_QUEUE_INIT;
  ResinPeArm64Flow * flow;
  guint budget = 0;

  visited = g_hash_table_new (NULL, NULL);
  for (i = 0; i != G_N_ELEMENTS (anchors); i++)
  {
    gpointer a = GSIZE_TO_POINTER (
        resin_find_arm64_loader_function (ntdll, anchors[i]));

    g_hash_table_add (visited, a);
    g_queue_push_tail (&queue, a);
  }

  flow = g_new (ResinPeArm64Flow, 1);

  while (!g_queue_is_empty (&queue) && (*handle == 0 || *release == 0) &&
      budget++ != 100000)
  {
    ResinAddress fn = GPOINTER_TO_SIZE (g_queue_pop_head (&queue));

    if (fn < base || fn >= limit)
      continue;

    resin_pe_arm64_flow_trace (flow, fn, base, limit);

    if (*handle == 0 && resin_pe_arm64_flow_is_handle_tls_data (flow))
      *handle = fn;
    if (*release == 0 && resin_pe_arm64_flow_is_release_tls_entry (flow))
      *release = fn;

    resin_enqueue_arm64_callees (fn, base, limit, visited, &queue);
  }

  g_free (flow);
  g_hash_table_unref (visited);
  g_queue_clear (&queue);
}

static ResinAddress
resin_find_arm64_loader_function (ResinModule * ntdll,
                                const gchar * name)
{
  ResinAddress address = resin_module_find_export_by_name (ntdll, name);

#if defined (HAVE_ARM64)
  return address;
#else
  return RESIN_ADDRESS (resin_follow_x86_thunk (GSIZE_TO_POINTER (address)));
#endif
}

#if !defined (HAVE_ARM64)

static gpointer
resin_follow_x86_thunk (gpointer fn)
{
  guint8 * p = fn;
  guint i;

  for (i = 0; i != 24; i++)
  {
    if (p[i] == 0xe9)
    {
      gint32 rel = *((gint32 *) (p + i + 1));

      return p + i + 5 + rel;
    }
  }

  return fn;
}

#endif

static void
resin_pe_arm64_flow_trace (ResinPeArm64Flow * self,
                         ResinAddress function,
                         ResinAddress base,
                         ResinAddress limit)
{
  guint num_visited = 0, num_pending = 0;
  ResinAddress pc = function;
  ResinAddress visited[RESIN_PE_TLS_HEAD_MAX_INSNS];
  ResinAddress pending[RESIN_PE_TLS_HEAD_MAX_INSNS];

  resin_pe_arm64_flow_reset (self);

  while (num_visited != RESIN_PE_TLS_HEAD_MAX_INSNS)
  {
    if (pc >= base && pc < limit &&
        !resin_address_list_contains (visited, num_visited, pc))
    {
      ResinPeArm64Insn insn;

      resin_pe_arm64_insn_decode (*((const guint32 *) GSIZE_TO_POINTER (pc)),
          &insn);
      visited[num_visited++] = pc;

      if (insn.kind == RESIN_PE_ARM64_INSN_JUMP)
      {
        pc += insn.imm;
        continue;
      }

      if (insn.kind != RESIN_PE_ARM64_INSN_EXIT)
      {
        if (insn.kind == RESIN_PE_ARM64_INSN_BRANCH_IF)
          pending[num_pending++] = pc + insn.imm;
        resin_pe_arm64_flow_step (self, &insn, pc, base, limit);
        pc += sizeof (guint32);
        continue;
      }
    }

    if (num_pending == 0)
      return;
    pc = pending[--num_pending];
  }
}

static void
resin_pe_arm64_flow_reset (ResinPeArm64Flow * self)
{
  guint i;

  self->num_values = 0;
  self->num_events = 0;
  self->num_calls = 0;

  resin_pe_arm64_flow_intern (self, RESIN_PE_ARM64_VALUE_UNKNOWN, 0, 0);
  resin_pe_arm64_flow_intern (self, RESIN_PE_ARM64_VALUE_ENTRY, 0, 0);
  resin_pe_arm64_flow_intern (self, RESIN_PE_ARM64_VALUE_STACK, 0, 0);

  for (i = 0; i != G_N_ELEMENTS (self->regs); i++)
    self->regs[i] = RESIN_PE_ARM64_UNKNOWN;
  self->regs[0] = RESIN_PE_ARM64_ENTRY;
}

static guint
resin_pe_arm64_flow_intern (ResinPeArm64Flow * self,
                          ResinPeArm64ValueKind kind,
                          guint parent,
                          gint64 offset)
{
  guint i;
  ResinPeArm64Value * value;

  for (i = 0; i != self->num_values; i++)
  {
    value = &self->values[i];
    if (value->kind == kind && value->parent == parent &&
        value->offset == offset)
      return i;
  }

  value = &self->values[self->num_values];
  value->kind = kind;
  value->parent = parent;
  value->offset = offset;

  return self->num_values++;
}

static gboolean
resin_address_list_contains (const ResinAddress * addresses,
                           guint n,
                           ResinAddress address)
{
  guint i;

  for (i = 0; i != n; i++)
  {
    if (addresses[i] == address)
      return TRUE;
  }

  return FALSE;
}

static void
resin_pe_arm64_insn_decode (guint32 code,
                          ResinPeArm64Insn * insn)
{
  insn->kind = RESIN_PE_ARM64_INSN_OTHER;
  insn->rt = code & 0x1f;
  insn->rt2 = (code >> 10) & 0x1f;
  insn->rn = (code >> 5) & 0x1f;
  insn->rm = (code >> 16) & 0x1f;
  insn->imm = 0;
  insn->size = 0;

  if ((code & 0x7fe0ffe0) == 0x2a0003e0)
  {
    insn->kind = (insn->rm == RESIN_PE_ARM64_ZR)
        ? RESIN_PE_ARM64_INSN_MOV_IMM
        : RESIN_PE_ARM64_INSN_MOV_REG;
  }
  else if ((code & 0x7f800000) == 0x52800000)
  {
    insn->kind = RESIN_PE_ARM64_INSN_MOV_IMM;
    insn->imm = (gint64) ((code >> 5) & 0xffff) << (((code >> 21) & 3) * 16);
  }
  else if ((code & 0x7f800000) == 0x11000000)
  {
    insn->kind = RESIN_PE_ARM64_INSN_ADD_IMM;
    insn->imm = ((code >> 10) & 0xfff) << (((code >> 22) & 1) * 12);
  }
  else if ((code & 0x7f800000) == 0x12000000)
  {
    insn->kind = RESIN_PE_ARM64_INSN_AND_IMM;
  }
  else if ((code & 0x3fc00000) == 0x39400000)
  {
    insn->kind = RESIN_PE_ARM64_INSN_LOAD;
    insn->size = 1 << (code >> 30);
    insn->imm = ((code >> 10) & 0xfff) * insn->size;
  }
  else if ((code & 0x3fc00000) == 0x39000000)
  {
    insn->kind = RESIN_PE_ARM64_INSN_STORE;
    insn->size = 1 << (code >> 30);
    insn->imm = ((code >> 10) & 0xfff) * insn->size;
  }
  else if ((code & 0x3e400000) == 0x28400000)
  {
    insn->kind = RESIN_PE_ARM64_INSN_LOAD_PAIR;
    insn->size = ((code >> 31) != 0) ? 8 : 4;
    if (((code >> 23) & 3) != 1)
      insn->imm = resin_sign_extend ((code >> 15) & 0x7f, 7) * insn->size;
  }
  else if ((code & 0x3e400000) == 0x28000000)
  {
    insn->kind = RESIN_PE_ARM64_INSN_OTHER;
  }
  else if ((code & 0xfc000000) == 0x94000000)
  {
    insn->kind = RESIN_PE_ARM64_INSN_CALL;
    insn->imm = resin_sign_extend (code & 0x3ffffff, 26) * 4;
  }
  else if ((code & 0xfffffc1f) == 0xd63f0000)
  {
    insn->kind = RESIN_PE_ARM64_INSN_CALL_INDIRECT;
  }
  else if ((code & 0xfc000000) == 0x14000000)
  {
    insn->kind = RESIN_PE_ARM64_INSN_JUMP;
    insn->imm = resin_sign_extend (code & 0x3ffffff, 26) * 4;
  }
  else if ((code & 0xff000010) == 0x54000000 ||
      (code & 0x7e000000) == 0x34000000)
  {
    insn->kind = RESIN_PE_ARM64_INSN_BRANCH_IF;
    insn->imm = resin_sign_extend ((code >> 5) & 0x7ffff, 19) * 4;
  }
  else if ((code & 0x7e000000) == 0x36000000)
  {
    insn->kind = RESIN_PE_ARM64_INSN_BRANCH_IF;
    insn->imm = resin_sign_extend ((code >> 5) & 0x3fff, 14) * 4;
  }
  else if (code == RESIN_ARM64_RET || (code & 0xfffffc1f) == 0xd61f0000 ||
      (code & 0xffe0001f) == 0xd4200000)
  {
    insn->kind = RESIN_PE_ARM64_INSN_EXIT;
  }
  else if ((code & 0x7f200000) == 0x0a200000)
  {
    insn->kind = RESIN_PE_ARM64_INSN_CLEAR_BITS;
  }
  else if ((code & 0x7f2003e0) == 0x2a2003e0)
  {
    insn->kind = RESIN_PE_ARM64_INSN_INVERT;
  }
  else if ((code & 0x7f200000) == 0x0a000000)
  {
    insn->kind = RESIN_PE_ARM64_INSN_AND_REG;
  }
  else if (resin_arm64_code_writes_rt (code))
  {
    insn->kind = RESIN_PE_ARM64_INSN_WRITE;
  }
}

static gint64
resin_sign_extend (guint32 value,
                 guint bits)
{
  guint shift = 64 - bits;

  return ((gint64) ((guint64) value << shift)) >> shift;
}

static gboolean
resin_arm64_code_writes_rt (guint32 code)
{
  if ((code & 0x1c000000) == 0x10000000 || (code & 0x0e000000) == 0x0a000000)
    return TRUE;

  if ((code & 0x0a000000) != 0x08000000 || (code & 0x04000000) != 0)
    return FALSE;

  switch ((code >> 27) & 7)
  {
    case 3:
      return TRUE;
    case 7:
      return (code & 0x00c00000) != 0 ||
          (code & 0x00200c00) == 0x00200000;
    default:
      return (code & 0x00400000) != 0;
  }
}

static void
resin_pe_arm64_flow_step (ResinPeArm64Flow * self,
                        const ResinPeArm64Insn * insn,
                        ResinAddress pc,
                        ResinAddress base,
                        ResinAddress limit)
{
  guint address;

  switch (insn->kind)
  {
    case RESIN_PE_ARM64_INSN_MOV_REG:
      resin_pe_arm64_flow_set (self, insn->rt, self->regs[insn->rm]);
      break;
    case RESIN_PE_ARM64_INSN_MOV_IMM:
      resin_pe_arm64_flow_set (self, insn->rt, resin_pe_arm64_flow_intern (self,
          RESIN_PE_ARM64_VALUE_CONSTANT, 0, insn->imm));
      break;
    case RESIN_PE_ARM64_INSN_ADD_IMM:
      resin_pe_arm64_flow_set (self, insn->rt,
          resin_pe_arm64_flow_resolve_address (self, insn->rn, insn->imm));
      break;
    case RESIN_PE_ARM64_INSN_AND_IMM:
      resin_pe_arm64_flow_set (self, insn->rt, resin_pe_arm64_flow_mask (self,
          resin_pe_arm64_flow_get (self, insn->rn)));
      break;
    case RESIN_PE_ARM64_INSN_LOAD:
      address = resin_pe_arm64_flow_resolve_address (self, insn->rn, insn->imm);
      resin_pe_arm64_flow_add_event (self, RESIN_PE_ARM64_EVENT_LOAD,
          RESIN_PE_ARM64_UNKNOWN, address, insn->size);
      resin_pe_arm64_flow_set (self, insn->rt,
          resin_pe_arm64_flow_load (self, address, 0));
      break;
    case RESIN_PE_ARM64_INSN_LOAD_PAIR:
      address = resin_pe_arm64_flow_resolve_address (self, insn->rn, insn->imm);
      resin_pe_arm64_flow_set (self, insn->rt,
          resin_pe_arm64_flow_load (self, address, 0));
      resin_pe_arm64_flow_set (self, insn->rt2,
          resin_pe_arm64_flow_load (self, address, insn->size));
      break;
    case RESIN_PE_ARM64_INSN_STORE:
      resin_pe_arm64_flow_add_event (self, RESIN_PE_ARM64_EVENT_STORE,
          self->regs[insn->rt],
          resin_pe_arm64_flow_resolve_address (self, insn->rn, insn->imm),
          insn->size);
      break;
    case RESIN_PE_ARM64_INSN_CALL:
      if (!resin_pe_arm64_call_preserves_arguments (pc + insn->imm, base, limit))
        resin_pe_arm64_flow_call (self);
      break;
    case RESIN_PE_ARM64_INSN_CALL_INDIRECT:
      resin_pe_arm64_flow_call (self);
      break;
    case RESIN_PE_ARM64_INSN_CLEAR_BITS:
      resin_pe_arm64_flow_clear_bits (self, insn->rt);
      break;
    case RESIN_PE_ARM64_INSN_INVERT:
      resin_pe_arm64_flow_set (self, insn->rt, resin_pe_arm64_flow_intern (self,
          RESIN_PE_ARM64_VALUE_INVERTED, self->regs[insn->rm], 0));
      break;
    case RESIN_PE_ARM64_INSN_AND_REG:
      if (resin_pe_arm64_flow_is_inverted (self, insn->rn) ||
          resin_pe_arm64_flow_is_inverted (self, insn->rm))
        resin_pe_arm64_flow_clear_bits (self, insn->rt);
      else
        resin_pe_arm64_flow_set (self, insn->rt, RESIN_PE_ARM64_UNKNOWN);
      break;
    case RESIN_PE_ARM64_INSN_WRITE:
      resin_pe_arm64_flow_set (self, insn->rt, RESIN_PE_ARM64_UNKNOWN);
      break;
    default:
      break;
  }
}

static void
resin_pe_arm64_flow_set (ResinPeArm64Flow * self,
                       guint reg,
                       guint value)
{
  if (reg != RESIN_PE_ARM64_ZR)
    self->regs[reg] = value;
}

static guint
resin_pe_arm64_flow_resolve_address (ResinPeArm64Flow * self,
                                   guint reg,
                                   gint64 offset)
{
  guint base = resin_pe_arm64_flow_get (self, reg);
  const ResinPeArm64Value * value = &self->values[base];

  if (base == RESIN_PE_ARM64_UNKNOWN)
    return RESIN_PE_ARM64_UNKNOWN;

  if (value->kind == RESIN_PE_ARM64_VALUE_ADDRESS)
  {
    return resin_pe_arm64_flow_intern (self, RESIN_PE_ARM64_VALUE_ADDRESS,
        value->parent, value->offset + offset);
  }

  return resin_pe_arm64_flow_intern (self, RESIN_PE_ARM64_VALUE_ADDRESS, base,
      offset);
}

static guint
resin_pe_arm64_flow_get (ResinPeArm64Flow * self,
                       guint reg)
{
  return (reg == RESIN_PE_ARM64_SP) ? RESIN_PE_ARM64_STACK : self->regs[reg];
}

static guint
resin_pe_arm64_flow_mask (ResinPeArm64Flow * self,
                        guint value)
{
  return (self->values[value].kind == RESIN_PE_ARM64_VALUE_LOAD)
      ? value
      : RESIN_PE_ARM64_UNKNOWN;
}

static void
resin_pe_arm64_flow_add_event (ResinPeArm64Flow * self,
                             ResinPeArm64EventKind kind,
                             guint value,
                             guint address,
                             guint size)
{
  ResinPeArm64Event * event = &self->events[self->num_events++];

  event->kind = kind;
  event->value = value;
  event->address = address;
  event->size = size;
}

static guint
resin_pe_arm64_flow_load (ResinPeArm64Flow * self,
                        guint address,
                        gint64 offset)
{
  const ResinPeArm64Value * value = &self->values[address];

  if (address == RESIN_PE_ARM64_UNKNOWN)
    return RESIN_PE_ARM64_UNKNOWN;

  return resin_pe_arm64_flow_intern (self, RESIN_PE_ARM64_VALUE_LOAD,
      value->parent, value->offset + offset);
}

static gboolean
resin_pe_arm64_call_preserves_arguments (ResinAddress target,
                                       ResinAddress base,
                                       ResinAddress limit)
{
  const guint32 * code = GSIZE_TO_POINTER (target);
  guint i;

  if (target < base || target + (8 * sizeof (guint32)) > limit)
    return FALSE;

  for (i = 0; i != 8; i++)
  {
    ResinPeArm64Insn insn;

    resin_pe_arm64_insn_decode (code[i], &insn);

    switch (insn.kind)
    {
      case RESIN_PE_ARM64_INSN_EXIT:
        return code[i] == RESIN_ARM64_RET;
      case RESIN_PE_ARM64_INSN_CALL:
      case RESIN_PE_ARM64_INSN_CALL_INDIRECT:
      case RESIN_PE_ARM64_INSN_JUMP:
      case RESIN_PE_ARM64_INSN_BRANCH_IF:
        return FALSE;
      case RESIN_PE_ARM64_INSN_LOAD_PAIR:
        if (insn.rt < RESIN_PE_ARM64_IP0 ||
            insn.rt2 < RESIN_PE_ARM64_IP0)
          return FALSE;
        break;
      case RESIN_PE_ARM64_INSN_STORE:
      case RESIN_PE_ARM64_INSN_OTHER:
        break;
      default:
        if (insn.rt < RESIN_PE_ARM64_IP0)
          return FALSE;
        break;
    }
  }

  return FALSE;
}

static void
resin_pe_arm64_flow_call (ResinPeArm64Flow * self)
{
  ResinPeArm64Event * event = &self->events[self->num_events++];
  guint i;

  event->kind = RESIN_PE_ARM64_EVENT_CALL;
  memcpy (event->args, self->regs, sizeof (event->args));
  event->value = resin_pe_arm64_flow_intern (self,
      RESIN_PE_ARM64_VALUE_CALL_RESULT, 0, self->num_calls++);

  for (i = 0; i != RESIN_PE_ARM64_PLATFORM_REG; i++)
    self->regs[i] = RESIN_PE_ARM64_UNKNOWN;
  self->regs[0] = event->value;
}

static void
resin_pe_arm64_flow_clear_bits (ResinPeArm64Flow * self,
                              guint reg)
{
  resin_pe_arm64_flow_add_event (self, RESIN_PE_ARM64_EVENT_CLEAR_BITS,
      RESIN_PE_ARM64_UNKNOWN, RESIN_PE_ARM64_UNKNOWN, 0);
  resin_pe_arm64_flow_set (self, reg, RESIN_PE_ARM64_UNKNOWN);
}

static gboolean
resin_pe_arm64_flow_is_inverted (ResinPeArm64Flow * self,
                               guint reg)
{
  return self->values[resin_pe_arm64_flow_get (self, reg)].kind ==
      RESIN_PE_ARM64_VALUE_INVERTED;
}

static gboolean
resin_pe_arm64_flow_is_handle_tls_data (ResinPeArm64Flow * self)
{
  guint dll_base, tls_directory;
  guint out_values[RESIN_PE_TLS_HEAD_MAX_INSNS];
  guint num_out_values = 0;
  guint i;

  dll_base = resin_pe_arm64_flow_intern (self, RESIN_PE_ARM64_VALUE_LOAD,
      RESIN_PE_ARM64_ENTRY, RESIN_PE_LOADER_ENTRY_DLL_BASE_OFFSET);
  tls_directory = resin_pe_arm64_flow_intern (self,
      RESIN_PE_ARM64_VALUE_CONSTANT, 0, RESIN_PE_DIRECTORY_TLS);

  for (i = 0; i != self->num_events; i++)
  {
    const ResinPeArm64Event * event = &self->events[i];

    if (event->kind == RESIN_PE_ARM64_EVENT_CALL &&
        (event->args[0] == dll_base || event->args[1] == dll_base))
    {
      const ResinPeArm64Value * out = &self->values[event->args[3]];

      if (event->args[2] == tls_directory)
        return TRUE;

      if (out->kind == RESIN_PE_ARM64_VALUE_ADDRESS)
      {
        out_values[num_out_values++] = resin_pe_arm64_flow_intern (self,
            RESIN_PE_ARM64_VALUE_LOAD, out->parent, out->offset);
      }
    }
    else if (event->kind == RESIN_PE_ARM64_EVENT_LOAD &&
        event->size == sizeof (guint32) &&
        event->address != RESIN_PE_ARM64_UNKNOWN)
    {
      const ResinPeArm64Value * address = &self->values[event->address];

      if (address->offset == RESIN_PE_NT_HEADERS_TLS_DIRECTORY_OFFSET &&
          resin_uint_list_contains (out_values, num_out_values,
              address->parent))
        return TRUE;
    }
  }

  return FALSE;
}

static gboolean
resin_uint_list_contains (const guint * values,
                        guint n,
                        guint value)
{
  guint i;

  for (i = 0; i != n; i++)
  {
    if (values[i] == value)
      return TRUE;
  }

  return FALSE;
}

static gboolean
resin_pe_arm64_flow_is_release_tls_entry (ResinPeArm64Flow * self)
{
  guint record = RESIN_PE_ARM64_UNKNOWN, flink = 0, blink = 0;
  guint flink_back_link = 0, blink_forward_link = 0;
  gboolean unlinked_blink = FALSE, unlinked_flink = FALSE;
  guint i;

  for (i = 0; i != self->num_events; i++)
  {
    const ResinPeArm64Event * event = &self->events[i];

    if (record == RESIN_PE_ARM64_UNKNOWN)
    {
      if (event->kind == RESIN_PE_ARM64_EVENT_CALL &&
          event->args[0] == RESIN_PE_ARM64_ENTRY)
      {
        record = event->value;
        flink = resin_pe_arm64_flow_intern (self, RESIN_PE_ARM64_VALUE_LOAD,
            record, 0);
        blink = resin_pe_arm64_flow_intern (self, RESIN_PE_ARM64_VALUE_LOAD,
            record, GLIB_SIZEOF_VOID_P);
        flink_back_link = resin_pe_arm64_flow_intern (self,
            RESIN_PE_ARM64_VALUE_ADDRESS, flink, GLIB_SIZEOF_VOID_P);
        blink_forward_link = resin_pe_arm64_flow_intern (self,
            RESIN_PE_ARM64_VALUE_ADDRESS, blink, 0);
      }
      continue;
    }

    if (event->kind == RESIN_PE_ARM64_EVENT_STORE)
    {
      if (event->value == flink && event->address == blink_forward_link)
        unlinked_blink = TRUE;
      if (event->value == blink && event->address == flink_back_link)
        unlinked_flink = TRUE;
    }
    else if (unlinked_blink && unlinked_flink &&
        (event->kind == RESIN_PE_ARM64_EVENT_CLEAR_BITS ||
         (event->kind == RESIN_PE_ARM64_EVENT_CALL &&
          resin_pe_arm64_flow_passes_field_of (self, event, record))))
    {
      return TRUE;
    }
  }

  return FALSE;
}

static gboolean
resin_pe_arm64_flow_passes_field_of (ResinPeArm64Flow * self,
                                   const ResinPeArm64Event * event,
                                   guint record)
{
  guint i;

  for (i = 0; i != G_N_ELEMENTS (event->args); i++)
  {
    const ResinPeArm64Value * arg = &self->values[event->args[i]];

    if (arg->kind == RESIN_PE_ARM64_VALUE_LOAD && arg->parent == record)
      return TRUE;
  }

  return FALSE;
}

static void
resin_enqueue_arm64_callees (ResinAddress function,
                           ResinAddress base,
                           ResinAddress limit,
                           GHashTable * visited,
                           GQueue * queue)
{
  GHashTable * seen;
  GQueue pending = G_QUEUE_INIT;

  seen = g_hash_table_new (NULL, NULL);
  g_queue_push_tail (&pending, GSIZE_TO_POINTER (function));

  while (!g_queue_is_empty (&pending))
  {
    ResinAddress pc = GPOINTER_TO_SIZE (g_queue_pop_tail (&pending));

    while (pc >= base && pc < limit &&
        g_hash_table_size (seen) != RESIN_PE_ARM64_MAX_FUNCTION_INSNS &&
        g_hash_table_add (seen, GSIZE_TO_POINTER (pc)))
    {
      ResinPeArm64Insn insn;
      ResinAddress target;

      resin_pe_arm64_insn_decode (*((const guint32 *) GSIZE_TO_POINTER (pc)),
          &insn);

      if (insn.kind == RESIN_PE_ARM64_INSN_JUMP)
      {
        pc += insn.imm;
        continue;
      }

      if (insn.kind == RESIN_PE_ARM64_INSN_EXIT)
        break;

      target = pc + insn.imm;
      if (insn.kind == RESIN_PE_ARM64_INSN_BRANCH_IF)
      {
        g_queue_push_tail (&pending, GSIZE_TO_POINTER (target));
      }
      else if (insn.kind == RESIN_PE_ARM64_INSN_CALL && target >= base &&
          target < limit && g_hash_table_add (visited,
              GSIZE_TO_POINTER (target)))
      {
        g_queue_push_tail (queue, GSIZE_TO_POINTER (target));
      }

      pc += sizeof (guint32);
    }
  }

  g_queue_clear (&pending);
  g_hash_table_unref (seen);
}

#if !defined (HAVE_ARM64)

# if GLIB_SIZEOF_VOID_P == 8

static ResinPeX86TlsScanner *
resin_scan_x64_loader (ResinPeModule * ntdll,
                     ResinAddress base,
                     ResinAddress limit,
                     gboolean legacy)
{
  ResinPeX86TlsScanner * scanner;

  scanner = resin_pe_x86_tls_scanner_new (CS_MODE_64, base, limit, legacy);

  resin_pe_module_enumerate_function_starts (ntdll, resin_scan_x64_function,
      scanner);

  return scanner;
}

static gboolean
resin_scan_x64_function (ResinAddress rva,
                       gpointer user_data)
{
  ResinPeX86TlsScanner * scanner = user_data;

  return resin_pe_x86_tls_scanner_consider (scanner, scanner->base + rva);
}

# else

static void
resin_resolve_wowa64_dispatch_slots (ResinPeModule * ntdll,
                                   ResinAddress base)
{
  const ResinPeChpeMetadataX86 * metadata;

  metadata = resin_pe_module_get_data_at_rva (ntdll,
      resin_pe_module_get_chpe_metadata_rva (ntdll), NULL);

  resin_dispatch_icall_slot =
      base + metadata->dispatch_indirect_call_function_pointer;
  resin_dispatch_icall_cfg_slot =
      base + metadata->dispatch_indirect_call_cfg_function_pointer;
}

static ResinPeX86TlsScanner *
resin_scan_x86_loader (ResinPeModule * ntdll,
                     ResinAddress base,
                     gboolean legacy)
{
  ResinMemoryRange text;
  ResinAddress text_start, text_end;
  GArray * functions;
  ResinPeX86TlsScanner * scanner;
  guint i;

  resin_pe_module_enumerate_sections (ntdll, resin_find_text_section, &text);
  text_start = base + text.base_address;
  text_end = text_start + text.size;

  functions = resin_collect_x86_call_targets (text_start, text_end);
  scanner = resin_pe_x86_tls_scanner_new (CS_MODE_32, text_start, text_end,
      legacy);

  for (i = 0; i != functions->len; i++)
  {
    if (!resin_pe_x86_tls_scanner_consider (scanner,
        g_array_index (functions, ResinAddress, i)))
      break;
  }

  g_array_unref (functions);

  return scanner;
}

static gboolean
resin_find_text_section (const ResinPeSectionDetails * details,
                       gpointer user_data)
{
  ResinMemoryRange * text = user_data;

  if (strcmp (details->name, ".text") != 0)
    return TRUE;

  text->base_address = details->virtual_address;
  text->size = details->virtual_size;

  return FALSE;
}

static GArray *
resin_collect_x86_call_targets (ResinAddress base,
                              ResinAddress limit)
{
  GArray * targets;
  GHashTable * seen;
  csh cs;
  cs_insn * insn;
  const uint8_t * code = GSIZE_TO_POINTER (base);
  size_t code_size = limit - base;
  uint64_t address = base;

  targets = g_array_new (FALSE, FALSE, sizeof (ResinAddress));
  seen = g_hash_table_new (NULL, NULL);

  cs_arch_register_x86 ();
  cs_open (CS_ARCH_X86, CS_MODE_32, &cs);
  cs_option (cs, CS_OPT_DETAIL, CS_OPT_ON);
  cs_option (cs, CS_OPT_SKIPDATA, CS_OPT_ON);
  insn = cs_malloc (cs);

  while (cs_disasm_iter (cs, &code, &code_size, &address, insn))
  {
    const cs_x86 * d = &insn->detail->x86;
    ResinAddress target;

    if (insn->id != X86_INS_CALL || d->op_count != 1 ||
        d->operands[0].type != X86_OP_IMM)
      continue;

    target = d->operands[0].imm;
    if (target < base || target >= limit ||
        !g_hash_table_add (seen, GSIZE_TO_POINTER (target)))
      continue;

    g_array_append_val (targets, target);
  }

  cs_free (insn, 1);
  cs_close (&cs);

  g_hash_table_unref (seen);

  g_array_sort (targets, resin_compare_addresses);

  return targets;
}

static gint
resin_compare_addresses (gconstpointer a,
                       gconstpointer b)
{
  ResinAddress lhs = *((const ResinAddress *) a);
  ResinAddress rhs = *((const ResinAddress *) b);

  if (lhs < rhs)
    return -1;
  if (lhs > rhs)
    return 1;
  return 0;
}

# endif

#endif

#if defined (HAVE_I386)

static ResinPeX86TlsScanner *
resin_pe_x86_tls_scanner_new (cs_mode mode,
                            ResinAddress base,
                            ResinAddress limit,
                            gboolean legacy)
{
  ResinPeX86TlsScanner * scanner;

  scanner = g_new0 (ResinPeX86TlsScanner, 1);

  cs_arch_register_x86 ();
  cs_open (CS_ARCH_X86, mode, &scanner->cs);
  cs_option (scanner->cs, CS_OPT_DETAIL, CS_OPT_ON);
  scanner->insn = cs_malloc (scanner->cs);

  scanner->base = base;
  scanner->limit = limit;
  scanner->legacy = legacy;

  return scanner;
}

static gboolean
resin_pe_x86_tls_scanner_consider (ResinPeX86TlsScanner * self,
                                 ResinAddress function)
{
  ResinPeX86FunctionHead * head = &self->head;

  resin_pe_x86_tls_scanner_read_head (self, function);

  if (self->legacy)
  {
    return !resin_function_is_ldrp_allocate_tls (head, &self->list,
        &self->count);
  }

  if (self->handle == 0 && resin_function_is_ldr_handle_tls_data (head))
    self->handle = function;
  if (self->release == 0 && resin_function_is_ldr_release_tls_entry (head))
    self->release = function;

  return self->handle == 0 || self->release == 0;
}

static void
resin_pe_x86_tls_scanner_free (ResinPeX86TlsScanner * scanner)
{
  cs_free (scanner->insn, 1);
  cs_close (&scanner->cs);

  g_free (scanner);
}

static void
resin_pe_x86_tls_scanner_read_head (ResinPeX86TlsScanner * self,
                                  ResinAddress function)
{
  ResinPeX86FunctionHead * head = &self->head;
  cs_insn * insn = self->insn;
  ResinAddress pending[RESIN_PE_TLS_HEAD_MAX_INSNS];
  guint num_pending = 0;
  ResinAddress pc = function;

  head->count = 0;

  while (head->count != RESIN_PE_TLS_HEAD_MAX_INSNS)
  {
    const uint8_t * code = GSIZE_TO_POINTER (pc);
    size_t code_size = MIN (16, self->limit - pc);
    uint64_t address = pc;

    if (!resin_pe_x86_function_head_contains (head, pc) &&
        cs_disasm_iter (self->cs, &code, &code_size, &address, insn))
    {
      ResinAddress target = resin_pe_x86_tls_scanner_resolve_jump (self, insn);

      resin_pe_x86_function_head_append (head, insn);

      if (insn->id == X86_INS_JMP && target != 0)
      {
        pc = target;
        continue;
      }

      if (insn->id != X86_INS_JMP && insn->id != X86_INS_RET &&
          insn->id != X86_INS_INT3)
      {
        if (target != 0)
          pending[num_pending++] = target;
        pc = address;
        continue;
      }
    }

    if (num_pending == 0)
      return;
    pc = pending[--num_pending];
  }
}

static gboolean
resin_pe_x86_function_head_contains (const ResinPeX86FunctionHead * head,
                                   ResinAddress address)
{
  size_t i;

  for (i = 0; i != head->count; i++)
  {
    if (head->insns[i].address == address)
      return TRUE;
  }

  return FALSE;
}

static ResinAddress
resin_pe_x86_tls_scanner_resolve_jump (ResinPeX86TlsScanner * self,
                                     const cs_insn * insn)
{
  const cs_x86 * d = &insn->detail->x86;
  ResinAddress target;

  if (!cs_insn_group (self->cs, insn, CS_GRP_JUMP) || d->op_count != 1 ||
      d->operands[0].type != X86_OP_IMM)
    return 0;

  target = d->operands[0].imm;
  if (target < self->base || target >= self->limit)
    return 0;

  return target;
}

static void
resin_pe_x86_function_head_append (ResinPeX86FunctionHead * head,
                                 const cs_insn * insn)
{
  cs_insn * slot = &head->insns[head->count];
  cs_detail * detail = &head->details[head->count];

  *slot = *insn;
  *detail = *insn->detail;
  slot->detail = detail;

  head->count++;
}

static gboolean
resin_function_is_ldrp_allocate_tls (const ResinPeX86FunctionHead * head,
                                   ResinAddress * list,
                                   ResinAddress * count)
{
  ResinAddress first_counter = 0, list_head = 0;
  x86_reg teb_regs[8];
  guint num_teb_regs = 0;
  gboolean stored_tls_pointer = FALSE, compared_list_head = FALSE;
  size_t i;

  for (i = 0; i != head->count; i++)
  {
    const cs_insn * insn = &head->insns[i];
    const cs_x86 * d = &insn->detail->x86;
    const cs_x86_op * dst = &d->operands[0];
    const cs_x86_op * src = &d->operands[1];
    gboolean is_mov = insn->id == X86_INS_MOV && d->op_count == 2;

    if (first_counter == 0)
      first_counter = resin_x86_insn_find_global_u32 (insn);

    if (list_head != 0 && resin_x86_insn_references_address (insn, list_head))
      compared_list_head = TRUE;

    if (is_mov && resin_x86_op_is_field_of (dst, teb_regs, num_teb_regs) &&
        dst->mem.disp == RESIN_PE_TEB_TLS_POINTER_OFFSET)
    {
      stored_tls_pointer = TRUE;
    }
    else if (stored_tls_pointer && list_head == 0 && is_mov &&
        dst->type == X86_OP_REG && src->size == GLIB_SIZEOF_VOID_P)
    {
      list_head = resin_x86_op_resolve_global (insn, src);
    }

    if (is_mov && dst->type == X86_OP_REG &&
        (resin_x86_op_is_teb_self (src) || (src->type == X86_OP_REG &&
            resin_reg_set_contains (teb_regs, num_teb_regs, src->reg))))
    {
      resin_reg_set_add (teb_regs, &num_teb_regs, dst->reg);
    }
  }

  if (first_counter == 0 || !compared_list_head)
    return FALSE;

  *list = list_head;
  *count = first_counter;

  return TRUE;
}

static ResinAddress
resin_x86_insn_find_global_u32 (const cs_insn * insn)
{
  const cs_x86 * d = &insn->detail->x86;
  uint8_t i;

  for (i = 0; i != d->op_count; i++)
  {
    const cs_x86_op * op = &d->operands[i];

    if (op->size == sizeof (guint32))
    {
      ResinAddress address = resin_x86_op_resolve_global (insn, op);
      if (address != 0)
        return address;
    }
  }

  return 0;
}

static gboolean
resin_x86_insn_references_address (const cs_insn * insn,
                                 ResinAddress address)
{
  const cs_x86 * d = &insn->detail->x86;
  uint8_t i;

  for (i = 0; i != d->op_count; i++)
  {
    const cs_x86_op * op = &d->operands[i];

    if (op->type == X86_OP_IMM && (ResinAddress) op->imm == address)
      return TRUE;

    if (insn->id == X86_INS_LEA &&
        resin_x86_op_resolve_global (insn, op) == address)
      return TRUE;
  }

  return FALSE;
}

static ResinAddress
resin_x86_op_resolve_global (const cs_insn * insn,
                           const cs_x86_op * op)
{
  if (op->type != X86_OP_MEM || op->mem.segment != X86_REG_INVALID ||
      op->mem.index != X86_REG_INVALID)
    return 0;

#if GLIB_SIZEOF_VOID_P == 8
  if (op->mem.base != X86_REG_RIP)
    return 0;

  return insn->address + insn->size + op->mem.disp;
#else
  if (op->mem.base != X86_REG_INVALID)
    return 0;

  return (guint32) op->mem.disp;
#endif
}

static gboolean
resin_x86_op_is_teb_self (const cs_x86_op * op)
{
  return op->type == X86_OP_MEM &&
      op->mem.segment == RESIN_PE_TEB_SEGMENT_REG &&
      op->mem.base == X86_REG_INVALID &&
      op->mem.index == X86_REG_INVALID &&
      op->mem.disp == RESIN_PE_TEB_SELF_OFFSET;
}

static gboolean
resin_function_is_ldr_handle_tls_data (const ResinPeX86FunctionHead * head)
{
  x86_reg entry_regs[8];
  guint num_entry_regs = 1;
  gboolean passed_tls_directory = FALSE, read_dll_base = FALSE;
  size_t i;

  entry_regs[0] = RESIN_PE_TLS_ENTRY_REG;

  for (i = 0; i != head->count; i++)
  {
    const cs_insn * insn = &head->insns[i];

    if (insn->id == X86_INS_CALL)
    {
      if (passed_tls_directory && read_dll_base)
        return TRUE;
      passed_tls_directory = FALSE;
      read_dll_base = FALSE;
      continue;
    }

    if (resin_x86_insn_passes_tls_directory (insn))
      passed_tls_directory = TRUE;

    if (resin_x86_insn_reads_dll_base (insn, entry_regs, num_entry_regs))
      read_dll_base = TRUE;

    resin_entry_regs_track (entry_regs, &num_entry_regs, insn);
  }

  return FALSE;
}

static gboolean
resin_x86_insn_passes_tls_directory (const cs_insn * insn)
{
  const cs_x86 * d = &insn->detail->x86;
#if GLIB_SIZEOF_VOID_P == 8
  const cs_x86_op * dst = &d->operands[0];
  const cs_x86_op * src = &d->operands[1];

  if (d->op_count != 2 || dst->type != X86_OP_REG ||
      (dst->reg != X86_REG_R8D && dst->reg != X86_REG_R8W))
    return FALSE;

  switch (insn->id)
  {
    case X86_INS_MOV:
      return src->type == X86_OP_IMM && src->imm == RESIN_PE_DIRECTORY_TLS;
    case X86_INS_LEA:
      return src->mem.index == X86_REG_INVALID &&
          src->mem.disp == RESIN_PE_DIRECTORY_TLS;
    default:
      return FALSE;
  }
#else
  return insn->id == X86_INS_PUSH && d->op_count == 1 &&
      d->operands[0].type == X86_OP_IMM &&
      d->operands[0].imm == RESIN_PE_DIRECTORY_TLS;
#endif
}

static gboolean
resin_x86_insn_reads_dll_base (const cs_insn * insn,
                             const x86_reg * entry_regs,
                             guint num_entry_regs)
{
  const cs_x86 * d = &insn->detail->x86;
  const cs_x86_op * src;

  if (insn->id == X86_INS_MOV && d->op_count == 2)
    src = &d->operands[1];
  else if (insn->id == X86_INS_PUSH && d->op_count == 1)
    src = &d->operands[0];
  else
    return FALSE;

  return resin_x86_op_is_field_of (src, entry_regs, num_entry_regs) &&
      src->mem.disp == RESIN_PE_LOADER_ENTRY_DLL_BASE_OFFSET;
}

static gboolean
resin_function_is_ldr_release_tls_entry (const ResinPeX86FunctionHead * head)
{
  x86_reg entry_regs[8], found_regs[8], flink_regs[8], blink_regs[8];
  guint num_entry_regs = 1, num_found_regs = 0, num_flink_regs = 0,
      num_blink_regs = 0;
  gboolean passing_entry = TRUE, looked_up_entry = FALSE;
  gboolean unlinked_blink = FALSE, unlinked_flink = FALSE;
  gboolean pushed_found_field = FALSE, cleared_bit = FALSE;
  x86_reg inverted_reg = X86_REG_INVALID;
  size_t i;

  entry_regs[0] = RESIN_PE_TLS_ENTRY_REG;

  for (i = 0; i != head->count; i++)
  {
    const cs_insn * insn = &head->insns[i];
    const cs_x86 * d = &insn->detail->x86;
    const cs_x86_op * dst = &d->operands[0];
    const cs_x86_op * src = &d->operands[1];
    gboolean is_mov = insn->id == X86_INS_MOV && d->op_count == 2;
    gboolean loads_link = is_mov && dst->type == X86_OP_REG &&
        resin_x86_op_is_field_of (src, found_regs, num_found_regs);

    if (is_mov && dst->type == X86_OP_MEM && src->type == X86_OP_REG &&
        dst->mem.index == X86_REG_INVALID)
    {
      if (dst->mem.disp == 0 &&
          resin_reg_set_contains (blink_regs, num_blink_regs, dst->mem.base) &&
          resin_reg_set_contains (flink_regs, num_flink_regs, src->reg))
        unlinked_blink = TRUE;

      if (dst->mem.disp == GLIB_SIZEOF_VOID_P &&
          resin_reg_set_contains (flink_regs, num_flink_regs, dst->mem.base) &&
          resin_reg_set_contains (blink_regs, num_blink_regs, src->reg))
        unlinked_flink = TRUE;
    }

    if (is_mov && dst->type == X86_OP_REG && dst->reg == RESIN_PE_TLS_ENTRY_REG)
    {
      passing_entry = (src->type == X86_OP_REG &&
          resin_reg_set_contains (entry_regs, num_entry_regs, src->reg)) ||
          resin_x86_op_is_entry_slot (src);
    }

    resin_entry_regs_track (entry_regs, &num_entry_regs, insn);
    resin_reg_set_track (found_regs, &num_found_regs, insn);
    resin_reg_set_track (flink_regs, &num_flink_regs, insn);
    resin_reg_set_track (blink_regs, &num_blink_regs, insn);

    if (loads_link && src->mem.disp == 0)
      resin_reg_set_add (flink_regs, &num_flink_regs, dst->reg);
    else if (loads_link && src->mem.disp == GLIB_SIZEOF_VOID_P)
      resin_reg_set_add (blink_regs, &num_blink_regs, dst->reg);

    if (unlinked_blink && unlinked_flink)
    {
      switch (insn->id)
      {
        case X86_INS_BTR:
          if (d->op_count == 2 && src->type == X86_OP_REG)
            cleared_bit = TRUE;
          break;
        case X86_INS_AND:
          if (d->op_count == 2 && dst->type == X86_OP_MEM &&
              src->type == X86_OP_REG && src->reg == inverted_reg)
            cleared_bit = TRUE;
          break;
        case X86_INS_NOT:
          if (d->op_count == 1 && dst->type == X86_OP_REG)
            inverted_reg = dst->reg;
          break;
        case X86_INS_PUSH:
          if (d->op_count == 1 &&
              resin_x86_op_is_field_of (dst, found_regs, num_found_regs))
            pushed_found_field = TRUE;
          break;
        case X86_INS_CALL:
          if (pushed_found_field)
            cleared_bit = TRUE;
          break;
        default:
          break;
      }
    }

    if (insn->id == X86_INS_CALL)
    {
      if (passing_entry && !looked_up_entry &&
          resin_reg_set_contains (entry_regs, num_entry_regs,
              RESIN_PE_TLS_ENTRY_REG))
      {
        looked_up_entry = TRUE;
        found_regs[0] = RESIN_PE_TLS_RETURN_REG;
        num_found_regs = 1;
      }
      passing_entry = FALSE;
    }
  }

  return looked_up_entry && unlinked_blink && unlinked_flink && cleared_bit;
}

static gboolean
resin_x86_op_is_field_of (const cs_x86_op * op,
                        const x86_reg * regs,
                        guint n)
{
  return op->type == X86_OP_MEM &&
      resin_reg_set_contains (regs, n, op->mem.base) &&
      op->mem.index == X86_REG_INVALID;
}

static void
resin_entry_regs_track (x86_reg * regs,
                      guint * n,
                      const cs_insn * insn)
{
  const cs_x86 * d = &insn->detail->x86;

  if (insn->id == X86_INS_MOV && d->op_count == 2 &&
      d->operands[0].type == X86_OP_REG &&
      resin_x86_op_is_entry_slot (&d->operands[1]))
  {
    resin_reg_set_add (regs, n, d->operands[0].reg);
    return;
  }

  resin_reg_set_track (regs, n, insn);
}

static gboolean
resin_x86_op_is_entry_slot (const cs_x86_op * op)
{
#if GLIB_SIZEOF_VOID_P == 4
  return op->type == X86_OP_MEM && op->mem.base == X86_REG_EBP &&
      op->mem.index == X86_REG_INVALID &&
      op->mem.disp == RESIN_PE_TLS_ENTRY_SLOT;
#else
  return FALSE;
#endif
}

static void
resin_reg_set_track (x86_reg * regs,
                   guint * n,
                   const cs_insn * insn)
{
  const cs_x86 * d = &insn->detail->x86;
  const cs_x86_op * dst = &d->operands[0];
  x86_reg src = X86_REG_INVALID;

  if (d->op_count == 0 || dst->type != X86_OP_REG ||
      (dst->access & CS_AC_WRITE) == 0)
    return;

  if (insn->id == X86_INS_MOV && d->operands[1].type == X86_OP_REG)
    src = d->operands[1].reg;

  if (resin_reg_set_contains (regs, *n, src))
    resin_reg_set_add (regs, n, dst->reg);
  else
    resin_reg_set_remove (regs, n, dst->reg);
}

static void
resin_reg_set_add (x86_reg * regs,
                 guint * n,
                 x86_reg reg)
{
  if (!resin_reg_set_contains (regs, *n, reg) && *n != 8)
    regs[(*n)++] = reg;
}

static void
resin_reg_set_remove (x86_reg * regs,
                    guint * n,
                    x86_reg reg)
{
  guint i;

  for (i = 0; i != *n; i++)
  {
    if (regs[i] == reg)
    {
      regs[i] = regs[*n - 1];
      (*n)--;
      return;
    }
  }
}

static gboolean
resin_reg_set_contains (const x86_reg * regs,
                      guint n,
                      x86_reg reg)
{
  guint i;

  if (reg == X86_REG_INVALID)
    return FALSE;

  for (i = 0; i != n; i++)
  {
    if (regs[i] == reg)
      return TRUE;
  }

  return FALSE;
}

#endif

#if GLIB_SIZEOF_VOID_P == 8 && !defined (HAVE_ARM64)

static ResinAddress
resin_pe_mapper_emit_tls_thunks (ResinPeMapper * self)
{
  ResinVirtualAlloc2Func virtual_alloc2;
  MEM_EXTENDED_PARAMETER ec_code = { 0, };
  gpointer address;
  ResinPeTlsThunks thunks;

  virtual_alloc2 = (ResinVirtualAlloc2Func) GetProcAddress (
      GetModuleHandleW (L"kernelbase.dll"), "VirtualAlloc2");

  ec_code.Type = MemExtendedParameterAttributeFlags;
  ec_code.ULong64 = MEM_EXTENDED_PARAMETER_EC_CODE;
  address = virtual_alloc2 (resin_pe_mapper_get_process_handle (self), NULL,
      resin_query_page_size (), MEM_RESERVE | MEM_COMMIT, PAGE_EXECUTE_READWRITE,
      &ec_code, 1);

  resin_init_arm64_thunk (&thunks.handle, self->tls_handle);
  resin_init_arm64_thunk (&thunks.release, self->tls_release);
  resin_process_memory_write (self->target, RESIN_ADDRESS (address), &thunks,
      sizeof (thunks));
  resin_process_memory_mark_code (self->target, RESIN_ADDRESS (address),
      sizeof (thunks));

  return RESIN_ADDRESS (address);
}

static void
resin_init_arm64_thunk (ResinPeArm64Thunk * thunk,
                      ResinAddress target)
{
  thunk->code[0] = RESIN_ARM64_MOV_X1_XZR;
  thunk->code[1] = RESIN_ARM64_LDR_X16_PC_PLUS_12;
  thunk->code[2] = RESIN_ARM64_BR_X16;
  thunk->code[3] = 0;
  thunk->target = target;
}

static void
resin_pe_mapper_install_thread_init_hook (ResinPeMapper * self)
{
  self->tls_thunk = RESIN_ADDRESS (GetProcAddress (
      GetModuleHandleW (L"kernel32.dll"), "BaseThreadInitThunk"));
  self->tls_shared_region = resin_pe_mapper_resolve_shared_region (self);

  resin_pe_mapper_add_tls_entry (self);
}

static ResinAddress
resin_pe_mapper_resolve_shared_region (ResinPeMapper * self)
{
  ResinAddress region;
  guint8 head[RESIN_PE_TLS_THUNK_PATCH_SIZE];
  ResinPeTlsShared shared = { 0, };
  guint8 code[RESIN_PE_TLS_HOOK_CODE_SIZE];
  gsize code_size;
  guint8 patch[RESIN_PE_TLS_THUNK_PATCH_SIZE];

  resin_process_memory_read (self->target, self->tls_thunk, head, sizeof (head));

  if (head[0] == 0xe9)
  {
    region = self->tls_thunk + 5 + *((gint32 *) (head + 1)) -
        RESIN_PE_TLS_HANDLER_OFFSET;

    resin_process_memory_read (self->target, region, &shared, sizeof (shared));
    if (shared.magic != RESIN_PE_TLS_SHARED_MAGIC)
      g_error ("BaseThreadInitThunk already hooked by someone else");

    return region;
  }

  if (!(head[0] == 0x48 && head[1] == 0x8b && head[2] == 0xc4))
    g_error ("Unexpected BaseThreadInitThunk shape");

  region = resin_process_memory_alloc_near (self->target, self->tls_thunk,
      RESIN_PE_TLS_HOOK_MAX_DISTANCE, RESIN_PE_TLS_SHARED_SIZE,
      resin_query_page_size ());
  if (region == 0)
    g_error ("Unable to allocate thread-init hook near kernel32");

  shared.magic = RESIN_PE_TLS_SHARED_MAGIC;
  memcpy (shared.orig, head, sizeof (head));
  resin_process_memory_write (self->target, region, &shared, sizeof (shared));

  code_size = resin_emit_shared_hook (self, region + RESIN_PE_TLS_HANDLER_OFFSET,
      code);
  resin_pe_mapper_patch_target_code (self, region + RESIN_PE_TLS_HANDLER_OFFSET,
      code, code_size);

  patch[0] = 0xe9;
  *((gint32 *) (patch + 1)) =
      (gint32) (region + RESIN_PE_TLS_HANDLER_OFFSET - (self->tls_thunk + 5));
  resin_pe_mapper_patch_target_code (self, self->tls_thunk, patch,
      sizeof (patch));

  return region;
}

static gsize
resin_emit_shared_hook (ResinPeMapper * self,
                      ResinAddress code_address,
                      gpointer output)
{
  gsize size;
  ResinX86Writer cw;
  ResinAddress region = code_address - RESIN_PE_TLS_HANDLER_OFFSET;
  const guint8 rep_movsb[] = { 0xf3, 0xa4 };

  resin_x86_writer_init (&cw, output);
  cw.pc = code_address;
  resin_x86_writer_set_target_cpu (&cw, RESIN_CPU_AMD64);

  resin_x86_writer_put_pushfx (&cw);
  resin_x86_writer_put_push_reg (&cw, RESIN_X86_RAX);
  resin_x86_writer_put_push_reg (&cw, RESIN_X86_RBX);
  resin_x86_writer_put_push_reg (&cw, RESIN_X86_RCX);
  resin_x86_writer_put_push_reg (&cw, RESIN_X86_RDX);
  resin_x86_writer_put_push_reg (&cw, RESIN_X86_RSI);
  resin_x86_writer_put_push_reg (&cw, RESIN_X86_RDI);
  resin_x86_writer_put_push_reg (&cw, RESIN_X86_RBP);

  resin_x86_writer_put_mov_reg_address (&cw, RESIN_X86_RAX, region + 8);
  resin_x86_writer_put_mov_reg_reg_offset_ptr (&cw, RESIN_X86_EBP, RESIN_X86_RAX, 0);
  resin_x86_writer_put_mov_reg_address (&cw, RESIN_X86_RBX,
      region + RESIN_PE_TLS_ENTRIES_OFFSET);
  resin_x86_writer_put_cld (&cw);

  resin_x86_writer_put_label (&cw, "loop");
  resin_x86_writer_put_test_reg_reg (&cw, RESIN_X86_RBP, RESIN_X86_RBP);
  resin_x86_writer_put_jcc_near_label (&cw, X86_INS_JE, "done", RESIN_NO_HINT);
  resin_x86_writer_put_mov_reg_reg_offset_ptr (&cw, RESIN_X86_RAX, RESIN_X86_RBX, 0);
  resin_x86_writer_put_test_reg_reg (&cw, RESIN_X86_RAX, RESIN_X86_RAX);
  resin_x86_writer_put_jcc_near_label (&cw, X86_INS_JE, "skip", RESIN_NO_HINT);
  resin_x86_writer_put_mov_reg_reg_offset_ptr (&cw, RESIN_X86_EAX, RESIN_X86_RAX, 0);
  resin_x86_writer_put_mov_reg_gs_u32_ptr (&cw, RESIN_X86_RDX, 0x58);
  resin_x86_writer_put_mov_reg_base_index_scale_offset_ptr (&cw, RESIN_X86_RDX,
      RESIN_X86_RDX, RESIN_X86_RAX, 8, 0);
  resin_x86_writer_put_mov_reg_reg_offset_ptr (&cw, RESIN_X86_RSI, RESIN_X86_RBX, 8);
  resin_x86_writer_put_mov_reg_reg (&cw, RESIN_X86_RDI, RESIN_X86_RDX);
  resin_x86_writer_put_mov_reg_reg_offset_ptr (&cw, RESIN_X86_RCX, RESIN_X86_RBX, 16);
  resin_x86_writer_put_bytes (&cw, rep_movsb, sizeof (rep_movsb));

  resin_x86_writer_put_label (&cw, "skip");
  resin_x86_writer_put_add_reg_imm (&cw, RESIN_X86_RBX, sizeof (ResinPeTlsEntry));
  resin_x86_writer_put_dec_reg (&cw, RESIN_X86_RBP);
  resin_x86_writer_put_jmp_near_label (&cw, "loop");

  resin_x86_writer_put_label (&cw, "done");
  resin_x86_writer_put_pop_reg (&cw, RESIN_X86_RBP);
  resin_x86_writer_put_pop_reg (&cw, RESIN_X86_RDI);
  resin_x86_writer_put_pop_reg (&cw, RESIN_X86_RSI);
  resin_x86_writer_put_pop_reg (&cw, RESIN_X86_RDX);
  resin_x86_writer_put_pop_reg (&cw, RESIN_X86_RCX);
  resin_x86_writer_put_pop_reg (&cw, RESIN_X86_RBX);
  resin_x86_writer_put_pop_reg (&cw, RESIN_X86_RAX);
  resin_x86_writer_put_popfx (&cw);

  resin_x86_writer_put_mov_reg_reg (&cw, RESIN_X86_RAX, RESIN_X86_RSP);
  resin_x86_writer_put_mov_reg_offset_ptr_reg (&cw, RESIN_X86_RAX, 0x20,
      RESIN_X86_RBX);
  resin_x86_writer_put_jmp_address (&cw, self->tls_thunk + 7);

  resin_x86_writer_flush (&cw);
  size = resin_x86_writer_offset (&cw);
  resin_x86_writer_clear (&cw);

  return size;
}

static void
resin_pe_mapper_add_tls_entry (ResinPeMapper * self)
{
  ResinAddress region = self->tls_shared_region;
  ResinPeTlsShared shared;
  guint slot;
  ResinPeTlsEntry entry;

  resin_process_memory_read (self->target, region, &shared, sizeof (shared));

  for (slot = 0; slot != shared.used; slot++)
  {
    ResinAddress template_start;

    resin_process_memory_read (self->target,
        region + RESIN_PE_TLS_ENTRIES_OFFSET + (slot * sizeof (ResinPeTlsEntry)) +
          G_STRUCT_OFFSET (ResinPeTlsEntry, template_start),
        &template_start, sizeof (template_start));
    if (template_start == 0)
      break;
  }

  if (slot == shared.used)
  {
    if (shared.used == RESIN_PE_TLS_ENTRY_CAPACITY)
      g_error ("Too many static-TLS modules mapped into the target");
    shared.used++;
  }

  self->tls_shared_entry =
      region + RESIN_PE_TLS_ENTRIES_OFFSET + (slot * sizeof (ResinPeTlsEntry));

  resin_pe_mapper_get_tls_entry (self, &entry);
  resin_process_memory_write (self->target,
      self->tls_shared_entry + G_STRUCT_OFFSET (ResinPeTlsEntry, template_start),
      &entry.template_start, 2 * sizeof (ResinAddress));

  shared.live++;
  resin_process_memory_write (self->target, region, &shared, sizeof (shared));
}

static void
resin_pe_mapper_restore_thread_init_hook (ResinPeMapper * self)
{
  resin_pe_mapper_remove_tls_entry (self);
}

static void
resin_pe_mapper_remove_tls_entry (ResinPeMapper * self)
{
  ResinPeTlsEntry vacant = { 0, };
  ResinAddress region = self->tls_shared_region;
  ResinPeTlsShared shared;

  resin_process_memory_write (self->target, self->tls_shared_entry, &vacant,
      sizeof (vacant));

  resin_process_memory_read (self->target, region, &shared, sizeof (shared));
  shared.live--;
  resin_process_memory_write (self->target, region, &shared, sizeof (shared));

  if (shared.live == 0)
  {
    resin_pe_mapper_patch_target_code (self, self->tls_thunk, shared.orig,
        RESIN_PE_TLS_THUNK_PATCH_SIZE);
    resin_process_memory_free (self->target, region, RESIN_PE_TLS_SHARED_SIZE);
  }
}

static void
resin_pe_mapper_patch_target_code (ResinPeMapper * self,
                                 ResinAddress address,
                                 gconstpointer data,
                                 gsize size)
{
  resin_process_memory_protect (self->target, address, size, RESIN_PAGE_RW);
  resin_process_memory_write (self->target, address, data, size);
  resin_process_memory_mark_code (self->target, address, size);
}

#endif

static void
resin_pe_mapper_alloc_and_emit_runtime (ResinPeMapper * self)
{
  gsize code_size;

  self->runtime = g_malloc0 (self->runtime_file_size);

  resin_emit_runtime (self, self->runtime, self->runtime_address, &code_size);

  g_assert (code_size <= self->runtime_file_size);
}

#if defined (HAVE_I386)

static void
resin_emit_runtime (ResinPeMapper * self,
                  gpointer output_buffer,
                  ResinAddress pc,
                  gsize * size)
{
  ResinX86Writer cw;
  guint i;

  resin_x86_writer_init (&cw, output_buffer);
  cw.pc = pc;
  resin_x86_writer_set_target_cpu (&cw, self->cpu_type);

  self->constructor_offset = resin_x86_writer_offset (&cw);
  resin_x86_writer_put_push_reg (&cw, RESIN_X86_XBP);

  if (self->add_function_table != 0)
  {
    resin_x86_writer_put_call_address_with_aligned_arguments (&cw,
        RESIN_CALL_SYSAPI, self->add_function_table, 3,
        RESIN_ARG_ADDRESS, self->function_table,
        RESIN_ARG_ADDRESS, (ResinAddress) self->function_table_count,
        RESIN_ARG_ADDRESS, self->image_address);
  }

  if (self->has_static_tls && !self->tls_via_thread &&
      !self->tls_via_run_once && !self->tls_via_legacy_loader)
  {
    if (self->pointer_size == 8)
    {
      resin_x86_writer_put_call_address_with_aligned_arguments (&cw,
          RESIN_CALL_SYSAPI, self->tls_handle, 1,
          RESIN_ARG_ADDRESS, self->tls_entry);
    }
    else
    {
      resin_x86_writer_put_mov_reg_reg (&cw, RESIN_X86_XBP, RESIN_X86_XSP);
      resin_x86_writer_put_mov_reg_address (&cw, RESIN_X86_XCX, self->tls_entry);
      resin_x86_writer_put_call_address_with_arguments (&cw, RESIN_CALL_SYSAPI,
          self->tls_handle, 1,
          RESIN_ARG_ADDRESS, self->tls_entry);
      resin_x86_writer_put_mov_reg_reg (&cw, RESIN_X86_XSP, RESIN_X86_XBP);
    }
  }
#if GLIB_SIZEOF_VOID_P == 8
  if (self->tls_via_thread)
    resin_emit_tls_thread_init (self, &cw);
#else
  if (self->tls_via_run_once)
    resin_emit_call_via_run_once (self, &cw, self->tls_handle);
#endif
  if (self->tls_via_legacy_loader)
    resin_emit_legacy_tls_attach (self, &cw);

  for (i = 0; i != self->tls_callbacks->len; i++)
  {
    ResinAddress callback = g_array_index (self->tls_callbacks, ResinAddress, i);

    resin_x86_writer_put_call_address_with_aligned_arguments (&cw,
        RESIN_CALL_SYSAPI, callback, 3,
        RESIN_ARG_ADDRESS, self->image_address,
        RESIN_ARG_ADDRESS, (ResinAddress) RESIN_PE_DLL_PROCESS_ATTACH,
        RESIN_ARG_ADDRESS, (ResinAddress) 0);
  }

  if (self->entrypoint != 0)
  {
    resin_x86_writer_put_call_address_with_aligned_arguments (&cw,
        RESIN_CALL_SYSAPI, self->entrypoint, 3,
        RESIN_ARG_ADDRESS, self->image_address,
        RESIN_ARG_ADDRESS, (ResinAddress) RESIN_PE_DLL_PROCESS_ATTACH,
        RESIN_ARG_ADDRESS, (ResinAddress) 0);
  }

  resin_x86_writer_put_pop_reg (&cw, RESIN_X86_XBP);
  resin_x86_writer_put_ret (&cw);

  self->destructor_offset = resin_x86_writer_offset (&cw);
  resin_x86_writer_put_push_reg (&cw, RESIN_X86_XBP);

  if (self->entrypoint != 0)
  {
    resin_x86_writer_put_call_address_with_aligned_arguments (&cw,
        RESIN_CALL_SYSAPI, self->entrypoint, 3,
        RESIN_ARG_ADDRESS, self->image_address,
        RESIN_ARG_ADDRESS, (ResinAddress) RESIN_PE_DLL_PROCESS_DETACH,
        RESIN_ARG_ADDRESS, (ResinAddress) 0);
  }

  for (i = self->tls_callbacks->len; i != 0; i--)
  {
    ResinAddress callback =
        g_array_index (self->tls_callbacks, ResinAddress, i - 1);

    resin_x86_writer_put_call_address_with_aligned_arguments (&cw,
        RESIN_CALL_SYSAPI, callback, 3,
        RESIN_ARG_ADDRESS, self->image_address,
        RESIN_ARG_ADDRESS, (ResinAddress) RESIN_PE_DLL_PROCESS_DETACH,
        RESIN_ARG_ADDRESS, (ResinAddress) 0);
  }

  if (self->has_static_tls && !self->tls_via_thread &&
      !self->tls_via_run_once && !self->tls_via_legacy_loader)
  {
    if (self->pointer_size == 8)
    {
      resin_x86_writer_put_call_address_with_aligned_arguments (&cw,
          RESIN_CALL_SYSAPI, self->tls_release, 2,
          RESIN_ARG_ADDRESS, self->tls_entry,
          RESIN_ARG_ADDRESS, (ResinAddress) 0);
    }
    else
    {
      resin_x86_writer_put_mov_reg_reg (&cw, RESIN_X86_XBP, RESIN_X86_XSP);
      resin_x86_writer_put_mov_reg_address (&cw, RESIN_X86_XCX, self->tls_entry);
      resin_x86_writer_put_mov_reg_address (&cw, RESIN_X86_XDX, (ResinAddress) 0);
      resin_x86_writer_put_call_address_with_arguments (&cw, RESIN_CALL_SYSAPI,
          self->tls_release, 2,
          RESIN_ARG_ADDRESS, self->tls_entry,
          RESIN_ARG_ADDRESS, (ResinAddress) 0);
      resin_x86_writer_put_mov_reg_reg (&cw, RESIN_X86_XSP, RESIN_X86_XBP);
    }
  }
#if GLIB_SIZEOF_VOID_P == 8
  if (self->tls_via_thread)
    resin_emit_tls_thread_release (self, &cw);
#else
  if (self->tls_via_run_once)
    resin_emit_call_via_run_once (self, &cw, self->tls_release);
#endif
  if (self->tls_via_legacy_loader)
    resin_emit_legacy_tls_detach (self, &cw);

  if (self->delete_function_table != 0)
  {
    resin_x86_writer_put_call_address_with_aligned_arguments (&cw,
        RESIN_CALL_SYSAPI, self->delete_function_table, 1,
        RESIN_ARG_ADDRESS, self->function_table);
  }

  resin_x86_writer_put_pop_reg (&cw, RESIN_X86_XBP);
  resin_x86_writer_put_ret (&cw);

  resin_x86_writer_flush (&cw);
  *size = resin_x86_writer_offset (&cw);
  resin_x86_writer_clear (&cw);
}

#if GLIB_SIZEOF_VOID_P == 8

static void
resin_emit_tls_thread_init (ResinPeMapper * self,
                          ResinX86Writer * cw)
{
  ResinPeTlsEntry entry;
  const guint8 rep_movsb[] = { 0xf3, 0xa4 };

  resin_pe_mapper_get_tls_entry (self, &entry);

  resin_x86_writer_put_push_reg (cw, RESIN_X86_RBX);
  resin_x86_writer_put_push_reg (cw, RESIN_X86_RSI);
  resin_x86_writer_put_push_reg (cw, RESIN_X86_RDI);
  resin_x86_writer_put_sub_reg_imm (cw, RESIN_X86_RSP, 8);

  resin_emit_call_on_new_thread (self, cw,
      self->tls_thunks + G_STRUCT_OFFSET (ResinPeTlsThunks, handle),
      self->tls_entry);

  resin_x86_writer_put_mov_reg_address (cw, RESIN_X86_RAX, entry.index_slot);
  resin_x86_writer_put_mov_reg_address (cw, RESIN_X86_RCX, self->tls_shared_entry);
  resin_x86_writer_put_mov_reg_ptr_reg (cw, RESIN_X86_RCX, RESIN_X86_RAX);

  resin_x86_writer_put_mov_reg_reg_offset_ptr (cw, RESIN_X86_EAX, RESIN_X86_RAX, 0);
  resin_x86_writer_put_mov_reg_gs_u32_ptr (cw, RESIN_X86_RDX, 0x58);
  resin_x86_writer_put_mov_reg_base_index_scale_offset_ptr (cw, RESIN_X86_RDI,
      RESIN_X86_RDX, RESIN_X86_RAX, 8, 0);
  resin_x86_writer_put_mov_reg_address (cw, RESIN_X86_RSI, entry.template_start);
  resin_x86_writer_put_mov_reg_address (cw, RESIN_X86_RCX, entry.template_size);
  resin_x86_writer_put_cld (cw);
  resin_x86_writer_put_bytes (cw, rep_movsb, sizeof (rep_movsb));

  resin_x86_writer_put_add_reg_imm (cw, RESIN_X86_RSP, 8);
  resin_x86_writer_put_pop_reg (cw, RESIN_X86_RDI);
  resin_x86_writer_put_pop_reg (cw, RESIN_X86_RSI);
  resin_x86_writer_put_pop_reg (cw, RESIN_X86_RBX);
}

static void
resin_emit_tls_thread_release (ResinPeMapper * self,
                             ResinX86Writer * cw)
{
  resin_x86_writer_put_push_reg (cw, RESIN_X86_RBX);
  resin_x86_writer_put_sub_reg_imm (cw, RESIN_X86_RSP, 8);

  resin_x86_writer_put_mov_reg_address (cw, RESIN_X86_RCX, self->tls_shared_entry);
  resin_x86_writer_put_xor_reg_reg (cw, RESIN_X86_EAX, RESIN_X86_EAX);
  resin_x86_writer_put_mov_reg_ptr_reg (cw, RESIN_X86_RCX, RESIN_X86_RAX);

  resin_emit_call_on_new_thread (self, cw,
      self->tls_thunks + G_STRUCT_OFFSET (ResinPeTlsThunks, release),
      self->tls_entry);

  resin_x86_writer_put_add_reg_imm (cw, RESIN_X86_RSP, 8);
  resin_x86_writer_put_pop_reg (cw, RESIN_X86_RBX);
}

static void
resin_emit_call_on_new_thread (ResinPeMapper * self,
                             ResinX86Writer * cw,
                             ResinAddress start,
                             ResinAddress parameter)
{
  resin_x86_writer_put_call_address_with_aligned_arguments (cw,
      RESIN_CALL_SYSAPI, self->create_thread, 6,
      RESIN_ARG_ADDRESS, (ResinAddress) 0,
      RESIN_ARG_ADDRESS, (ResinAddress) 0,
      RESIN_ARG_ADDRESS, start,
      RESIN_ARG_ADDRESS, parameter,
      RESIN_ARG_ADDRESS, (ResinAddress) 0,
      RESIN_ARG_ADDRESS, (ResinAddress) 0);
  resin_x86_writer_put_mov_reg_reg (cw, RESIN_X86_RBX, RESIN_X86_RAX);
  resin_x86_writer_put_call_address_with_aligned_arguments (cw,
      RESIN_CALL_SYSAPI, self->wait_for_single_object, 2,
      RESIN_ARG_REGISTER, RESIN_X86_RBX,
      RESIN_ARG_ADDRESS, (ResinAddress) INFINITE);
  resin_x86_writer_put_call_address_with_aligned_arguments (cw,
      RESIN_CALL_SYSAPI, self->close_handle, 1,
      RESIN_ARG_REGISTER, RESIN_X86_RBX);
}

#else

static void
resin_emit_call_via_run_once (ResinPeMapper * self,
                            ResinX86Writer * cw,
                            ResinAddress routine)
{
  resin_x86_writer_put_push_reg (cw, RESIN_X86_EBX);
  resin_x86_writer_put_push_reg (cw, RESIN_X86_ESI);
  resin_x86_writer_put_sub_reg_imm (cw, RESIN_X86_ESP, 4);
  resin_x86_writer_put_mov_reg_reg (cw, RESIN_X86_EBX, RESIN_X86_ESP);

  resin_x86_writer_put_call_address_with_aligned_arguments (cw,
      RESIN_CALL_SYSAPI, self->virtual_protect, 4,
      RESIN_ARG_ADDRESS, resin_dispatch_icall_cfg_slot,
      RESIN_ARG_ADDRESS, (ResinAddress) sizeof (guint32),
      RESIN_ARG_ADDRESS, (ResinAddress) PAGE_READWRITE,
      RESIN_ARG_REGISTER, RESIN_X86_EBX);

  resin_x86_writer_put_mov_reg_address (cw, RESIN_X86_ECX,
      resin_dispatch_icall_cfg_slot);
  resin_x86_writer_put_mov_reg_reg_ptr (cw, RESIN_X86_ESI, RESIN_X86_ECX);
  resin_x86_writer_put_mov_reg_address (cw, RESIN_X86_EAX, resin_dispatch_icall_slot);
  resin_x86_writer_put_mov_reg_reg_ptr (cw, RESIN_X86_EAX, RESIN_X86_EAX);
  resin_x86_writer_put_mov_reg_ptr_reg (cw, RESIN_X86_ECX, RESIN_X86_EAX);

  resin_x86_writer_put_call_address_with_aligned_arguments (cw,
      RESIN_CALL_SYSAPI, self->run_once_execute_once, 4,
      RESIN_ARG_ADDRESS, self->tls_entry,
      RESIN_ARG_ADDRESS, routine,
      RESIN_ARG_ADDRESS, (ResinAddress) 0,
      RESIN_ARG_ADDRESS, (ResinAddress) 0);

  resin_x86_writer_put_mov_reg_address (cw, RESIN_X86_ECX,
      resin_dispatch_icall_cfg_slot);
  resin_x86_writer_put_mov_reg_ptr_reg (cw, RESIN_X86_ECX, RESIN_X86_ESI);

  resin_x86_writer_put_mov_reg_reg_ptr (cw, RESIN_X86_EAX, RESIN_X86_EBX);
  resin_x86_writer_put_call_address_with_aligned_arguments (cw,
      RESIN_CALL_SYSAPI, self->virtual_protect, 4,
      RESIN_ARG_ADDRESS, resin_dispatch_icall_cfg_slot,
      RESIN_ARG_ADDRESS, (ResinAddress) sizeof (guint32),
      RESIN_ARG_REGISTER, RESIN_X86_EAX,
      RESIN_ARG_REGISTER, RESIN_X86_EBX);

  resin_x86_writer_put_add_reg_imm (cw, RESIN_X86_ESP, 4);
  resin_x86_writer_put_pop_reg (cw, RESIN_X86_ESI);
  resin_x86_writer_put_pop_reg (cw, RESIN_X86_EBX);
}

#endif

static void
resin_emit_legacy_tls_attach (ResinPeMapper * self,
                            ResinX86Writer * cw)
{
  gssize characteristics_offset =
      G_STRUCT_OFFSET (ResinPeLegacyTlsEntry, tls.Characteristics);
  ResinPeTlsDetails tls;

  resin_pe_module_get_tls_details (self->module, &tls);

  resin_emit_legacy_tls_enter (self, cw);

  resin_x86_writer_put_mov_reg_address (cw, RESIN_X86_XCX,
      resin_ldrp_number_of_tls_entries);
  resin_x86_writer_put_mov_reg_reg_ptr (cw, RESIN_X86_EAX, RESIN_X86_XCX);
  resin_x86_writer_put_mov_reg_offset_ptr_reg (cw, RESIN_X86_XBP,
      G_STRUCT_OFFSET (ResinPeLegacyTlsFrame, index), RESIN_X86_EAX);
  resin_x86_writer_put_mov_reg_address (cw, RESIN_X86_XDX,
      self->image_address + tls.index_rva);
  resin_x86_writer_put_mov_reg_ptr_reg (cw, RESIN_X86_XDX, RESIN_X86_EAX);
  resin_x86_writer_put_mov_reg_address (cw, RESIN_X86_XDX, self->tls_entry);
  resin_x86_writer_put_mov_reg_offset_ptr_reg (cw, RESIN_X86_XDX,
      characteristics_offset, RESIN_X86_EAX);
  resin_x86_writer_put_inc_reg (cw, RESIN_X86_EAX);
  resin_x86_writer_put_mov_reg_ptr_reg (cw, RESIN_X86_XCX, RESIN_X86_EAX);

  resin_x86_writer_put_mov_reg_address (cw, RESIN_X86_XAX, resin_ldrp_tls_list);
  resin_x86_writer_put_mov_reg_reg_offset_ptr (cw, RESIN_X86_XCX, RESIN_X86_XAX,
      GLIB_SIZEOF_VOID_P);
  resin_x86_writer_put_mov_reg_ptr_reg (cw, RESIN_X86_XDX, RESIN_X86_XAX);
  resin_x86_writer_put_mov_reg_offset_ptr_reg (cw, RESIN_X86_XDX,
      GLIB_SIZEOF_VOID_P, RESIN_X86_XCX);
  resin_x86_writer_put_mov_reg_ptr_reg (cw, RESIN_X86_XCX, RESIN_X86_XDX);
  resin_x86_writer_put_mov_reg_offset_ptr_reg (cw, RESIN_X86_XAX,
      GLIB_SIZEOF_VOID_P, RESIN_X86_XDX);

  resin_emit_for_each_thread (self, cw, resin_emit_attach_to_thread);

  resin_emit_legacy_tls_leave (self, cw);
}

static void
resin_emit_legacy_tls_enter (ResinPeMapper * self,
                           ResinX86Writer * cw)
{
  resin_x86_writer_put_push_reg (cw, RESIN_X86_XBX);
  resin_x86_writer_put_push_reg (cw, RESIN_X86_XSI);
  resin_x86_writer_put_push_reg (cw, RESIN_X86_XDI);
  resin_x86_writer_put_sub_reg_imm (cw, RESIN_X86_XSP,
      RESIN_PE_LEGACY_TLS_FRAME_SIZE);
  resin_x86_writer_put_mov_reg_reg (cw, RESIN_X86_XBP, RESIN_X86_XSP);

  resin_emit_mov_reg_teb_field (cw, RESIN_X86_XAX, RESIN_PE_TEB_PEB_OFFSET);
  resin_x86_writer_put_mov_reg_reg_offset_ptr (cw, RESIN_X86_XAX, RESIN_X86_XAX,
      RESIN_PE_PEB_PROCESS_HEAP_OFFSET);
  resin_x86_writer_put_mov_reg_offset_ptr_reg (cw, RESIN_X86_XBP,
      G_STRUCT_OFFSET (ResinPeLegacyTlsFrame, heap), RESIN_X86_XAX);

  resin_x86_writer_put_lea_reg_reg_offset (cw, RESIN_X86_XAX, RESIN_X86_XBP,
      G_STRUCT_OFFSET (ResinPeLegacyTlsFrame, cookie));
  resin_x86_writer_put_call_address_with_aligned_arguments (cw,
      RESIN_CALL_SYSAPI, self->lock_loader_lock, 3,
      RESIN_ARG_ADDRESS, (ResinAddress) 0,
      RESIN_ARG_ADDRESS, (ResinAddress) 0,
      RESIN_ARG_REGISTER, RESIN_X86_XAX);
}

static void
resin_emit_mov_reg_teb_field (ResinX86Writer * cw,
                            ResinX86Reg reg,
                            guint32 offset)
{
#if GLIB_SIZEOF_VOID_P == 8
  resin_x86_writer_put_mov_reg_gs_u32_ptr (cw, reg, offset);
#else
  resin_x86_writer_put_mov_reg_fs_u32_ptr (cw, reg, offset);
#endif
}

static void
resin_emit_for_each_thread (ResinPeMapper * self,
                          ResinX86Writer * cw,
                          ResinEmitThreadFunc func)
{
  gconstpointer loop = cw->code + 1;
  gconstpointer next = cw->code + 2;
  gconstpointer done = cw->code + 3;

  resin_x86_writer_put_call_address_with_aligned_arguments (cw,
      RESIN_CALL_SYSAPI, self->create_toolhelp_snapshot, 2,
      RESIN_ARG_ADDRESS, (ResinAddress) TH32CS_SNAPTHREAD,
      RESIN_ARG_ADDRESS, (ResinAddress) 0);
  resin_x86_writer_put_mov_reg_reg (cw, RESIN_X86_XBX, RESIN_X86_XAX);

  resin_x86_writer_put_mov_reg_offset_ptr_u32 (cw, RESIN_X86_XBP,
      G_STRUCT_OFFSET (ResinPeLegacyTlsFrame, thread.dwSize),
      sizeof (THREADENTRY32));
  resin_x86_writer_put_lea_reg_reg_offset (cw, RESIN_X86_XSI, RESIN_X86_XBP,
      G_STRUCT_OFFSET (ResinPeLegacyTlsFrame, thread));
  resin_x86_writer_put_call_address_with_aligned_arguments (cw,
      RESIN_CALL_SYSAPI, self->thread32_first, 2,
      RESIN_ARG_REGISTER, RESIN_X86_XBX,
      RESIN_ARG_REGISTER, RESIN_X86_XSI);

  resin_x86_writer_put_label (cw, loop);
  resin_x86_writer_put_test_reg_reg (cw, RESIN_X86_EAX, RESIN_X86_EAX);
  resin_x86_writer_put_jcc_near_label (cw, X86_INS_JE, done, RESIN_NO_HINT);

  resin_x86_writer_put_mov_reg_reg_offset_ptr (cw, RESIN_X86_EAX, RESIN_X86_XBP,
      G_STRUCT_OFFSET (ResinPeLegacyTlsFrame, thread.th32OwnerProcessID));
  resin_emit_mov_reg_teb_field (cw, RESIN_X86_EDX, RESIN_PE_TEB_PROCESS_ID_OFFSET);
  resin_x86_writer_put_cmp_reg_reg (cw, RESIN_X86_EAX, RESIN_X86_EDX);
  resin_x86_writer_put_jcc_near_label (cw, X86_INS_JNE, next, RESIN_NO_HINT);

  resin_x86_writer_put_mov_reg_reg_offset_ptr (cw, RESIN_X86_EDI, RESIN_X86_XBP,
      G_STRUCT_OFFSET (ResinPeLegacyTlsFrame, thread.th32ThreadID));
  resin_x86_writer_put_call_address_with_aligned_arguments (cw,
      RESIN_CALL_SYSAPI, self->open_thread, 3,
      RESIN_ARG_ADDRESS, (ResinAddress) THREAD_QUERY_INFORMATION,
      RESIN_ARG_ADDRESS, (ResinAddress) FALSE,
      RESIN_ARG_REGISTER, RESIN_X86_XDI);
  resin_x86_writer_put_test_reg_reg (cw, RESIN_X86_XAX, RESIN_X86_XAX);
  resin_x86_writer_put_jcc_near_label (cw, X86_INS_JE, next, RESIN_NO_HINT);
  resin_x86_writer_put_mov_reg_reg (cw, RESIN_X86_XDI, RESIN_X86_XAX);

  resin_x86_writer_put_lea_reg_reg_offset (cw, RESIN_X86_XSI, RESIN_X86_XBP,
      G_STRUCT_OFFSET (ResinPeLegacyTlsFrame, info));
  resin_x86_writer_put_call_address_with_aligned_arguments (cw,
      RESIN_CALL_SYSAPI, self->query_information_thread, 5,
      RESIN_ARG_REGISTER, RESIN_X86_XDI,
      RESIN_ARG_ADDRESS, (ResinAddress) RESIN_PE_THREAD_BASIC_INFORMATION,
      RESIN_ARG_REGISTER, RESIN_X86_XSI,
      RESIN_ARG_ADDRESS, (ResinAddress) sizeof (ResinPeThreadBasicInformation),
      RESIN_ARG_ADDRESS, (ResinAddress) 0);
  resin_x86_writer_put_mov_reg_reg (cw, RESIN_X86_XSI, RESIN_X86_XAX);
  resin_x86_writer_put_call_address_with_aligned_arguments (cw,
      RESIN_CALL_SYSAPI, self->close_handle, 1,
      RESIN_ARG_REGISTER, RESIN_X86_XDI);
  resin_x86_writer_put_test_reg_reg (cw, RESIN_X86_ESI, RESIN_X86_ESI);
  resin_x86_writer_put_jcc_near_label (cw, X86_INS_JNE, next, RESIN_NO_HINT);

  resin_x86_writer_put_mov_reg_reg_offset_ptr (cw, RESIN_X86_XSI, RESIN_X86_XBP,
      G_STRUCT_OFFSET (ResinPeLegacyTlsFrame, info.teb_base_address));
  func (self, cw);

  resin_x86_writer_put_label (cw, next);
  resin_x86_writer_put_lea_reg_reg_offset (cw, RESIN_X86_XSI, RESIN_X86_XBP,
      G_STRUCT_OFFSET (ResinPeLegacyTlsFrame, thread));
  resin_x86_writer_put_call_address_with_aligned_arguments (cw,
      RESIN_CALL_SYSAPI, self->thread32_next, 2,
      RESIN_ARG_REGISTER, RESIN_X86_XBX,
      RESIN_ARG_REGISTER, RESIN_X86_XSI);
  resin_x86_writer_put_jmp_near_label (cw, loop);

  resin_x86_writer_put_label (cw, done);
  resin_x86_writer_put_call_address_with_aligned_arguments (cw,
      RESIN_CALL_SYSAPI, self->close_handle, 1,
      RESIN_ARG_REGISTER, RESIN_X86_XBX);
}

static void
resin_emit_attach_to_thread (ResinPeMapper * self,
                           ResinX86Writer * cw)
{
  gconstpointer copied = cw->code + 1;
  gconstpointer freed = cw->code + 2;
  const guint8 rep_movsb[] = { 0xf3, 0xa4 };
  ResinPeTlsDetails tls;

  resin_pe_module_get_tls_details (self->module, &tls);

  resin_x86_writer_put_mov_reg_reg_offset_ptr (cw, RESIN_X86_EAX, RESIN_X86_XBP,
      G_STRUCT_OFFSET (ResinPeLegacyTlsFrame, index));
  resin_x86_writer_put_inc_reg (cw, RESIN_X86_EAX);
  resin_x86_writer_put_shl_reg_u8 (cw, RESIN_X86_EAX,
      g_bit_nth_lsf (GLIB_SIZEOF_VOID_P, -1));
  resin_x86_writer_put_mov_reg_reg_offset_ptr (cw, RESIN_X86_XCX, RESIN_X86_XBP,
      G_STRUCT_OFFSET (ResinPeLegacyTlsFrame, heap));
  resin_x86_writer_put_call_address_with_aligned_arguments (cw,
      RESIN_CALL_SYSAPI, self->allocate_heap, 3,
      RESIN_ARG_REGISTER, RESIN_X86_XCX,
      RESIN_ARG_ADDRESS, (ResinAddress) HEAP_ZERO_MEMORY,
      RESIN_ARG_REGISTER, RESIN_X86_XAX);
  resin_x86_writer_put_mov_reg_reg (cw, RESIN_X86_XDI, RESIN_X86_XAX);

  resin_x86_writer_put_mov_reg_reg_offset_ptr (cw, RESIN_X86_XAX, RESIN_X86_XSI,
      RESIN_PE_TEB_TLS_POINTER_OFFSET);
  resin_x86_writer_put_test_reg_reg (cw, RESIN_X86_XAX, RESIN_X86_XAX);
  resin_x86_writer_put_jcc_near_label (cw, X86_INS_JE, copied, RESIN_NO_HINT);
  resin_x86_writer_put_push_reg (cw, RESIN_X86_XSI);
  resin_x86_writer_put_push_reg (cw, RESIN_X86_XDI);
  resin_x86_writer_put_mov_reg_reg (cw, RESIN_X86_XSI, RESIN_X86_XAX);
  resin_x86_writer_put_mov_reg_reg_offset_ptr (cw, RESIN_X86_ECX, RESIN_X86_XBP,
      G_STRUCT_OFFSET (ResinPeLegacyTlsFrame, index));
  resin_x86_writer_put_shl_reg_u8 (cw, RESIN_X86_ECX,
      g_bit_nth_lsf (GLIB_SIZEOF_VOID_P, -1));
  resin_x86_writer_put_cld (cw);
  resin_x86_writer_put_bytes (cw, rep_movsb, sizeof (rep_movsb));
  resin_x86_writer_put_pop_reg (cw, RESIN_X86_XDI);
  resin_x86_writer_put_pop_reg (cw, RESIN_X86_XSI);
  resin_x86_writer_put_label (cw, copied);

  resin_x86_writer_put_mov_reg_reg_offset_ptr (cw, RESIN_X86_XCX, RESIN_X86_XBP,
      G_STRUCT_OFFSET (ResinPeLegacyTlsFrame, heap));
  resin_x86_writer_put_call_address_with_aligned_arguments (cw,
      RESIN_CALL_SYSAPI, self->allocate_heap, 3,
      RESIN_ARG_REGISTER, RESIN_X86_XCX,
      RESIN_ARG_ADDRESS, (ResinAddress) HEAP_ZERO_MEMORY,
      RESIN_ARG_ADDRESS, (ResinAddress) (tls.template_size + tls.zero_fill_size));
  resin_x86_writer_put_push_reg (cw, RESIN_X86_XSI);
  resin_x86_writer_put_push_reg (cw, RESIN_X86_XDI);
  resin_x86_writer_put_mov_reg_reg (cw, RESIN_X86_XDI, RESIN_X86_XAX);
  resin_x86_writer_put_mov_reg_address (cw, RESIN_X86_XSI,
      self->image_address + tls.template_rva);
  resin_x86_writer_put_mov_reg_address (cw, RESIN_X86_XCX, tls.template_size);
  resin_x86_writer_put_bytes (cw, rep_movsb, sizeof (rep_movsb));
  resin_x86_writer_put_pop_reg (cw, RESIN_X86_XDI);
  resin_x86_writer_put_pop_reg (cw, RESIN_X86_XSI);

  resin_x86_writer_put_mov_reg_reg_offset_ptr (cw, RESIN_X86_EDX, RESIN_X86_XBP,
      G_STRUCT_OFFSET (ResinPeLegacyTlsFrame, index));
  resin_x86_writer_put_shl_reg_u8 (cw, RESIN_X86_EDX,
      g_bit_nth_lsf (GLIB_SIZEOF_VOID_P, -1));
  resin_x86_writer_put_add_reg_reg (cw, RESIN_X86_XDX, RESIN_X86_XDI);
  resin_x86_writer_put_mov_reg_ptr_reg (cw, RESIN_X86_XDX, RESIN_X86_XAX);

  resin_x86_writer_put_mov_reg_reg_offset_ptr (cw, RESIN_X86_XAX, RESIN_X86_XSI,
      RESIN_PE_TEB_TLS_POINTER_OFFSET);
  resin_x86_writer_put_mov_reg_offset_ptr_reg (cw, RESIN_X86_XSI,
      RESIN_PE_TEB_TLS_POINTER_OFFSET, RESIN_X86_XDI);
  resin_x86_writer_put_test_reg_reg (cw, RESIN_X86_XAX, RESIN_X86_XAX);
  resin_x86_writer_put_jcc_near_label (cw, X86_INS_JE, freed, RESIN_NO_HINT);
  resin_x86_writer_put_mov_reg_reg_offset_ptr (cw, RESIN_X86_XCX, RESIN_X86_XBP,
      G_STRUCT_OFFSET (ResinPeLegacyTlsFrame, heap));
  resin_x86_writer_put_call_address_with_aligned_arguments (cw,
      RESIN_CALL_SYSAPI, self->free_heap, 3,
      RESIN_ARG_REGISTER, RESIN_X86_XCX,
      RESIN_ARG_ADDRESS, (ResinAddress) 0,
      RESIN_ARG_REGISTER, RESIN_X86_XAX);
  resin_x86_writer_put_label (cw, freed);
}

static void
resin_emit_legacy_tls_leave (ResinPeMapper * self,
                           ResinX86Writer * cw)
{
  resin_x86_writer_put_mov_reg_reg_offset_ptr (cw, RESIN_X86_XAX, RESIN_X86_XBP,
      G_STRUCT_OFFSET (ResinPeLegacyTlsFrame, cookie));
  resin_x86_writer_put_call_address_with_aligned_arguments (cw,
      RESIN_CALL_SYSAPI, self->unlock_loader_lock, 2,
      RESIN_ARG_ADDRESS, (ResinAddress) 0,
      RESIN_ARG_REGISTER, RESIN_X86_XAX);

  resin_x86_writer_put_add_reg_imm (cw, RESIN_X86_XSP,
      RESIN_PE_LEGACY_TLS_FRAME_SIZE);
  resin_x86_writer_put_pop_reg (cw, RESIN_X86_XDI);
  resin_x86_writer_put_pop_reg (cw, RESIN_X86_XSI);
  resin_x86_writer_put_pop_reg (cw, RESIN_X86_XBX);
}

static void
resin_emit_legacy_tls_detach (ResinPeMapper * self,
                            ResinX86Writer * cw)
{
  resin_emit_legacy_tls_enter (self, cw);

  resin_x86_writer_put_mov_reg_address (cw, RESIN_X86_XDX, self->tls_entry);
  resin_x86_writer_put_mov_reg_reg_offset_ptr (cw, RESIN_X86_EAX, RESIN_X86_XDX,
      G_STRUCT_OFFSET (ResinPeLegacyTlsEntry, tls.Characteristics));
  resin_x86_writer_put_mov_reg_offset_ptr_reg (cw, RESIN_X86_XBP,
      G_STRUCT_OFFSET (ResinPeLegacyTlsFrame, index), RESIN_X86_EAX);

  resin_x86_writer_put_mov_reg_reg_ptr (cw, RESIN_X86_XAX, RESIN_X86_XDX);
  resin_x86_writer_put_mov_reg_reg_offset_ptr (cw, RESIN_X86_XCX, RESIN_X86_XDX,
      GLIB_SIZEOF_VOID_P);
  resin_x86_writer_put_mov_reg_ptr_reg (cw, RESIN_X86_XCX, RESIN_X86_XAX);
  resin_x86_writer_put_mov_reg_offset_ptr_reg (cw, RESIN_X86_XAX,
      GLIB_SIZEOF_VOID_P, RESIN_X86_XCX);

  resin_emit_for_each_thread (self, cw, resin_emit_detach_from_thread);

  resin_emit_legacy_tls_leave (self, cw);
}

static void
resin_emit_detach_from_thread (ResinPeMapper * self,
                             ResinX86Writer * cw)
{
  gconstpointer freed = cw->code + 1;

  resin_x86_writer_put_mov_reg_reg_offset_ptr (cw, RESIN_X86_XDI, RESIN_X86_XSI,
      RESIN_PE_TEB_TLS_POINTER_OFFSET);
  resin_x86_writer_put_test_reg_reg (cw, RESIN_X86_XDI, RESIN_X86_XDI);
  resin_x86_writer_put_jcc_near_label (cw, X86_INS_JE, freed, RESIN_NO_HINT);
  resin_x86_writer_put_mov_reg_reg_offset_ptr (cw, RESIN_X86_EDX, RESIN_X86_XBP,
      G_STRUCT_OFFSET (ResinPeLegacyTlsFrame, index));
  resin_x86_writer_put_shl_reg_u8 (cw, RESIN_X86_EDX,
      g_bit_nth_lsf (GLIB_SIZEOF_VOID_P, -1));
  resin_x86_writer_put_add_reg_reg (cw, RESIN_X86_XDI, RESIN_X86_XDX);
  resin_x86_writer_put_mov_reg_reg_ptr (cw, RESIN_X86_XAX, RESIN_X86_XDI);
  resin_x86_writer_put_test_reg_reg (cw, RESIN_X86_XAX, RESIN_X86_XAX);
  resin_x86_writer_put_jcc_near_label (cw, X86_INS_JE, freed, RESIN_NO_HINT);
  resin_x86_writer_put_xor_reg_reg (cw, RESIN_X86_ECX, RESIN_X86_ECX);
  resin_x86_writer_put_mov_reg_ptr_reg (cw, RESIN_X86_XDI, RESIN_X86_XCX);
  resin_x86_writer_put_mov_reg_reg_offset_ptr (cw, RESIN_X86_XCX, RESIN_X86_XBP,
      G_STRUCT_OFFSET (ResinPeLegacyTlsFrame, heap));
  resin_x86_writer_put_call_address_with_aligned_arguments (cw,
      RESIN_CALL_SYSAPI, self->free_heap, 3,
      RESIN_ARG_REGISTER, RESIN_X86_XCX,
      RESIN_ARG_ADDRESS, (ResinAddress) 0,
      RESIN_ARG_REGISTER, RESIN_X86_XAX);
  resin_x86_writer_put_label (cw, freed);
}

#elif defined (HAVE_ARM64)

static void
resin_emit_runtime (ResinPeMapper * self,
                  gpointer output_buffer,
                  ResinAddress pc,
                  gsize * size)
{
  ResinArm64Writer cw;
  guint i;

  resin_arm64_writer_init (&cw, output_buffer);
  cw.pc = pc;

  self->constructor_offset = resin_arm64_writer_offset (&cw);
  resin_arm64_writer_put_push_reg_reg (&cw, ARM64_REG_FP, ARM64_REG_LR);

  if (self->add_function_table != 0)
  {
    resin_arm64_writer_put_call_address_with_arguments (&cw,
        self->add_function_table, 3,
        RESIN_ARG_ADDRESS, self->function_table,
        RESIN_ARG_ADDRESS, (ResinAddress) self->function_table_count,
        RESIN_ARG_ADDRESS, self->image_address);
  }

  if (self->has_static_tls)
  {
    resin_arm64_writer_put_call_address_with_arguments (&cw, self->tls_handle, 1,
        RESIN_ARG_ADDRESS, self->tls_entry);
  }

  for (i = 0; i != self->tls_callbacks->len; i++)
  {
    ResinAddress callback = g_array_index (self->tls_callbacks, ResinAddress, i);

    resin_arm64_writer_put_call_address_with_arguments (&cw, callback, 3,
        RESIN_ARG_ADDRESS, self->image_address,
        RESIN_ARG_ADDRESS, (ResinAddress) RESIN_PE_DLL_PROCESS_ATTACH,
        RESIN_ARG_ADDRESS, (ResinAddress) 0);
  }

  if (self->entrypoint != 0)
  {
    resin_arm64_writer_put_call_address_with_arguments (&cw, self->entrypoint, 3,
        RESIN_ARG_ADDRESS, self->image_address,
        RESIN_ARG_ADDRESS, (ResinAddress) RESIN_PE_DLL_PROCESS_ATTACH,
        RESIN_ARG_ADDRESS, (ResinAddress) 0);
  }

  resin_arm64_writer_put_pop_reg_reg (&cw, ARM64_REG_FP, ARM64_REG_LR);
  resin_arm64_writer_put_ret (&cw);

  self->destructor_offset = resin_arm64_writer_offset (&cw);
  resin_arm64_writer_put_push_reg_reg (&cw, ARM64_REG_FP, ARM64_REG_LR);

  if (self->entrypoint != 0)
  {
    resin_arm64_writer_put_call_address_with_arguments (&cw, self->entrypoint, 3,
        RESIN_ARG_ADDRESS, self->image_address,
        RESIN_ARG_ADDRESS, (ResinAddress) RESIN_PE_DLL_PROCESS_DETACH,
        RESIN_ARG_ADDRESS, (ResinAddress) 0);
  }

  for (i = self->tls_callbacks->len; i != 0; i--)
  {
    ResinAddress callback =
        g_array_index (self->tls_callbacks, ResinAddress, i - 1);

    resin_arm64_writer_put_call_address_with_arguments (&cw, callback, 3,
        RESIN_ARG_ADDRESS, self->image_address,
        RESIN_ARG_ADDRESS, (ResinAddress) RESIN_PE_DLL_PROCESS_DETACH,
        RESIN_ARG_ADDRESS, (ResinAddress) 0);
  }

  if (self->has_static_tls)
  {
    resin_arm64_writer_put_call_address_with_arguments (&cw, self->tls_release, 2,
        RESIN_ARG_ADDRESS, self->tls_entry,
        RESIN_ARG_ADDRESS, (ResinAddress) 0);
  }

  if (self->delete_function_table != 0)
  {
    resin_arm64_writer_put_call_address_with_arguments (&cw,
        self->delete_function_table, 1,
        RESIN_ARG_ADDRESS, self->function_table);
  }

  resin_arm64_writer_put_pop_reg_reg (&cw, ARM64_REG_FP, ARM64_REG_LR);
  resin_arm64_writer_put_ret (&cw);

  resin_arm64_writer_flush (&cw);
  *size = resin_arm64_writer_offset (&cw);
  resin_arm64_writer_clear (&cw);
}

#endif

static void
resin_pe_mapper_commit_image (ResinPeMapper * self)
{
  const guint8 * staged_image = RESIN_PE_STAGED (self, self->image_address);
  gsize image_size = self->vm_size - self->runtime_vm_size;
  gsize shared_size = self->shared_range.size;
  const guint8 * shared_image;
  gsize page_size, offset;

  if (shared_size != 0)
  {
    shared_image = g_bytes_get_data (
        resin_pe_module_get_source_blob (self->module), NULL);
    page_size = resin_query_page_size ();

    for (offset = 0; offset != shared_size; offset += page_size)
    {
      if (memcmp (shared_image + offset, staged_image + offset,
          page_size) != 0)
      {
        resin_process_memory_write (self->target, self->image_address + offset,
            staged_image + offset, page_size);
      }
    }
  }

  resin_process_memory_write (self->target, self->image_address + shared_size,
      staged_image + shared_size, image_size - shared_size);
}

static gboolean
resin_protect_section (const ResinPeSectionDetails * details,
                     gpointer user_data)
{
  ResinPeMapper * self = user_data;
  ResinAddress start = self->image_address + details->virtual_address;
  ResinAddress end = start + details->virtual_size;
  ResinAddress shared_end = self->shared_range.base_address +
      self->shared_range.size;

  if (start < shared_end && end > shared_end)
  {
    resin_process_memory_protect (self->target, start, shared_end - start,
        details->protection);
    resin_process_memory_protect (self->target, shared_end, end - shared_end,
        details->protection);
  }
  else
  {
    resin_process_memory_protect (self->target, start, details->virtual_size,
        details->protection);
  }

  return TRUE;
}

#if GLIB_SIZEOF_VOID_P == 8 && !defined (HAVE_ARM64)

static void
resin_pe_mapper_get_tls_entry (ResinPeMapper * self,
                             ResinPeTlsEntry * entry)
{
  ResinPeTlsDetails tls;

  resin_pe_module_get_tls_details (self->module, &tls);

  entry->index_slot = self->image_address + tls.index_rva;
  entry->template_start = self->image_address + tls.template_rva;
  entry->template_size = tls.template_size;
}

#endif

static gboolean
resin_emit_export (const ResinPeExportDetails * details,
                 gpointer user_data)
{
  ResinPeEnumerateExportsContext * ctx = user_data;
  ResinPeMapper * self = ctx->mapper;
  ResinExportDetails export;

  if (details->name == NULL)
    return TRUE;

  export.type = resin_pe_mapper_classify_export (self, details);
  export.name = details->name;
  export.address = resin_pe_mapper_resolve_export (self, details);
  export.size = -1;

  return ctx->func (&export, ctx->user_data);
}

static ResinExportType
resin_pe_mapper_classify_export (ResinPeMapper * self,
                               const ResinPeExportDetails * details)
{
  ResinPeFindSectionContext ctx;

  if (details->type == RESIN_PE_EXPORT_FORWARDED)
    return RESIN_EXPORT_FUNCTION;

  ctx.rva = details->rva;
  ctx.protection = RESIN_PAGE_NO_ACCESS;
  resin_pe_module_enumerate_sections (self->module, resin_match_section, &ctx);

  return ((ctx.protection & RESIN_PAGE_EXECUTE) != 0)
      ? RESIN_EXPORT_FUNCTION
      : RESIN_EXPORT_VARIABLE;
}

static gboolean
resin_match_section (const ResinPeSectionDetails * details,
                   gpointer user_data)
{
  ResinPeFindSectionContext * ctx = user_data;

  if (ctx->rva < details->virtual_address ||
      ctx->rva >= details->virtual_address + details->virtual_size)
  {
    return TRUE;
  }

  ctx->protection = details->protection;

  return FALSE;
}

static ResinAddress
resin_pe_mapper_resolve_export (ResinPeMapper * self,
                              const ResinPeExportDetails * details)
{
  ResinAddress result = 0;
  gchar ** parts;
  ResinModule * module;

  if (details->type == RESIN_PE_EXPORT_REGULAR)
    return self->image_address + details->rva;

  parts = g_strsplit (details->forwarder, ".", 2);

  module = resin_module_resolver_find_module_by_name (self->resolver, parts[0]);
  if (module != NULL)
  {
    result = resin_module_find_export_by_name (module, parts[1]);
    g_object_unref (module);
  }

  g_strfreev (parts);

  return result;
}

static HANDLE
resin_pe_mapper_get_process_handle (ResinPeMapper * self)
{
  HANDLE handle;

  handle = resin_native_process_memory_get_handle (
      RESIN_NATIVE_PROCESS_MEMORY (self->target));

  return (handle != NULL) ? handle : GetCurrentProcess ();
}

static void
resin_resolve_section_api (void)
{
  static gsize initialized = 0;

  if (g_once_init_enter (&initialized))
  {
    HMODULE ntdll = GetModuleHandleW (L"ntdll.dll");

    resin_nt_map_view_of_section = (ResinNtMapViewOfSectionFunc)
        GetProcAddress (ntdll, "NtMapViewOfSection");
    resin_nt_unmap_view_of_section = (ResinNtUnmapViewOfSectionFunc)
        GetProcAddress (ntdll, "NtUnmapViewOfSection");

    g_once_init_leave (&initialized, 1);
  }
}

static ResinCpuType
resin_cpu_type_from_pe (ResinPeMachine machine)
{
  switch (machine)
  {
    case RESIN_PE_MACHINE_I386:
      return RESIN_CPU_IA32;
    case RESIN_PE_MACHINE_AMD64:
      return RESIN_CPU_AMD64;
    case RESIN_PE_MACHINE_ARMNT:
      return RESIN_CPU_ARM;
    case RESIN_PE_MACHINE_ARM64:
      return RESIN_CPU_ARM64;
    default:
      return RESIN_CPU_INVALID;
  }
}
