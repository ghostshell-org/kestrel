/*
 * Copyright (C) 2025-2026 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#ifndef __RESIN_BAREBONE_H__
#define __RESIN_BAREBONE_H__

#include <gio/gio.h>
#include <resin/resinexceptor.h>
#include <resin/resinmemory.h>
#include <resin/resinmoduleregistry.h>
#include <resin/resinprocess.h>
#include <resin/resinthreadregistry.h>

#define RESIN_BAREBONE_THREAD_WORDS_MAX 3
#define RESIN_BAREBONE_THREAD_WORDS_MAX_HOPS 2

/**
 * RESIN_BAREBONE_ARM_CP15:
 * @opc1: the first opcode, 0 to 7
 * @crn: the primary register, 0 to 15
 * @crm: the secondary register, 0 to 15
 * @opc2: the second opcode, 0 to 7
 *
 * Encodes a CP15 register, as read by `mrc p15, opc1, rt, crn, crm, opc2`,
 * for use as the @anchor_value of a #ResinBareboneThreadWords whose anchor is
 * %RESIN_BAREBONE_THREAD_ANCHOR_ARM_COPROCESSOR. The thread ID registers are
 * TPIDRURW (0, 13, 0, 2), TPIDRURO (0, 13, 0, 3) and TPIDRPRW (0, 13, 0, 4).
 */
#define RESIN_BAREBONE_ARM_CP15(opc1, crn, crm, opc2) \
    ((15 << 16) | ((opc1) << 12) | ((crn) << 8) | ((crm) << 4) | (opc2))

/**
 * RESIN_BAREBONE_ARM64_SYSREG:
 * @op0: the first opcode, 2 or 3
 * @op1: the second opcode, 0 to 7
 * @crn: the primary register, 0 to 15
 * @crm: the secondary register, 0 to 15
 * @op2: the third opcode, 0 to 7
 *
 * Encodes a system register, as read by `mrs`, for use as the @anchor_value
 * of a #ResinBareboneThreadWords whose anchor is
 * %RESIN_BAREBONE_THREAD_ANCHOR_ARM64_SYSTEM_REGISTER. For example TPIDR_EL0
 * is (3, 3, 13, 0, 2), TPIDR_EL1 is (3, 0, 13, 0, 4), TPIDR_EL2 is
 * (3, 4, 13, 0, 2) and SP_EL0 is (3, 0, 4, 1, 0).
 */
#define RESIN_BAREBONE_ARM64_SYSREG(op0, op1, crn, crm, op2) \
    ((((op0) == 2 ? 0 : 1) << 14) | ((op1) << 11) | ((crn) << 7) | \
     ((crm) << 3) | (op2))

G_BEGIN_DECLS

typedef struct _ResinBareboneStreamOps ResinBareboneStreamOps;
typedef struct _ResinBareboneFileOps ResinBareboneFileOps;
typedef struct _ResinBareboneThreadWords ResinBareboneThreadWords;

typedef enum {
  RESIN_BAREBONE_FILE_READ,
  RESIN_BAREBONE_FILE_UPDATE,
  RESIN_BAREBONE_FILE_REPLACE
} ResinBareboneFileMode;

/**
 * ResinBareboneThreadAnchor:
 * @RESIN_BAREBONE_THREAD_ANCHOR_X86_FS: the FS segment on x86 and x86_64;
 *   the walk starts at its base and has no hops
 * @RESIN_BAREBONE_THREAD_ANCHOR_X86_GS: the GS segment on x86 and x86_64;
 *   the walk starts at its base and has no hops
 * @RESIN_BAREBONE_THREAD_ANCHOR_ARM_COPROCESSOR: the 32-bit ARM coprocessor
 *   register encoded in @anchor_value by RESIN_BAREBONE_ARM_CP15()
 * @RESIN_BAREBONE_THREAD_ANCHOR_ARM64_SYSTEM_REGISTER: the arm64 system
 *   register encoded in @anchor_value by RESIN_BAREBONE_ARM64_SYSREG()
 * @RESIN_BAREBONE_THREAD_ANCHOR_ARM64_REGISTER: the arm64 general-purpose
 *   register whose number is in @anchor_value; only 18, for x18, is
 *   accepted. The register must be reserved for this purpose throughout the
 *   process, including in the build of Resin itself, as Windows does with x18
 *   and the TEB: nothing else may ever write it
 * @RESIN_BAREBONE_THREAD_ANCHOR_ADDRESS: the fixed address in @anchor_value
 *
 * Where the walk described by a #ResinBareboneThreadWords starts. An anchor
 * that the architecture Resin was built for cannot read is refused.
 */
typedef enum {
  RESIN_BAREBONE_THREAD_ANCHOR_X86_FS,
  RESIN_BAREBONE_THREAD_ANCHOR_X86_GS,
  RESIN_BAREBONE_THREAD_ANCHOR_ARM_COPROCESSOR,
  RESIN_BAREBONE_THREAD_ANCHOR_ARM64_SYSTEM_REGISTER,
  RESIN_BAREBONE_THREAD_ANCHOR_ARM64_REGISTER,
  RESIN_BAREBONE_THREAD_ANCHOR_ADDRESS
} ResinBareboneThreadAnchor;

struct _ResinBareboneStreamOps
{
  gint (* poll) (GPollFD * fds, guint nfds, gint timeout);
  gssize (* read) (gpointer handle, gpointer buffer, gsize count,
      GError ** error);
  gssize (* write) (gpointer handle, gconstpointer buffer, gsize count,
      GError ** error);
  gboolean (* close) (gpointer handle, GError ** error);
};

struct _ResinBareboneFileOps
{
  gpointer (* open) (const gchar * path, ResinBareboneFileMode mode);
  void (* close) (gpointer handle);
  void (* lock) (gpointer handle);
  void (* unlock) (gpointer handle);
  gboolean (* read) (gpointer handle, gpointer buffer, gsize size,
      guint64 offset);
  gboolean (* write) (gpointer handle, gconstpointer buffer, gsize size,
      guint64 offset);
  gboolean (* query_size) (gpointer handle, guint64 * size);
  gboolean (* sync) (gpointer handle);
  gboolean (* remove) (const gchar * path);
};

/**
 * ResinBareboneThreadWords:
 * @anchor: where the walk starts
 * @anchor_value: the register or address that @anchor names, or 0 for the
 *   x86 segments
 * @anchor_clear_bits: bits to clear from the anchor's value before the walk
 *   goes on, or 0 to use the value as is
 * @n_hops: how many pointers the walk follows, at most
 *   %RESIN_BAREBONE_THREAD_WORDS_MAX_HOPS
 * @hops: the byte offset of each pointer that the walk follows; entries from
 *   @n_hops on are not read
 * @offsets: the byte offset of each word from where the walk ends; entries
 *   from the `n_words` passed to resin_barebone_query_thread_words() on are not
 *   read
 *
 * Describes how code running on a thread finds that thread's words. The walk
 * starts with `p` set to the value of the anchor: the segment base, the
 * register's value, or @anchor_value itself; then
 * `p = p & ~anchor_clear_bits`. For each of the first @n_hops entries of
 * @hops, `p = *(gpointer *) (p + hop)`. Word `i` is at `p + offsets[i]`, or
 * for the x86 segments, at that offset into the segment. The words need not
 * be adjacent, but no two may overlap.
 *
 * Resin turns this walk into instructions, so the ranges below are what the
 * instructions it emits can encode; a description outside them is refused,
 * and the reason is reported by Stalker's code cache. Every word, and every
 * pointer that the walk loads, must be aligned to `sizeof (gpointer)`.
 *
 * - x86 and x86_64: the FS or GS anchor, or the address anchor, with no
 *   hops. With FS or GS, @anchor_clear_bits must be 0, and every offset must
 *   fit in a signed 32-bit displacement. With an address, every word's
 *   address must too: on x86_64 that means the lowest or the highest 2 GiB
 *   of the address space.
 * - 32-bit ARM: the coprocessor or address anchor; @anchor_clear_bits must
 *   be 0 with a coprocessor register. Each hop and each offset must be a
 *   multiple of 4 from -4092 to 4092. In Thumb-2 code the walk must fit in
 *   28 bytes, counting 8 for an address, 4 for a coprocessor register, 4 for
 *   each hop or offset from 0 up, 8 for each below 0, and 4 for unmasking
 *   the value. On cores without Thumb-2 an address is loaded from a literal;
 *   otherwise with `movw` and `movt`.
 * - arm64: the system register, register or address anchor. With a
 *   register, @anchor_clear_bits must be 0; with a system register, its
 *   complement must be encodable as a logical immediate. Each hop must be a
 *   multiple of 8 from -256 to 32760. Each offset must be a multiple of 8
 *   from -4088 to 32760.
 */
struct _ResinBareboneThreadWords
{
  ResinBareboneThreadAnchor anchor;
  guint64 anchor_value;
  guint64 anchor_clear_bits;
  guint n_hops;
  gssize hops[RESIN_BAREBONE_THREAD_WORDS_MAX_HOPS];
  gssize offsets[RESIN_BAREBONE_THREAD_WORDS_MAX];
};

RESIN_API const gchar * resin_barebone_query_platform (void);
RESIN_API guint resin_barebone_query_page_size (void);
RESIN_API gsize resin_barebone_query_stack_size (void);
RESIN_API gpointer resin_barebone_try_remap_writable_pages (gconstpointer * addrs,
    guint n_addrs);

RESIN_API gboolean resin_barebone_handle_exception (ResinExceptionType type,
    gpointer pc, gpointer accessed_address, ResinCpuContext * cpu_context);

RESIN_API void resin_barebone_on_registry_activating (ResinModuleRegistry * registry);
RESIN_API void resin_barebone_on_registry_deactivating (
    ResinModuleRegistry * registry);
RESIN_API void resin_barebone_register_module (ResinModuleRegistry * registry,
    ResinModule * module);
RESIN_API void resin_barebone_unregister_module (ResinModuleRegistry * registry,
    ResinAddress base_address);
RESIN_API GBytes * resin_barebone_query_module_identity (ResinModule * module);

RESIN_API ResinThreadDetails * resin_barebone_find_thread_by_id (
    ResinThreadId thread_id, ResinThreadFlags flags);
RESIN_API gboolean resin_barebone_modify_thread (ResinThreadId thread_id,
    ResinModifyThreadFunc func, gpointer user_data, ResinModifyThreadFlags flags);
RESIN_API void resin_barebone_enumerate_threads (ResinFoundThreadFunc func,
    gpointer user_data, ResinThreadFlags flags);

RESIN_API void resin_barebone_on_thread_registry_activating (
    ResinThreadRegistry * registry);
RESIN_API void resin_barebone_on_thread_registry_deactivating (
    ResinThreadRegistry * registry);
RESIN_API void resin_barebone_register_thread (ResinThreadRegistry * registry,
    const ResinThreadDetails * thread);
RESIN_API void resin_barebone_unregister_thread (ResinThreadRegistry * registry,
    ResinThreadId id);
RESIN_API void resin_barebone_rename_thread (ResinThreadRegistry * registry,
    ResinThreadId id, const gchar * name);

RESIN_API gchar * resin_barebone_ansi_string_to_utf8 (const gchar * str_ansi,
    gint length);
RESIN_API gchar * resin_barebone_ansi_string_from_utf8 (const gchar * str_utf8);

RESIN_API GInputStream * resin_barebone_input_stream_new (gpointer handle,
    gboolean close_handle);
RESIN_API GOutputStream * resin_barebone_output_stream_new (gpointer handle,
    gboolean close_handle);
RESIN_API const ResinBareboneStreamOps * resin_barebone_query_stream_ops (void);

RESIN_API const ResinBareboneFileOps * resin_barebone_query_file_ops (void);

RESIN_API const ResinBareboneThreadWords * resin_barebone_query_thread_words (
    guint n_words);
RESIN_API gpointer resin_barebone_query_thread_exit_routine (void);

G_END_DECLS

#endif
