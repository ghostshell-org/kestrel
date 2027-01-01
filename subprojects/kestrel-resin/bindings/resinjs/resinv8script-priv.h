/*
 * Copyright (C) 2015-2026 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 * Copyright (C) 2024 Håvard Sørbø <havard@hsorbo.no>
 * Copyright (C) 2026 Thanos Petsas <thanpetsas@gmail.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#ifndef __RESIN_V8_SCRIPT_PRIV_H__
#define __RESIN_V8_SCRIPT_PRIV_H__

#include "resinv8api.h"
#include "resinv8apiresolver.h"
#include "resinv8checksum.h"
#include "resinv8cloak.h"
#include "resinv8cmodule.h"
#include "resinv8coderelocator.h"
#include "resinv8codewriter.h"
#include "resinv8controlflowgraph.h"
#include "resinv8core.h"
#include "resinv8file.h"
#include "resinv8instruction.h"
#include "resinv8interceptor.h"
#include "resinv8kernel.h"
#include "resinv8memory.h"
#include "resinv8module.h"
#include "resinv8platform.h"
#include "resinv8process.h"
#include "resinv8profiler.h"
#include "resinv8sampler.h"
#include "resinv8scope.h"
#include "resinv8script.h"
#include "resinv8scriptbackend.h"
#include "resinv8socket.h"
#include "resinv8stalker.h"
#include "resinv8stream.h"
#include "resinv8symbol.h"
#include "resinv8thread.h"
#ifdef HAVE_SQLITE
# include "resinv8database.h"
#endif

#include <v8-inspector.h>

enum ResinScriptState
{
  RESIN_SCRIPT_STATE_CREATED,
  RESIN_SCRIPT_STATE_LOADING,
  RESIN_SCRIPT_STATE_LOADED,
  RESIN_SCRIPT_STATE_UNLOADING,
  RESIN_SCRIPT_STATE_UNLOADED
};

enum ResinInterruptState
{
  RESIN_INTERRUPT_NONE,
  RESIN_INTERRUPT_ONCE,
  RESIN_INTERRUPT_FOREVER
};

enum ResinV8InspectorState
{
  RESIN_V8_RUNNING,
  RESIN_V8_DEBUGGING,
  RESIN_V8_PAUSED
};

struct ResinESProgram;
struct ResinESAsset;

class ResinInspectorClient;
class ResinInspectorChannel;

typedef std::map<guint, std::unique_ptr<ResinInspectorChannel>>
    ResinInspectorChannelMap;

struct _ResinV8Script
{
  GObject parent;

  gchar * name;
  gchar * source;
  GBytes * snapshot;
  v8::StartupData * snapshot_blob;
  v8::StartupData snapshot_blob_storage;
  GMainContext * main_context;
  ResinV8ScriptBackend * backend;

  ResinScriptState state;
  GRecMutex interrupt_mutex;
  ResinInterruptState interrupt;
  gboolean executing;
  GSList * on_unload;
  v8::Isolate * isolate;
  gsize isolate_serial;
  ResinV8Core core;
  ResinV8Kernel kernel;
  ResinV8Memory memory;
  ResinV8Module module;
  ResinV8Thread thread;
  ResinV8Process process;
  ResinV8File file;
  ResinV8Checksum checksum;
#ifndef G_OS_NONE
  ResinV8Stream stream;
  ResinV8Socket socket;
#endif
#ifdef HAVE_SQLITE
  ResinV8Database database;
#endif
  ResinV8Interceptor interceptor;
  ResinV8ApiResolver api_resolver;
  ResinV8Symbol symbol;
  ResinV8CModule cmodule;
  ResinV8Instruction instruction;
  ResinV8ControlFlowGraph control_flow_graph;
  ResinV8CodeWriter code_writer;
  ResinV8CodeRelocator code_relocator;
  ResinV8Stalker stalker;
  ResinV8Cloak cloak;
  ResinV8Sampler sampler;
  ResinV8Profiler profiler;
  ResinV8Api api;

  v8::Global<v8::Context> * context;
  ResinESProgram * program;

  ResinScriptMessageHandler message_handler;
  gpointer message_handler_data;
  GDestroyNotify message_handler_data_destroy;

  GMutex inspector_mutex;
  GCond inspector_cond;
  volatile ResinV8InspectorState inspector_state;
  int context_group_id;

  ResinScriptDebugMessageHandler debug_handler;
  gpointer debug_handler_data;
  GDestroyNotify debug_handler_data_destroy;
  GMainContext * debug_handler_context;
  GQueue debug_messages;
  volatile bool flush_scheduled;

  v8_inspector::V8Inspector * inspector;
  ResinInspectorClient * inspector_client;
  ResinInspectorChannelMap * channels;
};

struct ResinESProgram
{
  GPtrArray * entrypoints;

  ResinESAsset * runtime;
  GHashTable * es_assets;
  GHashTable * es_modules;

  gchar * global_filename;
  v8::Global<v8::Script> * global_code;
};

struct ResinESAsset
{
  gint ref_count;

  const gchar * name;

  gconstpointer data;
  gsize data_size;
  GDestroyNotify data_destroy;

  v8::Global<v8::Module> * module;
};

G_GNUC_INTERNAL v8::MaybeLocal<v8::Module> _resin_v8_script_load_module (
    ResinV8Script * self, const gchar * name, const gchar * source);
G_GNUC_INTERNAL void _resin_v8_script_register_source_map (ResinV8Script * self,
    const gchar * name, gchar * source_map);
G_GNUC_INTERNAL void _resin_v8_script_handle_termination (ResinV8Script * self);

#endif
