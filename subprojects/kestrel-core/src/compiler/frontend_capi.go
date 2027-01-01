//go:build !kestrel_compiler_backend_executable

package main

/*
#include <stdint.h>
#include <stdlib.h>

typedef enum {
  KESTREL_OUTPUT_UNESCAPED,
  KESTREL_OUTPUT_HEX_BYTES,
  KESTREL_OUTPUT_C_STRING,
} KestrelOutputFormat;

typedef enum {
  KESTREL_BUNDLE_ESM,
  KESTREL_BUNDLE_IIFE,
} KestrelBundleFormat;

typedef enum {
  KESTREL_PATTERN_DECODE_FULL,
  KESTREL_PATTERN_DECODE_MEASURE,
} KestrelPatternDecodeMode;

typedef void (* KestrelBuildCompleteFunc) (char * bundle, char * error_message, void * user_data);
typedef void (* KestrelWatchReadyFunc) (uintptr_t session_handle, char * error_message, void * user_data);
typedef void (* KestrelStartingFunc) (void * user_data);
typedef void (* KestrelFinishedFunc) (void * user_data);
typedef void (* KestrelOutputFunc) (char * bundle, void * user_data);
typedef void (* KestrelDiagnosticFunc) (char * category, int code, char * path, int line, int character, char * text,
    void * user_data);
typedef void (* KestrelLanguageServerReadyFunc) (uintptr_t handle, char * error_message, void * user_data);
typedef void (* KestrelLanguageServerMessageFunc) (char * text, void * user_data);
typedef void (* KestrelPatternResultFunc) (char * json, char * error_message, void * user_data);
typedef void (* KestrelDestroyFunc) (void * user_data);

static inline void
invoke_build_complete_func (KestrelBuildCompleteFunc fn,
                            char * bundle,
                            char * error_message,
                            void * user_data)
{
  fn (bundle, error_message, user_data);
}

static inline void
invoke_watch_ready_func (KestrelWatchReadyFunc fn,
                         uintptr_t session_handle,
                         char * error_message,
                         void * user_data)
{
  fn (session_handle, error_message, user_data);
}

static inline void
invoke_starting_func (KestrelStartingFunc fn,
                      void * user_data)
{
  fn (user_data);
}

static inline void
invoke_finished_func (KestrelFinishedFunc fn,
                      void * user_data)
{
  fn (user_data);
}

static inline void
invoke_output_func (KestrelOutputFunc fn,
                    char * bundle,
                    void * user_data)
{
  fn (bundle, user_data);
}

static inline void
invoke_diagnostic_func (KestrelDiagnosticFunc fn,
                        char * category,
                        int code,
                        char * path,
                        int line,
                        int character,
                        char * text,
                        void * user_data)
{
  fn (category, code, path, line, character, text, user_data);
}

static inline void
invoke_language_server_ready_func (KestrelLanguageServerReadyFunc fn,
                                   uintptr_t handle,
                                   char * error_message,
                                   void * user_data)
{
  fn (handle, error_message, user_data);
}

static inline void
invoke_language_server_message_func (KestrelLanguageServerMessageFunc fn,
                                     char * text,
                                     void * user_data)
{
  fn (text, user_data);
}

static inline void
invoke_pattern_result_func (KestrelPatternResultFunc fn,
                            char * json,
                            char * error_message,
                            void * user_data)
{
  fn (json, error_message, user_data);
}

static inline void
invoke_destroy_func (KestrelDestroyFunc fn,
                     void * user_data)
{
  fn (user_data);
}
*/
import "C"

import (
	"encoding/json"
	"runtime/cgo"
	"unsafe"
)

//export _kestrel_compiler_backend_build
func _kestrel_compiler_backend_build(cProjectRoot, cEntrypoint *C.char, outputFormat C.KestrelOutputFormat, bundleFormat C.KestrelBundleFormat,
	disableTypeCheck, sourceMap, compress uintptr, cPlatform *C.char, cExternals **C.char, numExternals C.int,
	onDiagnosticFn C.KestrelDiagnosticFunc, onDiagnosticData unsafe.Pointer, onCompleteFn C.KestrelBuildCompleteFunc,
	onCompleteData unsafe.Pointer, onCompleteDataDestroy C.KestrelDestroyFunc) {
	options := BuildOptions{
		ProjectRoot:      C.GoString(cProjectRoot),
		Entrypoint:       C.GoString(cEntrypoint),
		OutputFormat:     OutputFormat(outputFormat),
		BundleFormat:     BundleFormat(bundleFormat),
		DisableTypeCheck: disableTypeCheck != 0,
		SourceMap:        sourceMap != 0,
		Compress:         compress != 0,
		Platform:         platformFromKestrel(C.GoString(cPlatform)),
		Externals:        parseCExternals(cExternals, numExternals),
	}
	onDiagnostic := NewCDelegate(onDiagnosticFn, onDiagnosticData, nil)
	onComplete := NewCDelegate(onCompleteFn, onCompleteData, onCompleteDataDestroy)

	go func() {
		defer onComplete.Dispose()
		defer onDiagnostic.Dispose()

		onDiagnostic := makeCBuildDiagnosticCallback(onDiagnostic)

		bundle, err := build(options, onDiagnostic)

		var cBundle, cErrorMessage *C.char
		if err == nil {
			cBundle = C.CString(bundle)
		} else {
			cErrorMessage = C.CString(err.Error())
		}
		C.invoke_build_complete_func(onComplete.Func, cBundle, cErrorMessage, onComplete.Data)
		C.free(unsafe.Pointer(cBundle))
		C.free(unsafe.Pointer(cErrorMessage))
	}()
}

//export _kestrel_compiler_backend_build_library
func _kestrel_compiler_backend_build_library(cProjectRoot, cEntrypoint, cOutputDir *C.char, sourceMap uintptr,
	onDiagnosticFn C.KestrelDiagnosticFunc, onDiagnosticData unsafe.Pointer, onCompleteFn C.KestrelBuildCompleteFunc,
	onCompleteData unsafe.Pointer, onCompleteDataDestroy C.KestrelDestroyFunc) {
	options := LibraryOptions{
		ProjectRoot: C.GoString(cProjectRoot),
		Entrypoint:  C.GoString(cEntrypoint),
		OutputDir:   C.GoString(cOutputDir),
		SourceMap:   sourceMap != 0,
	}
	onDiagnostic := NewCDelegate(onDiagnosticFn, onDiagnosticData, nil)
	onComplete := NewCDelegate(onCompleteFn, onCompleteData, onCompleteDataDestroy)

	go func() {
		defer onComplete.Dispose()
		defer onDiagnostic.Dispose()

		err := buildLibrary(options, makeCBuildDiagnosticCallback(onDiagnostic))

		var cErrorMessage *C.char
		if err != nil {
			cErrorMessage = C.CString(err.Error())
		}
		C.invoke_build_complete_func(onComplete.Func, nil, cErrorMessage, onComplete.Data)
		C.free(unsafe.Pointer(cErrorMessage))
	}()
}

//export _kestrel_compiler_backend_watch
func _kestrel_compiler_backend_watch(cProjectRoot, cEntrypoint *C.char, outputFormat C.KestrelOutputFormat, bundleFormat C.KestrelBundleFormat,
	disableTypeCheck, sourceMap, compress uintptr, cPlatform *C.char, cExternals **C.char, numExternals C.int,
	onStartingFn C.KestrelStartingFunc, onStartingData unsafe.Pointer,
	onFinishedFn C.KestrelFinishedFunc, onFinishedData unsafe.Pointer,
	onOutputFn C.KestrelOutputFunc, onOutputData unsafe.Pointer,
	onDiagnosticFn C.KestrelDiagnosticFunc, onDiagnosticData unsafe.Pointer,
	onReadyFn C.KestrelWatchReadyFunc, onReadyData unsafe.Pointer, onReadyDataDestroy C.KestrelDestroyFunc) {
	options := BuildOptions{
		ProjectRoot:      C.GoString(cProjectRoot),
		Entrypoint:       C.GoString(cEntrypoint),
		OutputFormat:     OutputFormat(outputFormat),
		BundleFormat:     BundleFormat(bundleFormat),
		DisableTypeCheck: disableTypeCheck != 0,
		SourceMap:        sourceMap != 0,
		Compress:         compress != 0,
		Platform:         platformFromKestrel(C.GoString(cPlatform)),
		Externals:        parseCExternals(cExternals, numExternals),
	}
	onStarting := NewCDelegate(onStartingFn, onStartingData, nil)
	onFinished := NewCDelegate(onFinishedFn, onFinishedData, nil)
	onOutput := NewCDelegate(onOutputFn, onOutputData, nil)
	onDiagnostic := NewCDelegate(onDiagnosticFn, onDiagnosticData, nil)
	onReady := NewCDelegate(onReadyFn, onReadyData, onReadyDataDestroy)

	go func() {
		defer onReady.Dispose()

		onDispose := func() {
			onStarting.Dispose()
			onFinished.Dispose()
			onOutput.Dispose()
			onDiagnostic.Dispose()
		}

		callbacks := BuildEventCallbacks{
			OnStart: func() {
				C.invoke_starting_func(onStarting.Func, onStarting.Data)
			},
			OnEnd: func() {
				C.invoke_finished_func(onFinished.Func, onFinished.Data)
			},
			OnOutput: func(bundle string) {
				cBundle := C.CString(bundle)
				C.invoke_output_func(onOutput.Func, cBundle, onOutput.Data)
				C.free(unsafe.Pointer(cBundle))
			},
			OnDiagnostic: makeCBuildDiagnosticCallback(onDiagnostic),
		}

		session, err := NewWatchSession(options, onDispose, callbacks)

		var cSession C.uintptr_t
		var cErrorMessage *C.char
		if err == nil {
			cSession = C.uintptr_t(cgo.NewHandle(session))
		} else {
			cErrorMessage = C.CString(err.Error())
		}
		C.invoke_watch_ready_func(onReady.Func, cSession, cErrorMessage, onReady.Data)
		C.free(unsafe.Pointer(cErrorMessage))
	}()
}

//export _kestrel_compiler_backend_watch_library
func _kestrel_compiler_backend_watch_library(cProjectRoot, cEntrypoint, cOutputDir *C.char, sourceMap uintptr,
	onStartingFn C.KestrelStartingFunc, onStartingData unsafe.Pointer,
	onFinishedFn C.KestrelFinishedFunc, onFinishedData unsafe.Pointer,
	onDiagnosticFn C.KestrelDiagnosticFunc, onDiagnosticData unsafe.Pointer,
	onReadyFn C.KestrelWatchReadyFunc, onReadyData unsafe.Pointer, onReadyDataDestroy C.KestrelDestroyFunc) {
	options := LibraryOptions{
		ProjectRoot: C.GoString(cProjectRoot),
		Entrypoint:  C.GoString(cEntrypoint),
		OutputDir:   C.GoString(cOutputDir),
		SourceMap:   sourceMap != 0,
	}
	onStarting := NewCDelegate(onStartingFn, onStartingData, nil)
	onFinished := NewCDelegate(onFinishedFn, onFinishedData, nil)
	onDiagnostic := NewCDelegate(onDiagnosticFn, onDiagnosticData, nil)
	onReady := NewCDelegate(onReadyFn, onReadyData, onReadyDataDestroy)

	go func() {
		defer onReady.Dispose()

		onDispose := func() {
			onStarting.Dispose()
			onFinished.Dispose()
			onDiagnostic.Dispose()
		}

		callbacks := BuildEventCallbacks{
			OnStart: func() {
				C.invoke_starting_func(onStarting.Func, onStarting.Data)
			},
			OnEnd: func() {
				C.invoke_finished_func(onFinished.Func, onFinished.Data)
			},
			OnDiagnostic: makeCBuildDiagnosticCallback(onDiagnostic),
		}

		session, err := NewLibraryWatchSession(options, onDispose, callbacks)

		var cSession C.uintptr_t
		var cErrorMessage *C.char
		if err == nil {
			cSession = C.uintptr_t(cgo.NewHandle(session))
		} else {
			cErrorMessage = C.CString(err.Error())
		}
		C.invoke_watch_ready_func(onReady.Func, cSession, cErrorMessage, onReady.Data)
		C.free(unsafe.Pointer(cErrorMessage))
	}()
}

//export _kestrel_compiler_backend_watch_session_dispose
func _kestrel_compiler_backend_watch_session_dispose(h uintptr) {
	handle := cgo.Handle(h)
	session := handle.Value().(*WatchSession)
	session.Dispose()
	handle.Delete()
}

//export _kestrel_compiler_backend_language_server_open
func _kestrel_compiler_backend_language_server_open(cProjectRoot *C.char,
	onMessageFn C.KestrelLanguageServerMessageFunc, onMessageData unsafe.Pointer,
	onReadyFn C.KestrelLanguageServerReadyFunc, onReadyData unsafe.Pointer, onReadyDataDestroy C.KestrelDestroyFunc) {
	projectRoot := C.GoString(cProjectRoot)
	onMessage := NewCDelegate(onMessageFn, onMessageData, nil)
	onReady := NewCDelegate(onReadyFn, onReadyData, onReadyDataDestroy)

	go func() {
		defer onReady.Dispose()

		server, err := NewLanguageServer(projectRoot, func(text string) {
			cText := C.CString(text)
			C.invoke_language_server_message_func(onMessage.Func, cText, onMessage.Data)
			C.free(unsafe.Pointer(cText))
		})

		var cHandle C.uintptr_t
		var cErrorMessage *C.char
		if err == nil {
			cHandle = C.uintptr_t(cgo.NewHandle(&languageServerHandle{server, onMessage}))
		} else {
			onMessage.Dispose()
			cErrorMessage = C.CString(err.Error())
		}
		C.invoke_language_server_ready_func(onReady.Func, cHandle, cErrorMessage, onReady.Data)
		C.free(unsafe.Pointer(cErrorMessage))
	}()
}

//export _kestrel_compiler_backend_language_server_close
func _kestrel_compiler_backend_language_server_close(h uintptr) {
	handle := cgo.Handle(h)
	entry := handle.Value().(*languageServerHandle)
	entry.server.Dispose()
	entry.onMessage.Dispose()
	handle.Delete()
}

//export _kestrel_compiler_backend_language_server_post
func _kestrel_compiler_backend_language_server_post(h uintptr, cText *C.char) *C.char {
	handle := cgo.Handle(h).Value().(*languageServerHandle)
	if err := handle.server.Post(C.GoString(cText)); err != nil {
		return C.CString(err.Error())
	}
	return nil
}

//export _kestrel_compiler_backend_patterns_describe
func _kestrel_compiler_backend_patterns_describe(cProjectRoot, cEntrypoint, cPlatform, cArch, cDefines *C.char,
	onResultFn C.KestrelPatternResultFunc, onResultData unsafe.Pointer, onResultDataDestroy C.KestrelDestroyFunc) {
	query := patternQueryFromC(cProjectRoot, cEntrypoint, cPlatform, cArch, cDefines)
	onResult := NewCDelegate(onResultFn, onResultData, onResultDataDestroy)

	go func() {
		defer onResult.Dispose()

		result, err := describePatterns(query)
		invokePatternResultFunc(onResult, result, err)
	}()
}

//export _kestrel_compiler_backend_patterns_decode
func _kestrel_compiler_backend_patterns_decode(cProjectRoot, cEntrypoint, cTypeName *C.char, cData *C.uint8_t, dataLength C.int,
	address, offset C.uint64_t, cPlatform, cArch, cDefines, cInputs *C.char, mode C.KestrelPatternDecodeMode,
	onResultFn C.KestrelPatternResultFunc, onResultData unsafe.Pointer, onResultDataDestroy C.KestrelDestroyFunc) {
	query := patternQueryFromC(cProjectRoot, cEntrypoint, cPlatform, cArch, cDefines)
	typeName := C.GoString(cTypeName)
	data := C.GoBytes(unsafe.Pointer(cData), dataLength)
	inputs := parsePatternInputs(cInputs)
	onResult := NewCDelegate(onResultFn, onResultData, onResultDataDestroy)

	go func() {
		defer onResult.Dispose()

		result, err := decodePattern(query, typeName, data, uint64(address), int(offset), inputs, PatternDecodeMode(mode))
		invokePatternResultFunc(onResult, result, err)
	}()
}

//export _kestrel_compiler_backend_patterns_call
func _kestrel_compiler_backend_patterns_call(cProjectRoot, cEntrypoint *C.char, patternID C.uint, cFunctionName, cTypeName *C.char,
	cData *C.uint8_t, dataLength C.int, address, offset C.uint64_t, cPlatform, cArch, cDefines, cInputs *C.char,
	onResultFn C.KestrelPatternResultFunc, onResultData unsafe.Pointer, onResultDataDestroy C.KestrelDestroyFunc) {
	query := patternQueryFromC(cProjectRoot, cEntrypoint, cPlatform, cArch, cDefines)
	typeName := C.GoString(cTypeName)
	data := C.GoBytes(unsafe.Pointer(cData), dataLength)
	inputs := parsePatternInputs(cInputs)
	functionName := C.GoString(cFunctionName)
	onResult := NewCDelegate(onResultFn, onResultData, onResultDataDestroy)

	go func() {
		defer onResult.Dispose()

		result, err := callPatternFunction(query, int(patternID), functionName, typeName, data, uint64(address), int(offset), inputs)
		invokePatternResultFunc(onResult, result, err)
	}()
}

func patternQueryFromC(cProjectRoot, cEntrypoint, cPlatform, cArch, cDefines *C.char) patternQuery {
	return patternQuery{
		projectRoot: C.GoString(cProjectRoot),
		entrypoint:  C.GoString(cEntrypoint),
		platform:    C.GoString(cPlatform),
		arch:        C.GoString(cArch),
		defines:     parsePatternDict(cDefines),
	}
}

func parsePatternInputs(cInputs *C.char) map[string]any {
	return parsePatternDict(cInputs)
}

func parsePatternDict(cJSON *C.char) map[string]any {
	if cJSON == nil {
		return nil
	}
	var dict map[string]any
	if err := json.Unmarshal([]byte(C.GoString(cJSON)), &dict); err != nil {
		return nil
	}
	return dict
}

func invokePatternResultFunc(onResult *CDelegate[C.KestrelPatternResultFunc], result string, err error) {
	var cResult, cErrorMessage *C.char
	if err == nil {
		cResult = C.CString(result)
	} else {
		cErrorMessage = C.CString(err.Error())
	}
	C.invoke_pattern_result_func(onResult.Func, cResult, cErrorMessage, onResult.Data)
	C.free(unsafe.Pointer(cResult))
	C.free(unsafe.Pointer(cErrorMessage))
}

type languageServerHandle struct {
	server    *LanguageServer
	onMessage *CDelegate[C.KestrelLanguageServerMessageFunc]
}

func parseCExternals(cExternals **C.char, numExternals C.int) []string {
	if numExternals == 0 {
		return nil
	}

	n := int(numExternals)
	cArray := (*[1 << 20]*C.char)(unsafe.Pointer(cExternals))[:n:n]

	externals := make([]string, n)
	for i := 0; i < n; i++ {
		externals[i] = C.GoString(cArray[i])
	}

	return externals
}

func makeCBuildDiagnosticCallback(onDiagnostic *CDelegate[C.KestrelDiagnosticFunc]) BuildDiagnosticCallback {
	return func(d Diagnostic) {
		var cPath *C.char
		if d.path != "" {
			cPath = C.CString(d.path)
		}
		cCategory := C.CString(d.category)
		cText := C.CString(d.text)

		C.invoke_diagnostic_func(onDiagnostic.Func, cCategory, C.int(d.code), cPath, C.int(d.line),
			C.int(d.character), cText, onDiagnostic.Data)

		C.free(unsafe.Pointer(cCategory))
		C.free(unsafe.Pointer(cPath))
		C.free(unsafe.Pointer(cText))
	}
}

type CDelegate[F any] struct {
	Func        F
	null        F
	Data        unsafe.Pointer
	dataDestroy C.KestrelDestroyFunc
}

func NewCDelegate[F any](function F, data unsafe.Pointer, dataDestroy C.KestrelDestroyFunc) *CDelegate[F] {
	return &CDelegate[F]{Func: function, Data: data, dataDestroy: dataDestroy}
}

func (d *CDelegate[F]) Dispose() {
	if d.dataDestroy != nil {
		C.invoke_destroy_func(d.dataDestroy, d.Data)
	}
	d.Func = d.null
	d.Data = nil
	d.dataDestroy = nil
}

func main() {}
