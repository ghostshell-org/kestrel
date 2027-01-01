/*
 * Copyright (C) 2020-2025 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#ifndef __RESIN_QUICK_MACROS_H__
#define __RESIN_QUICK_MACROS_H__

#include "resinquickvalue.h"

#define RESINJS_DECLARE_CONSTRUCTOR(N) \
    static JSValue N (JSContext * ctx, JSValueConst this_val, int argc, \
        JSValueConst * argv);
#define RESINJS_DECLARE_FINALIZER(N) \
    static void N (JSRuntime * rt, JSValue val);
#define RESINJS_DECLARE_GC_MARKER(N) \
    static void N (JSRuntime * rt, JSValueConst val, JS_MarkFunc * mark_func);
#define RESINJS_DECLARE_FUNCTION(N) \
    static JSValue N (JSContext * ctx, JSValueConst this_val, int argc, \
        JSValueConst * argv);
#define RESINJS_DECLARE_GETTER(N) \
    static JSValue N (JSContext * ctx, JSValueConst this_val);
#define RESINJS_DECLARE_SETTER(N) \
    static JSValue N (JSContext * ctx, JSValueConst this_val, JSValueConst val);
#define RESINJS_DECLARE_CALL_HANDLER(N) \
    static JSValue N (JSContext * ctx, JSValueConst func_obj, \
        JSValueConst this_val, int argc, JSValueConst * argv, int flags);

#define RESINJS_DEFINE_CONSTRUCTOR(N) \
    static JSValue N##_impl (JSContext * ctx, JSValueConst new_target, \
        ResinQuickArgs * args, ResinQuickCore * core); \
    \
    static JSValue \
    N (JSContext * ctx, \
       JSValueConst new_target, \
       int argc, \
       JSValueConst * argv) \
    { \
      JSValue result; \
      ResinQuickCore * core; \
      ResinQuickArgs args; \
      \
      core = JS_GetContextOpaque (ctx); \
      _resin_quick_args_init (&args, ctx, argc, argv, core); \
      \
      result = N##_impl (ctx, new_target, &args, core); \
      \
      _resin_quick_args_destroy (&args); \
      \
      return result; \
    } \
    \
    static JSValue \
    N##_impl (JSContext * ctx, \
              JSValueConst new_target, \
              ResinQuickArgs * args, \
              ResinQuickCore * core)
#define RESINJS_DEFINE_FINALIZER(N) \
    static void N##_impl (JSRuntime * rt, JSValue val, ResinQuickCore * core); \
    \
    static void \
    N (JSRuntime * rt, \
       JSValue val) \
    { \
      ResinQuickCore * core = JS_GetRuntimeOpaque (rt); \
      \
      N##_impl (rt, val, core); \
    } \
    \
    static void \
    N##_impl (JSRuntime * rt, \
              JSValue val, \
              ResinQuickCore * core)
#define RESINJS_DEFINE_GC_MARKER(N) \
    static void N##_impl (JSRuntime * rt, JSValueConst val, \
        JS_MarkFunc * mark_func, ResinQuickCore * core); \
    \
    static void \
    N (JSRuntime * rt, \
       JSValueConst val, \
       JS_MarkFunc * mark_func) \
    { \
      ResinQuickCore * core = JS_GetRuntimeOpaque (rt); \
      \
      N##_impl (rt, val, mark_func, core); \
    } \
    \
    static void \
    N##_impl (JSRuntime * rt, \
              JSValueConst val, \
              JS_MarkFunc * mark_func, \
              ResinQuickCore * core)
#define RESINJS_DEFINE_FUNCTION(N) \
    static JSValue N##_impl (JSContext * ctx, JSValueConst this_val, \
        ResinQuickArgs * args, ResinQuickCore * core); \
    \
    static JSValue \
    N (JSContext * ctx, \
       JSValueConst this_val, \
       int argc, \
       JSValueConst * argv) \
    { \
      JSValue result; \
      ResinQuickCore * core; \
      ResinQuickArgs args; \
      \
      core = JS_GetContextOpaque (ctx); \
      _resin_quick_args_init (&args, ctx, argc, argv, core); \
      \
      result = N##_impl (ctx, this_val, &args, core); \
      \
      _resin_quick_args_destroy (&args); \
      \
      return result; \
    } \
    \
    static JSValue \
    N##_impl (JSContext * ctx, \
              JSValueConst this_val, \
              ResinQuickArgs * args, \
              ResinQuickCore * core)
#define RESINJS_DEFINE_GETTER(N) \
    static JSValue N##_impl (JSContext * ctx, JSValueConst this_val, \
        ResinQuickCore * core); \
    \
    static JSValue \
    N (JSContext * ctx, \
       JSValueConst this_val) \
    { \
      ResinQuickCore * core = JS_GetContextOpaque (ctx); \
      \
      return N##_impl (ctx, this_val, core); \
    } \
    \
    static JSValue \
    N##_impl (JSContext * ctx, \
              JSValueConst this_val, \
              ResinQuickCore * core)
#define RESINJS_DEFINE_SETTER(N) \
    static JSValue N##_impl (JSContext * ctx, JSValueConst this_val, \
        JSValueConst val, ResinQuickCore * core); \
    \
    static JSValue \
    N (JSContext * ctx, \
       JSValueConst this_val, \
       JSValueConst val) \
    { \
      ResinQuickCore * core = JS_GetContextOpaque (ctx); \
      \
      return N##_impl (ctx, this_val, val, core); \
    } \
    \
    static JSValue \
    N##_impl (JSContext * ctx, \
              JSValueConst this_val, \
              JSValueConst val, \
              ResinQuickCore * core)
#define RESINJS_DEFINE_CALL_HANDLER(N) \
    static JSValue N##_impl (JSContext * ctx, JSValueConst func_obj, \
        JSValueConst this_val, ResinQuickArgs * args, int flags, \
        ResinQuickCore * core); \
    \
    static JSValue \
    N (JSContext * ctx, \
       JSValueConst func_obj, \
       JSValueConst this_val, \
       int argc, \
       JSValueConst * argv, \
       int flags) \
    { \
      JSValue result; \
      ResinQuickCore * core; \
      ResinQuickArgs args; \
      \
      core = JS_GetContextOpaque (ctx); \
      _resin_quick_args_init (&args, ctx, argc, argv, core); \
      \
      result = N##_impl (ctx, func_obj, this_val, &args, flags, core); \
      \
      _resin_quick_args_destroy (&args); \
      \
      return result; \
    } \
    \
    static JSValue \
    N##_impl (JSContext * ctx, \
              JSValueConst func_obj, \
              JSValueConst this_val, \
              ResinQuickArgs * args, \
              int flags, \
              ResinQuickCore * core)
#define RESINJS_INTERCEPTOR_IGNORE() \
    { \
      if (core->interceptor != NULL) \
      { \
        resin_interceptor_ignore_current_thread ( \
            core->interceptor->interceptor); \
      } \
    }
#define RESINJS_INTERCEPTOR_UNIGNORE() \
    { \
      if (core->interceptor != NULL) \
      { \
        resin_interceptor_unignore_current_thread ( \
            core->interceptor->interceptor); \
      } \
    }

#endif
