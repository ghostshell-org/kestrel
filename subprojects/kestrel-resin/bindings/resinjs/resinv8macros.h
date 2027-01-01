/*
 * Copyright (C) 2016 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#ifndef __RESIN_V8_MACROS_H__
#define __RESIN_V8_MACROS_H__

#include "resinv8value.h"

#define RESINJS_MODULE_TYPE G_PASTE (ResinV8, RESINJS_MODULE_NAME)

#define RESINJS_DECLARE_CONSTRUCTOR RESINJS_DECLARE_FUNCTION
#define RESINJS_DECLARE_FUNCTION(N) \
    static void N (const FunctionCallbackInfo<Value> & info);
#define RESINJS_DECLARE_GETTER(N) \
    static void N (Local<Name> property, \
        const PropertyCallbackInfo<Value> & info);
#define RESINJS_DECLARE_SETTER(N) \
    static void N (Local<Name> property, Local<Value> value, \
        const PropertyCallbackInfo<Boolean> & info);

#define RESINJS_DEFINE_CONSTRUCTOR(N) \
    struct ResinV8Closure_##N \
    { \
    public: \
      ResinV8Closure_##N (const FunctionCallbackInfo<Value> & info) \
        : wrapper (info.This ()), \
          module ((RESINJS_MODULE_TYPE *) \
              info.DataV2 ().As<External> ()->Value ( \
                  v8::kExternalPointerTypeTagDefault)), \
          core (module->core), \
          args (&_args), \
          info (info), \
          isolate (core->isolate) \
      { \
        _args.info = &info; \
        _args.core = core; \
      } \
      \
      void invoke (); \
      \
    protected: \
      Local<Object> wrapper; \
      RESINJS_MODULE_TYPE * module; \
      ResinV8Core * core; \
      const ResinV8Args * args; \
      const FunctionCallbackInfo<Value> & info; \
      Isolate * isolate; \
      \
      ResinV8Args _args; \
    }; \
    \
    static void \
    N (const FunctionCallbackInfo<Value> & info) \
    { \
      ResinV8Closure_##N closure (info); \
      closure.invoke (); \
    } \
    \
    void \
    ResinV8Closure_##N::invoke ()
#define RESINJS_DEFINE_FUNCTION(N) \
    class ResinV8Closure_##N \
    { \
    public: \
      ResinV8Closure_##N (const FunctionCallbackInfo<Value> & info) \
        : module ((RESINJS_MODULE_TYPE *) \
              info.DataV2 ().As<External> ()->Value ( \
                  v8::kExternalPointerTypeTagDefault)), \
          core (module->core), \
          args (&_args), \
          info (info), \
          isolate (core->isolate) \
      { \
        _args.info = &info; \
        _args.core = core; \
      } \
      \
      void invoke (); \
      \
    protected: \
      RESINJS_MODULE_TYPE * module; \
      ResinV8Core * core; \
      const ResinV8Args * args; \
      const FunctionCallbackInfo<Value> & info; \
      Isolate * isolate; \
      \
      ResinV8Args _args; \
    }; \
    \
    static void \
    N (const FunctionCallbackInfo<Value> & info) \
    { \
      ResinV8Closure_##N closure (info); \
      closure.invoke (); \
    } \
    \
    void \
    ResinV8Closure_##N::invoke ()
#define RESINJS_DEFINE_GETTER(N) \
    class ResinV8Closure_##N \
    { \
    public: \
      ResinV8Closure_##N (const PropertyCallbackInfo<Value> & info) \
        : module ((RESINJS_MODULE_TYPE *) \
              info.DataV2 ().As<External> ()->Value ( \
                  v8::kExternalPointerTypeTagDefault)), \
          core (module->core), \
          info (info), \
          isolate (core->isolate) \
      { \
      } \
      \
      void invoke (); \
      \
    protected: \
      RESINJS_MODULE_TYPE * module; \
      ResinV8Core * core; \
      const PropertyCallbackInfo<Value> & info; \
      Isolate * isolate; \
    }; \
    \
    static void \
    N (Local<Name> property, \
       const PropertyCallbackInfo<Value> & info) \
    { \
      ResinV8Closure_##N closure (info); \
      closure.invoke (); \
    } \
    \
    void \
    ResinV8Closure_##N::invoke ()
#define RESINJS_DEFINE_SETTER(N) \
    class ResinV8Closure_##N \
    { \
    public: \
      ResinV8Closure_##N (Local<Value> value, \
          const PropertyCallbackInfo<Boolean> & info) \
        : module ((RESINJS_MODULE_TYPE *) \
              info.DataV2 ().As<External> ()->Value ( \
                  v8::kExternalPointerTypeTagDefault)), \
          core (module->core), \
          value (value), \
          info (info), \
          isolate (core->isolate) \
      { \
      } \
      \
      void invoke (); \
      \
    protected: \
      RESINJS_MODULE_TYPE * module; \
      ResinV8Core * core; \
      Local<Value> value; \
      const PropertyCallbackInfo<Boolean> & info; \
      Isolate * isolate; \
    }; \
    \
    static void \
    N (Local<Name> property, \
       Local<Value> value, \
       const PropertyCallbackInfo<Boolean> & info) \
    { \
      ResinV8Closure_##N closure (value, info); \
      closure.invoke (); \
    } \
    \
    void \
    ResinV8Closure_##N::invoke ()
#define RESINJS_DEFINE_CLASS_GETTER_AT_LEVEL(N, C, L) \
    class ResinV8Closure_##N \
    { \
    public: \
      ResinV8Closure_##N (const PropertyCallbackInfo<Value> & info) \
        : wrapper (info.Holder ()), \
          self ((C *) wrapper->GetAlignedPointerFromInternalField (L, \
              v8::kEmbedderDataTypeTagDefault)), \
          module ((RESINJS_MODULE_TYPE *) \
              info.DataV2 ().As<External> ()->Value ( \
                  v8::kExternalPointerTypeTagDefault)), \
          core (module->core), \
          info (info), \
          isolate (core->isolate) \
      { \
      } \
      \
      void invoke (); \
      \
    protected: \
      Local<Object> wrapper; \
      C * self; \
      RESINJS_MODULE_TYPE * module; \
      ResinV8Core * core; \
      const PropertyCallbackInfo<Value> & info; \
      Isolate * isolate; \
    }; \
    \
    static void \
    N (Local<Name> property, \
       const PropertyCallbackInfo<Value> & info) \
    { \
      ResinV8Closure_##N closure (info); \
      closure.invoke (); \
    } \
    \
    void \
    ResinV8Closure_##N::invoke ()
#define RESINJS_DEFINE_CLASS_SETTER_AT_LEVEL(N, C, L) \
    class ResinV8Closure_##N \
    { \
    public: \
      ResinV8Closure_##N (Local<Value> value, \
          const PropertyCallbackInfo<Boolean> & info) \
        : wrapper (info.Holder ()), \
          self ((C *) wrapper->GetAlignedPointerFromInternalField (L, \
              v8::kEmbedderDataTypeTagDefault)), \
          module ((RESINJS_MODULE_TYPE *) \
              info.DataV2 ().As<External> ()->Value ( \
                  v8::kExternalPointerTypeTagDefault)), \
          core (module->core), \
          value (value), \
          info (info), \
          isolate (core->isolate) \
      { \
      } \
      \
      void invoke (); \
      \
    protected: \
      Local<Object> wrapper; \
      C * self; \
      RESINJS_MODULE_TYPE * module; \
      ResinV8Core * core; \
      Local<Value> value; \
      const PropertyCallbackInfo<Boolean> & info; \
      Isolate * isolate; \
    }; \
    \
    static void \
    N (Local<Name> property, \
       Local<Value> value, \
       const PropertyCallbackInfo<Boolean> & info) \
    { \
      ResinV8Closure_##N closure (value, info); \
      closure.invoke (); \
    } \
    \
    void \
    ResinV8Closure_##N::invoke ()
#define RESINJS_DEFINE_CLASS_METHOD_AT_LEVEL(N, C, L) \
    struct ResinV8Closure_##N \
    { \
    public: \
      ResinV8Closure_##N (const FunctionCallbackInfo<Value> & info) \
        : wrapper (info.This ()), \
          self ((C *) wrapper->GetAlignedPointerFromInternalField (L, \
              v8::kEmbedderDataTypeTagDefault)), \
          module ((RESINJS_MODULE_TYPE *) \
              info.DataV2 ().As<External> ()->Value ( \
                  v8::kExternalPointerTypeTagDefault)), \
          core (module->core), \
          args (&_args), \
          info (info), \
          isolate (core->isolate) \
      { \
        _args.info = &info; \
        _args.core = core; \
      } \
      \
      void invoke (); \
      \
    protected: \
      Local<Object> wrapper; \
      C * self; \
      RESINJS_MODULE_TYPE * module; \
      ResinV8Core * core; \
      const ResinV8Args * args; \
      const FunctionCallbackInfo<Value> & info; \
      Isolate * isolate; \
      \
      ResinV8Args _args; \
    }; \
    \
    static void \
    N (const FunctionCallbackInfo<Value> & info) \
    { \
      ResinV8Closure_##N closure (info); \
      closure.invoke (); \
    } \
    \
    void \
    ResinV8Closure_##N::invoke ()

#define RESINJS_DEFINE_CLASS_GETTER(N, C) \
    RESINJS_DEFINE_CLASS_GETTER_AT_LEVEL (N, C, 0)
#define RESINJS_DEFINE_CLASS_SETTER(N, C) \
    RESINJS_DEFINE_CLASS_SETTER_AT_LEVEL (N, C, 0)
#define RESINJS_DEFINE_CLASS_METHOD(N, C) \
    RESINJS_DEFINE_CLASS_METHOD_AT_LEVEL (N, C, 0)

#define RESINJS_DEFINE_DIRECT_SUBCLASS_GETTER(N, C) \
    RESINJS_DEFINE_CLASS_GETTER_AT_LEVEL (N, C, 1)
#define RESINJS_DEFINE_DIRECT_SUBCLASS_SETTER(N, C) \
    RESINJS_DEFINE_CLASS_SETTER_AT_LEVEL (N, C, 1)
#define RESINJS_DEFINE_DIRECT_SUBCLASS_METHOD(N, C) \
    RESINJS_DEFINE_CLASS_METHOD_AT_LEVEL (N, C, 1)

#endif
