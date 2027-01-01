
PROFILE ?= release
ARCH ?= arm64e

ifeq ($(ARCH),arm64e)
RUST_TARGET ?= arm64e-apple-darwin
CLANG_TARGET ?= arm64e-apple-macos11
else ifeq ($(ARCH),arm64)
RUST_TARGET ?= aarch64-apple-darwin
CLANG_TARGET ?= arm64-apple-macos11
else
RUST_TARGET ?= x86_64-apple-darwin
CLANG_TARGET ?= x86_64-apple-macos11
endif

AGENT_DIR := $(CURDIR)/..
AGENT_TARGET_DIR := $(AGENT_DIR)/target-xnu-kext
AGENT_LIB := $(AGENT_TARGET_DIR)/$(RUST_TARGET)/$(PROFILE)/libkestrel_barebone_agent.a

SDK ?= $(shell xcrun --sdk macosx --show-sdk-path)
KERNEL_HEADERS := $(SDK)/System/Library/Frameworks/Kernel.framework/Headers

KESTREL_VERSION := $(or $(KESTREL_VERSION),0.0.0)
BUNDLE_VERSION := $(firstword $(subst -, ,$(KESTREL_VERSION)))

KESTREL_SDK ?= $(error Set KESTREL_SDK to a macos-$(ARCH)-kernel SDK prefix)
RESINJS_DEVKIT_DIR ?= $(error Set RESINJS_DEVKIT_DIR to the directory holding libkestrel-resinjs.a)

AGENT_RUSTFLAGS ?= -Cembed-bitcode=no
AGENT_BUILD_STD ?= -Z build-std=core,alloc,compiler_builtins

GLUE_CFLAGS ?= -target $(CLANG_TARGET) -isysroot $(SDK) -I$(KERNEL_HEADERS) \
	-mkernel -fno-builtin -fno-common -nostdinc -std=gnu11 \
	-DKERNEL -DKERNEL_PRIVATE -DAPPLE -D__MACHO__=1

AGENT_CC ?= clang -target $(CLANG_TARGET) -mkernel -nostdlibinc \
	-isystem $(KESTREL_SDK)/include \
	-I$(KESTREL_SDK)/include/glib-2.0 \
	-I$(KESTREL_SDK)/lib/glib-2.0/include \
	-I$(KESTREL_SDK)/include/capstone \
	-I$(KESTREL_SDK)/include/json-glib-1.0

stamp_version = sed -e 's/@KESTREL_VERSION@/$(KESTREL_VERSION)/' \
	-e 's/@BUNDLE_VERSION@/$(BUNDLE_VERSION)/' Info.plist

BUNDLE := kestrel-agent.kext
BINARY := $(BUNDLE)/Contents/MacOS/kestrel-agent

all: $(BUNDLE)

skeleton: kestrel-kext.o Info.plist
	mkdir -p $(BUNDLE)/Contents/MacOS
	$(stamp_version) > $(BUNDLE)/Contents/Info.plist
	$(shell xcrun --find ld) -kext -arch $(ARCH) -o $(BINARY) kestrel-kext.o

$(BUNDLE): kestrel-agent Info.plist
	mkdir -p $(BUNDLE)/Contents/MacOS
	$(stamp_version) > $(BUNDLE)/Contents/Info.plist
	cp kestrel-agent $(BINARY)

kestrel-agent: kestrel-kext.o kestrel-signing.o agent
	$(shell xcrun --find ld) -kext -arch $(ARCH) -o $@ \
		kestrel-kext.o \
		kestrel-signing.o \
		$(AGENT_LIB) \
		$(RESINJS_DEVKIT_DIR)/libkestrel-resinjs.a \
		$(KESTREL_SDK)/lib/libc.a \
		$(KESTREL_SDK)/lib/libm.a \
		$(KESTREL_SDK)/lib/libclang_rt.builtins.a

kestrel-kext.o: kestrel-kext.c
	$(shell xcrun --find clang) $(GLUE_CFLAGS) -c $< -o $@

kestrel-signing.o: kestrel-signing.c
	$(AGENT_CC) -I$(RESINJS_DEVKIT_DIR) -c $< -o $@

agent:
	cd $(AGENT_DIR) && RUSTC_BOOTSTRAP=1 RUSTFLAGS="$(AGENT_RUSTFLAGS)" \
		CC_$(subst -,_,$(RUST_TARGET))="$(AGENT_CC)" \
		RESINJS_DEVKIT_DIR="$(RESINJS_DEVKIT_DIR)" \
		cargo build --$(PROFILE) \
		--target $(RUST_TARGET) --features xnu-kext \
		--target-dir $(AGENT_TARGET_DIR) $(AGENT_BUILD_STD)

clean:
	rm -rf $(BUNDLE) kestrel-agent kestrel-kext.o kestrel-signing.o

.PHONY: all agent clean skeleton
