# SPDX-License-Identifier: Apache-2.0
#
# Builds libhermeswg.so with a pinned Go toolchain carrying the CLOCK_BOOTTIME
# runtime patch, so WireGuard timers keep counting while the phone sleeps.
# Adapted from wireguard-android's tunnel/tools/libwg-go/Makefile
# (Copyright © 2017-2025 WireGuard LLC, Apache-2.0). CMakeLists.txt passes the
# NDK compiler, sysroot and linker flags for one ABI per invocation.

BUILDDIR ?= $(CURDIR)/build
DESTDIR ?= $(CURDIR)/out

NDK_GO_ARCH_MAP_x86 := 386
NDK_GO_ARCH_MAP_x86_64 := amd64
NDK_GO_ARCH_MAP_arm := arm
NDK_GO_ARCH_MAP_arm64 := arm64
NDK_GO_ARCH_MAP_aarch64 := arm64

comma := ,
CLANG_FLAGS := --target=$(TARGET) --sysroot=$(SYSROOT)
export CGO_CFLAGS := $(CLANG_FLAGS) $(subst -mthumb,-marm,$(CFLAGS))
export CGO_LDFLAGS := $(CLANG_FLAGS) $(patsubst -Wl$(comma)--build-id=%,-Wl$(comma)--build-id=none,$(LDFLAGS)) -Wl,-soname=libhermeswg.so
export GOARCH := $(NDK_GO_ARCH_MAP_$(ANDROID_ARCH_NAME))
export GOOS := android
export CGO_ENABLED := 1
# Use exactly the patched toolchain below and the versions pinned in go.sum.
export GOTOOLCHAIN := local
export GOFLAGS := -mod=readonly

GO_VERSION := 1.27.5
GO_PLATFORM := $(shell uname -s | tr '[:upper:]' '[:lower:]')-$(NDK_GO_ARCH_MAP_$(shell uname -m))
GO_TARBALL := go$(GO_VERSION).$(GO_PLATFORM).tar.gz
GO_HASH_darwin-amd64 := 830cfc7aa9cac957f03908131bee2a0e0e5d5b22f1596e2b5dcdd8740e1ee597
GO_HASH_darwin-arm64 := fc3e42ad253316ca380b8c79650e5949a2070035240bcba14020400eef19d2b0
GO_HASH_linux-amd64 := 174b28eaedab04ef98bf14ee72d24122d14f66fcde618c76028b61d9f88fff91
GO_HASH_linux-arm64 := 6646f0fca41f88090aef3ebbfc2b93a80b33c329f16f8a140302809eea0ebbdb

GO_SOURCES := go.mod go.sum $(wildcard *.go tunnel/*.go jni.c)

default: $(DESTDIR)/libhermeswg.so

$(GRADLE_USER_HOME)/caches/golang/$(GO_TARBALL):
	mkdir -p "$(dir $@)"
	flock "$@.lock" -c ' \
	[ -f "$@" ] && exit 0; \
	curl -fsSL -o "$@.tmp" "https://dl.google.com/go/$(GO_TARBALL)" && \
	echo "$(GO_HASH_$(GO_PLATFORM))  $@.tmp" | sha256sum -c && \
	mv "$@.tmp" "$@"'

$(BUILDDIR)/go-$(GO_VERSION)/.prepared: $(GRADLE_USER_HOME)/caches/golang/$(GO_TARBALL) goruntime-boottime-over-monotonic.diff
	mkdir -p "$(dir $@)"
	flock "$(BUILDDIR)/go-$(GO_VERSION).prepared.lock" -c ' \
	if [ -f "$@" ] && [ "$@" -nt "$(GRADLE_USER_HOME)/caches/golang/$(GO_TARBALL)" ] && [ "$@" -nt goruntime-boottime-over-monotonic.diff ]; then exit 0; fi; \
	echo "$(GO_HASH_$(GO_PLATFORM))  $(GRADLE_USER_HOME)/caches/golang/$(GO_TARBALL)" | sha256sum -c - && \
	rm -rf "$(dir $@)" && mkdir -p "$(dir $@)" && \
	tar -C "$(dir $@)" --strip-components=1 -xzf "$(GRADLE_USER_HOME)/caches/golang/$(GO_TARBALL)" && \
	patch -p1 -f -N -r- -d "$(dir $@)" < goruntime-boottime-over-monotonic.diff && \
	touch "$@"'

$(DESTDIR)/libhermeswg.so: export PATH := $(BUILDDIR)/go-$(GO_VERSION)/bin/:$(PATH)
$(DESTDIR)/libhermeswg.so: $(BUILDDIR)/go-$(GO_VERSION)/.prepared $(GO_SOURCES)
	go build -tags linux -ldflags="-buildid=" -v -trimpath -buildvcs=false -o "$@" -buildmode c-shared

.DELETE_ON_ERROR:
