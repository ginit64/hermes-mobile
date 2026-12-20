# SPDX-License-Identifier: Apache-2.0
#
# Builds libhermeswg.so: Hermes's JNI glue (api_android.go + jni.c) over the
# shared wgtunnel library. The pinned CLOCK_BOOTTIME-patched Go toolchain and
# the build rules live in the wgtunnel submodule's Makefile; this Makefile only
# selects the local package and the hermes soname. CMakeLists.txt passes the
# NDK compiler, sysroot and linker flags for one ABI per invocation.

PKG := .
LIBNAME := libhermeswg.so
SONAME := libhermeswg.so
GO_PATCH := $(CURDIR)/../wgtunnel/goruntime-boottime-over-monotonic.diff
GO_SOURCES := go.mod go.sum $(wildcard *.go) jni.c \
	$(wildcard ../wgtunnel/go.mod ../wgtunnel/go.sum) \
	$(wildcard ../wgtunnel/tunnel/*.go) $(wildcard ../wgtunnel/capi/*.h)

include ../wgtunnel/Makefile
