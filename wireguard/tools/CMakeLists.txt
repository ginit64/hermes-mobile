# SPDX-License-Identifier: Apache-2.0
#
# Builds libhermeswg.so (JNI glue over the shared wgtunnel library) through
# libhermeswg/Makefile, which includes the wgtunnel submodule's Makefile, once
# per ABI. Adapted from wireguard-android's tunnel/tools/CMakeLists.txt.

cmake_minimum_required(VERSION 3.22)
project("HermesWireGuard" C)

add_custom_target(libhermeswg.so WORKING_DIRECTORY "${CMAKE_CURRENT_SOURCE_DIR}/libhermeswg" COMMENT "Building wireguard-go" VERBATIM COMMAND "${ANDROID_HOST_PREBUILTS}/bin/make"
    ANDROID_ARCH_NAME=${ANDROID_ARCH_NAME}
    GRADLE_USER_HOME=${GRADLE_USER_HOME}
    CC=${CMAKE_C_COMPILER}
    CFLAGS=${CMAKE_C_FLAGS}
    LDFLAGS=${CMAKE_SHARED_LINKER_FLAGS}
    SYSROOT=${CMAKE_SYSROOT}
    TARGET=${CMAKE_C_COMPILER_TARGET}
    DESTDIR=${CMAKE_LIBRARY_OUTPUT_DIRECTORY}
    BUILDDIR=${CMAKE_LIBRARY_OUTPUT_DIRECTORY}/../generated-src
)
