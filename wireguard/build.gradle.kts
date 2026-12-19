plugins {
    alias(libs.plugins.android.library)
}

android {
    namespace = "com.m57.hermescontrol.wireguard"
    compileSdk {
        version =
            release(37) {
                minorApiLevel = 1
            }
    }
    buildToolsVersion = "37.0.0"
    // Keep in sync with ndkVersion in flake.nix (the Nix SDK is read-only).
    ndkVersion = "28.2.13676358"

    defaultConfig {
        minSdk = 26
        consumerProguardFiles("consumer-rules.pro")
        externalNativeBuild {
            cmake {
                targets("libhermeswg.so")
                // The Makefile caches the pinned Go toolchain under the Gradle user home.
                arguments("-DGRADLE_USER_HOME=${project.gradle.gradleUserHomeDir}")
                arguments("-DANDROID_SUPPORT_FLEXIBLE_PAGE_SIZES=ON")
            }
        }
    }

    externalNativeBuild {
        cmake {
            path("tools/CMakeLists.txt")
            version = "4.1.2"
        }
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_21
        targetCompatibility = JavaVersion.VERSION_21
    }
}

kotlin {
    jvmToolchain(21)
}
