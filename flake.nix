{
  description = "HermesControl - Android app for Hermes agent";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
    flake-utils.url = "github:numtide/flake-utils";
  };

  outputs =
    {
      self,
      nixpkgs,
      flake-utils,
    }:
    flake-utils.lib.eachDefaultSystem (
      system:
      let
        pkgs = import nixpkgs {
          inherit system;
          config = {
            android_sdk.accept_license = true;
            allowUnfree = true;
          };
        };

        buildToolsVersion = "37.0.0";
        # Must match `ndkVersion` in wireguard/build.gradle.kts: the Nix SDK is
        # read-only, so AGP cannot download a different NDK on demand.
        ndkVersion = "28.2.13676358";
        androidSdkArgs = {
          # Toolchain pinned to the latest available on nixos-unstable (rev ffb3c9b7)
          cmdLineToolsVersion = "22.0";
          platformToolsVersion = "37.0.1";

          # Build tools
          buildToolsVersions = [ buildToolsVersion ];

          # compileSdk 37.1 (platforms/android-37.1). targetSdk stays 37:
          # the manifest cannot name a minor SDK. Build-tools stay 37.0.0.
          platformVersions = [ "37.1" ];

          # The default shell has no emulator or system images; see `emulator` below.
          includeEmulator = false;
          includeSystemImages = false;

          # NDK + CMake build the WireGuard native library (wireguard/).
          includeNDK = true;
          ndkVersions = [ ndkVersion ];

          # Extra licenses
          extraLicenses = [
            "android-googletv-license"
            "android-sdk-arm-dbt-license"
            "android-sdk-license"
            "android-sdk-preview-license"
            "google-gdk-license"
            "intel-android-extra-license"
            "intel-android-sysimage-license"
            "mips-android-sysimage-license"
          ];
        };
        androidSdk = (pkgs.androidenv.composeAndroidPackages androidSdkArgs).androidsdk;

        # Same SDK plus the emulator and an Android 17 image with 16 KB pages,
        # which also checks native-library page alignment.
        androidSdkWithEmulator =
          (pkgs.androidenv.composeAndroidPackages (
            androidSdkArgs
            // {
              includeEmulator = true;
              includeSystemImages = true;
              systemImageTypes = [ "google_apis_ps16k" ];
              abiVersions = [ "x86_64" ];
            }
          )).androidsdk;

        # API 34 x86_64 emulator SDK for scripts/local-ci.sh, which mirrors CI's
        # instrumented job. CI uses the aosp_atd image; nixpkgs does not package it
        # for API 34, so this carries the plain AOSP image of the same release.
        ciEmulatorSdk =
          (pkgs.androidenv.composeAndroidPackages (
            androidSdkArgs
            // {
              platformVersions = [ "34" ];
              includeNDK = false;
              includeEmulator = true;
              includeSystemImages = true;
              systemImageTypes = [ "default" ];
              abiVersions = [ "x86_64" ];
            }
          )).androidsdk;

        # Android CLI (agent tooling: Compose preview render, APK analysis,
        # device control). nixpkgs lags upstream, so pin the version here.
        # Upstream ships x86_64-linux and aarch64-darwin builds only.
        androidCliVersion = "1.1.16717390";
        androidCliHashes = {
          x86_64-linux = "sha256-s07Quu7/oqruJyDYJJG5dYNWluLlaEBEkHi+yIVDZWQ=";
          aarch64-darwin = "sha256-6cbhn17YFC4ol+C2i0duF2hjPldAqlS/wjR2fMJkAf4=";
        };
        androidCliPlatforms = {
          x86_64-linux = "linux_x86_64";
          aarch64-darwin = "darwin_arm64";
        };
        androidCli = pkgs.android-cli.overrideAttrs (old: {
          version = androidCliVersion;
          src = pkgs.fetchurl {
            url = "https://dl.google.com/android/cli/${androidCliVersion}/${androidCliPlatforms.${system}}/android-cli";
            hash = androidCliHashes.${system};
          };
          # `preview render` runs a bundled JRE that dlopens AWT's X11 libs.
          # NixOS has no global copies, so give them to the CLI only.
          nativeBuildInputs =
            (old.nativeBuildInputs or [ ])
            ++ pkgs.lib.optional pkgs.stdenv.hostPlatform.isLinux pkgs.makeWrapper;
          postInstall =
            (old.postInstall or "")
            + pkgs.lib.optionalString pkgs.stdenv.hostPlatform.isLinux ''
              wrapProgram $out/bin/android --prefix LD_LIBRARY_PATH : ${
                pkgs.lib.makeLibraryPath (
                  with pkgs;
                  [
                    libx11
                    libxext
                    libxi
                    libxrender
                    libxtst
                  ]
                )
              }
            '';
        });
        mkDevShell =
          sdk:
          pkgs.mkShell {
            buildInputs =
              # android-cli first: cmdline-tools also ships an `android`
              # bootstrap that downloads an unpinned CLI at runtime.
              pkgs.lib.optional (androidCliHashes ? ${system}) androidCli
              ++ (with pkgs; [
                # Java 21 (required for AGP 9.x / Gradle 9.x)
                jdk21

                # Android SDK (platforms, build-tools, platform-tools, NDK, CMake)
                sdk

                # Linting
                ktlint

                # The WireGuard native build downloads its own pinned Go toolchain
                # (wireguard/tools/libwg-go/Makefile) with curl, flock and patch;
                # `go` here only runs that module's host-side tests.
                curl
                util-linux
                gnupatch
                go
              ]);

            # Point everything at the Nix-managed SDK
            ANDROID_HOME = "${sdk}/libexec/android-sdk";
            ANDROID_SDK_ROOT = "${sdk}/libexec/android-sdk";
            JAVA_HOME = "${pkgs.jdk21}";

            # GRADLE_USER_HOME stays at the default ~/.gradle: Nix attrs are not
            # shell-expanded, so "$PWD/..." gave every checkout and worktree its
            # own cache and daemon pool, and idle daemons piled up in RAM.

            # shellHook = "";
          };
      in
      {
        devShells.default = mkDevShell androidSdk;

        # `nix develop .#emulator`: the default shell plus emulator and system image.
        devShells.emulator = mkDevShell androidSdkWithEmulator;

        # `nix build .#ci-emulator-sdk`: used by scripts/local-ci.sh (instrumented job).
        packages.ci-emulator-sdk = ciEmulatorSdk;
      }
    );
}
