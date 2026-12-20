# AGENTS.md

Guidance for AI coding agents working on this repository.
This complements [README.md](README.md) (for humans) and [DESIGN.md](DESIGN.md)
(visual and interaction requirements) with agent-focused operational and
architecture context. Before changing navigation, state ownership, or module
boundaries, read the relevant implementation and the conventions below. For UI
changes, also read `DESIGN.md`; for theme implementation, read
[`THEMES.md`](app/src/main/java/com/m57/hermescontrol/theme/THEMES.md).
Flag conflicts between requirements and implementation instead of silently diverging.

## Project Overview

**Hermes Mobile** is a Jetpack Compose Android app — a mobile control panel for
[Hermes Agent](https://hermes-agent.nousresearch.com). It talks to the Hermes
dashboard's REST API and WebSocket TUI Gateway (JSON-RPC 2.0) over a trusted LAN.

- **Package:** `com.m57.hermescontrol`
- **Min SDK 26 / Target SDK 37 / Compile SDK 37.1**
- **Kotlin and KSP:** versions are pinned in [`gradle/libs.versions.toml`](gradle/libs.versions.toml). KSP uses standalone versioning, NOT `kotlinVersion-kspVersion`.
- **Jetpack Compose**, Room, Navigation3, OkHttp WebSocket, Retrofit, Kotlinx Serialization. See the version catalog and [`app/build.gradle.kts`](app/build.gradle.kts) for versions and dependency scopes.
- **Auth:** `EncryptedSharedPreferences` (AES256-GCM); connection/authentication flows are documented in the [wiki](https://github.com/Hy4ri/hermes-mobile/wiki/Connecting-to-Hermes). Trace the active REST and WebSocket auth paths before changing them.

## Build & Test Commands

### ✅ Local Android SDK — if available

If you have a local Android SDK (`ANDROID_HOME` set), these work:

```bash
./gradlew assembleDebug                     # full APK build (also builds wireguard/'s native library)
./gradlew testDebugUnitTest                 # unit tests (MockK)
./gradlew ktlintCheck                       # style check
./gradlew :app:detekt                     # Kotlin static analysis (against baseline)
(cd wireguard/tools/wgtunnel && go test -race ./...)  # WireGuard native core, host-side
```

The `:wireguard` module builds `libhermeswg.so` (JNI glue over the `wireguard/tools/wgtunnel` submodule's
wireguard-go + gVisor netstack) through CMake and `wireguard/tools/libhermeswg/Makefile`, which includes
`wireguard/tools/wgtunnel/Makefile` and downloads a pinned Go toolchain into the Gradle user home and
patches its runtime to use `CLOCK_BOOTTIME`. Initialize the submodule with
`git submodule update --init --recursive`. It needs the NDK pinned in `wireguard/build.gradle.kts`,
plus `curl`, `flock` and `patch`. Keep `ndkVersion` and `flake.nix` in sync.

**ktlint standalone fallback** (no SDK needed; not the authoritative CI gate):

```bash
# Download the matching binary
curl -sSLO https://github.com/pinterest/ktlint/releases/download/1.8.0/ktlint
chmod +x ktlint
./ktlint <file>                             # check one file
./ktlint --format <file>                    # auto-fix
```

### Local CI — the gate on this fork

GitHub Actions is disabled on this fork and stays off. `scripts/local-ci.sh` is the CI gate: it runs
the jobs of `android.yml`, `android-main-smoke.yml` and `codeql.yml` against one commit, from a clean
worktree, in the pure Nix dev shell (`nix develop -i`), without a Gradle daemon or build cache.

```bash
scripts/local-ci.sh                          # every job against HEAD (needs /dev/kvm)
scripts/local-ci.sh unit go                  # selected jobs: see --help
scripts/local-ci.sh --rev <sha> --base main  # another commit; CodeQL "new" means changed since main
```

- Commit first: uncommitted changes are never tested. Logs and reports go to `build/local-ci/<commit>/`.
  A green run of every job also keeps the unsigned release APK in `build/release-candidates/<commit>/`.
- Run it before opening or updating a PR and put its summary in the PR description.
- The workflow files remain the definition of each job. When you change a workflow, change the script to match.
- Differences from GitHub: the instrumented job runs on the AOSP API 34 image (nixpkgs has no `aosp_atd`
  for API 34), and a CodeQL finding counts as new when it is in a file changed since `--base`. The PR
  template check needs a PR body and is not run.
- The full run builds the app several times and boots an emulator; close other emulators and Gradle
  builds first.

### Nix dev shell & Compose preview rendering

`flake.nix` provides JDK 21, Android SDK 37.1 with the NDK, `ktlint`, Go, and `android-cli` (on `x86_64-linux` and `aarch64-darwin`) via `nix develop -c ...`. On Linux/NixOS, the flake wraps `android` with the X11 libraries required by the preview renderer. `nix develop .#emulator` adds the emulator and an Android 17 x86_64 image with 16 KB pages; see [`docs/testing/wireguard-tunnel.md`](docs/testing/wireguard-tunnel.md) for an emulator walkthrough.

To verify stateless `@Preview` composables headless before testing on a device:

```bash
nix develop -c android --no-metrics preview list app
nix develop -c android --no-metrics preview render app \
  --fqn=com.m57.hermescontrol.ui.<pkg>.<File>Kt.<PreviewFn> \
  --component-tree -o /tmp/hm-preview-out
```

- `app` is mandatory and `render` requires at least one `--fqn` from `preview list`.
- `--component-tree` writes a JSON tree (bounds, source locations, semantics, modifiers) alongside the PNG.
- Preview renders inspect layout/theme/fontScale only — they do not replace device or emulator verification.

### CI by event

The workflows below are disabled on this fork; `scripts/local-ci.sh` runs their jobs locally.

- **PR** (`.github/workflows/android.yml`): branch protection requires **CI Summary**.
  A docs-only PR skips Android work, but the template still applies to outside contributors.
  App and build changes run ktlint, Detekt, the color guard, Android Lint, the full JVM and API 34
  emulator suites, release compilation, and a debug APK build. The APK can build even if
  the template fails. Workflow and automation changes run the offline tooling tests,
  including release-verifier tests. A required job that unexpectedly skips fails the
  summary. Manual dispatch runs the full suite under a separate **Manual CI Summary**.
- **Push to main** (`.github/workflows/android-main-smoke.yml`): builds an unsigned,
  minified release APK and runs the JVM gateway contract tests for every main commit.
  Successful runs retain the release candidate for 30 days. No debug APK, full test
  suite, or repeat lint. The conflict detector still checks open PRs when main moves.
- **CodeQL**: scans applicable PRs and scans the default branch nightly. It does not run on each merge.

Gradle CI jobs validate the wrapper. New commits supersede older Android CI runs for the same PR.

### Releasing (`scripts/release.sh`)

`.github/workflows/release.yml` does not run here. Fork releases are tagged `vX.Y.Z.N`, the Nth fork
release on upstream `X.Y.Z` (start again at `.1` after moving to a new upstream release). Their
versionCode is `((X*100+Y)*100+Z)*100+N`, so each release installs over the previous one, and the
in-app updater and Obtainium treat them as stable. They are signed with the fork's own key
(`~/.config/hermes-mobile/release.jks`, alias `hermes`, certificate SHA-256 `20:F9:AA:5B:…:89:5E:E3:82`,
pinned in the script), never upstream's.

1. Set `release-version.txt` to `X.Y.Z.N` and commit it on the release branch (see Git Workflow).
2. Tag that commit (`git tag vX.Y.Z.N`) and run `scripts/local-ci.sh --rev vX.Y.Z.N`. A green run of
   every job keeps the commit's unsigned release APK.
3. `scripts/release.sh vX.Y.Z.N` checks the APK's package, version and 16 KB alignment, signs it (apksigner
   asks for the key password), checks the signature against the pinned certificate, and writes the APK,
   `version.txt` and `SHA256SUMS` to `build/release/vX.Y.Z.N/`.
4. `git push origin vX.Y.Z.N`, then `scripts/release.sh --publish vX.Y.Z.N` uploads a draft release, checks
   the uploaded bytes, and publishes it.

Agents never sign: only the owner types the key password. Releases, drafts included, are never replaced;
remove one by hand before publishing that tag again. If the key is lost, every install must be uninstalled
once (its data goes with it) before a build signed with a new key can be installed.

## Code Style

- **ktlint 1.8.0** is enforced in CI. With an Android SDK, run `./gradlew ktlintFormat` followed by `./gradlew ktlintCheck`. Standalone formatting is only a fallback; it does not replace the Gradle CI check.
- Import ordering is the #1 CI failure: ktlint enforces ASCII-lexicographic order
  (uppercase before lowercase: `LaunchedEffect` before `collectAsState`).
- `const val` must use SCREAMING_SNAKE_CASE.
- Trailing commas required. No trailing whitespace.
- 120 char max line length.
- **Detekt 2.0.0-alpha.8** is enforced in CI via `./gradlew :app:detekt` with `config/detekt/detekt.yml` and `config/detekt/baseline.xml` (only new complexity/exception findings fail PRs; `ktlint` owns formatting and line length).

## Testing Guidelines

Write tests that guard real failure modes, not tests that merely restate the implementation.

### What to test
- **State machines & concurrency:** WebSocket lifecycle, reconnect/backoff, streaming event ordering, out-of-order/duplicate frames, generation fencing, pending-send recovery, cancellation/race conditions.
- **Non-trivial parsers, serializers & protocol contracts:** malformed/partial JSON, custom serializers or coercion, markdown/code-fence/tool-call edge cases, URI normalization.
- **Security, auth & trust boundaries:** TLS/CA pinning, token and profile isolation, app-lock/LAN gates, permission checks, secret redaction/masking.
- **Boundary, error & persistence paths:** empty/null/oversized inputs, offline/timeout/HTTP error mapping, retry ceilings and mutation no-replay, Room migrations, and named bug regressions (annotate with `#N`).

### What NOT to write
- **Plain `@Serializable` DTO / wire-type boilerplate:** do not add round-trip, default-value, or field-presence tests for plain `@Serializable` classes. `GatewayContractTest` and `GatewayRouteContractTest` already validate `RpcMethods.all`; only test custom serializers or non-trivial coercion.
- **Tautologies & cosmetic mappings:** do not test data class constructors/defaults/copy, enum values, hardcoded labels/strings, theme color/contrast tweaks, or trivial 1:1 formatting/mapping helpers with no real branching or invariant.
- **Mock-echo & trivial delegation tests:** do not write ViewModel or repository tests that mock every collaborator and only assert the stubbed return value or `coVerify` forwarding without testing real state transitions, validation, rollback, or error handling.
- **Duplicate coverage:** do not re-test the same happy path in both a ViewModel suite (e.g. `ChatViewModelTest`) and its delegate/reducer suite; test once at the narrowest real boundary.
- **Trivial `androidTest` smoke checks:** reserve `app/src/androidTest/` for real Compose interactions, gestures, layout/crash regressions, and Android/Room/device behavior (do not add emulator tests that only assert a static label or spinner renders).

## Architecture Conventions

### Navigation (Navigation3 — NOT Navigation Compose)

Uses `androidx.navigation3` (`NavKey`, `NavBackStack`, `NavDisplay`, `entry<T>`).

**⚠ Always route navigation through `NavigationController.navigateTo()`.** Never call
`backStack.add(ScreenKey)` directly from UI callbacks — the controller has a
deduplication guard. Bypassing it stacks duplicate screen entries that compete for
touch events and become unresponsive.

**Drawer gesture state is screen-owned (issue #619).** Each screen declares whether
the modal drawer's swipe gestures should be active while it is visible, via a single
source of truth — no global gesture set, no defensive `LaunchedEffect(snapTo(Closed))`,
no `closeDrawer` callback on `NavigationController`.

- `HermesScaffold(drawerGesturesEnabled = true)` — default; primary screens and
  most list screens. The scaffold reconciles this preference into the
  `DrawerGestureController` via a `SideEffect`.
- `HermesScaffold(drawerGesturesEnabled = false)` — drill-down sub-pages (e.g.
  `SettingsConnectionPage`, `SettingsAppearancePage`, …). The controller closes
  the drawer itself if it was open when the screen composed, so the scrim can't
  stick around and intercept the next tap.
- `DisableDrawerGestures()` — for entry screens that don't use `HermesScaffold`
  (Landing, AuthLogin, PairingCodeEntry).

`ModalNavigationDrawer` in `Navigation.kt` reads `gestureController.enabled`
(provided via `LocalDrawerGestureController`) and passes it to Material's
`gesturesEnabled` parameter. To change a screen's gesture behavior, edit the
screen — not `Navigation.kt`.

### Activity-Scoped ViewModels

Some ViewModels (e.g. `AuthLoginViewModel`) are created at the Activity scope via
`viewModel()` at the navigation entry level. This means they **survive navigation**
and cached state like `connectionSuccess` persists across screen entries.

Always pair transient state flags with a `DisposableEffect` cleanup:

```kotlin
DisposableEffect(Unit) {
    onDispose { viewModel.clearTransientState() }
}
```

The cleanup function should reset self-transitioning flags (`connectionSuccess`,
`isLoading`, `errorMessage`) so the screen can re-enter cleanly.

### WebSocket Lifecycle

`HermesWsClient` is a singleton that outlives individual screens. It must be
explicitly disconnected on logout and reconnected after login:

| Event         | Action                                                 |
| ------------- | ------------------------------------------------------ |
| Logout        | `HermesWsClient.disconnect()` before clearing tokens   |
| Login success | `HermesWsClient.connect()` after `ApiClient.rebuild()` |

The singleton's `connect()` has a guard (`if connected → skip`) so it's safe to
call unconditionally.

### Typed Gateway RPC

Every gateway method in the contract (`app/src/test/resources/gateway-contract/openrpc.json`) is called through a
typed descriptor: `HermesWsClient.call(RpcMethods.X, params)` (suspending), `requestTyped(...)`, or the typed
`send(RpcMethods.X, params, onSent)`. Params are `@Serializable` classes under `data/ws/contract/`; results are
`JsonElement` passthrough or typed. To add a method: add the params class, register it in `RpcMethods` (and
`RpcMethods.all`), and `GatewayContractTest` checks it against the contract.

- The untyped `request(String, Map)` / `send(String, Map)` are `internal`. Use them only for `gateway.ping` and the
  legacy `*.respond` fallbacks (`clarify`, `sudo`, `secret`, `vault.*`) that have no contract entry.
- Optional params are `T? = null`: the client Json has `encodeDefaults = false`, so unset fields are omitted and an
  explicit `false`/`""` is still sent. Do not add a `profile` field unless callers pass an explicit override;
  `WsProfileParams.decorate` injects it for profile-scoped methods.
- `RawRpcParamsRatchetTest.BASELINE` must stay empty.

### Shared Components

- **`HermesScaffold`** — drawer-aware Scaffold + TopAppBar with refresh slot,
  pull-to-refresh, optional snackbar host. New screens MUST use this instead of raw
  `Scaffold`. API: `title: @Composable () -> Unit` (not `String` — wrap in
  `{ Text("...") }`).
- **`StateViews`** — `LoadingState`, `ErrorState`, `EmptyState`. Every data screen
  must implement all three branches in its `when { }` block.

### ⚠ HermesScaffold Padding Foot-Gun

`HermesScaffold` handles system insets and the dynamic top-bar offset in its
internal content wrapper. Although it passes `paddingValues` to the content
lambda, applying those values again double-stacks the padding:

```kotlin
HermesScaffold(...) { paddingValues ->      // ← scaffold already handles top bar offset via Box
    LazyColumn(
        modifier = Modifier
            .fillMaxSize()
            .padding(paddingValues),         // ← ❌ double-stacked top padding
        contentPadding = listContentPadding, // ← extra 8dp, now triple-stacked
    ) { ... }
}
```

**Correct pattern — do NOT apply `paddingValues` on inner content:**

```kotlin
// ✅ List screens:
LazyColumn(
    modifier = Modifier.fillMaxSize(),    // no .padding(paddingValues)!!
    contentPadding = listContentPadding,  // this is the ONLY padding needed
    verticalArrangement = listItemSpacing,
)

// ✅ Non-list screens (Column/Box wrapping):
Column(
    modifier = Modifier.fillMaxSize(),    // no .padding(paddingValues)!!
) { ... }

// ✅ Loading/Error/Empty states inside HermesScaffold content follow the same rule:
LoadingState(modifier = Modifier.fillMaxSize())
```

This applies to every branch inside the content lambda. A state view outside
`HermesScaffold` must follow its own parent layout's inset contract instead.
See [`HermesScaffold.kt`](app/src/main/java/com/m57/hermescontrol/ui/common/HermesScaffold.kt)
for the current inset implementation.

### Profiles, REST & WebSocket Ownership

- **Local vs. server profiles:** `AuthManager.selectedProfileId` (`ServerStoreState`) selects the local connection profile (server URL + credentials). `AuthManager.activeProfileId` selects the server-side Hermes profile, which is local to the device (`#1764`) and need not exist in local connection profiles.
- **Switching profiles:** Route server-profile switches through `ProfileSwitchCoordinator.switchProfile(name)` and connection-profile switches through `switchConnectionProfile(...)`. Ordering matters: `AuthManager` updates and `switched` / `connectionSwitched` emissions clear `ChatViewModel` before `HermesWsClient` reconnects and delivers `gateway.ready`.
- **Shared Retrofit client:** Keep REST calls on `ApiClient.hermesApi` (`ApiClient.kanbanApi` is a typed alias on the same instance) and `OkHttpProvider.json` (`ignoreUnknownKeys = true`). Reserve `ApiClient.createTempService(...)` for pre-login / connection probing so shared auth, cookies, and `mockkObject(ApiClient)` stubs stay intact.
- **Connection tunnels (SSH and WireGuard):** Both publish a loopback forward as an `SshTunnelRoute` into the shared `SshTunnelRouting`, so the origin's URL, cookies and TLS identity stay unchanged and an enabled tunnel never dials direct. Every forward is gated by a per-start `ForwardSecret`: the routing socket writes it first and the forward drops connections without it, so other apps cannot use the loopback port. `TunnelSelector` (behind `SshTunnelController` and `AddGatewayTunnel`) serializes transitions and runs at most one tunnel per origin; the editors refuse to enable both. A manager clears the shared routing only when it owns it. Background and auxiliary clients go through `tunnelRequiredFor` / `OkHttpProvider.routedExternal`, and the Android 17 LAN gate classifies `tunnelGateHostFor` (SSH host or WireGuard endpoint). WireGuard runs in-process (`:wireguard`, no `VpnService`), so it coexists with another VPN app; its MTU defaults to automatic (`WireGuardTunnelConfig.effectiveMtu`, budgeted against the active network, e.g. another VPN's 1280). Browser sign-in for a tunnelled origin uses `ui/signin/` (WebView + authenticated loopback proxy via `SshTunnelRouting.socketFactory`) instead of a Custom Tab.

### Data, Chat & Session State

- **`hidden` vs. `archived`:** `hidden` is a UI filter/pinning state (the session stays active and resumable; pinning unhides it). `archived` is lifecycle closure (`archived=only` query).
- **Media stripping & hydration:** `HostMediaExtractor.strip` removes `MEDIA:<path>` directives for deduplication while preserving `Attachment.contentOffset` for `splitByMedia`. User messages re-hydrated from history with whole-line `@image:<path>` directives are converted into `Attachment`s via `userImageAttachments` during `mapServerMessages`, and `hideImageRefLines` hides those directive lines from rendered bubble text.

### Room Persistence

- `ChatMessageEntity` / `ChatMessageDao` / `HermesDatabase` — chat messages survive
  app kills. `getMessagesForSession()` returns `suspend fun ...: List<ChatMessageEntity>`
  (not `Flow` — the caller controls the coroutine scope).
- Use `HermesDatabase.setForTest(...)` to inject a test database instance in Room tests.
- Room schema configuration is defined in `app/build.gradle.kts`; preserve schema export and migrations when updating Room.
- `ChatViewModel` extends `AndroidViewModel` (needs Application for DB access).

### Theme

`Theme.kt` uses a preset-based theme system with 7 built-in presets: Default,
Monochrome, Gruvbox, Catppuccin, AMOLED, Nord, and Garnet. Each preset provides light
and dark color schemes plus matching semantic status colors (AMOLED is
dark-only — light mode falls back to the default theme).
Every preset is a `ThemePalette` template fill (`PaletteTemplate.kt`): raw
`PaletteColors` + `HermesStatusColors` mapped into the Material 3
`ColorScheme` slots, with the error slots derived from the status set.

Dynamic color (Material You on API 31+) is controlled by a `useDynamicColors`
parameter on `HermesControlTheme`, not a compile-time constant. When dynamic
colors are active they override the preset's `ColorScheme`, but semantic status
colors (success/warning/error/info) are ALWAYS resolved from the active preset
via `LocalHermesStatusColors` — never from `MaterialTheme.colorScheme`.

Access status colors via `LocalHermesStatusColors.current.success`, not
`MaterialTheme.colorScheme`.

## Git Workflow

### Release branch and PRs (ENFORCED)

`main` mirrors upstream (`Hy4ri/hermes-mobile`) and never carries fork commits or tags. The fork's work and
its release tags live on the release branch, `feat/wireguard-tunnel`. **Work on a topic branch and open a PR
against the release branch unless the owner says otherwise. Never push to `main`.**

```bash
git checkout feat/wireguard-tunnel && git pull origin feat/wireguard-tunnel
git checkout -b fix/issue-N-description    # or feat/...
# make changes, run ./gradlew ktlintFormat ktlintCheck (requires Android SDK)
git commit -m "fix(#N): description"
scripts/local-ci.sh                        # the CI gate: every job against the committed HEAD
git push -u origin HEAD
gh pr create --repo ginit64/hermes-mobile --base feat/wireguard-tunnel \
  --title "fix(#N): description" --body "Closes #N"
```

`gh` defaults a fork's PRs to the upstream repository, so always pass `--repo`. To move to a new upstream
release, fast-forward `main` to upstream's, merge or rebase the release branch onto that release's tag,
and start the version revision again at `.1`. Rewriting the release branch is safe: each release tag keeps
its own commit.

### Commit Conventions — STRICT

**⚠ Agent-authored commits:** Do NOT override git authorship (`--author`) with the agent's identity. Use the default git config. No `Co-Authored-By` or `Generated with` trailers.

- **Short commits:** subject line + max 2 lines of body. Split into atomic commits rather than writing long bodies.
- **Conventional Commits** types: `feat`, `fix`, `refactor`, `docs`, `test`, `ci`, `chore`.
- Bug fixes annotated inline with the tracking issue/regression ID.

## Security Considerations

- **Cleartext HTTP/WS is intentional** — trusted LAN only. `usesCleartextTraffic="true"`
  and `http://`/`ws://` URLs are by design. Don't "fix" this unless adding HTTPS support.
- **`HttpLoggingInterceptor.Level.BODY`** must stay gated on `BuildConfig.DEBUG` — it
  prints the Authorization header. (B1)
- **AuthManager token** is ephemeral — it becomes invalid when the Hermes dashboard
  restarts. Symptom: 401 on every call. Fix: re-extract the token from the running
  gateway, don't assume the stored one is valid.
- **Release signing** uses a keystore with env-var credentials (`KEYSTORE_BASE64`,
  `KEYSTORE_PASSWORD`, `KEY_ALIAS`, `KEY_PASSWORD`). Don't commit keystore files or
  hardcode passwords.

## Things to Avoid

- Don't run `./gradlew` tasks outside an Android SDK; use `nix develop -c ./gradlew ...`.
- Don't open or update a PR without a green `scripts/local-ci.sh` run: no remote CI will catch failures.
- In unit tests that call `mockkObject(...)` on singletons (`AuthManager`, `ApiClient`, `HermesWsClient`, `NetworkMonitor`, `ChatNotificationService`, `ProfileSwitchCoordinator`, etc.), explicitly `unmockkObject(...)` / `unmockkAll()` in `@After` alongside `Dispatchers.resetMain()` so mocks do not leak across test classes.
- `.gitignore` ignores `*.py` repo-wide; new Python automation under `.github/scripts/` needs an explicit negation (`.github/scripts/*.py` is already negated).
- Don't remove `@OptIn(ExperimentalMaterial3Api::class)` from screens that use
  `SegmentedButton`, `PullToRefreshBox`, or other experimental M3 APIs.
- Don't access `MaterialTheme.colorScheme.*` inside non-`@Composable` lambdas
  (`remember {}`, `buildAnnotatedString`, `LaunchedEffect`). Extract to a local
  `val` at the composable scope first.
- Don't add new screens without checking if an existing one already covers the
  functionality (30+ screens exist). Extend rather than duplicate.
- **⚠ Never scope a dependency to `debugImplementation` if its import is used in
  `main/` source code.** The CI `release-compile` job catches this, but save the
  cycle. `okhttp3.logging.HttpLoggingInterceptor` is the classic example — it's
  imported in `ApiClient.kt` (main source) so it must be `implementation`, not
  `debugImplementation`. If you want it debug-only, wrap the usage in
  `if (BuildConfig.DEBUG)` or extract it behind an interface.

### Hardcoded Color Guard (issue #622)

A custom Gradle task `checkColorLiterals` fails the build if `Color(0x...)` hex
literals or named `Color.White`/`Color.Black`/etc. appear outside the allowed
paths (`theme/`, `*Preview.kt`, `PairingScreen.kt`, `AuthLoginScreen.kt`).

Use `MaterialTheme.colorScheme.<token>`, `LocalHermesStatusColors.current.<semantic>`,
or `Color.Transparent` / `Color.Unspecified` instead. The guard runs in CI as part
of the `ktlint` job.

## Project Layout

```
com.m57.hermescontrol/
├── data/
│   ├── config/     ServerStore, ConnectionProfile, migrations
│   ├── local/      AuthManager, Room (ChatMessageEntity/Dao, HermesDatabase), AnalyticsCacheStore, PetPreferencesStore
│   ├── model/      40+ data classes for API responses + requests
│   ├── pet/        PetRepository, PetSheetCache (revision-cached spritesheets)
│   ├── remote/     ApiClient, Retrofit service, OkHttp provider, cookie management
│   ├── repository/ KanbanRepository, KanbanSyncCoordinator, VoiceNoteRepository
│   ├── session/    ActiveSessionHolder
│   ├── update/     AppUpdateChecker, AppUpdateCache, AppUpdateState
│   ├── tunnel/     SSH and WireGuard tunnel configs, stores, managers, shared routing
│   └── ws/         HermesWsClient, JSON-RPC models, WsEvent, BillingRepository
├── notification/   ChatNotificationService, NotificationReplyReceiver
├── theme/          Color, Theme, Motion, Spacing, Shapes, Type, HermesStatusColors
│   └── presets/    Default, Monochrome, Gruvbox, Catppuccin, AMOLED, Nord, Garnet
├── ui/
│   ├── common/     HermesScaffold, StateViews, SharedComponents, DetailDialog, DetailRows
│   └── 32 feature packages (achievements, analytics, authlogin, billing, bots,
│       channels, chat, config, connect, connectors, cron, files, gateway, kanban,
│       keys, landing, logs, mcp, memory, model, pairing, pet, plugins, process,
│       profiles, providers, sessions, settings, skills, system, toolsets,
│       webhooks)
├── util/           CronExpressionFormatter, LocaleContextWrapper
├── HermesControlApp.kt     Application class
├── Navigation.kt           Drawer + NavDisplay + entry wiring
├── NavigationController.kt Central navigation guard (dedup)
├── NavigationKeys.kt       @Serializable NavKey data objects (30 screens + 4 detail keys + 7 settings sub-pages)
├── ScreenRegistry.kt       entry<T> registrations for all NavKeys
└── MainActivity.kt
```

The `:wireguard` Gradle module holds `WireGuardNative` (JNI) and `tools/libhermeswg/` (JNI glue: `api_android.go`
+ `jni.c`) over the shared `tools/wgtunnel/` submodule (Go `tunnel/` core with host tests, `capi/` C API, and
`cmd/testpeer` user-space test server with `-sink` and `-route`).

## Further Reading

- [README.md](README.md) — human-facing overview, features, screenshots, tech stack
- [DESIGN.md](DESIGN.md) — visual and interaction requirements, accessibility, and token source map
- [THEMES.md](app/src/main/java/com/m57/hermescontrol/theme/THEMES.md) — theme template, dispatcher, and mode fallback implementation
- [Gateway contract test](CONTRIBUTING.md#gateway-contract-snapshot) — backend drift check; refresh with `scripts/sync-gateway-contract.sh`
- [CONTRIBUTING.md](CONTRIBUTING.md) — contributor workflow, PR checklist, code style
- [.github/workflows/android.yml](.github/workflows/android.yml) — CI pipeline source of truth
- [.github/workflows/merge-conflict-detector.yml](.github/workflows/merge-conflict-detector.yml) — auto-labels conflicting PRs
