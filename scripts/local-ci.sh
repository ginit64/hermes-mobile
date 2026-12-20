#!/usr/bin/env bash
# Local stand-in for the GitHub CI, which is disabled on this fork. Runs the jobs of
# .github/workflows/android.yml, android-main-smoke.yml and codeql.yml against one
# commit, from a clean worktree, inside the pure Nix dev shell.
#
# Usage: scripts/local-ci.sh [--rev REV] [--base REF] [JOB...]
#   JOB     tooling ktlint detekt lint unit go debug release-compile smoke instrumented codeql
#           (default: all of them, in that order)
#   --rev   commit to test (default: HEAD; uncommitted changes are never tested)
#   --base  ref a CodeQL finding is new against: findings in files changed since the
#           merge base fail the job (default: main)
#
# Needs Linux x86_64 with nix (flakes), git, python3, curl, and /dev/kvm for
# `instrumented`. LOCAL_CI_EMULATOR_PORT picks the emulator port (default 5560).
# Logs and reports land in build/local-ci/<commit>/; the exit status is non-zero
# when any job fails. A green run of every job (no JOB arguments) keeps the unsigned
# release APK in build/release-candidates/<commit>/ for scripts/release.sh.
#
# shellcheck disable=SC2016,SC2329  # single-quoted bodies run in other shells; jobs are called by name
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
ALL_JOBS=(tooling ktlint detekt lint unit go debug release-compile smoke instrumented codeql)

rev=HEAD
base=main
jobs=()
while (($#)); do
  case "$1" in
    --rev) rev="$2"; shift 2 ;;
    --base) base="$2"; shift 2 ;;
    -h | --help) sed -n '2,17p' "$0" | cut -c3-; exit 0 ;;
    -*) echo "unknown option: $1" >&2; exit 2 ;;
    *) jobs+=("$1"); shift ;;
  esac
done
((${#jobs[@]})) || jobs=("${ALL_JOBS[@]}")
for job in "${jobs[@]}"; do
  [[ " ${ALL_JOBS[*]} " == *" $job "* ]] || { echo "unknown job: $job" >&2; exit 2; }
done
for tool in nix git python3 curl; do
  command -v "$tool" > /dev/null || { echo "missing required tool: $tool" >&2; exit 2; }
done

sha="$(git -C "$ROOT" rev-parse --verify "$rev^{commit}")"
OUT="$ROOT/build/local-ci/${sha:0:12}"
rm -rf "$OUT"
mkdir -p "$OUT"
if [[ -n "$(git -C "$ROOT" status --porcelain --untracked-files=no)" ]]; then
  echo "note: uncommitted changes are not tested; testing ${sha:0:12}" >&2
fi

WORK="$(mktemp -d "${TMPDIR:-/tmp}/hermes-local-ci.XXXXXX")"
worktrees=()
cleanup() {
  local tree
  for tree in "${worktrees[@]}"; do
    git -C "$ROOT" worktree remove --force "$tree" || true
  done
  rm -rf "$WORK"
}
trap cleanup EXIT
add_worktree() {
  git -C "$ROOT" worktree add --quiet --detach "$1" "$sha"
  worktrees+=("$1")
  local sub_url
  sub_url="$(git -C "$ROOT" config --local --get submodule.wireguard/tools/wgtunnel.url || true)"
  if [[ -n "$sub_url" ]]; then
    git -C "$1" -c protocol.file.allow=always \
      -c "submodule.wireguard/tools/wgtunnel.url=$sub_url" submodule update --init --recursive --quiet
  else
    git -C "$1" -c protocol.file.allow=always submodule update --init --recursive --quiet
  fi
}
SRC="$WORK/src"
add_worktree "$SRC"
# CodeQL must trace a compile from scratch, so it gets its own checkout.
[[ " ${jobs[*]} " != *" codeql "* ]] || add_worktree "$WORK/codeql-src"

# The pure dev shell keeps nothing from the host environment; the Gradle build
# runs git, so git's own bin directory is the one addition.
GIT_BIN="$(dirname "$(readlink -f "$(command -v git)")")"
export GIT_BIN
in_shell() { # in_shell DIR COMMAND...
  local dir=$1
  shift
  nix develop "$ROOT" --ignore-environment \
    --keep HOME --keep USER --keep TERM --keep GIT_BIN ${ANDROID_SERIAL:+--keep ANDROID_SERIAL} \
    --command bash -c 'export PATH="$PATH:$GIT_BIN"; cd "$1"; shift; exec "$@"' bash "$dir" "$@"
}
gradlew() {
  in_shell "$SRC" ./gradlew --no-daemon --no-build-cache --console=plain "$@"
}
# junit_totals DIR: sums the <testsuite> counters of every JUnit XML report in DIR.
junit_totals() {
  cat "$1"/*.xml | grep -o '<testsuite [^>]*' | grep -oE '(tests|failures|errors|skipped)="[0-9]+"' |
    awk -F'"' '{ split($1, key, "="); sum[key[1]] += $2 }
      END { printf "%d tests, %d failures, %d errors, %d skipped\n",
        sum["tests"], sum["failures"], sum["errors"], sum["skipped"] }'
}
detail() { echo "$*" > "$OUT/$job.detail"; }

job_tooling() {
  cd "$SRC"
  python3 -m unittest discover -s .github/scripts -p 'test_*.py' -v
  detail "$(grep -oE 'Ran [0-9]+ tests' "$OUT/tooling.log")"
}

job_ktlint() { gradlew ktlintCheck checkColorLiterals --continue; }

job_detekt() {
  local rc=0
  gradlew :app:detekt || rc=$?
  cp -r "$SRC"/app/build/reports/detekt "$OUT/" 2> /dev/null || true
  return "$rc"
}

job_lint() {
  local rc=0
  gradlew lintDebug || rc=$?
  cp "$SRC"/app/build/reports/lint-results-debug.* "$OUT/" 2> /dev/null || true
  return "$rc"
}

job_unit() {
  local rc=0 results="$SRC/app/build/test-results/testDebugUnitTest"
  gradlew test || rc=$?
  if [[ -d "$results" ]]; then
    cp -r "$results" "$OUT/unit-results"
    detail "$(junit_totals "$OUT/unit-results")"
  fi
  return "$rc"
}

job_go() {
  local dir="$SRC/wireguard/tools/wgtunnel" version
  version="$(sed -n 's/^GO_VERSION := //p' "$dir/Makefile")"
  # -count=1: a fresh CI runner has no test cache either.
  in_shell "$dir" env GOTOOLCHAIN="go$version" go test -race -count=1 ./...
  detail "go$version"
}

job_debug() { gradlew assembleDebug; }

job_release_compile() { gradlew compileReleaseKotlin; }

job_smoke() {
  local meta version code aapt
  meta="$(cd "$SRC" && python3 .github/scripts/release_version.py "v$(cat release-version.txt)")"
  version="$(sed -n 's/^version=//p' <<< "$meta")"
  code="$(sed -n 's/^code=//p' <<< "$meta")"
  gradlew :app:assembleRelease -PversionName="$version" -PversionCode="$code"
  gradlew --stop
  gradlew testDebugUnitTest --tests '*GatewayContractTest' --tests '*GatewayRouteContractTest' \
    -Dorg.gradle.jvmargs="-Xmx4g -Dfile.encoding=UTF-8" \
    -Pkotlin.daemon.jvmargs="-Xmx4g"
  aapt="$(in_shell "$SRC" bash -c 'ls "$ANDROID_HOME"/build-tools/*/aapt | tail -n 1')"
  (cd "$SRC" && python3 .github/scripts/verify_release_apk.py --identity-only \
    --apk app/build/outputs/apk/release/app-release-unsigned.apk \
    --version-name "$version" --version-code "$code" --aapt "$aapt")
  cp "$SRC/app/build/outputs/apk/release/app-release-unsigned.apk" "$OUT/"
  detail "release $version ($code)"
}

# CI runs API 34 aosp_atd; nixpkgs does not package that image for API 34, so
# the flake's ci-emulator-sdk carries the plain AOSP API 34 x86_64 image.
job_instrumented() {
  # adb, serial and emulator_pid stay global (to this job's subshell): the EXIT trap
  # below runs after the function has returned.
  local port="${LOCAL_CI_EMULATOR_PORT:-5560}" sdk booted rc=0
  [[ -r /dev/kvm && -w /dev/kvm ]] || { echo "/dev/kvm is not accessible" >&2; return 1; }
  nix build "$ROOT#ci-emulator-sdk" --out-link "$WORK/emulator-sdk"
  sdk="$(readlink -f "$WORK/emulator-sdk")/libexec/android-sdk"
  adb="$sdk/platform-tools/adb"
  serial="emulator-$port"
  if "$adb" devices | grep -q "^$serial"; then
    echo "$serial is already running; set LOCAL_CI_EMULATOR_PORT" >&2
    return 1
  fi

  mkdir -p "$WORK/avd"
  in_shell "$SRC" env ANDROID_SDK_ROOT="$sdk" ANDROID_HOME="$sdk" ANDROID_AVD_HOME="$WORK/avd" \
    bash -c 'echo no | "$ANDROID_SDK_ROOT"/cmdline-tools/*/bin/avdmanager create avd --force \
      -n local-ci -k "system-images;android-34;default;x86_64"'
  ANDROID_SDK_ROOT="$sdk" ANDROID_HOME="$sdk" ANDROID_AVD_HOME="$WORK/avd" \
    "$sdk/emulator/emulator" -avd local-ci -port "$port" -no-window -no-audio -no-boot-anim \
    -camera-back none -memory 2048 -no-snapshot > "$OUT/emulator.log" 2>&1 &
  emulator_pid=$!
  # This job runs in its own subshell, so this trap fires when the job ends.
  trap '"$adb" -s "$serial" emu kill > /dev/null 2>&1 || true
    for _ in $(seq 30); do kill -0 "$emulator_pid" 2> /dev/null || break; sleep 1; done
    kill -9 "$emulator_pid" 2> /dev/null || true' EXIT

  timeout 300 "$adb" -s "$serial" wait-for-device
  booted=
  for _ in $(seq 150); do
    booted="$("$adb" -s "$serial" shell getprop sys.boot_completed 2> /dev/null | tr -d '\r')"
    [[ "$booted" == 1 ]] && break
    sleep 2
  done
  [[ "$booted" == 1 ]] || { echo "emulator did not finish booting" >&2; return 1; }
  for scale in window_animation_scale transition_animation_scale animator_duration_scale; do
    "$adb" -s "$serial" shell settings put global "$scale" 0.0
  done

  export ANDROID_SERIAL="$serial"
  gradlew connectedDebugAndroidTest || rc=$?
  local results="$SRC/app/build/outputs/androidTest-results/connected/debug"
  if [[ -d "$results" ]]; then
    cp -r "$results" "$OUT/instrumented-results"
    detail "API 34: $(junit_totals "$OUT/instrumented-results")"
  fi
  return "$rc"
}

job_codeql() {
  local src="$WORK/codeql-src" version cache codeql merge_base
  version="$(grep -oE 'codeql-bundle-v[0-9.]+' "$SRC/.github/workflows/codeql.yml" | head -n 1)"
  version="${version#codeql-bundle-v}"
  cache="${XDG_CACHE_HOME:-$HOME/.cache}/hermes-local-ci/codeql-$version"
  codeql="$cache/codeql/codeql"
  if [[ ! -x "$codeql" ]]; then
    rm -rf "$cache.tmp"
    mkdir -p "$cache.tmp"
    curl -fsSL "https://github.com/github/codeql-action/releases/download/codeql-bundle-v$version/codeql-bundle-linux64.tar.gz" |
      tar -xz -C "$cache.tmp"
    # The bundle's helper scripts start with #!/bin/bash, which NixOS does not have.
    grep -rlE --include='*.sh' '^#!/bin/(ba)?sh' "$cache.tmp" |
      xargs -r sed -i -E '1s|^#!/bin/(ba)?sh|#!/usr/bin/env \1sh|'
    rm -rf "$cache"
    mv "$cache.tmp" "$cache"
  fi

  # The build step of codeql.yml. The run-unique Kotlin daemon argument keeps an
  # idle daemon from an earlier build, which CodeQL would not trace, out of it.
  cat > "$WORK/codeql-build.sh" << EOF
#!/usr/bin/env bash
set -e
cd "$src"
./gradlew compileDebugSources --no-daemon --no-build-cache --console=plain \\
  -Dorg.gradle.jvmargs="-Xmx4g -Dfile.encoding=UTF-8" \\
  -Pkotlin.daemon.jvmargs="-Xmx4g -Dhermes.localci.run=$(basename "$WORK")"
EOF
  chmod +x "$WORK/codeql-build.sh"
  in_shell "$src" "$codeql" database create "$WORK/codeql-db" --overwrite \
    --language=java-kotlin --source-root="$src" --command="$WORK/codeql-build.sh"
  "$codeql" database analyze "$WORK/codeql-db" codeql/java-queries:codeql-suites/java-code-scanning.qls \
    --threads=0 --format=sarif-latest --output="$OUT/codeql.sarif"

  merge_base="$(git -C "$ROOT" merge-base "$base" "$sha")"
  git -C "$ROOT" diff --name-only "$merge_base" "$sha" > "$WORK/changed-files.txt"
  python3 - "$OUT/codeql.sarif" "$WORK/changed-files.txt" "$OUT/codeql.detail" "$base" << 'EOF'
import json
import sys

sarif_path, changed_path, detail_path, base = sys.argv[1:]
changed = set(open(changed_path).read().split())
total = new = 0
for run in json.load(open(sarif_path))["runs"]:
    for result in run.get("results", []):
        location = result["locations"][0]["physicalLocation"]
        path = location["artifactLocation"]["uri"]
        line = location.get("region", {}).get("startLine", 0)
        is_new = path in changed
        total += 1
        new += is_new
        label = "NEW" if is_new else "pre-existing"
        print(f"{label}: {result['ruleId']} {path}:{line} {result['message']['text'][:200]}")
with open(detail_path, "w") as detail:
    detail.write(f"{total} findings, {new} in files changed since {base}\n")
sys.exit(1 if new else 0)
EOF
}

declare -A status duration
failed=0
for job in "${jobs[@]}"; do
  echo "==> $job (log: $OUT/$job.log)"
  start=$SECONDS
  set +e
  (
    set -e
    "job_${job//-/_}"
  ) > "$OUT/$job.log" 2>&1
  rc=$?
  set -e
  duration[$job]=$((SECONDS - start))
  if ((rc == 0)); then status[$job]=pass; else status[$job]=FAIL; failed=1; fi
done

{
  echo
  echo "Local CI for ${sha:0:12}: $(git -C "$ROOT" log -1 --format=%s "$sha")"
  for job in "${jobs[@]}"; do
    printf '  %-16s %-4s %6ss  %s\n' "$job" "${status[$job]}" "${duration[$job]}" \
      "$(cat "$OUT/$job.detail" 2> /dev/null || true)"
  done
  echo "Logs: $OUT"
} | tee "$OUT/summary.txt"
if ((failed == 0)) && [[ "${jobs[*]}" == "${ALL_JOBS[*]}" ]]; then
  candidate="$ROOT/build/release-candidates/$sha"
  rm -rf "$candidate"
  mkdir -p "$candidate"
  cp "$OUT/app-release-unsigned.apk" "$OUT/summary.txt" "$candidate/"
  echo "Release candidate: $candidate"
fi
exit "$failed"
