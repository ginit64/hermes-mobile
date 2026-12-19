#!/usr/bin/env bash
# Signs a fork release with the release key, which stays on this machine, and
# optionally publishes it. Stands in for .github/workflows/release.yml, which needs
# the GitHub Actions this fork has disabled.
#
# Usage: scripts/release.sh [--publish] TAG
#   TAG        vX.Y.Z.N, the fork's Nth release on upstream X.Y.Z. The tag must exist
#              locally on a commit whose release-version.txt is X.Y.Z.N, and a green
#              scripts/local-ci.sh run of every job must have kept that commit's
#              unsigned release APK.
#   --publish  also publish the signed files as a GitHub release on origin (or
#              GH_REPO). Push the tag first; its commit must be on origin/main.
#
# apksigner prompts for the key password; the script never reads or stores it.
# The signed APK, version.txt and SHA256SUMS land in build/release/TAG/; a later
# --publish reuses them once they verify, without signing again.
# HERMES_RELEASE_KEYSTORE (default ~/.config/hermes-mobile/release.jks),
# HERMES_RELEASE_KEY_ALIAS (default hermes) and HERMES_RELEASE_CERT_SHA256 select
# another key, e.g. a throwaway one for a dry run.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
# Android installs an update only when it is signed with the installed app's key,
# so every release must carry this certificate.
FORK_CERT_SHA256=20F9AA5BEB1BB15D4D1A68BD53024D45B934A76471752E2883AEA096895EE382
KEYSTORE="${HERMES_RELEASE_KEYSTORE:-$HOME/.config/hermes-mobile/release.jks}"
KEY_ALIAS="${HERMES_RELEASE_KEY_ALIAS:-hermes}"
CERT_SHA256="${HERMES_RELEASE_CERT_SHA256:-$FORK_CERT_SHA256}"

die() { echo "release: $*" >&2; exit 1; }

publish=0
tag=
while (($#)); do
  case "$1" in
    --publish) publish=1; shift ;;
    -h | --help) sed -n '2,19p' "$0" | cut -c3-; exit 0 ;;
    -*) echo "unknown option: $1" >&2; exit 2 ;;
    *) [[ -z $tag ]] || { echo "only one TAG" >&2; exit 2; }; tag="$1"; shift ;;
  esac
done
[[ -n $tag ]] || { echo "usage: scripts/release.sh [--publish] TAG" >&2; exit 2; }
for tool in nix git python3 sha256sum; do
  command -v "$tool" > /dev/null || die "missing required tool: $tool"
done
((!publish)) || command -v gh > /dev/null || die "--publish needs the GitHub CLI (gh)"

meta="$(python3 "$ROOT/.github/scripts/release_version.py" "$tag")" || die "invalid tag: $tag"
version="$(sed -n 's/^version=//p' <<< "$meta")"
code="$(sed -n 's/^code=//p' <<< "$meta")"
prerelease="$(sed -n 's/^prerelease=//p' <<< "$meta")"

sha="$(git -C "$ROOT" rev-parse --verify --quiet "refs/tags/$tag^{commit}")" ||
  die "tag $tag does not exist; tag the release commit first"
[[ "$(git -C "$ROOT" show "$sha:release-version.txt")" == "$version" ]] ||
  die "release-version.txt at $tag is not $version"
candidate="$ROOT/build/release-candidates/$sha/app-release-unsigned.apk"
[[ -f $candidate ]] ||
  die "no release candidate for ${sha:0:12}; run scripts/local-ci.sh --rev $tag (every job) first"

out="$ROOT/build/release/$tag"
apk="hermes-mobile-$tag.apk"

# Build tools and JDK of the pinned dev shell; apksigner needs java on PATH.
# shellcheck disable=SC2016  # expands inside the dev shell
read -r build_tools java_home < <(nix develop "$ROOT" --ignore-environment --command bash -c \
  'echo "$(ls -d "$ANDROID_HOME"/build-tools/*/ | sort -V | tail -n 1)" "$JAVA_HOME"' < /dev/null) ||
  die "could not read the build tools from the Nix dev shell"
build_tools="${build_tools%/}"
export PATH="$java_home/bin:$PATH"

verify_apk() { # verify_apk APK [--identity-only]
  local trust=(--certificate "$CERT_SHA256" --apksigner "$build_tools/apksigner")
  [[ ${2-} != --identity-only ]] || trust=(--identity-only)
  python3 "$ROOT/.github/scripts/verify_release_apk.py" --apk "$1" "${trust[@]}" \
    --version-name "$version" --version-code "$code" --aapt "$build_tools/aapt" &&
    "$build_tools/zipalign" -c -P 16 4 "$1"
}

if [[ -f $out/SHA256SUMS ]] && (cd "$out" && sha256sum --check --strict --quiet SHA256SUMS) &&
  verify_apk "$out/$apk"; then
  echo "Reusing the signed $tag in $out"
else
  [[ -f $KEYSTORE ]] || die "release keystore not found: $KEYSTORE"
  verify_apk "$candidate" --identity-only
  rm -rf "$out"
  mkdir -p "$out"
  echo "Signing $tag (${sha:0:12}) with key '$KEY_ALIAS' from $KEYSTORE"
  # The same v2-only signature scheme as upstream's release workflow.
  "$build_tools/apksigner" sign --ks "$KEYSTORE" --ks-key-alias "$KEY_ALIAS" \
    --v1-signing-enabled false --v2-signing-enabled true \
    --v3-signing-enabled false --v4-signing-enabled false \
    --out "$out/$apk.partial" "$candidate"
  verify_apk "$out/$apk.partial" || die "the signed APK failed verification; nothing was kept"
  mv "$out/$apk.partial" "$out/$apk"
  printf 'versionName=%s\nversionCode=%s\n' "$version" "$code" > "$out/version.txt"
  (cd "$out" && sha256sum "$apk" version.txt > SHA256SUMS)
  echo "Signed: $out/$apk"
fi

if ((!publish)); then
  echo "Publish with: scripts/release.sh --publish $tag"
  exit 0
fi

if [[ -z ${GH_REPO-} ]]; then
  origin_url="$(git -C "$ROOT" remote get-url origin)"
  GH_REPO="$(sed -E 's#^(https://github\.com/|git@github\.com:|ssh://git@github\.com/)##; s#(\.git)?/?$##' \
    <<< "$origin_url")"
  [[ $GH_REPO =~ ^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$ ]] || die "origin is not a GitHub repository: $origin_url"
fi
export GH_REPO

remote_tag="$(git -C "$ROOT" ls-remote origin "refs/tags/$tag" "refs/tags/$tag^{}" | awk 'END { print $1 }')"
[[ $remote_tag == "$sha" ]] || die "origin's $tag is not ${sha:0:12}; push it with: git push origin $tag"
git -C "$ROOT" fetch --quiet origin main
git -C "$ROOT" merge-base --is-ancestor "$sha" FETCH_HEAD || die "$tag is not on origin/main; release from main"

downloads="$(mktemp -d "${TMPDIR:-/tmp}/hermes-release.XXXXXX")"
trap 'rm -rf "$downloads"' EXIT
# A release, draft or not, is never replaced. Anything but "not found" fails closed.
if gh release view "$tag" --json tagName > /dev/null 2> "$downloads/view.err"; then
  die "$GH_REPO already has a release for $tag (maybe a draft); remove it by hand first"
fi
grep -q 'release not found' "$downloads/view.err" || {
  cat "$downloads/view.err" >&2
  die "could not check $GH_REPO for an existing $tag release"
}

flags=()
[[ $prerelease != true ]] || flags+=(--prerelease)
# Upload as a draft and publish only after the uploaded bytes match.
gh release create "$tag" --draft --verify-tag --target "$sha" --title "$tag" --generate-notes \
  "${flags[@]}" "$out/$apk" "$out/version.txt" "$out/SHA256SUMS"
gh release download "$tag" --dir "$downloads" \
  --pattern "$apk" --pattern version.txt --pattern SHA256SUMS
if ! cmp -s "$out/SHA256SUMS" "$downloads/SHA256SUMS" ||
  ! (cd "$downloads" && sha256sum --check --strict --quiet SHA256SUMS); then
  die "the uploaded files differ; the draft release $tag is left unpublished"
fi
gh release edit "$tag" --draft=false > /dev/null
echo "Published https://github.com/$GH_REPO/releases/tag/$tag"
