#!/usr/bin/env bash
# Build release artifacts for GitHub releases into ./build/dist.
#
# Targets:
#   Linux   x86_64 static-pie musl (no runtime dependencies)
#   Windows x86_64 gnu (only Windows system DLLs: UCRT, bcrypt, advapi32, kernel32)
#
# The current commit must be tagged with v<build.zig.zon version> (e.g. v0.1.0).
#
# Environment overrides:
#   OPTIMIZE=ReleaseFast  Zig optimize mode (default: ReleaseSafe)
#   ALLOW_DIRTY=1         Skip clean-tree and tag validation (uses v<zon version>)

set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

DIST="$ROOT/build/dist"
OPTIMIZE="${OPTIMIZE:-ReleaseSafe}"

die() {
    echo "error: $*" >&2
    exit 1
}

command -v zig >/dev/null 2>&1 || die "zig not found in PATH"

zon_version="$(sed -n 's/^[[:space:]]*\.version[[:space:]]*=[[:space:]]*"\([^"]*\)".*/\1/p' build.zig.zon | head -n 1)"
[[ -n "$zon_version" ]] || die "cannot read .version from build.zig.zon"
expected_tag="v$zon_version"

if [[ -n "${ALLOW_DIRTY:-}" ]]; then
    VERSION="$expected_tag"
else
    if [[ -n "$(git status --porcelain)" ]]; then
        die "git working tree is dirty; commit/stash changes or set ALLOW_DIRTY=1"
    fi

    mapfile -t tags < <(git tag --points-at HEAD)
    [[ ${#tags[@]} -gt 0 ]] || die "current commit is not tagged; expected tag $expected_tag"
    [[ ${#tags[@]} -eq 1 ]] || die "current commit has multiple tags (${tags[*]}); expected only $expected_tag"
    VERSION="${tags[0]}"
    [[ "$VERSION" == "$expected_tag" ]] || die "current tag $VERSION does not match build.zig.zon version $zon_version (expected $expected_tag)"
fi

required_zig="$(sed -n 's/^[[:space:]]*\.minimum_zig_version[[:space:]]*=[[:space:]]*"\([^"]*\)".*/\1/p' build.zig.zon | head -n 1)"
actual_zig="$(zig version)"
if [[ -n "$required_zig" && "$actual_zig" != "$required_zig" ]]; then
    echo "warning: build.zig.zon expects zig $required_zig, found $actual_zig" >&2
fi

stage="$(mktemp -d "${TMPDIR:-/tmp}/valletty-release.XXXXXX")"
trap 'rm -rf "$stage"' EXIT INT TERM

rm -rf "$DIST"
mkdir -p "$DIST"

targets=(
    "x86_64-linux-musl linux-x86_64 valletty"
    "x86_64-windows-gnu windows-x86_64 valletty.exe"
)

artifacts=()

for entry in "${targets[@]}"; do
    read -r target label bin <<< "$entry"
    prefix="$stage/$label"

    echo "Building $target ($OPTIMIZE)..."
    zig build \
        --prefix "$prefix" \
        -Dtarget="$target" \
        -Dcpu=baseline \
        -Doptimize="$OPTIMIZE" \
        -Dversion="$VERSION"

    src="$prefix/bin/$bin"
    [[ -s "$src" ]] || die "expected build output missing: $src"

    name="valletty-$VERSION-$label"
    if [[ "$bin" == *.exe ]]; then
        name="$name.exe"
    fi
    dest="$DIST/$name"
    install -m 0755 "$src" "$dest"
    artifacts+=("$name")
done

(
    cd "$DIST"
    sha256sum "${artifacts[@]}" > SHA256SUMS
)

echo
echo "Release artifacts in $DIST:"
(
    cd "$DIST"
    ls -lh "${artifacts[@]}" SHA256SUMS
)
