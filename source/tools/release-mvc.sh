#!/usr/bin/env bash
set -euo pipefail
umask 077
export LC_ALL=C

usage() {
    cat <<'USAGE'
Usage:
  source/tools/release-mvc.sh [VERSION]

Examples:
  source/tools/release-mvc.sh
  source/tools/release-mvc.sh 2.4.6
  source/tools/release-mvc.sh v2.4.6

VERSION is optional. When omitted, the script reads source/release-version.

The script must live inside the Multi VPN Controller repository. It performs
all temporary work and writes all final release assets under the repository's
Git-ignored dist/ directory:

  dist/releases/VERSION/

It requires an annotated vVERSION tag on the current master commit. It exports
the tagged Git tree, rebuilds that source, requires byte-for-byte equality with
the already validated dist/mvc, creates the recommended release assets, then
clean-extracts the bundle, rebuilds it again, and runs the public regression
suite before exposing the final release directory.
USAGE
}

die() {
    printf 'release-mvc: ERROR: %s\n' "$*" >&2
    exit 1
}

note() {
    printf 'release-mvc: %s\n' "$*"
}

(( $# <= 1 )) || {
    usage >&2
    exit 2
}

for cmd in awk bash cat cmp git grep install mkdir mktemp mv rm sha256sum sudo tar; do
    command -v "$cmd" >/dev/null 2>&1 || die "required command not found: $cmd"
done

SCRIPT_PATH=${BASH_SOURCE[0]}
[[ $SCRIPT_PATH == /* ]] || SCRIPT_PATH=$PWD/$SCRIPT_PATH
SCRIPT_DIR=$(cd -- "${SCRIPT_PATH%/*}" && pwd -P) || die "cannot resolve script directory"
REPO_ROOT=$(git -C "$SCRIPT_DIR" rev-parse --show-toplevel 2>/dev/null) || \
    die "this script must live inside the Multi VPN Controller Git repository"
cd "$REPO_ROOT"

[[ -f source/release-version && ! -L source/release-version ]] || \
    die "source/release-version is missing or is a symlink"
[[ -x source/build/build-mvc-monolith.sh && ! -L source/build/build-mvc-monolith.sh ]] || \
    die "source/build/build-mvc-monolith.sh is missing, symlinked, or not executable"
[[ -x source/tests/run-tests.sh && ! -L source/tests/run-tests.sh ]] || \
    die "source/tests/run-tests.sh is missing, symlinked, or not executable"
[[ -f dist/mvc && ! -L dist/mvc ]] || \
    die "validated dist/mvc is missing or is a symlink"

RELEASE_VERSION=$(<source/release-version)
[[ $RELEASE_VERSION =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || \
    die "source/release-version is not semantic version X.Y.Z"

if (( $# == 1 )); then
    VERSION=${1#v}
    [[ $VERSION =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || \
        die "VERSION must be X.Y.Z, optionally prefixed with v"
    [[ $VERSION == "$RELEASE_VERSION" ]] || \
        die "requested version '$VERSION' does not match source/release-version '$RELEASE_VERSION'"
else
    VERSION=$RELEASE_VERSION
fi

TAG="v$VERSION"
TOP="multi-vpn-controller-$VERSION"
DIST_DIR="$REPO_ROOT/dist"
RELEASES_DIR="$DIST_DIR/releases"
OUT="$RELEASES_DIR/$VERSION"

[[ -d $DIST_DIR && ! -L $DIST_DIR ]] || \
    die "dist/ must exist as a real directory"

BRANCH=$(git branch --show-current)
[[ $BRANCH == master ]] || \
    die "current branch is '$BRANCH'; release packaging must run from master"

# Untracked files are intentionally allowed because dist/ is ignored and, for
# the first release that introduces this helper, the helper itself may not yet
# exist in the already-pushed release tag. Tracked or staged changes are not.
git diff --quiet --exit-code || die "tracked working-tree changes are present"
git diff --cached --quiet --exit-code || die "staged changes are present"

git rev-parse --verify --quiet "refs/tags/$TAG" >/dev/null || \
    die "release tag '$TAG' does not exist locally"
[[ $(git cat-file -t "$TAG") == tag ]] || \
    die "'$TAG' is not an annotated tag"

HEAD_COMMIT=$(git rev-parse HEAD)
TAG_COMMIT=$(git rev-list -n 1 "$TAG")
[[ $HEAD_COMMIT == "$TAG_COMMIT" ]] || \
    die "'$TAG' does not point at the current master commit"

[[ ! -e $OUT ]] || die "release output already exists: $OUT"
mkdir -p -- "$RELEASES_DIR"

WORK=$(mktemp -d "$DIST_DIR/.release-work-$VERSION.XXXXXXXX")
ASSET_TMP=$(mktemp -d "$DIST_DIR/.release-assets-$VERSION.XXXXXXXX")
cleanup() {
    [[ -z ${WORK:-} || ! -e $WORK ]] || rm -rf -- "$WORK"
    [[ -z ${ASSET_TMP:-} || ! -e $ASSET_TMP ]] || rm -rf -- "$ASSET_TMP"
}
trap cleanup EXIT

TAG_SRC="$WORK/tag-source/$TOP"
mkdir -p -- "$TAG_SRC"

note "exporting tagged source from $TAG"
git archive "$TAG" | tar -x -C "$TAG_SRC"

TAG_RELEASE_VERSION=$(<"$TAG_SRC/source/release-version")
[[ $TAG_RELEASE_VERSION == "$VERSION" ]] || \
    die "tagged source/release-version is '$TAG_RELEASE_VERSION', expected '$VERSION'"

TAG_BUILD="$WORK/mvc-from-tag"
note "rebuilding monolith from tagged source"
"$TAG_SRC/source/build/build-mvc-monolith.sh" "$TAG_BUILD"

cmp -- "$TAG_BUILD" "$REPO_ROOT/dist/mvc" || \
    die "tagged source does not reproduce validated dist/mvc byte-for-byte"

VALIDATED_SHA=$(sha256sum -- "$REPO_ROOT/dist/mvc" | awk '{print $1}')
note "validated executable SHA-256: $VALIDATED_SHA"

mkdir -p -- "$TAG_SRC/dist"
install -m 0755 -- "$REPO_ROOT/dist/mvc" "$TAG_SRC/dist/mvc"
install -m 0755 -- "$REPO_ROOT/dist/mvc" "$ASSET_TMP/mvc-$VERSION"

BUNDLE="$ASSET_TMP/multi-vpn-controller-$VERSION.tar.gz"
note "creating complete source/install bundle"
tar -C "$WORK/tag-source" -czf "$BUNDLE" "$TOP"

tar -tzf "$BUNDLE" | grep -qx "$TOP/dist/mvc" || \
    die "release bundle does not contain $TOP/dist/mvc"

if tar -tzf "$BUNDLE" | grep -qE '(^|/)\.handoff(/|$)'; then
    die "private .handoff material entered the release bundle"
fi

(
    cd "$ASSET_TMP"
    sha256sum -- "mvc-$VERSION" "multi-vpn-controller-$VERSION.tar.gz" > SHA256SUMS
    sha256sum -c SHA256SUMS
)

VERIFY_ROOT="$WORK/clean-extract"
mkdir -p -- "$VERIFY_ROOT"
note "clean-extracting release bundle"
tar -xzf "$BUNDLE" -C "$VERIFY_ROOT"

CLEAN_BUNDLE="$VERIFY_ROOT/$TOP"
CLEAN_BUILD="$WORK/mvc-from-clean-bundle"
note "rebuilding from clean-extracted bundle"
"$CLEAN_BUNDLE/source/build/build-mvc-monolith.sh" "$CLEAN_BUILD"

cmp -- "$CLEAN_BUILD" "$CLEAN_BUNDLE/dist/mvc" || \
    die "clean-extracted source does not reproduce bundled dist/mvc byte-for-byte"
cmp -- "$CLEAN_BUNDLE/dist/mvc" "$REPO_ROOT/dist/mvc" || \
    die "bundled dist/mvc differs from the validated artifact"

note "running public regression suite from clean-extracted bundle"
(
    cd "$CLEAN_BUNDLE"
    sudo ./source/tests/run-tests.sh
)

note "all release checks passed"
mv -- "$ASSET_TMP" "$OUT"
ASSET_TMP=

printf '\nRelease assets ready under the repository:\n'
printf '  %s\n' "$OUT/multi-vpn-controller-$VERSION.tar.gz"
printf '  %s\n' "$OUT/mvc-$VERSION"
printf '  %s\n\n' "$OUT/SHA256SUMS"
cat "$OUT/SHA256SUMS"
