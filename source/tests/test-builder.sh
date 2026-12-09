#!/usr/bin/env bash
# Deterministic monolith builder contract.
set -euo pipefail
umask 077
export LC_ALL=C

HERE=$(cd -- "${BASH_SOURCE[0]%/*}" && pwd -P)
ROOT=$(cd -- "$HERE/../.." && pwd -P)
# shellcheck source=release-identity-fixture.sh
source "$HERE/release-identity-fixture.sh"
BUILDER=$ROOT/source/build/build-mvc-monolith.sh
MANIFEST=$ROOT/source/build/monolith-runtime.manifest
PASS=0
FAIL=0

ok() { printf 'PASS: %s\n' "$1"; PASS=$((PASS + 1)); }
bad() { printf 'FAIL: %s\n' "$1" >&2; FAIL=$((FAIL + 1)); }

TMP=$(mktemp -d)
trap 'rm -rf -- "$TMP"' EXIT
mkdir -p "$TMP/a" "$TMP/b" "$TMP/resources"

"$BUILDER" "$TMP/a/mvc" >/dev/null
"$BUILDER" "$TMP/b/mvc" >/dev/null
A=$TMP/a/mvc
B=$TMP/b/mvc

if cmp -s -- "$A" "$B"; then ok 'independent builds are byte-identical'; else bad 'independent builds are byte-identical'; fi
if [[ $(stat -c %a -- "$A") == 755 ]]; then ok 'generated artifact mode is 0755'; else bad 'generated artifact mode is 0755'; fi
if bash -n "$A"; then ok 'generated artifact passes bash -n'; else bad 'generated artifact passes bash -n'; fi

if [[ $($A version) == "$MVC_TEST_RELEASE_BANNER" ]]; then ok 'generated version identity is exact'; else bad 'generated version identity is exact'; fi
help=$($A --help)
if grep -Fxq "$MVC_TEST_RELEASE_BANNER" <<<"$help"; then ok 'current generated help identifies release'; else bad 'current generated help identifies release'; fi
info=$($A --monolith-build-info)
if grep -Fxq "checkpoint=$MVC_TEST_RELEASE_CHECKPOINT" <<< "$info" &&
   grep -Fxq "authority=$MVC_TEST_RELEASE_AUTHORITY" <<< "$info"; then
    ok 'build-info reports stable release provenance'
else
    bad 'build-info reports stable release provenance'
fi

$A --monolith-resource-selftest "$TMP/resources" >"$TMP/resources.out"
if cmp -s -- "$TMP/resources/gvariant-settings-to-json.awk" "$ROOT/source/lib/combined-gvariant-settings-to-json.awk"; then
    ok 'embedded GVariant AWK resource is byte-identical'
else
    bad 'embedded GVariant AWK resource is byte-identical'
fi
if cmp -s -- "$TMP/resources/preclone-quarantine.nft" "$ROOT/source/nftables/mvc-preclone-quarantine-offline.nft"; then
    ok 'embedded B4 nft resource is byte-identical'
else
    bad 'embedded B4 nft resource is byte-identical'
fi
if [[ $(stat -c %a -- "$TMP/resources/gvariant-settings-to-json.awk") == 600 &&
      $(stat -c %a -- "$TMP/resources/preclone-quarantine.nft") == 600 ]]; then
    ok 'materialized embedded resources are mode 0600'
else
    bad 'materialized embedded resources are mode 0600'
fi

manifest_module_count=0
manifest_sections_ok=1
while IFS='|' read -r kind order sha rel detail; do
    [[ $kind == MODULE ]] || continue
    manifest_module_count=$((manifest_module_count + 1))
    [[ $(grep -Fxc -- "# >>> BEGIN MODULE $order: $rel" "$A") == 1 ]] || manifest_sections_ok=0
    [[ $(grep -Fxc -- "# <<< END MODULE $order: $rel" "$A") == 1 ]] || manifest_sections_ok=0
done < "$MANIFEST"
generated_module_count=$(grep -c '^# >>> BEGIN MODULE [0-9][0-9][0-9]:' "$A")
if (( manifest_module_count > 0 && manifest_sections_ok == 1 && generated_module_count == manifest_module_count )); then
    ok 'generated artifact contains exactly the module sections declared by the manifest'
else
    bad 'generated artifact contains exactly the module sections declared by the manifest'
fi

# Builder rejection tests use one private copied tree so the authoritative tree
# is never modified. Each case restores its mutation before the next one.
COPY=$TMP/project-copy
cp -a -- "$ROOT" "$COPY"
CB=$COPY/source/build/build-mvc-monolith.sh
CM=$COPY/source/build/monolith-runtime.manifest
ORIG_MANIFEST=$TMP/original.manifest
cp -- "$CM" "$ORIG_MANIFEST"
expect_build_failure() {
    local label=$1
    set +e
    "$CB" "$TMP/rejected-$PASS" >"$TMP/reject.stdout" 2>"$TMP/reject.stderr"
    local rr=$?
    set -e
    if (( rr != 0 )); then ok "$label"; else bad "$label"; fi
}

# Unexpected kind.
sed '0,/^ASSET|/{s/^ASSET|/BOGUS|/}' "$ORIG_MANIFEST" > "$CM"
expect_build_failure 'builder rejects an unexpected manifest kind'
cp -- "$ORIG_MANIFEST" "$CM"

# Duplicate/reordered MODULE slot.
sed 's/^MODULE|002|/MODULE|001|/' "$ORIG_MANIFEST" > "$CM"
expect_build_failure 'builder rejects duplicate/reordered MODULE slots'
cp -- "$ORIG_MANIFEST" "$CM"

# Missing declared input.
asset=$COPY/source/lib/combined-gvariant-settings-to-json.awk
mv -- "$asset" "$asset.missing"
expect_build_failure 'builder rejects a missing declared input'
mv -- "$asset.missing" "$asset"

# Symlinked declared input.
mv -- "$asset" "$asset.real"
ln -s -- combined-gvariant-settings-to-json.awk.real "$asset"
expect_build_failure 'builder rejects a symlinked declared input'
rm -- "$asset"
mv -- "$asset.real" "$asset"

# Hash mismatch.
printf '\n# deliberate test drift\n' >> "$asset"
expect_build_failure 'builder rejects a declared-input SHA mismatch'

printf 'RESULT: deterministic monolith builder regression %d/%d checks passed\n' "$PASS" "$((PASS + FAIL))"
(( FAIL == 0 ))
