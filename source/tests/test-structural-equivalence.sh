#!/usr/bin/env bash
# Structural/runtime equivalence proof for a freshly generated monolith.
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
ok(){ printf 'PASS: %s\n' "$1"; PASS=$((PASS+1)); }
bad(){ printf 'FAIL: %s\n' "$1" >&2; FAIL=$((FAIL+1)); }

TMP=$(mktemp -d)
trap 'rm -rf -- "$TMP"' EXIT
MONOLITH=$TMP/generated-mvc

if "$BUILDER" "$MONOLITH" >/dev/null; then
    ok 'fresh monolith builds successfully from the current manifest'
else
    bad 'fresh monolith builds successfully from the current manifest'
    printf 'RESULT: monolith structural equivalence %d/%d checks passed\n' "$PASS" "$((PASS+FAIL))"
    exit 1
fi

# Independently reproduce the builder's approved path-seam rewrites and
# compare every generated module payload with its audited modular source.
module_total=0
module_equal=0
while IFS='|' read -r kind order sha rel detail; do
    [[ $kind == MODULE ]] || continue
    module_total=$((module_total+1))
    src=$ROOT/$rel
    raw=$TMP/module-$order.raw
    payload=$TMP/module-$order.payload
    expected=$TMP/module-$order.expected
    begin="# >>> BEGIN MODULE $order: $rel"
    end="# <<< END MODULE $order: $rel"

    awk -v begin="$begin" -v end="$end" '
        $0 == begin { inside=1; seen_begin++; next }
        $0 == end { inside=0; seen_end++; exit }
        inside { print }
        END { if (seen_begin != 1 || seen_end != 1 || inside) exit 7 }
    ' "$MONOLITH" > "$raw" || { bad "module $order section is uniquely extractable"; continue; }
    # Drop the generated SOURCE-SHA/separator header and the one builder-added
    # blank line after the copied source payload.
    tail -n +3 -- "$raw" | head -n -1 > "$payload"

    : > "$expected"
    first=$(head -n 1 -- "$src")
    start_line=1
    [[ $first == '#!'* ]] && start_line=2
    while IFS= read -r line || [[ -n $line ]]; do
        case "$rel|$line" in
            'source/lib/combined-dbus-gdbus-settings.sh|    decoder=${BASH_SOURCE[0]%/*}/combined-gvariant-settings-to-json.awk')
                line='    decoder=$(mvc24mon_runtime_asset_path gvariant-awk) || return 1'
                ;;
            'source/lib/combined-operational-host-guard-transaction.sh|    base=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../nftables" && pwd)/mvc-preclone-quarantine-offline.nft || return 1')
                line='    base=$(mvc24mon_runtime_asset_path b4-bootstrap-nft) || return 1'
                ;;
            'source/lib/ovpn-bootstrap-transaction.sh|    policy=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../nftables" && pwd)/mvc-preclone-quarantine-offline.nft || return 1')
                line='    policy=$(mvc24mon_runtime_asset_path b4-bootstrap-nft) || return 1'
                ;;
            'source/lib/combined-operational-wireguard-protected.sh|    base=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../nftables" && pwd) || return 1')
                line='    base=$(mvc24mon_runtime_asset_dir) || return 1'
                ;;
        esac
        printf '%s\n' "$line" >> "$expected"
    done < <(tail -n +"$start_line" -- "$src")

    if cmp -s -- "$expected" "$payload"; then
        module_equal=$((module_equal+1))
    else
        bad "module $order payload matches source plus only approved seam rewrite"
    fi
done < "$MANIFEST"
if (( module_total > 0 && module_equal == module_total )); then
    ok 'all manifest-declared generated module payloads equal modular sources plus approved seam rewrites'
else
    bad "generated module payload equivalence observed $module_equal/$module_total"
fi

# The generated artifact must contain no executable project-tree source calls.
if ! grep -Eq '^[[:space:]]*source[[:space:]]+' "$MONOLITH" &&
   ! grep -Eq '^[[:space:]]*\.[[:space:]]+["$/{A-Za-z_]' "$MONOLITH"; then
    ok 'generated artifact has no runtime source/dot-source dependency'
else
    bad 'generated artifact has no runtime source/dot-source dependency'
fi

# Dynamic final-function parity: compare every top-level Bash function declared
# by manifest runtime modules after final modular composition vs the generated
# artifact. The exclusion list contains only functions whose generated bodies
# intentionally differ because of approved monolith seam replacements.
FUNCTIONS=$TMP/functions
COMPARE=$TMP/functions-compare
: > "$FUNCTIONS"
while IFS='|' read -r kind order sha rel detail; do
    [[ $kind == MODULE ]] || continue
    { grep -E '^(function[[:space:]]+)?[A-Za-z_][A-Za-z0-9_]*[[:space:]]*(\(\))?[[:space:]]*\{' "$ROOT/$rel" || true; } |
        sed -E 's/^function[[:space:]]+//; s/[[:space:]]*\(\)[[:space:]]*\{.*$//; s/[[:space:]]+\{.*$//' >> "$FUNCTIONS"
done < "$MANIFEST"
sort -u "$FUNCTIONS" -o "$FUNCTIONS"
grep -Ev '^(mvc24gs_capture_settings|mvc24gb2_batch_valid|mvc24gc3_execute_once|mvc24gwg_policy_file|mvc24gc4_recovery_installed|mvc24gc4_source_preview)$' "$FUNCTIONS" > "$COMPARE"
mkdir -m 700 "$TMP/modular-functions" "$TMP/generated-functions"
ROOT="$ROOT" LIST="$COMPARE" OUT="$TMP/modular-functions" bash -c '
    set -e
    export MVC24E_CODE_ROOT="$ROOT/source"
    source "$ROOT/source/lib/combined-operational-public-composition.sh"
    source "$ROOT/source/lib/combined-controller-entry.sh"
    while IFS= read -r fn; do
        declare -F "$fn" >/dev/null || exit 3
        declare -f "$fn" > "$OUT/$fn"
    done < "$LIST"
' || bad 'modular final function set is loadable'
ROOT="$ROOT" MONOLITH="$MONOLITH" LIST="$COMPARE" OUT="$TMP/generated-functions" bash -c '
    set -e
    set -- --help
    source "$MONOLITH" >/dev/null
    while IFS= read -r fn; do
        declare -F "$fn" >/dev/null || exit 3
        declare -f "$fn" > "$OUT/$fn"
    done < "$LIST"
' || bad 'generated final function set is loadable'
function_total=$(wc -l < "$COMPARE")
function_equal=0
while IFS= read -r fn; do
    cmp -s -- "$TMP/modular-functions/$fn" "$TMP/generated-functions/$fn" && function_equal=$((function_equal+1))
done < "$COMPARE"
if (( function_total > 0 && function_equal == function_total )); then
    ok "all $function_total comparable runtime functions are byte-equivalent after final Bash definition resolution"
else
    bad "final function parity observed $function_equal/$function_total"
fi

# Explicitly verify every declared intentional override chain terminates at its
# audited final module owner. Module-payload parity above then proves the
# generated artifact has the same final definition owner/content.
cat > "$TMP/override-owners" <<'OWNERS'
ovpn_profile_hardening_readback_hook|combined-operational-ovpn-guarded-prepare.sh
ovpn_profile_hardening_guard_witness|combined-operational-ovpn-guarded-prepare.sh
ovpn_profile_hardening_saved_source_witness|combined-operational-ovpn-guarded-prepare.sh
ovpn_temporary_clone_guard_witness|combined-operational-ovpn-guarded-prepare.sh
ovpn_temporary_clone_saved_source_witness|combined-operational-ovpn-guarded-prepare.sh
ovpn_temporary_clone_postwrite_identity_hook|combined-operational-public-connect.sh
ovpn_temporary_clone_prewrite_intent_hook|combined-operational-public-connect.sh
mvc24gc13_admission_witness|combined-operational-openvpn-composition.sh
mvc24gc17_admission_witness|combined-operational-openvpn-composition.sh
mvc24gc19_admission_witness|combined-operational-openvpn-composition.sh
mvc24gc23t_admission_witness|combined-operational-openvpn-composition.sh
mvc24gc3_admission_witness|combined-operational-openvpn-composition.sh
mvc24gc5_admission_witness|combined-operational-openvpn-composition.sh
mvc24gc7_admission_witness|combined-operational-openvpn-composition.sh
mvc24gc9_admission_witness|combined-operational-openvpn-composition.sh
mvc24gco_enabled|combined-operational-public-disconnect.sh
mvc24gd4_authority_witness|combined-operational-public-disconnect.sh
mvc24gd4_post_openvpn_cleanup_witness|combined-operational-public-disconnect.sh
OWNERS
owner_ok=0
owner_total=0
while IFS='|' read -r fn expected_owner; do
    owner_total=$((owner_total+1))
    last_owner=
    while IFS='|' read -r kind order sha rel detail; do
        [[ $kind == MODULE ]] || continue
        if grep -Eq "^${fn}[[:space:]]*\\(\\)[[:space:]]*\\{" "$ROOT/$rel"; then
            last_owner=${rel##*/}
        fi
    done < "$MANIFEST"
    [[ $last_owner == "$expected_owner" ]] && owner_ok=$((owner_ok+1))
done < "$TMP/override-owners"
if (( owner_total > 0 && owner_ok == owner_total )); then
    ok "all $owner_total declared intentional override chains resolve to the audited final owner"
else
    bad "intentional override owners observed $owner_ok/$owner_total"
fi

# The artifact must remain usable for non-lifecycle commands when copied alone,
# with no sibling project tree.
mkdir -m 700 "$TMP/isolated" "$TMP/isolated/resources"
cp -- "$MONOLITH" "$TMP/isolated/mvc"
chmod 755 "$TMP/isolated/mvc"
isolated_help=$($TMP/isolated/mvc --help)
if [[ $($TMP/isolated/mvc version) == "$MVC_TEST_RELEASE_BANNER" ]] &&
   grep -Fq 'WireGuard-only split' <<<"$isolated_help" &&
   "$TMP/isolated/mvc" --monolith-resource-selftest "$TMP/isolated/resources" >/dev/null &&
   cmp -s -- "$TMP/isolated/resources/gvariant-settings-to-json.awk" "$ROOT/source/lib/combined-gvariant-settings-to-json.awk" &&
   cmp -s -- "$TMP/isolated/resources/preclone-quarantine.nft" "$ROOT/source/nftables/mvc-preclone-quarantine-offline.nft"; then
    ok 'isolated monolith needs no sibling lib/tools/nftables tree for metadata/help/embedded resources'
else
    bad 'isolated monolith needs no sibling lib/tools/nftables tree for metadata/help/embedded resources'
fi

printf 'RESULT: monolith structural equivalence %d/%d checks passed\n' "$PASS" "$((PASS+FAIL))"
(( FAIL == 0 ))
