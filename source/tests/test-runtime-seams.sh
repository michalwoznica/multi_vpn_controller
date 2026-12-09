#!/usr/bin/env bash
# Generated-monolith runtime seam behavior.
set -euo pipefail
umask 077
export LC_ALL=C

HERE=$(cd -- "${BASH_SOURCE[0]%/*}" && pwd -P)
ROOT=$(cd -- "$HERE/../.." && pwd -P)
BUILDER=$ROOT/source/build/build-mvc-monolith.sh
PROBE=$ROOT/source/tools/check-mvc-live-saved-ovpn-readonly.sh
PASS=0
FAIL=0
ok(){ printf 'PASS: %s\n' "$1"; PASS=$((PASS+1)); }
bad(){ printf 'FAIL: %s\n' "$1" >&2; FAIL=$((FAIL+1)); }

TMP=$(mktemp -d)
trap 'rm -rf -- "$TMP"' EXIT
mkdir -p "$TMP/build" "$TMP/isolated"
"$BUILDER" "$TMP/build/mvc" >/dev/null
cp -- "$TMP/build/mvc" "$TMP/isolated/mvc"
chmod 755 -- "$TMP/isolated/mvc"
A=$TMP/isolated/mvc

# Source the generated artifact only to inspect/test its definitions. Passing
# --help prevents the wrapper from attempting any lifecycle action.
set -- --help
# shellcheck disable=SC1090
source "$A" >/dev/null

# Runtime asset materialization is exact and private.
mvc24mon_runtime_assets_prepare
awk_asset=$(mvc24mon_runtime_asset_path gvariant-awk)
nft_asset=$(mvc24mon_runtime_asset_path b4-bootstrap-nft)
if cmp -s -- "$awk_asset" "$ROOT/source/lib/combined-gvariant-settings-to-json.awk" &&
   cmp -s -- "$nft_asset" "$ROOT/source/nftables/mvc-preclone-quarantine-offline.nft"; then
    ok 'runtime embedded assets are byte-identical to audited sources'
else
    bad 'runtime embedded assets are byte-identical to audited sources'
fi
if [[ $(stat -c '%a:%h' -- "$awk_asset") == 600:1 && $(stat -c '%a:%h' -- "$nft_asset") == 600:1 ]]; then
    ok 'runtime embedded assets are private single-link files'
else
    bad 'runtime embedded assets are private single-link files'
fi
asset_dir=$MVC24_MONOLITH_ASSET_DIR
mvc24mon_runtime_assets_cleanup
[[ ! -e $asset_dir && ! -L $asset_dir ]] && ok 'runtime embedded assets clean up without residue' || bad 'runtime embedded assets clean up without residue'

# Recovery identity is now source-tree independent: strict metadata + embedded SHA.
recovery=$TMP/emergency-recovery
cp -- "$ROOT/source/tools/recover-mvc-host-guard-local.sh" "$recovery"
chmod 700 -- "$recovery"
mvc24mon_recovery_file_identity "$recovery" "$MVC24_MONOLITH_EMERGENCY_RECOVERY_SHA256" && ok 'embedded emergency recovery SHA authenticates exact file' || bad 'embedded emergency recovery SHA authenticates exact file'
printf '\n# drift\n' >> "$recovery"
if ! mvc24mon_recovery_file_identity "$recovery" "$MVC24_MONOLITH_EMERGENCY_RECOVERY_SHA256"; then ok 'recovery identity rejects content drift'; else bad 'recovery identity rejects content drift'; fi
cp -- "$ROOT/source/tools/recover-mvc-host-guard-local.sh" "$recovery"
chmod 755 -- "$recovery"
if ! mvc24mon_recovery_file_identity "$recovery" "$MVC24_MONOLITH_EMERGENCY_RECOVERY_SHA256"; then ok 'recovery identity rejects wrong mode'; else bad 'recovery identity rejects wrong mode'; fi

# Preview-shape contract must exactly match the old external --preview-derivative
# structural validator. Source the old probe for its pure validator only.
# shellcheck disable=SC1090
source "$PROBE"
uuid=a1000001-0000-4000-8000-000000000001
fixture=$TMP/source.json
cat > "$fixture" <<JSON
{"type":"a{sa{sv}}","data":[{"connection":{"id":{"type":"s","data":"source"},"uuid":{"type":"s","data":"$uuid"},"type":{"type":"s","data":"vpn"},"autoconnect":{"type":"b","data":false},"timestamp":{"type":"t","data":0}},"vpn":{"service-type":{"type":"s","data":"org.freedesktop.NetworkManager.openvpn"},"data":{"type":"a{ss}","data":{"remote":"203.0.113.11:443","proto-tcp":"yes","remote-random":"no","connection-type":"password","password-flags":"1","ca":"/etc/ssl/test-ca.pem","tls-crypt":"/etc/ssl/test-tls-crypt.key"}}},"ipv4":{"dns-priority":{"type":"i","data":100}},"ipv6":{"dns-priority":{"type":"i","data":100}}}]}
JSON
chmod 600 "$fixture"
udp_fixture=$TMP/source-udp.json
jq 'del(.data[0].vpn.data.data["proto-tcp"])' "$fixture" > "$udp_fixture"
chmod 600 "$udp_fixture"
udp_preview=$TMP/source-udp-preview.json
: > "$udp_preview"
chmod 600 "$udp_preview"
if mvc24op_preview_build "$udp_fixture" 22222222-2222-4222-8222-222222222222 "$udp_preview" &&
   [[ ${MVC24OP_PREVIEW_PROTO:-} == udp ]] &&
   jq -e '.data[0].vpn.data.data | has("proto-tcp") | not' "$udp_preview" >/dev/null; then
    ok 'generic derivative layer normalizes absent proto-tcp as UDP without rewriting source representation'
else
    bad 'generic derivative layer normalizes absent proto-tcp as UDP without rewriting source representation'
fi
if mvc24spf_validate "$fixture" "$uuid" --preview-derivative && mvc24mon_openvpn_source_shape_valid "$fixture" "$uuid"; then
    ok 'internal preview structural admission matches external probe on accepted shape'
else
    bad 'internal preview structural admission matches external probe on accepted shape'
fi
badshape=$TMP/bad.json
jq '.data[0].vpn["service-type"].data="org.example.not-openvpn"' "$fixture" > "$badshape"; chmod 600 "$badshape"
old=0; new=0
mvc24spf_validate "$badshape" "$uuid" --preview-derivative >/dev/null 2>&1 || old=$?
mvc24mon_openvpn_source_shape_valid "$badshape" "$uuid" >/dev/null 2>&1 || new=$?
(( old != 0 && new != 0 )) && ok 'internal preview rejects same wrong-service shape as external probe' || bad 'internal preview rejects same wrong-service shape as external probe'
old=0; new=0
wrong_uuid=11111111-1111-4111-8111-111111111111
mvc24spf_validate "$fixture" "$wrong_uuid" --preview-derivative >/dev/null 2>&1 || old=$?
mvc24mon_openvpn_source_shape_valid "$fixture" "$wrong_uuid" >/dev/null 2>&1 || new=$?
(( old != 0 && new != 0 )) && ok 'internal preview rejects same UUID mismatch as external probe' || bad 'internal preview rejects same UUID mismatch as external probe'

# Mock only D-Bus transport/capture; keep the real candidate planner and preview
# builder so the internal helper must satisfy the same derivative semantics.
preview_case() (
    set -euo pipefail
    local mode=$1 fixture_source=${2:-$fixture} owner_call=0 counter=$TMP/preview-object-counter
    printf '0\n' > "$counter"
    gdbus() { return 0; }
    mvc24g_call_readonly() {
        local n
        n=$(<"$counter")
        n=$((n+1))
        printf '%s\n' "$n" > "$counter"
        if [[ $mode == object-drift && $n == 2 ]]; then
            printf 'o "/org/freedesktop/NetworkManager/Settings/43"\n'
        else
            printf 'o "/org/freedesktop/NetworkManager/Settings/42"\n'
        fi
    }
    mvc24g_get_property() {
        if [[ $mode == unsaved ]]; then printf 'b true\n'; else printf 'b false\n'; fi
    }
    mvc24gs_capture_settings() {
        local out=$2
        cp -- "$fixture_source" "$out"
        if [[ $mode == snapshot-drift && ${out##*/} == second.json ]]; then
            jq '.data[0].connection.id.data="changed"' "$fixture_source" > "$out.tmp"
            mv -- "$out.tmp" "$out"
            chmod 600 "$out"
        fi
    }
    mvc24op_session_nm_identity() {
        owner_call=$((owner_call+1))
        if [[ $mode == owner-drift && $owner_call -ge 3 ]]; then
            MVC24OP_SESSION_NM_IDENTITY=':1.99|999|0'
        else
            MVC24OP_SESSION_NM_IDENTITY=':1.7|1025|0'
        fi
    }
    if [[ $mode == preview-reject ]]; then
        mvc24op_preview_build() { return 1; }
    fi
    mvc24mon_openvpn_source_preview "$uuid"
)
preview_case happy && ok 'internal preview accepts stable saved OpenVPN source and real derivative projection' || bad 'internal preview accepts stable saved OpenVPN source and real derivative projection'
if preview_case happy "$udp_fixture"; then ok 'operational preflight accepts authenticated UDP after firewall transport support'; else bad 'operational preflight accepts authenticated UDP after firewall transport support'; fi
if ! preview_case unsaved; then ok 'internal preview rejects Unsaved=true'; else bad 'internal preview rejects Unsaved=true'; fi
if ! preview_case object-drift; then ok 'internal preview rejects object-path drift'; else bad 'internal preview rejects object-path drift'; fi
if ! preview_case snapshot-drift; then ok 'internal preview rejects GetSettings snapshot drift'; else bad 'internal preview rejects GetSettings snapshot drift'; fi
if ! preview_case owner-drift; then ok 'internal preview rejects NetworkManager owner drift'; else bad 'internal preview rejects NetworkManager owner drift'; fi
if ! preview_case preview-reject; then ok 'internal preview rejects unsupported derivative projection'; else bad 'internal preview rejects unsupported derivative projection'; fi

# Fresh-process initialization must prepare usable embedded assets without a
# sibling project tree and leave no residue after cleanup.
mvc24pub_process_initialize
process_awk=$(mvc24mon_runtime_asset_path gvariant-awk)
process_nft=$(mvc24mon_runtime_asset_path b4-bootstrap-nft)
if [[ -f $process_awk && -f $process_nft ]]; then
    ok 'fresh-process initialization prepares embedded runtime assets'
else
    bad 'fresh-process initialization prepares embedded runtime assets'
fi
asset_dir=$MVC24_MONOLITH_ASSET_DIR
mvc24mon_runtime_assets_cleanup
[[ ! -e $asset_dir ]] && ok 'process-initialization asset directory is cleanly removable' || bad 'process-initialization asset directory is cleanly removable'

printf 'RESULT: generated monolith runtime seams %d/%d checks passed\n' "$PASS" "$((PASS+FAIL))"
(( FAIL == 0 ))
