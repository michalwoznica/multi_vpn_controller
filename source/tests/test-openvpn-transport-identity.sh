#!/usr/bin/env bash
# OpenVPN transport identity regression: normalize NetworkManager proto-tcp
# without enabling UDP in the protected firewall lifecycle yet.
set -euo pipefail
umask 077
export LC_ALL=C

HERE=$(cd -- "${BASH_SOURCE[0]%/*}" && pwd -P)
ROOT=$(cd -- "$HERE/../.." && pwd -P)
PASS=0
FAIL=0
ok(){ printf 'PASS: %s\n' "$1"; PASS=$((PASS+1)); }
bad(){ printf 'FAIL: %s\n' "$1" >&2; FAIL=$((FAIL+1)); }

# shellcheck source=../lib/dual-session.sh
source "$ROOT/source/lib/dual-session.sh"
# shellcheck source=../lib/combined-routing-guard.sh
source "$ROOT/source/lib/combined-routing-guard.sh"
# shellcheck source=../lib/combined-operational-ovpn-remote-candidate-plan.sh
source "$ROOT/source/lib/combined-operational-ovpn-remote-candidate-plan.sh"
# shellcheck source=../lib/combined-operational-ovpn-derivative-preview.sh
source "$ROOT/source/lib/combined-operational-ovpn-derivative-preview.sh"
# shellcheck source=../lib/combined-operational-c2-identity-binding.sh
source "$ROOT/source/lib/combined-operational-c2-identity-binding.sh"
# shellcheck source=../lib/combined-operational-c4-local-admission.sh
source "$ROOT/source/lib/combined-operational-c4-local-admission.sh"

TMP=$(mktemp -d)
trap 'rm -rf -- "$TMP"' EXIT
uuid=10000000-0000-4000-8000-000000000001
new_uuid=20000000-0000-4000-8000-000000000002

make_fixture() {
    local out=$1 proto_mode=$2
    cat > "$out" <<JSON
{"type":"a{sa{sv}}","data":[{"connection":{"id":{"type":"s","data":"source"},"uuid":{"type":"s","data":"$uuid"},"type":{"type":"s","data":"vpn"},"autoconnect":{"type":"b","data":false},"timestamp":{"type":"t","data":0}},"vpn":{"service-type":{"type":"s","data":"org.freedesktop.NetworkManager.openvpn"},"data":{"type":"a{ss}","data":{"remote":"203.0.113.11:443, 203.0.113.12:443","remote-random":"yes","connection-type":"password","password-flags":"1","ca":"/etc/ssl/test-ca.pem","tls-crypt":"/etc/ssl/test-tls-crypt.key"}}},"ipv4":{"dns-priority":{"type":"i","data":100}},"ipv6":{"dns-priority":{"type":"i","data":100}}}]}
JSON
    case $proto_mode in
        tcp) jq '.data[0].vpn.data.data["proto-tcp"]="yes"' "$out" > "$out.tmp" ;;
        udp-no) jq '.data[0].vpn.data.data["proto-tcp"]="no"' "$out" > "$out.tmp" ;;
        udp-absent) cp -- "$out" "$out.tmp" ;;
        invalid) jq '.data[0].vpn.data.data["proto-tcp"]="maybe"' "$out" > "$out.tmp" ;;
        *) return 1 ;;
    esac
    mv -- "$out.tmp" "$out"
    chmod 600 "$out"
}

make_fixture "$TMP/tcp.json" tcp
make_fixture "$TMP/udp-no.json" udp-no
make_fixture "$TMP/udp-absent.json" udp-absent
make_fixture "$TMP/invalid.json" invalid

if mvc24op_candidate_plan "$TMP/tcp.json" 1 &&
   [[ $MVC24OP_CANDIDATE_PROTO == tcp && $MVC24OP_CANDIDATE_COUNT == 2 &&
      $MVC24OP_CANDIDATE_ENDPOINT == 203.0.113.11:443 ]]; then
    ok 'candidate planner normalizes proto-tcp=yes to TCP'
else
    bad 'candidate planner normalizes proto-tcp=yes to TCP'
fi

if mvc24op_candidate_plan "$TMP/udp-no.json" 1 &&
   [[ $MVC24OP_CANDIDATE_PROTO == udp && $MVC24OP_CANDIDATE_COUNT == 2 ]]; then
    ok 'candidate planner normalizes proto-tcp=no to UDP'
else
    bad 'candidate planner normalizes proto-tcp=no to UDP'
fi

if mvc24op_candidate_plan "$TMP/udp-absent.json" 2 &&
   [[ $MVC24OP_CANDIDATE_PROTO == udp && $MVC24OP_CANDIDATE_ENDPOINT == 203.0.113.12:443 ]]; then
    ok 'candidate planner normalizes absent proto-tcp to NetworkManager UDP default'
else
    bad 'candidate planner normalizes absent proto-tcp to NetworkManager UDP default'
fi

if ! mvc24op_candidate_plan "$TMP/invalid.json" 1; then
    ok 'candidate planner rejects unsupported proto-tcp values'
else
    bad 'candidate planner rejects unsupported proto-tcp values'
fi

many_remote=$(printf '198.51.100.%d:1194,' {1..17})
many_remote=${many_remote%,}
jq --arg remote "$many_remote" '.data[0].vpn.data.data.remote=$remote' "$TMP/udp-absent.json" > "$TMP/udp-many.json"
chmod 600 "$TMP/udp-many.json"
if mvc24op_candidate_plan "$TMP/udp-many.json" 17 &&
   [[ $MVC24OP_CANDIDATE_PROTO == udp && $MVC24OP_CANDIDATE_COUNT == 17 &&
      $MVC24OP_CANDIDATE_ENDPOINT == 198.51.100.17:1194 ]]; then
    ok 'UDP identity supports more than sixteen canonical explicit-port remotes'
else
    bad 'UDP identity supports more than sixteen canonical explicit-port remotes'
fi

for mode in tcp udp-no udp-absent; do
    preview="$TMP/$mode-preview.json"
    : > "$preview"
    chmod 600 "$preview"
    if mvc24op_preview_build "$TMP/$mode.json" "$new_uuid" "$preview"; then
        case $mode in
            tcp) expected=tcp ;;
            *) expected=udp ;;
        esac
        if [[ $MVC24OP_PREVIEW_PROTO == "$expected" ]] &&
           [[ $(jq -r '.data[0].vpn.data.data.remote' "$preview") == 203.0.113.11:443 ]] &&
           [[ $(jq -r '.data[0].vpn.data.data["remote-random"]' "$preview") == no ]]; then
            ok "derivative preview preserves normalized $expected transport identity ($mode)"
        else
            bad "derivative preview preserves normalized $expected transport identity ($mode)"
        fi
    else
        bad "derivative preview builds supported transport identity ($mode)"
    fi
done

if ! jq -e '.data[0].vpn.data.data | has("proto-tcp") | not' "$TMP/udp-absent-preview.json" >/dev/null; then
    bad 'UDP derivative preserves absent proto-tcp representation'
else
    ok 'UDP derivative preserves absent proto-tcp representation'
fi
if jq -e '.data[0].vpn.data.data["proto-tcp"] == "no"' "$TMP/udp-no-preview.json" >/dev/null; then
    ok 'UDP derivative preserves explicit proto-tcp=no representation'
else
    bad 'UDP derivative preserves explicit proto-tcp=no representation'
fi

cp -- "$TMP/udp-absent-preview.json" "$TMP/cross-transport.json"
jq '.data[0].vpn.data.data["proto-tcp"]="yes"' "$TMP/cross-transport.json" > "$TMP/cross-transport.tmp"
mv -- "$TMP/cross-transport.tmp" "$TMP/cross-transport.json"
chmod 600 "$TMP/cross-transport.json"
if ! mvc24op_preview_verify "$TMP/udp-absent.json" "$TMP/cross-transport.json" "$new_uuid" 203.0.113.11:443; then
    ok 'derivative verifier rejects UDP-to-TCP transport drift'
else
    bad 'derivative verifier rejects UDP-to-TCP transport drift'
fi

if mvc24gc2_derivative_format "$TMP/tcp-preview.json" "$new_uuid"; then
    ok 'prepared derivative identity accepts exact TCP transport'
else
    bad 'prepared derivative identity accepts exact TCP transport'
fi
if mvc24gc2_derivative_format "$TMP/udp-absent-preview.json" "$new_uuid"; then
    ok 'prepared derivative identity accepts exact UDP transport'
else
    bad 'prepared derivative identity accepts exact UDP transport'
fi

if declare -f mvc24gc4_source_preview | grep -Fq -- '--preview-operational'; then
    ok 'modular C4 admission uses the operational transport preview path'
else
    bad 'modular C4 admission uses the operational transport preview path'
fi

printf 'RESULT: OpenVPN transport identity %d/%d checks passed\n' "$PASS" "$((PASS+FAIL))"
(( FAIL == 0 ))
