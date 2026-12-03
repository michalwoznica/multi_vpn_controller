#!/usr/bin/env bash
set -euo pipefail
export LC_ALL=C
HERE=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)
SOURCE=$(cd -- "$HERE/.." && pwd -P)
TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT

PASS=0 FAIL=0
ok(){ printf 'PASS: %s\n' "$1"; PASS=$((PASS+1)); }
bad(){ printf 'FAIL: %s\n' "$1"; FAIL=$((FAIL+1)); }

# shellcheck disable=SC1090
source "$SOURCE/lib/combined-operational-c1-bootstrap-transition.sh"
# shellcheck disable=SC1090
source "$SOURCE/lib/combined-operational-c3-held-lifecycle.sh"
# shellcheck disable=SC1090
source "$SOURCE/lib/combined-operational-c11-tunnel-egress-candidate.sh"
# shellcheck disable=SC1090
source "$SOURCE/lib/combined-operational-c19-protected-openvpn-stop.sh"
# shellcheck disable=SC1090
source "$SOURCE/lib/combined-operational-d3-wireguard-parallel-plan.sh"
# shellcheck disable=SC1090
source "$SOURCE/lib/combined-operational-d4-wireguard-parallel-live.sh"

mvc24gb1_valid_ifname(){ [[ $1 == test0 ]]; }
wg23_validate_ipv4(){ return 0; }
mvc24gd2_disjoint_ipv4_prefixes(){ return 0; }
mvc24gd3_endpoint_not_captured(){ return 0; }
mvc24gd3_private_ipv4_prefix(){ return 0; }
mvc24c_cidr_contains(){ return 1; }
mvc24gd3_valid_temp_ifname(){ return 0; }
mvc24gb2_derive_iface(){ printf '%s\n' test0; }

new_private_file(){
    local f=$1
    : > "$f"
    chmod 600 "$f"
}

c1_json(){
    local proto=$1 out=$2
    jq -n --arg proto "$proto" '
      def m($l;$r): {match:{op:"==",left:$l,right:$r}};
      def meta($k): {meta:{key:$k}};
      def pay($p;$f): {payload:{protocol:$p,field:$f}};
      {nftables:[
        {table:{family:"inet",name:"mvc_preclone_quarantine"}},
        {table:{family:"bridge",name:"mvc_preclone_bridge"}},
        {table:{family:"netdev",name:"mvc_preclone_underlay"}},
        {chain:{family:"inet",table:"mvc_preclone_quarantine",name:"output_deny",hook:"output",prio:-310,policy:"drop"}},
        {chain:{family:"inet",table:"mvc_preclone_quarantine",name:"forward_deny",hook:"forward",prio:-310,policy:"drop"}},
        {chain:{family:"bridge",table:"mvc_preclone_bridge",name:"forward_deny",hook:"forward",prio:-310,policy:"drop"}},
        {chain:{family:"netdev",table:"mvc_preclone_underlay",name:"lowerdev_deny",hook:"egress",dev:"test0",prio:-310,policy:"drop"}},
        {rule:{family:"inet",table:"mvc_preclone_quarantine",chain:"output_deny",expr:[m(meta("oifname");"lo"),{accept:null}]}},
        {rule:{family:"inet",table:"mvc_preclone_quarantine",chain:"output_deny",expr:[m(meta("oifname");"test0"),m(pay("udp";"sport");68),m(pay("udp";"dport");67),{accept:null}]}},
        {rule:{family:"inet",table:"mvc_preclone_quarantine",chain:"output_deny",expr:[m(meta("oifname");"test0"),m(pay("ip";"saddr");"192.0.2.10"),m(pay("ip";"daddr");"198.51.100.20"),m(pay($proto;"dport");443),{accept:null}]}},
        {rule:{family:"netdev",table:"mvc_preclone_underlay",chain:"lowerdev_deny",expr:[m(pay("ether";"type");"arp"),{accept:null}]}},
        {rule:{family:"netdev",table:"mvc_preclone_underlay",chain:"lowerdev_deny",expr:[m(pay("udp";"sport");68),m(pay("udp";"dport");67),{accept:null}]}},
        {rule:{family:"netdev",table:"mvc_preclone_underlay",chain:"lowerdev_deny",expr:[m(pay("ip";"saddr");"192.0.2.10"),m(pay("ip";"daddr");"198.51.100.20"),m(pay($proto;"dport");443),{accept:null}]}}
      ]}' > "$out"
}

for proto in tcp udp; do
    other=tcp; [[ $proto == tcp ]] && other=udp

    c1=$TMP/c1-$proto.nft; new_private_file "$c1"
    if mvc24gc1_write_batch test0 192.0.2.10 198.51.100.20 443 "$proto" "$c1" &&
       grep -Fq "ip daddr 198.51.100.20 $proto dport 443 accept" "$c1" &&
       ! grep -Fq "ip daddr 198.51.100.20 $other dport 443 accept" "$c1"; then
        ok "C1 bootstrap renders exact $proto OpenVPN endpoint transport"
    else bad "C1 bootstrap renders exact $proto OpenVPN endpoint transport"; fi

    if mvc24gc1_batch_valid test0 192.0.2.10 198.51.100.20 443 "$proto" "$c1" &&
       ! mvc24gc1_batch_valid test0 192.0.2.10 198.51.100.20 443 "$other" "$c1"; then
        ok "C1 batch identity binds endpoint transport ($proto)"
    else bad "C1 batch identity binds endpoint transport ($proto)"; fi

    c1j=$TMP/c1-$proto.json; c1_json "$proto" "$c1j"
    if mvc24gc1_postshape_observation "$c1j" test0 192.0.2.10 198.51.100.20 443 "$proto" &&
       ! mvc24gc1_postshape_observation "$c1j" test0 192.0.2.10 198.51.100.20 443 "$other"; then
        ok "C1 kernel-shape verifier binds endpoint transport ($proto)"
    else bad "C1 kernel-shape verifier binds endpoint transport ($proto)"; fi

    c11=$TMP/c11-$proto.nft; new_private_file "$c11"
    if mvc24gc11_write_candidate test0 192.0.2.10 198.51.100.20 443 "$proto" tun-vpnks 10.8.0.2 "$c11" &&
       grep -Fq "ip daddr 198.51.100.20 $proto dport 443 accept" "$c11" &&
       ! grep -Fq "ip daddr 198.51.100.20 $other dport 443 accept" "$c11"; then
        ok "protected OpenVPN tunnel guard retains exact $proto endpoint transport"
    else bad "protected OpenVPN tunnel guard retains exact $proto endpoint transport"; fi

    c19=$TMP/c19-$proto.nft; new_private_file "$c19"
    if mvc24gc19_write_c1_handback test0 192.0.2.10 198.51.100.20 443 "$proto" "$c19" &&
       grep -Fq "ip daddr 198.51.100.20 $proto dport 443 accept" "$c19" &&
       ! grep -Fq "ip daddr 198.51.100.20 $other dport 443 accept" "$c19"; then
        ok "OpenVPN shutdown handback retains exact $proto endpoint transport"
    else bad "OpenVPN shutdown handback retains exact $proto endpoint transport"; fi

    d3=$TMP/d3-$proto.nft; new_private_file "$d3"
    if mvc24gd3_write_parallel_guard_candidate test0 192.0.2.10 198.51.100.20 443 "$proto" \
         tun-vpnks 10.8.0.2 vpnks-wg 192.0.2.7 203.0.113.30 51820 "$d3" 10.0.0.0/24 &&
       grep -Fq "ip daddr 198.51.100.20 $proto dport 443 accept" "$d3"; then
        ok "combined preview guard carries $proto OpenVPN transport alongside UDP WireGuard"
    else bad "combined preview guard carries $proto OpenVPN transport alongside UDP WireGuard"; fi

    d4=$TMP/d4-$proto.nft; new_private_file "$d4"
    if mvc24gd4_write_parallel_guard_candidate test0 192.0.2.10 198.51.100.20 443 "$proto" \
         tun-vpnks 10.8.0.2 vpnks-wg 192.0.2.7 203.0.113.30 51820 "$d4" 10.0.0.0/24 &&
       grep -Fq "ip daddr 198.51.100.20 $proto dport 443 accept" "$d4" &&
       grep -Fq 'ip daddr 203.0.113.30 udp dport 51820 accept' "$d4"; then
        ok "live combined guard keeps OpenVPN $proto and WireGuard UDP transports distinct"
    else bad "live combined guard keeps OpenVPN $proto and WireGuard UDP transports distinct"; fi

    restore=$TMP/restore-$proto.nft; new_private_file "$restore"
    if mvc24gd4_write_openvpn_restore_candidate test0 192.0.2.10 198.51.100.20 443 "$proto" \
         tun-vpnks 10.8.0.2 "$restore" &&
       grep -Fq "ip daddr 198.51.100.20 $proto dport 443 accept" "$restore" &&
       ! grep -Fq 'ip daddr 203.0.113.30 udp dport 51820 accept' "$restore"; then
        ok "combined WireGuard teardown restores pure OpenVPN $proto guard"
    else bad "combined WireGuard teardown restores pure OpenVPN $proto guard"; fi

done

# Persisted C1 evidence is the restart/recovery authority for transport.
for proto in tcp udp; do
    dir=$TMP/journal-$proto; mkdir "$dir"
    printf 'prepare\n' > "$dir/prepare-intent"
    printf 'commit\n' > "$dir/commit-attempt"
    new_private_file "$dir/transition.nft"
    mvc24gc1_write_batch test0 192.0.2.10 198.51.100.20 443 "$proto" "$dir/transition.nft"
    boot=$(cat /proc/sys/kernel/random/boot_id)
    printf '%s\n' mvc-c1-transition-attempt-v1 state=attempted-once "boot=$boot" \
      "prepare=$(sha256sum "$dir/prepare-intent" | cut -d' ' -f1)" \
      "commit=$(sha256sum "$dir/commit-attempt" | cut -d' ' -f1)" \
      "batch=$(sha256sum "$dir/transition.nft" | cut -d' ' -f1)" > "$dir/transition-attempt"
    MVC24GC3_PROTO=
    if mvc24gc3_transition_payload_valid "$dir" && [[ $MVC24GC3_PROTO == "$proto" ]]; then
        ok "persisted bootstrap journal reconstructs authenticated $proto transport"
    else bad "persisted bootstrap journal reconstructs authenticated $proto transport"; fi
done

# One-sided transport tamper must fail even when the journal hash is refreshed.
tamper=$TMP/tamper; cp -a "$TMP/journal-tcp" "$tamper"
sed -i '4s/ tcp dport / udp dport /' "$tamper/transition.nft"
printf '%s\n' mvc-c1-transition-attempt-v1 state=attempted-once "boot=$(cat /proc/sys/kernel/random/boot_id)" \
  "prepare=$(sha256sum "$tamper/prepare-intent" | cut -d' ' -f1)" \
  "commit=$(sha256sum "$tamper/commit-attempt" | cut -d' ' -f1)" \
  "batch=$(sha256sum "$tamper/transition.nft" | cut -d' ' -f1)" > "$tamper/transition-attempt"
if ! mvc24gc3_transition_payload_valid "$tamper"; then
    ok 'persisted transport parser rejects cross-chain TCP/UDP inconsistency'
else bad 'persisted transport parser rejects cross-chain TCP/UDP inconsistency'; fi

printf 'RESULT: OpenVPN transport firewall lifecycle %d/%d checks passed\n' "$PASS" "$((PASS+FAIL))"
(( FAIL == 0 ))
