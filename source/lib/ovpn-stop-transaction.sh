#!/usr/bin/env bash
# Durable OpenVPN stop transaction under the retained endpoint-pinned bootstrap guard.
# The local admission seam is deny-by-default; the OpenVPN composition authorizes
# this transaction only while stopping an authenticated protected session.
# It hands protected tunnel OUTPUT back to the endpoint guard, records intent
# before mutation, requests NetworkManager disconnect once, and proves stopped
# post-state by bounded read-only observation.
# It deliberately does not release the owned guard, delete the temporary clone,
# archive journals, or close the controller lock; session finalization owns those.

mvc24gc19_reset() {
    MVC24GC19_ATTEMPTED=no
    MVC24GC19_STAGE=unverified
    MVC24GC19_AUTHORITY=none
    MVC24GC19_NM_STOP_EXIT_STATUS=unattempted
    MVC24GC19_POST_STOP_OBSERVATION=unverified
}
mvc24gc19_admission_witness() { return 1; }
mvc24gc19_authorize_public_stop() { return 1; }
mvc24gc19_authorize_disarm() { return 1; }
mvc24gc19_authorize_cleanup() { return 1; }
mvc24gc19_authorize_retry() { return 1; }
mvc24gc19_authorize_traffic() { return 1; }
mvc24gc19_authorize_secret_export() { return 1; }
mvc24gc19_runtime() { printf '%s\n' /run/mvc-disconnect; }

# Change only host OUTPUT, restoring the exact endpoint-pinned bootstrap guard:
# loopback, narrow DHCPv4 client continuity, and the pinned OpenVPN transport
# endpoint. The inet FORWARD, bridge FORWARD and underlay netdev tables remain
# untouched.
mvc24gc19_write_c1_handback() {
    (( $# == 6 )) || return 1
    local iface=$1 source=$2 remote=$3 port=$4 proto=$5 out=$6
    mvc24gc1_parameters "$iface" "$source" "$remote" "$port" "$proto" || return 1
    [[ -f $out && ! -L $out && -O $out && ! -s $out &&
       $(stat -c '%a:%h' -- "$out") == 600:1 ]] || return 1
    {
        printf '%s\n' 'flush chain inet mvc_preclone_quarantine output_deny'
        printf '%s\n' 'add rule inet mvc_preclone_quarantine output_deny oifname "lo" accept'
        printf 'add rule inet mvc_preclone_quarantine output_deny oifname "%s" ip protocol udp udp sport 68 udp dport 67 accept\n' "$iface"
        printf 'add rule inet mvc_preclone_quarantine output_deny oifname "%s" ip saddr %s ip daddr %s %s dport %s accept\n' \
            "$iface" "$source" "$remote" "$proto" "$port"
    } > "$out"
}

# Accept only the original same-boot session bound by the durable output-transition,
# activation and bootstrap-transition records, with exact pre/post firewall states
# and unchanged foreign nftables policy.
mvc24gc19_kernel_witness() {
    (( $# == 3 )) || return 1
    local state=$1 first=$2 second=$3 pre before after
    [[ -f $first && -f $second && ! -L $first && ! -L $second ]] || return 1
    cmp -s -- "$first" "$second" || return 1
    mvc24gb2_root_scope && mvc24gb2_lock_valid &&
        mvc24gc3_transition_records_valid && mvc24gc13_intent_valid || return 1
    case "$state" in
        c11)
            mvc24gc11_postshape_observation "$first" "$MVC24GC3_IFACE" "$MVC24GC3_SOURCE" \
                "$MVC24GC3_REMOTE" "$MVC24GC3_PORT" "$MVC24GC3_PROTO" "$MVC24GC11_TUNNEL" "$MVC24GC11_TUNNEL_SOURCE" &&
            mvc24gc11_postshape_observation "$second" "$MVC24GC3_IFACE" "$MVC24GC3_SOURCE" \
                "$MVC24GC3_REMOTE" "$MVC24GC3_PORT" "$MVC24GC3_PROTO" "$MVC24GC11_TUNNEL" "$MVC24GC11_TUNNEL_SOURCE" || return 1
            ;;
        c1)
            mvc24gc1_postshape_observation "$first" "$MVC24GC3_IFACE" "$MVC24GC3_SOURCE" \
                "$MVC24GC3_REMOTE" "$MVC24GC3_PORT" "$MVC24GC3_PROTO" &&
            mvc24gc1_postshape_observation "$second" "$MVC24GC3_IFACE" "$MVC24GC3_SOURCE" \
                "$MVC24GC3_REMOTE" "$MVC24GC3_PORT" "$MVC24GC3_PROTO" || return 1
            ;;
        *) return 1 ;;
    esac
    pre=$(mvc24gb2_runtime) || return 1
    [[ $pre == /run/mvc-controller ]] || return 1
    before=$(mvc24gb2_foreign_projection "$pre/prestate.json") || return 1
    after=$(mvc24gb2_foreign_projection "$first") || return 1
    [[ $before == "$after" ]] && mvc24gb2_lock_valid
}

mvc24gc19_intent_valid() {
    (( $# == 0 )) || return 1
    local dir first
    dir=$(mvc24gc19_runtime) || return 1
    [[ $dir == /run/mvc-disconnect && -d $dir && ! -L $dir &&
       $(stat -c '%u:%a:%h' -- "$dir") == 0:700:2 ]] || return 1
    [[ -f $dir/attempt && ! -L $dir/attempt &&
       $(stat -c '%u:%a:%h' -- "$dir/attempt") == 0:400:1 ]] || return 1
    first=$(sed -n '1p' -- "$dir/attempt") || return 1
    case $first in
      mvc-c19-openvpn-stop-v1) mvc24gc19_normal_intent_valid ;;
      mvc-c24a-openvpn-absent-stop-v1) mvc24gc19_absent_intent_valid ;;
      *) return 1 ;;
    esac
}

mvc24gc19_normal_intent_valid() {
    (( $# == 0 )) || return 1
    local dir boot userns netns mntns c13 c1
    local -a records=() entries=()
    dir=$(mvc24gc19_runtime) || return 1
    [[ $dir == /run/mvc-disconnect && -d $dir && ! -L $dir &&
       $(stat -c '%u:%a:%h' -- "$dir") == 0:700:2 ]] || return 1
    mapfile -d '' -t entries < <(find "$dir" -mindepth 1 -maxdepth 1 -print0) || return 1
    (( ${#entries[@]} == 1 )) && [[ ${entries[0]} == "$dir/attempt" ]] || return 1
    [[ -f $dir/attempt && ! -L $dir/attempt &&
       $(stat -c '%u:%a:%h' -- "$dir/attempt") == 0:400:1 ]] || return 1
    mapfile -t records < "$dir/attempt" || return 1
    (( ${#records[@]} == 11 )) || return 1
    boot=$(cat /proc/sys/kernel/random/boot_id) || return 1
    userns=$(readlink /proc/self/ns/user) || return 1
    netns=$(readlink /proc/self/ns/net) || return 1
    mntns=$(readlink /proc/self/ns/mnt) || return 1
    c13=$(mvc24gc13_hash_file /run/mvc-output-transition/attempt) || return 1
    c1=$(mvc24gc13_hash_file /run/mvc-controller/transition-attempt) || return 1
    [[ ${records[0]} == mvc-c19-openvpn-stop-v1 &&
       ${records[1]} == state=handback-commit-attempted-outcome-uncertain &&
       ${records[2]} == "boot=$boot" &&
       ${records[3]} == "userns=$userns" &&
       ${records[4]} == "netns=$netns" &&
       ${records[5]} == "mntns=$mntns" &&
       ${records[6]} == "c13=$c13" &&
       ${records[7]} == "c1=$c1" &&
       ${records[8]} == handback_sha=* &&
       ${records[9]} == "clone=${MVC24GC7_CLONE_UUID:-}" &&
       ${records[10]} == "nm_owner=${MVC24GC7_NM_OWNER:-}" ]] || return 1
    mvc24gc13_sha_valid "${records[8]#handback_sha=}" &&
      nm_connection_uuid_valid "${MVC24GC7_CLONE_UUID:-}" &&
      mvc24gc7_nm_owner_valid "${MVC24GC7_NM_OWNER:-}"
}

# Already-absent OpenVPN path: a published owned session may lose OpenVPN
# independently (for example when NetworkManager terminates the temporary VPN
# after an underlay change). This intent does not claim that this transaction
# stopped OpenVPN. It records authenticated same-boot public ownership, observed
# OpenVPN absence, and only the protected-OUTPUT -> endpoint-guard handback.
# Session finalization may then use the same prerequisites: no active VPN, exact
# endpoint guard, unchanged foreign policy, exact owned clone identity and the
# original controller lock.
mvc24gc19_absent_intent_valid() {
    (( $# == 0 )) || return 1
    local dir boot userns netns mntns c13 c1 marker_kind marker_path marker_sha current_marker_sha
    local -a records=() entries=()
    dir=$(mvc24gc19_runtime) || return 1
    [[ $dir == /run/mvc-disconnect && -d $dir && ! -L $dir &&
       $(stat -c '%u:%a:%h' -- "$dir") == 0:700:2 ]] || return 1
    mapfile -d '' -t entries < <(find "$dir" -mindepth 1 -maxdepth 1 -print0) || return 1
    (( ${#entries[@]} == 1 )) && [[ ${entries[0]} == "$dir/attempt" ]] || return 1
    mapfile -t records < "$dir/attempt" || return 1
    (( ${#records[@]} == 13 )) || return 1
    boot=$(cat /proc/sys/kernel/random/boot_id) || return 1
    userns=$(readlink /proc/self/ns/user) || return 1
    netns=$(readlink /proc/self/ns/net) || return 1
    mntns=$(readlink /proc/self/ns/mnt) || return 1
    c13=$(mvc24gc13_hash_file /run/mvc-output-transition/attempt) || return 1
    c1=$(mvc24gc13_hash_file /run/mvc-controller/transition-attempt) || return 1
    marker_kind=${records[11]#marker=}
    case $marker_kind in active|transaction) ;; *) return 1 ;; esac
    marker_path=/run/mvc-public-session/$marker_kind
    [[ -f $marker_path && ! -L $marker_path &&
       $(stat -c '%u:%a:%h' -- "$marker_path") == 0:400:1 ]] || return 1
    marker_sha=${records[12]#marker_sha=}
    mvc24gc13_sha_valid "$marker_sha" || return 1
    current_marker_sha=$(mvc24gc13_hash_file "$marker_path") || return 1
    [[ ${records[0]} == mvc-c24a-openvpn-absent-stop-v1 &&
       ${records[1]} == state=c11-handback-attempted-openvpn-already-absent &&
       ${records[2]} == "boot=$boot" &&
       ${records[3]} == "userns=$userns" &&
       ${records[4]} == "netns=$netns" &&
       ${records[5]} == "mntns=$mntns" &&
       ${records[6]} == "c13=$c13" &&
       ${records[7]} == "c1=$c1" &&
       ${records[8]} == handback_sha=* &&
       ${records[9]} == "clone=${MVC24GC7_CLONE_UUID:-}" &&
       ${records[10]} == "nm_owner=${MVC24GC7_NM_OWNER:-}" &&
       ${records[11]} == "marker=$marker_kind" &&
       $current_marker_sha == "$marker_sha" ]] || return 1
    mvc24gc13_sha_valid "${records[8]#handback_sha=}" &&
      nm_connection_uuid_valid "${MVC24GC7_CLONE_UUID:-}" &&
      mvc24gc7_nm_owner_valid "${MVC24GC7_NM_OWNER:-}"
}

mvc24gc19_publish_intent() {
    (( $# == 1 )) || return 1
    local batch=$1 dir tmp boot userns netns mntns c13 c1 digest
    mvc24gb2_root_scope && mvc24gb2_lock_valid &&
        mvc24gc3_transition_records_valid && mvc24gc13_intent_valid || return 1
    [[ $(stat -f -c %T /run) == tmpfs && -f $batch && ! -L $batch && -O $batch &&
       $(stat -c '%a:%h' -- "$batch") == 600:1 ]] || return 1
    dir=$(mvc24gc19_runtime) || return 1
    [[ $dir == /run/mvc-disconnect && ! -e $dir && ! -L $dir ]] || return 1
    boot=$(cat /proc/sys/kernel/random/boot_id) || return 1
    userns=$(readlink /proc/self/ns/user) || return 1
    netns=$(readlink /proc/self/ns/net) || return 1
    mntns=$(readlink /proc/self/ns/mnt) || return 1
    c13=$(mvc24gc13_hash_file /run/mvc-output-transition/attempt) || return 1
    c1=$(mvc24gc13_hash_file /run/mvc-controller/transition-attempt) || return 1
    digest=$(mvc24gc13_hash_file "$batch") || return 1
    (umask 077; mkdir -m 700 -- "$dir") || return 1
    tmp=$(umask 077; mktemp "$dir/.attempt.XXXXXXXX") || return 1
    if ! printf '%s\n' mvc-c19-openvpn-stop-v1 \
        state=handback-commit-attempted-outcome-uncertain \
        "boot=$boot" "userns=$userns" "netns=$netns" "mntns=$mntns" \
        "c13=$c13" "c1=$c1" "handback_sha=$digest" \
        "clone=$MVC24GC7_CLONE_UUID" "nm_owner=$MVC24GC7_NM_OWNER" > "$tmp"; then return 1; fi
    chmod 400 -- "$tmp" || return 1
    [[ ! -e $dir/attempt && ! -L $dir/attempt ]] || return 1
    mv -T -- "$tmp" "$dir/attempt" || return 1
    mvc24gc19_intent_valid
}

# Publish the one-shot protected-OUTPUT -> endpoint-guard handback intent for
# a same-boot public session whose OpenVPN clone/tunnel has already disappeared.
# The public marker remains live and is hash-bound into this intent so session
# finalization can authenticate the same published session without pretending
# this stop transaction issued the NetworkManager disconnect.
mvc24gc19_publish_absent_intent() {
    (( $# == 2 )) || return 1
    local batch=$1 marker_kind=$2 dir tmp boot userns netns mntns c13 c1 digest marker_path marker_sha
    case $marker_kind in active|transaction) ;; *) return 1 ;; esac
    mvc24gb2_root_scope && mvc24gb2_lock_valid &&
      mvc24gc3_transition_records_valid && mvc24gc13_intent_valid || return 1
    [[ $(stat -f -c %T /run) == tmpfs && -f $batch && ! -L $batch && -O $batch &&
       $(stat -c '%a:%h' -- "$batch") == 600:1 ]] || return 1
    marker_path=/run/mvc-public-session/$marker_kind
    [[ -f $marker_path && ! -L $marker_path &&
       $(stat -c '%u:%a:%h' -- "$marker_path") == 0:400:1 ]] || return 1
    dir=$(mvc24gc19_runtime) || return 1
    [[ $dir == /run/mvc-disconnect && ! -e $dir && ! -L $dir ]] || return 1
    boot=$(cat /proc/sys/kernel/random/boot_id) || return 1
    userns=$(readlink /proc/self/ns/user) || return 1
    netns=$(readlink /proc/self/ns/net) || return 1
    mntns=$(readlink /proc/self/ns/mnt) || return 1
    c13=$(mvc24gc13_hash_file /run/mvc-output-transition/attempt) || return 1
    c1=$(mvc24gc13_hash_file /run/mvc-controller/transition-attempt) || return 1
    digest=$(mvc24gc13_hash_file "$batch") || return 1
    marker_sha=$(mvc24gc13_hash_file "$marker_path") || return 1
    (umask 077; mkdir -m 700 -- "$dir") || return 1
    tmp=$(umask 077; mktemp "$dir/.attempt.XXXXXXXX") || return 1
    if ! printf '%s\n' mvc-c24a-openvpn-absent-stop-v1 \
        state=c11-handback-attempted-openvpn-already-absent \
        "boot=$boot" "userns=$userns" "netns=$netns" "mntns=$mntns" \
        "c13=$c13" "c1=$c1" "handback_sha=$digest" \
        "clone=$MVC24GC7_CLONE_UUID" "nm_owner=$MVC24GC7_NM_OWNER" \
        "marker=$marker_kind" "marker_sha=$marker_sha" > "$tmp"; then return 1; fi
    chmod 400 -- "$tmp" || return 1
    [[ ! -e $dir/attempt && ! -L $dir/attempt ]] || return 1
    mv -T -- "$tmp" "$dir/attempt" || return 1
    mvc24gc19_intent_valid
}

mvc24gc19_candidate_matches_intent() {
    (( $# == 1 )) || return 1
    local recorded digest
    mvc24gc19_intent_valid || return 1
    recorded=$(sed -n '9p' -- "$(mvc24gc19_runtime)/attempt") || return 1
    digest=$(mvc24gc13_hash_file "$1") || return 1
    [[ $recorded == "handback_sha=$digest" ]]
}

mvc24gc19_nm_stop() {
    (( $# == 1 )) && nm_connection_uuid_valid "$1" || return 1
    LC_ALL=C nmcli --wait 35 --colors no --terse connection down uuid "$1" \
        </dev/null >/dev/null 2>&1
}

# A NetworkManager disconnect request is a one-shot mutation whose command
# result can be ambiguous. Never retry it. Instead, while the exact endpoint
# guard remains installed, bound only read-only observation of authoritative
# post-state.
mvc24gc19_disconnect_pause() {
    (( $# == 0 )) || return 1
    sleep 1
}

mvc24gc19_post_disconnect_witness() {
    (( $# == 2 )) || return 1
    local first=$1 second=$2
    mvc24gb4_no_active_vpn &&
      mvc24gb1_capture_nft "$first" && mvc24gb1_capture_nft "$second" &&
      mvc24gc19_kernel_witness c1 "$first" "$second" &&
      mvc24gc19_intent_valid
}

mvc24gc19_observe_disconnect_poststate() {
    (( $# == 2 )) || return 1
    local first=$1 second=$2 attempt max_attempts=20
    for (( attempt=1; attempt<=max_attempts; attempt++ )); do
        if mvc24gc19_post_disconnect_witness "$first" "$second"; then
            MVC24GC19_POST_STOP_OBSERVATION=verified
            return 0
        fi
        if (( attempt < max_attempts )); then
            MVC24GC19_POST_STOP_OBSERVATION=waiting-readonly-poststate
            mvc24gc19_disconnect_pause || {
                MVC24GC19_POST_STOP_OBSERVATION=pause-failed
                return 1
            }
        fi
    done
    MVC24GC19_POST_STOP_OBSERVATION=not-verified
    return 1
}

# Production stop entrypoint under composition admission. First atomically
# remove general tunnel OUTPUT, verify the exact endpoint guard twice, then
# request NetworkManager disconnect once. Never release the guard here; the
# endpoint guard remains installed for session finalization.
mvc24gc19_execute_once() {
    (( $# == 0 )) || return 1
    [[ ${MVC24GC19_ATTEMPTED:-no} == no ]] || return 1
    MVC24GC19_ATTEMPTED=yes
    MVC24GC19_STAGE=refused-or-unverified
    MVC24GC19_AUTHORITY=none
    mvc24gc19_admission_witness || return 1
    [[ ${MVC24GC17_STAGE:-} == protected-ovpn-stages-observed-no-operational-authority &&
       ${MVC24GC17_AUTHORITY:-} == none &&
       ${MVC24GC13_STAGE:-} == atomic-ipv4-tunnel-output-observed-dns-unverified &&
       ${MVC24GC13_AUTHORITY:-} == none &&
       ( ${MVC24GC16_STAGE:-} == direct-glibc-vpn-dns-observed-no-traffic-authority ||
         ${MVC24GC16_STAGE:-} == conditional-arch-nss-vpn-dns-observed-no-traffic-authority ) &&
       ${MVC24GC16_AUTHORITY:-} == none ]] || return 1
    mvc24gb2_root_scope && mvc24gb2_lock_valid &&
        mvc24gc3_transition_records_valid && mvc24gc7_read_intent &&
        mvc24gc13_intent_valid || return 1
    [[ ! -e /run/mvc-disconnect && ! -L /run/mvc-disconnect &&
       $(stat -f -c %T /dev/shm) == tmpfs ]] || return 1
    local scratch batch a b nm route success=1 expected
    scratch=$(umask 077; mktemp -d /dev/shm/mvc-c19.XXXXXXXX) || return 1
    [[ -d $scratch && ! -L $scratch && -O $scratch &&
       $(stat -c %a -- "$scratch") == 700 ]] || return 1
    batch=$scratch/handback.nft a=$scratch/first.json b=$scratch/second.json
    if ! (umask 077; set -C; : > "$batch") ||
       ! mvc24gc19_write_c1_handback "$MVC24GC3_IFACE" "$MVC24GC3_SOURCE" \
           "$MVC24GC3_REMOTE" "$MVC24GC3_PORT" "$MVC24GC3_PROTO" "$batch" ||
       ! nft --check --file "$batch" >/dev/null 2>&1; then success=0; fi
    if (( success == 1 )); then
        nm=$(mvc24gc6_nm_ipv4_snapshot "$MVC24GC7_CLONE_UUID" "$MVC24GC7_NM_OWNER") || success=0
        route=$(mvc24gc6_kernel_ipv4_snapshot "$MVC24GC3_IFACE" "$MVC24GC3_SOURCE" "$MVC24GC3_REMOTE") || success=0
        expected="$MVC24GC3_IFACE|$MVC24GC3_SOURCE|$MVC24GC11_TUNNEL|$MVC24GC11_TUNNEL_SOURCE"
        [[ -n ${nm:-} && $nm == "${MVC24GC6_NM_SNAPSHOT:-}" &&
           $route == "$expected" && $route == "${MVC24GC6_ROUTE_SNAPSHOT:-}" ]] || success=0
    fi
    if (( success == 1 )); then
        mvc24gb1_capture_nft "$a" && mvc24gb1_capture_nft "$b" &&
          mvc24gc19_kernel_witness c11 "$a" "$b" || success=0
    fi
    if (( success == 1 )); then
        mvc24gc19_publish_intent "$batch" &&
          mvc24gc19_candidate_matches_intent "$batch" || success=0
    fi
    if (( success == 1 )); then
        MVC24GC19_STAGE=handback-commit-attempted-uncertain
        if ! nft --file "$batch" >/dev/null 2>&1; then success=0; fi
    fi
    if (( success == 1 )); then
        mvc24gb1_capture_nft "$a" && mvc24gb1_capture_nft "$b" &&
          mvc24gc19_kernel_witness c1 "$a" "$b" && mvc24gc19_intent_valid || success=0
    fi
    if (( success == 1 )); then
        MVC24GC19_STAGE=c1-quarantine-verified-nm-disconnect-attempted-uncertain
        # Invoke NetworkManager exactly once. Its process exit status is
        # diagnostic evidence, not proof of mutation outcome: classify only
        # from authoritative host post-state while the endpoint guard remains fail-closed.
        local nm_stop_rc
        if mvc24gc19_nm_stop "$MVC24GC7_CLONE_UUID"; then
            nm_stop_rc=0
        else
            nm_stop_rc=$?
        fi
        MVC24GC19_NM_STOP_EXIT_STATUS=$nm_stop_rc
        mvc24gc19_observe_disconnect_poststate "$a" "$b" || success=0
    fi
    rm -f -- "$batch" "$a" "$b" || success=0
    rmdir -- "$scratch" || success=0
    if (( success == 1 )); then
        MVC24GC19_STAGE=openvpn-stopped-c1-guard-retained-no-release-authority
        return 0
    fi
    return 1
}
