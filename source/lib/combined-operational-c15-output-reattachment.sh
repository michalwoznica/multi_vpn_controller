#!/usr/bin/env bash
# Read-only authenticated state witness for an interrupted protected-OUTPUT
# transition. It reloads the immutable transition intent, regenerates the exact
# prospective OUTPUT policy, revalidates bound OpenVPN/profile/route evidence,
# and classifies the observed firewall as either the retained endpoint-only
# guard or the committed tunnel-output policy. Fresh-process reconciliation and
# public disconnect/finalization paths reuse these witnesses. This module never
# commits, retries, disarms, cleans up, or grants traffic authority.

mvc24gc15_reset() {
    MVC24GC15_STAGE=unverified-ambiguous-manual-review
    MVC24GC15_AUTHORITY=none
}
mvc24gc15_authorize_retry() { return 1; }
mvc24gc15_authorize_traffic() { return 1; }
mvc24gc15_authorize_cleanup() { return 1; }
mvc24gc15_authorize_disarm() { return 1; }
mvc24gc15_authorize_activation() { return 1; }
mvc24gc15_authorize_secret_export() { return 1; }

# Recover only the bounded, nonsecret tunnel parameters from the immutable
# output-transition journal, then pass them back through the full same-boot,
# namespace and hash validator. A partial or malformed journal is never a clean
# start.
mvc24gc15_load_bound_intent() {
    (( $# == 0 )) || return 1
    local dir row tuple tunnel address owner
    dir=$(mvc24gc13_runtime) || return 1
    [[ $dir == /run/mvc-output-transition &&
       -f $dir/attempt && ! -L $dir/attempt ]] || return 1
    row=$(sed -n '10p' -- "$dir/attempt") || return 1
    [[ $row =~ ^tunnel=(tun[a-zA-Z0-9_.-]*)\|source=([0-9.]+)$ ]] || return 1
    tunnel=${BASH_REMATCH[1]}
    address=${BASH_REMATCH[2]}
    mvc24gc11_valid_tunnel_ifname "$tunnel" &&
       mvc24gc1_ipv4 "$address" || return 1
    MVC24GC11_TUNNEL=$tunnel
    MVC24GC11_TUNNEL_SOURCE=$address
    mvc24gc13_intent_valid || return 1
    owner=$(sed -n '11p' -- "$dir/attempt") || return 1
    [[ $owner == "nm_owner=$MVC24GC7_NM_OWNER" ]] || return 1
}

# Regenerate the four-statement prospective OUTPUT-policy batch and bind its
# digest byte-for-byte to the immutable transition candidate digest. The
# original /dev/shm candidate may be gone after a crash, so its path is never
# required.
mvc24gc15_candidate_digest_valid() {
    (( $# == 0 )) || return 1
    local dir scratch batch expected actual result=1
    dir=$(mvc24gc13_runtime) || return 1
    [[ $dir == /run/mvc-output-transition ]] || return 1
    expected=$(sed -n '9p' -- "$dir/attempt") || return 1
    [[ $expected == candidate_sha=* ]] || return 1
    expected=${expected#candidate_sha=}
    mvc24gc13_sha_valid "$expected" || return 1
    [[ $(stat -f -c %T /dev/shm) == tmpfs ]] || return 1
    scratch=$(umask 077; mktemp -d /dev/shm/mvc-c15.XXXXXXXX) || return 1
    [[ -d $scratch && ! -L $scratch && -O $scratch &&
       $(stat -c '%a:%h' -- "$scratch") == 700:2 ]] || return 1
    batch=$scratch/transition.nft
    if (umask 077; set -C; : > "$batch") &&
       [[ $(stat -c '%a:%h' -- "$batch") == 600:1 ]] &&
       mvc24gc11_write_candidate "$MVC24GC3_IFACE" "$MVC24GC3_SOURCE" \
           "$MVC24GC3_REMOTE" "$MVC24GC3_PORT" "$MVC24GC3_PROTO" "$MVC24GC11_TUNNEL" \
           "$MVC24GC11_TUNNEL_SOURCE" "$batch"; then
        actual=$(mvc24gc13_hash_file "$batch") || actual=''
        [[ $actual == "$expected" ]] && result=0
    fi
    rm -f -- "$batch" || result=1
    rmdir -- "$scratch" || result=1
    (( result == 0 ))
}

# A positive result only classifies one of TWO exact guarded states. It retains
# all output-transition uncertainty evidence and performs no secret operations,
# nft writes, disarm, or network mutation. The caller must hold the original
# host-guard transaction lock.
mvc24gc15_reconcile_locked() {
    (( $# == 0 )) || return 1
    mvc24gc15_reset
    mvc24gb2_root_scope && mvc24gb2_lock_valid &&
        mvc24gc3_transition_records_valid && mvc24gc7_read_intent || return 1
    mvc24gc15_load_bound_intent && mvc24gc15_candidate_digest_valid || return 1
    local nm1 nm2 route1 route2 observed expected foreign_before foreign_after
    local scratch first second pre=0 post=0 result=1
    # Restore prepared-profile nonsecret witness inputs only from the bound
    # activation record; no credential fields or secret flags are retrieved.
    MVC24GA3_PREPARED_SOURCE_UUID=$MVC24GC7_SOURCE_UUID
    MVC24GA3_PREPARED_CLONE_UUID=$MVC24GC7_CLONE_UUID
    MVC24GA3_SOURCE_SHA256=$MVC24GC7_SOURCE_SHA
    MVC24GA3_DERIVATIVE_SHA256=$MVC24GC7_CLONE_SHA
    MVC24GA_CLONE_UUID=$MVC24GC7_CLONE_UUID
    MVC24GA3_STAGE=prepared-nonsecret-parity-only
    MVC24GA3_AUTHORITY=none
    MVC24GA2_STATE=quarantined-exact-nonsecret-settings-verified
    local MVC24S_LOCK_HELD=1
    mvc24gc5_prepared_profile_witness &&
       mvc24op_session_nm_identity &&
       [[ $MVC24OP_SESSION_NM_IDENTITY == "$MVC24GC7_NM_OWNER" ]] || return 1
    nm1=$(mvc24gc6_nm_ipv4_snapshot "$MVC24GC7_CLONE_UUID" "$MVC24GC7_NM_OWNER") || return 1
    route1=$(mvc24gc6_kernel_ipv4_snapshot "$MVC24GC3_IFACE" "$MVC24GC3_SOURCE" "$MVC24GC3_REMOTE") || return 1
    expected="$MVC24GC3_IFACE|$MVC24GC3_SOURCE|$MVC24GC11_TUNNEL|$MVC24GC11_TUNNEL_SOURCE"
    [[ -n $nm1 && $route1 == "$expected" ]] || return 1
    scratch=$(umask 077; mktemp -d /dev/shm/mvc-c15-nft.XXXXXXXX) || return 1
    [[ -d $scratch && ! -L $scratch && -O $scratch &&
       $(stat -c '%a:%h' -- "$scratch") == 700:2 ]] || return 1
    first=$scratch/first.json second=$scratch/second.json
    if mvc24gb1_capture_nft "$first" && mvc24gb1_capture_nft "$second" &&
       cmp -s -- "$first" "$second"; then
        # Exactly one of these states may match. Do not use the pre-activation
        # guard witness here: it correctly rejects the committed tunnel-output
        # policy.
        if mvc24gc1_postshape_observation "$first" "$MVC24GC3_IFACE" "$MVC24GC3_SOURCE" "$MVC24GC3_REMOTE" "$MVC24GC3_PORT" "$MVC24GC3_PROTO" &&
           mvc24gc1_postshape_observation "$second" "$MVC24GC3_IFACE" "$MVC24GC3_SOURCE" "$MVC24GC3_REMOTE" "$MVC24GC3_PORT" "$MVC24GC3_PROTO"; then
            pre=1
        fi
        if mvc24gc11_postshape_observation "$first" "$MVC24GC3_IFACE" "$MVC24GC3_SOURCE" "$MVC24GC3_REMOTE" "$MVC24GC3_PORT" "$MVC24GC3_PROTO" "$MVC24GC11_TUNNEL" "$MVC24GC11_TUNNEL_SOURCE" &&
           mvc24gc11_postshape_observation "$second" "$MVC24GC3_IFACE" "$MVC24GC3_SOURCE" "$MVC24GC3_REMOTE" "$MVC24GC3_PORT" "$MVC24GC3_PROTO" "$MVC24GC11_TUNNEL" "$MVC24GC11_TUNNEL_SOURCE"; then
            post=1
        fi
        if (( pre + post == 1 )); then
            if foreign_before=$(mvc24gb2_foreign_projection /run/mvc-controller/prestate.json) &&
               foreign_after=$(mvc24gb2_foreign_projection "$first"); then
                [[ $foreign_before == "$foreign_after" ]] && result=0
            fi
        fi
    fi
    # Repeat independent NM and route witnesses AFTER the kernel snapshots.
    if (( result == 0 )); then
        nm2=$(mvc24gc6_nm_ipv4_snapshot "$MVC24GC7_CLONE_UUID" "$MVC24GC7_NM_OWNER") || result=1
        route2=$(mvc24gc6_kernel_ipv4_snapshot "$MVC24GC3_IFACE" "$MVC24GC3_SOURCE" "$MVC24GC3_REMOTE") || result=1
        [[ ${nm2:-} == "$nm1" && ${route2:-} == "$expected" ]] || result=1
        mvc24gc13_intent_valid && mvc24gb2_lock_valid &&
          mvc24gc3_transition_records_valid || result=1
    fi
    rm -f -- "$first" "$second" || result=1
    rmdir -- "$scratch" || result=1
    if (( result == 0 )); then
        if (( pre == 1 )); then
            MVC24GC15_STAGE=c13-intent-present-bootstrap-policy-reobserved-no-authority
        else
            MVC24GC15_STAGE=c13-intent-present-tunnel-output-policy-reobserved-dns-unverified
        fi
        return 0
    fi
    return 1
}

# Fresh-process read-only entrypoint. It never enters host-guard installation
# or pre-activation guard admission; it acquires only the existing host-guard
# flock, reads existing authenticated state, and closes the lock even on
# failure.
mvc24gc15_reconcile_readonly() {
    (( $# == 0 )) || return 1
    mvc24gc15_reset
    [[ -z ${MVC24GB2_FD:-} ]] && mvc24gb2_root_scope &&
        mvc24gb2_runtime_shape || return 1
    local dir fd result=1 stage
    dir=$(mvc24gb2_runtime) || return 1
    [[ $dir == /run/mvc-controller ]] || return 1
    exec {fd}< "$dir/controller.lock" || return 1
    if ! flock -n "$fd"; then exec {fd}>&-; return 1; fi
    MVC24GB2_FD=$fd
    if mvc24gc15_reconcile_locked; then result=0; fi
    stage=$MVC24GC15_STAGE
    mvc24gb2_close
    MVC24GC15_STAGE=$stage
    (( result == 0 ))
}
