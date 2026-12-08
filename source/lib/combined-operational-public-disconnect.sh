#!/usr/bin/env bash
# Public DISCONNECT fresh-process session convergence and retirement coordinator.
# A durable public-session marker is only an index/binding: each fresh process
# reacquires the owned session lock, validates same-boot/namespace identity,
# recomputes immutable journal hashes, and reconstructs nonsecret OpenVPN/WireGuard
# identity from authoritative same-boot records. Once ownership is authenticated,
# disconnect converges observed MVC-owned residue across active sessions, partial
# starts, tunnel dropouts, interrupted finalization and completed-marker retirement.
# Foreign or ambiguous state remains fail-closed.
#
# This module is sourced after public CONNECT and intentionally owns the final
# definitions of the aggregate admission, shared-WireGuard authority and post-
# OpenVPN cleanup seams for the public runtime source order.

mvc24pubd_reset() {
    MVC24PUBD_ATTEMPTED=no
    MVC24PUBD_STAGE=idle
    MVC24PUBD_OPERATION=none
    MVC24PUBD_SESSION_MODE=none
    MVC24PUBD_APPROVAL=none
    MVC24PUBD_AUTHORITY=none
    MVC24PUBD_OVPN_SOURCE_UUID=
    MVC24PUBD_OVPN_CLONE_UUID=
    MVC24PUBD_WG_SOURCE_UUID=
    MVC24PUBD_WG_TEMP_UUID=
    MVC24PUBD_UNDERLAY=
    MVC24PUBD_MARKER_KIND=none
    MVC24PUBD_TRANSACTION_STATE=none
    MVC24PUBD_COMPLETED_MARKER_FILE=
    MVC24PUBD_COMPLETION_DETAIL=unverified
}

# Preserve only the session-finalizer's fixed diagnostic categories for the
# public caller. This is observation text only: it grants no teardown, release
# or retry authority.
mvc24pubd_warn() {
    (( $# >= 1 )) || return 1
    printf 'Multi VPN Controller: WARNING: disconnect reconciliation: %s\n' "$*" >&2
}

mvc24pubd_record_completion_failure() {
    (( $# == 0 )) || return 1
    local detail=${MVC24GC23T_CONVERGENCE_DETAIL:-unverified}
    case $detail in
        unverified|topology-runtime-unavailable|topology-runtime-invalid|topology-scratch-create-failed|\
        topology-capture-failed|topology-capture-invalid|ipv6-safe-baseline-not-proven|mvc-managed-routes-remain|\
        topology-session-journal-changed|safe-current-topology|safe-current-topology-drift|\
        topology-scratch-cleanup-failed|session-reconstruction|\
        no-active-vpn-before-c1|c1-firewall-and-foreign-policy|no-active-vpn-after-topology|\
        final-lock|verified) ;;
        *) detail=unverified ;;
    esac
    MVC24PUBD_COMPLETION_DETAIL=$detail
    MVC24PUBD_STAGE="session-completion-failed-${MVC24GC23T_STAGE:-unknown}"
}

mvc24pubd_active_path() {
    local runtime
    runtime=$(mvc24pub_session_runtime_root) || return 1
    printf '%s\n' "$runtime/active"
}

mvc24pubd_hash_file() { mvc24pubc_hash_file "$@"; }


mvc24pubd_transaction_path() {
    local runtime
    runtime=$(mvc24pub_session_runtime_root) || return 1
    printf '%s\n' "$runtime/transaction"
}

mvc24pubd_parse_transaction_marker() {
    (( $# == 0 )) || return 1
    local runtime file state boot userns netns mntns
    local -a rows=() entries=()
    runtime=$(mvc24pub_session_runtime_root) || return 1
    file=$runtime/transaction
    [[ -d $runtime && ! -L $runtime && $(stat -c '%u:%a:%h' -- "$runtime") == '0:700:2' ]] || return 1
    [[ -f $file && ! -L $file && $(stat -c '%u:%a:%h' -- "$file") == '0:400:1' ]] || return 1
    mapfile -d '' -t entries < <(find "$runtime" -mindepth 1 -maxdepth 1 -print0) || return 1
    mapfile -t rows < "$file" || return 1
    (( ${#rows[@]} == 16 )) || return 1
    [[ ${rows[0]} == mvc-public-transaction-v1 && ${rows[1]} == state=* &&
       ${rows[2]} == boot=* && ${rows[3]} == userns=* && ${rows[4]} == netns=* && ${rows[5]} == mntns=* &&
       ${rows[6]} == ovpn_source_uuid=* && ${rows[7]} == ovpn_clone_uuid=* &&
       ${rows[8]} == wg_source_uuid=* && ${rows[9]} == wg_temp_uuid=* && ${rows[10]} == underlay=* &&
       ${rows[11]} == controller_prepare_sha=* && ${rows[12]} == controller_transition_sha=* &&
       ${rows[13]} == activation_sha=* && ${rows[14]} == output_sha=* && ${rows[15]} == d4_intent_sha=* ]] || return 1
    state=${rows[1]#state=}
    case $state in prepared-before-mutation|openvpn-protected|dual-active-observed|wireguard-protected|wireguard-split-prepared|wireguard-split) ;; *) return 1 ;; esac
    if [[ $state == wireguard-split-prepared || $state == wireguard-split ]]; then
        local entry base seen_tx=0 seen_lock=0
        (( ${#entries[@]} == 2 )) || return 1
        for entry in "${entries[@]}"; do
            base=${entry##*/}
            case $base in
              transaction) seen_tx=$((seen_tx+1)) ;;
              split.lock) seen_lock=$((seen_lock+1)) ;;
              *) return 1 ;;
            esac
        done
        (( seen_tx == 1 && seen_lock == 1 )) || return 1
        [[ -f $file && ! -L $runtime/split.lock && -f $runtime/split.lock &&
           $(stat -c '%u:%a:%h' -- "$runtime/split.lock") == '0:600:1' ]] || return 1
    elif [[ $state == prepared-before-mutation ]]; then
        local entry base
        (( ${#entries[@]} >= 1 && ${#entries[@]} <= 17 )) || return 1
        for entry in "${entries[@]}"; do
            base=${entry##*/}
            case $base in
              transaction|preclone-intent|preclone-binding|preclone-delete-intent|preclone-release.nft|preclone-release-intent|preclone-retire-intent|early-plan|early-handback.nft|early-handback-intent|early-stop-intent|early-clone-delete-intent|early-guard-release.nft|early-guard-release-intent|early-retire-intent|wg-pre-d4-release.nft|wg-pre-d4-release-intent) ;;
              *) return 1 ;;
            esac
        done
        [[ -f $file ]] || return 1
    else
        (( ${#entries[@]} == 1 )) && [[ ${entries[0]} == "$file" ]] || return 1
    fi
    boot=$(cat /proc/sys/kernel/random/boot_id) || return 1
    userns=$(readlink /proc/self/ns/user) || return 1
    netns=$(readlink /proc/self/ns/net) || return 1
    mntns=$(readlink /proc/self/ns/mnt) || return 1
    [[ ${rows[2]} == "boot=$boot" && ${rows[3]} == "userns=$userns" &&
       ${rows[4]} == "netns=$netns" && ${rows[5]} == "mntns=$mntns" ]] || return 1

    MVC24PUBD_OVPN_SOURCE_UUID=${rows[6]#ovpn_source_uuid=}
    MVC24PUBD_OVPN_CLONE_UUID=${rows[7]#ovpn_clone_uuid=}
    MVC24PUBD_WG_SOURCE_UUID=${rows[8]#wg_source_uuid=}
    MVC24PUBD_WG_TEMP_UUID=${rows[9]#wg_temp_uuid=}
    MVC24PUBD_UNDERLAY=${rows[10]#underlay=}
    mvc24gb1_valid_ifname "$MVC24PUBD_UNDERLAY" || return 1

    if [[ $MVC24PUBD_OVPN_SOURCE_UUID == - && $MVC24PUBD_OVPN_CLONE_UUID == - ]]; then
        mvc24_valid_uuid "$MVC24PUBD_WG_SOURCE_UUID" && mvc24_valid_uuid "$MVC24PUBD_WG_TEMP_UUID" || return 1
        case $state in
          prepared-before-mutation|wireguard-protected) MVC24PUBD_SESSION_MODE=wireguard-protected ;;
          wireguard-split-prepared|wireguard-split) MVC24PUBD_SESSION_MODE=wireguard-split ;;
          *) return 1 ;;
        esac
    else
        mvc24_valid_uuid "$MVC24PUBD_OVPN_SOURCE_UUID" || return 1
        if [[ $MVC24PUBD_WG_SOURCE_UUID == - && $MVC24PUBD_WG_TEMP_UUID == - ]]; then
            [[ $state != dual-active-observed && $state != wireguard-protected ]] || return 1
            MVC24PUBD_SESSION_MODE=openvpn-only
        else
            mvc24_valid_uuid "$MVC24PUBD_WG_SOURCE_UUID" && mvc24_valid_uuid "$MVC24PUBD_WG_TEMP_UUID" || return 1
            [[ $state != wireguard-protected ]] || return 1
            MVC24PUBD_SESSION_MODE=combined
        fi
    fi

    if [[ $state == prepared-before-mutation || $state == wireguard-split-prepared ]]; then
        [[ $MVC24PUBD_OVPN_CLONE_UUID == - &&
           ${rows[11]} == controller_prepare_sha=- && ${rows[12]} == controller_transition_sha=- &&
           ${rows[13]} == activation_sha=- && ${rows[14]} == output_sha=- && ${rows[15]} == d4_intent_sha=- ]] || return 1
    elif [[ $state == wireguard-protected ]]; then
        [[ ${rows[11]#controller_prepare_sha=} == "$(mvc24pubd_hash_file "$(mvc24pubc_controller_prepare_path)")" &&
           ${rows[12]} == controller_transition_sha=- && ${rows[13]} == activation_sha=- &&
           ${rows[14]} == output_sha=- &&
           ${rows[15]#d4_intent_sha=} == "$(mvc24pubd_hash_file "$(mvc24pubc_d4_intent_path)")" ]] || return 1
    elif [[ $state == wireguard-split ]]; then
        [[ ${rows[11]} == controller_prepare_sha=- && ${rows[12]} == controller_transition_sha=- &&
           ${rows[13]} == activation_sha=- && ${rows[14]} == output_sha=- &&
           ${rows[15]#d4_intent_sha=} == "$(mvc24pubd_hash_file "$(mvc24pubc_d4_intent_path)")" ]] || return 1
    else
        mvc24_valid_uuid "$MVC24PUBD_OVPN_CLONE_UUID" || return 1
        [[ ${rows[11]#controller_prepare_sha=} == "$(mvc24pubd_hash_file "$(mvc24pubc_controller_prepare_path)")" &&
           ${rows[12]#controller_transition_sha=} == "$(mvc24pubd_hash_file "$(mvc24pubc_controller_transition_path)")" &&
           ${rows[13]#activation_sha=} == "$(mvc24pubd_hash_file "$(mvc24pubc_activation_path)")" &&
           ${rows[14]#output_sha=} == "$(mvc24pubd_hash_file "$(mvc24pubc_output_path)")" ]] || return 1
        if [[ $state == openvpn-protected ]]; then
            [[ ${rows[15]} == d4_intent_sha=- ]] || return 1
        else
            [[ ${rows[15]#d4_intent_sha=} == "$(mvc24pubd_hash_file "$(mvc24pubc_d4_intent_path)")" ]] || return 1
        fi
    fi
    MVC24PUBD_MARKER_KIND=transaction
    MVC24PUBD_TRANSACTION_STATE=$state
}

mvc24pubd_parse_session_marker() {
    (( $# == 0 )) || return 1
    MVC24PUBD_MARKER_KIND=none
    MVC24PUBD_TRANSACTION_STATE=none
    if mvc24pubd_parse_active_marker; then
        MVC24PUBD_MARKER_KIND=active
        return 0
    fi
    mvc24pubd_parse_transaction_marker
}

# Exact active-session marker parser. Kept separate from the transaction parser
# above to make line-count/key order reviewable and avoid accepting duplicate keys.
mvc24pubd_parse_active_marker() {
    (( $# == 0 )) || return 1
    local runtime file
    runtime=$(mvc24pub_session_runtime_root) || return 1
    local -a rows=() entries=()
    local boot userns netns mntns hashes activation_sha output_sha d4_sha
    file=$runtime/active
    [[ -d $runtime && ! -L $runtime && $(stat -c '%u:%a:%h' -- "$runtime") == '0:700:2' ]] || return 1
    [[ -f $file && ! -L $file && $(stat -c '%u:%a:%h' -- "$file") == '0:400:1' ]] || return 1
    mapfile -d '' -t entries < <(find "$runtime" -mindepth 1 -maxdepth 1 -print0) || return 1
    mapfile -t rows < "$file" || return 1
    (( ${#rows[@]} == 16 )) || return 1
    [[ ${rows[0]} == mvc-public-active-v1 && ${rows[1]} == state=dual-active-published &&
       ${rows[2]} == boot=* && ${rows[3]} == userns=* && ${rows[4]} == netns=* && ${rows[5]} == mntns=* &&
       ${rows[6]} == ovpn_source_uuid=* && ${rows[7]} == ovpn_clone_uuid=* &&
       ${rows[8]} == wg_source_uuid=* && ${rows[9]} == wg_temp_uuid=* && ${rows[10]} == underlay=* &&
       ${rows[11]} == controller_prepare_sha=* && ${rows[12]} == controller_transition_sha=* &&
       ${rows[13]} == activation_sha=* && ${rows[14]} == output_sha=* && ${rows[15]} == d4_intent_sha=* ]] || return 1
    boot=$(cat /proc/sys/kernel/random/boot_id) || return 1
    userns=$(readlink /proc/self/ns/user) || return 1
    netns=$(readlink /proc/self/ns/net) || return 1
    mntns=$(readlink /proc/self/ns/mnt) || return 1
    [[ ${rows[2]} == "boot=$boot" && ${rows[3]} == "userns=$userns" &&
       ${rows[4]} == "netns=$netns" && ${rows[5]} == "mntns=$mntns" ]] || return 1

    MVC24PUBD_OVPN_SOURCE_UUID=${rows[6]#ovpn_source_uuid=}
    MVC24PUBD_OVPN_CLONE_UUID=${rows[7]#ovpn_clone_uuid=}
    MVC24PUBD_WG_SOURCE_UUID=${rows[8]#wg_source_uuid=}
    MVC24PUBD_WG_TEMP_UUID=${rows[9]#wg_temp_uuid=}
    MVC24PUBD_UNDERLAY=${rows[10]#underlay=}
    mvc24_valid_uuid "$MVC24PUBD_OVPN_SOURCE_UUID" && mvc24_valid_uuid "$MVC24PUBD_OVPN_CLONE_UUID" &&
      mvc24_valid_uuid "$MVC24PUBD_WG_SOURCE_UUID" && mvc24_valid_uuid "$MVC24PUBD_WG_TEMP_UUID" &&
      mvc24gb1_valid_ifname "$MVC24PUBD_UNDERLAY" || return 1
    MVC24PUBD_SESSION_MODE=combined

    [[ ${rows[11]#controller_prepare_sha=} == "$(mvc24pubd_hash_file "$(mvc24pubc_controller_prepare_path)")" &&
       ${rows[12]#controller_transition_sha=} == "$(mvc24pubd_hash_file "$(mvc24pubc_controller_transition_path)")" &&
       ${rows[13]#activation_sha=} == "$(mvc24pubd_hash_file "$(mvc24pubc_activation_path)")" &&
       ${rows[14]#output_sha=} == "$(mvc24pubd_hash_file "$(mvc24pubc_output_path)")" &&
       ${rows[15]#d4_intent_sha=} == "$(mvc24pubd_hash_file "$(mvc24pubc_d4_intent_path)")" ]] || return 1
    MVC24PUBD_MARKER_KIND=active
}

# After session finalization has archived the session, the live WireGuard ownership
# intent is gone by design. A final public marker may nevertheless remain if its
# filesystem-only retirement was interrupted. This parser grants no network
# authority: it binds the marker to the completed session archive and independently
# proves that all managed network/WireGuard residue is absent before marker deletion.
mvc24pubd_completed_foreign_policy_witness() {
    (( $# == 1 )) || return 1
    local prestate=$1 scratch first second before after good=1
    [[ -f $prestate && ! -L $prestate ]] || return 1
    scratch=$(umask 077; mktemp -d /dev/shm/mvc-pubd-completed.XXXXXXXX) || return 1
    first=$scratch/first.json
    second=$scratch/second.json
    if ! mvc24gb1_capture_nft "$first" || ! mvc24gb1_capture_nft "$second" || ! cmp -s -- "$first" "$second" ||
       ! mvc24gc23t_owned_tables_absent "$first" || ! mvc24gc23t_owned_tables_absent "$second"; then
        good=0
    else
        before=$(mvc24gb2_foreign_projection "$prestate") || good=0
        after=$(mvc24gb2_foreign_projection "$first") || good=0
        [[ $before == "$after" ]] || good=0
    fi
    rm -f -- "$first" "$second" >/dev/null 2>&1 || good=0
    rmdir -- "$scratch" >/dev/null 2>&1 || good=0
    (( good == 1 ))
}

mvc24pubd_parse_completed_session_marker() {
    (( $# == 0 )) || return 1
    local runtime file kind state boot userns netns mntns root archive plan release delete
    local route186 route187 entry
    local -a rows=() entries=() plan_rows=()
    runtime=$(mvc24pub_session_runtime_root) || return 1
    [[ -d $runtime && ! -L $runtime && $(stat -c '%u:%a:%h' -- "$runtime" 2>/dev/null) == '0:700:2' ]] || return 1
    mapfile -d '' -t entries < <(find "$runtime" -mindepth 1 -maxdepth 1 -print0) || return 1
    (( ${#entries[@]} == 1 )) || return 1
    entry=${entries[0]##*/}
    case $entry in
      active) kind=completed-active; file=$runtime/active ;;
      transaction) kind=completed-transaction; file=$runtime/transaction ;;
      *) return 1 ;;
    esac
    [[ -f $file && ! -L $file && $(stat -c '%u:%a:%h' -- "$file" 2>/dev/null) == '0:400:1' ]] || return 1
    mapfile -t rows < "$file" || return 1
    (( ${#rows[@]} == 16 )) || return 1
    if [[ $entry == active ]]; then
        [[ ${rows[0]} == mvc-public-active-v1 && ${rows[1]} == state=dual-active-published ]] || return 1
        state=dual-active-observed
    else
        [[ ${rows[0]} == mvc-public-transaction-v1 && ${rows[1]} == state=* ]] || return 1
        state=${rows[1]#state=}
        case $state in openvpn-protected|dual-active-observed) ;; *) return 1 ;; esac
    fi
    [[ ${rows[2]} == boot=* && ${rows[3]} == userns=* && ${rows[4]} == netns=* && ${rows[5]} == mntns=* &&
       ${rows[6]} == ovpn_source_uuid=* && ${rows[7]} == ovpn_clone_uuid=* &&
       ${rows[8]} == wg_source_uuid=* && ${rows[9]} == wg_temp_uuid=* && ${rows[10]} == underlay=* &&
       ${rows[11]} == controller_prepare_sha=* && ${rows[12]} == controller_transition_sha=* &&
       ${rows[13]} == activation_sha=* && ${rows[14]} == output_sha=* && ${rows[15]} == d4_intent_sha=* ]] || return 1
    boot=$(cat /proc/sys/kernel/random/boot_id) || return 1
    userns=$(readlink /proc/self/ns/user) || return 1
    netns=$(readlink /proc/self/ns/net) || return 1
    mntns=$(readlink /proc/self/ns/mnt) || return 1
    [[ ${rows[2]} == "boot=$boot" && ${rows[3]} == "userns=$userns" &&
       ${rows[4]} == "netns=$netns" && ${rows[5]} == "mntns=$mntns" ]] || return 1

    MVC24PUBD_OVPN_SOURCE_UUID=${rows[6]#ovpn_source_uuid=}
    MVC24PUBD_OVPN_CLONE_UUID=${rows[7]#ovpn_clone_uuid=}
    MVC24PUBD_WG_SOURCE_UUID=${rows[8]#wg_source_uuid=}
    MVC24PUBD_WG_TEMP_UUID=${rows[9]#wg_temp_uuid=}
    MVC24PUBD_UNDERLAY=${rows[10]#underlay=}
    mvc24_valid_uuid "$MVC24PUBD_OVPN_SOURCE_UUID" && mvc24_valid_uuid "$MVC24PUBD_OVPN_CLONE_UUID" &&
      mvc24gb1_valid_ifname "$MVC24PUBD_UNDERLAY" || return 1
    if [[ $MVC24PUBD_WG_SOURCE_UUID == - && $MVC24PUBD_WG_TEMP_UUID == - ]]; then
        [[ $state == openvpn-protected ]] || return 1
        MVC24PUBD_SESSION_MODE=openvpn-only
    else
        mvc24_valid_uuid "$MVC24PUBD_WG_SOURCE_UUID" && mvc24_valid_uuid "$MVC24PUBD_WG_TEMP_UUID" || return 1
        MVC24PUBD_SESSION_MODE=combined
    fi
    if [[ $state == openvpn-protected ]]; then
        [[ ${rows[15]} == d4_intent_sha=- ]] || return 1
    else
        [[ ${rows[15]#d4_intent_sha=} =~ ^[0-9a-f]{64}$ ]] || return 1
    fi

    root=$(mvc24gc23t_archive_root) || return 1
    archive=$root/$MVC24PUBD_OVPN_CLONE_UUID
    [[ -d $root && ! -L $root && -d $archive && ! -L $archive &&
       $(stat -c '%u:%a' -- "$root" 2>/dev/null) == '0:700' &&
       $(stat -c '%u:%a' -- "$archive" 2>/dev/null) == '0:700' ]] || return 1
    for entry in controller activation output-transition disconnect completion; do
        [[ -d $archive/$entry && ! -L $archive/$entry &&
           $(stat -c '%u:%a' -- "$archive/$entry" 2>/dev/null) == '0:700' ]] || return 1
    done
    [[ ${rows[11]#controller_prepare_sha=} == "$(mvc24pubd_hash_file "$archive/controller/prepare-intent")" &&
       ${rows[12]#controller_transition_sha=} == "$(mvc24pubd_hash_file "$archive/controller/transition-attempt")" &&
       ${rows[13]#activation_sha=} == "$(mvc24pubd_hash_file "$archive/activation/attempt")" &&
       ${rows[14]#output_sha=} == "$(mvc24pubd_hash_file "$archive/output-transition/attempt")" ]] || return 1

    plan=$archive/completion/archive-plan
    release=$archive/completion/release-intent
    delete=$archive/completion/clone-delete-intent
    [[ -f $plan && ! -L $plan && -f $release && ! -L $release && -f $delete && ! -L $delete ]] || return 1
    mapfile -t plan_rows < "$plan" || return 1
    (( ${#plan_rows[@]} == 8 )) || return 1
    [[ ${plan_rows[0]} == mvc-c23t-archive-plan-v1 &&
       ${plan_rows[1]} == state=completed-session-archive-pending &&
       ${plan_rows[2]} == "boot=$boot" &&
       ${plan_rows[3]} == "release=$(mvc24pubd_hash_file "$release")" &&
       ${plan_rows[4]} == "delete=$(mvc24pubd_hash_file "$delete")" &&
       ${plan_rows[5]} == "source=$MVC24PUBD_OVPN_SOURCE_UUID" &&
       ${plan_rows[6]} == "clone=$MVC24PUBD_OVPN_CLONE_UUID" &&
       ${plan_rows[7]} == "archive=$archive" ]] || return 1

    for entry in /run/mvc-controller /run/mvc-activation /run/mvc-output-transition \
                 /run/mvc-disconnect /run/mvc-completion /run/mvc-wireguard; do
        [[ ! -e $entry && ! -L $entry ]] || return 1
    done
    mvc24gb4_no_active_vpn || return 1
    MVC24GC23T_SOURCE_UUID=$MVC24PUBD_OVPN_SOURCE_UUID
    MVC24GC23T_CLONE_UUID=$MVC24PUBD_OVPN_CLONE_UUID
    mvc24gc23t_clone_absent "$MVC24PUBD_OVPN_CLONE_UUID" || return 1
    mvc24pubd_completed_foreign_policy_witness "$archive/controller/prestate.json" || return 1

    MVC24GD4_TEMP_NAME=vpnks-wg
    MVC24GD4_TEMP_UUID=$MVC24PUBD_WG_TEMP_UUID
    mvc24pubr_nm_inventory && [[ $MVC24PUBR_NM_STATUS == absent ]] || return 1
    mvc24pubr_kernel_inventory && [[ $MVC24PUBR_KERNEL_STATUS == absent ]] || return 1
    [[ ! -e ${MVC24GD4_TEMP_FILE:-/run/NetworkManager/system-connections/vpnks-wg.nmconnection} &&
       ! -L ${MVC24GD4_TEMP_FILE:-/run/NetworkManager/system-connections/vpnks-wg.nmconnection} ]] || return 1
    route186=$(ip -j -N -4 route show table all proto 186) || return 1
    route187=$(ip -j -N -4 route show table all proto 187) || return 1
    jq -e 'type=="array" and length==0' <<< "$route186" >/dev/null 2>&1 || return 1
    jq -e 'type=="array" and length==0' <<< "$route187" >/dev/null 2>&1 || return 1

    MVC24PUBD_MARKER_KIND=$kind
    MVC24PUBD_TRANSACTION_STATE=$state
    MVC24PUBD_COMPLETED_MARKER_FILE=$file
}

# Read-only owned-host-guard absence observation used to enforce the catastrophic-
# recovery boundary inside normal disconnect. Guard absence alone grants this
# controller no lifecycle authority: post-emergency retirement belongs only to
# the independent recovery tool. Interrupted normal teardown is handled separately
# only when its authenticated guard-release intent already exists.
mvc24pubd_b4_all_absent() {
    (( $# == 0 )) || return 1
    local json count
    json=$(nft -j list tables 2>/dev/null) || return 1
    count=$(jq -er '
      if type != "object" or (.nftables | type) != "array" or
         any(.nftables[]; type != "object" or (keys | length) != 1)
      then error("malformed nft list-tables JSON")
      else
        [.nftables[] | .table? | select(type == "object") |
          select((.family == "inet" and .name == "mvc_preclone_quarantine") or
                 (.family == "bridge" and .name == "mvc_preclone_bridge") or
                 (.family == "netdev" and .name == "mvc_preclone_underlay"))] | length
      end
    ' <<< "$json") || return 1
    [[ $count == 0 ]]
}

# An absent owned host guard is not by itself authority to retire a failed
# session. Normal teardown may legitimately observe the guard absent only after
# publishing its own authenticated release intent. Otherwise the state is treated
# as having crossed the emergency-recovery boundary and normal disconnect must
# not mutate retained forensic/session state in this boot.
mvc24pubd_normal_guard_release_intent_present() {
    (( $# == 0 )) || return 1
    case ${MVC24PUBD_SESSION_MODE:-none} in
        wireguard-protected)
            [[ ( -f /run/mvc-wireguard/protected-release-intent &&
                 ! -L /run/mvc-wireguard/protected-release-intent ) ||
               ( -f "$(mvc24pub_session_runtime_root)/wg-pre-d4-release-intent" &&
                 ! -L "$(mvc24pub_session_runtime_root)/wg-pre-d4-release-intent" ) ]]
            ;;
        openvpn-only|combined)
            [[ -f /run/mvc-completion/release-intent &&
               ! -L /run/mvc-completion/release-intent ]]
            ;;
        *) return 1 ;;
    esac
}

mvc24pubd_emergency_disarm_boundary_observed() {
    (( $# == 0 )) || return 1
    mvc24pubd_b4_all_absent || return 1
    ! mvc24pubd_normal_guard_release_intent_present
}

mvc24pubd_finalize_completed_marker() {
    (( $# == 0 )) || return 1
    local runtime file
    runtime=$(mvc24pub_session_runtime_root) || return 1
    file=${MVC24PUBD_COMPLETED_MARKER_FILE:-}
    if [[ -z $file ]]; then
        case ${MVC24PUBD_MARKER_KIND:-none} in
          active|transaction) file="$runtime/$MVC24PUBD_MARKER_KIND" ;;
        esac
    fi
    [[ $file == "$runtime/active" || $file == "$runtime/transaction" ]] || return 1
    [[ -d $runtime && ! -L $runtime && -f $file && ! -L $file ]] || return 1
    rm -f -- "$file" >/dev/null 2>&1 || :
    [[ ! -e $file && ! -L $file ]] || return 1
    rmdir -- "$runtime" >/dev/null 2>&1 || :
    [[ ! -e $runtime && ! -L $runtime ]]
}

mvc24pubd_acquire_existing_lock() {
    (( $# == 0 )) || return 1
    [[ -z ${MVC24GB2_FD:-} ]] || return 1
    mvc24gb2_root_scope && mvc24gb2_runtime_shape || return 1
    local dir fd
    dir=$(mvc24gb2_runtime) || return 1
    [[ $dir == /run/mvc-controller ]] || return 1
    exec {fd}< "$dir/controller.lock" || return 1
    if ! flock -n "$fd"; then exec {fd}>&-; return 1; fi
    MVC24GB2_FD=$fd
    mvc24gb2_lock_valid || { mvc24gb2_close; return 1; }
}

# Reconstruct nonsecret WireGuard ownership fields from the immutable runtime
# intent and current saved WG profile. The public marker is only cross-checked;
# it never supplies endpoint or AllowedIPs authority.
mvc24pubd_load_d4_intent() {
    (( $# == 0 )) || return 1
    local d4_runtime file
    d4_runtime=$(mvc24pub_wireguard_runtime_root) || return 1
    file=$d4_runtime/intent
    local -a rows=() allowed=()
    local boot userns netns mntns endpoint underlay_spec source_part gateway_part extra allowed_raw prefix
    [[ -d $d4_runtime && ! -L $d4_runtime &&
       $(stat -c '%u:%a:%h' "$d4_runtime") == '0:700:2' &&
       -f $file && ! -L $file && $(stat -c '%u:%a:%h' "$file") == '0:400:1' ]] || return 1
    mapfile -t rows < "$file" || return 1
    (( ${#rows[@]} == 14 )) || return 1
    [[ ${rows[0]} == mvc-c23ai-wireguard-intent-v1 &&
       ${rows[1]} == state=prepared-no-wireguard-mutation-yet &&
       ${rows[2]} == boot=* && ${rows[3]} == userns=* && ${rows[4]} == netns=* && ${rows[5]} == mntns=* &&
       ${rows[6]} == source_uuid=* && ${rows[7]} == source_sha=* &&
       ${rows[8]} == temp_name=* && ${rows[9]} == temp_uuid=* &&
       ${rows[10]} == wg_source=* && ${rows[11]} == endpoint=* &&
       ${rows[12]} == underlay=* && ${rows[13]} == allowedips=* ]] || return 1
    boot=$(cat /proc/sys/kernel/random/boot_id) || return 1
    userns=$(readlink /proc/self/ns/user) || return 1
    netns=$(readlink /proc/self/ns/net) || return 1
    mntns=$(readlink /proc/self/ns/mnt) || return 1
    [[ ${rows[2]} == "boot=$boot" && ${rows[3]} == "userns=$userns" &&
       ${rows[4]} == "netns=$netns" && ${rows[5]} == "mntns=$mntns" ]] || return 1

    MVC24GD4_SOURCE_UUID=${rows[6]#source_uuid=}
    MVC24GD4_SOURCE_SHA=${rows[7]#source_sha=}
    MVC24GD4_TEMP_NAME=${rows[8]#temp_name=}
    MVC24GD4_TEMP_UUID=${rows[9]#temp_uuid=}
    MVC24GD4_WG_SOURCE=${rows[10]#wg_source=}
    endpoint=${rows[11]#endpoint=}
    underlay_spec=${rows[12]#underlay=}
    allowed_raw=${rows[13]#allowedips=}
    [[ $MVC24GD4_SOURCE_UUID == "$MVC24PUBD_WG_SOURCE_UUID" &&
       $MVC24GD4_TEMP_UUID == "$MVC24PUBD_WG_TEMP_UUID" &&
       $MVC24GD4_TEMP_NAME == vpnks-wg && $MVC24GD4_SOURCE_SHA =~ ^[0-9a-f]{64}$ ]] || return 1
    [[ $endpoint == *:* && $endpoint != *:*:* ]] || return 1
    MVC24GD4_ENDPOINT_IP=${endpoint%:*}; MVC24GD4_ENDPOINT_PORT=${endpoint##*:}
    wg23_validate_ipv4 "$MVC24GD4_WG_SOURCE" && wg23_validate_ipv4 "$MVC24GD4_ENDPOINT_IP" &&
      [[ $MVC24GD4_ENDPOINT_PORT =~ ^[0-9]+$ ]] && (( MVC24GD4_ENDPOINT_PORT >= 1 && MVC24GD4_ENDPOINT_PORT <= 65535 )) || return 1
    IFS='|' read -r MVC24GD4_UNDERLAY source_part gateway_part extra <<< "$underlay_spec"
    [[ -z ${extra:-} && $source_part == source=* && $gateway_part == gateway=* ]] || return 1
    MVC24GD4_UNDERLAY_SOURCE=${source_part#source=}; MVC24GD4_UNDERLAY_GATEWAY=${gateway_part#gateway=}
    [[ $MVC24GD4_UNDERLAY == "$MVC24PUBD_UNDERLAY" ]] && mvc24gb1_valid_ifname "$MVC24GD4_UNDERLAY" &&
      wg23_validate_ipv4 "$MVC24GD4_UNDERLAY_SOURCE" || return 1
    [[ $MVC24GD4_UNDERLAY_GATEWAY == - ]] || wg23_validate_ipv4 "$MVC24GD4_UNDERLAY_GATEWAY" || return 1
    [[ -n $allowed_raw && $allowed_raw == *';' ]] || return 1
    IFS=';' read -r -a allowed <<< "$allowed_raw"
    (( ${#allowed[@]} >= 1 )) || return 1
    MVC24GD4_ALLOWED_IPS=()
    for prefix in "${allowed[@]}"; do
        [[ -n $prefix ]] || continue
        mvc24gd3_private_ipv4_prefix "$prefix" || return 1
        MVC24GD4_ALLOWED_IPS+=("$prefix")
    done
    (( ${#MVC24GD4_ALLOWED_IPS[@]} >= 1 )) || return 1

    # Teardown authority is the immutable same-boot combined-WireGuard intent plus the
    # authenticated public session marker, not the mutable saved source profile.
    # The operator may edit or delete the saved WG profile while MVC is active;
    # that is diagnostically interesting but must not strand authenticated MVC
    # residue. The exact endpoint, temporary UUID/name, underlay binding, WG
    # source and AllowedIPs required for cleanup were already frozen in that intent.
    MVC24GD4_SOURCE_FILE=
    MVC24GD4_RUNTIME=$d4_runtime
    MVC24GD4_TEMP_FILE=/run/NetworkManager/system-connections/vpnks-wg.nmconnection
    MVC24GD4_HOLD_PROTO=187
    MVC24GD4_HOLD_METRIC=4241
}

# Reconstruct immutable OpenVPN session identity without requiring the VPN to
# still be active. This narrower witness is used only after a published same-boot
# marker has authenticated the session, so an independently vanished OpenVPN
# tunnel can be classified as a failure rather than lost ownership.
mvc24pubd_rehydrate_openvpn_identity_locked() {
    (( $# == 0 )) || return 1
    mvc24gc3_transition_records_valid && mvc24gc7_read_intent && mvc24gc15_load_bound_intent &&
      mvc24gc15_candidate_digest_valid || return 1
    [[ $MVC24GC7_SOURCE_UUID == "$MVC24PUBD_OVPN_SOURCE_UUID" &&
       $MVC24GC7_CLONE_UUID == "$MVC24PUBD_OVPN_CLONE_UUID" &&
       $MVC24GC3_IFACE == "$MVC24PUBD_UNDERLAY" ]] || return 1
    MVC24GA3_PREPARED_SOURCE_UUID=$MVC24GC7_SOURCE_UUID
    MVC24GA3_PREPARED_CLONE_UUID=$MVC24GC7_CLONE_UUID
    MVC24GA3_SOURCE_SHA256=$MVC24GC7_SOURCE_SHA
    MVC24GA3_DERIVATIVE_SHA256=$MVC24GC7_CLONE_SHA
    MVC24GA_CLONE_UUID=$MVC24GC7_CLONE_UUID
    MVC24GA3_STAGE=prepared-nonsecret-parity-only
    MVC24GA3_AUTHORITY=none
    MVC24GA2_STATE=quarantined-exact-nonsecret-settings-verified
    local MVC24S_LOCK_HELD=1
    mvc24gc5_prepared_profile_witness && mvc24op_session_nm_identity &&
      [[ $MVC24OP_SESSION_NM_IDENTITY == "$MVC24GC7_NM_OWNER" ]] || return 1
}

mvc24pubd_rehydrate_openvpn_locked() {
    (( $# == 0 )) || return 1
    mvc24pubd_rehydrate_openvpn_identity_locked || return 1
    MVC24GC6_NM_SNAPSHOT=$(mvc24gc6_nm_ipv4_snapshot "$MVC24GC7_CLONE_UUID" "$MVC24GC7_NM_OWNER") || return 1
    MVC24GC6_ROUTE_SNAPSHOT=$(mvc24gc6_kernel_ipv4_snapshot "$MVC24GC3_IFACE" "$MVC24GC3_SOURCE" "$MVC24GC3_REMOTE") || return 1
    [[ -n $MVC24GC6_NM_SNAPSHOT && -n $MVC24GC6_ROUTE_SNAPSHOT ]] || return 1
}

# Exact post-publication OpenVPN-loss observation. The clone itself must still
# be the immutable owned temporary derivative, but it must not be active and no
# OpenVPN/tun carrier may remain. A combined session may still have only its
# exact authenticated WG connection active; every other managed VPN shape is
# refused. This function is read-only.

# Observe an authenticated MVC-owned OpenVPN clone that is still active without
# requiring its historical tunnel route/DNS/carrier shape to remain healthy.
# This is deliberately weaker than connect-time active-tunnel/protected-DNS
# readiness and stronger than merely seeing an active VPN: the immutable clone
# identity must already have been reconstructed, exactly one matching NM VPN may
# be active, and no foreign managed VPN/tun/tap/ppp/WireGuard connection may
# coexist. The exact MVC WireGuard connection is permitted only while a combined
# session is still being reconciled before OpenVPN stop.
#
# Unmanaged residual tunnel/process state is not treated as owned here. If it
# survives the exact clone stop, the stop transaction's final no-active-VPN
# witness refuses host-guard release and preserves fail-closed safety.
mvc24pubd_openvpn_owned_active_observed() {
    (( $# == 0 )) || return 1
    mvc24pub_disconnect_admission_witness || return 1
    case ${MVC24PUBD_STAGE:-idle} in
      observing-openvpn-owned|stopping-openvpn-convergent) ;;
      *) return 1 ;;
    esac
    local rows line uuid type name dev clone_seen=0 wg_seen=0
    MVC24GC23T_SOURCE_UUID=$MVC24GC7_SOURCE_UUID
    MVC24GC23T_CLONE_UUID=$MVC24GC7_CLONE_UUID
    MVC24GC23T_NM_OWNER=$MVC24GC7_NM_OWNER
    mvc24gc23t_clone_present "$MVC24GC7_CLONE_UUID" || return 1
    rows=$(nmcli --wait 10 --colors no -t -f UUID,TYPE,NAME,DEVICE connection show --active 2>/dev/null) || return 1
    while IFS= read -r line; do
        [[ -n $line ]] || continue
        IFS=: read -r uuid type name dev <<< "$line"
        case ${type,,} in
          vpn)
            [[ $uuid == "$MVC24GC7_CLONE_UUID" && $name == vpnks-ovpn ]] || return 1
            clone_seen=$((clone_seen+1))
            ;;
          tun)
            [[ $name == tun-vpnks && $dev == tun-vpnks ]] || return 1
            ;;
          tap|ppp) return 1 ;;
          wireguard)
            if [[ ${MVC24PUBD_SESSION_MODE:-none} == combined &&
                  $uuid == "$MVC24PUBD_WG_TEMP_UUID" && $name == vpnks-wg && $dev == vpnks-wg ]]; then
                wg_seen=$((wg_seen+1))
            else
                return 1
            fi
            ;;
        esac
    done <<< "$rows"
    (( clone_seen == 1 && wg_seen <= 1 ))
}

# Fresh-process convergence variant of the normal OpenVPN stop transaction.
# The ordinary start-composition entry requires a fully healthy protected OpenVPN
# observation; disconnect no longer needs that readiness property. Once same-boot
# public ownership is authenticated and the exact clone is observed active, this
# path journals the same stop intent, proves the exact protected OUTPUT/foreign
# nftables state, commits the endpoint-only guard handback, stops only the
# authenticated clone once, then judges success from the authoritative no-VPN
# plus exact handback post-state.
mvc24pubd_stop_openvpn_convergent() {
    (( $# == 0 )) || return 1
    [[ ${MVC24PUBD_STAGE:-} == stopping-openvpn-convergent ]] || return 1
    mvc24pub_disconnect_admission_witness || return 1
    [[ ! -e /run/mvc-disconnect && ! -L /run/mvc-disconnect &&
       ! -e /run/mvc-completion && ! -L /run/mvc-completion &&
       $(stat -f -c %T /dev/shm) == tmpfs ]] || return 1
    mvc24pubd_openvpn_owned_active_observed || return 1
    local scratch batch a b success=1 nm_stop_rc
    scratch=$(umask 077; mktemp -d /dev/shm/mvc-c19-converge.XXXXXXXX) || return 1
    [[ -d $scratch && ! -L $scratch && -O $scratch && $(stat -c %a -- "$scratch") == 700 ]] || return 1
    batch=$scratch/handback.nft a=$scratch/first.json b=$scratch/second.json
    if ! (umask 077; set -C; : > "$batch") ||
       ! mvc24gc19_write_c1_handback "$MVC24GC3_IFACE" "$MVC24GC3_SOURCE" "$MVC24GC3_REMOTE" "$MVC24GC3_PORT" "$MVC24GC3_PROTO" "$batch" ||
       ! nft --check --file "$batch" >/dev/null 2>&1; then success=0; fi
    if (( success == 1 )); then
        mvc24gb1_capture_nft "$a" && mvc24gb1_capture_nft "$b" &&
          mvc24gc19_kernel_witness c11 "$a" "$b" || success=0
    fi
    if (( success == 1 )); then
        mvc24gc19_publish_intent "$batch" && mvc24gc19_candidate_matches_intent "$batch" || success=0
    fi
    if (( success == 1 )); then
        MVC24GC19_ATTEMPTED=yes
        MVC24GC19_STAGE=handback-commit-attempted-uncertain
        nft --file "$batch" >/dev/null 2>&1 || success=0
    fi
    if (( success == 1 )); then
        mvc24gb1_capture_nft "$a" && mvc24gb1_capture_nft "$b" &&
          mvc24gc19_kernel_witness c1 "$a" "$b" && mvc24gc19_intent_valid || success=0
    fi
    if (( success == 1 )); then
        MVC24GC19_STAGE=c1-quarantine-verified-nm-disconnect-attempted-uncertain
        if mvc24gc19_nm_stop "$MVC24GC7_CLONE_UUID"; then nm_stop_rc=0; else nm_stop_rc=$?; fi
        MVC24GC19_NM_STOP_EXIT_STATUS=$nm_stop_rc
        mvc24gc19_observe_disconnect_poststate "$a" "$b" || success=0
    fi
    rm -f -- "$batch" "$a" "$b" || success=0
    rmdir -- "$scratch" || success=0
    if (( success == 1 )); then
        MVC24GC19_STAGE=openvpn-stopped-c1-guard-retained-no-release-authority
        MVC24GC19_AUTHORITY=none
        MVC24GCO_STAGE=protected-stopped-c1-held-finalize-pending
        return 0
    fi
    return 1
}
mvc24pubd_openvpn_absent_observed() {
    (( $# == 0 )) || return 1
    mvc24pub_disconnect_admission_witness || return 1
    [[ ${MVC24PUBD_STAGE:-} == observing-openvpn-dropout ]] || return 1
    local rows line uuid type name dev foreign=0 wg_seen=0
    MVC24GC23T_SOURCE_UUID=$MVC24GC7_SOURCE_UUID
    MVC24GC23T_CLONE_UUID=$MVC24GC7_CLONE_UUID
    MVC24GC23T_NM_OWNER=$MVC24GC7_NM_OWNER
    mvc24gc23t_clone_present "$MVC24GC7_CLONE_UUID" || return 1
    rows=$(nmcli --wait 10 --colors no -t -f UUID,TYPE,NAME,DEVICE connection show --active 2>/dev/null) || return 1
    while IFS= read -r line; do
        [[ -n $line ]] || continue
        IFS=: read -r uuid type name dev <<< "$line"
        case $type in
          vpn|tun|tap|ppp) foreign=1 ;;
          wireguard)
            if [[ ${MVC24PUBD_SESSION_MODE:-none} == combined &&
                  $uuid == "$MVC24PUBD_WG_TEMP_UUID" && $name == vpnks-wg && $dev == vpnks-wg ]]; then
                wg_seen=$((wg_seen+1))
            else
                foreign=1
            fi
            ;;
        esac
    done <<< "$rows"
    (( foreign == 0 && wg_seen <= 1 )) || return 1
    ip link show dev tun-vpnks >/dev/null 2>&1 && return 1
    if pgrep -x openvpn >/dev/null 2>&1; then return 1; fi
    return 0
}

# Adopt an already-absent OpenVPN into the ordinary stop/finalization pipeline.
# First prove the exact protected OUTPUT state, journal a truthful alternative
# stop intent, atomically restore the endpoint-only guard, prove OpenVPN is still
# absent, and only then mark the session as guard-held/finalization-pending. No
# NetworkManager down is issued.
mvc24pubd_adopt_openvpn_absence_to_c1() {
    (( $# == 0 )) || return 1
    [[ ${MVC24PUBD_STAGE:-} == adopting-openvpn-absence ]] || return 1
    mvc24pub_disconnect_admission_witness || return 1
    [[ ! -e /run/mvc-disconnect && ! -L /run/mvc-disconnect &&
       ! -e /run/mvc-completion && ! -L /run/mvc-completion &&
       $(stat -f -c %T /dev/shm) == tmpfs ]] || return 1
    local scratch batch a b success=1
    scratch=$(umask 077; mktemp -d /dev/shm/mvc-c24a-absent.XXXXXXXX) || return 1
    [[ -d $scratch && ! -L $scratch && -O $scratch && $(stat -c %a -- "$scratch") == 700 ]] || return 1
    batch=$scratch/handback.nft a=$scratch/first.json b=$scratch/second.json
    if ! (umask 077; set -C; : > "$batch") ||
       ! mvc24gc19_write_c1_handback "$MVC24GC3_IFACE" "$MVC24GC3_SOURCE" "$MVC24GC3_REMOTE" "$MVC24GC3_PORT" "$MVC24GC3_PROTO" "$batch" ||
       ! nft --check --file "$batch" >/dev/null 2>&1; then success=0; fi
    if (( success == 1 )); then
        mvc24gb1_capture_nft "$a" && mvc24gb1_capture_nft "$b" &&
          mvc24gc19_kernel_witness c11 "$a" "$b" || success=0
    fi
    if (( success == 1 )); then
        mvc24gc19_publish_absent_intent "$batch" "$MVC24PUBD_MARKER_KIND" || success=0
    fi
    if (( success == 1 )); then
        MVC24GC19_ATTEMPTED=yes
        MVC24GC19_STAGE=handback-commit-attempted-uncertain-openvpn-already-absent
        nft --file "$batch" >/dev/null 2>&1 || success=0
    fi
    if (( success == 1 )); then
        mvc24gb1_capture_nft "$a" && mvc24gb1_capture_nft "$b" &&
          mvc24gc19_kernel_witness c1 "$a" "$b" && mvc24gc19_intent_valid || success=0
    fi
    if (( success == 1 )); then
        MVC24PUBD_STAGE=observing-openvpn-dropout
        mvc24pubd_openvpn_absent_observed || success=0
        MVC24PUBD_STAGE=adopting-openvpn-absence
    fi
    rm -f -- "$batch" "$a" "$b" || success=0
    rmdir -- "$scratch" || success=0
    if (( success == 1 )); then
        MVC24GC19_NM_STOP_EXIT_STATUS=not-needed-openvpn-already-absent
        MVC24GC19_POST_STOP_OBSERVATION=verified-openvpn-already-absent
        MVC24GC19_STAGE=openvpn-stopped-c1-guard-retained-no-release-authority
        MVC24GCO_STAGE=protected-stopped-c1-held-finalize-pending
        return 0
    fi
    return 1
}

mvc24pub_disconnect_admission_witness() {
    (( $# == 0 )) || return 1
    [[ ${MVC24PUBD_OPERATION:-none} == disconnect &&
       ${MVC24PUBD_APPROVAL:-none} == approved-process-local &&
       ${MVC24PUBD_AUTHORITY:-none} == public-explicit-disconnect ]] || return 1
    case ${MVC24PUBD_STAGE:-idle} in
      reobserving-dual-active|tearing-down-wireguard|reconciling-dual-wireguard|reconciling-partial-wireguard|observing-published-wireguard-dropout|reconciling-published-wireguard-dropout|reobserving-openvpn-after-wireguard|reobserving-openvpn-only|stopping-openvpn|releasing-private-holds|completing-session|observing-openvpn-dropout|observing-openvpn-owned|reconciling-openvpn-dropout-wireguard|reconciling-openvpn-convergence-wireguard|stopping-openvpn-convergent|adopting-openvpn-absence) ;;
      *) return 1 ;;
    esac
    mvc24gb2_root_scope && mvc24gb2_lock_valid
}

mvc24gco_public_disconnect_enabled() {
    (( $# == 0 )) || return 1
    [[ ${MVC24GCO_MODE:-disabled} == public-live-fresh-disconnect &&
       ${MVC24GCO_AUTHORITY:-none} == public-explicit-disconnect ]] || return 1
    mvc24pub_disconnect_admission_witness
}

# Final aggregate composition binding for the public runtime. This module is
# sourced after public CONNECT, preserves every earlier admission branch, and
# adds explicit fresh-process DISCONNECT authority.
mvc24gco_enabled() {
    (( $# == 0 )) || return 1
    mvc24gco_offline_enabled || mvc24gco_private_live_enabled ||
      mvc24gco_public_live_enabled || mvc24gco_public_disconnect_enabled
}

mvc24gd4_authority_witness() {
    (( $# == 0 )) || return 1
    local admitted=no
    if [[ ${MVC24GCU_AUTHORITY:-none} == private-local-console &&
          ${MVC24GCU_APPROVAL:-none} == approved-process-local &&
          ${MVC24GCU_OPERATION:-none} == session &&
          ${MVC24GCO_MODE:-disabled} == private-live-local-console &&
          ${MVC24GCO_AUTHORITY:-none} == private-local-console &&
          ${MVC24GCO_STAGE:-} == protected-openvpn-observed &&
          ${MVC24GC17_STAGE:-} == protected-ovpn-stages-observed-no-operational-authority ]]; then
        mvc24gcu_live_admission_witness || return 1
        admitted=yes
    elif [[ ${MVC24GCO_MODE:-disabled} == public-live-explicit-command &&
            ${MVC24GCO_AUTHORITY:-none} == public-explicit-connect &&
            ${MVC24GCO_STAGE:-} == protected-openvpn-observed &&
            ${MVC24GC17_STAGE:-} == protected-ovpn-stages-observed-no-operational-authority ]]; then
        mvc24pub_connect_admission_witness || return 1
        admitted=yes
    elif [[ ${MVC24PUBC_MODE:-none} == wireguard-protected &&
            ${MVC24PUBC_OPERATION:-none} == connect &&
            ${MVC24PUBC_APPROVAL:-none} == approved-process-local &&
            ${MVC24PUBC_AUTHORITY:-none} == public-explicit-connect &&
            ${MVC24PUBC_STAGE:-} == starting-wireguard ]]; then
        mvc24pub_connect_admission_witness || return 1
        admitted=yes
    elif [[ ${MVC24PUBC_MODE:-none} == wireguard-split &&
            ${MVC24PUBC_OPERATION:-none} == connect &&
            ${MVC24PUBC_APPROVAL:-none} == approved-process-local &&
            ${MVC24PUBC_AUTHORITY:-none} == public-explicit-connect &&
            ${MVC24PUBC_STAGE:-} == starting-wireguard-split ]]; then
        mvc24pub_connect_admission_witness && mvc24gws_lock_valid || return 1
        admitted=split
    elif [[ ${MVC24PUBD_SESSION_MODE:-none} == wireguard-split &&
            ${MVC24PUBD_OPERATION:-none} == disconnect &&
            ${MVC24PUBD_APPROVAL:-none} == approved-process-local &&
            ${MVC24PUBD_AUTHORITY:-none} == public-explicit-disconnect &&
            ( ${MVC24PUBD_STAGE:-} == reobserving-wireguard-split || ${MVC24PUBD_STAGE:-} == stopping-wireguard-split || ${MVC24PUBD_STAGE:-} == resuming-wireguard-split-runtime-retirement ) ]]; then
        mvc24gws_lock_valid || return 1
        admitted=split
    elif [[ ${MVC24GCO_MODE:-disabled} == public-live-fresh-disconnect &&
            ${MVC24GCO_AUTHORITY:-none} == public-explicit-disconnect &&
            ${MVC24GCO_STAGE:-} == protected-openvpn-observed &&
            ${MVC24GC17_STAGE:-} == protected-ovpn-stages-observed-no-operational-authority ]]; then
        mvc24pub_disconnect_admission_witness || return 1
        admitted=yes
    elif [[ ${MVC24GCO_MODE:-disabled} == public-live-fresh-disconnect &&
            ${MVC24GCO_AUTHORITY:-none} == public-explicit-disconnect &&
            ${MVC24GCO_STAGE:-} == protected-openvpn-absent-reconciliation &&
            ${MVC24PUBD_STAGE:-} == reconciling-openvpn-dropout-wireguard ]]; then
        mvc24pub_disconnect_admission_witness || return 1
        admitted=yes
    elif [[ ${MVC24GCO_MODE:-disabled} == public-live-fresh-disconnect &&
            ${MVC24GCO_AUTHORITY:-none} == public-explicit-disconnect &&
            ${MVC24GCO_STAGE:-} == protected-openvpn-convergence &&
            ${MVC24PUBD_STAGE:-} == reconciling-openvpn-convergence-wireguard ]]; then
        mvc24pub_disconnect_admission_witness || return 1
        admitted=yes
    fi
    [[ $admitted == yes || $admitted == split ]] || return 1
    if [[ $admitted == split ]]; then
        mvc24gb2_root_scope && mvc24gws_lock_valid
    else
        mvc24gb2_root_scope && mvc24gb2_lock_valid
    fi
}

# Final post-OpenVPN WireGuard-cleanup admission witness for this source order.
# It preserves local-composition behavior, adds fresh public DISCONNECT, and
# retains same-process public CONNECT cleanup authority.
mvc24gd4_post_openvpn_cleanup_witness() {
    (( $# == 0 )) || return 1
    if [[ ${MVC24GCU_AUTHORITY:-none} == private-local-console &&
          ${MVC24GCU_APPROVAL:-none} == approved-process-local &&
          ${MVC24GCU_OPERATION:-none} == session &&
          ${MVC24GCO_MODE:-disabled} == private-live-local-console &&
          ${MVC24GCO_AUTHORITY:-none} == private-local-console &&
          ${MVC24GCO_STAGE:-} == protected-stopped-c1-held-finalize-pending &&
          ${MVC24GCU_STAGE:-} == stopped-c1-held &&
          ${MVC24GC19_STAGE:-} == openvpn-stopped-c1-guard-retained-no-release-authority ]]; then
        mvc24gb2_root_scope && mvc24gb2_lock_valid && mvc24gb4_no_active_vpn
        return
    fi
    if [[ ${MVC24GCO_MODE:-disabled} == public-live-fresh-disconnect &&
          ${MVC24GCO_AUTHORITY:-none} == public-explicit-disconnect &&
          ${MVC24GCO_STAGE:-} == protected-stopped-c1-held-finalize-pending &&
          ${MVC24GC19_STAGE:-} == openvpn-stopped-c1-guard-retained-no-release-authority &&
          ${MVC24PUBD_STAGE:-} == releasing-private-holds ]]; then
        mvc24pub_disconnect_admission_witness && mvc24gb4_no_active_vpn
        return
    fi
    [[ ${MVC24GCO_MODE:-disabled} == public-live-explicit-command &&
       ${MVC24GCO_AUTHORITY:-none} == public-explicit-connect &&
       ${MVC24GCO_STAGE:-} == protected-stopped-c1-held-finalize-pending &&
       ${MVC24GC19_STAGE:-} == openvpn-stopped-c1-guard-retained-no-release-authority &&
       ${MVC24PUBC_STAGE:-} == cleanup-releasing-private-holds ]] || return 1
    mvc24pub_connect_admission_witness && mvc24gb4_no_active_vpn
}

mvc24pubd_reobserve_openvpn_after_wg() {
    (( $# == 0 )) || return 1
    [[ ${MVC24GD4_STAGE:-} == wireguard-residue-removed-openvpn-protected-private-hold ]] || return 1
    # Reconcile the protected-output transition journal and current OpenVPN state
    # after combined WireGuard teardown has restored the pure OpenVPN guard.
    # Proto-187 holds are routing state only.
    mvc24gc15_reconcile_locked || return 1
    [[ ${MVC24GC15_STAGE:-} == c13-intent-present-tunnel-output-policy-reobserved-dns-unverified ]] || return 1
    MVC24GC7_STAGE=active-nm-and-ipv4-observed-bootstrap-only
    MVC24GC7_AUTHORITY=none
    MVC24GC9_STAGE=active-nm-ipv4-observed-endpoint-only-guard
    MVC24GC9_AUTHORITY=none
    MVC24GC13_STAGE=atomic-ipv4-tunnel-output-observed-dns-unverified
    MVC24GC13_AUTHORITY=none
    MVC24GC17_STAGE=protected-ovpn-stages-observed-no-operational-authority
    MVC24GC17_AUTHORITY=none
    # Refresh active-tunnel snapshots from the now-pure OpenVPN state, then use
    # the bounded protected-DNS observer. It rechecks the exact protected-output
    # policy itself.
    MVC24GC6_NM_SNAPSHOT=$(mvc24gc6_nm_ipv4_snapshot "$MVC24GC7_CLONE_UUID" "$MVC24GC7_NM_OWNER") || return 1
    MVC24GC6_ROUTE_SNAPSHOT=$(mvc24gc6_kernel_ipv4_snapshot "$MVC24GC3_IFACE" "$MVC24GC3_SOURCE" "$MVC24GC3_REMOTE") || return 1
    mvc24gc16_observe_locked || return 1
    [[ ${MVC24GC16_AUTHORITY:-} == none &&
       ( ${MVC24GC16_STAGE:-} == direct-glibc-vpn-dns-observed-no-traffic-authority ||
         ${MVC24GC16_STAGE:-} == conditional-arch-nss-vpn-dns-observed-no-traffic-authority ) ]]
}

mvc24pubd_reobserve_openvpn_only() {
    (( $# == 0 )) || return 1
    mvc24gc15_reconcile_locked || return 1
    [[ ${MVC24GC15_STAGE:-} == c13-intent-present-tunnel-output-policy-reobserved-dns-unverified ]] || return 1
    MVC24GC7_STAGE=active-nm-and-ipv4-observed-bootstrap-only
    MVC24GC7_AUTHORITY=none
    MVC24GC9_STAGE=active-nm-ipv4-observed-endpoint-only-guard
    MVC24GC9_AUTHORITY=none
    MVC24GC13_STAGE=atomic-ipv4-tunnel-output-observed-dns-unverified
    MVC24GC13_AUTHORITY=none
    MVC24GC17_STAGE=protected-ovpn-stages-observed-no-operational-authority
    MVC24GC17_AUTHORITY=none
    MVC24GC6_NM_SNAPSHOT=$(mvc24gc6_nm_ipv4_snapshot "$MVC24GC7_CLONE_UUID" "$MVC24GC7_NM_OWNER") || return 1
    MVC24GC6_ROUTE_SNAPSHOT=$(mvc24gc6_kernel_ipv4_snapshot "$MVC24GC3_IFACE" "$MVC24GC3_SOURCE" "$MVC24GC3_REMOTE") || return 1
    mvc24gc16_observe_locked || return 1
    [[ ${MVC24GC16_AUTHORITY:-} == none &&
       ( ${MVC24GC16_STAGE:-} == direct-glibc-vpn-dns-observed-no-traffic-authority ||
         ${MVC24GC16_STAGE:-} == conditional-arch-nss-vpn-dns-observed-no-traffic-authority ) ]]
}

mvc24pubd_finalize_transaction() {
    (( $# == 0 )) || return 1
    local runtime
    runtime=$(mvc24pub_session_runtime_root) || return 1
    [[ ${MVC24GCO_STAGE:-} == completed-session-archived-sameboot-ready &&
       -d $runtime && ! -L $runtime && -f $runtime/transaction && ! -L $runtime/transaction ]] || return 1
    rm -f -- "$runtime/transaction" >/dev/null 2>&1 || :
    [[ ! -e $runtime/transaction && ! -L $runtime/transaction ]] || return 1
    rmdir -- "$runtime" >/dev/null 2>&1 || :
    [[ ! -e $runtime && ! -L $runtime ]]
}

mvc24pubd_finalize_prepared_transaction_if_clean() {
    (( $# == 0 )) || return 1
    local runtime p
    runtime=$(mvc24pub_session_runtime_root) || return 1
    [[ ${MVC24PUBD_TRANSACTION_STATE:-} == prepared-before-mutation &&
       -d $runtime && ! -L $runtime && -f $runtime/transaction && ! -L $runtime/transaction ]] || return 1
    for p in /run/mvc-controller /run/mvc-activation /run/mvc-output-transition \
             /run/mvc-disconnect /run/mvc-completion /run/mvc-wireguard; do
        [[ ! -e $p && ! -L $p ]] || return 1
    done
    rm -f -- "$runtime/transaction" || return 1
    rmdir -- "$runtime" || return 1
}

mvc24pubd_finalize_marker() {
    (( $# == 0 )) || return 1
    local runtime
    runtime=$(mvc24pub_session_runtime_root) || return 1
    [[ ${MVC24GCO_STAGE:-} == completed-session-archived-sameboot-ready &&
       ${MVC24GD4_STAGE:-} == wireguard-teardown-complete-openvpn-stopped-no-private-hold &&
       -d $runtime && ! -L $runtime && -f $runtime/active && ! -L $runtime/active ]] || return 1
    rm -f -- "$runtime/active" >/dev/null 2>&1 || :
    [[ ! -e $runtime/active && ! -L $runtime/active ]] || return 1
    rmdir -- "$runtime" >/dev/null 2>&1 || :
    [[ ! -e $runtime && ! -L $runtime ]]
}

mvc24pubd_consume_authority() {
    MVC24PUBD_APPROVAL=consumed
    MVC24PUBD_AUTHORITY=none
    [[ ${MVC24GCO_MODE:-} == public-live-fresh-disconnect ]] && MVC24GCO_AUTHORITY=none
}

mvc24pubd_disconnect_once() {
    (( $# == 0 )) || return 1
    [[ ${MVC24PUBD_ATTEMPTED:-no} == no ]] || return 1
    MVC24PUBD_ATTEMPTED=yes
    MVC24PUBD_OPERATION=disconnect
    MVC24PUBD_STAGE=authenticating-durable-session
    if ! mvc24pubd_parse_session_marker; then
        if mvc24pubd_parse_completed_session_marker; then
            MVC24PUBD_STAGE=retiring-completed-public-marker
            if mvc24pubd_finalize_completed_marker; then
                MVC24PUBD_STAGE=public-completed-session-marker-retired-sameboot-ready
                return 0
            fi
            MVC24PUBD_STAGE=completed-public-marker-retirement-refused
            return 1
        elif mvc24pub_baseline_clean_readonly; then
            MVC24PUBD_STAGE=already-clean-baseline
            return 0
        else
            MVC24PUBD_STAGE=durable-session-authentication-refused
            return 1
        fi
    fi

    if [[ ${MVC24PUBD_MARKER_KIND:-none} == transaction &&
          ${MVC24PUBD_TRANSACTION_STATE:-none} == prepared-before-mutation ]]; then
        if [[ ${MVC24PUBD_SESSION_MODE:-none} == wireguard-protected ]]; then
            if mvc24pubd_finalize_prepared_transaction_if_clean; then
                MVC24PUBD_STAGE=public-wireguard-protected-prepared-clean-no-mutation
                return 0
            fi
            if ! mvc24pubd_acquire_existing_lock; then
                MVC24PUBD_STAGE=wireguard-protected-partial-start-lock-refused
                return 1
            fi
            if mvc24pubd_emergency_disarm_boundary_observed; then
                MVC24PUBD_STAGE=emergency-disarm-recovery-required
                mvc24gb2_close >/dev/null 2>&1 || true
                return 1
            fi
            MVC24PUBD_APPROVAL=approved-process-local
            MVC24PUBD_AUTHORITY=public-explicit-disconnect
            MVC24GD4_TEMP_NAME=vpnks-wg
            MVC24GD4_TEMP_UUID=$MVC24PUBD_WG_TEMP_UUID
            MVC24GD4_TEMP_FILE=/run/NetworkManager/system-connections/vpnks-wg.nmconnection
            if [[ -e $(mvc24pub_wireguard_runtime_root) || -L $(mvc24pub_wireguard_runtime_root) ]]; then
                MVC24PUBD_STAGE=reconstructing-wireguard-protected-partial-start
                if ! mvc24pubd_load_d4_intent; then
                    MVC24PUBD_STAGE=wireguard-protected-partial-start-d4-reconstruction-refused
                    mvc24pubd_consume_authority
                    mvc24gb2_close
                    return 1
                fi
                MVC24GD4_ATTEMPTED=yes
                MVC24GWG_ATTEMPTED=yes
                MVC24PUBD_STAGE=stopping-wireguard-protected-partial-start
                if mvc24gwg_stop_once; then
                    MVC24PUBD_STAGE=public-wireguard-protected-partial-start-clean-baseline-restored
                    mvc24pubd_consume_authority
                    return 0
                fi
                MVC24PUBD_STAGE="wireguard-protected-partial-start-stop-failed-${MVC24GWG_STAGE:-unknown}"
            else
                MVC24PUBD_STAGE=reconciling-wireguard-protected-pre-d4-partial-start
                if mvc24gwg_reconcile_pre_d4_partial_start_once; then
                    MVC24PUBD_STAGE=public-wireguard-protected-pre-d4-partial-start-clean-baseline-restored
                    mvc24pubd_consume_authority
                    return 0
                fi
                MVC24PUBD_STAGE="wireguard-protected-pre-d4-partial-start-reconciliation-refused-${MVC24GWG_STAGE:-unknown}"
            fi
            mvc24pubd_consume_authority
            mvc24gb2_close
            return 1
        fi
        if [[ -f $(mvc24pube_preclone_retire_intent_path) && ! -L $(mvc24pube_preclone_retire_intent_path) ]]; then
            MVC24PUBD_APPROVAL=approved-process-local
            MVC24PUBD_AUTHORITY=public-explicit-disconnect
            MVC24PUBD_STAGE=resuming-pre-c7-runtime-retirement
            if mvc24pube_preclone_retire_archive_continue; then
                MVC24PUBD_STAGE=public-pre-c7-openvpn-start-clean-baseline-restored
                MVC24PUBD_APPROVAL=consumed
                MVC24PUBD_AUTHORITY=none
                return 0
            fi
            MVC24PUBD_STAGE=pre-c7-runtime-retirement-refused
            MVC24PUBD_APPROVAL=consumed
            MVC24PUBD_AUTHORITY=none
            return 1
        fi
        if [[ -f $(mvc24pube_retire_intent_path) && ! -L $(mvc24pube_retire_intent_path) ]]; then
            MVC24PUBD_APPROVAL=approved-process-local
            MVC24PUBD_AUTHORITY=public-explicit-disconnect
            MVC24PUBD_STAGE=resuming-incomplete-openvpn-runtime-retirement
            if mvc24pube_retire_archive_continue; then
                MVC24PUBD_STAGE=public-incomplete-openvpn-start-clean-baseline-restored
                MVC24PUBD_APPROVAL=consumed
                MVC24PUBD_AUTHORITY=none
                return 0
            fi
            MVC24PUBD_STAGE=incomplete-openvpn-runtime-retirement-refused
            MVC24PUBD_APPROVAL=consumed
            MVC24PUBD_AUTHORITY=none
            return 1
        fi
        if mvc24pubd_finalize_prepared_transaction_if_clean; then
            MVC24PUBD_STAGE=public-partial-session-clean-no-mutation
            return 0
        fi
        if ! mvc24pubd_acquire_existing_lock; then
            MVC24PUBD_STAGE=prepared-transaction-live-state-lock-refused
            return 1
        fi
        MVC24PUBD_APPROVAL=approved-process-local
        MVC24PUBD_AUTHORITY=public-explicit-disconnect
        if mvc24pube_preclone_intent_present && ! mvc24pube_c7_intent_present; then
            MVC24PUBD_STAGE=reconciling-pre-c7-openvpn-start
            if mvc24pube_reconcile_pre_c7_locked; then
                MVC24PUBD_STAGE=public-pre-c7-openvpn-start-clean-baseline-restored
                MVC24PUBD_APPROVAL=consumed
                MVC24PUBD_AUTHORITY=none
                return 0
            fi
            MVC24PUBD_STAGE=pre-c7-openvpn-start-reconciliation-refused
        else
            MVC24PUBD_STAGE=reconciling-incomplete-openvpn-start
            if mvc24pube_reconcile_incomplete_start_locked; then
                MVC24PUBD_STAGE=public-incomplete-openvpn-start-clean-baseline-restored
                MVC24PUBD_APPROVAL=consumed
                MVC24PUBD_AUTHORITY=none
                return 0
            fi
            MVC24PUBD_STAGE=incomplete-openvpn-start-reconciliation-refused
        fi
        MVC24PUBD_APPROVAL=consumed
        MVC24PUBD_AUTHORITY=none
        mvc24gb2_close >/dev/null 2>&1 || true
        return 1
    fi

    if [[ ${MVC24PUBD_MARKER_KIND:-none} == transaction &&
          ${MVC24PUBD_TRANSACTION_STATE:-none} == wireguard-split-prepared &&
          ${MVC24PUBD_SESSION_MODE:-none} == wireguard-split ]]; then
        if ! mvc24gws_lock_reopen; then
            MVC24PUBD_STAGE=wireguard-split-prepared-lock-refused
            return 1
        fi
        MVC24PUBD_APPROVAL=approved-process-local
        MVC24PUBD_AUTHORITY=public-explicit-disconnect
        MVC24PUBD_STAGE=reobserving-wireguard-split-prepared
        if mvc24gws_prepared_clean_observed; then
            if ! mvc24gws_retire_prepared_once; then
                MVC24PUBD_STAGE=wireguard-split-prepared-retirement-refused
                mvc24pubd_consume_authority
                mvc24gws_lock_close
                return 1
            fi
            MVC24PUBD_STAGE=public-wireguard-split-prepared-clean-no-mutation
            mvc24pubd_consume_authority
            return 0
        fi
        if [[ -e $(mvc24pub_wireguard_runtime_root) || -L $(mvc24pub_wireguard_runtime_root) ]]; then
            if ! mvc24pubd_load_d4_intent; then
                MVC24PUBD_STAGE=wireguard-split-partial-start-d4-reconstruction-refused
                mvc24pubd_consume_authority
                mvc24gws_lock_close
                return 1
            fi
            if mvc24gws_network_clean_retirement_pending_observed; then
                MVC24PUBD_STAGE=resuming-wireguard-split-runtime-retirement
                if mvc24gws_retire_runtime_once; then
                    MVC24PUBD_STAGE=public-wireguard-split-session-complete-sameboot-ready
                    mvc24pubd_consume_authority
                    return 0
                fi
                MVC24PUBD_STAGE=wireguard-split-runtime-retirement-resume-refused
                mvc24pubd_consume_authority
                mvc24gws_lock_close
                return 1
            fi
            MVC24GD4_ATTEMPTED=yes
            MVC24GWS_ATTEMPTED=yes
            MVC24PUBD_STAGE=stopping-wireguard-split-partial-start
            if mvc24gws_stop_once; then
                MVC24PUBD_STAGE=public-wireguard-split-partial-start-clean-baseline-restored
                mvc24pubd_consume_authority
                return 0
            fi
            MVC24PUBD_STAGE="wireguard-split-partial-start-stop-failed-${MVC24GWS_STAGE:-unknown}"
            mvc24pubd_consume_authority
            mvc24gws_lock_close
            return 1
        fi
        MVC24PUBD_STAGE=wireguard-split-partial-start-recovery-required
        mvc24pubd_consume_authority
        mvc24gws_lock_close
        return 1
    fi

    if [[ ${MVC24PUBD_MARKER_KIND:-none} == transaction &&
          ${MVC24PUBD_TRANSACTION_STATE:-none} == wireguard-split &&
          ${MVC24PUBD_SESSION_MODE:-none} == wireguard-split ]]; then
        if ! mvc24gws_lock_reopen; then
            MVC24PUBD_STAGE=wireguard-split-lock-refused
            return 1
        fi
        MVC24PUBD_APPROVAL=approved-process-local
        MVC24PUBD_AUTHORITY=public-explicit-disconnect
        MVC24PUBD_STAGE=reconstructing-wireguard-split
        if ! mvc24pubd_load_d4_intent; then
            MVC24PUBD_STAGE=wireguard-split-reconstruction-refused
            mvc24pubd_consume_authority
            mvc24gws_lock_close
            return 1
        fi
        MVC24GD4_ATTEMPTED=yes
        MVC24GWS_ATTEMPTED=yes
        MVC24PUBD_STAGE=stopping-wireguard-split
        if ! mvc24gws_stop_once; then
            MVC24PUBD_STAGE="wireguard-split-stop-failed-${MVC24GWS_STAGE:-unknown}"
            mvc24pubd_consume_authority
            mvc24gws_lock_close
            return 1
        fi
        MVC24PUBD_STAGE=public-wireguard-split-session-complete-sameboot-ready
        mvc24pubd_consume_authority
        return 0
    fi

    if ! mvc24pubd_acquire_existing_lock; then
        MVC24PUBD_STAGE=durable-session-lock-refused
        return 1
    fi

    # Emergency host-guard absence is never adopted as normal-disconnect cleanup
    # authority. The independent recovery tool owns authenticated post-disarm
    # finalization and may retire the failed session separately. The only normal
    # disconnect exception is an interrupted teardown that already published its
    # authenticated guard-release intent; downstream code validates that intent.
    if mvc24pubd_emergency_disarm_boundary_observed; then
        MVC24PUBD_STAGE=emergency-disarm-recovery-required
        mvc24gb2_close >/dev/null 2>&1 || true
        return 1
    fi

    if [[ ${MVC24PUBD_MARKER_KIND:-none} == transaction &&
          ${MVC24PUBD_TRANSACTION_STATE:-none} == wireguard-protected &&
          ${MVC24PUBD_SESSION_MODE:-none} == wireguard-protected ]]; then
        MVC24PUBD_APPROVAL=approved-process-local
        MVC24PUBD_AUTHORITY=public-explicit-disconnect
        MVC24PUBD_STAGE=reconstructing-wireguard-protected
        if ! mvc24pubd_load_d4_intent; then
            MVC24PUBD_STAGE=wireguard-protected-reconstruction-refused
            mvc24pubd_consume_authority
            mvc24gb2_close
            return 1
        fi
        MVC24GD4_ATTEMPTED=yes
        MVC24GWG_ATTEMPTED=yes
        MVC24PUBD_STAGE=stopping-wireguard-protected
        if ! mvc24gwg_stop_once; then
            MVC24PUBD_STAGE="wireguard-protected-stop-failed-${MVC24GWG_STAGE:-unknown}"
            mvc24pubd_consume_authority
            return 1
        fi
        MVC24PUBD_STAGE=public-wireguard-protected-session-complete-sameboot-ready
        mvc24pubd_consume_authority
        return 0
    fi

    # OpenVPN-bearing published sessions are classified from immutable ownership
    # first, not from whether the tunnel still matches its historical healthy
    # route/DNS/carrier shape.  After identity reconstruction there are two
    # admitted states: exact owned clone already absent, or exact owned clone
    # still active.  Anything else is ambiguous and remains fail-closed.
    if ! mvc24pubd_rehydrate_openvpn_identity_locked; then
        MVC24PUBD_STAGE=active-session-reconstruction-refused
        mvc24gb2_close
        return 1
    fi
    if [[ ${MVC24PUBD_MARKER_KIND:-none} == transaction ]]; then
        case ${MVC24PUBD_TRANSACTION_STATE:-none} in
          openvpn-protected|dual-active-observed) ;;
          *)
            MVC24PUBD_STAGE=unsupported-openvpn-transaction-state
            mvc24gb2_close
            return 1
            ;;
        esac
    else
        [[ ${MVC24PUBD_MARKER_KIND:-none} == active && ${MVC24PUBD_SESSION_MODE:-none} == combined ]] || {
            MVC24PUBD_STAGE=unsupported-openvpn-marker
            mvc24gb2_close
            return 1
        }
    fi

    MVC24PUBD_APPROVAL=approved-process-local
    MVC24PUBD_AUTHORITY=public-explicit-disconnect
    MVC24GCO_MODE=public-live-fresh-disconnect
    MVC24GCO_AUTHORITY=public-explicit-disconnect
    MVC24GCO_ATTEMPTED=yes

    local openvpn_state=unknown
    MVC24GCO_STAGE=protected-openvpn-absent-reconciliation
    MVC24PUBD_STAGE=observing-openvpn-dropout
    if mvc24pubd_openvpn_absent_observed; then
        openvpn_state=absent
    else
        MVC24GCO_STAGE=protected-openvpn-convergence
        MVC24PUBD_STAGE=observing-openvpn-owned
        if mvc24pubd_openvpn_owned_active_observed; then
            openvpn_state=active
            if ! mvc24pubd_rehydrate_openvpn_locked; then
                mvc24pubd_warn 'authenticated OpenVPN clone no longer matches the nominal protected tunnel shape; converging owned state' || :
            fi
        else
            MVC24PUBD_STAGE=active-session-reconstruction-refused
            mvc24pubd_consume_authority
            mvc24gb2_close
            return 1
        fi
    fi

    if [[ $openvpn_state == absent ]]; then
        # If this session ever acquired combined-WireGuard state, reconcile that
        # exact authenticated survivor to the protected-output policy plus private
        # holds before adopting the already-absent OpenVPN into the endpoint guard.
        if [[ ${MVC24PUBD_MARKER_KIND:-none} == active ||
              ${MVC24PUBD_TRANSACTION_STATE:-none} == dual-active-observed ||
              -e $(mvc24pub_wireguard_runtime_root) || -L $(mvc24pub_wireguard_runtime_root) ]]; then
            MVC24PUBD_STAGE=reconciling-openvpn-dropout-wireguard
            if ! mvc24pubd_load_d4_intent || ! mvc24pubr_reconcile_d4_to_c11_hold_openvpn_absent; then
                MVC24PUBD_STAGE=openvpn-dropout-wireguard-reconciliation-refused
                mvc24pubd_consume_authority
                return 1
            fi
        fi

        MVC24PUBD_STAGE=adopting-openvpn-absence
        if ! mvc24pubd_adopt_openvpn_absence_to_c1; then
            MVC24PUBD_STAGE=openvpn-dropout-c1-adoption-refused
            mvc24pubd_consume_authority
            return 1
        fi

        if [[ ${MVC24GD4_STAGE:-} == wireguard-residue-removed-openvpn-absent-c11-private-hold ]]; then
            MVC24PUBD_STAGE=releasing-private-holds
            if ! mvc24gd4_release_private_hold_after_openvpn_stop; then
                MVC24PUBD_STAGE="private-hold-release-failed-${MVC24GD4_STAGE:-unknown}"
                mvc24pubd_consume_authority
                return 1
            fi
        fi
    else
        # Converge any authenticated WG side first, without requiring OpenVPN's
        # old default route/DNS/tun shape to remain healthy. End at the exact
        # protected-output policy plus full private holds, then stop only the
        # authenticated OpenVPN clone.
        if [[ ${MVC24PUBD_MARKER_KIND:-none} == active ||
              ${MVC24PUBD_TRANSACTION_STATE:-none} == dual-active-observed ||
              -e $(mvc24pub_wireguard_runtime_root) || -L $(mvc24pub_wireguard_runtime_root) ]]; then
            [[ ! -e $(mvc24pub_wireguard_runtime_root) ||
               ( -d $(mvc24pub_wireguard_runtime_root) && ! -L $(mvc24pub_wireguard_runtime_root) ) ]] || {
                MVC24PUBD_STAGE=wireguard-runtime-shape-refused
                mvc24pubd_consume_authority
                mvc24gb2_close
                return 1
            }
            MVC24PUBD_STAGE=reconciling-openvpn-convergence-wireguard
            if ! mvc24pubd_load_d4_intent || ! mvc24pubr_reconcile_d4_to_c11_hold_openvpn_convergence; then
                MVC24PUBD_STAGE=openvpn-convergence-wireguard-reconciliation-refused
                mvc24pubd_consume_authority
                return 1
            fi
        fi

        MVC24PUBD_STAGE=stopping-openvpn-convergent
        if ! mvc24pubd_stop_openvpn_convergent; then
            MVC24PUBD_STAGE="openvpn-convergent-stop-failed-${MVC24GC19_STAGE:-unknown}"
            mvc24pubd_consume_authority
            return 1
        fi

        if [[ ${MVC24GD4_STAGE:-} == wireguard-residue-removed-openvpn-protected-private-hold ]]; then
            MVC24PUBD_STAGE=releasing-private-holds
            if ! mvc24gd4_release_private_hold_after_openvpn_stop; then
                MVC24PUBD_STAGE="private-hold-release-failed-${MVC24GD4_STAGE:-unknown}"
                mvc24pubd_consume_authority
                return 1
            fi
        fi
    fi

    MVC24PUBD_STAGE=completing-session
    if ! mvc24gco_complete_once; then
        mvc24pubd_record_completion_failure || MVC24PUBD_STAGE=session-completion-failed-diagnostic-recording-refused
        mvc24pubd_consume_authority
        return 1
    fi
    if [[ ${MVC24PUBD_MARKER_KIND:-none} == active ]]; then
        if ! mvc24pubd_finalize_marker; then
            MVC24PUBD_STAGE=public-session-marker-finalize-failed
            mvc24pubd_consume_authority
            return 1
        fi
    else
        if ! mvc24pubd_finalize_transaction; then
            MVC24PUBD_STAGE=public-transaction-marker-finalize-failed
            mvc24pubd_consume_authority
            return 1
        fi
    fi
    if [[ ${MVC24PUBD_SESSION_MODE:-none} == combined &&
          ${MVC24PUBD_MARKER_KIND:-none} == transaction &&
          ${MVC24PUBD_TRANSACTION_STATE:-none} == openvpn-protected ]]; then
        MVC24PUBD_STAGE=public-openvpn-partial-session-complete-sameboot-ready
    elif [[ ${MVC24PUBD_SESSION_MODE:-none} == combined ]]; then
        MVC24PUBD_STAGE=public-dual-session-complete-sameboot-ready
    else
        MVC24PUBD_STAGE=public-openvpn-session-complete-sameboot-ready
    fi
    mvc24pubd_consume_authority

    return 0
}

mvc24pubd_authorize_dispatch_live() { return 1; }
mvc24pubd_authorize_automatic_retry() { return 1; }

mvc24pubd_reset
