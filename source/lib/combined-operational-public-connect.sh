#!/usr/bin/env bash
# Public CONNECT ownership and authority coordinator.
# After exact read-only mode preflight, it publishes durable pre-mutation session
# ownership, supplies the public admission/authority overrides consumed by the
# OpenVPN and WireGuard lifecycles, advances transaction state, and publishes the
# combined active-session marker. Same-process failure cleanup converges only
# state authenticated by this coordinator.
#
# This module is sourced after the shared lifecycle definitions, so its overrides
# intentionally extend composition authority for explicit public CONNECT. The later
# public DISCONNECT module extends the same seams again and becomes their final
# definition owner in the public runtime source order.

mvc24pubc_reset() {
    MVC24PUBC_ATTEMPTED=no
    MVC24PUBC_STAGE=idle
    MVC24PUBC_OPERATION=none
    MVC24PUBC_MODE=none
    MVC24PUBC_APPROVAL=none
    MVC24PUBC_AUTHORITY=none
    MVC24PUBC_WG_NAME=
    MVC24PUBC_OVPN_NAME=
    MVC24PUBC_WG_UUID=
    MVC24PUBC_OVPN_UUID=
    MVC24PUBC_UNDERLAY=
    MVC24PUBC_NM_OWNER=
    MVC24PUBC_SOURCE_FILE=
    MVC24PUBC_SOURCE_SHA=
    MVC24PUBC_WG_SOURCE=
    MVC24PUBC_TEMP_UUID=
    MVC24PUBC_TRANSACTION_STATE=none
    MVC24PUBC_ACTIVE_MARKER_PUBLISHED_THIS_PROCESS=no
    MVC24PUBC_PRECLONE_NAME=
}

mvc24pubc_runtime_absent() {
    (( $# == 0 )) || return 1
    local runtime
    runtime=$(mvc24pub_session_runtime_root) || return 1
    [[ $runtime == /* && ! -e $runtime && ! -L $runtime ]]
}

mvc24pubc_fixed_live_roots_absent() {
    (( $# == 0 )) || return 1
    local p
    for p in /run/mvc-controller /run/mvc-activation \
             /run/mvc-output-transition /run/mvc-disconnect \
             /run/mvc-completion /run/mvc-wireguard; do
        [[ ! -e $p && ! -L $p ]] || return 1
    done
    mvc24pubc_runtime_absent
}

mvc24pubc_hash_file() {
    (( $# == 1 )) || return 1
    local file=$1 hash tail
    [[ -f $file && ! -L $file ]] || return 1
    read -r hash tail < <(sha256sum -- "$file") || return 1
    [[ $hash =~ ^[0-9a-f]{64}$ ]] || return 1
    printf '%s\n' "$hash"
}

mvc24pubc_preflight_readonly() {
    (( $# == 2 )) || return 1
    local wg_name=$1 ovpn_name=$2 prefix source_sha temp_uuid
    MVC24PUBC_MODE=combined
    [[ ${MVC24PUBC_ATTEMPTED:-no} == no ]] || return 1
    MVC24PUBC_STAGE=preflight-fixed-live-roots
    mvc24pubc_fixed_live_roots_absent || return 1
    MVC24PUBC_STAGE=preflight-wireguard-required-command-inventory
    mvc24gd4_dependencies || return 1

    MVC24PUBC_STAGE=preflight-profile-identities
    mvc24pub_bind_combined_names "$wg_name" "$ovpn_name" || return 1

    MVC24PUBC_STAGE=preflight-openvpn
    mvc24gc4_preflight "$MVC24PUB_OVPN_UUID" || return 1
    [[ ${MVC24GC4_PREFLIGHT_STAGE:-} == ready && -n ${MVC24GC4_IFACE:-} && -n ${MVC24GC4_NM_OWNER:-} ]] || return 1

    MVC24PUBC_STAGE=preflight-wireguard
    mvc24gd2_assess_saved_profile "$MVC24PUB_WG_UUID" "$MVC24GC4_IFACE" || return 1
    (( ${MVC24GD2_PEER_COUNT:-0} == 1 && ${#MVC24GD2_ENDPOINT_PORTS[@]} == 1 )) || return 1
    mvc24gd3_keyfile_ipv4_source "$MVC24GD2_KEYFILE" || return 1
    for prefix in "${MVC24GD2_ALLOWED_IPS[@]}"; do
        mvc24gd3_private_ipv4_prefix "$prefix" || return 1
    done

    MVC24PUBC_STAGE=preflight-controller-route-owners
    [[ -z $(ip -4 route show table all proto 186) &&
       -z $(ip -4 route show table all proto 187) ]] || return 1

    source_sha=$(mvc24gd4_hash_file "$MVC24GD2_KEYFILE") || return 1
    temp_uuid=$(cat /proc/sys/kernel/random/uuid) || return 1
    mvc24_valid_uuid "$temp_uuid" || return 1

    MVC24PUBC_WG_NAME=$wg_name
    MVC24PUBC_OVPN_NAME=$ovpn_name
    MVC24PUBC_WG_UUID=$MVC24PUB_WG_UUID
    MVC24PUBC_OVPN_UUID=$MVC24PUB_OVPN_UUID
    MVC24PUBC_UNDERLAY=$MVC24GC4_IFACE
    MVC24PUBC_NM_OWNER=$MVC24GC4_NM_OWNER
    MVC24PUBC_SOURCE_FILE=$MVC24GD2_KEYFILE
    MVC24PUBC_SOURCE_SHA=$source_sha
    MVC24PUBC_WG_SOURCE=$MVC24GD3_WG_SOURCE_IP
    MVC24PUBC_TEMP_UUID=$temp_uuid

    mvc24gd4_prepare_from_preflight \
      "$MVC24PUBC_WG_UUID" "$MVC24PUBC_SOURCE_FILE" "$MVC24PUBC_SOURCE_SHA" \
      "$MVC24PUBC_WG_SOURCE" "$MVC24PUBC_UNDERLAY" "$MVC24GD2_UNDERLAY_SOURCE" \
      "$MVC24GD2_UNDERLAY_GATEWAY" "$MVC24PUBC_TEMP_UUID" || return 1

    # Recheck that no live root appeared during the read-only preflight.
    mvc24pubc_fixed_live_roots_absent || return 1
    MVC24PUBC_STAGE=fresh-public-dual-connect-readonly-eligible
}

mvc24pubc_preflight_openvpn_readonly() {
    (( $# == 1 )) || return 1
    local ovpn_name=$1
    [[ ${MVC24PUBC_ATTEMPTED:-no} == no ]] || return 1
    MVC24PUBC_MODE=openvpn-only
    MVC24PUBC_STAGE=preflight-fixed-live-roots
    mvc24pubc_fixed_live_roots_absent || return 1

    MVC24PUBC_STAGE=preflight-openvpn-profile-identity
    mvc24pub_bind_openvpn_name "$ovpn_name" || return 1

    MVC24PUBC_STAGE=preflight-openvpn
    mvc24gc4_preflight "$MVC24PUB_OVPN_UUID" || return 1
    [[ ${MVC24GC4_PREFLIGHT_STAGE:-} == ready && -n ${MVC24GC4_IFACE:-} && -n ${MVC24GC4_NM_OWNER:-} ]] || return 1

    MVC24PUBC_STAGE=preflight-controller-route-owners
    [[ -z $(ip -4 route show table all proto 186) &&
       -z $(ip -4 route show table all proto 187) ]] || return 1

    MVC24PUBC_WG_NAME=-
    MVC24PUBC_OVPN_NAME=$ovpn_name
    MVC24PUBC_WG_UUID=-
    MVC24PUBC_OVPN_UUID=$MVC24PUB_OVPN_UUID
    MVC24PUBC_UNDERLAY=$MVC24GC4_IFACE
    MVC24PUBC_NM_OWNER=$MVC24GC4_NM_OWNER
    MVC24PUBC_SOURCE_FILE=
    MVC24PUBC_SOURCE_SHA=
    MVC24PUBC_WG_SOURCE=
    MVC24PUBC_TEMP_UUID=-

    mvc24pubc_fixed_live_roots_absent || return 1
    MVC24PUBC_STAGE=fresh-public-openvpn-connect-readonly-eligible
}

# Explicit-command process-local admission. This is not user input by itself:
# public CONNECT coordinators establish these values only after their exact
# read-only preflight and dispatcher admission.
mvc24pub_connect_admission_witness() {
    (( $# == 0 )) || return 1
    [[ ${MVC24PUBC_OPERATION:-none} == connect &&
       ${MVC24PUBC_APPROVAL:-none} == approved-process-local &&
       ${MVC24PUBC_AUTHORITY:-none} == public-explicit-connect &&
       -n ${MVC24PUBC_UNDERLAY:-} ]] || return 1
    case ${MVC24PUBC_MODE:-none} in
        combined)
            mvc24_valid_uuid "${MVC24PUBC_OVPN_UUID:-}" && mvc24_valid_uuid "${MVC24PUBC_WG_UUID:-}" &&
              mvc24_valid_uuid "${MVC24PUBC_TEMP_UUID:-}" && [[ -n ${MVC24PUBC_NM_OWNER:-} ]] || return 1
            case ${MVC24PUBC_STAGE:-idle} in
                authorizing-public-connect|starting-openvpn|starting-wireguard|publishing-active-session|cleanup-stopping-openvpn|cleanup-completing-openvpn|cleanup-stopping-wireguard|cleanup-reconciling-partial-wireguard|cleanup-reobserving-openvpn|cleanup-releasing-private-holds) ;;
                *) return 1 ;;
            esac
            [[ ${MVC24GC4_PREFLIGHT_STAGE:-} == ready &&
               ${MVC24GC4_IFACE:-} == "$MVC24PUBC_UNDERLAY" &&
               ${MVC24GC4_NM_OWNER:-} == "$MVC24PUBC_NM_OWNER" ]] || return 1
            ;;
        openvpn-only)
            mvc24_valid_uuid "${MVC24PUBC_OVPN_UUID:-}" && [[ -n ${MVC24PUBC_NM_OWNER:-} &&
              ${MVC24PUBC_WG_UUID:-} == - && ${MVC24PUBC_TEMP_UUID:-} == - ]] || return 1
            case ${MVC24PUBC_STAGE:-idle} in
                authorizing-public-connect|starting-openvpn|cleanup-stopping-openvpn|cleanup-completing-openvpn) ;;
                *) return 1 ;;
            esac
            [[ ${MVC24GC4_PREFLIGHT_STAGE:-} == ready &&
               ${MVC24GC4_IFACE:-} == "$MVC24PUBC_UNDERLAY" &&
               ${MVC24GC4_NM_OWNER:-} == "$MVC24PUBC_NM_OWNER" ]] || return 1
            ;;
        wireguard-protected)
            [[ ${MVC24PUBC_OVPN_UUID:-} == - && ${MVC24PUBC_NM_OWNER:-} == - ]] || return 1
            mvc24_valid_uuid "${MVC24PUBC_WG_UUID:-}" && mvc24_valid_uuid "${MVC24PUBC_TEMP_UUID:-}" || return 1
            case ${MVC24PUBC_STAGE:-idle} in
                authorizing-public-connect|starting-wireguard|cleanup-stopping-wireguard|cleanup-releasing-guard) ;;
                *) return 1 ;;
            esac
            ;;
        wireguard-split)
            [[ ${MVC24PUBC_OVPN_UUID:-} == - && ${MVC24PUBC_NM_OWNER:-} == - ]] || return 1
            mvc24_valid_uuid "${MVC24PUBC_WG_UUID:-}" && mvc24_valid_uuid "${MVC24PUBC_TEMP_UUID:-}" || return 1
            case ${MVC24PUBC_STAGE:-idle} in
                authorizing-public-connect|starting-wireguard-split|cleanup-stopping-wireguard-split) ;;
                *) return 1 ;;
            esac
            ;;
        *) return 1 ;;
    esac
    mvc24gb4_scope
}

mvc24gco_enable_public_live() {
    (( $# == 0 )) || return 1
    [[ ${MVC24GCO_ATTEMPTED:-no} == no &&
       ${MVC24GCO_STAGE:-idle} == idle &&
       ${MVC24GCO_AUTHORITY:-none} == none ]] || return 1
    mvc24pub_connect_admission_witness || return 1
    MVC24GCO_MODE=public-live-explicit-command
    MVC24GCO_AUTHORITY=public-explicit-connect
}

mvc24gco_public_live_enabled() {
    (( $# == 0 )) || return 1
    [[ ${MVC24GCO_MODE:-disabled} == public-live-explicit-command &&
       ${MVC24GCO_AUTHORITY:-none} == public-explicit-connect ]] || return 1
    mvc24pub_connect_admission_witness
}

# Public CONNECT extension of the aggregate OpenVPN composition admission.
# The later public DISCONNECT module is sourced after this file and becomes the
# final definition owner while preserving this CONNECT branch.
mvc24gco_enabled() {
    (( $# == 0 )) || return 1
    mvc24gco_offline_enabled || mvc24gco_private_live_enabled || mvc24gco_public_live_enabled
}

# Extend shared WireGuard authority with explicit public CONNECT while preserving
# the existing local-composition branch. Public DISCONNECT later extends this
# definition again for fresh-process teardown authority.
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
    elif [[ ${MVC24PUBC_MODE:-none} == combined &&
            ${MVC24GCO_MODE:-disabled} == public-live-explicit-command &&
            ${MVC24GCO_AUTHORITY:-none} == public-explicit-connect &&
            ${MVC24GCO_STAGE:-} == protected-openvpn-observed &&
            ${MVC24GC17_STAGE:-} == protected-ovpn-stages-observed-no-operational-authority ]]; then
        mvc24pub_connect_admission_witness || return 1
        admitted=yes
    elif [[ ${MVC24PUBC_MODE:-none} == wireguard-protected &&
            ${MVC24PUBC_STAGE:-} == starting-wireguard ]]; then
        mvc24pub_connect_admission_witness || return 1
        admitted=yes
    elif [[ ${MVC24PUBC_MODE:-none} == wireguard-split &&
            ${MVC24PUBC_STAGE:-} == starting-wireguard-split ]]; then
        mvc24pub_connect_admission_witness && mvc24gws_lock_valid || return 1
        admitted=split
    fi
    [[ $admitted == yes || $admitted == split ]] || return 1
    if [[ $admitted == split ]]; then
        mvc24gb2_root_scope && mvc24gws_lock_valid
    else
        mvc24gb2_root_scope && mvc24gb2_lock_valid
    fi
}


mvc24pubc_preclone_intent_path() {
    local runtime
    runtime=$(mvc24pub_session_runtime_root) || return 1
    printf '%s\n' "$runtime/preclone-intent"
}

mvc24pubc_preclone_binding_path() {
    local runtime
    runtime=$(mvc24pub_session_runtime_root) || return 1
    printf '%s\n' "$runtime/preclone-binding"
}

mvc24pubc_publish_preclone_intent() {
    (( $# == 2 )) || return 1
    local source_uuid=$1 clone_name=$2 runtime path tmp boot userns netns mntns tx prepare commit source_sha
    runtime=$(mvc24pub_session_runtime_root) || return 1
    path=$(mvc24pubc_preclone_intent_path) || return 1
    [[ ${MVC24PUBC_AUTHORITY:-none} == public-explicit-connect &&
       ${MVC24PUBC_APPROVAL:-none} == approved-process-local &&
       ${MVC24PUBC_OPERATION:-none} == connect &&
       ${MVC24PUBC_TRANSACTION_STATE:-none} == prepared-before-mutation &&
       ${MVC24PUBC_STAGE:-} == starting-openvpn &&
       $source_uuid == "${MVC24PUBC_OVPN_UUID:-}" &&
       $clone_name =~ ^mvc-prepared-([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12})$ ]] || return 1
    [[ -d $runtime && ! -L $runtime && ! -e $path && ! -L $path ]] || return 1
    mvc24gb2_lock_valid && mvc24gc2_guard_witness || return 1
    ovpn_profile_preparation_nm_identity_witness && [[ $MVC24OP_SESSION_NM_IDENTITY == "$MVC24PUBC_NM_OWNER" ]] || return 1
    [[ -n ${MVC24GA3_SOURCE_FILE:-} && -f $MVC24GA3_SOURCE_FILE && ! -L $MVC24GA3_SOURCE_FILE ]] || return 1
    source_sha=$(mvc24op_settings_fingerprint "$MVC24GA3_SOURCE_FILE") || return 1
    [[ $source_sha =~ ^[0-9a-f]{64}$ ]] || return 1
    tx=$(mvc24pubc_hash_file "$runtime/transaction") || return 1
    prepare=$(mvc24pubc_hash_file /run/mvc-controller/prepare-intent) || return 1
    commit=$(mvc24pubc_hash_file /run/mvc-controller/commit-attempt) || return 1
    boot=$(cat /proc/sys/kernel/random/boot_id) || return 1
    userns=$(readlink /proc/self/ns/user) || return 1
    netns=$(readlink /proc/self/ns/net) || return 1
    mntns=$(readlink /proc/self/ns/mnt) || return 1
    tmp=$runtime/.preclone-intent.tmp
    : > "$tmp" || return 1
    chmod 400 -- "$tmp" || return 1
    printf '%s\n' \
      mvc-public-preclone-intent-v1 \
      state=name-absent-bound-before-nm-clone-write \
      "boot=$boot" "userns=$userns" "netns=$netns" "mntns=$mntns" \
      "transaction=$tx" "controller_prepare=$prepare" "controller_commit=$commit" \
      "source_uuid=$source_uuid" "source_sha=$source_sha" "clone_name=$clone_name" \
      "underlay=$MVC24PUBC_UNDERLAY" "nm_owner=$MVC24PUBC_NM_OWNER" > "$tmp" || return 1
    if ! mv -T -- "$tmp" "$path"; then
        rm -f -- "$tmp" >/dev/null 2>&1 || :
        return 1
    fi
    [[ -f $path && ! -L $path && $(stat -c '%u:%a:%h' -- "$path" 2>/dev/null) == '0:400:1' ]] || return 1
    MVC24PUBC_PRECLONE_NAME=$clone_name
}

mvc24pubc_publish_preclone_binding() {
    (( $# == 3 )) || return 1
    local source_uuid=$1 clone_name=$2 clone_uuid=$3 runtime intent path tmp boot pre
    runtime=$(mvc24pub_session_runtime_root) || return 1
    intent=$(mvc24pubc_preclone_intent_path) || return 1
    path=$(mvc24pubc_preclone_binding_path) || return 1
    [[ $source_uuid == "${MVC24PUBC_OVPN_UUID:-}" && $clone_name == "${MVC24PUBC_PRECLONE_NAME:-}" &&
       $clone_uuid != "$source_uuid" ]] && nm_connection_uuid_valid "$clone_uuid" || return 1
    [[ -f $intent && ! -L $intent && ! -e $path && ! -L $path ]] || return 1
    mvc24gb2_lock_valid && mvc24gc2_guard_witness || return 1
    ovpn_profile_preparation_nm_identity_witness && [[ $MVC24OP_SESSION_NM_IDENTITY == "$MVC24PUBC_NM_OWNER" ]] || return 1
    boot=$(cat /proc/sys/kernel/random/boot_id) || return 1
    pre=$(mvc24pubc_hash_file "$intent") || return 1
    tmp=$runtime/.preclone-binding.tmp
    : > "$tmp" || return 1; chmod 400 -- "$tmp" || return 1
    printf '%s\n' mvc-public-preclone-binding-v1 state=raw-clone-uuid-observed-before-hardening \
      "boot=$boot" "preclone=$pre" "source_uuid=$source_uuid" "clone_name=$clone_name" \
      "clone_uuid=$clone_uuid" "nm_owner=$MVC24PUBC_NM_OWNER" > "$tmp" || return 1
    if ! mv -T -- "$tmp" "$path"; then rm -f -- "$tmp" >/dev/null 2>&1 || :; return 1; fi
    [[ -f $path && ! -L $path && $(stat -c '%u:%a:%h' -- "$path") == '0:400:1' ]]
}

# Public CONNECT implementation of the temporary-clone ownership hooks. The
# shared clone adapter defaults these hooks to no-op; this override journals the
# pre-mutation intent and observed clone UUID for authenticated incomplete-start
# reconciliation.
ovpn_temporary_clone_prewrite_intent_hook() { mvc24pubc_publish_preclone_intent "$@"; }
ovpn_temporary_clone_postwrite_identity_hook() { mvc24pubc_publish_preclone_binding "$@"; }

mvc24pubc_retire_preclone_intent_after_c7() {
    (( $# == 0 )) || return 1
    local path
    path=$(mvc24pubc_preclone_intent_path) || return 1
    [[ -f $path && ! -L $path && ${MVC24PUBC_TRANSACTION_STATE:-none} == prepared-before-mutation ]] || return 1
    mvc24gb2_lock_valid && mvc24gc3_transition_records_valid && mvc24gc7_read_intent || return 1
    [[ $MVC24GC7_SOURCE_UUID == "$MVC24PUBC_OVPN_UUID" ]] && nm_connection_uuid_valid "$MVC24GC7_CLONE_UUID" || return 1
    local binding
    binding=$(mvc24pubc_preclone_binding_path) || return 1
    if [[ -e $binding || -L $binding ]]; then
        [[ -f $binding && ! -L $binding ]] || return 1
        rm -f -- "$binding" || return 1
    fi
    rm -f -- "$path" || return 1
    [[ ! -e $path && ! -L $path && ! -e $binding && ! -L $binding ]]
}

mvc24pubc_transaction_path() {
    local runtime
    runtime=$(mvc24pub_session_runtime_root) || return 1
    printf '%s\n' "$runtime/transaction"
}

mvc24pubc_transaction_write() {
    (( $# == 1 )) || return 1
    local state=$1 runtime file tmp boot userns netns mntns clone='-' prepare_sha='-' transition_sha='-' activation_sha='-' output_sha='-' d4_sha='-'
    runtime=$(mvc24pub_session_runtime_root) || return 1
    file=$runtime/transaction
    case $state in
      prepared-before-mutation|wireguard-split-prepared)
        [[ ! -e $runtime && ! -L $runtime ]] || return 1
        umask 077
        mkdir --mode=700 -- "$runtime" || return 1
        ;;
      openvpn-protected|dual-active-observed)
        [[ -d $runtime && ! -L $runtime && $(stat -c '%u:%a:%h' -- "$runtime" 2>/dev/null) == '0:700:2' &&
           -f $file && ! -L $file && $(stat -c '%u:%a:%h' -- "$file" 2>/dev/null) == '0:400:1' ]] || return 1
        clone=${MVC24GC7_CLONE_UUID:-}
        mvc24_valid_uuid "$clone" || return 1
        prepare_sha=$(mvc24pubc_hash_file "$(mvc24pubc_controller_prepare_path)") || return 1
        transition_sha=$(mvc24pubc_hash_file "$(mvc24pubc_controller_transition_path)") || return 1
        activation_sha=$(mvc24pubc_hash_file "$(mvc24pubc_activation_path)") || return 1
        output_sha=$(mvc24pubc_hash_file "$(mvc24pubc_output_path)") || return 1
        if [[ $state == dual-active-observed ]]; then
            d4_sha=$(mvc24pubc_hash_file "$(mvc24pubc_d4_intent_path)") || return 1
        fi
        ;;
      wireguard-protected)
        [[ ${MVC24PUBC_MODE:-none} == wireguard-protected &&
           -d $runtime && ! -L $runtime && $(stat -c '%u:%a:%h' -- "$runtime" 2>/dev/null) == '0:700:2' &&
           -f $file && ! -L $file && $(stat -c '%u:%a:%h' -- "$file" 2>/dev/null) == '0:400:1' ]] || return 1
        prepare_sha=$(mvc24pubc_hash_file "$(mvc24pubc_controller_prepare_path)") || return 1
        d4_sha=$(mvc24pubc_hash_file "$(mvc24pubc_d4_intent_path)") || return 1
        ;;
      wireguard-split)
        [[ ${MVC24PUBC_MODE:-none} == wireguard-split &&
           -d $runtime && ! -L $runtime && $(stat -c '%u:%a:%h' -- "$runtime" 2>/dev/null) == '0:700:2' &&
           -f $file && ! -L $file && $(stat -c '%u:%a:%h' -- "$file" 2>/dev/null) == '0:400:1' ]] || return 1
        mvc24gws_lock_valid || return 1
        d4_sha=$(mvc24pubc_hash_file "$(mvc24pubc_d4_intent_path)") || return 1
        ;;
      *) return 1 ;;
    esac
    boot=$(cat /proc/sys/kernel/random/boot_id) || return 1
    userns=$(readlink /proc/self/ns/user) || return 1
    netns=$(readlink /proc/self/ns/net) || return 1
    mntns=$(readlink /proc/self/ns/mnt) || return 1
    mvc24gb1_valid_ifname "$MVC24PUBC_UNDERLAY" || return 1
    case ${MVC24PUBC_MODE:-none} in
      combined)
        mvc24_valid_uuid "$MVC24PUBC_OVPN_UUID" && mvc24_valid_uuid "$MVC24PUBC_WG_UUID" &&
          mvc24_valid_uuid "$MVC24PUBC_TEMP_UUID" || return 1
        [[ $state != wireguard-protected ]] || return 1
        ;;
      openvpn-only)
        mvc24_valid_uuid "$MVC24PUBC_OVPN_UUID" || return 1
        [[ $state != dual-active-observed && $state != wireguard-protected &&
           $MVC24PUBC_WG_UUID == - && $MVC24PUBC_TEMP_UUID == - ]] || return 1
        ;;
      wireguard-protected)
        [[ $MVC24PUBC_OVPN_UUID == - && $MVC24PUBC_NM_OWNER == - &&
           $state != openvpn-protected && $state != dual-active-observed &&
           $state != wireguard-split-prepared && $state != wireguard-split ]] || return 1
        mvc24_valid_uuid "$MVC24PUBC_WG_UUID" && mvc24_valid_uuid "$MVC24PUBC_TEMP_UUID" || return 1
        ;;
      wireguard-split)
        [[ $MVC24PUBC_OVPN_UUID == - && $MVC24PUBC_NM_OWNER == - &&
           ( $state == wireguard-split-prepared || $state == wireguard-split ) ]] || return 1
        mvc24_valid_uuid "$MVC24PUBC_WG_UUID" && mvc24_valid_uuid "$MVC24PUBC_TEMP_UUID" || return 1
        ;;
      *) return 1 ;;
    esac
    tmp=$runtime/.transaction.tmp
    : > "$tmp" || return 1
    chmod 400 -- "$tmp" || return 1
    printf '%s\n' \
      'mvc-public-transaction-v1' \
      "state=$state" \
      "boot=$boot" "userns=$userns" "netns=$netns" "mntns=$mntns" \
      "ovpn_source_uuid=$MVC24PUBC_OVPN_UUID" "ovpn_clone_uuid=$clone" \
      "wg_source_uuid=$MVC24PUBC_WG_UUID" "wg_temp_uuid=$MVC24PUBC_TEMP_UUID" \
      "underlay=$MVC24PUBC_UNDERLAY" \
      "controller_prepare_sha=$prepare_sha" "controller_transition_sha=$transition_sha" \
      "activation_sha=$activation_sha" "output_sha=$output_sha" "d4_intent_sha=$d4_sha" \
      > "$tmp" || return 1
    if ! mv -T -- "$tmp" "$file"; then
        rm -f -- "$tmp" >/dev/null 2>&1 || :
        [[ ! -e $tmp && ! -L $tmp ]] || return 1
        return 1
    fi
    [[ $(stat -c '%u:%a:%h' -- "$file" 2>/dev/null) == '0:400:1' ]] || return 1
    MVC24PUBC_TRANSACTION_STATE=$state
}

mvc24pubc_transaction_remove_if_unmutated() {
    (( $# == 0 )) || return 1
    local runtime file
    runtime=$(mvc24pub_session_runtime_root) || return 1
    file=$runtime/transaction
    [[ ${MVC24PUBC_TRANSACTION_STATE:-none} == prepared-before-mutation &&
       -d $runtime && ! -L $runtime && -f $file && ! -L $file ]] || return 1
    rm -f -- "$file" || return 1
    rmdir -- "$runtime" || return 1
    MVC24PUBC_TRANSACTION_STATE=none
}

mvc24pubc_transaction_finalize_after_completion() {
    (( $# == 0 )) || return 1
    local runtime file active entry base
    local -a entries=()
    runtime=$(mvc24pub_session_runtime_root) || return 1
    file=$runtime/transaction
    active=$runtime/active
    [[ -d $runtime && ! -L $runtime && -f $file && ! -L $file &&
       $(stat -c '%u:%a:%h' -- "$runtime" 2>/dev/null) == '0:700:2' &&
       $(stat -c '%u:%a:%h' -- "$file" 2>/dev/null) == '0:400:1' ]] || return 1
    mapfile -d '' -t entries < <(find "$runtime" -mindepth 1 -maxdepth 1 -print0) || return 1
    (( ${#entries[@]} >= 1 && ${#entries[@]} <= 2 )) || return 1
    for entry in "${entries[@]}"; do
        base=${entry##*/}
        case $base in
          transaction) ;;
          active)
            [[ ${MVC24PUBC_ACTIVE_MARKER_PUBLISHED_THIS_PROCESS:-no} == yes &&
               -f $active && ! -L $active &&
               $(stat -c '%u:%a:%h' -- "$active" 2>/dev/null) == '0:400:1' &&
               $(sed -n '1p' -- "$active") == mvc-public-active-v1 &&
               $(sed -n '2p' -- "$active") == state=dual-active-published ]] || return 1
            ;;
          *) return 1 ;;
        esac
    done
    if [[ -e $active || -L $active ]]; then
        rm -f -- "$active" >/dev/null 2>&1 || :
        [[ ! -e $active && ! -L $active ]] || return 1
    fi
    rm -f -- "$file" >/dev/null 2>&1 || :
    [[ ! -e $file && ! -L $file ]] || return 1
    rmdir -- "$runtime" >/dev/null 2>&1 || :
    [[ ! -e $runtime && ! -L $runtime ]] || return 1
    MVC24PUBC_TRANSACTION_STATE=none
}

mvc24pubc_controller_prepare_path() { printf '%s\n' /run/mvc-controller/prepare-intent; }
mvc24pubc_controller_transition_path() { printf '%s\n' /run/mvc-controller/transition-attempt; }
mvc24pubc_activation_path() { printf '%s\n' /run/mvc-activation/attempt; }
mvc24pubc_output_path() { printf '%s\n' /run/mvc-output-transition/attempt; }
mvc24pubc_d4_intent_path() { printf '%s\n' /run/mvc-wireguard/intent; }

mvc24pubc_publish_active_session() {
    (( $# == 0 )) || return 1
    local runtime
    runtime=$(mvc24pub_session_runtime_root) || return 1
    local boot userns netns mntns tmp prepare_sha transition_sha activation_sha output_sha d4_sha
    [[ $runtime == /* && -d $runtime && ! -L $runtime &&
       $(stat -c '%u:%a:%h' -- "$runtime" 2>/dev/null) == '0:700:2' &&
       -f $runtime/transaction && ! -L $runtime/transaction ]] || return 1
    [[ ${MVC24PUBC_STAGE:-} == publishing-active-session &&
       ${MVC24GCO_STAGE:-} == protected-openvpn-observed &&
       ${MVC24GC17_STAGE:-} == protected-ovpn-stages-observed-no-operational-authority &&
       ${MVC24GD4_STAGE:-} == parallel-wireguard-openvpn-protected-running ]] || return 1
    mvc24pub_connect_admission_witness || return 1
    mvc24gd4_dual_active_observed || return 1
    mvc24_valid_uuid "${MVC24GC7_CLONE_UUID:-}" &&
      mvc24_valid_uuid "$MVC24PUBC_OVPN_UUID" && mvc24_valid_uuid "$MVC24PUBC_WG_UUID" &&
      mvc24_valid_uuid "${MVC24GD4_TEMP_UUID:-}" || return 1

    boot=$(cat /proc/sys/kernel/random/boot_id) || return 1
    userns=$(readlink /proc/self/ns/user) || return 1
    netns=$(readlink /proc/self/ns/net) || return 1
    mntns=$(readlink /proc/self/ns/mnt) || return 1
    prepare_sha=$(mvc24pubc_hash_file "$(mvc24pubc_controller_prepare_path)") || return 1
    transition_sha=$(mvc24pubc_hash_file "$(mvc24pubc_controller_transition_path)") || return 1
    activation_sha=$(mvc24pubc_hash_file "$(mvc24pubc_activation_path)") || return 1
    output_sha=$(mvc24pubc_hash_file "$(mvc24pubc_output_path)") || return 1
    d4_sha=$(mvc24pubc_hash_file "$(mvc24pubc_d4_intent_path)") || return 1

    umask 077
    tmp=$runtime/.active.tmp
    : > "$tmp" || return 1
    chmod 400 -- "$tmp" || return 1
    printf '%s\n' \
      'mvc-public-active-v1' \
      'state=dual-active-published' \
      "boot=$boot" "userns=$userns" "netns=$netns" "mntns=$mntns" \
      "ovpn_source_uuid=$MVC24PUBC_OVPN_UUID" "ovpn_clone_uuid=$MVC24GC7_CLONE_UUID" \
      "wg_source_uuid=$MVC24PUBC_WG_UUID" "wg_temp_uuid=$MVC24GD4_TEMP_UUID" \
      "underlay=$MVC24PUBC_UNDERLAY" \
      "controller_prepare_sha=$prepare_sha" "controller_transition_sha=$transition_sha" \
      "activation_sha=$activation_sha" "output_sha=$output_sha" "d4_intent_sha=$d4_sha" \
      > "$tmp" || return 1
    if ! mv -T -- "$tmp" "$runtime/active"; then
        # As with transaction upgrades, remove only the unpublished scratch
        # pathname. If the rename actually landed despite a nonzero reply, mark
        # that exact file as same-process-owned so failure cleanup may retire it.
        rm -f -- "$tmp" >/dev/null 2>&1 || :
        [[ ! -e $tmp && ! -L $tmp ]] || return 1
        if [[ -f $runtime/active && ! -L $runtime/active &&
              $(stat -c '%u:%a:%h' -- "$runtime/active" 2>/dev/null) == '0:400:1' &&
              $(sed -n '1p' -- "$runtime/active") == mvc-public-active-v1 &&
              $(sed -n '2p' -- "$runtime/active") == state=dual-active-published ]]; then
            MVC24PUBC_ACTIVE_MARKER_PUBLISHED_THIS_PROCESS=yes
        fi
        return 1
    fi
    [[ $(stat -c '%u:%a:%h' -- "$runtime/active" 2>/dev/null) == '0:400:1' ]] || return 1
    MVC24PUBC_ACTIVE_MARKER_PUBLISHED_THIS_PROCESS=yes
    rm -f -- "$runtime/transaction" >/dev/null 2>&1 || :
    [[ ! -e $runtime/transaction && ! -L $runtime/transaction ]] || return 1
    MVC24PUBC_TRANSACTION_STATE=none
    MVC24PUBC_STAGE=dual-active-session-published
}

mvc24pubc_consume_authority() {
    MVC24PUBC_APPROVAL=consumed
    MVC24PUBC_AUTHORITY=none
    # This process has no further mutation work. Clearing the public GCO token
    # ensures an accidental later call cannot reuse connect authority.
    if [[ ${MVC24GCO_MODE:-} == public-live-explicit-command ]]; then
        MVC24GCO_AUTHORITY=none
    fi
}

mvc24pubc_cleanup_openvpn_only_once() {
    (( $# == 0 )) || return 1
    [[ ${MVC24PUBC_TRANSACTION_STATE:-none} == openvpn-protected &&
       ! -e /run/mvc-wireguard && ! -L /run/mvc-wireguard &&
       ${MVC24GCO_STAGE:-} == protected-openvpn-observed ]] || return 1
    MVC24PUBC_STAGE=cleanup-stopping-openvpn
    mvc24gco_stop_once || return 1
    MVC24PUBC_STAGE=cleanup-completing-openvpn
    mvc24gco_complete_once || return 1
    mvc24pubc_transaction_finalize_after_completion || return 1
    MVC24PUBC_STAGE=connect-failed-clean-baseline-restored
}

mvc24pubc_cleanup_dual_once() {
    (( $# == 0 )) || return 1
    [[ ${MVC24PUBC_TRANSACTION_STATE:-none} == dual-active-observed &&
       ${MVC24GD4_STAGE:-} == parallel-wireguard-openvpn-protected-running &&
       ${MVC24GCO_STAGE:-} == protected-openvpn-observed ]] || return 1
    MVC24PUBC_STAGE=cleanup-stopping-wireguard
    mvc24gd4_stop_once || return 1
    [[ ${MVC24GD4_STAGE:-} == wireguard-residue-removed-openvpn-protected-private-hold ]] || return 1
    MVC24PUBC_STAGE=cleanup-reobserving-openvpn
    mvc24pubd_reobserve_openvpn_after_wg || return 1
    MVC24PUBC_STAGE=cleanup-stopping-openvpn
    mvc24gco_stop_once || return 1
    MVC24PUBC_STAGE=cleanup-releasing-private-holds
    mvc24gd4_release_private_hold_after_openvpn_stop || return 1
    MVC24PUBC_STAGE=cleanup-completing-openvpn
    mvc24gco_complete_once || return 1
    mvc24pubc_transaction_finalize_after_completion || return 1
    MVC24PUBC_STAGE=connect-failed-clean-baseline-restored
}

mvc24pubc_cleanup_partial_d4_once() {
    (( $# == 0 )) || return 1
    [[ ${MVC24PUBC_TRANSACTION_STATE:-none} == openvpn-protected &&
       -e $(mvc24pub_wireguard_runtime_root) && ! -L $(mvc24pub_wireguard_runtime_root) ]] || return 1
    MVC24PUBC_STAGE=cleanup-reconciling-partial-wireguard
    # Reuse the fresh-process parser to reconstruct and cross-check the exact
    # immutable combined-WireGuard intent against the identities already selected by CONNECT.
    MVC24PUBD_WG_SOURCE_UUID=$MVC24PUBC_WG_UUID
    MVC24PUBD_WG_TEMP_UUID=$MVC24PUBC_TEMP_UUID
    MVC24PUBD_UNDERLAY=$MVC24PUBC_UNDERLAY
    mvc24pubd_load_d4_intent || return 1
    mvc24pubr_reconcile_partial_d4_to_openvpn_hold || return 1
    MVC24PUBC_STAGE=cleanup-reobserving-openvpn
    mvc24pubd_reobserve_openvpn_after_wg || return 1
    MVC24PUBC_STAGE=cleanup-stopping-openvpn
    mvc24gco_stop_once || return 1
    MVC24PUBC_STAGE=cleanup-releasing-private-holds
    mvc24gd4_release_private_hold_after_openvpn_stop || return 1
    MVC24PUBC_STAGE=cleanup-completing-openvpn
    mvc24gco_complete_once || return 1
    mvc24pubc_transaction_finalize_after_completion || return 1
    MVC24PUBC_STAGE=connect-failed-clean-baseline-restored
}




mvc24pubc_connect_openvpn_once() {
    (( $# == 1 )) || return 1
    local ovpn_name=$1 original_failure
    [[ ${MVC24PUBC_ATTEMPTED:-no} == no ]] || return 1
    if ! mvc24pubc_preflight_openvpn_readonly "$ovpn_name"; then
        MVC24PUBC_ATTEMPTED=yes
        return 1
    fi
    MVC24PUBC_ATTEMPTED=yes
    MVC24PUBC_OPERATION=connect
    MVC24PUBC_APPROVAL=approved-process-local
    MVC24PUBC_AUTHORITY=public-explicit-connect

    MVC24PUBC_STAGE=publishing-pre-mutation-transaction
    if ! mvc24pubc_transaction_write prepared-before-mutation; then
        MVC24PUBC_STAGE=pre-mutation-transaction-publication-failed
        mvc24pubc_consume_authority
        return 1
    fi

    MVC24PUBC_STAGE=authorizing-public-connect
    if ! mvc24gco_enable_public_live; then
        MVC24PUBC_STAGE=public-openvpn-authority-refused
        mvc24pubc_transaction_remove_if_unmutated || MVC24PUBC_STAGE=authority-refused-transaction-cleanup-failed
        mvc24pubc_consume_authority
        return 1
    fi

    MVC24PUBC_STAGE=starting-openvpn
    if ! mvc24gco_start_once "$MVC24PUBC_OVPN_UUID" "$MVC24PUBC_UNDERLAY"; then
        original_failure="openvpn-start-failed-${MVC24GC17_STAGE:-unknown}"
        if mvc24pube_c7_intent_present && mvc24pube_reconcile_incomplete_start_locked; then
            MVC24PUBC_STAGE="${original_failure}-auto-cleaned-baseline"
            mvc24pubc_consume_authority
            return 1
        fi
        if mvc24pube_preclone_intent_present && mvc24pube_reconcile_pre_c7_locked; then
            MVC24PUBC_STAGE="${original_failure}-pre-c7-auto-cleaned-baseline"
            mvc24pubc_consume_authority
            return 1
        fi
        MVC24PUBC_STAGE="${original_failure}-cleanup-refused-use-disconnect-or-recovery"
        mvc24pubc_consume_authority
        return 1
    fi

    if ! mvc24pubc_retire_preclone_intent_after_c7; then
        MVC24PUBC_STAGE=openvpn-preclone-intent-retirement-failed
        if declare -F mvc24pube_reconcile_incomplete_start_locked >/dev/null && mvc24pube_reconcile_incomplete_start_locked; then
            MVC24PUBC_STAGE=openvpn-preclone-intent-retirement-failed-auto-cleaned-baseline
        fi
        mvc24pubc_consume_authority
        return 1
    fi
    if ! mvc24pubc_transaction_write openvpn-protected; then
        MVC24PUBC_STAGE=openvpn-protected-transaction-update-failed
        MVC24PUBC_TRANSACTION_STATE=openvpn-protected
        if mvc24pubc_cleanup_openvpn_only_once; then
            mvc24pubc_consume_authority
            return 1
        fi
        MVC24PUBC_STAGE=openvpn-protected-transaction-update-failed-cleanup-refused
        mvc24pubc_consume_authority
        return 1
    fi

    MVC24PUBC_STAGE=openvpn-only-session-published-connect-complete
    mvc24pubc_consume_authority
    return 0
}

mvc24pubc_connect_wireguard_protected_once() {
    (( $# == 1 )) || return 1
    local wg_name=$1 original_failure
    [[ ${MVC24PUBC_ATTEMPTED:-no} == no ]] || return 1
    if ! mvc24gwg_preflight_readonly "$wg_name"; then
        MVC24PUBC_ATTEMPTED=yes
        return 1
    fi
    MVC24PUBC_ATTEMPTED=yes
    MVC24PUBC_OPERATION=connect
    MVC24PUBC_APPROVAL=approved-process-local
    MVC24PUBC_AUTHORITY=public-explicit-connect

    MVC24PUBC_STAGE=publishing-pre-mutation-transaction
    if ! mvc24pubc_transaction_write prepared-before-mutation; then
        MVC24PUBC_STAGE=pre-mutation-transaction-publication-failed
        mvc24pubc_consume_authority
        return 1
    fi

    MVC24PUBC_STAGE=authorizing-public-connect
    MVC24GWG_STAGE=authorizing-public-connect
    if ! mvc24pub_connect_admission_witness; then
        MVC24PUBC_STAGE=public-wireguard-protected-authority-refused
        mvc24pubc_transaction_remove_if_unmutated || MVC24PUBC_STAGE=authority-refused-transaction-cleanup-failed
        mvc24pubc_consume_authority
        return 1
    fi

    MVC24PUBC_STAGE=starting-wireguard
    if ! mvc24gwg_start_once; then
        original_failure="wireguard-protected-start-failed-${MVC24GWG_STAGE:-unknown}"
        MVC24PUBC_STAGE="${original_failure}-use-disconnect"
        mvc24pubc_consume_authority
        return 1
    fi

    if ! mvc24pubc_transaction_write wireguard-protected; then
        MVC24PUBC_STAGE=wireguard-protected-transaction-update-failed
        # The active state is exact and same-process authenticated. Tear it
        # down rather than strand a protected session behind the older marker.
        MVC24PUBC_STAGE=cleanup-stopping-wireguard
        if mvc24gwg_stop_once; then
            MVC24PUBC_STAGE=wireguard-protected-transaction-update-failed-auto-cleaned-baseline
        else
            MVC24PUBC_STAGE="wireguard-protected-transaction-update-failed-cleanup-refused-${MVC24GWG_STAGE:-unknown}"
        fi
        mvc24pubc_consume_authority
        return 1
    fi

    MVC24PUBC_STAGE=wireguard-only-protected-session-published-connect-complete
    mvc24pubc_consume_authority
    return 0
}

mvc24pubc_connect_once() {
    (( $# == 2 )) || return 1
    local wg_name=$1 ovpn_name=$2 original_failure
    [[ ${MVC24PUBC_ATTEMPTED:-no} == no ]] || return 1
    if ! mvc24pubc_preflight_readonly "$wg_name" "$ovpn_name"; then
        MVC24PUBC_ATTEMPTED=yes
        return 1
    fi
    MVC24PUBC_ATTEMPTED=yes
    MVC24PUBC_OPERATION=connect
    MVC24PUBC_APPROVAL=approved-process-local
    MVC24PUBC_AUTHORITY=public-explicit-connect

    # Publish same-boot ownership before the first host mutation. At this state
    # all mutation-derived hashes are deliberately '-'.
    MVC24PUBC_STAGE=publishing-pre-mutation-transaction
    if ! mvc24pubc_transaction_write prepared-before-mutation; then
        MVC24PUBC_STAGE=pre-mutation-transaction-publication-failed
        mvc24pubc_consume_authority
        return 1
    fi

    MVC24PUBC_STAGE=authorizing-public-connect
    if ! mvc24gco_enable_public_live; then
        MVC24PUBC_STAGE=public-openvpn-authority-refused
        mvc24pubc_transaction_remove_if_unmutated || MVC24PUBC_STAGE=authority-refused-transaction-cleanup-failed
        mvc24pubc_consume_authority
        return 1
    fi

    MVC24PUBC_STAGE=starting-openvpn
    if ! mvc24gco_start_once "$MVC24PUBC_OVPN_UUID" "$MVC24PUBC_UNDERLAY"; then
        original_failure="openvpn-start-failed-${MVC24GC17_STAGE:-unknown}"
        # Once the activation-attempt record exists, the exact temporary clone plus
        # endpoint-guard/protected-output ownership are durably bound. Reconcile
        # that authenticated partial start now.
        if mvc24pube_c7_intent_present && mvc24pube_reconcile_incomplete_start_locked; then
            MVC24PUBC_STAGE="${original_failure}-auto-cleaned-baseline"
            mvc24pubc_consume_authority
            return 1
        fi
        # Clone creation publishes an unguessable name intent before the first NM
        # clone write. If no activation-attempt record exists but that intent does,
        # the pre-activation reconciler can authenticate an inactive temporary clone
        # (or its absence), remove only that owned clone, release the host/endpoint
        # guard transaction and retire state.
        if mvc24pube_preclone_intent_present && mvc24pube_reconcile_pre_c7_locked; then
            MVC24PUBC_STAGE="${original_failure}-pre-c7-auto-cleaned-baseline"
            mvc24pubc_consume_authority
            return 1
        fi
        MVC24PUBC_STAGE="${original_failure}-cleanup-refused-use-disconnect-or-recovery"
        mvc24pubc_consume_authority
        return 1
    fi
    # The activation-attempt record now durably owns the exact clone UUID. Retire
    # the earlier name-only intent before upgrading the public transaction; a crash
    # after this point is handled by the authenticated incomplete-start reconciler.
    if ! mvc24pubc_retire_preclone_intent_after_c7; then
        MVC24PUBC_STAGE=openvpn-preclone-intent-retirement-failed
        if declare -F mvc24pube_reconcile_incomplete_start_locked >/dev/null && mvc24pube_reconcile_incomplete_start_locked; then
            MVC24PUBC_STAGE=openvpn-preclone-intent-retirement-failed-auto-cleaned-baseline
        fi
        mvc24pubc_consume_authority
        return 1
    fi
    if ! mvc24pubc_transaction_write openvpn-protected; then
        MVC24PUBC_STAGE=openvpn-protected-transaction-update-failed
        # The protected OpenVPN state is authenticated in this process. Clean it
        # before returning rather than stranding the caller in protected OpenVPN state.
        MVC24PUBC_TRANSACTION_STATE=openvpn-protected
        if mvc24pubc_cleanup_openvpn_only_once; then
            mvc24pubc_consume_authority
            return 1
        fi
        MVC24PUBC_STAGE=openvpn-protected-transaction-update-failed-cleanup-refused
        mvc24pubc_consume_authority
        return 1
    fi

    MVC24PUBC_STAGE=starting-wireguard
    if ! mvc24gd4_start_once; then
        original_failure="wireguard-start-failed-${MVC24GD4_STAGE:-unknown}"
        # If combined WireGuard start failed before publishing its immutable intent,
        # it made no authenticated WG mutation, so only the OpenVPN side needs cleanup.
        if [[ ! -e $(mvc24pub_wireguard_runtime_root) && ! -L $(mvc24pub_wireguard_runtime_root) ]]; then
            if mvc24pubc_cleanup_openvpn_only_once; then
                MVC24PUBC_STAGE="${original_failure}-auto-cleaned-baseline"
                mvc24pubc_consume_authority
                return 1
            fi
            MVC24PUBC_STAGE="${original_failure}-openvpn-cleanup-refused"
        else
            if mvc24pubc_cleanup_partial_d4_once; then
                MVC24PUBC_STAGE="${original_failure}-auto-cleaned-partial-d4-baseline"
                mvc24pubc_consume_authority
                return 1
            fi
            MVC24PUBC_STAGE="${original_failure}-partial-d4-cleanup-refused-use-disconnect"
        fi
        mvc24pubc_consume_authority
        return 1
    fi
    [[ ${MVC24GD4_STAGE:-} == parallel-wireguard-openvpn-protected-running ]] || {
        MVC24PUBC_STAGE=wireguard-active-contract-failed
        mvc24pubc_consume_authority
        return 1
    }
    if ! mvc24pubc_transaction_write dual-active-observed; then
        MVC24PUBC_STAGE=dual-active-transaction-update-failed
        mvc24pubc_consume_authority
        return 1
    fi

    MVC24PUBC_STAGE=publishing-active-session
    if ! mvc24pubc_publish_active_session; then
        original_failure=active-session-publication-failed
        if mvc24pubc_cleanup_dual_once; then
            MVC24PUBC_STAGE="${original_failure}-auto-cleaned-baseline"
            mvc24pubc_consume_authority
            return 1
        fi
        MVC24PUBC_STAGE="${original_failure}-dual-session-retained-for-disconnect"
        mvc24pubc_consume_authority
        return 1
    fi
    MVC24PUBC_STAGE=dual-active-session-published-connect-complete
    mvc24pubc_consume_authority
    return 0
}

mvc24pubc_authorize_dispatch_live() { return 1; }
mvc24pubc_authorize_disconnect() { return 1; }
mvc24pubc_authorize_automatic_retry() { return 1; }

mvc24pubc_reset
