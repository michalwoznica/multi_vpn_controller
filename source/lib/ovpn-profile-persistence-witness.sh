#!/usr/bin/env bash
# Read-only NetworkManager profile-persistence witness used after credential
# metadata preflight and before activation, under the same authenticated
# bootstrap transaction. It verifies that NetworkManager reports the saved
# source with Flags == 0 and the temporary derivative as UNSAVED/non-generated.
#
# This does NOT call GetSecrets, show secret values, inspect user keyrings, open
# keyfiles, start NM, activate VPN, edit profiles or change the firewall. UNSAVED
# (bit 0) alone does NOT prove the derivative has no backing file because NM also
# uses it for unsaved edits to backed profiles; the native
# `nmcli connection clone --temporary` contract remains essential. This witness
# also does NOT prove password delivery or absence of an external-agent prompt.
# No activation authority.

mvc24gc14_reset() {
    MVC24GC14_STAGE=unverified
    MVC24GC14_AUTHORITY=none
}
mvc24gc14_authorize_activation() { return 1; }
mvc24gc14_authorize_secrets() { return 1; }
mvc24gc14_authorize_prompt() { return 1; }
mvc24gc14_authorize_commit() { return 1; }
mvc24gc14_authorize_cleanup() { return 1; }
mvc24gc14_authorize_traffic() { return 1; }
mvc24gc14_authorize_retry() { return 1; }

# Typed Settings.Connection Flags; never GetSecrets. Result is one literal
# decimal integer (NetworkManager's D-Bus `u` value), or failure.
mvc24gc14_connection_flags() {
    (( $# == 1 )) || return 1
    local uuid=$1 raw path flags
    nm_connection_uuid_valid "$uuid" || return 1
    declare -F mvc24g_call_readonly >/dev/null &&
        declare -F mvc24g_get_property >/dev/null || return 1
    raw=$(mvc24g_call_readonly org.freedesktop.NetworkManager \
        /org/freedesktop/NetworkManager/Settings \
        org.freedesktop.NetworkManager.Settings GetConnectionByUuid s "$uuid" o) || return 1
    [[ $raw =~ ^o\ \"(/org/freedesktop/NetworkManager/Settings/[0-9]+)\"$ ]] || return 1
    path=${BASH_REMATCH[1]}
    raw=$(mvc24g_get_property org.freedesktop.NetworkManager "$path" \
        org.freedesktop.NetworkManager.Settings.Connection Flags u) || return 1
    [[ $raw =~ ^u\ ([0-9]+)$ ]] || return 1
    flags=${BASH_REMATCH[1]}
    [[ ${#flags} -le 10 && ( $flags == 0 || $flags != 0* ) ]] || return 1
    (( 10#$flags <= 4294967295 )) || return 1
    printf '%s|%s\n' "$path" "$flags"
}

mvc24gc14_witness_locked() {
    mvc24gc14_reset
    (( $# == 0 )) || return 1
    [[ ${MVC24GC8_STAGE:-} == nm-source-clone-metadata-consistent-password-delivery-unproven &&
       ${MVC24GC8_AUTHORITY:-} == none &&
       ${MVC24GC3_STAGE:-} == pinned-bootstrap-verified-no-vpn-authority &&
       ${MVC24GC3_AUTHORITY:-} == none &&
       ${MVC24GC5_ATTEMPTED:-no} == no ]] || return 1
    mvc24gb2_root_scope && mvc24gb2_lock_valid &&
        mvc24gc3_transition_records_valid && mvc24gc5_guard_witness &&
        mvc24gc5_prepared_profile_witness || return 1
    local source=${MVC24GA3_PREPARED_SOURCE_UUID:-}
    local clone=${MVC24GA3_PREPARED_CLONE_UUID:-}
    local owner source1 source2 clone1 clone2 fs fc
    nm_connection_uuid_valid "$source" && nm_connection_uuid_valid "$clone" &&
        [[ $source != "$clone" ]] || return 1
    mvc24op_session_nm_identity || return 1
    owner=$MVC24OP_SESSION_NM_IDENTITY
    [[ $owner == *'|0' ]] || return 1
    source1=$(mvc24gc14_connection_flags "$source") || return 1
    clone1=$(mvc24gc14_connection_flags "$clone") || return 1
    source2=$(mvc24gc14_connection_flags "$source") || return 1
    clone2=$(mvc24gc14_connection_flags "$clone") || return 1
    [[ $source1 == "$source2" && $clone1 == "$clone2" &&
       ${source1%%|*} != "${clone1%%|*}" ]] || return 1
    fs=${source1##*|} fc=${clone1##*|}
    # Source saved and unchanged (Flags == 0); temporary derivative UNSAVED
    # but not NM_GENERATED (2). VOLATILE (4) is permitted with UNSAVED.
    (( fs == 0 && (fc & 1) == 1 && (fc & 2) == 0 && (fc & ~5) == 0 )) || return 1
    mvc24op_session_nm_identity && [[ $MVC24OP_SESSION_NM_IDENTITY == "$owner" ]] &&
        mvc24gb2_lock_valid && mvc24gc3_transition_records_valid &&
        mvc24gc5_guard_witness && mvc24gc5_prepared_profile_witness || return 1
    MVC24GC14_STAGE=nm-native-temporary-flags-verified-password-unproven
    MVC24GC14_AUTHORITY=none
}
