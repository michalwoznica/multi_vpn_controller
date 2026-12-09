#!/usr/bin/env bash
# Read-only OpenVPN credential-policy metadata preflight. It runs after guarded
# profile preparation and before NetworkManager activation while the bootstrap
# transaction lock, endpoint-pinned guard and prepared-profile identity remain
# authenticated. Typed GetSettings metadata is used to constrain secret-policy
# flags and prove source/temporary-derivative continuity without reading secrets.
#
# A positive result does NOT prove that NetworkManager can deliver a password to
# the OpenVPN plugin, that an external secret agent will not prompt, or that
# authentication will succeed. Never call GetSecrets, nmcli --show-secrets,
# activate, delete, modify, nft, DNS or recovery here. No activation authority.

mvc24gc8_reset() {
    MVC24GC8_STAGE=unverified
    MVC24GC8_AUTHORITY=none
}

mvc24gc8_authorize_activation() { return 1; }
mvc24gc8_authorize_secret_access() { return 1; }
mvc24gc8_authorize_prompt() { return 1; }
mvc24gc8_authorize_firewall() { return 1; }
mvc24gc8_authorize_cleanup() { return 1; }
mvc24gc8_authorize_recovery() { return 1; }

# Use the actual NetworkManager "http-proxy-password-flags" spelling. All
# unknown *-flags fail closed rather than being silently considered safe.
# A flag of zero means NM is responsible for storage, NOT secret availability.
# Not-required (4) is valid only for optional secondary secrets.
# challenge-response-flags is an NM/OpenVPN secondary secret policy. Its
# NOT_SAVED value (2) is recognised for an optional, dynamic challenge; unlike
# the primary password's flag, it is not proof that a required credential is
# absent. A future challenge
# could still require a prompt, so this cannot establish no-prompt operation.
# All primary/proxy/cert unsaved or agent-owned flags remain rejected.
mvc24gc8_metadata_policy() {
    (( $# == 2 )) || return 1
    local snapshot=$1 expected_uuid=$2
    [[ -s $snapshot && -f $snapshot && ! -L $snapshot && -O $snapshot &&
       $(stat -c '%a:%h' -- "$snapshot" 2>/dev/null) == 600:1 ]] || return 1
    nm_connection_uuid_valid "$expected_uuid" || return 1
    jq -e --arg uuid "$expected_uuid" '
        .type == "a{sa{sv}}" and (.data|type == "array" and length == 1) and
        .data[0].connection.uuid == {type:"s",data:$uuid} and
        .data[0].connection.type == {type:"s",data:"vpn"} and
        .data[0].vpn["service-type"] == {type:"s",data:"org.freedesktop.NetworkManager.openvpn"} and
        (.data[0].vpn|has("secrets")|not) and
        .data[0].vpn.data.type == "a{ss}" and
        (.data[0].vpn.data.data|type == "object") and
        (.data[0].vpn.data.data as $d |
            ($d["connection-type"] == "password" or $d["connection-type"] == "password-tls") and
            $d["password-flags"] == "0" and
            ([$d["cert-pass-flags"],$d["http-proxy-password-flags"]] |
                all(. == null or . == "0" or . == "4")) and
            ([$d["challenge-response-flags"]] |
                all(. == null or . == "0" or . == "2" or . == "4")) and
            ([$d|keys[]|select(endswith("-flags") and
                . != "password-flags" and . != "cert-pass-flags" and
                . != "http-proxy-password-flags" and
                . != "challenge-response-flags")] | length == 0))
    ' -- "$snapshot" >/dev/null 2>&1
}

mvc24gc8_same_flags() {
    (( $# == 2 )) || return 1
    # Compare only secret-policy flags and authentication type: other profile
    # fields have already been checked against the prepared derivative's exact fingerprint.
    local source_flags clone_flags
    source_flags=$(jq -cS '.data[0].vpn.data.data |
        {"connection-type": .["connection-type"],
         "password-flags": .["password-flags"],
         "cert-pass-flags": (.["cert-pass-flags"] // null),
         "http-proxy-password-flags": (.["http-proxy-password-flags"] // null),
         "challenge-response-flags": (.["challenge-response-flags"] // null)}' -- "$1") || return 1
    clone_flags=$(jq -cS '.data[0].vpn.data.data |
        {"connection-type": .["connection-type"],
         "password-flags": .["password-flags"],
         "cert-pass-flags": (.["cert-pass-flags"] // null),
         "http-proxy-password-flags": (.["http-proxy-password-flags"] // null),
         "challenge-response-flags": (.["challenge-response-flags"] // null)}' -- "$2") || return 1
    [[ $source_flags == "$clone_flags" ]]
}

# Requires the already-held bootstrap transaction lock, exact endpoint-pinned
# kernel guard, and independent prepared source/derivative identity witnesses.
# Captures only GetSettings (which excludes secrets) in private tmpfs and erases
# snapshots. A positive result means metadata continuity only, never no-prompt
# proof.
mvc24gc8_preflight_locked() {
    mvc24gc8_reset
    (( $# == 0 )) || return 1
    declare -F mvc24op_settings_fingerprint >/dev/null &&
        declare -F mvc24op_settings_equal_except_runtime_timestamp >/dev/null || return 1
    [[ ${MVC24GC5_ATTEMPTED:-no} == no &&
       ${MVC24GC3_STAGE:-} == pinned-bootstrap-verified-no-vpn-authority &&
       ${MVC24GC3_AUTHORITY:-} == none ]] || return 1
    mvc24gb2_root_scope && mvc24gb2_lock_valid &&
       mvc24gc3_transition_records_valid &&
       mvc24gc5_guard_witness && mvc24gc5_prepared_profile_witness || return 1
    [[ -d /dev/shm && $(stat -f -c %T /dev/shm) == tmpfs ]] || return 1
    local path source_uuid clone_uuid owner_before owner_after
    local item digest success=1 cleanup=1
    source_uuid=${MVC24GA3_PREPARED_SOURCE_UUID:-}
    clone_uuid=${MVC24GA3_PREPARED_CLONE_UUID:-}
    nm_connection_uuid_valid "$source_uuid" && nm_connection_uuid_valid "$clone_uuid" &&
        [[ $source_uuid != "$clone_uuid" ]] || return 1
    mvc24op_session_nm_identity || return 1
    owner_before=$MVC24OP_SESSION_NM_IDENTITY
    [[ $owner_before == *'|0' ]] || return 1
    path=$(umask 077; mktemp -d /dev/shm/mvc-c8.XXXXXXXX) || return 1
    [[ -d $path && ! -L $path && -O $path && $(stat -c %a -- "$path") == 700 ]] || return 1
    for item in source1 source2 clone1 clone2; do
        if ! (umask 077; set -C; : > "$path/$item.json"); then success=0; break; fi
    done
    if (( success == 1 )); then
        ovpn_profile_preparation_capture_saved_source "$source_uuid" "$path/source1.json" &&
        ovpn_profile_preparation_capture_saved_source "$source_uuid" "$path/source2.json" &&
        ovpn_profile_preparation_capture_temporary_clone "$clone_uuid" "$path/clone1.json" &&
        ovpn_profile_preparation_capture_temporary_clone "$clone_uuid" "$path/clone2.json" &&
        mvc24op_settings_equal_except_runtime_timestamp "$path/source1.json" "$path/source2.json" &&
        mvc24op_settings_equal_except_runtime_timestamp "$path/clone1.json" "$path/clone2.json" &&
        mvc24gc8_metadata_policy "$path/source1.json" "$source_uuid" &&
        mvc24gc8_metadata_policy "$path/clone1.json" "$clone_uuid" &&
        mvc24gc8_same_flags "$path/source1.json" "$path/clone1.json" || success=0
    fi
    if (( success == 1 )); then
        digest=$(mvc24op_settings_fingerprint "$path/source1.json") || success=0
        [[ $digest == "${MVC24GA3_SOURCE_SHA256:-}" ]] || success=0
        digest=$(mvc24op_settings_fingerprint "$path/clone1.json") || success=0
        [[ $digest == "${MVC24GA3_DERIVATIVE_SHA256:-}" ]] || success=0
        mvc24op_session_nm_identity || success=0
        owner_after=${MVC24OP_SESSION_NM_IDENTITY:-}
        [[ $owner_after == "$owner_before" ]] &&
            mvc24gc5_guard_witness && mvc24gc5_prepared_profile_witness || success=0
    fi
    for item in source1 source2 clone1 clone2; do
        if [[ -e $path/$item.json || -L $path/$item.json ]]; then
            if [[ -f $path/$item.json && ! -L $path/$item.json && -O $path/$item.json ]]; then
                rm -f -- "$path/$item.json" || cleanup=0
            else
                cleanup=0
            fi
        fi
    done
    rmdir -- "$path" || cleanup=0
    if (( success == 1 && cleanup == 1 )); then
        MVC24GC8_STAGE=nm-source-clone-metadata-consistent-password-delivery-unproven
        MVC24GC8_AUTHORITY=none
        return 0
    fi
    return 1
}
