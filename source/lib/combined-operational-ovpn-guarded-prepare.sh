#!/usr/bin/env bash
# OpenVPN guarded profile preparation. Orchestrates temporary clone creation and
# temporary-profile hardening under authenticated guard/source preparation
# witnesses used by the guarded OpenVPN bootstrap transaction. It neither
# installs nor releases the host guard and grants no VPN activation authority.
# NetworkManager GetSettings excludes secrets, so preparation proves exact
# non-secret derivative settings
# under quarantine, never unattended authentication.

ovpn_profile_preparation_reset() {
    MVC24GA3_STAGE=unverified
    MVC24GA3_AUTHORITY=none
    MVC24GA3_STEP=idle
    MVC24GA3_SOURCE_UUID=
    MVC24GA3_SOURCE_FILE=
    MVC24GA3_SCRATCH=
    # Same-process authenticated preparation evidence, never standalone authority.
    MVC24GA3_PREPARED_SOURCE_UUID=
    MVC24GA3_PREPARED_CLONE_UUID=
    MVC24GA3_SOURCE_SHA256=
    MVC24GA3_DERIVATIVE_SHA256=
}

# Delegate guard authority to the shared OpenVPN preparation witness. Absence of
# that binding is a hard denial; this layer never manufactures authority locally.
ovpn_profile_preparation_guard_witness() {
    declare -F mvc24gc2_guard_witness >/dev/null && mvc24gc2_guard_witness
}

# Read-only NetworkManager callbacks. Require the authenticated held transaction
# lock, NM owner identity and profile object identity at both ends of a capture.
ovpn_profile_preparation_nm_identity_witness() {
    declare -F mvc24op_session_nm_identity >/dev/null || return 1
    mvc24op_session_nm_identity || return 1
    [[ ${MVC24OP_SESSION_NM_IDENTITY:-} == *'|0' ]]
}

ovpn_profile_preparation_capture_settings() {
    (( $# == 3 )) || return 1
    local uuid=$1 output=$2 source_kind=$3 reply obj unsaved owner_before owner_after
    [[ $source_kind == saved-source || $source_kind == temporary-clone ]] || return 1
    declare -F mvc24g_call_readonly >/dev/null &&
        declare -F mvc24g_get_property >/dev/null &&
        declare -F mvc24gs_capture_settings >/dev/null &&
        declare -F nm_connection_uuid_valid >/dev/null || return 1
    nm_connection_uuid_valid "$uuid" || return 1
    [[ -f $output && ! -L $output && -O $output &&
       $(stat -c '%a:%h' -- "$output") == 600:1 && ! -s $output ]] || return 1
    ovpn_profile_preparation_nm_identity_witness || return 1
    owner_before=$MVC24OP_SESSION_NM_IDENTITY
    reply=$(mvc24g_call_readonly org.freedesktop.NetworkManager \
        /org/freedesktop/NetworkManager/Settings \
        org.freedesktop.NetworkManager.Settings GetConnectionByUuid s "$uuid" o) || return 1
    [[ $reply =~ ^o\ \"(/org/freedesktop/NetworkManager/Settings/[0-9]+)\"$ ]] || return 1
    obj=${BASH_REMATCH[1]}
    unsaved=$(mvc24g_get_property org.freedesktop.NetworkManager "$obj" \
        org.freedesktop.NetworkManager.Settings.Connection Unsaved b) || return 1
    [[ $unsaved == 'b false' || $unsaved == 'b true' ]] || return 1
    [[ $source_kind != saved-source || $unsaved == 'b false' ]] || return 1
    [[ $source_kind != temporary-clone || $unsaved == 'b true' ]] || return 1
    mvc24gs_capture_settings "$obj" "$output" || return 1
    [[ -s $output && $(stat -c '%a:%h' -- "$output") == 600:1 ]] || return 1
    jq -e --arg uuid "$uuid" '
        .type == "a{sa{sv}}" and (.data|type=="array" and length==1) and
        .data[0].connection.uuid == {type:"s",data:$uuid} and
        .data[0].connection.type == {type:"s",data:"vpn"} and
        .data[0].vpn["service-type"] == {type:"s",data:"org.freedesktop.NetworkManager.openvpn"} and
        (.data[0].vpn|has("secrets")|not)
    ' -- "$output" >/dev/null 2>&1 || return 1
    ovpn_profile_preparation_nm_identity_witness || return 1
    owner_after=$MVC24OP_SESSION_NM_IDENTITY
    [[ $owner_before == "$owner_after" ]] || return 1
    reply=$(mvc24g_call_readonly org.freedesktop.NetworkManager \
        /org/freedesktop/NetworkManager/Settings \
        org.freedesktop.NetworkManager.Settings GetConnectionByUuid s "$uuid" o) || return 1
    [[ $reply == "o \"$obj\"" ]] || return 1
    unsaved=$(mvc24g_get_property org.freedesktop.NetworkManager "$obj" \
        org.freedesktop.NetworkManager.Settings.Connection Unsaved b) || return 1
    [[ $unsaved == 'b false' || $unsaved == 'b true' ]] || return 1
    [[ $source_kind != saved-source || $unsaved == 'b false' ]] &&
        [[ $source_kind != temporary-clone || $unsaved == 'b true' ]]
}

ovpn_profile_preparation_capture_saved_source() { (( $# == 2 )) && ovpn_profile_preparation_capture_settings "$1" "$2" saved-source; }
ovpn_profile_preparation_capture_temporary_clone() { (( $# == 2 )) && ovpn_profile_preparation_capture_settings "$1" "$2" temporary-clone; }

ovpn_profile_preparation_empty_private_file_valid() {
    (( $# == 1 )) && [[ -f $1 && ! -L $1 && -O $1 && ! -s $1 ]] &&
        [[ $(stat -c '%a:%h' -- "$1" 2>/dev/null) == 600:1 ]]
}

ovpn_profile_preparation_saved_source_settings_valid() {
    (( $# == 2 )) || return 1
    local file=$1 uuid=$2
    [[ -s $file && -f $file && ! -L $file && -O $file &&
       $(stat -c '%a:%h' -- "$file") == 600:1 ]] || return 1
    jq -e --arg uuid "$uuid" '
       .type=="a{sa{sv}}" and (.data|type=="array" and length==1) and
       .data[0].connection.uuid == {type:"s",data:$uuid} and
       .data[0].connection.type == {type:"s",data:"vpn"} and
       (.data[0].connection as $connection |
        if ($connection | has("autoconnect")) then
          ($connection.autoconnect == {type:"b",data:false} or
           $connection.autoconnect == {type:"b",data:true})
        else true end) and
       ((.data[0].connection.secondaries // {type:"as",data:[]}).data == []) and
       .data[0].vpn["service-type"] == {type:"s",data:"org.freedesktop.NetworkManager.openvpn"} and
       (.data[0].vpn|has("secrets")|not)
    ' -- "$file" >/dev/null 2>&1 || return 1
    mvc24op_candidate_plan "$file" 1 >/dev/null || return 1
}

# Bind the clone and hardening primitives to this preparation owner so both use
# the same authenticated guard and saved-profile identity witnesses.
ovpn_temporary_clone_guard_witness() { ovpn_profile_preparation_guard_witness; }
ovpn_temporary_clone_saved_source_witness() { ovpn_profile_preparation_saved_source_witness "$1"; }
ovpn_profile_hardening_guard_witness() { ovpn_profile_preparation_guard_witness; }
ovpn_profile_hardening_saved_source_witness() {
    (( $# == 1 )) && [[ $1 == "${MVC24GA3_SOURCE_FILE:-/nonexistent}" ]] &&
        ovpn_profile_preparation_saved_source_witness "${MVC24GA3_SOURCE_UUID:-}"
}
ovpn_profile_hardening_readback_hook() { ovpn_profile_preparation_capture_temporary_clone "$1" "$2"; }

ovpn_profile_preparation_saved_source_witness() {
    (( $# == 1 )) || return 1
    [[ $1 == "${MVC24GA3_SOURCE_UUID:-}" && -n $1 &&
       -n ${MVC24GA3_SOURCE_FILE:-} && -n ${MVC24GA3_SCRATCH:-} ]] || return 1
    local scratch=$MVC24GA3_SCRATCH current=$MVC24GA3_SCRATCH/current.json
    ovpn_profile_preparation_guard_witness &&
        [[ -d $scratch && ! -L $scratch && -O $scratch &&
           $(stat -c %a -- "$scratch") == 700 ]] || return 1
    ovpn_profile_preparation_empty_private_file_valid "$current" || return 1
    ovpn_profile_preparation_capture_saved_source "$1" "$current" || return 1
    ovpn_profile_preparation_saved_source_settings_valid "$current" "$1" &&
        cmp -s -- "$current" "$MVC24GA3_SOURCE_FILE" || return 1
    : > "$current" || return 1
    ovpn_profile_preparation_empty_private_file_valid "$current" && ovpn_profile_preparation_guard_witness
}

ovpn_profile_preparation_execute_locked() {
    (( $# == 1 )) || return 1
    local source_uuid=$1 scratch=$MVC24GA3_SCRATCH item
    MVC24GA3_STEP=initial-guard-nm-identity
    ovpn_profile_preparation_guard_witness && ovpn_profile_preparation_nm_identity_witness || return 1
    MVC24GA3_STAGE=source-readonly-preflight
    MVC24GA3_STEP=create-private-evidence-files
    for item in source1 source2 current expected read1 read2; do
        (umask 077; set -C; : > "$scratch/$item.json") || return 1
        ovpn_profile_preparation_empty_private_file_valid "$scratch/$item.json" || return 1
    done
    MVC24GA3_STEP=source-readback-1
    ovpn_profile_preparation_capture_saved_source "$source_uuid" "$scratch/source1.json" || return 1
    MVC24GA3_STEP=source-readback-2
    ovpn_profile_preparation_capture_saved_source "$source_uuid" "$scratch/source2.json" || return 1
    MVC24GA3_STEP=source-readbacks-byte-stable
    cmp -s -- "$scratch/source1.json" "$scratch/source2.json" || return 1
    MVC24GA3_STEP=source-format
    ovpn_profile_preparation_saved_source_settings_valid "$scratch/source1.json" "$source_uuid" || return 1
    MVC24GA3_SOURCE_UUID=$source_uuid
    MVC24GA3_SOURCE_FILE=$scratch/source1.json
    MVC24GA3_STEP=source-witness-before-clone
    ovpn_profile_preparation_saved_source_witness "$source_uuid" || return 1
    # NetworkManager does not implement connection.autoconnect for VPN
    # profiles; VPN automatic start is expressed through connection.secondaries.
    # The source must still be a typed OpenVPN profile with no secondaries, and
    # any source drift or loss of NM ownership remains a hard denial. The raw
    # clone is created only under the independently attested deny-all guard,
    # then the hardening primitive explicitly sets the derivative to
    # autoconnect=false.
    MVC24GA3_STAGE=clone-attempted-no-activation-authority
    MVC24GA3_STEP=raw-temporary-clone
    ovpn_temporary_clone_create_once "$source_uuid" || return 1
    MVC24GA3_STEP=source-witness-after-clone
    ovpn_profile_preparation_saved_source_witness "$source_uuid" || return 1
    MVC24GA3_STEP=build-expected-derivative
    mvc24op_preview_build "$scratch/source1.json" "$MVC24GA_CLONE_UUID" \
        "$scratch/expected.json" >/dev/null || return 1
    MVC24GA3_STAGE=hardening-attempted-no-activation-authority
    MVC24GA3_STEP=a2-hardening
    ovpn_profile_harden_once "$scratch/source1.json" "$scratch/expected.json" \
        "$scratch/read1.json" "$scratch/read2.json" || return 1
    MVC24GA3_STEP=source-and-guard-witness-after-a2
    ovpn_profile_preparation_saved_source_witness "$source_uuid" && ovpn_profile_preparation_guard_witness || return 1
    MVC24GA3_STEP=a2-state-contract
    [[ ${MVC24GA2_STATE:-} == quarantined-exact-nonsecret-settings-verified &&
       ${MVC24GA2_AUTHORITY:-} == none && ${MVC24GA_AUTHORITY:-} == none ]] || return 1
    # Preserve just immutable evidence identifiers while discarding the
    # sensitive private JSON snapshots. Re-read from NetworkManager before the
    # endpoint-pinned bootstrap transition.
    local source_hash derivative_hash
    # Fingerprints cover the complete typed settings map except validated
    # NetworkManager connection.timestamp runtime metadata. That property is
    # read-only and may reset/update independently of profile configuration.
    MVC24GA3_STEP=source-fingerprint
    source_hash=$(mvc24op_settings_fingerprint "$scratch/source1.json") || return 1
    MVC24GA3_STEP=derivative-fingerprint
    derivative_hash=$(mvc24op_settings_fingerprint "$scratch/read1.json") || return 1
    MVC24GA3_SOURCE_SHA256=$source_hash
    MVC24GA3_DERIVATIVE_SHA256=$derivative_hash
    [[ $MVC24GA3_SOURCE_SHA256 =~ ^[0-9a-f]{64}$ &&
       $MVC24GA3_DERIVATIVE_SHA256 =~ ^[0-9a-f]{64}$ ]] || return 1
    MVC24GA3_STEP=publish-prepared-identifiers
    MVC24GA3_PREPARED_SOURCE_UUID=$source_uuid
    MVC24GA3_PREPARED_CLONE_UUID=$MVC24GA_CLONE_UUID
    MVC24GA3_STAGE=prepared-nonsecret-parity-only
    MVC24GA3_STEP=complete
}

# One-shot. Cleans only its own temporary *read-only evidence*. Never removes
# an uncertain NM clone or guard. No retry after any NM write was attempted.
ovpn_profile_prepare_once() {
    (( $# == 1 )) || return 1
    [[ ${MVC24GA3_ATTEMPTED:-no} == no ]] || return 1
    nm_connection_uuid_valid "$1" || return 1
    MVC24GA3_ATTEMPTED=yes
    ovpn_profile_preparation_reset
    [[ -d /dev/shm && $(stat -f -c %T /dev/shm) == tmpfs ]] || return 1
    local scratch success=1
    scratch=$(umask 077; mktemp -d /dev/shm/mvc-a3.XXXXXXXX) || return 1
    [[ -d $scratch && ! -L $scratch && -O $scratch &&
       $(stat -c %a -- "$scratch") == 700 ]] || return 1
    MVC24GA3_SCRATCH=$scratch
    local failure_stage=unverified
    if ! ovpn_profile_preparation_execute_locked "$1"; then
        success=0
        failure_stage=${MVC24GA3_STAGE:-unverified}
    fi
    # Never reuse cached source content across requests. This cleanup affects
    # ONLY our private /dev/shm evidence and does not touch NM, nftables or DNS.
    local file
    for file in source1 source2 current expected read1 read2; do
        if [[ -e $scratch/$file.json || -L $scratch/$file.json ]]; then
            [[ -f $scratch/$file.json && ! -L $scratch/$file.json && -O $scratch/$file.json ]] || success=0
            rm -f -- "$scratch/$file.json" || success=0
        fi
    done
    rmdir -- "$scratch" || success=0
    MVC24GA3_SCRATCH= MVC24GA3_SOURCE_FILE= MVC24GA3_SOURCE_UUID=
    if (( success == 1 )); then
        MVC24GA3_STAGE=prepared-nonsecret-parity-only
        MVC24GA3_AUTHORITY=none
        return 0
    fi
    MVC24GA3_PREPARED_SOURCE_UUID= MVC24GA3_PREPARED_CLONE_UUID=
    MVC24GA3_SOURCE_SHA256= MVC24GA3_DERIVATIVE_SHA256=
    case $failure_stage in
        source-readonly-preflight|clone-attempted-no-activation-authority|hardening-attempted-no-activation-authority)
            MVC24GA3_STAGE="blocked-${failure_stage}-guard-retained"
            ;;
        *)
            MVC24GA3_STAGE=blocked-ambiguous-guard-retained
            ;;
    esac
    MVC24GA3_AUTHORITY=none
    return 1
}

ovpn_profile_preparation_authorize_activation() { return 1; }
ovpn_profile_preparation_authorize_cleanup() { return 1; }
ovpn_profile_preparation_authorize_guard_release() { return 1; }
ovpn_profile_preparation_authorize_recovery() { return 1; }
ovpn_profile_preparation_authorize_secret_export() { return 1; }
