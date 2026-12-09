#!/usr/bin/env bash
# OpenVPN temporary clone creation primitive. Creates one NetworkManager-native
# temporary derivative only while the caller supplies authenticated guard and
# saved-profile witnesses. The guarded preparation path provides those witnesses;
# public connect additionally journals the clone name and observed UUID through
# the optional pre/post mutation hooks below. Clone creation alone proves no
# password availability, authentication, TLS parity, hardening, activation or
# recovery authority.
#
# nmcli's native clone can ask NetworkManager/libnm for the source's secrets.
# The native subprocess (not Bash) handles this. NM may keep the resulting
# temporary profile and its secrets in root-protected runtime storage /run;
# this is NOT proof of no on-disk NM-managed copies. Unattended password
# availability remains a LIVE, GUARDED acceptance condition.
#
# A raw clone inherits remote-random and multiple remotes. It is never ready
# to connect and MUST remain under independently attested strict quarantine.

ovpn_temporary_clone_reset() {
    MVC24GA_STATE=unverified
    MVC24GA_CLONE_UUID=
    MVC24GA_CLONE_NAME=
    MVC24GA_AUTHORITY=none
}

# Fail-closed defaults. The guarded preparation owner replaces them with
# witnesses backed by the authenticated host guard, held transaction lock and
# independently checked saved-profile/NetworkManager identity. Never replace
# these witnesses with shell-variable-only permission bits.
ovpn_temporary_clone_guard_witness() { return 1; }
ovpn_temporary_clone_saved_source_witness() { return 1; }

# Optional lifecycle observers. The default preparation path leaves them as
# no-ops; public connect overrides them to durably bind the unique clone name
# before the NetworkManager write and the resulting UUID after readback.
ovpn_temporary_clone_prewrite_intent_hook() { return 0; }
ovpn_temporary_clone_postwrite_identity_hook() { return 0; }

nm_connection_uuid_valid() {
    (( $# == 1 )) && [[ $1 =~ ^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$ ]]
}

# $1 = original source UUID. Must be invoked under an already-held and
# independently verified deny-all host/forward/underlay guard. This function
# DOES NOT install a guard, alter VPN routes, clean up or activate anything.
# On any ambiguous write/readback result, leave the guard installed. Never
# retry after nmcli clone has been attempted; do not blindly delete a clone.
ovpn_temporary_clone_create_once() {
    MVC24GA_STATE=blocked
    MVC24GA_AUTHORITY=none
    MVC24GA_CLONE_UUID=
    MVC24GA_CLONE_NAME=
    (( $# == 1 )) && nm_connection_uuid_valid "$1" || return 1
    [[ ${MVC24GA_ATTEMPTED:-no} == no ]] || return 1
    declare -F ovpn_temporary_clone_guard_witness >/dev/null || return 1
    declare -F ovpn_temporary_clone_saved_source_witness >/dev/null || return 1
    command -v nmcli >/dev/null 2>&1 || return 1
    ovpn_temporary_clone_guard_witness && ovpn_temporary_clone_saved_source_witness "$1" || return 1
    local source_uuid=$1 random='' new_name='' new_uuid=''
    IFS= read -r random < /proc/sys/kernel/random/uuid || return 1
    nm_connection_uuid_valid "$random" || return 1
    new_name="mvc-prepared-$random"
    # Fail if the unique clone name exists before registration. Both stdout
    # and stderr are suppressed; nmcli may include user profile data.
    if nmcli --wait 10 -g connection.uuid connection show "$new_name" >/dev/null 2>&1; then
        return 1
    fi
    ovpn_temporary_clone_guard_witness && ovpn_temporary_clone_saved_source_witness "$source_uuid" || return 1
    # Public connect may bind this unguessable, pre-checked-absent name to a
    # root-owned same-boot journal. The default hook is a no-op. Any overriding
    # hook failure aborts before the first possible NetworkManager write.
    ovpn_temporary_clone_prewrite_intent_hook "$source_uuid" "$new_name" || return 1
    # Mark the attempt before the first possible NetworkManager write.
    MVC24GA_ATTEMPTED=yes
    MVC24GA_STATE=clone-attempted-not-admitted
    if ! nmcli --wait 10 connection clone --temporary uuid "$source_uuid" "$new_name" >/dev/null 2>&1; then
        return 1
    fi
    # The clone is raw and may retain remote-random, source secrets and
    # original DNS settings. It MUST NOT be activated at this stage.
    if ! ovpn_temporary_clone_guard_witness || ! ovpn_temporary_clone_saved_source_witness "$source_uuid"; then
        return 1
    fi
    new_uuid=$(nmcli --wait 10 -g connection.uuid connection show "$new_name" 2>/dev/null) || return 1
    [[ $new_uuid != *$'\n'* && $new_uuid != "$source_uuid" ]] &&
        nm_connection_uuid_valid "$new_uuid" || return 1
    ovpn_temporary_clone_guard_witness || return 1
    # Once NetworkManager returns a stable UUID, public connect may durably bind
    # it before temporary-profile hardening changes connection.id from the
    # random raw-clone name.
    ovpn_temporary_clone_postwrite_identity_hook "$source_uuid" "$new_name" "$new_uuid" || return 1
    MVC24GA_CLONE_UUID=$new_uuid
    MVC24GA_CLONE_NAME=$new_name
    MVC24GA_STATE=raw-temporary-clone-quarantined-needs-hardening
    return 0
}

ovpn_temporary_clone_authorize_activation() { return 1; }
ovpn_temporary_clone_authorize_guard_release() { return 1; }
ovpn_temporary_clone_authorize_cleanup() { return 1; }
ovpn_temporary_clone_authorize_recovery() { return 1; }
ovpn_temporary_clone_authorize_secret_export() { return 1; }
