#!/usr/bin/env bash
# Guarded OpenVPN activation sequence. Production composition invokes this
# beneath the protected OpenVPN start path: it composes the bootstrap
# transaction, credential-policy metadata preflight, NetworkManager profile
# persistence witness and durable activation transaction while the original
# host-guard transaction lock remains held.
#
# The module-local admission/traffic/cleanup witnesses deny by default; the
# composition layer replaces only the admission seam and requires the exact
# parent-state transition before this sequence can run. A successful result is
# NOT prompt-free credential proof, authenticated remote-peer proof, DNS safety,
# application-traffic permission or recoverable normal teardown.

mvc24gc9_reset() {
    MVC24GC9_ATTEMPTED=no
    MVC24GC9_STAGE=unverified
    MVC24GC9_AUTHORITY=none
}

mvc24gc9_admission_witness() { return 1; }
mvc24gc9_authorize_public_activation() { return 1; }
mvc24gc9_authorize_retry() { return 1; }
mvc24gc9_authorize_cleanup() { return 1; }
mvc24gc9_authorize_disarm() { return 1; }
mvc24gc9_authorize_traffic() { return 1; }
mvc24gc9_authorize_secret_export() { return 1; }

# Single uninterrupted root transaction only. Do not start a second guarded
# bootstrap over an existing or partially written activation attempt.
# All errors (including lost replies) are terminal for this invocation.
# Neither failure nor success here changes firewall rules to permit apps.
mvc24gc9_execute_once() {
    (( $# == 2 )) || return 1
    [[ ${MVC24GC9_ATTEMPTED:-no} == no ]] || return 1
    MVC24GC9_ATTEMPTED=yes
    MVC24GC9_STAGE=refused-preflight
    MVC24GC9_AUTHORITY=none
    local source_uuid=$1 underlay=$2

    # The local witness is intentionally deny-by-default. Production composition
    # admits this sequence only from its authenticated parent start state; the
    # nested bootstrap transaction retains its own distinct admission witness.
    mvc24gc9_admission_witness || return 1
    nm_connection_uuid_valid "$source_uuid" && mvc24gb1_valid_ifname "$underlay" &&
        mvc24gb2_root_scope || return 1
    [[ ${MVC24GC3_ATTEMPTED:-no} == no &&
       ${MVC24GC5_ATTEMPTED:-no} == no &&
       ${MVC24GC7_ATTEMPTED:-no} == no &&
       ! -e /run/mvc-activation && ! -L /run/mvc-activation ]] || return 1

    # Guarded profile preparation uses a typed GetSettings reader that requires
    # the legacy MVC24S_LOCK_HELD indicator. Bind it across bootstrap preparation
    # and the later metadata/persistence/activation readbacks. The indicator does
    # NOT establish lock ownership: the bootstrap transaction acquires the real
    # host-guard flock and its witnesses reattest the live guard. The local scope
    # restores the caller's original value on every exit.
    local MVC24S_LOCK_HELD=1
    MVC24GC9_STAGE=firewall-or-profile-preparation-uncertain
    mvc24gc3_execute_once "$source_uuid" "$underlay" || return 1
    [[ ${MVC24GC3_STAGE:-} == pinned-bootstrap-verified-no-vpn-authority &&
       ${MVC24GC3_AUTHORITY:-} == none ]] || return 1
    mvc24gb2_lock_valid && mvc24gc3_transition_records_valid &&
        mvc24gc5_guard_witness || return 1

    # Reuse the same dynamically scoped marker for credential-metadata, profile-
    # persistence and activation readbacks; their separate lock, journal and
    # kernel witnesses remain mandatory.
    MVC24GC9_STAGE=credential-metadata-preflight-unverified
    mvc24gc8_preflight_locked || return 1
    [[ ${MVC24GC8_STAGE:-} == nm-source-clone-metadata-consistent-password-delivery-unproven &&
       ${MVC24GC8_AUTHORITY:-} == none ]] || return 1
    mvc24gb2_lock_valid && mvc24gc3_transition_records_valid &&
        mvc24gc5_guard_witness && mvc24gc5_prepared_profile_witness || return 1

    # The profile-persistence witness verifies that NM reports the native
    # temporary derivative as UNSAVED/non-generated while the source remains
    # saved. It does NOT claim successful password delivery or suppress
    # independent GUI secret agents.
    MVC24GC9_STAGE=nm-native-temporary-clone-custody-unverified
    mvc24gc14_witness_locked || return 1
    [[ ${MVC24GC14_STAGE:-} == nm-native-temporary-flags-verified-password-unproven &&
       ${MVC24GC14_AUTHORITY:-} == none ]] || return 1
    mvc24gb2_lock_valid && mvc24gc3_transition_records_valid &&
        mvc24gc5_guard_witness && mvc24gc5_prepared_profile_witness || return 1

    # The activation transaction publishes its immutable attempt record BEFORE
    # invoking the NetworkManager activation primitive, then verifies only
    # NetworkManager/IPv4 observations while the endpoint-only guard remains.
    MVC24GC9_STAGE=activation-intent-or-outcome-uncertain
    mvc24gc7_attempt_once || return 1
    [[ ${MVC24GC7_STAGE:-} == active-nm-and-ipv4-observed-bootstrap-only &&
       ${MVC24GC7_AUTHORITY:-} == none ]] || return 1
    mvc24gb2_lock_valid && mvc24gc3_transition_records_valid &&
        mvc24gc5_guard_witness && mvc24gc5_prepared_profile_witness || return 1
    MVC24GC9_STAGE=active-nm-ipv4-observed-endpoint-only-guard
    MVC24GC9_AUTHORITY=none
}
