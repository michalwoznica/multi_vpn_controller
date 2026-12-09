#!/usr/bin/env bash
# One-shot protected OpenVPN start sequence used by the production OpenVPN
# composition: guarded profile/bootstrap activation, durable protected-OUTPUT
# transition with its precommit witness, then post-transition protected-DNS
# observation. The local admission seam is deny-by-default; the audited
# composition layer supplies authority only for the exact parent transition.
# This orchestration layer publishes no independent durable ownership record;
# the bootstrap, activation and OUTPUT-transition transactions remain the durable
# anchors beneath it. No second attempt, cleanup/disarm, secret handling, or
# user-interactive fallback is provided here.
#
# A failed guarded activation may leave the restrictive endpoint-only guard;
# an interrupted OUTPUT transition may remain uncertain. Neither condition is
# automatically rolled back or retried. Even success does not prove prompt-free
# authentication, authenticated peer identity, unrestricted safe DNS,
# FORWARD/WireGuard support, or application-traffic authority.

mvc24gc17_reset() {
    MVC24GC17_ATTEMPTED=no
    MVC24GC17_STAGE=unverified
    MVC24GC17_AUTHORITY=none
}
mvc24gc17_admission_witness() { return 1; }
mvc24gc17_authorize_public_activation() { return 1; }
mvc24gc17_authorize_retry() { return 1; }
mvc24gc17_authorize_disarm() { return 1; }
mvc24gc17_authorize_cleanup() { return 1; }
mvc24gc17_authorize_traffic() { return 1; }
mvc24gc17_authorize_dns_change() { return 1; }
mvc24gc17_authorize_secret_export() { return 1; }

mvc24gc17_execute_once() {
    (( $# == 2 )) || return 1
    [[ ${MVC24GC17_ATTEMPTED:-no} == no ]] || return 1
    MVC24GC17_ATTEMPTED=yes
    MVC24GC17_STAGE=refused-before-activation
    MVC24GC17_AUTHORITY=none
    local source_uuid=$1 underlay=$2

    # Direct use remains deny-by-default. The audited OpenVPN composition
    # replaces this witness and admits only its exact authenticated parent
    # transition; CLI flags, arguments, environment values, and read-only status
    # cannot grant this authority.
    mvc24gc17_admission_witness || return 1
    nm_connection_uuid_valid "$source_uuid" && mvc24gb1_valid_ifname "$underlay" &&
        mvc24gb2_root_scope || return 1
    # The host-guard flock is acquired by the bootstrap transaction inside the
    # guarded activation sequence; it must not be required before cold start.
    [[ ${MVC24GC9_ATTEMPTED:-no} == no &&
       ${MVC24GC13_ATTEMPTED:-no} == no &&
       ! -e /run/mvc-activation && ! -L /run/mvc-activation &&
       ! -e /run/mvc-output-transition && ! -L /run/mvc-output-transition ]] || return 1

    # The same held host-guard flock and process context span activation,
    # OUTPUT transition and DNS observation. No controller crash or failed
    # operation triggers a retry or firewall release here.
    MVC24GC17_STAGE=bootstrap-or-activation-outcome-uncertain
    mvc24gc9_execute_once "$source_uuid" "$underlay" || return 1
    [[ ${MVC24GC9_STAGE:-} == active-nm-ipv4-observed-endpoint-only-guard &&
       ${MVC24GC9_AUTHORITY:-} == none &&
       ${MVC24GC7_STAGE:-} == active-nm-and-ipv4-observed-bootstrap-only &&
       ${MVC24GC7_AUTHORITY:-} == none ]] || return 1
    mvc24gb2_root_scope && mvc24gb2_lock_valid &&
        mvc24gc3_transition_records_valid && mvc24gc7_read_intent || return 1

    MVC24GC17_STAGE=firewall-transition-outcome-uncertain
    mvc24gc13_execute_once || return 1
    [[ ${MVC24GC13_STAGE:-} == atomic-ipv4-tunnel-output-observed-dns-unverified &&
       ${MVC24GC13_AUTHORITY:-} == none &&
       ${MVC24GC18_STAGE:-} == precommit-dns-rechecked-under-c1-no-authority &&
       ${MVC24GC18_AUTHORITY:-} == none ]] || return 1
    mvc24gb2_root_scope && mvc24gb2_lock_valid &&
        mvc24gc3_transition_records_valid && mvc24gc13_intent_valid || return 1

    MVC24GC17_STAGE=dns-observation-unverified
    mvc24gc16_observe_locked || return 1
    case ${MVC24GC16_STAGE:-} in
        direct-glibc-vpn-dns-observed-no-traffic-authority| \
        conditional-arch-nss-vpn-dns-observed-no-traffic-authority) ;;
        *) return 1 ;;
    esac
    [[ ${MVC24GC16_AUTHORITY:-} == none ]] || return 1
    mvc24gb2_root_scope && mvc24gb2_lock_valid &&
        mvc24gc3_transition_records_valid && mvc24gc13_intent_valid || return 1

    MVC24GC17_STAGE=protected-ovpn-stages-observed-no-operational-authority
    MVC24GC17_AUTHORITY=none
    return 0
}
