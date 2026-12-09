#!/usr/bin/env bash
# Shared OpenVPN lifecycle composition spine.
#
# Loaded after the lower-level OpenVPN lifecycle modules and before the later
# public CONNECT/DISCONNECT modules. This file establishes the base admission
# bindings and start/stop/finalization sequencing used by both modular and
# generated runtime composition. Its local authority is deny-by-default; later
# public modules intentionally extend aggregate authority through source-order
# overrides while reusing these same lifecycle entrypoints.
#
# The module also retains two non-public admission surfaces: a hermetic
# offline-integration mode for tests whose external mutating effects are
# substituted, and a local private-live mode that requires an externally
# supplied admission witness.
#
# This module intentionally owns the base admission bindings for guarded profile
# bootstrap, NetworkManager activation, protected-output transition, protected
# start, OpenVPN stop and session finalization. Keeping those bindings together
# makes lifecycle authority inspectable rather than accidental source-order
# fallout.
#
# Current lifecycle boundary:
#   start: guarded bootstrap/activation -> protected OUTPUT -> DNS observation
#   stop: protected OUTPUT handback -> endpoint-pinned bootstrap guard -> NM stop
#   finalize: owned host-guard release -> temporary clone deletion -> archive

mvc24gco_reset() {
    MVC24GCO_MODE=disabled
    MVC24GCO_EXTERNALS_MOCKED=no
    MVC24GCO_ATTEMPTED=no
    MVC24GCO_STAGE=idle
    MVC24GCO_AUTHORITY=none
    MVC24GCO_SOURCE_UUID=
    MVC24GCO_UNDERLAY=
    declare -F mvc24gc23t_reset >/dev/null && mvc24gc23t_reset
}

mvc24gco_enable_offline_integration() {
    (( $# == 0 )) || return 1
    [[ ${MVC24GCO_ATTEMPTED:-no} == no &&
       ${MVC24GCO_STAGE:-idle} == idle &&
       ${MVC24GCO_AUTHORITY:-none} == none ]] || return 1
    # The harness must explicitly state that all external mutating effects
    # are substituted before admission is enabled. This is not a host token.
    [[ ${MVC24GCO_EXTERNALS_MOCKED:-no} == yes ]] || return 1
    MVC24GCO_MODE=offline-integration
}

mvc24gco_offline_enabled() {
    (( $# == 0 )) || return 1
    [[ ${MVC24GCO_MODE:-disabled} == offline-integration &&
       ${MVC24GCO_EXTERNALS_MOCKED:-no} == yes &&
       ${MVC24GCO_AUTHORITY:-none} == none ]]
}

# Default-deny local/private live-admission hook. The base composition grants no
# host authority through this seam; any retained private-live caller must supply
# an explicit witness after this module is loaded.
mvc24gcu_live_admission_witness() { return 1; }

mvc24gco_enable_private_live() {
    (( $# == 0 )) || return 1
    [[ ${MVC24GCO_ATTEMPTED:-no} == no &&
       ${MVC24GCO_STAGE:-idle} == idle &&
       ${MVC24GCO_AUTHORITY:-none} == none ]] || return 1
    declare -F mvc24gcu_live_admission_witness >/dev/null || return 1
    mvc24gcu_live_admission_witness || return 1
    MVC24GCO_MODE=private-live-local-console
    MVC24GCO_AUTHORITY=private-local-console
}

mvc24gco_private_live_enabled() {
    (( $# == 0 )) || return 1
    [[ ${MVC24GCO_MODE:-disabled} == private-live-local-console &&
       ${MVC24GCO_AUTHORITY:-none} == private-local-console ]] || return 1
    declare -F mvc24gcu_live_admission_witness >/dev/null || return 1
    mvc24gcu_live_admission_witness
}

mvc24gco_enabled() {
    (( $# == 0 )) || return 1
    mvc24gco_offline_enabled || mvc24gco_private_live_enabled
}

# --- Base OpenVPN admission bindings --------------------------------------
# These functions deliberately replace the lower-level default-deny witnesses.
# They admit only when aggregate composition authority is enabled and the exact
# parent lifecycle state matches. Later public modules extend the aggregate
# authority predicate without replacing these state-local checks.

mvc24gc17_admission_witness() {
    (( $# == 0 )) || return 1
    mvc24gco_enabled || return 1
    [[ ${MVC24GCO_ATTEMPTED:-no} == yes &&
       ${MVC24GCO_STAGE:-} == starting &&
       ${MVC24GC17_STAGE:-} == refused-before-activation ]]
}

mvc24gc9_admission_witness() {
    (( $# == 0 )) || return 1
    mvc24gco_enabled || return 1
    [[ ${MVC24GCO_STAGE:-} == starting &&
       ${MVC24GC17_STAGE:-} == bootstrap-or-activation-outcome-uncertain &&
       ${MVC24GC9_STAGE:-} == refused-preflight ]]
}

mvc24gc3_admission_witness() {
    (( $# == 0 )) || return 1
    mvc24gco_enabled || return 1
    [[ ${MVC24GCO_STAGE:-} == starting &&
       ${MVC24GC17_STAGE:-} == bootstrap-or-activation-outcome-uncertain &&
       ${MVC24GC9_STAGE:-} == firewall-or-profile-preparation-uncertain &&
       ${MVC24GC3_STAGE:-} == refused-preflight ]]
}

mvc24gc7_admission_witness() {
    (( $# == 0 )) || return 1
    mvc24gco_enabled || return 1
    [[ ${MVC24GCO_STAGE:-} == starting &&
       ${MVC24GC17_STAGE:-} == bootstrap-or-activation-outcome-uncertain &&
       ${MVC24GC9_STAGE:-} == activation-intent-or-outcome-uncertain ]] &&
        mvc24gb2_lock_valid
}

mvc24gc5_admission_witness() {
    (( $# == 0 )) || return 1
    mvc24gco_enabled || return 1
    [[ ${MVC24GCO_STAGE:-} == starting &&
       ${MVC24GC17_STAGE:-} == bootstrap-or-activation-outcome-uncertain &&
       ${MVC24GC9_STAGE:-} == activation-intent-or-outcome-uncertain ]] &&
        mvc24gb2_lock_valid
}

mvc24gc13_admission_witness() {
    (( $# == 0 )) || return 1
    mvc24gco_enabled || return 1
    [[ ${MVC24GCO_STAGE:-} == starting &&
       ${MVC24GC17_STAGE:-} == firewall-transition-outcome-uncertain &&
       ${MVC24GC9_STAGE:-} == active-nm-ipv4-observed-endpoint-only-guard ]] &&
        mvc24gb2_lock_valid
}

mvc24gc19_admission_witness() {
    (( $# == 0 )) || return 1
    mvc24gco_enabled || return 1
    [[ ${MVC24GCO_STAGE:-} == stopping &&
       ${MVC24GC17_STAGE:-} == protected-ovpn-stages-observed-no-operational-authority &&
       ${MVC24GC19_STAGE:-} == refused-or-unverified ]] &&
        mvc24gb2_lock_valid
}

mvc24gc23t_admission_witness() {
    (( $# == 0 )) || return 1
    mvc24gco_enabled || return 1
    case ${MVC24GCO_STAGE:-} in
      completing|reconciling-completion) ;;
      *) return 1 ;;
    esac
    return 0
}

# --- OpenVPN lifecycle composition entrypoints ----------------------------
# These entrypoints execute the real lower-level lifecycle functions. Hermetic
# tests substitute only external effects beneath them; public CONNECT/DISCONNECT
# reuse the same functions after extending aggregate authority.

mvc24gco_start_once() {
    (( $# == 2 )) || return 1
    [[ ${MVC24GCO_ATTEMPTED:-no} == no ]] || return 1
    mvc24gco_enabled || return 1
    local source_uuid=$1 underlay=$2
    nm_connection_uuid_valid "$source_uuid" && mvc24gb1_valid_ifname "$underlay" || return 1
    # Refuse a new session while ANY fixed live-session journal root from an
    # interrupted or incomplete prior session remains. Completed archives under
    # /run/mvc-completed are intentionally permitted.
    local live_root
    for live_root in \
        /run/mvc-controller \
        /run/mvc-activation \
        /run/mvc-output-transition \
        /run/mvc-disconnect \
        /run/mvc-completion; do
        [[ ! -e $live_root && ! -L $live_root ]] || return 1
    done
    MVC24GCO_ATTEMPTED=yes
    MVC24GCO_SOURCE_UUID=$source_uuid
    MVC24GCO_UNDERLAY=$underlay
    MVC24GCO_STAGE=starting
    mvc24gc17_execute_once "$source_uuid" "$underlay" || return 1
    [[ ${MVC24GC17_STAGE:-} == protected-ovpn-stages-observed-no-operational-authority &&
       ${MVC24GC17_AUTHORITY:-} == none ]] || return 1
    MVC24GCO_STAGE=protected-openvpn-observed
    return 0
}

mvc24gco_stop_once() {
    (( $# == 0 )) || return 1
    mvc24gco_enabled || return 1
    [[ ${MVC24GCO_ATTEMPTED:-no} == yes &&
       ${MVC24GCO_STAGE:-} == protected-openvpn-observed &&
       ${MVC24GC17_STAGE:-} == protected-ovpn-stages-observed-no-operational-authority ]] || return 1
    MVC24GCO_STAGE=stopping
    mvc24gc19_execute_once || return 1
    [[ ${MVC24GC19_STAGE:-} == openvpn-stopped-c1-guard-retained-no-release-authority &&
       ${MVC24GC19_AUTHORITY:-} == none ]] || return 1
    MVC24GCO_STAGE=protected-stopped-c1-held-finalize-pending
    return 0
}

mvc24gco_complete_once() {
    (( $# == 0 )) || return 1
    mvc24gco_enabled || return 1
    [[ ${MVC24GCO_ATTEMPTED:-no} == yes &&
       ${MVC24GCO_STAGE:-} == protected-stopped-c1-held-finalize-pending &&
       ${MVC24GC19_STAGE:-} == openvpn-stopped-c1-guard-retained-no-release-authority ]] || return 1
    MVC24GCO_STAGE=completing
    mvc24gc23t_execute_once || return 1
    [[ ${MVC24GC23T_STAGE:-} == completed-session-archived-sameboot-ready ]] || return 1
    MVC24GCO_STAGE=completed-session-archived-sameboot-ready
    return 0
}


# Fresh-process continuation after OpenVPN stop completed and retained the
# endpoint-pinned bootstrap guard, but the original process ended before session
# finalization published any completion intent. The finalizer reconstructs and
# authenticates the retained stop/activation/guard state before issuing the first
# release intent; this is continuation, not mutation retry.
mvc24gco_resume_completion_once() {
    (( $# == 0 )) || return 1
    mvc24gco_enabled || return 1
    [[ ! -e /run/mvc-completion && ! -L /run/mvc-completion &&
       -f /run/mvc-disconnect/attempt &&
       ! -L /run/mvc-disconnect/attempt ]] || return 1
    MVC24GCO_STAGE=completing
    mvc24gc23t_execute_once || return 1
    [[ ${MVC24GC23T_STAGE:-} == completed-session-archived-sameboot-ready ]] || return 1
    MVC24GCO_STAGE=completed-session-archived-sameboot-ready
    return 0
}

# Fresh-process completion recovery after session finalization has already
# published its fixed completion runtime. No start/stop lifecycle is reissued.
mvc24gco_reconcile_completion_once() {
    (( $# == 0 )) || return 1
    mvc24gco_enabled || return 1
    MVC24GCO_STAGE=reconciling-completion
    mvc24gc23t_reconcile_once || return 1
    [[ ${MVC24GC23T_STAGE:-} == completed-session-archived-sameboot-ready ]] || return 1
    MVC24GCO_STAGE=completed-session-archived-sameboot-ready
    return 0
}

# This module does not grant public command authority by itself. Its local
# live-host helper admits only the retained private-live mode; later public
# composition extends aggregate admission through source-order overrides while
# these explicit public/cleanup/disarm/secret-export authorizers remain denied.
mvc24gco_authorize_live_host() { mvc24gco_private_live_enabled; }
mvc24gco_authorize_public_activation() { return 1; }
mvc24gco_authorize_public_release() { return 1; }
mvc24gco_authorize_cleanup() { return 1; }
mvc24gco_authorize_disarm() { return 1; }
mvc24gco_authorize_secret_export() { return 1; }
