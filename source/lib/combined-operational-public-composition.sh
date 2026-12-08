#!/usr/bin/env bash
# Modular public runtime composition loader and fresh-process initialization.
# Sourcing this file loads the audited runtime modules and defines functions only;
# it grants no lifecycle mutation authority by itself.
#
# This file is loader-only: the generated monolith does not embed its source
# loops. The builder emits the same ordered runtime modules directly and
# reproduces the runtime-root/process-initialization glue separately.

[[ -n ${MVC24E_CODE_ROOT:-} && -d $MVC24E_CODE_ROOT/lib ]] || return 1

# Modular OpenVPN connect preflight deliberately binds recovery-tool identity
# and saved-profile preview helpers to this exact packaged source tree rather
# than trusting an inherited environment value. The generated monolith uses
# monolith-native replacements for the project-tree-dependent seams.
MVC24GC4_SOURCE_ROOT=$MVC24E_CODE_ROOT

mvc24pub_openvpn_manifest_before_final() {
    cat <<'MANIFEST'
dual-session
wireguard-peers
combined-routing-guard
combined-dbus-gdbus-portable
combined-dbus-gdbus-settings
combined-protected-dns
combined-activation-v2-openvpn-host-dns-evidence
combined-operational-nm-owner-identity
combined-operational-ovpn-remote-candidate-plan
combined-operational-ovpn-derivative-preview
combined-operational-preclone-quarantine-offline
combined-operational-host-guard-plan
combined-operational-host-guard-transaction
combined-operational-host-guard-acceptance
combined-operational-ovpn-native-clone-adapter
combined-operational-ovpn-temporary-harden
combined-operational-ovpn-guarded-prepare
combined-operational-c1-bootstrap-transition
combined-operational-c2-identity-binding
combined-operational-c3-held-lifecycle
combined-operational-c5-openvpn-activation
combined-operational-c6-active-tunnel-observation
combined-operational-c7-sameboot-activation-reconciliation
combined-operational-c8-credential-custody-preflight
combined-operational-c14-nm-native-custody
combined-operational-c9-held-activation-sequence
combined-operational-c11-tunnel-egress-candidate
combined-operational-c16-protected-dns-acceptance
combined-operational-c18-precommit-dns-gate
combined-operational-c13-journalled-output-commit
combined-operational-c15-output-reattachment
combined-operational-c17-held-openvpn-vertical
combined-operational-c19-protected-openvpn-stop
combined-operational-c23t-session-finalize
MANIFEST
}


# Fixed production runtime root for the public same-boot lifecycle. Production
# code never reads an inherited environment variable for this path. Tests may
# override this function in their own process after sourcing the composition.
mvc24pub_session_runtime_root() { printf '%s\n' /run/mvc-public-session; }
mvc24pub_wireguard_runtime_root() { printf '%s\n' /run/mvc-wireguard; }

mvc24pub_source_module() {
    (( $# == 1 )) || return 1
    local module=$1
    [[ $module =~ ^[a-z0-9-]+$ && -f $MVC24E_CODE_ROOT/lib/$module.sh &&
       ! -L $MVC24E_CODE_ROOT/lib/$module.sh ]] || return 1
    # shellcheck disable=SC1090
    source "$MVC24E_CODE_ROOT/lib/$module.sh"
}

# Load runtime modules in the audited modular source order. Definition order is
# part of the runtime contract: later composition/public modules intentionally
# replace base/default-deny witnesses. The generated monolith reproduces this
# same module order directly; do not reorder it merely for readability.
while IFS= read -r mvc24pub_module; do
    [[ -n $mvc24pub_module ]] || continue
    mvc24pub_source_module "$mvc24pub_module" || return 1
done < <(mvc24pub_openvpn_manifest_before_final)
unset mvc24pub_module

for mvc24pub_module in \
    combined-operational-c4-local-admission \
    combined-preflight \
    combined-networkmanager-backend \
    combined-operational-openvpn-composition \
    combined-operational-d2-wireguard-semantic-readonly \
    combined-operational-d3-wireguard-parallel-plan \
    combined-operational-d4-wireguard-parallel-live \
    combined-operational-wireguard-protected \
    combined-operational-wireguard-split \
    combined-operational-public-reconcile \
    combined-operational-public-openvpn-early-reconcile \
    combined-operational-public-readonly \
    combined-operational-public-connect \
    combined-operational-public-disconnect; do
    mvc24pub_source_module "$mvc24pub_module" || return 1
done
unset mvc24pub_module

for mvc24pub_required in \
    mvc24gco_start_once mvc24gco_stop_once mvc24gco_complete_once \
    mvc24gd2_assess_saved_profile mvc24gd4_start_once mvc24gd4_stop_once \
    mvc24gwg_preflight_readonly mvc24gwg_start_once mvc24gwg_stop_once \
    mvc24gws_preflight_readonly mvc24pubc_connect_wireguard_split_once mvc24gws_stop_once \
    mvc24pubr_reconcile_partial_d4_to_openvpn_hold mvc24pubr_reconcile_d4_to_c11_hold_openvpn_absent \
    mvc24pubr_published_wg_absent_observed mvc24pubr_reconcile_published_wg_absent_to_openvpn_hold \
    mvc24pube_reconcile_incomplete_start_locked \
    mvc24pub_saved_profile_kind mvc24pub_bind_openvpn_name mvc24pub_bind_combined_names mvc24pub_list_readonly mvc24pub_status_readonly \
    mvc24pubc_connect_openvpn_once mvc24pubc_connect_once mvc24pubc_publish_active_session \
    mvc24pubd_disconnect_once mvc24pubd_parse_active_marker; do
    declare -F "$mvc24pub_required" >/dev/null || return 1
done
unset mvc24pub_required

# Fresh-process initialization boundary for the public controller. Reset every
# loaded module's mutable lifecycle state before admission rather than relying
# on source-time defaults or state left by a previous caller. The monolith
# builder reproduces equivalent initialization glue after embedding modules
# 001..048.
mvc24pub_process_initialize() {
    (( $# == 0 )) || return 1
    local reset
    for reset in \
        mvc24gb1_reset mvc24gb2_reset mvc24gb4_reset \
        mvc24ga_reset mvc24ga2_reset mvc24ga3_reset \
        mvc24gc1_reset mvc24gc3_reset mvc24gc4_reset mvc24gc5_reset mvc24gc6_reset \
        mvc24gc7_reset mvc24gc8_reset mvc24gc14_reset mvc24gc9_reset mvc24gc11_reset \
        mvc24gc13_reset mvc24gc15_reset mvc24gc16_reset mvc24gc17_reset mvc24gc18_reset \
        mvc24gc19_reset mvc24gc23t_reset mvc24gco_reset \
        mvc24gd2_reset mvc24gd3_reset mvc24gd4_reset mvc24gwg_reset mvc24gws_reset mvc24pubr_reset mvc24pube_reset \
        mvc24op_candidate_reset mvc24op_preview_reset mvc24op_qg_reset \
        mvc24pub_reset mvc24pubc_reset mvc24pubd_reset; do
        declare -F "$reset" >/dev/null || return 1
        "$reset" || return 1
    done

    # Reset functions deliberately clear mutable lifecycle state, not trusted
    # code provenance. In modular execution, rebind the OpenVPN preflight seam
    # to this exact packaged source tree every time.
    MVC24GC4_SOURCE_ROOT=$MVC24E_CODE_ROOT

    [[ ${MVC24GD4_TEMP_NAME:-} == vpnks-wg &&
       ${MVC24GD4_RUNTIME:-} == /run/mvc-wireguard &&
       ${MVC24PUBC_STAGE:-} == idle && ${MVC24PUBD_STAGE:-} == idle ]]
}
