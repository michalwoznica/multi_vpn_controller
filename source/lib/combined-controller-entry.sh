#!/usr/bin/env bash
# Multi VPN Controller: public CLI dispatch plus runtime-root integrity helpers.
# Dispatch version/preflight/list/status/connect/disconnect into the authenticated
# public coordinators for OpenVPN, protected WireGuard, split WireGuard and combined
# sessions. Runtime-root witnesses remain in this module pending a later structural
# split even though they are also consumed outside CLI dispatch.
# Legacy internal identifiers are retained until the semantic naming phase.

mvc24e_error() { printf 'Multi VPN Controller: %s\n' "$*" >&2; }

# Dormant compatibility/readiness stub. Modular wiring still requires this
# symbol to exist, but current runtime code does not call it and it always denies.
mvc24e_operational_ready() { return 1; }

# Dispatcher-local live-call witness. Only the exact direct call frame from
# mvc24e_dispatch can enter a mutation-capable public coordinator: dispatch
# shadows the context with a local value, so an environment variable alone
# cannot satisfy this witness. Session/state authentication remains the
# responsibility of the downstream coordinator.
mvc24e_c23aw_live_ready() {
    (( $# == 0 )) || return 1
    [[ ${MVC24E_DISPATCH_CONTEXT:-} == c23aw-explicit-combined-live &&
       ${FUNCNAME[1]:-} == mvc24e_dispatch ]]
}

# Public preflight uses the exact same read-only admission/binding that precedes
# live connect, but stops before any authority token or mutation is created.
# This keeps diagnostics and the released connect coordinator on one path.
mvc24e_preflight_adapter() {
    (( $# == 3 )) && [[ $2 == --split ]] || return 2
    mvc24pub_process_initialize || { mvc24e_error 'Public process initialization failed.'; return 1; }
    if mvc24pubc_preflight_readonly "$1" "$3"; then
        printf '%s\n' 'PASS: exact public combined-mode read-only admission'
        printf '%s\n' 'RESULT: READ-ONLY MVC COMBINED SESSION ELIGIBLE — NO HOST CHANGES'
        return 0
    fi
    mvc24e_error "Preflight failed at stage: ${MVC24PUBC_STAGE:-unverified}; c4=${MVC24GC4_PREFLIGHT_STAGE:-unverified}"
    return 1
}

mvc24e_dispatch() {
    local verb=${1:-}
    case "$verb" in
        version|--version)
            (( $# == 1 )) || return 2
            [[ -n ${MVC24_RELEASE_VERSION:-} ]] || { mvc24e_error 'Release identity is unavailable.'; return 70; }
            printf 'Multi VPN Controller %s\n' "$MVC24_RELEASE_VERSION"
            ;;
        preflight)
            # Explicit read-only admission verb; no live authority is created.
            (( EUID == 0 )) || { mvc24e_error 'Run preflight with sudo.'; return 1; }
            if (( $# == 2 )); then
                local single_kind
                mvc24_parse_command connect "$2" || return $?
                mvc24pub_process_initialize || { mvc24e_error 'Public process initialization failed.'; return 1; }
                single_kind=$(mvc24pub_saved_profile_kind "$MVC24_PRIMARY_PROFILE") || {
                    mvc24e_error 'Selected single profile is not an exact saved OpenVPN/WireGuard profile.'
                    return 2
                }
                if [[ $single_kind == wireguard ]]; then
                    if mvc24gwg_preflight_readonly "$MVC24_PRIMARY_PROFILE"; then
                        printf '%s\n' 'PASS: exact public WireGuard-only protected read-only admission'
                        printf '%s\n' 'RESULT: READ-ONLY MVC WIREGUARD PROTECTED SESSION ELIGIBLE — NO HOST CHANGES'
                        return 0
                    fi
                    mvc24e_error "WireGuard-only protected preflight failed at stage: ${MVC24GWG_STAGE:-unverified}"
                    return 1
                fi
                if mvc24pubc_preflight_openvpn_readonly "$MVC24_PRIMARY_PROFILE"; then
                    printf '%s\n' 'PASS: exact public OpenVPN-only read-only admission'
                    printf '%s\n' 'RESULT: READ-ONLY MVC OPENVPN SESSION ELIGIBLE — NO HOST CHANGES'
                    return 0
                fi
                mvc24e_error "OpenVPN-only preflight failed at stage: ${MVC24PUBC_STAGE:-unverified}; c4=${MVC24GC4_PREFLIGHT_STAGE:-unverified}"
                return 1
            fi
            if (( $# == 3 )) && [[ "$3" == --split ]]; then
                local split_kind
                mvc24_parse_command connect "$2" "$3" || return $?
                [[ "$MVC24_MODE" == split ]] || return 2
                mvc24pub_process_initialize || { mvc24e_error 'Public process initialization failed.'; return 1; }
                split_kind=$(mvc24pub_saved_profile_kind "$MVC24_PRIMARY_PROFILE") || {
                    mvc24e_error 'Selected split profile is not an exact saved WireGuard profile.'
                    return 2
                }
                [[ $split_kind == wireguard ]] || { mvc24e_error '--split is supported only for WireGuard.'; return 2; }
                if mvc24gws_preflight_readonly "$MVC24_PRIMARY_PROFILE"; then
                    printf '%s\n' 'PASS: exact public WireGuard-only split read-only admission'
                    printf '%s\n' 'RESULT: READ-ONLY MVC WIREGUARD SPLIT SESSION ELIGIBLE — NO HOST CHANGES'
                    return 0
                fi
                mvc24e_error "WireGuard-only split preflight failed at stage: ${MVC24GWS_STAGE:-unverified}"
                return 1
            fi
            (( $# == 4 )) && [[ "$3" == --split ]] || {
                mvc24e_error 'Usage: mvc preflight OPENVPN | preflight WIREGUARD | preflight WIREGUARD --split | preflight WIREGUARD --split OPENVPN'
                return 2
            }
            mvc24_parse_command connect "$2" "$3" "$4" || return $?
            [[ "$MVC24_MODE" == combined ]] || return 2
            mvc24e_preflight_adapter "$MVC24_PRIMARY_PROFILE" --split "$MVC24_OVPN_PROFILE"
            ;;
        list)
            (( $# == 1 )) || return 2
            (( EUID == 0 )) || { mvc24e_error 'Run list with sudo.'; return 1; }
            mvc24pub_list_readonly
            ;;
        status)
            (( $# == 1 )) || return 2
            (( EUID == 0 )) || { mvc24e_error 'Run status with sudo.'; return 1; }
            mvc24pub_status_readonly
            ;;
        connect)
            mvc24_parse_command "$@" || return $?
            (( EUID == 0 )) || { mvc24e_error 'Run connect with sudo.'; return 1; }
            case ${MVC24_MODE:-} in
                protected)
                    local single_kind
                    mvc24pub_process_initialize || { mvc24e_error 'Public process initialization failed.'; return 1; }
                    single_kind=$(mvc24pub_saved_profile_kind "$MVC24_PRIMARY_PROFILE") || {
                        mvc24e_error 'Selected single profile is not an exact saved OpenVPN/WireGuard profile.'
                        return 2
                    }
                    local MVC24E_DISPATCH_CONTEXT=c23aw-explicit-combined-live
                    mvc24e_c23aw_live_ready || { mvc24e_error 'Live dispatcher refused authority.'; return 78; }
                    if [[ $single_kind == wireguard ]]; then
                        if mvc24pubc_connect_wireguard_protected_once "$MVC24_PRIMARY_PROFILE"; then
                            printf '%s\n' 'PASS: protected WireGuard-only session started'
                            printf '%s\n' 'RESULT: WIREGUARD PROTECTED SESSION ACTIVE — ordinary Internet is kill-switched; use mvc disconnect for authenticated same-boot teardown'
                            return 0
                        fi
                    elif mvc24pubc_connect_openvpn_once "$MVC24_PRIMARY_PROFILE"; then
                        printf '%s\n' 'PASS: protected OpenVPN-only session started'
                        printf '%s\n' 'RESULT: OPENVPN SESSION ACTIVE — use mvc disconnect for authenticated same-boot teardown'
                        return 0
                    fi
                    ;;
                combined)
                    [[ -n ${MVC24_PRIMARY_PROFILE:-} && -n ${MVC24_OVPN_PROFILE:-} ]] || return 2
                    mvc24pub_process_initialize || { mvc24e_error 'Public process initialization failed.'; return 1; }
                    local MVC24E_DISPATCH_CONTEXT=c23aw-explicit-combined-live
                    mvc24e_c23aw_live_ready || { mvc24e_error 'Combined live dispatcher refused authority.'; return 78; }
                    if mvc24pubc_connect_once "$MVC24_PRIMARY_PROFILE" "$MVC24_OVPN_PROFILE"; then
                        printf '%s\n' 'PASS: protected parallel OpenVPN + WireGuard session started'
                        printf '%s\n' 'RESULT: DUAL SESSION ACTIVE — use mvc disconnect for authenticated same-boot teardown'
                        return 0
                    fi
                    ;;
                split)
                    [[ -n ${MVC24_PRIMARY_PROFILE:-} && -z ${MVC24_OVPN_PROFILE:-} ]] || return 2
                    mvc24pub_process_initialize || { mvc24e_error 'Public process initialization failed.'; return 1; }
                    local split_kind
                    split_kind=$(mvc24pub_saved_profile_kind "$MVC24_PRIMARY_PROFILE") || {
                        mvc24e_error 'Selected split profile is not an exact saved WireGuard profile.'
                        return 2
                    }
                    [[ $split_kind == wireguard ]] || { mvc24e_error '--split is supported only for WireGuard.'; return 2; }
                    local MVC24E_DISPATCH_CONTEXT=c23aw-explicit-combined-live
                    mvc24e_c23aw_live_ready || { mvc24e_error 'Split live dispatcher refused authority.'; return 78; }
                    if mvc24pubc_connect_wireguard_split_once "$MVC24_PRIMARY_PROFILE"; then
                        printf '%s\n' 'PASS: WireGuard-only split session started'
                        printf '%s\n' 'RESULT: WIREGUARD SPLIT SESSION ACTIVE — ordinary Internet remains on the physical underlay; use mvc disconnect for authenticated same-boot teardown'
                        return 0
                    fi
                    ;;
                *) return 2 ;;
            esac
            case ${MVC24PUBC_STAGE:-unverified} in
                *-auto-cleaned-baseline|connect-failed-clean-baseline-restored)
                    mvc24e_error "Connect failed at stage: ${MVC24PUBC_STAGE}; authenticated cleanup completed."
                    printf '%s\n' 'RESULT: CONNECT FAILED — AUTHENTICATED MVC CLEANUP COMPLETE'
                    ;;
                *)
                    mvc24e_error "Connect failed at stage: ${MVC24PUBC_STAGE:-unverified}; authenticated state may remain. Run mvc disconnect once; if it refuses, inspect packaged recovery tools."
                    ;;
            esac
            return 1
            ;;
        disconnect)
            mvc24_parse_command "$@" || return $?
            (( EUID == 0 )) || { mvc24e_error 'Run disconnect with sudo.'; return 1; }
            mvc24pub_process_initialize || { mvc24e_error 'Public process initialization failed.'; return 1; }
            local MVC24E_DISPATCH_CONTEXT=c23aw-explicit-combined-live
            mvc24e_c23aw_live_ready || { mvc24e_error 'Combined live dispatcher refused authority.'; return 78; }
            if mvc24pubd_disconnect_once; then
                case ${MVC24PUBD_STAGE:-unverified} in
                    already-clean-baseline|public-partial-session-clean-no-mutation)
                        printf '%s\n' 'PASS: no managed v2.4 session requires teardown'
                        printf '%s\n' 'RESULT: ALREADY CLEAN — BASELINE NETWORKING'
                        ;;
                    public-openvpn-session-complete-sameboot-ready)
                        printf '%s\n' 'PASS: authenticated OpenVPN-only session stopped and finalized'
                        printf '%s\n' 'RESULT: OPENVPN SESSION COMPLETE — MVC OWNED STATE RETIRED'
                        ;;
                    public-wireguard-protected-session-complete-sameboot-ready)
                        printf '%s\n' 'PASS: authenticated WireGuard-only protected session stopped and finalized'
                        printf '%s\n' 'RESULT: WIREGUARD PROTECTED SESSION COMPLETE — MVC OWNED STATE RETIRED'
                        ;;
                    public-wireguard-split-session-complete-sameboot-ready)
                        printf '%s\n' 'PASS: authenticated WireGuard-only split session stopped and finalized'
                        printf '%s\n' 'RESULT: WIREGUARD SPLIT SESSION COMPLETE — MVC OWNED STATE RETIRED'
                        ;;
                    public-openvpn-partial-session-complete-sameboot-ready|public-incomplete-openvpn-start-clean-baseline-restored)
                        printf '%s\n' 'PASS: authenticated partial OpenVPN session stopped and finalized'
                        printf '%s\n' 'RESULT: PARTIAL SESSION CLEANUP COMPLETE — MVC OWNED STATE RETIRED'
                        ;;
                    public-completed-session-marker-retired-sameboot-ready)
                        printf '%s\n' 'PASS: authenticated completed-session marker retired'
                        printf '%s\n' 'RESULT: MVC SESSION COMPLETE — MVC OWNED STATE RETIRED'
                        ;;
                    *)
                        printf '%s\n' 'PASS: authenticated same-boot parallel session stopped and finalized'
                        printf '%s\n' 'RESULT: DUAL SESSION COMPLETE — MVC OWNED STATE RETIRED'
                        ;;
                esac
                return 0
            fi
            local completion_detail=
            if [[ ${MVC24PUBD_STAGE:-} == session-completion-failed-* &&
                  ${MVC24PUBD_COMPLETION_DETAIL:-unverified} != unverified ]]; then
                completion_detail="; completion detail: ${MVC24PUBD_COMPLETION_DETAIL}"
            fi
            mvc24e_error "Disconnect failed at stage: ${MVC24PUBD_STAGE:-unverified}${completion_detail}; normal convergence could not prove a safe final state. Do not retry blindly; inspect packaged recovery tools."
            return 1
            ;;
        *)
            mvc24e_error 'Usage: mvc {version|preflight OPENVPN|preflight WIREGUARD|preflight WIREGUARD --split|preflight WG --split OVPN|list|status|connect OPENVPN|connect WIREGUARD|connect WIREGUARD --split|connect WG --split OVPN|disconnect}'
            return 2
            ;;
    esac
}

# Shared read-only runtime-root integrity witnesses. Although defined beside
# CLI dispatch, the production-root witness is also consumed by session-underlay
# binding. The generic validator accepts an expected uid for controlled tests;
# the production wrapper requires uid 0. These helpers never create or modify
# runtime directories or files.
mvc24e_fs_type() { stat -f -c %T -- "$1"; }
mvc24e_runtime_root_valid() {
    (( $# == 2 )) || return 1
    local root=$1 uid=$2 entry name mode
    [[ "$root" == /* && "$root" != / && "$root" != */ &&
       "$root" != *//* && "$root" != */./* && "$root" != */../* &&
       "$root" != */. && "$root" != */.. &&
       "$root" != *$'\n'* && "$root" != *$'\r'* && "$root" != *$'\t'* ]] || return 1
    [[ "$uid" =~ ^(0|[1-9][0-9]*)$ ]] || return 1
    local ancestor=$root
    while [[ "$ancestor" != / ]]; do
        [[ ! -L "$ancestor" ]] || return 1
        ancestor=${ancestor%/*}
        [[ -n "$ancestor" ]] || ancestor=/
    done
    [[ -d "$root" && ! -L "$root" ]] || return 1
    [[ $(stat -c %u -- "$root") == "$uid" &&
       $(stat -c %a -- "$root") == 700 &&
       $(mvc24e_fs_type "$root") == tmpfs ]] || return 1
    for entry in "$root"/* "$root"/.[!.]* "$root"/..?*; do
        [[ -e "$entry" || -L "$entry" ]] || continue
        name=${entry##*/}
        case "$name" in
            controller.lock|state)
                [[ -f "$entry" && ! -L "$entry" &&
                   $(stat -c %u -- "$entry") == "$uid" &&
                   $(stat -c %a -- "$entry") == 600 &&
                   $(stat -c %h -- "$entry") == 1 ]] || return 1
                ;;
            session|captures)
                [[ -d "$entry" && ! -L "$entry" &&
                   $(stat -c %u -- "$entry") == "$uid" &&
                   $(stat -c %a -- "$entry") == 700 ]] || return 1
                ;;
            *) return 1 ;;
        esac
    done
}

mvc24e_production_root_valid() {
    (( $# == 0 )) || return 1
    # /run must be the real root-controlled tmpfs, not an attacker-supplied
    # alternate runtime or a symlink. This does not prepare the directory.
    [[ -d /run && ! -L /run &&
       $(stat -c %u -- /run) == 0 &&
       $(mvc24e_fs_type /run) == tmpfs ]] || return 1
    local perms
    perms=$(stat -c %a -- /run) || return 1
    [[ "$perms" =~ ^[0-7]{3,4}$ ]] || return 1
    (( (8#$perms & 0022) == 0 )) || return 1
    mvc24e_runtime_root_valid /run/mvc-controller 0
}
