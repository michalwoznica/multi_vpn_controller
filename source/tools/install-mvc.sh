#!/usr/bin/env bash
# Multi VPN Controller — authenticated package installer.
# File-management only. Never mutates VPN/network state.
# Lowercase internal functions use mvc24*; uppercase internal variables use MVC24*.
set -euo pipefail
umask 077
export LC_ALL=C

mvc24i_die() { printf 'install-mvc: %s\n' "$*" >&2; exit 1; }
mvc24i_usage() {
    cat <<'USAGE'
Usage:
  sudo ./source/tools/install-mvc.sh install [--root ROOT]
  sudo ./source/tools/install-mvc.sh update [--root ROOT]
  sudo ./source/tools/install-mvc.sh verify [--root ROOT]
  sudo ./source/tools/install-mvc.sh uninstall [--root ROOT]

Without --root, manages:
  /usr/local/sbin/mvc
  /root/mvc-emergency-rollback
  /root/mvc-dual-recovery

`install` only accepts an absent destination or the exact current package identity.
`update` additionally accepts explicitly approved prior MVC controller identities.
Unknown existing files are never overwritten or removed.

--root is for isolated fake-root testing only. It prefixes all managed paths and
never inspects or mutates the real host network.
USAGE
}

(( EUID == 0 )) || mvc24i_die 'must run as root'
(( $# >= 1 )) || { mvc24i_usage >&2; exit 2; }
action=$1
shift
case $action in install|update|verify|uninstall) ;; *) mvc24i_usage >&2; exit 2 ;; esac

root_prefix=/
if (( $# > 0 )); then
    (( $# == 2 )) && [[ $1 == --root ]] || { mvc24i_usage >&2; exit 2; }
    root_prefix=$2
fi
[[ $root_prefix == /* && -d $root_prefix && ! -L $root_prefix ]] || mvc24i_die 'ROOT must be an existing absolute real directory'
root_prefix=$(cd -- "$root_prefix" && pwd -P) || exit 1

script=${BASH_SOURCE[0]}
[[ $script == /* ]] || script=$PWD/$script
script_dir=$(cd -- "${script%/*}" && pwd -P) || exit 1
project_root=$(cd -- "$script_dir/../.." && pwd -P) || exit 1
controller_src=$project_root/dist/mvc
emergency_src=$project_root/source/tools/recover-mvc-host-guard-local.sh
dual_src=$project_root/source/tools/recover-mvc-dual-local.sh
manifest=$project_root/source/build/monolith-runtime.manifest
builder=$project_root/source/build/build-mvc-monolith.sh
release_version_file=$project_root/source/release-version


mvc24i_target() {
    (( $# == 1 )) || return 1
    if [[ $root_prefix == / ]]; then printf '%s\n' "$1"; else printf '%s%s\n' "$root_prefix" "$1"; fi
}
controller_dst=$(mvc24i_target /usr/local/sbin/mvc)
emergency_dst=$(mvc24i_target /root/mvc-emergency-rollback)
dual_dst=$(mvc24i_target /root/mvc-dual-recovery)

mvc24i_hash() { sha256sum -- "$1" | awk '{print $1}'; }

mvc24i_load_release_identity() {
    local -a lines=()
    [[ -f $release_version_file && ! -L $release_version_file ]] || mvc24i_die 'release-version file is missing or unsafe'
    mapfile -t lines < "$release_version_file" || mvc24i_die 'cannot read release-version'
    (( ${#lines[@]} == 1 )) || mvc24i_die 'release-version must contain exactly one line'
    MVC24I_PACKAGE_VERSION=${lines[0]}
    [[ $MVC24I_PACKAGE_VERSION =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || mvc24i_die 'release-version is invalid'
    MVC24I_PACKAGE_VERSION_ID=${MVC24I_PACKAGE_VERSION//./}
    MVC24I_PACKAGE_CHECKPOINT="MVC_V${MVC24I_PACKAGE_VERSION_ID}_RELEASE"
    MVC24I_PACKAGE_AUTHORITY="audited-dispatch-mvc-v${MVC24I_PACKAGE_VERSION_ID}-release"
    readonly MVC24I_PACKAGE_VERSION MVC24I_PACKAGE_VERSION_ID MVC24I_PACKAGE_CHECKPOINT MVC24I_PACKAGE_AUTHORITY
}
mvc24i_load_release_identity

# Exact MVC controller identities that this package is authorized to upgrade.
# Trust is content-hash based; version/banner strings are never sufficient.
readonly -a MVC24I_APPROVED_UPDATE_CONTROLLER_SHA256=(
    '05b12e106844af20fdce1390005ef01e638970215b3dbfa1726fbd0848837f44'
    '594b4f747db4dd6cd7d3efe86994a3027f672c30db80749ffbca0c4113ec2edd'
    'd1b3fb664a5873458a12fbb5a278a3e686c1d2b258ef15789187910b73512208'
    'a334261fd892adea75d9d0ee7680e8215666d2f379334dbe96eb69e7fdad9001'
    'a83aeb10a5cda9e055fe4aedee69c5797a7dc7a06470e085647b2d77554f9eeb'
    'e7b57753b7bb11f144e4686647f5a0cba387d18166df93d6559ced5515d5ea9c'
    '70fcc4f01e85f5d07db130a0dfe5a8b2b039d5fb7f4e7c98ef6707335924f2b8'
    '41a1e75248a5cc2cfee7854b82ba4ca0f14df538997d10c4a3db3d46ce7766fc'
    'c659143883ddf900ddba4aa4c6cd74edd761b820be5b1d51bb335cdcbf9c31db'
    '12f7ef2894392d60ade2f437a33a0a838f71ecfceaa0b45326e25335c143251b'
    '3f3f86c8c347a5021b16c646e9a72efc8dfccee96dc50637eee5ab17502c9566'
    '59c2372f2f54133c5d73080981dc48d2e01ea4d9c22407389df976cbfbc715df'
)

# Recovery tools are independently authenticated package files.  When one is
# intentionally updated, `update` may replace only exact known predecessor
# bytes; `install` remains conservative and unknown recovery content is never
# overwritten.
readonly -a MVC24I_APPROVED_UPDATE_EMERGENCY_SHA256=(
    'b521110ab5dabcd43c4d0c903283f50f2e76dc520d20074e0ef49a81c104a02c'
    'e86b5e6fdf58f582180623f79eff78d300242331d0a924ddc8a2ff9afe9d169b'
    'cceded2c13eccb7cec970f213a12631f635cec28ad218ab2105c7a120f771897'
    '9eca9dc61bb76dee7f4c06579a5609d46e85e514121628f03eab604518462717'
    'ffe8d421f064053736fd65a73100f2579b5655fc22c54918aed8be4df18658c5'
)

mvc24i_is_approved_update_emergency_sha256() {
    (( $# == 1 )) || return 1
    local candidate=$1 approved
    for approved in "${MVC24I_APPROVED_UPDATE_EMERGENCY_SHA256[@]}"; do
        [[ $candidate == "$approved" ]] && return 0
    done
    return 1
}

mvc24i_is_approved_update_controller_sha256() {
    (( $# == 1 )) || return 1
    local candidate=$1 approved
    for approved in "${MVC24I_APPROVED_UPDATE_CONTROLLER_SHA256[@]}"; do
        [[ $candidate == "$approved" ]] && return 0
    done
    return 1
}

mvc24i_info_value() {
    (( $# == 2 )) || return 1
    local text=$1 key=$2 line count
    count=$(grep -c "^${key}=" <<<"$text" || :)
    [[ $count == 1 ]] || return 1
    line=$(grep "^${key}=" <<<"$text")
    printf '%s\n' "${line#*=}"
}

mvc24i_package_verify() {
    local f info manifest_sha builder_sha emergency_sha dual_sha release_version_sha
    for f in "$controller_src" "$emergency_src" "$dual_src" "$manifest" "$builder" "$release_version_file"; do
        [[ -f $f && ! -L $f ]] || mvc24i_die "package input missing or unsafe: $f"
    done
    [[ -x $controller_src ]] || mvc24i_die 'generated controller is not executable'
    bash -n "$controller_src" || mvc24i_die 'generated controller fails bash -n'
    info=$($controller_src --monolith-build-info) || mvc24i_die 'cannot read generated controller provenance'
    manifest_sha=$(mvc24i_hash "$manifest")
    builder_sha=$(mvc24i_hash "$builder")
    emergency_sha=$(mvc24i_hash "$emergency_src")
    dual_sha=$(mvc24i_hash "$dual_src")
    release_version_sha=$(mvc24i_hash "$release_version_file")
    grep -Fqx "INTEGRATE|release-version|${release_version_sha}|source/release-version|release-identity-data" "$manifest" || mvc24i_die 'release-version is not pinned by the runtime manifest'
    [[ $(mvc24i_info_value "$info" checkpoint) == "$MVC24I_PACKAGE_CHECKPOINT" ]] || mvc24i_die 'controller checkpoint mismatch'
    [[ $(mvc24i_info_value "$info" authority) == "$MVC24I_PACKAGE_AUTHORITY" ]] || mvc24i_die 'controller authority provenance mismatch'
    [[ $(mvc24i_info_value "$info" release_version_sha256) == "$release_version_sha" ]] || mvc24i_die 'controller/release-version provenance mismatch'
    [[ $(mvc24i_info_value "$info" manifest_sha256) == "$manifest_sha" ]] || mvc24i_die 'controller/manifest provenance mismatch'
    [[ $(mvc24i_info_value "$info" builder_sha256) == "$builder_sha" ]] || mvc24i_die 'controller/builder provenance mismatch'
    [[ $(mvc24i_info_value "$info" emergency_recovery_sha256) == "$emergency_sha" ]] || mvc24i_die 'emergency recovery provenance mismatch'
    [[ $(mvc24i_info_value "$info" dual_recovery_sha256) == "$dual_sha" ]] || mvc24i_die 'dual recovery provenance mismatch'
}

mvc24i_assert_destination_parent() {
    (( $# == 1 )) || return 1
    local d=${1%/*}
    [[ -d $d && ! -L $d && $(stat -c %u -- "$d") == 0 ]] || mvc24i_die "destination directory is unsafe: $d"
}

mvc24i_assert_target_replaceable() {
    (( $# == 1 )) || return 1
    local p=$1
    [[ ! -e $p && ! -L $p ]] && return 0
    [[ -f $p && ! -L $p && $(stat -c %u:%g:%h -- "$p") == 0:0:1 ]] || \
        mvc24i_die "refusing to replace unsafe target: $p"
}

mvc24i_assert_existing_identity() {
    local controller_sha emergency_sha dual_sha existing_controller_sha
    controller_sha=$(mvc24i_hash "$controller_src")
    emergency_sha=$(mvc24i_hash "$emergency_src")
    dual_sha=$(mvc24i_hash "$dual_src")
    if [[ -f $controller_dst && ! -L $controller_dst ]]; then
        existing_controller_sha=$(mvc24i_hash "$controller_dst")
        if [[ $existing_controller_sha == "$controller_sha" ]]; then
            :
        elif mvc24i_is_approved_update_controller_sha256 "$existing_controller_sha"; then
            [[ $action == update ]] || \
                mvc24i_die 'existing MVC controller is an approved prior identity; use update instead of install'
        else
            mvc24i_die 'refusing to replace unrecognized existing MVC controller'
        fi
    fi
    if [[ -f $emergency_dst && ! -L $emergency_dst ]]; then
        local existing_emergency_sha
        existing_emergency_sha=$(mvc24i_hash "$emergency_dst")
        if [[ $existing_emergency_sha == "$emergency_sha" ]]; then
            :
        elif mvc24i_is_approved_update_emergency_sha256 "$existing_emergency_sha"; then
            [[ $action == update ]] || \
                mvc24i_die 'existing MVC emergency recovery tool is an approved prior identity; use update instead of install'
        else
            mvc24i_die 'refusing to replace unrecognized MVC emergency recovery tool'
        fi
    fi
    if [[ -f $dual_dst && ! -L $dual_dst ]]; then
        [[ $(mvc24i_hash "$dual_dst") == "$dual_sha" ]] || \
            mvc24i_die 'refusing to replace unrecognized MVC dual recovery tool'
    fi
}


mvc24i_assert_quiescent() {
    local rel p active
    # Refuse package maintenance whenever MVC-owned runtime state is present.
    for rel in \
        /run/mvc-controller /run/mvc-activation \
        /run/mvc-output-transition /run/mvc-disconnect \
        /run/mvc-completion /run/mvc-wireguard \
        /run/mvc-public-session; do
        p=$(mvc24i_target "$rel")
        [[ ! -e $p && ! -L $p ]] || mvc24i_die "managed runtime state is present; refuse package maintenance: $rel"
    done

    [[ $root_prefix != / ]] && return 0

    command -v nmcli >/dev/null 2>&1 || mvc24i_die 'cannot prove quiescent state: nmcli missing'
    command -v ip >/dev/null 2>&1 || mvc24i_die 'cannot prove quiescent state: ip missing'
    active=$(nmcli -t -f NAME connection show --active) || mvc24i_die 'cannot read active NetworkManager connections'
    ! grep -Fxq 'vpnks-ovpn' <<<"$active" || mvc24i_die 'managed OpenVPN connection is active; refuse package maintenance'
    ! grep -Fxq 'vpnks-wg' <<<"$active" || mvc24i_die 'managed WireGuard connection is active; refuse package maintenance'
    ! ip link show dev tun-vpnks >/dev/null 2>&1 || mvc24i_die 'managed tun-vpnks link is present; refuse package maintenance'
    ! ip link show dev vpnks-wg >/dev/null 2>&1 || mvc24i_die 'managed vpnks-wg link is present; refuse package maintenance'
}

mvc24i_verify_one() {
    (( $# == 4 )) || return 1
    local path=$1 mode=$2 expected_sha=$3 label=$4
    [[ -f $path && ! -L $path ]] || mvc24i_die "$label is missing or unsafe: $path"
    [[ $(stat -c %u:%g:%a:%h -- "$path") == "0:0:${mode}:1" ]] || mvc24i_die "$label ownership/mode mismatch: $path"
    [[ $(mvc24i_hash "$path") == "$expected_sha" ]] || mvc24i_die "$label content mismatch: $path"
}

mvc24i_verify_installed() {
    local controller_sha emergency_sha dual_sha info
    controller_sha=$(mvc24i_hash "$controller_src")
    emergency_sha=$(mvc24i_hash "$emergency_src")
    dual_sha=$(mvc24i_hash "$dual_src")
    mvc24i_verify_one "$controller_dst" 755 "$controller_sha" controller
    mvc24i_verify_one "$emergency_dst" 700 "$emergency_sha" 'emergency recovery tool'
    mvc24i_verify_one "$dual_dst" 700 "$dual_sha" 'dual recovery tool'
    [[ $($controller_dst version) == "Multi VPN Controller $MVC24I_PACKAGE_VERSION" ]] || mvc24i_die 'installed controller version mismatch'
    info=$($controller_dst --monolith-build-info) || mvc24i_die 'installed controller provenance unreadable'
    [[ $(mvc24i_info_value "$info" checkpoint) == "$MVC24I_PACKAGE_CHECKPOINT" ]] || mvc24i_die 'installed controller checkpoint mismatch'
    [[ $(mvc24i_info_value "$info" emergency_recovery_sha256) == "$emergency_sha" ]] || mvc24i_die 'installed emergency recovery identity mismatch'
    [[ $(mvc24i_info_value "$info" dual_recovery_sha256) == "$dual_sha" ]] || mvc24i_die 'installed dual recovery identity mismatch'
}

mvc24i_stage_file() {
    (( $# == 3 )) || return 1
    local src=$1 dst=$2 mode=$3 dir base tmp
    dir=${dst%/*}; base=${dst##*/}
    tmp=$(mktemp "$dir/.${base}.new.XXXXXXXX") || return 1
    install -o root -g root -m "$mode" -- "$src" "$tmp" || { rm -f -- "$tmp"; return 1; }
    [[ -f $tmp && ! -L $tmp && $(stat -c %u:%g:%a:%h -- "$tmp") == "0:0:${mode}:1" ]] || { rm -f -- "$tmp"; return 1; }
    printf '%s\n' "$tmp"
}

mvc24i_install_or_update() {
    local emergency_tmp dual_tmp controller_tmp
    mvc24i_package_verify
    mvc24i_assert_quiescent
    mvc24i_assert_destination_parent "$controller_dst"
    mvc24i_assert_destination_parent "$emergency_dst"
    mvc24i_assert_destination_parent "$dual_dst"
    mvc24i_assert_target_replaceable "$controller_dst"
    mvc24i_assert_target_replaceable "$emergency_dst"
    mvc24i_assert_target_replaceable "$dual_dst"
    mvc24i_assert_existing_identity

    emergency_tmp=$(mvc24i_stage_file "$emergency_src" "$emergency_dst" 700) || mvc24i_die 'failed to stage emergency recovery tool'
    dual_tmp=$(mvc24i_stage_file "$dual_src" "$dual_dst" 700) || { rm -f -- "$emergency_tmp"; mvc24i_die 'failed to stage dual recovery tool'; }
    controller_tmp=$(mvc24i_stage_file "$controller_src" "$controller_dst" 755) || { rm -f -- "$emergency_tmp" "$dual_tmp"; mvc24i_die 'failed to stage controller'; }

    # Recoveries commit first; controller commits last. Every rename is within
    # one destination directory and therefore atomic for that file.
    mv -fT -- "$emergency_tmp" "$emergency_dst" || { rm -f -- "$emergency_tmp" "$dual_tmp" "$controller_tmp"; mvc24i_die 'failed to commit emergency recovery tool'; }
    mv -fT -- "$dual_tmp" "$dual_dst" || { rm -f -- "$dual_tmp" "$controller_tmp"; mvc24i_die 'failed to commit dual recovery tool'; }
    mv -fT -- "$controller_tmp" "$controller_dst" || { rm -f -- "$controller_tmp"; mvc24i_die 'failed to commit controller; recovery tools may already be updated, which is fail-closed'; }

    mvc24i_verify_installed
    printf 'RESULT: MULTI VPN CONTROLLER %s FILE SET INSTALLED AND VERIFIED%s\n' "$MVC24I_PACKAGE_VERSION" "$( [[ $root_prefix == / ]] && printf '' || printf ' IN FAKE ROOT' )"
}

mvc24i_uninstall() {
    local p
    mvc24i_assert_quiescent
    for p in "$controller_dst" "$emergency_dst" "$dual_dst"; do
        [[ ! -e $p && ! -L $p ]] && continue
        [[ -f $p && ! -L $p && $(stat -c %u:%g:%h -- "$p") == 0:0:1 ]] || mvc24i_die "refusing to remove unsafe target: $p"
    done
    if [[ -f $controller_dst && ! -L $controller_dst ]]; then
        [[ $(mvc24i_hash "$controller_dst") == $(mvc24i_hash "$controller_src") ]] || \
            mvc24i_die 'refusing to remove unrecognized MVC controller'
    fi
    if [[ -f $emergency_dst && ! -L $emergency_dst ]]; then
        [[ $(mvc24i_hash "$emergency_dst") == $(mvc24i_hash "$emergency_src") ]] || mvc24i_die 'refusing to remove unrecognized MVC emergency recovery tool'
    fi
    if [[ -f $dual_dst && ! -L $dual_dst ]]; then
        [[ $(mvc24i_hash "$dual_dst") == $(mvc24i_hash "$dual_src") ]] || mvc24i_die 'refusing to remove unrecognized MVC dual recovery tool'
    fi
    rm -f -- "$controller_dst" "$emergency_dst" "$dual_dst"
    for p in "$controller_dst" "$emergency_dst" "$dual_dst"; do
        [[ ! -e $p && ! -L $p ]] || mvc24i_die "failed to remove target: $p"
    done
    printf 'RESULT: MULTI VPN CONTROLLER %s FILE SET REMOVED; NETWORK STATE WAS NOT MUTATED%s\n' "$MVC24I_PACKAGE_VERSION" "$( [[ $root_prefix == / ]] && printf '' || printf ' (FAKE ROOT)' )"
}

case $action in
    install|update) mvc24i_install_or_update ;;
    verify) mvc24i_package_verify; mvc24i_verify_installed; printf 'RESULT: INSTALLED MULTI VPN CONTROLLER %s FILE SET VERIFIED\n' "$MVC24I_PACKAGE_VERSION" ;;
    uninstall) mvc24i_uninstall ;;
esac
