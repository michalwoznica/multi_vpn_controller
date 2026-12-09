#!/usr/bin/env bash
# Crash-resumable session finalization after the durable OpenVPN stop transaction.
#
# Lifecycle:
#   verified stopped session with the exact endpoint-pinned bootstrap guard retained
#     -> immutable owned-guard release intent
#     -> single nft delete attempt, classify by post-state (never blind retry)
#     -> immutable temporary-clone delete intent
#     -> single NetworkManager delete attempt, classify by read-only presence
#        (never blind retry)
#     -> immutable archive plan
#     -> archive completed same-boot journals under /run/mvc-completed/<clone>
#     -> close the original controller lock
#
# The local admission seam is deny-by-default. OpenVPN composition authorizes
# same-process completion and authenticated fresh-process continuation/reconciliation.
# This module never exports secrets and never touches the saved source profile.

mvc24gc23t_reset() {
    MVC24GC23T_ATTEMPTED=no
    MVC24GC23T_STAGE=unverified
    MVC24GC23T_AUTHORITY=none
    MVC24GC23T_SOURCE_UUID=
    MVC24GC23T_CLONE_UUID=
    MVC24GC23T_NM_OWNER=
    MVC24GC23T_ARCHIVE=
    MVC24GC23T_CONVERGENCE_DETAIL=unverified
    MVC24GC23T_TOPOLOGY_DRIFT=unverified
    MVC24GC23T_TOPOLOGY_DRIFT_WARNED=no
    MVC24GC23T_RECOVERY_DETAIL=unverified
}
mvc24gc23t_admission_witness() { return 1; }
mvc24gc23t_authorize_public_release() { return 1; }
mvc24gc23t_authorize_retry() { return 1; }
mvc24gc23t_authorize_cleanup() { return 1; }
mvc24gc23t_authorize_traffic() { return 1; }
mvc24gc23t_authorize_secret_export() { return 1; }
mvc24gc23t_runtime() { printf '%s\n' /run/mvc-completion; }
mvc24gc23t_archive_root() { printf '%s\n' /run/mvc-completed; }

mvc24gc23t_sha() {
    (( $# == 1 )) && [[ -f $1 && ! -L $1 ]] || return 1
    local v
    v=$(sha256sum -- "$1") || return 1
    v=${v%% *}
    [[ $v =~ ^[a-f0-9]{64}$ ]] || return 1
    printf '%s\n' "$v"
}

mvc24gc23t_owned_tables_absent() {
    (( $# == 1 )) && [[ -f $1 && ! -L $1 ]] || return 1
    jq -e '
      def owned($v): ($v|type)=="object" and
        (($v.family=="inet" and ($v.table // $v.name // "")=="mvc_preclone_quarantine") or
         ($v.family=="bridge" and ($v.table // $v.name // "")=="mvc_preclone_bridge") or
         ($v.family=="netdev" and ($v.table // $v.name // "")=="mvc_preclone_underlay"));
      (.nftables|type)=="array" and
      ([.nftables[] | to_entries[] | select(.key!="metainfo" and owned(.value))]|length)==0
    ' -- "$1" >/dev/null 2>&1
}

mvc24gc23t_release_batch_write() {
    (( $# == 1 )) || return 1
    [[ -f $1 && ! -L $1 && -O $1 && ! -s $1 &&
       $(stat -c '%a:%h' -- "$1") == 600:1 ]] || return 1
    printf '%s\n' \
      'delete table inet mvc_preclone_quarantine' \
      'delete table bridge mvc_preclone_bridge' \
      'delete table netdev mvc_preclone_underlay' > "$1"
}

mvc24gc23t_release_batch_valid() {
    (( $# == 1 )) && [[ -f $1 && ! -L $1 ]] || return 1
    local -a a=()
    mapfile -t a < "$1" || return 1
    (( ${#a[@]} == 3 )) &&
      [[ ${a[0]} == 'delete table inet mvc_preclone_quarantine' &&
         ${a[1]} == 'delete table bridge mvc_preclone_bridge' &&
         ${a[2]} == 'delete table netdev mvc_preclone_underlay' ]]
}

# Reconstruct exact bootstrap, activation, output-transition and stop ownership
# from immutable same-boot journals. This is deliberately usable from a fresh
# shell after process interruption.
mvc24gc23t_recover_locked_session() {
    (( $# == 0 )) || return 1
    local dir fd
    dir=$(mvc24gb2_runtime) || return 1
    [[ $dir == /run/mvc-controller && -d $dir && ! -L $dir ]] || return 1
    if ! mvc24gb2_lock_valid >/dev/null 2>&1; then
        [[ -z ${MVC24GB2_FD:-} && -f $dir/controller.lock && ! -L $dir/controller.lock ]] || return 1
        exec {fd}< "$dir/controller.lock" || return 1
        if ! flock -n "$fd"; then exec {fd}>&-; return 1; fi
        MVC24GB2_FD=$fd
    fi
    if ! mvc24gc3_transition_records_valid; then
        MVC24GC23T_RECOVERY_DETAIL=c3-session-journal-unverified
        return 1
    fi
    if ! mvc24gc7_read_intent; then
        MVC24GC23T_RECOVERY_DETAIL=c7-activation-journal-unverified
        return 1
    fi
    # Fresh-process completion recovery has no protected-OUTPUT shell state.
    # Reconstruct the nonsecret tunnel/source identity from the immutable output-
    # transition journal through the existing transition-state loader, which
    # invokes the full same-boot/hash/namespace validator. Stop-intent validation
    # depends on these fields.
    if ! mvc24gc15_load_bound_intent; then
        MVC24GC23T_RECOVERY_DETAIL=c13-bound-tunnel-source-unverified
        return 1
    fi
    if ! mvc24gc19_intent_valid; then
        MVC24GC23T_RECOVERY_DETAIL=c19-stop-journal-unverified
        return 1
    fi
    MVC24GC23T_RECOVERY_DETAIL=locked-session-reconstructed
    MVC24GC23T_SOURCE_UUID=$MVC24GC7_SOURCE_UUID
    MVC24GC23T_CLONE_UUID=$MVC24GC7_CLONE_UUID
    MVC24GC23T_NM_OWNER=$MVC24GC7_NM_OWNER
    nm_connection_uuid_valid "$MVC24GC23T_SOURCE_UUID" &&
      nm_connection_uuid_valid "$MVC24GC23T_CLONE_UUID" &&
      [[ $MVC24GC23T_SOURCE_UUID != "$MVC24GC23T_CLONE_UUID" ]] &&
      mvc24gc7_nm_owner_valid "$MVC24GC23T_NM_OWNER" &&
      mvc24gb2_lock_valid
}

# The stop transaction may return after NetworkManager reports the VPN inactive
# while current link/route state is still converging. Only that post-session
# safety condition is eligible for bounded observation. Session/journal integrity,
# VPN inactivity and the exact endpoint-guard/foreign-firewall witness are hard
# prerequisites; they are never converted into a generic "wait and try again"
# condition.
mvc24gc23t_c1_firewall_witness() {
    (( $# == 0 )) || return 1
    local scratch a b good=1
    scratch=$(umask 077; mktemp -d /run/mvc-c23t-c1.XXXXXXXX) || return 1
    [[ -d $scratch && ! -L $scratch && -O $scratch &&
       $(stat -c '%a:%h' -- "$scratch") == 700:2 ]] || good=0
    a=$scratch/first.json
    b=$scratch/second.json
    if (( good == 1 )); then
        mvc24gb1_capture_nft "$a" && mvc24gb1_capture_nft "$b" &&
          mvc24gc19_kernel_witness c1 "$a" "$b" &&
          mvc24gc19_intent_valid || good=0
    fi
    rm -f -- "$a" "$b" || good=0
    rmdir -- "$scratch" || good=0
    (( good == 1 ))
}

# After the same-boot MVC session has been authenticated, teardown no longer
# requires the current physical-link or IPv4 route topology to reproduce the
# pre-session guard-transaction snapshot. Those snapshots remain authoritative
# admission/forensic evidence, but disconnect is a convergence operation and
# must also succeed if the user changed underlay, has multiple ordinary IPv4
# defaults, or currently has no IPv4 default at all.
#
# The post-session network safety invariant is deliberately narrower:
#   * live link/IPv4 capture must remain observable (for diagnostics only),
#   * MVC-reserved proto-186/proto-187 routes must be absent,
#   * IPv6 must still have no default route, and
#   * the authenticated transition journals must remain unchanged when the
#     caller requests that check.
#
# Link/IPv4 drift is reported once as a warning but never grants or denies
# teardown authority by itself.  Two independent live observations must both
# satisfy the IPv6 safety invariant before the witness succeeds.
mvc24gc23t_managed_routes_absent() {
    (( $# == 0 )) || return 1
    local r186 r187
    r186=$(ip -j -N -4 route show table all proto 186) || return 1
    r187=$(ip -j -N -4 route show table all proto 187) || return 1
    jq -e 'type=="array" and length==0' <<< "$r186" >/dev/null 2>&1 &&
      jq -e 'type=="array" and length==0' <<< "$r187" >/dev/null 2>&1
}

mvc24gc23t_post_session_safety_witness_dir() {
    (( $# == 2 )) || return 1
    local dir=$1 require_transition=$2 scratch links_a links_b r4_a r4_b r6_a r6_b good=1 drift=no
    [[ $require_transition == yes || $require_transition == no ]] || return 1
    [[ -d $dir && ! -L $dir && -f $dir/links.json && ! -L $dir/links.json &&
       -f $dir/routes4.json && ! -L $dir/routes4.json && -f $dir/routes6.json && ! -L $dir/routes6.json ]] || {
        MVC24GC23T_CONVERGENCE_DETAIL=topology-runtime-invalid
        return 1
    }
    scratch=$(umask 077; mktemp -d /run/mvc-c23t-safety.XXXXXXXX) || {
        MVC24GC23T_CONVERGENCE_DETAIL=topology-scratch-create-failed
        return 1
    }
    links_a=$scratch/links-a.json
    links_b=$scratch/links-b.json
    r4_a=$scratch/routes4-a.json
    r4_b=$scratch/routes4-b.json
    r6_a=$scratch/routes6-a.json
    r6_b=$scratch/routes6-b.json
    if ! mvc24gb1_capture_links "$links_a" || ! mvc24gb1_capture_routes4 "$r4_a" || ! mvc24gb1_capture_routes6 "$r6_a" ||
       ! mvc24gb1_capture_links "$links_b" || ! mvc24gb1_capture_routes4 "$r4_b" || ! mvc24gb1_capture_routes6 "$r6_b"; then
        MVC24GC23T_CONVERGENCE_DETAIL=topology-capture-failed
        good=0
    elif ! jq -e -s 'length==6 and all(.[]; type=="array")' "$links_a" "$links_b" "$r4_a" "$r4_b" "$r6_a" "$r6_b" >/dev/null 2>&1; then
        MVC24GC23T_CONVERGENCE_DETAIL=topology-capture-invalid
        good=0
    elif ! mvc24gb1_routes6_no_default "$r6_a" || ! mvc24gb1_routes6_no_default "$r6_b"; then
        MVC24GC23T_CONVERGENCE_DETAIL=ipv6-safe-baseline-not-proven
        good=0
    elif ! mvc24gc23t_managed_routes_absent; then
        MVC24GC23T_CONVERGENCE_DETAIL=mvc-managed-routes-remain
        good=0
    fi
    if (( good == 1 )); then
        if ! cmp -s -- "$links_b" "$dir/links.json" || ! cmp -s -- "$r4_b" "$dir/routes4.json"; then
            drift=yes
        fi
        MVC24GC23T_TOPOLOGY_DRIFT=$drift
        if [[ $require_transition == yes ]] && ! mvc24gc3_transition_records_valid; then
            MVC24GC23T_CONVERGENCE_DETAIL=topology-session-journal-changed
            good=0
        elif [[ $drift == yes ]]; then
            MVC24GC23T_CONVERGENCE_DETAIL=safe-current-topology-drift
            if [[ ${MVC24GC23T_TOPOLOGY_DRIFT_WARNED:-no} != yes ]]; then
                printf '%s\n' 'Multi VPN Controller: WARNING: disconnect cleanup observed physical-link/IPv4 topology drift from the pre-connect snapshot; current ordinary IPv4 topology is diagnostic only.' >&2
                MVC24GC23T_TOPOLOGY_DRIFT_WARNED=yes
            fi
        else
            MVC24GC23T_CONVERGENCE_DETAIL=safe-current-topology
        fi
    fi
    rm -f -- "$links_a" "$links_b" "$r4_a" "$r4_b" "$r6_a" "$r6_b" || {
        MVC24GC23T_CONVERGENCE_DETAIL=topology-scratch-cleanup-failed
        good=0
    }
    rmdir -- "$scratch" || {
        MVC24GC23T_CONVERGENCE_DETAIL=topology-scratch-cleanup-failed
        good=0
    }
    (( good == 1 ))
}

mvc24gc23t_final_safety_witness() {
    (( $# == 0 )) || return 1
    local dir
    dir=$(mvc24gb2_runtime) || {
        MVC24GC23T_CONVERGENCE_DETAIL=topology-runtime-unavailable
        return 1
    }
    [[ $dir == /run/mvc-controller && -d $dir && ! -L $dir ]] || {
        MVC24GC23T_CONVERGENCE_DETAIL=topology-runtime-invalid
        return 1
    }
    mvc24gc23t_post_session_safety_witness_dir "$dir" yes
}

mvc24gc23t_c1_witness_once() {
    (( $# == 0 )) || return 1
    MVC24GC23T_CONVERGENCE_DETAIL=session-reconstruction
    if ! mvc24gc23t_recover_locked_session; then
        MVC24GC23T_STAGE=post-stop-session-journal-or-lock-unverified
        return 1
    fi
    MVC24GC23T_CONVERGENCE_DETAIL=no-active-vpn-before-c1
    if ! mvc24gb4_no_active_vpn; then
        MVC24GC23T_STAGE=post-stop-vpn-inactivity-unverified
        return 1
    fi
    MVC24GC23T_CONVERGENCE_DETAIL=c1-firewall-and-foreign-policy
    if ! mvc24gc23t_c1_firewall_witness; then
        MVC24GC23T_STAGE=post-stop-c1-firewall-or-foreign-policy-unverified
        return 1
    fi
    if ! mvc24gc23t_final_safety_witness; then
        return 1
    fi
    MVC24GC23T_CONVERGENCE_DETAIL=no-active-vpn-after-topology
    if ! mvc24gb4_no_active_vpn; then
        MVC24GC23T_STAGE=post-stop-vpn-inactivity-unverified
        return 1
    fi
    MVC24GC23T_CONVERGENCE_DETAIL=final-lock
    if ! mvc24gb2_lock_valid; then
        MVC24GC23T_STAGE=post-stop-session-journal-or-lock-unverified
        return 1
    fi
    MVC24GC23T_CONVERGENCE_DETAIL=verified
    return 0
}

mvc24gc23t_convergence_pause() {
    (( $# == 0 )) || return 1
    sleep 1
}

mvc24gc23t_c1_witness() {
    (( $# == 0 )) || return 1
    local attempt max_attempts=20
    for (( attempt=1; attempt<=max_attempts; attempt++ )); do
        if mvc24gc23t_c1_witness_once; then
            return 0
        fi
        case ${MVC24GC23T_CONVERGENCE_DETAIL:-} in
            ipv6-safe-baseline-not-proven|mvc-managed-routes-remain) ;;
            *) return 1 ;;
        esac
        if (( attempt < max_attempts )); then
            MVC24GC23T_STAGE=waiting-post-stop-safety-convergence
            mvc24gc23t_convergence_pause || {
                MVC24GC23T_STAGE=post-stop-convergence-pause-failed
                return 1
            }
        fi
    done
    MVC24GC23T_STAGE=post-stop-safety-not-converged
    return 1
}

mvc24gc23t_release_post_witness() {
    (( $# == 0 )) || return 1
    mvc24gb4_no_active_vpn || return 1
    local scratch a b before after prestate=/run/mvc-controller/prestate.json
    if [[ ! -f $prestate ]]; then
        local dir clone root
        dir=$(mvc24gc23t_runtime) || return 1
        if [[ -f $dir/archive-plan ]]; then
            MVC24GC23T_SOURCE_UUID=$(sed -n '6s/^source=//p' "$dir/archive-plan") || return 1
        clone=$(sed -n '7s/^clone=//p' "$dir/archive-plan") || return 1
            root=$(mvc24gc23t_archive_root) || return 1
            prestate="$root/$clone/controller/prestate.json"
        fi
    fi
    [[ -f $prestate && ! -L $prestate ]] || return 1
    local scratch a b before after
    scratch=$(umask 077; mktemp -d /run/mvc-c23t-release-observe.XXXXXXXX) || return 1
    a=$scratch/a.json b=$scratch/b.json
    local ok=1
    mvc24gb1_capture_nft "$a" && mvc24gb1_capture_nft "$b" && cmp -s -- "$a" "$b" &&
      mvc24gc23t_owned_tables_absent "$a" && mvc24gc23t_owned_tables_absent "$b" || ok=0
    if (( ok == 1 )); then
        before=$(mvc24gb2_foreign_projection "$prestate") || ok=0
        after=$(mvc24gb2_foreign_projection "$a") || ok=0
        [[ $before == "$after" ]] || ok=0
    fi
    rm -f -- "$a" "$b" || ok=0
    rmdir -- "$scratch" || ok=0
    (( ok == 1 ))
}

mvc24gc23t_release_intent_valid() {
    (( $# == 0 )) || return 1
    local dir boot c19 c1 batch clone owner
    local -a rows=() entries=()
    dir=$(mvc24gc23t_runtime) || return 1
    [[ $dir == /run/mvc-completion && -d $dir && ! -L $dir &&
       $(stat -c '%u:%a' -- "$dir") == 0:700 ]] || return 1
    [[ -f $dir/release-intent && ! -L $dir/release-intent &&
       -f $dir/release.nft && ! -L $dir/release.nft &&
       $(stat -c '%u:%a:%h' -- "$dir/release-intent") == 0:400:1 &&
       $(stat -c '%u:%a:%h' -- "$dir/release.nft") == 0:400:1 ]] || return 1
    mapfile -t rows < "$dir/release-intent" || return 1
    (( ${#rows[@]} == 9 )) || return 1
    boot=$(cat /proc/sys/kernel/random/boot_id) || return 1
    c19=$(mvc24gc23t_sha /run/mvc-disconnect/attempt) || return 1
    c1=$(mvc24gc23t_sha /run/mvc-controller/transition-attempt) || return 1
    batch=$(mvc24gc23t_sha "$dir/release.nft") || return 1
    clone=${rows[7]#clone=} owner=${rows[8]#nm_owner=}
    [[ ${rows[0]} == mvc-c23t-release-intent-v1 &&
       ${rows[1]} == state=nft-delete-attempted-once-outcome-uncertain &&
       ${rows[2]} == "boot=$boot" && ${rows[3]} == "c19=$c19" &&
       ${rows[4]} == "c1=$c1" && ${rows[5]} == "batch=$batch" &&
       ${rows[6]} == "source=${MVC24GC23T_SOURCE_UUID:-}" &&
       ${rows[7]} == clone=* && ${rows[8]} == nm_owner=* ]] || return 1
    nm_connection_uuid_valid "${MVC24GC23T_SOURCE_UUID:-}" && nm_connection_uuid_valid "$clone" && mvc24gc7_nm_owner_valid "$owner" &&
      mvc24gc23t_release_batch_valid "$dir/release.nft"
}

mvc24gc23t_publish_release_intent() {
    (( $# == 0 )) || return 1
    local dir tmp boot c19 c1 batch
    mvc24gc23t_c1_witness || return 1
    [[ $(stat -f -c %T /run) == tmpfs ]] || return 1
    dir=$(mvc24gc23t_runtime) || return 1
    [[ ! -e $dir && ! -L $dir ]] || return 1
    (umask 077; mkdir -m 700 -- "$dir") || return 1
    tmp=$(umask 077; mktemp "$dir/.release.XXXXXXXX") || return 1
    chmod 600 -- "$tmp" || return 1
    mvc24gc23t_release_batch_write "$tmp" || return 1
    chmod 400 -- "$tmp" || return 1
    mv -T -- "$tmp" "$dir/release.nft" || return 1
    boot=$(cat /proc/sys/kernel/random/boot_id) || return 1
    c19=$(mvc24gc23t_sha /run/mvc-disconnect/attempt) || return 1
    c1=$(mvc24gc23t_sha /run/mvc-controller/transition-attempt) || return 1
    batch=$(mvc24gc23t_sha "$dir/release.nft") || return 1
    tmp=$(umask 077; mktemp "$dir/.intent.XXXXXXXX") || return 1
    printf '%s\n' mvc-c23t-release-intent-v1 \
      state=nft-delete-attempted-once-outcome-uncertain "boot=$boot" \
      "c19=$c19" "c1=$c1" "batch=$batch" \
      "source=$MVC24GC23T_SOURCE_UUID" "clone=$MVC24GC23T_CLONE_UUID" \
      "nm_owner=$MVC24GC23T_NM_OWNER" > "$tmp" || return 1
    chmod 400 -- "$tmp" || return 1
    mv -T -- "$tmp" "$dir/release-intent" || return 1
    mvc24gc23t_release_intent_valid
}

mvc24gc23t_nft_check() { nft --check --file "$1" >/dev/null 2>&1; }
mvc24gc23t_nft_commit() { nft --file "$1" >/dev/null 2>&1; }

# Absence/presence proof uses a successful non-secret UUID inventory rather
# than interpreting a failed lookup as "absent". The saved source must remain
# present exactly once, so NM/query failure or malformed output stays unknown.
mvc24gc23t_uuid_inventory() {
    (( $# == 1 )) || return 1
    local out=$1 line source_count=0
    [[ -f $out && ! -L $out && -O $out ]] || return 1
    LC_ALL=C nmcli --wait 10 --terse --fields UUID connection show </dev/null > "$out" 2>/dev/null || return 1
    while IFS= read -r line || [[ -n $line ]]; do
        [[ -n $line ]] || continue
        nm_connection_uuid_valid "$line" || return 1
        [[ $line == "${MVC24GC23T_SOURCE_UUID:-}" ]] && source_count=$((source_count + 1))
    done < "$out"
    (( source_count == 1 ))
}

mvc24gc23t_clone_inventory_count() {
    (( $# == 2 )) || return 1
    local file=$1 uuid=$2 line count=0
    nm_connection_uuid_valid "$uuid" || return 1
    while IFS= read -r line || [[ -n $line ]]; do
        [[ $line == "$uuid" ]] && count=$((count + 1))
    done < "$file"
    printf '%s\n' "$count"
}

mvc24gc23t_clone_present() {
    (( $# == 1 )) && nm_connection_uuid_valid "$1" && nm_connection_uuid_valid "${MVC24GC23T_SOURCE_UUID:-}" || return 1
    local tmp count
    tmp=$(umask 077; mktemp /run/mvc-c23t-nm.XXXXXXXX) || return 1
    chmod 600 -- "$tmp" || return 1
    if ! mvc24gc23t_uuid_inventory "$tmp"; then rm -f -- "$tmp"; return 1; fi
    count=$(mvc24gc23t_clone_inventory_count "$tmp" "$1") || { rm -f -- "$tmp"; return 1; }
    rm -f -- "$tmp" || return 1
    (( count == 1 ))
}

mvc24gc23t_clone_absent() {
    (( $# == 1 )) && nm_connection_uuid_valid "$1" && nm_connection_uuid_valid "${MVC24GC23T_SOURCE_UUID:-}" || return 1
    local tmp count
    tmp=$(umask 077; mktemp /run/mvc-c23t-nm.XXXXXXXX) || return 1
    chmod 600 -- "$tmp" || return 1
    if ! mvc24gc23t_uuid_inventory "$tmp"; then rm -f -- "$tmp"; return 1; fi
    count=$(mvc24gc23t_clone_inventory_count "$tmp" "$1") || { rm -f -- "$tmp"; return 1; }
    rm -f -- "$tmp" || return 1
    (( count == 0 ))
}

mvc24gc23t_clone_delete_intent_valid() {
    (( $# == 0 )) || return 1
    local dir boot release clone owner
    local -a rows=()
    dir=$(mvc24gc23t_runtime) || return 1
    [[ -f $dir/clone-delete-intent && ! -L $dir/clone-delete-intent &&
       $(stat -c '%u:%a:%h' -- "$dir/clone-delete-intent") == 0:400:1 ]] || return 1
    mapfile -t rows < "$dir/clone-delete-intent" || return 1
    (( ${#rows[@]} == 7 )) || return 1
    boot=$(cat /proc/sys/kernel/random/boot_id) || return 1
    release=$(mvc24gc23t_sha "$dir/release-intent") || return 1
    clone=${rows[5]#clone=} owner=${rows[6]#nm_owner=}
    [[ ${rows[0]} == mvc-c23t-clone-delete-intent-v1 &&
       ${rows[1]} == state=nm-delete-attempted-once-outcome-uncertain &&
       ${rows[2]} == "boot=$boot" && ${rows[3]} == "release=$release" &&
       ${rows[4]} == "source=${MVC24GC23T_SOURCE_UUID:-}" &&
       ${rows[5]} == clone=* && ${rows[6]} == nm_owner=* ]] || return 1
    nm_connection_uuid_valid "${MVC24GC23T_SOURCE_UUID:-}" && nm_connection_uuid_valid "$clone" && mvc24gc7_nm_owner_valid "$owner"
}

mvc24gc23t_publish_clone_delete_intent() {
    (( $# == 0 )) || return 1
    local dir tmp boot release
    mvc24gc23t_release_intent_valid && mvc24gc23t_release_post_witness || return 1
    mvc24gc23t_clone_present "$MVC24GC23T_CLONE_UUID" || return 1
    dir=$(mvc24gc23t_runtime) || return 1
    [[ ! -e $dir/clone-delete-intent && ! -L $dir/clone-delete-intent ]] || return 1
    boot=$(cat /proc/sys/kernel/random/boot_id) || return 1
    release=$(mvc24gc23t_sha "$dir/release-intent") || return 1
    tmp=$(umask 077; mktemp "$dir/.clone-delete.XXXXXXXX") || return 1
    printf '%s\n' mvc-c23t-clone-delete-intent-v1 \
      state=nm-delete-attempted-once-outcome-uncertain "boot=$boot" \
      "release=$release" "source=$MVC24GC23T_SOURCE_UUID" \
      "clone=$MVC24GC23T_CLONE_UUID" "nm_owner=$MVC24GC23T_NM_OWNER" > "$tmp" || return 1
    chmod 400 -- "$tmp" || return 1
    mv -T -- "$tmp" "$dir/clone-delete-intent" || return 1
    mvc24gc23t_clone_delete_intent_valid
}

mvc24gc23t_nm_delete() {
    (( $# == 1 )) && nm_connection_uuid_valid "$1" || return 1
    LC_ALL=C nmcli --wait 35 --colors no --terse connection delete uuid "$1" \
      </dev/null >/dev/null 2>&1
}

mvc24gc23t_archive_move() {
    (( $# == 2 )) || return 1
    mv -T -- "$1" "$2"
}

mvc24gc23t_archive_plan_valid() {
    (( $# == 0 )) || return 1
    local dir boot source clone release del expected archive
    local -a rows=()
    dir=$(mvc24gc23t_runtime) || return 1
    [[ -f $dir/archive-plan && ! -L $dir/archive-plan &&
       $(stat -c '%u:%a:%h' -- "$dir/archive-plan") == 0:400:1 ]] || return 1
    mapfile -t rows < "$dir/archive-plan" || return 1
    (( ${#rows[@]} == 8 )) || return 1
    boot=$(cat /proc/sys/kernel/random/boot_id) || return 1
    release=$(mvc24gc23t_sha "$dir/release-intent") || return 1
    del=$(mvc24gc23t_sha "$dir/clone-delete-intent") || return 1
    source=${rows[5]#source=}
    clone=${rows[6]#clone=}
    expected="$(mvc24gc23t_archive_root)/$clone"
    archive=${rows[7]#archive=}
    [[ ${rows[0]} == mvc-c23t-archive-plan-v1 &&
       ${rows[1]} == state=completed-session-archive-pending &&
       ${rows[2]} == "boot=$boot" && ${rows[3]} == "release=$release" &&
       ${rows[4]} == "delete=$del" && ${rows[5]} == source=* &&
       ${rows[6]} == clone=* && ${rows[7]} == "archive=$expected" &&
       $archive == "$expected" ]] || return 1
    nm_connection_uuid_valid "$source" && nm_connection_uuid_valid "$clone" && [[ $source != "$clone" ]] || return 1
    MVC24GC23T_SOURCE_UUID=$source
    MVC24GC23T_CLONE_UUID=$clone
    return 0
}

mvc24gc23t_publish_archive_plan() {
    (( $# == 0 )) || return 1
    local dir root archive tmp boot release del
    mvc24gc23t_clone_delete_intent_valid &&
      mvc24gc23t_release_post_witness &&
      mvc24gc23t_clone_absent "$MVC24GC23T_CLONE_UUID" || return 1
    dir=$(mvc24gc23t_runtime) || return 1
    root=$(mvc24gc23t_archive_root) || return 1
    archive="$root/$MVC24GC23T_CLONE_UUID"
    [[ ! -e $dir/archive-plan && ! -L $dir/archive-plan &&
       ! -e $archive && ! -L $archive ]] || return 1
    if [[ ! -e $root ]]; then (umask 077; mkdir -m 700 -- "$root") || return 1; fi
    [[ -d $root && ! -L $root && $(stat -c '%u:%a' -- "$root") == 0:700 ]] || return 1
    boot=$(cat /proc/sys/kernel/random/boot_id) || return 1
    release=$(mvc24gc23t_sha "$dir/release-intent") || return 1
    del=$(mvc24gc23t_sha "$dir/clone-delete-intent") || return 1
    tmp=$(umask 077; mktemp "$dir/.archive.XXXXXXXX") || return 1
    printf '%s\n' mvc-c23t-archive-plan-v1 \
      state=completed-session-archive-pending "boot=$boot" \
      "release=$release" "delete=$del" "source=$MVC24GC23T_SOURCE_UUID" \
      "clone=$MVC24GC23T_CLONE_UUID" "archive=$archive" > "$tmp" || return 1
    chmod 400 -- "$tmp" || return 1
    mv -T -- "$tmp" "$dir/archive-plan" || return 1
    mvc24gc23t_archive_plan_valid
}

mvc24gc23t_archive_continue() {
    (( $# == 0 )) || return 1
    local completion root archive clone src name
    completion=$(mvc24gc23t_runtime) || return 1
    root=$(mvc24gc23t_archive_root) || return 1
    if [[ -d $completion && ! -L $completion ]]; then
        mvc24gc23t_archive_plan_valid || return 1
        MVC24GC23T_SOURCE_UUID=$(sed -n '6s/^source=//p' "$completion/archive-plan") || return 1
        clone=$(sed -n '7s/^clone=//p' "$completion/archive-plan") || return 1
        archive="$root/$clone"
    else
        # Completion was already moved last; identify the sole matching archive
        # from the session clone retained in memory by normal execution.
        clone=${MVC24GC23T_CLONE_UUID:-}
        nm_connection_uuid_valid "$clone" || return 1
        archive="$root/$clone"
        [[ -d $archive/completion && ! -L $archive/completion ]] || return 1
        MVC24GC23T_ARCHIVE=$archive
        mvc24gb2_close
        return 0
    fi
    [[ -d $root && ! -L $root && $(stat -c '%u:%a' -- "$root") == 0:700 ]] || return 1
    if [[ ! -e $archive ]]; then (umask 077; mkdir -m 700 -- "$archive") || return 1; fi
    [[ -d $archive && ! -L $archive && $(stat -c '%u:%a' -- "$archive") == 0:700 ]] || return 1

    # Move fixed session journals in an order that keeps controller.lock at its
    # original path until all other evidence has safely moved.
    for name in activation output-transition disconnect; do
        src="/run/mvc-$name"
        if [[ -e $src || -L $src ]]; then
            [[ -d $src && ! -L $src && ! -e $archive/$name && ! -L $archive/$name ]] || return 1
            mvc24gc23t_archive_move "$src" "$archive/$name" || return 1
        else
            [[ -d $archive/$name && ! -L $archive/$name ]] || return 1
        fi
    done
    src=/run/mvc-controller
    if [[ -e $src || -L $src ]]; then
        [[ -d $src && ! -L $src && ! -e $archive/controller && ! -L $archive/controller ]] || return 1
        mvc24gc23t_archive_move "$src" "$archive/controller" || return 1
    else
        [[ -d $archive/controller && ! -L $archive/controller ]] || return 1
    fi
    # Move the completion record last. A crash before this point leaves a fixed
    # recovery anchor; a crash after it has no remaining network mutation.
    if [[ -e $completion || -L $completion ]]; then
        [[ -d $completion && ! -L $completion && ! -e $archive/completion && ! -L $archive/completion ]] || return 1
        mvc24gc23t_archive_move "$completion" "$archive/completion" || return 1
    fi
    [[ -d $archive/completion && -d $archive/controller && -d $archive/activation &&
       -d $archive/output-transition && -d $archive/disconnect &&
       ! -e /run/mvc-controller && ! -e /run/mvc-activation &&
       ! -e /run/mvc-output-transition && ! -e /run/mvc-disconnect &&
       ! -e /run/mvc-completion ]] || return 1
    MVC24GC23T_ARCHIVE=$archive
    mvc24gb2_close
    return 0
}

# Normal same-process full-session finalizer. Any ambiguous mutation is
# classified immediately by read-only post-state; it is never reissued.
mvc24gc23t_execute_once() {
    (( $# == 0 )) || return 1
    [[ ${MVC24GC23T_ATTEMPTED:-no} == no ]] || return 1
    MVC24GC23T_ATTEMPTED=yes
    MVC24GC23T_STAGE=refused-or-unverified
    MVC24GC23T_AUTHORITY=none
    mvc24gc23t_admission_witness || return 1
    mvc24gc23t_c1_witness || return 1
    [[ ! -e /run/mvc-completion && ! -L /run/mvc-completion ]] || return 1

    mvc24gc23t_publish_release_intent || return 1
    mvc24gc23t_nft_check /run/mvc-completion/release.nft || return 1
    mvc24gc23t_c1_witness && mvc24gc23t_release_intent_valid || return 1
    MVC24GC23T_STAGE=release-attempted-outcome-uncertain
    local release_rc=0
    mvc24gc23t_nft_commit /run/mvc-completion/release.nft || release_rc=$?
    if ! mvc24gc23t_release_post_witness; then
        MVC24GC23T_STAGE=release-attempt-present-poststate-unverified-no-retry
        return 1
    fi
    # A nonzero reply is acceptable only because independent post-state proves
    # the exact owned tables are absent and foreign policy is unchanged.
    : "$release_rc"
    MVC24GC23T_STAGE=owned-guard-release-observed-clone-delete-pending

    mvc24gc23t_publish_clone_delete_intent || return 1
    MVC24GC23T_STAGE=clone-delete-attempted-outcome-uncertain
    local delete_rc=0
    mvc24gc23t_nm_delete "$MVC24GC23T_CLONE_UUID" || delete_rc=$?
    if ! mvc24gc23t_clone_absent "$MVC24GC23T_CLONE_UUID"; then
        MVC24GC23T_STAGE=clone-delete-intent-present-absence-unproven-no-retry
        return 1
    fi
    : "$delete_rc"
    MVC24GC23T_STAGE=clone-absence-observed-archive-pending

    mvc24gc23t_publish_archive_plan || return 1
    MVC24GC23T_STAGE=archive-in-progress
    mvc24gc23t_archive_continue || return 1
    MVC24GC23T_STAGE=completed-session-archived-sameboot-ready
    return 0
}

# Fresh-process continuation. Network mutations are issued only when their
# corresponding intent does not yet exist. Existing release/delete intents are
# never retried; observation either proves completion and advances or stops.
mvc24gc23t_reconcile_once() {
    (( $# == 0 )) || return 1
    MVC24GC23T_STAGE=reconcile-unverified
    MVC24GC23T_AUTHORITY=none
    mvc24gc23t_admission_witness || return 1
    local dir clone
    dir=$(mvc24gc23t_runtime) || return 1

    if [[ ! -e $dir && ! -L $dir ]]; then
        return 1
    fi

    # Once archive-plan exists, every network mutation is already complete.
    # Recovery is intentionally filesystem-only and therefore does not depend
    # on activation/output/disconnect journals remaining at fixed paths.
    if [[ -f $dir/archive-plan ]]; then
        if ! mvc24gc23t_archive_plan_valid; then
            MVC24GC23T_STAGE=archive-plan-invalid
            return 1
        fi
        MVC24GC23T_SOURCE_UUID=$(sed -n '6s/^source=//p' "$dir/archive-plan") || return 1
        clone=$(sed -n '7s/^clone=//p' "$dir/archive-plan") || return 1
        nm_connection_uuid_valid "$clone" || return 1
        MVC24GC23T_CLONE_UUID=$clone
        if ! mvc24gc23t_clone_absent "$clone"; then
            MVC24GC23T_STAGE=archive-clone-absence-unproven
            return 1
        fi
        if ! mvc24gc23t_release_post_witness; then
            MVC24GC23T_STAGE=archive-release-poststate-unproven
            return 1
        fi
        MVC24GC23T_STAGE=archive-in-progress
        if ! mvc24gc23t_archive_continue; then
            MVC24GC23T_STAGE=archive-continuation-failed
            return 1
        fi
        MVC24GC23T_STAGE=completed-session-archived-sameboot-ready
        return 0
    fi

    # Before archival begins, all fixed journals remain in place and can be
    # used to reconstruct the exact stopped session under the original lock.
    mvc24gc23t_recover_locked_session || return 1
    [[ -f $dir/release-intent ]] || return 1
    mvc24gc23t_release_intent_valid || return 1
    if ! mvc24gc23t_release_post_witness; then
        MVC24GC23T_STAGE=release-attempt-present-poststate-unverified-no-retry
        return 1
    fi

    if [[ -f $dir/clone-delete-intent ]]; then
        mvc24gc23t_clone_delete_intent_valid || return 1
        if ! mvc24gc23t_clone_absent "$MVC24GC23T_CLONE_UUID"; then
            MVC24GC23T_STAGE=clone-delete-intent-present-absence-unproven-no-retry
            return 1
        fi
    else
        # Release is proven complete and no delete was ever attempted: this is
        # continuation, not retry of an ambiguous delete.
        mvc24gc23t_clone_present "$MVC24GC23T_CLONE_UUID" || return 1
        mvc24gc23t_publish_clone_delete_intent || return 1
        MVC24GC23T_STAGE=clone-delete-attempted-outcome-uncertain
        local rc=0
        mvc24gc23t_nm_delete "$MVC24GC23T_CLONE_UUID" || rc=$?
        if ! mvc24gc23t_clone_absent "$MVC24GC23T_CLONE_UUID"; then
            MVC24GC23T_STAGE=clone-delete-intent-present-absence-unproven-no-retry
            return 1
        fi
        : "$rc"
    fi

    mvc24gc23t_publish_archive_plan || return 1
    MVC24GC23T_STAGE=archive-in-progress
    mvc24gc23t_archive_continue || return 1
    MVC24GC23T_STAGE=completed-session-archived-sameboot-ready
    return 0
}
