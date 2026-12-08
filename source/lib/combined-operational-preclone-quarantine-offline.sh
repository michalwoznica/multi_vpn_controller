#!/usr/bin/env bash
# Read-only nftables shape validation and reference-policy export used by the
# host-guard plan and transaction validators. These helpers inspect supplied JSON
# snapshots only: no nft invocation, firewall write, NetworkManager mutation,
# secret access or activation. Snapshot provenance and operational authority are
# established by the surrounding host-guard scope/lock witnesses, not here.

mvc24op_qg_reset() {
    MVC24OP_QG_FINDING=unverified
    MVC24OP_QG_AUTHORITY=none
    MVC24OP_QG_COVERAGE=host-ip-output-forward-and-linux-bridge-forward-only
    MVC24OP_QG_NAMESPACE_STATUS=unmanaged-external-egress-unsupported
}

# Snapshot is a private `nft -j -n -s list ruleset` file, not a shell string.
# This helper validates its shape but does not authenticate root scope, network
# namespace, lock ownership or capture provenance; callers own those witnesses.
mvc24op_qg_preflight_snapshot() {
    mvc24op_qg_reset
    (( $# == 1 )) && [[ -f $1 && ! -L $1 ]] || return 1
    jq -e '
        def owned($v):
            (($v.family == "inet" and
                (($v.table // $v.name // "") == "mvc_preclone_quarantine")) or
             ($v.family == "bridge" and
                (($v.table // $v.name // "") == "mvc_preclone_bridge")));
        type == "object" and (.nftables | type) == "array" and
        all(.nftables[]; type == "object" and ((keys | length) == 1) and
            ((keys[0]) as $k | ["metainfo","table","chain","rule","set","element",
                 "flowtable","map","counter","quota","limit","ct helper",
                 "ct timeout","ct expectation","synproxy"] | index($k) != null)) and
        ([(.nftables[] | to_entries[] | select(.key != "metainfo") | .value |
            select(type == "object" and owned(.)))] | length) == 0 and
        ([.nftables[] | .flowtable? | select(. != null)] | length) == 0
    ' -- "$1" >/dev/null 2>&1 || return 1
    MVC24OP_QG_FINDING=offline-prestate-has-no-quarantine-object
}

# A precise, conservative witness: exactly two owned tables and three empty
# policy-DROP base chains, no owned rules, sets, maps, flowtables or extras.
# No assertion about packets that bypass these netfilter hooks.
mvc24op_qg_postshape_snapshot() {
    mvc24op_qg_reset
    (( $# == 1 )) && [[ -f $1 && ! -L $1 ]] || return 1
    jq -e '
        def owned($v):
            (($v.family == "inet" and
                (($v.table // $v.name // "") == "mvc_preclone_quarantine")) or
             ($v.family == "bridge" and
                (($v.table // $v.name // "") == "mvc_preclone_bridge")));
        def matches($f;$t;$n;$h):
            (.family == $f and .table == $t and .name == $n and
             .type == "filter" and .hook == $h and .prio == -310 and
             .policy == "drop");
        type == "object" and (.nftables | type) == "array" and
        all(.nftables[]; type == "object" and ((keys | length) == 1) and
            ((keys[0]) as $k | ["metainfo","table","chain","rule","set","element",
                 "flowtable","map","counter","quota","limit","ct helper",
                 "ct timeout","ct expectation","synproxy"] | index($k) != null)) and
        ([.nftables[] | .table? | select(. != null and owned(.))] | length) == 2 and
        ([.nftables[] | .table? | select(. != null and .family == "inet" and
            .name == "mvc_preclone_quarantine")] | length) == 1 and
        ([.nftables[] | .table? | select(. != null and .family == "bridge" and
            .name == "mvc_preclone_bridge")] | length) == 1 and
        ([.nftables[] | .chain? | select(. != null and owned(.))] | length) == 3 and
        ([.nftables[] | .chain? | select(. != null and
            matches("inet";"mvc_preclone_quarantine";"output_deny";"output"))] | length) == 1 and
        ([.nftables[] | .chain? | select(. != null and
            matches("inet";"mvc_preclone_quarantine";"forward_deny";"forward"))] | length) == 1 and
        ([.nftables[] | .chain? | select(. != null and
            matches("bridge";"mvc_preclone_bridge";"forward_deny";"forward"))] | length) == 1 and
        ([.nftables[] | to_entries[] | select(.key != "table" and .key != "chain" and
            .key != "metainfo") | .value | select(type == "object" and owned(.))] | length) == 0 and
        ([.nftables[] | .flowtable? | select(. != null)] | length) == 0
    ' -- "$1" >/dev/null 2>&1 || return 1
    MVC24OP_QG_FINDING=offline-quarantine-policy-shape-matches
}

# Pure export of a reviewable reference file. Never executes it.
mvc24op_qg_export_reference() {
    (( $# == 1 )) && [[ -f $1 && ! -L $1 ]] || return 1
    [[ -n ${MVC24OP_QG_REFERENCE:-} && -f $MVC24OP_QG_REFERENCE &&
       ! -L $MVC24OP_QG_REFERENCE ]] || return 1
    cmp -s -- "$1" "$MVC24OP_QG_REFERENCE" || return 1
    cat -- "$1"
}

# No shape-validation or reference-export result grants authority to create a
# clone, modify nftables or NetworkManager, or authorize recovery/disarm. Required
# scope, identity and routing witnesses are supplied by higher lifecycle layers.
mvc24op_qg_authorize_install() { return 1; }
mvc24op_qg_authorize_clone() { return 1; }
mvc24op_qg_authorize_activation() { return 1; }
mvc24op_qg_authorize_disarm() { return 1; }
mvc24op_qg_authorize_recovery() { return 1; }
