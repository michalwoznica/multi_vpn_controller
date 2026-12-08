#!/usr/bin/env bash
# Read-only OpenVPN remote candidate planning from authenticated typed GetSettings.
# Validate the complete saved-profile remote list, normalize NetworkManager's
# transport representation, and select one explicit canonical IPv4:port candidate.
# No mutation, network/DNS calls, activation authority or profile creation.

mvc24op_candidate_reset() {
    MVC24OP_CANDIDATE_ENDPOINT=''
    MVC24OP_CANDIDATE_PROTO=''
    MVC24OP_CANDIDATE_COUNT=0
    MVC24OP_CANDIDATE_INDEX=0
}

# Args: typed GetSettings JSON, 1-based source-order index.
# Must validate the ENTIRE list, not just the chosen entry: a malformed later
# remote must never be silently discarded to construct a misleading plan.
# Later preparation witnesses still independently validate the controller-owned
# single-remote derivative and its effective endpoint/transport identity.
mvc24op_candidate_plan() {
    mvc24op_candidate_reset
    (( $# == 2 )) || return 1
    local file=$1 index=$2 remote entry proto
    local -a entries=()
    [[ -f $file && ! -L $file && $index =~ ^[1-9][0-9]{0,2}$ ]] || return 1
    (( 10#$index <= 128 )) || return 1
    declare -F mvc24b_canonical_endpoint >/dev/null || return 1
    command -v jq >/dev/null 2>&1 || return 1
    # Conservative version-specific subset only. Per-entry protocol, separate
    # port and remote-random-hostname are out of scope. NetworkManager's
    # proto-tcp property is normalized as yes=tcp and no/absent=udp.
    # Remote-random may be enabled in the SOURCE, never in the prepared derivative.
    jq -e '
        .type == "a{sa{sv}}" and
        (.data | type == "array" and length == 1) and
        .data[0].connection.type == {type:"s",data:"vpn"} and
        .data[0].vpn["service-type"] == {type:"s",data:"org.freedesktop.NetworkManager.openvpn"} and
        .data[0].vpn.data.type == "a{ss}" and
        (.data[0].vpn.data.data | type) == "object" and
        (.data[0].vpn.data.data as $v |
            ($v | has("port") | not) and
            (($v["proto-tcp"] // "no") == "yes" or ($v["proto-tcp"] // "no") == "no") and
            (($v["remote-random"] // "no") == "yes" or ($v["remote-random"] // "no") == "no") and
            (($v["remote-random-hostname"] // "no") == "no") and
            ($v.remote | type) == "string" and
            ($v.remote | length) <= 8192 and
            ($v.remote | test("^[0-9.,: \t]+$")) and
            ($v.remote | test("[\\r\\n]") | not)
        )
    ' -- "$file" >/dev/null 2>&1 || return 1
    remote=$(jq -er '.data[0].vpn.data.data.remote' -- "$file") || return 1
    proto=$(jq -er '.data[0].vpn.data.data["proto-tcp"] // "no"' -- "$file") || return 1
    case $proto in
        yes) proto=tcp ;;
        no)  proto=udp ;;
        *) return 1 ;;
    esac
    # Bash read consumes one line. Disallow any embedded newline/CR so that
    # the entire authenticated source list is always validated, never a prefix.
    [[ $remote != *$'\n'* && $remote != *$'\r'* ]] || return 1
    remote=${remote//,/ }
    read -r -a entries <<< "$remote"
    (( ${#entries[@]} >= 1 && ${#entries[@]} <= 128 && index <= ${#entries[@]} )) || return 1
    for entry in "${entries[@]}"; do
        # Explicit port and no per-remote protocol or implicit fallback. The
        # shared canonical parser rejects noncanonical IPv4, zero/leading-zero
        # ports, out-of-range ports, invalid octets and non-IPv4 transport.
        [[ $entry =~ ^([0-9.]+):([1-9][0-9]{0,4})$ ]] &&
            mvc24b_canonical_endpoint "$entry" || return 1
    done
    MVC24OP_CANDIDATE_ENDPOINT=${entries[index-1]}
    MVC24OP_CANDIDATE_PROTO=$proto
    MVC24OP_CANDIDATE_COUNT=${#entries[@]}
    MVC24OP_CANDIDATE_INDEX=$index
}
