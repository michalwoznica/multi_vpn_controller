#!/usr/bin/env bash
# Independent, non-admitting OpenVPN material-path metadata triage.
# No TLS contents, credential values, paths or identifiers are printed.
# The result describes caller-visible filesystem state at a moment in time;
# it is NOT NM/OpenVPN file custody or TLS trust evidence.

mvc24op_path_triage_reset() {
    MVC24OP_TRIAGE_CA=unassessed
    MVC24OP_TRIAGE_TLS_CRYPT=unassessed
    MVC24OP_TRIAGE_STATE=unverified
}

mvc24op_path_triage_reference() {
    (( $# == 2 )) || return 1
    local file=$1 key=$2 value item prefix index
    local -a components=()
    case $key in ca|tls-crypt) ;; *) return 1 ;; esac
    MVC24OP_TRIAGE_REF=unassessed

    # First apply the existing conservative classifier. Re-examine even
    # readable paths to detect unsafe ancestor symlinks and path spelling.
    mvc24op_material_reference "$file" "$key" || return 1
    MVC24OP_TRIAGE_REF=$MVC24OP_MATERIAL_REF
    case $MVC24OP_TRIAGE_REF in
        absent|unsupported-reference|nonabsolute-or-inline) return 0 ;;
        *) : ;;
    esac

    # This read is from the already authenticated private GetSettings snapshot;
    # never export, log or print the value.
    value=$(jq -r --arg key "$key" '.data[0].vpn.data.data[$key]' "$file") || return 1
    # Reject ambiguous /./, /../, repeated separators or trailing separators.
    # No canonicalisation, realpath, pathname interpolation, or symlink follow.
    if [[ $value != /* ]]; then
        MVC24OP_TRIAGE_REF=unsupported-path-spelling
        return 0
    fi
    if [[ $value == */ || $value == */./* || $value == */../* || $value == */. || $value == */.. || $value == *//* ]]; then
        MVC24OP_TRIAGE_REF=unsupported-path-spelling
        return 0
    fi
    IFS='/' read -r -a components <<< "${value#/}"
    if (( ${#components[@]} < 1 || ${#components[@]} > 128 )); then
        MVC24OP_TRIAGE_REF=unsupported-path-spelling
        return 0
    fi
    prefix=''
    # Walk *parents* only; don't open files and don't dereference symlinks.
    for ((index=0; index<${#components[@]}-1; index++)); do
        item=${components[index]}
        [[ -n $item && $item != . && $item != .. ]] || {
            MVC24OP_TRIAGE_REF=unsupported-path-spelling
            return 0
        }
        prefix+=/$item
        if [[ -L $prefix ]]; then
            MVC24OP_TRIAGE_REF=symlink-ancestor
            return 0
        elif [[ ! -d $prefix ]]; then
            if [[ -e $prefix ]]; then
                MVC24OP_TRIAGE_REF=non-directory-ancestor
            else
                MVC24OP_TRIAGE_REF=missing-ancestor-as-caller
            fi
            return 0
        elif [[ ! -x $prefix ]]; then
            MVC24OP_TRIAGE_REF=ancestor-search-denied-to-caller
            return 0
        fi
    done
    # The metadata checks are raceable, and only reflect caller permissions.
    if [[ -L $value ]]; then
        MVC24OP_TRIAGE_REF=symlink-reference
    elif [[ ! -e $value ]]; then
        MVC24OP_TRIAGE_REF=missing-leaf-as-caller
    elif [[ ! -f $value ]]; then
        MVC24OP_TRIAGE_REF=nonregular
    elif [[ -r $value ]]; then
        MVC24OP_TRIAGE_REF=regular-readable-by-caller
    else
        MVC24OP_TRIAGE_REF=regular-not-readable-by-caller
    fi
}

mvc24op_path_triage() {
    mvc24op_path_triage_reset
    (( $# == 1 )) || return 1
    local file=$1
    # The existing preflight validates private capture metadata and rejects a
    # secrets dictionary; preserve that prerequisite rather than relaxing it.
    mvc24op_material_preflight "$file" || return 1
    mvc24op_path_triage_reference "$file" ca || return 1
    MVC24OP_TRIAGE_CA=$MVC24OP_TRIAGE_REF
    mvc24op_path_triage_reference "$file" tls-crypt || return 1
    MVC24OP_TRIAGE_TLS_CRYPT=$MVC24OP_TRIAGE_REF
    MVC24OP_TRIAGE_STATE=caller-metadata-only-not-admitting
}

mvc24op_path_triage_authorize_nm_write() { return 1; }
mvc24op_path_triage_authorize_activation() { return 1; }
mvc24op_path_triage_authorize_nft() { return 1; }
