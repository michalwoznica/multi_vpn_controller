#!/usr/bin/env bash
# Root-privilege-scoped material observation only. This is not a NetworkManager
# service or OpenVPN plugin process/namespace/sandbox impersonation. No TLS data opened.

mvc24op_root_material_reset() {
    MVC24OP_ROOT_CA=unassessed
    MVC24OP_ROOT_TLS_CRYPT=unassessed
    MVC24OP_ROOT_STATE=unverified
}

mvc24op_root_material_observe() {
    mvc24op_root_material_reset
    (( $# == 1 && EUID == 0 )) || return 1
    # Reuse the conservative material-path traversal (symlinks, component
    # spelling, missing and nonregular leafs). It already rejects secrets.
    mvc24op_path_triage "$1" || return 1
    case $MVC24OP_TRIAGE_CA in
        regular-readable-by-caller) MVC24OP_ROOT_CA=regular-readable-by-root ;;
        regular-not-readable-by-caller) MVC24OP_ROOT_CA=regular-not-readable-by-root ;;
        ancestor-search-denied-to-caller) MVC24OP_ROOT_CA=ancestor-search-denied-to-root ;;
        missing-ancestor-as-caller) MVC24OP_ROOT_CA=missing-ancestor-as-root ;;
        missing-leaf-as-caller) MVC24OP_ROOT_CA=missing-leaf-as-root ;;
        absent|unsupported-reference|nonabsolute-or-inline|unsupported-path-spelling|symlink-ancestor|non-directory-ancestor|symlink-reference|nonregular)
            MVC24OP_ROOT_CA=$MVC24OP_TRIAGE_CA ;;
        *) return 1 ;;
    esac
    case $MVC24OP_TRIAGE_TLS_CRYPT in
        regular-readable-by-caller) MVC24OP_ROOT_TLS_CRYPT=regular-readable-by-root ;;
        regular-not-readable-by-caller) MVC24OP_ROOT_TLS_CRYPT=regular-not-readable-by-root ;;
        ancestor-search-denied-to-caller) MVC24OP_ROOT_TLS_CRYPT=ancestor-search-denied-to-root ;;
        missing-ancestor-as-caller) MVC24OP_ROOT_TLS_CRYPT=missing-ancestor-as-root ;;
        missing-leaf-as-caller) MVC24OP_ROOT_TLS_CRYPT=missing-leaf-as-root ;;
        absent|unsupported-reference|nonabsolute-or-inline|unsupported-path-spelling|symlink-ancestor|non-directory-ancestor|symlink-reference|nonregular)
            MVC24OP_ROOT_TLS_CRYPT=$MVC24OP_TRIAGE_TLS_CRYPT ;;
        *) return 1 ;;
    esac
    MVC24OP_ROOT_STATE=root-caller-metadata-only-not-admitting
}

mvc24op_root_material_authorize_nm_write() { return 1; }
mvc24op_root_material_authorize_activation() { return 1; }
mvc24op_root_material_authorize_nft() { return 1; }
