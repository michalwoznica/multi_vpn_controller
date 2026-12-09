#!/usr/bin/env bash
# Re-exec a test inside an unprivileged user/mount/network namespace with a
# private tmpfs mounted on /run. Production code therefore keeps exercising
# its fixed /run/mvc-* contracts without touching the host runtime tree.

mvc_test_enter_private_runtime() {
    local script=$1

    if [[ ${MVC_TEST_PRIVATE_RUNTIME:-} == 1 && -f /run/.mvc-test-private-runtime ]]; then
        return 0
    fi

    # The full regression runner is commonly invoked through sudo.  A user
    # namespace created directly by host root maps host root into namespace
    # root; that namespace-root cannot use DAC override on the host-owned
    # repository tree and may be unable to traverse a private user home.
    # Re-enter as the original sudo caller first, then map that ordinary UID
    # to root inside the private namespace.
    if (( EUID == 0 )); then
        if [[ ${MVC_TEST_DROPPED_SUDO:-} == 1 ]]; then
            printf 'FAIL: hermetic runtime test unexpectedly remained root after sudo-user drop\n' >&2
            exit 1
        fi
        if [[ ${SUDO_UID:-} =~ ^[0-9]+$ && ${SUDO_GID:-} =~ ^[0-9]+$ && ${SUDO_UID:-0} != 0 ]]; then
            command -v setpriv >/dev/null 2>&1 || {
                printf 'FAIL: util-linux setpriv is required when hermetic runtime tests are launched through sudo\n' >&2
                exit 1
            }
            exec setpriv \
                --reuid="$SUDO_UID" \
                --regid="$SUDO_GID" \
                --init-groups \
                --reset-env \
                env MVC_TEST_DROPPED_SUDO=1 bash "$script"
        fi
        printf 'FAIL: hermetic runtime test must run as an ordinary user or through sudo with SUDO_UID/SUDO_GID available\n' >&2
        exit 1
    fi

    command -v unshare >/dev/null 2>&1 || {
        printf 'FAIL: util-linux unshare is required for hermetic runtime tests\n' >&2
        exit 1
    }
    command -v mount >/dev/null 2>&1 || {
        printf 'FAIL: mount is required for hermetic runtime tests\n' >&2
        exit 1
    }

    exec unshare \
        --user --map-root-user \
        --mount --net \
        --propagation private \
        env MVC_TEST_PRIVATE_RUNTIME=1 \
        bash -c '
            set -euo pipefail
            mount -t tmpfs -o mode=755,nosuid,nodev tmpfs /run
            mount -t tmpfs -o mode=1777,nosuid,nodev tmpfs /tmp
            : > /run/.mvc-test-private-runtime
            exec bash "$1"
        ' bash "$script"
}
