#!/usr/bin/env bash
# MVC release — deterministic artifact + authenticated fake-root install/update/remove.
set -euo pipefail
umask 077
export LC_ALL=C

HERE=$(cd -- "${BASH_SOURCE[0]%/*}" && pwd -P)
ROOT=$(cd -- "$HERE/../.." && pwd -P)
# shellcheck source=release-identity-fixture.sh
source "$HERE/release-identity-fixture.sh"
BUILDER=$ROOT/source/build/build-mvc-monolith.sh
INSTALLER=$ROOT/source/tools/install-mvc.sh
DIST=$ROOT/dist/mvc
EMERGENCY=$ROOT/source/tools/recover-mvc-host-guard-local.sh
DUAL=$ROOT/source/tools/recover-mvc-dual-local.sh
PASS=0
FAIL=0
ok(){ printf 'PASS: %s\n' "$1"; PASS=$((PASS+1)); }
bad(){ printf 'FAIL: %s\n' "$1" >&2; FAIL=$((FAIL+1)); }

TMP=$(mktemp -d)
trap 'rm -rf -- "$TMP"' EXIT
mkdir -p "$TMP/a" "$TMP/b"
"$BUILDER" "$TMP/a/mvc" >/dev/null
"$BUILDER" "$TMP/b/mvc" >/dev/null
A=$TMP/a/mvc
B=$TMP/b/mvc

cmp -s -- "$A" "$B" && ok 'independent builds are byte-identical' || bad 'independent builds are byte-identical'
cmp -s -- "$A" "$DIST" && ok 'checked-in release artifact equals fresh deterministic build' || bad 'checked-in release artifact equals fresh deterministic build'
info=$($A --monolith-build-info)
if grep -Fxq "checkpoint=$MVC_TEST_RELEASE_CHECKPOINT" <<<"$info" &&
   grep -Fxq "authority=$MVC_TEST_RELEASE_AUTHORITY" <<<"$info"; then
    ok 'provenance records stable release identity'
else
    bad 'provenance records stable release identity'
fi

if grep -Fq 'preflight|list|status|connect|disconnect)' "$A" &&
   grep -Fq 'mvc24e_dispatch "$@"' "$A" &&
   ! grep -Fq 'mvc24mon_stage3b_refuse_lifecycle' "$A" &&
   ! grep -Fq 'return 78' < <(awk '/^mvc24mon_stage5_main\(\)/,/^}/' "$A"); then
    ok 'generated outer wrapper contains no Stage-3B lifecycle refusal and delegates to dispatcher'
else
    bad 'generated outer wrapper contains no Stage-3B lifecycle refusal and delegates to dispatcher'
fi

# Load the exact generated artifact without its final main call, replace only the
# already-proven internal dispatcher with a spy, and prove the outer wrapper
# preserves command/argument frames. No lifecycle function can run in this test.
sed '$d' "$A" > "$TMP/without-main"
run_spy() {
    local out
    out=$(BODY="$TMP/without-main" bash -s -- "$@" <<'SPY'
set -euo pipefail
body=$BODY
# shellcheck disable=SC1090
source "$body"
mvc24e_dispatch() {
    printf 'DISPATCH'
    printf '|%s' "$@"
    printf '\n'
}
mvc24mon_stage5_main "$@"
SPY
)
    printf '%s\n' "$out"
}
[[ $(run_spy preflight wg --split ovpn) == 'DISPATCH|preflight|wg|--split|ovpn' ]] && ok 'preflight wrapper preserves exact dispatcher frame' || bad 'preflight wrapper preserves exact dispatcher frame'
[[ $(run_spy connect wg --split ovpn) == 'DISPATCH|connect|wg|--split|ovpn' ]] && ok 'connect wrapper preserves exact dispatcher frame' || bad 'connect wrapper preserves exact dispatcher frame'
[[ $(run_spy list) == 'DISPATCH|list' && $(run_spy status) == 'DISPATCH|status' && $(run_spy disconnect) == 'DISPATCH|disconnect' ]] && ok 'list/status/disconnect wrappers preserve exact dispatcher frames' || bad 'list/status/disconnect wrappers preserve exact dispatcher frames'

# Installer fake root. Stubs deliberately fail if the fake-root code ever tries
# to inspect the real host network.
FAKE=$TMP/fakeroot
mkdir -p "$FAKE/usr/local/sbin" "$FAKE/root" "$FAKE/run" "$TMP/stubbin"
chmod 755 "$FAKE" "$FAKE/usr" "$FAKE/usr/local" "$FAKE/usr/local/sbin" "$FAKE/root" "$FAKE/run"
cat > "$TMP/stubbin/nmcli" <<EOF_STUB
#!/usr/bin/env bash
touch '$TMP/network-command-called'
exit 99
EOF_STUB
cat > "$TMP/stubbin/ip" <<EOF_STUB
#!/usr/bin/env bash
touch '$TMP/network-command-called'
exit 99
EOF_STUB
chmod 755 "$TMP/stubbin/nmcli" "$TMP/stubbin/ip"

PATH="$TMP/stubbin:$PATH" "$INSTALLER" install --root "$FAKE" > "$TMP/install.out"
if grep -Fq 'INSTALLED AND VERIFIED IN FAKE ROOT' "$TMP/install.out" && [[ ! -e $TMP/network-command-called ]]; then
    ok 'fake-root install succeeds without querying real network commands'
else
    bad 'fake-root install succeeds without querying real network commands'
fi

C_DST=$FAKE/usr/local/sbin/mvc
E_DST=$FAKE/root/mvc-emergency-rollback
D_DST=$FAKE/root/mvc-dual-recovery
if [[ $(stat -c %u:%g:%a:%h -- "$C_DST") == 0:0:755:1 &&
      $(stat -c %u:%g:%a:%h -- "$E_DST") == 0:0:700:1 &&
      $(stat -c %u:%g:%a:%h -- "$D_DST") == 0:0:700:1 ]]; then
    ok 'installed controller/recovery ownership and modes are exact'
else
    bad 'installed controller/recovery ownership and modes are exact'
fi
if cmp -s -- "$C_DST" "$DIST" && cmp -s -- "$E_DST" "$EMERGENCY" && cmp -s -- "$D_DST" "$DUAL"; then
    ok 'installed file identities exactly match release sources'
else
    bad 'installed file identities exactly match release sources'
fi
PATH="$TMP/stubbin:$PATH" "$INSTALLER" verify --root "$FAKE" > "$TMP/verify.out" && grep -Fq "INSTALLED MULTI VPN CONTROLLER $MVC_TEST_RELEASE_VERSION FILE SET VERIFIED" "$TMP/verify.out" && ok 'installer verify rechecks installed identity/provenance' || bad 'installer verify rechecks installed identity/provenance'

old_inode=$(stat -c %i -- "$C_DST")
PATH="$TMP/stubbin:$PATH" "$INSTALLER" update --root "$FAKE" > "$TMP/update.out"
new_inode=$(stat -c %i -- "$C_DST")
if [[ $new_inode != "$old_inode" ]] && cmp -s -- "$C_DST" "$DIST" && ! find "$FAKE/usr/local/sbin" "$FAKE/root" -maxdepth 1 -name '.*.new.*' -print -quit | grep -q .; then
    ok 'update atomically replaces exact managed release and leaves no staging residue'
else
    bad 'update atomically replaces exact managed release and leaves no staging residue'
fi

# Exercise emergency-tool predecessor semantics hermetically without bundling
# historical recovery bytes in the public repository. A private copied package
# receives one synthetic approved hash, proving install refuses it while update
# atomically promotes it to the current package recovery tool.
SYNTH_EM_PROJECT=$TMP/synthetic-emergency-project
cp -a -- "$ROOT" "$SYNTH_EM_PROJECT"
SYNTH_EM_INSTALLER=$SYNTH_EM_PROJECT/source/tools/install-mvc.sh
cat > "$TMP/synthetic-prior-emergency" <<'SYNTH_EMERGENCY'
#!/usr/bin/env bash
printf '%s\n' 'synthetic emergency predecessor' >/dev/null
exit 99
SYNTH_EMERGENCY
chmod 700 "$TMP/synthetic-prior-emergency"
SYNTH_EM_SHA=$(sha256sum "$TMP/synthetic-prior-emergency" | awk '{print $1}')
awk -v sha="$SYNTH_EM_SHA" '
    $0 == "readonly -a MVC24I_APPROVED_UPDATE_EMERGENCY_SHA256=(" && !inserted {
        print
        printf "    %c%s%c\n", 39, sha, 39
        inserted=1
        next
    }
    { print }
    END { if (!inserted) exit 7 }
' "$SYNTH_EM_INSTALLER" > "$TMP/synthetic-emergency-installer.new"
mv -f -- "$TMP/synthetic-emergency-installer.new" "$SYNTH_EM_INSTALLER"
chmod 755 "$SYNTH_EM_INSTALLER"

cp -- "$TMP/synthetic-prior-emergency" "$E_DST"
chmod 700 "$E_DST"
set +e
PATH="$TMP/stubbin:$PATH" "$SYNTH_EM_INSTALLER" install --root "$FAKE" > "$TMP/em-prior-install.out" 2>&1
em_prior_install_rc=$?
set -e
if (( em_prior_install_rc != 0 )) && grep -Fq 'approved prior identity; use update instead of install' "$TMP/em-prior-install.out" &&
   cmp -s -- "$E_DST" "$TMP/synthetic-prior-emergency"; then
    ok 'install refuses an approved emergency predecessor and requires explicit update'
else
    bad 'install refuses an approved emergency predecessor and requires explicit update'
fi
PATH="$TMP/stubbin:$PATH" "$SYNTH_EM_INSTALLER" update --root "$FAKE" > "$TMP/em-prior-update.out"
if cmp -s -- "$E_DST" "$EMERGENCY"; then
    ok 'update accepts an exact allowlisted emergency predecessor and promotes current recovery tool'
else
    bad 'update accepts an exact allowlisted emergency predecessor and promotes current recovery tool'
fi

# Exercise predecessor semantics hermetically with a synthetic controller whose
# exact hash is injected only into a private copied package. This proves the
# content-hash gate without bundling an old monolith in the public repository.
SYNTH_PROJECT=$TMP/synthetic-project
cp -a -- "$ROOT" "$SYNTH_PROJECT"
SYNTH_INSTALLER=$SYNTH_PROJECT/source/tools/install-mvc.sh
cat > "$TMP/synthetic-prior-mvc" <<'SYNTH_PRIOR'
#!/usr/bin/env bash
if [[ ${1:-} == version ]]; then
    printf '%s\n' 'Multi VPN Controller synthetic predecessor'
    exit 0
fi
exit 99
SYNTH_PRIOR
chmod 755 "$TMP/synthetic-prior-mvc"
SYNTH_SHA=$(sha256sum "$TMP/synthetic-prior-mvc" | awk '{print $1}')
awk -v sha="$SYNTH_SHA" '
    $0 == "readonly -a MVC24I_APPROVED_UPDATE_CONTROLLER_SHA256=(" && !inserted {
        print
        printf "    %c%s%c\n", 39, sha, 39
        inserted=1
        next
    }
    { print }
    END { if (!inserted) exit 7 }
' "$SYNTH_INSTALLER" > "$TMP/synthetic-installer.new"
mv -f -- "$TMP/synthetic-installer.new" "$SYNTH_INSTALLER"
chmod 755 "$SYNTH_INSTALLER"

cp -- "$TMP/synthetic-prior-mvc" "$C_DST"
chmod 755 "$C_DST"
set +e
PATH="$TMP/stubbin:$PATH" "$SYNTH_INSTALLER" install --root "$FAKE" > "$TMP/prior-install.out" 2>&1
prior_install_rc=$?
set -e
if (( prior_install_rc != 0 )) && grep -Fq 'approved prior identity; use update instead of install' "$TMP/prior-install.out" &&
   cmp -s -- "$C_DST" "$TMP/synthetic-prior-mvc"; then
    ok 'install refuses an approved predecessor and requires explicit update'
else
    bad 'install refuses an approved predecessor and requires explicit update'
fi

old_inode=$(stat -c %i -- "$C_DST")
PATH="$TMP/stubbin:$PATH" "$SYNTH_INSTALLER" update --root "$FAKE" > "$TMP/prior-update.out"
new_inode=$(stat -c %i -- "$C_DST")
if [[ $new_inode != "$old_inode" ]] && cmp -s -- "$C_DST" "$DIST" &&
   ! find "$FAKE/usr/local/sbin" "$FAKE/root" -maxdepth 1 -name '.*.new.*' -print -quit | grep -q .; then
    ok 'update accepts an exact allowlisted predecessor and atomically promotes to current release'
else
    bad 'update accepts an exact allowlisted predecessor and atomically promotes to current release'
fi

# A same-name/version impostor is not accepted: replacement is hash-bound to
# the exact MVC package release.
cp "$C_DST" "$TMP/good-controller"
cat > "$C_DST" <<UNKNOWN_CONTROLLER
#!/usr/bin/env bash
[[ \${1:-} == version ]] && { echo 'Multi VPN Controller $MVC_TEST_RELEASE_VERSION'; exit 0; }
exit 99
UNKNOWN_CONTROLLER
chmod 755 "$C_DST"
set +e
PATH="$TMP/stubbin:$PATH" "$INSTALLER" update --root "$FAKE" > "$TMP/unrecognized.out" 2>&1
unknown_rc=$?
set -e
if (( unknown_rc != 0 )) && grep -Fq 'refusing to replace unrecognized existing MVC controller' "$TMP/unrecognized.out"; then
    ok 'installer rejects same-version controller with unrecognized identity'
else
    bad 'installer rejects same-version controller with unrecognized identity'
fi
cp "$TMP/good-controller" "$C_DST"; chmod 755 "$C_DST"

# A managed runtime root must block both update/removal and leave installed
# identities untouched.
mkdir "$FAKE/run/mvc-controller"
cp -- "$C_DST" "$TMP/controller-before-maintenance"
cp -- "$E_DST" "$TMP/emergency-before-maintenance"
cp -- "$D_DST" "$TMP/dual-before-maintenance"
set +e
PATH="$TMP/stubbin:$PATH" "$INSTALLER" update --root "$FAKE" > "$TMP/active-update.out" 2>&1
update_rc=$?
PATH="$TMP/stubbin:$PATH" "$INSTALLER" uninstall --root "$FAKE" > "$TMP/active-uninstall.out" 2>&1
uninstall_rc=$?
set -e
if (( update_rc != 0 && uninstall_rc != 0 )) &&
   cmp -s -- "$C_DST" "$TMP/controller-before-maintenance" &&
   cmp -s -- "$E_DST" "$TMP/emergency-before-maintenance" &&
   cmp -s -- "$D_DST" "$TMP/dual-before-maintenance" &&
   grep -Fq 'managed runtime state is present' "$TMP/active-update.out"; then
    ok 'package maintenance refuses managed live state without changing installed files'
else
    bad 'package maintenance refuses managed live state without changing installed files'
fi
rmdir "$FAKE/run/mvc-controller"

# Unsafe pre-existing symlink target must never be followed/replaced.
FAKE2=$TMP/fakeroot-symlink
mkdir -p "$FAKE2/usr/local/sbin" "$FAKE2/root" "$FAKE2/run"
chmod 755 "$FAKE2" "$FAKE2/usr" "$FAKE2/usr/local" "$FAKE2/usr/local/sbin" "$FAKE2/root" "$FAKE2/run"
printf '%s\n' sentinel > "$TMP/sentinel-target"
ln -s "$TMP/sentinel-target" "$FAKE2/usr/local/sbin/mvc"
set +e
PATH="$TMP/stubbin:$PATH" "$INSTALLER" install --root "$FAKE2" > "$TMP/symlink.out" 2>&1
symlink_rc=$?
set -e
if (( symlink_rc != 0 )) && [[ $(cat "$TMP/sentinel-target") == sentinel ]] && [[ -L $FAKE2/usr/local/sbin/mvc ]]; then
    ok 'installer refuses symlink targets without following or modifying them'
else
    bad 'installer refuses symlink targets without following or modifying them'
fi

printf '%s\n' keep-me > "$FAKE/root/unrelated-sentinel"
PATH="$TMP/stubbin:$PATH" "$INSTALLER" uninstall --root "$FAKE" > "$TMP/uninstall.out"
if [[ ! -e $C_DST && ! -L $C_DST && ! -e $E_DST && ! -L $E_DST && ! -e $D_DST && ! -L $D_DST &&
      $(cat "$FAKE/root/unrelated-sentinel") == keep-me && ! -e $TMP/network-command-called ]]; then
    ok 'uninstall removes only managed files and leaves unrelated files/network untouched'
else
    bad 'uninstall removes only managed files and leaves unrelated files/network untouched'
fi

# Static defense: the installer may only observe NetworkManager/ip state. It
# must contain no obvious networking mutation verbs.
if ! grep -Eq 'nmcli[[:space:]].*(up|down|delete|modify)|ip[[:space:]].*(route|link)[[:space:]].*(add|del|set)|nft[[:space:]]' "$INSTALLER"; then
    ok 'installer contains no VPN/network mutation command surface'
else
    bad 'installer contains no VPN/network mutation command surface'
fi

printf 'RESULT: MVC %s authenticated install/update/remove %d/%d checks passed\n' "$MVC_TEST_RELEASE_VERSION" "$PASS" "$((PASS+FAIL))"
(( FAIL == 0 ))
