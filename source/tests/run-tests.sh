#!/usr/bin/env bash
set -euo pipefail
export LC_ALL=C
HERE=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)
SOURCE=$(cd -- "$HERE/.." && pwd -P)
PROJECT=$(cd -- "$SOURCE/.." && pwd -P)

TESTS=(
  test-builder.sh
  test-release-identity.sh
  test-bootstrap-resource-pin.sh
  test-runtime-seams.sh
  test-openvpn-transport-identity.sh
  test-openvpn-transport-firewall.sh
  test-dependency-preflight-cleanup.sh
  test-verifier.sh
  test-cli-verify.sh
  test-structural-equivalence.sh
  test-partial-wireguard-reconciliation.sh
  test-incomplete-openvpn-reconciliation.sh
  test-openvpn-dropout-disconnect.sh
  test-openvpn-disconnect-convergence.sh
  test-wireguard-dropout-disconnect.sh
  test-generated-dropout-disconnect.sh
  test-underlay-replacement-convergence-diagnostics.sh
  test-post-session-ipv6-safety-convergence.sh
  test-current-underlay-final-safety-convergence.sh
  test-split-wireguard-final-safety-convergence.sh
  test-emergency-recovery-boundary.sh
  test-emergency-finalization-eligibility.sh
  test-emergency-finalization-mutation.sh
  test-disconnect-convergence-core.sh
  test-standalone-wireguard-disconnect-convergence.sh
  test-standalone-wireguard-partial-start-disconnect.sh
  test-release-facing-convergence-contract.sh
  test-installer.sh
  test-public-tree-sanitization.sh
  test-public-identity.sh
  test-runtime-identity.sh
  test-nonpersistent-literal-cleanup.sh
  test-persistent-foundation-namespace.sh
  test-persistent-preclone-early-namespace.sh
  test-persistent-wireguard-recovery-namespace.sh
  test-persistent-disconnect-finalization-namespace.sh
  test-persistent-public-session-namespace.sh
  test-dead-combined-state-removal.sh
  test-support-resource-filenames.sh
  test-runtime-module-filenames.sh
  test-standalone-public-identity-audit.sh
)

passed=0
for test_name in "${TESTS[@]}"; do
  printf '\n==> %s\n' "$test_name"
  (cd "$SOURCE" && bash "$HERE/$test_name")
  passed=$((passed + 1))
done
printf '\nRESULT: public regression suite %d/%d tests passed\n' "$passed" "${#TESTS[@]}"
