#!/usr/bin/env bash
set -euo pipefail
export LC_ALL=C
ROOT=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd -P)
P=0 F=0
pass(){ printf 'PASS: %s\n' "$1"; P=$((P+1)); }
fail(){ printf 'FAIL: %s\n' "$1" >&2; F=$((F+1)); }

NFT=$ROOT/source/nftables/mvc-preclone-quarantine-offline.nft
PROBE=$ROOT/source/tools/check-mvc-live-saved-ovpn-readonly.sh
MANIFEST=$ROOT/source/build/monolith-runtime.manifest

[[ -f $NFT && ! -L $NFT ]] && pass 'MVC nftables support resource exists as regular file' || fail 'MVC nftables support resource exists as regular file'
[[ -f $PROBE && ! -L $PROBE && -x $PROBE ]] && pass 'MVC OpenVPN read-only helper exists and is executable' || fail 'MVC OpenVPN read-only helper exists and is executable'

if awk -F'|' '$1=="ASSET" && $2=="b4-bootstrap-nft" && $4=="source/nftables/mvc-preclone-quarantine-offline.nft" && $5=="embed-as-deterministic-runtime-resource" {found=1} END {exit !found}' "$MANIFEST"; then
  pass 'manifest declares MVC nftables support resource path and role'
else
  fail 'manifest declares MVC nftables support resource path and role'
fi
if awk -F'|' '$1=="INTEGRATE" && $2=="openvpn-source-preview" && $4=="source/tools/check-mvc-live-saved-ovpn-readonly.sh" && $5=="internalize-only-controller-required-preview-derivative-path;do-not-bundle-unused-diagnostic-actions" {found=1} END {exit !found}' "$MANIFEST"; then
  pass 'manifest declares MVC OpenVPN helper path and integration role'
else
  fail 'manifest declares MVC OpenVPN helper path and integration role'
fi

if rg -Fq '/run/mvc-controller' "$ROOT/source/tools/install-mvc.sh"; then
  pass 'installer maintenance guard uses MVC runtime namespace'
else
  fail 'installer maintenance guard uses MVC runtime namespace'
fi

printf 'RESULT: MVC support/resource filenames %d/%d checks passed\n' "$P" "$((P+F))"
(( F == 0 ))
