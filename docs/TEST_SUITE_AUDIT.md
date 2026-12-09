# MVC 2.4.7 Test-Suite Audit — T1

Date: 2026-12-09  
Branch baseline: `dev/v2.4.7`, post-R4A  
Scope: audit/classification only; no production or test behavior changed in T1.

## Purpose

The current test suite grew alongside a long sequence of security and recovery changes. It now mixes genuine behavioral/security regressions with build/release checks, historical migration guards, source-text assertions, exact helper/call-order assumptions, and two tests that write directly into real `/run/mvc-*` paths.

The goal of this audit is not to make the suite easier to pass. It is to make failures meaningful: a normal regression should fail because externally observable behavior, a security invariant, a compatibility/schema contract, or a declared build/release contract changed—not because an internal helper was renamed or a historical implementation detail disappeared.

This audit covers all 41 tests currently listed by `source/tests/run-tests.sh`.

## Test-design rules going forward

1. Prefer behavior and contract boundaries over source-shape assertions.
2. Internal helper/function names are not test contracts unless they are an intentionally public/internal ABI boundary.
3. Exact helper-call order is not a contract unless the order itself protects a security/mutation invariant; when order matters, assert the security-relevant observable events rather than every helper name.
4. Do not hard-code totals such as number of functions or modules when the authoritative manifest/source set can be derived dynamically.
5. Persistent/authenticated schema magic, field relationships, cryptographic bindings, recovery identities and deterministic build inputs are legitimate exact contracts and should remain tested.
6. Ordinary regression tests must be hermetic and rootless by default. They must not create, modify or remove real `/run`, `/etc`, `/usr/local`, NetworkManager, routing or nftables state.
7. Build/reproducibility, packaging/installer, release/public-tree and privileged/physical validation belong in separate suites rather than one monolithic "public regression" run.
8. Historical migration assertions should be removed once the migration is complete unless they enforce an enduring compatibility/security requirement.
9. Documentation wording is not a functional regression contract. User-visible CLI behavior can be tested; release documentation should be reviewed/linted separately.
10. Tests should remain readable enough that a future engineer can identify the requirement being protected without reconstructing project archaeology.

## Audit summary

Primary disposition of the 41 existing tests:

- **10 KEEP** — fundamentally sound behavioral/security tests; only ordinary future identifier maintenance should be needed.
- **21 REWRITE** — protect a real requirement, but contain brittle source/identifier/count/call-order coupling or non-hermetic behavior.
- **4 MOVE** — valuable release/packaging tests that should not run as part of the ordinary rootless regression suite.
- **6 REMOVE** — historical migration/source-shape checks with no enduring runtime/security contract.

Two tests currently mutate real fixed runtime paths and must be made hermetic before the suite can be considered safe:

- `test-openvpn-dropout-disconnect.sh` creates/removes `/run/mvc-disconnect`, `/run/mvc-public-session`, `/run/mvc-controller` and `/run/mvc-output-transition`.
- `test-openvpn-disconnect-convergence.sh` creates/removes `/run/mvc-wireguard`.

The current workflow also commonly runs the entire 41-test suite via `sudo`, even though most tests do not require privilege. The future ordinary regression runner should be rootless; tests that genuinely require privilege belong in a separate explicit suite.

## Per-test disposition

| Test | Disposition | Reason / target state |
|---|---|---|
| `test-builder.sh` | **REWRITE** | Keep deterministic builds, executable mode, syntax, manifest rejection and embedded-resource integrity. Remove fixed `49` module count, hard-coded section positions, dispatcher-symbol greps and other implementation-shape assertions. Derive structure from the manifest. |
| `test-release-identity.sh` | **MOVE** | Release identity is a packaging/release concern. Keep proof that modular/generated artifacts derive identity from `source/release-version`, but remove the global source-tree literal ban that currently rejects harmless usage examples. |
| `test-bootstrap-resource-pin.sh` | **REWRITE** | Exact bootstrap resource authentication/tamper rejection is security-significant and must stay. Remove incidental assumptions such as exactly nine `add` lines and checkpoint-string coupling. |
| `test-runtime-seams.sh` | **REWRITE** | Keep generated-monolith seam/resource behavior. Replace `declare -f | grep` checks for specific helper bodies/names with functional seam tests or manifest-driven equivalence. Consider consolidation with builder/structural tests. |
| `test-openvpn-transport-identity.sh` | **KEEP** | Strong input/output coverage for TCP/UDP normalization, projection and cross-transport rejection. Remove/replace the one `declare -f` implementation check when that function is refactored. |
| `test-openvpn-transport-firewall.sh` | **KEEP** | Security-relevant behavior: exact TCP/UDP firewall output, persisted transport reconstruction and one-sided tamper rejection. Exact policy text here is an output/security contract, not arbitrary source freezing. |
| `test-dependency-preflight-cleanup.sh` | **REWRITE** | Keep "missing dependency fails before mutation" and scratch cleanup. Remove the hard-coded exhaustive command list and exact list equality; representative missing-command cases plus contract-level dependency discovery are sufficient. |
| `test-verifier.sh` | **KEEP** | Useful behavioral classification against mocked system commands. Replace the static source-text mutation-verb scan with stubs that fail if a mutation command is actually attempted. |
| `test-cli-verify.sh` | **REWRITE** | Keep CLI outputs, exit codes and verifier behavior. Remove byte-identical embedded function-block checks and hard-coded dispatcher/source-symbol greps. |
| `test-structural-equivalence.sh` | **REWRITE** | Keep deterministic rebuild, manifest-driven module payload equivalence and intentional override-owner checks. Remove the hard-coded `773` function total and name-prefix discovery assumptions. Exact module equivalence already proves much of the current per-function body check. |
| `test-partial-wireguard-reconciliation.sh` | **KEEP** | Valuable reconciliation behavior. Preserve refusal-before-mutation invariants; avoid expanding exact helper-call sequence assertions beyond security-significant ordering. |
| `test-incomplete-openvpn-reconciliation.sh` | **KEEP** | Valuable parser/reconciliation behavior. Fixed-path identity checks should be separated from behavioral reconciliation when later refactors make that useful. |
| `test-openvpn-dropout-disconnect.sh` | **REWRITE** | Behavior is important, but the test directly modifies real `/run/mvc-*`. Move all runtime roots to an isolated fake/test root and remove unnecessary helper-name coupling. |
| `test-openvpn-disconnect-convergence.sh` | **REWRITE** | Behavior is important, but it creates/removes real `/run/mvc-wireguard`. Make it hermetic and reduce exact internal call-order coupling to security-relevant mutation boundaries. |
| `test-wireguard-dropout-disconnect.sh` | **REWRITE** | Keep ownership/refusal/convergence behavior. Replace full helper-call choreography assertions with externally meaningful state/mutation evidence where possible. |
| `test-generated-dropout-disconnect.sh` | **REWRITE** | Keep one generated-monolith integration proof, but remove exact internal helper order and dispatcher-symbol text checks. Avoid duplicating every modular test against generated code. |
| `test-underlay-replacement-convergence-diagnostics.sh` | **REWRITE** | Keep bounded retry and diagnostic behavior. Remove source greps that prove old helper names/old policy strings are absent. |
| `test-post-session-ipv6-safety-convergence.sh` | **KEEP** | Directly protects the chosen no-IPv6-default teardown safety policy and its rejection cases. |
| `test-current-underlay-final-safety-convergence.sh` | **KEEP** | Direct behavioral coverage of current-underlay convergence versus strict admission. |
| `test-split-wireguard-final-safety-convergence.sh` | **KEEP** | Directly protects split-WG final-safety behavior and unexpected-B4 refusal. |
| `test-emergency-recovery-boundary.sh` | **REWRITE** | Keep behavioral authority boundary: normal disconnect must not adopt emergency B4 absence. Remove historical "old protocol string must be absent" source checks. |
| `test-emergency-finalization-eligibility.sh` | **KEEP** | Strong read-only recovery eligibility classification with synthetic state and no real network mutation. |
| `test-emergency-finalization-mutation.sh` | **KEEP** | Strong recovery protocol testing: evidence-before-delete, no blind retry, crash resume, tamper rejection, final safety and B4-before-finalization. |
| `test-disconnect-convergence-core.sh` | **REWRITE** | Protects important convergence/authority behavior, but relies heavily on function-body inspection and exact helper-call logs. Rewrite around mutation/no-mutation events and final states. |
| `test-standalone-wireguard-disconnect-convergence.sh` | **REWRITE** | Keep convergence and refusal behavior; reduce dependence on exact helper choreography and historical function names. |
| `test-standalone-wireguard-partial-start-disconnect.sh` | **REWRITE** | Important partial-start/recovery-boundary behavior, but several assertions inspect function bodies/stage strings. Preserve behavioral authority and journal semantics without freezing implementation structure. |
| `test-release-facing-convergence-contract.sh` | **REMOVE** | This is primarily exact prose/source/documentation archaeology. Preserve any genuinely user-visible CLI semantics in CLI behavior tests; do not fail the runtime suite because README/OPERATIONS wording changes. |
| `test-installer.sh` | **MOVE** | Strong fake-root packaging/installer test and worth keeping. Move to a packaging/release suite; continue preventing real network access through stubs. |
| `test-public-tree-sanitization.sh` | **MOVE** | Valuable release/security hygiene (ignored private handoff/dist, no private-key material), but not a runtime regression. Run in release/CI sanitation suite. |
| `test-public-identity.sh` | **MOVE** | Public packaging/help identity check. Keep as release-surface validation rather than ordinary runtime regression. |
| `test-runtime-identity.sh` | **REWRITE** | Mixed historical namespace migration and real runtime-path coverage. Remove internal lowercase/uppercase namespace assertions because R4/R8 intentionally rename them; move enduring runtime-root/install-path checks to the appropriate behavior/installer tests. |
| `test-nonpersistent-literal-cleanup.sh` | **REMOVE** | One-off rename/migration source checks. They freeze exact helper names/paths and have no independent enduring behavior contract. |
| `test-persistent-foundation-namespace.sh` | **REWRITE** | Persistent schemas are genuine compatibility/security contracts. Keep parser acceptance/rejection and digest relationships; remove source occurrence counts and consolidate with the other persistent-schema tests. |
| `test-persistent-preclone-early-namespace.sh` | **REWRITE** | Keep producer/parser round-trips and invalid-magic rejection. Replace source literal-count checks with behavioral schema fixtures. Consolidate into schema-contract suite. |
| `test-persistent-wireguard-recovery-namespace.sh` | **REWRITE** | D4/recovery schema compatibility is real. Replace source-grep/count assertions with actual writer/parser/recovery fixture interoperability and hash-binding tests. |
| `test-persistent-disconnect-finalization-namespace.sh` | **REWRITE** | Stop/finalization schema chain is real. Test record generation/parsing/hash links rather than source occurrence counts and historical absence strings. |
| `test-persistent-public-session-namespace.sh` | **REWRITE** | Existing real parser acceptance/rejection is useful. Remove producer/consumer literal-count greps and consolidate into the schema suite. |
| `test-dead-combined-state-removal.sh` | **REMOVE** | Historical dead-code-removal guard. Tests absence/presence of exact helper names rather than behavior. Git history already preserves the removed implementation. |
| `test-support-resource-filenames.sh` | **REMOVE** | Exact support filenames/manifest rows are already covered by the builder/manifest contract and installer/build behavior. This adds path-name freezing rather than independent protection. |
| `test-runtime-module-filenames.sh` | **REMOVE** | R3 migration-specific filename freeze. R3 is complete; keeping this would deliberately obstruct future structural/module cleanup. |
| `test-standalone-public-identity-audit.sh` | **REMOVE** | Historical brand/rename migration audit with exact helper-name and path-set assertions. Retain generic public-tree sanitation and packaging identity elsewhere. |

## Major duplication / consolidation opportunities

### Build/generated runtime

`test-builder.sh`, `test-runtime-seams.sh`, `test-cli-verify.sh`, `test-structural-equivalence.sh` and `test-generated-dropout-disconnect.sh` overlap substantially. They repeatedly rebuild the monolith and inspect internal text.

Target shape:

- one **build contract** test: deterministic build, manifest validation, declared inputs, embedded-resource integrity, no undeclared dynamic sourcing;
- one **generated runtime smoke** test: version/help/dispatch plus a small number of representative functional paths through the generated artifact;
- one **override/source-order contract** test for the intentionally duplicated Bash definitions.

No fixed function total should be required.

### Persistent/authenticated records

The five `test-persistent-*-namespace.sh` files protect real compatibility/security requirements, but much of their current coverage is source-literal counting.

Target shape:

- a schema fixture library for current record formats;
- producer -> parser round-trip tests;
- invalid magic/field/hash rejection;
- cross-component interoperability where records are consumed by disconnect/recovery;
- no assertions about how many times a literal occurs in source code.

### Disconnect/reconciliation

Several lifecycle tests use `LOG+=(helper-name)` and compare the entire exact helper sequence. Some ordering is security-significant, but not all helper choreography is.

Target shape:

- record meaningful events such as `authority-authenticated`, `intent-published`, `network-mutation`, `poststate-observed`, `authority-retired`;
- assert forbidden mutation does not occur before ownership/guard authentication;
- assert final state and failure classification;
- permit internal helper decomposition/renaming without changing the test.

## Proposed suite structure after T2/T3

### `run-tests.sh` — rootless core regression

Behavioral parsing, planning, firewall generation, reconciliation, convergence, verifier behavior and recovery protocol tests using only temporary/fake roots and mocked external commands. No real host mutation and no `sudo` requirement.

### `run-build-tests.sh` — build/generated equivalence

Deterministic monolith build, manifest validation, embedded resources, source/generated equivalence and intentional override/source-order contracts.

### `run-release-tests.sh` — packaging/release hygiene

Installer fake-root tests, public-tree sanitation, public/release identity and release-asset/provenance checks. Any privileged requirement must be explicit and isolated here rather than inherited by all tests.

### Physical validation — outside automated regression

Real NetworkManager/nftables/routing/VPN exercises remain deliberate physical campaigns chosen according to behavioral risk. Automated tests must never imitate these by mutating the developer host.

## Recommended execution sequence

### T2A — remove historical debris and simplify the runner

Remove the six tests classified REMOVE and remove them from `run-tests.sh`. Do not replace them one-for-one unless an enduring contract is identified during deletion review.

### T2B — repair build/generated tests

Refactor builder/runtime-seam/CLI/structural-equivalence/generated-dropout coverage. Eliminate magic counts and helper-name discovery assumptions before more R4 identifier changes.

### T2C — consolidate persistent schema tests

Replace source literal counts with producer/parser/hash/interoperability fixtures while preserving all authenticated schema compatibility guarantees.

### T2D — rewrite lifecycle white-box assertions

Convert exact helper-call choreography/source-body inspection into behavioral state/mutation/security-order assertions.

### T3 — hermeticity and suite separation

Remove all writes to real `/run`; introduce fake runtime roots or isolated root parameters where required. Make the ordinary regression suite rootless. Split build and release/packaging suites from core behavior.

### T4 — closure audit

Review every remaining assertion, remove duplication, document why each test exists, establish clean rootless/build/release baselines, and only then resume R4B semantic identifier work.

## T1 conclusion

The test-suite cleanup should occur **before R4B**. The R4A structural-oracle failure was not an isolated nuisance; it exposed a systemic coupling between tests and historical identifier/source structure. Continuing semantic refactoring first would repeatedly spend effort repairing tests whose assumptions are not part of MVC's runtime contract.

T1 changes no production logic and authorizes no test removal by itself. The next implementation checkpoint should be **T2A**, beginning with the six clearly historical tests above and the runner entries that invoke them.
