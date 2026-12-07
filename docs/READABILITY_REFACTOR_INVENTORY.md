# MVC readability refactor — R1 stage and naming architecture inventory

Status: **documentation / inventory only**  
Runtime baseline: **Multi VPN Controller 2.4.6**  
Runtime manifest SHA-256: `8a378c127aed2bcaa254fd5093fedd52a7bdc1f0def8386cfe3bf4d9488b10bf`  
Validated executable SHA-256: `f6a470d89dcc896594afc83a03455b6c90dd4a6f5624d12bde5214ed0dbc79d4`

R1 historical clarification: B3/B4 interpretation updated from retained `.handoff` evidence; still documentation-only with no runtime/source rename.

R1L public-orchestration clarification: exact v2.4.6 caller/override review now maps the public read-only identity/status helpers, public CONNECT ownership/authority coordinator, incomplete-OVPN-start reconciliation state machine, and fresh-process public session convergence coordinator. No runtime/source/schema change.

R1M composition/dispatcher clarification: exact v2.4.6 loader/build/caller review now separates the shared OVPN lifecycle composition spine, loader-only modular composition, fresh-process runtime initialization, CLI dispatch, and runtime-root validation. It also records that both loader files are excluded from the 49-module monolith body and that the dispatcher-local live witness is distinct from lower-layer CONNECT/DISCONNECT authority. No runtime/source/schema change.

## 1. Purpose

MVC has accumulated a large amount of development-history vocabulary in production source. A maintainer currently needs to know internal project history such as `A3`, `B2`, `C13`, `C23T`, `D4`, `gc13`, `pube`, and `C23BF Stage 6` before many function, variable, module, comment, and diagnostic names become understandable.

This checkpoint inventories that problem before any production rename occurs. It establishes a semantic model that can later be reviewed and used for small, mechanically bounded refactors.

**Nothing in this document authorises a source-code rename.** Proposed names are candidates for discussion. Runtime behaviour, serialized records, diagnostics, recovery contracts, module order, and historical evidence remain unchanged in R1.

## 2. Agreed naming principles

The readability refactor should follow these rules:

1. **Names describe meaning, not project identity.**
   - `mvc24_*`, `MVC24_*`, and `wg23_*` should not merely become `mvc_*`, `MVC_*`, or `wg_*`.
   - The replacement should say what a function does or what a value contains.
   - Being in the MVC repository already establishes project ownership.

2. **Release/version numbers do not belong in ordinary source symbols.**
   - A software version may legitimately appear in release metadata or compatibility code.
   - It should not be embedded in routine function/variable namespaces.

3. **Historical gate/stage identifiers do not belong in the eventual production vocabulary.**
   - `A1`, `B2`, `C13`, `C23T`, `D4`, etc. remain useful for mapping historical evidence during the migration.
   - Production names should eventually describe the actual responsibility.

4. **Standard technical abbreviations remain.**
   These are concise and broadly understood by Linux/network programmers:
   - `wg`
   - `ovpn`
   - `nft`
   - `nm`
   - `uuid`
   - `sha`
   - `ipv4`
   - `dns`
   - `iface`

5. **Module filenames should describe responsibilities.**
   - Final filenames should not depend on C-/D-/A-/B-style stage identifiers.
   - A new maintainer should be able to infer the module purpose from the filename.

6. **Weak local names are deliberately deferred.**
   - Local variables such as `a`, `b`, `p`, `v`, etc. will eventually need review.
   - They should not be mixed into the initial architecture/symbol rename because the volume would make review and regression isolation much harder.

7. **Historical evidence remains historical evidence.**
   - `.handoff/` development history should not be rewritten to pretend historical checkpoints used the future semantic vocabulary.
   - Current production comments may be rewritten because they should describe current production code, not preserve project archaeology.

8. **Persistent/authenticated formats are a separate compatibility problem.**
   - Bash symbols and comments can often be renamed mechanically.
   - Authenticated record magic, field names, journal formats, recovery-consumed schemas, and externally observed state strings must not be casually renamed with them.

## 3. What the current runtime actually contains

The 2.4.6 monolith manifest contains **49 ordered runtime modules**. Their order is security/runtime significant because later Bash definitions intentionally override earlier definitions.

Across those 49 modules the audit found:

- **807** Bash function definitions;
- **786** distinct function names before final Bash override resolution;
- **779** distinct `mvc24...` function names;
- **7** distinct `wg23...` function names;
- **332** distinct uppercase version-coded identifiers (`325 MVC24...` + `7 WG23...`);
- **18** intentional function override chains whose final module owner is explicitly tested;
- **773** production functions compared byte-for-byte by the structural-equivalence regression after six monolith-specific seam functions are excluded;
- **508** occurrences of historical stage/checkpoint labels in runtime-module comments, covering **54 distinct labels**.

The size of the namespace is why this should be refactored by semantic subsystem rather than with a single global search/replace.

## 4. Two orders must not be confused

### 4.1 Definition/composition order

`source/build/monolith-runtime.manifest` defines the 49-module Bash load order. This order decides which definition wins when a function is intentionally overridden later.

It is **not** the lifecycle a human should learn first.

Changing module order merely to make the file list look more logical is outside the readability refactor unless separately proven safe.

### 4.2 Runtime lifecycle order

The operational lifecycle is driven by public coordinators and composition functions. A semantic documentation model should describe that execution flow directly.

The following diagrams are the proposed human-facing view.

## 5. Semantic lifecycle maps

### 5.1 OpenVPN protected start

```text
read-only session/profile preflight
        |
        v
host guard plan + owned guard transaction
        |
        v
capture and verify stable saved OVPN source settings
        |
        v
create NM-native temporary OVPN clone
        |
        v
harden temporary OVPN profile + verify exact non-secret settings
        |
        v
publish prepared source/clone identity + settings fingerprints
        |
        v
bind guard/profile/endpoint identity
        |
        v
transition bootstrap guard to pinned OVPN transport endpoint
        |
        v
credential-policy metadata + temporary-profile persistence checks
        |
        v
publish activation intent
        |
        v
activate OVPN through NetworkManager
        |
        v
observe active NM/kernel IPv4 tunnel and routes
        |
        v
construct protected OUTPUT policy
        |
        v
verify DNS immediately before policy commit
        |
        v
atomically commit protected OUTPUT policy
        |
        v
observe protected DNS state
        |
        v
OVPN protected session active
```

The historical stage sequence implementing this is not numerically linear. The main live composition is approximately:

```text
B1/B2 -> A3(A1 -> A2, with C2 guard witnesses) -> C2 endpoint binding -> C1
      -> C8/C14 -> C7(C5+C6) -> C11 -> C13(C18 precheck/recheck) -> C16 -> protected OVPN
```

with `C3`, `C9`, and `C17` acting as composition/orchestration layers around those lower-level operations.

That is exactly why stage numbers are a poor production vocabulary: the number sequence does not itself explain execution or responsibility.

### 5.2 Combined OpenVPN + WireGuard start

```text
OpenVPN protected session active
        |
        v
assess saved WG source profile
        |
        v
construct parallel WG profile/route/firewall plan
        |
        v
publish pinned temporary WG profile
        |
        v
add physical-underlay /32 WG endpoint route
        |
        v
extend protected guard for WG transport/private prefixes
        |
        v
activate WG
        |
        v
verify OVPN default path + WG private path
        |
        v
combined protected session active
```

Historical mapping:

```text
D2 -> D3 -> D4
```

That historical sequence no longer maps cleanly to three production stages. D2 remains a shared read-only saved-WG/underlay assessment used by combined, protected-WG and split-WG preflight. D3 has become a mixed helper module: its live profile/source/prefix helpers are shared across WG modes, while its old endpoint-route planner and parallel-guard preview have no current runtime callers. D4 still owns the combined parallel-WG start/teardown sequence, but several of its profile/route/observation primitives are also reused by the standalone WG modes. Section 6.11 records the resulting split/classification model.

### 5.3 Combined disconnect / convergence

```text
combined protected session
        |
        v
install private-prefix hold routes
        |
        v
stop WG
        |
        v
restore OVPN-only protected guard
        |
        v
remove WG endpoint route and temporary profile
        |
        v
hand OVPN OUTPUT policy back to endpoint-only guard
        |
        v
stop OVPN
        |
        v
remove private-prefix hold routes
        |
        v
release owned nft guard
        |
        v
delete temporary OVPN clone
        |
        v
archive/retire session journals and close lock
        |
        v
baseline networking
```

The important current historical components are `D4`, `C19`, and `C23T`, coordinated by the public disconnect/reconciliation layer.

### 5.4 Standalone protected WireGuard

```text
read-only WG/profile preflight
        |
        v
publish session transaction
        |
        v
prepare pinned temporary WG identity + endpoint route
        |
        v
install standalone protected WG guard
        |
        v
activate WG
        |
        v
verify protected WG state
        |
        v
protected WG session
        |
        v
stop/reconcile/release owned state
        |
        v
baseline
```

The current module calls this `C23BJ Stage 2`; that development label should eventually disappear from production naming.

### 5.5 Standalone split WireGuard

```text
read-only WG/profile preflight
        |
        v
publish session transaction / acquire split ownership
        |
        v
prepare pinned temporary WG identity
        |
        v
add owned physical-underlay WG endpoint route
        |
        v
activate WG for profile-derived private prefixes only
        |
        v
ordinary Internet remains on physical underlay
        |
        v
split WG session
        |
        v
stop WG + remove owned route/profile/session state
        |
        v
baseline
```

This mode deliberately does **not** install the protected three-table host guard (later historical documentation often calls that state the `B4 guard` or `B4 quarantine`). The current production header calls it `C23BL Stage 3`.

## 6. Stage catalogue and semantic replacement candidates

This table includes both current runtime stages and historical stages that still explain names or control-flow remnants in the current source. Historical stages are marked explicitly rather than being given artificial new production identities. Candidate semantic names are deliberately provisional.

| Historical ID | Current responsibility | When used | Main module | Candidate semantic concept |
|---|---|---|---|---|
| A1 | Create one NM-native unsaved temporary OpenVPN clone under an already-attested guard; publish pre-write/name and post-write/UUID ownership hooks when the public composition overrides them | Inner mutation inside A3 profile preparation | `combined-operational-ovpn-native-clone-adapter.sh` | `ovpn_temporary_clone_creation` |
| A2 | Harden the temporary clone to the exact selected OVPN derivative and verify two fresh typed non-secret readbacks for parity/stability | Inner verification/mutation inside A3 after A1 | `combined-operational-ovpn-temporary-harden.sh` | `ovpn_temporary_profile_hardening` |
| A3 | Own the guarded OVPN profile-preparation transaction: capture/stabilize the saved source, invoke A1 then A2, fingerprint source+derivative settings, publish prepared UUID/hash identity, and destroy sensitive scratch evidence | Called by C3 while the B2 lock/guard remains held | `combined-operational-ovpn-guarded-prepare.sh` | `ovpn_profile_preparation` |
| B1 | Read-only construction/validation of the protected host-guard plan | Before owned guard installation | `combined-operational-host-guard-plan.sh` | `host_guard_plan` |
| B2 | Install, attest, reopen and close the owned protected host-guard transaction and lock | Protected lifecycle foundation | `combined-operational-host-guard-transaction.sh` | `host_guard_transaction` |
| B3 | **Historical/retired:** authenticated owned host-guard disarm/release plus runtime retirement | Former normal maintenance release path; implementation and dedicated tests were later removed | **No current implementation**; historical `combined-operational-host-guard-release.sh` | **Do not create a replacement production stage name unless a live dependency is found** |
| B4 | Historically an interactive host-guard maintenance safety/orchestration boundary: validate scope, prove no active VPN, require local confirmation, recheck mutable facts, then delegate install to B2 or release to B3 | A subset of safety/admission helpers survives in current source; older install/release/status wrappers appear dormant | `combined-operational-host-guard-acceptance.sh` | Split surviving helpers by actual purpose; do not preserve `B4` as a subsystem name |
| C1 | Change bootstrap quarantine from DHCP-only style guard to a guard that additionally permits the authenticated pinned OVPN transport endpoint | During guarded OVPN preparation; retained during OVPN stop handback | `combined-operational-c1-bootstrap-transition.sh` | `ovpn_endpoint_guard_transition` |
| C2 | Reusable read-only witnesses for the held B2 lock/guard transaction, prepared OVPN derivative shape, stable physical endpoint route, and fresh source/clone/endpoint identity | Reused inside A3/C3 and by later activation/public ownership checks; grants no mutation authority | `combined-operational-c2-identity-binding.sh` | `ovpn_preparation_witnesses` |
| C3 | Own the guarded OVPN bootstrap transaction: install/attest B2, run A3, discover and authenticate endpoint/route evidence through C2, commit C1, validate the durable C1 transition record, and support fresh-process read-only reattachment | Before OVPN activation; its authenticated transition records remain a foundation for later start/stop/reconciliation stages | `combined-operational-c3-held-lifecycle.sh` | `ovpn_bootstrap_transaction` |
| C4 | **Live role:** read-only OpenVPN connect preflight that proves source eligibility, local/root scope, no active VPN, exact recovery-tool identity, clean controller runtime, required dependencies, derivative preview, one physical underlay and root-owned NM session identity. **Retained historical role:** interactive local admission into the C3 bootstrap transaction | Public OpenVPN-only and combined preflight consume the read-only half; the interactive prepare/status surface is retained legacy/private machinery rather than the public connect authority | `combined-operational-c4-local-admission.sh` | `ovpn_connect_preflight` for the live responsibility; classify/split or remove the legacy local bootstrap-admission surface separately |
| C5 | Perform the guarded NetworkManager activation mutation for the prepared temporary OVPN profile, re-attesting bootstrap-guard/profile/route/NM-owner evidence before mutation and verifying NM reports exactly that VPN active afterward | Invoked inside C7 only after the durable activation-attempt record exists; grants no traffic, cleanup or recovery authority | `combined-operational-c5-openvpn-activation.sh` | `ovpn_nm_activation` |
| C6 | Read-only observation of the activated OVPN shape: stable NM active-VPN/IP4Config/default ownership plus stable kernel routing that keeps the pinned endpoint on the physical underlay while ordinary IPv4 selects one tun/source | Immediately after C5 inside C7; the same observation primitives are reused during fresh-process activation reattachment/reconciliation | `combined-operational-c6-active-tunnel-observation.sh` | `ovpn_active_tunnel_observation` |
| C7 | Own the durable OVPN activation transaction: authenticate bootstrap/prepared identity, publish the same-boot activation-attempt record before C5 can mutate NM, invoke C5 then C6, and support read-only fresh-process reattachment from the persisted attempt evidence | Activation ownership boundary; its record later authenticates C7-and-later incomplete-OpenVPN cleanup/reconciliation | `combined-operational-c7-sameboot-activation-reconciliation.sh` | `ovpn_activation_transaction` |
| C8 | Read-only pre-activation verification of source/clone authentication and secret-policy metadata: require NM-owned primary-password flags, constrain optional secondary-secret flags, prove source/clone metadata continuity, and revalidate prepared-profile fingerprints/NM owner/guard state without accessing secrets | After C3 bootstrap and before C14/C7; intentionally builds on C5 prepared-profile witnesses but adds credential-policy continuity rather than activation authority | `combined-operational-c8-credential-custody-preflight.sh` | `ovpn_credential_metadata_preflight` |
| C9 | Orchestrate one uninterrupted guarded start sequence: C3 bootstrap -> C8 credential-metadata verification -> C14 profile-persistence witness -> C7 durable activation transaction, keeping the original B2/C3 lock and guard evidence live throughout | Composition boundary from cold OVPN bootstrap through active NM/tunnel observation while the restrictive C1 endpoint-only guard still remains in force | `combined-operational-c9-held-activation-sequence.sh` | `ovpn_guarded_activation_sequence` |
| C11 | Construct and exactly validate the prospective protected OVPN OUTPUT policy: retain DHCP plus the authenticated pinned OVPN transport on the physical underlay, add only the authenticated tunnel/source egress allowance, and leave FORWARD/bridge/netdev/IPv6 policy unchanged | Inside C13 before any output-policy intent or nft commit; also reused by interrupted-transition reconciliation to regenerate the exact candidate digest | `combined-operational-c11-tunnel-egress-candidate.sh` | `ovpn_output_policy_plan` |
| C13 | Own the durable protected-OUTPUT transition transaction: generate/check the C11 candidate, revalidate active NM/tunnel state, invoke C18 before intent, publish an immutable intent binding C1+C7+candidate+tunnel/NM identity, invoke C18 again after intent, perform the single atomic nft commit, verify exact poststate/foreign-policy preservation, and publish non-authoritative failure diagnostics | Transaction boundary from active OVPN behind C1 endpoint-only guard to the tunnel-output policy; its intent later authenticates C15/C16/C19 and public incomplete-start reconciliation | `combined-operational-c13-journalled-output-commit.sh` | `ovpn_output_transition_transaction` |
| C14 | Read-only NetworkManager persistence/custody witness: prove the saved source has `Settings.Connection.Flags == 0` while the prepared derivative is UNSAVED, not NM-generated, and uses only the permitted UNSAVED/VOLATILE flag bits | After C8 and before C7; orthogonal to credential metadata because it verifies saved-vs-temporary profile persistence state, not password policy or availability | `combined-operational-c14-nm-native-custody.sh` | `ovpn_profile_persistence_witness` |
| C15 | Read-only authenticated state classifier/reattachment witness for an interrupted C13 transition: reload the bound C13 intent, regenerate and hash-check the exact C11 candidate, revalidate NM/profile/route/foreign-policy evidence, and classify exactly one observed firewall outcome as still-C1 or committed-C11 without mutating either state | Recovery and fresh-process reattachment after C13 intent exists; helper functions are also reused by public early reconciliation, disconnect and finalization to authenticate the same transition evidence | `combined-operational-c15-output-reattachment.sh` | `ovpn_output_transition_state_witness` |
| C16 | Read-only protected-DNS observation after a proven C13 commit: bind fixed host resolver/NSS evidence to the authenticated tunnel source, verify two stable DNS captures around exact C11 nft poststate plus stable NM/route evidence, and grant no DNS-change or traffic authority. Its fixed-path DNS capture primitive is also reused by C18 before commit | Post-C13 observation inside C17 and during authenticated re-observation paths; complements C18 by checking DNS again after the OUTPUT transition rather than authorising it | `combined-operational-c16-protected-dns-acceptance.sh` | `ovpn_protected_dns_observation` |
| C17 | One-shot protected-OVPN start orchestration: run C9 through active OVPN behind C1, run the durable C13 OUTPUT transition (with C18 precommit witnesses), then require C16 post-transition DNS observation while the same B2 lock/session context remains valid | Internal composition boundary used by the production OVPN composition start path. It publishes no independent durable ownership record; C3/C7/C13 remain the durable transaction anchors beneath it | `combined-operational-c17-held-openvpn-vertical.sh` | `ovpn_protected_start_sequence` |
| C18 | Read-only precommit stability witness for the C13 OUTPUT transition: capture stable NM active-connection, kernel route and host-DNS/NSS evidence while C1 still blocks ordinary OUTPUT, then after C13 seals intent require the same evidence plus guard/lock/intent continuity immediately before commit | Called only by C13, once before intent and once after intent; grants no mutation or traffic authority | `combined-operational-c18-precommit-dns-gate.sh` | `ovpn_output_precommit_witness` |
| C19 | Own the durable OVPN stop/handback transaction: construct the exact C11 -> C1 OUTPUT handback, publish immutable stop intent before the nft mutation, verify exact C1, issue NetworkManager disconnect at most once, and classify success only from observed no-VPN + C1 poststate. A separate truthful already-absent intent supports published sessions where OpenVPN disappeared independently | Stop boundary only: C1 deliberately remains installed and the temporary clone/journals remain owned for C23T; C19 grants no guard release or final cleanup authority | `combined-operational-c19-protected-openvpn-stop.sh` | `ovpn_stop_transaction` |
| C23T | Own final session convergence after C19: reconstruct authenticated C3/C7/C13/C19 ownership, prove no VPN + exact C1 + post-session safety, publish/execute one-shot owned-guard release, publish/execute one-shot temporary-clone deletion, publish an archive plan, move all live journals into the same-boot completed archive, close the original lock, and resume interrupted finalization without blind mutation retry | Finalization boundary from stopped OVPN with C1 retained to baseline networking + archived same-boot evidence; once the archive plan exists, continuation is filesystem-only | `combined-operational-c23t-session-finalize.sh` | `session_finalization` |
| D2 | Read-only assessment of one saved WG profile plus its currently reachable IPv4 endpoint candidates and physical-underlay provenance: validate constrained keyfile shape, resolve endpoint candidates, require all candidates to use one underlay/source/gateway, and ensure AllowedIPs cannot capture the endpoint transport, underlay source or gateway | Shared preflight input for combined, standalone protected-WG and standalone split-WG modes; grants no mutation authority and its clean-host endpoint answers are diagnostic rather than live-session authority | `combined-operational-d2-wireguard-semantic-readonly.sh` | `wg_saved_profile_assessment` |
| D3 | **Mixed helper surface, not one current stage:** live common helpers validate the WG IPv4 source/private prefixes and build the pinned temporary profile; combined-specific guard-parameter/preview code remains in the same file, while the old endpoint-route planner and D3 parallel-guard writer have no current runtime callers | Shared by combined/standalone WG preflight, D4 and public reconciliation. Split live common profile semantics from dormant/combined-specific planning before choosing a module name | `combined-operational-d3-wireguard-parallel-plan.sh` | **Do not preserve `wg_parallel_plan` as the module concept; split/classify first** |
| D4 | **Primary combined-mode role:** own the live parallel WG start/teardown around protected OVPN: protected-DNS endpoint re-resolution, durable WG intent, temporary profile publication, owned endpoint route, parallel guard, WG activation/observation, private hold routes, C11 guard restoration and residue removal. **Shared role:** several profile/route/hash/observation primitives are reused by standalone protected/split WG modes | Combined lifecycle owner, plus a mixed set of common WG runtime primitives; public connect/disconnect intentionally override its authority callbacks | `combined-operational-d4-wireguard-parallel-live.sh` | `wg_parallel_session_lifecycle` for the combined owner; extract/name shared WG runtime primitives separately |

### 6.1 Missing numbers are not documentation gaps

The current production source does not contain one active implementation for every integer between these labels. For example, there is no C10 or C12 module in the release manifest. The future semantic model should not preserve artificial gaps or numbering simply to mirror historical development.

### 6.2 A1/A2/A3 clarification

The current source and historical integration evidence make the A-family relationship clearer than the original R1 table suggested. These are **live production preparation components**, not dormant release experiments. Their current headers still contain old statements such as “not wired”, “unreachable”, or “no public controller integration”; those statements describe an earlier development state and now contradict the production composition.

The semantic relationship is:

```text
A3  guarded OVPN profile preparation / evidence owner
 |
 +-- verify stable saved OVPN source settings and NM identity
 |
 +-- A1: create exactly one guarded temporary NM-native clone
 |       +-- optional public pre-write ownership intent
 |       `-- optional public source/name/UUID identity binding
 |
 +-- build the expected selected derivative
 |
 +-- A2: harden the temporary clone
 |       +-- select one remote and disable remote-random
 |       +-- bind the intended tun device and DNS priorities
 |       `-- independently read back and verify exact non-secret settings twice
 |
 +-- fingerprint source and hardened derivative settings
 +-- publish prepared source UUID, clone UUID and both fingerprints
 `-- destroy private typed-settings scratch evidence
```

A1 and A2 are therefore best understood as **inner primitives of A3**, not as three equivalent top-level lifecycle stages. C3 owns the surrounding B2-held preparation transaction. A3 repeatedly reuses C2's guard witness while it works; after A3 succeeds, C3 uses C2 again to re-read and bind the prepared source/clone, selected endpoint and physical route before performing the C1 firewall transition.

A1 also has an important crash-ownership role that is easy to miss from the filename alone. Its default pre-clone and post-clone hooks are no-ops, but the public composition overrides them so a unique clone name is durably journalled before the first NetworkManager clone write and the returned clone UUID is durably bound before A2 renames/hardens the clone. Historical C23BF Stage 7 records that this boundary was introduced specifically so pre-C7 failures could be reconciled without guessing clone ownership.

A2 does **not** authenticate credentials or create activation authority. Its responsibility is narrower: make one temporary NetworkManager modification and prove the resulting non-secret typed settings match the expected derivative twice, allowing only validated runtime timestamp variation. A3 similarly grants no activation/recovery/guard-release authority; its successful product is immutable prepared-profile identity evidence for later C2/C5/C7 checks.

Provisional naming direction:

| Current symbol / module concept | Semantic responsibility | Candidate direction |
|---|---|---|
| `A1` | Guarded creation of one temporary NM-native OVPN clone | `ovpn_temporary_clone_creation` |
| `mvc24ga_clone_temporary_once` | Perform that one-shot clone mutation | `ovpn_temporary_clone_create_once` |
| `mvc24ga_preclone_intent_hook` | Persist ownership intent before the NM write | `ovpn_clone_prewrite_intent_hook` |
| `mvc24ga_postclone_identity_hook` | Bind source/name/UUID after NM returns identity | `ovpn_clone_identity_binding_hook` |
| `A2` | Harden and independently verify the temporary OVPN profile | `ovpn_temporary_profile_hardening` |
| `mvc24ga2_harden_once` | Perform the one-shot hardening/readback contract | `ovpn_temporary_profile_harden_once` |
| `A3` | Compose guarded source capture, clone creation, hardening and identity publication | `ovpn_profile_preparation` |
| `mvc24ga3_prepare_once` | Execute the complete one-shot preparation | `ovpn_profile_prepare_once` |
| `mvc24ga3_capture_source` | Capture typed settings for the saved source profile | `ovpn_source_profile_capture` |
| `mvc24ga3_capture_clone` | Capture typed settings for the unsaved temporary profile | `ovpn_temporary_profile_capture` |
| `mvc24ga3_source_witness` | Re-read and prove the saved source remained identical during preparation | `ovpn_source_profile_stability_witness` |

These names remain discussion candidates. In particular, no uppercase global/state rename is proposed yet; those remain in the later globals phase.

If the current `combined-operational-` filename prefix is retained, the module suffixes could eventually simplify to `ovpn-temporary-clone.sh`, `ovpn-temporary-profile-harden.sh`, and `ovpn-profile-prepare.sh`. That is a later filename decision, not part of this documentation checkpoint.

### 6.3 C2/C3 clarification

The current source shows that the original C2/C3 labels hide two quite different kinds of responsibility. C2 is primarily a **stateless/read-only witness library**; C3 is the **stateful guarded bootstrap transaction and durable transition-record owner**. Treating them as peer numbered gates obscures this difference.

#### C2: preparation and endpoint witnesses

C2 does not perform a lifecycle transition of its own. Its helpers independently re-prove facts that other stages are about to rely on:

```text
held B2 controller lock
        +
attested B2 guard/runtime
        +
prepared derivative has the exact expected non-secret shape
        +
stable physical route to selected OVPN endpoint
        +
fresh source + clone readbacks still match A3 fingerprints
        +
selected remote/port/protocol still matches the prepared derivative
        |
        v
read-only preparation / endpoint witness
```

The important semantic boundary is that C2 **verifies propositions but grants no authority**. Caller arguments are not trusted as endpoint authority; the endpoint is reconstructed from fresh NetworkManager settings and checked against A3's fingerprints, the physical route is observed twice, and the B2 lock/guard is re-attested. The same witness primitives are reused by A3/C3 and later public ownership/activation code, which is another reason not to model C2 as one linear stage.

This makes the current `identity-binding` filename too narrow. A better module-level concept is `ovpn-preparation-witnesses`, while individual functions should be named for the invariant they witness rather than retain a common C2 prefix. Provisional directions:

| Current symbol | Actual responsibility | Candidate direction |
|---|---|---|
| `mvc24gc2_lock_held` | Prove the supplied FD is the B2 controller lock and that a separately opened description contends | `host_guard_lock_held` |
| `mvc24gc2_guard_witness` | Re-attest B2 root/runtime/lock/guard state | `host_guard_transaction_witness` |
| `mvc24gc2_derivative_format` | Validate the hardened temporary OVPN derivative shape and normalized transport | `ovpn_prepared_profile_shape_valid` |
| `mvc24gc2_route_snapshot_matches` | Validate one route-get snapshot against endpoint/interface/source identity | `ovpn_endpoint_route_snapshot_matches` |
| `mvc24gc2_route_witness` | Require two stable route observations matching the expected endpoint path | `ovpn_endpoint_route_witness` |
| `mvc24gc2_endpoint_witness` | Re-read source/clone settings, re-check fingerprints/candidate transport, route and guard | `ovpn_prepared_endpoint_witness` |

These names remain discussion candidates; no symbol change is authorized by this inventory.

#### C3: guarded OVPN bootstrap transaction

C3 is broader and more stateful than the existing `held-lifecycle` name suggests. Its one-shot mutation path performs the complete pre-activation bootstrap:

```text
strict admission witness
        |
        v
B2 host-guard install + attestation
        |
        v
A3 prepared OVPN profile
        |
        v
discover selected endpoint + physical source route
        |
        v
C2 fresh endpoint/profile/route/guard witness
        |
        v
C1 endpoint-allowing guard transition
        |
        v
independent live post-C1 witness
        |
        v
authenticated pinned-bootstrap state, still with no VPN authority
```

C3 then continues to matter after that one-shot path. It parses and authenticates the persisted C1 transition attempt/batch, re-binds interface/source/remote/port/protocol from the authenticated record, verifies live post-C1 nft/topology state, and can reattach read-only from a fresh process to either an original B2 deny-all transaction or a complete C1 transaction. Later activation, protected-output, disconnect and reconciliation stages repeatedly consume `mvc24gc3_transition_records_valid`; therefore the durable transition-record role is part of C3's real production responsibility, not merely historical scaffolding.

The clearer module-level concept is therefore **`ovpn_bootstrap_transaction`**, not `guarded_ovpn_preparation` (which overlaps A3) and not `held_lifecycle` (which says nothing about the endpoint bootstrap or authenticated record). Provisional function directions:

| Current symbol | Actual responsibility | Candidate direction |
|---|---|---|
| `mvc24gc3_execute_once` | Perform the B2 -> A3 -> C1 guarded bootstrap once | `ovpn_bootstrap_execute_once` |
| `mvc24gc3_discover_candidate` | Derive and validate selected endpoint/source-route proposition before C2 attestation | `ovpn_bootstrap_discover_endpoint` |
| `mvc24gc3_transition_payload_valid` | Parse/authenticate the persisted C1 transition attempt and exact nft batch | `ovpn_bootstrap_record_payload_valid` |
| `mvc24gc3_transition_records_valid` | Authenticate the complete live B2+C1 transition record while the correct lock is held | `ovpn_bootstrap_records_valid` |
| `mvc24gc3_post_c1_witness` | Re-prove exact live C1 firewall + protected baseline topology/foreign-policy preservation | `ovpn_endpoint_guard_live_witness` |
| `mvc24gc3_reconcile_readonly` | Fresh-process read-only classification/reattachment of B2 or complete C1 state | `ovpn_bootstrap_reattach_readonly` |

C3's production header is materially stale. It still says the module is not sourced by any production driver and that its admission witness is an unconditional denial. In the current composition, C4 and the operational OpenVPN composition deliberately override `mvc24gc3_admission_witness`, C9 invokes `mvc24gc3_execute_once`, and many later stages consume its authenticated transition records. The future comment-only cleanup should describe the default-deny hook plus its intentional production overrides instead of claiming the module is unreachable.


### 6.4 Historical B3/B4 clarification

Historical `.handoff` evidence resolves the original relationship more precisely:

```text
B4 maintenance install
  -> validate local/root scope
  -> prove no active or ambiguous VPN/WG/tun state
  -> require explicit local confirmation
  -> recheck underlay and VPN state
  -> delegate mutation to B2 host-guard installation

B4 maintenance release
  -> prove no active or ambiguous VPN/WG/tun state
  -> require explicit local confirmation
  -> reopen/reattach the B2 transaction
  -> issue a one-use disarm witness
  -> delegate owned release/runtime retirement to B3
```

B3 therefore was a real historical **owned release/retirement stage**, not another firewall shape. Its historical module was `combined-operational-host-guard-release.sh`; historical audits reference dedicated B3 release tests, but those files and the module itself are no longer present in the retained tree. Current production contains no `mvc24gb3_*` implementation. B3 should therefore be documented as **retired historical architecture**, not assigned a new production stage name.

B4 originally meant the **interactive maintenance safety/orchestration boundary** around B2/B3. It deliberately granted no OpenVPN clone, activation, recovery or policy-transition authority. It guarded maintenance with safe-scope checks, conservative no-active-VPN observation, explicit local confirmation and rechecks immediately before mutation.

Later operational documentation also uses **`B4 guard` / `B4 quarantine`** as shorthand for the resulting three-table fail-closed nftables state:

```text
inet    *_preclone_quarantine
bridge  *_preclone_bridge
netdev  *_preclone_underlay
```

That shorthand is historically understandable but architecturally ambiguous: B2 installed/attested the owned firewall transaction, while B4 originally controlled whether interactive maintenance was safe to invoke. Future semantic production names should distinguish the **protected firewall state** from any **maintenance/admission checks** instead of carrying `B4` forward.

The current B4 module still contains a call to the removed `mvc24gb3_release_once` in an apparently dormant maintenance path. That is now a **legacy/dead-code classification item**, not evidence that B3 must be recreated. R1 makes no runtime change.

Historical evidence used for this clarification includes the retained Stage-8 recovery runbook and B4 maintenance/recovery tests under `.handoff/development-history/`. Emergency rollback is intentionally separate from normal B3/B4 release authority: it removes only the owned protected-firewall tables, preserves unrelated nftables state, and deliberately retains lifecycle journals/evidence.


### 6.5 C4 clarification — live connect preflight versus historical local bootstrap admission

C4 accumulated two responsibilities at different points in MVC development. They should no longer be treated as one semantic stage.

The live public path is a **read-only OpenVPN connect preflight**:

```text
saved OVPN source UUID
        +
local/root execution scope
        +
no active or ambiguous VPN state
        +
exact installed emergency-rollback identity
        +
no existing controller runtime
        +
complete connect-time dependency inventory
        +
read-only derivative/source eligibility preview
        +
exactly one physical underlay
        +
root-owned NetworkManager session identity
        |
        v
OVPN connect-preflight evidence
  underlay + NM owner + ready stage
```

That path is consumed by both public OpenVPN-only and combined-mode preflight. It deliberately stops before B2 installation, A3 mutation, C1 transition or VPN activation. In other words, it answers **“is this host/source currently eligible to begin the protected OpenVPN transaction?”**, not **“may this function activate a VPN?”**

The older C4 private path is different:

```text
read-only C4 preflight
        |
local TTY confirmation
        |
recheck scope / no-VPN / recovery / underlay / NM owner
        |
one-use override of C3 admission witness
        |
C3 B2 -> A3 -> C1 bootstrap
```

That was an operator-reviewed host bootstrap surface from before the public controller became authoritative. Its confirmation text explicitly says no VPN will be activated and ordinary Internet will remain blocked under the guard. The retained functions are therefore better understood as **historical local bootstrap admission**, not as the meaning of current public C4 preflight.

Caller evidence also supports the split. The retained generated runtime has external public callers for `mvc24gc4_preflight`, while `mvc24gc4_prepare_once`, `mvc24gc4_status_readonly` and `mvc24gc4_confirm` have no external call sites there. `mvc24gc4_reset` remains live because the public process initializer resets C4 state. Monolith-specific overrides also replace the recovery/source-preview implementation while preserving the same preflight contract, so those seam functions are part of the live preflight architecture rather than evidence for a separate C4 stage.

The current 2.4.6 handoff confirms the same architectural role: public source admission uses C4, and the 2.4.6 transport work changed C4/public admission only to keep pre-mutation eligibility aligned with the firewall transport capabilities.

Provisional naming direction:

| Current symbol | Actual responsibility | Candidate direction |
|---|---|---|
| `mvc24gc4_reset` | Reset process-local preflight/admission evidence | `ovpn_preflight_reset` (after legacy state separation) |
| `mvc24gc4_recovery_installed` | Prove the installed emergency rollback artifact has the expected trusted identity | `emergency_rollback_identity_valid` |
| `mvc24gc4_dependencies` | Verify the complete connect-time command inventory before mutation | `connect_dependencies_available` |
| `mvc24gc4_source_preview` | Read-only early proof that the saved OVPN source can produce an acceptable derivative | `ovpn_source_derivative_preview_valid` |
| `mvc24gc4_preflight` | Perform the live read-only OpenVPN connect eligibility transaction | `ovpn_connect_preflight` |
| `mvc24gc4_confirm` | Historical local TTY confirmation before guarded bootstrap | `ovpn_bootstrap_local_confirm` **only if retained** |
| C4 override of `mvc24gc3_admission_witness` | Historical one-use admission into C3 after local confirmation/rechecks | `ovpn_bootstrap_local_admission_witness` **only if retained** |
| `mvc24gc4_prepare_once` | Historical interactive C3 bootstrap wrapper | `ovpn_bootstrap_local_prepare_once` **only if retained** |
| `mvc24gc4_status_readonly` | Historical local wrapper around C3 read-only reattachment | Prefer direct semantic C3 status/reattachment API if any caller still needs it |
| `mvc24gc4_authorize_*` | Historical deny-only declarations | Do not rename mechanically; classify/remove with the legacy surface if uncalled |

The module-level recommendation is therefore a **split or retirement decision**, not a direct filename substitution. The live half naturally belongs under `ovpn-connect-preflight.sh`. The private local bootstrap half should receive its own name only if a current-source caller/audit proves it is still intentionally supported. Before any deletion, the exact `dev/v2.4.7` tree must be scanned again because R1 is an inventory, not a dead-code-removal authorization.

### 6.6 C5/C6/C7 clarification — activation primitive, observation, and transaction owner

The retained generated runtime and later public-integration evidence make the C5/C6/C7 relationship much clearer than their historical gate labels.

The key architectural point is that **C7 owns the activation transaction**. C5 does not own the transaction merely because it performs the `nmcli connection up` mutation, and C6 does not grant activation or traffic authority merely because it observes the resulting tunnel shape.

```text
authenticated C3 bootstrap + prepared profile
        |
        v
C7 publish durable activation-attempt record
        |
        v
C5 guarded NetworkManager activation
        |
        +-- re-attest C1/bootstrap guard
        +-- re-read prepared source/clone identity and fingerprints
        +-- re-check endpoint route and NM owner
        +-- issue one noninteractive `nmcli connection up`
        `-- verify exactly the prepared VPN is active in NM
        |
        v
C6 read-only active-tunnel observation
        |
        +-- stable NM ActiveConnection / IP4Config / default ownership
        +-- pinned OVPN endpoint still routes over the physical underlay
        +-- two unrelated public IPv4 lookups select the same tun/source
        `-- repeat observations and require stable identical results
        |
        v
C7 activation transaction observed active
```

#### C5: guarded NetworkManager activation primitive

C5 owns the **host mutation and immediate NetworkManager-level postcondition**, not durable activation ownership. Before the mutation it re-proves the C3/C1 bootstrap state, prepared-profile identity/fingerprints, endpoint route, root-owned NetworkManager session and exact bootstrap guard. It then performs one noninteractive `nmcli connection up` for the prepared temporary profile and verifies that NetworkManager reports exactly that VPN active.

Its own comments correctly preserve an important limitation that should survive the readability refactor: an NM activation success or active-VPN observation is **not** proof of usable traffic, remote peer authenticity, correct DNS, protected OUTPUT/FORWARD policy, or safe teardown. C5 therefore remains a narrow mutation primitive.

Provisional naming direction:

| Current symbol | Actual responsibility | Candidate direction |
|---|---|---|
| `mvc24gc5_admission_witness` | Transaction-supplied permission to enter the guarded NM activation primitive | `ovpn_nm_activation_admission_witness` |
| `mvc24gc5_nm_owned_credential_metadata` | Validate the prepared profile's non-secret NM credential-custody metadata constraints | `ovpn_nm_credential_metadata_valid` |
| `mvc24gc5_prepared_profile_witness` | Re-read source/clone and prove the prepared profile identity/fingerprints still hold | `ovpn_prepared_profile_witness` |
| `mvc24gc5_guard_witness` | Re-prove the live C1/bootstrap guard and foreign-policy preservation | `ovpn_bootstrap_guard_witness` |
| `mvc24gc5_active_snapshot` | Observe the exact prepared clone as the sole active NM VPN | `ovpn_nm_active_snapshot` |
| `mvc24gc5_active_witness` | Require two identical exact-NM active observations | `ovpn_nm_active_witness` |
| `mvc24gc5_nm_activate_noninteractive` | Issue the one noninteractive NM activation command | `ovpn_nm_activate_noninteractive` |
| `mvc24gc5_activate_once` | Execute the guarded one-shot NM activation primitive | `ovpn_nm_activate_once` |

The module-level concept is therefore **`ovpn_nm_activation`**, not the broader `ovpn_activation_transaction`.

#### C6: active OVPN tunnel observation

C6 is a **read-only observation layer**. It does not activate, modify routes, perform DNS queries, send traffic, or grant traffic authority. It combines NetworkManager and kernel route/link evidence to prove a bounded post-activation shape:

- the known temporary OVPN clone is the active NM VPN;
- its active connection owns an IPv4 configuration and NM's default flag;
- the pinned OVPN endpoint still resolves to the original physical underlay/source;
- two unrelated numeric IPv4 destinations resolve through the same non-underlay `tun*` device/source;
- the tunnel interface exists, is UP and owns the observed IPv4 source;
- independent observations are repeated and must be identical.

That is more precise than the earlier candidate `active_route_observation`: the responsibility is the **active tunnel shape**, with routing as one part of the proof.

Provisional naming direction:

| Current symbol | Actual responsibility | Candidate direction |
|---|---|---|
| `mvc24gc6_valid_tunnel_ifname` | Validate the kernel tunnel-interface naming boundary | `ovpn_tunnel_ifname_valid` |
| `mvc24gc6_nm_ipv4_snapshot` | Observe exact NM active connection, settings, IP4Config and default ownership | `ovpn_nm_ipv4_snapshot` |
| `mvc24gc6_route_get` | Parse one strict numeric IPv4 route-get observation | `ipv4_route_get_snapshot` |
| `mvc24gc6_kernel_ipv4_snapshot` | Prove endpoint-underlay plus ordinary-tunnel kernel route shape | `ovpn_kernel_route_snapshot` |
| `mvc24gc6_observe_active_once` | Perform the complete repeated active-tunnel observation | `ovpn_active_tunnel_observe_once` |

The existing semantic filename tail is already strong; removing the historical `c6` yields the natural module candidate **`ovpn-active-tunnel-observation.sh`**.

#### C7: durable OVPN activation transaction and ownership record

C7 is the architecture boundary that makes the activation mutation recoverable without guessing. Before C5 is allowed to call NetworkManager, C7 publishes a root-owned same-boot attempt record under the fixed activation runtime. That record binds the current boot/namespaces, authenticated C1 transition, prepared source UUID, temporary clone UUID, source/clone fingerprints and NetworkManager owner.

Only after that durable record exists does C7 invoke C5 and then C6. This sequencing means an ambiguous or lost `nmcli` reply is not an ownership ambiguity: later code can authenticate which exact clone was intended and re-observe authoritative host state.

C7 also owns the original fresh-process **read-only reattachment** path: reopen the controller transaction, authenticate the C3 transition and C7 attempt record, reconstruct the prepared-profile comparison state, and re-run C5/C6 witnesses without repeating activation.

Later public reconciliation makes the C7 record even more important than the historical `sameboot-activation-reconciliation` name suggests. C23BE uses a valid C7 activation journal as the ownership boundary for C7-and-later incomplete OpenVPN cleanup; failures before durable C7 ownership remain a separate pre-C7 reconciliation class. C7 is therefore best understood as the **activation transaction/ownership record**, with read-only reattachment as one capability of that transaction.

Provisional naming direction:

| Current symbol | Actual responsibility | Candidate direction |
|---|---|---|
| `mvc24gc7_runtime` | Fixed same-boot activation transaction root | `ovpn_activation_runtime` |
| `mvc24gc7_read_intent` | Parse/authenticate the immutable activation-attempt record | `ovpn_activation_attempt_record_read` |
| `mvc24gc7_publish_intent` | Publish the durable activation-attempt record before NM mutation | `ovpn_activation_attempt_publish` |
| `mvc24gc7_attempt_once` | Own one activation transaction: journal -> C5 -> C6 | `ovpn_activation_transaction_once` |
| `mvc24gc7_reconcile_readonly` | Fresh-process read-only reattachment/re-observation from authenticated C7 evidence | `ovpn_activation_reattach_readonly` |
| `mvc24gc7_admission_witness` | Higher-level admission callback permitting the transaction | `ovpn_activation_admission_witness` |

This resolves the earlier R1 ambiguity: the preferred module-level name is **`ovpn-activation-transaction.sh`**, not `ovpn-activation-reconciliation.sh`.

The production headers of all three modules are materially stale. They still describe C5 as offline-only, C6 as unused by host/public code, and C7 as unreachable from production. The live composition intentionally overrides the C5/C7 admission hooks, C9 invokes the C7 transaction, and later public incomplete-start reconciliation authenticates C7 evidence. A future comments-only cleanup should correct those reachability claims while retaining each module's intentionally narrow authority boundary.


### 6.7 C8/C14/C9 clarification — credential metadata, profile persistence, and guarded activation sequence

C8 and C14 sit next to each other in C9, but they prove **different properties**. They should not be collapsed into one generic “custody” stage.

```text
C9 guarded OVPN activation sequence
 |
 +-- C3: establish authenticated bootstrap/profile/endpoint state under C1
 |
 +-- C8: credential-policy metadata preflight
 |       +-- re-read source + prepared clone through typed GetSettings
 |       +-- require stable source/clone snapshots and A3 fingerprints
 |       +-- require supported password/password-tls authentication metadata
 |       +-- require NetworkManager-owned primary password policy
 |       +-- constrain optional cert/proxy/challenge-response flags
 |       `-- require source/clone secret-policy metadata continuity
 |
 +-- C14: NetworkManager profile-persistence witness
 |       +-- re-read Settings.Connection Flags twice
 |       +-- saved source must have Flags == 0
 |       +-- derivative must carry UNSAVED
 |       +-- derivative must not be NM_GENERATED
 |       `-- only permitted UNSAVED/VOLATILE flag bits may remain
 |
 `-- C7: publish durable activation intent -> C5 activate -> C6 observe
```

#### C8: credential metadata preflight, not credential delivery proof

C8 is narrower and more precise than the historical “credential custody” label suggests. It never retrieves credentials. It uses typed `GetSettings` snapshots, which exclude secret values, and evaluates the **metadata describing how NetworkManager is expected to obtain/store authentication material**.

Its positive result means:

- source and prepared clone still match their authenticated A3 fingerprints;
- both use a supported password-based OpenVPN authentication type;
- the primary password metadata says NetworkManager owns the credential (`password-flags == 0`);
- optional certificate/proxy/challenge-response flags stay inside the explicitly accepted policy;
- source and clone expose the same authentication/secret-policy flags;
- NM owner, B2 lock, C1 guard, C3 records and prepared-profile evidence remain stable around the observations.

It explicitly does **not** prove that a password is actually available, that the OpenVPN plugin will receive it, that authentication will succeed, or that an unrelated secret agent cannot prompt.

C8 intentionally overlaps with `mvc24gc5_prepared_profile_witness` on identity/fingerprint revalidation. That is defence in depth around a sensitive activation boundary, not duplicate subsystem ownership: C5's witness proves the prepared profile still has the expected identity/settings, while C8 adds the source/clone **credential-policy continuity** check.

Provisional naming direction:

| Current symbol | Actual responsibility | Candidate direction |
|---|---|---|
| `mvc24gc8_reset` | Reset process-local credential-metadata preflight evidence | `ovpn_credential_metadata_reset` |
| `mvc24gc8_metadata_policy` | Validate supported OpenVPN authentication type and non-secret NM secret-policy flags | `ovpn_credential_metadata_policy_valid` |
| `mvc24gc8_same_flags` | Require source and clone to expose the same relevant authentication/secret-policy metadata | `ovpn_credential_metadata_matches` |
| `mvc24gc8_preflight_locked` | Perform the full read-only credential-metadata preflight under the held bootstrap transaction | `ovpn_credential_metadata_preflight_locked` |

The preferred module concept is therefore **`ovpn_credential_metadata_preflight`**, avoiding the implication that C8 proves actual credential custody or delivery.

#### C14: saved-versus-temporary profile persistence witness

C14 is orthogonal to C8. It queries NetworkManager's typed `Settings.Connection.Flags`, not the OpenVPN password-policy metadata. Its job is to prove the **persistence status of the two NetworkManager profiles**:

- the original source remains a normal saved profile (`Flags == 0`);
- the derivative is reported UNSAVED;
- the derivative is not NetworkManager-generated;
- no unexpected connection-flag bits are present;
- repeated source/clone observations are stable and refer to distinct NM settings objects.

The source comment correctly notes an important limitation: the UNSAVED bit alone does not prove there is no backing file, so C14 relies on the independently authenticated A1 `nmcli connection clone --temporary` creation contract. C14 also says nothing about whether a password is available or whether prompting is possible.

Provisional naming direction:

| Current symbol | Actual responsibility | Candidate direction |
|---|---|---|
| `mvc24gc14_reset` | Reset process-local profile-persistence witness state | `ovpn_profile_persistence_reset` |
| `mvc24gc14_connection_flags` | Read one NM settings object's typed connection-persistence flags | `nm_connection_persistence_flags` |
| `mvc24gc14_witness_locked` | Prove saved source + unsaved temporary derivative persistence state under the held transaction | `ovpn_profile_persistence_witness_locked` |

The preferred module concept is **`ovpn_profile_persistence_witness`**. This is more precise than `temporary_clone_custody` and keeps the term “credential” out of a check that never evaluates credential policy.

#### C9: guarded bootstrap-to-activation composition

C9 is not another activation transaction competing with C7. **C7 remains the durable activation transaction owner.** C9 is the broader orchestration layer that starts from an unmodified/cold guarded OVPN state, invokes C3, performs the C8 and C14 pre-activation witnesses, and then invokes C7 while preserving one uninterrupted root transaction context.

Its endpoint is deliberately narrower than “protected OpenVPN”: success means NetworkManager and the IPv4 tunnel shape have been observed active while the C1 endpoint-only guard is still in force. C13/C16/C17 later transition that active tunnel into the protected application-traffic state.

The current `held-activation-sequence` name captures part of this but hides the bootstrap and guard boundary. The preferred semantic concept is **`ovpn_guarded_activation_sequence`**:

```text
cold guarded start
   -> C3 bootstrap transaction
   -> C8 credential metadata
   -> C14 profile persistence
   -> C7 activation transaction
   -> active OVPN observed behind C1 endpoint-only guard
```

Provisional naming direction:

| Current symbol | Actual responsibility | Candidate direction |
|---|---|---|
| `mvc24gc9_reset` | Reset process-local guarded-activation sequence state | `ovpn_guarded_activation_reset` |
| `mvc24gc9_admission_witness` | Higher-level composition callback admitting this sequence | `ovpn_guarded_activation_admission_witness` |
| `mvc24gc9_execute_once` | Run C3 -> C8 -> C14 -> C7 once under the held guard transaction | `ovpn_guarded_activation_once` |
| `mvc24gc9_authorize_*` | Historical/default deny declarations around broader authority | Do not rename mechanically; retain only where they still document a real denied capability |

The production headers of C8, C14 and C9 also retain obsolete reachability language. C8 says not to source it from public/real-host entry points, C14 presents itself only as a private witness, and C9 says it is not imported by a host/public entry point. In the released composition C17 calls C9, C9 directly calls C8/C14/C7, the OpenVPN composition intentionally overrides C9/C7/C5 admission hooks, and the public connect layer enables that composition for an explicit authenticated connect. A future comments-only pass should describe those current call relationships while preserving the modules' valid no-secret/no-prompt/no-traffic authority limitations.

### 6.8 C11/C18/C13 clarification — policy plan, precommit stability witness, and durable OUTPUT-transition transaction

The v2.4.6 source makes the ownership boundary explicit: **C13 owns the protected OUTPUT transition transaction.** C11 and C18 are subordinate components invoked by C13 rather than peer transactions.

```text
active OVPN observed behind restrictive C1 endpoint-only guard
 |
 +-- C11: construct + validate prospective protected OUTPUT policy
 |       +-- retain loopback + DHCP
 |       +-- retain exact authenticated OVPN endpoint/protocol exception
 |       +-- add only the authenticated tun/source OUTPUT allowance
 |       `-- leave FORWARD, bridge, netdev and IPv6 policy unchanged
 |
 `-- C13 durable OUTPUT transition transaction
         +-- nft --check exact C11 candidate
         +-- revalidate C1/C7/NM/tunnel evidence
         +-- C18 initial NM/route/DNS stability witness under C1
         +-- publish immutable transition intent
         +-- bind candidate digest to that intent
         +-- C18 post-intent stability recheck
         +-- one atomic nft commit
         +-- observe exact post-commit C11 policy twice
         +-- prove foreign nft policy unchanged
         `-- on failure, publish best-effort non-authoritative diagnostics
```

#### C11: prospective OUTPUT policy plan, not a commit stage

C11 never writes nftables state. It validates the tunnel/underlay/source/endpoint tuple, renders the prospective nft batch, and can verify the exact intended post-commit kernel shape. In v2.4.6 the pinned OpenVPN endpoint exception carries the authenticated transport identity (`tcp` or `udp`) rather than assuming TCP, while the tunnel allowance remains narrowly bound to the observed tunnel interface and source address.

`mvc24gc11_candidate_after_c9` also re-observes the active NetworkManager/tunnel route evidence before producing the candidate. That makes C11 more than a string renderer, but still strictly a **plan/prospective-state** component: it has no commit authority.

Provisional naming direction:

| Current symbol | Actual responsibility | Candidate direction |
|---|---|---|
| `mvc24gc11_reset` | Reset process-local prospective OUTPUT-policy evidence | `ovpn_output_policy_plan_reset` |
| `mvc24gc11_valid_tunnel_ifname` | Validate the bounded OVPN tunnel interface name | `ovpn_tunnel_ifname_valid` |
| `mvc24gc11_parameters` | Validate the complete underlay/endpoint/transport/tunnel tuple used by the policy | `ovpn_output_policy_parameters_valid` |
| `mvc24gc11_write_candidate` | Render the exact prospective protected OUTPUT nft batch | `write_ovpn_output_policy_candidate` |
| `mvc24gc11_postshape_observation` | Verify an observed nft snapshot exactly matches the intended protected OUTPUT shape | `ovpn_output_policy_matches` |
| `mvc24gc11_candidate_after_c9` | Revalidate active OVPN evidence and prepare the candidate consumed by C13 | `prepare_ovpn_output_policy_candidate` |

The preferred module concept remains **`ovpn_output_policy_plan`**.

#### C18: OUTPUT-transition precommit stability witness, not merely a DNS gate

C18 does not own a mutation. Its job is to prevent C13 from committing a policy based on stale preconditions. Before C13 publishes intent it captures and stabilizes three evidence classes while C1 still blocks ordinary application OUTPUT:

- the exact NetworkManager active-connection identity;
- the exact physical-endpoint plus tunnel-route selection;
- the host DNS/NSS fingerprint from the fixed host files/readers.

After C13 seals its durable intent, C18 re-runs the same observations and additionally requires the C13 intent, C1 guard and B2 lock to remain valid. Any NM, route, DNS/NSS, guard or intent drift prevents the nft commit and leaves the intent-backed attempt available for reconciliation.

Historical Stage-9 diagnostics reinforce this interpretation: C18 records expected versus observed NM/route/DNS evidence and a precise post-intent failure classification. DNS is important, but it is only one part of the stability contract.

Provisional naming direction:

| Current symbol | Actual responsibility | Candidate direction |
|---|---|---|
| `mvc24gc18_reset` | Reset process-local precommit witness and failure-detail state | `ovpn_output_precommit_reset` |
| `mvc24gc18_snapshot` | Capture and validate the current NM + kernel-route identity against the active OVPN observation | `ovpn_output_precommit_route_snapshot` |
| `mvc24gc18_precommit_locked` | Establish the initial NM/route/DNS/guard stability witness before C13 intent publication | `ovpn_output_precommit_witness` |
| `mvc24gc18_recheck_locked` | Revalidate the same evidence plus sealed C13 intent immediately before nft commit | `ovpn_output_precommit_recheck` |

The preferred module concept is **`ovpn_output_precommit_witness`**.

#### C13: durable OUTPUT-transition transaction and ownership record

C13 is the transaction boundary. It does substantially more than execute `nft --file`:

1. obtain the exact C11 candidate and pass `nft --check`;
2. revalidate the C1 guard, C7 activation ownership, NM identity and tunnel routes;
3. invoke C18 for the initial stability witness;
4. publish a root-owned same-boot intent under `/run/mvc-output-transition`, binding C7, C1, candidate SHA-256, tunnel/source identity and NM owner **before** the nft mutation;
5. verify the candidate still matches that immutable intent;
6. invoke the post-intent C18 recheck immediately before commit;
7. attempt the nft transaction once, with ambiguous failure treated as non-retriable;
8. verify two identical post-commit kernel snapshots match the C11 policy and preserve foreign nftables state;
9. on failure, publish best-effort non-authoritative diagnostics that cannot grant cleanup/recovery authority.

The durable C13 intent is therefore not merely logging. C15 uses it to classify an interrupted transition as exact pre-commit C1 or exact post-commit C11 state; C16/C19 and public incomplete-start reconciliation also consume it as authenticated ownership evidence. Its serialized record fields and magic remain **schema/recovery work**, not ordinary readability strings.

Provisional naming direction:

| Current symbol | Actual responsibility | Candidate direction |
|---|---|---|
| `mvc24gc13_reset` | Reset process-local OUTPUT-transition transaction/detail state | `ovpn_output_transition_reset` |
| `mvc24gc13_runtime` | Return the fixed durable transition-intent runtime root | `ovpn_output_transition_runtime` |
| `mvc24gc13_intent_valid` | Authenticate the immutable same-boot OUTPUT-transition intent | `ovpn_output_transition_intent_valid` |
| `mvc24gc13_candidate_matches_intent` | Prove the prospective batch digest matches the sealed intent | `ovpn_output_candidate_matches_intent` |
| `mvc24gc13_publish_intent` | Publish the durable pre-mutation OUTPUT-transition ownership record | `publish_ovpn_output_transition_intent` |
| `mvc24gc13_observe_postcommit` | Verify exact committed policy plus foreign-policy preservation | `ovpn_output_transition_poststate_valid` |
| `mvc24gc13_publish_failure_diagnostic` | Publish best-effort non-authoritative failure evidence | `publish_ovpn_output_transition_diagnostic` |
| `mvc24gc13_execute_once` | Run the complete at-most-once protected OUTPUT-transition transaction | `ovpn_output_transition_once` |

The preferred semantic concept is **`ovpn_output_transition_transaction`**. At module level, `ovpn-output-transition-transaction.sh` is more accurate than `ovpn-output-policy-commit.sh` because the existing file owns intent, precondition witnesses, commit, poststate verification and recovery-significant evidence.

The production headers remain materially stale. C11 still says it has no production entry point, C13 says it is not imported by a host/public entry point and describes `execute_once` as deliberately unreachable, while C18 is framed as a private DNS gate. In the released path C17 calls C13, the OpenVPN composition intentionally overrides C13 admission, C13 directly invokes C11 and both C18 passes, and later reconciliation consumes the C13 intent. A future comments-only cleanup should correct reachability and responsibility wording without weakening the valid fail-closed/no-retry/no-authority statements.


### 6.9 C15/C16/C17 clarification — transition-state witness, post-commit DNS observation, and protected-start sequence

These three stages sit around the point where an active OpenVPN tunnel becomes a fully observed protected OpenVPN state, but they have different authority and persistence characteristics.

```text
C17 protected OVPN start sequence
 |
 +-- C9: bootstrap + credential/persistence checks + durable C7 activation
 |       result: OVPN active, still behind C1 endpoint-only OUTPUT guard
 |
 +-- C13: durable protected-OUTPUT transition transaction
 |       +-- C11 prospective OUTPUT policy plan
 |       `-- C18 precommit NM/route/DNS stability witness
 |
 `-- C16: post-commit protected-DNS observation
         result: C11 policy + stable NM/route/DNS evidence
```

C17 is therefore the **one-shot orchestration layer** for protected OpenVPN start, but it is not another durable transaction owner. It has process-local attempt/stage state and an admission callback that is intentionally overridden by `combined-operational-openvpn-composition.sh`; the durable ownership records underneath it remain C3, C7 and C13. The production OpenVPN composition calls `mvc24gc17_execute_once` and treats its successful terminal state as `protected-openvpn-observed`.

C15 is outside that normal start sequence. It exists for the ambiguous boundary after C13 intent has been published. It reloads the bounded tunnel/NM identity from the authenticated C13 record, regenerates the C11 candidate and verifies its digest, revalidates prepared-profile/NM/route evidence, takes stable nft snapshots, preserves foreign policy, and accepts **exactly one** of two owned firewall states:

```text
C13 intent present + exact C1 bootstrap policy
or
C13 intent present + exact C11 tunnel-output policy
```

It performs no nft write, retry, cleanup, disarm or traffic authorization. Calling it `reconciliation` is therefore potentially misleading if that word implies convergence/mutation. The stronger semantic concept is **`ovpn_output_transition_state_witness`** (with individual functions named as intent loaders, candidate-digest validators, or state classifiers). The fresh-process wrapper is a reattachment API around that classifier, not the module's only responsibility. The exact v2.4.6 caller scan also shows `mvc24gc15_load_bound_intent` and `mvc24gc15_candidate_digest_valid` reused by public early reconciliation, disconnect and finalization, confirming that C15 is part of the live ownership-verification architecture rather than a standalone historical diagnostic.

C16 is a bounded **post-commit observation**, not an acceptance/authority stage. Its `dns_capture` primitive reads fixed `/etc/resolv.conf` and `/etc/nsswitch.conf` state and binds the captured DNS/NSS mode to the authenticated tunnel source. `observe_locked` then surrounds exact C11 nft poststate verification with two DNS captures and stable NM/route observations. C18 deliberately reuses the same fixed-path DNS-capture primitive before C13 commits, so the C16 module contains a reusable DNS evidence primitive plus the post-transition observer. The current `acceptance` filename overstates what it proves.

Provisional function-level direction:

| Current symbol | Actual responsibility | Candidate direction |
|---|---|---|
| `mvc24gc15_load_bound_intent` | Recover bounded tunnel/NM identity from C13 intent and validate the complete authenticated record | `ovpn_output_transition_load_bound_intent` |
| `mvc24gc15_candidate_digest_valid` | Regenerate the C11 batch and prove it matches the C13 candidate digest | `ovpn_output_transition_candidate_digest_valid` |
| `mvc24gc15_reconcile_locked` | Under the held B2 lock, classify exactly one authenticated C1/C11 transition outcome | `ovpn_output_transition_state_classify_locked` |
| `mvc24gc15_reconcile_readonly` | Fresh-process lock acquisition + read-only transition-state classification | `ovpn_output_transition_state_observe_readonly` |
| `mvc24gc16_dns_capture` | Capture fixed-host DNS/NSS evidence bound to the authenticated OVPN tunnel source | `ovpn_dns_state_capture` |
| `mvc24gc16_observe_locked` | Observe stable post-C13 protected DNS + NM/route/nft state | `ovpn_protected_dns_observe_locked` |
| `mvc24gc17_admission_witness` | Composition-owned one-shot admission callback for the protected-start sequence | `ovpn_protected_start_admission_witness` |
| `mvc24gc17_execute_once` | Compose C9 -> C13(C18) -> C16 once under the protected-start contract | `ovpn_protected_start_sequence_once` |

Recommended module concepts:

```text
C15 -> ovpn-output-transition-state-witness.sh
C16 -> ovpn-protected-dns-observation.sh
C17 -> ovpn-protected-start-sequence.sh
```

The C17 admission callback is one of the 18 intentional Bash override chains, so any later C17 rename must update both the default-deny definition and the composition override in the same bounded checkpoint. C15 also consumes durable C13/C7/C1 record fields; its **source-level identifiers** can be renamed mechanically, but the serialized record schema remains outside ordinary readability scope as already noted in section 13.7.

### 6.10 C19/C23T clarification — durable OVPN stop transaction versus final session convergence

C19 and C23T form the shutdown boundary, but deliberately stop at different ownership states. C19 makes the protected OpenVPN session safe to finalize; C23T is the component that actually returns the controller-owned session to baseline.

```text
protected OVPN state (C11 OUTPUT policy)
 |
 +-- C19 durable OVPN stop transaction
 |    +-- reconstruct/verify C13 + C7 + C1 ownership
 |    +-- build exact C11 -> C1 handback batch
 |    +-- publish immutable handback/stop intent
 |    +-- commit handback once and verify exact C1
 |    +-- request NM disconnect once
 |    `-- observe no active VPN + exact C1
 |         result: OVPN stopped, C1 retained, journals retained
 |
 `-- C23T session finalization
      +-- reconstruct C3/C7/C13/C19 session under the original lock
      +-- prove no VPN + exact C1 + post-session safety
      +-- publish guard-release intent -> delete owned nft tables once -> observe absence
      +-- publish clone-delete intent -> delete exact temporary clone once -> observe absence
      +-- publish immutable archive plan
      +-- archive activation/output/disconnect/controller journals
      +-- move completion record last
      `-- close lock
           result: baseline networking + same-boot completed archive
```

C19 is therefore more than an `ovpn_stop` helper. It owns a **durable stop transaction** at `/run/mvc-disconnect`. The normal path publishes intent before the C11 -> C1 nft mutation, verifies the restrictive C1 poststate, then issues `nmcli connection down` exactly once. The command exit code is diagnostic only: success is determined from bounded read-only poststate observation while C1 remains fail-closed. A nonzero or lost reply is never blindly retried.

The module also supports the v2.4.1-and-later **truthful already-absent OpenVPN path**. If a published session loses OpenVPN independently, public disconnect can perform the same authenticated C11 -> C1 handback and publish a distinct intent bound to the live public marker. That record explicitly does **not** claim C19 stopped NetworkManager; it proves only that the same owned session was authenticated, OpenVPN was observed absent, and the handback was attempted. C23T accepts either C19 intent shape because its finalization prerequisites are the same: no active VPN, exact C1, unchanged foreign policy, exact clone/session identity and the original controller lock.

C19 deliberately does **not** remove the three owned nft tables, delete the temporary OVPN clone, archive any journal, or close the controller lock. Its successful terminal condition is semantically “OpenVPN stopped, endpoint guard retained, finalization pending.” This boundary is important enough that the preferred module concept is **`ovpn_stop_transaction`**, not merely `ovpn_protected_stop`.

C23T starts from that retained-C1 state and owns the remaining **session finalization state machine**. It reconstructs durable C3/C7/C13/C19 identity even in a fresh process, proves VPN inactivity and exact C1/foreign-policy state, and applies a post-session safety witness before any guard release. Current v2.4.6 semantics do not require the physical IPv4/link topology to equal the pre-connect snapshot: such drift is diagnostic. The bounded convergence loop is reserved for controller-managed route removal / IPv6-safe poststate, while journal, lock, VPN-inactivity and C1/foreign-policy failures remain hard failures.

Finalization then has three durable phases:

1. **Owned-guard release** — publish `release-intent` plus the exact three-table delete batch, execute the nft delete once, and prove the owned tables are absent while foreign policy is unchanged.
2. **Temporary-clone deletion** — publish `clone-delete-intent`, execute deletion once, and prove absence from a successful complete NM UUID inventory while the saved source remains present.
3. **Journal retirement/archive** — publish `archive-plan`, move activation/output-transition/disconnect/controller evidence under `/run/mvc-completed/<clone>`, move the completion runtime last, then close the original lock.

`mvc24gc23t_reconcile_once` is consequently a **resume/continuation state machine**, not a generic retry loop. If a release or clone-delete intent already exists, the mutation is never reissued; poststate must prove it completed or finalization stops. A mutation may be newly initiated only when the preceding phase is proven complete and no intent for that mutation exists yet. Once `archive-plan` exists, all network mutations are already complete and continuation is filesystem-only.

Provisional function-level direction:

| Current symbol | Actual responsibility | Candidate direction |
|---|---|---|
| `mvc24gc19_write_c1_handback` | Build the exact protected-OUTPUT -> endpoint-guard handback batch | `ovpn_endpoint_guard_handback_write` |
| `mvc24gc19_kernel_witness` | Verify exact C11 or C1 owned firewall state plus foreign-policy preservation | `ovpn_stop_firewall_state_witness` |
| `mvc24gc19_intent_valid` | Validate either supported durable OVPN-stop ownership record | `ovpn_stop_intent_valid` |
| `mvc24gc19_publish_intent` | Publish normal stop/handback intent before mutation | `ovpn_stop_intent_publish` |
| `mvc24gc19_publish_absent_intent` | Publish truthful handback intent when owned OpenVPN is already absent | `ovpn_stop_already_absent_intent_publish` |
| `mvc24gc19_observe_disconnect_poststate` | Bounded read-only observation after the one-shot NM stop request | `ovpn_stop_poststate_observe_bounded` |
| `mvc24gc19_execute_once` | Execute the durable C11 -> C1 -> NM-stop transaction once | `ovpn_stop_transaction_once` |
| `mvc24gc23t_recover_locked_session` | Reconstruct stopped-session identity from durable journals under the original lock | `session_finalization_reconstruct_locked` |
| `mvc24gc23t_c1_witness` | Prove retained endpoint guard + no-VPN + post-session safety, with bounded safe convergence only | `session_finalization_prerequisites_witness` |
| `mvc24gc23t_publish_release_intent` | Publish immutable owned-guard release intent and exact delete batch | `session_finalization_guard_release_intent_publish` |
| `mvc24gc23t_release_post_witness` | Prove owned guard absent and foreign nft policy unchanged | `session_finalization_guard_release_poststate_witness` |
| `mvc24gc23t_publish_clone_delete_intent` | Publish one-shot exact temporary-clone deletion intent | `session_finalization_clone_delete_intent_publish` |
| `mvc24gc23t_publish_archive_plan` | Publish immutable completed-session archive plan | `session_finalization_archive_plan_publish` |
| `mvc24gc23t_archive_continue` | Resume crash-safe journal archival, moving completion last | `session_finalization_archive_continue` |
| `mvc24gc23t_execute_once` | Execute same-process finalization from retained C1 to completed archive | `session_finalize_once` |
| `mvc24gc23t_reconcile_once` | Resume interrupted finalization without replaying ambiguous mutations | `session_finalization_resume_once` |

Recommended module concepts:

```text
C19  -> ovpn-stop-transaction.sh
C23T -> session-finalization.sh
```

Both admission callbacks are among the 18 intentional Bash override chains, so later symbol renames must update the default-deny definitions and the composition overrides atomically. More importantly, C19/C23T own a chain of recovery-consumed persistent records; source-level names can be cleaned independently, but the serialized record magics/fields must remain frozen unless a separately approved schema migration is performed (section 13.9).


### 6.11 D2/D3/D4 clarification — shared WG assessment/primitives versus combined parallel lifecycle

The current source no longer supports treating D2, D3 and D4 as three equivalent sequential production stages. Their historical labels describe how the first combined WG+OVPN vertical was developed, but later standalone protected-WG and split-WG modes reused substantial parts of the same code.

The current relationship is better represented as:

```text
saved WG profile
 |
 +-- D2: shared read-only saved-profile / endpoint-underlay assessment
 |      +-- strict saved keyfile discovery and shape validation
 |      +-- exactly one peer for the supported live paths
 |      +-- IPv4-only profile / no WG DNS or default-route takeover
 |      +-- bounded endpoint resolution
 |      +-- every candidate routes through the selected physical underlay
 |      `-- capture underlay source/gateway + AllowedIPs evidence
 |
 +-- D3 live common primitives
 |      +-- read the profile's single WG IPv4 source
 |      +-- validate RFC1918/private AllowedIPs
 |      +-- prove endpoint is outside those prefixes
 |      `-- write the pinned temporary WG profile
 |          [used by combined and standalone WG paths]
 |
 +-- D3 retained historical/planning pieces
 |      +-- endpoint /32 route argv planner      [no current caller]
 |      `-- prospective parallel-guard writer   [no current caller]
 |          live D4 has a stronger guard writer
 |
 `-- live mode-specific lifecycle
        +-- combined: D4 parallel WG session lifecycle
        +-- protected WG: standalone protected-WG module, reusing D4 primitives
        `-- split WG: standalone split-WG module, reusing D4 primitives
```

#### D2 — shared saved-WG profile and underlay assessment

`mvc24gd2_assess_saved_profile` is a live read-only preflight component in all three WG-capable public modes. It validates the selected saved profile, resolves each supported peer endpoint to a bounded IPv4 candidate set, requires every candidate to route through the already-selected physical underlay with one consistent source/gateway, and rejects AllowedIPs that would capture the endpoint transport, underlay source or gateway.

The endpoint candidates produced by this clean-host assessment are **not** themselves authority for the combined live session. D4 deliberately re-resolves the saved endpoint after protected OVPN DNS exists and then binds the selected live answer to its own durable intent. D2 is therefore best understood as **`wg_saved_profile_assessment`**, not a “first dual vertical” gate.

Provisional function-level direction:

| Current symbol | Actual responsibility | Candidate direction |
|---|---|---|
| `mvc24gd2_find_saved_keyfile` | Find exactly one root-owned saved NM WG keyfile for a UUID | `wg_saved_profile_keyfile_find` |
| `mvc24gd2_validate_keyfile` | Validate the constrained saved WG profile shape without live networking | `wg_saved_profile_shape_valid` |
| `mvc24gd2_resolve_ipv4_candidates` | Resolve one numeric/hostname endpoint to a bounded unique IPv4 set | `wg_endpoint_ipv4_candidates_resolve` |
| `mvc24gd2_disjoint_ipv4_prefixes` | Prove the selected AllowedIPs are pairwise disjoint IPv4 prefixes | `wg_allowed_ipv4_prefixes_disjoint` |
| `mvc24gd2_assess_saved_profile` | Perform the saved-profile plus physical-underlay assessment | `wg_saved_profile_assess` |

A semantic filename such as `wg-saved-profile-assessment.sh` now describes D2 more accurately than the current stage-coded name.

#### D3 — mixed live helpers plus stale planning artifacts

D3 is the clearest example in the D-family where a one-to-one module rename would be misleading. Its **live** helpers are not specifically parallel-mode code:

- `mvc24gd3_keyfile_ipv4_source` is called by combined, standalone protected-WG and standalone split-WG preflight/lifecycle code;
- `mvc24gd3_private_ipv4_prefix` is reused by all WG modes plus public reconciliation;
- `mvc24gd3_write_pinned_profile` is the common pinned temporary-profile constructor used by D4's publication path;
- `mvc24gd3_valid_temp_ifname` and `mvc24gd3_endpoint_not_captured` support those same profile semantics.

By contrast, `mvc24gd3_prepare_endpoint_route` has no current runtime caller, and `mvc24gd3_write_parallel_guard_candidate` also has no current runtime caller. The latter is additionally **not equivalent to the live D4 guard constructor**: D4's current parallel guard adds an explicit drop of each WG private prefix on the OVPN tunnel before the ordinary OVPN accept, preventing selected private destinations from falling back through OVPN during WG route transitions. The old D3 preview predates that stronger live invariant.

Accordingly, **`wg_parallel_plan` should not become the semantic identity of the whole D3 module**. Before implementation, split/classify it into:

```text
live shared profile semantics / pinned-profile construction
        versus
combined-specific or dormant planning artifacts
```

Provisional live-helper direction:

| Current symbol | Actual responsibility | Candidate direction |
|---|---|---|
| `mvc24gd3_valid_temp_ifname` | Validate the temporary WG interface/profile name | `wg_temporary_interface_valid` |
| `mvc24gd3_keyfile_ipv4_source` | Read/validate the one supported WG IPv4 source address | `wg_profile_ipv4_source_read` |
| `mvc24gd3_private_ipv4_prefix` | Validate the currently supported RFC1918 AllowedIP prefix | `wg_private_ipv4_prefix_valid` |
| `mvc24gd3_endpoint_not_captured` | Prove an endpoint is outside the selected AllowedIPs | `wg_endpoint_outside_allowed_ips` |
| `mvc24gd3_write_pinned_profile` | Build the root-only temporary profile with one numeric pinned endpoint | `wg_pinned_temporary_profile_write` |
| `mvc24gd3_guard_parameters` | Validate combined parallel-guard inputs | `wg_parallel_guard_parameters_valid` **if retained with combined code** |
| `mvc24gd3_prepare_endpoint_route` | Historical/non-called route-plan builder | Classify/remove or relocate before renaming; do not preserve merely for D3 symmetry |
| `mvc24gd3_write_parallel_guard_candidate` | Historical/non-called weaker parallel-guard preview | Classify/remove or archive; do not mechanically rename as the live guard plan |

#### D4 — combined lifecycle owner with shared WG runtime primitives

D4 still has a coherent **combined-mode lifecycle owner**: `mvc24gd4_start_once` performs protected-DNS endpoint re-resolution -> durable intent/profile publication -> owned endpoint route -> parallel guard -> WG activation/observation. `mvc24gd4_stop_once` performs private-prefix hold installation -> WG down -> exact C11 OVPN guard restoration -> endpoint-route removal -> temporary-profile removal -> final OVPN-only/hold-state verification. The hold routes are released only after C19 has stopped OpenVPN, preventing WG private destinations from falling back through OVPN during the handoff.

That combined responsibility is accurately described by **`wg_parallel_session_lifecycle`**. `wg_parallel_session` is close, but `lifecycle` better communicates that the module owns both start and the first teardown phase rather than merely representing an active state.

However, the file also contains **shared WG runtime primitives** reused by standalone protected and split modes, including dependency/hash helpers, preflight-state binding, temporary-profile publication, owned endpoint-route operations and WG/NM/kernel observations. `mvc24gd4_authority_witness` is intentionally overridden later by public connect/disconnect so those shared primitives can be admitted under the correct mode-specific authority. Therefore the eventual implementation should not simply rename every `mvc24gd4_*` symbol to `wg_parallel_*`.

Provisional direction:

| Current symbol | Actual responsibility | Candidate direction |
|---|---|---|
| `mvc24gd4_prepare_from_preflight` | Bind read-only WG source/underlay/temp identity into process-local live preparation state | `wg_session_preflight_bind` |
| `mvc24gd4_publish_profile` | Publish/load the exact pinned temporary WG profile | `wg_temporary_profile_publish` |
| `mvc24gd4_add_endpoint_route` | Add and verify the owned physical-underlay endpoint /32 route | `wg_endpoint_route_add_owned` |
| `mvc24gd4_endpoint_route_observed` | Verify the exact owned endpoint /32 route | `wg_endpoint_route_owned_witness` |
| `mvc24gd4_wg_nm_active` | Verify the exact temporary WG connection is NM-active | `wg_nm_active_witness` |
| `mvc24gd4_wg_kernel_endpoint` | Verify kernel WG fwmark/peer endpoint identity | `wg_kernel_endpoint_witness` |
| `mvc24gd4_authority_witness` | Mode-sensitive authority callback, intentionally overridden by public composition | `wg_runtime_authority_witness` |
| `mvc24gd4_resolve_protected_endpoint` | Re-resolve/bind the combined WG endpoint through protected OVPN DNS | `wg_parallel_endpoint_resolve_protected` |
| `mvc24gd4_write_parallel_guard_candidate` | Build the live fail-closed combined OVPN+WG guard | `wg_parallel_guard_candidate_write` |
| `mvc24gd4_parallel_guard_observation` | Verify the exact combined parallel guard | `wg_parallel_guard_witness` |
| `mvc24gd4_activate_wg` | Execute the one-shot combined WG activation and classify by observed poststate | `wg_parallel_activate_once` |
| `mvc24gd4_start_once` | Execute the combined parallel-WG start lifecycle | `wg_parallel_start_once` |
| `mvc24gd4_add_private_hold_routes` | Install exact private-prefix fail-closed holds before WG teardown | `wg_private_hold_routes_install` |
| `mvc24gd4_restore_openvpn_guard` | Restore exact OVPN-only C11 guard after WG is down | `wg_parallel_restore_ovpn_guard` |
| `mvc24gd4_stop_once` | Teardown WG residue to OVPN-only + private-hold handoff | `wg_parallel_teardown_to_ovpn_hold_once` |
| `mvc24gd4_release_private_hold_after_openvpn_stop` | Remove private holds only after authenticated OVPN stop/absence | `wg_private_hold_routes_release_after_ovpn_stop` |

The D4 runtime at `/run/mvc-wireguard` and its intent/marker evidence are also consumed by public partial-WG reconciliation and by persistent public records that hash the D4 intent. Those serialized strings/fields are recovery schema, not ordinary readability targets. Source identifiers can be renamed independently, but record magics such as the current D4 intent magic and fields such as `d4_intent_sha` should remain frozen unless a separate schema migration is approved.

Recommended module direction after classification:

```text
D2 -> wg-saved-profile-assessment.sh
D3 -> split shared WG profile-semantics/build primitives from dormant/combined-specific planning
D4 -> wg-parallel-session-lifecycle.sh for the combined owner,
      with shared WG runtime primitives extracted/named separately where practical
```

D4's `mvc24gd4_authority_witness` and `mvc24gd4_post_openvpn_cleanup_witness` are among the intentional Bash override chains. Any later rename/split must preserve their final public owners and source order atomically.


### 6.12 Standalone protected/split WG lifecycles and combined WG reconciliation

The standalone WG modules and the public reconciliation module make the D2/D3/D4 boundary more concrete. They confirm that the live WG architecture consists of **mode-specific lifecycle owners built on shared WG identity/profile/route primitives**, not a single D2 -> D3 -> D4 pipeline.

The current production relationship is:

```text
shared WG assessment / runtime primitives
        |
        +-- protected WG lifecycle
        |      B2 deny-all guard
        |        -> pinned temporary WG profile
        |        -> owned endpoint /32 route
        |        -> standalone WG-only protected guard
        |        -> WG activation
        |        -> owned-state convergence
        |        -> guard release
        |        -> runtime retirement
        |
        +-- split WG lifecycle
        |      dedicated split.lock, NO B2/B4 guard
        |        -> pinned temporary WG profile
        |        -> owned endpoint /32 route
        |        -> WG activation
        |        -> private AllowedIPs via WG
        |        -> ordinary Internet/DNS remains on underlay
        |        -> owned-state convergence
        |        -> runtime retirement
        |
        `-- combined D4 lifecycle
               protected OVPN + parallel WG
                     |
                     `-- combined WG reconciliation
                            partial start / OVPN loss / OVPN convergence
                              -> no WG residue + exact C11 + full private holds
                              -> OpenVPN-side convergence continues elsewhere
```

#### Standalone protected WG — a real lifecycle owner, but not a perfectly isolated module

`combined-operational-wireguard-protected.sh` owns the complete standalone kill-switched WG mode. Its preflight uses D2/D3 shared profile semantics, then `mvc24gwg_start_once` installs B2, publishes the D4-backed temporary WG identity, installs the owned endpoint route, replaces the raw B2 deny-all OUTPUT shape with the exact WG-only protected guard, and activates/observes the temporary WG connection. Ordinary physical Internet remains fail-closed; only DHCP, the pinned WG transport and profile-derived private destinations are admitted.

Its stop path is also a real finalization boundary: converge the authenticated WG profile/link/endpoint-route to absence, release only the owned three-table guard, prove final safety, close the B2 lock and retire the public/controller/runtime roots. It also has a distinct **pre-D4 partial-start** recovery path for the narrow failure window after B2 installation but before `/run/mvc-wireguard` intent exists.

The module therefore has a coherent high-level concept: **`wg_protected_session_lifecycle`**. However, two important helpers are already shared with split mode:

- `mvc24gwg_temp_profile_inventory_absent` is used by split-mode cleanup checks;
- `mvc24gwg_converge_owned_network_once` is the generic authenticated temporary-WG profile/link/endpoint-route convergence primitive used by both protected and split stop paths.

Those helpers should eventually move to shared WG runtime/cleanup vocabulary rather than inherit a `wg_protected_*` prefix merely because they currently live in the protected module.

Provisional direction:

| Current symbol | Actual responsibility | Candidate direction |
|---|---|---|
| `mvc24gwg_preflight_readonly` | Read-only protected-WG admission/preparation | `wg_protected_preflight` |
| `mvc24gwg_install_b2` | Install the initial fail-closed host guard for protected WG | `wg_protected_host_guard_install` |
| `mvc24gwg_extend_guard` | Transition B2 to the exact standalone WG-only protected guard | `wg_protected_guard_transition` |
| `mvc24gwg_active_observed` | Verify active protected WG + private routing + exact guard | `wg_protected_active_witness` |
| `mvc24gwg_start_once` | Execute the protected-WG start lifecycle | `wg_protected_start_once` |
| `mvc24gwg_release_guard_once` | One-shot/observation-driven release of the owned protected guard | `wg_protected_guard_release_once` |
| `mvc24gwg_stop_once` | Converge protected WG to baseline and retire runtime | `wg_protected_stop_once` |
| `mvc24gwg_reconcile_pre_d4_partial_start_once` | Recover the authenticated B2-only pre-D4 partial-start boundary | `wg_protected_pre_intent_partial_start_reconcile_once` |
| `mvc24gwg_temp_profile_inventory_absent` | Shared temporary-WG profile absence witness | `wg_temporary_profile_absent_witness` |
| `mvc24gwg_converge_owned_network_once` | Shared authenticated WG profile/link/route convergence to absence | `wg_owned_network_converge_to_absent_once` |

Protected WG also owns durable same-boot release records (`mvc-wireguard-protected-release-v1` and the pre-D4 release record). Those record magics/field order are recovery protocol, not ordinary source-readability strings.

#### Standalone split WG — independent lifecycle with no host firewall ownership

`combined-operational-wireguard-split.sh` is semantically distinct from protected WG. It deliberately creates **no B2/B4 nftables guard**. Instead it serializes the public session with a dedicated `split.lock`, reuses the shared D4 intent/profile/endpoint-route ownership machinery, and proves that:

- selected private AllowedIPs route through the temporary WG interface;
- ordinary IPv4 continues through the original physical underlay;
- no MVC B4 tables exist;
- no other managed VPN is active.

Its stop path reuses the shared owned-WG convergence primitive, then retires `/run/mvc-wireguard`, the public transaction and `split.lock`. There is no firewall handback/release phase because split mode never owns the host guard.

The lifecycle concept is therefore **`wg_split_session_lifecycle`**. The file does contain one structural outlier: `mvc24pubc_connect_wireguard_split_once` is a **public connect coordinator** (transaction publication, authority establishment and cleanup decisions), not an internal split-WG primitive. During later module cleanup it should move with the other public connect coordinators rather than force public orchestration into the split lifecycle namespace.

Provisional direction:

| Current symbol | Actual responsibility | Candidate direction |
|---|---|---|
| `mvc24gws_lock_*` | Same-boot split-mode public-session serialization | `wg_split_lock_*` |
| `mvc24gws_preflight_readonly` | Read-only split-WG admission/preparation | `wg_split_preflight` |
| `mvc24gws_active_observed` | Verify WG private routing while Internet remains on underlay and no guard exists | `wg_split_active_witness` |
| `mvc24gws_start_once` | Execute split-WG start | `wg_split_start_once` |
| `mvc24gws_stop_once` | Converge owned WG state and retire the split session | `wg_split_stop_once` |
| `mvc24pubc_connect_wireguard_split_once` | Public connect transaction/coordinator for split mode | Move to public-connect responsibility; candidate `connect_wireguard_split_once` |

The fixed `split.lock` path, public transaction mode value `wireguard-split`, and shared D4 intent are same-boot lifecycle compatibility state. They should not be mechanically renamed together with Bash identifiers.

#### Public WG reconciliation — actually combined/D4 reconciliation, not a generic WG recovery layer

`combined-operational-public-reconcile.sh` has a broader filename than its current runtime responsibility. Exact caller review shows that its mutation entrypoints are consumed by the **combined OVPN + WG** connect/disconnect coordinators; standalone protected and split WG paths do not call this module for their normal convergence.

Its job is to authenticate and inventory D4-owned WG residue, then normalize several combined-session failure/dropout shapes to one safe handoff:

```text
no authenticated WG residue
+ exact OVPN C11 OUTPUT guard
+ full private-prefix unreachable holds
```

From that handoff, the public coordinator can stop/adopt OpenVPN and later release the private holds. The module itself does **not** finalize the OVPN session and does not own a new durable transaction journal; authority comes from the caller's public connect/disconnect state, held B2 lock, and reconstructed immutable D4 intent.

Current live cases include:

- partial D4 startup during CONNECT cleanup;
- OpenVPN already absent while authenticated WG/D4 residue survives;
- OpenVPN still owned but degraded/converging while WG residue must be removed first.

The older `mvc24pubr_published_wg_absent_observed` and `mvc24pubr_reconcile_published_wg_absent_to_openvpn_hold` helpers remain loaded/tested but have **no current production coordinator caller** in the v2.4.6 source; they should be classified before a rename rather than silently folded into the live path.

The module concept is therefore **`wg_parallel_reconciliation`** (or equivalently combined-WG reconciliation), not generic `public_reconcile`.

Provisional direction:

| Current symbol | Actual responsibility | Candidate direction |
|---|---|---|
| `mvc24pubr_context_witness` | Prove combined public authority + B2 lock for D4 reconciliation | `wg_parallel_reconcile_authority_witness` |
| `mvc24pubr_nm_inventory` | Classify exact temporary WG NM profile state | `wg_parallel_nm_inventory` |
| `mvc24pubr_kernel_inventory` | Classify exact temporary WG kernel link state | `wg_parallel_kernel_inventory` |
| `mvc24pubr_route_inventory` | Classify owned/absent WG endpoint route | `wg_parallel_endpoint_route_inventory` |
| `mvc24pubr_keyfile_inventory` | Classify exact temporary keyfile residue | `wg_parallel_keyfile_inventory` |
| `mvc24pubr_hold_inventory` | Classify private-hold routes as absent/full/partial | `wg_private_hold_inventory` |
| `mvc24pubr_guard_inventory` | Classify exact C11 versus combined parallel guard | `wg_parallel_guard_inventory` |
| `mvc24pubr_reconcile_partial_d4_to_openvpn_hold` | Normalize partial D4 startup to OVPN+C11+holds | `wg_parallel_partial_start_reconcile_to_ovpn_hold` |
| `mvc24pubr_reconcile_d4_to_c11_hold_openvpn_absent` | Normalize surviving D4/WG after OVPN dropout | `wg_parallel_reconcile_after_ovpn_dropout` |
| `mvc24pubr_reconcile_d4_to_c11_hold_openvpn_convergence` | Normalize WG first while the owned OVPN side is converging | `wg_parallel_reconcile_before_ovpn_stop` |
| `mvc24pubr_published_wg_absent_observed` / `...reconcile_published_wg_absent...` | Retained/tested inverse-dropout helpers with no current runtime caller | Classify as dormant/compatibility surface before renaming or removal |

Recommended module direction after classification:

```text
combined-operational-wireguard-protected.sh
    -> wg-protected-session-lifecycle.sh
       (extract shared owned-WG cleanup helpers first/with the rename)

combined-operational-wireguard-split.sh
    -> wg-split-session-lifecycle.sh
       (move the public split CONNECT wrapper to public-connect)

combined-operational-public-reconcile.sh
    -> wg-parallel-reconciliation.sh
       (classify the currently uncalled published-WG-dropout helpers separately)
```

These are structural/naming recommendations only. R1K does not move code, alter record formats, change firewall policy or change any lifecycle authority.


### 6.13 Public orchestration clarification — read-only identity, CONNECT ownership, incomplete-start reconciliation, and session convergence

The remaining public modules are **not four equivalent command wrappers**. They sit at different authority and lifecycle boundaries:

```text
public read-only identity/status helpers
        |
        +-- exact saved-profile name -> UUID/type binding
        +-- public list
        `-- conservative clean-baseline status only

explicit CONNECT
        |
        +-- read-only mode preflight / identity binding
        +-- publish durable public transaction BEFORE first mutation
        +-- install process-local connect authority / final admission overrides
        +-- invoke mode-specific lifecycle owner
        |      OVPN -> protected OVPN composition
        |      protected WG -> protected-WG lifecycle
        |      split WG -> split-WG lifecycle
        |      combined -> protected OVPN then D4 parallel WG
        +-- upgrade durable public transaction as ownership strengthens
        +-- publish combined active marker only after exact dual-active observation
        `-- same-process authenticated cleanup when a failed start is safely owned

OVPN start fails before a normal published session
        |
        +-- pre-C7/pre-activation-journal ownership
        |      random prechecked clone-name intent + optional UUID binding
        |      -> exact owned-clone cleanup
        |      -> owned guard release
        |      -> crash-resumable journal retirement
        |
        `-- C7-and-later ownership
               exact activation journal (+ optional C13)
               -> classify C1/C11 and hand C11 back to C1 if needed
               -> stop/delete exact clone
               -> owned guard release
               -> crash-resumable journal retirement

explicit DISCONNECT / fresh process
        |
        +-- authenticate public transaction/active/completed marker
        +-- classify mode and partial/active/completed boundary
        +-- reacquire the correct session lock
        +-- delegate mode-specific convergence
        |      incomplete OVPN -> incomplete-start reconciler
        |      protected WG -> protected-WG lifecycle/recovery
        |      split WG -> split-WG lifecycle/recovery
        |      combined WG residue -> WG parallel reconciliation
        |      OVPN active/absent -> C19/adoption + C23T finalization
        `-- retire the public marker only after authenticated final convergence
```

This means the public layer is best understood as **ownership publication + authority binding + orchestration around lower-level lifecycle owners**, not as another networking implementation layer.

#### Public read-only module — two small read-only families, no lifecycle authority

`combined-operational-public-readonly.sh` contains two related but distinct read-only responsibilities.

The first is **saved-profile identity/catalogue resolution**. It enumerates UUIDs first, resolves a human-facing name only when exactly one saved profile matches, verifies the NetworkManager type/service, and binds exact OpenVPN/WireGuard UUIDs for later preflight/dispatch. This deliberately avoids trusting an ambiguous name selector.

The second is **conservative public state observation**. It inventories active VPN/WireGuard/tun rows, the three owned guard tables and fixed runtime roots, and can certify only one strong state: clean baseline. If any MVC runtime/guard/managed VPN state exists, `status` reports it as unverified and grants no lifecycle authority. The strict active/partial-session authentication belongs to the disconnect/convergence layer instead.

Several of these helpers are internal prerequisites, not merely CLI formatting: split-WG preflight reuses the baseline/guard observers, and all public mode selection uses the exact profile-kind/name binding.

So `mvc24pub*` should **not** become one new generic prefix. A later cleanup should name the two responsibility families directly, for example:

| Current symbol | Actual responsibility | Candidate direction |
|---|---|---|
| `mvc24pub_resolve_saved_name_exact` | Resolve exactly one saved profile name to UUID | `saved_profile_uuid_by_exact_name` |
| `mvc24pub_saved_profile_kind` | Classify an exact saved profile as OVPN or WG | `saved_profile_kind` |
| `mvc24pub_bind_openvpn_name` | Bind exact saved OVPN UUID | `saved_ovpn_profile_bind` |
| `mvc24pub_bind_wireguard_name` | Bind exact saved WG UUID | `saved_wg_profile_bind` |
| `mvc24pub_bind_combined_names` | Bind distinct saved WG + OVPN identities | `saved_combined_profiles_bind` |
| `mvc24pub_list_readonly` | Public saved OVPN/WG catalogue | `saved_profiles_list_readonly` |
| `mvc24pub_baseline_clean_readonly` | Certify absence of managed VPN/guard/runtime state | `baseline_clean_witness` |
| `mvc24pub_status_readonly` | Conservative CLI status: clean baseline or unverified state-present | `public_status_readonly` |

The current filename `public-readonly.sh` is broadly accurate. A future split into profile-identity and public-status modules may improve cohesion, but there is no need to force a rename before function vocabulary settles.

#### Public CONNECT — durable session ownership and explicit mutation authority coordinator

`combined-operational-public-connect.sh` owns more than mode dispatch. Its important responsibilities are:

1. perform/read the exact mode preflight and bind the selected identities;
2. publish `mvc-public-transaction-v1` **before the first host mutation**;
3. bind explicit process-local CONNECT authority into the lower-level OVPN/D4/WG admission witnesses;
4. install the A1 preclone ownership hooks so an OVPN clone can be authenticated even if failure occurs before C7 exists;
5. invoke the appropriate mode-specific lifecycle owner;
6. upgrade the durable transaction as stronger ownership journals appear;
7. for combined mode only, publish `mvc-public-active-v1` after exact dual-active observation;
8. perform same-process cleanup when a failed transition is already authenticated strongly enough to converge safely.

The actual network lifecycle remains delegated: C17/C19/C23T own protected OVPN transitions, the protected/split WG modules own their standalone modes, and D4 owns the combined parallel-WG lifecycle. Public CONNECT is therefore the **public connect transaction/authority coordinator**, not another tunnel implementation.

The split-WG CONNECT entrypoint currently lives in `combined-operational-wireguard-split.sh`; R1K already identified it as a structural outlier. It belongs with these public connect coordinators when modules are eventually reorganized.

Provisional direction:

| Current symbol | Actual responsibility | Candidate direction |
|---|---|---|
| `mvc24pubc_preflight_readonly` | Combined public read-only preflight/binding | `connect_combined_preflight` |
| `mvc24pubc_preflight_openvpn_readonly` | OVPN-only public read-only preflight/binding | `connect_ovpn_preflight` |
| `mvc24pub_connect_admission_witness` | Prove explicit current-process CONNECT authority for the selected mode/stage | `connect_authority_witness` |
| `mvc24pubc_transaction_write` | Publish/upgrade the durable public session transaction | `connect_transaction_publish` |
| `mvc24pubc_publish_preclone_intent` | Publish pre-clone-write OVPN ownership intent | `connect_ovpn_preclone_intent_publish` |
| `mvc24pubc_publish_preclone_binding` | Bind the observed raw temporary OVPN clone UUID | `connect_ovpn_preclone_binding_publish` |
| `mvc24pubc_publish_active_session` | Publish the exact combined active marker | `connect_combined_active_publish` |
| `mvc24pubc_connect_openvpn_once` | Coordinate one public OVPN-only CONNECT | `connect_ovpn_once` |
| `mvc24pubc_connect_wireguard_protected_once` | Coordinate one protected-WG CONNECT | `connect_wg_protected_once` |
| `mvc24pubc_connect_once` | Coordinate one combined OVPN + parallel-WG CONNECT | `connect_combined_once` |
| `mvc24pubc_connect_wireguard_split_once` | Coordinate one split-WG CONNECT; currently located in the split-WG module | `connect_wg_split_once` and move with the other public connect coordinators |

The public transaction/active record magics, state values, field order and embedded hashes are **persistent same-boot ownership schema**. In particular `mvc-public-transaction-v1`, `mvc-public-active-v1`, transaction states such as `prepared-before-mutation`, `openvpn-protected`, `dual-active-observed`, `wireguard-protected`, `wireguard-split-prepared`/`wireguard-split`, and fields such as `d4_intent_sha` must not be renamed as part of ordinary source-symbol cleanup.

#### Incomplete OVPN-start reconciliation — two ownership windows in one real cleanup state machine

`combined-operational-public-openvpn-early-reconcile.sh` is substantially broader than the word `early` suggests. It is the mutation-capable **incomplete OVPN-start reconciliation/finalization state machine**, used both by same-process CONNECT failure handling and by a later fresh `disconnect`.

It has two distinct authenticated entry paths:

- **Before the C7 activation journal exists:** authority comes from the public preclone intent published immediately before the first NM clone write, optionally strengthened by the post-clone UUID binding. The reconciler can identify/delete only that owned temporary clone, release the still-owned B2/C1 guard, and retire the runtime into the preclone archive.
- **C7 and later:** authority comes from the exact C7 activation journal, C1 transition evidence and optional C13 OUTPUT-transition intent. The reconciler publishes its own cleanup plan, hands exact C11 back to C1 when necessary, stops/deletes the exact clone, releases the owned guard, proves final safety, and archives the fixed runtime roots.

This is a genuine **reconciliation executor**, unlike C15 which only classifies C13 state read-only. Every cleanup mutation is preceded/bound by durable intent, and network-clean retirement can resume filesystem-only from the durable retirement record.

The preferred module concept is **`ovpn_incomplete_start_reconciliation`**. The current file is large enough that the two ownership windows may eventually merit internal decomposition, but they belong to one semantic problem: safely converging a public OVPN CONNECT that never reached a normal published session.

Provisional direction:

| Current symbol | Actual responsibility | Candidate direction |
|---|---|---|
| `mvc24pube_preclone_intent_valid` | Authenticate the pre-C7/pre-activation-journal clone ownership intent | `ovpn_incomplete_start_preclone_intent_valid` |
| `mvc24pube_preclone_binding_valid` | Authenticate the observed raw clone UUID binding | `ovpn_incomplete_start_preclone_binding_valid` |
| `mvc24pube_reconcile_pre_c7_locked` | Converge the pre-activation-journal clone/guard window to baseline | `ovpn_incomplete_start_preclone_reconcile_locked` |
| `mvc24pube_prepare_plan_locked` | Publish/reopen the C7+ cleanup plan | `ovpn_incomplete_start_plan_prepare_locked` |
| `mvc24pube_ensure_c1_guard` | Normalize exact C11 to C1 when the failed start reached C13 | `ovpn_incomplete_start_restore_endpoint_guard` |
| `mvc24pube_stop_clone_if_needed` | Observation-driven stop of the exact owned clone | `ovpn_incomplete_start_clone_stop_if_active` |
| `mvc24pube_delete_clone_if_needed` | Observation-driven delete of the exact owned clone | `ovpn_incomplete_start_clone_delete_if_present` |
| `mvc24pube_release_guard` | Release the exact owned guard after no-VPN/final-safety proof | `ovpn_incomplete_start_guard_release` |
| `mvc24pube_retire_runtime_roots` | Publish retirement intent and archive the cleaned partial-start journals | `ovpn_incomplete_start_runtime_retire` |
| `mvc24pube_reconcile_incomplete_start_locked` | Coordinate C7+ incomplete-start convergence | `ovpn_incomplete_start_reconcile_locked` |

All `mvc-public-preclone-*` and `mvc-public-early-*` durable record magics/fields/hash relationships are compatibility/recovery schema and remain outside ordinary readability renames.

#### Public DISCONNECT — fresh-process authenticated session convergence, not merely a stop wrapper

`combined-operational-public-disconnect.sh` is the broadest public coordinator. Its semantic center is **fresh-process public session convergence**.

It first authenticates the durable public transaction/active marker and reconstructs the session mode. From there it can safely handle several boundaries without assuming the original healthy tunnel shape still exists:

- already-clean baseline;
- completed C23T archive with only a stranded public marker left to retire;
- `prepared-before-mutation` with no mutation, pre-C7 OVPN mutation, C7+ incomplete OVPN start, or protected-WG partial start;
- split-WG prepared/partial/active state under the dedicated split lock;
- protected-WG active/partial state under B2;
- OpenVPN-only or combined sessions where the exact owned OVPN clone is still active but degraded;
- OpenVPN dropout where the exact owned clone is already absent;
- combined sessions with surviving/partial WG state, which are normalized through the combined-WG reconciler before OVPN convergence;
- C19/C23T finalization and final public transaction/active-marker retirement.

The public marker is therefore an **index/binding**, not teardown authority by itself. The fresh process reacquires the relevant lock, revalidates same-boot namespaces and immutable journal hashes, reconstructs exact identities and only then grants process-local disconnect authority.

The preferred module concept is **`public_session_convergence`**. Keeping the CLI entrypoint named `disconnect` is still appropriate; the point is that its internal helpers should describe authentication, classification, convergence and retirement rather than imply a simple tunnel-down operation.

Provisional direction:

| Current symbol | Actual responsibility | Candidate direction |
|---|---|---|
| `mvc24pubd_parse_transaction_marker` | Authenticate/reconstruct a live public transaction marker | `session_transaction_rehydrate` |
| `mvc24pubd_parse_active_marker` | Authenticate/reconstruct the combined active marker | `session_active_marker_rehydrate` |
| `mvc24pubd_parse_completed_session_marker` | Authenticate a stranded public marker against completed C23T archive | `completed_session_marker_rehydrate` |
| `mvc24pubd_acquire_existing_lock` | Reopen/acquire the existing B2 session lock | `session_lock_reopen` |
| `mvc24pubd_load_d4_intent` | Reconstruct exact WG ownership from the D4 intent | `session_wg_intent_rehydrate` |
| `mvc24pubd_rehydrate_openvpn_identity_locked` | Reconstruct exact owned OVPN source/clone identity without requiring healthy tunnel shape | `session_ovpn_identity_rehydrate_locked` |
| `mvc24pubd_openvpn_owned_active_observed` | Classify exact owned OVPN clone as active | `session_ovpn_active_witness` |
| `mvc24pubd_openvpn_absent_observed` | Classify exact owned OVPN clone as already absent | `session_ovpn_absent_witness` |
| `mvc24pubd_stop_openvpn_convergent` | Stop the authenticated OVPN side from degraded/current observed state | `session_ovpn_converge_to_stopped` |
| `mvc24pubd_adopt_openvpn_absence_to_c1` | Convert truthful already-absent OVPN ownership into the C19/C1 stop boundary | `session_ovpn_absence_adopt_to_endpoint_guard` |
| `mvc24pubd_disconnect_once` | Authenticate and converge one public session/partial session to its safe terminal state | `public_session_converge_once` (CLI remains `disconnect`) |

`public-disconnect.sh` is sourced **after** `public-connect.sh` and is the final definition owner for three intentional override chains: `mvc24gco_enabled`, `mvc24gd4_authority_witness`, and `mvc24gd4_post_openvpn_cleanup_witness`. Its final definitions deliberately preserve private operation while admitting both public CONNECT and public DISCONNECT/split contexts. Any later module split or rename must move these override definitions atomically and preserve source order/provenance tests.

`public-connect.sh` separately remains the final owner of the A1 public ownership hooks `mvc24ga_preclone_intent_hook` and `mvc24ga_postclone_identity_hook`. Those hooks are another override-sensitive seam and must stay bound to the durable public preclone records.

Recommended module direction after classification:

```text
combined-operational-public-openvpn-early-reconcile.sh
    -> ovpn-incomplete-start-reconciliation.sh

combined-operational-public-readonly.sh
    -> keep as public-readonly.sh initially, or later split
       saved-profile identity/catalogue from conservative status observation

combined-operational-public-connect.sh
    -> public-session-connect.sh
       (move split-WG public CONNECT coordinator here)

combined-operational-public-disconnect.sh
    -> public-session-convergence.sh
       (keep CLI verb `disconnect`; preserve final override ownership atomically)
```

These are naming/structure conclusions only. R1L does not alter any public marker schema, record state string, hash relationship, source ordering, admission authority, network mutation or runtime behavior.

### 6.14 Composition/dispatcher clarification — runtime composition, loader composition, process initialization, and CLI dispatch

The final boundary review shows that the word **composition** currently refers to two different things that should not be conflated:

1. **runtime lifecycle composition** — functions that sequence already-loaded OVPN lifecycle owners and admission witnesses; and
2. **source/build composition** — loader-only code that establishes exact module definition order and fresh-process initialization.

The released modular and monolithic forms reach the same runtime function graph through different assembly mechanisms.

```text
MODULAR EXECUTION / SOURCE ASSEMBLY

tools/mvc
   |
   `-- combined-controller-wiring.sh              [loader-only]
          |
          +-- combined-operational-public-composition.sh
          |      [loader-only source ordering + runtime glue definitions]
          |          |
          |          +-- modules 001..048 in exact audited order
          |          `-- mvc24pub_process_initialize + fixed runtime roots
          |
          `-- combined-controller-entry.sh        [runtime module 049]


MONOLITH BUILD

monolith-runtime.manifest
   |
   +-- emit runtime modules 001..048 directly
   +-- emit monolith-native equivalents of the public runtime glue
   |      (fixed runtime roots + mvc24pub_process_initialize)
   `-- emit combined-controller-entry.sh as module 049

The two loader files themselves are explicitly excluded from the monolith body.


RUNTIME CALL DIRECTION

CLI dispatcher
   |
   +-- read-only list/status/preflight
   |
   +-- public CONNECT ownership/authority coordinator
   |      |
   |      +-- protected OVPN -> OVPN lifecycle composition spine
   |      +-- protected WG -> protected-WG lifecycle
   |      +-- split WG -> split-WG lifecycle
   |      `-- combined -> OVPN composition then parallel-WG lifecycle
   |
   `-- public session convergence coordinator
          |
          +-- mode-specific WG reconciliation/lifecycle
          `-- OVPN stop/finalization through the same OVPN composition spine
```

This gives three distinct semantic boundaries:

```text
assembly/load order
        !=
public command orchestration
        !=
mode lifecycle composition
```

#### `combined-operational-openvpn-composition.sh` — shared OVPN lifecycle composition spine, not a private-only driver

The file's current C23R/C23U header is materially stale. It says the composition is private and not imported by the public CLI, but the current public composition loader sources it as runtime module 038, and both public CONNECT and public DISCONNECT later redefine its authority aggregation seams.

Its live responsibilities are:

- hold process-local OVPN composition state;
- provide the default offline/private admission modes retained for tests/private tooling;
- provide the admission callbacks consumed by C17/C9/C3/C7/C5/C13/C19/C23T;
- sequence the normal OVPN lifecycle: `start -> protected OVPN observed -> stop with C1 retained -> finalization`;
- provide fresh-process continuation entrypoints for the post-C19/C23T completion tail;
- expose intentionally deny-only authority stubs outside the admitted composition.

The public path does **not** replace every C-stage admission callback. Instead, the callbacks call `mvc24gco_enabled`, and later public modules redefine that one authority aggregator:

```text
openvpn-composition.sh
    mvc24gco_enabled
        = offline/private only

public-connect.sh
    redefines mvc24gco_enabled
        = offline/private + explicit public CONNECT

public-disconnect.sh
    final redefinition
        = offline/private + public CONNECT + public DISCONNECT
```

That final-definition chain is already one of the audited intentional Bash overrides. The composition file should therefore be described as the **shared OVPN session composition spine with default-deny/private base authority**, while the public layers supply the final process-specific authority bindings.

The existing filename is already close to semantic and need not be renamed merely for novelty. If the common `combined-operational-` prefix is later removed, a concise candidate is:

```text
ovpn-session-composition.sh
```

Candidate source-level directions:

| Current symbol | Actual responsibility | Candidate direction |
|---|---|---|
| `mvc24gco_start_once` | Sequence the protected OVPN start composition | `ovpn_session_start_once` |
| `mvc24gco_stop_once` | Sequence C19 stop while retaining C1 | `ovpn_session_stop_once` |
| `mvc24gco_complete_once` | Invoke final session finalization after successful stop | `ovpn_session_finalize_once` |
| `mvc24gco_resume_completion_once` | Resume finalization where C19 completed but C23T intent is absent | `ovpn_session_finalization_resume_once` |
| `mvc24gco_reconcile_completion_once` | Continue an already-published C23T finalization state | `ovpn_session_finalization_continue_once` |
| `mvc24gco_enabled` | Dynamic aggregate authority witness whose final owner depends on source order | `ovpn_session_authority_witness` |

The retained offline/private mode functions should be classified against exact `dev/v2.4.7` callers before any deletion. R1M does not remove them.

#### `combined-operational-public-composition.sh` — loader-only modular composition plus runtime initialization template

This file is **not one of the 49 ordered runtime modules**. `monolith-runtime.manifest` marks it loader-only and excludes it from the monolith body.

In modular execution it has two responsibilities:

1. **source composition:** load the runtime modules in the exact order that establishes the audited final Bash definitions and assert the required public/runtime functions exist;
2. **runtime glue:** define the fixed public-session/WG runtime roots and reset every mutable subsystem to a known fresh-process state before public preflight/connect/disconnect.

The monolith builder deliberately does **not** embed the source loops or project-tree loader logic. It emits modules 001..048 directly from the manifest, then recreates only the runtime-glue functions, then emits module 049.

So `mvc24pub_process_initialize` is a real runtime concept; `mvc24pub_source_module` and `mvc24pub_openvpn_manifest_before_final` are modular-loader mechanics.

Candidate directions:

| Current symbol | Actual responsibility | Candidate direction |
|---|---|---|
| `mvc24pub_openvpn_manifest_before_final` | Modular ordered base-module list, despite the OVPN-centric historical name | `public_runtime_base_modules` |
| `mvc24pub_source_module` | Validate/source one module from the packaged code root | `public_runtime_source_module` |
| `mvc24pub_session_runtime_root` | Fixed public transaction/active-marker root | `public_session_runtime_root` |
| `mvc24pub_wireguard_runtime_root` | Fixed owned-WG runtime root | `wg_runtime_root` |
| `mvc24pub_process_initialize` | Reset all mutable runtime state and rebind trusted packaged seams | `public_process_initialize` |

A later structural cleanup may split **loader mechanics** from **runtime initialization**. If kept together, `public-runtime-composition.sh` is a better conceptual description than treating this as another lifecycle stage.

#### `combined-controller-entry.sh` — CLI dispatcher plus misplaced runtime-root security helpers

The main live responsibility is the user-facing CLI dispatch boundary:

- parse the requested command/mode through the shared parser;
- enforce root requirements for privileged verbs;
- invoke fresh-process initialization before mutable public operations;
- route read-only preflight/list/status;
- invoke the public CONNECT or public session-convergence coordinators;
- convert internal terminal states into user-facing success/failure messages and exit codes.

`mvc24e_c23aw_live_ready` is an **active dispatcher-local call-frame assertion**. Its historical name should become semantic, for example `dispatch_live_authority_witness`. It should not be confused with the actual lower-layer CONNECT/DISCONNECT authority records/tokens established by the public coordinators.

`mvc24e_operational_ready`, by contrast, has no current runtime caller in the exact v2.4.6 source. It is retained only in the modular wiring required-function check and always returns false. It is therefore a **dormant historical broad-readiness stub**, not an active production authority gate. It should be classified for removal/retention before being given a new semantic name.

The file also contains three helpers that are not CLI concerns:

```text
mvc24e_fs_type
mvc24e_runtime_root_valid
mvc24e_production_root_valid
```

`mvc24e_production_root_valid` is consumed by `combined-operational-session-underlay-binding.sh`, so these are live **runtime-root integrity/security witnesses**, not dispatcher helpers. A later cohesion cleanup should move them into a runtime-root validation module rather than forcing them into a `dispatch_*` namespace.

This makes the eventual structural direction:

```text
combined-controller-entry.sh
    -> controller-dispatch.sh
       (error/reporting, preflight adapter, command dispatch,
        dispatcher-local live-call witness)

    + extract
      runtime-root-validation.sh
       (fs type, runtime-root shape/ownership, production /run witness)
```

Candidate source-level directions:

| Current symbol | Actual responsibility | Candidate direction |
|---|---|---|
| `mvc24e_error` | CLI error formatter | `dispatch_error` |
| `mvc24e_c23aw_live_ready` | Prove the current call is the explicit live dispatcher frame | `dispatch_live_authority_witness` |
| `mvc24e_preflight_adapter` | Combined-mode CLI preflight adapter | `dispatch_combined_preflight` |
| `mvc24e_dispatch` | Public CLI verb/mode dispatcher | `controller_dispatch` |
| `mvc24e_fs_type` | Read filesystem type for runtime-root validation | `runtime_root_fs_type` |
| `mvc24e_runtime_root_valid` | Validate strict runtime-root ownership/shape | `runtime_root_valid` |
| `mvc24e_production_root_valid` | Validate `/run` + `/run/mvc-controller` production boundary | `production_runtime_root_witness` |

#### Adjacent loader: `combined-controller-wiring.sh`

Although it is outside the requested three-file runtime review, this file is necessary to understand the boundary correctly. It is also marked loader-only and excluded from the monolith body.

Its modular-only job is simple:

```text
source public runtime composition
source controller entry
assert the expected public/runtime symbols exist
```

It performs no networking mutation and is not a lifecycle coordinator. A future filename such as `public-controller-loader.sh` would describe it more directly if the common historical naming is cleaned.

#### Refactor consequence

The composition/dispatcher review resolves the remaining architecture-level ambiguity before source edits:

- **OVPN composition** is a lower-level lifecycle spine beneath public CONNECT/DISCONNECT.
- **Public composition** is primarily modular source/load-order machinery plus fresh-process runtime initialization, not a network lifecycle stage.
- **Controller entry** is primarily CLI dispatch, but currently also hosts runtime-root integrity helpers that belong elsewhere.
- **Controller wiring** is a loader-only modular bootstrap and should not be confused with runtime composition.
- modular and monolithic builds must continue producing the same final function-definition order even if loader filenames/functions are reorganized.

These are documentation/classification conclusions only. R1M changes no loader order, manifest order, final override owner, authority rule, runtime-root rule, generated monolith behavior or public CLI behavior.

## 7. Historical checkpoint labels still present in production comments

The runtime modules contain 508 references to 54 distinct historical labels:

| Label | Comment occurrences | Classification |
|---|---:|---|
| A1 | 8 | Current stage identifier |
| A2 | 8 | Current stage identifier |
| A3 | 22 | Current stage identifier |
| B1 | 6 | Current stage identifier |
| B2 | 53 | Current stage identifier |
| B3 | 3 | Historical retired release-stage reference |
| B4 | 10 | Historical maintenance identifier; later protected-firewall shorthand |
| C1 | 58 | Current stage identifier |
| C2 | 7 | Current stage identifier |
| C3 | 31 | Current stage identifier |
| C4 | 4 | Current stage identifier |
| C5 | 13 | Current stage identifier |
| C6 | 9 | Current stage identifier |
| C7 | 27 | Current stage identifier |
| C8 | 6 | Current stage identifier |
| C9 | 13 | Current stage identifier |
| C11 | 32 | Current stage identifier |
| C13 | 30 | Current stage identifier |
| C14 | 6 | Current stage identifier |
| C15 | 2 | Current stage identifier |
| C16 | 9 | Current stage identifier |
| C17 | 6 | Current stage identifier |
| C18 | 3 | Current stage identifier |
| C19 | 22 | Current stage identifier |
| C23T | 14 | Current finalization identifier |
| D2 | 2 | Current stage identifier |
| D3 | 3 | Current stage identifier |
| D4 | 27 | Current stage identifier |
| C23AE | 6 | Historical proof/provenance reference |
| C23AG | 1 | Historical checkpoint associated with D2 |
| C23AH | 1 | Historical checkpoint associated with D3 |
| C23AI | 4 | Historical checkpoint associated with D4 |
| C23AR | 3 | Historical private/proof provenance |
| C23AT | 1 | Historical checkpoint in public read-only layer |
| C23AU | 4 | Historical composition/driver provenance |
| C23AX | 1 | Historical read-only correction provenance |
| C23AY | 1 | Historical provenance |
| C23BD | 1 | Historical checkpoint for partial-WG reconciliation |
| C23BE | 5 | Historical public lifecycle checkpoint |
| C23BF | 4 | Historical public hardening checkpoint |
| C23BJ | 1 | Historical checkpoint for standalone protected WG |
| C23BL | 1 | Historical checkpoint for split WG |
| C23O | 1 | Historical provenance |
| C23R | 2 | Historical OVPN composition provenance |
| C23U | 9 | Historical OVPN live-mode provenance |
| C24A | 3 | Historical OVPN-dropout reconciliation provenance |
| Phase A | 2 | Obsolete development-phase wording |
| Phase B | 4 | Obsolete development-phase wording |
| Phase C | 6 | Obsolete development-phase wording |
| Phase D | 2 | Obsolete development-phase wording |
| Stage 2 | 2 | Historical standalone protected-WG label |
| Stage 3 | 1 | Historical split-WG label |
| Stage 6 | 4 | Historical public lifecycle hardening label |
| Stage 7 | 4 | Historical early-OVPN reconciliation label |

The future production comments should explain current invariants and responsibilities. Historical checkpoint names belong in development history or a migration cross-reference, not as the primary explanation of current code.

## 8. Cryptic function namespace inventory

The following table groups **distinct function names** in the exact 49-module runtime by their current prefix. It is intended to size future refactor phases; it is not a proposed one-to-one prefix replacement.

| Current prefix | Distinct functions | Current semantic area | Rename direction |
|---|---:|---|---|
| `mvc24pube` | 72 | Mutation-capable incomplete OVPN-start reconciliation across pre-activation-journal and C7+ ownership windows, including guard/clone cleanup and crash-resumable retirement | `ovpn_incomplete_start_*`, with preclone-specific names where needed |
| `mvc24gd4` | 42 | Mixed namespace: combined parallel-WG lifecycle owner plus shared WG profile/route/hash/observation primitives reused by standalone WG modes | `wg_parallel_*` only for combined lifecycle actions; move shared primitives to responsibility-specific `wg_*` names |
| `mvc24gc23t` | 39 | Finalization state machine: stopped-session reconstruction, post-stop safety, owned-guard release, clone deletion, archive/resume | `session_finalization_*` / phase-specific actions |
| `mvc24gwg` | 35 | Protected-WG lifecycle owner **plus shared owned-WG cleanup/profile-absence helpers reused by split mode** | `wg_protected_*` for protected-only actions; extract shared cleanup to responsibility-specific `wg_*` names |
| `mvc24pubc` | 32 | Public CONNECT ownership/authority coordinator: durable transaction publication/upgrades, OVPN preclone hooks, mode orchestration and same-process failure cleanup | `connect_*` / mode-specific connect and public-session record actions |
| `mvc24pubd` | 32 | Fresh-process public session ownership authentication and convergence across completed, partial, dropout and active states | `session_*` / convergence/rehydration actions; keep CLI verb `disconnect` |
| `mvc24gc19` | 22 | Durable OVPN stop transaction: C11 -> C1 handback, stop intent, one-shot NM disconnect, poststate observation | `ovpn_stop_*` / `ovpn_endpoint_guard_handback_*` |
| `mvc24op` | 21 | **Mixed unrelated operational helpers** | Split by actual responsibility; do not mechanically preserve one prefix |
| `mvc24gb2` | 20 | Host guard transaction/lock/journal | `host_guard_*` / `session_lock_*` |
| `mvc24gco` | 20 | Shared OVPN session lifecycle composition spine plus retained offline/private base modes; public CONNECT/DISCONNECT later extend its authority witness by intentional override | `ovpn_session_*`; name authority aggregation explicitly and preserve override order |
| `mvc24gws` | 20 | Split-WG lifecycle + dedicated split lock; module also contains the public split CONNECT coordinator | `wg_split_*` for lifecycle/lock; move public coordinator to connect responsibility |
| `mvc24b` | 19 | Routing/firewall guard primitives | Name by nft/route policy responsibility |
| `mvc24gc13` | 19 | Durable protected-OUTPUT transition transaction, intent journal, poststate verification and non-authoritative failure diagnostics | `ovpn_output_transition_*` / record-specific names |
| `mvc24gc7` | 19 | Durable OVPN activation transaction / ownership journal / read-only reattachment | `ovpn_activation_transaction_*` / record-specific names |
| `mvc24pubr` | 19 | Combined/D4 WG reconciliation: inventory and converge authenticated partial/dropout WG state to exact C11 + private holds | `wg_parallel_reconcile_*` / state-specific combined-WG actions |
| `mvc24gb1` | 18 | Host guard plan | `host_guard_plan_*` |
| `mvc24ga3` | 16 | Guarded OVPN preparation | `ovpn_profile_preparation_*` |
| `mvc24gc1` | 16 | Pinned OVPN endpoint guard transition | `ovpn_endpoint_guard_*` |
| `mvc24gd2` | 16 | Shared saved-WG profile shape, endpoint resolution and physical-underlay assessment | `wg_saved_profile_*` / `wg_endpoint_*` / underlay-witness names |
| `mvc24gd3` | 16 | Mixed namespace: live shared WG profile/source/prefix helpers plus dormant historical endpoint-route/parallel-guard planning | Split/classify first; common `wg_profile_*`/`wg_*` helpers versus retained combined planning only if still needed |
| `mvc24pub` | 16 | Two read-only families: exact saved-profile identity/catalogue plus conservative baseline/status observation | `saved_profile_*`, `baseline_*`, `public_status_*`; avoid one replacement prefix |
| `mvc24gc5` | 15 | Guarded NetworkManager OVPN activation + immediate active-NM witnesses | `ovpn_nm_activation_*` / witness-specific names |
| `mvc24gb4` | 13 | Surviving host-guard safety/admission helpers plus dormant historical maintenance wrappers | Rename live helpers by purpose; classify/remove dormant wrappers separately |
| `mvc24gc11` | 13 | Prospective protected OVPN OUTPUT policy construction and exact postshape verification | `ovpn_output_policy_plan_*` / policy-specific names |
| `mvc24gc3` | 13 | Guarded OVPN bootstrap transaction + C1 transition record validation/reattachment | `ovpn_bootstrap_*` / `ovpn_bootstrap_record_*` |
| `mvc24gc4` | 13 | Mixed namespace: live OVPN connect preflight plus retained private/local bootstrap admission | `ovpn_preflight_*` for live helpers; legacy admission/status helpers classified separately |
| `mvc24ga` | 12 | NM-native temporary OVPN clone | `ovpn_temporary_clone_*` |
| `mvc24g` | 11 | GDBus primitive adapter | `gdbus_*` |
| `mvc24ga2` | 11 | Temporary OVPN clone hardening | `ovpn_clone_hardening_*` |
| `mvc24gc15` | 11 | Read-only C13 transition intent/candidate validation and exact C1-vs-C11 poststate classification/reattachment | `ovpn_output_transition_*` / classifier-witness-specific names |
| `mvc24gc18` | 11 | Precommit NM/route/DNS stability witness around C13 intent sealing | `ovpn_output_precommit_*` / witness-specific names |
| `mvc24gc2` | 11 | Read-only guard/profile/endpoint/route witnesses | Split by witnessed invariant: `host_guard_*`, `ovpn_prepared_profile_*`, `ovpn_endpoint_route_*` |
| `mvc24gc6` | 11 | Read-only active OVPN NM/tunnel/route observation | `ovpn_active_tunnel_*` / route-specific names |
| `mvc24n` | 11 | NetworkManager backend | `nm_*` |
| `mvc24gc14` | 10 | Saved-source / temporary-derivative NM persistence witness | `ovpn_profile_persistence_*` |
| `mvc24gc16` | 10 | Fixed-path OVPN DNS capture plus post-C13 protected-DNS observation | `ovpn_dns_*` / `ovpn_protected_dns_*` by responsibility |
| `mvc24gc17` | 10 | One-shot C9 -> C13(C18) -> C16 protected-start orchestration; no independent durable journal | `ovpn_protected_start_sequence_*` / orchestration-specific names |
| `mvc24gc8` | 10 | OVPN authentication / secret-policy metadata preflight | `ovpn_credential_metadata_*` |
| `mvc24` | 9 | Generic CLI/profile helpers | Name by parser/value responsibility |
| `mvc24c` | 9 | Read-only preflight/routing semantics | Name by concrete preflight responsibility |
| `mvc24gc9` | 9 | Guarded C3 -> credential/persistence checks -> C7 activation composition | `ovpn_guarded_activation_*` |
| `mvc24ag2d` | 8 | Host DNS evidence | `host_dns_*` |
| `mvc24d` | 8 | Protected DNS/resolution helpers | `dns_*` / endpoint-resolution-specific names |
| `mvc24e` | 8 | Mixed namespace: public CLI dispatch/call-frame witness plus live runtime-root integrity helpers and one dormant broad-readiness stub | `dispatch_*` for CLI; extract `runtime_root_*`; classify dormant readiness stub separately |
| `wg23` | 7 | WG peer parsing/endpoint helpers | `wg_peer_*` / `wg_endpoint_*` |
| `mvc24gs` | 2 | GDBus GetSettings capture | `gdbus_settings_*` |
| `mvc24gcu` | 1 | Historical/private live-admission hook | Investigate/remove or semantic name after caller analysis |

### 8.1 Why no universal replacement prefix is proposed

There should be no mechanical rule such as:

```text
mvc24gc13_* -> output_guard_*
```

for every function.

A function such as an SHA validator, runtime-path accessor, policy constructor, post-state witness, or mutation command should be named for that specific responsibility. The table only defines semantic families so that future rename work can be bounded.

### 8.2 Uppercase globals need the same treatment

The runtime has 332 distinct uppercase version-coded identifiers. Future names should describe the value:

```text
MVC24GC23T_TOPOLOGY_DRIFT
```

should eventually become a name conveying “finalization topology drift” (exact spelling to be agreed), not merely `MVC_GC23T_TOPOLOGY_DRIFT`.

Likewise:

```text
MVC24PUBC_OVPN_UUID
```

should eventually become a value-oriented name such as `CONNECT_OVPN_UUID` or another contextually precise alternative, depending on scope.

Global renaming should follow function/stage vocabulary agreement rather than precede it.

## 9. All 49 runtime modules: responsibility map

This table records **manifest definition order**, not runtime execution order.

| # | Current module | Semantic responsibility | Naming assessment |
|---:|---|---|---|
| 001 | `dual-session.sh` | CLI/mode/profile parsing and foundational session-state helpers | Filename is broad; comments are stale “Phase A development” wording |
| 002 | `wireguard-peers.sh` | Strict WG multi-peer IPv4 endpoint parsing | Mostly semantic; internal `wg23*` namespace is version-coded |
| 003 | `combined-routing-guard.sh` | Route/firewall guard primitives and policy rendering/validation | Semantic-ish filename; stale “Phase B offline development” comments |
| 004 | `combined-dbus-gdbus-portable.sh` | Read-only typed GDBus primitive adapter | Responsibility is understandable; stale “not wired” comment |
| 005 | `combined-dbus-gdbus-settings.sh` | Typed NM GetSettings capture/decoding support | Mostly semantic |
| 006 | `combined-protected-dns.sh` | Protected WG endpoint-resolution and DNS safety helpers | Semantic-ish; stale “development only/not wired” comments |
| 007 | `combined-activation-v2-openvpn-host-dns-evidence.sh` | Direct host/NSS DNS evidence used by protected OVPN flow | Version encoded in filename; header incorrectly claims not loaded |
| 008 | `combined-operational-nm-owner-identity.sh` | NetworkManager D-Bus owner identity witness | Semantic |
| 009 | `combined-operational-ovpn-remote-candidate-plan.sh` | Strict OVPN remote source-list validation and explicit endpoint candidate planning | Semantic filename; header still uses development step code `2B2C3F5` |
| 010 | `combined-operational-ovpn-derivative-preview.sh` | Read-only typed projection of an OVPN source into prepared-derivative settings | Semantic filename; header uses `2B2C3F6` |
| 011 | `combined-operational-preclone-quarantine-offline.sh` | Read-only nft shape validation/reference batch export used in guard preparation | Name contains historical/offline wording; header uses `Agent 4, Step 2B2C3F14` |
| 012 | `combined-operational-host-guard-plan.sh` | B1 read-only host guard/quarantine plan | Filename already semantic; symbols/comments retain B1 |
| 013 | `combined-operational-host-guard-transaction.sh` | B2 owned guard installation, lock, attestation and reattachment | Filename already semantic; symbols/comments retain B2 |
| 014 | `combined-operational-host-guard-acceptance.sh` | Surviving host-guard scope/underlay/no-active-VPN safety checks plus dormant historical B4 maintenance wrappers | Filename semantic but module mixes live safety/admission helpers with a retired B3 release dependency |
| 015 | `combined-operational-ovpn-native-clone-adapter.sh` | A1 NM-native temporary OVPN clone | Semantic filename; header/symbols retain A1 |
| 016 | `combined-operational-ovpn-temporary-harden.sh` | A2 hardening/readback of temporary OVPN clone | Semantic filename; header/symbols retain A2 |
| 017 | `combined-operational-ovpn-guarded-prepare.sh` | A3 guarded composition of clone + hardening | Semantic filename; header/symbols retain A3 |
| 018 | `combined-operational-c1-bootstrap-transition.sh` | Transition bootstrap firewall to permit pinned OVPN transport endpoint | **Stage-coded filename; rename required** |
| 019 | `combined-operational-c2-identity-binding.sh` | Reusable read-only witnesses for B2 lock/guard, prepared OVPN profile shape, endpoint route and fresh endpoint identity | **Stage-coded filename; `identity-binding` understates its broader witness role** |
| 020 | `combined-operational-c3-held-lifecycle.sh` | Guarded OVPN bootstrap transaction, durable C1 transition-record validation and fresh-process read-only reattachment | **Stage-coded and vague filename; `held-lifecycle` does not describe the bootstrap/record role** |
| 021 | `combined-operational-c5-openvpn-activation.sh` | Guarded NetworkManager activation primitive plus immediate exact-NM active witness for the prepared OVPN clone | **Stage-coded filename; `openvpn-activation` is broadly right but does not reveal that C7 owns the transaction** |
| 022 | `combined-operational-c6-active-tunnel-observation.sh` | Read-only stable NM active-VPN/IP4Config/default and kernel tun/underlay route observation | **Stage-coded filename; semantic tail is already accurate once the C6 code is removed** |
| 023 | `combined-operational-c7-sameboot-activation-reconciliation.sh` | Durable activation-attempt journal, C5+C6 orchestration and fresh-process read-only reattachment | **Stage-coded filename; `sameboot-reconciliation` understates its primary transaction/ownership role** |
| 024 | `combined-operational-c8-credential-custody-preflight.sh` | Read-only source/clone authentication and secret-policy metadata continuity preflight | **Stage-coded filename; `credential-custody` overstates what metadata can prove** |
| 025 | `combined-operational-c14-nm-native-custody.sh` | Witness saved-source versus UNSAVED/non-generated temporary-derivative NM persistence state | **Stage-coded filename; `custody` is vague compared with the actual Settings.Connection.Flags proof** |
| 026 | `combined-operational-c9-held-activation-sequence.sh` | Compose C3 bootstrap, C8 credential metadata, C14 profile persistence and C7 activation under one held guard transaction | **Stage-coded filename; `held-activation-sequence` hides the bootstrap-to-C1-guard composition boundary** |
| 027 | `combined-operational-c11-tunnel-egress-candidate.sh` | Construct and exactly verify the prospective protected OVPN OUTPUT policy without committing it | **Stage-coded filename; semantic responsibility is a policy plan/candidate, not a transaction** |
| 028 | `combined-operational-c16-protected-dns-acceptance.sh` | Fixed-path DNS capture plus read-only post-C13 protected-DNS/NM/route/nft stability observation | **Stage-coded filename; `acceptance` overstates a bounded observation and the reusable DNS-capture primitive also serves C18** |
| 029 | `combined-operational-c18-precommit-dns-gate.sh` | Two-phase read-only NM/route/DNS stability witness before and after C13 intent sealing, immediately ahead of nft commit | **Stage-coded filename; `dns-gate` understates the NM/route/guard/intent stability contract** |
| 030 | `combined-operational-c13-journalled-output-commit.sh` | Durable protected-OUTPUT transition transaction: candidate generation, intent publication, C18 precommit witnesses, single nft commit, exact poststate observation and failure diagnostics | **Stage-coded filename; `commit` understates its transaction/ownership and recovery-record role** |
| 031 | `combined-operational-c15-output-reattachment.sh` | Read-only C13 intent/candidate reattachment and exact C1-vs-C11 OUTPUT-transition state classification | **Stage-coded filename; `reattachment` is only part of the responsibility and `reconcile` can imply mutation that C15 deliberately does not perform** |
| 032 | `combined-operational-c17-held-openvpn-vertical.sh` | One-shot C9 -> C13(C18) -> C16 protected-OVPN start sequence under one held B2 context | **Stage-coded and development-jargon filename; `vertical` hides that this is an orchestration layer rather than another durable transaction owner** |
| 033 | `combined-operational-c19-protected-openvpn-stop.sh` | Durable C11 -> C1 handback/OVPN-stop transaction, including normal and truthful already-absent ownership records | **Stage-coded filename; `protected-openvpn-stop` misses the durable handback transaction/ownership role** |
| 034 | `combined-operational-c23t-session-finalize.sh` | Finalization state machine: stopped-session reconstruction, safe convergence, owned-guard release, exact clone deletion, crash-resumable archive/retirement | **Historical checkpoint in filename; semantic tail is useful but `C23T` must disappear** |
| 035 | `combined-operational-c4-local-admission.sh` | Live public OVPN connect preflight plus retained interactive local bootstrap-admission/status surface | **Stage-coded filename and mixed responsibilities; caller classification now shows the live preflight should be separated semantically from the legacy private surface** |
| 036 | `combined-preflight.sh` | General read-only preflight helpers | Semantic but broad; stale “Phase C” comment |
| 037 | `combined-networkmanager-backend.sh` | NetworkManager profile/backend primitives | Semantic; stale “development only” comment |
| 038 | `combined-operational-openvpn-composition.sh` | Shared OVPN session composition spine: start/stop/finalization sequencing plus base admission callbacks whose aggregate authority is extended later by public CONNECT/DISCONNECT overrides | **Filename is broadly semantic; header is materially stale because it still claims private-only/no-public import. Preserve dynamic override chain** |
| 039 | `combined-operational-d2-wireguard-semantic-readonly.sh` | Shared read-only saved-WG profile + endpoint-underlay assessment used by all WG-capable public modes | **Stage-coded filename and obsolete first-dual-vertical header; semantic responsibility is shared WG preflight, not a combined-only D2 stage** |
| 040 | `combined-operational-d3-wireguard-parallel-plan.sh` | Mixed: live common WG profile/source/prefix helpers and pinned-profile builder plus uncalled historical endpoint-route/parallel-guard planning | **Do not direct-rename as `wg-parallel-plan`; split/classify live common helpers from dormant/combined-specific artifacts first** |
| 041 | `combined-operational-d4-wireguard-parallel-live.sh` | Combined parallel-WG start/teardown lifecycle plus shared WG runtime primitives reused by standalone protected/split modes | **Stage-coded filename and stale private-only header; combined lifecycle is semantic, but whole-file `wg_parallel_*` renaming would misname shared primitives** |
| 042 | `combined-operational-wireguard-protected.sh` | Standalone protected-WG kill-switched lifecycle, B2/guard release/finalization, plus shared owned-WG cleanup primitives reused by split mode | **Filename is broadly semantic, but shared cleanup helpers should be extracted/named generically; header still uses C23BJ Stage 2** |
| 043 | `combined-operational-wireguard-split.sh` | Standalone split-WG lifecycle with dedicated split lock and no host guard; also contains the public split CONNECT coordinator | **Filename is broadly semantic, but public connect orchestration should move out; header still uses C23BL Stage 3** |
| 044 | `combined-operational-public-reconcile.sh` | Combined/D4 WG reconciliation: authenticate/inventory WG residue and converge partial-start/OVPN-loss states to no WG residue + exact C11 + private holds | **`public-reconcile` is too broad; current runtime callers are combined-mode only. Candidate concept: `wg-parallel-reconciliation`** |
| 045 | `combined-operational-public-openvpn-early-reconcile.sh` | Mutation-capable incomplete OVPN-start reconciliation across pre-C7/pre-activation-journal and C7+ ownership: exact clone/guard convergence plus crash-resumable journal retirement | **`early` understates the C7+/optional-C13 path; candidate concept `ovpn-incomplete-start-reconciliation`** |
| 046 | `combined-operational-public-readonly.sh` | Exact saved-profile identity/catalogue helpers plus conservative clean-baseline/status observation; no lifecycle authority | **Broad but semantic; may later split profile identity from status observation; header still uses C23AT/C23AX** |
| 047 | `combined-operational-public-connect.sh` | Public CONNECT ownership/authority coordinator: pre-mutation transaction, OVPN preclone hooks, mode lifecycle dispatch, transaction upgrades, combined active publication and same-process cleanup | **Semantically coherent but `Stage 6` header is stale; move split-WG public CONNECT wrapper here. Candidate `public-session-connect.sh`** |
| 048 | `combined-operational-public-disconnect.sh` | Fresh-process public session ownership authentication/convergence across completed markers, partial starts, WG/OVPN dropout, active teardown and finalization | **`disconnect` is the CLI verb but understates the internal convergence/retirement role; candidate `public-session-convergence.sh`; final override owner for key admission seams** |
| 049 | `combined-controller-entry.sh` | Public CLI dispatch/reporting and dispatcher-local live-call witness, plus misplaced runtime-root integrity helpers used outside CLI dispatch | **Mixed responsibility: keep/rename dispatch surface semantically, but extract runtime-root validation rather than giving it `dispatch_*` names; dormant broad readiness stub needs classification** |

### 9.1 Loader-only production composition files outside the 49-module runtime

Two production loader files are intentionally excluded from the monolith runtime body and therefore do not appear in the 49-module table:

| Loader-only file | Modular responsibility | Monolith treatment | Semantic direction |
|---|---|---|---|
| `combined-operational-public-composition.sh` | Establish exact module source order, validate required functions, define fixed runtime roots and fresh-process initialization | Source loops excluded; runtime roots + `mvc24pub_process_initialize` recreated as generated monolith glue | Separate/describe loader mechanics from `public_process_initialize`; candidate `public-runtime-composition.sh` if retained together |
| `combined-controller-wiring.sh` | Top-level modular loader: source public composition then controller entry and assert required public/runtime symbols | Entire file excluded; build emits equivalent runtime modules/glue/dispatcher directly | `public-controller-loader.sh` |

These files are still security/reproducibility relevant because their modular source order must agree with the manifest/monolith final-definition order. “Loader-only” means **not embedded as runtime source**, not “unimportant”.

## 10. Provisional stage-coded module rename map

These are discussion candidates only.

| Current filename | Candidate semantic filename |
|---|---|
| `combined-operational-c1-bootstrap-transition.sh` | `ovpn-endpoint-guard-transition.sh` |
| `combined-operational-c2-identity-binding.sh` | `ovpn-preparation-witnesses.sh` |
| `combined-operational-c3-held-lifecycle.sh` | `ovpn-bootstrap-transaction.sh` |
| `combined-operational-c4-local-admission.sh` | Prefer split/classification: live `ovpn-connect-preflight.sh`; retain `ovpn-bootstrap-local-admission.sh` only if current-source caller review proves the private interactive path still intentionally supported |
| `combined-operational-c5-openvpn-activation.sh` | `ovpn-nm-activation.sh` |
| `combined-operational-c6-active-tunnel-observation.sh` | `ovpn-active-tunnel-observation.sh` |
| `combined-operational-c7-sameboot-activation-reconciliation.sh` | `ovpn-activation-transaction.sh` |
| `combined-operational-c8-credential-custody-preflight.sh` | `ovpn-credential-metadata-preflight.sh` |
| `combined-operational-c9-held-activation-sequence.sh` | `ovpn-guarded-activation-sequence.sh` |
| `combined-operational-c11-tunnel-egress-candidate.sh` | `ovpn-output-policy-plan.sh` |
| `combined-operational-c13-journalled-output-commit.sh` | `ovpn-output-transition-transaction.sh` |
| `combined-operational-c14-nm-native-custody.sh` | `ovpn-profile-persistence-witness.sh` |
| `combined-operational-c15-output-reattachment.sh` | `ovpn-output-transition-state-witness.sh` |
| `combined-operational-c16-protected-dns-acceptance.sh` | `ovpn-protected-dns-observation.sh` |
| `combined-operational-c17-held-openvpn-vertical.sh` | `ovpn-protected-start-sequence.sh` |
| `combined-operational-c18-precommit-dns-gate.sh` | `ovpn-output-precommit-witness.sh` |
| `combined-operational-c19-protected-openvpn-stop.sh` | `ovpn-stop-transaction.sh` |
| `combined-operational-c23t-session-finalize.sh` | `session-finalization.sh` |
| `combined-operational-d2-wireguard-semantic-readonly.sh` | `wg-saved-profile-assessment.sh` |
| `combined-operational-d3-wireguard-parallel-plan.sh` | **Split/classify first**: live shared WG profile-semantics/pinned-profile helpers; retain a `wg-parallel-guard-plan` surface only if current-source dead-code review proves it is still needed |
| `combined-operational-d4-wireguard-parallel-live.sh` | Prefer split: combined owner `wg-parallel-session-lifecycle.sh`; extract/name shared WG runtime primitives separately where practical |

A separate decision is needed later about whether the common `combined-operational-` filename prefix itself adds useful information. R1 does **not** assume it should be removed.

## 11. Production comments that currently misdescribe production code

Several loaded runtime modules still present themselves as prototypes, offline experiments, or future integrations even though they are manifest-declared production inputs.

Examples:

| Module | Current misleading wording | Future direction |
|---|---|---|
| `dual-session.sh` | `Phase A (development library)` | Describe current CLI/session model responsibility |
| `combined-routing-guard.sh` | `Phase B (OFFLINE DEVELOPMENT LIBRARY)` / `future integration` | Describe current route/nft guard primitives and invariants |
| `combined-dbus-gdbus-portable.sh` | `OFFLINE MIGRATION WORK: not wired to the operational controller` | Describe current runtime GDBus adapter role |
| `combined-protected-dns.sh` | `DEVELOPMENT COMPONENT ONLY: not wired to a live controller` | Describe current protected endpoint-resolution role |
| `combined-activation-v2-openvpn-host-dns-evidence.sh` | `OFFLINE / READ ONLY. Not loaded by mvc.` | Describe actual loaded host DNS evidence role |
| `combined-networkmanager-backend.sh` | `DEVELOPMENT COMPONENT ONLY: Never load/install on production networking.` | Describe current NM backend responsibility and mutation boundaries accurately |
| `combined-operational-ovpn-native-clone-adapter.sh` | `Not sourced/wired ... UNREACHABLE on a real host` | Describe the live A3 inner clone primitive, its guard/source witnesses, and public preclone ownership hooks |
| `combined-operational-ovpn-temporary-harden.sh` | `NOT wired to the public controller`; callbacks described as permanent denials | Describe the live A3 inner hardening/readback primitive; callbacks are deliberately overridden by A3 |
| `combined-operational-ovpn-guarded-prepare.sh` | `No public controller integration`; guard integration described as missing/pending | Describe the current production OVPN preparation transaction and its C2-backed guard witness |
| `combined-operational-c2-identity-binding.sh` | `No public CLI imports this module` and framing as a private C2 gate | Describe its current reusable read-only witness role across preparation/public ownership/activation paths |
| `combined-operational-c3-held-lifecycle.sh` | `NOT sourced by ... any production host driver`; admission witness described as unconditional denial | Describe the live OVPN bootstrap transaction, durable C1 record validation, read-only reattachment, and intentional admission-witness overrides |
| `combined-operational-c5-openvpn-activation.sh` | `PRIVATE, OFFLINE-ONLY`; `No public driver imports this file`; admission described as permanently denied | Describe the guarded NM activation primitive used by the production activation transaction; keep its explicit limits (NM-active is not traffic/DNS/peer proof) |
| `combined-operational-c6-active-tunnel-observation.sh` | `No host or public driver imports this file` | Describe the production read-only active-tunnel observation used by C7 and activation reattachment; retain the no-traffic/no-DNS/no-mutation boundary |
| `combined-operational-c7-sameboot-activation-reconciliation.sh` | `PRIVATE and NON-ADMITTING`; `No production driver imports this file`; `attempt_once` described as unreachable | Describe the live activation transaction/ownership record, intentional admission override, C5+C6 orchestration and fresh-process read-only reattachment |
| `combined-operational-c8-credential-custody-preflight.sh` | `PRIVATE NON-ADMITTING`; `Do not source it from public/real-host entry points` | Describe the live read-only credential-policy metadata check invoked by C9; retain the explicit no-secret/no-delivery/no-prompt-proof limitations |
| `combined-operational-c14-nm-native-custody.sh` | Framed only as a private C14 witness | Describe the live saved-source/temporary-derivative NM persistence witness invoked by C9; retain its warning that UNSAVED alone is not proof of no backing file |
| `combined-operational-c9-held-activation-sequence.sh` | `PRIVATE, NON-ADMITTING`; `NOT imported by a host or public entry point` | Describe the live guarded bootstrap-to-activation composition used beneath C17/public connect and the intentional admission override chain |
| `combined-operational-c11-tunnel-egress-candidate.sh` | Says it has `no host/production entry point` | Describe the live prospective protected-OUTPUT policy planner invoked inside C13; retain its explicit no-commit/no-traffic authority boundary |
| `combined-operational-c18-precommit-dns-gate.sh` | Framed as a private DNS gate | Describe the live two-phase NM/route/DNS/guard/intent stability witness used immediately around C13 intent publication |
| `combined-operational-c13-journalled-output-commit.sh` | `NOT imported by any host/public entrypoint`; `execute_once` described as deliberately `UNREACHABLE on physical hosts` | Describe the live durable OUTPUT-transition transaction invoked by C17 through the composition admission override; retain at-most-once, fail-closed and no-traffic-authority limits |
| `combined-operational-c15-output-reattachment.sh` | `PRIVATE` and says no host/public tool sources it | Describe the live read-only C13 transition state witness/classifier whose intent/candidate helpers are consumed by public reconciliation, disconnect and finalization; retain its strict no-mutation/no-retry boundary |
| `combined-operational-c16-protected-dns-acceptance.sh` | Says no real-host entry point imports it and frames the result as private acceptance evidence | Describe the live fixed-path DNS evidence primitive and post-C13 protected-DNS observer used by C18/C17/public re-observation; keep the bounded-observation/no-authority limits |
| `combined-operational-c17-held-openvpn-vertical.sh` | `PRIVATE, DEFAULT-DENY`; `NOT imported by any production/public tool` | Describe the live protected-start sequence invoked by the OVPN composition layer, including its intentional admission override and its role as orchestration rather than a durable transaction owner |
| `combined-operational-c19-protected-openvpn-stop.sh` | `Release-critical disconnect component; NOT imported by a public or host entry`; `No public entry point` | Describe the live durable OVPN-stop/handback transaction invoked through composition and the C19 ownership helpers reused directly by public disconnect/dropout reconciliation; retain the explicit C1-retained/no-release boundary |
| `combined-operational-c23t-session-finalize.sh` | `PRIVATE / DEFAULT-DENY`; says it has no public/live admission | Describe the live session-finalization state machine reached through composition/public disconnect recovery: reconstruct stopped ownership, safely release guard, delete exact clone, archive/retire journals and resume without blind retry |
| `combined-operational-d2-wireguard-semantic-readonly.sh` | `first physically testable WG+OpenVPN vertical`; `first prototype` framing | Describe the shared saved-WG profile/endpoint-underlay assessment now reused by combined, protected-WG and split-WG modes |
| `combined-operational-d3-wireguard-parallel-plan.sh` | `first parallel WireGuard+OpenVPN stage`; presents all contents as one future/non-admitting plan | Describe the live common WG profile/source/prefix primitives accurately; classify the currently uncalled route-plan/parallel-guard preview separately |
| `combined-operational-d4-wireguard-parallel-live.sh` | `PRIVATE`; `NOT part of the public mvc CLI`; authority said to exist only through the old local-console driver | Describe the production combined parallel-WG lifecycle, shared runtime primitives, public authority override chain and fail-closed teardown invariants |
| `combined-operational-openvpn-composition.sh` | `PRIVATE OpenVPN-only composition spine`; says it is not imported by the public CLI | Describe the shared production OVPN session composition spine, retained private/offline base modes, and the later public CONNECT/DISCONNECT extensions of its aggregate authority witness |
| `combined-operational-public-composition.sh` | Historical C23AT/C23AY loader framing; name implies runtime lifecycle composition | Describe loader-only modular source ordering separately from the real fresh-process runtime initialization/root glue copied into the monolith |
| `combined-controller-entry.sh` | Legacy/v2.4/C23AW framing; broad operational gate commentary no longer matches live authority structure | Describe current CLI dispatch/reporting and dispatcher-local live-call witness; move runtime-root validation commentary/helpers to their own responsibility |
| `combined-controller-wiring.sh` | `minimal public production loader` is broadly correct but does not state its explicit monolith exclusion/equivalence role | Describe it as modular-only top-level loader whose source-order/function contract is reproduced by the monolith build |
| `combined-operational-ovpn-remote-candidate-plan.sh` | `Step 2B2C3F5` | Describe current source-list validation/candidate planning |
| `combined-operational-ovpn-derivative-preview.sh` | `Step 2B2C3F6` | Describe current read-only derivative projection |
| `combined-operational-preclone-quarantine-offline.sh` | `Agent 4, Step 2B2C3F14` | Describe current nft shape/reference-batch role |
| `combined-operational-public-connect.sh` | `C23BE + C23BF Stage 6`; comments still frame later hardening as the primary identity | Describe durable public CONNECT ownership publication, process-local authority binding, mode orchestration, OVPN preclone ownership hooks and same-process authenticated cleanup |
| `combined-operational-public-disconnect.sh` | `C23BE + C23BF Stage 6`; fresh-process role described through historical stage terminology | Describe fresh-process public session authentication/convergence across partial/active/dropout/completed states and its final override ownership |
| `combined-operational-public-readonly.sh` | `C23AT` / `C23AX` historical checkpoint framing | Describe exact saved-profile identity/catalogue helpers and deliberately conservative baseline/status observation |
| `combined-operational-public-openvpn-early-reconcile.sh` | `C23BE + C23BF Stage 7`; `early` framing obscures the C7+/optional-C13 cleanup path | Describe the two authenticated incomplete-start ownership windows, durable cleanup intents, C11->C1 handback when needed, exact clone/guard cleanup and crash-resumable retirement |
| protected WG | `C23BJ Stage 2` | Describe the live protected-WG kill-switched lifecycle, its B2/guard release boundaries and shared cleanup helpers |
| split WG | `C23BL Stage 3` | Describe the live no-guard split-WG lifecycle, dedicated split lock and public-connect boundary |
| `combined-operational-public-reconcile.sh` | `C23BD` partial-start framing no longer covers OVPN-dropout/convergence callers | Describe combined/D4 WG reconciliation to the C11 + private-hold handoff; classify the currently uncalled inverse-dropout helpers separately |

This is a strong candidate for the first source-changing readability phase because comments can be corrected without changing symbol linkage or serialized formats. It should still be done in bounded groups and reviewed against current call sites.

## 12. Historical names leaking into runtime states and diagnostics

Not every historical-looking string is equally safe to change.

The audit identifies three classes:

### 12.1 Comments and human-facing diagnostic text

These are generally the safest future cleanup targets. Examples include descriptions such as `C23BE`, `Stage 6`, and gate names printed only for human diagnostics.

They should eventually describe semantic state, for example “OVPN endpoint guard” rather than “C1”, where no compatibility contract exists.

### 12.2 Internal transient state values

Values such as stage/status strings may be consumed across functions/tests within one runtime. They can often be renamed, but the consumer graph must be inventoried first.

They should not be changed casually together with function renames because doing so makes regressions harder to isolate.

### 12.3 Persistent authenticated records / recovery-consumed schemas

These include record magic, journal fields, hashes over serialized evidence, and data consumed by independent recovery tools.

They are protocol/schema work, not merely readability work.

Some current fields still use historical labels such as `c1`, `c7`, `d4_intent_sha`, etc. Even where a semantic replacement would be nicer, those changes must be treated as an explicit schema migration with producer/consumer/recovery tests.

**Recommendation:** leave persistent record formats untouched during the first symbol/module readability phases.

## 13. Special cases requiring design decisions before renaming

### 13.1 `mvc24op` is not one subsystem

The `mvc24op*` family spans multiple operational helper responsibilities such as NM owner identity, OVPN remote planning/preview, and quarantine-related helpers.

It should **not** become a single replacement family such as `operational_*`. Each helper should move into the semantic family of the data or action it represents.

### 13.2 C4 contains one live preflight responsibility and one retained legacy admission surface

The C4 review resolves the earlier ambiguity. The live production responsibility is `mvc24gc4_preflight`: public OpenVPN-only and combined-mode preflight call it before any host mutation. It proves the source UUID is valid, execution is local/root-scoped, no VPN is active, the installed emergency rollback tool has the expected identity, no controller runtime already exists, the complete connect-time dependency inventory is available, the saved OpenVPN source can produce an acceptable derivative preview, exactly one physical underlay can be identified, and the NetworkManager session owner is root. Its successful products are read-only preflight evidence (`MVC24GC4_IFACE`, `MVC24GC4_NM_OWNER`, `MVC24GC4_PREFLIGHT_STAGE=ready`), not activation authority.

The same module still carries the older private C4 host-admission experiment: `mvc24gc4_confirm`, the C4 override of `mvc24gc3_admission_witness`, `mvc24gc4_prepare_once`, `mvc24gc4_status_readonly`, and deny-only `mvc24gc4_authorize_*` stubs. In the retained generated-runtime caller scan, `mvc24gc4_preflight` has external public callers while `prepare_once`, `status_readonly` and `confirm` have no external call sites; the interactive path only calls itself internally. Historical C4 documentation confirms that this path was created as a deliberately local, operator-confirmed B2 -> A3 -> C1 bootstrap before public connect existed.

Current 2.4.6 handoff evidence independently confirms that C4 remained part of **public source admission/preflight**: R1 temporarily added a TCP-only operational transport gate there, and R2 removed that temporary restriction only after the complete protected firewall lifecycle became transport-aware. That reinforces that the live semantic concept is **OpenVPN connect preflight**, not `local admission`.

**Recommendation:** do not force one semantic rename over the mixed file. During implementation, first re-run the caller scan against the exact `dev/v2.4.7` source. If the historical interactive surface is still uncalled, remove/archive it in a separately approved dead-code checkpoint or move it out of the production runtime. The live helpers can then form `ovpn-connect-preflight.sh`. If the private local bootstrap path is intentionally retained, give it a separate `ovpn-bootstrap-local-admission` identity instead of sharing the preflight namespace. No deletion or split is authorized by R1.

### 13.3 Surviving B4 maintenance wrappers need dead-code analysis

Historical evidence now establishes that B3 was the normal owned host-guard release/runtime-retirement stage and B4 was the interactive maintenance safety/orchestration wrapper around B2/B3. B3 itself is retired from the current source. The surviving B4 module still retains an undefined B3 release dependency in an apparently uncalled maintenance path.

Before semantic renaming, separate the genuinely live B4-derived admission/safety helpers from dormant install/release/status wrappers. Do not recreate B3 merely to satisfy historical structure, and do not use `B4` as the semantic name for the protected firewall state.

### 13.4 A1/A2/A3 use intentional definition overrides as dependency injection

The A-family is a concrete example of why a semantic rename cannot be performed file-by-file. Seven preparation callbacks are intentionally redefined later in composition order:

- A1 guard/source witnesses are replaced by A3-backed witnesses;
- A2 guard/source/readback callbacks are replaced by A3-backed implementations;
- A1 preclone ownership hooks are replaced again by the public connect module.

The final callable owner therefore depends on source order. When this subsystem is eventually renamed, each override chain must move atomically and structural-equivalence tests must continue proving the final owners. The callbacks should retain names that reveal their role as witnesses/hooks rather than being flattened into generic helper names.

### 13.5 Intentional Bash overrides are architecture, not incidental duplication

The structural-equivalence regression records 18 intentional override chains:

```text
mvc24ga2_capture_readback
mvc24ga2_guard_witness
mvc24ga2_source_witness
mvc24ga_live_guard_witness
mvc24ga_nm_source_witness
mvc24ga_postclone_identity_hook
mvc24ga_preclone_intent_hook
mvc24gc13_admission_witness
mvc24gc17_admission_witness
mvc24gc19_admission_witness
mvc24gc23t_admission_witness
mvc24gc3_admission_witness
mvc24gc5_admission_witness
mvc24gc7_admission_witness
mvc24gc9_admission_witness
mvc24gco_enabled
mvc24gd4_authority_witness
mvc24gd4_post_openvpn_cleanup_witness
```

Any function rename involving these must preserve both the earlier definition(s) and the audited final owner in the same bounded checkpoint. Renaming only one side could silently change which function wins.

### 13.6 Six monolith seam functions are deliberately excluded from the 773-function parity set

The structural test excludes:

```text
mvc24gs_capture_settings
mvc24gb2_batch_valid
mvc24gc3_execute_once
mvc24gwg_policy_file
mvc24gc4_recovery_installed
mvc24gc4_source_preview
```

Future rename work must update the structural test intentionally rather than assuming its function discovery is generic.

### 13.7 C13 names straddle source readability and a recovery schema boundary

C13 contains both ordinary Bash identifiers and a durable authenticated record consumed by C15, C16, C19 and public incomplete-start reconciliation. Function/module names can eventually be changed mechanically with their callers, but record magic and serialized fields such as `mvc-c13-output-transition-attempt-v1`, `c7=`, `c1=`, `candidate_sha=`, `tunnel=...|source=...` and `nm_owner=` are recovery protocol fields.

Do not rename those serialized values merely to remove `C13`/`C1`/`C7` vocabulary. Any such change is a schema migration requiring coordinated producer, consumer, recovery and interrupted-transition tests. The readability refactor should first improve source-level names around the unchanged record format.


### 13.8 C15 is a classifier/witness even though public reconcilers consume it

C15 is used by recovery and disconnect paths, but the module itself deliberately performs no convergence mutation. Its strongest operation is classification: authenticate the C13 intent and regenerated candidate, prove active NM/route/profile continuity, then distinguish exact C1 from exact C11 while preserving all ambiguity evidence.

Future naming should therefore avoid verbs such as `repair`, `rollback`, `restore` or a bare `reconcile` for C15's core functions. Those verbs belong to the public layers that decide what mutation to perform **after** C15 has classified the state. This separation makes the ownership boundary clearer and prevents a read-only witness from sounding like a recovery executor.

### 13.9 C19/C23T source names sit above a persistent finalization protocol

C19 and C23T are especially important examples of the source-name/schema boundary. Their Bash function/module names are ordinary implementation vocabulary and can eventually be renamed with callers. Their persistent same-boot records, however, form an authenticated crash-recovery protocol spanning public disconnect, finalization and archived-session validation.

Current record families include the normal C19 stop record, the truthful already-absent OpenVPN record, C23T guard-release intent, C23T clone-delete intent and C23T archive plan. Their magic strings and fields bind hashes of earlier C1/C7/C13/C19 records, exact clone/NM identity, mutation batches and later intents. C23T's resume logic uses **presence of those records** to decide whether a mutation has never started or has an ambiguous outcome that must not be retried.

Consequently, do not mechanically replace historical labels inside serialized values such as `mvc-c19-openvpn-stop-v1`, `mvc-c24a-openvpn-absent-stop-v1`, `mvc-c23t-release-intent-v1`, `mvc-c23t-clone-delete-intent-v1` or `mvc-c23t-archive-plan-v1`. The same applies to their ordered field names and hash relationships. Any cleanup there is a coordinated schema migration across producers, public disconnect/reconciliation consumers, finalization, archive validation and interrupted-session tests.

The readability refactor should first rename **source concepts around the frozen protocol**: e.g. `ovpn_stop_transaction_*` and `session_finalization_*`. That preserves recovery compatibility while making the implementation understandable.


### 13.10 D3/D4 do not support a file-by-file `parallel` namespace rename

Current callers prove that the historical D-family boundaries have been reused across modes. D3's live source/prefix/profile helpers and multiple D4 profile/route/observation helpers are consumed by standalone protected-WG and split-WG code as well as the combined path. At the same time, D4's `start_once`/`stop_once`, parallel guard and private-hold handoff remain genuinely combined-specific.

Therefore a mechanical `mvc24gd3_* -> wg_parallel_plan_*` or `mvc24gd4_* -> wg_parallel_*` pass would make several common helpers less accurate. The implementation checkpoint must first classify symbols as **shared WG primitive**, **combined parallel lifecycle**, or **dormant historical planning artifact**. D4's authority/post-OVPN-cleanup callbacks also participate in intentional override chains, and `/run/mvc-wireguard` intent evidence is recovery-consumed schema. Both constraints must be preserved during any later split.


### 13.11 Standalone WG modules expose two structural seams before renaming

The standalone WG caller graph reveals two ownership leaks created by incremental development rather than by current semantics.

First, `combined-operational-wireguard-protected.sh` owns generic authenticated WG cleanup helpers (`mvc24gwg_temp_profile_inventory_absent` and `mvc24gwg_converge_owned_network_once`) that split mode directly consumes. Those helpers are not protected-firewall concepts and should not acquire protected-only names merely because of their present file location.

Second, `combined-operational-wireguard-split.sh` defines `mvc24pubc_connect_wireguard_split_once`, which is a public transaction/authority coordinator rather than a split runtime primitive. A later structural cleanup should move that wrapper beside the other public connect coordinators while keeping split's lock/lifecycle helpers together.

`combined-operational-public-reconcile.sh` has the inverse naming problem: its filename is generic, but current production callers are specifically the combined D4/WG cleanup paths. It creates no standalone reconciliation authority and no new durable journal; it consumes public authority + B2 + D4 ownership evidence and converges to the C11/private-hold handoff. The two retained published-WG-absent helpers currently have tests but no production coordinator caller and must be classified before deletion or renaming.

These seams argue for **small moves around proven caller boundaries**, not a namespace-wide rewrite. Persistent WG release/intent records, public transaction mode strings and same-boot fixed runtime paths remain compatibility/schema work and are not part of an ordinary symbol rename.

### 13.12 Composition names span two planes: runtime lifecycle and source/build assembly

The final boundary review identifies a naming hazard that is different from the historical A/B/C/D problem: `composition` currently names both a runtime lifecycle coordinator and loader/build machinery.

`combined-operational-openvpn-composition.sh` is true **runtime lifecycle composition**. Its functions remain present in the generated executable and sequence lower-level OVPN lifecycle owners.

`combined-operational-public-composition.sh` and `combined-controller-wiring.sh` are **assembly/load-order composition**. They are explicitly excluded from the monolith body. Only the public composition file's runtime-root/process-initialization glue is reproduced in generated form.

Future names should reveal which plane a file/function belongs to. Do not move loader-only functions into a runtime namespace merely because both currently say `composition`, and do not reorder modules while “cleaning up” the loader: the final Bash definition owners are part of the audited runtime contract.

The same review finds that `combined-controller-entry.sh` is not perfectly cohesive. Its dispatch functions are CLI-facing, while runtime-root integrity helpers are consumed by session-underlay binding. A later structural split is preferable to mechanically renaming all `mvc24e_*` functions as `dispatch_*`.

Finally, the historical `mvc24e_operational_ready` false-return stub is not currently called by runtime code; the modular wiring only asserts that it exists. It must therefore be classified as dormant/compatibility code before any semantic rename. R1M does not authorize its removal.

## 14. What is deliberately deferred

R1 proposes **no change** to the following:

- weak/local variable names;
- persistent record magic;
- serialized journal field names;
- recovery-tool schema contracts;
- route protocol numbers or external system identities;
- nftables runtime ownership names unless separately justified;
- `.handoff/` historical evidence;
- module load order;
- intentional Bash override architecture;
- large-function decomposition;
- large-module splitting;
- dead-code deletion;
- public CLI behaviour;
- security policy or networking semantics.

These should not be mixed into initial naming checkpoints.

## 15. Proposed semantic vocabulary

This is the initial shared vocabulary to refine before source changes.

### Core lifecycle nouns

- `session`
- `connect`
- `disconnect`
- `reconcile`
- `finalization`
- `preflight`
- `admission`
- `guard`
- `policy`
- `plan`
- `intent`
- `witness`
- `observation`
- `candidate`
- `commit`
- `handoff` / `handback`
- `custody`
- `clone`
- `profile`

### Networking/domain qualifiers

- `ovpn`
- `wg`
- `nft`
- `nm`
- `dns`
- `ipv4`
- `iface`
- `endpoint`
- `underlay`
- `tunnel`
- `route`
- `output`
- `forward`

### Action vocabulary

Prefer verbs whose side effects are clear:

- `read`
- `capture`
- `parse`
- `validate`
- `verify`
- `observe`
- `plan`
- `prepare`
- `publish`
- `install`
- `apply`
- `commit`
- `activate`
- `stop`
- `delete`
- `release`
- `archive`
- `reconcile`
- `classify`
- `resume`
- `finalize`

Avoid vague development-history verbs such as “stage”, “gate”, “vertical”, or “phase” unless they genuinely describe a runtime concept.

## 16. Suggested refactor boundaries for discussion

These are **proposals only**, not an approved implementation plan.

### Candidate R2 — production comments only

- Correct loaded modules that still claim to be offline/development/not wired.
- Replace current-production C23/Stage/Phase archaeology with semantic responsibility/invariant comments.
- Preserve historical `.handoff` evidence unchanged.
- No function/global/module/schema rename.

### Candidate R3 — agree and document final semantic stage vocabulary

- A1/A2/A3, C2/C3, C4, C5/C6/C7, C8/C14/C9, C11/C18/C13, C15/C16/C17, C19/C23T, D2/D3/D4, standalone protected/split WG, combined WG reconciliation, the public read-only/CONNECT/incomplete-OVPN-start/session-convergence layer, and the composition/loader/dispatcher boundary are now semantically mapped; the architecture-level vocabulary investigation is complete enough to begin bounded source cleanup.
- Decide the semantic vocabulary that distinguishes protected-firewall state from host-guard maintenance/admission checks.
- Decide whether `combined-operational-` remains a useful filename prefix.
- Classify surviving B4 maintenance wrappers and other dormant surfaces before naming them; B3 is already classified as retired historical architecture.
- No runtime change unless the user explicitly approves combining this with filename changes.

### Candidate R4+ — semantic function renames, one subsystem at a time

Possible small families:

1. WG peer/parser helpers (`wg23*`);
2. D2 shared saved-WG profile/underlay assessment;
3. D3 shared WG profile-semantics/pinned-profile helpers **after** dormant planning classification;
4. D4 combined parallel-WG lifecycle plus its shared runtime primitives, split/renamed as one override-aware subsystem;
5. standalone protected/split WG lifecycles and combined WG reconciliation, extracting shared owned-WG cleanup and relocating the split public CONNECT wrapper;
6. A1/A2/A3 OVPN profile preparation (rename as one override-aware subsystem);
7. B1/B2 guard plan/transaction;
8. individual C-stage OVPN families;
9. public read-only profile/status helpers, incomplete-OVPN-start reconciliation, public CONNECT ownership/orchestration and public session convergence — preserving the final override-owner chain atomically;
10. OVPN composition/authority symbols, preserving public override owners;
11. public runtime initialization/loader symbols, keeping modular/monolith assembly equivalence explicit;
12. dispatcher and runtime-root validation families, splitting those responsibilities before broad `mvc24e_*` renames;
13. remaining generic helper families.

Each family should be reviewed before implementation. No global `mvc24 -> ...` replacement should be attempted.

### Later — globals

Rename uppercase globals after their owning subsystem vocabulary has settled. This avoids choosing variable names against temporary function/module concepts.

### Later — module filenames

Once symbols inside a subsystem use semantic names, rename the module and update manifest/build/tests as a separately reviewable checkpoint.

### Much later — local variables and structural decomposition

Handle weak locals and large-function/module decomposition only after the architecture is readable enough to review those changes safely.

## 17. Validation model for future no-behaviour-change phases

For each bounded rename checkpoint, the expected proof should be chosen to match the scope. At minimum, likely candidates include:

- Bash syntax over changed/affected files;
- focused tests for the renamed subsystem;
- structural-equivalence checks, updated deliberately where names change;
- complete public regression suite at checkpoint boundaries;
- deterministic monolith rebuild;
- explicit audit of intentional override owners whenever an overridden function is renamed;
- no persistent-format change unless that checkpoint explicitly declares a schema migration.

Physical networking validation should not be repeated after every mechanical rename by default. Whether a larger accumulated readability boundary needs physical validation should be decided based on what changed and what the offline equivalence evidence can actually prove.

## 18. R1 conclusions

The primary readability problem is systemic but tractable:

- production code uses development-history identifiers as architecture names;
- version/project prefixes obscure rather than clarify semantic meaning;
- module headers sometimes describe obsolete development status rather than current production responsibility;
- several current filenames already contain useful semantic tails, so the refactor does not require reinventing every concept;
- persistent records and recovery schemas must be kept separate from ordinary source-symbol cleanup;
- the existing deterministic build and structural-equivalence machinery gives unusually strong support for small mechanical refactors;
- B3 is now understood as a retired historical owned-release stage; C8/C14 are distinguished as credential-metadata versus profile-persistence witnesses, C9 is the guarded bootstrap-to-activation composition, C15 is a read-only C13 transition-state classifier/witness, C16 is bounded post-commit DNS observation, C17 is protected-start orchestration rather than a durable record owner, C19 is the durable OVPN stop/handback transaction that deliberately retains C1, and C23T is the finalization state machine that releases owned guard state, deletes the exact temporary clone and retires journals without blind retries; surviving B4 maintenance wrappers plus a few other mixed-responsibility families still need caller/dead-code analysis before naming decisions.

The safest next step is **discussion of this inventory and the proposed semantic vocabulary**. No production rename should begin until the stage names and ambiguous subsystem boundaries are agreed.

## 19. Suggested commit message for this checkpoint

```text
docs: clarify C19 C23T shutdown and finalization roles
```
