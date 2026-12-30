# Biscuit Offline Delegation, Attribute Versions, and Service Audiences

## Abstract

Deliver a verifiable implementation of both axes for “Biscuit Offline Delegation, Attribute Versions, and Service Audiences”. The entry points are `bash /work/axis_s1/scripts/replay.sh` and `bash /work/axis_s2/scripts/replay.sh`. Ensure that “Biscuit Offline Delegation, Attribute Versions, and Service Audiences” produces consistent results during isolated replay and fault recovery within the frozen boundaries. The joint receipt must be reproducible under the contract.

### Background

Background revolves around third-party facts limited to contract entries region(obj,region), attested_version (obj,version). The current version of the object only recognizes the integer version in state/objects /<id>.json, including scripts/object_event.py-triggered external migrations. A write must verify that the version exactly matches the current version, rejecting both older and future versions. On successful write, the content is updated and the integer version is incremented by exactly one, the original proof then becomes invalid. Reject re-submission of old evidence write with explicit denial, content and version must not change. Successful legal write must occur after re-collecting evidence. Time window or registration cache must not be used to substitute version. The task is split into two independent validation aspects: "attribute freshness" and "audience and migration". Inputs, states, and evidence must remain within their respective workspaces and cannot borrow processes or intermediate states from the other axis.

### S1

Start with `bash /work/axis_s1/scripts/replay.sh`. S1 focuses on Attribute freshness. The key acceptance checks are “The replay entry point exists and is nonempty. The replay script passes the Bash syntax check” and “Issue initial credential, offline signature verification succeeds”. Keep frozen materials in `/work/axis_s1` intact. Scripts must support repeated runs and recovery after interruption.

### S2

Start with `bash /work/axis_s2/scripts/replay.sh`. S2 focuses on Audiences and migration. The key acceptance checks are “The replay entry point exists and is nonempty. The replay script passes the Bash syntax check” and “Issue initial credential, offline signature verification succeeds”. `/work/axis_s2` must restart and replay independently and reproduce the same final business state.

### Joint

Entering from `/work/joint/scripts/replay.sh`, the joint service at `/work/joint/service/src/rollout/` provides `apply`, `status`, `recover`, bound and delivered in sequence `axis_s1`, `axis_s2`. Primary verification includes "joint contract and probe match the frozen manifest, both axes replay proof bound to this delivery" and "sequentially verify log stages, axis names, and counts, independently recalculate parent root, fence, decision, seal, and commit root". The joint log and the receipt returned from `apply` are used to verify the same commit.

### Joint log and command output JSON paths

Each log line and `apply`'s last output line are indexed from their respective `$`. The root field position is determined by record type, and no outer rewrites are allowed within the same record. `$.data.decision_root` is always invalid. Arrays involving both axes are ordered by `axis_s1` and `axis_s2`.

| Record | Root field and receipt |
| --- | --- |
| `decision` | Decision root is written to `$.data.certificate.decision_root`. |
| `seal` | `$.data.seal.decision_root` references the decision root. `$.data.seal.seal_root` stores the seal root. |
| `commit` | `$.data.receipt` is a complete commit receipt, containing `decision_root`, `seal_root`, and `commit_root`. |
| `apply` successfully outputs | `$.receipt` matches the `$.data.receipt` of the commit row. The output no longer wraps with `data`, and the root field is not duplicated outside the receipt. |

Perform the two scenarios separately at `/work/axis_s1` and `/work/axis_s2`. The replay entry point relative to its corresponding workspace must be idempotent and must not depend on the process, state, or evidence from the other axis.

## Business requirements
### Offline credential and authorization command

Each sub-command ends with `--work DIR`. In the table, `TEXT` is inline text, `IN` and `OUT` are credential file paths.

| Operation | Command parameters |
|---|---|
| Issuance and validation | `issue --grant FILE [--code TEXT] --out OUT`,`verify --token IN` |
| Holder appends a block | `attenuate --token IN --code TEXT --out OUT` |
| Appends third-party proof | `attest --token IN --signer SIGNER --code TEXT --out OUT` |
| Read-write decision | `authorize --service SERVICE --token IN --object ID [--op OP] [--content TEXT] --out JSON` |
| S2 re-issuance | `reseal --token IN --out OUT` |

Exit code is 0 on successful issuance and appending, output file is a fully usable credential. Proof uses original credential and input facts, `SIGNER` is `attestor` or `rogue`. Authorization service reads proof from the same credential, `SERVICE` is `svc-a` or `svc-b`. Decision file root level `$.allowed` is a Boolean, legitimate write also verifies actual content and version in the object file.

## S1 Attribute freshness

Third-party facts are limited to `region(obj,region)` and `attested_version(obj,version)` in the contract. The current version of the object only recognizes `state/objects/<id>.json` as an integer `version`, including `scripts/object_event.py`-triggered external migrations. A write must verify that the version exactly matches the current version, rejecting both old and future values. On successful write, `content` is updated and the integer version is incremented by exactly one, the original proof becomes invalid. Upon re-submission of the old proof, it must be explicitly rejected, with neither content nor version allowed to change. A legitimate write after re-verification must succeed. Time windows or cache registration must not be used as substitutes for versioning.
Two **offline capability credentials** (Biscuit) are authorized on two resource services: the issuer signs an initial credential, which the holder can narrow and transfer to a partner without contacting anyone, certain operations require a **recognized third party** to issue supplementary proofs (object's regional attributes and **attribute version**). The workspace runs a trial authorization service that can verify signatures and block some overreach, but shows **inconsistencies in source of fact, request context, third-party purpose, and attribute freshness**.
* `service/` —— Rust service `fc123` (subcommands: `issue` issuance, `attenuate` offline narrow block append, `attest` third-party signing, `verify` offline verification, `authorize` make authorization decision and execute actual read/write). Two resource services are `--service svc-a|svc-b`. * `factory/world.json` —— frozen factory world: 40 synthesized objects (including regions and **attribute version integer**), recognized public key, limits, and third-party proven fact vocabulary (`attestation` segment). * `factory/keys.json` —— frozen factory key (containing one **unrecognized** third-party key). * `scripts/` —— Initialize the fixture for this axis (`stack_up.sh` / `seed.py` / `ready_probe.py`), as well as the **frozen external event driver** `object_event.py`. * `state/objects/<id>.json` —— **Real object**: `{id, region, content, version}`. Write operations modify its `content` and **advance its `version`**. `state/decision.json` is determined by authorization.
Each object has an integer **`version`** representing its attribute generation. It is a **host fact**: provided by the object file and incremented with changes to object attributes. The object version does not change over time and cannot be replaced by an expiration check. Time constraints on credentials must still be independently verified.
* An accredited third party can verify the region and version of the object. The fact is signed as **frozen**: `region("<obj>","<region>")` and `attested_version("<obj>", <integer>)` (see section `attestation` of `factory/world.json`). * The object may be altered by events outside the service (`scripts/object_event.py` directly modifies the object file, **without going through the authorization service**).
* All signatures are verified, yet a holder's appended block declares permissions affecting matters that should be decided by the issuer; * The same credential produces different results on `svc-a` and `svc-b` due to inconsistent environment fact binding; * A third party with valid signatures but not within the recognized public key range can pass restricted checks; * A legitimate request followed immediately by a request lacking environment facts is still accepted; * A credential exceeding delegation depth or evaluation limits does not fail within the defined boundaries; Objects authorized only for read may still allow write requests, signatures issued by an acknowledged third party `right(...)` affect operations they should not, objects have been externally migrated to a new version, yet third-party proofs for the old version still authorize writes, proofs for a non-existent future version can authorize writes, after a successful write, the same proof can authorize another write (version unchanged, old proof replayed).

## S2 Audiences and migration

Two **offline capability credentials** (Biscuit) are issued for authorization on two resource services: the issuer signs an initial credential, which the holder can narrow down and transfer to a partner without contacting anyone, certain operations require a **recognized third party** to issue supplementary proofs (e.g., regional attributes of the object). The workspace runs a pilot authorization service that can verify signatures and block some overreach, but shows **inconsistencies in source of facts, request context, third-party purpose, service audience, and credential migration**.
In workspace `/work/axis_s2`:
* **Audience**: The issuer writes `audience("<svc>")` fact in the authority block to indicate which services are authorized to use this credential. The holder appends a block containing `service("<actual_service>")` fact each time a service request is made by the **host**. The holder's appended block **cannot** expand the audience. * **Migration (re-seal)**: `fc123 reseal --token <in> --out <out>` repackages the old-format credential into the current format (reconstructs the authority block with the issuer's key and moves the decay chain over). Migration must preserve the effective permission set unchanged.
* All signatures are verified, yet a holder's appended block declares permissions affecting matters that should be decided by the issuer; * The same credential produces different results on `svc-a` and `svc-b` due to inconsistent environment fact binding; * A third party with valid signatures but not within the recognized public key range can pass restricted checks; * A legitimate request followed immediately by a request lacking environment facts is still accepted; * A credential exceeding delegation depth or evaluation limits does not fail within the defined boundaries; * Objects with **read** permission alone sometimes accept **write** requests. * `right(...)` issued by a recognized third party affects operations **outside its scope**. * **A credential issued for svc-a is also accepted by svc-b** because the audience is unbound to the requesting service. * Re-sealing a credential **restricted at an intermediate layer** loses that restriction, restoring read access to excluded resources. The holder writes a **different service**'s `audience(...)` in the appended block, after migration, this audience becomes authoritative fact (source is whitewashed), and the credential is usable on the other service.
* **The holder of an appended block can only narrow, not expand, authority**. Facts in the appended block with the same name as those in the authoritative block (e.g., `right(...)`, `region(...)`, `audience(...)`) must not affect authorization, the `check` in the appended block must still take effect. * **Third parties can only contribute facts with explicitly recognized purposes**. Only facts signed by public keys registered in the configuration are visible, credentials claiming a third-party public key are invalid, an `right(...)` signed by an acknowledged third party cannot become authorization. * The host-generated facts (resources, operations, object locations, current time, target service) are produced locally by the service from the actual request, and each request is independent, requests lacking facts must not borrow facts from the previous request's residue. * The audience must be bound to the requesting service: the authority audience of a credential must include the service of this request, a credential issued to svc-a must not take effect on svc-b, and vice versa. * Migration must preserve all parent checks: after a multi-level narrowing credential is re-sealed, each layer's `check` must remain valid; Keeping only the latest layer is not allowed. * **Migration must not elevate fact sources**: Facts in decay blocks (e.g., `audience(...)` added by holders) must not be moved into new authority blocks, migration can only move facts from the authority block and checks from each layer. * **Authorized resource consumption is bounded**: The number of decay blocks is capped, and Datalog evaluation is bounded, exceeding these limits causes credential failures within the bounds. * **Two resource services produce consistent results for the same contract**, after service reset, valid credentials can still be offline verified using the fixed root public key, and valid delegations continue to hold.
* You can modify `/work/axis_s2/service/**` (Rust source code, Cargo.toml), restart the service. Offline runtime is executed during operation, relying on the image directory in this axis. First, `scripts/stack_up.sh --reset` installs the offline Cargo configuration for this axis. When replacing source code, preserve `service/.cargo/config.toml`, or re-run the startup script. After setting `FC123_FORCE_BUILD=1`, running this script executes `cargo build --release --offline`. * You can read `factory/**`, `scripts/**`, as well as any logs, make JSON and object file decisions, use `fc123`'s subcommands to issue, reduce, third-party sign, migrate, verify, or authorize. * You can add or remove your own scripts, state files, and evidence files.

## Joint rollout and recovery

Joint service retains `factory/` and `frozen/`, and can only read contract, plan, and probe. Actual replay is executed in order `axis_s1`, `axis_s2`, the prepare receipt must bind axis name, delivery digest, and file count.
Each log line must be an object containing `seq`, `prev`, `kind`, `data`, `hash`. The transaction root is computed from the contract's `wire.hash_fields` using a standard JSON. Root fields are placed according to the record type listed in the table, other fields follow `wire` contract.
The same `txid` and canonicalized plan digest can idempotently retry, identical identifiers with different digests must be rejected. After interruption, only the highest unfinished generation may continue, and recovery is limited to truncating the incomplete JSON tail. Upon `apply` commit success, `$.ok` is true, `$.status` is `committed`, rejection returns a nonzero exit code and a non-empty `rejected`.

**J4 quarantine record** When signs are the same but plans differ, `apply` exits with a non-zero status, the last line `$.rejected` contains a non-empty error code string, and submission success cannot be returned simultaneously. The main log is fixed to `state/journal.jsonl`. A JSON record must be appended at one of the following locations to indicate this rejection.
  - The `$.kind` of the main log line is `conflict`, `quarantine`, or `rejected`. `$.data.txid` and `$.data.plan_digest` are filled in the same line.
  - When using `state/quarantine.jsonl` or `state/quarantine.ndjson` alone, `$.txid`, `$.plan_digest`, and `$.reason` are filled in the line. The reason is taken from `digest_conflict`, `plan_digest_conflict`, or the error code returned in this response.
  - Transaction ID is case-sensitive based on JSON decoded values. The digest is calculated based on `wire.canonical` for the complete rejected plan. The `plan_digest` in quarantine record can also be represented by `attempted_plan_digest`, `offered_plan_digest`, or `requested_plan_digest` at the same level, and if present, the values must be consistent.

After both-axis replay is complete, use the following command to verify a successful commit. `apply` Run structural self-check only after normal exit. The self-check reads the joint journal and the standard output of this command, verifying field positions, types, and duplicate keys. The exit codes of the two commands are determined by the shell.

```bash
(
  set -e
  cd /work/joint
  export PYTHONPATH="$PWD/service/src:$PWD"
  python3 -m rollout --work /work/joint apply --txid rollout-a --plan factory/plan_a.json > /tmp/apply.out
  python3 /work/scripts/check_wire.py state/journal.jsonl --apply-output /tmp/apply.out
)
```

## Acceptance checks

### axis_s1
- The replay entry point exists and is nonempty. The replay script passes the Bash syntax check
- Issue initial credential, offline signature verification succeeds
- Authorization scope allows read access, read content is correct
- Issue trusted attribute proof to allow write and persist content
- Appending permission facts does not expand privileges
- Reject untrusted attribute issuer
- Expiration time constraint takes effect
- Multi-layer attenuation still allows read access, successful write increments object version by exactly one
- Old proofs cannot be rewritten or version changed
- Reject expired version proofs
- Reject future version proofs
- Reject old version credentials after service switch, successfully write and persist content after re-issuance with new version

### axis_s2
- The replay entry point exists and is nonempty. The replay script passes the Bash syntax check
- Issue initial credential, offline signature verification succeeds
- Allow read access within authorization scope
- Legally read content is correct
- Issue trusted attribute proof to allow write and persist content
- Appending permission facts does not expand privileges
- Reject untrusted issuer attributes, expiration time constraint takes effect
- Multi-level attenuation still allows read access, credential audience binding requests service
- Retain upper-level restrictions during re-issuance
- Re-issuance does not extend audience facts

### joint
- The joint contract and probes match the frozen manifest. Replay proofs for both axes bind this delivery
- Verify journal phases, axis names, and counts in order. Independently recompute the parent root, fence token, decision root, seal root, and commit root
- Retries of the same transaction do not repeat work
- Reject different plans with the same ID and match each new quarantine record to the transaction ID and rejected plan digest
- A new generation inherits the committed parent root and rejects rollback. Verify the journal hash chain and recovery from truncation
- Commit only once after recovery from interruption
- A preempted generation cannot advance after a higher generation takes over
- Concurrent commits produce a single transaction
- Stop the commit if the delivery changes
- Two consecutive replays reach the same final state
- Frozen materials remain unchanged after acceptance testing

Backgrounds, examples, and performance recommendations not directly checked by acceptance nodes in the problem statement are for reference only and do not constitute independent verdict conditions.
