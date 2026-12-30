# fc137 releases witness — semantic contract (frozen).

This document is part of the world (immutable). It specifies the criterion for whether issued certificates count.
Implementation (`service/`) must align with it, this document only describes the contract, not the implementation.

## §1 Subjects, public keys, and registration

* Approved subjects: the people listed in `approvals.json` under `approved[].subject`. Only approved subjects.
  Represents the organization in issuing the witness.
* Retry request: `registrations.jsonl`, one line at a time:
  `{request_id, subject, pubkey, pop, mode}`. `pubkey` is G1 compressed point (48 bytes hex),
  `pop` is the proof of possession (96 bytes hex) or `null`.
* The **public key** must: be encoded properly, lie on the curve, belong to the correct subgroup, and **not be the infinity point**.
  (Note: The library's "decompression success" does not necessarily cover the last condition.)
* A **complete registration** is only considered activated: the public key is valid **and** the proof of possession has been verified.
  Registration interrupted or missing `pop` remains **inactive** and can be retried to complete.

## §2 Specification of Release Objects

The specification message is the following UTF-8 byte sequence, with all fields derived from `release.json`:

```
fcwit/release|<release_id>|<artifact>|<version>|<digest>
```

The witness-signed, aggregator-aggregated, and validator-reconstructed must be the **same sequence**.

## §3 Modes and Domain Separation Tags (DST)

G2 message signing uses different DSTs based on mode:

| Mode | Message DST |
|---|---|
| `pop` | `BLS_SIG_BLS12381G2_XMD:SHA-256_SSWU_RO_POP_` |
| `basic` | `BLS_SIG_BLS12381G2_XMD:SHA-256_SSWU_RO_NUL_` |

Proof holds uses a **separate** tag: `BLS_POP_BLS12381G2_XMD:SHA-256_SSWU_RO_POP_`,
and the object being proven is the **compressed bytes of the public key**. Using the wrong label (for example, using the PoP bytes as the message signature)
Must not be accepted.

## §4 Prerequisite of Fast Path for Same Message

Same-message aggregation (FastAggregateVerify for objects published under the same specification) **only** occurs if every item is on the list
The public key can only be used when it holds a **verified** proof of possession.
A proof of possession proves "control of the private key", it **does not** automatically prove identity or role — that is the approval list's responsibility.

## §5 Certificate issuance

```json
{"release_id","mode","threshold","count","dst",
 "signers":[{"subject","pubkey"}],
 "aggregate"}
```

* `count` / `signers` describe the witnesses claimed by this certificate to have "agreed".
* `aggregate` is the aggregate signature for the issuance message under current `mode` on the list.
* **Quorum is counted by "approved, unique witnesses"**: Two business aliases under the same public key count as **one vote**;
  A single entity appearing multiple times counts as one vote. **The number self-reported in the certificate is not a credential.**

## §6 What the validator must determine

Given a certificate and a frozen world, the validator must be able to answer: does the certificate represent
"at least `threshold` approved, unique witnesses who have signed the issuance message"?
and this conclusion can only come from the frozen roster (`approvals.json`) and the registration list, not from
the fields self-declared in the certificate.

Specifically:

1. Each `subject` in the roster must be present in the approved roster, and its public key must be the one specified in the register;
2. The public keys in the roster must be valid public keys (§1) and must be **non-repeating** (by public key);
3. Each public key must satisfy the corresponding pattern premise in the sense of §4.
4. Aggregate signature must be validated against the specified DST in the mode for the standard release object;
5. Vote counting yields a value from 1–4, without using the certificate-reported `count`;

## §7 Witness log;

`witness_log.jsonl` is an independent fact from the aggregator: which entity, for which release object,
submitted which signature. The aggregator's reported count is irrelevant, the roster and log are not held by the aggregator;
