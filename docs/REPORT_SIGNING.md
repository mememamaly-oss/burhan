# Report signing — key separation, pinning, rotation (PR #147)

This page is the operational contract for the report signature layer
(`burhan/audit.py` + `tools/independent_verify.py`). It exists because of a
P0 finding, confirmed by two independent audits (2026-11-30 /
2026-12-01): **before this fix, the report signing keypair was derived
from the run seed, and the run seed is embedded in every report by
design.** Anyone who obtained a report could re-derive the private key,
tamper the findings, and re-sign: the signature proved *integrity at
best, never authenticity*. The same class of problem existed in the
`--race` battery signer, which derived its key from the same public
seed.

## The scheme after the fix

- The **scan seed** (`report.seed`) stays in the report — it is
  *deterministic-reproduction material*. It is **never key material**.
- The **report signing key** is a 32-byte secret read from the
  environment variable `BURHAN_REPORT_SIGNING_KEY_HEX` (64 hex chars).
  It is provisioned out-of-band (see below) and is never derived from
  any published value. It is used directly as the Ed25519 private seed —
  the same convention as the transparency-log key.
- A missing or malformed secret is **fail-closed at the source**:
  `audit_block()` / `enrich_report()` raise `MissingSigningKeyError` —
  **no report is produced at all**. The CLI scan, the SIEM export and
  the bilingual export catch this and refuse loudly (a clean refusal,
  never a half-signed artifact): a report that could be mistaken for a
  signed one is never emitted. The `--race` battery signer draws from
  the same secret — with no key the race result is disclosed unsigned
  instead of silently falling back to a derivable key. On the
  verification side, `verify-report` independently rejects any unsigned
  report wherever one may come from.
- Every audit block carries `key_id` (the first 16 hex chars of the
  public key) for logging/rotation UX. **Trust decisions always use the
  FULL public key**, never the short id.

## Provisioning the key (secure environment)

1. On a trusted machine run:
   `python3 scripts/generate_report_signing_key.py --out-pubkey keys/report-pubkey.hex`
   It draws the key with `secrets.token_bytes(32)` (CSPRNG), prints the
   private hex **once** and writes the public key.
2. Store the private hex as the secret `BURHAN_REPORT_SIGNING_KEY_HEX`
   on the **scanner host only** (environment variable / vault entry).
   **The production key NEVER reaches GitHub Actions**: CI jobs run code
   and tests from review branches, and branch code must never be able to
   obtain the production signing key. CI signs its test artifacts with a
   dedicated, pinned **CI test key** (public by construction — the same
   key the pytest suite pins in `tests/conftest.py`); see "CI key policy"
   below.
3. Commit `keys/report-pubkey.hex` (the **public** key only) from that
   trusted machine. The repository intentionally ships **no production
   key material** — that is why this file is not part of the fix commit.

## Pinning the public key (the verifier's trust anchor)

`verify-report` now **requires** a pinned key file:

```bash
python3 tools/independent_verify.py verify-report result.json \
    --pubkey keys/report-pubkey.hex
```

The pinned file is a **keyring**: one 64-hex Ed25519 public key per line
(`# comments` allowed). The **first line is the current signing key**;
further lines are trusted history.

Rules:

- The pinned file must come from a **trusted source** — a copy of the
  repository you already trust, or a release artifact — and its
  fingerprint should be confirmed out-of-band when first pinned. A key
  handed to you by the same channel as the report proves nothing
  (self-attestation). The report's own embedded
  `audit.public_key_b64` is cross-checked against the pinned key, never
  trusted on its own.
- **Legacy** reports (keypair derived from the public run seed — the
  pre-fix scheme) are **rejected by default**. Forensic inspection of
  pre-fix evidence can opt in with
  `--allow-legacy-seed-derived`; the verdict is then reported as
  `legacy-insecure` to keep the weakness visible.
- `verify-bundle` anchors on the transparency-log key, the entry
  signature and the inclusion proofs; the report's audit block is
  checked too — pass `--report-pubkey` to pin it (legacy blocks then
  FAIL); without it the verdict (`legacy-insecure` /
  `present-but-unpinned`) is disclosed in the output message.

## What the signature covers (v3 — full-document)

The signed message is the SHA-256 digest of
`run_id ‖ 0x00 ‖ merkle_root ‖ 0x00 ‖ findings_count ‖ 0x00 ‖
header_canonical ‖ 0x00 ‖ document_digest`, where:

- `merkle_root` covers the canonical findings list (volatile fields
  stripped), as before;
- `document_digest` = SHA-256 over the canonical JSON of the **whole
  report document** — with exactly two exclusions: the report's own
  `audit` section (a signature cannot cover itself) and the declared
  document-volatile set (timing fields and free-form notes). Unlike
  the findings Merkle normalization, the document digest does NOT drop
  the `stats` container or `requests` count fields: aggregate counters remain
  integrity-protected.

Consequence, pinned by tests: **every non-volatile section of the
report rides the signature**. `race_analysis` and `symbolic_analysis`
(added by `--race` / `--symbolic` runs) are covered — before v3 they
were added after the audit enrich and rode the report *unsigned*, a gap
flagged by the independent audit of 2026-12-03. A block whose signature
does not carry a `document_digest` (the v2 branch shape:
findings + run header only) is rejected by default; forensic mode
accepts it with the scope disclosed (`v2-narrow-scope`).

## CI key policy

CI signs with the **pinned CI test key only** (public by construction).
The production signing key is never configured as a GitHub Actions
secret: a malicious or compromised PR could otherwise exfiltrate it or
forge "officially signed" artifacts, since CI executes branch-controlled
code. Reports produced by CI are test artifacts; production reports are
signed on trusted operator machines with the production key, and
production verification pins `keys/report-pubkey.hex`
(owner-provisioned) — never a CI key.

## Rotation and revocation

1. Run the generator again, provision the new secret, and commit the
   new public key as the **first line** of `keys/report-pubkey.hex`,
   keeping the old key below it. Reports signed with the old key keep
   verifying (trusted history).
2. Keep the old secret available until its reports age out of your
   verification horizon; then **revoke by deleting its line** from the
   keyring and destroy the secret. Removal is the revocation — the
   verifier trusts exactly the lines present, matching on the full key.
3. `key_id` in the report exists so logs can say "signed by key 5b5a…" —
   it is never sufficient for a trust decision.

## What is deliberately NOT changed

- The **transparency log** keeps its own separate key
  (`transparency-log/pubkey.hex`, `tools/append_transparency.py`): log
  entries are signed by the project key with the entry hash — a
  different artifact with a different lifecycle. It is not the report
  signing key and must not be conflated with it.
- The two existing log entries and their evidence bundles were signed
  under the legacy scheme. They are not re-signed: `verify-bundle`
  discloses their report-audit blocks as `legacy-insecure` while the
  entry signature (transparency key) remains the anchor for them.
- Existing tests keep asserting a signature exists (they now run under
  the test key in `tests/conftest.py`); the cryptographic verification
  itself is pinned by `tests/test_report_signing.py`.
