# Verifying a Sen scan report independently

Every enriched Sen report (`result.json` / `scan.json`) carries an
`audit` section that makes its findings verifiable with open tools and
**zero access to Sen's code**. The literal recipe is embedded in the
report itself (`audit.recipe`); this page adds a ready-made verifier and
the transparency-log layer.

## The guarantees, stated honestly

- The **Merkle root** in `audit.merkle_root` covers every finding in
  `report.findings` (with the declared volatile keys — timings, notes,
  stats — stripped recursively, so one seed always yields the same
  root). Changing any finding changes the root.
- The **Ed25519 signature** covers
  `SHA256(run_id || 0x00 || merkle_root || 0x00 || findings_count || 0x00 || header || 0x00 || document_digest)`
  and is made with the project's **report-signing key** — a SECRET
  provisioned out-of-band (`BURHAN_REPORT_SIGNING_KEY_HEX`), **never**
  derived from the run seed. KEY SEPARATION (PR #147): the pre-fix
  scheme derived the keypair from the run seed embedded in the report —
  since the seed is public, any report holder could re-derive the
  private key, tamper and re-sign; that scheme is now rejected as
  *legacy* (forgeable). The document digest additionally binds the full
  report, including non-volatile sections and aggregate counters. The
  signature is authenticity-bearing only when verified under the pinned public key
  (below), never a key carried by the report itself.
- The **transparency log** (`transparency-log/log.jsonl`) adds the
  project-level layer: entries signed with the project's pinned key and
  hash-chained, so published runs cannot be silently edited or removed.
  Format: `docs/transparency-log-format.md`.
- Key provisioning, pinning, rotation and revocation:
  `docs/REPORT_SIGNING.md`.

## The one-command way

`tools/independent_verify.py` implements the whole recipe from the
public specification using only the standard library and the audited
`cryptography` package — it imports nothing from Sen:

```bash
pip install cryptography

# any enriched report — under the PINNED report-signing public key
# (keys/report-pubkey.hex from a trusted copy of the repo / a release)
python3 tools/independent_verify.py verify-report result.json \
    --pubkey keys/report-pubkey.hex

# forensic only: pre-fix (seed-derived, forgeable) reports
python3 tools/independent_verify.py verify-report result.json \
    --pubkey keys/report-pubkey.hex --allow-legacy-seed-derived

# the public transparency log (chain + pinned-key signatures)
python3 tools/independent_verify.py verify-log transparency-log/log.jsonl \
    --pubkey transparency-log/pubkey.hex

# one evidence bundle end-to-end (findings → leaves → proofs → entry)
python3 tools/independent_verify.py verify-bundle evidence/transparency-log/<run_id> \
    --pubkey transparency-log/pubkey.hex --log transparency-log/log.jsonl
```

Exit code `0` = verified. Any tampering — a byte of a finding, a digit
of the signature, a node of a Merkle path, an entry signed with a
different key, or a modification of ANY non-volatile section outside the
findings (`race_analysis` / `symbolic_analysis` / anything else — the v3
document digest) — is rejected with a specific reason. Unsigned reports
(missing signing key), legacy seed-derived signatures and v2
findings-only-scope blocks are **rejected by default** (fail-closed).

## The manual way (no Sen files needed at all)

For a report `R` with findings list `F`:

1. For each finding `f` in `F`, delete the volatile keys
   (`notes, duration, duration_s, wall_time, wall, elapsed, timestamp,
   dur_s, latency, latency_ms, time_ms, time, generated_at, date, stats,
   requests, started_at, finished_at, verified_at`) recursively, then
   serialize with sorted keys and compact separators (UTF-8, no escaped
   non-ASCII): `leaf_i = SHA256(utf8(canonical(f_i)))`.
2. Build the tree: pair bottom-up, `node = SHA256(left || right)`;
   when a level has an odd count, duplicate its last hash once. The root
   must equal `R.audit.merkle_root` (empty set root is `SHA256(b"")`).
3. **Document digest (v3)**: take the report WITHOUT its `audit`
   section. Recursively delete only the timing/free-form-note keys from
   step 1; do NOT delete the `stats` container or `requests` count fields.
   Those aggregate counts remain inside the signed document digest.
   Recursively map any bytes value to its hex form, serialize canonically
   (sorted keys, compact separators, UTF-8), and hash:
   `document_digest = SHA256(utf8(canonical(R)))`. The result must equal
   `R.audit.document_digest` — this is what makes the signature cover the
   WHOLE report document (`race_analysis`, `symbolic_analysis` and any
   other non-volatile section included), not just the findings list.
4. Digest: `SHA256(run_id || 0x00 || merkle_root || 0x00 ||
   findings_count || 0x00 || canonical({"run_id","seed","scanner","target"})
   || 0x00 || document_digest)`.
5. Verify the Ed25519 (RFC 8032) signature `audit.signature_b64` of
   the digest under the project's **pinned report-signing public key**
   (`keys/report-pubkey.hex`, first line = current key, further lines =
   trusted history) — the embedded `audit.public_key_b64` (32 raw bytes,
   base64) must equal one of the pinned keys. NEVER trust a key taken
   from the report itself: it proves nothing about who signed it.
   Reports without a real signature (missing/empty signature fields, or
   a `signature_status` starting with `unsigned`) prove no authenticity
   and are rejected — the signer itself refuses to produce them
   (`MissingSigningKeyError`), so any such report came from elsewhere.
   Legacy reports whose keypair was HKDF-derived
   from the public run seed (salt `SENTINEL-axis14-ed25519-HKDF-SHA256-v1`,
   info `axis14-ed25519-keypair`, IKM = the report's seed, ≥64-char hex
   decodes as hex) are **forgeable** and rejected — opt in only for
   forensics. v2-shaped blocks (a signature without `document_digest` —
   findings + run header only) are rejected by default as well:
   stripping the digest from a v3 report must not silently narrow the
   guarantee — forensic mode accepts them with the scope disclosed
   (`v2-narrow-scope`).

`openssl` path for step 4: build the SPKI PEM
`302a300506032b6570032100` || pubkey, save the digest as `msg.bin` and
the signature as `sig.bin`, then
`openssl pkeyutl -verify -pubin -inkey pub.pem -rawin -in msg.bin -sig sig.bin`.
