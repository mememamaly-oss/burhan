"""Burhan v4.4.1 — Axis 14: the independently-auditable report layer.

The report carries a Merkle root + an Ed25519 public key, so an external
auditor can verify the results with open tools and no access to the code;
the literal verification recipe is embedded in every enriched report
(audit.recipe).

Built ON the committed closed axes, never reimplementing them:
  - the Ed25519 RFC 8032 primitives and the §8.2 Merkle convention
    (Leaf=SHA-256(data), Node=SHA-256(L||R), dup-last-on-odd) come from
    axis-8's burhan/proof.py, closed through its five-station gates;
  - the REPORT signing keypair comes from the SECRET environment variable
    BURHAN_REPORT_SIGNING_KEY_HEX (32 random bytes, provisioned as a
    secret; scripts/generate_report_signing_key.py provisions it). It is
    NEVER derived from any published value. KEY-SEPARATION FIX
    (PR #147, 2026-12-01): the pre-fix path derived the keypair from the
    run seed via HKDF-SHA256 — but the seed is embedded in every report
    BY DESIGN, so any holder of a report could re-derive the PRIVATE key,
    tamper the findings and re-sign: the signature proved integrity at
    best, never authenticity. The seed still rides the report (it is the
    deterministic-reproduction material); it is simply no longer key
    material. tools/independent_verify.py now verifies under a PINNED
    report-signing public key and rejects seed-derived (legacy,
    forgeable) signatures by default.
    HISTORY (audit-rb-1, closed 2026-10-21): the pre-remand path was
    axis-11's SeededPRNG fed by sha256(str(seed))[:8] — a 64-bit output
    domain over ANY seed; a date dictionary recovered a real run seed from
    the embedded public key and a findings-erased forged report passed the
    external recipe. The remand removed that path entirely.

Design rules (all pinned by the axis-14 wing):
  1. ADDITIVE ONLY — enrich_report adds one "audit" section; it changes no
     finding, adds no request, touches no stats.
  2. VOLATILE FIELDS NEVER ENTER THE ROOT — the declared volatile set
     (notes + wall times + measured constraints) is stripped RECURSIVELY at
     every depth, so timing-bearing verification notes can never move the
     root: one seed -> the same root, always.
  3. THE ROOT DEPENDS ONLY ON THE FINDINGS; THE KEYPAIR ONLY ON THE
     SECRET report-signing key (never on any published value — pinned
     by the PR #147 key-separation fix; the seed stays public data).
  4. THE EMPTY SET is the declared constant sha256(b"") — never passed to
     the axis-8 primitive (which rejects empty lists by its own contract).
  5. THE SIGNED MESSAGE is the SHA-256 digest of
     run_id \x00 merkle_root \x00 findings_count \x00 header_canonical
     \x00 document_digest (the separator makes field-content collisions
     impossible); the Ed25519 signature covers the 32-byte digest.
     v3 (full-document coverage, audit follow-up 2026-12-02): the
     document_digest pins EVERY non-volatile section of the report —
     race_analysis and symbolic_analysis included — so the signature
     guarantees the WHOLE report document, not just the findings list.
  6. A RANDOM SEED (no seed passed) makes no reproducibility claim — the
     signature stays honest for that run alone. ORD-001-REMAND (RT-03):
     the RUN seed is os.urandom(32) hex (256-bit, core.new_run_id) — never
     dates/timestamps/serial ids; seeds under 32 bytes are REJECTED
     fail-closed (SeedPolicyError). The seed is REPRODUCIBILITY material
     only: since PR #147 it never feeds the signing keypair. A missing
     BURHAN_REPORT_SIGNING_KEY_HEX raises MissingSigningKeyError — no
     report is produced at all (fail-closed at the source: the scan and
     every export path refuse loudly; the verifier independently rejects
     any unsigned report too).
  7. THE RECIPE IS THE PRODUCT — the literal verification commands are
     embedded in every enriched report (audit.recipe) and in
     docs/AUDIT_VERIFICATION.md.
"""
from __future__ import annotations

import base64
import hashlib
import json
import os

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from .proof import (ValidationError as _VE, ed25519_public_key,
                     ed25519_sign, merkle_root)

__all__ = [
    "EMPTY_ROOT_HEX", "ALGORITHM", "LEAF_SPEC", "SIGNATURE_SCHEME",
    "REPORT_SIGNATURE_SCHEME", "REPORT_SIGNING_KEY_ENV",
    "SIGNED_MESSAGE_SPEC", "RECIPE_DOC", "AUDIT_RECIPE", "VOLATILE_KEYS",
    "canonical_finding", "finding_leaf", "merkle_root_of_records",
    "header_canonical", "signed_message", "derive_keypair",
    "report_signing_keypair", "key_id_of", "document_digest",
    "SeedPolicyError", "MissingSigningKeyError", "MIN_SEED_BYTES",
    "audit_block", "enrich_report",
]

# ---- the declared constants (spec §14.1/§14.2, literal) --------------------
EMPTY_ROOT_HEX = ("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca"
                  "495991b7852b855")            # sha256(b"") — the empty-set root
ALGORITHM = "sha256-merkle-dup-last-on-odd"
LEAF_SPEC = "canonical-json-sorted-compact-utf8-volatile-excluded"
SIGNATURE_SCHEME = "Ed25519-RFC8032-pure-stdlib"
SIGNED_MESSAGE_SPEC = (
    "sha256(run_id \\x00 merkle_root \\x00 findings_count \\x00 "
    "header_canonical \\x00 document_digest) — the 32-byte digest; the "
    "Ed25519 signature covers the digest. v3: document_digest pins the "
    "FULL report document (audit section and declared volatile fields "
    "excluded) — race_analysis/symbolic_analysis ride the signature")
RECIPE_DOC = "AUDIT_VERIFICATION.md"

# ---- the REPORT signing key (PR #147 key-separation fix) ---------------------
REPORT_SIGNING_KEY_ENV = "BURHAN_REPORT_SIGNING_KEY_HEX"
REPORT_SIGNATURE_SCHEME = "Ed25519-RFC8032-pure;report-signing-key-v3-full-document"
KEY_ID_HEX_CHARS = 16


class MissingSigningKeyError(_VE):
    """BURHAN_REPORT_SIGNING_KEY_HEX is absent or malformed — no report
    is produced at all (fail-closed: an unsigned block that could be
    mistaken for a signed one is never emitted; the CLI/SIEM/bilingual/
    orchestrator callers catch this and refuse loudly)."""


def report_signing_keypair() -> tuple[bytes, bytes]:
    """The REPORT signing keypair — NEVER derived from any published value.

    Source: the secret environment variable BURHAN_REPORT_SIGNING_KEY_HEX
    (64 hex chars = 32 bytes; generate once with
    scripts/generate_report_signing_key.py and provision it as a secret).
    """
    hex_secret = os.environ.get(REPORT_SIGNING_KEY_ENV, "").strip()
    if not hex_secret:
        raise MissingSigningKeyError(
            f"{REPORT_SIGNING_KEY_ENV} is not set — no report-signing key. "
            f"Generate one with scripts/generate_report_signing_key.py and "
            f"provision it as a secret (see docs/REPORT_SIGNING.md).")
    if len(hex_secret) != 64 or not all(
            c in "0123456789abcdefABCDEF" for c in hex_secret):
        raise MissingSigningKeyError(
            f"{REPORT_SIGNING_KEY_ENV} must be 64 hex chars (32 bytes), "
            f"got {len(hex_secret)} chars — refusing to sign")
    priv = bytes.fromhex(hex_secret)
    return priv, ed25519_public_key(priv)


def key_id_of(public_key: bytes) -> str:
    return public_key.hex()[:KEY_ID_HEX_CHARS]

VOLATILE_KEYS = frozenset({
    "notes", "duration", "duration_s", "wall_time", "wall", "elapsed",
    "timestamp", "dur_s", "latency", "latency_ms", "time_ms", "time",
    "generated_at", "date", "stats", "requests", "started_at",
    "finished_at", "verified_at",
})

# For the whole-document signature, aggregate containers and counts are
# integrity-bearing. Keep excluding them from the findings Merkle
# normalization for compatibility, but include them in document_digest.
DOCUMENT_VOLATILE_KEYS = VOLATILE_KEYS - frozenset({"stats", "requests"})

AUDIT_RECIPE = (
    "INDEPENDENT VERIFICATION RECIPE (open tools only, no code access):\n"
    "1) For each verified finding record in report.findings, compute "
    "leaf_i = sha256(canonical(record)).\n"
    "2) Build the Merkle tree. The result must equal report.audit.merkle_root.\n"
    "3) Compute the full-document digest: sha256(canonical(report minus "
    "its audit section, timing/note fields stripped; stats and request "
    "counts retained)) — the result "
    "must equal report.audit.document_digest (v3: the signature covers "
    "the WHOLE report document, not just the findings).\n"
    "4) Compute the signed message digest.\n"
    "5) Verify the Ed25519 signature under the PROJECT'S PINNED "
    "REPORT-SIGNING PUBLIC KEY — keys/report-pubkey.hex from a trusted "
    "source, NEVER a key carried by the report itself."
)


def _strip_volatile(obj, volatile_keys=VOLATILE_KEYS):
    if isinstance(obj, dict):
        return {k: _strip_volatile(v, volatile_keys) for k, v in obj.items()
                if k not in volatile_keys}
    if isinstance(obj, (list, tuple)):
        return [_strip_volatile(x, volatile_keys) for x in obj]
    return obj


def canonical_finding(rec: dict) -> str:
    return json.dumps(_strip_volatile(rec), sort_keys=True,
                      separators=(",", ":"), ensure_ascii=False)


def finding_leaf(rec: dict) -> bytes:
    return hashlib.sha256(canonical_finding(rec).encode("utf-8")).digest()


def merkle_root_of_records(records) -> str:
    records = list(records or [])
    if not records:
        return EMPTY_ROOT_HEX
    return merkle_root(
        [canonical_finding(r).encode("utf-8") for r in records]).hex()


def header_canonical(report: dict) -> str:
    hdr = {"run_id": str(report.get("run_id", "")),
           "seed": str(report.get("seed", "")),
           "scanner": str(report.get("scanner", "")),
           "target": str(report.get("target", ""))}
    return json.dumps(hdr, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False)


def document_digest(report: dict) -> str:
    """sha256 over the canonical JSON of the WHOLE report document — the
    full-document coverage of the v3 signature (audit follow-up
    2026-12-02).

    Scope, exactly: every section of the report rides the digest —
    race_analysis, symbolic_analysis and any future section included —
    with exactly two exclusions: (1) the report's own ``audit`` section
    (a signature cannot cover itself), and (2) the DECLARED volatile set
    (VOLATILE_KEYS — timings/notes/stats: stripped recursively, the same
    determinism contract as the findings Merkle root). Aggregate counters
    such as stats and requests are NOT volatile for this digest and
    remain protected. The digest is
    therefore stable for the same content across re-serializations, and
    any tampering of non-volatile content anywhere in the document
    changes it — which is exactly what the v3 signature pins."""
    doc = {k: v for k, v in report.items() if k != "audit"}

    def _canon(obj):
        # bytes ride reports in test/lab shapes (e.g. a bytes run seed) —
        # normalize them to hex so the digest is well-defined and stable
        # on BOTH sides of the verification (the independent verifier
        # implements the exact same normalization).
        if isinstance(obj, dict):
            return {k: _canon(v) for k, v in obj.items()}
        if isinstance(obj, (list, tuple)):
            return [_canon(x) for x in obj]
        if isinstance(obj, (bytes, bytearray)):
            return obj.hex()
        return obj

    return hashlib.sha256(
        json.dumps(_strip_volatile(_canon(doc), DOCUMENT_VOLATILE_KEYS),
                   sort_keys=True, separators=(",", ":"), ensure_ascii=False)
        .encode("utf-8")).hexdigest()


def signed_message(run_id: str, root_hex: str, count: int,
                   report: dict) -> bytes:
    parts = [str(run_id), str(root_hex), str(int(count)),
             header_canonical(report), document_digest(report)]
    for f in parts:
        if "\x00" in f:
            raise _VE("signed_message: NUL byte in a field")
    return hashlib.sha256(b"\x00".join(p.encode("utf-8") for p in parts)).digest()


# ---- legacy keypair (kept for forensic detection only) ----
_HKDF_SALT = b"SENTINEL-axis14-ed25519-HKDF-SHA256-v1"
_HKDF_INFO = b"axis14-ed25519-keypair"
_HKDF_LEN = 32
MIN_SEED_BYTES = 32


class SeedPolicyError(_VE):
    """A seed below the 32-byte floor."""


def _hkdf_sha256(ikm: bytes, salt: bytes, info: bytes, length: int = 32) -> bytes:
    return HKDF(algorithm=hashes.SHA256(), length=length, salt=salt,
                info=info).derive(ikm)


def _seed_material(seed) -> bytes:
    if seed is None:
        return os.urandom(32)
    if isinstance(seed, (bytes, bytearray)):
        ikm = bytes(seed)
        if len(ikm) >= MIN_SEED_BYTES:
            return ikm
        raise SeedPolicyError(f"seed too short: {len(ikm)} bytes")
    s = str(seed)
    st = s.strip()
    if (len(st) >= 64 and len(st) % 2 == 0 and st.isascii()
            and all(c in "0123456789abcdefABCDEF" for c in st)):
        ikm = bytes.fromhex(st)
        if len(ikm) >= MIN_SEED_BYTES:
            return ikm
        raise SeedPolicyError(f"hex seed too short")
    raw = s.encode("utf-8")
    if len(raw) >= MIN_SEED_BYTES:
        return raw
    raise SeedPolicyError(f"seed too short: {len(raw)} bytes")


def derive_keypair(seed):
    """LEGACY: kept for forensic detection of pre-fix reports only."""
    ikm = _seed_material(seed)
    priv = _hkdf_sha256(ikm, _HKDF_SALT, _HKDF_INFO, _HKDF_LEN)
    return priv, ed25519_public_key(priv)


# ---- the audit block ----
def audit_block(report: dict, seed=None) -> dict:
    """The full audit block — additive only; seed is compatibility-only.

    Fail-closed at the source (audit correction #3): a missing/malformed
    signing key RAISES MissingSigningKeyError — a report that could be
    mistaken for a signed one is never produced. The CLI scan, SIEM
    export, bilingual export and orchestrator report() callers catch
    this and refuse loudly; the independent verifier additionally
    rejects any unsigned report wherever one may come from."""
    raw = report.get("findings")
    findings = list(raw) if isinstance(raw, list) else []
    root = merkle_root_of_records(findings)
    msg = signed_message(report.get("run_id", ""), root, len(findings), report)
    priv, pub = report_signing_keypair()
    sig = ed25519_sign(priv, msg)
    return {
        "merkle_root": root,
        "findings_count": len(findings),
        "algorithm": ALGORITHM,
        "leaf_spec": LEAF_SPEC,
        "signature_scheme": REPORT_SIGNATURE_SCHEME,
        "signed_message_spec": SIGNED_MESSAGE_SPEC,
        "document_digest": document_digest(report),
        "signature_status": "signed",
        "key_source": REPORT_SIGNING_KEY_ENV,
        "key_id": key_id_of(pub),
        "public_key_b64": base64.b64encode(pub).decode("ascii"),
        "signature_b64": base64.b64encode(sig).decode("ascii"),
        "recipe": AUDIT_RECIPE,
    }


def enrich_report(report: dict, seed=None, run_id=None) -> dict:
    """Adds the audit section alone; seed is compatibility-only (PR #147)."""
    if run_id is not None and not report.get("run_id"):
        report = dict(report)
        report["run_id"] = run_id
    report["audit"] = audit_block(
        report, seed=seed if seed is not None else report.get("seed"))
    return report
