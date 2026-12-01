import base64
import hashlib
import json
import os

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from .proof import (ValidationError as _VE, ed25519_public_key,
                     ed25519_sign, merkle_root)

# ---- the REPORT signing key (PR #147 key-separation fix) ---------------------
# The private half is a 32-byte secret provisioned out-of-band (never in the
# repository, never in CI logs); only the matching PUBLIC key is published
# (keys/report-pubkey.hex from a trusted copy of the repo / a release).
# Ed25519 private = 32 random bytes: the secret IS the Ed25519 seed, the
# same convention as the transparency-log key (tools/append_transparency.py).
REPORT_SIGNING_KEY_ENV = "BURHAN_REPORT_SIGNING_KEY_HEX"
REPORT_SIGNATURE_SCHEME = "Ed25519-RFC8032-pure;report-signing-key-v2"
KEY_ID_HEX_CHARS = 16   # first 16 hex chars of the public key = key_id


class MissingSigningKeyError(_VE):
    """BURHAN_REPORT_SIGNING_KEY_HEX is absent or malformed — the report
    will be emitted UNSIGNED with a loud signature_status (the signature
    step never silently falls back to a derivable key)."""


def report_signing_keypair() -> tuple[bytes, bytes]:
    """The REPORT signing keypair — NEVER derived from any published value.

    Source: the secret environment variable BURHAN_REPORT_SIGNING_KEY_HEX
    (64 hex chars = 32 bytes; generate once with
    scripts/generate_report_signing_key.py and provision it as a secret).
    The scan seed — public in every report by design — must NEVER be key
    material: a key derived from data the report itself carries is a
    forgery primitive, not a signature.
    """
    hex_secret = os.environ.get(REPORT_SIGNING_KEY_ENV, "").strip()
    if not hex_secret:
        raise MissingSigningKeyError(
            f"{REPORT_SIGNING_KEY_ENV} is not set — no report-signing key. "
            f"Generate one with scripts/generate_report_signing_key.py and "
            f"provision it as a secret (see docs/REPORT_SIGNING.md); the "
            f"report will be emitted UNSIGNED.")
    if len(hex_secret) != 64 or not all(
            c in "0123456789abcdefABCDEF" for c in hex_secret):
        raise MissingSigningKeyError(
            f"{REPORT_SIGNING_KEY_ENV} must be 64 hex chars (32 bytes), "
            f"got {len(hex_secret)} chars — refusing to sign")
    priv = bytes.fromhex(hex_secret)
    return priv, ed25519_public_key(priv)


def key_id_of(public_key: bytes) -> str:
    """A short human key_id (first hex chars of the public key) — used for
    logging/rotation UX only; trust decisions use the FULL public key."""
    return public_key.hex()[:KEY_ID_HEX_CHARS]

# The declared volatile keys (N3): stripped recursively at every depth.
VOLATILE_KEYS = frozenset({
    "notes", "duration", "duration_s", "wall_time", "wall", "elapsed",
    "timestamp", "dur_s", "latency", "latency_ms", "time_ms", "time",
    "generated_at", "date", "stats", "requests", "started_at",
    "finished_at", "verified_at",
})

AUDIT_RECIPE = (
    "INDEPENDENT VERIFICATION RECIPE (open tools only, no code access):\n"
    "1) For each verified finding record in report.findings, compute "
    "leaf_i = sha256(canonical(record)) where canonical = JSON with "
    "SORTED keys, separators (',', ':'), UTF-8, and the declared volatile "
    "keys (notes, durations, wall times, stats, requests...) removed "
    "recursively at every depth.\n"
    "2) Build the Merkle tree: pair leaves bottom-up, node = "
    "sha256(left || right); when a level has an ODD count, duplicate its "
    "last hash once. The empty findings set has the root "
    "sha256(b'') = e3b0c44298fc1c14...55. The result must equal "
    "report.audit.merkle_root.\n"
    "3) Compute the signed message digest: sha256 of the four fields "
    "joined by a single 0x00 byte each: run_id, merkle_root, "
    "findings_count, then the canonical header JSON "
    "{'run_id','seed','scanner','target'} (sorted keys, compact).\n"
    "4) Verify the Ed25519 signature (RFC 8032) of that digest under the "
    "PROJECT'S PINNED REPORT-SIGNING PUBLIC KEY — keys/report-pubkey.hex "
    "obtained from a trusted copy of the repository or a release, NEVER a "
    "key carried by the report itself (a report-embedded key proves nothing "
    "about who signed it). The embedded audit.public_key_b64 (32 raw "
    "bytes, base64) must equal that pinned key. Reports with "
    "signature_status 'unsigned_missing_signing_key' carry NO signature "
    "and prove no authenticity. LEGACY reports whose keypair was derived "
    "from the public run seed are FORGEABLE and are rejected (opt in only "
    "for forensics)."
)


def _strip_volatile(obj):
    if isinstance(obj, dict):
        return {k: _strip_volatile(v) for k, v in obj.items()
                if k not in VOLATILE_KEYS}
    if isinstance(obj, (list, tuple)):
        return [_strip_volatile(x) for x in obj]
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


def signed_message(run_id: str, root_hex: str, count: int,
                   report: dict) -> bytes:
    parts = [str(run_id), str(root_hex), str(int(count)),
             header_canonical(report)]
    for f in parts:
        if "\x00" in f:
            raise _VE(
                "signed_message: NUL byte in a field — the \\x00 "
                "joined encoding would be ambiguous")
    return hashlib.sha256(b"\x00".join(p.encode("utf-8") for p in parts)).digest()


# ---- §3 the deterministic keypair (legacy — kept for forensics only) ----
_HKDF_SALT = b"SENTINEL-axis14-ed25519-HKDF-SHA256-v1"
_HKDF_INFO = b"axis14-ed25519-keypair"
_HKDF_LEN = 32
MIN_SEED_BYTES = 32


class SeedPolicyError(_VE):
    """A seed below the 32-byte floor was offered to the keypair derivation."""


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
        raise SeedPolicyError(
            f"seed too short: {len(ikm)} bytes < {MIN_SEED_BYTES}")
    s = str(seed)
    st = s.strip()
    if (len(st) >= 64 and len(st) % 2 == 0 and st.isascii()
            and all(c in "0123456789abcdefABCDEF" for c in st)):
        ikm = bytes.fromhex(st)
        if len(ikm) >= MIN_SEED_BYTES:
            return ikm
        raise SeedPolicyError(
            f"hex seed decodes to {len(ikm)} bytes < {MIN_SEED_BYTES}")
    raw = s.encode("utf-8")
    if len(raw) >= MIN_SEED_BYTES:
        return raw
    raise SeedPolicyError(
        f"seed too short: {len(raw)} bytes < {MIN_SEED_BYTES}")


def derive_keypair(seed):
    """LEGACY (pre-PR #147): same seed -> same keypair. Kept for forensic
    detection of legacy reports only — never used for signing anymore."""
    ikm = _seed_material(seed)
    priv = _hkdf_sha256(ikm, _HKDF_SALT, _HKDF_INFO, _HKDF_LEN)
    return priv, ed25519_public_key(priv)


# ---- §4 the audit block -------------------------------------------------------
def audit_block(report: dict, seed=None) -> dict:
    """The full audit block — additive only.

    The `seed` parameter is accepted for API compatibility with the
    pre-fix callers; since the PR #147 key-separation fix it is
    REPRODUCIBILITY data only and NEVER feeds the signing keypair.
    """
    raw = report.get("findings")
    findings = list(raw) if isinstance(raw, list) else []
    root = merkle_root_of_records(findings)
    msg = signed_message(report.get("run_id", ""), root, len(findings), report)
    block = {
        "merkle_root": root,
        "findings_count": len(findings),
        "algorithm": ALGORITHM,
        "leaf_spec": LEAF_SPEC,
        "signature_scheme": REPORT_SIGNATURE_SCHEME,
        "signed_message_spec": SIGNED_MESSAGE_SPEC,
        "recipe": AUDIT_RECIPE,
    }
    try:
        priv, pub = report_signing_keypair()
    except MissingSigningKeyError as exc:
        block.update({
            "signature_status": "unsigned_missing_signing_key",
            "signature_error": str(exc),
            "key_id": None,
            "public_key_b64": None,
            "signature_b64": None,
        })
        return block
    sig = ed25519_sign(priv, msg)
    block.update({
        "signature_status": "signed",
        "key_source": REPORT_SIGNING_KEY_ENV,
        "key_id": key_id_of(pub),
        "public_key_b64": base64.b64encode(pub).decode("ascii"),
        "signature_b64": base64.b64encode(sig).decode("ascii"),
    })
    return block


def enrich_report(report: dict, seed=None, run_id=None) -> dict:
    """Adds the audit section alone. The `seed` argument is
    compatibility-only (PR #147): signing uses the secret env key."""
    if run_id is not None and not report.get("run_id"):
        report = dict(report)
        report["run_id"] = run_id
    report["audit"] = audit_block(
        report, seed=seed if seed is not None else report.get("seed"))
    return report
