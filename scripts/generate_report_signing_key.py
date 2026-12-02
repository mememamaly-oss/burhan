#!/usr/bin/env python3
"""Generate the Burhan REPORT signing key — once, in a secure environment.

PR #147 (key-separation fix): the report signature key is a SECRET
provisioned out-of-band; it is never derived from the run seed (public in
every report). This script:

  1. draws 32 random bytes with secrets.token_bytes(32) (CSPRNG);
  2. prints the matching Ed25519 PUBLIC key (safe to publish);
  3. prints the PRIVATE hex ONCE — store it only in the production
     scanner host's secret store / vault. It must NEVER be put in
     GitHub Actions secrets, CI logs, chat, or the repository;
  4. optionally writes the public key to keys/report-pubkey.hex.

Provisioning (see docs/REPORT_SIGNING.md):
  scanner host  -> provision BURHAN_REPORT_SIGNING_KEY_HEX=<private hex>
                   in the scanner host's secret store / vault ONLY
  CI            -> uses a separate, pinned TEST key; production key is
                   NEVER configured in GitHub Actions
  verifiers     -> pin keys/report-pubkey.hex from a TRUSTED copy of the
                   repository or a release, never from an untrusted source
                   that could hand you the attacker's key.

Rotation: re-run this script, commit the new FIRST line of
keys/report-pubkey.hex (old keys stay below as trusted history), keep the
old secret until its reports age out, then revoke by deleting the line.
"""
from __future__ import annotations

import argparse
import secrets
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from burhan.proof import ed25519_public_key  # noqa: E402


def main() -> int:
    ap = argparse.ArgumentParser(
        description="Generate the Burhan report-signing keypair (secure env)")
    ap.add_argument("--out-pubkey", type=Path, default=None,
                    help="also write the public key here (e.g. "
                         "keys/report-pubkey.hex — first line = current)")
    args = ap.parse_args()

    secret = secrets.token_bytes(32)          # CSPRNG — the Ed25519 seed
    pub = ed25519_public_key(secret)

    print("Burhan report-signing key (Ed25519)")
    print("PUBLIC  key (hex, publish it):", pub.hex())
    print("PRIVATE key (hex, SECRET):     ", secret.hex())
    print()
    print("NEXT STEPS — do them now, in this secure terminal:")
    print("  1. Store the PRIVATE hex only in the production scanner's")
    print("     secret store / vault as BURHAN_REPORT_SIGNING_KEY_HEX.")
    print("     NEVER put the production key in GitHub Actions / CI.")
    print("  2. Publish the PUBLIC hex: commit it as the first line of")
    print("     keys/report-pubkey.hex (or pass --out-pubkey now).")
    print("  3. This output is the ONLY place the private key ever appears:")
    print("     never log it, never commit it, never echo it in CI.")
    print("  4. key_id (logging/rotation UX only):", pub.hex()[:16])

    if args.out_pubkey is not None:
        existing = ""
        if args.out_pubkey.is_file():
            existing = args.out_pubkey.read_text(encoding="utf-8").strip()
        lines = [pub.hex()]
        if existing and existing.splitlines()[0].strip() != pub.hex():
            lines.extend(l.strip() for l in existing.splitlines()
                         if l.strip())   # old keys stay = trusted history
        args.out_pubkey.parent.mkdir(parents=True, exist_ok=True)
        args.out_pubkey.write_text("\n".join(lines) + "\n", encoding="utf-8")
        print(f"public key written: {args.out_pubkey}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
