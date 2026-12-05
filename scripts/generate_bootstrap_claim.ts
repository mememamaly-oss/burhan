/**
 * D10 (2026-12-03) — BOOTSTRAP CLAIM TOKEN ISSUANCE (owner-side, trusted machine).
 *
 * Creates a single-use, expiring claim token that the FIRST platform admin
 * creation (POST /api/bootstrap) requires. Run this ON THE TRUSTED MACHINE
 * that owns the deployment's DATABASE_URL (never in CI, never in the repo —
 * the raw token value must never be committed, logged by the app, or
 * stored anywhere in plaintext; only its SHA-256 hash reaches the database).
 *
 * Usage:
 *   DATABASE_URL=postgresql://... bun scripts/generate_bootstrap_claim.ts [--ttl-hours 24]
 *
 * Output: the raw token, printed exactly ONCE — hand it to the operator who
 * will bootstrap the platform over a secure channel, then it is gone
 * forever. A lost token is simply re-issued (the old row stays unusable
 * once expired or consumed).
 */
import { createHash, randomBytes } from "crypto";
import { PrismaClient } from "@prisma/client";

const args = process.argv.slice(2);
const ttlIdx = args.indexOf("--ttl-hours");
const ttlHours = ttlIdx !== -1 ? Number(args[ttlIdx + 1] || 24) : 24;
if (!Number.isFinite(ttlHours) || ttlHours <= 0 || ttlHours > 24 * 30) {
  console.error("--ttl-hours must be a number in (0, 720] (hours)");
  process.exit(2);
}

if (!process.env.DATABASE_URL) {
  console.error(
    "DATABASE_URL is required — run this on the trusted machine that owns the deployment database.\n" +
      "Example: DATABASE_URL=postgresql://... bun scripts/generate_bootstrap_claim.ts"
  );
  process.exit(2);
}

// SECURITY REQUIREMENT: this is a production-side secret generator. Refuse
// to run against obvious CI/test identifiers so a copy-paste cannot mint a
// claim token in an untrusted environment.
const url = process.env.DATABASE_URL;
if (/ci-only-secret|integration-test|localhost.*integration/i.test(url)) {
  console.error(
    "REFUSING: DATABASE_URL looks like a CI/test database — claim tokens are minted on the trusted owner machine only."
  );
  process.exit(2);
}

const prisma = new PrismaClient();

async function main() {
  // 256 bits of CSPRNG material — base64url, ~43 chars. Not a human
  // password: no KDF needed; only the SHA-256 hash is ever stored.
  const token = randomBytes(32).toString("base64url");
  const tokenHash = createHash("sha256").update(token, "utf8").digest("hex");
  const expiresAt = new Date(Date.now() + ttlHours * 3600 * 1000);

  await prisma.bootstrapClaim.create({
    data: { tokenHash, expiresAt },
  });

  console.log("Bootstrap claim token issued (single-use, expires "
    + expiresAt.toISOString() + ")");
  console.log("");
  console.log("  " + token);
  console.log("");
  console.log("This raw value is shown ONCE and is never stored anywhere.");
  console.log("Deliver it to the bootstrap operator over a secure channel.");
  console.log("POST /api/bootstrap with JSON body: { email, password, orgName?, claimToken }");
}

main()
  .catch((e) => {
    console.error("issuance failed:", e instanceof Error ? e.message : e);
    process.exit(1);
  })
  .finally(() => prisma.$disconnect());
