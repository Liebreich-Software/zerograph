"use strict";

/**
 * Fail-closed offline Ed25519 EdDSA JWT license verifier matching pinned
 * Liebreich Software JWKS key (`lb-ed25519-50b16adf70182856`).
 * Public key ONLY — zero private keys, zero network egress, zero telemetry.
 */
const crypto = require("crypto");
const { parseJsonSafe, isPlainObject } = require("./safeJson");

const DEFAULT_ISSUER = "liebreich-software:zerograph";
const DEFAULT_AUDIENCE = "vscode-zerograph";
const KEY_ID = "lb-ed25519-50b16adf70182856";
const VALID_PLANS = new Set(["pro", "team", "org", "enterprise"]);
const MAX_TOKEN_LENGTH = 8192;
const MAX_CLOCK_SKEW_SEC = 300;
const BASE64URL_RE = /^[A-Za-z0-9_-]+$/;

const PINNED_PUBLISHER_PUBLIC_KEY_PEM =
  "-----BEGIN PUBLIC KEY-----\n" +
  "MCowBQYDK2VwAyEAYXoDkjDQ/L2ZxGi3ycL5bSykm+/UXZis7uuraX4P5n8=\n" +
  "-----END PUBLIC KEY-----\n";

function decodeBase64UrlStrict(seg) {
  if (typeof seg !== "string" || seg.length === 0 || !BASE64URL_RE.test(seg)) {
    throw new Error("invalid_base64url");
  }
  const buf = Buffer.from(seg, "base64url");
  if (buf.toString("base64url") !== seg) {
    throw new Error("non_canonical_base64url");
  }
  return buf;
}

function fail(reason) {
  return { valid: false, tier: "free", reason, claims: null };
}

function verifyLicenseToken(token, options) {
  const opts = options || {};
  const publicKeyPem = Object.prototype.hasOwnProperty.call(opts, "publicKeyPem")
    ? opts.publicKeyPem
    : PINNED_PUBLISHER_PUBLIC_KEY_PEM;

  if (typeof token !== "string") return fail("missing_token");
  const trimmed = token.trim();
  if (!trimmed) return fail("missing_token");
  if (trimmed.length > MAX_TOKEN_LENGTH) return fail("token_too_large");

  let publicKey;
  try {
    publicKey = crypto.createPublicKey(publicKeyPem);
    if (publicKey.asymmetricKeyType !== "ed25519") return fail("invalid_public_key_algorithm");
  } catch (_e) {
    return fail("invalid_public_key");
  }

  const parts = trimmed.split(".");
  if (parts.length !== 3) return fail("malformed_jwt_segments");
  const [headerB64, payloadB64, sigB64] = parts;

  let headerBuf, payloadBuf, sigBuf;
  try {
    headerBuf = decodeBase64UrlStrict(headerB64);
    payloadBuf = decodeBase64UrlStrict(payloadB64);
    sigBuf = decodeBase64UrlStrict(sigB64);
  } catch (_e) {
    return fail("malformed_base64url");
  }
  if (sigBuf.length !== 64) return fail("invalid_signature_length");

  let header;
  try {
    header = parseJsonSafe(headerBuf.toString("utf8"), { maxBytes: MAX_TOKEN_LENGTH });
  } catch (_e) {
    return fail("malformed_header_json");
  }
  if (!isPlainObject(header) || header.alg !== "EdDSA") return fail("unsupported_algorithm");
  if (header.typ !== undefined && header.typ !== "JWT") return fail("invalid_token_type");
  if (header.crit !== undefined) return fail("unsupported_critical_header");
  if (header.kid !== undefined && header.kid !== KEY_ID && !opts.allowAnyKid) {
    return fail("unknown_key_id");
  }

  let verified = false;
  try {
    verified = crypto.verify(null, Buffer.from(`${headerB64}.${payloadB64}`, "utf8"), publicKey, sigBuf);
  } catch (_e) {
    verified = false;
  }
  if (!verified) return fail("invalid_signature");

  let claims;
  try {
    claims = parseJsonSafe(payloadBuf.toString("utf8"), { maxBytes: MAX_TOKEN_LENGTH });
  } catch (_e) {
    return fail("malformed_payload_json");
  }
  if (!isPlainObject(claims)) return fail("invalid_claims_object");

  const expectedIssuer = opts.issuer || DEFAULT_ISSUER;
  const expectedAudience = opts.audience || DEFAULT_AUDIENCE;
  const nowSec = Math.floor((typeof opts.nowMs === "number" ? opts.nowMs : Date.now()) / 1000);

  if (claims.iss !== expectedIssuer) return fail("wrong_issuer");
  if (claims.aud !== expectedAudience) return fail("wrong_audience");
  if (typeof claims.sub !== "string" || claims.sub.trim().length === 0) return fail("missing_subject");
  if (!VALID_PLANS.has(claims.plan)) return fail("invalid_plan");
  if (typeof claims.exp !== "number" || !Number.isFinite(claims.exp)) return fail("missing_expiration");
  if (claims.exp <= nowSec) return fail("expired_token");
  if (typeof claims.iat !== "number" || !Number.isFinite(claims.iat)) return fail("missing_issued_at");
  if (claims.iat > nowSec + MAX_CLOCK_SKEW_SEC) return fail("issued_in_future");
  if (claims.exp <= claims.iat) return fail("invalid_expiration_range");
  if (claims.nbf !== undefined) {
    if (typeof claims.nbf !== "number" || !Number.isFinite(claims.nbf)) return fail("invalid_not_before");
    if (claims.nbf > nowSec + MAX_CLOCK_SKEW_SEC) return fail("token_not_yet_valid");
  }
  return { valid: true, tier: claims.plan, reason: "ok", claims };
}

function resolveEntitlements(res) {
  const tier = res && res.valid && VALID_PLANS.has(res.tier) ? res.tier : "free";
  const isPro = tier !== "free";
  const isTeam = tier === "team" || tier === "org" || tier === "enterprise";
  const isOrg = tier === "org" || tier === "enterprise";
  return {
    tier,
    // FREE FOREVER — NO private-repo commit graph paywall!
    commitGraph: true,
    privateRepos: true,
    inlineBlame: true,
    fileHistory: true,
    commitDiff: true,
    branchesTagsStashes: true,
    safeGitOps: true,
    // Dev Pro (€19 one-time)
    branchCompareMatrix: isPro,
    reflogExplorer: isPro,
    rebasePreview: isPro,
    // Team (€49 one-time, <=15 seats)
    signatureAudit: isTeam,
    authorDomainAllowlist: isTeam,
    secretHistoryScan: isTeam,
    evidenceExport: isTeam,
    // Org Unlimited (€149 one-time)
    sarifExport: isOrg,
    managedPolicy: isOrg,
  };
}

module.exports = {
  KEY_ID,
  DEFAULT_ISSUER,
  DEFAULT_AUDIENCE,
  VALID_PLANS,
  PINNED_PUBLISHER_PUBLIC_KEY_PEM,
  verifyLicenseToken,
  resolveEntitlements,
};
