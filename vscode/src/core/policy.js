"use strict";

/**
 * Enterprise managed policy parser for ZeroGraph (`org` / `enterprise` air-gap packs).
 */
const fs = require("fs");
const { parseJsonSafe, isPlainObject } = require("./safeJson");

const DEFAULT_POLICY = Object.freeze({
  requireSignedCommits: false,
  allowedAuthorDomains: [],
  blockOnSecretMarkers: true,
  disableDestructiveOps: false,
  maxCommitScan: 500,
  customSecretPatterns: [],
});

function sanitizeDomain(dom) {
  if (typeof dom !== "string") return null;
  const cleaned = dom.trim().toLowerCase().replace(/^@/, "");
  if (!/^[a-z0-9.-]{3,120}$/.test(cleaned) || !cleaned.includes(".")) return null;
  return cleaned;
}

function clampMaxCommits(n, fallback) {
  const num = Number(n);
  if (!Number.isFinite(num)) return fallback;
  return Math.max(10, Math.min(5000, Math.floor(num)));
}

function normalizePolicy(rawObj) {
  if (!isPlainObject(rawObj)) return Object.assign({}, DEFAULT_POLICY);
  const allowedAuthorDomains = Array.isArray(rawObj.allowedAuthorDomains)
    ? rawObj.allowedAuthorDomains.map(sanitizeDomain).filter(Boolean)
    : [];
  const customSecretPatterns = Array.isArray(rawObj.customSecretPatterns)
    ? rawObj.customSecretPatterns
        .filter((s) => typeof s === "string" && s.length >= 6 && s.length <= 160)
        .slice(0, 20)
    : [];
  return {
    requireSignedCommits: Boolean(rawObj.requireSignedCommits),
    allowedAuthorDomains,
    blockOnSecretMarkers:
      rawObj.blockOnSecretMarkers === undefined ? true : Boolean(rawObj.blockOnSecretMarkers),
    disableDestructiveOps: Boolean(rawObj.disableDestructiveOps),
    maxCommitScan: clampMaxCommits(rawObj.maxCommitScan, 500),
    customSecretPatterns,
  };
}

function loadPolicyFile(filePath) {
  if (!filePath || typeof filePath !== "string") {
    return Object.assign({}, DEFAULT_POLICY);
  }
  const raw = fs.readFileSync(filePath, "utf8");
  const parsed = parseJsonSafe(raw, { maxBytes: 256 * 1024 });
  return normalizePolicy(parsed);
}

module.exports = {
  DEFAULT_POLICY,
  clampMaxCommits,
  normalizePolicy,
  loadPolicyFile,
};
