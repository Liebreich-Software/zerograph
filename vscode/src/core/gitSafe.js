"use strict";

/**
 * Hardened Git argument-array runner (CWE-78 / CWE-88 immune):
 * - Always execFileSync("git", args, { shell: false })
 * - Strict ref, hash, tag, stash, and path allowlists
 * - Workspace-root containment checks
 * - Bounded buffers and timeouts
 */
const { execFileSync } = require("child_process");
const fs = require("fs");
const path = require("path");

const SAFE_HASH_RE = /^[0-9a-fA-F]{7,64}$/;
const SAFE_REF_RE = /^[A-Za-z0-9._/@^~-]{1,160}$/;
const SAFE_NEW_REF_RE = /^[A-Za-z0-9][A-Za-z0-9._/-]{0,127}$/;
const SAFE_STASH_RE = /^stash@\{([0-9]{1,4})\}$/;
const FORBIDDEN_METACHAR_RE = /[\0\r\n\t\x01-\x1f\x7f`$();<>|&\\:"'*?\[\] ]/;
const DEFAULT_MAX_BUFFER = 8 * 1024 * 1024;
const DEFAULT_TIMEOUT_MS = 15000;

function hasControlChars(s) {
  for (let i = 0; i < s.length; i++) {
    const code = s.charCodeAt(i);
    if (code < 0x20 || code === 0x7f) return true;
  }
  return false;
}

function validateHash(hash) {
  if (typeof hash !== "string") throw new Error("Commit hash must be a string");
  const trimmed = hash.trim();
  if (!SAFE_HASH_RE.test(trimmed)) {
    throw new Error(`Invalid commit hash rejected: '${trimmed.slice(0, 32)}'`);
  }
  return trimmed;
}

function validateRef(ref) {
  if (typeof ref !== "string") throw new Error("Git ref must be a string");
  const trimmed = ref.trim();
  if (
    !trimmed ||
    hasControlChars(trimmed) ||
    trimmed.startsWith("-") ||
    trimmed.startsWith("/") ||
    trimmed.endsWith("/") ||
    trimmed.endsWith(".") ||
    trimmed.endsWith(".lock") ||
    trimmed.includes("..") ||
    trimmed.includes("@{") ||
    trimmed.includes(":") ||
    trimmed.includes("//") ||
    trimmed.includes("$(") ||
    FORBIDDEN_METACHAR_RE.test(trimmed) ||
    !SAFE_REF_RE.test(trimmed)
  ) {
    throw new Error(`Unsafe or invalid Git ref rejected: '${trimmed.slice(0, 48)}'`);
  }
  return trimmed;
}

function validateNewRefName(name) {
  if (typeof name !== "string") throw new Error("Ref name must be a string");
  const trimmed = name.trim();
  if (
    !trimmed ||
    hasControlChars(trimmed) ||
    trimmed.startsWith("-") ||
    trimmed.startsWith("/") ||
    trimmed.startsWith(".") ||
    trimmed.endsWith("/") ||
    trimmed.endsWith(".") ||
    trimmed.endsWith(".lock") ||
    trimmed.includes("..") ||
    trimmed.includes("@{") ||
    trimmed.includes(":") ||
    trimmed.includes("//") ||
    trimmed.includes("/.") ||
    trimmed.includes("$(") ||
    !SAFE_NEW_REF_RE.test(trimmed)
  ) {
    throw new Error(`Unsafe branch/tag name rejected: '${trimmed.slice(0, 48)}'`);
  }
  return trimmed;
}

function validateStashRef(ref) {
  if (typeof ref !== "string") throw new Error("Stash ref must be a string");
  const trimmed = ref.trim();
  if (!SAFE_STASH_RE.test(trimmed)) {
    throw new Error(`Invalid stash ref rejected: '${trimmed.slice(0, 32)}'`);
  }
  return trimmed;
}

function validateRelativePath(relPath) {
  if (typeof relPath !== "string" || !relPath.trim()) {
    throw new Error("Relative path must be non-empty");
  }
  if (hasControlChars(relPath)) {
    throw new Error("Path contains control characters");
  }
  const norm = relPath.replace(/\\/g, "/").trim();
  if (
    norm.startsWith("/") ||
    norm.startsWith("-") ||
    norm.includes(":") && /^[A-Za-z]:/.test(norm) ||
    norm.startsWith("..")
  ) {
    throw new Error(`Unsafe relative path rejected: '${norm.slice(0, 64)}'`);
  }
  for (const seg of norm.split("/")) {
    if (seg === ".." || seg === "") {
      if (seg === "..") throw new Error(`Path traversal rejected: '${norm.slice(0, 64)}'`);
    }
  }
  return norm;
}

function assertInsideWorkspace(repoDir, allowedRoots) {
  if (typeof repoDir !== "string" || !repoDir.trim()) {
    throw new Error("Repository directory is empty");
  }
  const realRepo = fs.realpathSync(repoDir);
  if (Array.isArray(allowedRoots) && allowedRoots.length > 0) {
    const inside = allowedRoots.some((root) => {
      if (!root || typeof root !== "string") return false;
      try {
        const realRoot = fs.realpathSync(root);
        const rel = path.relative(realRoot, realRepo);
        return rel === "" || (!rel.startsWith("..") && !path.isAbsolute(rel));
      } catch (_e) {
        return false;
      }
    });
    if (!inside) {
      throw new Error("Repository path is outside open workspace roots");
    }
  }
  return realRepo;
}

function runGit(repoDir, args, options) {
  const opts = options || {};
  if (!Array.isArray(args) || args.length === 0) {
    throw new Error("Git args must be a non-empty array");
  }
  for (const arg of args) {
    if (typeof arg !== "string") throw new Error("All git args must be strings");
    if (arg.includes("\0")) throw new Error("NUL byte rejected in git arg");
  }
  const env = Object.assign({}, process.env, {
    GIT_TERMINAL_PROMPT: "0",
    LC_ALL: "C",
  });
  return execFileSync("git", ["--no-pager", "-c", "core.quotepath=false", ...args], {
    cwd: repoDir,
    shell: false,
    windowsHide: true,
    encoding: "utf8",
    timeout: typeof opts.timeoutMs === "number" ? opts.timeoutMs : DEFAULT_TIMEOUT_MS,
    maxBuffer: typeof opts.maxBuffer === "number" ? opts.maxBuffer : DEFAULT_MAX_BUFFER,
    stdio: ["ignore", "pipe", "pipe"],
    env,
  });
}

function validateSafeMessage(msg) {
  if (typeof msg !== "string") return "";
  const cleaned = msg.replace(/\0/g, "").trim();
  if (cleaned.length > 500) return cleaned.slice(0, 500);
  return cleaned;
}

module.exports = {
  DEFAULT_MAX_BUFFER,
  DEFAULT_TIMEOUT_MS,
  validateHash,
  validateRef,
  validateNewRefName,
  validateStashRef,
  validateRelativePath,
  validateSafeMessage,
  assertInsideWorkspace,
  runGit,
};
