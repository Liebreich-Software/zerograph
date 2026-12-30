#!/usr/bin/env node
"use strict";

/**
 * ZeroGraph Audit CLI — standalone zero-dependency Node.js compliance gate.
 * Emits SARIF 2.1.0, JSON, Markdown, or HTML from strict Git `%G?` cryptographic
 * verification and masked secret-marker scanning. Zero network egress.
 */
const fs = require("fs");
const path = require("path");
const { getRepoRoot, getCommitGraph } = require("../vscode/src/core/gitEngine");
const { auditCommits, toSarif, toMarkdown, toHtml } = require("../vscode/src/core/auditEngine");
const { loadPolicyFile, DEFAULT_POLICY } = require("../vscode/src/core/policy");

function parseArgs(argv) {
  const opts = {
    repo: process.cwd(),
    max: null,
    range: "",
    format: "md",
    out: "",
    requireSigned: false,
    allowDomains: [],
    policyFile: "",
    failOn: "error",
    noPatches: false,
  };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === "--repo" && i + 1 < argv.length) opts.repo = argv[++i];
    else if (a === "--max" && i + 1 < argv.length) opts.max = Number(argv[++i]) || 500;
    else if (a === "--range" && i + 1 < argv.length) opts.range = argv[++i];
    else if (a === "--format" && i + 1 < argv.length) opts.format = String(argv[++i]).toLowerCase();
    else if (a === "--out" && i + 1 < argv.length) opts.out = argv[++i];
    else if (a === "--policy" && i + 1 < argv.length) opts.policyFile = argv[++i];
    else if (a === "--allow-domain" && i + 1 < argv.length) opts.allowDomains.push(argv[++i]);
    else if (a === "--fail-on" && i + 1 < argv.length) opts.failOn = String(argv[++i]).toLowerCase();
    else if (a === "--require-signed") opts.requireSigned = true;
    else if (a === "--no-patches") opts.noPatches = true;
    else if (a === "--help" || a === "-h") {
      opts.help = true;
    } else {
      throw new Error(`Unknown CLI argument: ${a}`);
    }
  }
  return opts;
}

function usage() {
  return [
    "Usage: zerograph-audit [options]",
    "  --repo <dir>           Git repository directory (default: cwd)",
    "  --range <A..B>         Commit range to audit",
    "  --max <n>              Max commits (1..5000, default: 500)",
    "  --require-signed       Flag unsigned/untrusted commits (%G? != G)",
    "  --allow-domain <dom>   Allowlisted author email domain (repeatable)",
    "  --policy <file.json>   Enterprise managed policy JSON",
    "  --format <fmt>         md | json | html | sarif (default: md)",
    "  --out <file>           Write output to file (default: stdout)",
    "  --fail-on <lvl>        error | warning | none (default: error)",
    "  --no-patches           Skip added-line secret patch scanning",
  ].join("\n");
}

function main() {
  const opts = parseArgs(process.argv.slice(2));
  if (opts.help) {
    process.stdout.write(usage() + "\n");
    return 0;
  }
  if (!["md", "json", "html", "sarif"].includes(opts.format)) {
    throw new Error(`Unsupported format '${opts.format}' (expected md|json|html|sarif)`);
  }
  if (!["error", "warning", "none"].includes(opts.failOn)) {
    throw new Error(`Unsupported --fail-on '${opts.failOn}' (expected error|warning|none)`);
  }

  const repoRoot = getRepoRoot(opts.repo);
  const repoName = path.basename(repoRoot);
  const basePolicy = opts.policyFile ? loadPolicyFile(opts.policyFile) : Object.assign({}, DEFAULT_POLICY);
  const policy = Object.assign({}, basePolicy, {
    requireSignedCommits: basePolicy.requireSignedCommits || opts.requireSigned,
    allowedAuthorDomains: [
      ...(basePolicy.allowedAuthorDomains || []),
      ...opts.allowDomains,
    ],
  });

  const effectiveMax = opts.max !== null ? opts.max : (policy.maxCommitScan || 500);
  const graph = getCommitGraph(repoRoot, {
    maxCount: effectiveMax,
    range: opts.range || undefined,
    all: opts.range ? false : undefined,
  });
  const audit = auditCommits(repoRoot, graph.commits, policy, {
    scanPatches: !opts.noPatches,
    maxPatchCommits: effectiveMax,
  });

  let rendered;
  if (opts.format === "sarif") rendered = JSON.stringify(toSarif(audit, repoName), null, 2) + "\n";
  else if (opts.format === "json") rendered = JSON.stringify(audit, null, 2) + "\n";
  else if (opts.format === "html") rendered = toHtml(audit, repoName);
  else rendered = toMarkdown(audit, repoName);

  if (opts.out) {
    fs.writeFileSync(opts.out, rendered, "utf8");
  } else {
    process.stdout.write(rendered);
  }

  if (opts.failOn === "error" && audit.errorCount > 0) return 1;
  if (opts.failOn === "warning" && (audit.errorCount > 0 || audit.warningCount > 0)) return 1;
  return 0;
}

try {
  process.exitCode = main();
} catch (err) {
  process.stderr.write(`zerograph-audit error: ${err && err.message ? err.message : String(err)}\n`);
  process.exitCode = 2;
}
