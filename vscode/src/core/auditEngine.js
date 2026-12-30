"use strict";

/**
 * ZeroGraph Cryptographic Commit-Signing & Secret-Marker Audit Engine.
 * - Verifies signatures EXCLUSIVELY from Git's `%G?`/`%GS`/`%GK`/`%GF` fields
 *   (NEVER trusts free-text commit body strings like "Good signature"!).
 * - Scans commit patches & messages for secret markers and masks every hit.
 * - Exports Markdown, JSON, HTML (strictly escaped), and SARIF 2.1.0.
 */
const { validateHash, runGit } = require("./gitSafe");
const { normalizePolicy } = require("./policy");

const SIG_LABELS = Object.freeze({
  G: "Valid signature",
  U: "Good signature (untrusted key)",
  X: "Signature expired",
  Y: "Signing key expired",
  R: "Signing key revoked",
  B: "Bad signature",
  E: "Cannot verify (missing key)",
  N: "Unsigned",
});

const BUILTIN_SECRET_RULES = Object.freeze([
  { id: "ZG-SEC-AWS", title: "AWS Access Key ID", regex: /\bAKIA[0-9A-Z]{16}\b/g },
  { id: "ZG-SEC-GH", title: "GitHub Token", regex: /\bgh[pousr]_[A-Za-z0-9_]{36,}\b/g },
  { id: "ZG-SEC-STRIPE", title: "Stripe Secret Key", regex: /\bsk_(?:live|test)_[A-Za-z0-9]{16,}\b/g },
  { id: "ZG-SEC-GAPI", title: "Google API Key", regex: /\bAIza[0-9A-Za-z_-]{35}\b/g },
  { id: "ZG-SEC-SLACK", title: "Slack Token", regex: /\bxox[baprs]-[0-9A-Za-z-]{10,}\b/g },
  {
    id: "ZG-SEC-PRIVKEY",
    title: "Private Key Block",
    regex: /-----BEGIN (?:(?:RSA|EC|DSA|OPENSSH|ENCRYPTED)\s+)?PRIVATE KEY-----/g,
  },
  {
    id: "ZG-SEC-PGP-PRIVKEY",
    title: "PGP Private Key Block",
    regex: /-----BEGIN PGP PRIVATE KEY BLOCK-----/g,
  },
]);

function maskSecret(raw) {
  if (typeof raw !== "string" || raw.length === 0) return "****";
  if (raw.startsWith("-----BEGIN")) return "-----BEGIN [REDACTED KEY]-----";
  if (raw.length <= 8) return "****";
  return `${raw.slice(0, 4)}****${raw.slice(-4)}`;
}

function escapeHtml(s) {
  return String(s == null ? "" : s)
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

function compileCustomRules(patterns) {
  const out = [];
  for (let i = 0; i < patterns.length; i++) {
    try {
      out.push({
        id: `ZG-SEC-CUSTOM-${i + 1}`,
        title: `Custom policy secret pattern #${i + 1}`,
        regex: new RegExp(patterns[i], "g"),
      });
    } catch (_e) {
      // Invalid regex skipped safely rather than crashing the audit
    }
  }
  return out;
}

function scanTextForSecrets(text, rules) {
  if (!text) return [];
  const hits = [];
  for (const rule of rules) {
    rule.regex.lastIndex = 0;
    let m;
    let perRule = 0;
    while ((m = rule.regex.exec(text)) !== null && perRule < 5) {
      hits.push({
        ruleId: rule.id,
        title: rule.title,
        maskedSample: maskSecret(m[0]),
      });
      perRule++;
      if (m[0].length === 0) rule.regex.lastIndex++;
    }
  }
  return hits;
}

function extractDomain(email) {
  if (typeof email !== "string") return "";
  const at = email.lastIndexOf("@");
  if (at === -1) return "";
  return email.slice(at + 1).trim().toLowerCase().replace(/>$/, "");
}

function auditCommits(repoDir, commits, rawPolicy, options) {
  const opts = options || {};
  const policy = normalizePolicy(rawPolicy);
  const scanPatches = opts.scanPatches !== false;
  const maxPatchCommits = Math.min(commits.length, opts.maxPatchCommits || 100);
  const secretRules = [
    ...BUILTIN_SECRET_RULES.map((r) => ({ id: r.id, title: r.title, regex: new RegExp(r.regex.source, "g") })),
    ...compileCustomRules(policy.customSecretPatterns),
  ];

  const sigCounts = { G: 0, U: 0, X: 0, Y: 0, R: 0, B: 0, E: 0, N: 0 };
  const findings = [];

  for (let i = 0; i < commits.length; i++) {
    const c = commits[i];
    const code = Object.prototype.hasOwnProperty.call(sigCounts, c.sigStatus) ? c.sigStatus : "N";
    sigCounts[code]++;

    if (code === "B") {
      findings.push({
        ruleId: "ZG-SIG-BAD",
        severity: "error",
        hash: c.hash,
        shortHash: c.shortHash,
        authorEmail: c.authorEmail,
        subject: c.subject,
        message: `Commit ${c.shortHash} has a BAD cryptographic signature (%G?=B).`,
      });
    } else if (code === "R") {
      findings.push({
        ruleId: "ZG-SIG-REVOKED",
        severity: "error",
        hash: c.hash,
        shortHash: c.shortHash,
        authorEmail: c.authorEmail,
        subject: c.subject,
        message: `Commit ${c.shortHash} was signed with a REVOKED key (%G?=R).`,
      });
    } else if (code === "X" || code === "Y") {
      findings.push({
        ruleId: "ZG-SIG-EXPIRED",
        severity: "warning",
        hash: c.hash,
        shortHash: c.shortHash,
        authorEmail: c.authorEmail,
        subject: c.subject,
        message: `Commit ${c.shortHash} signature/key is expired (%G?=${code}).`,
      });
    } else if (code === "N" && policy.requireSignedCommits) {
      findings.push({
        ruleId: "ZG-SIG-MISSING",
        severity: "error",
        hash: c.hash,
        shortHash: c.shortHash,
        authorEmail: c.authorEmail,
        subject: c.subject,
        message: `Commit ${c.shortHash} is unsigned (%G?=N).`,
      });
    } else if ((code === "U" || code === "E") && policy.requireSignedCommits) {
      findings.push({
        ruleId: "ZG-SIG-UNVERIFIED",
        severity: "warning",
        hash: c.hash,
        shortHash: c.shortHash,
        authorEmail: c.authorEmail,
        subject: c.subject,
        message: `Commit ${c.shortHash} signature could not be fully trusted (%G?=${code}: ${SIG_LABELS[code]}).`,
      });
    }

    if (policy.allowedAuthorDomains.length > 0) {
      const dom = extractDomain(c.authorEmail);
      const ok = policy.allowedAuthorDomains.some((d) => dom === d || dom.endsWith(`.${d}`));
      if (!ok) {
        findings.push({
          ruleId: "ZG-AUTHOR-DOMAIN",
          severity: "warning",
          hash: c.hash,
          shortHash: c.shortHash,
          authorEmail: c.authorEmail,
          subject: c.subject,
          message: `Author domain '${dom || "missing"}' on ${c.shortHash} is outside allowlist.`,
        });
      }
    }

    if (policy.blockOnSecretMarkers) {
      // Subject secret check runs on every commit when enabled
      const subjHits = scanTextForSecrets(c.subject, secretRules);
      for (const h of subjHits) {
        findings.push({
          ruleId: h.ruleId,
          severity: "error",
          hash: c.hash,
          shortHash: c.shortHash,
          authorEmail: c.authorEmail,
          subject: c.subject,
          message: `${h.title} marker detected in commit subject of ${c.shortHash} (${h.maskedSample}).`,
        });
      }

      // Patch secret scan on added lines only (`+`) for bounded window
      if (scanPatches && repoDir && i < maxPatchCommits) {
        let patch = "";
        try {
          const safeHash = validateHash(c.hash);
          patch = runGit(
            repoDir,
            ["show", "--patch", "--format=", "--unified=0", "--end-of-options", safeHash],
            { maxBuffer: 512 * 1024 }
          );
        } catch (_e) {
          patch = "";
        }
        if (patch) {
          const addedLines = patch
            .split(/\r?\n/)
            .filter((l) => l.startsWith("+") && !l.startsWith("+++"))
            .join("\n");
          const patchHits = scanTextForSecrets(addedLines, secretRules);
          for (const h of patchHits) {
            findings.push({
              ruleId: h.ruleId,
              severity: "error",
              hash: c.hash,
              shortHash: c.shortHash,
              authorEmail: c.authorEmail,
              subject: c.subject,
              message: `${h.title} marker detected in added lines of ${c.shortHash} (${h.maskedSample}).`,
            });
          }
        }
      }
    }
  }

  const total = commits.length;
  const verifiedValid = sigCounts.G;
  const cryptoPresent = sigCounts.G + sigCounts.U + sigCounts.X + sigCounts.Y + sigCounts.E;
  const signedPct = total > 0 ? Math.round((verifiedValid / total) * 1000) / 10 : 100;
  const errorCount = findings.filter((f) => f.severity === "error").length;
  const warningCount = findings.filter((f) => f.severity === "warning").length;

  let score = 100;
  if (total > 0) {
    score -= Math.min(50, Math.round(((total - verifiedValid) / total) * 40));
  }
  score -= Math.min(40, errorCount * 20);
  score -= Math.min(20, warningCount * 2);
  score = Math.max(0, score);

  return {
    generatedAt: new Date().toISOString(),
    policy,
    totalCommits: total,
    sigCounts,
    sigLabels: SIG_LABELS,
    verifiedValid,
    cryptoPresent,
    signedPct,
    errorCount,
    warningCount,
    noteCount: findings.filter((f) => f.severity === "note").length,
    score,
    findings,
  };
}

function toSarif(audit, repoName) {
  const ruleDefs = new Map();
  for (const f of audit.findings) {
    if (!ruleDefs.has(f.ruleId)) {
      ruleDefs.set(f.ruleId, {
        id: f.ruleId,
        shortDescription: { text: f.ruleId },
        defaultConfiguration: { level: f.severity },
      });
    }
  }
  return {
    $schema: "https://json.schemastore.org/sarif-2.1.0.json",
    version: "2.1.0",
    runs: [
      {
        tool: {
          driver: {
            name: "ZeroGraph",
            informationUri: "https://liebreichsoftware.com/",
            version: "1.0.0",
            rules: Array.from(ruleDefs.values()),
          },
        },
        results: audit.findings.map((f) => ({
          ruleId: f.ruleId,
          level: f.severity,
          message: { text: f.message },
          locations: [
            {
              physicalLocation: {
                artifactLocation: {
                  uri: `${repoName || "repo"}/.git/commits/${f.hash}`,
                },
              },
            },
          ],
          partialFingerprints: {
            commitHash: f.hash,
          },
        })),
      },
    ],
  };
}

function toMarkdown(audit, repoName) {
  const lines = [
    `# ZeroGraph Commit-Signing & Integrity Audit — ${repoName || "Repository"}`,
    "",
    `- **Generated:** ${audit.generatedAt}`,
    `- **Commits Scanned:** ${audit.totalCommits}`,
    `- **Cryptographically Verified (%G?=G):** ${audit.verifiedValid}/${audit.totalCommits} (${audit.signedPct}%)`,
    `- **Signature Breakdown:** G=${audit.sigCounts.G}, U=${audit.sigCounts.U}, E=${audit.sigCounts.E}, X=${audit.sigCounts.X}, Y=${audit.sigCounts.Y}, R=${audit.sigCounts.R}, B=${audit.sigCounts.B}, N=${audit.sigCounts.N}`,
    `- **Compliance Score:** ${audit.score}/100`,
    `- **Findings:** ${audit.errorCount} error(s), ${audit.warningCount} warning(s), ${audit.noteCount} note(s)`,
    "",
    "> Verification relies strictly on Git `%G?` cryptographic verification output — free-text commit bodies are never trusted as signature proof.",
    "",
  ];
  if (audit.findings.length === 0) {
    lines.push("No findings detected.");
  } else {
    lines.push("| Severity | Rule | Commit | Message |");
    lines.push("|---|---|---|---|");
    for (const f of audit.findings.slice(0, 200)) {
      const safeMsg = f.message.replace(/\|/g, "\\|").replace(/[\r\n]+/g, " ");
      lines.push(`| ${f.severity} | \`${f.ruleId}\` | \`${f.shortHash}\` | ${safeMsg} |`);
    }
  }
  return lines.join("\n") + "\n";
}

function toHtml(audit, repoName) {
  const rows = audit.findings
    .slice(0, 200)
    .map(
      (f) =>
        `<tr><td>${escapeHtml(f.severity)}</td><td><code>${escapeHtml(f.ruleId)}</code></td><td><code>${escapeHtml(f.shortHash)}</code></td><td>${escapeHtml(f.message)}</td></tr>`
    )
    .join("");
  return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>ZeroGraph Audit — ${escapeHtml(repoName || "Repository")}</title>
<style>
body{font-family:system-ui,-apple-system,sans-serif;background:#0f172a;color:#e2e8f0;padding:32px;line-height:1.5}
h1{margin-top:0;color:#f8fafc}
.kpis{display:flex;gap:16px;flex-wrap:wrap;margin:20px 0}
.kpi{background:#1e293b;border:1px solid #334155;border-radius:10px;padding:14px 18px;min-width:140px}
.kpi strong{display:block;font-size:24px;color:#10b981}
table{width:100%;border-collapse:collapse;background:#1e293b;border-radius:8px;overflow:hidden}
th,td{padding:10px 12px;border-bottom:1px solid #334155;text-align:left;font-size:13px}
th{background:#0b1120;color:#94a3b8}
code{color:#38bdf8}
</style>
</head>
<body>
<h1>ZeroGraph Commit-Signing Audit — ${escapeHtml(repoName || "Repository")}</h1>
<p>Generated ${escapeHtml(audit.generatedAt)} · Verified strictly via Git <code>%G?</code> (commit body text never trusted).</p>
<div class="kpis">
  <div class="kpi"><strong>${audit.score}/100</strong>Compliance Score</div>
  <div class="kpi"><strong>${audit.signedPct}%</strong>Verified (%G?=G)</div>
  <div class="kpi"><strong>${audit.totalCommits}</strong>Commits Scanned</div>
  <div class="kpi"><strong>${audit.errorCount}</strong>Errors</div>
  <div class="kpi"><strong>${audit.warningCount}</strong>Warnings</div>
</div>
<table>
<thead><tr><th>Severity</th><th>Rule</th><th>Commit</th><th>Detail</th></tr></thead>
<tbody>${rows || '<tr><td colspan="4">No findings detected.</td></tr>'}</tbody>
</table>
</body>
</html>
`;
}

module.exports = {
  SIG_LABELS,
  maskSecret,
  escapeHtml,
  scanTextForSecrets,
  auditCommits,
  toSarif,
  toMarkdown,
  toHtml,
};
