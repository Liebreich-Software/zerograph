"use strict";

/**
 * ZeroGraph Webview HTML/SVG Renderer.
 * - Strict per-render cryptographic nonce CSP: default-src 'none'; style-src 'nonce-...'; script-src 'nonce-...';
 * - 100% escaped HTML/attributes via escHtml / escAttr (zero XSS)
 * - ZERO inline event handlers (`onclick=`, `onchange=`, etc.) and ZERO inline `style=` attributes
 * - All interactivity wired via `data-*` attributes + addEventListener inside the nonce-protected script
 */
const crypto = require("crypto");
const { escapeHtml } = require("../core/auditEngine");
const { LANE_PALETTE } = require("../core/gitEngine");

const SAFE_HEX_RE = /^#[0-9a-fA-F]{6}$/;
const ROW_H = 34;
const LANE_W = 16;
const PAD_X = 12;

function safeColor(hex) {
  return SAFE_HEX_RE.test(hex) ? hex : LANE_PALETTE[0];
}

function formatRelTime(unixSec) {
  if (!unixSec) return "—";
  const d = new Date(unixSec * 1000);
  const yyyy = d.getUTCFullYear();
  const mm = String(d.getUTCMonth() + 1).padStart(2, "0");
  const dd = String(d.getUTCDate()).padStart(2, "0");
  const hh = String(d.getUTCHours()).padStart(2, "0");
  const mi = String(d.getUTCMinutes()).padStart(2, "0");
  return `${yyyy}-${mm}-${dd} ${hh}:${mi}`;
}

function sigBadgeHtml(status) {
  const map = {
    G: ["sig-g", "SIGNED"],
    U: ["sig-u", "UNTRUSTED"],
    E: ["sig-u", "NO KEY"],
    X: ["sig-w", "EXPIRED"],
    Y: ["sig-w", "KEY EXP"],
    R: ["sig-b", "REVOKED"],
    B: ["sig-b", "BAD SIG"],
    N: ["sig-n", "UNSIGNED"],
  };
  const [cls, label] = map[status] || map.N;
  return `<span class="badge ${cls}">${escapeHtml(label)}</span>`;
}

function renderRowSvg(rowObj, graphWidth) {
  const yMid = ROW_H / 2;
  const cx = PAD_X + rowObj.col * LANE_W;
  const parts = [];

  for (const e of rowObj.incomingEdges) {
    const x1 = PAD_X + e.fromCol * LANE_W;
    const x2 = PAD_X + e.toCol * LANE_W;
    const col = safeColor(e.color);
    if (x1 === x2) {
      parts.push(`<line x1="${x1}" y1="0" x2="${x2}" y2="${yMid}" stroke="${col}" stroke-width="2"/>`);
    } else {
      parts.push(
        `<path d="M ${x1} 0 C ${x1} ${yMid * 0.6}, ${x2} ${yMid * 0.4}, ${x2} ${yMid}" fill="none" stroke="${col}" stroke-width="2"/>`
      );
    }
  }

  for (const e of rowObj.nextEdges) {
    const x1 = PAD_X + e.fromCol * LANE_W;
    const x2 = PAD_X + e.toCol * LANE_W;
    const col = safeColor(e.color);
    if (x1 === x2) {
      parts.push(`<line x1="${x1}" y1="${yMid}" x2="${x2}" y2="${ROW_H}" stroke="${col}" stroke-width="2"/>`);
    } else {
      parts.push(
        `<path d="M ${x1} ${yMid} C ${x1} ${yMid + yMid * 0.4}, ${x2} ${yMid + yMid * 0.6}, ${x2} ${ROW_H}" fill="none" stroke="${col}" stroke-width="2"/>`
      );
    }
  }

  const nodeColor = safeColor(rowObj.color);
  if (rowObj.isMerge) {
    parts.push(`<circle cx="${cx}" cy="${yMid}" r="5" fill="#0f172a" stroke="${nodeColor}" stroke-width="2.5"/>`);
  } else {
    parts.push(`<circle cx="${cx}" cy="${yMid}" r="4.5" fill="${nodeColor}" stroke="#0f172a" stroke-width="1.5"/>`);
  }

  return `<svg class="dag-cell" width="${graphWidth}" height="${ROW_H}" viewBox="0 0 ${graphWidth} ${ROW_H}" aria-hidden="true">${parts.join("")}</svg>`;
}

function renderDecorations(decs) {
  if (!Array.isArray(decs) || decs.length === 0) return "";
  return decs
    .slice(0, 6)
    .map((d) => {
      let cls = "ref-branch";
      if (d.kind === "head-branch" || d.kind === "head") cls = "ref-head";
      else if (d.kind === "tag") cls = "ref-tag";
      else if (d.kind === "remote") cls = "ref-remote";
      return `<span class="ref-pill ${cls}">${escapeHtml(d.label)}</span>`;
    })
    .join("");
}

function buildPanelHtml(state, options) {
  const opts = options || {};
  const nonce = opts.nonce || crypto.randomBytes(16).toString("base64");
  const cspSource = opts.cspSource || "'self'";
  const tab = state.activeTab || "graph";
  const ent = state.entitlements || { tier: "free" };
  const rows = Array.isArray(state.rows) ? state.rows : [];
  const maxLanes = Math.max(1, Math.min(24, Number(state.maxLanes) || 1));
  const graphWidth = PAD_X * 2 + (maxLanes - 1) * LANE_W + 8;
  const repoName = state.repoName || "No Repository";
  const currentBranch = state.currentBranch || "—";
  const detail = state.detail || null;
  const audit = state.audit || null;
  const compare = state.compare || null;
  const rebasePreview = state.rebasePreview || null;
  const fileHistory = state.fileHistory || null;
  const reflog = Array.isArray(state.reflog) ? state.reflog : [];
  const branches = Array.isArray(state.branches) ? state.branches : [];
  const tags = Array.isArray(state.tags) ? state.tags : [];
  const stashes = Array.isArray(state.stashes) ? state.stashes : [];
  const disableOps = Boolean(state.policy && state.policy.disableDestructiveOps);

  const errorBanner = state.error
    ? `<div class="banner banner-err" role="alert">${escapeHtml(state.error)}</div>`
    : "";
  const statusBanner = state.notice
    ? `<div class="banner banner-ok" role="status">${escapeHtml(state.notice)}</div>`
    : "";

  const graphRowsHtml = rows
    .slice(0, 500)
    .map((r) => {
      const c = r.commit;
      const selCls = detail && detail.commit && detail.commit.hash === c.hash ? " is-selected" : "";
      return `<tr class="commit-row${selCls}" data-action="select-commit" data-hash="${escapeHtml(c.hash)}" tabindex="0">
        <td class="col-graph">${renderRowSvg(r, graphWidth)}</td>
        <td class="col-subject">${renderDecorations(c.decorations)}<span class="subj-text">${escapeHtml(c.subject)}</span></td>
        <td class="col-sig">${sigBadgeHtml(c.sigStatus)}</td>
        <td class="col-author">${escapeHtml(c.authorName)}</td>
        <td class="col-date">${escapeHtml(formatRelTime(c.authorTime))}</td>
        <td class="col-hash"><code>${escapeHtml(c.shortHash)}</code></td>
      </tr>`;
    })
    .join("");

  const detailPanelHtml = detail
    ? `<section class="detail-drawer" aria-label="Commit detail">
        <div class="detail-head">
          <div>
            <h3>${escapeHtml(detail.commit.subject)}</h3>
            <p class="muted"><code>${escapeHtml(detail.commit.hash)}</code> · ${escapeHtml(detail.commit.authorName)} &lt;${escapeHtml(detail.commit.authorEmail)}&gt; · ${escapeHtml(formatRelTime(detail.commit.authorTime))}</p>
            <p class="muted">${sigBadgeHtml(detail.commit.sigStatus)} ${detail.commit.sigSigner ? `Signer: <strong>${escapeHtml(detail.commit.sigSigner)}</strong> (${escapeHtml(detail.commit.sigKey)})` : "Cryptographic status read strictly from Git %G?"} ${detail.dcoSignedOff ? '· <span class="badge sig-u">DCO Trailer (non-crypto)</span>' : ""}</p>
          </div>
          <div class="btn-row">
            <button type="button" class="btn" data-action="checkout-ref" data-ref="${escapeHtml(detail.commit.hash)}" ${disableOps ? "disabled" : ""}>Checkout</button>
            <button type="button" class="btn" data-action="cherry-pick" data-hash="${escapeHtml(detail.commit.hash)}" ${disableOps ? "disabled" : ""}>Cherry-pick</button>
            <button type="button" class="btn" data-action="revert-commit" data-hash="${escapeHtml(detail.commit.hash)}" ${disableOps ? "disabled" : ""}>Revert</button>
            <button type="button" class="btn btn-accent" data-action="tag-commit" data-hash="${escapeHtml(detail.commit.hash)}" ${disableOps ? "disabled" : ""}>Tag</button>
          </div>
        </div>
        ${detail.body ? `<pre class="commit-body">${escapeHtml(detail.body)}</pre>` : ""}
        <pre class="diff-box">${escapeHtml(detail.diff || "(No patch output)")}</pre>
      </section>`
    : `<section class="detail-drawer detail-empty"><p class="muted">Select a commit row to inspect full patch diff, %G? signature proof, and safe non-forced actions.</p></section>`;

  const branchesSidebar = `<aside class="sidebar">
    <div class="side-block">
      <div class="side-title">Branches (${branches.length})</div>
      ${branches.slice(0, 40).map((b) => `<button type="button" class="side-item${b.isCurrent ? " is-active" : ""}" data-action="checkout-ref" data-ref="${escapeHtml(b.name)}" ${disableOps || b.isCurrent ? "disabled" : ""}>${escapeHtml(b.name)} <span class="side-hash">${escapeHtml(b.shortHash)}</span></button>`).join("") || '<div class="muted small">None</div>'}
    </div>
    <div class="side-block">
      <div class="side-title">Tags (${tags.length})</div>
      ${tags.slice(0, 25).map((t) => `<div class="side-item static">${escapeHtml(t.name)} <span class="side-hash">${escapeHtml(t.shortHash)}</span></div>`).join("") || '<div class="muted small">None</div>'}
    </div>
    <div class="side-block">
      <div class="side-title">Stashes (${stashes.length})</div>
      <div class="btn-row side-actions"><button type="button" class="btn btn-sm" data-action="stash-push" ${disableOps ? "disabled" : ""}>+ Stash</button></div>
      ${stashes.slice(0, 15).map((s) => `<div class="side-item stash-row"><span>${escapeHtml(s.ref)}: ${escapeHtml(s.subject)}</span><button type="button" class="btn btn-sm" data-action="stash-pop" data-ref="${escapeHtml(s.ref)}" ${disableOps ? "disabled" : ""}>Pop</button></div>`).join("") || '<div class="muted small">No stashes</div>'}
    </div>
  </aside>`;

  const graphView = `<div class="workspace-grid">
    ${branchesSidebar}
    <div class="main-col">
      <div class="toolbar">
        <input id="search-input" class="input" type="text" placeholder="Filter commits (subject or author)..." value="${escapeHtml(state.searchQuery || "")}">
        <button type="button" class="btn btn-accent" data-action="apply-search">Filter</button>
        <button type="button" class="btn" data-action="refresh">Refresh</button>
        <button type="button" class="btn" data-action="switch-repo">Switch Repo</button>
        <span class="pill-free">FREE · Private Repos Included · 0 Telemetry</span>
      </div>
      <div class="table-wrap">
        <table class="graph-table">
          <thead><tr><th>Graph</th><th>Commit / Refs</th><th>Signature (%G?)</th><th>Author</th><th>UTC Date</th><th>Hash</th></tr></thead>
          <tbody>${graphRowsHtml || '<tr><td colspan="6" class="muted empty-cell">No commits found in this repository.</td></tr>'}</tbody>
        </table>
      </div>
      ${detailPanelHtml}
    </div>
  </div>`;

  const auditView = audit
    ? `<div class="panel-pad">
        <div class="toolbar">
          <button type="button" class="btn btn-accent" data-action="run-audit">Re-Run Audit</button>
          <button type="button" class="btn" data-action="export-report" data-format="md" ${ent.evidenceExport ? "" : "disabled"}>Export Markdown [Team]</button>
          <button type="button" class="btn" data-action="export-report" data-format="html" ${ent.evidenceExport ? "" : "disabled"}>Export HTML [Team]</button>
          <button type="button" class="btn" data-action="export-report" data-format="json" ${ent.evidenceExport ? "" : "disabled"}>Export JSON [Team]</button>
          <button type="button" class="btn" data-action="export-report" data-format="sarif" ${ent.sarifExport ? "" : "disabled"}>Export SARIF 2.1.0 [Org]</button>
        </div>
        <div class="kpi-grid">
          <div class="kpi"><span class="kpi-val">${audit.score}/100</span><span class="kpi-lbl">Compliance Score</span></div>
          <div class="kpi"><span class="kpi-val">${audit.signedPct}%</span><span class="kpi-lbl">Verified (%G?=G)</span></div>
          <div class="kpi"><span class="kpi-val">${audit.totalCommits}</span><span class="kpi-lbl">Commits Audited</span></div>
          <div class="kpi"><span class="kpi-val kpi-err">${audit.errorCount}</span><span class="kpi-lbl">Errors (Bad/Revoked/Secrets)</span></div>
          <div class="kpi"><span class="kpi-val kpi-warn">${audit.warningCount}</span><span class="kpi-lbl">Warnings</span></div>
        </div>
        <p class="muted">NIS2 / SOC2 / ISO 27001 / EU CRA evidence check. Signatures come exclusively from Git <code>%G?</code>/<code>%GS</code>/<code>%GK</code>/<code>%GF</code>; free-text commit body strings are never trusted.</p>
        <div class="table-wrap">
          <table class="graph-table">
            <thead><tr><th>Severity</th><th>Rule</th><th>Commit</th><th>Finding</th></tr></thead>
            <tbody>${audit.findings.slice(0, 200).map((f) => `<tr><td><span class="badge ${f.severity === "error" ? "sig-b" : f.severity === "warning" ? "sig-w" : "sig-u"}">${escapeHtml(f.severity.toUpperCase())}</span></td><td><code>${escapeHtml(f.ruleId)}</code></td><td><code>${escapeHtml(f.shortHash)}</code></td><td>${escapeHtml(f.message)}</td></tr>`).join("") || '<tr><td colspan="4" class="empty-cell ok-text">No compliance or secret-marker findings detected.</td></tr>'}</tbody>
          </table>
        </div>
      </div>`
    : `<div class="panel-pad"><div class="card"><h3>Cryptographic Commit-Signing &amp; Secret-Marker Audit</h3><p class="muted">Verifies every commit using Git <code>%G?</code> (never commit body text), checks author-domain allowlist, and scans added patch lines for leaked API keys or private keys (masked in output).</p>${ent.signatureAudit ? '<button type="button" class="btn btn-accent" data-action="run-audit">Run Signed-Commit Audit</button>' : '<p class="muted">Requires <strong>Team (€49 one-time, ≤15 seats)</strong> or <strong>Org Unlimited (€149 one-time)</strong> offline EdDSA license. Core Graph, Blame, History &amp; Private Repos stay 100% Free Forever.</p><button type="button" class="btn btn-accent" data-action="tab" data-tab="license">Activate Offline License</button>'}</div></div>`;

  const compareView = `<div class="panel-pad">
    <div class="toolbar">
      <button type="button" class="btn btn-accent" data-action="compare-branches" ${ent.branchCompareMatrix ? "" : "disabled"}>Compare Two Refs [Pro]</button>
      <button type="button" class="btn" data-action="preview-rebase" ${ent.rebasePreview ? "" : "disabled"}>Preview Rebase (Read-Only) [Pro]</button>
    </div>
    ${!ent.branchCompareMatrix ? '<div class="card"><h3>Branch Compare Matrix &amp; Rebase Preview</h3><p class="muted">Requires <strong>Dev Pro (€19 one-time)</strong> or higher offline EdDSA license. Core Graph, Blame, History &amp; Private Repos stay 100% Free Forever.</p><button type="button" class="btn btn-accent" data-action="tab" data-tab="license">Activate Offline License</button></div>' : ""}
    ${compare ? `<div class="card"><h3>Compare <code>${escapeHtml(compare.baseRef)}</code> … <code>${escapeHtml(compare.headRef)}</code></h3><p><strong>${compare.ahead}</strong> ahead · <strong>${compare.behind}</strong> behind · <strong>${compare.signedCount}/${compare.commits.length}</strong> verified signed (%G?=G)</p><pre class="diff-box">${escapeHtml(compare.stat || "(No file changes)")}</pre></div>` : ""}
    ${rebasePreview ? `<div class="card"><h3>Read-Only Rebase Preview onto <code>${escapeHtml(rebasePreview.ontoRef)}</code> (${rebasePreview.commits.length} commits)</h3><pre class="diff-box">${escapeHtml(rebasePreview.todoPreview || "(Already up to date)")}</pre></div>` : ""}
  </div>`;

  const historyView = fileHistory
    ? `<div class="panel-pad"><h3>File History: <code>${escapeHtml(fileHistory.filePath)}</code></h3>
      <div class="table-wrap"><table class="graph-table"><thead><tr><th>Hash</th><th>Signature</th><th>Subject</th><th>Author</th><th>UTC Date</th></tr></thead>
      <tbody>${fileHistory.commits.map((c) => `<tr class="commit-row" data-action="select-commit" data-hash="${escapeHtml(c.hash)}"><td><code>${escapeHtml(c.shortHash)}</code></td><td>${sigBadgeHtml(c.sigStatus)}</td><td>${escapeHtml(c.subject)}</td><td>${escapeHtml(c.authorName)}</td><td>${escapeHtml(formatRelTime(c.authorTime))}</td></tr>`).join("")}</tbody></table></div></div>`
    : `<div class="panel-pad"><div class="card"><h3>Side-by-Side File History (FREE)</h3><p class="muted">Open any file in the editor and run <strong>ZeroGraph: Show Active File History</strong> to trace every commit with <code>--follow</code>.</p><button type="button" class="btn btn-accent" data-action="open-file-history">Load Active File History</button></div></div>`;

  const reflogView = `<div class="panel-pad">
    <div class="toolbar"><button type="button" class="btn btn-accent" data-action="load-reflog" ${ent.reflogExplorer ? "" : "disabled"}>Refresh Reflog [Pro]</button></div>
    ${ent.reflogExplorer ? `<div class="table-wrap"><table class="graph-table"><thead><tr><th>Selector</th><th>Hash</th><th>UTC Date</th><th>Action</th></tr></thead><tbody>${reflog.map((e) => `<tr><td><code>${escapeHtml(e.selector)}</code></td><td><code>${escapeHtml(e.shortHash)}</code></td><td>${escapeHtml(formatRelTime(e.timestamp))}</td><td>${escapeHtml(e.action)}</td></tr>`).join("") || '<tr><td colspan="4" class="muted empty-cell">Click Refresh Reflog to load local recovery history.</td></tr>'}</tbody></table></div>` : '<div class="card"><p class="muted">Reflog Recovery Explorer requires <strong>Dev Pro (€19 one-time)</strong> or higher offline EdDSA license.</p></div>'}
  </div>`;

  const licenseView = `<div class="panel-pad">
    <div class="card">
      <h3>Active License Tier: <span class="badge sig-g">${escapeHtml(ent.tier.toUpperCase())}</span></h3>
      <p class="muted">100% offline Ed25519 JWT verification (pinned JWKS <code>lb-ed25519-50b16adf70182856</code>). Zero account login, zero phone-home, zero per-seat SaaS subscription.</p>
      <div class="tier-grid">
        <div class="tier"><strong>Free Forever</strong><span>€0</span><small>Public &amp; private repo DAG graph, blame, file history, tags, stashes, safe ops</small></div>
        <div class="tier"><strong>Dev Pro</strong><span>€19 once</span><small>Branch compare matrix, reflog explorer, visual rebase preview</small></div>
        <div class="tier"><strong>Team (≤15 seats)</strong><span>€49 once</span><small>%G? signature &amp; author-domain audit, secret scan, MD/HTML/JSON evidence</small></div>
        <div class="tier"><strong>Org Unlimited</strong><span>€149 once</span><small>Unlimited air-gap seats, SARIF 2.1.0 CI gate, managed policy JSON</small></div>
      </div>
      <div class="btn-row">
        <button type="button" class="btn btn-accent" data-action="activate-license">Paste Offline EdDSA License Key…</button>
        <button type="button" class="btn" data-action="clear-license">Reset to Free</button>
      </div>
    </div>
  </div>`;

  const bodyMap = {
    graph: graphView,
    audit: auditView,
    history: historyView,
    compare: compareView,
    reflog: reflogView,
    license: licenseView,
  };

  return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; img-src ${escapeHtml(cspSource)} data:; style-src 'nonce-${escapeHtml(nonce)}'; script-src 'nonce-${escapeHtml(nonce)}';">
<title>ZeroGraph — ${escapeHtml(repoName)}</title>
<style nonce="${escapeHtml(nonce)}">
:root{--bg:var(--vscode-editor-background,#0f172a);--bg2:#111c33;--panel:#162036;--border:#26344d;--fg:var(--vscode-editor-foreground,#e2e8f0);--muted:#94a3b8;--accent:#10b981;--sky:#38bdf8;--warn:#f59e0b;--err:#f43f5e}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--fg);font:13px/1.45 -apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif}
.topbar{display:flex;align-items:center;justify-content:space-between;padding:10px 16px;background:#0b1120;border-bottom:1px solid var(--border);gap:12px;flex-wrap:wrap}
.brand{display:flex;align-items:center;gap:10px;font-weight:700;font-size:14px;color:#f8fafc}
.brand-mark{display:inline-flex;align-items:center;justify-content:center;width:26px;height:26px;border-radius:7px;background:#10b981;color:#052e16;font-weight:900;font-size:12px}
.repo-meta{color:var(--muted);font-weight:500;font-size:12px}
.tabs{display:flex;gap:4px;flex-wrap:wrap}
.tab{background:transparent;color:var(--muted);border:1px solid transparent;border-radius:6px;padding:5px 10px;cursor:pointer;font-size:12px;font-weight:600}
.tab:hover{color:#f8fafc;background:#1e293b}
.tab.is-active{color:#10b981;background:#052e16;border-color:#065f46}
.banner{padding:8px 16px;font-size:12px;border-bottom:1px solid var(--border)}
.banner-err{background:#4c0519;color:#fecdd3}
.banner-ok{background:#052e16;color:#bbf7d0}
.workspace-grid{display:grid;grid-template-columns:220px minmax(0,1fr);min-height:calc(100vh - 50px)}
.sidebar{background:var(--bg2);border-right:1px solid var(--border);padding:10px;overflow-y:auto}
.side-block{margin-bottom:14px}
.side-title{font-size:11px;text-transform:uppercase;letter-spacing:.06em;color:var(--muted);font-weight:700;margin:4px 0 6px}
.side-item{width:100%;display:flex;justify-content:space-between;align-items:center;gap:6px;text-align:left;background:transparent;border:1px solid transparent;color:var(--fg);padding:4px 7px;border-radius:5px;cursor:pointer;font-size:12px;margin-bottom:2px}
.side-item:hover:not(:disabled){background:#1e293b}
.side-item.is-active{background:#064e3b;color:#a7f3d0;font-weight:700}
.side-item.static{cursor:default}
.side-item.stash-row{font-size:11px;padding:3px 4px}
.side-hash{color:var(--muted);font-family:ui-monospace,SFMono-Regular,monospace;font-size:11px}
.side-actions{margin-bottom:6px}
.main-col{display:flex;flex-direction:column;min-width:0}
.toolbar{display:flex;align-items:center;gap:8px;padding:10px 14px;background:var(--panel);border-bottom:1px solid var(--border);flex-wrap:wrap}
.input{flex:1;min-width:180px;background:#0b1120;border:1px solid var(--border);border-radius:6px;color:var(--fg);padding:6px 10px;font-size:12px}
.btn{background:#1e293b;color:#e2e8f0;border:1px solid #334155;border-radius:6px;padding:5px 10px;font-size:12px;font-weight:600;cursor:pointer}
.btn:hover:not(:disabled){background:#334155}
.btn:disabled{opacity:.45;cursor:not-allowed}
.btn-accent{background:#10b981;color:#052e16;border-color:#059669}
.btn-accent:hover:not(:disabled){background:#34d399}
.btn-sm{padding:2px 6px;font-size:11px}
.btn-row{display:flex;gap:6px;flex-wrap:wrap;align-items:center}
.pill-free{font-size:11px;font-weight:700;color:#6ee7b7;background:#052e16;border:1px solid #065f46;padding:3px 8px;border-radius:999px;white-space:nowrap}
.table-wrap{overflow:auto;max-height:54vh;border-bottom:1px solid var(--border)}
.graph-table{width:100%;border-collapse:collapse}
.graph-table th{position:sticky;top:0;background:#0b1120;color:var(--muted);font-size:11px;text-transform:uppercase;letter-spacing:.04em;text-align:left;padding:7px 10px;border-bottom:1px solid var(--border);z-index:1}
.graph-table td{padding:0 10px;height:${ROW_H}px;border-bottom:1px solid #1b273d;vertical-align:middle;white-space:nowrap}
.col-graph{padding:0 4px!important;width:1%}
.col-subject{max-width:440px;overflow:hidden;text-overflow:ellipsis}
.dag-cell{display:block}
.commit-row{cursor:pointer}
.commit-row:hover{background:#1e293b}
.commit-row.is-selected{background:#0b3b2e}
.ref-pill{display:inline-block;padding:1px 6px;border-radius:4px;font-size:10px;font-weight:700;margin-right:5px;font-family:ui-monospace,monospace}
.ref-head{background:#10b981;color:#052e16}
.ref-branch{background:#1d4ed8;color:#dbeafe}
.ref-remote{background:#334155;color:#cbd5e1}
.ref-tag{background:#78350f;color:#fde68a}
.badge{display:inline-block;padding:2px 6px;border-radius:4px;font-size:10px;font-weight:700;letter-spacing:.03em}
.sig-g{background:#064e3b;color:#6ee7b7}
.sig-u{background:#1e3a5f;color:#7dd3fc}
.sig-w{background:#78350f;color:#fcd34d}
.sig-b{background:#7f1d1d;color:#fecaca}
.sig-n{background:#1e293b;color:#94a3b8}
code{font-family:ui-monospace,SFMono-Regular,Menlo,monospace;color:#7dd3fc;font-size:12px}
.detail-drawer{padding:14px 16px;background:var(--bg2);flex:1;overflow:auto}
.detail-head{display:flex;justify-content:space-between;align-items:flex-start;gap:12px;flex-wrap:wrap;margin-bottom:10px}
.detail-head h3{margin:0 0 4px;font-size:15px;color:#f8fafc}
.muted{color:var(--muted);margin:2px 0}
.small{font-size:11px}
.commit-body,.diff-box{background:#0b1120;border:1px solid var(--border);border-radius:8px;padding:10px 12px;font-family:ui-monospace,SFMono-Regular,monospace;font-size:12px;overflow:auto;max-height:240px;white-space:pre;color:#cbd5e1}
.panel-pad{padding:16px}
.card{background:var(--panel);border:1px solid var(--border);border-radius:10px;padding:16px 18px}
.card h3{margin-top:0;color:#f8fafc}
.kpi-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(140px,1fr));gap:12px;margin:14px 0}
.kpi{background:var(--panel);border:1px solid var(--border);border-radius:10px;padding:12px 14px}
.kpi-val{display:block;font-size:22px;font-weight:800;color:#10b981}
.kpi-err{color:#fb7185}
.kpi-warn{color:#fbbf24}
.kpi-lbl{font-size:11px;color:var(--muted)}
.tier-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(170px,1fr));gap:10px;margin:14px 0}
.tier{background:#0b1120;border:1px solid var(--border);border-radius:8px;padding:12px;display:flex;flex-direction:column;gap:4px}
.tier span{font-size:18px;font-weight:800;color:#38bdf8}
.tier small{color:var(--muted);font-size:11px}
.empty-cell{padding:20px!important;text-align:center}
.ok-text{color:#6ee7b7}
@media(max-width:760px){.workspace-grid{grid-template-columns:1fr}.sidebar{display:none}}
</style>
</head>
<body>
<header class="topbar">
  <div class="brand">
    <span class="brand-mark">&lt;/&gt;</span>
    <span>ZeroGraph</span>
    <span class="repo-meta">${escapeHtml(repoName)} · ${escapeHtml(currentBranch)}</span>
  </div>
  <nav class="tabs" aria-label="ZeroGraph views">
    <button type="button" class="tab${tab === "graph" ? " is-active" : ""}" data-action="tab" data-tab="graph">Graph</button>
    <button type="button" class="tab${tab === "audit" ? " is-active" : ""}" data-action="tab" data-tab="audit">Audit (%G?)</button>
    <button type="button" class="tab${tab === "history" ? " is-active" : ""}" data-action="tab" data-tab="history">File History</button>
    <button type="button" class="tab${tab === "compare" ? " is-active" : ""}" data-action="tab" data-tab="compare">Compare</button>
    <button type="button" class="tab${tab === "reflog" ? " is-active" : ""}" data-action="tab" data-tab="reflog">Reflog</button>
    <button type="button" class="tab${tab === "license" ? " is-active" : ""}" data-action="tab" data-tab="license">License</button>
  </nav>
</header>
${errorBanner}
${statusBanner}
<main>${bodyMap[tab] || graphView}</main>
<script nonce="${escapeHtml(nonce)}">
(function(){
  const vscode = typeof acquireVsCodeApi === "function" ? acquireVsCodeApi() : null;
  function post(msg){ if (vscode) vscode.postMessage(msg); }
  document.addEventListener("click", function(ev){
    const el = ev.target && ev.target.closest ? ev.target.closest("[data-action]") : null;
    if (!el || el.disabled) return;
    const action = el.getAttribute("data-action");
    if (action === "tab") post({ type: "tab", tab: el.getAttribute("data-tab") });
    else if (action === "select-commit") post({ type: "selectCommit", hash: el.getAttribute("data-hash") });
    else if (action === "apply-search") {
      const inp = document.getElementById("search-input");
      post({ type: "search", query: inp ? inp.value : "" });
    }
    else if (action === "refresh") post({ type: "refresh" });
    else if (action === "switch-repo") post({ type: "switchRepo" });
    else if (action === "checkout-ref") post({ type: "checkoutRef", ref: el.getAttribute("data-ref") });
    else if (action === "cherry-pick") post({ type: "cherryPick", hash: el.getAttribute("data-hash") });
    else if (action === "revert-commit") post({ type: "revertCommit", hash: el.getAttribute("data-hash") });
    else if (action === "tag-commit") post({ type: "tagCommit", hash: el.getAttribute("data-hash") });
    else if (action === "stash-push") post({ type: "stashPush" });
    else if (action === "stash-pop") post({ type: "stashPop", ref: el.getAttribute("data-ref") });
    else if (action === "run-audit") post({ type: "runAudit" });
    else if (action === "export-report") post({ type: "exportReport", format: el.getAttribute("data-format") });
    else if (action === "compare-branches") post({ type: "compareBranches" });
    else if (action === "preview-rebase") post({ type: "previewRebase" });
    else if (action === "open-file-history") post({ type: "openFileHistory" });
    else if (action === "load-reflog") post({ type: "loadReflog" });
    else if (action === "activate-license") post({ type: "activateLicense" });
    else if (action === "clear-license") post({ type: "clearLicense" });
  });
  document.addEventListener("keydown", function(ev){
    if (ev.key === "Enter" && ev.target && ev.target.id === "search-input") {
      post({ type: "search", query: ev.target.value || "" });
    }
  });
})();
</script>
</body>
</html>`;
}

module.exports = {
  buildPanelHtml,
  formatRelTime,
  sigBadgeHtml,
};
