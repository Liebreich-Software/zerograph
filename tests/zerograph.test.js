"use strict";

const { test } = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const crypto = require("node:crypto");
const Module = require("node:module");
const { execFileSync } = require("node:child_process");

const {
  validateHash,
  validateRef,
  validateNewRefName,
  validateStashRef,
  validateRelativePath,
  assertInsideWorkspace,
} = require("../vscode/src/core/gitSafe");
const {
  getRepoSnapshot,
  getCommitGraph,
  getCommitDetail,
  getFileHistory,
  getInlineBlame,
  getReflog,
  compareBranches,
  getRebasePreview,
  safeCheckout,
  safeCherryPick,
  safeRevert,
  safeCreateTag,
  safeStashPush,
  safeStashPop,
} = require("../vscode/src/core/gitEngine");
const { auditCommits, toSarif, toMarkdown, toHtml, maskSecret } = require("../vscode/src/core/auditEngine");
const {
  DEFAULT_ISSUER,
  DEFAULT_AUDIENCE,
  KEY_ID,
  verifyLicenseToken,
  resolveEntitlements,
} = require("../vscode/src/core/license");
const { buildPanelHtml } = require("../vscode/src/webview/panelHtml");

function git(repo, args, extraEnv) {
  return execFileSync("git", args, {
    cwd: repo,
    encoding: "utf8",
    shell: false,
    stdio: ["ignore", "pipe", "pipe"],
    env: Object.assign(
      {},
      process.env,
      {
        GIT_AUTHOR_NAME: "Alice Tester",
        GIT_AUTHOR_EMAIL: "alice@corp.eu",
        GIT_COMMITTER_NAME: "Alice Tester",
        GIT_COMMITTER_EMAIL: "alice@corp.eu",
      },
      extraEnv || {}
    ),
  });
}

function makeTempRepo(prefix) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
  git(dir, ["init", "-b", "main"]);
  git(dir, ["config", "user.name", "Alice Tester"]);
  git(dir, ["config", "user.email", "alice@corp.eu"]);
  fs.writeFileSync(path.join(dir, "app.js"), "line1\nline2\nline3\n", "utf8");
  git(dir, ["add", "app.js"]);
  git(dir, ["commit", "-m", "initial commit"]);
  git(dir, ["tag", "v1.0.0"]);
  return dir;
}

function signEdDsa(payload, privKey, headerExtra) {
  const header = Object.assign({ alg: "EdDSA", typ: "JWT", kid: KEY_ID }, headerExtra || {});
  const h = Buffer.from(JSON.stringify(header)).toString("base64url");
  const p = Buffer.from(JSON.stringify(payload)).toString("base64url");
  const sig = crypto.sign(null, Buffer.from(`${h}.${p}`, "utf8"), privKey).toString("base64url");
  return `${h}.${p}.${sig}`;
}

test("1. CWE-78 / CWE-88 adversarial ref/path/hash injection rejected", () => {
  const badRefs = [
    "--exec=id",
    "-n1",
    "main..HEAD",
    "HEAD@{0}",
    "main:file",
    "a//b",
    "foo.lock",
    "main;id",
    "$(id)",
    "bad branch",
    "ref\nnewline",
    "ref\x00nul",
  ];
  for (const r of badRefs) {
    assert.throws(() => validateRef(r), `should reject ref: ${r}`);
  }
  assert.equal(validateRef("feature/camt-053"), "feature/camt-053");
  assert.equal(validateRef("v1.2.0"), "v1.2.0");

  assert.throws(() => validateNewRefName("-bad"));
  assert.throws(() => validateNewRefName("bad:name"));
  assert.throws(() => validateNewRefName("a..b"));
  assert.equal(validateNewRefName("release/v2.0.0"), "release/v2.0.0");

  assert.throws(() => validateHash("HEAD;id"));
  assert.throws(() => validateHash("12345"));
  assert.equal(validateHash("abcdef1"), "abcdef1");

  assert.throws(() => validateStashRef("stash@{0};id"));
  assert.equal(validateStashRef("stash@{0}"), "stash@{0}");

  assert.throws(() => validateRelativePath("../secret"));
  assert.throws(() => validateRelativePath("/etc/passwd"));
  assert.throws(() => validateRelativePath("-dash.txt"));
  assert.equal(validateRelativePath("src/core/app.js"), "src/core/app.js");

  const repo = makeTempRepo("zg_ws_");
  const other = makeTempRepo("zg_other_");
  try {
    assert.doesNotThrow(() => assertInsideWorkspace(repo, [repo]));
    assert.throws(() => assertInsideWorkspace(other, [repo]));
  } finally {
    fs.rmSync(repo, { recursive: true, force: true });
    fs.rmSync(other, { recursive: true, force: true });
  }
});

test("2. Real git repo: merges, octopus, tags, stashes, blame, history, search, empty repo, safe ops", () => {
  const emptyRepo = fs.mkdtempSync(path.join(os.tmpdir(), "zg_empty_"));
  const repo = makeTempRepo("zg_full_");
  try {
    // Empty git init repo MUST NOT crash
    git(emptyRepo, ["init", "-b", "main"]);
    const emptySnap = getRepoSnapshot(emptyRepo, { maxCount: 50 });
    assert.equal(emptySnap.commits.length, 0);
    assert.equal(emptySnap.rows.length, 0);

    git(repo, ["checkout", "-b", "feat/a"]);
    fs.writeFileSync(path.join(repo, "a.txt"), "A\n", "utf8");
    git(repo, ["add", "a.txt"]);
    git(repo, ["commit", "-m", "feat a"]);

    git(repo, ["checkout", "main"]);
    git(repo, ["checkout", "-b", "feat/b"]);
    fs.writeFileSync(path.join(repo, "b.txt"), "B\n", "utf8");
    git(repo, ["add", "b.txt"]);
    git(repo, ["commit", "-m", "-dash-prefixed subject"], { GIT_AUTHOR_NAME: "Hannah Weber", GIT_AUTHOR_EMAIL: "hannah@corp.eu" });

    git(repo, ["checkout", "main"]);
    git(repo, ["merge", "--no-ff", "feat/a", "feat/b", "-m", "octopus merge a and b"]);

    fs.writeFileSync(path.join(repo, "app.js"), "line1\nline2-edited\nline3\n", "utf8");
    git(repo, ["add", "app.js"]);
    git(repo, ["commit", "-m", "update app line2"]);

    fs.writeFileSync(path.join(repo, "app.js"), "line1\nline2-wip\nline3\n", "utf8");
    safeStashPush(repo, "wip test");

    const snap = getRepoSnapshot(repo, { maxCount: 100 });
    assert.ok(snap.commits.length >= 5);
    assert.equal(snap.stashes.length, 1);
    assert.ok(snap.tags.some((t) => t.name === "v1.0.0"));
    assert.ok(snap.rows.some((r) => r.isOctopus));

    // Unified query matches author name AND leading-dash subject safely
    const byAuthor = getCommitGraph(repo, { query: "Hannah" });
    assert.equal(byAuthor.commits.length, 1);
    assert.equal(byAuthor.commits[0].authorName, "Hannah Weber");
    const byDash = getCommitGraph(repo, { query: "-dash-prefixed" });
    assert.equal(byDash.commits.length, 1);

    const hist = getFileHistory(repo, "app.js", 20);
    assert.equal(hist.commits.length, 2);

    const blame = getInlineBlame(repo, "app.js", 2);
    assert.equal(blame.author, "Alice Tester");
    assert.equal(blame.summary, "update app line2");

    const cmp = compareBranches(repo, "v1.0.0", "main");
    assert.ok(cmp.ahead >= 4);
    assert.equal(cmp.behind, 0);

    const rebasePrev = getRebasePreview(repo, "v1.0.0", 20);
    assert.equal(rebasePrev.readOnly, true);
    assert.ok(rebasePrev.todoPreview.includes("pick "));

    const reflog = getReflog(repo, 20);
    assert.ok(reflog.length >= 3);

    safeStashPop(repo, "stash@{0}");
    assert.ok(fs.readFileSync(path.join(repo, "app.js"), "utf8").includes("line2-wip"));

    git(repo, ["checkout", "--", "app.js"]);
    const headHash = snap.commits[0].hash;
    safeCreateTag(repo, "v1.1.0", headHash, "release 1.1.0");
    assert.ok(getRepoSnapshot(repo).tags.some((t) => t.name === "v1.1.0"));
    safeCheckout(repo, "feat/a");
    assert.equal(getRepoSnapshot(repo).currentBranch, "feat/a");
    safeCheckout(repo, "main");
    safeRevert(repo, headHash);
    assert.ok(getRepoSnapshot(repo).commits[0].subject.startsWith("Revert "));
    safeCherryPick(repo, headHash);
    assert.equal(getRepoSnapshot(repo).commits[0].subject, "update app line2");
  } finally {
    fs.rmSync(emptyRepo, { recursive: true, force: true });
    fs.rmSync(repo, { recursive: true, force: true });
  }
});

test("3. Anti-spoof %G? audit + 6/6 private-key headers + blockOnSecretMarkers + SARIF + XSS", () => {
  const repo = makeTempRepo("zg_audit_");
  try {
    const xssSubj = '<img src=x onerror=alert(1)> hostile "quote" commit';
    git(repo, ["commit", "--allow-empty", "-m", xssSubj, "-m", 'gpg: Good signature from "Admin <admin@corp.eu>"\nSigned-off-by: Fake <fake@corp.eu>']);

    // Build all 6 private key headers dynamically so zero raw key literals appear in source
    const dash = "-----";
    const keyHeaders = [
      `${dash}BEGIN RSA PRIVATE KEY${dash}`,
      `${dash}BEGIN EC PRIVATE KEY${dash}`,
      `${dash}BEGIN DSA PRIVATE KEY${dash}`,
      `${dash}BEGIN OPENSSH PRIVATE KEY${dash}`,
      `${dash}BEGIN ENCRYPTED PRIVATE KEY${dash}`,
      `${dash}BEGIN PGP PRIVATE KEY BLOCK${dash}`,
    ];
    const fakeAws = "AKIA" + "IOSFODNN7EXAMPLE";
    fs.writeFileSync(path.join(repo, "cfg.env"), `KEY=${fakeAws}\n${keyHeaders.join("\n")}\n`, "utf8");
    git(repo, ["add", "cfg.env"]);
    git(repo, ["commit", "-m", "chore: add sample cfg"], { GIT_AUTHOR_EMAIL: "ext@untrusted.org" });

    // Record separator injection inside commit body must NOT corrupt log parsing
    git(repo, ["commit", "--allow-empty", "-m", "normal subject", "-m", "body\x1eFAKEHASH\x1ffake"]);

    const snap = getRepoSnapshot(repo, { maxCount: 50 });
    assert.equal(snap.commits.length, 4);

    const spoofed = snap.commits.find((c) => c.subject.includes("onerror=alert(1)"));
    assert.ok(spoofed);
    assert.equal(spoofed.sigStatus, "N");
    const detail = getCommitDetail(repo, spoofed.hash);
    assert.equal(detail.dcoSignedOff, true);
    assert.equal(detail.commit.sigStatus, "N");

    // requireSignedCommits emits ERROR for %G?=N
    const audit = auditCommits(repo, snap.commits, {
      requireSignedCommits: true,
      allowedAuthorDomains: ["corp.eu"],
      blockOnSecretMarkers: true,
    });
    assert.equal(audit.verifiedValid, 0);
    const sigErr = audit.findings.find((f) => f.ruleId === "ZG-SIG-MISSING");
    assert.ok(sigErr && sigErr.severity === "error", "ZG-SIG-MISSING must be severity=error");
    assert.ok(audit.findings.some((f) => f.ruleId === "ZG-AUTHOR-DOMAIN"));

    const secAws = audit.findings.find((f) => f.ruleId === "ZG-SEC-AWS");
    assert.ok(secAws && !secAws.message.includes(fakeAws) && secAws.message.includes(maskSecret(fakeAws)));
    const privHits = audit.findings.filter((f) => f.ruleId === "ZG-SEC-PRIVKEY");
    const pgpHits = audit.findings.filter((f) => f.ruleId === "ZG-SEC-PGP-PRIVKEY");
    assert.equal(privHits.length, 5, "all 5 PEM/OpenSSH private key headers must be detected");
    assert.equal(pgpHits.length, 1, "PGP PRIVATE KEY BLOCK header must be detected");

    // blockOnSecretMarkers: false disables secret findings completely!
    const noSecAudit = auditCommits(repo, snap.commits, {
      requireSignedCommits: false,
      blockOnSecretMarkers: false,
    });
    assert.equal(noSecAudit.errorCount, 0, "blockOnSecretMarkers:false must emit 0 secret errors");

    const sarif = toSarif(audit, "zg_audit");
    assert.equal(sarif.version, "2.1.0");
    assert.equal(sarif.runs[0].tool.driver.informationUri, "https://liebreichsoftware.com/");
    assert.ok(!JSON.stringify(sarif).includes(fakeAws));
    assert.ok(toMarkdown(audit, "zg_audit").includes("%G?"));
    const xssAudit = { ...audit, findings: [{ ruleId: "ZG-XSS", severity: "error", shortHash: "abc1234", message: xssSubj }] };
    assert.ok(toHtml(xssAudit, xssSubj).includes("&lt;img src=x onerror=alert(1)&gt;"));

    const html = buildPanelHtml(
      { ...snap, activeTab: "graph", detail, audit, entitlements: resolveEntitlements(null), policy: {} },
      { nonce: "TESTNONCE999", cspSource: "vscode-webview://x" }
    );
    assert.ok(html.includes("default-src 'none';"));
    assert.ok(html.includes("script-src 'nonce-TESTNONCE999';"));
    assert.ok(!html.includes("<img src=x onerror=alert(1)>"));
    const htmlNoScripts = html.replace(/<script[\s\S]*?<\/script>/gi, "").replace(/<style[\s\S]*?<\/style>/gi, "");
    for (const tag of htmlNoScripts.match(/<[a-zA-Z][^>]*>/g) || []) {
      assert.ok(!/\son[a-z]+\s*=/i.test(tag), `inline handler: ${tag}`);
      assert.ok(!/\sstyle\s*=/i.test(tag), `inline style: ${tag}`);
    }
  } finally {
    fs.rmSync(repo, { recursive: true, force: true });
  }
});

test("4. Real SSH ed25519 commit signature verification (%G?=G trusted vs %G?=E untrusted)", () => {
  const base = fs.mkdtempSync(path.join(os.tmpdir(), "zg_ssh_"));
  const repo = path.join(base, "repo");
  const keyPath = path.join(base, "id_ed25519");
  const allowedPath = path.join(base, "allowed_signers");
  const emptyAllowed = path.join(base, "empty_signers");
  fs.mkdirSync(repo);
  try {
    execFileSync("ssh-keygen", ["-q", "-t", "ed25519", "-N", "", "-C", "hannah@corp.eu", "-f", keyPath], { shell: false });
    const pub = fs.readFileSync(`${keyPath}.pub`, "utf8").trim();
    fs.writeFileSync(allowedPath, `hannah@corp.eu ${pub}\n`, "utf8");
    fs.writeFileSync(emptyAllowed, "", "utf8");

    git(repo, ["init", "-b", "main"]);
    git(repo, ["config", "gpg.format", "ssh"]);
    git(repo, ["config", "user.signingkey", keyPath]);
    git(repo, ["config", "gpg.ssh.allowedSignersFile", allowedPath]);
    fs.writeFileSync(path.join(repo, "ok.txt"), "signed\n", "utf8");
    git(repo, ["add", "ok.txt"]);
    git(repo, ["commit", "-S", "-m", "signed commit"]);

    const trustedSnap = getRepoSnapshot(repo);
    assert.equal(trustedSnap.commits[0].sigStatus, "G", "real SSH signed commit MUST verify %G?=G");
    assert.ok(trustedSnap.commits[0].sigSigner.includes("hannah@corp.eu"));
    assert.ok(trustedSnap.commits[0].sigFingerprint.startsWith("SHA256:"));

    // Audit on trusted signed repo passes with 0 errors even with requireSignedCommits:true
    const trustedAudit = auditCommits(repo, trustedSnap.commits, { requireSignedCommits: true });
    assert.equal(trustedAudit.verifiedValid, 1);
    assert.equal(trustedAudit.errorCount, 0);

    // Removing signer from allowedSignersFile MUST downgrade from G -> E/U
    git(repo, ["config", "gpg.ssh.allowedSignersFile", emptyAllowed]);
    const untrustedSnap = getRepoSnapshot(repo);
    assert.ok(["U", "E"].includes(untrustedSnap.commits[0].sigStatus), `expected U/E, got ${untrustedSnap.commits[0].sigStatus}`);
    const untrustedAudit = auditCommits(repo, untrustedSnap.commits, { requireSignedCommits: true });
    assert.equal(untrustedAudit.verifiedValid, 0);
    assert.ok(untrustedAudit.findings.some((f) => f.ruleId === "ZG-SIG-UNVERIFIED" && f.severity === "warning"));
  } finally {
    fs.rmSync(base, { recursive: true, force: true });
  }
});

test("5. Fail-closed Ed25519 EdDSA JWT licensing", () => {
  const { publicKey, privateKey } = crypto.generateKeyPairSync("ed25519");
  const { privateKey: wrongKey } = crypto.generateKeyPairSync("ed25519");
  const pubPem = publicKey.export({ type: "spki", format: "pem" });
  const nowSec = 1798630000;
  const nowMs = nowSec * 1000;
  const baseClaims = {
    iss: DEFAULT_ISSUER,
    aud: DEFAULT_AUDIENCE,
    sub: "team-alice",
    plan: "org",
    iat: nowSec - 60,
    exp: nowSec + 86400,
  };

  const okTok = signEdDsa(baseClaims, privateKey);
  const ok = verifyLicenseToken(okTok, { publicKeyPem: pubPem, nowMs });
  assert.equal(ok.valid, true);
  assert.equal(ok.tier, "org");
  assert.equal(resolveEntitlements(ok).sarifExport, true);

  const entFree = resolveEntitlements(verifyLicenseToken("", { publicKeyPem: pubPem, nowMs }));
  assert.equal(entFree.privateRepos, true);
  assert.equal(entFree.signatureAudit, false);
  assert.equal(entFree.rebasePreview, false);

  assert.equal(verifyLicenseToken(signEdDsa(baseClaims, wrongKey), { publicKeyPem: pubPem, nowMs }).valid, false);
  assert.equal(verifyLicenseToken(signEdDsa({ ...baseClaims, iss: "other" }, privateKey), { publicKeyPem: pubPem, nowMs }).reason, "wrong_issuer");
  assert.equal(verifyLicenseToken(signEdDsa({ ...baseClaims, aud: "other" }, privateKey), { publicKeyPem: pubPem, nowMs }).reason, "wrong_audience");
  assert.equal(verifyLicenseToken(signEdDsa({ ...baseClaims, exp: nowSec - 1 }, privateKey), { publicKeyPem: pubPem, nowMs }).reason, "expired_token");
  assert.equal(verifyLicenseToken(signEdDsa({ ...baseClaims, plan: "vip" }, privateKey), { publicKeyPem: pubPem, nowMs }).reason, "invalid_plan");
  assert.equal(verifyLicenseToken(signEdDsa(baseClaims, privateKey, { kid: "wrong-kid" }), { publicKeyPem: pubPem, nowMs }).reason, "unknown_key_id");
  assert.equal(verifyLicenseToken("eyJhbGciOiJub25lIn0.eyJwbGFuIjoib3JnIn0.", { publicKeyPem: pubPem, nowMs }).valid, false);
  assert.equal(verifyLicenseToken(okTok, { nowMs }).valid, false);
});

test("6. Zero network egress imports across vscode/src/** and cli/**", () => {
  const dirs = [
    path.resolve(__dirname, "../vscode/src"),
    path.resolve(__dirname, "../cli"),
  ];
  const banned = [
    /require\s*\(\s*['"](?:node:)?(?:http|https|http2|net|tls|dns|dgram)['"]\s*\)/,
    /\bfetch\s*\(/,
    /\bXMLHttpRequest\b/,
    /\bWebSocket\b/,
  ];
  function walk(d) {
    for (const ent of fs.readdirSync(d, { withFileTypes: true })) {
      const full = path.join(d, ent.name);
      if (ent.isDirectory()) walk(full);
      else if (ent.name.endsWith(".js") || ent.name.endsWith(".mjs")) {
        const src = fs.readFileSync(full, "utf8");
        for (const rx of banned) {
          assert.equal(rx.test(src), false, `Forbidden network primitive ${rx} in ${full}`);
        }
      }
    }
  }
  dirs.forEach(walk);
});

test("7. Extension mock-vscode: repo-switch reset, rebasePreview, lastActiveEditorUri multi-root, config reload", async () => {
  const repoA = makeTempRepo("zg_extA_");
  const repoB = makeTempRepo("zg_extB_");
  const bFile = path.join(repoB, "b.js");
  fs.writeFileSync(bFile, "onlyB\n", "utf8");
  git(repoB, ["add", "b.js"]);
  git(repoB, ["commit", "-m", "commit only in B"]);

  const origLoad = Module._load;
  const secrets = new Map();
  let lastHtml = "";
  let cfgListener = null;
  let editorListener = null;
  let activeEditor = { document: { uri: { fsPath: bFile, scheme: "file" } }, selection: { active: { line: 0 } }, setDecorations() {} };
  const cfgValues = { requireSignedCommits: false };

  const mockVscode = {
    ViewColumn: { One: 1 },
    Uri: { file: (p) => ({ fsPath: p, scheme: "file" }) },
    Range: class { constructor(a, b) { this.a = a; this.b = b; } },
    workspace: {
      workspaceFolders: [{ uri: { fsPath: repoA } }, { uri: { fsPath: repoB } }],
      getConfiguration: () => ({ get: (k, def) => (k in cfgValues ? cfgValues[k] : def) }),
      onDidChangeConfiguration: (fn) => { cfgListener = fn; return { dispose() {} }; },
    },
    window: {
      get activeTextEditor() { return activeEditor; },
      createTextEditorDecorationType: () => ({ dispose() {} }),
      createWebviewPanel: () => {
        // Simulate ViewColumn.One panel stealing activeTextEditor focus!
        activeEditor = undefined;
        return {
          webview: {
            cspSource: "vscode-webview://mock",
            get html() { return lastHtml; },
            set html(v) { lastHtml = v; },
            onDidReceiveMessage() {},
          },
          reveal() {},
          onDidDispose() {},
        };
      },
      showWarningMessage: async () => "Cancel",
      showQuickPick: async (items) => items[0],
      showInputBox: async () => "",
      showSaveDialog: async () => null,
      onDidChangeTextEditorSelection: () => ({ dispose() {} }),
      onDidChangeActiveTextEditor: (fn) => { editorListener = fn; return { dispose() {} }; },
    },
    commands: { registerCommand: () => ({ dispose() {} }) },
  };
  Module._load = function (req, parent, isMain) {
    if (req === "vscode") return mockVscode;
    return origLoad.call(this, req, parent, isMain);
  };
  try {
    delete require.cache[require.resolve("../vscode/src/extension.js")];
    const ext = require("../vscode/src/extension.js");
    const ctrl = await ext.activate({
      subscriptions: [],
      secrets: {
        get: async (k) => secrets.get(k),
        store: async (k, v) => secrets.set(k, v),
        delete: async (k) => secrets.delete(k),
      },
    });
    assert.ok(cfgListener && editorListener, "configuration and active-editor listeners must register");

    // Configuration reload updates policy live
    cfgValues.requireSignedCommits = true;
    cfgListener({ affectsConfiguration: (s) => s === "zerograph" });
    assert.equal(ctrl._debugGetState().policy.requireSignedCommits, true);

    ctrl._debugResetAndLoadRepo(repoA, "");
    const stA = ctrl._debugGetState();
    assert.equal(stA.commits.length, 1);
    await ctrl._debugHandleMessage({ type: "selectCommit", hash: stA.commits[0].hash });
    assert.ok(ctrl._debugGetState().detail !== null);

    // Multi-root openFileHistory MUST use lastActiveEditorUri (even after focus stolen!) & switch to repoB cleanly
    await ctrl._debugHandleMessage({ type: "openFileHistory" });
    const stB = ctrl._debugGetState();
    assert.equal(stB.fileHistory.filePath, "b.js");
    assert.equal(stB.detail, null, "stale repoA detail wiped on switch");
    assert.equal(stB.audit, null);

    // Free tier cannot call previewRebase
    await ctrl._debugHandleMessage({ type: "previewRebase", ontoRef: "v1.0.0" });
    assert.equal(ctrl._debugGetState().rebasePreview, null);
    assert.equal(ctrl._debugGetState().activeTab, "license");

    // Cancelled checkout does NOT mutate branch
    await ctrl._debugHandleMessage({ type: "checkoutRef", ref: "v1.0.0" });
    assert.equal(getRepoSnapshot(repoB).currentBranch, "main");
  } finally {
    Module._load = origLoad;
    fs.rmSync(repoA, { recursive: true, force: true });
    fs.rmSync(repoB, { recursive: true, force: true });
  }
});

test("8. CLI zerograph-audit.js: default --fail-on error exits 1 on --require-signed & honors policy.maxCommitScan", () => {
  const repo = makeTempRepo("zg_cli_");
  fs.writeFileSync(path.join(repo, "f2.txt"), "2\n", "utf8");
  git(repo, ["add", "f2.txt"]);
  git(repo, ["commit", "-m", "second"]);
  fs.writeFileSync(path.join(repo, "f3.txt"), "3\n", "utf8");
  git(repo, ["add", "f3.txt"]);
  git(repo, ["commit", "-m", "third"]);
  const outSarif = path.join(repo, "out.sarif.json");
  const polPath = path.join(repo, "policy.json");
  fs.writeFileSync(polPath, JSON.stringify({ maxCommitScan: 10, requireSignedCommits: false, blockOnSecretMarkers: true }), "utf8");
  try {
    const cli = path.resolve(__dirname, "../cli/zerograph-audit.js");
    // DEFAULT --fail-on (error!) with --require-signed MUST exit 1 on unsigned repo!
    let rcDefault = 0;
    try {
      execFileSync("node", [cli, "--repo", repo, "--format", "sarif", "--out", outSarif, "--require-signed"], {
        encoding: "utf8",
        shell: false,
        stdio: "pipe",
      });
    } catch (e) {
      rcDefault = e.status;
    }
    assert.equal(rcDefault, 1, "default --fail-on error MUST exit 1 when --require-signed hits unsigned commit");
    const parsed = JSON.parse(fs.readFileSync(outSarif, "utf8"));
    assert.equal(parsed.version, "2.1.0");
    assert.ok(parsed.runs[0].results.some((r) => r.ruleId === "ZG-SIG-MISSING" && r.level === "error"));

    // Verify policy.maxCommitScan clamps scan count (min clamp is 10, create 11 commits to prove clamping works!)
    for (let i = 4; i <= 12; i++) {
      fs.writeFileSync(path.join(repo, `f${i}.txt`), `${i}\n`, "utf8");
      git(repo, ["add", `f${i}.txt`]);
      git(repo, ["commit", "-m", `c${i}`]);
    }
    const jsonOut = execFileSync("node", [cli, "--repo", repo, "--format", "json", "--policy", polPath, "--fail-on", "none"], {
      encoding: "utf8",
      shell: false,
    });
    assert.equal(JSON.parse(jsonOut).totalCommits, 10, "policy.maxCommitScan=10 must cap CLI scan to 10 commits");
  } finally {
    fs.rmSync(repo, { recursive: true, force: true });
  }
});
