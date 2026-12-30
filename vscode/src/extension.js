"use strict";

/**
 * ZeroGraph VS Code / Open VSX Extension Entrypoint.
 * - Zero account login, zero telemetry, zero network calls, zero private-repo graph paywall
 * - Complete state reset on repository switch (zero stale state leakage!)
 * - Explicit modal confirmations before every destructive/mutating Git operation
 * - Offline Ed25519 EdDSA JWT licensing via SecretStorage (`lb-ed25519-50b16adf70182856`)
 */
const fs = require("fs");
const path = require("path");
const crypto = require("crypto");
const vscode = require("vscode");

const { assertInsideWorkspace } = require("./core/gitSafe");
const {
  getRepoRoot,
  getRepoSnapshot,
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
} = require("./core/gitEngine");
const { auditCommits, toSarif, toMarkdown, toHtml } = require("./core/auditEngine");
const { verifyLicenseToken, resolveEntitlements } = require("./core/license");
const { DEFAULT_POLICY, loadPolicyFile } = require("./core/policy");
const { buildPanelHtml } = require("./webview/panelHtml");

const SECRET_KEY_LICENSE = "liebreich.zerograph.licenseJwt";

function emptyState(entitlements, policy) {
  return {
    activeTab: "graph",
    repoRoot: null,
    repoName: "No Repository",
    currentBranch: "—",
    commits: [],
    rows: [],
    maxLanes: 1,
    branches: [],
    tags: [],
    stashes: [],
    worktrees: [],
    detail: null,
    audit: null,
    compare: null,
    rebasePreview: null,
    fileHistory: null,
    reflog: [],
    searchQuery: "",
    notice: null,
    error: null,
    entitlements,
    policy,
  };
}

function getWorkspaceRoots() {
  return (vscode.workspace.workspaceFolders || []).map((f) => f.uri.fsPath);
}

function formatBlameShort(info) {
  if (!info) return "";
  if (info.hash === "uncommitted") return "Not Committed Yet";
  const date = info.time ? new Date(info.time * 1000).toISOString().slice(0, 10) : "";
  const subj = (info.summary || "").slice(0, 56);
  return `${info.author} · ${date} · ${info.shortHash} · ${subj}`;
}

function createController(context) {
  let panel = null;
  let blameDecoration = null;
  let policy = Object.assign({}, DEFAULT_POLICY);
  let entitlements = resolveEntitlements(null);
  let state = emptyState(entitlements, policy);
  let lastLoadSeq = 0;
  let lastActiveEditorUri = null;

  function loadEffectivePolicy() {
    const cfg = vscode.workspace.getConfiguration("zerograph");
    const policyPath = cfg.get("managedPolicyPath", "");
    if (policyPath && typeof policyPath === "string" && fs.existsSync(policyPath)) {
      try {
        policy = loadPolicyFile(policyPath);
      } catch (_e) {
        policy = Object.assign({}, DEFAULT_POLICY);
      }
    } else {
      policy = Object.assign({}, DEFAULT_POLICY, {
        requireSignedCommits: Boolean(cfg.get("requireSignedCommits", false)),
      });
    }
    state.policy = policy;
  }

  async function loadLicense() {
    try {
      const token = await context.secrets.get(SECRET_KEY_LICENSE);
      entitlements = resolveEntitlements(verifyLicenseToken(token));
    } catch (_e) {
      entitlements = resolveEntitlements(null);
    }
    state.entitlements = entitlements;
  }

  function render() {
    if (!panel) return;
    const nonce = crypto.randomBytes(16).toString("base64");
    panel.webview.html = buildPanelHtml(state, {
      nonce,
      cspSource: panel.webview.cspSource,
    });
  }

  function resolveRepoDir(preferred) {
    const roots = getWorkspaceRoots();
    if (roots.length === 0) return null;
    if (preferred) {
      return assertInsideWorkspace(preferred, roots);
    }
    if (state.repoRoot) {
      try {
        return assertInsideWorkspace(state.repoRoot, roots);
      } catch (_e) {
        // Workspace changed — fall back to first root
      }
    }
    return assertInsideWorkspace(roots[0], roots);
  }

  function resetAndLoadRepo(repoDir, searchQuery) {
    const seq = ++lastLoadSeq;
    // Complete state reset prevents any stale repo data leaking across switches
    state = emptyState(entitlements, policy);
    state.searchQuery = searchQuery || "";
    try {
      const safeDir = resolveRepoDir(repoDir);
      if (!safeDir) {
        state.error = "Open a Git repository folder in your workspace first.";
        render();
        return;
      }
      const cfg = vscode.workspace.getConfiguration("zerograph");
      const maxCount = cfg.get("maxCommits", policy.maxCommitScan || 500);
      const effectiveMax = policy.maxCommitScan ? Math.min(maxCount, policy.maxCommitScan) : maxCount;
      const snap = getRepoSnapshot(safeDir, {
        maxCount: effectiveMax,
        query: state.searchQuery || undefined,
      });
      if (seq !== lastLoadSeq) return;
      state.repoRoot = snap.repoRoot;
      state.repoName = snap.repoName;
      state.currentBranch = snap.currentBranch;
      state.commits = snap.commits;
      state.rows = snap.rows;
      state.maxLanes = snap.maxLanes;
      state.branches = snap.branches;
      state.tags = snap.tags;
      state.stashes = snap.stashes;
      state.worktrees = snap.worktrees;
    } catch (err) {
      state.error = err && err.message ? err.message : String(err);
    }
    render();
  }

  function ensurePanel() {
    if (panel) {
      panel.reveal(vscode.ViewColumn.One);
      return panel;
    }
    panel = vscode.window.createWebviewPanel(
      "liebreichZeroGraph",
      "ZeroGraph — Offline Git Graph",
      vscode.ViewColumn.One,
      {
        enableScripts: true,
        retainContextWhenHidden: true,
        localResourceRoots: [],
      }
    );
    panel.onDidDispose(() => {
      panel = null;
    });
    panel.webview.onDidReceiveMessage(handleMessage);
    return panel;
  }

  async function confirmOp(label) {
    if (policy.disableDestructiveOps) {
      vscode.window.showWarningMessage("ZeroGraph managed policy disables Git write operations.");
      return false;
    }
    const pick = await vscode.window.showWarningMessage(
      `ZeroGraph: ${label}? (No --force or --no-verify is ever used.)`,
      { modal: true },
      "Confirm"
    );
    return pick === "Confirm";
  }

  async function handleExport(format) {
    if (!state.audit) {
      state.error = "Run the Signed-Commit Audit first.";
      render();
      return;
    }
    if (format === "sarif" && !entitlements.sarifExport) {
      state.error = "SARIF 2.1.0 CI export requires Org Unlimited (€149 one-time) offline license.";
      render();
      return;
    }
    if (format !== "sarif" && !entitlements.evidenceExport) {
      state.error = "Audit evidence export requires Team (€49 one-time) or Org license.";
      render();
      return;
    }
    let ext = format;
    let content = "";
    if (format === "sarif") {
      ext = "sarif.json";
      content = JSON.stringify(toSarif(state.audit, state.repoName), null, 2);
    } else if (format === "json") {
      content = JSON.stringify(state.audit, null, 2);
    } else if (format === "md") {
      content = toMarkdown(state.audit, state.repoName);
    } else if (format === "html") {
      content = toHtml(state.audit, state.repoName);
    } else {
      return;
    }
    const defaultName = `zerograph-audit-${state.repoName || "repo"}.${ext}`;
    const uri = await vscode.window.showSaveDialog({
      defaultUri: vscode.Uri.file(path.join(state.repoRoot || process.cwd(), defaultName)),
    });
    if (!uri) return;
    fs.writeFileSync(uri.fsPath, content, "utf8");
    state.notice = `Exported ${defaultName}`;
    render();
  }

  async function handleMessage(msg) {
    if (!msg || typeof msg.type !== "string") return;
    state.error = null;
    state.notice = null;

    try {
      if (msg.type === "tab") {
        state.activeTab = String(msg.tab || "graph");
        render();
      } else if (msg.type === "refresh") {
        resetAndLoadRepo(state.repoRoot, state.searchQuery);
      } else if (msg.type === "search") {
        resetAndLoadRepo(state.repoRoot, String(msg.query || ""));
      } else if (msg.type === "switchRepo") {
        const roots = getWorkspaceRoots();
        if (roots.length === 0) return;
        const picked = await vscode.window.showQuickPick(roots, { placeHolder: "Select workspace repository" });
        if (picked) resetAndLoadRepo(picked, "");
      } else if (msg.type === "selectCommit") {
        const safeDir = resolveRepoDir(state.repoRoot);
        state.detail = getCommitDetail(safeDir, msg.hash);
        state.activeTab = "graph";
        render();
      } else if (msg.type === "checkoutRef") {
        if (!(await confirmOp(`Checkout '${msg.ref}'`))) return;
        const safeDir = resolveRepoDir(state.repoRoot);
        safeCheckout(safeDir, msg.ref);
        resetAndLoadRepo(safeDir, state.searchQuery);
        state.notice = `Checked out ${msg.ref}`;
        render();
      } else if (msg.type === "cherryPick") {
        if (!(await confirmOp(`Cherry-pick commit '${msg.hash}'`))) return;
        const safeDir = resolveRepoDir(state.repoRoot);
        safeCherryPick(safeDir, msg.hash);
        resetAndLoadRepo(safeDir, state.searchQuery);
        state.notice = `Cherry-picked ${msg.hash.slice(0, 7)}`;
        render();
      } else if (msg.type === "revertCommit") {
        if (!(await confirmOp(`Revert commit '${msg.hash}'`))) return;
        const safeDir = resolveRepoDir(state.repoRoot);
        safeRevert(safeDir, msg.hash);
        resetAndLoadRepo(safeDir, state.searchQuery);
        state.notice = `Reverted ${msg.hash.slice(0, 7)}`;
        render();
      } else if (msg.type === "tagCommit") {
        const tagName = await vscode.window.showInputBox({ prompt: "New tag name (e.g. v1.2.0)" });
        if (!tagName) return;
        const tagMsg = await vscode.window.showInputBox({ prompt: "Optional annotated tag message" });
        if (!(await confirmOp(`Create tag '${tagName}' at '${msg.hash.slice(0, 7)}'`))) return;
        const safeDir = resolveRepoDir(state.repoRoot);
        safeCreateTag(safeDir, tagName, msg.hash, tagMsg || "");
        resetAndLoadRepo(safeDir, state.searchQuery);
        state.notice = `Created tag ${tagName}`;
        render();
      } else if (msg.type === "stashPush") {
        const stashMsg = await vscode.window.showInputBox({ prompt: "Stash message (optional)" });
        if (stashMsg === undefined) return;
        if (!(await confirmOp("Push working tree changes to stash"))) return;
        const safeDir = resolveRepoDir(state.repoRoot);
        safeStashPush(safeDir, stashMsg);
        resetAndLoadRepo(safeDir, state.searchQuery);
        state.notice = "Changes stashed.";
        render();
      } else if (msg.type === "stashPop") {
        if (!(await confirmOp(`Pop stash '${msg.ref}'`))) return;
        const safeDir = resolveRepoDir(state.repoRoot);
        safeStashPop(safeDir, msg.ref);
        resetAndLoadRepo(safeDir, state.searchQuery);
        state.notice = `Popped ${msg.ref}`;
        render();
      } else if (msg.type === "runAudit") {
        if (!entitlements.signatureAudit) {
          state.activeTab = "license";
          state.error = "Signed-commit audit requires Team (€49 one-time) or Org license.";
          render();
          return;
        }
        const safeDir = resolveRepoDir(state.repoRoot);
        state.audit = auditCommits(safeDir, state.commits, policy, {
          scanPatches: true,
          maxPatchCommits: policy.maxCommitScan || 500,
        });
        state.activeTab = "audit";
        render();
      } else if (msg.type === "exportReport") {
        await handleExport(msg.format);
      } else if (msg.type === "compareBranches") {
        if (!entitlements.branchCompareMatrix) {
          state.activeTab = "license";
          state.error = "Branch Compare Matrix requires Dev Pro (€19 one-time) or higher.";
          render();
          return;
        }
        const names = state.branches.map((b) => b.name);
        const base = await vscode.window.showQuickPick(names, { placeHolder: "Select base branch" });
        if (!base) return;
        const head = await vscode.window.showQuickPick(names, { placeHolder: "Select head branch" });
        if (!head) return;
        const safeDir = resolveRepoDir(state.repoRoot);
        state.compare = compareBranches(safeDir, base, head);
        state.activeTab = "compare";
        render();
      } else if (msg.type === "previewRebase") {
        if (!entitlements.rebasePreview) {
          state.activeTab = "license";
          state.error = "Rebase Preview requires Dev Pro (€19 one-time) or higher.";
          render();
          return;
        }
        const names = state.branches.map((b) => b.name);
        const onto = msg.ontoRef || (await vscode.window.showQuickPick(names, { placeHolder: "Select target base branch (read-only preview)" }));
        if (!onto) return;
        const safeDir = resolveRepoDir(state.repoRoot);
        state.rebasePreview = getRebasePreview(safeDir, onto, 30);
        state.activeTab = "compare";
        render();
      } else if (msg.type === "openFileHistory") {
        const activeUri =
          (vscode.window.activeTextEditor && vscode.window.activeTextEditor.document && vscode.window.activeTextEditor.document.uri) ||
          lastActiveEditorUri;
        if (!activeUri || activeUri.scheme !== "file") {
          state.error = "Open a file in the editor first.";
          render();
          return;
        }
        const fileFsPath = activeUri.fsPath;
        const roots = getWorkspaceRoots();
        const fileDir = assertInsideWorkspace(path.dirname(fileFsPath), roots);
        const fileRepoRoot = assertInsideWorkspace(getRepoRoot(fileDir), roots);
        if (state.repoRoot !== fileRepoRoot) {
          resetAndLoadRepo(fileRepoRoot, "");
        }
        const rel = path.relative(fileRepoRoot, fileFsPath);
        state.fileHistory = getFileHistory(fileRepoRoot, rel, 100);
        state.activeTab = "history";
        render();
      } else if (msg.type === "loadReflog") {
        if (!entitlements.reflogExplorer) {
          state.activeTab = "license";
          state.error = "Reflog Explorer requires Dev Pro (€19 one-time) or higher.";
          render();
          return;
        }
        const safeDir = resolveRepoDir(state.repoRoot);
        state.reflog = getReflog(safeDir, 100);
        state.activeTab = "reflog";
        render();
      } else if (msg.type === "activateLicense") {
        const key = await vscode.window.showInputBox({
          prompt: "Paste offline Ed25519 EdDSA license JWT (verified locally, 0 network calls)",
          password: true,
        });
        if (!key) return;
        const res = verifyLicenseToken(key);
        if (!res.valid) {
          state.error = `License rejected (${res.reason}).`;
          render();
          return;
        }
        await context.secrets.store(SECRET_KEY_LICENSE, key.trim());
        entitlements = resolveEntitlements(res);
        state.entitlements = entitlements;
        state.notice = `Activated ${entitlements.tier.toUpperCase()} offline license.`;
        render();
      } else if (msg.type === "clearLicense") {
        await context.secrets.delete(SECRET_KEY_LICENSE);
        entitlements = resolveEntitlements(null);
        state.entitlements = entitlements;
        state.notice = "License cleared — Free Forever tier active.";
        render();
      }
    } catch (err) {
      state.error = err && err.message ? err.message : String(err);
      render();
    }
  }

  function updateBlameDecoration(editor) {
    if (!blameDecoration) return;
    const cfg = vscode.workspace.getConfiguration("zerograph");
    if (!cfg.get("inlineBlameEnabled", true) || !editor || editor.document.uri.scheme !== "file") {
      if (editor) editor.setDecorations(blameDecoration, []);
      return;
    }
    try {
      const roots = getWorkspaceRoots();
      if (roots.length === 0) return;
      const fsPath = editor.document.uri.fsPath;
      const root = assertInsideWorkspace(path.dirname(fsPath), roots);
      const repoRoot = resolveRepoDir(root);
      const rel = path.relative(repoRoot, fsPath);
      if (!rel || rel.startsWith("..")) return;
      const lineIdx = editor.selection.active.line;
      const info = getInlineBlame(repoRoot, rel, lineIdx + 1);
      const text = formatBlameShort(info);
      if (!text) {
        editor.setDecorations(blameDecoration, []);
        return;
      }
      const lineEnd = editor.document.lineAt(lineIdx).range.end;
      editor.setDecorations(blameDecoration, [
        {
          range: new vscode.Range(lineEnd, lineEnd),
          renderOptions: {
            after: {
              contentText: `   ${text}`,
              color: "#64748b",
            },
          },
        },
      ]);
    } catch (_e) {
      editor.setDecorations(blameDecoration, []);
    }
  }

  return {
    async activate() {
      loadEffectivePolicy();
      await loadLicense();
      if (vscode.window.activeTextEditor && vscode.window.activeTextEditor.document && vscode.window.activeTextEditor.document.uri && vscode.window.activeTextEditor.document.uri.scheme === "file") {
        lastActiveEditorUri = vscode.window.activeTextEditor.document.uri;
      }
      blameDecoration = vscode.window.createTextEditorDecorationType({});
      const disposables = [
        blameDecoration,
        vscode.commands.registerCommand("liebreichZeroGraph.openGraph", () => {
          ensurePanel();
          resetAndLoadRepo(null, "");
        }),
        vscode.commands.registerCommand("liebreichZeroGraph.runAudit", () => {
          ensurePanel();
          if (!state.repoRoot) resetAndLoadRepo(null, "");
          handleMessage({ type: "runAudit" });
        }),
        vscode.commands.registerCommand("liebreichZeroGraph.showFileHistory", () => {
          // Capture active editor BEFORE ensurePanel() steals ViewColumn.One focus!
          if (vscode.window.activeTextEditor && vscode.window.activeTextEditor.document && vscode.window.activeTextEditor.document.uri && vscode.window.activeTextEditor.document.uri.scheme === "file") {
            lastActiveEditorUri = vscode.window.activeTextEditor.document.uri;
          }
          ensurePanel();
          if (!state.repoRoot) resetAndLoadRepo(null, "");
          handleMessage({ type: "openFileHistory" });
        }),
        vscode.commands.registerCommand("liebreichZeroGraph.compareBranches", () => {
          ensurePanel();
          if (!state.repoRoot) resetAndLoadRepo(null, "");
          handleMessage({ type: "compareBranches" });
        }),
        vscode.commands.registerCommand("liebreichZeroGraph.activateLicense", () => {
          ensurePanel();
          handleMessage({ type: "activateLicense" });
        }),
        vscode.window.onDidChangeTextEditorSelection((ev) => {
          updateBlameDecoration(ev.textEditor);
        }),
      ];
      if (typeof vscode.window.onDidChangeActiveTextEditor === "function") {
        disposables.push(
          vscode.window.onDidChangeActiveTextEditor((ed) => {
            if (ed && ed.document && ed.document.uri && ed.document.uri.scheme === "file") {
              lastActiveEditorUri = ed.document.uri;
              updateBlameDecoration(ed);
            }
          })
        );
      }
      if (typeof vscode.workspace.onDidChangeConfiguration === "function") {
        disposables.push(
          vscode.workspace.onDidChangeConfiguration((ev) => {
            if (!ev || typeof ev.affectsConfiguration !== "function" || ev.affectsConfiguration("zerograph")) {
              loadEffectivePolicy();
              if (vscode.window.activeTextEditor) updateBlameDecoration(vscode.window.activeTextEditor);
              render();
            }
          })
        );
      }
      context.subscriptions.push(...disposables);
    },
    _debugGetState() {
      return state;
    },
    _debugHandleMessage: handleMessage,
    _debugResetAndLoadRepo: resetAndLoadRepo,
  };
}

let activeController = null;

async function activate(context) {
  activeController = createController(context);
  await activeController.activate();
  return activeController;
}

function deactivate() {
  activeController = null;
}

module.exports = {
  activate,
  deactivate,
  createController,
  formatBlameShort,
};
