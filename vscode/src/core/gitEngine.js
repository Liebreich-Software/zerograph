"use strict";

/**
 * ZeroGraph Git Engine — `%x1e`/`%x1f`-delimited anti-spoof reader,
 * deterministic SVG DAG lane-packing layout, blame, file history, reflog,
 * branch compare, and safe non-forced Git ops.
 */
const path = require("path");
const {
  validateHash,
  validateRef,
  validateNewRefName,
  validateStashRef,
  validateRelativePath,
  validateSafeMessage,
  runGit,
} = require("./gitSafe");

const REC_SEP = "\x1e";
const FLD_SEP = "\x1f";
const LOG_FORMAT =
  `${REC_SEP}%H${FLD_SEP}%h${FLD_SEP}%P${FLD_SEP}%D${FLD_SEP}%an${FLD_SEP}%ae${FLD_SEP}%at${FLD_SEP}%cn${FLD_SEP}%ce${FLD_SEP}%ct${FLD_SEP}%G?${FLD_SEP}%GS${FLD_SEP}%GK${FLD_SEP}%GF${FLD_SEP}%s`;

const LANE_PALETTE = Object.freeze([
  "#10b981", // emerald
  "#38bdf8", // sky
  "#a78bfa", // violet
  "#f59e0b", // amber
  "#f43f5e", // rose
  "#2dd4bf", // teal
  "#fb923c", // orange
  "#60a5fa", // blue
  "#c084fc", // purple
  "#34d399", // green
]);

const MAX_COMMITS_CAP = 5000;
const DEFAULT_MAX_COMMITS = 500;
const MAX_DIFF_BYTES = 2 * 1024 * 1024;

function clampCount(val, fallback) {
  const n = Number(val);
  if (!Number.isFinite(n)) return fallback;
  return Math.max(1, Math.min(MAX_COMMITS_CAP, Math.floor(n)));
}

function getRepoRoot(dir) {
  return runGit(dir, ["rev-parse", "--show-toplevel"]).trim();
}

function getCurrentBranch(dir) {
  try {
    const branch = runGit(dir, ["symbolic-ref", "--quiet", "--short", "HEAD"]).trim();
    return branch || "DETACHED";
  } catch (_e) {
    return "DETACHED";
  }
}

function parseDecorations(raw) {
  if (!raw || !raw.trim()) return [];
  return raw
    .split(",")
    .map((part) => part.trim())
    .filter(Boolean)
    .map((tok) => {
      if (tok.startsWith("HEAD -> ")) {
        return { kind: "head-branch", label: tok.slice(8).trim(), isHead: true };
      }
      if (tok === "HEAD") {
        return { kind: "head", label: "HEAD", isHead: true };
      }
      if (tok.startsWith("tag: ")) {
        return { kind: "tag", label: tok.slice(5).trim(), isHead: false };
      }
      if (tok.includes("/")) {
        return { kind: "remote", label: tok, isHead: false };
      }
      return { kind: "branch", label: tok, isHead: false };
    });
}

function parseLogRecords(stdout) {
  const commits = [];
  const chunks = stdout.split(REC_SEP);
  for (const chunk of chunks) {
    const trimmed = chunk.replace(/^\r?\n/, "").replace(/\r?\n$/, "");
    if (!trimmed) continue;
    const f = trimmed.split(FLD_SEP);
    if (f.length < 15) continue;
    const hash = f[0].trim();
    if (!/^[0-9a-fA-F]{40,64}$/.test(hash)) continue;
    const parents = f[2].trim() ? f[2].trim().split(/\s+/).filter((p) => /^[0-9a-fA-F]{7,64}$/.test(p)) : [];
    const sigRaw = (f[10] || "N").trim();
    const sigStatus = /^[GBUXYREN]$/.test(sigRaw) ? sigRaw : "N";
    commits.push({
      hash,
      shortHash: f[1].trim(),
      parents,
      decorations: parseDecorations(f[3]),
      authorName: f[4],
      authorEmail: f[5],
      authorTime: Number(f[6]) || 0,
      committerName: f[7],
      committerEmail: f[8],
      committerTime: Number(f[9]) || 0,
      sigStatus,
      sigSigner: f[11] || "",
      sigKey: f[12] || "",
      sigFingerprint: f[13] || "",
      subject: f.slice(14).join(" "),
    });
  }
  return commits;
}

/**
 * Deterministic lane-packing DAG layout supporting straight lines, branch splits,
 * merges, and octopus merges (3+ parents).
 */
function layoutCommitGraph(commits) {
  const activeLanes = [];
  const rows = [];
  let maxLanes = 1;

  for (let rowIdx = 0; rowIdx < commits.length; rowIdx++) {
    const commit = commits[rowIdx];
    const hash = commit.hash;

    // Locate all lanes expecting this commit
    const matchingCols = [];
    for (let c = 0; c < activeLanes.length; c++) {
      if (activeLanes[c] === hash) matchingCols.push(c);
    }

    let col;
    if (matchingCols.length > 0) {
      col = matchingCols[0];
    } else {
      const freeIdx = activeLanes.indexOf(null);
      if (freeIdx !== -1) {
        col = freeIdx;
      } else {
        col = activeLanes.length;
        activeLanes.push(null);
      }
    }

    const incomingEdges = [];
    for (let c = 0; c < activeLanes.length; c++) {
      if (activeLanes[c] !== null) {
        incomingEdges.push({
          fromCol: c,
          toCol: activeLanes[c] === hash ? col : c,
          color: LANE_PALETTE[c % LANE_PALETTE.length],
          isMergeIntoCommit: activeLanes[c] === hash && c !== col,
        });
      }
    }

    // Clear duplicate expectations of current hash on other lanes
    for (let i = 1; i < matchingCols.length; i++) {
      activeLanes[matchingCols[i]] = null;
    }

    const nextEdges = [];
    const parents = commit.parents;
    if (parents.length === 0) {
      activeLanes[col] = null;
    } else {
      // First parent continues on commit's lane (or merges into existing lane if already tracked)
      const firstParent = parents[0];
      const existingFirst = activeLanes.indexOf(firstParent);
      if (existingFirst !== -1 && existingFirst !== col) {
        activeLanes[col] = null;
        nextEdges.push({
          fromCol: col,
          toCol: existingFirst,
          color: LANE_PALETTE[col % LANE_PALETTE.length],
          kind: "parent",
        });
      } else {
        activeLanes[col] = firstParent;
        nextEdges.push({
          fromCol: col,
          toCol: col,
          color: LANE_PALETTE[col % LANE_PALETTE.length],
          kind: "parent",
        });
      }

      // Secondary / octopus parents
      for (let p = 1; p < parents.length; p++) {
        const parentHash = parents[p];
        let pCol = activeLanes.indexOf(parentHash);
        if (pCol === -1) {
          const freeSlot = activeLanes.indexOf(null);
          if (freeSlot !== -1) {
            pCol = freeSlot;
          } else {
            pCol = activeLanes.length;
            activeLanes.push(null);
          }
          activeLanes[pCol] = parentHash;
        }
        nextEdges.push({
          fromCol: col,
          toCol: pCol,
          color: LANE_PALETTE[pCol % LANE_PALETTE.length],
          kind: p === 1 ? "merge" : "octopus",
        });
      }
    }

    // Pass-through lanes going out of this row
    for (let c = 0; c < activeLanes.length; c++) {
      if (c === col) continue;
      if (activeLanes[c] !== null) {
        const already = nextEdges.some((e) => e.fromCol === c && e.toCol === c);
        if (!already) {
          nextEdges.push({
            fromCol: c,
            toCol: c,
            color: LANE_PALETTE[c % LANE_PALETTE.length],
            kind: "pass",
          });
        }
      }
    }

    while (activeLanes.length > 0 && activeLanes[activeLanes.length - 1] === null) {
      activeLanes.pop();
    }

    maxLanes = Math.max(maxLanes, col + 1, activeLanes.length);
    for (const e of incomingEdges) maxLanes = Math.max(maxLanes, e.fromCol + 1, e.toCol + 1);
    for (const e of nextEdges) maxLanes = Math.max(maxLanes, e.fromCol + 1, e.toCol + 1);

    rows.push({
      row: rowIdx,
      col,
      color: LANE_PALETTE[col % LANE_PALETTE.length],
      isMerge: parents.length > 1,
      isOctopus: parents.length > 2,
      isRoot: parents.length === 0,
      incomingEdges,
      nextEdges,
      commit,
    });
  }

  return { rows, maxLanes: Math.min(maxLanes, 48) };
}

function getCommitGraph(repoDir, options) {
  const opts = options || {};
  const maxCount = clampCount(opts.maxCount, DEFAULT_MAX_COMMITS);
  const args = [
    "log",
    `--max-count=${maxCount}`,
    "--topo-order",
    `--format=${LOG_FORMAT}`,
  ];
  if (opts.all !== false && !opts.range && !opts.ref) {
    args.push("--branches", "--tags", "--remotes", "HEAD");
  }
  if (opts.author && typeof opts.author === "string" && opts.author.trim()) {
    const a = opts.author.trim();
    if (!a.includes("\0")) args.push(`--author=${a}`);
  }
  if (opts.grep && typeof opts.grep === "string" && opts.grep.trim()) {
    const g = opts.grep.trim();
    if (!g.includes("\0")) args.push(`--grep=${g}`, "--fixed-strings", "-i");
  }
  if (opts.range) {
    const parts = String(opts.range).split("..");
    if (parts.length !== 2) throw new Error("Commit range must be 'refA..refB'");
    const a = validateRef(parts[0]);
    const b = validateRef(parts[1]);
    args.push("--end-of-options", `${a}..${b}`);
  } else if (opts.ref) {
    args.push("--end-of-options", validateRef(opts.ref));
  }
  if (opts.filePath) {
    args.push("--", validateRelativePath(opts.filePath));
  }

  let out = "";
  try {
    out = runGit(repoDir, args);
  } catch (err) {
    const msg = `${err && err.stderr ? err.stderr : ""} ${err && err.message ? err.message : ""}`;
    if (/does not have any commits yet|bad default revision 'HEAD'|unknown revision or path not in the working tree/i.test(msg) && !opts.range && !opts.ref && !opts.filePath) {
      return { commits: [], rows: [], maxLanes: 1, truncated: false, maxCount };
    }
    throw err;
  }
  let commits = parseLogRecords(out);
  const rawLen = commits.length;
  if (opts.query && typeof opts.query === "string" && opts.query.trim()) {
    const needle = opts.query.trim().toLowerCase();
    commits = commits.filter(
      (c) =>
        (c.subject || "").toLowerCase().includes(needle) ||
        (c.authorName || "").toLowerCase().includes(needle) ||
        (c.authorEmail || "").toLowerCase().includes(needle) ||
        (c.shortHash || "").toLowerCase().includes(needle) ||
        (c.hash || "").toLowerCase().startsWith(needle)
    );
  }
  const graph = layoutCommitGraph(commits);
  return {
    commits,
    rows: graph.rows,
    maxLanes: graph.maxLanes,
    truncated: rawLen >= maxCount,
    maxCount,
  };
}

function getCommitDetail(repoDir, hash) {
  const safeHash = validateHash(hash);
  const metaOut = runGit(repoDir, [
    "show",
    "--no-patch",
    `--format=${REC_SEP}%H${FLD_SEP}%h${FLD_SEP}%P${FLD_SEP}%D${FLD_SEP}%an${FLD_SEP}%ae${FLD_SEP}%at${FLD_SEP}%cn${FLD_SEP}%ce${FLD_SEP}%ct${FLD_SEP}%G?${FLD_SEP}%GS${FLD_SEP}%GK${FLD_SEP}%GF${FLD_SEP}%s`,
    "--end-of-options",
    safeHash,
  ]);
  const parsed = parseLogRecords(metaOut);
  if (parsed.length === 0) throw new Error(`Commit not found: ${safeHash}`);
  const body = runGit(repoDir, ["show", "--no-patch", "--format=%b", "--end-of-options", safeHash]);
  const diff = runGit(
    repoDir,
    ["show", "--patch", "--stat", "--format=", "--end-of-options", safeHash],
    { maxBuffer: MAX_DIFF_BYTES }
  );
  const dcoSignedOff = /^Signed-off-by:\s+.+<.+>/im.test(body);
  return {
    commit: parsed[0],
    body: body.trim(),
    dcoSignedOff,
    diff: diff.length > 200000 ? diff.slice(0, 200000) + "\n... [truncated]" : diff,
  };
}

function getRefsSummary(repoDir) {
  const branchOut = runGit(repoDir, [
    "for-each-ref",
    `--format=%(refname:short)${FLD_SEP}%(objectname:short)${FLD_SEP}%(HEAD)${FLD_SEP}%(refname)${FLD_SEP}%(upstream:short)`,
    "refs/heads",
    "refs/remotes",
  ]);
  const branches = [];
  for (const line of branchOut.split(/\r?\n/)) {
    if (!line.trim()) continue;
    const [name, shortHash, headMark, fullRef, upstream] = line.split(FLD_SEP);
    branches.push({
      name,
      shortHash,
      isCurrent: headMark === "*",
      isRemote: fullRef.startsWith("refs/remotes/"),
      upstream: upstream || "",
    });
  }

  const tagOut = runGit(repoDir, [
    "for-each-ref",
    "--sort=-creatordate",
    `--format=%(refname:short)${FLD_SEP}%(objectname:short)${FLD_SEP}%(objecttype)${FLD_SEP}%(creatordate:unix)`,
    "refs/tags",
  ]);
  const tags = [];
  for (const line of tagOut.split(/\r?\n/)) {
    if (!line.trim()) continue;
    const [name, shortHash, objectType, createdAt] = line.split(FLD_SEP);
    tags.push({ name, shortHash, objectType, createdAt: Number(createdAt) || 0 });
  }

  let stashes = [];
  try {
    const stashOut = runGit(repoDir, [
      "stash",
      "list",
      `--format=%gd${FLD_SEP}%h${FLD_SEP}%at${FLD_SEP}%gs`,
    ]);
    stashes = stashOut
      .split(/\r?\n/)
      .filter((l) => l.trim())
      .map((l) => {
        const [ref, shortHash, ts, subject] = l.split(FLD_SEP);
        return { ref, shortHash, timestamp: Number(ts) || 0, subject: subject || "" };
      });
  } catch (_e) {
    stashes = [];
  }

  let worktrees = [];
  try {
    const wtOut = runGit(repoDir, ["worktree", "list", "--porcelain"]);
    let cur = null;
    for (const line of wtOut.split(/\r?\n/)) {
      if (line.startsWith("worktree ")) {
        if (cur) worktrees.push(cur);
        cur = { path: line.slice(9).trim(), head: "", branch: "" };
      } else if (cur && line.startsWith("HEAD ")) {
        cur.head = line.slice(5).trim().slice(0, 10);
      } else if (cur && line.startsWith("branch ")) {
        cur.branch = line.slice(7).trim().replace(/^refs\/heads\//, "");
      }
    }
    if (cur) worktrees.push(cur);
  } catch (_e) {
    worktrees = [];
  }

  return { branches, tags, stashes, worktrees };
}

function getFileHistory(repoDir, relPath, maxCount) {
  const safePath = validateRelativePath(relPath);
  const count = clampCount(maxCount, 100);
  const out = runGit(repoDir, [
    "log",
    "--follow",
    `--max-count=${count}`,
    `--format=${LOG_FORMAT}`,
    "--",
    safePath,
  ]);
  return { filePath: safePath, commits: parseLogRecords(out) };
}

function getInlineBlame(repoDir, relPath, lineNumber) {
  const safePath = validateRelativePath(relPath);
  const line = Math.max(1, Math.floor(Number(lineNumber) || 1));
  const out = runGit(repoDir, [
    "blame",
    "--porcelain",
    "-L",
    `${line},${line}`,
    "--",
    safePath,
  ]);
  const lines = out.split(/\r?\n/);
  if (lines.length === 0) return null;
  const headerParts = lines[0].split(/\s+/);
  const hash = headerParts[0] || "";
  if (/^0+$/.test(hash)) {
    return { hash: "uncommitted", shortHash: "0000000", author: "Not Committed Yet", time: 0, summary: "Uncommitted changes" };
  }
  const info = { hash, shortHash: hash.slice(0, 7), author: "", authorMail: "", time: 0, summary: "" };
  for (const l of lines.slice(1)) {
    if (l.startsWith("author ")) info.author = l.slice(7);
    else if (l.startsWith("author-mail ")) info.authorMail = l.slice(12).replace(/[<>]/g, "");
    else if (l.startsWith("author-time ")) info.time = Number(l.slice(12)) || 0;
    else if (l.startsWith("summary ")) info.summary = l.slice(8);
  }
  return info;
}

function getReflog(repoDir, maxCount) {
  const count = clampCount(maxCount, 100);
  const out = runGit(repoDir, [
    "reflog",
    `--max-count=${count}`,
    `--format=${REC_SEP}%H${FLD_SEP}%h${FLD_SEP}%gd${FLD_SEP}%at${FLD_SEP}%gs`,
  ]);
  const entries = [];
  for (const chunk of out.split(REC_SEP)) {
    const trimmed = chunk.replace(/^\r?\n/, "").replace(/\r?\n$/, "");
    if (!trimmed) continue;
    const f = trimmed.split(FLD_SEP);
    if (f.length < 5) continue;
    entries.push({
      hash: f[0].trim(),
      shortHash: f[1].trim(),
      selector: f[2].trim(),
      timestamp: Number(f[3]) || 0,
      action: f.slice(4).join(" "),
    });
  }
  return entries;
}

function compareBranches(repoDir, baseRef, headRef) {
  const safeBase = validateRef(baseRef);
  const safeHead = validateRef(headRef);
  const counts = runGit(repoDir, [
    "rev-list",
    "--left-right",
    "--count",
    "--end-of-options",
    `${safeBase}...${safeHead}`,
  ]).trim().split(/\s+/);
  const behind = Number(counts[0]) || 0;
  const ahead = Number(counts[1]) || 0;
  const stat = runGit(repoDir, ["diff", "--stat", "--end-of-options", `${safeBase}...${safeHead}`]);
  const logOut = runGit(repoDir, [
    "log",
    "--max-count=200",
    `--format=${LOG_FORMAT}`,
    "--end-of-options",
    `${safeBase}..${safeHead}`,
  ]);
  const commits = parseLogRecords(logOut);
  return {
    baseRef: safeBase,
    headRef: safeHead,
    behind,
    ahead,
    stat: stat.trim(),
    commits,
    signedCount: commits.filter((c) => c.sigStatus === "G").length,
  };
}

function getRebasePreview(repoDir, ontoRef, count) {
  const safeOnto = validateRef(ontoRef);
  const limit = clampCount(count, 30);
  const logOut = runGit(repoDir, [
    "log",
    `--max-count=${limit}`,
    "--reverse",
    `--format=${LOG_FORMAT}`,
    "--end-of-options",
    `${safeOnto}..HEAD`,
  ]);
  const commits = parseLogRecords(logOut);
  const lines = commits.map((c) => `pick ${c.shortHash} ${c.subject}`);
  return {
    ontoRef: safeOnto,
    commits,
    todoPreview: lines.join("\n"),
    readOnly: true,
  };
}

// Safe, non-forced Git mutation operations (never --force, never --no-verify)
function safeCheckout(repoDir, ref) {
  const safeRef = validateRef(ref);
  return runGit(repoDir, ["checkout", "--end-of-options", safeRef]);
}

function safeCherryPick(repoDir, hash) {
  const safeHash = validateHash(hash);
  return runGit(repoDir, ["cherry-pick", "--end-of-options", safeHash]);
}

function safeRevert(repoDir, hash) {
  const safeHash = validateHash(hash);
  return runGit(repoDir, ["revert", "--no-edit", "--end-of-options", safeHash]);
}

function safeCreateTag(repoDir, tagName, hash, message) {
  const safeTag = validateNewRefName(tagName);
  const safeHash = validateHash(hash);
  const safeMsg = validateSafeMessage(message);
  if (safeMsg) {
    return runGit(repoDir, ["tag", "-a", "-m", safeMsg, "--", safeTag, safeHash]);
  }
  return runGit(repoDir, ["tag", "--", safeTag, safeHash]);
}

function safeStashPush(repoDir, message) {
  const safeMsg = validateSafeMessage(message);
  const args = ["stash", "push"];
  if (safeMsg) args.push("-m", safeMsg);
  return runGit(repoDir, args);
}

function safeStashPop(repoDir, stashRef) {
  const safeStash = validateStashRef(stashRef);
  return runGit(repoDir, ["stash", "pop", "--", safeStash]);
}

function getRepoSnapshot(repoDir, options) {
  const repoRoot = getRepoRoot(repoDir);
  const repoName = path.basename(repoRoot);
  const currentBranch = getCurrentBranch(repoRoot);
  const graph = getCommitGraph(repoRoot, options);
  const refs = getRefsSummary(repoRoot);
  return {
    repoRoot,
    repoName,
    currentBranch,
    ...graph,
    ...refs,
  };
}

module.exports = {
  LANE_PALETTE,
  DEFAULT_MAX_COMMITS,
  MAX_COMMITS_CAP,
  getRepoRoot,
  getCurrentBranch,
  parseLogRecords,
  layoutCommitGraph,
  getCommitGraph,
  getCommitDetail,
  getRefsSummary,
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
  getRepoSnapshot,
};
