# ZeroGraph — Offline Git Commit Graph, Blame & Signed-Commit Audit

**Zero account login. Zero telemetry. Zero private-repo graph paywall.**

Built for developers and enterprise security teams leaving bloated login-walled Git extensions (`GitLens` Open VSX `2.90★`) and abandoned viewers (`git-graph` last updated `2021`, `githistory` last updated `2023`).

## Free Forever (Public AND Private Repos)
- Interactive SVG **DAG Commit Graph** (branches, merges, octopus merges, tags, remotes, HEAD)
- **Inline single-line Git blame** on the active cursor line
- **File history** (`--follow`) & full patch diff inspection
- **Branches, tags, stashes & worktrees** sidebar
- Safe non-forced actions (`checkout`, `cherry-pick`, `revert`, `tag`, `stash push/pop`) with modal confirmation

## Optional One-Time Offline Tiers (Ed25519 EdDSA — No Per-Seat SaaS)
| Tier | Price | Includes |
|---|---:|---|
| **Free Forever** | **€0** | Full graph on public & private repos, blame, history, stashes, safe ops |
| **Dev Pro** | **€19 once** | Branch compare matrix, reflog recovery explorer, read-only rebase preview |
| **Team (≤15 seats)** | **€49 once** | `%G?` GPG/SSH/Sigstore signature audit, author-domain allowlist, secret-marker scan, Markdown/HTML/JSON evidence export |
| **Org Unlimited** | **€149 once** | Unlimited air-gap seats, managed policy JSON, SARIF 2.1.0 CI-gate export |

## Standalone CLI & GitHub Action (`zerograph-audit`)
Run locally with Node.js (zero dependencies) or via the bundled `action.yml` in CI:
```yaml
- uses: Liebreich-Software/zerograph@v1  # or local ./action.yml
  with:
    max-commits: "500"
    require-signed: "true"
    format: sarif
    out: zerograph-audit.sarif.json
```

See bundled `PRIVACY_AND_SECURITY.md` (and [Liebreich Privacy Policy](https://liebreichsoftware.com/privacy.html)) for our zero-egress, anti-injection, and anti-spoof `%G?` verification guarantees.
