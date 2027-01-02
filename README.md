# ZeroGraph — Offline Git Commit Graph, Blame & Signed-Commit Audit

**Zero account login. Zero telemetry. Zero private-repo graph paywall.**

Built for developers and enterprise security teams moving off login-walled or abandoned Git extensions (`eamodio.gitlens`, `mhutchie.git-graph` last updated April 2021, `donjayamanne.githistory` last updated March 2023). Runs 100% locally in **VS Code, Cursor, Windsurf, VSCodium**, CLI, and **GitHub Actions** (`action.yml`).

![ZeroGraph Commit Graph, Octopus Merge, Real SSH %G?=G Signature Proof and Patch Diff](assets/screenshot-1-graph.png)

## Free Forever (Public AND Private Repos)
- Interactive SVG **DAG Commit Graph** (branches, merges, octopus merges, tags, remotes, `HEAD`)
- **Inline single-line Git blame** on the active cursor line (auto-activates via `workspaceContains:**/.git`)
- **File history** (`--follow`, multi-root focus-safe) & full commit patch diff drawer
- **Branches, tags, stashes & worktrees** sidebar
- Unified **subject / author / email / hash** filter + clean empty-repo handling
- Safe non-forced actions (`checkout`, `cherry-pick`, `revert`, `tag`, `stash push/pop`) with modal confirmation (`--force` and `--no-verify` are never used)

![ZeroGraph %G? Cryptographic Audit](assets/screenshot-2-audit.png)

## Optional One-Time Offline Tiers (Ed25519 EdDSA — No Per-Seat SaaS)

| Tier | Price (`§ 19 UStG`) | Includes |
|---|---:|---|
| **Free Forever** | **€0** | Full DAG graph on public & private repos, inline blame, file history, stashes, safe ops |
| **Dev Pro** | **€19 once** | Branch compare matrix, reflog recovery explorer, read-only rebase preview |
| **Team (≤15 seats)** | **€49 once** | `%G?` GPG/SSH/Sigstore signature audit, author-domain allowlist, secret-marker scan, Markdown/HTML/JSON evidence export |
| **Org Unlimited** | **€149 once** | Unlimited air-gap seats, managed policy JSON (`enterprise/`), SARIF 2.1.0 CI-gate export |

Offline licenses are verified locally via Node `crypto.verify` against pinned Ed25519 JWKS key `lb-ed25519-50b16adf70182856` — zero phone-home, zero account required.

![ZeroGraph Compare and Read-Only Rebase Preview](assets/screenshot-4-compare-license.png)

## GitHub Action (`Liebreich-Software/zerograph@v1`)

```yaml
- name: ZeroGraph Signed-Commit & Secret Audit
  id: zerograph
  uses: Liebreich-Software/zerograph@v1
  with:
    repo: "."
    range: ""
    max-commits: "500"
    require-signed: "true"
    allow-domain: "example-corp.com"
    format: "sarif"
    out: "zerograph-audit.sarif.json"
    fail-on: "error"

- name: Upload SARIF to GitHub Code Scanning
  if: always()
  uses: github/codeql-action/upload-sarif@v3
  with:
    sarif_file: ${{ steps.zerograph.outputs.report-path }}
```

### Inputs
| Input | Default | Description |
|---|---|---|
| `repo` | `"."` | Repository directory to audit |
| `range` | `""` | Optional Git commit range (e.g. `origin/main..HEAD`) |
| `max-commits` | `"500"` | Maximum commits to inspect (`1..5000`) |
| `require-signed` | `"false"` | Flag unsigned or untrusted commits (`%G? != G`) |
| `allow-domain` | `""` | Optional comma-separated allowlisted author email domains |
| `format` | `"sarif"` | Output format: `sarif \| json \| md \| html` |
| `out` | `"zerograph-audit.sarif.json"` | Output file path |
| `fail-on` | `"error"` | Fail build on: `error \| warning \| none` |

### Outputs
| Output | Description |
|---|---|
| `report-path` | Path to generated ZeroGraph audit report (always emitted, even when exit code is `1`) |

## Standalone CLI

```bash
node cli/zerograph-audit.js --repo . --require-signed --allow-domain example-corp.com --format sarif --out zerograph-audit.sarif.json
```

## Security & Privacy
See [SECURITY.md](SECURITY.md), [vscode/PRIVACY_AND_SECURITY.md](vscode/PRIVACY_AND_SECURITY.md), and [Liebreich Software Privacy Policy](https://liebreichsoftware.com/privacy.html).

## Install `.vsix`
Download `liebreich-zerograph-1.0.0.vsix` + `SHA256SUMS.txt` from the [v1.0.0 Release](https://github.com/Liebreich-Software/zerograph/releases/tag/v1.0.0) and install via **Extensions → `...` → Install from VSIX…**.

---

## Enterprise Security, Zero-Egress Trust Pack & B2B Partner Kit

- **Security & Disclosure Policy:** [SECURITY.md](SECURITY.md) (`support@liebreichsoftware.com` · `<= 24h` acknowledgment / `<= 72h` triage SLA)
- **Art. 28 GDPR AVV & Zero-Egress Security Pack (PDF):** [liebreich-zero-egress-security-avv-2027.pdf](https://liebreichsoftware.com/assets/docs/liebreich-zero-egress-security-avv-2027.pdf)
- **Enterprise CAIQ-Lite v4.0.3 Security Questionnaire (PDF):** [liebreich-enterprise-caiq-lite-2027.pdf](https://liebreichsoftware.com/assets/docs/liebreich-enterprise-caiq-lite-2027.pdf)
- **CycloneDX 1.5 Portfolio SBOM Index (JSON):** [liebreich-sbom-index-2027.json](https://liebreichsoftware.com/assets/docs/liebreich-sbom-index-2027.json)
- **B2B2B Agency, Steuerberater & ERP White-Label Partner Kit (PDF):** [liebreich-b2b2b-agency-api-partner-kit-2027.pdf](https://liebreichsoftware.com/assets/docs/liebreich-b2b2b-agency-api-partner-kit-2027.pdf)
- **Trust Center & Pricing:** [liebreichsoftware.com/trust/](https://liebreichsoftware.com/trust/) · [liebreichsoftware.com/pricing/](https://liebreichsoftware.com/pricing/)

© 2027 Liebreich Software. All rights reserved.
