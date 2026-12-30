# Security Policy

## Reporting a Vulnerability

Please report suspected security issues privately to `support@liebreichsoftware.com` with:
- Component (`vscode/`, `cli/`, or `action.yml`) and version (`1.0.0`).
- Minimal reproduction input (please redact any proprietary repository data or credentials).
- Expected vs. actual behavior.

## Supported Versions

| Component | Version | Security Fixes |
|---|---|---|
| VS Code / Open VSX (`liebreich-zerograph`) | `1.0.0` | Supported |
| CLI & GitHub Action (`zerograph-audit`) | `1.0.0` | Supported |

## Design Invariants

- **Zero Network Egress:** Zero imports of `http`, `https`, `http2`, `net`, `tls`, `dns`, `dgram`, `fetch`, `XMLHttpRequest`, or `WebSocket`. Zero telemetry, zero account login.
- **Anti-Injection Git Execution (`CWE-78`/`CWE-88`):** Strictly `execFileSync("git", args, { shell: false })`, `--end-of-options` / `--` separators, strict ref/hash/stash/path validators, and workspace-root containment checks.
- **Anti-Spoof Cryptographic Verification:** Signatures are read exclusively from Git `%G?`/`%GS`/`%GK`/`%GF` with ASCII `%x1e`/`%x1f` delimiters. Free-text commit bodies are never trusted.
- **Strict Nonce CSP & Escaping:** Per-render cryptographic nonce CSP (`default-src 'none'`), 100% HTML/attribute escaping, zero inline event handlers, zero inline `style=` attributes.
- **Masked Secret Scanner:** All secret-marker detections mask matched values (`AKIA****ABCD`) before emitting Markdown/JSON/HTML/SARIF output.
- **Offline Ed25519 Licensing:** Verified locally via Node `crypto.verify` against pinned public key `lb-ed25519-50b16adf70182856` (`iss: liebreich-software:zerograph`, `aud: vscode-zerograph`). No private keys are ever bundled.
