# ZeroGraph — Privacy & Security Architecture

- **Zero Network Egress:** Zero imports of `http`, `https`, `http2`, `net`, `tls`, `dns`, `dgram`, `fetch`, `XMLHttpRequest`, or `WebSocket`. Zero telemetry, zero analytics, zero account login.
- **Anti-Injection Git Execution (`CWE-78`/`CWE-88`):** Strictly `execFileSync("git", args, { shell: false })` with `--end-of-options` / `--` separators, strict ref/hash/path allowlists, and workspace-root containment checks.
- **Anti-Spoof Cryptographic Verification:** Signatures are read exclusively from Git's `%G?`/`%GS`/`%GK`/`%GF` fields with ASCII `%x1e`/`%x1f` record/field delimiters. Free-text commit bodies (e.g., spoofed `"Good signature"` lines) are never trusted.
- **Safe Mutation Guardrails:** Explicit modal confirmation dialogs before `checkout`, `cherry-pick`, `revert`, `tag`, and `stash`. Never passes `--force` or `--no-verify`.
- **Webview Hardening:** Per-render cryptographic nonce CSP (`default-src 'none'`), 100% HTML/attribute escaping, zero inline event handlers, zero inline `style=` attributes.
- **Offline Ed25519 Licensing:** Verified locally via Node `crypto.verify` against pinned public key `lb-ed25519-50b16adf70182856` (`iss: liebreich-software:zerograph`, `aud: vscode-zerograph`). Secret keys are never bundled.
- **Masked Secret Scanner:** Findings mask matched literals (`AKIA****ABCD`) so audit reports never leak credentials.
