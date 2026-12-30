# ZeroGraph Enterprise Managed Policy Guide (Air-Gap / Intune / GPO)

Deploy `zerograph_managed_policy.json` to a read-only system directory on developer workstations and point VS Code / VSCodium / Cursor managed settings to it:

```json
{
  "zerograph.inlineBlameEnabled": true,
  "zerograph.requireSignedCommits": true,
  "zerograph.managedPolicyPath": "C:\\ProgramData\\LiebreichSoftware\\zerograph_managed_policy.json"
}
```

Linux / macOS paths:
- Linux: `/etc/liebreich-software/zerograph_managed_policy.json`
- macOS: `/Library/Application Support/LiebreichSoftware/zerograph_managed_policy.json`

## Supported Keys
| Key | Type | Default | Effect |
|---|---|---|---|
| `requireSignedCommits` | `boolean` | `false` | Flags `%G?=N/U/E` commits during compliance audits |
| `allowedAuthorDomains` | `string[]` | `[]` | Warns on commits authored outside approved email domains |
| `blockOnSecretMarkers` | `boolean` | `true` | Scans commit subjects and added patch lines (values always masked) |
| `disableDestructiveOps` | `boolean` | `false` | Disables `checkout`/`cherry-pick`/`revert`/`tag`/`stash` buttons in UI |
| `maxCommitScan` | `number` | `500` | Clamped to `10..5000` |
| `customSecretPatterns` | `string[]` | `[]` | Up to 20 custom regexes (160 chars max each) |
