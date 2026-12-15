# rust-speedup-rules

Processed, signed snapshots of Steamcommunity 302 (S302) rules for
[rust-speedup](https://github.com/xwtc/rust-speedup) (the application source lives in that private
repository; this repository only contains rule data and the build script).

## Files

- `latest.json` — signed update manifest. `payload` is base64 canonical JSON; `signature` is an
  Ed25519 signature over the decoded payload bytes; `payloadSha256` matches those bytes.
- `snapshots/snapshot-<upstream Last_update>-<sha8>.json` — processed rule snapshot consumed by the
  app (same schema as `dist/snapshot-real.json`).
- `changelog/<version>.md` — rule-count and rule-id diff against the previous snapshot.
- `overlay/s302-soop.ini` — maintained SOOP overlay merged into every snapshot.
- `scripts/build.mjs` — fetch official `S302_rules.ini`, validate/decode every `Json` section,
  merge the overlay, compute counts, build the snapshot, sign `latest.json`.
- `.github/workflows/rules.yml` — daily scheduled/manual update workflow.

## Source and trust

- Upstream: `https://www.dogfight360.com/Usbeam/V15/S302_rules.ini` (no independent upstream
  signature/version endpoint; `[Rules] Last_update` and SHA-256 are recorded).
- Trust for app updates comes from the Ed25519 signature in `latest.json`; the public key
  `de19423e99d16d109aa5c8e4fc975310f55d7738ee5583c2ce3533cbc4227819` is embedded in rust-speedup.
  The private key is stored only in this repository's `RULES_SIGNING_KEY` Actions secret.
- The workflow refuses to publish when decoding/validation fails or when rule/host counts drop
  sharply; the previous snapshot stays current on failure. The app verifies the signature, payload
  hash, snapshot SHA-256/size, and parses the snapshot before staging it; it is applied on the next
  start/reload.
- Rule data comes from S302's official source; keep the upstream version/source metadata for
  attribution. No S302 binaries or closed-source components are stored here.

## Pull URLs (used by the app, in order)

1. `https://cdn.jsdelivr.net/gh/xwtc/rust-speedup-rules@main/latest.json`
2. `https://raw.githubusercontent.com/xwtc/rust-speedup-rules/main/latest.json`

Snapshot paths in the payload are relative to these bases.

## Manual rebuild

```bash
RULES_SIGNING_KEY_FILE=/path/to/ed25519-private.pem node scripts/build.mjs
# or in GitHub: Actions → Update 302 rules → Run workflow
```
