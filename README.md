# rust-speedup-rules

Processed, signed snapshots of Steamcommunity 302 (S302) rules for
[rust-speedup](https://github.com/xwtc/rust-speedup) (the application source lives in that private
repository; this repository only contains rule data and the build script).

## Files

- `latest.json` — signed update manifest. `payload` is base64 canonical JSON; `signature` is an
  Ed25519 signature over the decoded payload bytes; `payloadSha256` matches those bytes.
- `rules.ini` — the complete **plaintext** rule set: official S302 rules decrypted with the S302
  key (`Json` fields become `Caddyfile = ...`), plus the SOOP overlay. No XOR/base64 rule payload
  remains. Its SHA-256 is published as `rules.sha256` in the manifest; the app compares this
  against the SHA-256 of its local plaintext rules to decide whether an update is needed.
- `snapshots/snapshot-<upstream Last_update>-<sha8>.json` — processed rule snapshot consumed by the
  app (`ini` is identical to `rules.ini`; same schema as `dist/snapshot-real.json`).
- `changelog/<version>.md` — rule-count and rule-id diff against the previous snapshot.
- `overlay/s302-soop.ini` — maintained SOOP overlay merged into every snapshot.
- `scripts/build.mjs` — fetch official `S302_rules.ini`, decrypt every `Json` section with the S302
  key, merge the SOOP overlay into complete plaintext rules, compute the rules SHA-256, build the
  snapshot and sign `latest.json`.
- `.github/workflows/rules.yml` — daily scheduled/manual update workflow.

## Source and trust

- Upstream: `https://www.dogfight360.com/Usbeam/V15/S302_rules.ini` (no independent upstream
  signature/version endpoint; `[Rules] Last_update` and SHA-256 are recorded).
- Trust for app updates comes from the Ed25519 signature in `latest.json`; the public key
  `de19423e99d16d109aa5c8e4fc975310f55d7738ee5583c2ce3533cbc4227819` is embedded in rust-speedup.
  The private key is stored only in this repository's `RULES_SIGNING_KEY` Actions secret.
- The workflow refuses to publish when decoding/validation fails or when rule/host counts drop
  sharply; the previous snapshot stays current on failure. The app verifies the manifest signature,
  payload hash, `rules.sha256` against the downloaded complete plaintext rules, snapshot
  SHA-256/size/schema, and parses the snapshot before staging it; it is applied on the next
  start/reload. Local rule processing is not performed by the app: it only consumes these
  already-processed rules.
- Rule data comes from S302's official source; keep the upstream version/source metadata for
  attribution. No S302 binaries or closed-source components are stored here.

## Pull URLs (used by the app, in order)

1. `https://api.github.com/repos/xwtc/rust-speedup-rules/contents/` (`Accept: application/vnd.github.raw`)
2. `https://gcore.jsdelivr.net/gh/xwtc/rust-speedup-rules@main/`
3. `https://testingcf.jsdelivr.net/gh/xwtc/rust-speedup-rules@main/`
4. `https://cdn.jsdelivr.net/gh/xwtc/rust-speedup-rules@main/`
5. `https://raw.githubusercontent.com/xwtc/rust-speedup-rules/main/`

GitHub API raw is fastest and works both directly and through the local proxy when the github rule
is enabled (the app trusts the local CA for update requests). jsDelivr edges are fallbacks; some
networks block them. API anonymous rate limit is 60/hour, enough for one check per service start.
Snapshot paths in the payload are relative to these bases. No extra configuration is needed from
the user; the app tries them in order and verifies the Ed25519 signature, payload hash and rules SHA
before staging anything.

## Manual rebuild

```bash
RULES_SIGNING_KEY_FILE=/path/to/ed25519-private.pem node scripts/build.mjs
# or in GitHub: Actions → Update 302 rules → Run workflow
```
