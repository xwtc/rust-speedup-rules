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

## 云端修正与默认选择

官方规则里有几类会直接导致“勾了规则但打不开”的上游问题，构建脚本会在生成明文
`rules.ini` 前统一修正（只改上游，不改域名、Host、路径和 matcher）：

- **Steam CDN 上游**：S302 用 `dynamic a <steam-cdn>` 指定 4 个 Akamai CNAME，并要求用
  Akamai 边缘 IP + 前沿域名 SNI。部分网络下这些 CNAME 的 IP 全超时；脚本改用 S302 默认的
  `img-s-msn-com.akamaized.net` 前沿（`Host` 仍为原始 Steam 域名），Steam 商店/社区/API/
  聊天/更新/图片修复/创意工坊大图随之恢复。
- **Cloudflare/Fastly Steam CDN 与 Spotify `scdn.co`**：这些主机可直连，保留自身 SNI
  （`cdn.cloudflare.steamstatic.com` / `cdn.fastly.steamstatic.com` / `i.scdn.co`），
  不再误走 Akamai 前沿。
- **jsDelivr**：`cdn.jsdelivr.net` 在部分网络被 SNI 重置，上游改用 `gcore.jsdelivr.net`
  （`Host` 仍为 `cdn.jsdelivr.net`）。
- **Google Ajax**：原 `ajax.proxy.ustclug.org` 已失效，改用 S302 的 `gt01…gt10.steam302.xyz`
  中继，SNI 为 `translate.google.cn`。
- **Vercel**：`cname.vercel-dns.com` 不可达时改用 `vercel.com` 前沿，按 `Host` 转发。
- **Steam Cloud**：移除被部分运营商屏蔽的裸 Google IP，只保留可用的 Google Storage 域名上游。
- **Minecraft**：`www/help/account` 的 Steam CDN 上游同样改走 Akamai 前沿（`account.mojang.com`
  已验证；`www/help.minecraft.net` 在部分网络仍可能超时）。
- **GitHub**：别名块的 SNI 从字面量 `Github` 改为 `{host}`，修复 `support.github.com`
  因 SNI 不匹配导致的失败；其余 GitHub 块同样以原始 Host 作为 SNI。
- **`127.0.0.1:{f_listen_port}` 占位符**：`battlemetrics`、`civitai_download`（b2）等
  规则里的“回退直连”上游不是真实本地地址，改为该块首个域名的直连上游。
- **Twitch**：`id.twitch.tv` 改走 `twitch.map.fastly.net` 前沿（SNI 为该前沿域名、跳过证书
  校验）；`usher.ttvnw.net` 改直连；`extensions-discovery-images.twitch.tv` 改走其 CloudFront
  分发域名；`assets.help.twitch.tv` 改用可用的 `asttv.steam302.xyz`。`passport`/`pubsub-edge`/
  `irc-ws-r`/`id-cdn`/`discuss.dev` 仍是已失效的 S302 中继，直连不可达，暂无可用替代。
- **HuggingFace**：`status`（BetterUptime）与 `home`（Okta）上游证书与 SNI 不匹配，启用
  `tls_insecure_skip_verify`；`hf.co` 块追加直连 `https://hf.co`（通配子域仍保留 CloudFront）。
- **Yandex Disk API**：`api.disk.yandex.net` 证书主机名不匹配，启用 `tls_insecure_skip_verify`。
- **Parsec**：去掉 `reverse_proxy @websockets` 的 matcher（与默认反代同一上游池），修复普通
  HTTP 请求被“no matcher matched”拒绝的问题。
- **失效上游裁剪**：构建时从多上游块中剔除已确认 NXDOMAIN/不可达的别名（`1/2.ghedu`、
  `1/3.ghcontent`、`3.ghcodel`、`gt03/04/05/08/09`、`gs08/09`、`dlds2`、`dldsn3` 等），
  避免重试预算耗在死节点上；若剔除后为空则保留原列表。

快照额外包含 `defaultEnabled`（62 条）和 `alternatives`（9 组重复/备选规则）。S302 默认不勾选
这些重复项：`Steam_store_unlock`、`Steam_community_unlock`、`Steam_API_unlock`、
`steamchat_unlock`、`Steam_broadcast_redir_unlock`、`discord_2`、`modio`、`jsdelivr_fastly`、
`nexusmods_ech`；应用仍会在列表中显示它们（带“备选”标记），可按需单独启用。`warning` 字段
（`minecraft`、`workshop_fix`、`cloudflare.challenges`）随快照原样发布，应用悬停显示。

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

## Maintenance / handover（2026-12-16）

- **当前快照**：`snapshots/snapshot-1797058389-f45738b2.json`（`rulesSha256=41dc1e5a…`，71 启用 /
  62 默认 / 9 备选 / 207 路由块 / 669 host / 478 upstreams / 0 skipped）。主仓
  `testdata/snapshot-reference.json` 与 `dist/snapshot-real.json` 已同步；主仓 CI 的计数（478）
  与 fixture 是独立的，规则仓发布新快照后需要同步更新主仓。
- **构建脚本注意**：`scripts/build.mjs` 的 `fixCaddy` 解析块边界时必须忽略 `#` 注释里的
  `{`/`}`（历史上 `assets.twitch` 注释掉的 `reverse_proxy {` 导致后续块被吞）；`DEAD_UPSTREAMS`
  只裁剪多上游块里的已知失效别名，不会清空块。改 fixup 时先确认目标块 host/上游/SNI，不要
  误改已正常的 Twitch `id`/`usher`/`extensions-discovery-images`/`assets.help` 块。
- **已知仍不可用（无可用上游）**：Twitch `passport`、`pubsub-edge`、`irc-ws-r`、`id-cdn`、
  `discuss.dev`（原 S302 中继死/NXDOMAIN/超时，直连超时）；`www/help.minecraft.net`；
  OneDrive `skyapi`；`battlemetrics.com`、`b2.civitai.com`。Cloudflare 前沿池、GitHub
  `raw`/`support`、translate-pa/gcore/gt 中继受网络影响偶发失败。`csgo_demo_redir` 只匹配
  `/730/...`，根路径 502 属预期；`parsec` 的去 `@websockets` matcher 是主仓解析器
  “一块一 action”限制下的规避。
- **定时任务核查**：workflow `Update 302 rules`（`.github/workflows/rules.yml`）state=active，
  cron `30 2 * * *`（02:30 UTC）+ `workflow_dispatch`；截至 2026-12-16 只观察到 3 次手动
  dispatch（`49613476685`、`49520209913`、`49486430048`），未观察到 `schedule` 触发，需要确认
  GitHub Actions 计划任务是否被延迟/禁用，必要时手动 dispatch。签名密钥在 GitHub secret
  `RULES_SIGNING_KEY`，本地重建用 `RULES_SIGNING_KEY_FILE` 指向离线密钥（不要把私钥提交到仓库）。
- **下一步**：优先核查定时 workflow；继续寻找 Twitch 5 个域名的替代上游；稳定网络下复测
  Cloudflare/GitHub/translate。主仓（私有）的完整任务清单、验收与坑见 `MAINTENANCE.md`
  （随主仓交接）。
