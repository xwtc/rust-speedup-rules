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
- **jsDelivr**：`cdn.jsdelivr.net` 在部分网络被 SNI 重置；`gcore.jsdelivr.net` 现落在
  Cloudflare（本网络不可达），两个 jsDelivr 块改用 `fastly.jsdelivr.net` 上游（SNI
  `fastly.jsdelivr.net`，`Host` 仍为 `cdn.jsdelivr.net`）。
- **Google Ajax / Chrome 翻译**：原 `ajax.proxy.ustclug.org` 已失效，改用 S302 的
  `gt01…gt10.steam302.xyz` 中继，SNI 为 `translate.google.cn`；实测 `gt01`/`gt02` 持续超时，
  已加入死上游裁剪，最终只保留可用的 `gt06`/`gt07`/`gt10`。
- **Vercel**：`cname.vercel-dns.com` 不可达时改用 `vercel.com` 前沿，按 `Host` 转发。
- **Steam Cloud**：移除被部分运营商屏蔽的裸 Google IP，只保留可用的 Google Storage 域名上游。
- **Minecraft**：`www.minecraft.net`、`help.minecraft.net`、`account.mojang.com` 拆成三个独立块，
  上游从 Akamai 前沿改为实测可用的 Akamai 边缘 IP 池（www 6 个、help 5 个、account 2 个），
  `Host`/SNI 为该块域名并跳过证书校验；`launcher.mojang.com`、Realms、通配域名块保持原样。
- **GitHub**：通用块 SNI 从字面量 `Github` 改为 `{host}`；`raw.githubusercontent.com` 等 raw
  块改用单上游 `4.ghcontent.steam302.xyz` 并以中继名作 SNI（目标 SNI 会被 RST/超时）；
  `support.github.com` 改用单上游 `4.ghcontent.steam302.xyz` + 中继 SNI（ghsp 中继需要各自
  SNI 且慢/抖，实测 2.ghsp 已超时；ghcontent 中继 1.8–3.7s 返回 302）；`2.ghcontent`/`1.ghsp`
  已列为死上游。
- **`127.0.0.1:{f_listen_port}` 占位符**：`battlemetrics`、`civitai_download`（b2）等
  规则里的“回退直连”上游不是真实本地地址，改为该块首个域名的直连上游。
- **Twitch**：`id.twitch.tv` 改走 `twitch.map.fastly.net` 前沿（SNI 为该前沿域名、跳过证书
  校验）；`usher.ttvnw.net` 改直连；`extensions-discovery-images.twitch.tv` 改走其 CloudFront
  分发域名；`assets.help.twitch.tv` 改用可用的 `asttv.steam302.xyz`。`pubsub-edge.twitch.tv`
  与 `discuss.dev.twitch.tv` 改用 CloudFront 边缘 IP `3.167.200.113`（不发送 SNI，按 `Host`
  路由；GET / 分别返回 400 / 301，与真实服务一致）；`irc-ws-r.chat.twitch.tv` 改走
  `websocket-9.us-west-2.prod.twitchircedge.twitch.a2z.com`（WebSocket 101）。`passport.twitch.tv`
  真实 CloudFront 分发全球返回 502（源站域名解析失败）且 Fastly 前沿 421；`id-cdn.twitch.tv`
  已无公网 DNS 且 CloudFront 对该 Host 返回 403，两者保留原块并视为下线。
- **HuggingFace**：`status`（BetterUptime）与 `home`（Okta）上游证书与 SNI 不匹配，启用
  `tls_insecure_skip_verify`；`hf.co` 块追加直连 `https://hf.co`（通配子域仍保留 CloudFront）。
- **Yandex Disk API**：`api.disk.yandex.net` 证书主机名不匹配，启用 `tls_insecure_skip_verify`。

## 构建审计、黄金断言与 GitHub SNI A/B

`scripts/build.mjs` 在写文件前会做一轮规则审计；任一黄金断言失败会阻止发布（`rules.ini`、快照、`latest.json` 都不会写）：

- **能力报告 / 指令校验**：统计并报告规则实际依赖的 app 能力——`PNA_CORS`、`header_down`、`health_uri`、`health_headers`、`dynamic a`、`cdn` 标签；不支持的指令或未知 CDN provider 报错，当前 app 仅消费 CloudFront/Fastly 的 IP 优选，Akamai/Cloudflare 标签仅作元数据并给出警告。
- **黄金回归断言**：计数（当前 `75/1/71/991/988`）、Twitch 4 个 CloudFront 别名 + SNI + 聊天 a2z、Discord 50 hosts/gateway/`dcgg`/dlds/`health_uri /cdn-cgi/trace`/`health_status 4xx`、Nexus 4 个 CF CNAME、SOOP overlay 的 `x.sni.global.fastly.net`。
- **CDN 标签约束**：Discord/Nexus 必须 Cloudflare；Twitch/SOOP 必须 Cloudfront+Fastly；`twitch.map.fastly.net`、`x.sni.global.fastly.net` 所在规则必须声明 Fastly（app 另会排除这两个 Fastly 前沿本身，避免它们被套进 Fastly 优选池）。
- **GitHub SNI A/B**：默认 `{host}`；`GITHUB_SNI=Github` 可切回 S302 的 `tls_server_name "Github"` 做握手/延迟对照，未验证前不要改默认。
- **本地校验**：`CHECK_ONLY=1 node scripts/build.mjs` 只审计现有 `rules.ini`，不抓取、不签名、不写文件；可用于提交前快速验证。
- **OneDrive `skyapi.onedrive.live.com`**：原 22 个微软边缘 IP 全部超时；改用
  `150.171.22.11`/`13.107.139.11`/`13.107.42.13`，SNI 改为前沿名
  `common-afd.fe.1drv.com`（目标 SNI 被 RST），`Host` 仍为 `skyapi.onedrive.live.com`；根路径与
  `/v1.0/me` 返回微软边缘 400，登录/业务 API 路径仍待真实业务验证。
- **Parsec**：去掉 `reverse_proxy @websockets` 的 matcher（与默认反代同一上游池），修复普通
  HTTP 请求被“no matcher matched”拒绝的问题。
- **失效上游裁剪**：构建时从多上游块中剔除已确认 NXDOMAIN/不可达的别名（`1/2.ghedu`、
  `1/2/3.ghcontent`、`1.ghsp`、`3.ghcodel`、`gt01/02/03/04/05/08/09`、`gs08/09`、`dlds2`、
  `dldsn3` 等），
  避免重试预算耗在死节点上；若剔除后为空则保留原列表。

快照额外包含 `defaultEnabled`（62 条）和 `alternatives`（9 组重复/备选规则）。S302 默认不勾选
这些重复项：`Steam_store_unlock`、`Steam_community_unlock`、`Steam_API_unlock`、
`steamchat_unlock`、`Steam_broadcast_redir_unlock`、`discord_2`、`modio`、`jsdelivr_fastly`、
`nexusmods_ech`；应用仍会在列表中显示它们（带“备选”标记），可按需单独启用。`warning` 字段
（`minecraft`、`workshop_fix`、`cloudflare.challenges`）随快照原样发布，应用悬停显示。

## Pull URLs (used by the app, in order)

1. `https://api.github.com/repos/xwtc/rust-speedup-rules/contents/` (`Accept: application/vnd.github.raw`)
2. `https://fastly.jsdelivr.net/gh/xwtc/rust-speedup-rules@main/`
3. `https://gcore.jsdelivr.net/gh/xwtc/rust-speedup-rules@main/`
4. `https://testingcf.jsdelivr.net/gh/xwtc/rust-speedup-rules@main/`
5. `https://cdn.jsdelivr.net/gh/xwtc/rust-speedup-rules@main/`
6. `https://raw.githubusercontent.com/xwtc/rust-speedup-rules/main/`

GitHub API raw is fastest and works both directly and through the local proxy when the github rule
is enabled (the app trusts the local CA for update requests). jsDelivr edges are fallbacks; some
networks block Cloudflare-fronted edges (`gcore`/`testingcf`/`cdn`), so `fastly.jsdelivr.net` is
tried first among them. API anonymous rate limit is 60/hour, enough for one check per service start.
Snapshot paths in the payload are relative to these bases. No extra configuration is needed from
the user; the app tries them in order and verifies the Ed25519 signature, payload hash and rules SHA
before staging anything.

## Manual rebuild

```bash
RULES_SIGNING_KEY_FILE=/path/to/ed25519-private.pem node scripts/build.mjs
# or in GitHub: Actions → Update 302 rules → Run workflow
```

## Maintenance / handover（2026-12-16）

- **当前快照**：`snapshots/snapshot-1797058389-f45738b2.json`（187,438B，原 186,741B，
  `sha256=6d22386cefa310eb6451636b50e56fc6589c88c5693ca6e4a193a40eb91ae1d0`；
  `rulesSha256=a9a637e7d7c4fcf1b25678d255b4df45bf1008b886d5be562eb3fc2e2e380e1a`，`rules.ini`
  173,923B；71 启用 / 62 默认 / 9 备选 /
  **209 路由块**（minecraft 1→3 块）/ 669 host（606 唯一）/ **463 upstreams**（manifest 991）/
  0 skipped）。
  主仓 `fixtures/snapshot-reference.json` 与 `dist/snapshot-real.json` 已同步；主仓 CI 的计数
  与 fixture 是独立的，规则仓发布新快照后需要同步更新主仓。
- **构建脚本注意**：`scripts/build.mjs` 的 `fixCaddy` 解析块边界时必须忽略 `#` 注释里的
  `{`/`}`（历史上 `assets.twitch` 注释掉的 `reverse_proxy {` 导致后续块被吞）；`DEAD_UPSTREAMS`
  只裁剪多上游块里的已知失效别名，不会清空块。改 fixup 时先确认目标块 host/上游/SNI，不要
  误改已正常的 Twitch `id`/`usher`/`extensions-discovery-images`/`assets.help` 块。
- **已知仍不可用（无可用上游）**：Twitch `passport`（CloudFront 源站 502，全球复现）、
  `id-cdn`（无公网 DNS，CloudFront 403，已下线）；`battlemetrics.com`、`b2.civitai.com` 及
  `civitai`/`fandom`/`hsguru`/`itch.io`/`mod.io` 等 Cloudflare 站点（本网络 Cloudflare 整体
  阻断，待网络恢复后复测直连或真实 CF IP）；Cloudflare 前沿池（parsec/nexusmods/deepl/
  steamgriddb，真实 IP 全超时）；`translate.google.com`
  经代理偶发 400；OneDrive `skyapi` 仅验证到微软边缘 400，业务路径未验。`gt01`/`gt02` 与
  `2.ghcontent`/`1.ghsp` 已作为死节点裁剪。`csgo_demo_redir` 只匹配 `/730/...`，根路径 502
  属预期；`parsec` 的去 `@websockets` matcher 是主仓解析器“一块一 action”限制下的规避。
- **定时任务核查（2026-12-16）**：workflow `Update 302 rules`
  （`.github/workflows/rules.yml`）state=active，cron `30 2 * * *`（02:30 UTC）+
  `workflow_dispatch`；仓库非 fork、非 archived、公开、default branch 为 `main`、Actions 权限与
  secret 正常，workflow 自创建起未改动。12-16 02:30 UTC 是首个有资格槽位；12:16 UTC 检查时仍
  只有 3 次手动 dispatch（`49613476685`、`49520209913`、`49486430048`，均 no-op）与 0 次
  `schedule`，判断为 GitHub 调度延迟/丢弃。**13:42 UTC 首次 `schedule` 实际触发**：run
  `49810506672`（event=schedule，success 22s，head `98443ee`，日志 `No rule changes to publish.`）
  ——即 02:30 UTC 槽延迟 **11h12m**，与 12 月公开仓 7–17h 延迟案例一致，验证 schedule 生效；
  **无需外部 cron 兜底**，继续观察 12-17/12-18 槽位确认稳定性（如需更准时可再加外部
  `workflow_dispatch` 定时器，非必需）。另有手动 dispatch `49807031529` success（no-op）。
  签名密钥在 GitHub secret `RULES_SIGNING_KEY`，本地重建用 `RULES_SIGNING_KEY_FILE` 指向
  离线密钥（不要把私钥提交到仓库）。
- **下一步**：继续观察后续 02:30 UTC 槽位确认延迟/稳定性（12-16 已触发一次，延迟 11h12m）；
  网络稳定时复测 Cloudflare 系站点、Minecraft Akamai IP 池、`skyapi` 业务路径与
  `discuss.dev.twitch.com`（301 目标，当前不在规则域名列表）。主仓（私有）的完整任务清单、
  验收与坑见 `MAINTENANCE.md`（随主仓交接）。
