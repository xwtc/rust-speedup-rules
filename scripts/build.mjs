#!/usr/bin/env node
// Cloud rule pipeline for rust-speedup.
//
// All S302 rule processing happens here, in GitHub Actions: fetch the official INI, decrypt every
// `Json` field with the S302 key, merge the maintained SOOP overlay, and publish a complete
// plaintext rule set (`rules.ini`, with `Caddyfile = ...` fields) plus a signed manifest whose
// `rules.sha256` is the SHA-256 of those plaintext rules. The local app only downloads the
// already-processed rules and compares that SHA; it never decrypts or merges anything itself.
//
// Environment:
//   RULES_SIGNING_KEY       Ed25519 private key in PEM (GitHub Secret; required for publishing)
//   RULES_SIGNING_KEY_FILE  alternative local file with the PEM key
//   RULES_URL               override source URL (default: official S302_rules.ini)
//   FORCE=1                 rebuild even when the upstream hash is unchanged
//   DRY_RUN=1               validate and print, but do not write files

import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const DEFAULT_URL = 'https://www.dogfight360.com/Usbeam/V15/S302_rules.ini';
const RULES_URL = process.env.RULES_URL || DEFAULT_URL;
const OVERLAY_PATH = path.join(ROOT, 'overlay', 's302-soop.ini');
const LATEST_PATH = path.join(ROOT, 'latest.json');
const RULES_FILE = path.join(ROOT, 'rules.ini');
const XOR_KEY = Buffer.from('SteamCommunity 302\x124Vx', 'latin1');
const MIN_APP_VERSION = '0.1.0';
const RULES_SOURCE = 'xwtc/rust-speedup-rules';
// Twitch live HLS segments moved to `<hash>.j.cloudfront.hls.ttvnw.net`. The edge the local
// resolver returns is slow from this network, while the same CloudFront distribution is served
// much faster by the Hong Kong CloudFront edges the CDN probe selects. Keep the inbound host as
// SNI/Host and dial those fixed edges; the app's own CDN ranking only reorders A records of the
// upstream name, so it cannot help a dynamic hash host.
const TWITCH_HLS_HOST = '*.j.cloudfront.hls.ttvnw.net';
const TWITCH_HLS_UPSTREAMS = [
  '13.33.171.18',
  '18.65.14.96',
  '13.33.183.47',
  '13.33.183.119',
  '18.65.14.30',
  '13.33.183.51',
];
const TWITCH_HLS_BLOCK = `https://${TWITCH_HLS_HOST}:{port} {
tls steamcommunity.crt steamcommunity.key
    import PNA_CORS
    reverse_proxy ${TWITCH_HLS_UPSTREAMS.map((ip) => `https://${ip}`).join(' ')} {
    header_up Host {host}
    lb_policy random_choose 2
    lb_try_duration 8s
    lb_try_interval 100ms
    fail_duration 30s
    max_fails 2
    transport http {
    dial_timeout 2s
    tls_timeout 3s
    response_header_timeout 5s
    tls
    tls_insecure_skip_verify
    tls_server_name {host}
    }
    }
}
`;
// Akamai edge front used by S302 for Steam CDN / Steam-hosted pages. Hosts are still routed by
// the original Host header; the TLS SNI is this front domain (S302's "上游域名(Steam相关)").
const STEAM_FRONT = 'img-s-msn-com.akamaized.net';
const STEAM_CDN_UPSTREAMS = [
  'steamuserimages-a.akamaihd.net.edgesuite.net',
  'steamstore-a.akamaihd.net.edgesuite.net',
  'eaassets-a.akamaihd.net.edgesuite.net',
  'steamcommunity-a.akamaihd.net.edgesuite.net',
];
const GOOGLE_AJAX_RELAYS = Array.from({ length: 10 }, (_, i) => `gt${String(i + 1).padStart(2, '0')}.steam302.xyz`);
// CloudFront edge IP used for Twitch hosts that are reset when dialed with their real SNI.
// An IP upstream makes Caddy (Go) and the app's rustls client send no SNI, so CloudFront falls
// back to its default *.cloudfront.net leaf and routes the request by the original Host header.
const TWITCH_CLOUDFRONT_EDGE = '3.167.200.113';
// Akamai edge pools that answered Minecraft's www/help/account hosts directly. S302 points all
// three hosts at the shared img-s-msn-com.akamaized.net front, which now times out for help.
const MINECRAFT_AKAMAI_POOLS = {
  'www.minecraft.net': [
    '23.212.62.72',
    '23.212.62.94',
    '23.200.143.4',
    '23.214.168.115',
    '23.56.227.72',
    '23.206.203.50',
  ],
  'help.minecraft.net': [
    '23.61.246.223',
    '23.61.246.209',
    '23.48.149.11',
    '23.48.149.30',
    '23.219.78.198',
  ],
  // 23.60.96.83 times out its TLS handshake and 23.204.80.11 needs 5s+ TLS, which stalls the
  // proxy; keep the two responsive edges.
  'account.mojang.com': ['23.214.95.211', '23.214.168.118'],
};
// skyapi.onedrive.live.com only answers when SNI is the Microsoft AFD front name; all 22 edge IPs
// S302 ships time out on this network.
const ONEDRIVE_SKYAPI_UPSTREAMS = ['https://150.171.22.11', 'https://13.107.139.11', 'https://13.107.42.13'];
const ONEDRIVE_SKYAPI_SNI = 'common-afd.fe.1drv.com';
// S302 alias/relay hosts observed to be NXDOMAIN or permanently unreachable. Dropping them from
// multi-upstream blocks avoids burning the lb_try budget on dead candidates; blocks that would
// become empty are left untouched.
const DEAD_UPSTREAMS = new Set([
  '1.ghedu.steam302.xyz',
  '2.ghedu.steam302.xyz',
  '1.ghcontent.steam302.xyz',
  '2.ghcontent.steam302.xyz',
  '3.ghcontent.steam302.xyz',
  '3.ghcodel.steam302.xyz',
  '1.ghsp.steam302.xyz',
  'ashelpttv.steam302.xyz',
  'dlds2.steam302.xyz',
  'dldsn3.steam302.xyz',
  'gt01.steam302.xyz',
  'gt02.steam302.xyz',
  'gt03.steam302.xyz',
  'gt04.steam302.xyz',
  'gt05.steam302.xyz',
  'gt08.steam302.xyz',
  'gt09.steam302.xyz',
  'gs08.steam302.xyz',
  'gs09.steam302.xyz',
]);
// Rules S302 keeps off by default because another rule already covers the same hosts (or is the
// preferred variant). Our UI still lists them so they can be enabled explicitly.
const DEFAULT_OFF_RULES = {
  steam_store_unlock: 'Steam_store',
  steam_community_unlock: 'Steam_community',
  steam_api_unlock: 'Steam_API',
  steamchat_unlock: 'steamchat',
  steam_broadcast_redir_unlock: 'Steam_broadcast_redir',
  discord_2: 'discord',
  modio: 'modio_2',
  jsdelivr_fastly: 'jsdelivr_cloudflare',
  nexusmods_ech: 'nexusmods',
};

function fail(message) {
  console.error(`ERROR: ${message}`);
  process.exit(1);
}

function sha256(buffer) {
  return crypto.createHash('sha256').update(buffer).digest('hex');
}

function escapeCaddy(text) {
  return text
    .replace(/\\/g, '\\\\')
    .replace(/\r/g, '\\r')
    .replace(/\n/g, '\\n')
    .replace(/\t/g, '\\t');
}

function unescapeCaddy(text) {
  let out = '';
  for (let i = 0; i < text.length; i += 1) {
    const ch = text[i];
    if (ch !== '\\') {
      out += ch;
      continue;
    }
    const next = text[++i];
    if (next === 'n') out += '\n';
    else if (next === 'r') out += '\r';
    else if (next === 't') out += '\t';
    else if (next === '\\') out += '\\';
    else if (next === undefined) out += '\\';
    else out += `\\${next}`;
  }
  return out;
}

function parseSections(text) {
  const sections = [];
  let current = null;
  for (const raw of text.split(/\r?\n/)) {
    const line = raw.replace(/^\uFEFF/, '');
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith(';') || trimmed.startsWith('#')) continue;
    if (trimmed.startsWith('[') && trimmed.endsWith(']')) {
      current = { name: trimmed.slice(1, -1), entries: [], fields: {} };
      sections.push(current);
      continue;
    }
    if (!current) continue;
    const eq = trimmed.indexOf('=');
    if (eq < 0) {
      current.entries.push(['', trimmed]);
      continue;
    }
    const key = trimmed.slice(0, eq).trim();
    const value = trimmed.slice(eq + 1).trim();
    current.fields[key] = value;
    current.entries.push([key, value]);
  }
  return sections;
}

function findSection(sections, name) {
  return sections.find((s) => s.name.toLowerCase() === name.toLowerCase());
}

function decodeJsonField(encoded, ruleId) {
  let raw;
  try {
    raw = Buffer.from(encoded, 'base64');
  } catch (error) {
    fail(`rule [${ruleId}] Json is not valid base64: ${error.message}`);
  }
  if (!raw.length) fail(`rule [${ruleId}] Json is empty`);
  const decoded = Buffer.alloc(raw.length);
  for (let i = 0; i < raw.length; i += 1) decoded[i] = raw[i] ^ XOR_KEY[i % XOR_KEY.length];
  try {
    return new TextDecoder('utf-8', { fatal: true }).decode(decoded);
  } catch (error) {
    fail(`rule [${ruleId}] Json does not decode to UTF-8: ${error.message}`);
  }
}

function domainsOf(section) {
  return (section.fields.Domain || '')
    .split(/[,\s]+/)
    .map((d) => d.trim().replace(/^\*\./, '').toLowerCase())
    .filter(Boolean);
}

// Decrypt every `Json = ...` field into a plaintext `Caddyfile = ...` field (escaped newlines),
// so the published rules are complete plaintext and carry no XOR/base64 payloads.
function plaintextSections(sections) {
  return sections.map((section) => {
    const entries = [];
    const fields = {};
    let caddy = '';
    for (const [key, value] of section.entries) {
      if (key && key.toLowerCase() === 'json' && value) {
        caddy = decodeJsonField(value, section.name);
        const escaped = escapeCaddy(caddy);
        entries.push(['Caddyfile', escaped]);
        fields.Caddyfile = escaped;
      } else {
        entries.push([key, value]);
        if (key) fields[key] = value;
      }
    }
    return { name: section.name, entries, fields, caddy };
  });
}

function setCaddy(section, caddy) {
  section.caddy = caddy;
  const escaped = escapeCaddy(caddy);
  section.fields.Caddyfile = escaped;
  for (const entry of section.entries) {
    if (entry[0] && entry[0].toLowerCase() === 'caddyfile') entry[1] = escaped;
  }
}

// Update or append a plain INI field while keeping both the parsed fields and rendered entries
// in sync (Domain and quic live outside the Caddyfile body).
function setField(section, key, value) {
  const lower = key.toLowerCase();
  section.fields[key] = value;
  const entry = section.entries.find(([name]) => name && name.toLowerCase() === lower);
  if (entry) entry[1] = value;
  else section.entries.push([key, value]);
}

function indentOf(line) {
  return line.slice(0, line.length - line.trimStart().length);
}

function enableInsecure(lines) {
  if (lines.some((line) => /^\s*tls_insecure_skip_verify\s*$/.test(line))) return lines;
  const out = lines.slice();
  const transport = out.findIndex((line) => /^\s*transport\s+http\s*\{\s*$/.test(line));
  if (transport >= 0) {
    for (let i = transport + 1; i < out.length; i += 1) {
      if (/^\s*tls\s*$/.test(out[i])) {
        out.splice(i + 1, 0, `${indentOf(out[i])}tls_insecure_skip_verify`);
        return out;
      }
      if (/^\s*\}\s*$/.test(out[i])) break;
    }
  }
  let last = out.length - 1;
  while (last >= 0 && out[last].trim() === '') last -= 1;
  out.splice(last, 0, '    tls_insecure_skip_verify');
  return out;
}

function appendUpstream(lines, url) {
  return lines.map((line) => {
    if (!/^\s*reverse_proxy\s/.test(line) || line.includes(url)) return line;
    const indent = indentOf(line);
    const suffix = line.trim().endsWith('{') ? ' {' : '';
    const body = line
      .trim()
      .replace(/^reverse_proxy\s*/, '')
      .replace(/\s*\{\s*$/, '')
      .trim();
    return `${indent}reverse_proxy ${body} ${url}${suffix}`;
  });
}

// Drop an upstream SNI override so the TLS server name falls back to the upstream host. With an
// IP upstream that means no SNI is sent at all.
function dropTlsServerName(lines) {
  return lines.filter((line) => !/^\s*tls_server_name\s/.test(line));
}

// Keep the inbound host as the upstream Host header (needed when the upstream is a front/edge
// that selects the backend by Host). Existing `header_up Host ...` lines are left untouched.
function ensureHostHeader(lines) {
  if (lines.some((line) => /^\s*header_up\s+Host\s/i.test(line))) return lines;
  const index = lines.findIndex((line) => /^\s*reverse_proxy\s/.test(line));
  if (index < 0) return lines;
  const out = lines.slice();
  out.splice(index + 1, 0, `${indentOf(lines[index])}header_up Host {host}`);
  return out;
}

// Replace every upstream URL on the block's reverse_proxy line, keeping any matcher/args.
function setUpstreams(lines, urls) {
  return lines.map((line) => {
    if (!/^\s*reverse_proxy\s/.test(line)) return line;
    const indent = indentOf(line);
    const suffix = line.trim().endsWith('{') ? ' {' : '';
    const tokens = line
      .trim()
      .replace(/^reverse_proxy\s*/, '')
      .replace(/\s*\{\s*$/, '')
      .split(/\s+/)
      .filter(Boolean);
    const kept = tokens.filter((token) => !token.startsWith('http'));
    return `${indent}reverse_proxy ${[...kept, ...urls].join(' ')}${suffix}`;
  });
}

// Set (or add) the upstream TLS server name; new lines go right after `tls` in the transport
// block, or after reverse_proxy when the block has no transport section.
function setTlsServerName(lines, name) {
  let replaced = false;
  const out = lines.map((raw) => {
    if (!/^\s*tls_server_name\s/.test(raw)) return raw;
    replaced = true;
    return `${indentOf(raw)}tls_server_name ${name}`;
  });
  if (replaced) return out;
  const tls = out.findIndex((line) => /^\s*tls\s*$/.test(line));
  const index = tls >= 0 ? tls : out.findIndex((line) => /^\s*reverse_proxy\s/.test(line));
  if (index < 0) return out;
  out.splice(index + 1, 0, `${indentOf(out[index])}tls_server_name ${name}`);
  return out;
}

// Dial one S302 relay under its own relay SNI: the relay certificate matches the relay name,
// while the original Host header still selects the target site.
function pinRelay(lines, relay) {
  return enableInsecure(setTlsServerName(setUpstreams(lines, [`https://${relay}`]), relay));
}

function replaceUpstreams(lines, urls, replacement) {
  return lines.map((line) => {
    if (!/^\s*reverse_proxy\s/.test(line)) return line;
    const indent = indentOf(line);
    const suffix = line.trim().endsWith('{') ? ' {' : '';
    const tokens = line
      .trim()
      .replace(/^reverse_proxy\s*/, '')
      .replace(/\s*\{\s*$/, '')
      .split(/\s+/)
      .filter(Boolean);
    let changed = false;
    const next = tokens.map((token) => {
      if (urls.some((url) => token === url || token.startsWith(`${url}/`))) {
        changed = true;
        return replacement;
      }
      return token;
    });
    return changed ? `${indent}reverse_proxy ${[...new Set(next)].join(' ')}${suffix}` : line;
  });
}

function pruneDeadUpstreams(lines) {
  return lines.map((line) => {
    if (!/^\s*reverse_proxy\s/.test(line)) return line;
    const indent = indentOf(line);
    const suffix = line.trim().endsWith('{') ? ' {' : '';
    const tokens = line
      .trim()
      .replace(/^reverse_proxy\s*/, '')
      .replace(/\s*\{\s*$/, '')
      .split(/\s+/)
      .filter(Boolean);
    let urls = 0;
    const kept = tokens.filter((token) => {
      if (!token.startsWith('http')) return true;
      urls += 1;
      const host = token.replace(/^https?:\/\//, '').split('/')[0].split(':')[0];
      return !DEAD_UPSTREAMS.has(host);
    });
    const urlsKept = kept.filter((token) => token.startsWith('http')).length;
    if (urls === 0 || urlsKept === 0 || urlsKept === urls) return line;
    return `${indent}reverse_proxy ${kept.join(' ')}${suffix}`;
  });
}

// Rewrite one top-level Caddy block. All host/port/header/matcher semantics stay in the rule;
// only upstream selection is repaired where the S302 rule depends on unreachable CDN edges.
function fixBlock(block, ruleId) {
  const text = block.join('\n');
  const lines = block.slice();
  // S302 shares one Akamai/Steam front across www/help/account; help times out there. Split the
  // block per host and dial each host's reachable Akamai edge IP pool. Run this before the generic
  // Steam-front rewrite, which would otherwise turn the shared block into img-s-msn-*.akamaized.net.
  if (ruleId.toLowerCase() === 'minecraft') {
    const hosts = Object.keys(MINECRAFT_AKAMAI_POOLS);
    const shared = hosts.every((host) => lines[0].includes(`https://${host}:`));
    const oldFront =
      text.includes('img-s-msn-com.akamaized.net') ||
      (text.includes('steamuserimages-a.akamaihd.net.edgesuite.net') &&
        text.includes('{up_stream_domain}'));
    if (shared && oldFront) {
      const out = [];
      for (const host of hosts) {
        const ips = MINECRAFT_AKAMAI_POOLS[host];
        out.push(
          `https://${host}:{port} {`,
          '    tls steamcommunity.crt steamcommunity.key',
          `    reverse_proxy ${ips.map((ip) => `https://${ip}`).join(' ')} {`,
          '    header_up Host {host}',
          '    lb_policy random_choose 2',
          '    lb_try_duration 8s',
          '    lb_try_interval 100ms',
          '    fail_duration 30s',
          '    max_fails 2',
          '    unhealthy_latency 3s',
          '    unhealthy_status 5xx',
          '    transport http {',
          '    dial_timeout 2s',
          '    tls_timeout 3s',
          '    response_header_timeout 5s',
          '    tls',
          '    tls_insecure_skip_verify',
          '    tls_server_name {host}',
          '    }',
          '    }',
          '}',
          '',
        );
      }
      return out;
    }
  }
  const hasSteamCdn = STEAM_CDN_UPSTREAMS.some((host) => text.includes(`://${host}`));
  const steamFront =
    hasSteamCdn &&
    (/^\s*dynamic a\s/m.test(text) || /tls_server_name\s+"?\{up_stream_domain\}"?/.test(text));
  if (steamFront) {
    // S302 resolves the Steam CDN CNAMEs to Akamai edge IPs but uses the Akamai front SNI.
    // Pinning to img-s-msn-com.akamaized.net reproduces that behavior without dead IPs.
    // Cloudflare/Fastly Steam CDN hosts and Spotify's scdn.co are reachable directly and must
    // keep their own SNI; sending them to the Akamai front only produces 400/403.
    let target = STEAM_FRONT;
    if (ruleId === 'imgfix' && /cloudflare\.steamstatic\.com/.test(text)) {
      target = 'cdn.cloudflare.steamstatic.com';
    } else if (ruleId === 'imgfix_fastly') {
      target = 'cdn.fastly.steamstatic.com';
    } else if (ruleId === 'Spotify') {
      target = 'i.scdn.co';
    }
    const out = [];
    let hasHostHeader = false;
    let reverseIndent = '    ';
    let changedAny = false;
    for (const raw of lines) {
      const trimmed = raw.trim();
      const indent = indentOf(raw);
      if (/^reverse_proxy\s/.test(trimmed)) {
        reverseIndent = indent;
        const suffix = trimmed.endsWith('{') ? ' {' : '';
        const body = trimmed.replace(/^reverse_proxy\s*/, '').replace(/\s*\{\s*$/, '');
        const tokens = body.split(/\s+/).filter(Boolean);
        const rewritten = [];
        let replaced = false;
        for (const token of tokens) {
          if (token.startsWith('http')) {
            const host = token.replace(/^https?:\/\//, '').split('/')[0].split(':')[0];
            if (STEAM_CDN_UPSTREAMS.includes(host)) {
              if (!rewritten.includes(`https://${target}`)) {
                rewritten.push(`https://${target}`);
              }
              replaced = true;
              continue;
            }
          }
          rewritten.push(token);
        }
        if (replaced) {
          changedAny = true;
          out.push(`${indent}reverse_proxy ${rewritten.join(' ')}${suffix}`);
        } else {
          out.push(raw);
        }
        continue;
      }
      if (changedAny && /^dynamic a\s/.test(trimmed)) continue;
      if (changedAny && /^tls_server_name\s/.test(trimmed)) {
        out.push(`${indent}tls_server_name ${target}`);
        continue;
      }
      if (/^header_up\s+Host\s/i.test(trimmed)) hasHostHeader = true;
      out.push(raw);
    }
    if (changedAny && !hasHostHeader) {
      const index = out.findIndex((line) => line.trim().startsWith('reverse_proxy '));
      if (index >= 0) out.splice(index + 1, 0, `${reverseIndent}header_up Host {host}`);
    }
    if (changedAny) return out;
  }
  // gcore.jsdelivr.net now resolves to Cloudflare (blocked on this network); fastly.jsdelivr.net
  // serves the same content and accepts Host: cdn.jsdelivr.net.
  if (ruleId.toLowerCase().startsWith('jsdelivr_')) {
    const out = [];
    let hasTlsName = false;
    for (const raw of lines) {
      const trimmed = raw.trim();
      const indent = indentOf(raw);
      if (/^reverse_proxy\s/.test(trimmed)) {
        out.push(`${indent}reverse_proxy https://fastly.jsdelivr.net${trimmed.endsWith('{') ? ' {' : ''}`);
        continue;
      }
      if (/^tls_server_name\s/.test(trimmed)) {
        out.push(`${indent}tls_server_name fastly.jsdelivr.net`);
        hasTlsName = true;
        continue;
      }
      out.push(raw);
    }
    if (!hasTlsName) {
      const index = out.findIndex((line) => line.trim().startsWith('reverse_proxy '));
      if (index >= 0) out.splice(index + 1, 0, '    tls_server_name fastly.jsdelivr.net');
    }
    return out;
  }
  // The old USTC ajax proxy is gone. S302's Google relays work with SNI translate.google.cn and
  // the original Host header.
  if (ruleId.toLowerCase() === 'googleapis_ajax') {
    const out = [];
    let hasTlsName = false;
    for (const raw of lines) {
      const trimmed = raw.trim();
      const indent = indentOf(raw);
      if (/^reverse_proxy\s/.test(trimmed)) {
        out.push(
          `${indent}reverse_proxy ${GOOGLE_AJAX_RELAYS.map((host) => `https://${host}`).join(' ')}${trimmed.endsWith('{') ? ' {' : ''}`,
        );
        continue;
      }
      if (/^header_up\s+Host\s/i.test(trimmed)) {
        out.push(`${indent}header_up Host {host}`);
        continue;
      }
      if (/^tls_server_name\s/.test(trimmed)) {
        out.push(`${indent}tls_server_name translate.google.cn`);
        hasTlsName = true;
        continue;
      }
      out.push(raw);
    }
    if (!hasTlsName) {
      const index = out.findIndex((line) => line.trim().startsWith('reverse_proxy '));
      if (index >= 0) out.splice(index + 1, 0, '    tls_server_name translate.google.cn');
    }
    return out;
  }
  // Vercel's cname target is blocked on some networks; the main vercel.com edge serves
  // vercel.app/vercel.com and Vercel-hosted custom domains by Host header.
  if (text.includes('cname.vercel-dns.com')) {
    return lines.map((raw) =>
      raw
        .replaceAll('https://cname.vercel-dns.com', 'https://vercel.com')
        .replaceAll('tls_server_name cname.vercel-dns.com', 'tls_server_name vercel.com'),
    );
  }
  // Steam Cloud's block lists raw Google IPs that are blocked on some ISPs; keep the working
  // domain upstreams only.
  if (ruleId.toLowerCase() === 'steam_cloud_google') {
    return lines.map((raw) => {
      if (!raw.trim().startsWith('reverse_proxy ')) return raw;
      const indent = indentOf(raw);
      const suffix = raw.trim().endsWith('{') ? ' {' : '';
      const tokens = raw
        .trim()
        .replace(/^reverse_proxy\s*/, '')
        .replace(/\s*\{\s*$/, '')
        .split(/\s+/)
        .filter(Boolean);
      const kept = tokens.filter((token) => {
        if (!token.startsWith('http')) return true;
        const host = token.replace(/^https?:\/\//, '').split('/')[0].split(':')[0];
        return host !== 'chromedriver.storage.googleapis.com' && !/^\d+\.\d+\.\d+\.\d+$/.test(host);
      });
      return `${indent}reverse_proxy ${kept.join(' ')}${suffix}`;
    });
  }
  // GitHub's alias blocks mostly tolerate SNI "Github"; raw.* and support.* no longer answer the
  // target SNI (reset/timeout) and only work when SNI is the S302 relay name itself.
  if (ruleId.toLowerCase() === 'github') {
    const out = lines.map((raw) =>
      raw.replace(/tls_server_name\s+"?Github"?\s*$/, 'tls_server_name {host}'),
    );
    if (
      /^https:\/\/raw\.githubusercontent\.com:/m.test(text) &&
      text.includes('2.ghcontent.steam302.xyz') &&
      text.includes('4.ghcontent.steam302.xyz')
    ) {
      return pinRelay(out, '4.ghcontent.steam302.xyz');
    }
    // support.github.com's ghsp relays are slow/flaky (each relay needs its own SNI); the
    // ghcontent Fastly relay serves support.github.com quickly under its relay SNI and is the
    // same upstream the raw block uses.
    if (
      /^https:\/\/support\.github\.com:/m.test(text) &&
      (text.includes('2.ghsp.steam302.xyz') || text.includes('4.ghcontent.steam302.xyz'))
    ) {
      return pinRelay(out, '4.ghcontent.steam302.xyz');
    }
    return out;
  }
  // S302's `127.0.0.1:{f_listen_port}` placeholder means "fall back to this rule's direct
  // origin", not a real local upstream. Use the block's first host instead.
  if (text.includes('127.0.0.1:{f_listen_port}')) {
    const match = lines[0].match(/https?:\/\/([^\s:{]+)/);
    if (match) {
      const direct = match[1].replace(/^\*\./, '');
      return lines.map((raw) =>
        raw.replaceAll('https://127.0.0.1:{f_listen_port}', `https://${direct}`),
      );
    }
  }
  const rule = ruleId.toLowerCase();
  // TLS chain/SNI mismatches on CNAME-fronted blocks: S302 ships these with commented-out
  // skip-verify; enable it where the origin certificate does not match the upstream SNI.
  if (
    rule === 'huggingface' &&
    (text.includes('statuspage.betteruptime.com') ||
      text.includes('hugging-face.customdomains.okta.com'))
  ) {
    return enableInsecure(lines);
  }
  if (rule === 'yandex_disk' && text.includes('api.disk.yandex.net')) {
    return enableInsecure(lines);
  }
  // hf.co bare host is directly reachable; keep CloudFront fronts for the wildcard hosts.
  if (
    rule === 'huggingface_download' &&
    text.includes('c.media-amazon.com') &&
    text.includes('*.hf.co')
  ) {
    return appendUpstream(lines, 'https://hf.co');
  }
  if (rule === 'twitch') {
    if (/^https:\/\/id\.twitch\.tv:/m.test(text)) {
      const out = replaceUpstreams(
        lines,
        ['https://2973c6ca0e111662ed293b57dbae9fbf.steam302.xyz'],
        'https://twitch.map.fastly.net',
      );
      return out.map((line) =>
        line.replace(/tls_server_name\s+"?ttv"?\s*$/, 'tls_server_name twitch.map.fastly.net'),
      );
    }
    if (/^https:\/\/usher\.ttvnw\.net:/m.test(text)) {
      return replaceUpstreams(
        lines,
        ['https://634d6519809b2734de8cc8aa317c7f28.steam302.xyz'],
        'https://usher.ttvnw.net',
      );
    }
    if (/^https:\/\/extensions-discovery-images\.twitch\.tv:/m.test(text)) {
      return replaceUpstreams(
        lines,
        [
          'https://c.media-amazon.com',
          'https://ml.media-amazon.com',
          'https://a0.awsstatic.com',
          'https://pv.media-amazon.com',
        ],
        'https://d3m1uefep57n8q.cloudfront.net',
      );
    }
    if (/^https:\/\/assets\.help\.twitch\.tv:/m.test(text)) {
      return lines.map((line) =>
        line
          .replaceAll('https://ashelpttv.steam302.xyz', 'https://asttv.steam302.xyz')
          .replaceAll('ashelpttv.steam302.xyz', 'asttv.steam302.xyz'),
      );
    }
    // Twitch's CloudFront hosts are reset by their own SNI on this network, while CloudFront's
    // default *.cloudfront.net edge still routes by Host when no SNI is sent. Pin the edge IP
    // (IP upstream => no SNI) and keep the original Host header.
    if (
      /^https:\/\/pubsub-edge\.twitch\.tv:/m.test(text) &&
      text.includes('https://890c88446f94f25bd32a3f1e0df6c120.steam302.xyz')
    ) {
      return ensureHostHeader(
        replaceUpstreams(
          dropTlsServerName(lines),
          ['https://890c88446f94f25bd32a3f1e0df6c120.steam302.xyz'],
          `https://${TWITCH_CLOUDFRONT_EDGE}`,
        ),
      );
    }
    if (
      /^https:\/\/discuss\.dev\.twitch\.tv:/m.test(text) &&
      text.includes('https://522c432cc10e237a02fa1d6481d7d247.steam302.xyz')
    ) {
      return ensureHostHeader(
        replaceUpstreams(
          dropTlsServerName(lines),
          ['https://522c432cc10e237a02fa1d6481d7d247.steam302.xyz'],
          `https://${TWITCH_CLOUDFRONT_EDGE}`,
        ),
      );
    }
    // irc-ws-r.chat.twitch.tv no longer has a public DNS target, but Twitch's IRC edge accepts
    // the vhost on Host; irc-ws.chat.twitch.tv already uses the same websocket-9 edge.
    if (
      /^https:\/\/irc-ws-r\.chat\.twitch\.tv:/m.test(text) &&
      text.includes('https://065f67277ae87878fffaa60519b3ee5c.steam302.xyz')
    ) {
      return dropTlsServerName(
        replaceUpstreams(
          lines,
          ['https://065f67277ae87878fffaa60519b3ee5c.steam302.xyz'],
          'https://websocket-9.us-west-2.prod.twitchircedge.twitch.a2z.com',
        ),
      );
    }
    // Deliberately not rewritten:
    // - passport.twitch.tv: the real CloudFront distribution itself is broken worldwide. DoH gives
    //   54.239.180.x, and both an empty-SNI Host dial and public check-host probes (HU/PT/AZ/CH)
    //   get CloudFront 502 "wasn't able to resolve the origin domain name", so no upstream can
    //   return a non-502.
    // - id-cdn.twitch.tv: no public A record (DoH NODATA, check-host NXDOMAIN from HK/PL/RU/US) and
    //   CloudFront answers 403 "Bad request" for the unconfigured host, so the host has no origin.
  }
  // skyapi.onedrive.live.com answers only when SNI is the Microsoft AFD front name; all 22 edge
  // IPs S302 ships time out. 150.171.x/13.107.x + front SNI reach the edge (HTTP 400 on /).
  if (rule === 'onedrive') {
    if (
      /^https:\/\/skyapi\.onedrive\.live\.com:/m.test(text) &&
      text.includes('https://131.253.14.227')
    ) {
      const out = setTlsServerName(
        setUpstreams(lines, ONEDRIVE_SKYAPI_UPSTREAMS),
        ONEDRIVE_SKYAPI_SNI,
      ).map((raw) =>
        /^\s*lb_policy\s+random_choose\s+\d+/.test(raw)
          ? `${indentOf(raw)}lb_policy random_choose 2`
          : raw,
      );
      return enableInsecure(out);
    }
  }
  // parsec combines a websocket-scoped reverse_proxy with a default one; our route table keeps
  // one route per site block, so drop the scoped matcher (same upstream pool/headers) to let
  // normal HTTP requests match too.
  if (rule === 'parsec') {
    return lines.map((line) => line.replace(/reverse_proxy\s+@websockets\s+/, 'reverse_proxy '));
  }
  return lines;
}

function fixCaddy(text, ruleId) {
  const lines = text.split('\n');
  const out = [];
  let index = 0;
  while (index < lines.length) {
    const line = lines[index];
    const trimmed = line.trim();
    if (trimmed.startsWith('http') && trimmed.endsWith('{')) {
      let depth = 0;
      const block = [];
      for (; index < lines.length; index += 1) {
        block.push(lines[index]);
        // Comments may contain unbalanced braces (e.g. a commented-out reverse_proxy block);
        // never let those affect block boundaries.
        const code = lines[index].split('#')[0];
        depth += (code.match(/\{/g) || []).length - (code.match(/\}/g) || []).length;
        if (depth <= 0) {
          index += 1;
          break;
        }
      }
      out.push(...pruneDeadUpstreams(fixBlock(block, ruleId)));
      continue;
    }
    out.push(line);
    index += 1;
  }
  return out.join('\n');
}

function applyRuleFixups(sections) {
  for (const section of sections) {
    if (!section.caddy) continue;
    let fixed = fixCaddy(section.caddy, section.name);
    let changed = fixed !== section.caddy;
    if (section.name.toLowerCase() === 'twitch') {
      if (!fixed.includes(`https://${TWITCH_HLS_HOST}:{port}`)) {
        fixed = `${fixed.replace(/\s+$/, '')}\n\n${TWITCH_HLS_BLOCK}`;
        changed = true;
      }
      const domain = (section.fields.Domain || '').trim();
      if (!domain.split(/[,\s]+/).some((item) => item.toLowerCase() === TWITCH_HLS_HOST)) {
        setField(section, 'Domain', domain ? `${domain},${TWITCH_HLS_HOST}` : TWITCH_HLS_HOST);
        changed = true;
      }
      if ((section.fields.quic || '').trim() !== '0') {
        // QUIC-first probes the first HTTPS upstream for up to 1.8s on bodyless GETs; HLS
        // segments are exactly that shape, so keep Twitch on TCP (Fastly/CDN edges are fast).
        setField(section, 'quic', '0');
        changed = true;
      }
    }
    if (changed) {
      setCaddy(section, fixed);
      console.log(`fixup: ${section.name} upstreams repaired`);
    }
  }
}

function analyzePlain(sections) {
  const rules = [];
  const helpers = [];
  for (const section of sections) {
    if (!section.caddy) continue;
    const domains = domainsOf(section);
    if (domains.length) {
      rules.push({ id: section.name, title: (section.fields.Title || '').trim(), domains, caddy: section.caddy });
    } else {
      helpers.push(section.name);
    }
  }
  return { rules, helpers };
}

function renderSections(sections, skipNames) {
  const skip = new Set(skipNames.map((name) => name.toLowerCase()));
  let out = '';
  for (const section of sections) {
    if (skip.has(section.name.toLowerCase())) continue;
    out += `\n[${section.name}]\n`;
    for (const [key, value] of section.entries) {
      out += key ? `${key} = ${value}\n` : `${value}\n`;
    }
  }
  return out;
}

function buildPlainIni(officialSections, overlaySections, version, enabled) {
  let out = `[Rules]\nLast_update=${version}\nenabled=${enabled.join(',')}\n`;
  out += renderSections(officialSections, ['Rules', 'ICON']);
  out += renderSections(overlaySections, ['Rules', 'ICON']);
  out += '\n[ICON]\n';
  for (const section of overlaySections) {
    if (!section.caddy) continue;
    out += `${section.fields.icon || section.name}=\n`;
  }
  return out;
}

function unique(values) {
  return [...new Set(values)];
}

function decodeManifest(manifest) {
  const payloadBytes = Buffer.from(String(manifest.payload || ''), 'base64');
  if (sha256(payloadBytes) !== manifest.payloadSha256) fail('existing latest.json payload hash mismatch');
  return { payloadBytes, payload: JSON.parse(payloadBytes.toString('utf8')) };
}

function signManifest(payloadBytes) {
  const keyPem =
    process.env.RULES_SIGNING_KEY ||
    (process.env.RULES_SIGNING_KEY_FILE ? fs.readFileSync(process.env.RULES_SIGNING_KEY_FILE, 'utf8') : '');
  if (!keyPem.trim()) fail('RULES_SIGNING_KEY (or RULES_SIGNING_KEY_FILE) is required');
  const privateKey = crypto.createPrivateKey(keyPem);
  if (privateKey.asymmetricKeyType !== 'ed25519') {
    fail(`signing key is ${privateKey.asymmetricKeyType}, expected ed25519`);
  }
  const publicKey = crypto.createPublicKey(privateKey);
  const raw = publicKey.export({ type: 'spki', format: 'der' });
  const rawPub = raw.subarray(raw.length - 32).toString('hex');
  const signature = crypto.sign(null, payloadBytes, privateKey);
  const manifest = {
    schemaVersion: 1,
    payload: payloadBytes.toString('base64'),
    payloadSha256: sha256(payloadBytes),
    signature: signature.toString('base64'),
  };
  if (!crypto.verify(null, payloadBytes, publicKey, signature)) fail('generated signature did not verify');
  return { manifest, publicKeyHex: rawPub };
}

function previousRuleIds(previousPayload) {
  if (!previousPayload?.snapshot?.path) return null;
  const file = path.join(ROOT, previousPayload.snapshot.path);
  if (!fs.existsSync(file)) return null;
  try {
    const snapshot = JSON.parse(fs.readFileSync(file, 'utf8'));
    if (typeof snapshot.ini !== 'string') return null;
    const rules = new Set();
    for (const section of parseSections(snapshot.ini)) {
      const hasCaddy = 'Caddyfile' in section.fields || 'Json' in section.fields;
      if (hasCaddy && domainsOf(section).length) rules.add(section.name.toLowerCase());
    }
    return rules;
  } catch {
    return null;
  }
}

function hostsAndUpstreams(rules) {
  const hosts = new Set();
  const upstreams = new Set();
  for (const rule of rules) {
    for (const domain of rule.domains) hosts.add(domain);
    for (const match of rule.caddy.matchAll(/https?:\/\/[^\s{}"']+/g)) upstreams.add(match[0]);
  }
  return { hosts: hosts.size, upstreams: upstreams.size };
}

async function main() {
  const response = await fetch(RULES_URL, {
    headers: { 'user-agent': 'rust-speedup/0.1' },
    signal: AbortSignal.timeout(30000),
  });
  if (!response.ok) fail(`download failed from ${RULES_URL}: HTTP ${response.status}`);
  const officialBytes = Buffer.from(await response.arrayBuffer());
  if (officialBytes.length > 8 * 1024 * 1024) fail(`official rules exceed 8 MB: ${officialBytes.length}`);
  const upstreamSha = sha256(officialBytes);
  console.log(`official: ${officialBytes.length} bytes, sha256 ${upstreamSha}`);

  let previous = null;
  if (fs.existsSync(LATEST_PATH)) {
    try {
      previous = decodeManifest(JSON.parse(fs.readFileSync(LATEST_PATH, 'utf8')));
    } catch (error) {
      console.warn(`ignoring unreadable existing latest.json: ${error.message}`);
    }
  }
  if (
    previous &&
    process.env.FORCE !== '1' &&
    previous.payload?.upstream?.sha256 === upstreamSha &&
    fs.existsSync(RULES_FILE) &&
    fs.existsSync(path.join(ROOT, previous.payload.snapshot?.path || ''))
  ) {
    console.log(`unchanged: upstream ${previous.payload.upstream.version} (${upstreamSha.slice(0, 12)})`);
    return;
  }

  const officialRaw = parseSections(officialBytes.toString('utf8'));
  const rulesSection = findSection(officialRaw, 'Rules');
  if (!rulesSection) fail('official rules have no [Rules] section');
  const version = String(rulesSection.fields.Last_update || '').trim();
  if (!/^\d+$/.test(version)) fail(`[Rules] Last_update is not numeric: ${JSON.stringify(version)}`);

  const officialSections = plaintextSections(officialRaw);
  const overlayRaw = parseSections(fs.readFileSync(OVERLAY_PATH, 'utf8'));
  const overlaySections = plaintextSections(overlayRaw);
  applyRuleFixups(officialSections);
  applyRuleFixups(overlaySections);
  const official = analyzePlain(officialSections);
  const overlay = analyzePlain(overlaySections);
  if (official.rules.length < 40) fail(`suspiciously few official rules: ${official.rules.length}`);
  if (overlay.rules.length !== 1 || overlay.rules[0].id.toLowerCase() !== 'sooplive') {
    fail(`overlay must contain exactly one sooplive rule, got: ${overlay.rules.map((r) => r.id).join(',')}`);
  }
  const officialIds = new Set();
  for (const rule of official.rules) {
    const key = rule.id.toLowerCase();
    if (officialIds.has(key)) fail(`duplicate official rule id: ${rule.id}`);
    officialIds.add(key);
    if (!rule.title) fail(`rule [${rule.id}] has no Title`);
    if (!rule.caddy.trim()) fail(`rule [${rule.id}] has empty Caddyfile`);
  }
  for (const required of ['github', 'twitch', 'Steam_store']) {
    if (!officialIds.has(required.toLowerCase())) fail(`required official rule [${required}] is missing`);
  }
  const enabledOfficial = unique(
    String(rulesSection.fields.enabled || '')
      .split(',')
      .map((id) => id.trim())
      .filter(Boolean),
  );
  if (!enabledOfficial.length) fail('[Rules] enabled list is empty');
  for (const id of enabledOfficial) {
    if (!officialIds.has(id.toLowerCase())) fail(`enabled rule [${id}] has no section`);
  }
  const overlayIds = overlay.rules.map((rule) => rule.id);
  const allRules = [...official.rules, ...overlay.rules];
  const counts = hostsAndUpstreams(allRules);

  if (previous?.payload?.ruleCounts) {
    const before = previous.payload.ruleCounts;
    if (Number(before.official) && official.rules.length < Math.floor(Number(before.official) * 0.8)) {
      fail(`official rule count dropped sharply: ${before.official} -> ${official.rules.length}`);
    }
    if (Number(before.hosts) && counts.hosts < Math.floor(Number(before.hosts) * 0.7)) {
      fail(`host count dropped sharply: ${before.hosts} -> ${counts.hosts}`);
    }
  }

  const enabled = unique([...enabledOfficial, ...overlayIds]);
  const defaultEnabled = enabled.filter((id) => !Object.hasOwn(DEFAULT_OFF_RULES, id.toLowerCase()));
  const rulesIni = buildPlainIni(officialSections, overlaySections, version, enabled);
  const rulesBytes = Buffer.from(rulesIni, 'utf8');
  const rulesSha = sha256(rulesBytes);

  // Sanity-check the published plaintext: every rule must round-trip through the INI syntax and
  // carry a decoded Caddyfile; no encrypted `Json` field may remain.
  const roundtripSections = parseSections(rulesIni);
  if (roundtripSections.some((section) => 'Json' in section.fields)) {
    fail('plaintext rules still contain an encrypted Json field');
  }
  const roundtripRules = [];
  for (const section of roundtripSections) {
    if (!('Caddyfile' in section.fields)) continue;
    const caddy = unescapeCaddy(section.fields.Caddyfile);
    if (domainsOf(section).length) {
      if (!caddy.trim()) fail(`rule [${section.name}] has an empty plaintext Caddyfile`);
      roundtripRules.push(section.name);
    }
  }
  if (roundtripRules.length !== allRules.length) {
    fail(`plaintext roundtrip mismatch: ${roundtripRules.length} != ${allRules.length}`);
  }
  if (new Set(roundtripRules.map((id) => id.toLowerCase())).size !== allRules.length) {
    fail('plaintext rules have duplicate ids');
  }

  const shortSha = upstreamSha.slice(0, 8);
  const snapshotVersion = `${version}-${shortSha}`;
  const snapshot = {
    schemaVersion: 1,
    metadata: {
      version,
      sha256: upstreamSha,
      size: officialBytes.length,
      source: RULES_URL,
      reference: RULES_SOURCE,
      rulesSha256: rulesSha,
      rulesSize: rulesBytes.length,
    },
    officialRuleCount: official.rules.length,
    overlayRuleCount: overlay.rules.length,
    enabled,
    defaultEnabled,
    alternatives: DEFAULT_OFF_RULES,
    ini: rulesIni,
  };
  const snapshotBytes = Buffer.from(JSON.stringify(snapshot, null, 2) + '\n');
  const snapshotSha = sha256(snapshotBytes);
  const snapshotFile = `snapshots/snapshot-${version}-${shortSha}.json`;

  const previousIds = previousRuleIds(previous?.payload);
  let changelog;
  if (previousIds) {
    const currentIds = new Set(allRules.map((rule) => rule.id.toLowerCase()));
    const added = [...currentIds].filter((id) => !previousIds.has(id));
    const removed = [...previousIds].filter((id) => !currentIds.has(id));
    changelog = [
      `# Rules ${snapshotVersion}`,
      '',
      `- Upstream: ${previous.payload.upstream.version} → ${version}`,
      `- Plaintext rules SHA-256: ${previous.payload.rules?.sha256 || '(unknown)'} → ${rulesSha}`,
      `- Official rules: ${previous.payload.ruleCounts.official} → ${official.rules.length}`,
      `- Overlay rules: ${overlay.rules.length}`,
      `- Enabled rules: ${enabled.length}`,
      `- Hosts: ${previous.payload.ruleCounts.hosts} → ${counts.hosts}`,
      `- Upstreams: ${previous.payload.ruleCounts.upstreams} → ${counts.upstreams}`,
      `- Added rules: ${added.length ? added.join(', ') : '(none)'}`,
      `- Removed rules: ${removed.length ? removed.join(', ') : '(none)'}`,
      '',
    ].join('\n');
  } else {
    changelog = [
      `# Rules ${snapshotVersion}`,
      '',
      '- Initial cloud snapshot: official rules decrypted with the S302 key and SOOP overlay merged.',
      `- Upstream: ${version} (${upstreamSha})`,
      `- Plaintext rules SHA-256: ${rulesSha}`,
      `- Official rules: ${official.rules.length}; overlay: ${overlay.rules.length}; enabled: ${enabled.length}`,
      `- Hosts: ${counts.hosts}; upstreams: ${counts.upstreams}`,
      '',
    ].join('\n');
  }
  const changelogFile = `changelog/${version}.md`;

  const payload = {
    schemaVersion: 1,
    channel: 'stable',
    version: snapshotVersion,
    upstream: { version, sha256: upstreamSha, size: officialBytes.length, source: RULES_URL },
    rules: { sha256: rulesSha, size: rulesBytes.length },
    snapshot: { path: snapshotFile, sha256: snapshotSha, size: snapshotBytes.length },
    ruleCounts: {
      official: official.rules.length,
      overlay: overlay.rules.length,
      enabled: enabled.length,
      hosts: counts.hosts,
      upstreams: counts.upstreams,
    },
    minAppVersion: MIN_APP_VERSION,
    publishedAt: new Date().toISOString(),
    changelog: changelogFile,
  };
  const payloadBytes = Buffer.from(JSON.stringify(payload));
  const { manifest, publicKeyHex } = signManifest(payloadBytes);
  console.log(`plaintext rules: rules.ini (${rulesBytes.length} bytes, sha256 ${rulesSha})`);
  console.log(`snapshot: ${snapshotFile} (${snapshotBytes.length} bytes, sha256 ${snapshotSha})`);
  console.log(`published: ${snapshotVersion}; enabled ${enabled.length}; hosts ${counts.hosts}; upstreams ${counts.upstreams}`);
  console.log(`public key (raw ed25519 hex): ${publicKeyHex}`);
  if (process.env.DRY_RUN === '1') {
    console.log('dry run: nothing written');
    return;
  }

  fs.mkdirSync(path.dirname(path.join(ROOT, snapshotFile)), { recursive: true });
  fs.mkdirSync(path.dirname(path.join(ROOT, changelogFile)), { recursive: true });
  fs.writeFileSync(RULES_FILE, rulesBytes);
  fs.writeFileSync(path.join(ROOT, snapshotFile), snapshotBytes);
  fs.writeFileSync(path.join(ROOT, changelogFile), changelog);
  fs.writeFileSync(LATEST_PATH, JSON.stringify(manifest, null, 2) + '\n');
  console.log('wrote rules.ini, snapshot, changelog and latest.json');
}

main().catch((error) => fail(error?.stack || String(error)));
