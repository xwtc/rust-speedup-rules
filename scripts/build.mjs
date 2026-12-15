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
