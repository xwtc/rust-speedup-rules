#!/usr/bin/env node
// Build, validate and sign a rust-speedup rule snapshot from S302's official rule source.
// Runs in the public rules repository's GitHub Action (and locally for bootstrap/tests).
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
const XOR_KEY = Buffer.from('SteamCommunity 302\x124Vx', 'latin1');
const MIN_APP_VERSION = '0.1.0';

function fail(message) {
  console.error(`ERROR: ${message}`);
  process.exit(1);
}

function sha256(buffer) {
  return crypto.createHash('sha256').update(buffer).digest('hex');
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

function analyze(sections) {
  const rules = [];
  const helpers = [];
  for (const section of sections) {
    if (!('Json' in section.fields)) continue;
    const caddy = decodeJsonField(section.fields.Json, section.name);
    const domains = domainsOf(section);
    if (domains.length) {
      rules.push({ id: section.name, title: (section.fields.Title || '').trim(), domains, caddy });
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

function buildSnapshotIni(officialSections, overlaySections, version, enabled) {
  let out = `[Rules]\nLast_update=${version}\nenabled=${enabled.join(',')}\n`;
  out += renderSections(officialSections, ['Rules', 'ICON']);
  out += renderSections(overlaySections, ['Rules', 'ICON']);
  out += '\n[ICON]\n';
  for (const section of overlaySections) {
    if (!('Json' in section.fields)) continue;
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

function verifySignature(manifest, payloadBytes) {
  const keyPem = process.env.RULES_SIGNING_KEY || (process.env.RULES_SIGNING_KEY_FILE ? fs.readFileSync(process.env.RULES_SIGNING_KEY_FILE, 'utf8') : '');
  if (!keyPem.trim()) fail('RULES_SIGNING_KEY (or RULES_SIGNING_KEY_FILE) is required');
  const privateKey = crypto.createPrivateKey(keyPem);
  if (privateKey.asymmetricKeyType !== 'ed25519') fail(`signing key is ${privateKey.asymmetricKeyType}, expected ed25519`);
  const publicKey = crypto.createPublicKey(privateKey);
  const ok = crypto.verify(null, payloadBytes, publicKey, Buffer.from(manifest.signature, 'base64'));
  if (!ok) fail('generated signature did not verify');
}

function signManifest(payloadBytes) {
  const keyPem = process.env.RULES_SIGNING_KEY || (process.env.RULES_SIGNING_KEY_FILE ? fs.readFileSync(process.env.RULES_SIGNING_KEY_FILE, 'utf8') : '');
  if (!keyPem.trim()) fail('RULES_SIGNING_KEY (or RULES_SIGNING_KEY_FILE) is required');
  const privateKey = crypto.createPrivateKey(keyPem);
  if (privateKey.asymmetricKeyType !== 'ed25519') fail(`signing key is ${privateKey.asymmetricKeyType}, expected ed25519`);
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
  verifySignature(manifest, payloadBytes);
  return { manifest, publicKeyHex: rawPub };
}

function previousRuleIds(previousPayload) {
  if (!previousPayload || !previousPayload.snapshot?.path) return null;
  const file = path.join(ROOT, previousPayload.snapshot.path);
  if (!fs.existsSync(file)) return null;
  const snapshot = JSON.parse(fs.readFileSync(file, 'utf8'));
  if (typeof snapshot.ini !== 'string') return null;
  const sections = parseSections(snapshot.ini);
  const { rules } = analyze(sections);
  return new Set(rules.map((rule) => rule.id.toLowerCase()));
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
    fs.existsSync(path.join(ROOT, previous.payload.snapshot?.path || ''))
  ) {
    console.log(`unchanged: upstream ${previous.payload.upstream.version} (${upstreamSha.slice(0, 12)})`);
    return;
  }

  const officialText = officialBytes.toString('utf8');
  const officialSections = parseSections(officialText);
  const rulesSection = findSection(officialSections, 'Rules');
  if (!rulesSection) fail('official rules have no [Rules] section');
  const version = String(rulesSection.fields.Last_update || '').trim();
  if (!/^\d+$/.test(version)) fail(`[Rules] Last_update is not numeric: ${JSON.stringify(version)}`);
  const official = analyze(officialSections);
  if (official.rules.length < 40) fail(`suspiciously few official rules: ${official.rules.length}`);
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

  const overlaySections = parseSections(fs.readFileSync(OVERLAY_PATH, 'utf8'));
  const overlay = analyze(overlaySections);
  if (overlay.rules.length !== 1 || overlay.rules[0].id.toLowerCase() !== 'sooplive') {
    fail(`overlay must contain exactly one sooplive rule, got: ${overlay.rules.map((r) => r.id).join(',')}`);
  }
  const overlayIds = overlay.rules.map((rule) => rule.id);
  const allRules = [...official.rules, ...overlay.rules];
  const counts = hostsAndUpstreams(allRules);

  if (previous?.payload) {
    const before = previous.payload.ruleCounts || {};
    const beforeOfficial = Number(before.official || 0);
    if (beforeOfficial && official.rules.length < Math.floor(beforeOfficial * 0.8)) {
      fail(`official rule count dropped sharply: ${beforeOfficial} -> ${official.rules.length}`);
    }
    const beforeHosts = Number(before.hosts || 0);
    if (beforeHosts && counts.hosts < Math.floor(beforeHosts * 0.7)) {
      fail(`host count dropped sharply: ${beforeHosts} -> ${counts.hosts}`);
    }
  }

  const shortSha = upstreamSha.slice(0, 8);
  const snapshotVersion = `${version}-${shortSha}`;
  const enabled = unique([...enabledOfficial, ...overlayIds]);
  const snapshotIni = buildSnapshotIni(officialSections, overlaySections, version, enabled);
  const roundtrip = analyze(parseSections(snapshotIni));
  if (roundtrip.rules.length !== allRules.length) {
    fail(`snapshot roundtrip mismatch: ${roundtrip.rules.length} != ${allRules.length}`);
  }
  if (new Set(roundtrip.rules.map((r) => r.id.toLowerCase())).size !== allRules.length) {
    fail('snapshot roundtrip has duplicate rule ids');
  }

  const snapshot = {
    schemaVersion: 1,
    metadata: {
      version,
      sha256: upstreamSha,
      size: officialBytes.length,
      source: RULES_URL,
      reference: 'xwtc/rust-speedup-rules',
    },
    officialRuleCount: official.rules.length,
    overlayRuleCount: overlay.rules.length,
    enabled,
    ini: snapshotIni,
  };
  const snapshotBytes = Buffer.from(JSON.stringify(snapshot, null, 2) + '\n');
  const snapshotSha = sha256(snapshotBytes);
  const snapshotFile = `snapshots/snapshot-${version}-${shortSha}.json`;

  // Human-readable changelog (rule id diff against the previous published snapshot).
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
      `- Official rules: ${previous.payload.ruleCounts.official} → ${official.rules.length}`,
      `- Overlay rules: ${overlay.rules.length}`,
      `- Enabled rules: ${enabled.length}`,
      `- Hosts: ${previous.payload.ruleCounts.hosts} → ${counts.hosts}`,
      `- Upstreams: ${previous.payload.ruleCounts.upstreams} → ${counts.upstreams}`,
      `- Added rules: ${added.length ? added.join(', ') : '(none)'}`,
      `- Removed rules: ${removed.length ? removed.join(', ') : '(none)'}`,
      `- Snapshot SHA-256: ${snapshotSha}`,
      '',
    ].join('\n');
  } else {
    changelog = [
      `# Rules ${snapshotVersion}`,
      '',
      '- Initial cloud snapshot.',
      `- Upstream: ${version} (${upstreamSha})`,
      `- Official rules: ${official.rules.length}; overlay: ${overlay.rules.length}; enabled: ${enabled.length}`,
      `- Hosts: ${counts.hosts}; upstreams: ${counts.upstreams}`,
      `- Snapshot SHA-256: ${snapshotSha}`,
      '',
    ].join('\n');
  }
  const changelogFile = `changelog/${version}.md`;

  const payload = {
    schemaVersion: 1,
    channel: 'stable',
    version: snapshotVersion,
    upstream: { version, sha256: upstreamSha, size: officialBytes.length, source: RULES_URL },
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
  console.log(`snapshot: ${snapshotFile} (${snapshotBytes.length} bytes, sha256 ${snapshotSha})`);
  console.log(`published: ${snapshotVersion}; enabled ${enabled.length}; hosts ${counts.hosts}; upstreams ${counts.upstreams}`);
  console.log(`public key (raw ed25519 hex): ${publicKeyHex}`);
  if (process.env.DRY_RUN === '1') {
    console.log('dry run: nothing written');
    return;
  }

  fs.mkdirSync(path.dirname(path.join(ROOT, snapshotFile)), { recursive: true });
  fs.mkdirSync(path.dirname(path.join(ROOT, changelogFile)), { recursive: true });
  fs.writeFileSync(path.join(ROOT, snapshotFile), snapshotBytes);
  fs.writeFileSync(path.join(ROOT, changelogFile), changelog);
  fs.writeFileSync(LATEST_PATH, JSON.stringify(manifest, null, 2) + '\n');
  console.log('wrote snapshot, changelog and latest.json');
}

main().catch((error) => fail(error?.stack || String(error)));
