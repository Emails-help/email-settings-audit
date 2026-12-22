import { strict as assert } from 'node:assert';
import { spawnSync } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';
import { compare } from '../src/compare.mjs';

const dataset = JSON.parse(readFileSync(new URL('../src/data/providers.json', import.meta.url), 'utf8'));
const cli = fileURLToPath(new URL('../bin/cli.mjs', import.meta.url));

// Reduced settings records from Nodemailer 10.6.10, dist/well-known/services.json (MIT).
const nodemailer = {
  Gmail: { domains: ['gmail.com', 'googlemail.com'], host: 'smtp.gmail.com', port: 465, secure: true },
  FastMail: { domains: ['fastmail.com', 'fastmail.fm'], host: 'smtp.fastmail.com', port: 465, secure: true },
  Hotmail: { domains: ['hotmail.com', 'outlook.com'], host: 'smtp-mail.outlook.com', port: 587 },
  Outlook365: { host: 'smtp.office365.com', port: 587, secure: false },
};

test('matches Nodemailer records by declared domain and accepts Gmail’s alternate TLS settings', () => {
  const report = compare(nodemailer, dataset, { defaultProtocol: 'smtp' });
  assert.deepEqual(report, { matchedDomains: 4, comparedEndpoints: 4, unrecognizedEncryption: 0, aliasesSkipped: 0, differences: [] });
  assert.equal(compare(nodemailer, dataset).comparedEndpoints, 0);
});

test('compares documented alternatives as port and encryption pairs', () => {
  const gmail = { ...nodemailer.Gmail, security: 'STARTTLS' };
  const report = compare({ Gmail: gmail }, dataset, { defaultProtocol: 'smtp' });
  assert.deepEqual(report.differences, [{
    status: 'different', domain: 'gmail.com', field: 'smtp.encryption', theirs: 'starttls', ours: 'ssl',
    sources: dataset.providers.find(p => p.slug === 'gmail').sources,
    verified: '2026-10-23',
  }]);
});

test('handles normalized domains, POP aliases, and nested IMAP and SMTP independently', () => {
  // Outlook.com values came from Microsoft’s mail settings page cited in the snapshot.
  // The alternate IMAP port here is intentionally synthetic.
  const actual = compare({ providers: [{
    domains: ['OUTLOOK.COM.', 'outlook.com'],
    incoming: { imap: { hostname: 'OUTLOOK.OFFICE365.COM.', port: '143', socketType: 'SSL/TLS' } },
    pop_host: 'outlook.office365.com', pop_port: 995, pop_security: 'SSL',
    outgoing: { smtp: { host: 'smtp-mail.outlook.com', port: 587, requireTLS: true } },
  }] }, dataset);
  assert.equal(actual.matchedDomains, 1);
  assert.equal(actual.comparedEndpoints, 3);
  assert.deepEqual(actual.differences.map(x => [x.domain, x.field, x.theirs, x.ours]), [
    ['outlook.com', 'imap.port', 143, 993],
  ]);
});

test('does not infer identity from names, hostnames, or ambiguous references', () => {
  const input = [
    { name: 'outlook.com', smtp_host: 'smtp-mail.outlook.com', smtp_port: 25 },
    { domain: 'custom.example.com', smtp_host: 'smtp-mail.outlook.com', smtp_port: 25 },
  ];
  const outlook = dataset.providers.find(p => p.slug === 'outlook');
  const ambiguous = { providers: [...dataset.providers, { ...outlook, slug: 'another' }] };
  assert.equal(compare(input, dataset).matchedDomains, 0);
  assert.equal(compare({ 'outlook.com': input[0] }, dataset).comparedEndpoints, 0);
  assert.equal(compare({ 'outlook.com': input[0] }, dataset, { domainKeys: true }).comparedEndpoints, 1);
  assert.equal(compare({ 'outlook.com': input[0] }, ambiguous, { domainKeys: true }).comparedEndpoints, 0);
});

test('skips placeholders, missing values, undocumented encryption, and no-client providers', () => {
  const result = compare({
    'outlook.com': { smtp: { host: 'smtp.%emaildomain%', port: 25, security: 'none' } },
    'charter.net': { smtp: { host: 'mobile.charter.net', port: null, security: 'STARTTLS' } },
    'tuta.com': { imap: { host: 'imap.example.com', port: 993, security: 'ssl' } },
    'hotmail.com': { smtp: { host: 'smtp-mail.outlook.com', port: 587, secure: false } },
  }, dataset, { domainKeys: true });
  assert.deepEqual(result, { matchedDomains: 2, comparedEndpoints: 2, unrecognizedEncryption: 0, aliasesSkipped: 0, differences: [] });
});

test('CLI comparison stays offline and advisory, reports JSON and text, and exposes unmatched coverage', t => {
  const dir = mkdtempSync(join(tmpdir(), 'compare-settings-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const path = join(dir, 'presets.json');
  writeFileSync(path, JSON.stringify({ 'outlook.com': { smtp_host: 'mail-alias.example.com', smtp_port: 587 } }));
  const json = spawnSync(process.execPath, [cli, path, '--compare', '--domain-keys', '--json', '--fail-on', 'different'], { encoding: 'utf8' });
  assert.equal(json.status, 0, json.stderr);
  const report = JSON.parse(json.stdout);
  assert.deepEqual(report.differences.map(x => [x.status, x.field, x.theirs, x.ours]), [
    ['different', 'smtp.host', 'mail-alias.example.com', 'smtp-mail.outlook.com'],
  ]);
  const output = spawnSync(process.execPath, [cli, path, '--compare', '--domain-keys'], { encoding: 'utf8' });
  assert.equal(output.status, 0, output.stderr);
  assert.match(output.stdout, /outlook\.com smtp\.host different:/);
  assert.match(output.stdout, /Verified: 2026-12-18 · Sources: https:\/\/support\.microsoft\.com\//);
  writeFileSync(path, JSON.stringify([{ name: 'Outlook.com', smtp_host: 'smtp-mail.outlook.com' }]));
  const unmatched = spawnSync(process.execPath, [cli, path, '--compare'], { encoding: 'utf8' });
  assert.equal(unmatched.status, 0, unmatched.stderr);
  assert.match(unmatched.stdout, /Nothing was compared/);
  assert.match(unmatched.stdout, /--domain-keys/);
  assert.match(unmatched.stdout, /--protocol/);
  const unmatchedJson = spawnSync(process.execPath, [cli, path, '--compare', '--json'], { encoding: 'utf8' });
  assert.match(JSON.parse(unmatchedJson.stdout).notice, /Nothing was compared/);
});

test('compares spaced SSL / TLS labels and counts unsupported encryption labels', () => {
  const input = {
    'gmail.com': { smtp_host: 'smtp.gmail.com', smtp_port: 587, smtp_security: 'SSL / TLS' },
    'fastmail.com': { imap_host: 'imap.fastmail.com', imap_port: 993, imap_security: 'Custom TLS' },
  };
  const report = compare(input, dataset, { domainKeys: true });
  assert.equal(report.unrecognizedEncryption, 1);
  assert.deepEqual(report.differences.map(x => [x.domain, x.field, x.theirs, x.ours]), [
    ['gmail.com', 'smtp.encryption', 'ssl', 'starttls'],
  ]);
});

test('follows only in-file domain aliases, preserves identity and skips cycles and missing targets', () => {
  const input = { providers: {
    'hotmail.com': { alias: 'live.com' },
    'live.com': { alias: 'outlook.com' },
    'outlook.com': {
      domains: ['outlook.com'], smtp_host: 'smtp.example.com', smtp_port: 587, smtp_security: 'STARTTLS',
    },
    'gmail.com': { alias: 'googlemail.com' },
    'googlemail.com': { alias: 'gmail.com' },
    'fastmail.com': { alias: 'missing.example' },
  } };
  const report = compare(input, dataset, { domainKeys: true });
  assert.equal(report.aliasesSkipped, 3);
  assert.equal(report.comparedEndpoints, 3);
  assert.deepEqual(report.differences.map(x => x.domain), ['hotmail.com', 'live.com', 'outlook.com']);
  assert.equal(compare(input, dataset).aliasesSkipped, 5);
});
