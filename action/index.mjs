import { appendFile, readFile, realpath, stat } from 'node:fs/promises';
import { isAbsolute, relative, resolve, sep } from 'node:path';
import { extract } from '../src/extract.mjs';
import { audit, makeResolver, staticFindings } from '../src/check.mjs';

const labels = new Map([
  ['port-security', 'Use implicit TLS on ports 465, 993 and 995.'],
  ['check-587', 'Check the provider documentation for port 587. TLS wording may be ambiguous.'],
  ['no-encryption', 'Encryption is explicitly disabled. Check the TLS settings.'],
  ['retired-auth', 'Gmail retired less secure apps. Use OAuth or an app password where available.'],
  ['invalid-port', 'Specify a whole port number from 1 to 65535.'],
  ['invalid-host', 'Invalid hostname.'],
  ['empty-host', 'A sibling protocol has a host but this host is blank.'],
  ['dead-host', 'Both public resolvers returned NXDOMAIN. Check the hostname.'],
  ['unverified-host', 'DNS inconclusive. Check the hostname manually.'],
]);
const abort = message => { throw new Error(message); };
const escapeData = s => s.replaceAll('%', '%25').replaceAll('\r', '%0D').replaceAll('\n', '%0A');
const escapeProperty = s => escapeData(s).replaceAll(':', '%3A').replaceAll(',', '%2C');

async function load(root, name) {
  if (isAbsolute(name) || !/\.json$/i.test(name)) abort('Expected a relative JSON path.');
  const path = await realpath(resolve(root, name));
  const rel = relative(root, path);
  if (isAbsolute(rel) || rel === '..' || rel.startsWith('..' + sep)) abort('File outside workspace.');
  const info = await stat(path);
  if (!info.isFile() || info.size > 5 * 1024 * 1024) abort('Expected a regular file up to 5 MiB.');
  const data = JSON.parse((await readFile(path, 'utf8')).replace(/^\uFEFF/, ''));
  const entries = extract(data);
  if (!entries.length) abort('No provider entries.');
  return { path, entries };
}

async function main() {
  const env = process.env;
  const root = await realpath(env.GITHUB_WORKSPACE || process.cwd());
  const files = (env.INPUT_FILES ?? 'providers.json').split(/\r?\n/).map(s => s.trim()).filter(Boolean);
  const dns = (env.INPUT_DNS ?? 'false').trim().toLowerCase();
  const policy = (env['INPUT_FAIL-ON'] ?? 'dead-host,port-security,no-encryption,invalid-port,retired-auth').trim();
  const fail = new Set(policy === 'none' ? [] : policy.split(',').map(s => s.trim()));
  if ([...fail].some(k => !labels.has(k))) abort('Unknown fail-on kind. See README.');
  if (!['true', 'false'].includes(dns)) abort('dns must be true or false.');
  if (!files.length || files.length > 50) abort('Specify 1 to 50 files.');
  const seen = new Set();
  const counts = new Map();
  let entries = 0, findings = 0, failures = 0;
  for (const [i, file] of files.entries()) {
    // Never log file contents, parser errors, raw host values or input credentials.
    const list = await load(root, file).catch(() => abort('Input ' + (i + 1) + ': expected a readable provider JSON file inside the workspace (5 MiB max).'));
    if (seen.has(list.path)) continue;
    seen.add(list.path);
    const items = list.entries;
    entries += items.length;
    const results = dns === 'true'
      ? (await audit(items, { resolver: makeResolver(['1.1.1.1']), confirmers: [makeResolver(['8.8.8.8'])], concurrency: 8 })).findings
      : staticFindings(items);
    for (const entry of items) {
      if (entry.legacyGmailAuth && ['smtp.gmail.com', 'imap.gmail.com', 'pop.gmail.com'].includes(entry.host))
        results.push({ kind: 'retired-auth', entry });
      if (entry.port !== null && (!Number.isInteger(entry.port) || entry.port < 1 || entry.port > 65535))
        results.push({ kind: 'invalid-port', entry });
    }
    for (const { kind, entry } of results) {
      // The CLI treats "SSL/TLS" on 587 as implicit. In CI this is advisory.
      const key = kind === 'port-security' && entry.port === 587 ? 'check-587' : kind;
      const blocking = fail.has(key);
      failures += Number(blocking);
      counts.set(key, (counts.get(key) || 0) + 1);
      if (++findings <= 50) {
        const location = escapeData(entry.path.slice(0, 180));
        console.log('::' + (blocking ? 'error' : 'warning') + ' file=' + escapeProperty(file) +
          ',title=' + escapeProperty(key) + '::' + location + ' — ' + labels.get(key));
      }
    }
  }
  const totals = { entries, findings, failures };
  const summary = ['## Email settings audit', '', seen.size + ' file(s) · ' + entries + ' entries · ' +
    findings + ' findings · ' + failures + ' blocking', '', 'DNS checks: ' + (dns === 'true' ? 'enabled' : 'off'), ''];
  for (const [kind, count] of counts) summary.push('- ' + kind + ': ' + count);
  if (findings > 50) summary.push('', 'Only the first 50 findings were annotated.');
  console.log(summary.join('\n'));
  if (env.GITHUB_STEP_SUMMARY) await appendFile(env.GITHUB_STEP_SUMMARY, summary.join('\n') + '\n');
  if (env.GITHUB_OUTPUT) await appendFile(env.GITHUB_OUTPUT, Object.entries(totals).map(([k,v]) => k + '=' + v + '\n').join(''));
  if (failures) process.exitCode = 1;
}

main().catch(error => {
  const safe = /^(Unknown fail-on|dns must|Specify 1|Input \d+:)/.test(error.message);
  console.log('::error::' + (safe ? escapeData(error.message) : 'Unable to complete the audit.'));
  process.exitCode = 2;
});
