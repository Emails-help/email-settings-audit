import { appendFile, readFile, realpath, stat } from 'node:fs/promises';
import { isAbsolute, relative, resolve, sep } from 'node:path';
import { extract } from '../src/extract.mjs';
import { audit, makeResolver, staticFindings } from '../src/check.mjs';
import { changeFindings, retiredHosts } from '../src/changes.mjs';
import { compare } from '../src/compare.mjs';
import { isDotenv, parseDotenv } from '../src/dotenv.mjs';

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
  ['retired-host', 'The provider retired this server.'],
  ['differs-from-docs', 'Differs from the settings the provider documents. Check its page before changing it.'],
]);
const abort = message => { throw new Error(message); };
const escapeData = s => s.replaceAll('%', '%25').replaceAll('\r', '%0D').replaceAll('\n', '%0A');
const escapeProperty = s => escapeData(s).replaceAll(':', '%3A').replaceAll(',', '%2C');

async function load(root, name) {
  if (isAbsolute(name) || !(/\.json$/i.test(name) || isDotenv(name))) abort('Expected a relative JSON or .env path.');
  const path = await realpath(resolve(root, name));
  const rel = relative(root, path);
  if (isAbsolute(rel) || rel === '..' || rel.startsWith('..' + sep)) abort('File outside workspace.');
  const info = await stat(path);
  if (!info.isFile() || info.size > 5 * 1024 * 1024) abort('Expected a regular file up to 5 MiB.');
  const text = (await readFile(path, 'utf8')).replace(/^\uFEFF/, '');
  const dotenv = isDotenv(name);
  const data = dotenv ? parseDotenv(text) : JSON.parse(text);
  const entries = extract(data);
  if (dotenv) for (const entry of entries) entry.path = entry.owner;
  // A JSON file without entries is almost always the wrong file. A .env
  // template may simply leave its mail server blank.
  if (!entries.length && !dotenv) abort('No provider entries.');
  return { path, entries, data: dotenv ? null : data };
}

async function main() {
  const env = process.env;
  const root = await realpath(env.GITHUB_WORKSPACE || process.cwd());
  const files = (env.INPUT_FILES ?? 'providers.json').split(/\r?\n/).map(s => s.trim()).filter(Boolean);
  const dns = (env.INPUT_DNS ?? 'false').trim().toLowerCase();
  const policy = (env['INPUT_FAIL-ON'] ?? 'dead-host,port-security,no-encryption,invalid-port,retired-auth').trim();
  const fail = new Set(policy === 'none' ? [] : policy.split(',').map(s => s.trim()));
  if ([...fail].some(k => !labels.has(k))) abort('Unknown fail-on kind. See README.');
  const comparing = (env.INPUT_COMPARE ?? 'false').trim().toLowerCase();
  if (!['true', 'false'].includes(dns)) abort('dns must be true or false.');
  if (!['true', 'false'].includes(comparing)) abort('compare must be true or false.');
  if (!files.length || files.length > 50) abort('Specify 1 to 50 files.');
  const dataset = comparing === 'true' ? JSON.parse(await readFile(new URL('../src/data/providers.json', import.meta.url), 'utf8')) : null;
  const retired = retiredHosts();
  const changes = new Map();
  const seen = new Set();
  const counts = new Map();
  let entries = 0, findings = 0, failures = 0;
  for (const [i, file] of files.entries()) {
    // Never log file contents, parser errors, raw host values or input credentials.
    const list = await load(root, file).catch(() => abort('Input ' + (i + 1) + ': expected a readable provider JSON or .env file inside the workspace (5 MiB max).'));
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
    results.push(...changeFindings(items, retired));
    if (dataset && list.data) {
      // The domain comes from the file, so it is only used in the location,
      // which is escaped. The expected value comes from the bundled dataset.
      for (const d of compare(list.data, dataset).differences) {
        results.push({ kind: 'differs-from-docs', entry: { path: d.domain + ' ' + d.field }, detail: ' Documented: ' + d.ours + '. ' + d.sources[0] });
      }
    }
    for (const { kind, entry, change, detail } of results) {
      if (change) changes.set(change.id, change);
      // The CLI treats "SSL/TLS" on 587 as implicit. In CI this is advisory.
      const key = kind === 'port-security' && entry.port === 587 ? 'check-587' : kind;
      const blocking = fail.has(key);
      failures += Number(blocking);
      counts.set(key, (counts.get(key) || 0) + 1);
      if (++findings <= 50) {
        const location = escapeData(entry.path.slice(0, 180));
        console.log('::' + (blocking ? 'error' : 'warning') + ' file=' + escapeProperty(file) +
          ',title=' + escapeProperty(key) + '::' + location + ' — ' + labels.get(key) + escapeData(change ? ' ' + change.title + '. ' + change.id + ' ' + change.url : detail ?? ''));
      }
    }
  }
  const totals = { entries, findings, failures };
  const summary = ['## Email settings audit', '', seen.size + ' file(s) · ' + entries + ' entries · ' +
    findings + ' findings · ' + failures + ' blocking', '', 'DNS checks: ' + (dns === 'true' ? 'enabled' : 'off'), ''];
  for (const [kind, count] of counts) summary.push('- ' + kind + ': ' + count);
  if (changes.size) summary.push('', '### Retired servers', '', ...[...changes.values()].map(c => '- [' + c.id + '](' + c.url + '): ' + c.title));
  if (findings > 50) summary.push('', 'Only the first 50 findings were annotated.');
  console.log(summary.join('\n'));
  if (env.GITHUB_STEP_SUMMARY) await appendFile(env.GITHUB_STEP_SUMMARY, summary.join('\n') + '\n');
  if (env.GITHUB_OUTPUT) await appendFile(env.GITHUB_OUTPUT, Object.entries(totals).map(([k,v]) => k + '=' + v + '\n').join(''));
  if (failures) process.exitCode = 1;
}

main().catch(error => {
  const safe = /^(Unknown fail-on|dns must|compare must|Specify 1|Input \d+:)/.test(error.message);
  console.log('::error::' + (safe ? escapeData(error.message) : 'Unable to complete the audit.'));
  process.exitCode = 2;
});
