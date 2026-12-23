#!/usr/bin/env node
import { changeFindings } from '../src/changes.mjs';
import { readFile } from 'node:fs/promises';
import { extract } from '../src/extract.mjs';
import { audit, makeResolver } from '../src/check.mjs';
import { compare } from '../src/compare.mjs';

const CONFIRM_SERVERS = ['1.1.1.1', '8.8.8.8'];

const HELP = `emails-help-audit: check the mail servers in a provider list

Usage
  emails-help-audit <providers.json> [options]

Options
  --compare          compare by exact domain against the bundled dataset (offline)
  --domain-keys      compare only: treat map keys as domains
  --protocol <name>  compare only: default for untyped host/port fields (imap, pop3, smtp)
  --connect          also test TCP/TLS on each host and port (slower)
  --resolver <ip>    DNS server to ask (repeatable), default: the system's
  --no-confirm       do not re-ask 1.1.1.1 and 8.8.8.8 before calling a host dead
  --all              list every finding instead of the first five per group
  --json             print findings as JSON
  --fail-on <kinds>  comma list that makes the exit code 1
                     (default: dead-host,port-security)
  --concurrency <n>  parallel lookups (default 16)
  -h, --help         show this help

Finding kinds
  dead-host          the name does not exist in DNS
  unverified-host    the lookup failed in a way that proves nothing
  port-security      port and encryption disagree (465 + STARTTLS, 993 + STARTTLS ...)
  no-encryption      a secure port listed with no encryption
  empty-host         one host in an entry is blank while others are set
  invalid-host       a value that is not a hostname
  bad-certificate    (--connect) the certificate does not match the host
  unreachable        (--connect) no answer from here; often a provider that
                     refuses outside networks, so it is never a failure on its own
`;

function parse(argv) {
  const o = { file: null, connect: false, resolvers: [], json: false, failOn: 'dead-host,port-security', confirm: true, all: false, concurrency: 16 };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === '-h' || a === '--help') o.help = true;
    else if (a === '--compare') o.compare = true;
    else if (a === '--domain-keys') o.domainKeys = true;
    else if (a === '--protocol') {
      o.protocol = argv[++i];
      if (!['imap', 'pop3', 'smtp'].includes(o.protocol)) throw new Error('Expected imap, pop3 or smtp after --protocol.');
    }
    else if (a === '--connect') o.connect = true;
    else if (a === '--json') o.json = true;
    else if (a === '--no-confirm') o.confirm = false;
    else if (a === '--all') o.all = true;
    else if (a === '--resolver') o.resolvers.push(argv[++i]);
    else if (a === '--fail-on') o.failOn = argv[++i];
    else if (a === '--concurrency') o.concurrency = Number(argv[++i]) || 16;
    else if (a.startsWith('-')) throw new Error('Unknown option: ' + a);
    else o.file = a;
  }
  if ((o.protocol || o.domainKeys) && !o.compare) throw new Error('--protocol and --domain-keys require --compare.');
  return o;
}

async function main() {
  const o = parse(process.argv.slice(2));
  if (o.help || !o.file) {
    process.stdout.write(HELP);
    process.exit(o.help ? 0 : 2);
  }
  const json = JSON.parse(await readFile(o.file, 'utf8'));
  if (o.compare) {
    const dataset = JSON.parse(await readFile(new URL('../src/data/providers.json', import.meta.url), 'utf8'));
    const report = compare(json, dataset, { defaultProtocol: o.protocol, domainKeys: o.domainKeys });
    if (o.json) {
      console.log(JSON.stringify(report, null, 2));
    } else {
      for (const row of report.differences) {
        console.log(row.domain + ' ' + row.field + ' different: ' + row.theirs + ' (preset), ' + row.ours + ' (dataset)');
        console.log('    Verified: ' + (row.verified ?? 'not recorded') + ' · Sources: ' + row.sources.join(', '));
      }
      console.log(report.matchedDomains + ' domains matched, ' + report.comparedEndpoints + ' endpoints compared, ' +
        report.differences.length + ' differences.');
      console.log(report.unrecognizedEncryption + ' unrecognized encryption values, ' +
        report.aliasesSkipped + ' skipped aliases.');
      if (report.notice) console.log(report.notice);
      else if (report.differences.length) console.log('A difference is a review lead.');
    }
    return;
  }
  const entries = extract(json);
  if (!entries.length) {
    console.error('No mail host entries found in ' + o.file);
    process.exit(2);
  }
  const result = await audit(entries, {
    resolver: makeResolver(o.resolvers),
    confirmers: o.confirm ? CONFIRM_SERVERS.map((ip) => makeResolver([ip])) : [],
    connect: o.connect,
    concurrency: o.concurrency,
  });

  result.findings.push(...changeFindings(entries));

  if (o.json) {
    console.log(JSON.stringify(result.findings.map((f) => ({ kind: f.kind, path: f.entry.path, host: f.entry.host, port: f.entry.port, message: f.message })), null, 2));
  } else {
    const counts = {};
    const groups = new Map();
    for (const f of result.findings) {
      counts[f.kind] = (counts[f.kind] || 0) + 1;
      // Same kind and same wording (ignoring which host) is one group.
      const key = f.kind + '|' + f.message.split(': ').slice(f.message.includes(': ') && f.kind.endsWith('host') ? 1 : 0).join(': ');
      if (!groups.has(key)) groups.set(key, { kind: f.kind, message: f.message, items: [] });
      groups.get(key).items.push(f);
    }
    for (const g of groups.values()) {
      const shown = o.all ? g.items : g.items.slice(0, 5);
      console.log(`${g.kind}: ${g.items.length}x  ${g.items.length > 1 ? (g.items[0].entry.host ? g.items[0].message.replace(g.items[0].entry.host, '<host>') : g.message) : g.message}`);
      for (const f of shown) console.log(`    ${f.entry.path}`);
      if (g.items.length > shown.length) console.log(`    ... and ${g.items.length - shown.length} more (use --all)`);
    }
    console.log(`\n${result.entries} entries, ${result.hosts} hostnames checked.`);
    console.log(Object.keys(counts).length ? Object.entries(counts).map(([k, v]) => `${v} ${k}`).join(', ') : 'No findings.');
    if (counts['unverified-host'] || counts.unreachable) {
      console.log('"unverified" and "unreachable" prove nothing about the provider. Check them by hand before reporting.');
    }
  }
  const fail = new Set(o.failOn.split(',').map((s) => s.trim()).filter(Boolean));
  process.exit(result.findings.some((f) => fail.has(f.kind)) ? 1 : 0);
}

main().catch((e) => {
  console.error(e.message);
  process.exit(2);
});
