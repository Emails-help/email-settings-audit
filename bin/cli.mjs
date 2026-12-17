#!/usr/bin/env node
import { readFile } from 'node:fs/promises';
import { extract } from '../src/extract.mjs';
import { audit, makeResolver } from '../src/check.mjs';

const HELP = `emails-help-audit: check the mail servers in a provider list

Usage
  emails-help-audit <providers.json> [options]

Options
  --connect          also test TCP/TLS on each host and port (slower)
  --resolver <ip>    DNS server to ask (repeatable), default: the system's
  --json             print findings as JSON
  --fail-on <kinds>  comma list that makes the exit code 1
                     (default: dead-host,port-security,empty-host)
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
  const o = { file: null, connect: false, resolvers: [], json: false, failOn: 'dead-host,port-security,empty-host', concurrency: 16 };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === '-h' || a === '--help') o.help = true;
    else if (a === '--connect') o.connect = true;
    else if (a === '--json') o.json = true;
    else if (a === '--resolver') o.resolvers.push(argv[++i]);
    else if (a === '--fail-on') o.failOn = argv[++i];
    else if (a === '--concurrency') o.concurrency = Number(argv[++i]) || 16;
    else if (a.startsWith('-')) throw new Error('Unknown option: ' + a);
    else o.file = a;
  }
  return o;
}

async function main() {
  const o = parse(process.argv.slice(2));
  if (o.help || !o.file) {
    process.stdout.write(HELP);
    process.exit(o.help ? 0 : 2);
  }
  const json = JSON.parse(await readFile(o.file, 'utf8'));
  const entries = extract(json);
  if (!entries.length) {
    console.error('No mail host entries found in ' + o.file);
    process.exit(2);
  }
  const result = await audit(entries, {
    resolver: makeResolver(o.resolvers),
    connect: o.connect,
    concurrency: o.concurrency,
  });

  if (o.json) {
    console.log(JSON.stringify(result.findings.map((f) => ({ kind: f.kind, path: f.entry.path, host: f.entry.host, port: f.entry.port, message: f.message })), null, 2));
  } else {
    const counts = {};
    for (const f of result.findings) {
      counts[f.kind] = (counts[f.kind] || 0) + 1;
      console.log(`${f.kind.padEnd(16)} ${f.entry.path}\n${' '.repeat(17)}${f.message}`);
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
