import test from 'node:test';
import assert from 'node:assert/strict';
import { extract, normalizeHost, securityKind } from '../src/extract.mjs';
import { audit, lookupHost, staticFindings } from '../src/check.mjs';

const err = (code) => Object.assign(new Error(code), { code });

// A fake resolver: names listed in `live` resolve, `dead` answer NXDOMAIN,
// everything else times out.
function fake({ live = [], dead = [] } = {}) {
  const run = (h) => {
    if (live.includes(h)) return Promise.resolve(['192.0.2.1']);
    if (dead.includes(h)) return Promise.reject(err('ENOTFOUND'));
    return Promise.reject(err('ETIMEOUT'));
  };
  return { resolve4: run, resolve6: (h) => (live.includes(h) ? Promise.reject(err('ENODATA')) : run(h)), resolveCname: (h) => (live.includes(h) ? Promise.reject(err('ENODATA')) : run(h)) };
}

const list = {
  'good.example': { imap_host: 'imap.good.example', imap_port: 993, imap_security: 'SSL / TLS', smtp_host: 'smtp.good.example', smtp_port: 587, smtp_security: 'STARTTLS' },
  'gone.example': { imap_host: 'mail.gone.example', imap_port: 993, imap_security: 'SSL / TLS', smtp_host: 'smtp.good.example', smtp_port: 587, smtp_security: 'STARTTLS' },
  'slow.example': { imap_host: 'imap.slow.example', imap_port: 993, imap_security: 'SSL / TLS' },
  'wrong.example': { imap_host: '', smtp_host: 'smtp.good.example', smtp_port: 465, smtp_security: 'STARTTLS' },
};

test('extract finds hosts with their port and security', () => {
  const e = extract(list);
  assert.equal(e.length, 7);
  const imap = e.find((x) => x.host === 'imap.good.example');
  assert.equal(imap.port, 993);
  assert.equal(imap.security, 'implicit');
  assert.equal(e.find((x) => x.host === 'smtp.good.example' && x.port === 587).security, 'starttls');
});

test('normalizeHost strips scheme, port and trailing dot, rejects junk', () => {
  assert.equal(normalizeHost('IMAP.Example.com.'), 'imap.example.com');
  assert.equal(normalizeHost('imaps://imap.example.com:993/'), 'imap.example.com');
  assert.equal(normalizeHost('not a host'), null);
  assert.equal(normalizeHost('localhost'), null);
});

test('securityKind reads the usual wording', () => {
  assert.equal(securityKind('SSL / TLS'), 'implicit');
  assert.equal(securityKind('STARTTLS'), 'starttls');
  assert.equal(securityKind('none'), 'none');
  assert.equal(securityKind(undefined), null);
});

test('only NXDOMAIN-style answers make a host dead; timeouts are unverified', async () => {
  assert.equal((await lookupHost('a.example', fake({ dead: ['a.example'] }))).status, 'dead');
  assert.equal((await lookupHost('a.example', fake())).status, 'unverified');
  assert.equal((await lookupHost('a.example', fake({ live: ['a.example'] }))).status, 'ok');
});

test('static findings: port/security mismatch and blank host', () => {
  const kinds = staticFindings(extract(list)).map((f) => f.kind);
  assert.ok(kinds.includes('port-security'));
  assert.ok(kinds.includes('empty-host'));
});

test('a clean entry has no findings', () => {
  assert.deepEqual(staticFindings(extract({ ok: list['good.example'] })), []);
});

test('audit separates dead from unverified', async () => {
  const r = await audit(extract(list), {
    resolver: fake({ live: ['imap.good.example', 'smtp.good.example'], dead: ['mail.gone.example'] }),
  });
  const kinds = r.findings.map((f) => f.kind);
  assert.ok(kinds.includes('dead-host'));
  assert.ok(kinds.includes('unverified-host'));
  const dead = r.findings.find((f) => f.kind === 'dead-host');
  assert.equal(dead.entry.host, 'mail.gone.example');
});

test('--connect: unreachable is reported but a good probe is not', async () => {
  const entries = extract({ x: { imap_host: 'imap.good.example', imap_port: 993, imap_security: 'SSL / TLS' } });
  const bad = await audit(entries, { resolver: fake({ live: ['imap.good.example'] }), connect: true, probe: async () => ({ status: 'unverified', detail: 'timeout' }) });
  assert.equal(bad.findings.length, 1);
  assert.equal(bad.findings[0].kind, 'unreachable');
  const good = await audit(entries, { resolver: fake({ live: ['imap.good.example'] }), connect: true, probe: async () => ({ status: 'ok' }) });
  assert.equal(good.findings.length, 0);
});

test('templates and IP addresses are not hostnames to flag', () => {
  const e = extract({ a: { imap_host: 'mail.%EMAILDOMAIN%', smtp_host: '127.0.0.1' } });
  assert.equal(e.length, 2);
  assert.ok(e.every((x) => x.host === null && x.template));
  assert.deepEqual(staticFindings(e).filter((f) => f.kind === 'invalid-host'), []);
});

test('a name is dead only when a second resolver agrees', async () => {
  const lying = fake({ dead: ['a.example'] });
  const truthful = fake({ live: ['a.example'] });
  const agree = fake({ dead: ['a.example'] });
  assert.equal((await lookupHost('a.example', lying, [truthful])).status, 'unverified');
  assert.equal((await lookupHost('a.example', lying, [agree, agree])).status, 'dead');
  assert.equal((await lookupHost('a.example', lying, [fake()])).status, 'unverified');
});
