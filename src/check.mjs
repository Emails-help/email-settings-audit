import { Resolver } from 'node:dns/promises';
import net from 'node:net';
import tls from 'node:tls';

// Status of one hostname. The wording matters: a failed lookup is only "dead"
// when the DNS server said the name does not exist. Timeouts and server
// failures say nothing about the provider, so they are "unverified".
export const DEAD = 'dead';
export const OK = 'ok';
export const UNVERIFIED = 'unverified';

const NOT_THERE = new Set(['ENOTFOUND', 'ENODATA']);

export function makeResolver(servers) {
  const r = new Resolver({ timeout: 4000, tries: 2 });
  if (servers && servers.length) r.setServers(servers);
  return r;
}

/** Look up one host. `resolver` only needs resolve4/resolve6/resolveCname. */
export async function lookupHost(host, resolver, confirmers = []) {
  const first = await lookupOnce(host, resolver);
  if (first.status !== DEAD || !confirmers.length) return first;
  // A resolver can lie (ISP filtering, broken local DNS). Call a name dead only
  // when every other resolver agrees it does not exist.
  for (const c of confirmers) {
    const again = await lookupOnce(host, c);
    if (again.status === OK) return { status: UNVERIFIED, detail: 'resolvers disagree: the system resolver says ' + first.detail + ' but another resolves it' };
    if (again.status !== DEAD) return { status: UNVERIFIED, detail: 'could not confirm ' + first.detail + ' with a second resolver' };
  }
  return first;
}

async function lookupOnce(host, resolver) {
  const attempts = [
    ['A', () => resolver.resolve4(host)],
    ['AAAA', () => resolver.resolve6(host)],
    ['CNAME', () => resolver.resolveCname(host)],
  ];
  const errors = [];
  for (const [type, run] of attempts) {
    try {
      const answers = await run();
      if (answers && answers.length) return { status: OK, via: type, detail: answers[0] };
    } catch (err) {
      errors.push(err && err.code ? err.code : String(err));
    }
  }
  // Everything answered "no such name / no data": the name is dead.
  if (errors.length === attempts.length && errors.every((c) => NOT_THERE.has(c))) {
    return { status: DEAD, detail: errors.includes('ENOTFOUND') ? 'NXDOMAIN' : 'no address records' };
  }
  return { status: UNVERIFIED, detail: [...new Set(errors)].join(',') || 'no answer' };
}

/** Optional connection test. A failure is always "unverified": many providers
 *  refuse connections from outside their own country or network. */
export function probePort(host, port, security, timeoutMs = 6000) {
  return new Promise((resolve) => {
    const done = (r) => resolve(r);
    const timer = (sock) => setTimeout(() => { sock.destroy(); done({ status: UNVERIFIED, detail: 'timeout' }); }, timeoutMs);
    if (security === 'implicit' || port === 993 || port === 995 || port === 465) {
      const s = tls.connect({ host, port, servername: host, rejectUnauthorized: true });
      const t = timer(s);
      s.once('secureConnect', () => { clearTimeout(t); s.end(); done({ status: OK, detail: 'TLS ok' }); });
      s.once('error', (e) => {
        clearTimeout(t);
        const cert = /CERT|certificate|hostname|altname/i.test(String(e.code) + e.message);
        done({ status: cert ? 'bad-certificate' : UNVERIFIED, detail: e.code || e.message });
      });
    } else {
      const s = net.connect({ host, port });
      const t = timer(s);
      s.once('connect', () => { clearTimeout(t); s.end(); done({ status: OK, detail: 'TCP ok' }); });
      s.once('error', (e) => { clearTimeout(t); done({ status: UNVERIFIED, detail: e.code || e.message }); });
    }
  });
}

/** Problems visible from the list alone, no network needed. */
export function staticFindings(entries) {
  const out = [];
  const byOwner = new Map();
  for (const e of entries) {
    if (!byOwner.has(e.path.replace(/[^.]+$/, ''))) byOwner.set(e.path.replace(/[^.]+$/, ''), []);
    byOwner.get(e.path.replace(/[^.]+$/, '')).push(e);

    if (e.host === null && e.raw.trim() !== '' && !e.template) {
      out.push({ kind: 'invalid-host', entry: e, message: `"${e.raw}" is not a hostname` });
    }
    const p = e.port;
    const s = e.security;
    if (p === 465 && s === 'starttls') {
      out.push({ kind: 'port-security', entry: e, message: 'port 465 expects TLS from the first byte, but the entry says STARTTLS' });
    }
    if ((p === 993 || p === 995) && s === 'starttls') {
      out.push({ kind: 'port-security', entry: e, message: `port ${p} is implicit TLS, but the entry says STARTTLS` });
    }
    if (p === 587 && s === 'implicit') {
      out.push({ kind: 'port-security', entry: e, message: 'port 587 normally uses STARTTLS, but the entry says implicit TLS' });
    }
    if (s === 'none' && (p === 465 || p === 993 || p === 995 || p === 587)) {
      out.push({ kind: 'no-encryption', entry: e, message: `port ${p} with no encryption` });
    }
  }
  // An object with a host for one protocol and an empty host for another.
  for (const group of byOwner.values()) {
    const filled = group.some((e) => e.host);
    for (const e of group) {
      if (filled && e.raw.trim() === '') {
        out.push({ kind: 'empty-host', entry: e, message: `${e.protocol} host is empty while other hosts in the same entry are set` });
      }
    }
  }
  return out;
}

/** Run `fn` over `items` with at most `limit` in flight. */
export async function pool(items, limit, fn) {
  const results = new Array(items.length);
  let next = 0;
  const worker = async () => {
    while (next < items.length) {
      const i = next++;
      results[i] = await fn(items[i], i);
    }
  };
  await Promise.all(Array.from({ length: Math.min(limit, items.length) }, worker));
  return results;
}

export async function audit(entries, { resolver, confirmers = [], connect = false, concurrency = 16, probe = probePort } = {}) {
  const hosts = [...new Set(entries.map((e) => e.host).filter(Boolean))];
  const lookups = new Map();
  await pool(hosts, concurrency, async (h) => lookups.set(h, await lookupHost(h, resolver, confirmers)));

  const findings = staticFindings(entries);
  for (const e of entries) {
    if (!e.host) continue;
    const r = lookups.get(e.host);
    if (r.status === DEAD) findings.push({ kind: 'dead-host', entry: e, message: `${e.host}: ${r.detail}` });
    else if (r.status === UNVERIFIED) findings.push({ kind: 'unverified-host', entry: e, message: `${e.host}: lookup inconclusive (${r.detail})` });
  }
  if (connect) {
    const targets = entries.filter((e) => e.host && e.port && lookups.get(e.host).status === OK);
    await pool(targets, concurrency, async (e) => {
      const r = await probe(e.host, e.port, e.security);
      if (r.status === 'bad-certificate') findings.push({ kind: 'bad-certificate', entry: e, message: `${e.host}:${e.port} presents a certificate that does not match (${r.detail})` });
      else if (r.status === UNVERIFIED) findings.push({ kind: 'unreachable', entry: e, message: `${e.host}:${e.port} did not answer from here (${r.detail}); may refuse outside networks` });
    });
  }
  return { hosts: hosts.length, entries: entries.length, findings };
}
