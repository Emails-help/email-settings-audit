// Pull mail server entries out of any JSON provider list.
//
// The shape of provider lists differs from project to project, so this does
// not depend on one schema. It walks the JSON and, in every object, looks for
// keys that name a mail host (imap_host, smtp_host, host, hostname, server ...)
// together with the sibling port and security keys of the same protocol.

const HOST_KEY = /^(?:(imap|smtp|pop3?|incoming|outgoing)[_-]?)?(?:host|hostname|server)$/i;
const HOSTNAME = /^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{0,62}$/i;

function family(key) {
  const m = HOST_KEY.exec(key);
  if (!m) return null;
  const p = (m[1] || '').toLowerCase();
  if (p === 'incoming') return 'imap';
  if (p === 'outgoing') return 'smtp';
  if (p === 'pop') return 'pop3';
  return p || 'host';
}

function sibling(obj, fam, suffixes) {
  const names = fam === 'host' ? [''] : [fam + '_', fam + '-', fam];
  for (const n of names) {
    for (const s of suffixes) {
      for (const k of Object.keys(obj)) {
        if (k.toLowerCase() === (n + s).toLowerCase()) return obj[k];
      }
    }
  }
  return undefined;
}

const PLACEHOLDER = /%[A-Z_]+%|\{\{|\$\{/;
const IP_LITERAL = /^(?:\d{1,3}\.){3}\d{1,3}$|^[0-9a-f:]+:[0-9a-f:]*$/i;

/** Values that are templates or IP addresses: nothing to look up, not an error. */
export function isNotLookupable(value) {
  if (typeof value !== 'string') return false;
  const v = value.trim().replace(/:\d+$/, '');
  return PLACEHOLDER.test(value) || IP_LITERAL.test(v) || v.toLowerCase() === 'localhost';
}

export function normalizeHost(value) {
  if (typeof value !== 'string') return null;
  let v = value.trim().toLowerCase().replace(/^[a-z]+:\/\//, '').replace(/\/.*$/, '');
  // "host:port" is common; keep only the host part.
  v = v.replace(/:\d+$/, '').replace(/\.$/, '');
  return HOSTNAME.test(v) ? v : null;
}

/** 'implicit' | 'starttls' | 'none' | null, from whatever words a list uses. */
export function securityKind(value) {
  if (value === undefined || value === null) return null;
  const s = String(value).toLowerCase();
  if (/starttls/.test(s)) return 'starttls';
  if (/(^|[^a-z])(ssl|tls)([^a-z]|$)/.test(s) || /implicit/.test(s)) return 'implicit';
  if (/^(none|plain|off|false)$/.test(s.trim())) return 'none';
  return null;
}

export function extract(json) {
  const entries = [];
  const walk = (node, path) => {
    if (Array.isArray(node)) {
      node.forEach((v, i) => walk(v, path.concat(i)));
      return;
    }
    if (node === null || typeof node !== 'object') return;
    for (const [key, value] of Object.entries(node)) {
      const fam = family(key);
      if (fam && typeof value === 'string') {
        const prefix = (HOST_KEY.exec(key)[1] || 'host').toLowerCase();
        const read = suffixes => sibling(node, prefix, suffixes) ?? (prefix !== fam ? sibling(node, fam, suffixes) : undefined);
        const port = read(['port']);
        const security = read(['security', 'socket_type', 'sockettype', 'encryption']);
        const auth = read(['auth', 'authentication', 'auth_method']);
        entries.push({
          path: path.concat(key).join('.'),
          // Closest named ancestor: the provider/domain this belongs to.
          owner: String(path.filter((p) => typeof p === 'string').slice(-1)[0] ?? ''),
          protocol: fam,
          raw: value,
          host: value.trim() === '' ? '' : isNotLookupable(value) ? null : normalizeHost(value),
          template: isNotLookupable(value),
          port: port === undefined || port === '' ? null : Number(port),
          security: securityKind(security),
          legacyGmailAuth: typeof auth === 'string' && /^less[ _-]+secure[ _-]+apps?$/i.test(auth.trim()),
        });
      } else if (value && typeof value === 'object') {
        walk(value, path.concat(key));
      }
    }
  };
  walk(json, []);
  return entries;
}
