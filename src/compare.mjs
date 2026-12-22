import { domainToASCII } from 'node:url';
import { isNotLookupable, normalizeHost } from './extract.mjs';

const protocols = new Map([['imap', 'imap'], ['pop', 'pop3'], ['pop3', 'pop3'], ['smtp', 'smtp']]);
const fields = ['host', 'port', 'encryption'];
const hostKeys = ['host', 'hostname', 'server'];
const securityKeys = ['encryption', 'security', 'sockettype'];

const object = value => value !== null && typeof value === 'object' && !Array.isArray(value);

function domain(value) {
  if (typeof value !== 'string' || /[\s/@:*%{}]/.test(value.trim()) || isNotLookupable(value)) return null;
  return normalizeHost(domainToASCII(value.trim()));
}

function canonicalKeys(value) {
  return Object.fromEntries(Object.entries(value).map(([key, field]) => [
    key.toLowerCase().replace(/[-_]/g, ''), field,
  ]));
}

function pick(value, keys) {
  return keys.map(key => value[key]).find(field => field !== null && field !== undefined);
}

function encryption(value) {
  if (typeof value !== 'string' && value !== false) return null;
  switch (String(value).trim().toLowerCase().replace(/\s*\/\s*/g, '/').replace(/\s+/g, ' ')) {
    case 'ssl':
    case 'ssl/tls':
    case 'implicit':
    case 'implicit tls': return 'ssl';
    case 'starttls':
    case 'start tls': return 'starttls';
    case 'none':
    case 'plain':
    case 'off':
    case 'false': return 'none';
    default: return null;
  }
}

function port(value) {
  if (typeof value !== 'number' && !(typeof value === 'string' && /^\d+$/.test(value.trim()))) return null;
  const number = Number(value);
  return Number.isInteger(number) && number > 0 && number <= 65535 ? number : null;
}

function endpoint(value) {
  const rawHost = pick(value, hostKeys);
  const host = domain(rawHost);
  // Ignore a whole endpoint when it uses a placeholder or cannot name a host.
  if (!host) return null;
  const rawEncryption = pick(value, securityKeys);
  const normalized = encryption(rawEncryption);
  return {
    host,
    port: port(value.port),
    unrecognizedEncryption: rawEncryption !== undefined && normalized === null,
    encryption: normalized ??
      (value.secure === true ? 'ssl' : value.requiretls === true ? 'starttls' : null),
  };
}

function endpoints(record, defaultProtocol) {
  const result = [];
  const add = (protocol, value) => {
    for (const item of Array.isArray(value) ? value : [value]) {
      const server = object(item) ? endpoint(canonicalKeys(item)) : null;
      if (server) result.push([protocol, server]);
    }
  };
  const keys = canonicalKeys(record);
  for (const [prefix, protocol] of protocols) {
    add(protocol, keys[prefix]);
    const flat = Object.fromEntries(
      ['port', 'secure', 'requiretls', ...hostKeys, ...securityKeys].map(key => [key, keys[prefix + key]]),
    );
    add(protocol, flat);
    for (const group of ['incoming', 'outgoing']) {
      if (object(keys[group])) add(protocol, canonicalKeys(keys[group])[prefix]);
    }
  }
  const protocol = protocols.get(String(keys.protocol ?? keys.type ?? '').toLowerCase()) ?? defaultProtocol;
  if (protocol) add(protocol, keys);
  return result;
}

function aliasTarget(map, key) {
  const seen = new Set();
  while (typeof key === 'string' && Object.hasOwn(map, key) && !seen.has(key)) {
    seen.add(key);
    const row = map[key];
    if (!object(row)) return null;
    if (!Object.hasOwn(row, 'alias')) return row;
    key = row.alias;
  }
  return null;
}

function compareInput(input, defaultProtocol, domainKeys) {
  const records = [];
  let aliasesSkipped = 0;
  function visit(value, keyedDomain = null, aliasDomain = null) {
    if (Array.isArray(value)) {
      for (const row of value) visit(row, keyedDomain);
      return;
    }
    if (!object(value)) return;

    const keys = canonicalKeys(value);
    const declared = [keys.domain, ...(Array.isArray(keys.domains) ? keys.domains : [])];
    // An alias inherits endpoint settings, never the target's domain identity.
    const domains = new Set(aliasDomain ? [aliasDomain] : declared.map(domain).filter(Boolean));
    if (!domains.size && keyedDomain && keys.domain === undefined && keys.domains === undefined) domains.add(keyedDomain);
    if (domains.size) {
      for (const [protocol, server] of endpoints(value, defaultProtocol)) {
        for (const name of domains) records.push({ domain: name, protocol, server });
      }
      return;
    }

    if (Array.isArray(keys.providers) || object(keys.providers)) visit(keys.providers);
    for (const [key, row] of Object.entries(value)) {
      const name = domainKeys ? domain(key) : null;
      if (object(row) && Object.hasOwn(row, 'alias')) {
        const target = name && aliasTarget(value, key);
        if (target) visit(target, null, name);
        else aliasesSkipped++;
      } else if (name || (object(row) && (Object.hasOwn(row, 'domain') || Object.hasOwn(row, 'domains')))) {
        visit(row, name);
      }
    }
  }
  visit(input);
  return { records, aliasesSkipped };
}

function indexDomains(providers) {
  const byDomain = new Map();
  for (const provider of providers) {
    for (const name of new Set(provider.domains.map(domain).filter(Boolean))) {
      const matches = byDomain.get(name) ?? [];
      matches.push(provider);
      byDomain.set(name, matches);
    }
  }
  return byDomain;
}

function referenceEndpoints(provider, protocol) {
  const main = protocol === 'smtp' ? provider.outgoing?.smtp : provider.incoming?.[protocol];
  if (!main) return [];
  return [main, ...(main.alternative ? [main.alternative] : [])].map(value => ({
    host: domain(value.host ?? main.host),
    port: port(value.port),
    encryption: value.security_documented === false ? null : encryption(value.security),
  }));
}

function difference(theirs, expected) {
  const candidates = expected.map(ours => {
    const comparable = fields.filter(field => theirs[field] !== null && ours[field] !== null);
    const changed = comparable.filter(field => theirs[field] !== ours[field]);
    return { ours, comparable, changed };
  }).filter(candidate => candidate.comparable.length > 0);
  // Compare complete combinations. Prefer the closest documented candidate and
  // use a matching port to break a tie between TLS variants on the same host.
  return candidates.sort((a, b) =>
    a.changed.length - b.changed.length ||
    Number(b.ours.port === theirs.port) - Number(a.ours.port === theirs.port) ||
    b.comparable.length - a.comparable.length,
  )[0];
}

export function compare(input, dataset, { defaultProtocol, domainKeys = false } = {}) {
  const byDomain = indexDomains(dataset.providers);
  const matched = new Set();
  const seen = new Set();
  const differences = [];
  let comparedEndpoints = 0;
  let unrecognizedEncryption = 0;
  const { records, aliasesSkipped } = compareInput(input, defaultProtocol, domainKeys);
  for (const row of records) {
    const key = JSON.stringify(row);
    if (seen.has(key)) continue;
    seen.add(key);

    const matches = byDomain.get(row.domain);
    if (matches?.length !== 1 || !matches[0].client_access) continue;
    const provider = matches[0];
    const sources = provider.sources.filter(url => typeof url === 'string' && url.startsWith('https://'));
    if (!sources.length) continue;
    const result = difference(row.server, referenceEndpoints(provider, row.protocol));
    if (!result) continue;
    matched.add(row.domain);
    comparedEndpoints++;
    if (row.server.unrecognizedEncryption) unrecognizedEncryption++;
    for (const field of result.changed) {
      differences.push({
        status: 'different',
        domain: row.domain,
        field: row.protocol + '.' + field,
        theirs: row.server[field],
        ours: result.ours[field],
        sources,
        verified: provider.verified,
      });
    }
  }
  const report = { matchedDomains: matched.size, comparedEndpoints, unrecognizedEncryption, aliasesSkipped, differences };
  if (!comparedEndpoints) {
    report.notice = 'Nothing was compared. Use --domain-keys for maps keyed by domain or --protocol imap|pop3|smtp for untyped host fields.';
  }
  return report;
}
