// Mail settings in .env style files, such as .env.example.
//
// Only variables whose name says they are about mail are read, and only the
// host, port and encryption ones. Passwords and other values are never kept.
const LINE = /^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*?)\s*$/;
const MAIL = /(?:^|_)(?:E?MAIL|MAILER|SMTP|IMAP|POP3?)(?:_|$)/;
const KEEP = /_(?:HOST|HOSTNAME|SERVER|PORT|ENCRYPTION|SECURITY|SCHEME|SECURE|USE_TLS|USE_SSL)$/;

function unquote(raw) {
  const quoted = /^(["'])(.*?)\1/.exec(raw);
  return quoted ? quoted[2] : raw.replace(/\s+#.*$/, '').replace(/^#.*$/, '');
}

function security(vars, prefix, port) {
  const yes = name => /^(?:true|1|yes|on)$/i.test(vars.get(prefix + name) ?? '');
  // Django: USE_TLS means STARTTLS, USE_SSL means TLS from the start.
  if (yes('_USE_SSL') || yes('_SECURE')) return 'implicit';
  if (yes('_USE_TLS')) return 'starttls';
  const word = (vars.get(prefix + '_ENCRYPTION') ?? vars.get(prefix + '_SECURITY') ?? vars.get(prefix + '_SCHEME') ?? '').toLowerCase();
  if (word === 'smtps') return 'implicit';
  // Laravel and others write "tls" for both kinds; the port decides.
  if (word === 'tls') return port === '587' || port === '25' ? 'starttls' : 'implicit';
  return ['smtp', 'null', ''].includes(word) ? undefined : word;
}

/** @returns {object} variable prefix => { smtp_host, smtp_port, smtp_security } for extract() */
export function parseDotenv(text) {
  const vars = new Map();
  for (const line of text.split(/\r?\n/)) {
    const m = LINE.exec(line);
    if (m && MAIL.test(m[1].toUpperCase()) && KEEP.test(m[1].toUpperCase())) vars.set(m[1].toUpperCase(), unquote(m[2]));
  }

  const out = {};
  for (const [name, host] of vars) {
    const m = /^(.*)_(?:HOST|HOSTNAME|SERVER)$/.exec(name);
    // A blank host in a template is normal, not a finding.
    if (!m || host === '') continue;
    const protocol = /(?:^|_)IMAP(?:_|$)/.test(m[1]) ? 'imap' : /(?:^|_)POP3?(?:_|$)/.test(m[1]) ? 'pop3' : 'smtp';
    const port = vars.get(m[1] + '_PORT');
    const entry = { [protocol + '_host']: host };
    if (/^\d+$/.test(port ?? '')) entry[protocol + '_port'] = port;
    const kind = security(vars, m[1], port);
    if (kind !== undefined) entry[protocol + '_security'] = kind;
    out[name] = entry;
  }
  return out;
}

export const isDotenv = name => /(?:^|[\\/])\.env(?:\.[A-Za-z0-9_-]+)*$/.test(name);
