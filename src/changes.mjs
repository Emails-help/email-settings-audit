// Mail servers that a provider has retired, each with its permanent change ID
// from https://emails.help/email-changes. The list is bundled, so the check
// works offline.
import { readFileSync } from 'node:fs';

const data = JSON.parse(readFileSync(new URL('./data/changes.json', import.meta.url), 'utf8'));

export const snapshot = data.snapshot;

/** In effect on `today`, at the precision the provider gave (2027, 2027-04 or 2027-04-01). */
export function inEffect(change, today) {
  return change.date === null || change.date <= today.slice(0, change.date.length);
}

export function retiredHosts(today = new Date().toISOString().slice(0, 10), changes = data.changes) {
  const byHost = new Map();
  for (const change of changes) {
    if (inEffect(change, today)) for (const host of change.hosts) byHost.set(host, change);
  }
  return byHost;
}

export function changeFindings(entries, byHost = retiredHosts()) {
  return entries.filter(entry => entry.host && byHost.has(entry.host)).map(entry => {
    const change = byHost.get(entry.host);
    return { kind: 'retired-host', entry, change, message: `${entry.host} was retired: ${change.title} (${change.id}, ${change.url})` };
  });
}
