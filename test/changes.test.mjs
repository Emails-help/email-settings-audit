import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { extract } from '../src/extract.mjs';
import { changeFindings, inEffect, retiredHosts } from '../src/changes.mjs';
import { isDotenv, parseDotenv } from '../src/dotenv.mjs';

test('bundled changes have an ID, a link and hosts', () => {
  const { changes } = JSON.parse(readFileSync(new URL('../src/data/changes.json', import.meta.url), 'utf8'));
  for (const c of changes) {
    assert.match(c.id, /^EMAIL-\d{4}-\d{4}$/);
    assert.equal(c.url, 'https://emails.help/email-changes/' + c.id.toLowerCase());
    assert.ok(c.hosts.length);
  }
});

test('a change counts only once it is in effect', () => {
  const on = (date, today) => inEffect({ date }, today);
  assert.equal(on('2027-04-01', '2027-03-31'), false);
  assert.equal(on('2027-04-01', '2027-04-01'), true);
  assert.equal(on('2027-04', '2027-03-31'), false);
  assert.equal(on('2027-04', '2027-04-01'), true);
  assert.equal(on('2025', '2026-01-01'), true);
  assert.equal(on(null, '2026-01-01'), true);
  assert.equal(retiredHosts('2026-01-01').has('imap.mail.goo.jp'), false);
});

test('finds a retired server by exact name only', () => {
  const found = changeFindings(extract({ a: { smtp_host: 'SMTP.cox.net.' }, b: { smtp_host: 'x.smtp.cox.net' } }));
  assert.equal(found.length, 1);
  assert.equal(found[0].change.id, 'EMAIL-2025-0001');
});

test('reads mail variables from a .env file and nothing else', () => {
  const env = parseDotenv(`
APP_KEY=base64:SECRET
DB_HOST=db.example.com
REDIS_HOST=127.0.0.1
MAILCHIMP_SERVER=us1.example.com
MAIL_HOST=smtp.example.com   # comment
MAIL_PORT="587"
MAIL_USERNAME=me
MAIL_PASSWORD=SECRET
MAIL_ENCRYPTION=tls
export IMAP_HOST='imap.example.com'
IMAP_PORT=993
IMAP_ENCRYPTION=starttls
EMAIL_HOST=django.example.com
EMAIL_PORT=465
EMAIL_USE_SSL=True
BACKUP_SMTP_HOST=
`);
  assert.deepEqual(env, {
    MAIL_HOST: { smtp_host: 'smtp.example.com', smtp_port: '587', smtp_security: 'starttls' },
    IMAP_HOST: { imap_host: 'imap.example.com', imap_port: '993', imap_security: 'starttls' },
    EMAIL_HOST: { smtp_host: 'django.example.com', smtp_port: '465', smtp_security: 'implicit' },
  });
  assert.doesNotMatch(JSON.stringify(env), /SECRET/);
});

test('recognizes .env file names', () => {
  for (const name of ['.env', '.env.example', 'app/.env.local.example']) assert.ok(isDotenv(name), name);
  for (const name of ['env', 'x.env.js/a', 'config.env.exe ', 'my.env']) assert.ok(!isDotenv(name), name);
});
