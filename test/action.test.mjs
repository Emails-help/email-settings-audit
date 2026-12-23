import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, readFileSync, rmSync, writeFileSync, symlinkSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { spawnSync } from 'node:child_process';
import { lookupHost } from '../src/check.mjs';

const script = fileURLToPath(new URL('../action/index.mjs', import.meta.url));
const valid = { smtp_host: 'smtp.example.com', smtp_port: 465, smtp_security: 'SSL/TLS' };
function run(t, data, options = {}, filename = 'providers.json') {
  const dir = mkdtempSync(join(tmpdir(), 'email-action-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const env = { GITHUB_WORKSPACE: dir, GITHUB_OUTPUT: join(dir, 'out'), GITHUB_STEP_SUMMARY: join(dir, 'summary'), ...options };
  writeFileSync(join(dir, filename), typeof data === 'string' ? data : JSON.stringify(data));
  writeFileSync(join(dir, 'second file.json'), JSON.stringify(valid));
  if (process.platform !== 'win32') symlinkSync(script, join(dir, 'other.json'));
  const child = spawnSync(process.execPath, [script], { cwd: dir, env, encoding: 'utf8', timeout: 5000 });
  assert.ifError(child.error);
  return { status: child.status, log: child.stdout + child.stderr,
    output: () => readFileSync(env.GITHUB_OUTPUT, 'utf8'), summary: () => readFileSync(env.GITHUB_STEP_SUMMARY, 'utf8') };
}

test('offline default, multiple paths and no double count', t => {
  const r = run(t, valid, { INPUT_FILES: 'providers.json\nsecond file.json\n./providers.json' });
  assert.equal(r.status, 0);
  assert.equal(r.output(), 'entries=2\nfindings=0\nfailures=0\n');
  assert.match(r.summary(), /DNS checks: off/);
});

test('errors have annotations and counts even on failure', t => {
  const r = run(t, [{ ...valid, smtp_security: 'STARTTLS' },
    { imap_host: 'imap.example.com', imap_port: 993, imap_security: 'none' },
    { ...valid, smtp_port: 70000 }]);
  assert.equal(r.status, 1);
  assert.match(r.log, /::error file=providers.json,title=port-security::0.smtp_host/);
  assert.match(r.output(), /failures=3/);
});

test('587 SSL is advisory, explicit policy can block', t => {
  const data = { ...valid, smtp_port: 587 };
  assert.equal(run(t, data).status, 0);
  assert.equal(run(t, data, { 'INPUT_FAIL-ON': 'check-587' }).status, 1);
  assert.equal(run(t, { ...valid, smtp_security: 'none' }, { 'INPUT_FAIL-ON': 'none' }).status, 0);
});

test('untrusted strings cannot emit workflow commands or leak raw values', t => {
  const r = run(t, { ['x\n::error::bad%0A']: { host: 'SECRET VALUE' } });
  assert.equal(r.status, 0);
  assert.doesNotMatch(r.log + r.summary(), /SECRET|\n::error::bad/);
  assert.match(r.log, /%0A::error::bad%250A/);
});

test('malformed or unsuitable input fails without disclosing JSON', t => {
  for (const data of ['{ "secret": "SECRET VALUE"', {}, []]) {
    const r = run(t, data);
    assert.equal(r.status, 2);
    assert.doesNotMatch(r.log, /SECRET/);
  }
});

test('unknown policies and paths outside the workspace fail', t => {
  for (const opts of [{ INPUT_DNS: 'on' }, { 'INPUT_FAIL-ON': 'typo' }, { INPUT_FILES: '../other.json' },
    { INPUT_FILES: 'other.json' }, { INPUT_FILES: '/tmp/providers.json' }])
    assert.equal(run(t, valid, opts).status, 2);
});

test('NXDOMAIN needs agreement, ENODATA is never a dead name', async () => {
  const fake = code => {
    const call = async () => { throw Object.assign(new Error(), { code }); };
    return { resolve4: call, resolve6: call, resolveCname: call };
  };
  const nx = fake('ENOTFOUND'), empty = fake('ENODATA');
  for (const [a, b, status] of [[nx, nx, 'dead'], [nx, empty, 'unverified'], [empty, empty, 'unverified'],
    [nx, fake('ETIMEOUT'), 'unverified']])
    assert.equal((await lookupHost('mail.example', a, [b])).status, status);
});

test('retired auth requires an explicit Gmail setting', t => {
  const gmail = { ...valid, smtp_host: 'smtp.gmail.com', smtp_auth: 'less_secure_apps' };
  const r = run(t, [gmail, { ...gmail, smtp_auth: 'password' }, { ...valid, smtp_auth: 'less_secure_apps' }]);
  assert.equal(r.status, 1);
  assert.match(r.output(), /findings=1\nfailures=1/);
  assert.match(r.log, /title=retired-auth/);
});

test('pop and outgoing aliases retain the corresponding siblings', t => {
  const r = run(t, { pop_host: 'pop.example.com', pop_port: 995, pop_security: 'STARTTLS',
    outgoing_host: 'smtp.example.com', outgoing_port: 465, outgoing_security: 'none' });
  assert.equal(r.status, 1);
  assert.match(r.output(), /failures=2/);
});

test('annotation messages preserve colons and commas while properties escape them', t => {
  const r = run(t, { 'a:b,c': { ...valid, smtp_security: 'STARTTLS' } }, { INPUT_FILES: 'a,b.json' }, 'a,b.json');
  assert.equal(r.status, 1);
  assert.match(r.log, /::error file=a%2Cb\.json,title=port-security::a:b,c\.smtp_host/);
});

test('missing files preserve punctuation in the error message', t => {
  const r = run(t, valid, { INPUT_FILES: 'missing.json' });
  assert.equal(r.status, 2);
  assert.match(r.log, /^::error::Input 1: expected a readable provider JSON or \.env file/m);
});

test('retired servers are a warning with the change ID, and can block', t => {
  const data = { cox: { smtp_host: 'smtp.cox.net', smtp_port: 465, smtp_security: 'SSL/TLS' } };
  const r = run(t, data);
  assert.equal(r.status, 0);
  assert.match(r.log, /::warning file=providers.json,title=retired-host::cox.smtp_host .*EMAIL-2025-0001 https:\/\/emails.help\/email-changes\/email-2025-0001/);
  assert.match(r.summary(), /\[EMAIL-2025-0001\]\(https:/);
  assert.equal(run(t, data, { 'INPUT_FAIL-ON': 'retired-host' }).status, 1);
});

test('reads .env files without printing values', t => {
  const env = 'MAIL_HOST=smtp.example.com\nMAIL_PORT=465\nMAIL_ENCRYPTION=starttls\nMAIL_PASSWORD=SECRETVALUE\n';
  const r = run(t, env, { INPUT_FILES: '.env.example' }, '.env.example');
  assert.equal(r.status, 1);
  assert.match(r.log, /::error file=.env.example,title=port-security::MAIL_HOST/);
  assert.doesNotMatch(r.log + r.summary(), /SECRETVALUE|smtp\.example/);
  assert.equal(run(t, 'APP_NAME=x\nMAIL_HOST=\n', { INPUT_FILES: '.env.example' }, '.env.example').status, 0);
  assert.equal(run(t, env.replace('starttls', 'tls').replace('465', '587'), { INPUT_FILES: '.env.example' }, '.env.example').output(), 'entries=1\nfindings=0\nfailures=0\n');
});

test('compare is opt-in and names the documented value and source', t => {
  const data = [{ domain: 'aol.com', smtp_host: 'smtp.aol.com', smtp_port: 587, smtp_security: 'STARTTLS' }];
  assert.match(run(t, data).output(), /findings=0/);
  const r = run(t, data, { INPUT_COMPARE: 'true' });
  assert.equal(r.status, 0);
  assert.match(r.log, /title=differs-from-docs::aol.com smtp.port .*Documented: 465\. https:\/\//);
  assert.equal(run(t, data, { INPUT_COMPARE: 'maybe' }).status, 2);
});
