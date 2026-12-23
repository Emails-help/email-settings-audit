# emails-help-audit

Check the mail servers in a provider list. Point it at a JSON file of IMAP and
SMTP settings and it reports:

- **dead hostnames**: the name does not exist in DNS
- **port and encryption that disagree**: port 465 marked STARTTLS, port 993 marked STARTTLS, port 587 marked implicit TLS
- **secure ports listed with no encryption**
- **blank hosts**: an IMAP host left empty while the SMTP host is set
- **retired servers**: the provider moved or closed this server, with the ID of the change, such as [EMAIL-2025-0001](https://emails.help/email-changes/email-2025-0001)
- with `--connect`: certificates that do not match the host, and hosts that do not answer

No dependencies. Node 18 or newer.

```bash
npx --yes --package=git+https://github.com/Emails-help/email-settings-audit.git#v1.2.0 emails-help-audit providers.json
```

```
dead-host        gone.example.imap_host
                 mail.gone.example: NXDOMAIN
port-security    wrong.example.smtp_host
                 port 465 expects TLS from the first byte, but the entry says STARTTLS

4 entries, 3 hostnames checked.
1 dead-host, 1 port-security
```

## What it reads

It does not need one schema. It walks the JSON and, in each object, reads keys
such as `imap_host`, `smtp_host`, `host`, `hostname` or `server`, with the
sibling `*_port` and `*_security` keys of the same protocol. Security words
like `SSL / TLS`, `STARTTLS` and `none` are recognised.

## A failed lookup is not always a dead host

Only a DNS answer that says the name does not exist counts as **dead**, and
only when 1.1.1.1 and 8.8.8.8 agree. A local or ISP resolver can return a false
"does not exist"; in that case the host is reported as **unverified**.
Timeouts, server failures and refused connections are reported as
**unverified** or **unreachable**, which prove nothing about the provider:
many providers refuse connections from outside their own country or network.
Check those by hand before you report anything. Template values such as
`%EMAILDOMAIN%` and IP addresses such as `127.0.0.1` are skipped.

## Options

| Option | |
| --- | --- |
| `--connect` | also test TCP/TLS on each host and port |
| `--resolver <ip>` | DNS server to ask (repeatable) |
| `--no-confirm` | skip re-asking 1.1.1.1 and 8.8.8.8 before calling a host dead |
| `--all` | list every finding (default: first five per group) |
| `--json` | print findings as JSON |
| `--fail-on <kinds>` | kinds that make the exit code 1 (default `dead-host,port-security`) |
| `--concurrency <n>` | parallel lookups (default 16) |

## Compare a preset file with the bundled dataset

Run comparison without installing the CLI globally:

```bash
npx --yes --package=git+https://github.com/Emails-help/email-settings-audit.git#v1.2.0 emails-help-audit providers.json --compare
emails-help-audit domains.json --compare --domain-keys
emails-help-audit nodemailer-services.json --compare --protocol smtp --json
```

Comparison is offline and opt-in. Every difference is advisory and exits 0,
including when `--fail-on` is set. The usual DNS and TLS checks run only outside
compare mode. In the GitHub Action, set `compare: true`.

Match by an exact domain in a row's `domain` or `domains`. Arrays and a
`providers` envelope are supported. For a map whose keys represent domains,
pass `--domain-keys`. This also follows aliases within the same map, keeping
the alias domain as the identity. Missing targets and cycles are skipped.
Defaulting to explicit domains prevents a service label
that looks like a domain from being used as identity. Provider names, display
aliases, MX patterns and server hostnames do not establish identity. Domains
with multiple dataset matches are skipped. For host fields without an explicit
protocol, use `--protocol imap`, `--protocol pop3` or `--protocol smtp` when the
file is known to describe a single protocol.

Use flat fields such as `imap_host`, `pop3_port` and `smtp_security`, nested
protocol objects, or explicit `protocol` and `host` fields. `secure: true`
means implicit TLS. `secure: false` alone does not distinguish STARTTLS
from an unencrypted connection. Placeholder hosts, undocumented values and
services without client access are skipped. Documented alternatives are
compared as host, port and encryption combinations.

The report lists domains matched, endpoints compared, skipped aliases, and
encryption labels on compared endpoints that the CLI could not interpret.
Differences include both values, provider source links and verification date.
When nothing was compared, the report shows a notice with the relevant flags. A legacy hostname or another valid port may
still work. Check the provider's own documentation before treating a
difference as an error.

The bundled reference is the 75-row snapshot from
[Emails.help SDK v0.2.2](https://github.com/Emails-help/emails-help-js/blob/v0.2.2/data/providers.json),
generated on 22 December 2026 (UTC) and distributed under
[CC BY 4.0](https://creativecommons.org/licenses/by/4.0/). The
[Emails.help dataset](https://emails.help/email-settings-dataset) lists the
provider sources. The CLI does not fetch new data while comparing.

## GitHub Action

Run this check on pull requests that change email settings in JSON or `.env` files. It needs no npm install,
API key or write permissions. The Action uses Node 24 on the runner. It runs offline
by default and never connects to a mail server.

In the consumer repository, save this as `.github/workflows/email-settings.yml`
and adjust the provider file path:

```yaml
name: Check email settings
on: [push, pull_request]
permissions:
  contents: read
jobs:
  check:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v6
        with:
          persist-credentials: false
      - uses: Emails-help/email-settings-audit@v1
        id: audit
        with:
          files: src/providers.json
          dns: 'false'
```

For an immutable reference, replace `v1` with a reviewed full commit SHA that
contains `action.yml`. The checkout step checks out the consumer repository.
For example, this JSON produces one blocking finding at `example.smtp_host`:

```json
{"example":{"smtp_host":"smtp.example.com","smtp_port":465,"smtp_security":"STARTTLS"}}
```

Use implicit TLS on 465. A matching port and encryption pair alone does not
establish that the provider accepts the settings.

| Input | Default | Behavior |
| --- | --- | --- |
| `files` | `providers.json` | Up to 50 explicit workspace-relative paths, one per line, 5 MiB each. No globs. JSON files, or `.env` files such as `.env.example`. |
| `compare` | `false` | Set to `true` to compare JSON files that name a domain with the bundled dataset of documented settings. Reported as `differs-from-docs`. |
| `dns` | `false` | Set to `true` only for public data. This sends hostnames to 1.1.1.1 and, for negative answers, 8.8.8.8. Only matching NXDOMAIN results count as dead. |
| `fail-on` | `dead-host,port-security,no-encryption,invalid-port,retired-auth` | Replace with a comma-separated list or `none` for warnings only. |

Other selectable warnings are `retired-host`, `differs-from-docs`, `invalid-host`,
`empty-host`, `unverified-host` and `check-587`. To stop a build when a file still
names a server that a provider retired, add `retired-host` to `fail-on`. The Action treats SSL/TLS wording on 587 as advisory because it can
mean STARTTLS. The CLI keeps its existing 587 behavior. The `retired-auth` check
matches an explicit “less secure apps” value (including hyphens or underscores)
in an auth, authentication or auth_method field for smtp.gmail.com, imap.gmail.com
or pop.gmail.com. Use the same protocol prefix as the host, e.g. `smtp_auth`.
A password label alone cannot distinguish an app password. The Action does not
scan prose or provider documentation.

### Retired servers and change IDs

The Action knows the servers that providers have retired. The list is bundled and
comes from [Email change IDs](https://emails.help/email-changes), where each entry
links to the provider's own page. A finding names the ID, so the reason is one
click away. An old name can keep working for a while after a move, which is why
this is a warning unless you add `retired-host` to `fail-on`.

### `.env` files

In a `.env` file the Action reads only host, port and encryption variables whose
name contains `MAIL`, `EMAIL`, `SMTP`, `IMAP` or `POP`, such as `MAIL_HOST` or
`EMAIL_USE_TLS`. All other lines are ignored and no value is printed. Point it at
templates such as `.env.example`; a real `.env` file should not be in a repository.
On port 587 or 25, `tls` is read as STARTTLS, as Laravel and similar tools mean it.

The job summary groups findings by type. Up to 50 annotations show the file
and JSON key path. Keep secrets out of file names and keys. Step outputs
`entries`, `findings` and `failures` are counts. Invalid input, unreadable files
and JSON files with no recognized host entries always fail, including advisory mode.
Use a dedicated provider list because generic keys like `host` also match.
For untrusted contributions use the `pull_request` event with read-only
permissions, no secrets and DNS disabled.

## CLI in CI

```yaml
- run: npx --yes --package=git+https://github.com/Emails-help/email-settings-audit.git#v1.2.0 emails-help-audit src/provider-settings.json
```

The step fails only on the kinds in `--fail-on`, so an unreachable host does
not break the build.

## Tests

```bash
npm test
```

The DNS and connection checks are tested with a fake resolver, so the tests
need no network.

## About

Built by [Emails.help](https://emails.help), which publishes verified IMAP and
SMTP settings with the provider page each value was read from. The dataset is
at <https://emails.help/email-settings-dataset>.

MIT licence.
