# emails-help-audit

Check the mail servers in a provider list. Point it at a JSON file of IMAP and
SMTP settings and it reports:

- **dead hostnames**: the name does not exist in DNS
- **port and encryption that disagree**: port 465 marked STARTTLS, port 993 marked STARTTLS, port 587 marked implicit TLS
- **secure ports listed with no encryption**
- **blank hosts**: an IMAP host left empty while the SMTP host is set
- with `--connect`: certificates that do not match the host, and hosts that do not answer

No dependencies. Node 18 or newer.

```bash
npx emails-help-audit providers.json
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

## In CI

```yaml
- run: npx emails-help-audit src/provider-settings.json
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
