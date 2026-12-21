# Security policy

## Reporting a vulnerability

Report vulnerabilities in the kit itself (for example a way for data on a hunted host to execute code on
the responder's machine through the report, or a check that modifies the host) privately through
[GitHub security advisories](https://github.com/abysss-io/MailCow-ThreatHunting-ToolKit/security/advisories/new)
or via [abysss.io](https://abysss.io). Do not open a public issue.

Vulnerabilities in mailcow itself belong to the mailcow project: see
<https://github.com/mailcow/mailcow-dockerized/security>.

## Design guarantees

- **Read-only.** The script never writes to the database, Redis, containers, volumes or host configuration.
  Its only writes are the evidence directory under `--out` and the archive next to it.
- **No network egress** beyond the hunted host: it resolves the indicator domains you supply and reads banners
  from local listeners. It never phones home.
- **Secrets stay out of `ps`.** Database and Redis passwords reach `docker exec` through inherited environment
  variables, never through a command line.
- **Untrusted data is escaped.** Every finding field and every embedded evidence file in `REPORT.html` is
  HTML-escaped, and the page carries a Content-Security-Policy that forbids loading anything external. Evidence
  paths that leave the evidence package are never read into the report.
- **Indicators are validated** before they reach SQL, regular expressions or `find`.
- **Secrets are masked in the evidence.** Password hashes, API keys, OAuth and identity-provider secrets in
  database dumps, secret values in `mailcow.conf` and in container environments, and Redis ACL hashes are
  replaced before anything is written. Pushover keys and two-factor secrets are never selected.

The evidence package contains mail metadata, account names and configuration, and `REPORT.html` embeds the
evidence files behind its findings. Both are created with `umask 077`; store and transfer them as evidence.
