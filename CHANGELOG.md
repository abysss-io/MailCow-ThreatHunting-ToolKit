# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses [Semantic Versioning](https://semver.org/).

## [1.2.0] - 2026-12-27

Adds a check for **CVE-2026-125757**, the critical mailcow flaw that let a domain administrator run commands in the
shared rspamd container through the domain-wide footer. mailcow fixed it in 2026-11. Updating closes the hole; this
release shows whether someone stored code there first.

### Added

- **Domain-wide footers:** reads `domain_wide_footer` (`html` and `plain`). Template code that can run commands is
  CRITICAL, other template logic is LOW, and mailcow's documented `{= name =}` placeholders are never flagged.
- **Installed release:** compares the mailcow version with the project's published advisories, including the five
  fixed in 2026-12. HIGH when a critical advisory applies, MEDIUM for a high one, never CRITICAL: an old version is
  exposure, not proof of a compromise.
- Releases carry the script with a SHA-256 checksum, and the quick start verifies it.
- `tests/lab/seed.sh` and `assert.sh` work on mailcow releases before the 2026-11 sync-job schema.

### Fixed

- Redis: only the first string or hash key was read, because `docker exec -i` consumed the rest of the key list. Which
  keys were skipped depended on the scan order. Every key is now collected and searched for indicators. Re-run the
  hunt if you relied on 1.0.0 or 1.1.0 for Redis coverage.
- False positive on mailcow releases before 2026-11: dovecot's entrypoint changes the mode of `imapsync_runner.pl` at
  every start. It is ignored only while the content matches the unmodified checkout.

## [1.1.0] - 2026-12-21

### Added

- `REPORT.html` embeds the evidence file behind every finding in a new Evidence section: each finding links to
  its file, each file links back to the findings that cite it, and an Expand all toggle opens every file. Text is
  escaped, binary files show their size and SHA-256, gzip-rotated logs are decompressed, and paths that leave
  the evidence package are never read. Files are capped at 256 KiB and the report at 32 MiB.
- `00_meta/errors.log` is embedded and linked from the Coverage section when the run recorded tool errors.
- The postfix `mynetworks` finding keeps its lines in `30_persistence/postfix_mynetworks.txt` instead of
  pointing at the host's `extra.cf`.

### Changed

- Dependabot configuration removed; GitHub Actions versions are updated by hand.
- Logo: a solid mail letter on the hunting shield, under the lens, so it reads as email at small sizes. It is
  inlined in the report header.

## [1.0.0] - 2026-12-19

First public release by [ABYSSS](https://abysss.io).

### Hunts

- **Sync jobs (imapsync):** command-running options in `custom_params` (raw string and the 2026-11 JSON list),
  options kept in `custom_params_legacy` by the 2026-11 migration, Perl in `regextrans2`, an altered
  `custom_params` column type, external source hosts, OAuth endpoints on internal or plain-HTTP addresses,
  dry-run jobs on short intervals, create-run-delete churn and mailbox users granted their own sync jobs.
- **Database:** triggers, events, routines and views beyond the stock set, UDFs loaded from shared libraries,
  query logs written outside the data directory, unexpected MariaDB accounts, admins, domain admins, FIDO2
  keys and API keys created in the window, API keys without IP checks, app passwords, OAuth clients, identity
  providers over plain HTTP or without certificate checks, SOGo `{PLAIN}` passwords.
- **Mail flow and access:** external aliases, BCC and recipient maps, transports, relayhosts, TLS policy
  overrides, sieve redirects and extensions, SOGo forwards, sender ACLs allowing `*`, Pushover notifications,
  recovery addresses outside the organisation, folder ACLs shared with `anyone` or outside addresses, quarantine
  notifications redirected, postfix `always_bcc` and public `mynetworks`.
- **Filter evasion:** spam allow-lists accepting every sender, forwarding hosts skipping filtering, Fail2ban
  allow-lists exempting public networks, unbound forwarders and local data.
- **mailcow files:** hooks by content, magic and inode birth time, webroot drift against git, authentication
  code changed to write or send data, `custom-theme.js` making requests, nginx includes mirroring request
  bodies, PHP `auto_prepend_file`, `SOGoTrustProxyAuthentication`, `vars.local.inc.php` re-enabling blocked
  imapsync options, rspamd, postfix and compose overrides.
- **`mailcow.conf` and Redis posture:** static Dovecot master user, `API_KEY` and `API_ALLOW_FROM`, database and
  Redis ports on every interface; Redis protected configs, persistence path, replication, modules, ACL users and
  script in the UI texts.
- **Containers, processes, host, network and logs:** image provenance against the compose files, privileged
  containers and `docker.sock` mounts, loader variables, ofelia labels, layer diffs, setuid files, `exec -a`
  masquerades, deleted and unowned binaries, back-dated files, hidden SSH servers, persistence in cron, systemd
  and shell startup files, container egress, submissions per authenticated sender and every log source mailcow
  keeps.

### Reporting

- Markdown and self-contained HTML reports (`REPORT.md`, `REPORT.html`) with verdict, severity counts, a
  filterable findings table, coverage and triage order, plus `FINDINGS.tsv`, `MANIFEST.sha256` and a
  compressed, hashed evidence archive.
- Every finding carries a severity, a confidence, a MITRE ATT&CK technique, an evidence path and a detail line
  that says what a benign explanation would look like.
- Secrets (password hashes, API keys, OAuth and identity-provider secrets, `mailcow.conf` and container
  environment secrets) are masked before they are written.

### Project

- Indicator-free by default; supply your own with `--ioc` / `--ioc-file`.
- Unit tests, a reproducible lab test against a real mailcow and a one-command demo sandbox, all run in CI.
- Contributing guide, security policy, code of conduct, issue and pull-request templates.

[1.2.0]: https://github.com/abysss-io/MailCow-ThreatHunting-ToolKit/releases/tag/v1.2.0
[1.1.0]: https://github.com/abysss-io/MailCow-ThreatHunting-ToolKit/releases/tag/v1.1.0
[1.0.0]: https://github.com/abysss-io/MailCow-ThreatHunting-ToolKit/releases/tag/v1.0.0
