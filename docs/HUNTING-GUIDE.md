# Threat hunting on a mailcow server

A practical guide to using the toolkit to answer two questions about a mailcow-dockerized server:

1. **Is it compromised?** Is there an attacker foothold, persistence, credential capture or mail theft?
2. **Is it at risk?** Which configuration choices would make a compromise easy or invisible?

The kit gathers the evidence and ranks it. You make the call. This guide covers the workflow around a run:
preparing, running, triaging, pivoting and handing over.

- [When to hunt](#when-to-hunt)
- [1. Prepare](#1-prepare)
- [2. Run the baseline hunt](#2-run-the-baseline-hunt)
- [3. Triage the report](#3-triage-the-report)
- [4. Compromise or risk?](#4-compromise-or-risk)
- [5. Pivot and hunt again](#5-pivot-and-hunt-again)
- [6. Contain, eradicate, verify](#6-contain-eradicate-verify)
- [7. Hand over the evidence](#7-hand-over-the-evidence)
- [Hunting hypotheses](#hunting-hypotheses)
- [Category playbook](#category-playbook)

## When to hunt

| Trigger | Suggested run |
|---|---|
| Routine assurance (monthly or quarterly) | default options, keep the report as a baseline to compare against |
| Users report mail they did not send, missing mail or unknown forwards | `--since` a few weeks before the first report, `--account` for each affected user |
| A mailcow or SOGo security advisory was published | `--since` the date the vulnerable version was deployed |
| Spam blocklisting, unexpected outbound traffic or a provider abuse notice | default options plus `--ioc ip:` for every address in the notice |
| Threat intelligence or a partner shares indicators | `--ioc-file` with those indicators |
| Before migrating, decommissioning or restoring a backup | default options, so you do not carry a foothold over to the new system |

## 1. Prepare

**Get a trustworthy copy of the script.** If the server may be compromised, do not download the kit with the
server's own tools and trust the result. Download and review it on a clean workstation, record its hash, copy
it over and check the hash on the server:

```bash
# on your workstation
curl -fsSLO https://github.com/abysss-io/MailCow-ThreatHunting-ToolKit/releases/latest/download/mailcow-threat-hunt.sh
curl -fsSLO https://github.com/abysss-io/MailCow-ThreatHunting-ToolKit/releases/latest/download/mailcow-threat-hunt.sh.sha256
sha256sum -c mailcow-threat-hunt.sh.sha256  # must say OK; note the value in the .sha256 file
scp mailcow-threat-hunt.sh root@mail.example.org:/root/

# on the server
sha256sum /root/mailcow-threat-hunt.sh      # must match
```

**Choose the time window.** `--since` sets the cut-off for log and database checks (default: 365 days). Set it
to a date *before* the earliest suspected activity. Too short and you miss the initial access; the default is
right when you have no lead.

**Collect what you already know.** Write indicators from tickets, abuse notices or threat intelligence into an
indicator file (see [`examples/iocs.example.txt`](../examples/iocs.example.txt)). Add `allow-*` entries for
infrastructure you already know is legitimate, such as your monitoring server, so the hunt reports it as INFO.

**Check the output location.** Evidence goes to `/var/tmp/mailcow-hunt` by default. A run usually needs a few
hundred MB. Use `--out` to write to a mounted evidence disk if you prefer.

**Tell the team.** The kit is read-only and safe on a live system, but it reads every log source. A short note
to whoever watches the server avoids a false alarm.

## 2. Run the baseline hunt

```bash
sudo ./mailcow-threat-hunt.sh --since 2026-09-01 --ioc-file iocs.txt
```

- Run it as root on the Docker host, not inside a container.
- A full run takes a few minutes on a typical server. `--quick` skips container layer diffs, setuid sweeps and
  the mailbox sieve/ACL walk when you need a fast first look.
- The console shows each finding as it is raised and prints the report paths at the end.
- The exit code gives the verdict for scripts and schedulers: `3` CRITICAL, `2` HIGH, `0` nothing above
  MEDIUM, `1` bad input.

## 3. Triage the report

Open `REPORT.html` in a browser on your workstation. It loads nothing external. Work in this order:

1. **Verdict and coverage.** Read the **Coverage** section first. If the database or Redis could not be read, a
   clean result means much less. Fix access and run again.
2. **CRITICAL.** Use the **Critical** filter. Each one is either active persistence, credential capture or a
   live implant, or a strong sign of one. Read the detail line, then click its evidence path: the file opens in
   the report's **Evidence** section, which links back to every finding that cites it.
3. **HIGH.** Strong leads that need a person to confirm them: a new admin, an API key without IP checks, a
   forward to an outside domain, an image that differs from the compose file.
4. **MEDIUM and LOW.** Leads, not verdicts. Read them when the higher ones give you a story to test, and to
   spot posture weaknesses.
5. **INFO.** Context and stock mailcow behaviour, for completeness.

For every finding, ask:

- **Who created it and when?** Check the timestamps in the evidence file and match them against change records.
- **Does the benign explanation in the detail line fit?** Every finding says what a legitimate version would
  look like.
- **Does anything else in the report link to it?** Look for the same account, address, file or time. Single
  findings are leads. Linked findings tell the story.

`FINDINGS.tsv` holds the same data for a spreadsheet, a SIEM import or a diff against an earlier run.

## 4. Compromise or risk?

Findings fall into two groups. Handle them differently.

| | Compromise indicators | Risk and posture |
|---|---|---|
| **What** | something an attacker *did*: persistence, implants, data theft, account takeover | something that *lets* an attacker in or hides them: exposure, weak settings, disabled filtering |
| **Typical categories** | `db-persistence`, `webshell`, `credential-access`, `host-implant`, `process-masquerade`, `c2-egress`, `mailflow-persistence`, `admin-persistence`, `account-compromise`, `staged-tooling` | `exposure`, `credential-persistence` (static master user), `defense-evasion` (allow-lists), `host-hardening`, `container-escape`, `api-persistence` (keys without IP checks) |
| **First action** | preserve evidence, then scope and contain (see below) | confirm with the owner, then fix through normal change management |
| **Urgency** | now | planned, but before the next routine hunt |

A posture finding can also be the attacker's work. For example, a Fail2ban allow-list exempting an unknown public
address, or a static Dovecot master user nobody remembers creating. If no one can explain one, treat it as a
compromise indicator.

## 5. Pivot and hunt again

The first run gives you new indicators. Feed them back:

```bash
sudo ./mailcow-threat-hunt.sh --since 2026-06-01 \
  --ioc ip:203.0.113.66 \
  --ioc domain:imap.evil.example \
  --ioc hash:<sha256 of the sample in 70_filesystem/samples> \
  --account sales@example.org \
  --ioc-file iocs.txt
```

| Found in the first run | Pivot with |
|---|---|
| a source address in authentication or audit-log findings | `--ioc ip:` to find every other log line, login and live connection from it |
| an external host in a sync job, alias, transport or identity provider | `--ioc domain:` to search logs and Redis and match live sockets |
| a sample copied to `70_filesystem/samples` | `--ioc hash:` to look for copies elsewhere on the host and in the shared volumes |
| an account that sends far more than usual, or logs in from a new address | `--account` to pull its authentication history |
| a back-dated file | `--ioc mtime:` with its timestamp to find siblings forged to the same time |
| a renamed implant or its listener | `--ioc path:` and `--ioc port:` |
| an SSH banner that does not match the installed OpenSSH | `--ioc banner:` |

Widen `--since` if the earliest activity sits at the edge of the window. Repeat until a run adds nothing new.

If the same kit runs on other mail servers or hosts in the environment, run it there with the final
indicator file. Attackers rarely stop at one server.

## 6. Contain, eradicate, verify

The kit never changes anything. Remediation is a separate, deliberate step.

1. **Preserve volatile evidence first.** Implant memory, live connections, the Redis audit lists and the
   imapsync table do not survive a restart or cleanup. Keep the evidence archive and take a memory or VM
   snapshot if you can.
2. **Contain.** Block the attacker's addresses at the perimeter, disable affected accounts and API keys, and
   isolate the host if there is a live implant or egress.
3. **Rotate credentials.** Admin and mailbox passwords, API keys, app passwords, `mailcow.conf` secrets
   (database, Redis, SOGo), identity-provider secrets and SSH keys, assuming every secret on the host was read.
4. **Eradicate.** Remove each confirmed artefact. Confirm mail-flow items (forwards, BCC, sieve) with their
   owners first: deleting a legitimate forward breaks routing. If host-level implants or modified images are
   involved, rebuilding the host and restoring mail data from a known-good backup is more reliable than cleaning.
5. **Update.** Bring mailcow to the current release so the entry point is closed.
6. **Verify.** Run the hunt again with the full indicator file. The result should show no CRITICAL or HIGH on
   the mailcow surface. Keep this report as the new baseline.

## 7. Hand over the evidence

```
/var/tmp/mailcow-hunt/mailcow-hunt-<host>-<UTC timestamp>.tar.gz
/var/tmp/mailcow-hunt/mailcow-hunt-<host>-<UTC timestamp>.tar.gz.sha256
```

- The archive and its `.sha256` are the evidence item. Record the hash in your case notes before it leaves the
  host. Inside, `MANIFEST.sha256` hashes every collected file (`sha256sum -c MANIFEST.sha256`).
- The package holds mail metadata, account names and configuration. Secrets are masked, but store and transfer
  it as evidence: encrypted, access-controlled, with a chain of custody.
- `00_meta/` records the run context, the indicators used and any tool errors. It shows exactly what the hunt
  could and could not see.

## Hunting hypotheses

Use these to focus a hunt when you have a theory. Each names the report sections that confirm or rule it out.

| Hypothesis | Look at |
|---|---|
| **An attacker runs code through mailcow sync jobs** | `db-persistence` sync-job findings, `audit-log` sync-job API calls, `config-persistence` for `vars.local.inc.php`, `20_db/imapsync_rows.txt` |
| **A domain admin ran code through a footer (CVE-2026-125757)** | `db-persistence` footer findings, `20_db/domain_footers.txt`, the installed-release finding in `exposure`, `admin-persistence` for domain admins, API calls to `edit/domain/footer` in the UI audit log |
| **A mailbox is being silently copied** | `mailflow-persistence` (aliases, BCC maps, `always_bcc`), `sieve-persistence` (redirects), SOGo forwards, `mailbox-access` (folder ACLs), quarantine notification routing |
| **Credentials are being captured at login** | `credential-access` (auth code changed, `custom-theme.js`, nginx mirroring), `ui-injection`, `webshell`, webroot drift in `30_persistence/` |
| **Someone keeps admin access after a password reset** | `admin-persistence`, `api-persistence`, domain admins, FIDO2 keys, app passwords, `credential-persistence` (static master user), `account-persistence` (recovery addresses) |
| **The database runs attacker logic** | `db-persistence` triggers, events, routines and UDFs, `db-account`, query-log path |
| **A compromised account sends spam** | `account-compromise` (submissions per sender), `authentication` events, `audit-log` failed logins, sender ACLs |
| **The host carries an implant beyond mailcow** | `host-implant`, `process-masquerade`, `process-anomaly`, `host-persistence`, `scheduler-persistence`, `c2-egress`, `staged-tooling`, `anti-forensics` |
| **A container or image was swapped** | `supply-chain` (image provenance, tracked-file drift), `container-persistence`, `container-escape`, layer diffs in `70_filesystem/` |
| **Filtering was switched off to let mail through** | `defense-evasion` (spam allow-lists, forwarding hosts, Fail2ban, unbound) |

## Category playbook

What to check next for each finding category, and what usually explains a benign one.

| Category | Next step | Common benign explanation |
|---|---|---|
| `db-persistence` | Read the row in `20_db/`, find who created it in the audit log, check the creation time against admin activity | a mailbox migration sync job, a trigger from a documented integration |
| `webshell` | Copy the file out, review it offline, find the first request to it in the nginx logs | an admin's debugging script left behind |
| `credential-access` | Diff the file against upstream git, look for outbound requests in the logs | a customisation the team made and documented |
| `ui-injection` | Read the script in the UI text, look for its destination in egress findings | a legitimate analytics snippet |
| `mailflow-persistence` | Confirm the forward, BCC or transport with the mailbox owner | archiving, legal hold, a user's own forward |
| `sieve-persistence` | Read the script, ask the owner | a user's own vacation or redirect filter |
| `mailbox-access` | Confirm each grant with the folder owner | a shared team folder |
| `admin-persistence`, `api-persistence` | Confirm with the team who created the account or key and why | onboarding, monitoring, automation |
| `credential-persistence` | Find who set it and whether anything uses it | a backup tool that needs a master user |
| `account-compromise`, `authentication` | Check the account's logins and sending pattern, reset its password, look for forwards | a newsletter or a bulk mailing that was planned |
| `audit-log` | Match each API or UI call to a person and a change | routine administration |
| `config-persistence` | Diff the file against upstream and your change records | a documented local override |
| `scheduler-persistence` | Read the job's command and the script it runs | maintenance jobs, certificate renewal, backups |
| `redis-persistence` | Compare against the shipped Redis configuration | none in a stock install |
| `supply-chain` | Compare the image digest with the upstream registry, review the git diff | a local image build or a pending update |
| `container-escape`, `container-persistence` | Identify the container's owner and purpose | other software on a shared host |
| `host-implant`, `process-masquerade`, `process-anomaly` | Copy the binary, hash it, check its parent process and network activity | a vendor agent installed outside the package manager |
| `host-persistence` | Read the unit, cron entry or key and its owner | administration tools, deployment keys |
| `c2-egress`, `network-anomaly`, `lateral-movement` | Identify the remote party, check the process behind the socket, block if unknown | a backup target, a monitoring server |
| `staged-tooling` | Copy and hash the file, look for the process that wrote it | none expected |
| `anti-forensics` | Look for what the back-dated or deleted item hides | package installs that keep upstream timestamps |
| `defense-evasion` | Confirm each allow-list entry with the team | a partner's mail server, internal relays |
| `exposure`, `host-hardening` | Restrict the port or setting through change management | a firewall in front that already limits access (verify it) |
| `exploitation`, `tooling` | Match the requests to an outcome in the other findings | vulnerability scanners, uptime checks |

When a finding is legitimate on your server, add an `allow-ip`, `allow-string` or `allow-argv0` indicator so
future runs report it as INFO. If it is stock mailcow behaviour, please
[report it as a false positive](https://github.com/abysss-io/MailCow-ThreatHunting-ToolKit/issues/new?template=false_positive.yml).
