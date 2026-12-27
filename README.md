<p align="center">
  <img src="docs/images/logo.svg" width="112" alt="MailCow Threat Hunting Toolkit logo">
</p>

<p align="center">
  <img src="docs/images/demo.gif" width="820" alt="Terminal recording of the demo hunt, sped up: findings scroll by with their severity, ending in 36 critical findings and the report paths">
</p>

<h1 align="center">MailCow Threat Hunting Toolkit</h1>

<p align="center">
  <strong>Read-only compromise assessment and threat hunting for <a href="https://github.com/mailcow/mailcow-dockerized">mailcow-dockerized</a> servers.</strong><br>
  One bash script. Run it as root on the mail host and get a triaged, ATT&amp;CK-mapped report in Markdown and self-contained HTML.
</p>

<p align="center">
  <a href="https://github.com/abysss-io/MailCow-ThreatHunting-ToolKit/actions/workflows/ci.yml"><img alt="CI" src="https://github.com/abysss-io/MailCow-ThreatHunting-ToolKit/actions/workflows/ci.yml/badge.svg"></a>
  <a href="CHANGELOG.md"><img alt="Version 1.2.0" src="https://img.shields.io/badge/version-1.2.0-4cc9f0"></a>
  <a href="LICENSE"><img alt="MIT license" src="https://img.shields.io/badge/license-MIT-4361ee"></a>
  <img alt="Bash 4.4+" src="https://img.shields.io/badge/bash-4.4%2B-4eaa25?logo=gnubash&amp;logoColor=white">
  <img alt="ShellCheck" src="https://img.shields.io/badge/ShellCheck-passing-2ea44f">
  <img alt="Read-only" src="https://img.shields.io/badge/host%20changes-none-2ea44f">
  <img alt="mailcow 2026-11b" src="https://img.shields.io/badge/mailcow-2026--11b-ffd166">
  <img alt="MITRE ATT&amp;CK mapped" src="https://img.shields.io/badge/MITRE%20ATT%26CK-mapped-ff5c7a">
</p>

<p align="center">
  <a href="#quick-start">Quick start</a> ·
  <a href="#threat-hunting-in-five-steps">Hunting guide</a> ·
  <a href="#try-the-demo">Demo</a> ·
  <a href="#what-it-hunts">What it hunts</a> ·
  <a href="#output">Output</a> ·
  <a href="docs/sample-report/REPORT.md">Sample report</a>
</p>

<p align="center">
  <img src="docs/images/report-dark.png" alt="HTML report of a demo hunt: verdict, severity counts and the findings table" width="900">
</p>

---

A mailcow server holds every mailbox, credential and conversation of the organisation that runs it, which
makes it a prime target. Attackers who reach one rarely leave a single webshell. They hide in sync jobs that
run code, database triggers, mail-forwarding rules, Redis, swapped container images and implants on the
host, places that generic EDR and file-integrity tools never look.

The toolkit hunts all of them in a single pass. It knows mailcow's stock layout, so it reports what differs
from a clean install. Every finding comes with a severity, a confidence level, a MITRE ATT&CK technique, a
pointer to the evidence, and a note on what a benign explanation would look like.

## Highlights

- **Built for mailcow.** It discovers the compose project, containers, volumes, database and Redis on its
  own, and compares what it finds with the stock schema, configuration and git checkout.
- **Read-only and safe on a live system.** It never kills a process, changes a row, restarts a container or
  deletes a file, so you can run it before eradication without destroying evidence.
- **No dependencies, no egress.** One bash script using tools already on the host. Nothing is installed and
  nothing leaves the server.
- **Evidence-grade output.** A triaged report in Markdown and self-contained HTML, a TSV of findings, a SHA-256
  manifest and a hashed archive. Secrets are masked before anything is written.
- **Works with or without indicators.** Every behavioural check runs with no input. Add your own indicators
  from an investigation or a threat-intel feed to hunt for them across logs, Redis, the database, processes,
  sockets and files.
- **Tested end to end.** Unit tests and a one-command demo sandbox run in CI on every push. A lab test against a
  real mailcow is run by hand; see [Tested on](#tested-on).

## Quick start

```bash
curl -fsSLO https://github.com/abysss-io/MailCow-ThreatHunting-ToolKit/releases/latest/download/mailcow-threat-hunt.sh
curl -fsSLO https://github.com/abysss-io/MailCow-ThreatHunting-ToolKit/releases/latest/download/mailcow-threat-hunt.sh.sha256
sha256sum -c mailcow-threat-hunt.sh.sha256   # must say: mailcow-threat-hunt.sh: OK
less mailcow-threat-hunt.sh            # read what you run as root
chmod +x mailcow-threat-hunt.sh
sudo ./mailcow-threat-hunt.sh
```

With indicators from an investigation:

```bash
sudo ./mailcow-threat-hunt.sh --since 2026-10-01 --ioc ip:203.0.113.7 --ioc-file iocs.txt
```

The console shows each finding as it is raised, then the paths of the report and the evidence archive:

<p align="center">
  <img src="docs/images/console.png" alt="Console output of a hunt" width="820">
</p>

> [!TIP]
> If you suspect the server is compromised, download and verify the script on a clean workstation and copy it
> over, rather than fetching it with the server's own tools. See [Prepare](docs/HUNTING-GUIDE.md#1-prepare).

## Threat hunting in five steps

A condensed workflow for finding compromises and risks on a mailcow instance. The full
**[threat hunting guide](docs/HUNTING-GUIDE.md)** adds hunting hypotheses, a category playbook and remediation
steps.

**1. Prepare.** Pick a `--since` date before the earliest suspected activity (default: 365 days). Put the
indicators you already have (abuse notices, threat intel, addresses from tickets) in an indicator file. Add
`allow-*` entries for infrastructure you know is legitimate.

**2. Run.** Run `sudo ./mailcow-threat-hunt.sh --since <date> --ioc-file iocs.txt` on the Docker host. The exit
code gives the verdict: `3` CRITICAL, `2` HIGH, `0` nothing above MEDIUM.

**3. Triage.** Open `REPORT.html` on your workstation. Each finding's evidence path opens the file itself in
the report, so triage needs no access to the evidence tree.

| Order | Look at | Meaning |
|---|---|---|
| 1 | **Coverage** | what could not be read: a clean result only covers what was reachable |
| 2 | **CRITICAL** | active persistence, credential capture or a live implant: preserve volatile evidence before touching anything |
| 3 | **HIGH** | strong leads (new admins, open API keys, outside forwards, swapped images): confirm each with its owner |
| 4 | **MEDIUM / LOW** | leads and posture weaknesses: read them when the higher findings give you a story to test |

**4. Separate compromise from risk.** *Compromise* findings show something an attacker did (`db-persistence`,
`webshell`, `credential-access`, `mailflow-persistence`, `host-implant`, `c2-egress`, …). Preserve evidence,
scope and contain. *Risk* findings show something that makes an attack easy or invisible (`exposure`, a static
Dovecot master user, spam or Fail2ban allow-lists, API keys without IP checks). Fix those through change
management, unless nobody can explain how they got there.

**5. Pivot and repeat.** Feed new leads back in: source addresses as `--ioc ip:`, external hosts as
`--ioc domain:`, sample hashes as `--ioc hash:`, affected users as `--account`. Run again until nothing new
appears. Run the final indicator set on your other servers too. After remediation, a clean re-run is your
verification and your new baseline.

## Try the demo

No mailcow at hand? One command builds a disposable sandbox with its own Docker daemon, starts a simulated
mailcow 2026-11b in it, plants a benign baseline and an intrusion, runs the hunt and copies the report out:

```bash
git clone https://github.com/abysss-io/MailCow-ThreatHunting-ToolKit.git && cd MailCow-ThreatHunting-ToolKit
demo/run-demo.sh                      # report in demo/output/mailcow-hunt-mx1-*/REPORT.html
```

Nothing touches your machine's own containers or files. The [demo guide](docs/DEMO.md) explains what is
planted and what each stage should raise. A committed run is in [`docs/sample-report/`](docs/sample-report/).

| Desktop, dark | Desktop, light | Mobile |
|---|---|---|
| <img src="docs/images/report-dark.png" alt="Report, dark theme" width="300"> | <img src="docs/images/report-light.png" alt="Report, light theme" width="300"> | <img src="docs/images/report-mobile.png" alt="Report on a phone" width="140"> |

## What it hunts

| Area | Checks |
|---|---|
| **Sync jobs (imapsync)** | Command-running options in `custom_params` (raw string before 2026-11, JSON list after), options the 2026-11 migration dropped into `custom_params_legacy`, Perl in `regextrans2`, an altered `custom_params` column type, external source hosts, sync sources with internal or plain-HTTP OAuth endpoints (SSRF), active dry-run jobs on short intervals, create-run-delete churn, mailbox users granted their own sync jobs |
| **Domain-wide footers** | Template code that can run commands, stored by a domain admin (CVE-2026-125757, critical, fixed in mailcow 2026-11). The row outlives the update, so it is evidence on a patched server too. Placeholders such as `{= from_name =}` are never flagged; conditional text is LOW |
| **Installed release** | The mailcow version against the project's published [security advisories](https://github.com/mailcow/mailcow-dockerized/security/advisories): how many affect it, which are critical or high, and the release that fixes them all |
| **Database** | Triggers, events, routines and views beyond mailcow's stock set; a trigger on the UI `logs` table (unauthenticated command channel); UDFs loaded from shared libraries; query logs written outside the data directory; unexpected MariaDB accounts; admins, domain admins, FIDO2 keys and API keys created in the window; API keys with `skip_ip_check`; app passwords; OAuth clients; identity providers over plain HTTP or without certificate checks; SOGo `{PLAIN}` passwords |
| **Mail flow and access** | Aliases forwarding outside the organisation, BCC maps, recipient maps, transports (including pipe next hops), relayhosts, TLS policy overrides, sieve redirects and execute/pipe extensions in the database and on disk, global sieve scripts, SOGo profile forwards, sender ACLs that allow sending as anyone, Pushover notifications, password-recovery addresses outside the organisation, folder ACLs shared with `anyone` or outside addresses, quarantine notifications BCC-ed or redirected, postfix `always_bcc` / BCC maps and public `mynetworks` |
| **Filter evasion** | Spam allow-lists that accept every sender, forwarding hosts that skip filtering, Fail2ban allow-lists exempting public networks, unbound forwarders and local data |
| **mailcow files** | `data/hooks` by content, file magic (gzip, ELF) and inode birth time (time-stomping); untracked PHP and modified shipped code in the webroot (via git); authentication code (dovecot auth, SSO hand-off, login functions, `custom-sogo.js`) changed to write or send data; `custom-theme.js` making requests; **nginx `site.*.custom` includes that mirror or log request bodies; PHP `auto_prepend_file`; `SOGoTrustProxyAuthentication`**; `vars.local.inc.php` re-enabling blocked imapsync options; rspamd Lua and overrides; postfix `master.cf` pipe services; `docker-compose.override.yml` |
| **`mailcow.conf`** | Static `DOVECOT_MASTER_USER`, `API_KEY` re-created at every start and its `API_ALLOW_FROM`, `SQL_PORT` / `REDIS_PORT` published on every interface, `ALLOW_ADMIN_EMAIL_LOGIN`, `ACL_ANYONE`, `USE_WATCHDOG` (secret values are never collected) |
| **Redis** | Every list, string and hash including the mailcow UI audit log (sync-job calls, failed logins, public UI sources); protected configs or module loading re-enabled; persistence path moved away from `/data/dump.rdb`; replication from an unconfigured master; loaded modules; ACL users beyond mailcow's two; script in the UI imprint, footer and announcement texts |
| **Containers** | Images that differ from the compose declaration; non-mailcow containers with restart policies, privileged containers and `docker.sock` mounts outside mailcow's own design, injected `LD_PRELOAD`-style variables, loader tradecraft in entrypoints, ofelia job labels missing from the compose files, cron inside containers, layer diffs of executables, setuid files, staged files in the shared MySQL socket volume, SOPE product bundles in SOGo, scheduled restarts |
| **Processes** | `exec -a` masquerades (argv[0] claims a daemon, an interpreter runs), deleted binaries, binaries running from data paths, stopped/traced processes, interpreters inside mail containers, on the host and in every container |
| **Host** | Executables, scripts and symlinks no package owns (UPX-packed flagged), back-dated files, socket owners failing `rpm -V` / `dpkg -V`, listeners on Docker bridge gateways, SSH banners from non-packaged servers, second UID 0 accounts, `authorized_keys`, `ld.so.preload`, cron (two hops deep), systemd units and timers, shell startup files |
| **Network** | Container sockets (port 465 egress from non-relay containers, established public connections), host listeners, live connections to indicator addresses, current DNS answers for indicator domains |
| **Logs** | Container logs, nginx/SOGo traversal encodings and scripted clients, Dovecot master-user logins, largest IMAP sessions, submissions per authenticated sender (taken-over accounts sending spam), host logs, rotated logs, root's mailbox and shell histories |


Each finding has a severity, a confidence, an [ATT&CK](https://attack.mitre.org/) technique, a pointer to the
evidence file, and a detail line that says what a benign explanation would look like.

## How it works

```mermaid
flowchart LR
  D[Discovery<br/>compose labels, mailcow.conf] --> I[Inventory<br/>containers, images, git]
  I --> DB[Database<br/>sync jobs, triggers, UDFs, admins, keys]
  DB --> MF[Mail flow<br/>aliases, BCC, sieve, ACLs, Pushover]
  MF --> P[Processes<br/>host + every container]
  P --> N[Network<br/>sockets, listeners, banners]
  N --> S[Schedulers<br/>ofelia, cron, systemd]
  S --> FS[Files<br/>hooks, webroot, auth code, configs, vmail]
  FS --> H[Host<br/>accounts, keys, preload]
  H --> L[Logs<br/>Redis, containers, host]
  L --> R[Report<br/>MD, HTML, TSV, manifest, archive]
```

The mailcow checkout, compose project and container names are discovered from the running containers' compose
labels, so renamed projects and non-default paths work without options. Database and Redis credentials come
from `mailcow.conf` (or the container environment) and reach `docker exec` through inherited environment
variables, never a command line.

## Usage

```
sudo ./mailcow-threat-hunt.sh [options]
  --out DIR          base output directory              (default /var/tmp/mailcow-hunt)
  --mailcow-dir DIR  mailcow-dockerized checkout        (default: auto-discovered)
  --since DATE       log/DB cut-off, YYYY-MM-DD         (default: 365 days ago)
  --account USER     account of interest, repeatable
  --ioc TYPE:VALUE   add one indicator, repeatable
  --ioc-file FILE    indicators, one TYPE:VALUE per line
  --full-logs        keep large log copies uncompressed in the package
  --no-compress      leave the output directory uncompressed (no .tar.gz)
  --quick            skip container layer diffs, setuid sweeps and the vmail sieve/ACL walk
  -V, --version      print the version
  -h, --help         help
  MAXLOG env: bytes kept per log source (default 64 MiB)
```

### Indicators

The kit ships with **no indicators**. Every behavioural check runs without them; supply your own from an
investigation or a threat-intel feed with `--ioc` or `--ioc-file` (see
[`examples/iocs.example.txt`](examples/iocs.example.txt)):

| Type | Example | Hunted in |
|---|---|---|
| `domain` | `domain:c2.example.net` | logs, Redis, configuration, command lines; resolved and matched against live sockets |
| `ip` | `ip:203.0.113.7` | logs, `sasl_log`, UI audit log, live sockets and conntrack |
| `hash` | `hash:<md5, sha1 or sha256>` | files no package owns, shared socket volume |
| `string` | `string:<literal>` | logs, command lines, contents of unowned files |
| `path` | `path:/usr/bin/implant` | host filesystem |
| `port` | `port:4444` | host listeners and outbound connections |
| `banner` | `banner:SSH-2.0-OpenSSH_6.6` | SSH banners of local listeners (spoofed version) |
| `hookname` | `hookname:<file name>` | `data/hooks` |
| `mtime` | `mtime:2020-01-01 00:00:00` | forged modify times on unowned files |
| `account` | `account:user@example.org` | authentication history |
| `allow-ip`, `allow-string`, `allow-argv0` | `allow-argv0:/usr/sbin/x=/usr/bin/python3` | known-benign values, reported as INFO |

Every value is validated before it reaches SQL, a regular expression or `find`.

## Output

```
/var/tmp/mailcow-hunt/mailcow-hunt-<host>-<UTC timestamp>/
  REPORT.md          verdict, severity counts, findings table, detail, coverage, triage order
  REPORT.html        the same, self-contained: inline CSS, no external requests, filter and search, and the
                     evidence file behind every finding embedded (256 KiB per file, 32 MiB per report),
                     so it carries mail metadata and must be handled as evidence like the package
  FINDINGS.tsv       severity, confidence, category, ATT&CK, title, evidence path, detail
  MANIFEST.sha256    hash of every collected file
  00_meta/           run context, indicators, run log, tool errors
  10_inventory/      containers, images and their provenance, redacted mailcow.conf, git state, restart history
  20_db/             sync jobs, schema, triggers/events/routines/views/UDFs, accounts, admins, API keys, IdP
  30_persistence/    aliases, maps, transports, sieve, SOGo profiles, hooks, ofelia, webroot and auth-code drift
  40_process/        process tables (host and every container), masquerade hits, unowned binaries
  50_network/        sockets, listeners, banners, indicator resolution
  60_logs/           Redis lists, strings, hashes and server posture, container logs, indicator and tradecraft hits
  70_filesystem/     volumes, sieve files, mailbox ACL grants, container diffs, setuid files, samples (mode 0400)
  80_host/           accounts, keys, cron, systemd, host logs, histories
/var/tmp/mailcow-hunt/mailcow-hunt-<host>-<UTC timestamp>.tar.gz (+ .sha256)
```

The package holds mail metadata, account names and configuration, and is created with `umask 077`. Password
hashes, API keys, OAuth and identity-provider secrets, `mailcow.conf` secrets and container environment secrets
are masked before they are written. Handle the package as evidence all the same.

### Exit codes

| Code | Meaning |
|---|---|
| `3` | at least one CRITICAL finding |
| `2` | at least one HIGH finding, no CRITICAL |
| `1` | bad input (unknown option, invalid indicator, unreadable indicator file) |
| `0` | nothing above MEDIUM |

## Reading the result

A short reference. The [threat hunting guide](docs/HUNTING-GUIDE.md) has the full triage workflow and a
playbook for every finding category.

1. **CRITICAL** in `db-persistence`, `redis-persistence`, `process-masquerade`, `config-persistence`,
   `credential-access`, `webshell`, `ui-injection`, `host-implant`, `lateral-movement` or `c2-egress` means
   active persistence, credential capture or a live implant. Take volatile evidence before remediating:
   implant memory, the Redis audit lists and the imapsync table do not survive it.
2. `mailflow-persistence` and `mailbox-access` items (aliases, BCC, sieve redirects, quarantine routing, folder
   delegation) copy or expose mail silently. Confirm each with its owner before removing one; deleting a
   legitimate forward breaks routing.
3. MEDIUM and LOW items are leads, not verdicts.
4. A clean run is evidence of absence only for what was reachable: the Coverage section lists anything that
   could not be read (database, Redis, tool errors).

Host-level checks report what is on the host, mailcow or not: a desktop or a shared server running other
software produces leads (unowned binaries, other containers) that a dedicated mail server would not.

## Requirements

- root, bash ≥ 4.4, Docker CLI with access to the daemon
- coreutils, findutils, grep, sed, awk (mawk or gawk), `ss` (iproute2)
- optional: `python3` (recursive base64 decoding of payloads), `git` (webroot and auth-code drift),
  `conntrack`, `journalctl`

Nothing is installed and nothing leaves the host.

## Tested on

| Component | Version |
|---|---|
| mailcow-dockerized | **2026-11b** and **2026-07b** (the older sync-job schema), MariaDB 10.11, Redis with `REDISPASS` |
| Host | Ubuntu 24.04 LTS with Docker 29.1 (mawk 1.3.4 and gawk); a Rocky Linux 9.9 environment with Docker 29.10 (gawk) |

- A clean run on a fresh 2026-11b install raises no CRITICAL or HIGH finding on the mailcow surface, and the
  lab seeds raise every expected finding.
- The [demo sandbox](docs/DEMO.md) runs a simulated 2026-11b (real MariaDB and Redis, the upstream checkout,
  stub service containers) and asserts every expected finding in CI on each push. Stock-install defaults are
  checked against the 2026-11b source.

mailcow 2026-07b was tested as a full install on Rocky Linux 9.9: a clean run and the lab seeds, through the legacy
schema and the `rpm -qa` / `rpm -V` paths. Rocky ran as a privileged container without systemd or SELinux, so checks that
read those have not been exercised on an RPM-based host yet. Releases older than 2026-07b are untested.

## Testing

```bash
tests/unit.sh                                    # pure helpers: indicator validation, sieve and ACL parsing,
                                                 # /proc/net/tcp, escaping, secret redaction, compose parsing
demo/run-demo.sh                                 # end to end in a disposable sandbox

# end to end, ONLY on a disposable mailcow lab
sudo tests/lab/assert.sh clean  --mailcow-dir /path/to/lab
sudo tests/lab/seed.sh   plant  --mailcow-dir /path/to/lab --i-understand-this-is-a-lab
sudo tests/lab/assert.sh seeded --mailcow-dir /path/to/lab
sudo tests/lab/seed.sh   clean  --mailcow-dir /path/to/lab --i-understand-this-is-a-lab
```

`seed.sh` writes to the database, Redis and volumes of the lab it is pointed at. Every artefact it plants is
disabled or inert and `clean` restores what it overwrote, but never point it at a server you care about.

CI runs ShellCheck, the unit tests under mawk and gawk, and the demo sandbox end to end on every push.

## Repository layout

```
mailcow-threat-hunt.sh     the toolkit: one self-contained script
examples/                  indicator file template
tests/unit.sh              unit tests for the pure helpers
tests/lab/                 seed + assert for a real mailcow lab (clean, seeded, demo modes)
demo/run-demo.sh           one-command demo
demo/sandbox/              sandbox image, simulated stack, schema, baseline and sandbox-only artefacts
docs/                      threat hunting guide, demo guide, sample report, images
```

## FAQ

<details>
<summary><strong>Is it safe to run on a production mail server?</strong></summary>

Yes. It only reads: database and Redis queries are `SELECT`-style reads, container access is `docker inspect`
and `docker exec … cat`, and the only files it writes are under `--out`. It uses some CPU and disk I/O while it
reads logs. `--quick` skips the heaviest sweeps.
</details>

<details>
<summary><strong>Does it send data anywhere?</strong></summary>

No. It resolves the indicator domains you supply and reads banners from local listeners. Everything else stays
on the host, and the HTML report loads nothing external.
</details>

<details>
<summary><strong>Does a clean report mean the server is not compromised?</strong></summary>

No. It means none of the hunted artefacts were found in what the kit could read. Check the Coverage section and
`00_meta/errors.log`. A capable attacker can hide in ways no single tool covers, so combine the result with
network telemetry, memory forensics and your own judgment.
</details>

<details>
<summary><strong>It flags something legitimate on my server.</strong></summary>

Add an `allow-ip`, `allow-string` or `allow-argv0` indicator so it is reported as INFO. If it is stock mailcow
behaviour, open a [false-positive report](https://github.com/abysss-io/MailCow-ThreatHunting-ToolKit/issues/new?template=false_positive.yml).
</details>

<details>
<summary><strong>Does it work on older mailcow releases or non-Debian hosts?</strong></summary>

Yes, with limits. The test runs cover 2026-11b on Ubuntu 24.04 and 2026-07b on Rocky Linux 9.9, see
[Tested on](#tested-on). Reports from other releases and distributions are very welcome.
</details>

<details>
<summary><strong>Does it check for CVE-2026-125757?</strong></summary>

Yes, since 1.2.0. That flaw let a domain administrator run commands in the shared rspamd container through the
domain-wide footer, and mailcow fixed it in 2026-11. The kit reports whether your release is affected and whether a
stored footer contains code. No exploitation had been reported publicly as of December 2026. An affected version
means the server could have been attacked, not that it was.
</details>

<details>
<summary><strong>Why does the history start with one large commit?</strong></summary>

The toolkit was developed privately and first published in December 2026. Changes since then are in the
[changelog](CHANGELOG.md).
</details>

## Contributing and security

Contributions are welcome: new hunts, false-positive fixes and documentation. See
[CONTRIBUTING.md](CONTRIBUTING.md) for how to add a hunt and the rules every check follows. Report a
vulnerability in the toolkit privately as described in [SECURITY.md](SECURITY.md), never in a public issue.
Please follow the [Code of Conduct](CODE_OF_CONDUCT.md).

## License

[MIT](LICENSE) © 2026 [ABYSSS](https://abysss.io)

mailcow is a project of The Infrastructure Company GmbH and its contributors. This toolkit is independent and
not affiliated with or endorsed by the mailcow project. Use it only on systems you own or are authorised to
assess.
