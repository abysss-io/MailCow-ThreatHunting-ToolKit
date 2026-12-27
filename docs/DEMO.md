# Demo guide

See the kit work end to end without a mailcow server: one command builds a disposable sandbox, starts a
simulated mailcow inside it, plants a benign baseline and an intrusion, runs the hunt and hands you the report.

```bash
git clone https://github.com/abysss-io/MailCow-ThreatHunting-ToolKit.git
cd MailCow-ThreatHunting-ToolKit
demo/run-demo.sh
```

The report lands in `demo/output/mailcow-hunt-mx1-<timestamp>/REPORT.html`. A copy of a demo run is committed
under [`docs/sample-report/`](sample-report/) if you only want to look.

## What you need

| | |
|---|---|
| Docker | 24 or newer, rootful, allowed to start a `--privileged` container (the sandbox runs its own Docker daemon) |
| Network | to pull `ubuntu:24.04`, `mariadb:10.11`, `redis:7.4.12-alpine`, `python:3.12-slim` and clone mailcow 2026-11b |
| Disk | about 2 GB, kept in the `mcth-demo-docker` volume as an image cache for the next run |
| Time | 3–6 minutes the first time, about 2 minutes once the images are cached |

Rootless Docker and Docker Desktop's enhanced container isolation do not allow privileged containers; use a
Linux VM or a CI runner there.

## What happens

```mermaid
flowchart LR
  A[run-demo.sh] -->|docker build + run --privileged| B[sandbox mx1.demo.example<br/>Ubuntu 24.04 + own dockerd]
  B --> C[mailcow 2026-11b checkout<br/>/opt/mailcow-dockerized]
  B --> D[simulated stack<br/>MariaDB, Redis, stub services]
  D --> E[schema + benign baseline]
  E --> F[tests/lab/seed.sh plant]
  F --> G[seed-sandbox.sh]
  G --> H[mailcow-threat-hunt.sh]
  H --> I[tests/lab/assert.sh demo]
  I -->|docker cp| J[demo/output/…/REPORT.html]
```

1. **Sandbox.** `demo/sandbox/Dockerfile` builds an Ubuntu 24.04 image with Docker. The container is named
   `mcth-demo`, its host name is `mx1.demo.example`, and every host-level check of the hunt (packages,
   processes, cron, SSH keys, listeners) looks at the sandbox, not at your machine. The kit is mounted
   read-only at `/opt/kit`.
2. **Simulated mailcow.** `demo/sandbox/inside.sh` clones mailcow-dockerized **2026-11b** to
   `/opt/mailcow-dockerized` (real `init_db.inc.php`, hooks directory, compose files and git history), writes a
   `mailcow.conf` with random secrets, and starts `demo/sandbox/compose.yml`:
   - `mysql-mailcow` (`mariadb:10.11`) and `redis-mailcow` (`redis:7.4.12-alpine`, password and ACL as mailcow
     writes them) are the real images mailcow pins;
   - `dovecot-`, `postfix-`, `sogo-`, `nginx-` and `php-fpm-mailcow` are stubs (`python:3.12-slim` tagged with
     the upstream image names) that only print representative log lines (`demo/sandbox/stub/service.sh`).

   Service names, compose labels and volumes follow upstream, so the hunt discovers the stack exactly as on a
   real install. The database gets mailcow's 2026-11b schema (`demo/sandbox/schema.sql`, derived from
   `init_db.inc.php`).
3. **Benign baseline** (`demo/sandbox/baseline.sql`): two domains, five mailboxes, the installer's admin, a
   monitoring API key restricted to one address, an app password, internal aliases, one forward to a press
   agency, a finished migration sync job and a newsletter filter. All of it predates the hunt window.
4. **Intrusion.** `tests/lab/seed.sh plant` (the same artefacts the lab test uses on a real mailcow) and
   `demo/sandbox/seed-sandbox.sh` (changes that would alter a real lab's behaviour) plant the story below.
5. **Hunt and check.** The hunt runs with `--since` 30 days ago and `demo/sandbox/iocs.demo.txt`, then
   `tests/lab/assert.sh demo` verifies every expected finding, that the HTML escapes attacker markup, that the
   manifest verifies and that no planted secret reached the evidence.
6. **Report out, sandbox gone.** The run directory is copied to `demo/output/` and the sandbox is removed
   (`--keep` leaves it running).

## The simulated intrusion

Everything is inert: sync jobs, API keys, aliases and admins are inactive, the hook is not executable, the
webshell body sits behind `if (false)`, the UDF names a library that does not exist, there is no cron daemon,
and every domain and address is reserved for documentation (`*.example`, `192.0.2.0/24`, `198.51.100.0/24`,
`203.0.113.0/24`).

| Stage | Artefact | Expected finding |
|---|---|---|
| Initial access | password spray from `198.51.100.23`, logins to `sales@example.org` from `203.0.113.66`, path traversal and `python-requests` in nginx logs | audit-log, authentication (indicator IP), exploitation, tooling |
| Code execution | sync job with `pipemess` in JSON and legacy `custom_params`, Perl in `regextrans2`, the logged API call with a base64 payload, `vars.local.inc.php` re-enabling `pipemess`, webshell in the webroot, PHP `auto_prepend_file` | CRITICAL db-persistence, config-persistence, webshell, audit-log |
| Code execution (domain admin) | a domain-wide footer with a template macro (CVE-2026-125757) next to a benign footer that must stay quiet | CRITICAL db-persistence |
| Persistence (database) | trigger on the UI `logs` table, a scheduled event, a UDF, a rogue admin and domain admin, a FIDO2 key, an API key with IP checks off, `user_acl.syncjobs`, a plain-HTTP identity provider, a query log written into the socket volume | CRITICAL/HIGH db-persistence, admin-persistence, api-persistence, credential-access |
| Persistence (mailcow) | malicious hook, rogue ofelia job, look-alike `postfix` image, static Dovecot master user, `API_KEY` open to `0.0.0.0/0`, Redis published on every interface | config-persistence, scheduler-persistence, supply-chain, credential-persistence, exposure |
| Credential access | auth script changed to write data, `custom-theme.js` reading cookies, nginx `mirror`, script in the UI imprint text | CRITICAL credential-access, ui-injection |
| Collection | external alias and BCC map, sieve redirect, postfix `always_bcc`, quarantine BCC, Pushover, folder ACLs for `anyone` and an outside address, recovery address outside the organisation | mailflow-persistence, mailbox-access, account-persistence |
| Defense evasion | spam allow-list `*@*`, forwarding host without filtering, Fail2ban allow-list, unbound forwarder, Redis `enable-protected-configs` switched on and its persistence moved to `/tmp/crontab` | defense-evasion, redis-persistence |
| Host | back-dated script in `/usr/sbin` launched by cron that starts a renamed binary with `$( … & disown )`, `authorized_keys` with a forced command, `exec -a` masquerade in the dovecot container, an ELF in the MySQL socket volume | host-implant, scheduler-persistence, process-masquerade, staged-tooling |
| Impact | 1,240 submissions from `sales@example.org` | account-compromise |

## The result

A run ends with verdict **COMPROMISE INDICATED** and about 36 CRITICAL, 33 HIGH, 21 MEDIUM, 6 LOW and 8 INFO
findings (exit code 3), followed by `75 passed, 0 failed` from `assert.sh demo`. The **Critical** filter of the
HTML report gives the triage list:

<p align="center"><img src="images/report-critical-filter.png" alt="Report filtered to critical findings" width="900"></p>

Each finding's evidence path opens the file itself in the report's Evidence section, so the triage needs no
access to the evidence package:

<p align="center"><img src="images/report-evidence.png" alt="Evidence section with a hook file opened from its finding" width="900"></p>

The baseline produces the leads a real server produces too, such as the press-agency forward, the migration
sync job from an external host and per-mailbox sieve filters. Those are MEDIUM or LOW, and their detail line
says what a benign explanation looks like.

## Options

```text
demo/run-demo.sh [--out DIR] [--keep] [--purge]
  --out DIR  where the report is copied             (default: demo/output)
  --keep     leave the sandbox running to explore it (docker exec -it mcth-demo bash)
  --purge    remove the sandbox, its image and its image cache, then exit
```

With `--keep` you can poke around the simulated server:

```bash
docker exec -it mcth-demo bash
docker ps                                            # the simulated mailcow stack
cat /opt/sandbox/hunt-console.txt                    # the hunt's console output
ls /opt/hunt/mailcow-hunt-mx1-*/                     # the full evidence tree
/opt/kit/mailcow-threat-hunt.sh --quick --no-compress --out /tmp/again   # hunt again
```

Remove it with `demo/run-demo.sh --purge`.

## Troubleshooting

| Symptom | Fix |
|---|---|
| `cannot talk to the Docker daemon` | add yourself to the `docker` group or run with `sudo` |
| `dockerd did not start` | privileged containers are blocked (rootless Docker, a hardened runtime): run the demo in a Linux VM |
| the first run is slow | image pulls happen inside the sandbox; later runs reuse the `mcth-demo-docker` cache volume |
| `assert.sh` reports a FAIL | open the HTML report and `00_meta/errors.log` in the copied run directory and file a bug with both |

## Limits of the simulation

The stubs do not run Dovecot, Postfix, SOGo, nginx or PHP-FPM. Checks that need those daemons (live IMAP
sessions, real SOGo bundles, rspamd configuration) see representative logs or nothing at all. The
lab test in [`tests/lab/`](../tests/lab/) runs the same seeds against a real mailcow install.
