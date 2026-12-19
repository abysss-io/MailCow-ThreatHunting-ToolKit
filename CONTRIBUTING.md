# Contributing

Thanks for helping make mailcow servers easier to defend. Bug reports, false-positive reports, new hunts and
documentation fixes are all welcome.

## Ground rules

- **Read-only, always.** A hunt may read files, query the database and Redis, and run `docker inspect`,
  `docker exec … cat`, `ss` and similar. It never writes to the hunted host outside `--out`, never changes a row,
  never restarts or kills anything, and never sends data off the host.
- **No secrets in evidence.** Passwords, hashes, API keys and OAuth secrets are masked before they are written
  (`redact_vertical`, `redact_conf`, the `docker inspect` filter). New dumps must go through them.
- **Validate input.** Every indicator value reaches SQL, regular expressions or `find`; `add_ioc` validates it.
- **Portable shell.** bash ≥ 4.4 and POSIX awk: the kit must work under **mawk** (Debian/Ubuntu default), so
  no `strtonum`, `gensub`, `asort` or `IGNORECASE`.
- **No case material.** Indicators, hostnames and samples from real incidents stay out of the repository. Use
  RFC 2606 names (`example.org`, `evil.example`) and RFC 5737 addresses (`192.0.2.0/24`, `198.51.100.0/24`,
  `203.0.113.0/24`) in tests and docs.

## Adding a hunt

Every check needs four things:

1. **The check** in `mailcow-threat-hunt.sh`, writing its raw evidence to a file under the run directory and
   calling `finding SEVERITY CONFIDENCE CATEGORY ATT&CK "title" evidence-file "detail"`. The detail says what
   a benign explanation would look like.
2. **Quiet on a stock install.** Compare against upstream defaults (`data/web/inc/init_db.inc.php`,
   `generate_config.sh`, the shipped `data/conf`) before choosing a severity. A check that fires on every
   install is noise.
3. **A seed** in `tests/lab/seed.sh` (inert, marked `mcth-seed`, removed by `clean`), or in
   `demo/sandbox/seed-sandbox.sh` when planting it would change how a real lab behaves.
4. **An assertion** in `tests/lab/assert.sh` (`seeded` or `demo` mode). New mailcow-scoped categories go into
   the `SCOPED` list of `clean` mode.

Pure helpers (parsers, matchers) belong above the `return 0` guard near the top of the script so
`tests/unit.sh` can source them, with a happy-path, edge-case and error-case test each.

Update `COVERAGE` and `usage()` in the script, the README tables, the category playbook in
`docs/HUNTING-GUIDE.md` (for a new category) and `CHANGELOG.md` in the same pull request.

## Running the checks locally

```bash
tests/unit.sh                                   # helpers, no root or Docker needed
docker run --rm -v "$PWD:/mnt:ro" -w /mnt koalaman/shellcheck:stable -S warning -e SC2034,SC1090 \
  mailcow-threat-hunt.sh tests/unit.sh tests/lab/*.sh demo/run-demo.sh demo/sandbox/*.sh demo/sandbox/stub/*.sh
demo/run-demo.sh                                # end to end in a disposable sandbox (see docs/DEMO.md)
```

## Commits and pull requests

- Conventional commits: `feat:`, `fix:`, `docs:`, `test:`, `refactor:`, `chore:`.
- One topic per pull request; describe what the check detects, why it is quiet on a stock install, and paste
  the relevant `assert.sh` output.

## Reporting false positives

Open an issue with the **False positive** template. Include the finding line from `FINDINGS.tsv`, the mailcow
version and what the flagged object really is. Do not attach the evidence package: it contains mail
metadata.

## Security issues

Vulnerabilities in the kit itself go through [SECURITY.md](SECURITY.md), never a public issue.
