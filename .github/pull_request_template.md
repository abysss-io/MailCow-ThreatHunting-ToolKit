## What this changes

## Checklist

- [ ] Read-only: nothing is written outside `--out`, nothing is changed, restarted or sent off the host
- [ ] Secrets stay out of the evidence (dumps go through `redact_vertical` / `redact_conf`)
- [ ] Quiet on a stock mailcow install (explain how you checked)
- [ ] Seed in `tests/lab/seed.sh` or `demo/sandbox/seed-sandbox.sh`, assertion in `tests/lab/assert.sh`
- [ ] `tests/unit.sh` passes under mawk; ShellCheck is clean
- [ ] README tables, `COVERAGE`, `usage()` and `CHANGELOG.md` updated
- [ ] No real indicators or case material (RFC 2606 / RFC 5737 values only)
