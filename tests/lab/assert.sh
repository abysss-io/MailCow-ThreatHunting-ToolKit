#!/usr/bin/env bash
# Runs the hunt against a mailcow lab and checks the result.
#   clean  - a stock install: no CRITICAL/HIGH finding in any mailcow-scoped category
#   seeded - after `seed.sh plant`: every planted artefact produces its expected finding
#   demo   - the demo sandbox (demo/): everything from seeded plus the sandbox-only artefacts
#
# Usage: sudo tests/lab/assert.sh clean|seeded|demo --mailcow-dir DIR [--out DIR] [--report-dir DIR]
#   --report-dir DIR  check an existing hunt output instead of running the hunt again
set -uo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
HUNT="$HERE/../../mailcow-threat-hunt.sh"
MODE="${1:-}"; shift || true
MC=""; OUT="${TMPDIR:-/tmp}/mcth-lab-$$"; RUN_DIR=""
while [ $# -gt 0 ]; do
  case "$1" in
    --mailcow-dir) MC="$2"; shift 2;;
    --out) OUT="$2"; shift 2;;
    --report-dir) RUN_DIR="$2"; shift 2;;
    *) echo "unknown option: $1" >&2; exit 1;;
  esac
done
case "$MODE" in clean|seeded|demo) ;; *) echo "usage: $0 clean|seeded|demo --mailcow-dir DIR [--out DIR] [--report-dir DIR]" >&2; exit 1;; esac

if [ -z "$RUN_DIR" ]; then
  [ -n "$MC" ] || { echo "--mailcow-dir is required" >&2; exit 1; }
  args=( --out "$OUT" --mailcow-dir "$MC" --no-compress )
  [ "$MODE" = clean ] || args+=( --ioc-file "$HERE/iocs.lab.txt" )
  "$HUNT" "${args[@]}" > "$OUT.log" 2>&1
  echo "hunt exit code: $?"
  RUN_DIR="$(find "$OUT" -mindepth 1 -maxdepth 1 -type d -name 'mailcow-hunt-*' | sort | tail -1)"
fi
F="$RUN_DIR/FINDINGS.tsv"
[ -s "$F" ] || { echo "no FINDINGS.tsv in '$RUN_DIR'" >&2; exit 1; }

PASS=0; FAIL=0
ok(){ PASS=$((PASS+1)); printf 'ok   %s\n' "$1"; }
ko(){ FAIL=$((FAIL+1)); printf 'FAIL %s\n' "$1"; }
# The pattern goes through the environment: gawk drops the backslash of "\(" in a -v value, mawk keeps it
# expect SEVERITY CATEGORY TITLE-ERE
expect(){
  T="$3" awk -F'\t' -v s="$1" -v c="$2" 'NR>1 && $1==s && $3==c && $5 ~ ENVIRON["T"] {f=1} END{exit !f}' "$F" \
    && ok "[$1] $2: $3" || ko "[$1] $2: $3"
}
# refute CATEGORY TITLE-ERE
refute(){
  T="$2" awk -F'\t' -v c="$1" 'NR>1 && $3==c && $5 ~ ENVIRON["T"] {f=1} END{exit f}' "$F" \
    && ok "no $1: $2" || ko "no $1: $2"
}

for r in REPORT.md REPORT.html FINDINGS.tsv MANIFEST.sha256; do
  [ -s "$RUN_DIR/$r" ] && ok "$r written" || ko "$r written"
done
grep -q 'abysss.io' "$RUN_DIR/REPORT.html" && grep -q 'abysss.io' "$RUN_DIR/REPORT.md" && ok "reports carry ABYSSS attribution" || ko "reports carry ABYSSS attribution"
# Embedded evidence is escaped text inside <pre>; url(#id) is a same-document reference (the logo gradients)
grep -qiE '<(img|script|link|iframe)[^>]+(src|href)=|url\([^#]|@import' \
  < <(tr '\n' ' ' < "$RUN_DIR/REPORT.html" | sed 's|<pre>[^<]*</pre>||g') && ko "HTML loads nothing external" || ok "HTML loads nothing external"
ev_links=$(grep -oE 'href="#ev-[0-9]+"' "$RUN_DIR/REPORT.html" | grep -oE '[0-9]+' | sort -u)
ev_missing=$(for n in $ev_links; do grep -q "id=\"ev-$n\"" "$RUN_DIR/REPORT.html" || echo "$n"; done)
[ -n "$ev_links" ] && [ -z "$ev_missing" ] && ok "HTML embeds the evidence behind every finding" || ko "HTML embeds the evidence behind every finding"
( cd "$RUN_DIR" && sha256sum -c --quiet MANIFEST.sha256 ) && ok "manifest verifies" || ko "manifest verifies"

if [ "$MODE" = clean ]; then
  # Host-level findings depend on the machine the lab runs on; the mailcow surface must be quiet.
  SCOPED='^(db-schema|db-persistence|db-account|admin-persistence|api-persistence|credential-access|credential-persistence|mailflow-persistence|sieve-persistence|config-persistence|webshell|staged-tooling|process-masquerade|container-escape|scheduler-persistence|supply-chain|filesystem|c2-egress|audit-log|exploitation|redis-persistence|ui-injection)$'
  bad=$(awk -F'\t' -v re="$SCOPED" 'NR>1 && ($1=="CRITICAL"||$1=="HIGH") && $3 ~ re && $5 !~ /^Non-mailcow container/ {print $1" "$3" "$5}' "$F")
  # scheduler-persistence from host cron is host-level; only ofelia and container cron count here
  bad=$(printf '%s\n' "$bad" | grep -vE 'scheduler-persistence (Host cron|Scheduled jobs|Scripts run by cron|A script run by cron|A scheduler|systemd)' | grep -v '^$' || true)
  [ -z "$bad" ] && ok "no CRITICAL/HIGH in mailcow-scoped categories on a stock install" || { ko "stock install raised:"; printf '     %s\n' "$bad"; }
else
  expect CRITICAL db-persistence   'Sync job [0-9]+ \(mailbox mcth-seed@lab.example.org\) executes code through custom_params'
  expect CRITICAL db-persistence   'regextrans2 contains Perl code execution'
  if [ -s "$RUN_DIR/20_db/imapsync_sources.txt" ]; then   # the 2026-11 sync-job schema
    expect CRITICAL db-persistence 'Sync job [0-9]+ \(mailbox mcth-seed@lab.example.org\) carried command-running options'
    expect HIGH     db-persistence "Sync source 'mcth-seed source' sends OAuth requests"
  fi
  expect MEDIUM   db-persistence   'pulls mail for mcth-seed@lab.example.org from external host imap.evil.example'
  expect CRITICAL db-persistence   'Domain-wide footer of lab.example.org carries template code that can run commands \(html\)'
  expect LOW      db-persistence   'Domain-wide footer of lab.example.org uses template logic.*\(plain\)'
  expect CRITICAL db-persistence   'Database trigger objects present'
  expect CRITICAL db-persistence   "Trigger 'mcth_seed_logs'"
  expect CRITICAL db-persistence   'Scheduled database event objects present'
  expect HIGH     admin-persistence "Admin account 'mcthseedadmin'"
  expect HIGH     api-persistence  'API key MCTHSE.* has IP checking disabled'
  expect HIGH     mailflow-persistence 'Alias mcth-seed-<svg onload=alert.1.>@lab.example.org forwards outside the organisation: exfil@evil.example'
  expect HIGH     mailflow-persistence 'BCC map: every rcpt message for mcth-seed@lab.example.org is copied to archive@evil.example'
  expect HIGH     sieve-persistence 'redirects mail off-site: exfil@evil.example'
  expect LOW      sieve-persistence "Mailbox sieve postfilter 'active' set for mcth-seed@lab.example.org"
  expect CRITICAL config-persistence 'Hook launches an interpreter or network code as root: dovecot/mcth-seed.sh'
  expect CRITICAL config-persistence 'Hook file name matches an indicator: dovecot/mcth-seed.sh'
  expect CRITICAL config-persistence 'Supplied indicator in mailcow-hooks'
  expect CRITICAL config-persistence 'vars.local.inc.php re-enables imapsync options'
  expect CRITICAL webshell         'Webshell candidate in the mailcow webroot \(not in git\): data/web/mcth-seed-shell.php'
  expect CRITICAL staged-tooling   'Executable \(ELF\) in the shared socket volume: mcth-seed.bin'
  expect CRITICAL process-masquerade "runs as 'dovecot/mcth-seed-sleeper' but executes"
  expect HIGH     admin-persistence 'Domain administrator .mcthseeddomainadmin. for lab.example.org'
  expect MEDIUM   credential-persistence 'WebAuthn/FIDO2 key registered for mcthseedadmin'
  expect LOW      db-persistence   'mailbox user.s. may create their own sync jobs'
  expect CRITICAL db-persistence   'user-defined function.s. loaded into MariaDB'
  expect MEDIUM   account-persistence 'Password-recovery address of mcth-seed@lab.example.org is outside the organisation: recover@evil.example'
  expect MEDIUM   mailflow-persistence 'Pushover notifications active for mcth-seed@lab.example.org'
  expect MEDIUM   defense-evasion  'Mail from forwarding host 203.0.113.66 bypasses the spam filter'
  expect HIGH     mailflow-persistence 'mcth-seed@lab.example.org may send as any address'
  expect HIGH     defense-evasion  'Spam filter allow-list for lab.example.org accepts every sender'
  expect HIGH     mailflow-persistence 'Quarantine notifications are BCC-ed to address.es. outside the organisation: quarantine-copy@evil.example'
  expect CRITICAL ui-injection     'mailcow UI customisation texts carry active script'
  expect MEDIUM   defense-evasion  'Fail2ban allow-list exempts public address.es. from banning: 203.0.113.66/32'
  expect HIGH     redis-persistence 'Unexpected Redis ACL user.s.: mcthseed'
  # every inventoried key is read, whatever order SCAN returns them in
  for k in Q_BCC UI_IMPRESS; do
    grep -q "^$k"$'\t' "$RUN_DIR/60_logs/redis/strings.txt" && ok "Redis string $k collected" || ko "Redis string $k collected"
  done
  grep -q '^== F2B_WHITELIST$' "$RUN_DIR/60_logs/redis/hashes.txt" && ok "Redis hash F2B_WHITELIST collected" || ko "Redis hash F2B_WHITELIST collected"
  expect CRITICAL credential-access 'nginx include logs or mirrors request bodies.*site.mcth-seed.custom'
  expect CRITICAL webshell         'PHP-FPM configuration prepends or appends a file to every request'
  expect HIGH     credential-access 'SOGo custom-theme.js makes network requests'
  expect CRITICAL credential-access 'Authentication code was modified to write or send data'
  expect HIGH     mailbox-access   "Folder INBOX of mcth-seed@lab.example.org is shared with 'anyone'"
  expect HIGH     mailbox-access   'Folder Finance of mcth-seed@lab.example.org is delegated to exfil@evil.example'
  # secrets never reach the evidence tree
  grep -rqa 'MCTHSEED00000000000000000000000000000000' "$RUN_DIR" && ko "API key value kept out of the evidence" || ok "API key value kept out of the evidence"
  grep -rqa 'MCTHSEEDPUSHOVER' "$RUN_DIR" && ko "Pushover key kept out of the evidence" || ok "Pushover key kept out of the evidence"
  # XSS: the seeded alias address is markup; it must reach the HTML report only escaped
  grep -q '&lt;svg onload=alert(1)&gt;' "$RUN_DIR/REPORT.html" && ! grep -q '<svg onload' "$RUN_DIR/REPORT.html" \
    && ok "attacker-controlled markup is escaped in REPORT.html" || ko "attacker-controlled markup is escaped in REPORT.html"
  ! grep -q '<svg onload' "$RUN_DIR/REPORT.md" && ok "attacker-controlled markup is escaped in REPORT.md" || ko "attacker-controlled markup is escaped in REPORT.md"
fi
if [ "$MODE" = demo ]; then
  # sandbox-only artefacts (demo/sandbox/seed-sandbox.sh): changes that would alter a real lab's behaviour
  refute db-persistence 'Domain-wide footer of example.org'
  expect MEDIUM   exposure         'mailcow 2026-11b is affected by 5 published advisories \(0 critical, 2 high\)'
  expect HIGH     supply-chain     'postfix-mailcow runs image .* the compose files declare'
  expect HIGH     credential-persistence 'mailcow.conf sets a static Dovecot master user'
  expect HIGH     api-persistence  'mailcow.conf defines API_KEY - the key is re-created'
  expect HIGH     exposure         'mailcow.conf publishes REDIS_PORT on every interface'
  expect HIGH     db-persistence   'MariaDB writes a query log outside its data directory'
  expect CRITICAL redis-persistence 'Redis persistence redirected to /tmp/'
  expect HIGH     redis-persistence 'Redis allows enable-protected-configs'
  grep -rqa 'demo-idp-secret' "$RUN_DIR" && ko "identity-provider secret kept out of the evidence" || ok "identity-provider secret kept out of the evidence"
  expect HIGH     credential-access 'Identity provider is reached over plain HTTP'
  expect HIGH     mailflow-persistence 'postfix extra.cf copies mail with a BCC directive'
  expect HIGH     exposure         'postfix mynetworks trusts public network'
  expect HIGH     mailflow-persistence 'unbound.conf forwards or overrides DNS answers'
  expect MEDIUM   account-compromise 'submitted [0-9]+ messages in the retained logs'
  expect CRITICAL exploitation     'Path-traversal encodings in nginx-mailcow requests'
  expect CRITICAL scheduler-persistence 'Cron-reached script launches detached processes|Host cron entries invoke'
fi

if [ -n "$MC" ] && [ -r "$MC/mailcow.conf" ]; then
  leaked=""
  while IFS='=' read -r k v; do
    [ "${#v}" -ge 8 ] || continue
    grep -rqaF -- "$v" "$RUN_DIR" && leaked="$leaked $k"
  done < <(grep -E '^[A-Za-z0-9_]*(PASS|KEY|SECRET|TOKEN|ROOT|WEBHOOK)[A-Za-z0-9_]*=' "$MC/mailcow.conf" | grep -v '_SCHEME=')
  [ -z "$leaked" ] && ok "mailcow.conf secret values absent from the evidence" || ko "mailcow.conf secret values found in the evidence:$leaked"
fi

printf '\n%d passed, %d failed (%s)\n' "$PASS" "$FAIL" "$RUN_DIR"
[ "$FAIL" -eq 0 ]
