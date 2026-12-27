#!/usr/bin/env bash
# mailcow-threat-hunt.sh - read-only threat hunt for mailcow-dockerized installations.
# MailCow Threat Hunting Toolkit - open source by ABYSSS (https://abysss.io), MIT licensed.
# https://github.com/abysss-io/MailCow-ThreatHunting-ToolKit
#
# It only reads. It never kills a process, changes a row, restarts a container or deletes a file.
set -uo pipefail
umask 077

MCTH_VERSION="1.2.0"
MCTH_NAME="MailCow Threat Hunting Toolkit"
MCTH_VENDOR="ABYSSS"
MCTH_URL="https://abysss.io"
MCTH_REPO="https://github.com/abysss-io/MailCow-ThreatHunting-ToolKit"

usage(){ cat <<EOF
$MCTH_NAME $MCTH_VERSION - by $MCTH_VENDOR ($MCTH_URL)

Read-only threat hunt for a mailcow-dockerized host: database persistence (sync jobs, triggers, events, UDFs,
admins, domain admins, API keys, aliases, BCC maps, transports, sieve, SOGo forwards, Pushover, sender ACLs,
recovery addresses, identity providers, domain-wide footers), the installed release against mailcow's published
advisories, mailcow.conf posture, Redis posture and quarantine redirects,
ofelia/cron/systemd schedulers, mailcow hooks, webroot and authentication-code drift, nginx/PHP/SOGo/unbound
overrides, mailbox ACL delegation, image provenance, container and host filesystem changes, unowned and
back-dated binaries, process masquerading, hidden SSH servers, egress, and every log source mailcow keeps.

Usage: sudo ./mailcow-threat-hunt.sh [options]
  --out DIR          base output directory              (default /var/tmp/mailcow-hunt)
  --mailcow-dir DIR  mailcow-dockerized checkout        (default: auto-discovered)
  --since DATE       log/DB cut-off, YYYY-MM-DD         (default: 365 days ago)
  --account USER     account of interest, repeatable
  --ioc TYPE:VALUE   add one indicator, repeatable
  --ioc-file FILE    indicators, one TYPE:VALUE per line; blank lines and # comments ignored
  --full-logs        keep large log copies uncompressed in the package
  --no-compress      leave the output directory uncompressed (no .tar.gz)
  --quick            skip container layer diffs, setuid sweeps and the vmail sieve/ACL walk
  -V, --version      print the version and exit
  -h, --help         this help
  MAXLOG env: bytes kept per log source (default 64 MiB)

Indicator types:
  domain:c2.example.net      ip:203.0.113.7            hash:<md5|sha1|sha256>
  string:<literal text>      path:/usr/bin/implant     port:4444 (listener or outbound)
  banner:SSH-2.0-OpenSSH_6.6 (spoofed SSH banner)      hookname:<file name in data/hooks>
  mtime:2020-01-01 00:00:00  (forged modify time)      account:user@example.org
  allow-ip:198.51.100.9      allow-string:<text>       allow-argv0:<argv0>=<exe>   (known benign, INFO)

Output: REPORT.md, REPORT.html, FINDINGS.tsv and the evidence tree, plus a .tar.gz with a SHA-256.
Exit code: 3 if anything CRITICAL was found, 2 if anything HIGH, 1 on bad input, 0 otherwise.
EOF
}

IOC_DOMAINS=( ); IOC_IPS=( ); IOC_HASHES=( ); IOC_STRINGS=( ); IOC_HOST_PATHS=( ); IOC_PORTS=( )
IOC_SSH_BANNERS=( ); IOC_HOOK_NAMES=( ); IOC_FORGED_MTIMES=( ); ACCOUNTS=( )
ALLOW_IPS=( ); ALLOW_STRINGS=( ); ALLOW_ARGV0=( )
IOC_FILES=( )

die(){ echo "$*" >&2; exit 1; }
add_ioc(){ # TYPE:VALUE, validated here because every value ends up in regexes, SQL and find
  local spec="$1" t v
  t="${spec%%:*}"; v="${spec#*:}"
  [ "$t" != "$spec" ] && [ -n "$v" ] || die "bad indicator '$spec' - expected TYPE:VALUE"
  t=$(printf '%s' "$t" | tr 'A-Z' 'a-z' | tr -d ' ')
  case "$t" in
    domain)  [[ "$v" =~ ^[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?)+$ ]] || die "bad domain: $v"; IOC_DOMAINS+=("$v");;
    ip)      [[ "$v" =~ ^[0-9]{1,3}(\.[0-9]{1,3}){3}$ || "$v" =~ ^[0-9A-Fa-f:]+$ ]] || die "bad ip: $v"; IOC_IPS+=("$v");;
    hash)    [[ "$v" =~ ^([0-9A-Fa-f]{32}|[0-9A-Fa-f]{40}|[0-9A-Fa-f]{64})$ ]] || die "bad hash: $v"; IOC_HASHES+=("$(printf '%s' "$v" | tr 'A-F' 'a-f')");;
    string)  IOC_STRINGS+=("$v");;
    path)    [[ "$v" == /* && "$v" != *$'\n'* ]] || die "bad path (must be absolute): $v"; IOC_HOST_PATHS+=("$v");;
    port)    [[ "$v" =~ ^[0-9]{1,5}$ ]] && [ "$v" -ge 1 ] && [ "$v" -le 65535 ] || die "bad port: $v"; IOC_PORTS+=("$v");;
    banner)  IOC_SSH_BANNERS+=("$v");;
    hookname) [[ "$v" != */* ]] || die "hookname is a file name, not a path: $v"; IOC_HOOK_NAMES+=("$v");;
    mtime)   [[ "$v" =~ ^[0-9]{4}-[0-9]{2}-[0-9]{2}\ [0-9]{2}:[0-9]{2}:[0-9]{2}$ ]] && date -d "$v" >/dev/null 2>&1 || die "bad mtime (YYYY-MM-DD HH:MM:SS): $v"; IOC_FORGED_MTIMES+=("$v");;
    account) [[ "$v" =~ ^[A-Za-z0-9._%+-]+(@[A-Za-z0-9.-]+)?$ ]] || die "bad account: $v"; ACCOUNTS+=("$v");;
    allow-ip) [[ "$v" =~ ^[0-9]{1,3}(\.[0-9]{1,3}){3}$ || "$v" =~ ^[0-9A-Fa-f:]+$ ]] || die "bad allow-ip: $v"; ALLOW_IPS+=("$v");;
    allow-string) ALLOW_STRINGS+=("$v");;
    allow-argv0) [[ "$v" == *=* ]] || die "allow-argv0 needs <argv0>=<exe>: $v"; ALLOW_ARGV0+=("$v");;
    *) die "unknown indicator type '$t' in '$spec'";;
  esac
}

# grep -q exits on the first match; under pipefail the writer's SIGPIPE then fails the pipeline
gq(){ grep "$@" >/dev/null; }
safe(){ printf '%s' "$1" | tr -c 'A-Za-z0-9._-' '_'; }
ere(){ printf '%s\n' "$1" | sed -e 's/[][\.*^$+?(){}|/]/\\&/g'; }
# Sieve source on stdin -> one target per line of each real redirect command. Comments are dropped and
# only the address that follows "redirect" (after optional :copy/:list tags) is returned, so addresses
# in header tests, fileinto rules or vacation text are not reported as redirects.
sieve_redirects(){
  sed -e 's/#.*$//' | tr '\n\r' '  ' | sed -e 's:/\*[^*]*\*/::g' \
    | grep -aoiE '(^|[;{}])[[:space:]]*redirect([[:space:]]+:[a-z]+)*[[:space:]]+"[^"]+"' \
    | grep -aoE '"[^"]+"$' | tr -d '"'
}
# /proc/net/tcp rows on stdin -> container<TAB>state<TAB>local<TAB>remote<TAB>rport<TAB>inode.
# Plain POSIX awk: mawk (Debian/Ubuntu default) has no strtonum.
proc_net_tcp(){
  awk -v C="$1" '
    function hex(h,  i,n,c){ n=0; h=toupper(h); for(i=1;i<=length(h);i++){ c=index("0123456789ABCDEF",substr(h,i,1)); n=n*16+c-1 } return n }
    function ip4(h){ return hex(substr(h,7,2)) "." hex(substr(h,5,2)) "." hex(substr(h,3,2)) "." hex(substr(h,1,2)) }
    $1 ~ /:$/ {
      split($2,l,":"); split($3,r,":")
      la=(length(l[1])==8)?ip4(l[1]):l[1]; ra=(length(r[1])==8)?ip4(r[1]):r[1]
      st=$4; stn=(st=="01")?"ESTAB":(st=="02")?"SYN_SENT":(st=="06")?"TIME_WAIT":(st=="0A")?"LISTEN":st
      if (stn=="LISTEN" || ra=="0.0.0.0") next
      printf "%s\t%s\t%s:%d\t%s\t%d\t%s\n", C, stn, la, hex(l[2]), ra, hex(r[2]), $10
    }'
}
# Imapsync options that run commands or touch local files (mailcow's own "NEVER add" list, vars.inc.php)
IMAPSYNC_RCE_OPTS='pipemess|regexmess|regextrans2|regexflag|maxlinelengthcmd|oauthrefreshcmd[12]|delete2foldersonly|delete2foldersbutnot|logfile|logdir|pidfile|pidfilelocking|passfile[12]|tests[a-z]*|showpasswords|abort'
# TSV of findings on stdin -> HTML-escaped. Every field may carry attacker-controlled text.
html_esc(){ sed -e 's/&/\&amp;/g' -e 's/</\&lt;/g' -e 's/>/\&gt;/g' -e 's/"/\&quot;/g' -e "s/'/\&#39;/g"; }
# Columns whose values never reach the evidence tree (passwords, hashes, API keys, OAuth secrets)
SECRET_COLS='password|password1|password2|api_key|secret|client_secret|oauth_client_secret|oauth_access_token|oauth_refresh_token|bindpass|bindpw'
# mysql \G output on stdin -> the same rows with every secret column value replaced by its length
redact_vertical(){
  awk -v re="^($SECRET_COLS)\$" '{
    if (match($0, /^ *[A-Za-z0-9_]+: /)) {
      n=substr($0,1,RLENGTH-2); sub(/^ +/,"",n); v=substr($0,RLENGTH+1)
      if (tolower(n) ~ re && v != "" && v != "NULL") { print substr($0,1,RLENGTH) "<redacted, " length(v) " chars>"; next }
    }
    print }'
}
# KEY=VALUE configuration on stdin -> values of keys naming a password, key, secret or token masked
redact_conf(){ sed -E 's/^([A-Za-z0-9_]*(PASS|KEY|SECRET|TOKEN|ROOT|WEBHOOK)[A-Za-z0-9_]*=).+$/\1<redacted>/'; }
# 0 when an address or network (CIDR allowed) is publicly routable; private, loopback and link-local are not
is_public_addr(){
  local a="${1%%/*}"; a="${a#[}"; a="${a%]}"
  case "$a" in
    ''|10.*|127.*|192.168.*|172.1[6-9].*|172.2[0-9].*|172.3[01].*|169.254.*|::1|[Ff][CcDd]*:*|[Ff][Ee]80:*|localhost) return 1;;
  esac
  return 0
}
# Dovecot vfile ACL on stdin -> "identifier<TAB>rights" for every positive grant to someone other than the owner
dovecot_acl_grants(){ awk '$0 !~ /^[ \t]*(#|$)/ && $1 != "owner" && $1 !~ /^-/ && NF >= 2 {print $1 "\t" $2}'; }
# docker-compose.yml on stdin -> "service<TAB>image" for every service that declares an image
compose_images(){
  awk '/^services:[ \t]*$/ {ins=1; ind=-1; next}
       /^[^ \t#]/ {ins=0}
       ins && /^[ \t]+[A-Za-z0-9_.-]+:[ \t]*$/ {
         match($0, /^[ \t]+/); if (ind < 0) ind=RLENGTH
         if (RLENGTH == ind) { svc=$0; sub(/^[ \t]+/,"",svc); sub(/:[ \t]*$/,"",svc); next }
       }
       ins && svc != "" && /^[ \t]+image:/ {
         img=$0; sub(/^[ \t]+image:[ \t]*/,"",img); sub(/[ \t]+#.*$/,"",img); gsub(/["\047]/,"",img); print svc "\t" img; svc=""
       }'
}
# Domain-wide footer on stdin -> one template tag per line, without the "{= name =}" placeholders mailcow documents.
# rspamd's delimiters are {% %} and {= =}; an unterminated tag is reported up to the end of the text.
footer_tags(){
  tr '\n\r\t' '   ' | awk '{
    s = $0
    while (match(s, /[{][%=]/)) {
      close_tag = substr(s, RSTART + 1, 1) "}"
      rest = substr(s, RSTART + 2)
      n = index(rest, close_tag)
      tag = (n ? substr(rest, 1, n - 1) : rest)
      if (!(close_tag == "=}" && n && tag ~ /^-? *[A-Za-z0-9_]+ *-?$/)) print "{" substr(close_tag, 1, 1) tag (n ? close_tag : "")
      if (!n) break
      s = substr(rest, n + 2)
    }
  }'
}
# footer_tags output on stdin -> true when a tag can run code. Macro default values and filter arguments are evaluated
# outside the template sandbox (CVE-2026-125757); the names are what such code reaches for, matched outside quoted text.
footer_runs_code(){
  local tags; tags=$(cat)
  printf '%s\n' "$tags" | gq -iE '^[{]%-? *(macro|filter|call|import|include|extends)([^a-z0-9_]|$)' && return 0
  printf '%s\n' "$tags" | sed -E "s/\"[^\"]*\"|'[^']*'/\"\"/g" | gq -iE \
    '(^|[^a-z0-9_])((os|io|ffi|debug|package|string|_g|rspamd[a-z_]*) *[.[]|(execute|popen|loadstring|loadfile|dofile|load|require|getfenv|setfenv|getmetatable|setmetatable|rawget) *[("[])'
}
# "2026-11b-3-g1a2b3c4" -> "2026-11b"; nothing for a bare commit id
mc_release(){ printf '%s\n' "$1" | grep -oE '^20[0-9]{2}-[0-9]{2}[a-z]?' | head -1; }
# mailcow-dockerized advisories: first fixed release|severity|id|summary
# https://github.com/mailcow/mailcow-dockerized/security/advisories
MC_ADVISORIES_DATE=2026-12-27
mc_advisories(){ cat <<'EOF'
2026-12|high|GHSA-84cv-59h8-6554|FIDO2 passwordless login ignores a disabled mailbox
2026-12|high|GHSA-73v2-g9fm-rj8j|stored XSS in the Pushover settings
2026-12|medium|GHSA-w97q-3mhw-6pjm|per-mailbox DAV and ActiveSync restrictions can be bypassed
2026-12|medium|GHSA-58v9-r28q-5cvm|sender impersonation across domains through extend_sender_acl
2026-12|low|GHSA-wgf9-r8mw-jxp6|alias addresses of other domains disclosed in the SOGo user view
2026-11|critical|CVE-2026-125757|code execution in rspamd through the domain-wide footer (domain admin)
2026-11|high|GHSA-rpvp-3pw9-3vcw|failed ActiveSync, DAV and autodiscover logins are never banned
2026-11|medium|GHSA-xvvm-8287-x8f9|TOTP codes can be brute-forced with a known password
2026-11|medium|GHSA-6v9c-2j28-pfhv|app-password permission enforced only in the web interface
2026-11|low|GHSA-vv9q-w88c-j8h7|quarantine metadata of other domains disclosed
2026-07b|low|GHSA-9x37-r659-wxq8|OAuth 2.0 authorization codes issued without a login
2026-07a|high|GHSA-xrq6-h4qm-x38v|stored XSS in the admin log tables through mail headers
2026-07a|high|GHSA-5928-v56c-g8x5|SMTP command injection in quarantine release
2026-07a|high|GHSA-76cm-26jx-jmhr|stored XSS in the mailbox full name, domain admin to super admin
2026-07a|medium|GHSA-5r27-4qj3-354f|domain admin SSO tokens can be replayed
2026-03b|critical|CVE-2026-40872|stored XSS in the autodiscover logs
2026-03b|high|CVE-2026-40871|second-order SQL injection in the quarantine category (API)
2026-03b|high|CVE-2026-40873|stored XSS in quarantine attachment names
2026-03b|high|CVE-2026-40875|stored XSS in the login history
2026-03b|medium|CVE-2026-40874|missing authorization when deleting forwarding hosts
2026-03b|low|CVE-2026-40878|parameter injection on the login page
2025-07|critical|CVE-2025-53909|template injection in quota and quarantine notifications
2025-01a|high|CVE-2025-25198|password reset poisoning
2025-01|high|CVE-2024-56529|session fixation in the web panel
2024-07|high|CVE-2024-41959|XSS in the API logs
2024-07|medium|CVE-2024-41958|two-factor authentication bypass
2024-07|low|CVE-2024-41960|XSS in the relay host settings
2024-04|medium|CVE-2024-31204|XSS in the exception handler
2024-04|medium|CVE-2024-30270|path traversal and code execution (admin)
2024-01c|high|CVE-2024-24760|container ports reachable from the local network
2024-01|medium|CVE-2024-23824|denial of service through a crafted logo image
2023-11|high|CVE-2023-49077|XSS in the quarantine view
2023-05a|high|CVE-2023-34108|Dovecot variables manipulated through crafted passwords
2023-03|high|CVE-2023-26490|shell command injection through imapsync XOAUTH2
2022-09|medium|CVE-2022-39258|phishing through the bundled Swagger UI
2022-06a|critical|CVE-2022-31138|code execution through hidden imapsync options
2022-05d|critical|CVE-2022-31245|code execution through imapsync pipemess
EOF
}
# mc_affected RELEASE -> the advisories fixed after it. Releases are YYYY-MM plus a letter, so byte order is release order.
mc_affected(){ mc_advisories | LC_ALL=C awk -F'|' -v r="$1" '($1 "") > (r "")'; }

# Sourcing the script (tests) stops here: helpers only, nothing runs.
[[ "${BASH_SOURCE[0]}" != "$0" ]] && return 0

# ------------------------------------------------------------------ defaults
OUT_BASE=/var/tmp/mailcow-hunt
MC=""
SINCE="$(date -d '365 days ago' +%F)"
FULL_LOGS=0
COMPRESS=1
QUICK=0
MAXLOG="${MAXLOG:-$((64*1024*1024))}"
SYNCJOB_CHURN_MIN=50
SASL_SEND_BURST=1000
TIMESTOMP_SLACK=86400
EVENT_LOOKBACK_DAYS=14

while [ $# -gt 0 ]; do
  case "$1" in
    --out|--mailcow-dir|--since|--account|--ioc|--ioc-file) [ $# -ge 2 ] || die "$1 needs a value";;&
    --out) OUT_BASE="$2"; shift 2;;
    --mailcow-dir) MC="$2"; shift 2;;
    --since) SINCE="$2"; shift 2;;
    --account) add_ioc "account:$2"; shift 2;;
    --ioc) add_ioc "$2"; shift 2;;
    --ioc-file) IOC_FILES+=("$2"); shift 2;;
    --full-logs) FULL_LOGS=1; shift;;
    --no-compress) COMPRESS=0; shift;;
    --quick) QUICK=1; shift;;
    -V|--version) echo "$MCTH_NAME $MCTH_VERSION ($MCTH_VENDOR, $MCTH_URL)"; exit 0;;
    -h|--help) usage; exit 0;;
    *) die "unknown option: $1";;
  esac
done
[[ "$SINCE" =~ ^[0-9]{4}-[0-9]{2}-[0-9]{2}$ ]] && date -d "$SINCE" >/dev/null 2>&1 || die "--since needs YYYY-MM-DD"
for f in ${IOC_FILES[@]+"${IOC_FILES[@]}"}; do
  [ -r "$f" ] || die "cannot read indicator file: $f"
  while IFS= read -r line || [ -n "$line" ]; do
    line="${line%$'\r'}"; line="${line#"${line%%[![:space:]]*}"}"
    case "$line" in ''|'#'*) continue;; esac
    add_ioc "$line"
  done < "$f"
done

[ "${BASH_VERSINFO[0]}" -gt 4 ] || { [ "${BASH_VERSINFO[0]}" -eq 4 ] && [ "${BASH_VERSINFO[1]}" -ge 4 ]; } || \
  { echo "bash 4.4 or newer required" >&2; exit 1; }
[ "$(id -u)" -eq 0 ] || { echo "run as root: container, /proc and volume reads need it" >&2; exit 1; }
command -v docker >/dev/null 2>&1 || { echo "docker not found" >&2; exit 1; }
docker info >/dev/null 2>&1 || { echo "cannot talk to the docker daemon" >&2; exit 1; }

TS=$(date -u +%Y%m%dT%H%M%SZ)
HOST=$(hostname -s 2>/dev/null || echo host)
OUT="$OUT_BASE/mailcow-hunt-$HOST-$TS"
META="$OUT/00_meta"; INV="$OUT/10_inventory"; DBD="$OUT/20_db"; PERS="$OUT/30_persistence"
PROC="$OUT/40_process"; NET="$OUT/50_network"; LOGD="$OUT/60_logs"; FSD="$OUT/70_filesystem"
HOSTD="$OUT/80_host"
mkdir -p "$META" "$INV" "$DBD" "$PERS" "$PROC" "$NET" "$LOGD" "$FSD" "$HOSTD" || exit 1
chmod 700 "$OUT_BASE" "$OUT" 2>/dev/null

FINDINGS="$OUT/FINDINGS.tsv"
printf 'severity\tconfidence\tcategory\tmitre\ttitle\tevidence\tdetail\n' > "$FINDINGS"
RUNLOG="$META/run.log"
ERR="$META/errors.log"; : > "$ERR"
N_CRIT=0; N_HIGH=0; N_MED=0; N_LOW=0; N_INFO=0

log(){ printf '[%s] %s\n' "$(date -u +%FT%TZ)" "$*" | tee -a "$RUNLOG"; }
say(){ printf '\n=== %s\n' "$*" | tee -a "$RUNLOG"; }

finding(){ # sev confidence category mitre title evidence-path detail
  local sev="$1" conf="$2" cat="$3" mitre="$4" title="$5" ev="${6:-}" det="${7:-}"
  det=$(printf '%s' "$det" | tr '\t\n\r' '   ' | cut -c1-700)
  title=$(printf '%s' "$title" | tr '\t\n\r' '   ')
  printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\n' "$sev" "$conf" "$cat" "$mitre" "$title" "${ev#"$OUT"/}" "$det" >> "$FINDINGS"
  case "$sev" in
    CRITICAL) N_CRIT=$((N_CRIT+1));; HIGH) N_HIGH=$((N_HIGH+1));;
    MEDIUM) N_MED=$((N_MED+1));; LOW) N_LOW=$((N_LOW+1));; *) N_INFO=$((N_INFO+1));;
  esac
  printf '[%s] %-14s %s\n' "$sev" "$cat" "$title" | tee -a "$RUNLOG"
}

# ------------------------------------------------------------------ discovery
say "discovery"

# mailcow checkout: prefer the compose working dir recorded on a running container.
if [ -z "$MC" ]; then
  MC=$(docker ps -a --filter 'label=com.docker.compose.project' --format '{{.ID}}' 2>/dev/null \
      | while read -r id; do
          d=$(docker inspect -f '{{index .Config.Labels "com.docker.compose.project.working_dir"}}' "$id" 2>/dev/null)
          [ -n "$d" ] && [ -f "$d/mailcow.conf" ] && { echo "$d"; break; }
        done)
fi
for cand in "$MC" /opt/mailcow-dockerized /opt/mailcow /srv/mailcow-dockerized /root/mailcow-dockerized; do
  [ -n "$cand" ] && [ -f "$cand/mailcow.conf" ] && { MC="$cand"; break; }
done
if [ -z "$MC" ] || [ ! -f "$MC/mailcow.conf" ]; then
  MC=$(find / -xdev -maxdepth 5 -name mailcow.conf -type f 2>/dev/null | head -1 | xargs -r dirname)
fi

# compose project: from the containers themselves, never assumed.
PROJ=""
if [ -n "$MC" ] && [ -f "$MC/mailcow.conf" ]; then
  PROJ=$(grep -E '^COMPOSE_PROJECT_NAME=' "$MC/mailcow.conf" | tail -1 | cut -d= -f2- | tr -d '"'"'"' \r')
fi
if [ -z "$PROJ" ]; then
  PROJ=$(docker ps -a --format '{{.Label "com.docker.compose.project"}}' 2>/dev/null \
        | grep -v '^$' | sort | uniq -c | sort -rn | awk '{print $2}' \
        | while read -r p; do
            docker ps -a --filter "label=com.docker.compose.project=$p" --format '{{.Label "com.docker.compose.service"}}' \
              | gq -x 'dovecot-mailcow' && { echo "$p"; break; }
          done)
fi
[ -n "$PROJ" ] || PROJ="mailcowdockerized"

# service -> container name, resolved from labels (works for any project name / rename).
declare -A SVC
while IFS='|' read -r svc name state; do
  [ -n "$svc" ] && SVC["$svc"]="$name"
  printf '%s\t%s\t%s\n' "$svc" "$name" "$state" >> "$INV/containers.tsv"
done < <(docker ps -a --filter "label=com.docker.compose.project=$PROJ" \
          --format '{{.Label "com.docker.compose.service"}}|{{.Names}}|{{.State}}' 2>/dev/null)

csvc(){ printf '%s' "${SVC[$1]:-}"; }
C_MYSQL=$(csvc mysql-mailcow);   C_REDIS=$(csvc redis-mailcow)
C_DOVECOT=$(csvc dovecot-mailcow); C_SOGO=$(csvc sogo-mailcow)

# credentials: mailcow.conf first, container environment as fallback.
conf_get(){ [ -f "$MC/mailcow.conf" ] && grep -E "^$1=" "$MC/mailcow.conf" | tail -1 | cut -d= -f2- | tr -d '"'"'"'\r'; }
env_get(){ [ -n "$2" ] && docker inspect -f '{{range .Config.Env}}{{println .}}{{end}}' "$2" 2>/dev/null \
            | grep -E "^$1=" | head -1 | cut -d= -f2-; }
DBROOT=$(conf_get DBROOT); [ -n "$DBROOT" ] || DBROOT=$(env_get MYSQL_ROOT_PASSWORD "$C_MYSQL")
DBUSER=$(conf_get DBUSER); DBUSER="${DBUSER:-mailcow}"
DBNAME=$(conf_get DBNAME); [ -n "$DBNAME" ] || DBNAME=$(env_get MYSQL_DATABASE "$C_MYSQL"); DBNAME="${DBNAME:-mailcow}"
REDISPASS=$(conf_get REDISPASS); [ -n "$REDISPASS" ] || REDISPASS=$(env_get REDISPASS "$C_REDIS")

# Secrets reach the containers through inherited environment, never through a command line ps can read.
export MYSQL_PWD="$DBROOT" REDISCLI_AUTH="$REDISPASS"
MYSQL_BIN=""
if [ -n "$C_MYSQL" ]; then
  for b in mariadb mysql; do
    docker exec "$C_MYSQL" sh -c "command -v $b" >/dev/null 2>&1 && { MYSQL_BIN="$b"; break; }
  done
fi
mq(){ # query on $1, vertical or batch as written
  [ -n "$C_MYSQL" ] && [ -n "$MYSQL_BIN" ] || return 1
  printf '%s\n' "$1" | docker exec -i -e MYSQL_PWD "$C_MYSQL" \
    "$MYSQL_BIN" -uroot --batch --raw "$DBNAME" 2>>"$ERR"
}
RCLI=(docker exec -i -e REDISCLI_AUTH "$C_REDIS" redis-cli)
# </dev/null: docker exec -i would otherwise swallow the input of the while-read loops that call rc
rc(){ [ -n "$C_REDIS" ] || return 1; "${RCLI[@]}" "$@" </dev/null 2>>"$ERR" | tr -d '\r'; }

{
  echo "hunt_start_utc=$(date -u +%FT%TZ)"
  echo "host=$(hostname -f 2>/dev/null || hostname)"
  echo "os=$( . /etc/os-release 2>/dev/null; echo "${PRETTY_NAME:-unknown}")"
  echo "kernel=$(uname -r)"
  echo "mailcow_dir=$MC"
  echo "compose_project=$PROJ"
  echo "mysql_container=$C_MYSQL (client=$MYSQL_BIN db=$DBNAME)"
  echo "redis_container=$C_REDIS"
  echo "dovecot_container=$C_DOVECOT"
  echo "sogo_container=$C_SOGO"
  echo "since=$SINCE"
  echo "db_access=$(mq 'SELECT 1;' >/dev/null 2>&1 && echo yes || echo NO)"
  echo "redis_access=$(rc PING 2>/dev/null | gq PONG && echo yes || echo NO)"
} > "$META/context.txt"
cat "$META/context.txt" | tee -a "$RUNLOG"

[ "${#SVC[@]}" -gt 0 ] || finding HIGH high discovery - "No containers found under compose project '$PROJ' - pass --mailcow-dir or check the project label" "$META/context.txt" "every container-scoped hunt was skipped"
[ -n "$C_DOVECOT" ] || finding INFO low discovery - "No dovecot-mailcow container under project '$PROJ' - container hunts will be partial" "$META/context.txt" ""
mq 'SELECT 1;' >/dev/null 2>&1 || finding HIGH high tooling - "Database is not reachable - every DB persistence hunt was skipped" "$META/errors.log" "check DBROOT in mailcow.conf and that $C_MYSQL is running"

# ------------------------------------------------------------------ indicator pattern files
RE1="$META/ioc_supplied.re"; RE2="$META/tradecraft.re"; RE0="$META/allowlist.re"
{
  for d in ${IOC_DOMAINS[@]+"${IOC_DOMAINS[@]}"}; do ere "$d"; done
  for i in ${IOC_IPS[@]+"${IOC_IPS[@]}"};         do ere "$i"; done
  for h in ${IOC_HASHES[@]+"${IOC_HASHES[@]}"};   do ere "$h"; done
  for x in ${IOC_STRINGS[@]+"${IOC_STRINGS[@]}"}; do ere "$x"; done
  for p in ${IOC_HOST_PATHS[@]+"${IOC_HOST_PATHS[@]}"}; do ere "$p"; done
  for a in ${ACCOUNTS[@]+"${ACCOUNTS[@]}"};       do ere "$a"; done
} > "$RE1"
{
  cat <<'RE'
exec +-a +[^ ]+ +(python[0-9.]*|perl|ruby|sh|bash|nc)
gzip +-dc? *\| *(exec|python|perl|sh|bash)
\$\{IFS\}
base64 +-d *\| *(bash|sh|python)
\| *python[0-9.]* *\| *(ba)?sh
--pipemess|\+pipemess
%5C\.\.%5C
\\\.\.\\
\.\.%2[Ff]
setsid +sh +-c
os\.setuid\(0\)
/dev/tcp/
\b(nc|ncat|socat)\b[^|]*( -e |exec:)
curl +[^|]*\| *(ba)?sh
wget +[^|]*\| *(ba)?sh
chmod +[0-7]*777
python[0-9.]* +-c +.import
perl +-e +.(use|socket)
base64\.b64decode
\$\([^)]*& *disown
__import__
RE
} > "$RE2"
{
  for i in ${ALLOW_IPS[@]+"${ALLOW_IPS[@]}"};         do ere "$i"; done
  for x in ${ALLOW_STRINGS[@]+"${ALLOW_STRINGS[@]}"}; do ere "$x"; done
} > "$RE0"
{
  echo "domains=${#IOC_DOMAINS[@]} ips=${#IOC_IPS[@]} hashes=${#IOC_HASHES[@]} strings=${#IOC_STRINGS[@]} paths=${#IOC_HOST_PATHS[@]}"
  echo "ports=${#IOC_PORTS[@]} banners=${#IOC_SSH_BANNERS[@]} hooknames=${#IOC_HOOK_NAMES[@]} mtimes=${#IOC_FORGED_MTIMES[@]} accounts=${#ACCOUNTS[@]}"
  echo "allow: ips=${#ALLOW_IPS[@]} strings=${#ALLOW_STRINGS[@]} argv0=${#ALLOW_ARGV0[@]}"
} > "$META/indicators.txt"
[ -s "$RE1" ] || finding INFO high tooling - "No indicators supplied - behavioural checks only" "$META/indicators.txt" "add --ioc TYPE:VALUE or --ioc-file FILE to hunt known indicators"

# scan_file <label> <path> <category> - greps supplied indicators, tradecraft and allow-list, keeps hits
scan_file(){
  local label="$1" f="$2" cat="${3:-log-ioc}" hits n1 n2 n0 sample
  [ -s "$f" ] || return 0
  hits="$LOGD/hits/$(safe "$label").txt"; mkdir -p "$LOGD/hits"
  n1=0; [ -s "$RE1" ] && n1=$(grep -aiEn -f "$RE1" "$f" 2>/dev/null | sed 's/^/IOC /' | tee -a "$hits" | wc -l)
  n2=$(grep -aiEn -f "$RE2" "$f" 2>/dev/null | sed 's/^/TRADECRAFT /' | tee -a "$hits" | wc -l)
  n0=0; [ -s "$RE0" ] && n0=$(grep -aiEn -f "$RE0" "$f" 2>/dev/null | sed 's/^/ALLOWED /' | tee -a "$hits" | wc -l)
  if [ "$n1" -gt 0 ]; then
    sample=$(grep -aiE -f "$RE1" "$f" 2>/dev/null | head -1 | cut -c1-400)
    finding CRITICAL high "$cat" T1071 "Supplied indicator in $label ($n1 lines)" "$hits" "$sample"
  fi
  if [ "$n2" -gt 0 ]; then
    sample=$(grep -aiE -f "$RE2" "$f" 2>/dev/null | head -1 | cut -c1-400)
    finding MEDIUM medium "$cat" T1059 "Suspicious tradecraft pattern in $label ($n2 lines)" "$hits" "$sample"
  fi
  [ "$n0" -gt 0 ] && finding INFO high "$cat" - "Allow-listed indicator in $label ($n0 lines)" "$hits" ""
  return 0
}

mqn(){ # scalar / headerless query
  [ -n "$C_MYSQL" ] && [ -n "$MYSQL_BIN" ] || return 1
  printf '%s\n' "$1" | docker exec -i -e MYSQL_PWD "$C_MYSQL" \
    "$MYSQL_BIN" -uroot -N --batch --raw "$DBNAME" 2>>"$ERR"
}
tbl(){ [ "$(mqn "SELECT COUNT(*) FROM information_schema.TABLES WHERE TABLE_SCHEMA='$DBNAME' AND TABLE_NAME='$1';" | tail -1)" = "1" ]; }

# decode_blobs <infile> <outfile> - recursively base64-decodes blobs so payloads read in clear
decode_blobs(){
  local in="$1" out="$2"
  [ -s "$in" ] || return 0
  if command -v python3 >/dev/null 2>&1; then
    python3 - "$in" <<'PY' > "$out" 2>>"$ERR"
import base64, re, sys
data = open(sys.argv[1], 'rb').read()
seen = set()
def walk(buf, depth):
    if depth > 4:
        return
    for m in re.finditer(rb'[A-Za-z0-9+/]{32,}={0,2}', buf):
        s = m.group()
        s += b'=' * (-len(s) % 4)
        try:
            d = base64.b64decode(s, validate=True)
        except Exception:
            continue
        if len(d) < 16:
            continue
        printable = sum(32 <= b < 127 or b in (9, 10, 13) for b in d) / len(d)
        if printable < 0.9 or d in seen:
            continue
        seen.add(d)
        print('--- depth %d offset %d (%d bytes)' % (depth, m.start(), len(d)))
        print(d.decode('latin1'))
        walk(d, depth + 1)
walk(data, 0)
PY
  else
    grep -aoE '[A-Za-z0-9+/]{40,}={0,2}' "$in" | while read -r b; do
      printf '%s\n' "$b" | base64 -d 2>/dev/null | strings -n 8
    done > "$out"
  fi
  [ -s "$out" ]
}

# ================================================================== inventory
say "inventory"
docker ps -a --no-trunc > "$INV/docker_ps.txt" 2>>"$ERR"
docker images --digests --no-trunc > "$INV/docker_images.txt" 2>>"$ERR"
docker volume ls > "$INV/docker_volumes.txt" 2>>"$ERR"
docker network ls > "$INV/docker_networks.txt" 2>>"$ERR"
# container environments carry DBPASS, REDISPASS and API keys: keep the names, mask the values
docker ps -aq | xargs -r docker inspect 2>>"$ERR" \
  | sed -E 's/"([A-Za-z0-9_]*(PASS|KEY|SECRET|TOKEN|ROOT|WEBHOOK)[A-Za-z0-9_]*)=([^"\\]|\\.)*"/"\1=<redacted>"/g' > "$INV/docker_inspect_all.json"
docker ps -aq | xargs -r docker inspect -f '{{.Name}}|{{.State.StartedAt}}|{{.RestartCount}}|{{.Created}}' 2>>"$ERR" \
  | tr -d / > "$INV/container_starts.txt"

# A container that starts at the same minute on several days is being restarted on a schedule,
# which re-runs its hooks as root. dockerd keeps only a
# bounded in-memory event buffer, so a short history is not proof of absence.
timeout 60 docker events --since "$((EVENT_LOOKBACK_DAYS*24))h" --until "$(date +%s)" \
  --filter type=container --filter event=start --format '{{.Time}}|{{.Actor.Attributes.name}}' 2>>"$ERR" \
  | while IFS='|' read -r t n; do printf '%s|%s\n' "$(date -d "@$t" '+%F|%H:%M')" "$n"; done > "$INV/container_start_events.txt"
awk -F'|' '{k=$3"|"$2; if(!(k SUBSEP $1 in seen)){seen[k SUBSEP $1]=1; days[k]++}} END{for(k in days) if(days[k]>=3) print days[k]"|"k}' \
  "$INV/container_start_events.txt" 2>/dev/null | sort -t'|' -k1,1rn > "$INV/container_scheduled_restarts.txt"
while IFS='|' read -r nd cn hm; do
  [ -n "$cn" ] && finding MEDIUM medium scheduler-persistence T1053 "$cn started at $hm on $nd separate days - scheduled restart" \
    "$INV/container_start_events.txt" "find what restarts it (host cron/systemd timer, ofelia, watchdog); every start re-runs /hooks as root"
done < "$INV/container_scheduled_restarts.txt"
# root reading a checkout owned by another user: without safe.directory git refuses and reports nothing
# Running git as root inside a checkout an intruder may control: repository config can name programs git runs
# (fsmonitor, clean/smudge filters, textconv, external diff). Such a config is a finding and git is not run.
# GIT_OPTIONAL_LOCKS=0 stops git status from rewriting .git/index, so the checkout stays untouched.
GIT_OK=0
if [ -n "$MC" ] && [ -d "$MC/.git" ] && command -v git >/dev/null 2>&1; then
  GIT_EXEC_KEYS=$(grep -aniE '^\s*(fsmonitor|hookspath|sshcommand|pager|editor|askpass|textconv|command|clean|smudge|process|external|helper|cmd)\s*=|^\s*\[(filter|alias|diff|merge|credential) ' "$MC/.git/config" 2>/dev/null)
  if [ -n "$GIT_EXEC_KEYS" ]; then
    cp -p "$MC/.git/config" "$INV/git_config.txt" 2>/dev/null
    finding HIGH medium supply-chain T1546 "mailcow checkout's .git/config names programs for git to run - git checks skipped" "$INV/git_config.txt" \
      "$(printf '%s' "$GIT_EXEC_KEYS" | head -3 | tr '\n' ';' | cut -c1-250)"
  else
    GIT_OK=1
  fi
fi
mgit(){
  [ "$GIT_OK" -eq 1 ] || return 1
  GIT_OPTIONAL_LOCKS=0 GIT_CONFIG_NOSYSTEM=1 GIT_CONFIG_GLOBAL=/dev/null GIT_TERMINAL_PROMPT=0 \
    git --no-pager -c safe.directory="$MC" -c core.fsmonitor=false -c core.hooksPath=/dev/null -C "$MC" "$@"
}
# stock_file PATH -> true when git tracks PATH and it is unchanged from the checked-out release
stock_file(){
  local rel="${1#"$MC"/}"
  mgit ls-files --error-unmatch -- "$rel" >/dev/null 2>&1 && mgit diff --quiet --no-ext-diff --no-textconv -- "$rel" 2>/dev/null
}
if [ "$GIT_OK" -eq 1 ]; then
  { echo "== describe"; mgit describe --tags 2>&1
    echo "== log"; mgit log -15 --format='%H %ci %an %s' 2>&1
    echo "== status"; mgit status --porcelain 2>&1
    echo "== diff --stat"; mgit diff --stat 2>&1; } > "$INV/git_state.txt"
  # generate_config.sh rewrites the snake-oil certificate and postfix appends its overrides to main.cf
  DIRTY=$(mgit status --porcelain 2>/dev/null | grep -vE '^\?\? (data/|mailcow\.conf|\.env)|^ M data/assets/ssl-example/|^ M data/conf/postfix/main\.cf$' | head -30)
  [ -n "$DIRTY" ] && finding HIGH medium supply-chain T1565.001 \
    "Tracked mailcow files differ from the git checkout" "$INV/git_state.txt" "$(printf '%s' "$DIRTY" | head -5 | tr '\n' ';')"
fi

# The installed release against mailcow's published advisories. An old release is exposure, never proof of a
# compromise, so nothing here is CRITICAL.
R_MCVER=$( [ -n "$MC" ] && [ -d "$MC/.git" ] && mgit describe --tags --always 2>/dev/null; true)
MC_RELEASE=$(mc_release "$R_MCVER")
if [ -z "$MC_RELEASE" ]; then
  mcv=$(grep -aoE "MAILCOW_GIT_VERSION=\"[^\"]+\"" "$MC/data/web/inc/app_info.inc.php" 2>/dev/null | tail -1 | cut -d'"' -f2)
  MC_RELEASE=$(mc_release "$mcv"); [ -n "$R_MCVER" ] || R_MCVER="$mcv"
fi
if [ -n "$MC_RELEASE" ]; then
  adv="$INV/mailcow_advisories.txt"
  { echo "installed release: $MC_RELEASE (${R_MCVER})"
    echo "advisories known to this kit up to $MC_ADVISORIES_DATE and fixed after that release"
    echo "fixed in|severity|advisory|summary"; mc_affected "$MC_RELEASE"; } > "$adv"
  adv_n=$(mc_affected "$MC_RELEASE" | wc -l)
  adv_crit=$(mc_affected "$MC_RELEASE" | awk -F'|' '$2=="critical"' | wc -l)
  adv_high=$(mc_affected "$MC_RELEASE" | awk -F'|' '$2=="high"' | wc -l)
  adv_worst=$(mc_affected "$MC_RELEASE" | awk -F'|' '$2=="critical" || $2=="high" {printf "%s %s (fixed in %s); ", $3, $4, $1}')
  adv_fix=$(mc_advisories | cut -d'|' -f1 | LC_ALL=C sort | tail -1)
  if [ "$adv_n" -gt 0 ]; then
    sev=LOW; [ "$adv_high" -gt 0 ] && sev=MEDIUM; [ "$adv_crit" -gt 0 ] && sev=HIGH
    finding "$sev" high exposure T1190 "mailcow $MC_RELEASE is affected by $adv_n published advisories ($adv_crit critical, $adv_high high)" "$adv" \
      "update to $adv_fix or later. This says the server could be attacked, not that it was: ${adv_worst:-see the evidence file}"
  else
    finding INFO high exposure - "mailcow $MC_RELEASE has the fix for every advisory known to this kit" "$adv" "advisory list of $MC_ADVISORIES_DATE; check for newer ones"
  fi
fi

# Containers that are not part of the mailcow project but restart automatically = rogue workload
while IFS='|' read -r name img pol proj; do
  [ -n "$name" ] || continue
  [ "$proj" = "$PROJ" ] && continue
  case "$pol" in always|unless-stopped|on-failure*)
    finding HIGH medium container-persistence T1543 \
      "Non-mailcow container with an automatic restart policy: $name" "$INV/docker_ps.txt" "image=$img restart=$pol project=${proj:-none}";;
  esac
done < <(docker ps -a --format '{{.Names}}|{{.Image}}|{{.Label "com.docker.compose.project"}}' 2>/dev/null \
        | while IFS='|' read -r n i p; do
            printf '%s|%s|%s|%s\n' "$n" "$i" "$(docker inspect -f '{{.HostConfig.RestartPolicy.Name}}' "$n" 2>/dev/null)" "$p"
          done)

# Dangerous container configuration: privileged, docker.sock, host namespaces, injected entrypoints
for id in $(docker ps -aq 2>/dev/null); do
  docker inspect "$id" --format '{{.Name}}|{{.HostConfig.Privileged}}|{{.HostConfig.PidMode}}|{{.HostConfig.NetworkMode}}|{{range .Mounts}}{{.Source}}>{{.Destination}} {{end}}|{{json .Config.Entrypoint}}|{{json .Config.Cmd}}' 2>/dev/null
done > "$INV/container_config.txt"
declare -A SVC_OF=()
for svc in "${!SVC[@]}"; do SVC_OF["${SVC[$svc]}"]="$svc"; done
while IFS='|' read -r nm priv pidm netm mounts ep cmd; do
  nm="${nm#/}"; svc="${SVC_OF[$nm]:-}"
  # mailcow by design: netfilter-mailcow is privileged on the host network, dockerapi and ofelia hold docker.sock
  if [ "$priv" = "true" ]; then
    if [ "$svc" = netfilter-mailcow ]; then finding INFO high container-escape - "Privileged container (stock mailcow design): $nm" "$INV/container_config.txt" ""
    else finding HIGH high container-escape T1611 "Privileged container: $nm" "$INV/container_config.txt" "network=$netm"; fi
  fi
  [ "$pidm" = "host" ] && finding HIGH high container-escape T1611 "Container shares the host PID namespace: $nm" "$INV/container_config.txt" ""
  case "$mounts" in *docker.sock*)
    case "$svc" in
      dockerapi-mailcow|ofelia-mailcow) finding INFO high container-escape - "docker.sock mounted into $nm (stock mailcow design)" "$INV/container_config.txt" "a compromise of this container is a compromise of the host";;
      *) finding CRITICAL high container-escape T1610 "docker.sock is mounted into $nm - container-to-host escalation path" "$INV/container_config.txt" "$mounts";;
    esac;;
  esac
  case "$ep$cmd" in *base64*|*curl*|*'/dev/tcp'*|*'exec -a'*)
    finding CRITICAL high container-persistence T1543 "Container entrypoint/cmd contains loader tradecraft: $nm" "$INV/container_config.txt" "$ep $cmd";; esac
done < "$INV/container_config.txt"

# LD_PRELOAD or interpreter injection in container environments
docker ps -aq | while read -r id; do
  n=$(docker inspect -f '{{.Name}}' "$id" 2>/dev/null | tr -d /)
  docker inspect -f '{{range .Config.Env}}{{println .}}{{end}}' "$id" 2>/dev/null \
    | grep -E '^(LD_PRELOAD|LD_LIBRARY_PATH|PYTHONSTARTUP|PYTHONPATH|BASH_ENV|PERL5OPT|PROMPT_COMMAND)=' \
    | sed "s|^|$n |"
done > "$INV/container_env_injection.txt" 2>>"$ERR"
if [ -s "$INV/container_env_injection.txt" ]; then
  finding HIGH medium container-persistence T1574.006 \
    "Interpreter/loader injection variables set on containers ($(wc -l < "$INV/container_env_injection.txt"))" \
    "$INV/container_env_injection.txt" "$(head -3 "$INV/container_env_injection.txt" | tr '\n' ';')"
fi

# Image provenance: a mailcow service running an image other than the one its compose file declares was
# swapped by hand (docker run, a retag or an edited override), which survives `docker compose pull`.
if [ -n "$MC" ] && [ -f "$MC/docker-compose.yml" ]; then
  compose_images < "$MC/docker-compose.yml" > "$INV/compose_images.tsv"
  [ -f "$MC/docker-compose.override.yml" ] && compose_images < "$MC/docker-compose.override.yml" >> "$INV/compose_images.tsv"
  printf 'service\tcontainer\trunning_image\tdeclared\n' > "$INV/image_provenance.tsv"
  for svc in "${!SVC[@]}"; do
    decl=$(awk -F'\t' -v s="$svc" '$1==s{printf "%s ", $2}' "$INV/compose_images.tsv")
    [ -n "$decl" ] || continue
    img=$(docker inspect -f '{{.Config.Image}}' "${SVC[$svc]}" 2>/dev/null)
    printf '%s\t%s\t%s\t%s\n' "$svc" "${SVC[$svc]}" "$img" "$decl" >> "$INV/image_provenance.tsv"
    case " $decl" in *" $img "*|*'${'*) continue;; esac
    finding HIGH medium supply-chain T1525 "$svc runs image $img; the compose files declare $decl" "$INV/image_provenance.tsv" \
      "the container was created from an image mailcow does not ship - compare its layers with the official image before trusting it"
  done
fi

# ================================================================== mailcow.conf posture
# Settings an intruder changes to keep access across restarts. Secret values are never collected.
if [ -n "$MC" ] && [ -f "$MC/mailcow.conf" ]; then
  MCCONF="$INV/mailcow.conf.redacted"
  redact_conf < "$MC/mailcow.conf" > "$MCCONF"
  v=$(conf_get DOVECOT_MASTER_USER)
  [ -n "$v" ] && finding HIGH medium credential-persistence T1098 "mailcow.conf sets a static Dovecot master user ($v@mailcow.local)" "$MCCONF" \
    "it logs in to every mailbox as user*master and survives restarts; mailcow leaves it empty to generate a random one at every start - confirm who set it"
  for k in API_KEY API_KEY_READ_ONLY; do
    [ -n "$(conf_get "$k")" ] || continue
    af=$(conf_get API_ALLOW_FROM); pub=""
    for n in $(printf '%s' "$af" | tr ',' ' '); do is_public_addr "$n" && pub="$pub $n"; done
    sev=MEDIUM; [ -n "$pub" ] && sev=HIGH
    finding "$sev" medium api-persistence T1098 "mailcow.conf defines $k - the key is re-created in the database at every start" "$MCCONF" \
      "API_ALLOW_FROM=${af:-unset}${pub:+ (public:$pub)}; deleting the key in the UI does not remove it"
  done
  for k in SQL_PORT REDIS_PORT; do
    v=$(conf_get "$k"); [ -n "$v" ] || continue
    case "$v" in 127.*|'[::1]'*|::1*) ;;
      *) finding HIGH medium exposure T1133 "mailcow.conf publishes $k on every interface ($v)" "$MCCONF" \
           "mailcow binds it to 127.0.0.1 by default; reachable from outside it exposes the database or Redis to password guessing and abuse";;
    esac
  done
  [ "$(conf_get ALLOW_ADMIN_EMAIL_LOGIN)" = "y" ] && finding MEDIUM low credential-access T1078 \
    "ALLOW_ADMIN_EMAIL_LOGIN=y - administrators can open any mailbox in SOGo without its password" "$MCCONF" "off by default; confirm it is a documented decision"
  [ "$(conf_get ACL_ANYONE)" = "allow" ] && finding LOW low mailflow-persistence T1098.002 \
    "ACL_ANYONE=allow - users can share folders with every authenticated user" "$MCCONF" "off by default"
  [ "$(conf_get USE_WATCHDOG)" = "n" ] && finding LOW low defense-evasion T1562.001 \
    "USE_WATCHDOG=n - mailcow's health and abuse alerts are switched off" "$MCCONF" "on by default"
fi

# ================================================================== database
say "database persistence"
if mq 'SELECT 1;' >/dev/null 2>&1; then

  # --- 1. imapsync schema: a column altered away from what this mailcow version declares survives rebuilds
  mq "SHOW CREATE TABLE imapsync;" > "$DBD/imapsync_schema.txt" 2>>"$ERR"
  col(){ [ "$(mqn "SELECT COUNT(*) FROM information_schema.COLUMNS WHERE TABLE_SCHEMA='$DBNAME' AND TABLE_NAME='$1' AND COLUMN_NAME='$2';" | tail -1)" = "1" ]; }
  CP_TYPE=$(mqn "SELECT UPPER(COLUMN_TYPE) FROM information_schema.COLUMNS WHERE TABLE_SCHEMA='$DBNAME' AND TABLE_NAME='imapsync' AND COLUMN_NAME='custom_params';" | tail -1)
  CP_DECL=""
  [ -n "$MC" ] && CP_DECL=$(grep -oE '"custom_params"[[:space:]]*=>[[:space:]]*"[^"]+"' "$MC/data/web/inc/init_db.inc.php" 2>/dev/null \
    | tail -1 | sed -E 's/.*=>[[:space:]]*"//; s/"$//' | awk '{print toupper($1)}')
  if [ -n "$CP_TYPE" ]; then
    if [ -n "$CP_DECL" ] && [ "$CP_TYPE" != "$CP_DECL" ]; then
      sev=HIGH; case "$CP_DECL:$CP_TYPE" in VARCHAR*:VARCHAR*|VARCHAR*:*TEXT) sev=CRITICAL;; esac
      finding "$sev" high db-schema T1565.001 \
        "imapsync.custom_params is $CP_TYPE; this mailcow version declares $CP_DECL" "$DBD/imapsync_schema.txt" \
        "someone ran ALTER TABLE on it - room for larger custom_params payloads (mailcow re-applies its schema on php-fpm start)"
    elif [ -z "$CP_DECL" ] && printf '%s' "$CP_TYPE" | gq -E '^VARCHAR\(([0-9]{4,}|[6-9][0-9]{2})\)'; then
      finding HIGH medium db-schema T1565.001 "imapsync.custom_params is $CP_TYPE - wider than any shipped VARCHAR default" \
        "$DBD/imapsync_schema.txt" "checkout not available to confirm the declared type; compare with data/web/inc/init_db.inc.php"
    else
      finding INFO high db-schema - "imapsync.custom_params type ($CP_TYPE) matches the shipped schema" "$DBD/imapsync_schema.txt" "declared=${CP_DECL:-unknown}"
    fi
  fi

  # --- 2. sync jobs. mailcow >= 2026-11 stores custom_params as a JSON list of allow-listed options and keeps
  # whatever its migration dropped in custom_params_legacy; older versions store a raw imapsync argument string.
  # Either way, an option that runs a command (pipemess, regexmess, regextrans2, ...) is code execution as the runner.
  mq "SELECT * FROM imapsync\G" | redact_vertical > "$DBD/imapsync_rows.txt" 2>>"$ERR"
  CP_COLS="custom_params"; col imapsync custom_params_legacy && CP_COLS="custom_params custom_params_legacy"
  for cpc in $CP_COLS; do
    mq "SELECT id,user2,active,mins_interval,last_run,LENGTH($cpc) AS len, $cpc
        FROM imapsync WHERE $cpc IS NOT NULL AND $cpc NOT IN ('','[]')\G" > "$DBD/imapsync_$cpc.txt" 2>>"$ERR"
    SUS=$(mqn "SELECT CONCAT_WS('|',id,user2,active,mins_interval,LENGTH($cpc),REPLACE(REPLACE($cpc,'\n',' '),'|','%7C'))
               FROM imapsync WHERE LOWER($cpc) REGEXP '$IMAPSYNC_RCE_OPTS|skipmess|[\`;&]|[$][(]|[$][{]|ifs|base64|/dev/tcp|/bin/(ba)?sh';" 2>>"$ERR")
    [ -n "$SUS" ] || continue
    printf '%s\n' "$SUS" > "$DBD/imapsync_${cpc}_suspect.txt"
    decode_blobs "$DBD/imapsync_${cpc}_suspect.txt" "$DBD/imapsync_${cpc}_decoded.txt" \
      && finding CRITICAL high db-persistence T1059.004 \
           "Decoded payload recovered from imapsync.$cpc" "$DBD/imapsync_${cpc}_decoded.txt" \
           "$(head -4 "$DBD/imapsync_${cpc}_decoded.txt" | tr '\n' ' ' | cut -c1-400)"
    while IFS='|' read -r id user2 active mins len cp; do
      [ -n "$id" ] || continue
      if printf '%s' "$cp" | gq -iE "(^|[^a-z0-9])-*($IMAPSYNC_RCE_OPTS)([^a-z0-9]|$)|[\`]|[$][({]|base64|/dev/tcp"; then
        what="executes code through $cpc"; [ "$cpc" = custom_params_legacy ] && what="carried command-running options before the 2026-11 migration dropped them"
        finding CRITICAL high db-persistence T1053 "Sync job $id (mailbox ${user2:-?}) $what" "$DBD/imapsync_$cpc.txt" \
          "active=$active interval=${mins}m len=$len params=$(printf '%s' "$cp" | cut -c1-300)"
      else
        finding MEDIUM low db-persistence T1053 "Sync job $id has unusual $cpc - review" "$DBD/imapsync_$cpc.txt" \
          "active=$active params=$(printf '%s' "$cp" | cut -c1-200)"
      fi
    done <<< "$SUS"
  done
  # regextrans2 has its own column and imapsync evaluates it as Perl
  if col imapsync regextrans2; then
    mqn "SELECT CONCAT_WS('|',id,user2,active,REPLACE(regextrans2,'|','%7C')) FROM imapsync WHERE regextrans2 IS NOT NULL AND regextrans2<>'';" 2>/dev/null \
      | while IFS='|' read -r id user2 active rx; do
          [ -n "$id" ] || continue
          if printf '%s' "$rx" | gq -E '[`;]|system|exec|qx|open\(|\$\{|\$\(|/e[a-z]*$'; then
            finding CRITICAL high db-persistence T1059.006 "Sync job $id regextrans2 contains Perl code execution" "$DBD/imapsync_rows.txt" "mailbox=$user2 active=$active regextrans2=$(printf '%s' "$rx" | cut -c1-250)"
          else
            finding LOW low db-persistence T1053 "Sync job $id sets regextrans2 (evaluated as Perl by imapsync)" "$DBD/imapsync_rows.txt" "mailbox=$user2 regextrans2=$(printf '%s' "$rx" | cut -c1-200)"
          fi
        done
  fi
  # a sync job pointing at an external host is mail exfiltration by design; the host moved to imapsync_source in 2026-11
  if col imapsync host1; then
    SJ_HOSTS="SELECT CONCAT_WS('|',id,user2,host1,port1,user1,active,mins_interval) FROM imapsync;"
  elif tbl imapsync_source; then
    mq "SELECT * FROM imapsync_source\G" | redact_vertical > "$DBD/imapsync_sources.txt" 2>>"$ERR"
    SJ_HOSTS="SELECT CONCAT_WS('|',i.id,i.user2,s.host1,s.port1,i.user1,i.active,i.mins_interval) FROM imapsync i LEFT JOIN imapsync_source s ON s.id=i.source_id;"
    mqn "SELECT CONCAT_WS('|',id,name,COALESCE(oauth_token_endpoint,''),COALESCE(oauth_authorize_endpoint,''),COALESCE(oauth_userinfo_endpoint,'')) FROM imapsync_source
         WHERE CONCAT(COALESCE(oauth_token_endpoint,''),COALESCE(oauth_authorize_endpoint,''),COALESCE(oauth_userinfo_endpoint,'')) REGEXP '^http://|://(127\\.|10\\.|192\\.168\\.|172\\.(1[6-9]|2[0-9]|3[01])\\.|169\\.254\\.|localhost|[^/]*-mailcow)';" 2>/dev/null \
      | while IFS='|' read -r id nm t a u; do
          [ -n "$id" ] && finding HIGH medium db-persistence T1090 "Sync source '$nm' sends OAuth requests to an internal or plain-HTTP endpoint" "$DBD/imapsync_sources.txt" "token=$t authorize=$a userinfo=$u - server-side request forgery from php-fpm"
        done
  else
    SJ_HOSTS=""
  fi
  [ -n "$SJ_HOSTS" ] && mqn "$SJ_HOSTS" 2>/dev/null \
    | while IFS='|' read -r id user2 host1 port1 user1 active mins; do
        case "$host1" in
          localhost|127.0.0.1|::1|"") continue;;
          10.*|192.168.*|172.1[6-9].*|172.2[0-9].*|172.3[01].*) continue;;
        esac
        finding MEDIUM low db-persistence T1048 \
          "Sync job $id pulls mail for ${user2:-?} from external host $host1:$port1" "$DBD/imapsync_rows.txt" \
          "remote_user=$user1 active=$active interval=${mins}m - confirm with the mailbox owner"
      done
  # an active dry-run job on a short interval moves no mail; only its side effects matter
  mqn "SELECT CONCAT_WS('|',id,user2,mins_interval) FROM imapsync WHERE dry=1 AND active=1 AND mins_interval<=5;" 2>/dev/null \
    | while IFS='|' read -r id user2 mins; do
        [ -n "$id" ] && finding HIGH medium db-persistence T1053 \
          "Active dry-run sync job $id runs every ${mins}m - no mail moves, only the side effect" \
          "$DBD/imapsync_rows.txt" "mailbox=$user2"
      done

  # create-run-delete: the counter keeps every id ever issued, the table only the survivors
  SJ_AI=$(mqn "SELECT AUTO_INCREMENT FROM information_schema.TABLES WHERE TABLE_SCHEMA='$DBNAME' AND TABLE_NAME='imapsync';" | tail -1)
  SJ_ROWS=$(mqn "SELECT COUNT(*) FROM imapsync;" | tail -1)
  if [ -n "$SJ_AI" ] && [ "$SJ_AI" != "NULL" ] && [ -n "$SJ_ROWS" ]; then
    SJ_GONE=$(( SJ_AI - 1 - SJ_ROWS ))
    printf 'auto_increment=%s rows=%s deleted_ids=%s\n' "$SJ_AI" "$SJ_ROWS" "$SJ_GONE" > "$DBD/imapsync_churn.txt"
    [ "$SJ_GONE" -ge "$SYNCJOB_CHURN_MIN" ] && finding MEDIUM low db-persistence T1070 \
      "$SJ_GONE sync job(s) were created and later deleted (AUTO_INCREMENT $SJ_AI, $SJ_ROWS row(s) left)" "$DBD/imapsync_churn.txt" \
      "custom_params code execution often creates a job, lets the runner execute it and deletes it; a mailbox migration also creates many - check the UI audit log for who created them"
  fi

  # --- 3. domain-wide footers: before 2026-11 rspamd ran them through a template engine on every outgoing message, so a
  # domain admin could store code there (CVE-2026-125757). The row outlives the update, which makes it evidence.
  if tbl domain_wide_footer; then
    mq "SELECT * FROM domain_wide_footer\G" > "$DBD/domain_footers.txt" 2>>"$ERR"
    FOOTERS=$(for c in html plain; do
      mqn "SELECT CONCAT(domain,'|','$c','|',REPLACE(REPLACE($c,'\r',' '),'\n',' ')) FROM domain_wide_footer WHERE $c LIKE '%{\\%%' OR $c LIKE '%{=%';"
    done)
    while IFS='|' read -r dom part body; do
      [ -n "$dom" ] || continue
      tags=$(printf '%s' "$body" | footer_tags); [ -n "$tags" ] || continue
      if printf '%s\n' "$tags" | footer_runs_code; then
        finding CRITICAL high db-persistence T1059 "Domain-wide footer of $dom carries template code that can run commands ($part)" "$DBD/domain_footers.txt" \
          "$(printf '%s\n' "$tags" | head -5 | tr '\n' ' ' | cut -c1-300) - before mailcow 2026-11 this ran in the shared rspamd container on every outgoing message (CVE-2026-125757); later releases no longer run it. Ask who set it: a footer has no ordinary use for this"
      else
        finding LOW low db-persistence T1059 "Domain-wide footer of $dom uses template logic beyond mailcow's placeholders ($part)" "$DBD/domain_footers.txt" \
          "$(printf '%s\n' "$tags" | head -5 | tr '\n' ' ' | cut -c1-300) - usually conditional signature text; mailcow 2026-11 and later no longer evaluate it"
      fi
    done <<< "$FOOTERS"
  fi

  # --- 4. triggers, events, routines and views: mailcow ships none of the first three
  # mailcow's init_db creates one trigger (sogo_update_password) and three daily clean-up events;
  # they are kept apart by name AND body so a hijacked stock object is still reported.
  STOCK_TRG="TRIGGER_NAME='sogo_update_password' AND ACTION_STATEMENT REGEXP '^BEGIN[[:space:]]*UPDATE mailbox SET password = NEW.c_password WHERE NEW.c_uid = username;[[:space:]]*END$'"
  STOCK_BAD='(INSERT|UPDATE|CREATE|ALTER|GRANT|DROP|OUTFILE|DUMPFILE|LOAD_FILE|sys_exec|EXECUTE|PREPARE|admin|imapsync)'
  STOCK_EVT="EVENT_DEFINITION NOT REGEXP '$STOCK_BAD' AND (
             (EVENT_NAME='clean_spamalias' AND EVENT_DEFINITION REGEXP 'DELETE FROM spamalias')
          OR (EVENT_NAME='clean_oauth2'    AND EVENT_DEFINITION REGEXP 'DELETE FROM oauth_')
          OR (EVENT_NAME='clean_sasl_log'  AND EVENT_DEFINITION REGEXP 'DELETE .*sasl_log'))"
  mq "SELECT TRIGGER_NAME, EVENT_OBJECT_TABLE, ACTION_TIMING, EVENT_MANIPULATION, DEFINER, CREATED, ACTION_STATEMENT
      FROM information_schema.TRIGGERS WHERE TRIGGER_SCHEMA NOT IN ('sys','mysql','information_schema','performance_schema')
      AND NOT ($STOCK_TRG)\G" > "$DBD/triggers.txt" 2>>"$ERR"
  mq "SELECT EVENT_SCHEMA, EVENT_NAME, DEFINER, STATUS, EXECUTE_AT, INTERVAL_VALUE, INTERVAL_FIELD, CREATED, LAST_EXECUTED, EVENT_DEFINITION
      FROM information_schema.EVENTS WHERE NOT ($STOCK_EVT)\G" > "$DBD/events.txt" 2>>"$ERR"
  mq "SELECT 'TRIGGER' kind, TRIGGER_NAME name, DEFINER, CREATED FROM information_schema.TRIGGERS WHERE $STOCK_TRG
      UNION ALL SELECT 'EVENT', EVENT_NAME, DEFINER, CREATED FROM information_schema.EVENTS WHERE $STOCK_EVT;" > "$DBD/stock_db_objects.txt" 2>>"$ERR"
  mq "SELECT ROUTINE_SCHEMA, ROUTINE_NAME, ROUTINE_TYPE, DEFINER, CREATED, LAST_ALTERED, ROUTINE_DEFINITION
      FROM information_schema.ROUTINES WHERE ROUTINE_SCHEMA NOT IN ('sys','mysql')\G" > "$DBD/routines.txt" 2>>"$ERR"
  mq "SELECT TABLE_SCHEMA, TABLE_NAME, DEFINER, SECURITY_TYPE, VIEW_DEFINITION
      FROM information_schema.VIEWS WHERE TABLE_SCHEMA NOT IN ('sys','mysql')\G" > "$DBD/views.txt" 2>>"$ERR"
  for pair in "triggers:Database trigger:T1546:CRITICAL" "events:Scheduled database event:T1053.003:CRITICAL" "routines:Stored routine:T1546:HIGH"; do
    f="${pair%%:*}"; rest="${pair#*:}"; label="${rest%%:*}"; rest="${rest#*:}"; mi="${rest%%:*}"; sev="${rest##*:}"
    n=$(grep -acE '^\*+ [0-9]+\. row' "$DBD/$f.txt" 2>/dev/null)
    if [ "${n:-0}" -gt 0 ]; then
      finding "$sev" high db-persistence "$mi" "$label objects present ($n) beyond mailcow's stock set" "$DBD/$f.txt" \
        "$(grep -aE 'NAME|DEFINER|CREATED' "$DBD/$f.txt" | head -6 | tr '\n' ';')"
    fi
  done
  # a trigger on the UI log table can turn a failed login into code execution - no login needed
  mqn "SELECT CONCAT_WS('|',TRIGGER_NAME,EVENT_MANIPULATION,DEFINER,CREATED) FROM information_schema.TRIGGERS
       WHERE TRIGGER_SCHEMA='$DBNAME' AND (EVENT_OBJECT_TABLE='logs'
             OR ACTION_STATEMENT REGEXP 'imapsync|pipemess|INTO[[:space:]]+\`?admin');" 2>/dev/null \
    | while IFS='|' read -r tn ev def cre; do
        [ -n "$tn" ] && finding CRITICAL high db-persistence T1546 \
          "Trigger '$tn' ($ev) writes sync jobs or admins, or fires on the UI log - unauthenticated command channel" "$DBD/triggers.txt" \
          "definer=$def created=$cre; a trigger like this can turn a crafted failed-login username into an imapsync --pipemess job"
      done
  # event scheduler switched on is itself a signal
  ES=$(mqn "SHOW VARIABLES LIKE 'event_scheduler';" | awk '{print $2}')
  # mailcow's own clean-up events need the scheduler, so it only matters next to a non-stock event
  [ "$ES" = "ON" ] && grep -aqE '^\*+ [0-9]+\. row' "$DBD/events.txt" 2>/dev/null \
    && finding MEDIUM medium db-persistence T1053.003 "MariaDB event scheduler is ON and runs non-stock events" "$DBD/events.txt" ""
  # mailcow's own views run as the mailcow user; a view defined by anyone else, or one mailcow does not ship, is a lead
  mqn "SELECT CONCAT_WS('|',TABLE_NAME,DEFINER,SECURITY_TYPE) FROM information_schema.VIEWS WHERE TABLE_SCHEMA='$DBNAME'
       AND (DEFINER NOT LIKE '$DBUSER@%' OR TABLE_NAME NOT IN ('grouped_mail_aliases','grouped_sender_acl','grouped_sender_acl_external',
            'grouped_domain_alias_address','sieve_before','sieve_after','sogo_view','_sogo_static_view'));" 2>/dev/null \
    | while IFS='|' read -r vn vd vs; do
        [ -n "$vn" ] && finding MEDIUM low db-persistence T1546 "View '$vn' is not a stock mailcow view or has an unexpected definer" "$DBD/views.txt" "definer=$vd security=$vs"
      done

  # --- 5. database accounts
  mq "SELECT User, Host, plugin, password_expired, is_role FROM mysql.user\G" > "$DBD/mysql_users.txt" 2>>"$ERR"
  mq "SELECT CONCAT(User,'@',Host) u, Super_priv, File_priv, Process_priv, Grant_priv FROM mysql.user\G" >> "$DBD/mysql_users.txt" 2>>"$ERR"
  mqn "SELECT CONCAT(User,'@',Host) FROM mysql.user;" | while read -r u; do
    case "$u" in
      root@%) finding LOW low db-account T1078 "MariaDB root accepts connections from any host" "$DBD/mysql_users.txt" "stock for the MariaDB image; only reachable through the published SQL_PORT (127.0.0.1 by default) and the container network";;
    esac
  done
  KNOWN_USERS='^(root|mailcow|mysql\.(sys|session|infoschema)|mariadb\.sys|healthcheck|sogo)$'
  mqn "SELECT DISTINCT User FROM mysql.user;" | grep -avE "$KNOWN_USERS" | while read -r u; do
    [ -n "$u" ] && finding HIGH medium db-account T1136 "Unexpected MariaDB account: $u" "$DBD/mysql_users.txt" "not a stock mailcow account"
  done

  # --- 6. credential and admin persistence
  for t in admin domain_admins api app_passwd oauth2_clients; do
    tbl "$t" && mq "SELECT * FROM \`$t\`\G" | redact_vertical > "$DBD/tbl_$t.txt" 2>>"$ERR"
  done
  if tbl admin; then
    # the first admin row is the one the installer creates
    FIRST_ADMIN=$(mqn "SELECT MIN(created) FROM admin;" | tail -1)
    mqn "SELECT CONCAT_WS('|',username,superadmin,active,created,modified) FROM admin;" | while IFS='|' read -r u sa act cre mod; do
      [ -n "$u" ] || continue
      if [ "$(printf '%s' "$cre" | cut -c1-10)" \> "$SINCE" ]; then
        if [ "$cre" = "$FIRST_ADMIN" ]; then
          finding LOW low admin-persistence T1136.001 "Admin account '$u' created on $cre - the installation's first admin" "$DBD/tbl_admin.txt" "superadmin=$sa active=$act - the install falls inside the hunt window"
        else
          finding HIGH medium admin-persistence T1136.001 "Admin account '$u' created on $cre (after $SINCE)" "$DBD/tbl_admin.txt" "superadmin=$sa active=$act"
        fi
      fi
    done
  fi
  # mailcow stores hashed passwords in the SOGo view; a {PLAIN} value there is not written by the stock code
  if tbl _sogo_static_view; then
    n=$(mqn "SELECT COUNT(*) FROM _sogo_static_view WHERE c_password LIKE '{PLAIN}%';" | tail -1)
    if [ "${n:-0}" -gt 0 ]; then
      mqn "SELECT c_uid FROM _sogo_static_view WHERE c_password LIKE '{PLAIN}%';" > "$DBD/sogo_plain_passwords.txt"
      finding CRITICAL high credential-access T1550 \
        "$n SOGo account(s) carry a {PLAIN} password" "$DBD/sogo_plain_passwords.txt" \
        "$(head -5 "$DBD/sogo_plain_passwords.txt" | tr '\n' ' ') - password values are not collected"
    fi
  fi
  if tbl api; then
    mqn "SELECT CONCAT_WS('|',api_key,allow_from,active,created,skip_ip_check,access) FROM api;" | while IFS='|' read -r k af act cre skip acc; do
      [ -n "$k" ] || continue
      masked="${k:0:6}...${k: -4}"
      [ "$skip" = "1" ] && finding HIGH high api-persistence T1098 "API key $masked has IP checking disabled (access=$acc)" "$DBD/tbl_api.txt" "created=$cre allow_from=$af"
      [ "$(printf '%s' "$cre" | cut -c1-10)" \> "$SINCE" ] && finding MEDIUM medium api-persistence T1098 "API key $masked created on $cre" "$DBD/tbl_api.txt" "allow_from=$af access=$acc active=$act"
    done
  fi
  if tbl app_passwd; then
    mqn "SELECT CONCAT_WS('|',id,mailbox,name,created,active) FROM app_passwd;" > "$DBD/app_passwd_list.txt"
    while IFS='|' read -r id mb nm cre act; do
      [ -n "$id" ] || continue
      [ "$(printf '%s' "$cre" | cut -c1-10)" \> "$SINCE" ] && finding MEDIUM low credential-persistence T1098.001 \
        "App password '$nm' for $mb created on $cre" "$DBD/tbl_app_passwd.txt" "active=$act - confirm with the mailbox owner"
    done < "$DBD/app_passwd_list.txt"
  fi
  if tbl oauth2_clients; then
    n=$(mqn "SELECT COUNT(*) FROM oauth2_clients;" | tail -1)
    [ "${n:-0}" -gt 0 ] && finding MEDIUM low api-persistence T1098 "$n OAuth2 client(s) registered" "$DBD/tbl_oauth2_clients.txt" "review redirect URIs"
  fi

  # --- 7. rights an intruder grants to come back: domain admins, second factors, sync-job rights
  tbl domain_admins && mqn "SELECT CONCAT_WS('|',username,domain,active,created) FROM domain_admins WHERE created >= '$SINCE';" 2>/dev/null \
    | while IFS='|' read -r u d act cre; do
        [ -n "$u" ] && finding HIGH medium admin-persistence T1098 "Domain administrator '$u' for $d created on $cre (after $SINCE)" "$DBD/tbl_domain_admins.txt" \
          "active=$act - a domain admin manages the domain's mailboxes, aliases and sync jobs and may log in as its users"
      done
  if tbl fido2; then
    mqn "SELECT CONCAT_WS('|',username,created,active) FROM fido2 WHERE created >= '$SINCE';" > "$DBD/fido2_recent.txt" 2>>"$ERR"
    while IFS='|' read -r u cre act; do
      [ -n "$u" ] && finding MEDIUM low credential-persistence T1556.006 "WebAuthn/FIDO2 key registered for $u on $cre" "$DBD/fido2_recent.txt" \
        "active=$act - an added authenticator outlives a password reset; confirm the owner enrolled it"
    done < "$DBD/fido2_recent.txt"
  fi
  if tbl user_acl; then
    mqn "SELECT username FROM user_acl WHERE syncjobs=1;" > "$DBD/user_acl_syncjobs.txt" 2>>"$ERR"
    [ -s "$DBD/user_acl_syncjobs.txt" ] && finding LOW low db-persistence T1098 \
      "$(wc -l < "$DBD/user_acl_syncjobs.txt") mailbox user(s) may create their own sync jobs (off by default)" "$DBD/user_acl_syncjobs.txt" \
      "sync-job options are a code-execution surface; $(head -3 "$DBD/user_acl_syncjobs.txt" | tr '\n' ' ')"
  fi

  # --- 8. external identity provider: whoever controls it can sign in as any mailbox that uses it
  if tbl identity_provider; then
    mqn "SELECT CONCAT_WS('|',\`key\`,IF(\`key\` REGEXP 'secret|pass|token', '<redacted>', REPLACE(REPLACE(\`value\`,'|','%7C'),'\n',' ')),COALESCE(modified,created))
         FROM identity_provider WHERE \`value\`<>'';" > "$DBD/identity_provider.txt" 2>>"$ERR"
    idp_urls=$(awk -F'|' '$2 ~ /^https?:\/\//{printf "%s=%s ", $1, $2}' "$DBD/identity_provider.txt")
    if [ -n "$idp_urls" ]; then
      idp_weak=$(awk -F'|' '$2 ~ /^http:\/\// || ($1 ~ /ignore_ssl/ && $2 == "1"){printf "%s=%s ", $1, $2}' "$DBD/identity_provider.txt")
      idp_new=$(awk -F'|' -v s="$SINCE" 'substr($3,1,10) >= s {printf "%s ", $1}' "$DBD/identity_provider.txt")
      if [ -n "$idp_weak" ]; then
        finding HIGH medium credential-access T1556.007 "Identity provider is reached over plain HTTP or without certificate checks" "$DBD/identity_provider.txt" \
          "$idp_weak- a network attacker can answer for it and sign in as any mailbox that uses it"
      elif [ -n "$idp_new" ]; then
        finding MEDIUM low credential-access T1556.007 "Identity provider settings changed since $SINCE ($idp_new)" "$DBD/identity_provider.txt" \
          "$idp_urls- confirm the endpoints belong to your identity provider"
      else
        finding INFO high credential-access - "External identity provider configured" "$DBD/identity_provider.txt" "$idp_urls"
      fi
    fi
  fi

  # --- 9. MariaDB code execution: UDFs loaded from shared libraries, query logs written into a served path
  mq "SELECT * FROM mysql.func\G" > "$DBD/mysql_udf.txt" 2>>"$ERR"
  n=$(mqn "SELECT COUNT(*) FROM mysql.func;" | tail -1)
  [ "${n:-0}" -gt 0 ] && finding CRITICAL high db-persistence T1505.001 "$n user-defined function(s) loaded into MariaDB from shared libraries" "$DBD/mysql_udf.txt" \
    "$(mqn "SELECT CONCAT(name,' from ',dl) FROM mysql.func;" | head -3 | tr '\n' ';') - mailcow loads none; sys_exec-style UDFs run OS commands as mysql"
  mqn "SELECT CONCAT_WS('|',@@general_log,@@general_log_file,@@slow_query_log,@@slow_query_log_file,@@datadir);" > "$DBD/mysql_query_logs.txt" 2>>"$ERR"
  IFS='|' read -r gl glf sl slf dd < "$DBD/mysql_query_logs.txt"
  for pair in "$gl|$glf" "$sl|$slf"; do
    on="${pair%%|*}"; lf="${pair#*|}"
    case "$on" in 1|ON) ;; *) continue;; esac
    case "$lf" in /*) case "$lf" in "${dd%/}"/*) continue;; esac;; *) continue;; esac
    finding HIGH high db-persistence T1505.003 "MariaDB writes a query log outside its data directory: $lf" "$DBD/mysql_query_logs.txt" \
      "a log in a served or executed path turns one crafted query into a webshell or script"
  done
fi

# ================================================================== silent mail-copying persistence
say "mail-flow persistence (aliases, maps, transports, sieve, SOGo profiles)"
if mq 'SELECT 1;' >/dev/null 2>&1; then
  mqn "SELECT domain FROM domain;" 2>/dev/null | sort -u > "$PERS/local_domains.txt"
  mqn "SELECT alias_domain FROM alias_domain;" 2>/dev/null | sort -u >> "$PERS/local_domains.txt"
  sort -u -o "$PERS/local_domains.txt" "$PERS/local_domains.txt"

  is_external(){ # 0 = recipient domain is not served by this mailcow
    local addr="$1" dom
    dom="${addr##*@}"; dom=$(printf '%s' "$dom" | tr 'A-Z' 'a-z' | tr -d ' ')
    [ -n "$dom" ] || return 1
    grep -qxiF "$dom" "$PERS/local_domains.txt" && return 1
    return 0
  }

  # --- aliases whose destination leaves the organisation
  tbl alias && mq "SELECT * FROM alias\G" | redact_vertical > "$PERS/alias_all.txt" 2>>"$ERR"
  tbl alias && mqn "SELECT CONCAT_WS('|',id,address,goto,active,created,modified) FROM alias;" 2>/dev/null \
    | while IFS='|' read -r id addr goto act cre mod; do
        [ -n "$goto" ] || continue
        ext=""
        IFS=','; for g in $goto; do is_external "$g" && ext="$ext $g"; done; unset IFS
        [ -n "$ext" ] || continue
        sev=MEDIUM; conf=low
        [ "$(printf '%s' "$cre" | cut -c1-10)" \> "$SINCE" ] && { sev=HIGH; conf=medium; }
        finding "$sev" "$conf" mailflow-persistence T1114.003 \
          "Alias $addr forwards outside the organisation:$ext" "$PERS/alias_all.txt" \
          "created=$cre modified=$mod active=$act - legitimate forwards exist; confirm each with the owner"
      done

  # --- bcc_maps and recipient_maps: continuous silent copying, invisible to the user
  for t in bcc_maps recipient_maps; do
    tbl "$t" || continue
    mq "SELECT * FROM \`$t\`\G" | redact_vertical > "$PERS/tbl_$t.txt" 2>>"$ERR"
    n=$(mqn "SELECT COUNT(*) FROM \`$t\`;" | tail -1)
    [ "${n:-0}" -gt 0 ] || continue
    if [ "$t" = bcc_maps ]; then
      mqn "SELECT CONCAT_WS('|',id,local_dest,bcc_dest,type,active,created) FROM bcc_maps;" | while IFS='|' read -r id ld bd ty act cre; do
        [ -n "$id" ] || continue
        sev=HIGH; conf=medium
        is_external "$bd" || { sev=MEDIUM; conf=low; }
        finding "$sev" "$conf" mailflow-persistence T1114.003 \
          "BCC map: every $ty message for $ld is copied to $bd" "$PERS/tbl_bcc_maps.txt" "active=$act created=$cre"
      done
    else
      mqn "SELECT CONCAT_WS('|',id,old_dest,new_dest,active,created) FROM recipient_maps;" | while IFS='|' read -r id od nd act cre; do
        [ -n "$id" ] || continue
        finding HIGH medium mailflow-persistence T1114.003 \
          "Recipient map rewrites $od to $nd" "$PERS/tbl_recipient_maps.txt" "active=$act created=$cre"
      done
    fi
  done

  # --- transports, relayhosts and TLS policy: a rewritten next hop sends mail through the attacker
  for t in transports relayhosts tls_policy_override; do
    tbl "$t" || continue
    mq "SELECT * FROM \`$t\`\G" | redact_vertical > "$PERS/tbl_$t.txt" 2>>"$ERR"
    n=$(mqn "SELECT COUNT(*) FROM \`$t\`;" | tail -1)
    [ "${n:-0}" -gt 0 ] && finding MEDIUM low mailflow-persistence T1071.003 \
      "$n row(s) in $t - every one redirects or downgrades mail delivery" "$PERS/tbl_$t.txt" "review each next hop against the documented configuration"
  done
  # a transport whose nexthop embeds a shell pipe is code execution in postfix
  tbl transports && mqn "SELECT CONCAT_WS('|',id,destination,nexthop) FROM transports;" 2>/dev/null \
    | grep -aE '[|`;$]|pipe:|/bin/|exec' \
    | while IFS='|' read -r id dst nh; do
        finding CRITICAL high mailflow-persistence T1059.004 "Transport $id has an executable next hop" "$PERS/tbl_transports.txt" "destination=$dst nexthop=$nh"
      done

  # --- sieve rules in the database
  if tbl sieve_filters; then
    mq "SELECT * FROM sieve_filters\G" | redact_vertical > "$PERS/sieve_filters.txt" 2>>"$ERR"
    mqn "SELECT CONCAT_WS('|',id,username,filter_type,script_name,REPLACE(REPLACE(script_data,'\n','~'),'\t',' ')) FROM sieve_filters;" 2>/dev/null \
      | while IFS='|' read -r id user ftype sname sdata; do
          [ -n "$id" ] || continue
          case "$sdata" in
            *'vnd.dovecot.execute'*|*'vnd.dovecot.filter'*|*'vnd.dovecot.pipe'*)
              finding CRITICAL high sieve-persistence T1546 "Sieve script '$sname' ($user) calls a Dovecot execute/pipe extension" "$PERS/sieve_filters.txt" "$(printf '%s' "$sdata" | cut -c1-300)";;
          esac
          tgt=$(printf '%s' "$sdata" | tr '~' '\n' | sieve_redirects | sort -u | head -5)
          if [ -n "$tgt" ]; then
            extl=""; intl=""
            for a in $tgt; do if is_external "$a"; then extl="$extl $a"; else intl="$intl $a"; fi; done
            if [ -n "$extl" ]; then
              finding HIGH medium sieve-persistence T1114.003 "Sieve script '$sname' ($user) redirects mail off-site:$extl" "$PERS/sieve_filters.txt" "type=$ftype id=$id"
            else
              finding LOW low sieve-persistence T1114.003 "Sieve script '$sname' ($user) redirects internally:$intl" "$PERS/sieve_filters.txt" "type=$ftype id=$id"
            fi
          fi
          # mailcow keeps per-mailbox filters here; prefilter/postfilter only orders them around the user's own script
          [ "$ftype" = "prefilter" ] || [ "$ftype" = "postfilter" ] && \
            finding LOW low sieve-persistence T1546 "Mailbox sieve $ftype '$sname' set for $user" "$PERS/sieve_filters.txt" "id=$id - runs on every message to $user; confirm the user or an administrator set it"
        done
  fi

  # --- SOGo profile forwarding and vacation: stored as JSON, invisible in the mailcow UI
  if tbl sogo_user_profile; then
    mq "SELECT c_uid, c_defaults, c_settings FROM sogo_user_profile\G" > "$PERS/sogo_user_profile.txt" 2>>"$ERR"
    mqn "SELECT CONCAT_WS('|',c_uid,REPLACE(REPLACE(COALESCE(c_defaults,''),'\n',' '),'\t',' ')) FROM sogo_user_profile;" 2>/dev/null \
      | while IFS='|' read -r uid defs; do
          [ -n "$uid" ] || continue
          case "$defs" in
            *Forward*|*forward*)
              tgt=$(printf '%s' "$defs" | grep -aoE '"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+"' | tr -d '"' | sort -u)
              extl=""; for a in $tgt; do is_external "$a" && extl="$extl $a"; done
              if [ -n "$extl" ]; then
                finding HIGH medium mailflow-persistence T1114.003 "SOGo profile of $uid forwards to external address(es):$extl" "$PERS/sogo_user_profile.txt" "$(printf '%s' "$defs" | grep -ao 'Forward[^,]*' | head -2 | tr '\n' ' ')"
              else
                finding LOW low mailflow-persistence T1114.003 "SOGo profile of $uid has forwarding configured (internal)" "$PERS/sogo_user_profile.txt" ""
              fi;;
          esac
        done
  fi

  # --- mailbox inventory and recent creations
  tbl mailbox && mq "SELECT username, active, created, modified, quota, attributes FROM mailbox\G" > "$PERS/mailbox_all.txt" 2>>"$ERR"
  tbl mailbox && mqn "SELECT CONCAT_WS('|',username,created,active) FROM mailbox WHERE created >= '$SINCE';" 2>/dev/null \
    | while IFS='|' read -r u cre act; do
        [ -n "$u" ] && finding LOW low account-persistence T1136.001 "Mailbox $u created on $cre" "$PERS/mailbox_all.txt" "active=$act - baseline against HR/onboarding records"
      done
  # spamalias / temporary aliases are rarely used and easy to hide a forward in
  tbl spamalias && { n=$(mqn "SELECT COUNT(*) FROM spamalias;" | tail -1); [ "${n:-0}" -gt 0 ] && \
    finding LOW low mailflow-persistence T1114.003 "$n temporary (spam) aliases exist" "$PERS/tbl_spamalias.txt" ""; \
    mq "SELECT * FROM spamalias\G" | redact_vertical > "$PERS/tbl_spamalias.txt" 2>>"$ERR"; }

  # --- password recovery addresses: the reset link goes wherever this points
  tbl mailbox && mqn "SELECT CONCAT_WS('|',username,JSON_UNQUOTE(JSON_EXTRACT(attributes,'\$.recovery_email')),modified)
       FROM mailbox WHERE JSON_UNQUOTE(JSON_EXTRACT(attributes,'\$.recovery_email')) LIKE '%@%';" 2>/dev/null > "$PERS/recovery_emails.txt"
  while IFS='|' read -r u r mod; do
    [ -n "$u" ] || continue
    for a in $(printf '%s' "$r" | tr ',;' '  '); do
      is_external "$a" && finding MEDIUM low account-persistence T1098 "Password-recovery address of $u is outside the organisation: $a" "$PERS/recovery_emails.txt" \
        "mailbox modified=$mod - whoever reads $a can reset the password; private addresses are common, confirm with the owner"
    done
  done < "$PERS/recovery_emails.txt"

  # --- Pushover: sender and subject of every new message go to the Pushover account behind the key
  if tbl pushover; then
    mq "SELECT username, title, text, senders, senders_regex, attributes, active FROM pushover\G" > "$PERS/pushover.txt" 2>>"$ERR"
    mqn "SELECT CONCAT_WS('|',username,COALESCE(senders,''),COALESCE(senders_regex,'')) FROM pushover WHERE active=1 AND \`key\`<>'';" 2>/dev/null \
      | while IFS='|' read -r u snd rx; do
          [ -n "$u" ] && finding MEDIUM low mailflow-persistence T1020 "Pushover notifications active for $u - sender and subject of new mail leave the server" "$PERS/pushover.txt" \
            "senders=${snd:-any} regex=${rx:-none}; keys are not collected - confirm the Pushover account is the owner's"
        done
  fi

  # --- forwarding hosts: mail from these addresses skips spam and phishing filtering
  if tbl forwarding_hosts; then
    mq "SELECT * FROM forwarding_hosts\G" > "$PERS/tbl_forwarding_hosts.txt" 2>>"$ERR"
    mqn "SELECT CONCAT_WS('|',host,source,filter_spam) FROM forwarding_hosts;" 2>/dev/null | while IFS='|' read -r h src fs; do
      [ -n "$h" ] || continue
      [ "$fs" = "1" ] && continue
      finding MEDIUM low defense-evasion T1562.001 "Mail from forwarding host $h bypasses the spam filter" "$PERS/tbl_forwarding_hosts.txt" \
        "source=$src - meant for trusted forwarders; a host an intruder controls delivers phishing unfiltered"
    done
  fi

  # --- sender ACLs: who may send as whom
  if tbl sender_acl; then
    mq "SELECT * FROM sender_acl\G" > "$PERS/tbl_sender_acl.txt" 2>>"$ERR"
    mqn "SELECT CONCAT_WS('|',logged_in_as,send_as,external) FROM sender_acl;" 2>/dev/null | while IFS='|' read -r who as ext; do
      [ -n "$who" ] || continue
      case "$as" in
        '*') finding HIGH medium mailflow-persistence T1656 "$who may send as any address (sender ACL '*')" "$PERS/tbl_sender_acl.txt" \
               "lets one account impersonate every user and domain; meant for gateways and shared service accounts";;
        *) is_external "$as" && finding MEDIUM low mailflow-persistence T1656 "$who may send as $as, outside the organisation" "$PERS/tbl_sender_acl.txt" \
               "external=$ext - confirm the account owns that address";;
      esac
    done
  fi

  # --- domain-wide filter allow-lists that accept every sender
  if tbl filterconf; then
    mq "SELECT object, \`option\`, value, created FROM filterconf ORDER BY object\G" > "$PERS/filterconf.txt" 2>>"$ERR"
    mqn "SELECT CONCAT_WS('|',object,value,created) FROM filterconf WHERE \`option\`='whitelist_from' AND value IN ('*','*@*','*@*.*','@*','*.*');" 2>/dev/null \
      | while IFS='|' read -r obj val cre; do
          [ -n "$obj" ] && finding HIGH medium defense-evasion T1562.001 "Spam filter allow-list for $obj accepts every sender ($val)" "$PERS/filterconf.txt" \
            "created=$cre - every message to $obj skips spam and phishing scoring"
        done
  fi

  # --- authentication history correlated with the supplied addresses
  if tbl sasl_log; then
    mq "SELECT * FROM sasl_log ORDER BY datetime DESC LIMIT 5000\G" | redact_vertical > "$DBD/sasl_log_recent.txt" 2>>"$ERR"
    for ip in ${IOC_IPS[@]+"${IOC_IPS[@]}"}; do
      hitc=$(mqn "SELECT COUNT(*) FROM sasl_log WHERE real_rip LIKE '%$ip%';" | tail -1)
      [ "${hitc:-0}" -gt 0 ] && finding CRITICAL high authentication T1078 \
        "$hitc authentication events from indicator address $ip" "$DBD/sasl_log_recent.txt" \
        "$(mqn "SELECT CONCAT_WS(' ',username,service,datetime) FROM sasl_log WHERE real_rip LIKE '%$ip%' ORDER BY datetime DESC LIMIT 3;" | tr '\n' ';')"
    done
    for acct in ${ACCOUNTS[@]+"${ACCOUNTS[@]}"}; do
      mq "SELECT * FROM sasl_log WHERE username='$acct' ORDER BY datetime\G" | redact_vertical > "$DBD/sasl_log_$(safe "$acct").txt" 2>>"$ERR"
      n=$(mqn "SELECT COUNT(DISTINCT real_rip) FROM sasl_log WHERE username='$acct';" | tail -1)
      [ "${n:-0}" -gt 0 ] && finding INFO high authentication T1078 \
        "Account of interest $acct authenticated from ${n} distinct address(es)" "$DBD/sasl_log_$(safe "$acct").txt" ""
    done
    # one account, many source networks: credential sharing or theft
    mqn "SELECT CONCAT_WS('|',username,COUNT(DISTINCT SUBSTRING_INDEX(real_rip,'.',2))) FROM sasl_log
         WHERE real_rip NOT LIKE '10.%' AND real_rip NOT LIKE '192.168.%' AND real_rip NOT LIKE '172.1%'
         GROUP BY username HAVING COUNT(DISTINCT SUBSTRING_INDEX(real_rip,'.',2)) > 8;" 2>/dev/null \
      | while IFS='|' read -r u n; do
          [ -n "$u" ] && finding MEDIUM low authentication T1078 \
            "$u authenticated from $n distinct external /16 networks" "$DBD/sasl_log_recent.txt" "roaming users produce this too - compare with the user's travel"
        done
  fi
fi

# ================================================================== processes
say "process masquerade hunt (host + every container)"
# Only processes in the walker's own mount namespace: on the host that keeps container processes out of the
# HOST scope (each container is walked from inside, where paths resolve correctly).
read -r -d '' WALK <<'EOS'
ns1=$(readlink /proc/1/ns/mnt 2>/dev/null)
for p in /proc/[0-9]*; do
  pid=${p#/proc/}
  [ -r "$p/cmdline" ] || continue
  [ -z "$ns1" ] || [ "$(readlink "$p/ns/mnt" 2>/dev/null)" = "$ns1" ] || continue
  cmd=$(tr '\0' ' ' < "$p/cmdline" 2>/dev/null)
  [ -n "$cmd" ] || continue
  a0=$(tr '\0' '\n' < "$p/cmdline" 2>/dev/null | head -1)
  exe=$(readlink "$p/exe" 2>/dev/null)
  ppid=$(awk '/^PPid:/{print $2}' "$p/status" 2>/dev/null)
  uid=$(awk '/^Uid:/{print $2}' "$p/status" 2>/dev/null)
  st=$(awk '/^State:/{print $2}' "$p/status" 2>/dev/null)
  ex=0
  [ -e "$a0" ] && ex=1
  case "$a0" in */*) ;; *) command -v "$a0" >/dev/null 2>&1 && ex=1 ;; esac
  printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\n' "$pid" "${ppid:--}" "${uid:--}" "${st:--}" "$ex" "${exe:--}" "$cmd"
done
EOS

PSALL="$PROC/processes_all.tsv"
printf 'scope\tpid\tppid\tuid\tstate\targv0_exists\texe\tcmdline\n' > "$PSALL"
sh -c "$WALK" 2>>"$ERR" | sed 's/^/HOST\t/' >> "$PSALL"
for svc in "${!SVC[@]}"; do
  c="${SVC[$svc]}"
  [ "$(docker inspect -f '{{.State.Running}}' "$c" 2>/dev/null)" = "true" ] || continue
  timeout 120 docker exec "$c" sh -c "$WALK" 2>>"$ERR" | sed "s/^/$svc\t/" >> "$PSALL"
done
ps -eo pid,ppid,uid,user,lstart,stat,args --sort pid > "$PROC/ps_host.txt" 2>>"$ERR"

# The detection: a process whose argv[0] claims to be a service, where argv[0] is not a real
# path and the binary behind it is an interpreter. That is exactly `exec -a <name> python`.
awk -F'\t' '
function base(p,  n,a){ n=split(p,a,"/"); return a[n] }
function norm(b){ sub(/^-/,"",b); sub(/:$/,"",b); sub(/[0-9.]+$/,"",b); return b }
NR==1 { next }
{
  scope=$1; pid=$2; uid=$4; a0e=$6; exe=$7; cmd=$8
  a0=cmd; sub(/ .*/,"",a0)
  eb=base(exe); ab=base(a0)
  interp = (eb ~ /^(python[0-9.]*|perl|ruby|php[0-9.]*|bash|dash|zsh|ksh|sh|nc|ncat|netcat|socat|openssl|curl|wget|telnet)$/)
  # rule 1 - daemon-style argv[0] with the wrong binary behind it
  # exe "-" means /proc/PID/exe was unreadable (container LSM); unverifiable, not a masquerade
  if (exe == "-") next
  if (a0 ~ /^dovecot\// && exe !~ /^\/usr\/lib(exec)?\/dovecot\// && eb != "dovecot")
      print "CRITICAL\tmasquerade-dovecot\t" $0
  else if (a0 ~ /^postfix\// && exe !~ /^\/usr\/lib(exec)?\/postfix\//)
      print "CRITICAL\tmasquerade-postfix\t" $0
  else if (a0 ~ /^(sogod|sogo-)/ && eb !~ /^sogod?$/)
      print "CRITICAL\tmasquerade-sogo\t" $0
  # rule 2 - argv[0] resolves to nothing on disk and the real binary is an interpreter
  else if (a0e == "0" && interp && norm(ab) != norm(eb))
      print "CRITICAL\tmasquerade-exec-a\t" $0
  # rule 3 - the binary itself was deleted or lives in a writable scratch path
  else if (exe ~ /\(deleted\)$/)
      print "HIGH\tdeleted-binary\t" $0
  else if (exe ~ /^\/(tmp|var\/tmp|dev\/shm|run|var\/run|var\/vmail|var\/lib\/sogo|var\/spool)\//)
      print "CRITICAL\tbinary-in-data-path\t" $0
}' "$PSALL" > "$PROC/masquerade_hits.tsv"

while IFS=$'\t' read -r sev rule scope pid ppid uid state a0e exe cmd; do
  [ -n "$sev" ] || continue
  case "$rule" in
    masquerade-*)  finding "$sev" high process-masquerade T1036.004 "$scope: pid $pid runs as '$(printf '%s' "$cmd" | cut -d' ' -f1)' but executes $exe" "$PROC/masquerade_hits.tsv" "uid=$uid ppid=$ppid cmd=$(printf '%s' "$cmd" | cut -c1-250)";;
    deleted-binary) finding "$sev" medium process-anomaly T1070.004 "$scope: pid $pid runs a deleted binary" "$PROC/masquerade_hits.tsv" "exe=$exe cmd=$(printf '%s' "$cmd" | cut -c1-250)";;
    binary-in-data-path) finding "$sev" high process-anomaly T1036 "$scope: pid $pid executes from a writable data path" "$PROC/masquerade_hits.tsv" "exe=$exe cmd=$(printf '%s' "$cmd" | cut -c1-250)";;
  esac
done < "$PROC/masquerade_hits.tsv"

# Rule 4 - argv[0] is the absolute path of a real program, yet the kernel runs an interpreter.
# A script started through its shebang always shows the interpreter as argv[0], so this is
# `exec -a /usr/sbin/<daemon> python`.
awk -F'\t' 'NR>1 && $6=="1" {
  a0=$8; sub(/ .*/,"",a0); n=split($7,e,"/"); eb=e[n]; m=split(a0,x,"/")
  if (a0 ~ /^\// && eb ~ /^(python[0-9.]*|platform-python[0-9.]*|perl[0-9.]*|ruby[0-9.]*|php[0-9.]*|node)$/ \
      && x[m] !~ /^(python|platform-python|perl|ruby|php|node)/) print
}' "$PSALL" > "$PROC/argv0_real_path.tsv"
while IFS=$'\t' read -r scope pid ppid uid st a0e exe cmd; do
  a0="${cmd%% *}"
  if [ "${#ALLOW_ARGV0[@]}" -gt 0 ] && printf '%s\n' "${ALLOW_ARGV0[@]}" | gq -xF "$a0=$exe"; then
    finding INFO high process-masquerade - "$scope: pid $pid $a0 over $exe - allow-listed" "$PROC/argv0_real_path.tsv" "cmd=$(printf '%s' "$cmd" | cut -c1-150)"
    continue
  fi
  if [ "$scope" = "HOST" ]; then head -c2 "$a0" 2>/dev/null
  else timeout 20 docker exec "${SVC[$scope]:-none}" head -c2 "$a0" 2>/dev/null; fi | gq -a '^#!' && continue
  finding CRITICAL high process-masquerade T1036.004 "$scope: pid $pid claims to be $a0 but executes $exe" "$PROC/argv0_real_path.tsv" \
    "argv[0] names a compiled program while an interpreter runs - exec -a with a real path; uid=$uid ppid=$ppid cmd=$(printf '%s' "$cmd" | cut -c1-200)"
done < "$PROC/argv0_real_path.tsv"

# --- host executables no package owns
INIT_MNT=$(readlink /proc/1/ns/mnt 2>/dev/null)
for p in /proc/[0-9]*; do
  [ "$(readlink "$p/ns/mnt" 2>/dev/null)" = "$INIT_MNT" ] || continue
  e=$(readlink "$p/exe" 2>/dev/null) || continue
  printf '%s\t%s\n' "${p#/proc/}" "${e% (deleted)}"
done > "$PROC/host_ns_exes.tsv"
PKGLIST="$PROC/pkg_owned_files.txt"
# packages may record /bin, /sbin or /lib paths that usrmerge serves from /usr
# rpm can be installed as a tool on Debian; it is the package manager only where it owns itself
PKGMGR=none
if command -v rpm >/dev/null 2>&1 && rpm -q rpm >/dev/null 2>&1; then PKGMGR=rpm
elif command -v dpkg >/dev/null 2>&1 && [ -d /var/lib/dpkg/info ]; then PKGMGR=dpkg; fi
{ case "$PKGMGR" in
    rpm) rpm -qa --qf '[%{FILENAMES}\n]' 2>>"$ERR";;
    dpkg) cat /var/lib/dpkg/info/*.list 2>/dev/null;;
  esac; } \
  | sed -E 'p; s#^/(bin|sbin|lib|lib64)/#/usr/\1/#' | LC_ALL=C sort -u > "$PKGLIST"
# pkg_digest_bad FILE -> prints the package manager's verify line when FILE no longer matches its package digest
pkg_digest_bad(){
  local f="$1" pkg
  if [ "$PKGMGR" = rpm ]; then
    rpm -Vf "$f" 2>/dev/null | awk -v f="$f" '$NF==f && substr($1,3,1)=="5"' | grep .
  elif [ "$PKGMGR" = dpkg ]; then
    pkg=$(dpkg -S "$f" 2>/dev/null | head -1 | cut -d: -f1) || return 1
    [ -n "$pkg" ] && dpkg -V "$pkg" 2>/dev/null | awk -v f="$f" '$NF==f && substr($1,3,1)=="5"' | grep .
  else
    return 1
  fi
}
is_elf(){ [ "$(head -c4 "$1" 2>/dev/null | tr -d '\0')" = $'\x7fELF' ]; }
is_upx(){ head -c 8192 "$1" 2>/dev/null | gq -a 'UPX!' || tail -c 8192 "$1" 2>/dev/null | gq -a 'UPX!'; }
if [ -s "$PKGLIST" ]; then
  { find /usr/bin /usr/sbin /usr/local/bin /usr/local/sbin -xdev -maxdepth 1 -type f 2>/dev/null
    find /usr/libexec -xdev -maxdepth 3 -type f -perm -u+x 2>/dev/null
    cut -f2 "$PROC/host_ns_exes.tsv"; } | LC_ALL=C sort -u | LC_ALL=C comm -23 - "$PKGLIST" \
    | grep -avE '^/snap/' > "$PROC/unowned_candidates.txt"  # snap squashfs images are read-only and owned by snapd
  find /root /home /tmp /var/tmp /dev/shm /run -xdev -maxdepth 3 -type f -perm /111 -size -64M 2>/dev/null \
    | while read -r f; do is_elf "$f" && printf '%s\n' "$f"; done >> "$PROC/unowned_candidates.txt"
  printf 'path\tsha256\tsize\tmtime\tbirth\tupx\trunning_pids\n' > "$PROC/unowned_binaries.tsv"
  sort -u "$PROC/unowned_candidates.txt" | while read -r f; do
    [ -f "$f" ] || continue
    running=$(awk -F'\t' -v f="$f" '$2==f{printf "%s ",$1}' "$PROC/host_ns_exes.tsv")
    is_elf "$f" || [ -n "$running" ] || continue
    upx=no; is_upx "$f" && upx=yes
    printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\n' "$f" "$(sha256sum "$f" 2>/dev/null | cut -d' ' -f1)" \
      "$(stat -c %s "$f")" "$(stat -c %y "$f")" "$(stat -c %w "$f")" "$upx" "${running:--}"
  done >> "$PROC/unowned_binaries.tsv"
  awk -F'\t' 'NR>1' "$PROC/unowned_binaries.tsv" | while IFS=$'\t' read -r f h sz mt bt upx run; do
    det="sha256=$h size=$sz mtime=$mt birth=$bt running=$run"
    if [ "$upx" = "yes" ]; then
      finding CRITICAL high host-implant T1027.002 "UPX-packed executable no package owns: $f" "$PROC/unowned_binaries.tsv" "$det"
    else
      case "$f" in
        /opt/*) sev=MEDIUM;;
        /usr/local/*) sev=MEDIUM; [ "$run" != "-" ] && sev=HIGH;;
        *) sev=HIGH;;
      esac
      finding "$sev" medium host-implant T1036.005 "Executable no package owns: $f$([ "$run" != "-" ] && echo " (running)")" "$PROC/unowned_binaries.tsv" "$det - confirm it was installed by an administrator"
    fi
    for ioc in ${IOC_HASHES[@]+"${IOC_HASHES[@]}"}; do
      [ "$h" = "$ioc" ] && finding CRITICAL high host-implant T1105 "File matching IOC hash: $f" "$PROC/unowned_binaries.tsv" "$ioc"
    done
  done
else
  finding INFO low tooling - "No rpm or dpkg database - unowned-binary sweep skipped" "$ERR" ""
fi
declare -A IOC_SEEN=()
for f in ${IOC_HOST_PATHS[@]+"${IOC_HOST_PATHS[@]}"}; do
  [ -e "$f" ] || continue
  [ -n "${IOC_SEEN[$(readlink -f "$f")]:-}" ] && continue; IOC_SEEN[$(readlink -f "$f")]=1
  # a supplied path may collide with a real package file: skip package-owned files whose digest still verifies
  if grep -qxF "$(readlink -f "$f")" "$PKGLIST" 2>/dev/null && ! pkg_digest_bad "$(readlink -f "$f")" >/dev/null; then continue; fi
  finding CRITICAL high host-implant T1105 "Indicator path present: $f" "$PROC/unowned_binaries.tsv" \
    "$(stat -c '%A %U:%G %s bytes mtime=%y birth=%w' "$f" 2>/dev/null) sha256=$(sha256sum "$f" 2>/dev/null | cut -d' ' -f1)"
done

# --- scripts no package owns in system bin directories; $( ... & disown) hides a detached launch
# inside what reads like a variable assignment
if [ -s "$PKGLIST" ]; then
  BINDIRS=( /usr/bin /usr/sbin ); [ -L /bin ] || BINDIRS+=( /bin /sbin )
  find "${BINDIRS[@]}" -xdev -maxdepth 1 -type f 2>/dev/null | LC_ALL=C sort -u | LC_ALL=C comm -23 - "$PKGLIST" \
    | while read -r f; do is_elf "$f" || printf '%s\n' "$f"; done > "$PROC/unowned_scripts.txt"
  while read -r f; do
    [ -n "$f" ] || continue
    det="$(stat -c '%A %U:%G %s bytes mtime=%y birth=%w' "$f" 2>/dev/null) sha256=$(sha256sum "$f" 2>/dev/null | cut -d' ' -f1)"
    if grep -aqE '\$\([^)]*&[[:space:]]*disown|nohup|setsid' "$f" 2>/dev/null; then
      finding CRITICAL high host-implant T1059.004 "Script no package owns in a system bin directory launches detached processes: $f" "$PROC/unowned_scripts.txt" \
        "$det; $(grep -anE '\$\([^)]*&[[:space:]]*disown|nohup|setsid' "$f" | head -2 | tr '\n' ';' | cut -c1-200)"
    else
      finding MEDIUM low host-implant T1036.005 "Script no package owns in a system bin directory: $f" "$PROC/unowned_scripts.txt" "$det - confirm an administrator installed it"
    fi
  done < "$PROC/unowned_scripts.txt"
fi

# --- symlinks no package owns in system binary paths (e.g. an sftp-server link that lets a dropped SSH
# server offer SFTP)
if [ -s "$PKGLIST" ]; then
  find /usr/bin /usr/sbin /usr/libexec /usr/local/bin /usr/local/sbin -xdev -maxdepth 2 -type l 2>/dev/null | LC_ALL=C sort \
    | LC_ALL=C comm -23 - "$PKGLIST" | grep -avE '^/usr/(bin|sbin)/(docker|containerd|runc|ctr|cmk-)' > "$PROC/unowned_symlinks.txt"
  while read -r l; do
    [ -n "$l" ] || continue
    case "$(readlink "$l")" in /etc/alternatives/*) continue;; esac  # update-alternatives manages these
    sev=MEDIUM; case "$l" in */sftp-server) sev=HIGH;; esac
    finding "$sev" medium host-implant T1021.004 "Symlink no package owns: $l -> $(readlink "$l")" "$PROC/unowned_symlinks.txt" \
      "$(stat -c 'birth=%w change=%z' "$l" 2>/dev/null) - confirm an administrator created it"
  done < "$PROC/unowned_symlinks.txt"
fi

# --- back-dated files: an unowned executable in a system path whose mtime is far older than its inode birth.
# touch -r / touch -d set mtime but cannot set the inode birth time.
cat "$PROC/unowned_candidates.txt" "$PROC/unowned_scripts.txt" 2>/dev/null | sort -u | grep -aE '^/usr/(bin|sbin|libexec)/|^/(bin|sbin)/' | while read -r f; do
  [ -f "$f" ] || continue
  m=$(stat -c %Y "$f" 2>/dev/null); b=$(stat -c %W "$f" 2>/dev/null)
  [ -n "$b" ] && [ "$b" != "0" ] && [ "$b" != "-" ] && [ $((b - m)) -gt 2592000 ] && printf '%s\t%s\t%s\n' "$f" "$(stat -c %y "$f")" "$(stat -c %w "$f")"
done > "$PROC/backdated_unowned.tsv"
while IFS=$'\t' read -r f mt bt; do
  finding CRITICAL high defense-evasion T1070.006 "Unowned file back-dated in a system path: $f" "$PROC/backdated_unowned.tsv" \
    "mtime=$mt but born $bt - touch -r / touch -d time-stomp"
done < "$PROC/backdated_unowned.tsv"

# --- supplied forged modify times. Package files can carry the same build time, so package-owned files are skipped.
for fm in ${IOC_FORGED_MTIMES[@]+"${IOC_FORGED_MTIMES[@]}"}; do
  lo=$(date -d "$fm 1 second ago" '+%F %T' 2>/dev/null) || continue
  hi=$(date -d "$fm 1 second" '+%F %T' 2>/dev/null) || continue
  find /usr/bin /usr/sbin /usr/libexec /usr/local /root /etc /opt /tmp /var/tmp /dev/shm -xdev \
       -newermt "$lo" ! -newermt "$hi" -printf '%p\t%TY-%Tm-%Td %TT\n' 2>/dev/null \
    | awk -F'\t' -v fm="$fm" 'index($2, fm)==1' | while IFS=$'\t' read -r f mt; do
        [ -s "$PKGLIST" ] && grep -qxF "$f" "$PKGLIST" && continue
        printf '%s\t%s\t%s\n' "$f" "$mt" "$(stat -c %w "$f" 2>/dev/null)"
      done
done > "$PROC/forged_mtime_hits.tsv"
while IFS=$'\t' read -r f mt bt; do
  finding CRITICAL high defense-evasion T1070.006 "File carries a supplied forged modify time: $f" "$PROC/forged_mtime_hits.tsv" \
    "mtime=$mt birth=$bt"
done < "$PROC/forged_mtime_hits.tsv"

# --- supplied indicator strings inside files no package owns
cat "$PROC/unowned_candidates.txt" "$PROC/unowned_scripts.txt" 2>/dev/null | sort -u | while read -r f; do
  [ -f "$f" ] && [ "$(stat -c %s "$f" 2>/dev/null || echo 0)" -le 67108864 ] || continue
  for sig in ${IOC_STRINGS[@]+"${IOC_STRINGS[@]}"}; do
    grep -aqF -- "$sig" "$f" 2>/dev/null && printf '%s\t%s\t%s\n' "$f" "$sig" "$(sha256sum "$f" | cut -d' ' -f1)"
  done
done > "$PROC/binary_signatures.tsv"
cut -f1 "$PROC/binary_signatures.tsv" | sort -u | while read -r f; do
  sigs=$(awk -F'\t' -v f="$f" '$1==f{printf "%s | ",$2}' "$PROC/binary_signatures.tsv")
  finding CRITICAL high host-implant T1219 "File no package owns carries a supplied indicator string: $f" "$PROC/binary_signatures.tsv" "matched: $sigs"
done

# Package-owned binaries that hold a socket but no longer match their package digest
if [ -s "$PKGLIST" ] && command -v ss >/dev/null 2>&1; then
  ss -tupanH 2>/dev/null | grep -aoE 'pid=[0-9]+' | cut -d= -f2 | sort -u | while read -r pid; do
    awk -F'\t' -v p="$pid" '$1==p{print $2}' "$PROC/host_ns_exes.tsv"
  done | sort -u | while read -r e; do
    grep -qxF "$e" "$PKGLIST" || continue
    v=$(pkg_digest_bad "$e")
    [ -n "$v" ] && printf '%s\t%s\n' "$e" "$v"
  done > "$PROC/socket_owner_digest_mismatch.tsv"
  while IFS=$'\t' read -r e v; do
    finding CRITICAL high host-implant T1554 "Binary holding a network socket differs from its package: $e" "$PROC/socket_owner_digest_mismatch.tsv" "package verify: $v"
  done < "$PROC/socket_owner_digest_mismatch.tsv"
fi

# indicators and tradecraft anywhere in a command line
grep -avF -e "$(basename "$0")" -e "$OUT" -e "$RE1" "$PSALL" > "$PROC/processes_scan.tsv"
scan_file "process-cmdlines" "$PROC/processes_scan.tsv" process-ioc

# Stopped/traced processes: an implant frozen by a responder, or one being debugged
awk -F'\t' 'NR>1 && ($5=="T" || $5=="t") {print}' "$PSALL" > "$PROC/stopped_processes.tsv"
[ -s "$PROC/stopped_processes.tsv" ] && finding HIGH medium process-anomaly T1055 \
  "$(wc -l < "$PROC/stopped_processes.tsv") process(es) in stopped/traced state" "$PROC/stopped_processes.tsv" \
  "$(head -1 "$PROC/stopped_processes.tsv" | cut -c1-300)"

# Interpreters running inside mail containers at all - mailcow runs almost none by design
awk -F'\t' 'NR>1 && $1 ~ /^(dovecot|sogo|postfix|mysql|redis|nginx|php-fpm)-mailcow$/ && $7 ~ /(python[0-9.]*|perl|ruby)$/ {print $1"\t"$2"\t"$7"\t"$8}' "$PSALL" \
  | grep -avE 'imapsync|postfix-tlspol|/usr/local/bin/[a-z_]+\.p[ly]|sogo-tool|dovecot|/usr/bin/supervisord( |$)' > "$PROC/interpreters_in_containers.tsv"
if [ -s "$PROC/interpreters_in_containers.tsv" ]; then
  finding MEDIUM medium process-anomaly T1059.006 \
    "Interpreter processes in mail containers outside the known set ($(wc -l < "$PROC/interpreters_in_containers.tsv"))" \
    "$PROC/interpreters_in_containers.tsv" "$(head -2 "$PROC/interpreters_in_containers.tsv" | tr '\n' ';' | cut -c1-300)"
fi

# Resolve UIDs inside the container, never against the host passwd file (999 = sogo, not systemd-oom)
for c in "$C_SOGO" "$C_DOVECOT"; do
  [ -n "$c" ] || continue
  { echo "== $c"; docker exec "$c" sh -c 'cat /etc/passwd' 2>/dev/null; } >> "$PROC/container_passwd.txt"
done
cp /etc/passwd "$PROC/host_passwd.txt" 2>/dev/null

# ================================================================== network
say "egress and C2 hunt"
command -v ss >/dev/null 2>&1 && ss -tupanH > "$NET/ss_host.txt" 2>>"$ERR"
command -v conntrack >/dev/null 2>&1 && conntrack -L > "$NET/conntrack.txt" 2>>"$ERR"

NETTSV="$NET/container_sockets.tsv"
printf 'container\tstate\tlocal\tremote\tremote_port\tinode\n' > "$NETTSV"
for svc in "${!SVC[@]}"; do
  c="${SVC[$svc]}"
  [ "$(docker inspect -f '{{.State.Running}}' "$c" 2>/dev/null)" = "true" ] || continue
  # a host-network container (netfilter) sees the host's sockets; ss already covers those
  [ "$(docker inspect -f '{{.HostConfig.NetworkMode}}' "$c" 2>/dev/null)" = "host" ] && continue
  timeout 60 docker exec "$c" sh -c 'cat /proc/net/tcp /proc/net/tcp6 2>/dev/null' 2>>"$ERR" | proc_net_tcp "$svc" >> "$NETTSV"
done

# Outbound 465 from Dovecot, SOGo or the other non-relay containers has no legitimate use
awk -F'\t' 'NR>1 && $5==465 {print}' "$NETTSV" | while IFS=$'\t' read -r c st lo re rp ino; do
  case "$c" in
    postfix-mailcow) finding MEDIUM medium c2-egress T1571 "Outbound 465 from $c to $re ($st)" "$NETTSV" "submission egress from postfix - confirm it is a known relay";;
    *) finding CRITICAL high c2-egress T1571 "Outbound 465 from $c to $re ($st)" "$NETTSV" "port 465 out of this container has no legitimate use - a common covert channel from mail hosts";;
  esac
done
# Connections to the supplied addresses, wherever they appear
for ip in ${IOC_IPS[@]+"${IOC_IPS[@]}"}; do
  grep -aF "$ip" "$NETTSV" "$NET/ss_host.txt" "$NET/conntrack.txt" 2>/dev/null | head -20 > "$NET/c2_hit_$(safe "$ip").txt"
  [ -s "$NET/c2_hit_$(safe "$ip").txt" ] && finding CRITICAL high c2-egress T1071 \
    "Live connection state referencing indicator address $ip" "$NET/c2_hit_$(safe "$ip").txt" "$(head -1 "$NET/c2_hit_$(safe "$ip").txt")"
done
# Resolve the supplied domains now and hunt the current answers too
for d in ${IOC_DOMAINS[@]+"${IOC_DOMAINS[@]}"}; do
  ips=$(getent ahostsv4 "$d" 2>/dev/null | awk '{print $1}' | sort -u | tr '\n' ' ')
  printf '%s -> %s\n' "$d" "${ips:-NXDOMAIN}" >> "$NET/c2_resolution.txt"
  for ip in $ips; do
    grep -aFq "$ip" "$NETTSV" 2>/dev/null && finding CRITICAL high c2-egress T1071 \
      "Connection to $ip, a current A record of indicator domain $d" "$NETTSV" ""
  done
done
[ -s "$NET/c2_resolution.txt" ] && finding INFO high c2-egress - "Current DNS answers for the indicator domains recorded for perimeter blocking" "$NET/c2_resolution.txt" "$(tr '\n' ';' < "$NET/c2_resolution.txt")"

# Containers holding an established connection to a public address
awk -F'\t' 'NR>1 && $2=="ESTAB" {print}' "$NETTSV" | while IFS=$'\t' read -r c st lo re rp ino; do
  case "$re" in
    10.*|127.*|192.168.*|172.1[6-9].*|172.2[0-9].*|172.3[01].*|169.254.*|0.0.0.0|*:*) continue;;
  esac
  case "$c:$rp" in
    postfix-mailcow:25|postfix-mailcow:587|postfix-mailcow:465|acme-mailcow:443|acme-mailcow:80|unbound-mailcow:53|unbound-mailcow:853|clamd-mailcow:443|rspamd-mailcow:443|rspamd-mailcow:11333|watchdog-mailcow:443|dockerapi-mailcow:443|olefy-mailcow:443|sogo-mailcow:443) continue;;
  esac
  finding MEDIUM low c2-egress T1071 "$c holds an established connection to $re:$rp" "$NETTSV" "unexpected for this service - verify against the documented egress policy"
done

# Host listeners on non-mailcow ports
if [ -s "$NET/ss_host.txt" ]; then
  ss -tlpnH 2>/dev/null | awk '$4 !~ /^(127\.|\[::1\]|::1)/' > "$NET/listeners.txt"
  awk '{print $4}' "$NET/listeners.txt" | sed 's/.*://' | sort -un \
    | grep -avxE '22|25|80|110|143|443|465|587|993|995|3306|4190|6379|8081|8983|11334|11335|11336|9099|53|19991|12345' \
    | while read -r p; do
        [ -n "$p" ] && finding LOW low network-anomaly T1571 "Host listens on unexpected port $p" "$NET/listeners.txt" "$(grep -a ":$p " "$NET/listeners.txt" | head -1)"
      done
  # A host process bound to a Docker bridge gateway is reachable from every container on that
  # bridge and nowhere else: a container-to-host relay.
  docker network ls -q 2>/dev/null | xargs -r docker network inspect -f '{{range .IPAM.Config}}{{.Gateway}} {{end}}' 2>/dev/null \
    | tr ' ' '\n' | grep -aE '^[0-9.]+$' | sort -u > "$NET/docker_gateways.txt"
  while read -r gw; do
    [ -n "$gw" ] || continue
    ss -tlpnH 2>/dev/null | awk -v g="$gw" 'index($4, g":")==1' | grep -avE '"(docker-proxy|dockerd|containerd)"'
  done < "$NET/docker_gateways.txt" > "$NET/gateway_listeners.txt"
  while read -r line; do
    [ -n "$line" ] || continue
    pid=$(printf '%s' "$line" | grep -aoE 'pid=[0-9]+' | head -1 | cut -d= -f2)
    exe=$(readlink "/proc/$pid/exe" 2>/dev/null); a0=$(tr '\0' ' ' < "/proc/$pid/cmdline" 2>/dev/null | cut -c1-200)
    peers=$(ss -tanH 2>/dev/null | awk -v l="$(printf '%s' "$line" | awk '{print $4}')" '$4==l{print $1" "$5}' | head -5 | tr '\n' ';')
    finding CRITICAL high lateral-movement T1090 "Host process listens on a Docker bridge gateway: $(printf '%s' "$line" | awk '{print $4}')" "$NET/gateway_listeners.txt" \
      "pid=$pid exe=${exe:-?} cmd=$a0 peers=${peers:-none} - only containers can reach this socket"
  done < "$NET/gateway_listeners.txt"
fi

# Supplied ports, then a banner read on every host TCP listener not owned by docker-proxy:
# an SSH banner from anything but the packaged sshd is a hidden SSH server. Reading a banner sends nothing.
if command -v ss >/dev/null 2>&1; then
  for p in ${IOC_PORTS[@]+"${IOC_PORTS[@]}"}; do
    ss -tlpnH 2>/dev/null | awk -v p=":$p" 'substr($4, length($4)-length(p)+1)==p' > "$NET/backdoor_port_$p.txt"
    [ -s "$NET/backdoor_port_$p.txt" ] && finding CRITICAL high host-implant T1021.004 \
      "Host listens on indicator port $p/tcp" "$NET/backdoor_port_$p.txt" "$(head -1 "$NET/backdoor_port_$p.txt" | cut -c1-250)"
  done
  # outbound to an indicator port: a probe for the same backdoor on another server
  for p in ${IOC_PORTS[@]+"${IOC_PORTS[@]}"}; do
    { ss -tanH 2>/dev/null | awk -v p=":$p" 'substr($5, length($5)-length(p)+1)==p'
      awk -F'\t' -v p="$p" 'NR>1 && $5==p' "$NETTSV" 2>/dev/null
      grep -aE "dport=$p( |$)" "$NET/conntrack.txt" 2>/dev/null; } > "$NET/backdoor_port_egress_$p.txt"
    [ -s "$NET/backdoor_port_egress_$p.txt" ] && finding CRITICAL high lateral-movement T1021.004 \
      "Outbound connection to indicator port TCP $p - possible pivot to another server" "$NET/backdoor_port_egress_$p.txt" \
      "$(head -1 "$NET/backdoor_port_egress_$p.txt" | cut -c1-250)"
  done
  SSHD_VER=$( { sshd -V 2>&1 || ssh -V 2>&1; } | grep -aoE 'OpenSSH_[0-9.p]+' | head -1)
  printf 'address\tpid\texe\tbanner\n' > "$NET/listener_banners.tsv"
  ss -tlpnH 2>/dev/null | grep -avE '"(docker-proxy|dockerd|containerd)"' | while read -r _ _ _ la _ procs; do
    port="${la##*:}"; addr="${la%:*}"; addr="${addr#[}"; addr="${addr%]}"
    case "$addr" in 0.0.0.0|\*|::) addr=127.0.0.1;; esac
    case "$addr" in *:*) continue;; esac
    pid=$(printf '%s' "$procs" | grep -aoE 'pid=[0-9]+' | head -1 | cut -d= -f2)
    b=$(timeout 3 bash -c "exec 3<>/dev/tcp/$addr/$port && timeout 2 head -c 80 <&3" 2>/dev/null | tr -d '\r\0' | head -1)
    printf '%s:%s\t%s\t%s\t%s\n' "$addr" "$port" "${pid:--}" "$(readlink "/proc/$pid/exe" 2>/dev/null || echo -)" "${b:--}"
  done >> "$NET/listener_banners.tsv"
  awk -F'\t' 'NR>1 && $4 ~ /^SSH-/' "$NET/listener_banners.tsv" | while IFS=$'\t' read -r la pid exe b; do
    owned=0; grep -qxF "${exe% (deleted)}" "$PKGLIST" 2>/dev/null && owned=1
    spoof=0; for s in ${IOC_SSH_BANNERS[@]+"${IOC_SSH_BANNERS[@]}"}; do [ "$b" = "$s" ] && spoof=1; done
    real=0; [ -n "$SSHD_VER" ] && case "$b" in *"$SSHD_VER"*) real=1;; esac
    if [ "$owned" -eq 0 ] || { [ "$spoof" -eq 1 ] && [ "$real" -eq 0 ]; }; then
      finding CRITICAL high host-implant T1021.004 "SSH banner from a non-packaged or spoofing server on $la" "$NET/listener_banners.tsv" \
        "banner='$b' pid=$pid exe=$exe packaged_sshd=${SSHD_VER:-none}"
    fi
  done
fi
[ -d /etc/dropbear ] && ! grep -aq '^/etc/dropbear' "$PKGLIST" 2>/dev/null && { ls -la --time-style=full-iso /etc/dropbear > "$NET/dropbear_dir.txt" 2>&1
  finding HIGH medium host-implant T1021.004 "/etc/dropbear exists but no package owns it - host keys of a dropped SSH server" "$NET/dropbear_dir.txt" "$(stat -c 'birth=%w mtime=%y' /etc/dropbear 2>/dev/null)"; }

# ================================================================== schedulers
say "schedulers: ofelia, cron, systemd timers"
# ofelia job labels: the per-minute sync runner lives here. A label present on a container
# but absent from the compose files was injected outside version control.
docker ps -aq | while read -r id; do
  n=$(docker inspect -f '{{.Name}}' "$id" 2>/dev/null | tr -d /)
  docker inspect -f '{{range $k,$v := .Config.Labels}}{{$k}}={{$v}}{{"\n"}}{{end}}' "$id" 2>/dev/null \
    | grep -a '^ofelia\.' | sed "s|^|$n |"
done > "$PERS/ofelia_labels.txt" 2>>"$ERR"
if [ -s "$PERS/ofelia_labels.txt" ] && [ -n "$MC" ]; then
  # compose escapes $ as $$; the container label carries the unescaped value
  sed -e 's/\$\$/$/g' -e 's/\\"/"/g' "$MC"/docker-compose*.yml > "$PERS/.compose_unescaped" 2>/dev/null
  while read -r cn label; do
    key="${label%%=*}"; val="${label#*=}"
    case "$label" in *command=*|*schedule=*) ;; *) continue;; esac
    if ! grep -aqF -- "$val" "$PERS/.compose_unescaped" 2>/dev/null; then
      finding HIGH medium scheduler-persistence T1053.003 \
        "ofelia job on $cn is not present in the compose files" "$PERS/ofelia_labels.txt" "$key=$(printf '%s' "$val" | cut -c1-200)"
    fi
    case "$val" in *base64*|*'${IFS}'*|*'`'*|*'|bash'*|*'|sh'*|*curl*|*wget*)
      finding CRITICAL high scheduler-persistence T1053.003 "ofelia job on $cn carries loader tradecraft" "$PERS/ofelia_labels.txt" "$key=$(printf '%s' "$val" | cut -c1-250)";;
    esac
  done < "$PERS/ofelia_labels.txt"
  rm -f "$PERS/.compose_unescaped"
fi
C_OFELIA=$(csvc ofelia-mailcow)
[ -n "$C_OFELIA" ] && docker exec "$C_OFELIA" sh -c 'ls -la /etc/ofelia* 2>/dev/null; cat /etc/ofelia*/*.ini 2>/dev/null' > "$PERS/ofelia_config.txt" 2>/dev/null

# host cron in every form
{
  echo "== /etc/crontab"; cat /etc/crontab 2>/dev/null
  echo; echo "== /etc/cron.d"; for f in /etc/cron.d/*; do [ -f "$f" ] && { echo "-- $f"; cat "$f"; }; done
  echo; echo "== user crontabs"; for f in /var/spool/cron/* /var/spool/cron/crontabs/*; do [ -f "$f" ] && { echo "-- $f"; cat "$f"; }; done
  echo; echo "== cron.{hourly,daily,weekly,monthly}"; ls -laR --time-style=full-iso /etc/cron.hourly /etc/cron.daily /etc/cron.weekly /etc/cron.monthly 2>/dev/null
  echo; echo "== at jobs"; ls -la /var/spool/at 2>/dev/null; atq 2>/dev/null
  echo; echo "== anacron"; cat /etc/anacrontab 2>/dev/null
} > "$HOSTD/cron_host.txt" 2>>"$ERR"
scan_file "host-cron" "$HOSTD/cron_host.txt" scheduler-persistence
grep -aHnE '(base64|curl|wget|nc |ncat|socat|/dev/tcp|python|perl|bash -i|docker (exec|run))' \
  /etc/crontab /etc/cron.d/* /var/spool/cron/* /var/spool/cron/crontabs/* 2>/dev/null > "$HOSTD/cron_suspicious.txt"
[ -s "$HOSTD/cron_suspicious.txt" ] && finding HIGH medium scheduler-persistence T1053.003 \
  "Host cron entries invoke interpreters, downloaders or docker" "$HOSTD/cron_suspicious.txt" "$(head -2 "$HOSTD/cron_suspicious.txt" | tr '\n' ';' | cut -c1-300)"

# jobs that restart mailcow containers re-run their hooks as root
grep -aHnE 'docker(-compose| compose)? +(restart|start|up|kill)|systemctl +restart +docker|compose.*restart' \
  /etc/crontab /etc/cron.d/* /var/spool/cron/* /var/spool/cron/crontabs/* /etc/systemd/system/*.service 2>/dev/null > "$HOSTD/cron_container_restarts.txt"
[ -s "$HOSTD/cron_container_restarts.txt" ] && finding MEDIUM medium scheduler-persistence T1053.003 \
  "Scheduled jobs restart containers - each restart re-runs the mailcow hooks as root" "$HOSTD/cron_container_restarts.txt" \
  "$(head -2 "$HOSTD/cron_container_restarts.txt" | tr '\n' ';' | cut -c1-300)"
# Scripts that root cron and systemd run are a quiet place to re-launch an implant, often by appending
# one line to an administrator's own maintenance script. Collect and scan their content.
mkdir -p "$HOSTD/cron_targets"
grep -ahE '^\s*[^#]' /etc/crontab /etc/cron.d/* /var/spool/cron/* /var/spool/cron/crontabs/* 2>/dev/null \
  | grep -aoE '/[A-Za-z0-9._/+-]+' | sort -u | while read -r f; do
    [ -f "$f" ] && [ "$(stat -c %s "$f")" -le 1048576 ] || continue
    grep -qxF "$f" "$PKGLIST" 2>/dev/null && continue
    cp -p "$f" "$HOSTD/cron_targets/$(safe "$f")" 2>/dev/null
    printf '%s\t%s\t%s\n' "$f" "$(sha256sum "$f" | cut -d' ' -f1)" "$(stat -c 'mtime=%y birth=%w' "$f")"
  done > "$HOSTD/cron_targets.tsv"
cat "$HOSTD"/cron_targets/* 2>/dev/null > "$HOSTD/cron_targets_concat.txt"
scan_file "cron-targets" "$HOSTD/cron_targets_concat.txt" scheduler-persistence
grep -aHnE 'nohup|setsid|disown|&\s*$|pgrep|pidof|exec -a|/usr/bin/[a-z]{3,5}\b[^/]*&' "$HOSTD"/cron_targets/* 2>/dev/null > "$HOSTD/cron_targets_background.txt"
[ -s "$HOSTD/cron_targets_background.txt" ] && finding MEDIUM low scheduler-persistence T1053.003 \
  "Scripts run by cron start background processes or check for running ones - review what they keep alive" "$HOSTD/cron_targets_background.txt" \
  "$(head -3 "$HOSTD/cron_targets_background.txt" | tr '\n' ';' | cut -c1-300)"
# Second hop: what the cron-run scripts execute. A launcher appended to a legitimate script sits one
# call away from the crontab line.
mkdir -p "$HOSTD/cron_targets_hop2"
cut -f1 "$HOSTD/cron_targets.tsv" > "$HOSTD/.hop1"
cat "$HOSTD"/cron_targets/* 2>/dev/null | grep -avE '^\s*#' \
  | grep -aoE '(^|[;&|`( ]|\$\()/[A-Za-z0-9._/+-]+' | grep -aoE '/[A-Za-z0-9._/+-]+' | sort -u | while read -r f; do
    [ -f "$f" ] && [ -x "$f" ] || continue
    grep -qxF "$f" "$PKGLIST" 2>/dev/null && continue
    grep -qxF "$f" "$HOSTD/.hop1" && continue
    is_elf "$f" || cp -p "$f" "$HOSTD/cron_targets_hop2/$(safe "$f")" 2>/dev/null
    printf '%s\t%s\t%s\n' "$f" "$(sha256sum "$f" | cut -d' ' -f1)" "$(stat -c 'mtime=%y birth=%w' "$f")"
  done > "$HOSTD/cron_targets_hop2.tsv"
rm -f "$HOSTD/.hop1"
while IFS=$'\t' read -r f h st; do
  finding HIGH high scheduler-persistence T1053.003 "A script run by cron executes a file no package owns: $f" "$HOSTD/cron_targets_hop2.tsv" "sha256=$h $st"
done < "$HOSTD/cron_targets_hop2.tsv"
cat "$HOSTD"/cron_targets_hop2/* 2>/dev/null > "$HOSTD/cron_targets_hop2_concat.txt"
scan_file "cron-targets-hop2" "$HOSTD/cron_targets_hop2_concat.txt" scheduler-persistence
# $( /path & disown ) starts a detached child while looking like a variable assignment - no admin script needs it
grep -aHnE '\$\([^)]*&[[:space:]]*disown' "$HOSTD"/cron_targets/* "$HOSTD"/cron_targets_hop2/* 2>/dev/null > "$HOSTD/cron_disown_launch.txt"
[ -s "$HOSTD/cron_disown_launch.txt" ] && finding CRITICAL high scheduler-persistence T1053.003 \
  "Cron-reached script launches detached processes inside command substitution" "$HOSTD/cron_disown_launch.txt" \
  "$(head -2 "$HOSTD/cron_disown_launch.txt" | tr '\n' ';' | cut -c1-300)"
if [ -s "$PROC/unowned_binaries.tsv" ]; then
  awk -F'\t' 'NR>1{print $1}' "$PROC/unowned_binaries.tsv" | while read -r b; do
    grep -aHnF "$b" /etc/crontab /etc/cron.d/* /var/spool/cron/* /var/spool/cron/crontabs/* /etc/systemd/system/*.service /etc/rc.d/rc.local 2>/dev/null
  done > "$HOSTD/cron_unowned_refs.txt"
  [ -s "$HOSTD/cron_unowned_refs.txt" ] && finding HIGH high scheduler-persistence T1053.003 \
    "A scheduler or boot script launches an executable no package owns" "$HOSTD/cron_unowned_refs.txt" \
    "$(head -2 "$HOSTD/cron_unowned_refs.txt" | tr '\n' ';' | cut -c1-300)"
fi

# cron inside containers - mailcow images ship almost none
for svc in "${!SVC[@]}"; do
  c="${SVC[$svc]}"
  [ "$(docker inspect -f '{{.State.Running}}' "$c" 2>/dev/null)" = "true" ] || continue
  out=$(timeout 60 docker exec "$c" sh -c '
    for d in /etc/crontabs /etc/cron.d /var/spool/cron /var/spool/cron/crontabs; do
      [ -d "$d" ] || continue
      find "$d" -type f 2>/dev/null | while read -r f; do sed "s|^|${f}: |" "$f" 2>/dev/null; done
    done
    [ -f /etc/crontab ] && sed "s|^|/etc/crontab: |" /etc/crontab' 2>/dev/null \
    | grep -avE ':\s*(#|$)' \
    | grep -aE ':\s*((@(reboot|daily|hourly|weekly|monthly|yearly|annually|midnight))|([-0-9*/,]+\s+){4}[-0-9*/,]+)\s+\S' \
    | grep -avE 'run-parts\s+(--report\s+)?/etc/cron\.(hourly|daily|weekly|monthly)$|anacron -s?$|run-parts /etc/periodic/(15min|hourly|daily|weekly|monthly)$|e2scrub_all_cron$|e2scrub_all -A -r$')
  [ -n "$out" ] || continue
  printf '===== %s\n%s\n' "$svc" "$out" >> "$PERS/container_cron.txt"
  case "$out" in *base64*|*curl*|*wget*|*python*|*perl*|*'/dev/tcp'*|*nc\ *)
    finding CRITICAL high scheduler-persistence T1053.003 "Cron entry with loader tradecraft inside container $svc" "$PERS/container_cron.txt" "$(printf '%s' "$out" | head -3 | tr '\n' ';' | cut -c1-300)";;
  *)
    finding LOW low scheduler-persistence T1053.003 "Cron entries present inside container $svc" "$PERS/container_cron.txt" "$(printf '%s' "$out" | head -2 | tr '\n' ';' | cut -c1-200)";;
  esac
done

# systemd units and timers
systemctl list-timers --all --no-pager > "$HOSTD/systemd_timers.txt" 2>>"$ERR"
systemctl list-unit-files --no-pager > "$HOSTD/systemd_units.txt" 2>>"$ERR"
find /etc/systemd/system /usr/local/lib/systemd/system /run/systemd/system -type f -name '*.service' -o -type f -name '*.timer' 2>/dev/null \
  | while read -r u; do
      grep -aHnE '^(ExecStart|ExecStartPre|ExecStartPost)=.*(base64|curl|wget|/dev/tcp|nc |ncat|socat|python|perl|docker (exec|run))' "$u" 2>/dev/null
    done > "$HOSTD/systemd_suspicious.txt"
[ -s "$HOSTD/systemd_suspicious.txt" ] && finding HIGH medium scheduler-persistence T1543.002 \
  "systemd units execute interpreters or downloaders" "$HOSTD/systemd_suspicious.txt" "$(head -2 "$HOSTD/systemd_suspicious.txt" | tr '\n' ';' | cut -c1-300)"
find /etc/systemd/system -type f -newermt "$SINCE" 2>/dev/null > "$HOSTD/systemd_recent.txt"
[ -s "$HOSTD/systemd_recent.txt" ] && finding LOW low scheduler-persistence T1543.002 \
  "$(wc -l < "$HOSTD/systemd_recent.txt") systemd unit file(s) written since $SINCE" "$HOSTD/systemd_recent.txt" ""

# ================================================================== filesystem
say "filesystem: sieve scripts, volumes, configuration, container layers"
# volume mountpoints of this project, resolved dynamically
docker volume ls -q 2>/dev/null | grep -aiE "^${PROJ}_|(vmail|mysql-socket|sogo-web|crypt|rspamd)-vol" | while read -r v; do
  printf '%s\t%s\n' "$v" "$(docker volume inspect -f '{{.Mountpoint}}' "$v" 2>/dev/null)"
done > "$FSD/volumes.tsv"
# the volume name depends on the project name; the container's own mount table does not
for c in "$C_DOVECOT" "$C_MYSQL" "$C_SOGO"; do
  [ -n "$c" ] || continue
  docker inspect -f '{{range .Mounts}}{{.Name}}{{"\t"}}{{.Source}}{{"\n"}}{{end}}' "$c" 2>/dev/null
done | grep -av '^\s*$' >> "$FSD/volumes.tsv"
sort -u -o "$FSD/volumes.tsv" "$FSD/volumes.tsv"
volpath(){ awk -F'\t' -v n="$1" '$1 ~ n {print $2; exit}' "$FSD/volumes.tsv"; }
VMAIL=$(volpath 'vmail-vol'); SOCKV=$(volpath 'mysql-socket-vol'); SOGOV=$(volpath 'sogo-web-vol')

# --- the shared MySQL socket volume: mounted into several containers, so a staging place for tools that must
# cross containers; only the socket, its lock and the pid file belong there
if [ -n "$SOCKV" ] && [ -d "$SOCKV" ]; then
  ls -laR --time-style=full-iso "$SOCKV" > "$FSD/socket_volume.txt" 2>&1
  find "$SOCKV" -maxdepth 2 ! -type s 2>/dev/null | while read -r f; do
    b=$(basename "$f")
    [ "$f" = "$SOCKV" ] && continue
    case "$b" in
      .*) finding CRITICAL high staged-tooling T1036.006 "Hidden file in the shared MySQL socket volume: $b" "$FSD/socket_volume.txt" "$(stat -c '%A %U:%G %s bytes %y' "$f" 2>/dev/null)";;
      mysqld.sock|mysqld.sock.lock|mysql.sock|mysqld.pid) ;;
      *) [ -f "$f" ] || continue
         if is_elf "$f"; then
           # keep a non-executable copy for analysis
           mkdir -p "$FSD/samples"; cp -p "$f" "$FSD/samples/$(safe "$b").bin" 2>/dev/null && chmod 0400 "$FSD/samples/$(safe "$b").bin"
           finding CRITICAL high staged-tooling T1105 "Executable (ELF) in the shared socket volume: $b" "$FSD/socket_volume.txt" \
             "$(stat -c '%A %U:%G %s bytes mtime=%y birth=%w' "$f" 2>/dev/null) sha256=$(sha256sum "$f" | cut -d' ' -f1) - copy in 70_filesystem/samples"
         else
           finding HIGH medium staged-tooling T1105 "Unexpected file in the shared socket volume: $b" "$FSD/socket_volume.txt" "$(stat -c '%A %U:%G %s bytes %y' "$f" 2>/dev/null)"
         fi;;
    esac
  done
  find "$SOCKV" -maxdepth 2 -type f -perm -o+w 2>/dev/null | while read -r f; do
    finding HIGH high staged-tooling T1222 "World-writable file in the socket volume: $f" "$FSD/socket_volume.txt" "$(stat -c '%A %U:%G %s' "$f" 2>/dev/null)"
  done
fi

# --- SOGo product bundles: none are expected in the sogo user library
if [ -n "$SOGOV" ] || [ -n "$C_SOGO" ]; then
  { [ -n "$C_SOGO" ] && docker exec "$C_SOGO" sh -c 'ls -laR /var/lib/sogo/GNUstep 2>/dev/null' ; } > "$FSD/sogo_gnustep.txt" 2>>"$ERR"
  if grep -aqiE 'SoProducts|\.sxp' "$FSD/sogo_gnustep.txt" 2>/dev/null; then
    finding CRITICAL high webshell T1505.004 \
      "Unexpected SOPE product bundle under the sogo user library" "$FSD/sogo_gnustep.txt" \
      "$(grep -aiE 'SoProducts|\.sxp' "$FSD/sogo_gnustep.txt" | head -3 | tr '\n' ';' | cut -c1-300)"
  fi
  [ -n "$C_SOGO" ] && docker exec "$C_SOGO" sh -c \
    'find /var/lib/sogo /var/spool/sogo /usr/lib/GNUstep -newermt "'"$SINCE"'" -type f 2>/dev/null | head -300' > "$FSD/sogo_recent_files.txt" 2>>"$ERR"
  scan_file "sogo-files" "$FSD/sogo_recent_files.txt" webshell
fi

# --- sieve scripts on disk (per-mailbox and global)
if [ -n "$VMAIL" ] && [ -d "$VMAIL" ] && [ "$QUICK" -eq 0 ]; then
  find "$VMAIL" -xdev \( -name '*.sieve' -o -name '.dovecot.sieve' -o -name '.dovecot.svbin' -o -name 'sieve' -type d \) 2>/dev/null \
    | head -2000 > "$FSD/sieve_files.txt"
  while read -r f; do
    [ -f "$f" ] || continue
    if [ -L "$f" ]; then
      finding MEDIUM medium sieve-persistence T1546 "Sieve script is a symlink: $f -> $(readlink "$f")" "$FSD/sieve_files.txt" ""
    fi
    # compiled .svbin files are binary; their .sieve source is scanned instead
    case "$f" in *.svbin) continue;; esac
    ext=$(grep -aiE 'vnd\.dovecot\.(execute|pipe|filter)' "$f" 2>/dev/null | head -2)
    [ -n "$ext" ] && finding CRITICAL high sieve-persistence T1546 "Sieve script calls an execute/pipe extension: $f" "$FSD/sieve_files.txt" "$(printf '%s' "$ext" | tr '\n' ';' | cut -c1-250)"
    tgt=$(sieve_redirects < "$f" | sort -u | head -5)
    if [ -n "$tgt" ]; then
      extl=""
      if declare -F is_external >/dev/null; then for a in $tgt; do is_external "$a" && extl="$extl $a"; done; fi
      if [ -n "$extl" ]; then
        finding HIGH medium sieve-persistence T1114.003 "Sieve script redirects mail off-site:$extl ($f)" "$FSD/sieve_files.txt" "all targets: $(printf '%s' "$tgt" | tr '\n' ' ')"
      else
        finding LOW low sieve-persistence T1114.003 "Sieve script redirects mail: $f" "$FSD/sieve_files.txt" "targets: $(printf '%s' "$tgt" | tr '\n' ' ')"
      fi
    fi
    # the global scripts are copied onto the volume from data/conf/dovecot; an unchanged copy is stock
    gsrc="$MC/data/conf/dovecot/$(basename "$f" .sieve)"
    case "$(basename "$f")" in global_sieve_*) [ -f "$gsrc" ] && cmp -s "$f" "$gsrc" && stock_file "$gsrc" && continue;; esac
    del=$(grep -aiE 'setflag.*\\\\Deleted|discard[[:space:]]*;' "$f" 2>/dev/null | head -2)
    [ -n "$del" ] && finding LOW low sieve-persistence T1564.008 "Sieve script discards or marks mail deleted: $f" "$FSD/sieve_files.txt" "$(printf '%s' "$del" | tr '\n' ';' | cut -c1-200)"
  done < "$FSD/sieve_files.txt"
fi
# --- mailbox delegation: Dovecot keeps IMAP ACLs in a dovecot-acl file per folder. A grant to anyone, to every
# authenticated user or to another mailbox gives standing read access that no password reset revokes.
if [ -n "$VMAIL" ] && [ -d "$VMAIL" ] && [ "$QUICK" -eq 0 ]; then
  [ -f "$VMAIL/shared-mailboxes.db" ] && cp -p "$VMAIL/shared-mailboxes.db" "$FSD/shared-mailboxes.db.txt" 2>/dev/null
  printf 'mailbox\tfolder\tidentifier\trights\n' > "$FSD/mailbox_acl_grants.tsv"
  find "$VMAIL" -xdev -type f -name dovecot-acl 2>/dev/null | head -20000 | while read -r f; do
    rel="${f#"$VMAIL"/}"; dom="${rel%%/*}"; rest="${rel#*/}"; lp="${rest%%/*}"
    folder=$(dirname "${rest#*/}"); folder="${folder#Maildir}"; folder="${folder#/}"; folder="${folder#.}"
    dovecot_acl_grants < "$f" | while IFS=$'\t' read -r id rights; do
      printf '%s@%s\t%s\t%s\t%s\n' "$lp" "$dom" "${folder:-INBOX}" "$id" "$rights"
    done
  done >> "$FSD/mailbox_acl_grants.tsv"
  awk -F'\t' 'NR>1 && $3 !~ /^(user|group)=/ {print $1"\t"$2"\t"$3"\t"$4}' "$FSD/mailbox_acl_grants.tsv" | while IFS=$'\t' read -r mb fo id r; do
    finding HIGH medium mailbox-access T1098.002 "Folder $fo of $mb is shared with '$id' (rights $r)" "$FSD/mailbox_acl_grants.tsv" \
      "every account on the server can open it; public folders are rare on a mail server - confirm the owner shared it"
  done
  awk -F'\t' 'NR>1 && $3 ~ /^user=/ {sub(/^user=/,"",$3); print $1"\t"$2"\t"$3"\t"$4}' "$FSD/mailbox_acl_grants.tsv" | while IFS=$'\t' read -r mb fo who r; do
    sev=LOW; conf=low
    if declare -F is_external >/dev/null && is_external "$who"; then sev=HIGH; conf=medium; fi
    case "$r" in *r*) ;; *) [ "$sev" = LOW ] && continue;; esac
    finding "$sev" "$conf" mailbox-access T1098.002 "Folder $fo of $mb is delegated to $who (rights $r)" "$FSD/mailbox_acl_grants.tsv" \
      "shared mailboxes are a normal feature; confirm the owner granted it"
  done
fi
for g in "$MC/data/conf/dovecot/global_sieve_before" "$MC/data/conf/dovecot/global_sieve_after" "$MC/data/conf/dovecot/sieve_after" "$MC/data/conf/dovecot/sieve_before"; do
  [ -s "$g" ] || continue
  stock_file "$g" && continue
  if grep -aqvE '^\s*(#|$)' "$g"; then
    cp -p "$g" "$PERS/$(safe "$(basename "$g")")" 2>/dev/null
    finding HIGH medium sieve-persistence T1546 "Global sieve script $(basename "$g") is not empty - it runs for every message" "$PERS/$(safe "$(basename "$g")")" "$(grep -avE '^\s*(#|$)' "$g" | head -3 | tr '\n' ';' | cut -c1-250)"
  fi
done

# --- mailcow hooks: each container's entrypoint runs every executable /hooks/* as root before the
# service starts, so a file here is root persistence that survives image updates. Payloads may be
# compressed, split across files or disguised as git templates, and time-stomped to the stock files.
HOOKD="$MC/data/hooks"
if [ -n "$MC" ] && [ -d "$HOOKD" ]; then
  mkdir -p "$PERS/hooks"
  find "$HOOKD" -xdev -exec stat -c '%n|%A|%U:%G|%s|mtime=%y|ctime=%z|birth=%w' {} + > "$PERS/hooks/stat.txt" 2>>"$ERR"
  find "$HOOKD" -xdev -type f ! -name '.gitkeep' ! -name 'README*' 2>/dev/null | while read -r f; do
    rel="${f#"$HOOKD"/}"; ev="$PERS/hooks/$(safe "$rel")"
    [ "$(stat -c %s "$f")" -le "$MAXLOG" ] && cp -p "$f" "$ev" 2>/dev/null
    magic=$(head -c4 "$f" 2>/dev/null | od -An -tx1 | tr -d ' \n')
    base=$(basename "$f"); runs=no
    [ -x "$f" ] && case "$base" in .*) ;; *) runs=yes;; esac
    info="$(stat -c '%A %s bytes mtime=%y birth=%w' "$f" 2>/dev/null) runs_at_start=$runs"
    case "$magic" in
      1f8b*) gzip -dc "$f" > "$ev.decoded" 2>/dev/null
             finding CRITICAL high config-persistence T1027 "Compressed payload in the hooks directory: $rel" "$ev.decoded" \
               "$info; decoded: $(head -c 300 "$ev.decoded" | tr '\n' ' ')";;
      7f454c46) finding CRITICAL high config-persistence T1036.005 "Compiled binary in the hooks directory: $rel" "$PERS/hooks/stat.txt" \
               "$info; $(grep -aqE 'Py_BytesMain|libpython' "$f" && echo 'python interpreter launcher copied under a decoy name')";;
      *) sus=$(grep -aiE 'exec +-a|python|perl|base64|gzip|socket|ssl|curl|wget|/dev/tcp|nc ' "$f" 2>/dev/null | grep -avE '^\s*#' | head -3)
         if [ -n "$sus" ]; then
           finding CRITICAL high config-persistence T1037 "Hook launches an interpreter or network code as root: $rel" "$ev" "$info; $(printf '%s' "$sus" | tr '\n' ';' | cut -c1-300)"
         elif [ "$runs" = yes ]; then
           finding MEDIUM medium config-persistence T1037 "Custom hook runs as root when its container starts: $rel" "$ev" "$info - confirm an administrator installed it"
         else
           finding LOW low config-persistence T1037 "Custom file in the hooks directory: $rel" "$ev" "$info"
         fi;;
    esac
    for n in ${IOC_HOOK_NAMES[@]+"${IOC_HOOK_NAMES[@]}"}; do
      [ "$base" = "$n" ] && finding CRITICAL high config-persistence T1037 "Hook file name matches an indicator: $rel" "$PERS/hooks/stat.txt" "$info"
    done
  done
  # touch -r leaves mtime older than the inode's birth; birth and ctime cannot be set from userland.
  # A restore or migration that preserves times (rsync -a, cp -p) looks the same - check provenance.
  find "$HOOKD" -xdev -mindepth 1 ! -name '.gitkeep' ! -name 'README*' -exec stat -c '%W|%Y|%y|%F|%n' {} + 2>/dev/null \
  | while IFS='|' read -r bt mt mts kind f; do
    [ "${bt:-0}" -gt 0 ] 2>/dev/null || continue
    if [ "$kind" = "directory" ]; then
      newest=$(find "$f" -mindepth 1 -maxdepth 1 -exec stat -c '%W' {} + 2>/dev/null | sort -n | tail -1)
      [ "${newest:-0}" -gt $((mt + TIMESTOMP_SLACK)) ] 2>/dev/null && finding HIGH high anti-forensics T1070.006 \
        "Directory mtime reset: ${f#"$HOOKD"/} claims $mts but holds an entry born $(date -d "@$newest" '+%F %T %z')" "$PERS/hooks/stat.txt" \
        "adding a file always updates the directory mtime, so it was set back afterwards (or restored with preserved times)"
      continue
    fi
    [ $((bt - mt)) -gt "$TIMESTOMP_SLACK" ] || continue
    twin=$(awk -F'|' -v m="mtime=$mts" -v self="$f" '$5==m && $1!=self{print $1}' "$PERS/hooks/stat.txt" | sed "s|^$HOOKD/||" | head -5 | tr '\n' ' ')
    finding HIGH high anti-forensics T1070.006 "Time-stomped: ${f#"$HOOKD"/} claims mtime $mts but the inode was born $(date -d "@$bt" '+%F %T %z')" "$PERS/hooks/stat.txt" \
      "files sharing that mtime to the nanosecond: ${twin:-none}; a time-preserving restore produces the same pattern"
  done
  cat "$PERS"/hooks/* 2>/dev/null > "$PERS/hooks_concat.txt"
  scan_file "mailcow-hooks" "$PERS/hooks_concat.txt" config-persistence
fi

# --- mailcow configuration surface that executes code
for d in "$MC/data/conf/rspamd/lua" "$MC/data/conf/rspamd/plugins.d" "$MC/data/conf/rspamd/local.d" "$MC/data/conf/rspamd/override.d"; do
  [ -d "$d" ] || continue
  files=$(find "$d" -type f ! -name '.gitkeep' ! -name 'README*' 2>/dev/null | while read -r f; do stock_file "$f" || printf '%s\n' "$f"; done)
  [ -n "$files" ] || continue
  printf '===== %s\n%s\n' "$d" "$(ls -laR --time-style=full-iso "$d" 2>/dev/null)" >> "$PERS/config_exec_surface.txt"
  printf '%s\n' "$files" | while read -r f; do
    sus=$(grep -aiE 'os\.execute|io\.popen|io\.open|loadstring|dofile|base64|curl|wget|/dev/tcp|rspamd_http|tcp\.request' "$f" 2>/dev/null | head -2)
    if [ -n "$sus" ]; then
      finding HIGH medium config-persistence T1546 "Executable configuration file with process/network calls: $f" "$PERS/config_exec_surface.txt" "$(printf '%s' "$sus" | tr '\n' ';' | cut -c1-250)"
    else
      # written by mailcow itself on every start
      case "${f#"$MC"/data/conf/rspamd/}" in local.d/redis.conf|local.d/external_services.conf|override.d/worker-controller-password.inc) continue;; esac
      finding LOW low config-persistence T1546 "Custom file present in $d: $(basename "$f")" "$PERS/config_exec_surface.txt" "$(stat -c '%y %s bytes' "$f" 2>/dev/null)"
    fi
  done
done
for f in "$MC/data/conf/dovecot/extra.conf" "$MC/data/conf/postfix/extra.cf" "$MC/docker-compose.override.yml"; do
  [ -s "$f" ] || continue
  stock_file "$f" && continue
  # generate_config.sh writes only myhostname into postfix extra.cf
  [ "$(grep -avE '^\s*(#|$|myhostname\s*=)' "$f" | wc -l)" -eq 0 ] && continue
  cp -p "$f" "$PERS/$(safe "$(basename "$f")")" 2>/dev/null
  finding MEDIUM low config-persistence T1546 "Override file in use: $f" "$PERS/$(safe "$(basename "$f")")" "$(grep -avE '^\s*(#|$)' "$f" | head -3 | tr '\n' ';' | cut -c1-250)"
done
# postfix master.cf pipe services execute commands on delivery
# (stock mailcow already defines some; with git only the lines added since the release are judged)
if [ -f "$MC/data/conf/postfix/master.cf" ] && ! stock_file "$MC/data/conf/postfix/master.cf"; then
  if [ "$GIT_OK" -eq 1 ]; then
    mgit diff -U0 --no-ext-diff --no-textconv -- data/conf/postfix/master.cf 2>/dev/null | grep -aE '^\+[^+]' | sed 's/^+//'
  else
    cat "$MC/data/conf/postfix/master.cf"
  fi | grep -anE '^\s*[a-z0-9_-]+\s+unix.*pipe|flags=.*user=.*argv=' > "$PERS/postfix_pipe_services.txt" 2>/dev/null
  [ -s "$PERS/postfix_pipe_services.txt" ] && finding HIGH medium config-persistence T1546 \
    "postfix master.cf defines pipe services that execute commands" "$PERS/postfix_pipe_services.txt" "$(head -2 "$PERS/postfix_pipe_services.txt" | tr '\n' ';' | cut -c1-250)"
fi
# Authentication path: dovecot's Lua/PHP password check, the SSO hand-off and the login functions see every
# plaintext password, and custom-sogo.js runs in every webmail session. Only lines added since the release count.
AUTH_PATHS=( data/conf/dovecot/auth data/conf/sogo/custom-sogo.js data/web/inc/functions.auth.inc.php data/web/sogo-auth.php )
CAPTURE_RE='file_put_contents|fopen|fwrite|error_log|curl_|fsockopen|stream_socket|mail\(|io\.open|io\.popen|os\.execute|socket|http\.request|XMLHttpRequest|fetch\(|sendBeacon|new Image|document\.cookie|WebSocket|base64'
if [ "$GIT_OK" -eq 1 ]; then
  mgit diff --no-ext-diff --no-textconv -- "${AUTH_PATHS[@]}" 2>/dev/null > "$PERS/auth_path.diff"
  if [ -s "$PERS/auth_path.diff" ]; then
    grep -aE '^\+[^+]' "$PERS/auth_path.diff" | grep -aiE "$CAPTURE_RE" > "$PERS/auth_path_capture.txt"
    if [ -s "$PERS/auth_path_capture.txt" ]; then
      finding CRITICAL high credential-access T1556 "Authentication code was modified to write or send data" "$PERS/auth_path.diff" \
        "$(head -2 "$PERS/auth_path_capture.txt" | tr '\n' ';' | cut -c1-300) - a credential harvester sees every password in clear"
    else
      finding HIGH medium credential-access T1556 "Authentication code differs from the release: $(grep -a '^+++ b/' "$PERS/auth_path.diff" | cut -c7- | tr '\n' ' ')" \
        "$PERS/auth_path.diff" "review every changed line; these files handle plaintext passwords"
    fi
  fi
fi
# custom-theme.js is admin-owned (not in git) and loaded into every SOGo page like custom-sogo.js
CTJS="$MC/data/conf/sogo/custom-theme.js"
if [ -s "$CTJS" ] && grep -aqE 'XMLHttpRequest|fetch\(|sendBeacon|new Image|document\.cookie|WebSocket|eval\(|atob\(' "$CTJS"; then
  cp -p "$CTJS" "$PERS/custom-theme.js.txt" 2>/dev/null
  finding HIGH medium credential-access T1056.003 "SOGo custom-theme.js makes network requests or evaluates code" "$PERS/custom-theme.js.txt" \
    "$(grep -anE 'XMLHttpRequest|fetch\(|sendBeacon|new Image|document\.cookie|WebSocket|eval\(|atob\(' "$CTJS" | head -2 | tr '\n' ';' | cut -c1-250) - theme files only set colours and logos"
fi
# sogo.conf trusting a proxy header lets anyone who reaches SOGo name the logged-in user
SOGOCONF="$MC/data/conf/sogo/sogo.conf"
[ -f "$SOGOCONF" ] && grep -aqiE '^[^/]*SOGoTrustProxyAuthentication[[:space:]]*=[[:space:]]*YES' "$SOGOCONF" && finding HIGH high credential-access T1556 \
  "sogo.conf sets SOGoTrustProxyAuthentication = YES" "$SOGOCONF" "SOGo then accepts the user name from a request header; mailcow does not ship it"

# nginx site.*.custom files are included into the mailcow server block; mailcow ships none
for f in "$MC"/data/conf/nginx/*.custom; do
  [ -f "$f" ] || continue
  cp -p "$f" "$PERS/nginx_$(safe "$(basename "$f")").txt" 2>/dev/null
  ng=$(grep -anE '^\s*[^#]*\b(proxy_pass|fastcgi_pass|mirror|alias|root|return|rewrite|access_log|log_format)\b' "$f" | head -3 | tr '\n' ';' | cut -c1-250)
  if grep -aqE '^\s*[^#]*(\$request_body|\$http_authorization|\$cookie_|mirror\s)' "$f"; then
    finding CRITICAL high credential-access T1557 "nginx include logs or mirrors request bodies, cookies or credentials: $(basename "$f")" "$PERS/nginx_$(safe "$(basename "$f")").txt" "$ng"
  elif [ -n "$ng" ]; then
    finding MEDIUM low config-persistence T1505 "nginx include changes routing in the mailcow server block: $(basename "$f")" "$PERS/nginx_$(safe "$(basename "$f")").txt" "$ng - confirm an administrator added it"
  else
    finding LOW low config-persistence T1505 "nginx include present: $(basename "$f")" "$PERS/nginx_$(safe "$(basename "$f")").txt" ""
  fi
done

# PHP configuration that prepends code to every request
grep -arnE '^\s*(php_value|php_admin_value)?\[?\s*auto_(prepend|append)_file\]?\s*=\s*[^ ;]+' "$MC/data/conf/phpfpm" 2>/dev/null \
  | grep -avE '=\s*(none|"")?\s*$' > "$PERS/php_auto_prepend.txt"
[ -s "$PERS/php_auto_prepend.txt" ] && finding CRITICAL high webshell T1505.003 "PHP-FPM configuration prepends or appends a file to every request" "$PERS/php_auto_prepend.txt" \
  "$(head -2 "$PERS/php_auto_prepend.txt" | tr '\n' ';' | cut -c1-250) - mailcow sets neither"

# postfix: a BCC directive or an open mynetworks in the override file
PEXTRA="$MC/data/conf/postfix/extra.cf"
if [ -s "$PEXTRA" ]; then
  grep -anE '^\s*(always_bcc|sender_bcc_maps|recipient_bcc_maps)\s*=' "$PEXTRA" > "$PERS/postfix_bcc.txt"
  [ -s "$PERS/postfix_bcc.txt" ] && finding HIGH medium mailflow-persistence T1114.003 "postfix extra.cf copies mail with a BCC directive" "$PERS/postfix_bcc.txt" \
    "$(head -2 "$PERS/postfix_bcc.txt" | tr '\n' ';' | cut -c1-250) - invisible in the mailcow UI"
  grep -anE '^\s*mynetworks\s*=' "$PEXTRA" > "$PERS/postfix_mynetworks.txt"
  mn=$(tail -1 "$PERS/postfix_mynetworks.txt" | cut -d: -f2- | cut -d= -f2-)
  mn_pub=""; for n in $(printf '%s' "$mn" | tr ',' ' '); do case "$n" in \$*|'') ;; *) is_public_addr "$n" && mn_pub="$mn_pub $n";; esac; done
  [ -n "$mn_pub" ] && finding HIGH medium exposure T1090 "postfix mynetworks trusts public network(s):$mn_pub" "$PERS/postfix_mynetworks.txt" \
    "hosts in mynetworks relay without authentication - an open relay for those sources"
fi

# unbound: a forward zone or local data answers DNS for mailcow (MX, DKIM, ACME) from somewhere else
UNB="$MC/data/conf/unbound/unbound.conf"
if [ -f "$UNB" ] && ! stock_file "$UNB"; then
  if [ "$GIT_OK" -eq 1 ]; then mgit diff -U0 --no-ext-diff --no-textconv -- data/conf/unbound/unbound.conf 2>/dev/null | grep -aE '^\+[^+]' | sed 's/^+//'
  else cat "$UNB"; fi | grep -anE '^\s*(forward-zone|forward-addr|forward-host|stub-zone|stub-addr|local-data|local-zone)\s*:' > "$PERS/unbound_overrides.txt"
  [ -s "$PERS/unbound_overrides.txt" ] && finding HIGH medium mailflow-persistence T1565.002 "unbound.conf forwards or overrides DNS answers" "$PERS/unbound_overrides.txt" \
    "$(head -3 "$PERS/unbound_overrides.txt" | tr '\n' ';' | cut -c1-250) - mailcow resolves recursively itself; a forwarder sees and can rewrite every lookup"
fi

cat "$MC"/docker-compose*.yml "$MC"/data/conf/dovecot/*.conf "$MC"/data/conf/postfix/*.cf 2>/dev/null > "$PERS/config_concat.txt"
scan_file "mailcow-config" "$PERS/config_concat.txt" config-persistence

# --- webroot drift: data/web is bind-mounted into php-fpm and nginx, so a PHP file dropped there is a webshell
# that survives image updates. vars.local.inc.php can re-enable the imapsync options mailcow blocks.
VLOCAL="$MC/data/web/inc/vars.local.inc.php"
if [ -s "$VLOCAL" ]; then
  cp -p "$VLOCAL" "$PERS/vars.local.inc.php.txt" 2>/dev/null
  rce=$(grep -anE "IMAPSYNC_OPTIONS.*['\"]($IMAPSYNC_RCE_OPTS)['\"]" "$VLOCAL" | grep -avE '^\s*[0-9]+:\s*(//|#|\*)' | grep -avE 'unset' | head -3)
  if [ -n "$rce" ]; then
    finding CRITICAL high config-persistence T1059 "vars.local.inc.php re-enables imapsync options that run commands" "$PERS/vars.local.inc.php.txt" \
      "$(printf '%s' "$rce" | tr '\n' ';' | cut -c1-300) - every sync job can now execute code in dovecot-mailcow"
  elif grep -aqE 'IMAPSYNC_OPTIONS' "$VLOCAL"; then
    finding MEDIUM low config-persistence T1546 "vars.local.inc.php changes the imapsync option allow-list" "$PERS/vars.local.inc.php.txt" \
      "$(grep -anE 'IMAPSYNC_OPTIONS' "$VLOCAL" | head -3 | tr '\n' ';' | cut -c1-250)"
  fi
  grep -aqE 'eval\(|base64_decode|system\(|passthru|shell_exec|proc_open|popen\(|assert\(|\$_(GET|POST|REQUEST|COOKIE|SERVER)\[' "$VLOCAL" \
    && finding CRITICAL high webshell T1505.003 "vars.local.inc.php (included on every request) contains code-execution primitives" "$PERS/vars.local.inc.php.txt" \
      "$(grep -anE 'eval\(|base64_decode|system\(|passthru|shell_exec|proc_open|popen\(|assert\(|\$_(GET|POST|REQUEST|COOKIE|SERVER)\[' "$VLOCAL" | head -2 | tr '\n' ';' | cut -c1-250)"
fi
if [ "$GIT_OK" -eq 1 ] && [ -d "$MC/data/web" ]; then
  mgit ls-files --others --exclude-standard -- data/web 2>>"$ERR" > "$PERS/webroot_untracked.txt"
  mgit ls-files --others --ignored --exclude-standard -- data/web 2>>"$ERR" >> "$PERS/webroot_untracked.txt"
  sort -u -o "$PERS/webroot_untracked.txt" "$PERS/webroot_untracked.txt"
  grep -aiE '\.(php[0-9s]?|phtml|phar|inc|pht|cgi|pl|py|sh)$|\.htaccess$|\.user\.ini$' "$PERS/webroot_untracked.txt" \
    | grep -avxE 'data/web/inc/vars\.local\.inc\.php|data/web/inc/app_info\.inc\.php|data/web/css/build/[^/]+|data/web/templates/cache/.*|data/web/inc/lib/vendor/.*' \
    > "$PERS/webroot_untracked_code.txt"
  while read -r f; do
    [ -n "$f" ] || continue
    full="$MC/$f"; det="$(stat -c '%A %U:%G %s bytes mtime=%y birth=%w' "$full" 2>/dev/null) sha256=$(sha256sum "$full" 2>/dev/null | cut -d' ' -f1)"
    mkdir -p "$PERS/webroot_samples"; cp -p "$full" "$PERS/webroot_samples/$(safe "$f").txt" 2>/dev/null
    if grep -aqE 'eval\(|base64_decode|gzinflate|str_rot13|system\(|passthru|shell_exec|proc_open|popen\(|assert\(|create_function|\$_(GET|POST|REQUEST|COOKIE|SERVER|FILES)\[' "$full" 2>/dev/null; then
      finding CRITICAL high webshell T1505.003 "Webshell candidate in the mailcow webroot (not in git): $f" "$PERS/webroot_untracked_code.txt" "$det"
    else
      finding HIGH medium webshell T1505.003 "Executable file in the mailcow webroot that git does not know: $f" "$PERS/webroot_untracked_code.txt" "$det - confirm an administrator added it"
    fi
  done < "$PERS/webroot_untracked_code.txt"
  mgit diff --name-only -- data/web data/Dockerfiles data/conf 2>>"$ERR" > "$PERS/tracked_modified.txt"
  if [ -s "$PERS/tracked_modified.txt" ]; then
    mgit diff --no-ext-diff --no-textconv -- data/web data/Dockerfiles 2>/dev/null | head -c "$MAXLOG" > "$PERS/tracked_modified.diff"
    grep -aE '^\+.*(eval\(|base64_decode|gzinflate|system\(|passthru|shell_exec|proc_open|popen\(|\$_(GET|POST|REQUEST|COOKIE)\[|os\.execute|io\.popen)' "$PERS/tracked_modified.diff" > "$PERS/tracked_modified_exec.txt"
    [ -s "$PERS/tracked_modified_exec.txt" ] && finding CRITICAL high webshell T1505.003 \
      "Shipped mailcow code was modified to add code-execution primitives" "$PERS/tracked_modified.diff" "$(head -2 "$PERS/tracked_modified_exec.txt" | tr '\n' ';' | cut -c1-300)"
  fi
elif [ -n "$MC" ] && [ -d "$MC/data/web" ] && [ "$GIT_OK" -eq 0 ] && [ ! -d "$MC/.git" ]; then
  finding INFO medium coverage - "mailcow checkout has no .git directory - webroot drift could not be checked against upstream" "$META/context.txt" "compare data/web with a clean copy of the same release"
fi

# --- container layer changes
if [ "$QUICK" -eq 0 ]; then
  for svc in "${!SVC[@]}"; do
    c="${SVC[$svc]}"
    docker diff "$c" 2>/dev/null \
      | grep -avE ' /(proc|sys|dev|run|tmp|var/log|var/run|var/tmp|var/cache|var/spool/postfix|var/mail|var/vmail|var/lib/(clamav|rspamd|redis|mysql|unbound|dovecot|php|sogo)|etc/(resolv\.conf|hosts|hostname|mtab)|usr/local/lib/site_perl)' \
      | sed "s|^|$svc |" >> "$FSD/container_diff.txt"
  done
  if [ -s "$FSD/container_diff.txt" ]; then
    # Executable paths and the /etc files that grant persistence. The entrypoints themselves envsubst two dovecot
    # scripts and re-group postfix's setgid tools on every start; those are still content-scanned below.
    grep -aE ' [AC] (/(usr/(local/)?)?s?bin/|/usr/lib(exec)?/[^ ]*\.(so[.0-9]*|py|pl|sh)$|/etc/(ld\.so\.preload|ld\.so\.conf|passwd|shadow|sudoers|cron|crontabs|profile|profile\.d|bash\.bashrc|rc\.local|init\.d|supervisor|systemd))' \
      "$FSD/container_diff.txt" > "$FSD/container_diff_exec.txt"
    grep -avE '^(dovecot-mailcow C /usr/local/bin/(maildir_gc|optimize-fts)\.sh|postfix-mailcow C /usr/sbin/post(drop|queue|log)|postfix-mailcow C /usr/lib/postfix/libpostfix-[a-z]+\.so|rspamd-mailcow A /usr/lib/rspamd/cjson\.so)$' \
      "$FSD/container_diff_exec.txt" > "$FSD/container_diff_binaries.txt"
    # Before 2026-11 dovecot's entrypoint also sets the mode of the sync-job runner: ignored only while the content is
    # the checkout's own copy, which the drift check above compares with git
    runner=/usr/local/bin/imapsync_runner.pl; runner_src="$MC/data/Dockerfiles/dovecot/imapsync_runner.pl"
    if grep -qxF "dovecot-mailcow C $runner" "$FSD/container_diff_binaries.txt" && stock_file "$runner_src" \
      && docker exec "$C_DOVECOT" cat "$runner" 2>/dev/null </dev/null | cmp -s - "$runner_src"; then
      grep -vxF "dovecot-mailcow C $runner" "$FSD/container_diff_binaries.txt" > "$FSD/container_diff_binaries.tmp"
      mv -f "$FSD/container_diff_binaries.tmp" "$FSD/container_diff_binaries.txt"
    fi
    [ -s "$FSD/container_diff_binaries.txt" ] && finding HIGH medium filesystem T1554 \
      "Executables or persistence files added or changed inside running containers ($(wc -l < "$FSD/container_diff_binaries.txt"))" \
      "$FSD/container_diff_binaries.txt" "$(head -3 "$FSD/container_diff_binaries.txt" | tr '\n' ';' | cut -c1-300)"
    while read -r svc op path; do
      [ -n "${SVC[$svc]:-}" ] || continue
      printf '### %s %s %s\n' "$svc" "$op" "$path"
      timeout 20 docker exec "${SVC[$svc]}" sh -c 'f="$1"; [ -f "$f" ] || exit 0; [ "$(head -c4 "$f" | tr -d "\0")" = "$(printf "\177ELF")" ] && { echo "<ELF $(wc -c < "$f") bytes>"; exit 0; }; head -c 1048576 "$f"' _ "$path" 2>/dev/null
    done < "$FSD/container_diff_exec.txt" > "$FSD/container_diff_exec_content.txt"
    scan_file "container-changed-executables" "$FSD/container_diff_exec_content.txt" filesystem
    grep -aE ' [AC] .*/\.[^/]+$' "$FSD/container_diff.txt" > "$FSD/container_diff_hidden.txt"
    [ -s "$FSD/container_diff_hidden.txt" ] && finding HIGH medium filesystem T1564.001 \
      "Hidden files added inside containers ($(wc -l < "$FSD/container_diff_hidden.txt"))" \
      "$FSD/container_diff_hidden.txt" "$(head -3 "$FSD/container_diff_hidden.txt" | tr '\n' ';' | cut -c1-300)"
  fi
  # setuid binaries inside containers: none of the mail images need one beyond the packaged set
  for svc in "${!SVC[@]}"; do
    c="${SVC[$svc]}"
    [ "$(docker inspect -f '{{.State.Running}}' "$c" 2>/dev/null)" = "true" ] || continue
    timeout 180 docker exec "$c" sh -c 'find / -xdev -type f \( -perm -4000 -o -perm -2000 \) -exec ls -la {} \; 2>/dev/null' \
      | sed "s|^|$svc |" >> "$FSD/setuid_containers.txt" 2>>"$ERR"
  done
  grep -avE '/(bin|sbin|usr/bin|usr/sbin|usr/lib)/(su|sudo|mount|umount|passwd|chsh|chfn|newgrp|gpasswd|ping|ping6|dovecot/[a-z-]+|postdrop|postqueue|postlog|ssh-keysign|unix_chkpwd|pam_extrausers_chkpwd|start-stop-daemon|busybox|bwrap|chage|expiry|wall|write|crontab|ssh-agent|dotlockfile|mysql/plugin/auth_pam_tool_dir/auth_pam_tool)$' \
    "$FSD/setuid_containers.txt" 2>/dev/null > "$FSD/setuid_unexpected.txt"
  [ -s "$FSD/setuid_unexpected.txt" ] && finding HIGH medium filesystem T1548.001 \
    "Unexpected setuid/setgid binaries inside containers" "$FSD/setuid_unexpected.txt" "$(head -3 "$FSD/setuid_unexpected.txt" | tr '\n' ';' | cut -c1-300)"
fi

# --- supplied hashes in the socket volume
if [ -n "$SOCKV" ] && [ -d "$SOCKV" ] && command -v sha256sum >/dev/null 2>&1; then
  find "$SOCKV" -maxdepth 2 -type f -size -64M 2>/dev/null | head -50 | xargs -r sha256sum > "$FSD/socket_volume_hashes.txt" 2>/dev/null
  for h in ${IOC_HASHES[@]+"${IOC_HASHES[@]}"}; do
    grep -aiq "$h" "$FSD/socket_volume_hashes.txt" 2>/dev/null && finding CRITICAL high staged-tooling T1105 \
      "File matching indicator hash $h" "$FSD/socket_volume_hashes.txt" ""
  done
fi

# ================================================================== host persistence
say "host persistence"
{
  echo "== passwd"; cat /etc/passwd
  echo; echo "== uid 0 accounts"; awk -F: '$3==0{print}' /etc/passwd
  echo; echo "== shadow last-change (names only)"; awk -F: '{print $1" "$3}' /etc/shadow 2>/dev/null
  echo; echo "== sudoers.d"; ls -la /etc/sudoers.d 2>/dev/null; grep -rhavE '^\s*(#|$)' /etc/sudoers /etc/sudoers.d 2>/dev/null
  echo; echo "== docker group"; getent group docker
} > "$HOSTD/accounts.txt" 2>>"$ERR"
awk -F: '$3==0 && $1!="root"{print $1}' /etc/passwd | while read -r u; do
  finding CRITICAL high host-persistence T1136.001 "Second UID 0 account on the host: $u" "$HOSTD/accounts.txt" ""
done
awk -F: '$3>=1000 && $7 !~ /(nologin|false)$/ {print $1" "$3" "$7}' /etc/passwd > "$HOSTD/interactive_users.txt"
getent group docker 2>/dev/null | awk -F: '{print $4}' | tr ',' '\n' | grep -av '^$' | while read -r u; do
  finding MEDIUM low host-persistence T1078.003 "User '$u' is in the docker group - equivalent to root on this host" "$HOSTD/accounts.txt" ""
done

for f in /root/.ssh/authorized_keys /root/.ssh/authorized_keys2 /home/*/.ssh/authorized_keys /home/*/.ssh/authorized_keys2; do
  [ -f "$f" ] || continue
  { echo "== $f"; stat -c '%A %U:%G %y' "$f"; cat "$f"; echo; } >> "$HOSTD/authorized_keys.txt"
  while read -r line; do
    case "$line" in ''|\#*) continue;; esac
    cmt=$(printf '%s' "$line" | awk '{print $3}')
    if [ -n "$(find "$f" -newermt "$SINCE" 2>/dev/null)" ]; then
      finding HIGH medium host-persistence T1098.004 "authorized_keys modified since $SINCE: $f" "$HOSTD/authorized_keys.txt" "key comment=${cmt:-none} mtime=$(stat -c '%y' "$f")"
      break
    fi
  done < "$f"
  grep -aqE 'command=|no-pty|permitopen' "$f" && finding MEDIUM medium host-persistence T1098.004 \
    "authorized_keys entry carries forced-command or tunnel options: $f" "$HOSTD/authorized_keys.txt" "$(grep -aE 'command=|permitopen' "$f" | head -1 | cut -c1-200)"
done

[ -s /etc/ld.so.preload ] && finding CRITICAL high host-persistence T1574.006 \
  "/etc/ld.so.preload is populated" "/etc/ld.so.preload" "$(cat /etc/ld.so.preload)"
{ ls -la --time-style=full-iso /etc/profile.d /etc/rc.d 2>/dev/null; echo; cat /etc/rc.local 2>/dev/null; } > "$HOSTD/startup_files.txt" 2>&1
find /etc/profile.d /etc/bashrc /root/.bashrc /root/.bash_profile /etc/rc.local -newermt "$SINCE" 2>/dev/null > "$HOSTD/startup_recent.txt"
[ -s "$HOSTD/startup_recent.txt" ] && finding MEDIUM low host-persistence T1546.004 \
  "Shell startup files modified since $SINCE" "$HOSTD/startup_recent.txt" "$(tr '\n' ';' < "$HOSTD/startup_recent.txt" | cut -c1-250)"

for h in /root/.bash_history /home/*/.bash_history /root/.mysql_history; do
  [ -f "$h" ] || continue
  cp -p "$h" "$HOSTD/hist_$(safe "$h").txt" 2>/dev/null
  scan_file "history-$(basename "$(dirname "$h")")" "$HOSTD/hist_$(safe "$h").txt" host-ioc
done
{ getenforce 2>/dev/null; sestatus 2>/dev/null; auditctl -l 2>/dev/null; } > "$HOSTD/selinux_audit.txt" 2>&1
grep -aqi '^Disabled' "$HOSTD/selinux_audit.txt" && finding LOW low host-hardening T1562.001 \
  "SELinux is disabled on this host" "$HOSTD/selinux_audit.txt" ""
{ last -Fw 2>/dev/null | head -200; echo; echo "== failed"; lastb -Fw 2>/dev/null | head -100; } > "$HOSTD/logins.txt"

# ================================================================== logs
say "log hunt: Redis, container logs, SOGo, nginx, dovecot, postfix, host"
mkdir -p "$LOGD/redis" "$LOGD/containers"

# --- Redis: the mailcow UI audit trail lives here and nowhere else
if rc PING 2>/dev/null | gq PONG; then
  rc INFO keyspace > "$LOGD/redis/info_keyspace.txt"
  rc --scan --count 1000 2>/dev/null | head -100000 > "$LOGD/redis/keys_all.txt"
  finding INFO high log-source - "Redis reachable: $(wc -l < "$LOGD/redis/keys_all.txt") keys inventoried" "$LOGD/redis/keys_all.txt" ""
  KNOWN_LISTS="API_LOG SOGO_LOG AUTODISCOVER_LOG NETFILTER_LOG WATCHDOG_LOG ACME_LOG DOVECOT_MAILLOG POSTFIX_MAILLOG RL_LOG RSPAMD_LOG MAILCOW_LOG CLAMD_LOG"
  for k in $KNOWN_LISTS; do
    t=$(rc TYPE "$k"); [ "$t" = "list" ] || continue
    rc LRANGE "$k" 0 -1 > "$LOGD/redis/list_$k.txt"
    [ -s "$LOGD/redis/list_$k.txt" ] && scan_file "redis-$k" "$LOGD/redis/list_$k.txt" redis-log
  done
  # any other list key, and any key that is not part of the known mailcow/rspamd namespace
  grep -avE '^(RS|rs_|fuzzy|BAYES|bayes|RSPAMD|rspamd|[0-9a-f]{20,}$)' "$LOGD/redis/keys_all.txt" \
    | grep -avxE "$(printf '%s|' $KNOWN_LISTS | sed 's/|$//')" | head -800 > "$LOGD/redis/keys_of_interest.txt"
  awk '{print "TYPE "$0}' "$LOGD/redis/keys_of_interest.txt" | "${RCLI[@]}" 2>>"$ERR" | tr -d '\r' > "$LOGD/redis/keys_of_interest.types"
  paste "$LOGD/redis/keys_of_interest.txt" "$LOGD/redis/keys_of_interest.types" > "$LOGD/redis/keys_typed.tsv"
  while IFS=$'\t' read -r k t; do
    [ -n "$k" ] || continue
    case "$t" in
      list) n=$(rc LLEN "$k"); [ "${n:-0}" -gt 0 ] || continue
            rc LRANGE "$k" 0 -1 > "$LOGD/redis/list_$(safe "$k").txt"
            scan_file "redis-$k" "$LOGD/redis/list_$(safe "$k").txt" redis-log;;
      string) v=$(rc GET "$k" | head -c 4000); printf '%s\t%s\n' "$k" "$v" >> "$LOGD/redis/strings.txt";;
      hash) { printf '== %s\n' "$k"; rc HGETALL "$k" | head -c 65536; echo; } >> "$LOGD/redis/hashes.txt";;
    esac
  done < "$LOGD/redis/keys_typed.tsv"
  [ -s "$LOGD/redis/strings.txt" ] && scan_file "redis-strings" "$LOGD/redis/strings.txt" redis-log
  [ -s "$LOGD/redis/hashes.txt" ] && scan_file "redis-hashes" "$LOGD/redis/hashes.txt" redis-log

  # Redis itself: CONFIG SET dir/dbfilename + SAVE writes a file anywhere, a rogue master pushes modules
  { echo "== CONFIG GET dir"; rc CONFIG GET dir; echo "== CONFIG GET dbfilename"; rc CONFIG GET dbfilename
    echo "== INFO replication"; rc INFO replication; echo "== MODULE LIST"; rc MODULE LIST
    echo "== ACL LIST"; rc ACL LIST | sed -E 's/#[0-9a-f]{64}/#<redacted>/g; s/>[^ ]+/><redacted>/g'; } > "$LOGD/redis/server_posture.txt" 2>>"$ERR"
  r_dir=$(rc CONFIG GET dir | sed -n 2p); r_dbf=$(rc CONFIG GET dbfilename | sed -n 2p)
  # Redis 7 refuses CONFIG SET dir and MODULE LOAD at runtime unless these are switched back on
  for rk in enable-protected-configs enable-module-command enable-debug-command; do
    rv=$(rc CONFIG GET "$rk" | sed -n 2p); printf '%s %s\n' "$rk" "$rv" >> "$LOGD/redis/server_posture.txt"
    case "$rv" in yes|local) finding HIGH high redis-persistence T1505 "Redis allows $rk ($rv)" "$LOGD/redis/server_posture.txt" \
      "mailcow keeps Redis 7's default (no); with it on, anyone holding the password can move the dump file or load native modules";; esac
  done
  if [ -n "$r_dir" ] && { [ "$r_dir" != "/data" ] || [ "$r_dbf" != "dump.rdb" ]; }; then
    finding CRITICAL high redis-persistence T1505 "Redis persistence redirected to $r_dir/$r_dbf" "$LOGD/redis/server_posture.txt" \
      "mailcow's Redis saves /data/dump.rdb; CONFIG SET dir/dbfilename followed by SAVE is the classic way to drop cron files, SSH keys or webshells"
  fi
  r_role=$(rc INFO replication | awk -F: '/^role:/{print $2}')
  if [ "$r_role" = "slave" ]; then
    r_master=$(rc INFO replication | awk -F: '/^master_host:/{h=$2} /^master_port:/{p=$2} END{print h":"p}')
    if [ -n "$(conf_get REDISMASTERPASS)" ]; then
      finding INFO high redis-persistence - "Redis replicates from $r_master (REDISMASTERPASS is set)" "$LOGD/redis/server_posture.txt" "confirm the master is your mailcow primary"
    else
      finding HIGH high redis-persistence T1505 "Redis replicates from $r_master without a configured master" "$LOGD/redis/server_posture.txt" \
        "REPLICAOF to an attacker's server overwrites the data set and can push a malicious module"
    fi
  fi
  r_mods=$(rc MODULE LIST | grep -av '^$' | head -6 | tr '\n' ' ')
  [ -n "$r_mods" ] && finding CRITICAL high redis-persistence T1505 "Redis has loaded modules" "$LOGD/redis/server_posture.txt" "$r_mods- mailcow loads none; a module runs native code inside Redis"
  r_users=$(rc ACL LIST | awk '{print $2}' | grep -avxE 'default|quota_notify' | tr '\n' ' ')
  [ -n "$r_users" ] && finding HIGH medium redis-persistence T1136 "Unexpected Redis ACL user(s): $r_users" "$LOGD/redis/server_posture.txt" "mailcow defines only default and quota_notify"

  # quarantine notifications copied or redirected (mailcow UI: Quarantine settings)
  for qk in Q_BCC Q_REDIRECT; do
    v=$(rc GET "$qk" 2>/dev/null); [ -n "$v" ] || continue
    printf '%s\t%s\n' "$qk" "$v" >> "$LOGD/redis/quarantine_routing.txt"
    ext=""; for a in $(printf '%s' "$v" | tr ',;' '  '); do
      if declare -F is_external >/dev/null; then is_external "$a" && ext="$ext $a"; else ext="$ext $a"; fi
    done
    if [ -n "$ext" ]; then
      finding HIGH medium mailflow-persistence T1114.003 "Quarantine notifications are ${qk#Q_}-ed to address(es) outside the organisation:$ext" "$LOGD/redis/quarantine_routing.txt" \
        "notifications carry sender, subject and release links for held mail"
    else
      finding LOW low mailflow-persistence T1114.003 "Quarantine notifications are ${qk#Q_}-ed to $v" "$LOGD/redis/quarantine_routing.txt" "internal address - confirm it is intended"
    fi
  done

  # active markup in the UI texts that mailcow renders on its login page and every admin page
  { for uk in UI_FOOTER UI_ANNOUNCEMENT_TEXT UI_IMPRESS; do printf '== %s\n%s\n' "$uk" "$(rc GET "$uk" 2>/dev/null)"; done
    printf '== UI_TEXTS\n'; rc HGETALL UI_TEXTS 2>/dev/null; } > "$LOGD/redis/ui_texts.txt"
  ui_js=$(grep -aiE '<script|javascript:|<iframe|<object|<embed|srcdoc|<[a-z]+[^>]*[[:space:]]on[a-z]+[[:space:]]*=' "$LOGD/redis/ui_texts.txt" | head -2 | tr '\n' ' ' | cut -c1-250)
  [ -n "$ui_js" ] && finding CRITICAL high ui-injection T1059.007 "mailcow UI customisation texts carry active script" "$LOGD/redis/ui_texts.txt" \
    "$ui_js - runs in every visitor's and administrator's browser session"

  # Fail2ban allow-list: a public network here can never be banned
  rc HKEYS F2B_WHITELIST > "$LOGD/redis/f2b_whitelist.txt" 2>>"$ERR"
  f2b_pub=$(while read -r n; do is_public_addr "$n" && printf '%s ' "$n"; done < "$LOGD/redis/f2b_whitelist.txt")
  [ -n "$f2b_pub" ] && finding MEDIUM low defense-evasion T1562.004 "Fail2ban allow-list exempts public address(es) from banning: $f2b_pub" "$LOGD/redis/f2b_whitelist.txt" \
    "brute force from these sources is never blocked - confirm each is your own infrastructure"

  # the specific audit questions: who ever created a sync job, and who failed to log in
  if [ -s "$LOGD/redis/list_API_LOG.txt" ] || ls "$LOGD"/redis/list_*.txt >/dev/null 2>&1; then
    grep -ahiE 'syncjob|custom_params|"add".*"mailbox"|"edit".*"syncjob"|"delete".*"syncjob"' "$LOGD"/redis/list_*.txt 2>/dev/null > "$LOGD/redis/ui_syncjob_calls.txt"
    if [ -s "$LOGD/redis/ui_syncjob_calls.txt" ]; then
      finding HIGH medium audit-log T1053 \
        "$(wc -l < "$LOGD/redis/ui_syncjob_calls.txt") sync-job API/UI call(s) in the mailcow audit log - review every caller and IP" \
        "$LOGD/redis/ui_syncjob_calls.txt" "$(head -1 "$LOGD/redis/ui_syncjob_calls.txt" | cut -c1-300)"
      decode_blobs "$LOGD/redis/ui_syncjob_calls.txt" "$LOGD/redis/ui_syncjob_decoded.txt" \
        && finding CRITICAL high audit-log T1059.004 "Base64 payload decoded out of a logged sync-job call" "$LOGD/redis/ui_syncjob_decoded.txt" \
           "$(head -4 "$LOGD/redis/ui_syncjob_decoded.txt" | tr '\n' ' ' | cut -c1-400)"
    fi
    grep -ahiE 'check_login|malformed_username|"danger"' "$LOGD"/redis/list_*.txt 2>/dev/null > "$LOGD/redis/ui_failed_logins.txt"
    if [ -s "$LOGD/redis/ui_failed_logins.txt" ]; then
      grep -ahoE '([0-9]{1,3}\.){3}[0-9]{1,3}' "$LOGD/redis/ui_failed_logins.txt" | sort | uniq -c | sort -rn | head -25 > "$LOGD/redis/ui_failed_login_sources.txt"
      finding INFO high audit-log T1110 "$(wc -l < "$LOGD/redis/ui_failed_logins.txt") failed UI login events; top sources recorded" "$LOGD/redis/ui_failed_login_sources.txt" \
        "$(head -3 "$LOGD/redis/ui_failed_login_sources.txt" | tr '\n' ';')"
    fi
    # administrative UI access from a public address means the panel was internet-reachable
    grep -ahoE '"([0-9]{1,3}\.){3}[0-9]{1,3}"' "$LOGD"/redis/list_*.txt 2>/dev/null | tr -d '"' | sort -u \
      | grep -avE '^(10\.|127\.|192\.168\.|172\.(1[6-9]|2[0-9]|3[01])\.|169\.254\.|0\.)' > "$LOGD/redis/ui_public_sources.txt"
    if [ -s "$LOGD/redis/ui_public_sources.txt" ]; then
      finding HIGH medium exposure T1190 \
        "mailcow UI/API was called from $(wc -l < "$LOGD/redis/ui_public_sources.txt") public address(es)" "$LOGD/redis/ui_public_sources.txt" \
        "$(head -5 "$LOGD/redis/ui_public_sources.txt" | tr '\n' ' ')"
      for ip in ${IOC_IPS[@]+"${IOC_IPS[@]}"}; do
        grep -qxF "$ip" "$LOGD/redis/ui_public_sources.txt" && finding CRITICAL high audit-log T1078 \
          "Indicator address $ip appears in the mailcow UI audit log" "$LOGD/redis/ui_public_sources.txt" ""
      done
    fi
  fi
else
  finding MEDIUM high log-source - "Redis not reachable - the mailcow UI audit log could not be hunted" "$META/errors.log" "this log is capped and volatile; recover it before any container recreation"
fi

# --- container logs
for svc in "${!SVC[@]}"; do
  c="${SVC[$svc]}"
  f="$LOGD/containers/$(safe "$svc").log"
  docker logs -t --since "$SINCE" "$c" 2>&1 | head -c "$MAXLOG" > "$f"
  [ -s "$f" ] || { rm -f "$f"; continue; }
  scan_file "container-$svc" "$f" container-log
done

# --- hook executions: the entrypoints log "Running hook <file>" each time a container starts
grep -aHE 'Running hook' "$LOGD"/containers/*.log 2>/dev/null | sed "s|^$LOGD/containers/||" > "$LOGD/hook_executions.txt"
if [ -s "$LOGD/hook_executions.txt" ]; then
  grep -aoE 'Running hook [^ ]+' "$LOGD/hook_executions.txt" | sort | uniq -c | sort -rn > "$LOGD/hook_executions_count.txt"
  finding HIGH medium config-persistence T1037 "Container entrypoints executed $(wc -l < "$LOGD/hook_executions_count.txt") distinct hook(s) at start-up" \
    "$LOGD/hook_executions.txt" "$(head -3 "$LOGD/hook_executions_count.txt" | tr '\n' ';') - every start re-arms them as root"
fi

# --- SOGo and nginx: traversal, SSO hand-off, draft command channel
NGX="$LOGD/containers/$(safe nginx-mailcow).log"
SGO="$LOGD/containers/$(safe sogo-mailcow).log"
for f in "$NGX" "$SGO"; do
  [ -s "$f" ] || continue
  b=$(basename "$f" .log)
  grep -aiE '%5[Cc]|\.\.%2[Ff]|\\\.\.\\|%2e%2e' "$f" > "$LOGD/${b}_traversal.txt"
  [ -s "$LOGD/${b}_traversal.txt" ] && finding CRITICAL high exploitation T1190 \
    "Path-traversal encodings in $b requests ($(wc -l < "$LOGD/${b}_traversal.txt"))" "$LOGD/${b}_traversal.txt" \
    "$(head -1 "$LOGD/${b}_traversal.txt" | cut -c1-300)"
  grep -aoE '"[^"]*(Chrome/[0-9]+|python-requests|curl/|Go-http|Wget)[^"]*"' "$f" | sort | uniq -c | sort -rn | head -40 > "$LOGD/${b}_user_agents.txt"
  grep -aiE 'python-requests|curl/|Go-http-client|Wget/|libwww|httpx' "$LOGD/${b}_user_agents.txt" > "$LOGD/${b}_tool_agents.txt"
  [ -s "$LOGD/${b}_tool_agents.txt" ] && finding MEDIUM low tooling T1071.001 \
    "Scripted HTTP clients reached the webmail front end" "$LOGD/${b}_tool_agents.txt" "$(head -3 "$LOGD/${b}_tool_agents.txt" | tr '\n' ';' | cut -c1-250)"
done

# --- Dovecot: master-user logins are the signature of reading any mailbox without a password
DVC="$LOGD/containers/$(safe dovecot-mailcow).log"
if [ -s "$DVC" ] || [ -s "$LOGD/redis/list_DOVECOT_MAILLOG.txt" ]; then
  cat "$DVC" "$LOGD/redis/list_DOVECOT_MAILLOG.txt" 2>/dev/null \
    | grep -aiE 'master user|master=|sogo@mailcow\.local|auth-master' > "$LOGD/dovecot_master_logins.txt"
  if [ -s "$LOGD/dovecot_master_logins.txt" ]; then
    n=$(wc -l < "$LOGD/dovecot_master_logins.txt")
    grep -aoE 'user=<[^>]+>' "$LOGD/dovecot_master_logins.txt" | sort | uniq -c | sort -rn | head -30 > "$LOGD/dovecot_master_targets.txt"
    finding HIGH low mailbox-access T1114.002 \
      "$n Dovecot master-user authentication events - SOGo SSO produces these, so verify each against a webmail session" \
      "$LOGD/dovecot_master_logins.txt" "distinct targets recorded in dovecot_master_targets.txt"
  fi
  cat "$DVC" "$LOGD/redis/list_DOVECOT_MAILLOG.txt" 2>/dev/null \
    | grep -aoE 'imap\([^)]+\).*(in=[0-9]+ out=[0-9]+)' | awk -F'out=' '{print $2+0" "$0}' | sort -rn | head -40 > "$LOGD/dovecot_top_imap_sessions.txt"
  [ -s "$LOGD/dovecot_top_imap_sessions.txt" ] && finding INFO high mailbox-access T1114.002 \
    "Largest IMAP sessions by bytes out recorded for bulk-read review" "$LOGD/dovecot_top_imap_sessions.txt" ""
fi

# --- outbound volume per authenticated sender: a taken-over account is most often used to send spam or phishing
PFX="$LOGD/containers/$(safe postfix-mailcow).log"
cat "$PFX" "$LOGD/redis/list_POSTFIX_MAILLOG.txt" 2>/dev/null | grep -aoE 'sasl_username=[^ ,"]+' | cut -d= -f2 \
  | sort | uniq -c | sort -rn | head -40 > "$LOGD/postfix_sasl_senders.txt"
if [ -s "$LOGD/postfix_sasl_senders.txt" ]; then
  finding INFO high mailbox-access - "Submissions per authenticated sender recorded" "$LOGD/postfix_sasl_senders.txt" "$(head -3 "$LOGD/postfix_sasl_senders.txt" | tr -s ' ' | tr '\n' ';')"
  awk -v t="$SASL_SEND_BURST" '$1 >= t {print $1" "$2}' "$LOGD/postfix_sasl_senders.txt" | while read -r n u; do
    finding MEDIUM low account-compromise T1078 "$u submitted $n messages in the retained logs" "$LOGD/postfix_sasl_senders.txt" \
      "threshold $SASL_SEND_BURST; newsletters and service accounts send this much too - compare with the account's normal volume"
  done
fi

# --- host logs
for f in /var/log/messages /var/log/secure /var/log/cron /var/log/audit/audit.log /var/log/maillog; do
  [ -r "$f" ] || continue
  tail -c "$MAXLOG" "$f" > "$HOSTD/$(basename "$f").copy" 2>/dev/null && scan_file "host-$(basename "$f")" "$HOSTD/$(basename "$f").copy" host-log
done
# Rotated cron/messages and root's mailbox: cron mails every job's output to root, so the first run of
# a launcher hidden in a cron job may be kept there.
for f in /var/log/cron-* /var/log/messages-* /var/log/cron.*.gz /var/log/syslog.*.gz; do
  [ -r "$f" ] && [ -s "$RE1" ] || continue
  zgrep -ahE -f "$RE1" "$f" 2>/dev/null | head -2000
done > "$HOSTD/rotated_logs_hits.txt"
[ -s "$HOSTD/rotated_logs_hits.txt" ] && finding CRITICAL high host-log T1071 \
  "Supplied indicator in rotated host logs ($(wc -l < "$HOSTD/rotated_logs_hits.txt") lines) - the earliest line dates the activity" "$HOSTD/rotated_logs_hits.txt" \
  "$(sort "$HOSTD/rotated_logs_hits.txt" | head -1 | cut -c1-250)"
for m in /var/spool/mail/root /var/mail/root; do
  [ -r "$m" ] || continue
  tail -c "$MAXLOG" "$m" > "$HOSTD/mail_root.copy" 2>/dev/null && scan_file "host-mail-root" "$HOSTD/mail_root.copy" host-log
  break
done
if command -v journalctl >/dev/null 2>&1; then
  journalctl --since "$SINCE" --no-pager -o short-iso 2>/dev/null | head -c "$MAXLOG" > "$HOSTD/journal.txt"
  [ -s "$HOSTD/journal.txt" ] && scan_file "host-journal" "$HOSTD/journal.txt" host-log
  gzip -f "$HOSTD/journal.txt" 2>/dev/null
fi

# ================================================================== report
say "report"
N_CRIT=$(awk -F'\t' 'NR>1 && $1=="CRITICAL"' "$FINDINGS" | wc -l)
N_HIGH=$(awk -F'\t' 'NR>1 && $1=="HIGH"' "$FINDINGS" | wc -l)
N_MED=$(awk -F'\t' 'NR>1 && $1=="MEDIUM"' "$FINDINGS" | wc -l)
N_LOW=$(awk -F'\t' 'NR>1 && $1=="LOW"' "$FINDINGS" | wc -l)
N_INFO=$(awk -F'\t' 'NR>1 && $1=="INFO"' "$FINDINGS" | wc -l)
if [ "$FULL_LOGS" -eq 0 ]; then
  find "$LOGD" "$HOSTD" -type f -size +8M ! -name '*.gz' 2>/dev/null | while read -r f; do gzip -f "$f" 2>/dev/null; done
fi

sort_findings(){ awk -F'\t' 'NR>1' "$FINDINGS" | awk -F'\t' '
  BEGIN{ o["CRITICAL"]=1; o["HIGH"]=2; o["MEDIUM"]=3; o["LOW"]=4; o["INFO"]=5 }
  { printf "%d\t%s\n", (o[$1]?o[$1]:9), $0 }' | sort -t'	' -k1,1n -k4,4 | cut -f2-; }

R_HOST=$(hostname -f 2>/dev/null || hostname)
R_OS=$( . /etc/os-release 2>/dev/null; echo "${PRETTY_NAME:-unknown}")
R_DB=$(mq 'SELECT 1;' >/dev/null 2>&1 && echo reachable || echo UNREACHABLE)
R_REDIS=$(rc PING 2>/dev/null | gq PONG && echo reachable || echo UNREACHABLE)
R_NCONT=$(wc -l < "$INV/containers.tsv" 2>/dev/null || echo 0)
R_IOCS=$(tr '\n' ' ' < "$META/indicators.txt")
R_GEN=$(date -u +%FT%TZ)
if [ "$N_CRIT" -gt 0 ]; then
  R_VERDICT="COMPROMISE INDICATED"
  R_TEXT="$N_CRIT critical finding(s). Treat the host as compromised until each is explained. Do not kill processes, delete rows or recreate containers before volatile evidence is taken: implant memory, the Redis audit lists and the imapsync table are destroyed by remediation."
elif [ "$N_HIGH" -gt 0 ]; then
  R_VERDICT="REVIEW REQUIRED"
  R_TEXT="No critical finding. $N_HIGH high-severity item(s) need an owner's explanation before the host is called clean."
else
  R_VERDICT="NO CRITICAL OR HIGH FINDINGS"
  R_TEXT="A clean run is evidence of absence only for what was reachable: check the Coverage section for anything that could not be read."
fi
COVERAGE="the installed release against mailcow's published advisories (list of $MC_ADVISORIES_DATE), imapsync rows, schema and command-running options (raw, JSON and legacy custom_params, regextrans2, sync sources), template code in domain-wide footers, database triggers, events, routines, views, UDFs and query-log paths, MariaDB accounts, admins, domain admins, FIDO2 keys, sync-job rights, API keys, app passwords, OAuth clients, identity providers, aliases, BCC and recipient maps, transports, relayhosts, sender ACLs, forwarding hosts, filter allow-lists, Pushover notifications, password-recovery addresses, sieve redirects in the database and on disk, global sieve, mailbox ACL delegation, SOGo profile forwards and {PLAIN} SSO passwords, mailcow.conf posture (static master user, API keys, published ports), image provenance against the compose files, authentication-code drift, nginx includes, PHP auto-prepend, SOGo proxy trust and theme scripts, postfix BCC and mynetworks overrides, unbound forwarders, Redis posture (protected configs, persistence path, replication, modules, ACL users), quarantine notification routing, UI script injection, Fail2ban allow-list, per-sender submission volume, ofelia job labels, host and container cron (two hops deep), systemd units and timers, container configuration, environment and layer diffs, setuid files, shared-volume staging, SOPE product bundles, webroot drift against git and vars.local.inc.php, mailcow hooks by content, magic and inode birth time, hook executions, scheduled container restarts, process argv[0] masquerade across the host and every container, host executables, scripts and symlinks no package owns, back-dated files, socket owners failing package verification, listeners on Docker bridge gateways, SSH banners from non-packaged listeners, live sockets and port 465 egress, Redis lists including the mailcow UI audit log, container logs, SOGo/nginx traversal patterns, Dovecot master-user logins, host logs, rotated logs, root's mailbox and shell histories, plus every supplied indicator."
coverage_gaps(){
  [ "$QUICK" -eq 1 ] && echo "--quick was used: container layer diffs, setuid sweeps and the vmail sieve/ACL walk were skipped."
  [ -s "$ERR" ] && echo "$(wc -l < "$ERR") tool error(s) recorded in 00_meta/errors.log - check for skipped sources."
  [ "$R_DB" = reachable ] || echo "The database was unreachable: every DB-backed persistence check was skipped."
  [ -n "$MC_RELEASE" ] || echo "The mailcow release could not be determined: it was not compared with the published advisories."
  [ "$R_REDIS" = reachable ] || echo "Redis was unreachable: the mailcow UI audit log was not hunted."
  return 0
}
TRIAGE=( "Any CRITICAL in db-persistence, redis-persistence, process-masquerade, config-persistence, credential-access, webshell, ui-injection, host-implant, lateral-movement or c2-egress: active persistence, credential capture or a live implant."
         "db-schema: an altered imapsync.custom_params column survives container recreation and image updates."
         "mailflow-persistence and mailbox-access: aliases, BCC maps, sieve redirects, quarantine routing and folder delegation copy or expose mail silently; confirm each with its owner before removing - deleting a legitimate one breaks routing."
         "MEDIUM and LOW entries are leads, not verdicts. Each states what a benign explanation would look like." )

md_cell(){ sed -e 's/|/\\|/g' -e 's/</\&lt;/g' -e 's/>/\&gt;/g'; }
{
  echo "# mailcow threat hunt report"
  echo
  echo "_${MCTH_NAME} ${MCTH_VERSION} - open source by [${MCTH_VENDOR}](${MCTH_URL})_"
  echo
  echo "| | |"
  echo "|---|---|"
  printf '| Host | %s |\n' "$R_HOST"
  printf '| OS | %s |\n' "$R_OS"
  printf '| mailcow | %s, version %s, project `%s` |\n' "${MC:-not found}" "${R_MCVER:-unknown}" "$PROJ"
  printf '| Containers | %s in project |\n' "$R_NCONT"
  printf '| Window | since %s |\n' "$SINCE"
  printf '| Database / Redis | %s / %s |\n' "$R_DB" "$R_REDIS"
  printf '| Indicators | %s |\n' "$R_IOCS"
  printf '| Run | %s (UTC), id %s |\n' "$R_GEN" "$TS"
  echo
  echo "## Verdict: $R_VERDICT"
  echo
  echo "| CRITICAL | HIGH | MEDIUM | LOW | INFO |"
  echo "|---|---|---|---|---|"
  echo "| $N_CRIT | $N_HIGH | $N_MED | $N_LOW | $N_INFO |"
  echo
  echo "$R_TEXT"
  echo
  echo "## Findings"
  echo
  echo "| # | Severity | Confidence | Category | ATT&CK | Finding | Evidence |"
  echo "|---|---|---|---|---|---|---|"
  sort_findings | md_cell | awk -F'\t' '{ printf "| %d | %s | %s | %s | %s | %s | `%s` |\n", NR,$1,$2,$3,$4,$5,$6 }'
  echo
  echo "## Detail"
  echo
  sort_findings | md_cell | awk -F'\t' '$7!="" { printf "%d. **[%s] %s**  \n   %s  \n   evidence: `%s`\n", NR,$1,$5,$7,$6 }'
  echo
  echo "## Coverage"
  echo
  echo "$COVERAGE"
  echo
  coverage_gaps | sed 's/^/- /'
  echo
  echo "## Triage order"
  echo
  for i in "${!TRIAGE[@]}"; do echo "$((i+1)). ${TRIAGE[$i]}"; done
  echo
  echo "---"
  echo "Generated $R_GEN by [${MCTH_NAME}](${MCTH_REPO}) ${MCTH_VERSION}, open source by [${MCTH_VENDOR}](${MCTH_URL}). Read-only: nothing on this host was changed."
} > "$OUT/REPORT.md"

h(){ printf '%s' "$1" | html_esc; }
# Kit mark: a mail letter on the hunting shield, under the lens
mcth_logo(){ cat <<'SVG'
<svg xmlns="http://www.w3.org/2000/svg" width="44" height="44" class="logo" viewBox="0 0 256 256" role="img" aria-labelledby="mcth-t">
  <title id="mcth-t">MailCow Threat Hunting Toolkit</title>
  <defs>
    <linearGradient id="mcth-shield" x1="0" y1="0" x2="0" y2="1">
      <stop offset="0" stop-color="#1a2440"/>
      <stop offset="1" stop-color="#0b1020"/>
    </linearGradient>
    <linearGradient id="mcth-edge" x1="0" y1="0" x2="1" y2="1">
      <stop offset="0" stop-color="#4cc9f0"/>
      <stop offset="1" stop-color="#4361ee"/>
    </linearGradient>
  </defs>
  <path d="M128 12 L224 48 V120 C224 180 184 224 128 244 C72 224 32 180 32 120 V48 Z"
        fill="url(#mcth-shield)" stroke="url(#mcth-edge)" stroke-width="8" stroke-linejoin="round"/>
  <rect x="56" y="70" width="128" height="88" rx="10" fill="#e6ebf5"/>
  <path d="M66 152 L108 118 M174 152 L132 118" fill="none" stroke="#a3b0cc" stroke-width="6" stroke-linecap="round"/>
  <path d="M60 76 L120 122 L180 76" fill="none" stroke="#1a2440" stroke-width="8" stroke-linejoin="round" stroke-linecap="round"/>
  <circle cx="164" cy="160" r="32" fill="#0b1020" stroke="#4cc9f0" stroke-width="10"/>
  <circle cx="164" cy="160" r="9" fill="#ff5c7a"/>
  <path d="M187 183 L208 204" stroke="#4cc9f0" stroke-width="14" stroke-linecap="round"/>
</svg>
SVG
}
# Evidence is embedded so the report reads without the package; the caps keep the page openable on a big host
EV_FILE_MAX=262144
EV_TOTAL_MAX=33554432
EV_DIR_MAX=500
EV_LEFT=$EV_TOTAL_MAX
OUT_REAL=$(readlink -f "$OUT")
# path<TAB>finding numbers, one line per evidence path in report order; errors.log joins when it has content
ev_index(){
  { sort_findings | awk -F'\t' '{ print $6 "\t" NR }'; [ -s "$ERR" ] && printf '%s\t\n' "${ERR#"$OUT"/}"; } \
    | awk -F'\t' '$1!="" && $1!="-" { if (!($1 in r)) { o[++n]=$1; r[$1]="" } if ($2!="") r[$1]=r[$1] (r[$1]==""?"":" ") $2 }
      END { for (i=1;i<=n;i++) print o[i] "\t" r[o[i]] }'
}
# 0 when the evidence path resolves to something inside the package (no absolute paths, .. or symlink escapes)
ev_inside(){
  local real
  case "$1" in /*|*..*) return 1;; esac
  real=$(readlink -f "$OUT/$1" 2>/dev/null) || return 1
  case "$real" in "$OUT_REAL"/*) return 0;; *) return 1;; esac
}
ev_note(){ printf '<p class="evn">%s</p>\n' "$(h "$1")"; }
# text on stdin -> escaped <pre>, at most EV_FILE_MAX bytes and what is left of the page budget
ev_pre(){
  local total="$1" cap=$EV_FILE_MAX
  [ "$EV_LEFT" -lt "$cap" ] && cap=$EV_LEFT
  printf '<pre>'; head -c "$cap" | html_esc; printf '</pre>\n'
  EV_LEFT=$((EV_LEFT - (total < cap ? total : cap)))
  [ "$total" -gt "$cap" ] && ev_note "Truncated: first $cap of $total bytes shown. The full file is in the evidence package."
  return 0
}
ev_file(){
  local f="$1" size
  size=$(stat -c %s "$f" 2>/dev/null || echo 0)
  if [ "$size" -eq 0 ]; then ev_note "Empty file."
  elif ! grep -Iq '' "$f" 2>/dev/null; then ev_note "Binary file, $size bytes, sha256 $(sha256sum "$f" | cut -d' ' -f1). Not shown."
  elif [ "$EV_LEFT" -le 0 ]; then ev_note "Not embedded: the report size budget is spent. Open it in the evidence package."
  else ev_pre "$size" < "$f"; fi
}
ev_body(){
  local p="$1" f="$OUT/$1"
  if ! ev_inside "$p"; then ev_note "Outside the evidence package (a host path) or missing: not embedded."
  elif [ -d "$f" ]; then ev_pre 0 < <(find "$f" -maxdepth 3 -printf '%y %10s  %P\n' 2>/dev/null | sort -k3 | head -n "$EV_DIR_MAX")
  elif [ -f "$f" ]; then ev_file "$f"
  elif [ -f "$f.gz" ] && ev_inside "$p.gz"; then
    ev_note "Compressed in the package as $p.gz; decompressed below."
    if [ "$EV_LEFT" -gt 0 ]; then ev_pre "$(zcat "$f.gz" 2>/dev/null | wc -c)" < <(zcat "$f.gz" 2>/dev/null)
    else ev_note "Not embedded: the report size budget is spent. Open it in the evidence package."; fi
  else ev_note "Not present in the evidence package."
  fi
  return 0
}
ev_link_errors(){ local n; n=$(ev_index | awk -F'\t' -v p="${ERR#"$OUT"/}" '$1==p { print NR; exit }'); [ -n "$n" ] && sed "s|00_meta/errors.log|<a href=\"#ev-$n\">&</a>|" || cat; }
ev_size(){
  local f="$OUT/$1"
  ev_inside "$1" || return 0
  if [ -f "$f" ]; then printf '%s bytes' "$(stat -c %s "$f")"
  elif [ -d "$f" ]; then printf 'directory'
  elif [ -f "$f.gz" ]; then printf '%s bytes gzip' "$(stat -c %s "$f.gz")"; fi
}
ev_refs(){ local n out=""; for n in $1; do out+="<a href=\"#f-$n\">#$n</a> "; done; printf '%s' "${out% }"; }
ev_section(){
  local i=0 p refs
  while IFS=$'\t' read -r p refs; do
    i=$((i+1))
    printf '<details class="ev" id="ev-%d"><summary><code>%s</code>' "$i" "$(h "$p")"
    printf ' <span class="evr">%s</span>' "$(ev_size "$p")"
    [ -n "$refs" ] && printf ' <span class="evr">finding %s</span>' "$(ev_refs "$refs")"
    printf '</summary>\n'; ev_body "$p"; printf '</details>\n'
  done < <(ev_index)
}
{
  cat <<HTML
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; img-src data:">
<meta name="generator" content="$(h "$MCTH_NAME $MCTH_VERSION")">
<title>mailcow threat hunt - $(h "$R_HOST") - $(h "$TS")</title>
<style>
:root{
  --bg:#0b1020; --surface:#121a2e; --surface-2:#1a2440; --border:#2a3658; --text:#e6ebf5; --muted:#a3b0cc;
  --accent:#4cc9f0; --crit:#ff5c7a; --high:#ff9f43; --med:#ffd166; --low:#7dd3fc; --info:#a3b0cc; --on-badge:#0b1020;
  --s1:4px; --s2:8px; --s3:12px; --s4:16px; --s5:24px; --s6:32px; --s7:48px;
  --r:8px; --font:system-ui,-apple-system,"Segoe UI",Roboto,Ubuntu,sans-serif; --mono:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;
  --fs-s:13px; --fs-m:15px; --fs-l:20px; --fs-xl:28px;
}
@media (prefers-color-scheme: light){:root{--bg:#f6f8fc;--surface:#fff;--surface-2:#eef2f9;--border:#d5dceb;--text:#121a2e;--muted:#4a5878;--accent:#0369a1;--crit:#b4123a;--high:#b45309;--med:#8a6a00;--low:#0369a1;--info:#4a5878;--on-badge:#fff}}
@media print{:root{--bg:#fff;--surface:#fff;--surface-2:#f2f2f2;--border:#ccc;--text:#000;--muted:#333}.controls{display:none}.ev pre{max-height:none}}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--text);font:var(--fs-m)/1.5 var(--font)}
header,main,footer{max-width:1440px;margin:0 auto;padding:var(--s4)}
header{display:flex;flex-direction:column;gap:var(--s2);border-bottom:1px solid var(--border)}
.title{display:flex;align-items:center;gap:var(--s3)}
.logo{flex:none;width:44px;height:44px}
.brand{color:var(--accent);font-weight:700;letter-spacing:.08em;text-transform:uppercase;font-size:var(--fs-s)}
.brand a{color:inherit;text-decoration:none}
h1{font-size:var(--fs-xl);margin:0}
h2{font-size:var(--fs-l);margin:var(--s6) 0 var(--s3)}
a{color:var(--accent)}
a:hover{text-decoration:underline}
a:focus-visible,button:focus-visible,input:focus-visible{outline:2px solid var(--accent);outline-offset:2px}
.meta{display:grid;grid-template-columns:1fr;gap:var(--s1) var(--s4);margin:var(--s4) 0 0;padding:0}
.meta div{display:flex;gap:var(--s2)}
.meta dt{color:var(--muted);min-width:128px}
.meta dd{margin:0;word-break:break-word}
.verdict{margin-top:var(--s5);padding:var(--s4);border-radius:var(--r);background:var(--surface);border-left:4px solid var(--info)}
.verdict.crit{border-left-color:var(--crit)} .verdict.high{border-left-color:var(--high)} .verdict.ok{border-left-color:var(--low)}
.verdict strong{display:block;font-size:var(--fs-l);margin-bottom:var(--s1)}
.cards{display:grid;grid-template-columns:repeat(2,1fr);gap:var(--s3);margin-top:var(--s4)}
.card{background:var(--surface);border:1px solid var(--border);border-radius:var(--r);padding:var(--s3) var(--s4)}
.card .n{font-size:var(--fs-xl);font-weight:700}
.card .l{color:var(--muted);font-size:var(--fs-s)}
.controls{display:flex;flex-wrap:wrap;gap:var(--s2);margin:var(--s3) 0}
.controls button,.controls input{font:inherit;color:var(--text);background:var(--surface);border:1px solid var(--border);border-radius:var(--r);padding:var(--s2) var(--s3);min-height:40px}
.controls button{cursor:pointer}
.controls button:hover{background:var(--surface-2)}
.controls button:active{transform:translateY(1px)}
.controls button[aria-pressed="true"]{border-color:var(--accent);background:var(--surface-2)}
.controls button:disabled{opacity:.5;cursor:not-allowed}
.controls input{flex:1;min-width:200px}
.table-wrap{overflow-x:auto;border:1px solid var(--border);border-radius:var(--r)}
table{border-collapse:collapse;width:100%;font-size:var(--fs-s)}
th,td{text-align:left;vertical-align:top;padding:var(--s2) var(--s3);border-bottom:1px solid var(--border)}
th{background:var(--surface-2);position:sticky;top:0}
tr.f:hover td{background:var(--surface)}
td.d{color:var(--muted);word-break:break-word;max-width:640px}
td.nw{white-space:nowrap}
code{font-family:var(--mono);font-size:12px;word-break:break-all}
.b{display:inline-block;min-width:72px;text-align:center;padding:2px var(--s2);border-radius:4px;font-weight:700;font-size:12px;color:var(--on-badge)}
.CRITICAL{background:var(--crit)} .HIGH{background:var(--high)} .MEDIUM{background:var(--med)} .LOW{background:var(--low)} .INFO{background:var(--info)}
ul.c{padding-left:var(--s5)}
a.evl{text-decoration:none}
a.evl:hover code,a.evl:focus-visible code{text-decoration:underline}
.ev{background:var(--surface);border:1px solid var(--border);border-radius:var(--r);margin:0 0 var(--s2)}
.ev summary{cursor:pointer;padding:var(--s2) var(--s3);display:flex;flex-wrap:wrap;gap:var(--s1) var(--s3);align-items:baseline;min-height:40px}
.ev summary:hover{background:var(--surface-2)}
.ev summary:focus-visible{outline:2px solid var(--accent);outline-offset:2px}
.ev[open] summary{border-bottom:1px solid var(--border)}
.ev:target{border-color:var(--accent)}
.evr{color:var(--muted);font-size:var(--fs-s)}
.ev pre{margin:0;padding:var(--s3);max-height:480px;overflow:auto;font:12px/1.5 var(--mono);white-space:pre-wrap;word-break:break-all}
.evn{margin:0;padding:var(--s2) var(--s3);color:var(--muted);font-size:var(--fs-s)}
tr.f:target td{background:var(--surface-2)}
footer{color:var(--muted);font-size:var(--fs-s);border-top:1px solid var(--border);margin-top:var(--s7)}
@media (min-width:768px){.meta{grid-template-columns:1fr 1fr}.cards{grid-template-columns:repeat(5,1fr)}header,main,footer{padding:var(--s5) var(--s6)}}
@media (prefers-reduced-motion: reduce){*{transition:none!important;animation:none!important}}
</style>
</head>
<body>
<header>
<div class="title">
$(mcth_logo)
<div>
<div class="brand"><a href="$(h "$MCTH_URL")">$(h "$MCTH_VENDOR")</a> &middot; $(h "$MCTH_NAME") $(h "$MCTH_VERSION")</div>
<h1>mailcow threat hunt report</h1>
</div>
</div>
<dl class="meta">
<div><dt>Host</dt><dd>$(h "$R_HOST")</dd></div>
<div><dt>OS</dt><dd>$(h "$R_OS")</dd></div>
<div><dt>mailcow</dt><dd>$(h "${MC:-not found}") &middot; $(h "${R_MCVER:-unknown}") &middot; project <code>$(h "$PROJ")</code></dd></div>
<div><dt>Containers</dt><dd>$(h "$R_NCONT") in project</dd></div>
<div><dt>Window</dt><dd>since $(h "$SINCE")</dd></div>
<div><dt>Database / Redis</dt><dd>$(h "$R_DB") / $(h "$R_REDIS")</dd></div>
<div><dt>Indicators</dt><dd>$(h "$R_IOCS")</dd></div>
<div><dt>Run</dt><dd>$(h "$R_GEN") UTC &middot; id $(h "$TS")</dd></div>
</dl>
</header>
<main>
<section class="verdict $( [ "$N_CRIT" -gt 0 ] && echo crit || { [ "$N_HIGH" -gt 0 ] && echo high || echo ok; })" aria-label="Verdict">
<strong>$(h "$R_VERDICT")</strong>$(h "$R_TEXT")
</section>
<div class="cards">
<div class="card"><div class="n">$N_CRIT</div><div class="l"><span class="b CRITICAL">CRITICAL</span></div></div>
<div class="card"><div class="n">$N_HIGH</div><div class="l"><span class="b HIGH">HIGH</span></div></div>
<div class="card"><div class="n">$N_MED</div><div class="l"><span class="b MEDIUM">MEDIUM</span></div></div>
<div class="card"><div class="n">$N_LOW</div><div class="l"><span class="b LOW">LOW</span></div></div>
<div class="card"><div class="n">$N_INFO</div><div class="l"><span class="b INFO">INFO</span></div></div>
</div>
<h2 id="findings">Findings</h2>
<div class="controls" role="toolbar" aria-label="Filter findings">
<button type="button" data-sev="ALL" aria-pressed="true">All</button>
<button type="button" data-sev="CRITICAL" aria-pressed="false">Critical</button>
<button type="button" data-sev="HIGH" aria-pressed="false">High</button>
<button type="button" data-sev="MEDIUM" aria-pressed="false">Medium</button>
<button type="button" data-sev="LOW" aria-pressed="false">Low</button>
<button type="button" data-sev="INFO" aria-pressed="false">Info</button>
<input type="search" id="q" placeholder="Search findings" aria-label="Search findings">
</div>
<div class="table-wrap">
<table>
<thead><tr><th>#</th><th>Severity</th><th>Confidence</th><th>Category</th><th>ATT&amp;CK</th><th>Finding and detail</th><th>Evidence</th></tr></thead>
<tbody>
HTML
  sort_findings | html_esc | awk -F'\t' 'FILENAME==ARGV[1] { ix[$0]=FNR; next }
  {
    mitre=$4; link=mitre
    if (mitre ~ /^T[0-9][0-9][0-9][0-9](\.[0-9][0-9][0-9])?$/) { p=mitre; sub(/\./,"/",p); link="<a href=\"https://attack.mitre.org/techniques/" p "/\">" mitre "</a>" }
    ev=($6 in ix) ? "<a class=\"evl\" href=\"#ev-" ix[$6] "\"><code>" $6 "</code></a>" : "<code>" $6 "</code>"
    printf "<tr class=\"f\" id=\"f-%d\" data-sev=\"%s\"><td>%d</td><td class=\"nw\"><span class=\"b %s\">%s</span></td><td>%s</td><td class=\"nw\">%s</td><td class=\"nw\">%s</td><td><strong>%s</strong>%s</td><td>%s</td></tr>\n", \
      FNR, $1, FNR, $1, $1, $2, $3, link, $5, ($7!="" ? "<div class=\"d\">" $7 "</div>" : ""), ev }' <(ev_index | cut -f1 | html_esc) -
  cat <<HTML
</tbody>
</table>
</div>
<h2 id="coverage">Coverage</h2>
<p>$(h "$COVERAGE")</p>
<ul class="c">
$(coverage_gaps | html_esc | sed 's|.*|<li>&</li>|' | ev_link_errors)
</ul>
<h2 id="triage">Triage order</h2>
<ol>
$(for t in "${TRIAGE[@]}"; do printf '<li>%s</li>\n' "$(h "$t")"; done)
</ol>
<h2 id="evidence">Evidence</h2>
<p>The evidence file behind every finding, embedded so the report reads on its own. Files over $((EV_FILE_MAX / 1024)) KiB are truncated; the evidence package holds them in full.</p>
<div class="controls"><button type="button" id="evall" aria-pressed="false">Expand all</button></div>
$(ev_section)
</main>
<footer>
Generated $(h "$R_GEN") by <a href="$(h "$MCTH_REPO")">$(h "$MCTH_NAME")</a> $(h "$MCTH_VERSION"), open source by <a href="$(h "$MCTH_URL")">$(h "$MCTH_VENDOR")</a>.
Read-only: nothing on this host was changed. This report embeds evidence (mail metadata, addresses, logins and configuration), as does the package; handle both as evidence.
</footer>
<script>
(function(){
  var rows=[].slice.call(document.querySelectorAll('tr.f')), btns=[].slice.call(document.querySelectorAll('.controls button[data-sev]')), q=document.getElementById('q'), sev='ALL';
  function apply(){ var t=q.value.toLowerCase(); rows.forEach(function(r){ r.hidden=!((sev==='ALL'||r.dataset.sev===sev)&&(!t||r.textContent.toLowerCase().indexOf(t)>-1)); }); }
  btns.forEach(function(b){ var n=rows.filter(function(r){return b.dataset.sev==='ALL'||r.dataset.sev===b.dataset.sev}).length; if(!n) b.disabled=true;
    b.addEventListener('click',function(){ sev=b.dataset.sev; btns.forEach(function(x){x.setAttribute('aria-pressed',String(x===b))}); apply(); }); });
  q.addEventListener('input',apply);
  function reveal(){ var el=location.hash&&document.getElementById(location.hash.slice(1)); if(!el) return;
    if(el.tagName==='DETAILS') el.open=true;
    if(el.hidden){ sev='ALL'; q.value=''; btns.forEach(function(x){x.setAttribute('aria-pressed',String(x.dataset.sev==='ALL'))}); apply(); }
    el.scrollIntoView(); }
  window.addEventListener('hashchange',reveal); reveal();
  var all=document.getElementById('evall'), evs=[].slice.call(document.querySelectorAll('details.ev'));
  if(!evs.length) all.disabled=true;
  all.addEventListener('click',function(){ var o=all.getAttribute('aria-pressed')!=='true'; evs.forEach(function(d){d.open=o}); all.setAttribute('aria-pressed',String(o)); all.textContent=o?'Collapse all':'Expand all'; });
})();
</script>
</body>
</html>
HTML
} > "$OUT/REPORT.html"


say "done"
( cd "$OUT" && find . -type f ! -name MANIFEST.sha256 -print0 | sort -z | xargs -0 sha256sum > MANIFEST.sha256 ) 2>/dev/null

ARCHIVE=""
if [ "$COMPRESS" -eq 1 ]; then
  ARCHIVE="$OUT.tar.gz"
  tar -czf "$ARCHIVE" -C "$OUT_BASE" "$(basename "$OUT")" 2>>"$ERR" \
    && sha256sum "$ARCHIVE" > "$ARCHIVE.sha256" \
    || { echo "archive failed - the directory is intact" >&2; ARCHIVE=""; }
fi

printf '\n%s\n' "CRITICAL=$N_CRIT HIGH=$N_HIGH MEDIUM=$N_MED LOW=$N_LOW INFO=$N_INFO"
printf '%s\n' "report:   $OUT/REPORT.md"
printf '%s\n' "html:     $OUT/REPORT.html"
printf '%s\n' "findings: $FINDINGS"
[ -n "$ARCHIVE" ] && printf '%s\n' "archive:  $ARCHIVE ($(du -h "$ARCHIVE" | cut -f1)), sha256 in $ARCHIVE.sha256"
printf '%s\n' "The package contains mail metadata and configuration. Handle it as evidence."
[ "$N_CRIT" -gt 0 ] && exit 3
[ "$N_HIGH" -gt 0 ] && exit 2
exit 0
