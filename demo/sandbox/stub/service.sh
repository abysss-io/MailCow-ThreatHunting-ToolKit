#!/usr/bin/env bash
# Stub mailcow service for the demo sandbox: writes representative log lines to stdout (the hunt reads them
# with `docker logs`), then idles. Nothing here listens, sends mail or runs a payload.
set -euo pipefail
ts(){ date -u -d "$1" '+%Y-%m-%dT%H:%M:%S.000000+00:00'; }
ATTACKER="203.0.113.66"
SPRAYER="198.51.100.23"

nginx_log(){
  local ip="$1" when="$2" req="$3" status="$4" ua="$5"
  printf '%s - - [%s] "%s" %s 512 "-" "%s"\n' "$ip" "$(date -u -d "$when" '+%d/%b/%Y:%H:%M:%S +0000')" "$req" "$status" "$ua"
}

case "${ROLE:-}" in
  nginx)
    nginx_log 192.0.2.10 "20 days ago" "GET /SOGo/so/alice@example.org/Mail/view HTTP/1.1" 200 "Mozilla/5.0 (X11; Linux x86_64) Chrome/131.0 Safari/537.36"
    nginx_log 192.0.2.11 "12 days ago" "GET /SOGo/so/bob@example.org/Calendar HTTP/1.1" 200 "Mozilla/5.0 (Macintosh) Chrome/131.0 Safari/537.36"
    nginx_log "$ATTACKER" "6 days ago" "GET /SOGo/so/..%2f..%2fetc/passwd HTTP/1.1" 404 "python-requests/2.32.3"
    nginx_log "$ATTACKER" "6 days ago" "POST /api/v1/add/syncjob HTTP/1.1" 200 "python-requests/2.32.3"
    nginx_log "$ATTACKER" "5 days ago" "GET /mcth-seed-shell.php?c=id HTTP/1.1" 200 "curl/8.5.0"
    ;;
  postfix)
    for i in $(seq 1 1240); do
      printf '%s postfix/submission/smtpd[%d]: %05X: client=unknown[%s], sasl_method=LOGIN, sasl_username=sales@example.org\n' \
        "$(ts "4 days ago + $((i * 60)) seconds")" "$((2000 + i % 300))" "$((0x1A000 + i))" "$ATTACKER"
    done
    for u in alice@example.org bob@example.org carol@example.net; do
      for i in $(seq 1 25); do
        printf '%s postfix/submission/smtpd[%d]: %05X: client=unknown[192.0.2.10], sasl_method=PLAIN, sasl_username=%s\n' \
          "$(ts "$((i % 20 + 1)) days ago")" "$((900 + i))" "$((0x2B000 + i))" "$u"
      done
    done
    ;;
  dovecot)
    printf '%s dovecot: imap-login: Login: user=<alice@example.org>, method=PLAIN, rip=192.0.2.10, lip=172.22.1.250, mpid=311, TLS\n' "$(ts '3 days ago')"
    printf '%s dovecot: imap-login: Login: user=<sales@example.org>, method=PLAIN, rip=%s, lip=172.22.1.250, mpid=412, TLS\n' "$(ts '5 days ago')" "$ATTACKER"
    printf '%s dovecot: imap(sales@example.org)<412><x>: Disconnected: Logged out in=4211 out=48211730 deleted=0 expunged=0\n' "$(ts '5 days ago')"
    printf '%s dovecot: auth: passwd-file(sogo@mailcow.local*alice@example.org,172.22.1.248): master user login\n' "$(ts '2 days ago')"
    ;;
esac
exec sleep infinity
