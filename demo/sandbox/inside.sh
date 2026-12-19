#!/usr/bin/env bash
# Runs inside the demo sandbox: builds a simulated mailcow 2026-11b, plants the lab and sandbox artefacts,
# runs the hunt and checks the result. Called by demo/run-demo.sh; the kit is mounted at /opt/kit.
set -euo pipefail
KIT=/opt/kit
SB=/opt/sandbox
MC=/opt/mailcow-dockerized
OUT=/opt/hunt
MAILCOW_TAG=2026-11b
STUB_IMAGES="ghcr.io/mailcow/dovecot:2.3.21.1-5 ghcr.io/mailc0w/postfix:3.10.13-1 ghcr.io/mailcow/sogo:5.12.13-1 ghcr.io/mailcow/nginx:1.30.7-1 ghcr.io/mailcow/phpfpm:8.2.36-1"
WINDOW_DAYS=30

step(){ printf '\n\033[1;36m==> %s\033[0m\n' "$*"; }
compose(){ docker compose --project-directory "$MC" --env-file "$MC/mailcow.conf" -f "$SB/compose.yml" "$@"; }

step "waiting for the sandbox Docker daemon"
for _ in $(seq 1 60); do docker info >/dev/null 2>&1 && break; sleep 1; done
docker info >/dev/null 2>&1 || { echo "dockerd did not start; see /var/log/dockerd.log" >&2; exit 1; }

step "mailcow-dockerized $MAILCOW_TAG checkout at $MC"
[ -d "$MC/.git" ] || git -c advice.detachedHead=false clone -q --depth 1 --branch "$MAILCOW_TAG" https://github.com/mailcow/mailcow-dockerized.git "$MC"
git -C "$MC" -c safe.directory="$MC" describe --tags
mkdir -p "$SB/stub" && cp -R "$KIT/demo/sandbox/stub/." "$SB/stub/"
cp "$KIT/demo/sandbox/compose.yml" "$SB/compose.yml"
cat > "$MC/mailcow.conf" <<EOF
MAILCOW_HOSTNAME=mx1.demo.example
DBNAME=mailcow
DBUSER=mailcow
DBPASS=$(openssl rand -hex 16)
DBROOT=$(openssl rand -hex 16)
REDISPASS=$(openssl rand -hex 16)
COMPOSE_PROJECT_NAME=mailcowdockerized
SQL_PORT=127.0.0.1:13306
REDIS_PORT=127.0.0.1:7654
ACL_ANYONE=disallow
ALLOW_ADMIN_EMAIL_LOGIN=n
USE_WATCHDOG=y
DOVECOT_MASTER_USER=
DOVECOT_MASTER_PASS=
EOF
chmod 600 "$MC/mailcow.conf"

step "pulling images and starting the simulated stack"
compose down -v --remove-orphans >/dev/null 2>&1 || true
docker ps -aq --filter name=^mailcowdockerized- | xargs -r docker rm -f >/dev/null
docker pull -q mariadb:10.11 >/dev/null
docker pull -q redis:7.4.12-alpine >/dev/null
docker pull -q python:3.12-slim >/dev/null
for img in $STUB_IMAGES; do docker tag python:3.12-slim "$img"; done
compose up -d --quiet-pull
export MYSQL_PWD; MYSQL_PWD=$(grep -E '^DBROOT=' "$MC/mailcow.conf" | cut -d= -f2-)
C_MYSQL=$(docker ps --filter label=com.docker.compose.service=mysql-mailcow --format '{{.Names}}')
for _ in $(seq 1 90); do docker exec -e MYSQL_PWD "$C_MYSQL" mariadb -uroot -e 'SELECT 1' mailcow >/dev/null 2>&1 && break; sleep 1; done

step "loading the mailcow schema and a benign baseline"
docker exec -i -e MYSQL_PWD "$C_MYSQL" mariadb -uroot mailcow < "$KIT/demo/sandbox/schema.sql"
docker exec -i -e MYSQL_PWD "$C_MYSQL" mariadb -uroot mailcow < "$KIT/demo/sandbox/baseline.sql"

step "planting the lab artefacts (tests/lab/seed.sh)"
"$KIT/tests/lab/seed.sh" plant --mailcow-dir "$MC" --i-understand-this-is-a-lab

step "planting the sandbox-only artefacts"
bash "$KIT/demo/sandbox/seed-sandbox.sh"

step "running the hunt"
rm -rf "$OUT"
set +e
"$KIT/mailcow-threat-hunt.sh" --out "$OUT" --no-compress --since "$(date -d "$WINDOW_DAYS days ago" +%F)" \
  --ioc-file "$KIT/demo/sandbox/iocs.demo.txt" | tee "$SB/hunt-console.txt"
echo "hunt exit code: ${PIPESTATUS[0]}"
set -e
RUN_DIR=$(find "$OUT" -mindepth 1 -maxdepth 1 -type d -name 'mailcow-hunt-*' | sort | tail -1)
cp "$SB/hunt-console.txt" "$RUN_DIR/00_meta/console.txt"

step "checking the result (tests/lab/assert.sh demo)"
"$KIT/tests/lab/assert.sh" demo --mailcow-dir "$MC" --report-dir "$RUN_DIR"
