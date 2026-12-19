# Disposable "mail host" for the demo: Ubuntu with its own Docker daemon, so the hunt sweeps this
# container's filesystem, processes and Docker instead of the machine that runs the demo.
FROM ubuntu:24.04
ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update \
 && apt-get install -y --no-install-recommends docker.io docker-compose-v2 iptables iproute2 git python3 \
      ca-certificates openssl procps file \
 && rm -rf /var/lib/apt/lists/* \
 && rm -f /usr/sbin/policy-rc.d \
 && for f in $(dpkg-divert --list | awk '/^local diversion of/{print $4}'); do rm -f "$f"; dpkg-divert --quiet --local --rename --remove "$f"; done
COPY entrypoint.sh /opt/sandbox/entrypoint.sh
ENTRYPOINT ["/bin/bash", "/opt/sandbox/entrypoint.sh"]
