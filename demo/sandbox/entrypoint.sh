#!/usr/bin/env bash
# Starts a nested Docker daemon. On cgroup v2 the container's own processes move to a child cgroup first,
# so dockerd can delegate controllers (the approach of moby's hack/dind).
set -euo pipefail
if [ -f /sys/fs/cgroup/cgroup.controllers ]; then
  mkdir -p /sys/fs/cgroup/init
  xargs -rn1 < /sys/fs/cgroup/cgroup.procs > /sys/fs/cgroup/init/cgroup.procs 2>/dev/null || true
  sed -e 's/ / +/g' -e 's/^/+/' < /sys/fs/cgroup/cgroup.controllers > /sys/fs/cgroup/cgroup.subtree_control || true
fi
mountpoint -q /sys/kernel/security || mount -t securityfs none /sys/kernel/security 2>/dev/null || true
exec dockerd --host=unix:///var/run/docker.sock > /var/log/dockerd.log 2>&1
