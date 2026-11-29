#!/bin/sh
set -eu
# The configured build receives only this fixed entrypoint, not arbitrary npm
# flags. The host controller supplies read-only scanner/control mounts.
exec setpriv --reuid=node --regid=node --init-groups --bounding-set=-all \
  --inh-caps=-all --ambient-caps=-all --no-new-privs --reset-env \
  env NODE_EXTRA_CA_CERTS=/control/ca.pem PKGXRAY_TARBALL_HOSTS=registry.fixture \
  PKGXRAY_JEV_REVIEW=0 \
  strace -f -e trace=network -o /work/network.trace \
  /usr/local/bin/node /suite/job.js
