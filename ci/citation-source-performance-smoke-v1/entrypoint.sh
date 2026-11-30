#!/bin/sh
set -eu
node=/usr/local/bin/node
if [ "${2:-normal}" = fault ]; then node=/fault-node/node; fi
exec setpriv --reuid=node --regid=node --init-groups --bounding-set=-all \
 --inh-caps=-all --ambient-caps=-all --no-new-privs --reset-env \
 env NODE_EXTRA_CA_CERTS=/control/ca.pem PKGXRAY_TARBALL_HOSTS=registry.fixture PKGXRAY_JEV_REVIEW=0 \
 strace -f -e trace=network,execve,chmod,fchmod,fchmodat -o "/work/$1.trace" \
 "$node" /optional/job.js "$1"
