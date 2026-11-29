#!/bin/sh
set -eu
# Installed as the fixed command by the managed runner operator. No command,
# program, network option or policy path is read from the project or bundle.
exec setpriv --reuid=node --regid=node --init-groups --bounding-set=-all \
  --inh-caps=-all --ambient-caps=-all --no-new-privs --reset-env \
  strace -f -e trace=network -o /work/network.trace \
  /usr/local/bin/node /suite/protected-job.js
