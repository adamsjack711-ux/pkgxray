#!/bin/sh
set -eu
# Fixed command. Arguments are rejected by the job; none become a shell program.
exec env -i PATH=/usr/local/bin:/usr/bin:/bin HOME=/tmp LANG=C \
  /usr/bin/strace -f -e trace=network,execve -o /output/network.trace \
  /usr/local/bin/node /runner/job.js "$@"
