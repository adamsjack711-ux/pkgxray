#!/bin/sh
set -eu
umask 077
# Only this fixed job can use the mounted signing key. No caller arguments are
# interpreted as a command; the job rejects every argument and unknown context.
exec env -i PATH=/usr/local/bin:/usr/bin:/bin HOME=/tmp LANG=C \
  /usr/bin/strace -f -e trace=network,execve -o /output/preparation.trace \
  /usr/local/bin/node /preparer/job.js "$@"
