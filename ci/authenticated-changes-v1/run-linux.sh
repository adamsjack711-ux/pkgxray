#!/bin/sh
set -eu
# Explicit image preparation is separate:
# docker build -t pkgxray-bundle-pilot:local ci/npm-bundle-v1
task_root=$(CDPATH='' cd -- "$(dirname -- "$0")/../.." && pwd)
cd "$task_root"
task_output=${1:?Use a fresh output directory for the Linux fixture proof}
mkdir "$task_output"
task_output=$(CDPATH='' cd -- "$task_output" && pwd)
# This disposable evidence directory contains only fixture output, never trust
# inputs or user credentials. The unprivileged container writes syscall traces.
chmod 0777 "$task_output"
node -e 'console.log(JSON.stringify({commit:process.argv[1],sourceBuildId:require("./src/artifact").BUILD_ID,scope:"inert fixture runner, not a PR workflow"}))' "$(git rev-parse HEAD)" > "$task_output/source.json"
docker image inspect pkgxray-bundle-pilot:local > "$task_output/image.json"
for task_repeat in 1 2 3; do
  for task_suite in run regressions; do
    task_script=run.js
    if [ "$task_suite" = regressions ]; then task_script=run-v1.1.js; fi
    docker run --rm --network none --cap-drop ALL --security-opt no-new-privileges \
      --user 1000:1000 --tmpfs /tmp:rw,nosuid,nodev,exec,size=512m \
      --mount "type=bind,source=$task_root,target=/scanner,readonly" \
      --mount "type=bind,source=$task_output,target=/evidence" \
      --entrypoint /usr/bin/strace pkgxray-bundle-pilot:local \
      -f -e trace=network -o "/evidence/$task_suite-$task_repeat.trace" \
      /usr/local/bin/node "/scanner/benchmark/authenticated-changes-v1/$task_script" \
      > "$task_output/$task_suite-$task_repeat.json" 2> "$task_output/$task_suite-$task_repeat.stderr"
  done
done
chmod 0755 "$task_output"
python3 ci/authenticated-changes-v1/recheck-linux.py "$task_output"
