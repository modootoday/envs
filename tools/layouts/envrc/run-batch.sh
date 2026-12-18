#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Runs inside a pinned bash image. For each case directory named in the list file it runs
# <case>/proj/.envrc the way direnv 2.38.2 does (rc.go: bash -c with the stdlib evaluated, then
# __main__ source_env <path>) under a clean environment, and stores beside the case the
# environment dump, the dotenv calls and the exit status, suffixed with the label.
# Usage: run-batch.sh <root> <list file> <label>
set -u
root=$1
list=$2
label=$3
while IFS= read -r id; do
  dir="$root/$id"
  cd "$dir/proj" || exit 2
  : > "$dir/dotenv.$label"
  script="eval \"\$(cat /ref/stdlib.sh)\" && __main__ source_env '$dir/proj/.envrc'"
  timeout 20 env -i PATH=/usr/local/bin:/usr/bin:/bin HOME=/nonexistent-home LANG=C.UTF-8 \
    ENVS_HARNESS_LOG="$dir/dotenv.$label" bash -c "$script" \
    < /dev/null > "$dir/env.$label" 2> /dev/null
  echo "$?" > "$dir/status.$label"
done < "$list"
