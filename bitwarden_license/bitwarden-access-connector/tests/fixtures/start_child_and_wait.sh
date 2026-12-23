#!/bin/sh
# Fixture: starts a long-running child, appends its pid to "<OUT_PATH>.children" (read from the
# credentials map, like copy_stdin.sh), then waits on it so the script outlives its timeout. It
# stands in for a script blocked on a slow `curl`, `ssh` or `psql`. Invoked as:
# start_child_and_wait.sh <operation>

set -e

payload=$(cat)

out_path=$(printf '%s' "$payload" \
    | grep -o '"OUT_PATH"[[:space:]]*:[[:space:]]*"[^"]*"' \
    | sed 's/"OUT_PATH"[[:space:]]*:[[:space:]]*"\([^"]*\)"/\1/')

if [ -z "$out_path" ]; then
    echo "start_child_and_wait.sh: OUT_PATH not found in credentials" >&2
    exit 1
fi

sleep 3600 &
echo $! >> "$out_path.children"
wait
