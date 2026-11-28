#!/usr/bin/env bash
set -eu

if [[ $# -ne 1 ]]; then
    printf 'usage: %s TARGET\n' "$0" >&2
    exit 2
fi

target=$1
port=${SERVICE_PORT:-80}
path=${EXPLOIT_PATH:-/}
timeout=${REQUEST_TIMEOUT:-5}
flag_regex=${FLAG_REGEX:-'[A-Z0-9]{31}='}
response=$(curl --fail --silent --show-error --max-time "$timeout" --max-filesize 4194304 \
    "http://${target}:${port}/${path#/}")
printf '%s' "$response" | grep -oE "$flag_regex" | sort -u
