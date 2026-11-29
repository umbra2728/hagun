#!/usr/bin/env python3

import os
import re
import sys
import urllib.request


def main() -> int:
    if len(sys.argv) != 2:
        print(f"usage: {sys.argv[0]} TARGET", file=sys.stderr)
        return 2
    target = sys.argv[1]
    port = int(os.environ.get("SERVICE_PORT", "80"))
    path = "/" + os.environ.get("EXPLOIT_PATH", "/").lstrip("/")
    timeout = float(os.environ.get("REQUEST_TIMEOUT", "5"))
    flag_regex = os.environ.get("FLAG_REGEX", r"[A-Z0-9]{31}=")
    failed = False
    paths = [path]
    if "{id}" in path:
        paths = [
            path.replace("{id}", identifier.strip())
            for identifier in os.environ.get("OBJECT_IDS", "1").split(",")
            if identifier.strip()
        ]
    flags = set()
    for request_path in paths:
        request = urllib.request.Request(
            f"http://{target}:{port}{request_path}",
            headers={"User-Agent": "hagun-http-example"},
        )
        try:
            with urllib.request.urlopen(request, timeout=timeout) as response:
                body = response.read(4 * 1024 * 1024).decode("utf-8", errors="replace")
        except Exception as error:
            print(f"request to {target}:{port} failed: {error}", file=sys.stderr)
            failed = True
            continue
        flags.update(match.group(0) for match in re.finditer(flag_regex, body))
    for flag in sorted(flags):
        print(flag, flush=True)
    return int(failed)


if __name__ == "__main__":
    raise SystemExit(main())
