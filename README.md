# Hagun

Hagun is an Attack/Defense CTF farm with autonomous exploit runners, offline flag delivery, scoreboard/statistics collection, a local terminal UI, and Tulip traffic search.

## Components

- **Hagun server:** token-protected API, flag submission, checksystem adapters, statistics, and Docker storage.
- **Hagun client:** local CLI/TUI and exploit runners on your machine.
- **Tulip:** separate traffic-analysis stack, installed by default from our preconfigured fork with Caddy and Basic Auth inside Docker Compose.

Supported checksystems: ForcAD, Skipper, HackerDom, FAUST, Themis, CookieFarm, Sandcastle, M*CTF, and mock.

## Installation

Read **[INSTALL.md](INSTALL.md)** for the complete server/client/Tulip setup, reuse rules, verification, and agent workflow.

Tulip fork: <https://github.com/umbra2728/tulip>.

## Exploit examples

- `examples/exploit.py` — deterministic mock flags.
- `examples/http_flag.py` — Python HTTP/IDOR template.
- `examples/http_flag.sh` — curl HTTP template.

The target is appended to the exploit command; flags are read from stdout.

```bash
hagun run --once --target team-01 -- python3 examples/exploit.py
hagun tui
```

## Security

Hagun API uses a Bearer token and listens on `0.0.0.0:8081` by default. Tulip is protected by HTTPS Basic Auth through its own Caddy container. Never commit `.env`, tokens, passwords, client configs, PCAPs, or captured flags.
