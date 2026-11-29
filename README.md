# Hagun

Hagun is an Attack/Defense CTF farm with autonomous exploit runners, offline flag delivery, scoreboard/statistics collection, a local terminal UI, and Tulip traffic search.

## Components

- **Hagun server:** token-protected API, flag submission, checksystem adapters, statistics, and Docker storage.
- **Hagun client:** local CLI/TUI and exploit runners on your machine.
- **Tulip:** separate traffic-analysis stack, installed by default from our preconfigured fork with Caddy and Basic Auth inside Docker Compose on the familiar port `3000`.

Supported checksystems: ForcAD, Skipper, HackerDom, FAUST, Themis, CookieFarm, Sandcastle, M*CTF, and mock.

## Installation

Read **[INSTALL.md](INSTALL.md)** for the complete server/client/Tulip setup, reuse rules, verification, and agent workflow.

Tulip fork: <https://github.com/umbra2728/tulip>.

## Exploit examples

Read **[EXPLOITS.md](EXPLOITS.md)** for the exploit contract, examples, and the fastest all-enemy run workflow.

- `examples/exploit.py` — deterministic mock flags.
- `examples/http_flag.py` — Python HTTP/IDOR template.
- `examples/http_flag.sh` — curl HTTP template.

The target is appended to the exploit command; flags are read from stdout.

```bash
hagun run --once -- python3 examples/exploit.py
hagun tui
```

## Security

Hagun API uses a Bearer token and listens on `0.0.0.0:8081` by default. Tulip uses HTTP Basic Auth through its own Caddy container at `http://TULIP_IP:3000`; no DNS or HTTPS setup is required. Restrict Tulip access to trusted team networks. Never commit `.env`, tokens, passwords, client configs, PCAPs, or captured flags.
