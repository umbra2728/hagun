# Hagun agent rules

## Start here

- Read `README.md` and `config/hagun.toml` before changing or running anything.
- If Hagun already runs on a server, reuse it. Inspect its health and copy the required settings instead of deploying another instance.
- Start inspection with `hagun status --json` and `hagun doctor --json`.
- Ask only for missing game settings: driver, URLs, credentials, friendly team, targets, services, flag regex, and optional Tulip URL.

## Exploit work

- The target is appended as the last command argument. Flags belong on stdout; diagnostics belong on stderr.
- Use `HAGUN_TARGET_HOST`, `HAGUN_TARGET_TEAM`, `HAGUN_SERVICE`, `HAGUN_RUN_ID`, and `HAGUN_EXPLOIT_NAME` when useful.
- Set network timeouts, bound response sizes, avoid interactive input, and never print secrets.
- Try `hagun run --once --target TEAM -- COMMAND` before starting a detached runner.
- Attack only explicitly configured in-scope targets. Do not stop existing runners, reset services, or delete game data without permission.
- Use `examples/exploit.py` for a mock smoke check, `examples/http_flag.py` for Python HTTP attacks, and `examples/http_flag.sh` for curl-based attacks.

## Repository work

- Keep one `docker-compose.yml` and one main `README.md`. Do not recreate lab/mock overlays, test scaffolding, or extra documentation unless requested.
- Do not add comments to source code; use clear names and small functions.
- Keep secrets and generated files out of git: `.env`, client configs, tokens, `data/`, `target/`, `dist/`, diagnostics, dumps, and flags.
- Preserve the existing configuration and `hagun-data` volume during upgrades. Never replace them with a fresh deployment as a shortcut.
- After Rust changes run `cargo fmt --check` and `make check`. Check Compose with `HAGUN_API_TOKEN=validation-token docker compose config --quiet`.
- Build the Docker image after server or dependency changes. Do not claim a real-board check unless it was actually performed.

## Finish

- Report changed paths and the exact verification performed.
- For troubleshooting, generate the server/client diagnostics described in `README.md` and redact tokens, passwords, and captured flags before sharing.
