# Hagun

Attack/Defense CTF farm with a local terminal UI, autonomous exploit runners, offline flag delivery, scoreboard/statistics collection, and Tulip traffic search.

The server collects and submits data. The CLI and TUI run locally on your machine; there is no web dashboard or remote runner controller.

## Requirements

- Server: Docker with the Compose plugin.
- Client: stable Rust and Cargo, or a prebuilt binary from [GitHub Releases](https://github.com/umbra2728/hagun/releases).
- Exploits: any executable or script that prints flags to stdout.

## 1. Collect the game settings

Ask the organizers or your team for:

- Checksystem name and its submit/scoreboard addresses.
- Team token or other credentials used by that checksystem.
- Your team name/ID, enemy hostnames/IPs, service names and ports.
- Flag regex and flag lifetime.
- Optional Tulip API URL for your team.

Driver-specific settings:

| `driver` | `submit_url` | `scoreboard_url` | Authentication |
|---|---|---|---|
| `forcad` | `http://HOST/flags` | `http://HOST` | `CHECKSYSTEM_TEAM_TOKEN` |
| `skipper` | `http://HOST/flags` | `http://HOST` | `CHECKSYSTEM_TEAM_TOKEN` |
| `hackerdom` | `http://HOST/flags` | `http://HOST` | `CHECKSYSTEM_TEAM_TOKEN` |
| `faust` | `tcp://HOST:6666` | `http://HOST` | Source IP; no token |
| `themis` | `http://HOST/api/submit` | `http://HOST` | Source IP; detailed attacks require internal-IP access to `/stream/` |
| `cookiefarm` | API root, `http://HOST` | Not available | JWT in `CHECKSYSTEM_TEAM_TOKEN`, or username/password |
| `sandcastle` | `http://HOST/api/flags/submit` | `http://HOST` | `CHECKSYSTEM_TEAM_TOKEN` |
| `mock` | Not required | Not required | Local development only |

CookieFarm login uses these additional TOML fields:

```toml
username_env = "COOKIEFARM_USERNAME"
password_env = "COOKIEFARM_PASSWORD"
```

## 2. Install and configure the server

If someone says Hagun is already running on a server, do not deploy another instance. Log in to that server or contact its operator, copy the API address and the configuration/credentials you need, and check the existing `/api/v1/health` endpoint first.

```bash
git clone https://github.com/umbra2728/hagun.git
cd hagun
cp .env.example .env
openssl rand -hex 32
```

Put the generated random value into `.env`:

```dotenv
HAGUN_API_TOKEN=PASTE_THE_RANDOM_VALUE
CHECKSYSTEM_TEAM_TOKEN=PASTE_THE_GAME_TOKEN_IF_REQUIRED
COOKIEFARM_USERNAME=
COOKIEFARM_PASSWORD=
```

Edit `config/hagun.toml`. A minimal ForcAD-style configuration looks like this:

```toml
[server]
listen = "0.0.0.0:8081"
api_token_env = "HAGUN_API_TOKEN"

[game]
flag_regex = "[A-Z0-9]{31}="
flag_lifetime_secs = 300
friendly_team = "home"

[runner]
interval_secs = 10
timeout_secs = 5

[teams.home]
host = "127.0.0.1"
checksystem_id = "1"

[teams.team-01]
host = "10.0.0.2"
checksystem_id = "2"

[services.notes]
port = 10000
checksystem_id = "1"

[checksystem]
driver = "forcad"
submit_url = "http://CHECKSYSTEM/flags"
scoreboard_url = "http://CHECKSYSTEM"
team_token_env = "CHECKSYSTEM_TEAM_TOKEN"

[scoreboard]
poll_secs = 5

[tulip]
```

Do not commit `.env`; it is intentionally gitignored. The configuration directory is mounted read-only in the container. SQLite lives in the `hagun-data` Docker volume.

Start the server:

```bash
docker compose up -d --build
docker compose ps
```

The API listens on `127.0.0.1:8081` by default when used from the same host. To expose it to runners on another machine, set `HAGUN_BIND=0.0.0.0` in `.env` and restrict access with your firewall.

## 3. Check the server

```bash
curl -fsS http://127.0.0.1:8081/api/v1/health
docker compose ps
docker compose logs --tail=100 server
```

A healthy container and a successful JSON health response mean the process and SQLite are working. Check `components` in the health response for checksystem, live-event, and Tulip collection errors.

Validate an authenticated API request without writing the token into shell history:

```bash
read -rsp 'Hagun API token: ' HAGUN_API_TOKEN; echo
curl -fsS \
  -H "Authorization: Bearer $HAGUN_API_TOKEN" \
  http://127.0.0.1:8081/api/v1/config
unset HAGUN_API_TOKEN
```

The OpenAPI document is available at `/api/v1/openapi.json`.

## 4. Install the client

From the same repository checkout:

```bash
cargo install --path crates/cli --locked
hagun --version
```

Create `~/.config/hagun/client.toml`:

```toml
server = "http://SERVER_IP:8081"
api_token = "THE_SAME_HAGUN_API_TOKEN"
data_dir = "~/.local/share/hagun"
```

Restrict access to it:

```bash
chmod 600 ~/.config/hagun/client.toml
```

Check connectivity and local state:

```bash
hagun doctor
hagun status
hagun teams
```

## 5. Run an exploit

The target is appended to your command. Flags are extracted from stdout.

```bash
hagun run --once --target team-01 -- python3 examples/exploit.py
```

Run periodically in the background against every configured enemy:

```bash
hagun run --detach -- python3 /absolute/path/to/exploit.py
```

Ready-to-copy templates:

- `examples/exploit.py` generates deterministic mock flags for a local smoke run.
- `examples/http_flag.py` fetches HTTP endpoints and extracts flags. Set `EXPLOIT_PATH=/api/notes/{id}` and `OBJECT_IDS=1,2,3` for a basic IDOR enumeration template.
- `examples/http_flag.sh` implements the same single-request pattern with curl.

Python HTTP example:

```bash
SERVICE_PORT=8080 \
EXPLOIT_PATH='/api/notes/{id}' \
OBJECT_IDS='1,2,3,4,5' \
FLAG_REGEX='[A-Z0-9]{31}=' \
hagun run --once --target team-01 -- python3 examples/http_flag.py
```

Shell equivalent for one endpoint:

```bash
SERVICE_PORT=8080 EXPLOIT_PATH=/api/notes/1 \
hagun run --once --target team-01 -- bash examples/http_flag.sh
```

Adapt the request path and payload to the actual service vulnerability. `SERVICE_PORT`, `EXPLOIT_PATH`, `OBJECT_IDS`, `REQUEST_TIMEOUT`, and `FLAG_REGEX` are template environment variables; Hagun additionally supplies the target and runner metadata listed in `AGENTS.md`.

Useful checks:

```bash
hagun status
hagun runners list
hagun runners logs exploit.py --follow
hagun flags list --status pending
hagun stats overview
hagun tui
```

Pause and resume a local runner without killing its active processes:

```bash
hagun runners pause exploit.py
hagun runners resume exploit.py
```

Stop it explicitly:

```bash
hagun runners stop exploit.py
```

## What Hagun collects

- Runner health, execution results, logs, accepted/rejected flags, spool state, and exploit statistics.
- ForcAD/Skipper/HackerDom/Themis scoreboard and service data where supported.
- Live attacks from ForcAD, Skipper, HackerDom WebSocket, and Themis internal SSE.
- CookieFarm team/exploit aggregates; it has no game scoreboard or public live-attack feed.
- Sandcastle attack/defense/SLA breakdowns; its official API does not expose enough data for per-attack theft events.
- Tulip flow metadata when `tulip.api_url` is configured.

FAUST exposes detailed captures only through organizer admin/database access, not through its team-facing API.

## Diagnostics to send back

Do **not** send `.env`, `client.toml`, API tokens, team tokens, or passwords.

On the server, produce `hagun-server-diagnostics.txt`:

```bash
{
  date -Is
  git rev-parse --short HEAD
  docker compose ps
  curl -fsS http://127.0.0.1:8081/api/v1/health
  docker compose logs --tail=100 server
} > hagun-server-diagnostics.txt 2>&1
```

On the client, produce `hagun-client-diagnostics.txt`:

```bash
{
  date -Is
  hagun --version
  hagun doctor --json
  hagun status --json
  hagun runners list
  hagun flags list --status pending
} > hagun-client-diagnostics.txt 2>&1
```

Send both text files plus the exact error and the time it occurred. Redact any secrets or sensitive flags from logs first.

## Build and update

```bash
make check
make build
make docker-build
```

Update an existing server:

```bash
git pull
docker compose up -d --build
```

Build release client artifacts with `make release`.
