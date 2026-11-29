# Hagun installation and agent runbook

Use this guide for a new installation or to connect an existing deployment. Tulip is installed by default unless the user explicitly says it is not needed.

## 1. Inspect before installing

Check what already exists. Do not start Docker or unrelated services automatically, and never remove containers, volumes, configuration, or game data as a shortcut.

```bash
hagun status --json
hagun doctor --json
docker info
docker compose version
```

If a command or Docker is unavailable, report it and ask before installing or starting anything.

Reuse healthy components:

- Existing Hagun: obtain its API URL and token, then verify `/api/v1/health`; do not clone or rebuild it.
- Existing Tulip: obtain its HTTP URL and credentials, then verify authenticated access and fresh flows; do not deploy another Tulip.

## 2. Required inputs

Ask only for information that cannot be read from the existing configuration.

For Hagun server:

- Checksystem driver and submit/scoreboard URLs.
- Checksystem token or driver-specific credentials.
- Friendly team name/ID, enemy hosts, service names and ports.
- Flag regex and lifetime.

For Hagun client:

- Hagun API URL and token.
- Exploit command and authorized targets.

For Tulip, which is required by default:

- Tulip server IP and permission to expose port 3000 with Basic Auth.
- New Tulip username/password, or credentials for an existing instance.
- PCAP source and vulnbox/service settings.

Hagun API listens on `0.0.0.0:8081` by default. It must be reachable by clients and is protected by `HAGUN_API_TOKEN`; do not ask whether to hide it on localhost. Use firewall rules to restrict access to team networks where possible.

## 3. Download only missing components

| Component | Source |
|---|---|
| Hagun server/source | `https://github.com/umbra2728/hagun.git` |
| Hagun client binary | `https://github.com/umbra2728/hagun/releases` |
| Preconfigured Tulip | `https://github.com/umbra2728/tulip.git` |

Do not install system Caddy or generate a bcrypt hash manually. Tulip's Compose already includes Caddy and generates the hash inside its container.

Pull prebuilt GHCR images by default. Build locally only for source/dependency changes or when no suitable image exists. Do not rebuild for configuration changes, documentation edits, or routine checks.

## 4. Install Hagun server

Skip this section when a healthy server already exists.

```bash
git clone https://github.com/umbra2728/hagun.git
cd hagun
cp .env.example .env
openssl rand -hex 32
```

Set the generated value and game credentials in `.env`:

```dotenv
HAGUN_API_TOKEN=PASTE_THE_RANDOM_VALUE
HAGUN_BIND=0.0.0.0
HAGUN_PORT=8081
CHECKSYSTEM_TEAM_TOKEN=PASTE_THE_GAME_TOKEN_IF_REQUIRED
COOKIEFARM_USERNAME=
COOKIEFARM_PASSWORD=
TULIP_USERNAME=hagun
TULIP_PASSWORD=PASTE_THE_TULIP_PASSWORD
```

Edit `config/hagun.toml`. Minimal ForcAD-style example:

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
api_url = "http://TULIP_IP:3000/api"
web_url = "http://TULIP_IP:3000"
username_env = "TULIP_USERNAME"
password_env = "TULIP_PASSWORD"
poll_secs = 5
overlap_secs = 60
```

Replace every placeholder with the actual game values. Other driver connection patterns:

| Driver | `submit_url` | `scoreboard_url` |
|---|---|---|
| ForcAD/Skipper/HackerDom/M*CTF | `http://HOST/flags` | `http://HOST` |
| FAUST | `tcp://HOST:6666` | `http://HOST` |
| Themis | `http://HOST/api/submit` | `http://HOST` |
| CookieFarm | `http://HOST` | Not available |
| Sandcastle | `http://HOST/api/flags/submit` | `http://HOST` |

For the inspected M*CTF board:

```toml
driver = "mctf"
submit_url = "http://111.88.219.93/flags"
scoreboard_url = "http://111.88.219.93"
team_token_env = "CHECKSYSTEM_TEAM_TOKEN"
```

CookieFarm login can use `username_env = "COOKIEFARM_USERNAME"` and `password_env = "COOKIEFARM_PASSWORD"` instead of a JWT.

Pull the prebuilt server image and start it:

```bash
docker compose pull
docker compose up -d
docker compose ps
curl -fsS http://SERVER:8081/api/v1/health
```

The SQLite database is preserved in the `hagun-data` volume. Never replace that volume during an upgrade.

## 5. Install Hagun client

Prefer a prebuilt binary from Hagun Releases for the user's OS/architecture. Install it in `~/.local/bin/hagun` and verify:

```bash
hagun --version
```

If no suitable release exists, install stable Rust and build from the Hagun checkout:

```bash
cargo install --path crates/cli --locked
```

Create `~/.config/hagun/client.toml`:

```toml
server = "http://SERVER:8081"
api_token = "THE_HAGUN_API_TOKEN"
data_dir = "~/.local/share/hagun"
```

```bash
chmod 600 ~/.config/hagun/client.toml
hagun doctor
hagun status
```

Do not put Tulip credentials into the client config; they belong only on the Hagun server.

## 6. Install Tulip from the preconfigured fork

Install Tulip by default unless the user explicitly declines it. Skip this section when a healthy authenticated Tulip already exists.

```bash
git clone https://github.com/umbra2728/tulip.git
cd tulip
cp .env.example .env
openssl rand -hex 32
```

Use the generated password in both Tulip and Hagun. Edit Tulip's `.env`:

```dotenv
TULIP_USERNAME="hagun"
TULIP_PASSWORD="PASTE_THE_STRONG_TULIP_PASSWORD"
TULIP_BIND_ADDRESS="0.0.0.0"
TULIP_PORT=3000
```

Replace `TULIP_IP` with the Tulip server IP. Caddy listens on port 3000 on every interface by default; no DNS or HTTPS configuration is needed. Restrict access to trusted team networks with firewall rules because HTTP does not encrypt traffic.

Configure PCAP ingestion and game settings in `.env` and `services/api/configurations.py`. At minimum set `TRAFFIC_DIR_HOST`, `FLAG_REGEX`, `TICK_START`, `TICK_LENGTH`, `VM_IP`, `TEAM_ID`, and the service addresses. Deliver current `tcpdump`/Suricata captures to `TRAFFIC_DIR_HOST`; Tulip does not produce useful flows without them.

Start the complete stack:

```bash
docker compose pull
docker compose up -d
docker compose ps
```

Caddy is the only host-published service. Frontend port 3000, API port 5000, and TimescaleDB remain internal. Basic Auth protects the complete origin, and the frontend's `/api` proxy reaches the private API. No system Caddy or manual hash step is required.

The fork's TimescaleDB image uses Clang 19. Do not replace it with the upstream Clang 15 configuration.

## 7. Connect Hagun to Tulip

Use the same plain Tulip credentials in Hagun's `.env` and this configuration:

```toml
[tulip]
api_url = "http://TULIP_IP:3000/api"
web_url = "http://TULIP_IP:3000"
username_env = "TULIP_USERNAME"
password_env = "TULIP_PASSWORD"
poll_secs = 5
overlap_secs = 60
```

The IP must be reachable from inside the Hagun container. Container `127.0.0.1` is not the Tulip host. Apply the configuration to the existing Hagun deployment without replacing its data volume.

Verify the complete path:

```bash
curl -i http://TULIP_IP:3000/api/services
curl -fsS -u hagun http://TULIP_IP:3000/api/services
hagun traffic search --limit 1
```

The unauthenticated request must return 401. The authenticated request and Hagun search must succeed. Confirm that Tulip receives fresh flows and check the `tulip` component in Hagun's health response.

## 8. Run an exploit

Read [`EXPLOITS.md`](EXPLOITS.md) for the complete authoring and operations guide. Python and shell exploits require no build. Omit `--target` to run one round against every configured enemy; the friendly team is excluded by default. Do not select only one potentially patched target unless the user explicitly asks.

```bash
hagun run --once --name notes-idor --service notes --concurrency 8 --timeout 10 -- python3 /absolute/path/to/http_flag.py
```

`--once` means one round against all selected targets, not one process. Default concurrency equals the target count, so set it deliberately.

Start a detached periodic runner against the same complete target set:

```bash
hagun run --detach -- python3 /absolute/path/to/exploit.py
hagun status
hagun runners list
hagun tui
```

## 9. Return to the user

Return:

- Hagun API and Tulip UI URLs.
- Server/client health and `hagun status` summary.
- Configured driver, teams, services, and runner command.
- Tulip authentication and fresh-flow verification.
- Changed paths and any remaining limitation.

Never return passwords, API/team tokens, `.env`, PCAPs, or captured flags.

For diagnostics, provide only redacted output:

```bash
hagun doctor --json
hagun status --json
hagun runners list
hagun flags list --status pending
docker compose ps
docker compose logs --tail=100 server
```

Run these Compose commands only in the intended Hagun/Tulip directory so unrelated projects are not inspected or changed.

## 10. Updates and repeated runs

On subsequent runs, inspect and reuse the existing installation. Do not clone, build, or restart healthy components again.

For a requested Hagun update:

```bash
cd hagun
git pull
docker compose pull
docker compose up -d
```

For a requested Tulip update:

```bash
cd tulip
git pull
docker compose pull
docker compose up -d
```

Preserve `.env`, local configuration, credentials, and data volumes. Documentation-only and configuration-only work does not require a build or broad test suite.
